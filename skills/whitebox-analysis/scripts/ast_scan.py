#!/usr/bin/env python3
"""소스 디렉터리에서 위험 싱크 후보를 찾아 JSON 배열로 출력한다.

사용법:
    python3 ast_scan.py <소스_디렉터리> [--max-files N]

- Python: ast 로 파싱해 위험 호출을 정확히 찾는다.
- 모든 언어: 문자열 결합/포맷으로 만든 SQL 과 JS/TS/PHP/Go/Java 대표 싱크를 정규식으로 찾는다.

출력 항목: {"file", "line", "sink", "context", "language", "method": "ast"|"regex"}
결과는 후보 목록이다. 입력이 실제로 싱크에 닿는지는 직접 추적해야 한다.
표준 라이브러리만 사용한다.
"""
import ast
import json
import os
import re
import sys

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", "env",
             "__pycache__", "dist", "build", ".next", ".nuxt", "target", "bower_components",
             "site-packages", ".tox", ".mypy_cache", "coverage"}
MAX_FILE_BYTES = 2 * 1024 * 1024

LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".vue": "javascript",
    ".php": "php", ".phtml": "php", ".go": "go", ".java": "java", ".kt": "kotlin",
    ".rb": "ruby", ".cs": "csharp",
}

# Python: 이름 그대로 위험한 호출 (점 표기 전체 이름 기준)
PY_DANGEROUS = {
    "eval": "code-exec", "exec": "code-exec", "compile": "code-exec", "__import__": "code-exec",
    "os.system": "command-injection", "os.popen": "command-injection",
    "os.execl": "command-injection", "os.execlp": "command-injection",
    "os.execv": "command-injection", "os.execvp": "command-injection",
    "os.spawnl": "command-injection", "os.spawnv": "command-injection",
    "commands.getoutput": "command-injection", "commands.getstatusoutput": "command-injection",
    "pickle.loads": "deserialization", "pickle.load": "deserialization",
    "cPickle.loads": "deserialization", "dill.loads": "deserialization",
    "marshal.loads": "deserialization", "shelve.open": "deserialization",
    "jsonpickle.decode": "deserialization",
    "render_template_string": "ssti", "flask.render_template_string": "ssti",
    "jinja2.Template": "ssti", "Template": "ssti-candidate",
    "tempfile.mktemp": "race-condition",
}
PY_SUBPROCESS = {"subprocess.call", "subprocess.run", "subprocess.Popen",
                 "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput",
                 "subprocess.getstatusoutput"}
PY_SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra", "text"}

SQL_KW = r"(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|WHERE\s+\w+\s*(?:=|LIKE|IN))"
SQL_CONCAT_RES = [
    # "SELECT ... " + var   /   'WHERE id=' . $x   /   "..." || x  (같은 종류의 따옴표로 닫힌 문자열)
    re.compile(r"""(["'`])(?:(?!\1)[^\n])*""" + SQL_KW + r"""(?:(?!\1)[^\n])*\1\s*(?:\+|\.(?!\w)|\|\|)\s*[\w$]""", re.I),
    # f"SELECT ... {x}"  /  `SELECT ... ${x}`
    re.compile(r"""\bf["'][^"'\n]*""" + SQL_KW + r"""[^"'\n]*\{[^}]+\}""", re.I),
    re.compile(r"""`[^`]*""" + SQL_KW + r"""[^`]*\$\{[^}]+\}[^`]*`""", re.I),
    # "SELECT ... %s" % x   /   .format(   /   fmt.Sprintf("SELECT ... %s"
    re.compile(r"""["'][^"'\n]*""" + SQL_KW + r"""[^"'\n]*%[sd][^"'\n]*["']\s*%\s*[\w(]""", re.I),
    re.compile(r"""["'][^"'\n]*""" + SQL_KW + r"""[^"'\n]*\{\w*\}[^"'\n]*["']\s*\.format\(""", re.I),
    re.compile(r"""Sprintf\(\s*["`][^"`\n]*""" + SQL_KW, re.I),
]

REGEX_SINKS = {
    "javascript": [
        (re.compile(r"\beval\s*\("), "code-exec"),
        (re.compile(r"\bnew\s+Function\s*\("), "code-exec"),
        (re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]"), "code-exec"),
        (re.compile(r"\bvm\.runIn\w*Context\s*\(|\bvm\.Script\s*\("), "code-exec"),
        (re.compile(r"\bchild_process\b|\b(?:exec|execSync|spawn|spawnSync)\s*\("), "command-injection"),
        (re.compile(r"\.(?:inner|outer)HTML\s*=(?!=)"), "xss"),
        (re.compile(r"\bdocument\.write(?:ln)?\s*\("), "xss"),
        (re.compile(r"dangerouslySetInnerHTML"), "xss"),
        (re.compile(r"\bv-html\s*="), "xss"),
        (re.compile(r"\.insertAdjacentHTML\s*\("), "xss"),
        (re.compile(r"\$where\b"), "nosql-injection"),
        (re.compile(r"\b(?:_\.merge|_\.defaultsDeep|\$\.extend\s*\(\s*true)"), "prototype-pollution"),
        (re.compile(r"\bunserialize\s*\(|node-serialize"), "deserialization"),
    ],
    "php": [
        (re.compile(r"\b(?:eval|assert|create_function)\s*\("), "code-exec"),
        (re.compile(r"preg_replace\s*\(\s*['\"].*?/e['\"]"), "code-exec"),
        (re.compile(r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\("), "command-injection"),
        (re.compile(r"`[^`]*\$\w+[^`]*`"), "command-injection"),
        (re.compile(r"\b(?:include|require)(?:_once)?\s*\(?\s*\$"), "file-inclusion"),
        (re.compile(r"\bunserialize\s*\("), "deserialization"),
        (re.compile(r"\becho\s+\$_(?:GET|POST|REQUEST|COOKIE)"), "xss"),
        (re.compile(r"\b(?:file_get_contents|fopen|readfile)\s*\(\s*\$_(?:GET|POST|REQUEST)"), "path-traversal"),
    ],
    "go": [
        (re.compile(r"exec\.Command(?:Context)?\s*\("), "command-injection"),
        (re.compile(r"template\.(?:HTML|JS|URL)\s*\("), "xss"),
        (re.compile(r"\"text/template\""), "xss-candidate"),
        (re.compile(r"\.(?:Query|QueryRow|Exec)(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?(?:fmt\.Sprintf|[\w.]+\s*\+)"), "sql-injection"),
        (re.compile(r"http\.Get\s*\(\s*[a-z]\w*\s*\)"), "ssrf-candidate"),
        (re.compile(r"InsecureSkipVerify:\s*true"), "tls-verify-disabled"),
    ],
    "java": [
        (re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\("), "command-injection"),
        (re.compile(r"\bObjectInputStream\b|\bXMLDecoder\b|readObject\s*\("), "deserialization"),
        (re.compile(r"\.(?:execute|executeQuery|executeUpdate)\s*\(\s*[\"\w][^;]*\+"), "sql-injection"),
        (re.compile(r"\bScriptEngine\b.*\.eval\s*\("), "code-exec"),
    ],
    "ruby": [
        (re.compile(r"\b(?:eval|instance_eval|class_eval)\s*[\(\s]"), "code-exec"),
        (re.compile(r"\b(?:system|exec|spawn)\s*\(|%x\{|`[^`]*#\{"), "command-injection"),
        (re.compile(r"\bMarshal\.load\b|\bYAML\.load\b"), "deserialization"),
    ],
}
# Python 파일이 문법 오류로 ast 파싱에 실패했을 때 쓰는 폴백
REGEX_SINKS["python"] = [
    (re.compile(r"(?<![\w.])(?:eval|exec)\s*\("), "code-exec"),
    (re.compile(r"\bos\.(?:system|popen)\s*\(|shell\s*=\s*True"), "command-injection"),
    (re.compile(r"\b(?:c?[Pp]ickle|marshal|dill)\.loads?\s*\("), "deserialization"),
    (re.compile(r"\byaml\.load\s*\((?![^)]*Safe)"), "deserialization"),
    (re.compile(r"render_template_string\s*\("), "ssti"),
]
REGEX_SINKS["typescript"] = REGEX_SINKS["javascript"]
REGEX_SINKS["kotlin"] = REGEX_SINKS["java"]


def dotted(node):
    """Call 대상 노드를 'a.b.c' 문자열로 만든다. 알 수 없으면 None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def is_dynamic_string(node):
    """f-string, 문자열 결합, % 포맷, .format() 처럼 런타임에 조립된 문자열인지."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def kw(call, name):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def scan_python(path, src, lines):
    hits = []
    try:
        tree = ast.parse(src, filename=path)
    except (SyntaxError, ValueError):
        return None  # 정규식 폴백

    def add(node, sink):
        ln = getattr(node, "lineno", 0)
        ctx = lines[ln - 1].strip() if 0 < ln <= len(lines) else ""
        hits.append({"file": path, "line": ln, "sink": sink, "context": ctx[:300],
                     "language": "python", "method": "ast"})

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        if not name:
            continue
        short = name.rsplit(".", 1)[-1]
        if name in PY_DANGEROUS:
            add(node, f"{name} ({PY_DANGEROUS[name]})")
        elif name in PY_SUBPROCESS or (short in {"Popen", "check_output", "check_call"} and "subprocess" in name):
            shell = kw(node, "shell")
            if isinstance(shell, ast.Constant) and shell.value is True:
                add(node, f"{name}(shell=True) (command-injection)")
            elif node.args and is_dynamic_string(node.args[0]):
                add(node, f"{name}(동적 문자열 명령) (command-injection-candidate)")
        elif name in ("yaml.load", "yaml.load_all"):
            loader = kw(node, "Loader")
            loader_name = dotted(loader) if loader is not None else None
            if (loader is None and len(node.args) < 2) or (loader_name and "Safe" not in loader_name):
                add(node, f"{name} without SafeLoader (deserialization)")
        elif short in PY_SQL_METHODS and node.args and is_dynamic_string(node.args[0]):
            add(node, f"{name}(동적 SQL) (sql-injection)")
        elif short in ("get", "post", "put", "request", "urlopen") and name.split(".")[0] in ("requests", "httpx", "urllib", "urllib2", "aiohttp"):
            if node.args and not isinstance(node.args[0], ast.Constant):
                add(node, f"{name}(변수 URL) (ssrf-candidate)")
        elif name in ("open", "send_file", "flask.send_file", "send_from_directory") and node.args and is_dynamic_string(node.args[0]):
            add(node, f"{name}(동적 경로) (path-traversal-candidate)")
    return hits


def scan_regex(path, lines, language):
    hits = []
    patterns = REGEX_SINKS.get(language, [])
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "*", "/*")):
            continue
        for rx, sink in patterns:
            if rx.search(line):
                hits.append({"file": path, "line": i, "sink": sink, "context": stripped[:300],
                             "language": language, "method": "regex"})
                break
        for rx in SQL_CONCAT_RES:
            if rx.search(line):
                hits.append({"file": path, "line": i, "sink": "sql-string-building (sql-injection-candidate)",
                             "context": stripped[:300], "language": language, "method": "regex"})
                break
    return hits


def scan(root, max_files):
    results = []
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in sorted(filenames):
            ext = os.path.splitext(fn)[1].lower()
            language = LANG_BY_EXT.get(ext)
            if not language:
                continue
            path = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="replace") as f:
                    src = f.read()
            except OSError:
                continue
            count += 1
            if count > max_files:
                print(f"경고: 파일 수 상한 {max_files} 에 도달해 나머지를 건너뜀", file=sys.stderr)
                return results
            lines = src.splitlines()
            rel = os.path.relpath(path, root)
            if language == "python":
                hits = scan_python(rel, src, lines)
                if hits is None:
                    hits = scan_regex(rel, lines, language)
                else:
                    # ast 로 못 잡는 SQL 문자열 조립(변수에 먼저 담는 경우)은 정규식으로 보강
                    seen = {h["line"] for h in hits}
                    hits += [h for h in scan_regex(rel, lines, language) if h["line"] not in seen]
            else:
                hits = scan_regex(rel, lines, language)
            results.extend(hits)
    return results


def main(argv):
    args = [a for a in argv[1:]]
    max_files = 20000
    if "--max-files" in args:
        i = args.index("--max-files")
        try:
            max_files = int(args[i + 1])
        except (IndexError, ValueError):
            print("--max-files 뒤에 숫자가 필요합니다", file=sys.stderr)
            return 2
        del args[i:i + 2]
    if len(args) != 1 or args[0] in ("-h", "--help"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    root = args[0]
    if not os.path.isdir(root):
        print(f"디렉터리가 아닙니다: {root}", file=sys.stderr)
        return 2
    results = scan(root, max_files)
    results.sort(key=lambda h: (h["file"], h["line"]))
    json.dump(results, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    print(f"후보 {len(results)}건", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
