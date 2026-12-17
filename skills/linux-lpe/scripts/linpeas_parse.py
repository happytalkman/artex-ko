#!/usr/bin/env python3
"""LinPEAS 출력에서 권한 상승 후보를 뽑아 우선순위가 매겨진 JSON 배열로 출력한다.

사용법:
    python3 linpeas_parse.py linpeas.out
    cat linpeas.out | python3 linpeas_parse.py -

출력: [{"category": ..., "detail": ..., "priority": "high|medium|low"}, ...]
      high → medium → low 순으로 정렬. 결과는 '후보'이며 직접 검증해야 한다.

표준 라이브러리만 사용한다. ANSI 색상 코드는 제거하되, LinPEAS 가 빨강+노랑
(95% PE 벡터)으로 칠한 줄은 우선순위를 high 로 올린다.
"""
import json
import re
import sys

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# LinPEAS 의 "95% PE vector" 강조: 빨간 글자 + 노란 배경 (1;31;103m 등)
HIGHLIGHT_RE = re.compile(r"\x1b\[1;31;103m")

# 정상 시스템에도 흔한 SUID 바이너리 (이것만으로는 낮은 우선순위)
COMMON_SUID = {
    "passwd", "su", "sudo", "mount", "umount", "chsh", "chfn", "newgrp", "gpasswd",
    "ping", "ping6", "pkexec", "fusermount", "fusermount3", "ntfs-3g", "at",
    "dbus-daemon-launch-helper", "ssh-keysign", "polkit-agent-helper-1",
    "chrome-sandbox", "snap-confine", "unix_chkpwd", "Xorg.wrap", "mount.nfs",
    "pam_timestamp_check", "staprun", "crontab", "expiry", "chage", "wall", "write",
}
# GTFOBins 에서 SUID/sudo 로 쉘 탈출이 알려진 바이너리 (대표 목록)
GTFO = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "find", "vim", "vi", "nano", "less", "more",
    "awk", "gawk", "mawk", "nmap", "python", "python2", "python3", "perl", "ruby", "lua",
    "php", "node", "tar", "zip", "unzip", "cp", "mv", "tee", "dd", "env", "nice", "timeout",
    "strace", "ltrace", "gdb", "docker", "git", "ftp", "man", "expect", "rsync", "socat",
    "openssl", "systemctl", "journalctl", "busybox", "xargs", "sed", "ed", "base64", "xxd",
    "make", "flock", "ionice", "taskset", "stdbuf", "watch", "script", "tclsh", "wish",
    "run-parts", "start-stop-daemon", "chroot", "capsh", "pip", "pip3", "apt", "apt-get",
    "yum", "dnf", "rpm", "dpkg", "mysql", "sqlite3", "psql", "jjs", "jrunscript", "scp",
}
DANGEROUS_CAPS = ("cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search",
                  "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_chown", "cap_fowner")
PRIVILEGED_GROUPS = ("docker", "lxd", "lxc", "disk", "sudo", "wheel", "admin", "adm", "shadow", "video", "root")

SECTION_RE = re.compile(r"[╔═╣]+\s*(.+?)\s*[═╗]*$")

PRIO_RANK = {"high": 0, "medium": 1, "low": 2}


def section_of(title):
    t = title.lower()
    if "suid" in t or "sgid" in t:
        return "suid"
    if "sudo" in t:
        return "sudo"
    if "capabilit" in t:
        return "caps"
    if "cron" in t or "timer" in t:
        return "cron"
    if "path" in t and ("writable" in t or "hijack" in t or "folder" in t):
        return "path"
    if "writable" in t or ("interesting" in t and "file" in t):
        return "writable"
    if "operative system" in t or "kernel" in t or "system information" in t:
        return "system"
    if "docker" in t or "container" in t:
        return "container"
    if "my user" in t or ("users" in t and "group" in t):
        return "user"
    return None


def parse(text):
    findings = []
    seen = set()

    def add(category, detail, priority):
        detail = detail.strip()
        key = (category, detail)
        if detail and key not in seen:
            seen.add(key)
            findings.append({"category": category, "detail": detail[:500], "priority": priority})

    section = None
    for raw in text.splitlines():
        highlighted = bool(HIGHLIGHT_RE.search(raw))
        line = ANSI_RE.sub("", raw).rstrip()
        if not line.strip():
            continue
        m = SECTION_RE.match(line.strip())
        if m and ("╔" in line or "╣" in line):
            section = section_of(m.group(1))
            continue
        s = line.strip()
        low = s.lower()

        # 섹션과 무관하게 잡는 신호
        if re.search(r"\bNOPASSWD\b", s):
            add("sudo", s, "high")
            continue
        if "/var/run/docker.sock" in s or "/run/docker.sock" in s:
            add("container", s, "high" if ("writable" in low or "srw" in s) else "medium")
            continue
        if "no_root_squash" in low:
            add("nfs", s, "high")
            continue
        if re.search(r"/etc/(passwd|shadow|sudoers)\b", s) and re.search(r"writable|-rw-rw|-rw-r--rw|\brw\b", low):
            add("writable", s, "high")
            continue
        if re.search(r"uid=\d+\(.*?\).*groups=", s):
            groups = re.findall(r"\d+\(([^)]+)\)", s.split("groups=", 1)[1])
            hit = [g for g in groups if g in PRIVILEGED_GROUPS]
            if hit:
                add("group", "권한 있는 그룹 소속: " + ", ".join(hit) + " — " + s,
                    "high" if set(hit) & {"docker", "lxd", "lxc", "disk", "root"} else "medium")
            continue
        if re.match(r"^(Linux version|Kernel version|Linux \S+ \d+\.\d+)", s) or low.startswith("kernel:"):
            add("kernel", s, "medium" if highlighted else "low")
            continue

        if section == "suid" and "/" in s:
            path = re.search(r"(/[^\s]+)", s)
            if not path:
                continue
            name = path.group(1).rsplit("/", 1)[-1]
            if highlighted or name in GTFO:
                prio = "high"
            elif name in COMMON_SUID:
                prio = "low"
            else:
                prio = "medium"  # 표준 목록 밖: 사용자 정의일 수 있음
            add("suid", s, prio)
        elif section == "sudo" and ("(" in s and ")" in s) and ("ALL" in s or "/" in s):
            add("sudo", s, "high" if highlighted or "ALL" in s else "medium")
        elif section == "caps" and "cap_" in low:
            prio = "high" if any(c in low for c in DANGEROUS_CAPS) else "low"
            add("capabilities", s, prio)
        elif section == "cron" and re.search(r"^\s*([\d*/,-]+\s+){5}|@(reboot|daily|hourly|weekly|monthly)", s):
            add("cron", s, "high" if highlighted else "medium")
        elif section == "path" and "/" in s:
            add("path", s, "high" if highlighted else "medium")
        elif section == "writable" and highlighted and "/" in s:
            add("writable", s, "high")
        elif highlighted:
            add(section or "other", s, "high")

    findings.sort(key=lambda f: PRIO_RANK[f["priority"]])
    return findings


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    if argv[1] == "-":
        text = sys.stdin.read()
    else:
        with open(argv[1], encoding="utf-8", errors="replace") as f:
            text = f.read()
    json.dump(parse(text), sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
