---
name: whitebox-analysis
description: 소스코드가 제공될 때 위험 함수(싱크)를 찾고 사용자 입력에서 싱크까지의 호출 경로를 추적해 취약점을 분석한다. 저장소·소스 압축본·유출된 소스를 얻었을 때 사용.
---

# 화이트박스(소스코드) 분석

소스가 있으면 블랙박스 추측보다 **입력 → 싱크 경로**를 직접 따라가는 편이 빠르고 정확하다. 목표는 "위험 함수가 있다"가 아니라 **공격자가 제어하는 값이 실제로 그 싱크에 도달하는지**를 증명하는 것이다.

## 방법론

1. **분류(triage)**: 언어·프레임워크·진입점을 파악한다.
   - 라우트/핸들러: Flask `@app.route`, Django `urls.py`, Express `app.get`, Spring `@RequestMapping`, Go `http.HandleFunc`/`mux.HandleFunc`, PHP 파일 자체.
   - 인증 미들웨어가 **어느 라우트에 빠져 있는지** 먼저 본다(가장 흔한 고위험 결함).
   - 설정·비밀: `.env`, `config.*`, 하드코딩된 키/비밀번호, 디버그 모드.
2. **싱크 식별**: 아래 표와 `scripts/ast_scan.py` 로 위험 호출 목록을 만든다.
3. **경로 추적**: 각 싱크에서 **거꾸로** 인자를 따라가 요청 파라미터·헤더·쿠키·업로드 파일·DB에 저장된 사용자 값까지 닿는지 확인한다. 중간의 검증·이스케이프·화이트리스트가 우회 가능한지 본다.
4. **동적 검증**: 대상이 살아 있으면 찾은 경로대로 요청을 만들어 실제로 재현한다. 소스만 근거로 할 때는 그렇다고 명시한다.
5. **증거 정리**: 파일:줄, 입력 지점 → 싱크 호출 체인, 재현 요청/응답.

## 언어별 위험 싱크

| 언어 | 싱크 | 취약점 |
|---|---|---|
| Python | `eval`, `exec`, `compile`, `__import__` | 코드 실행 |
| Python | `os.system`, `os.popen`, `subprocess.*(…, shell=True)`, `commands.*` | 명령 주입 |
| Python | `pickle.loads`, `yaml.load`(SafeLoader 없이), `marshal.loads`, `shelve` | 역직렬화 |
| Python | `cursor.execute(f"…{x}")`, `"…" % x`, `.format()` 으로 만든 SQL | SQL 주입 |
| Python | `render_template_string`, `Template(x).render` | SSTI |
| Python | `open(user_path)`, `send_file` | 경로 탐색 |
| JS/TS | `eval`, `Function()`, `setTimeout(string)`, `vm.runIn*` | 코드 실행 |
| JS/TS | `child_process.exec/execSync` | 명령 주입 |
| JS/TS | `innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html` | XSS |
| JS/TS | 문자열 결합 SQL, `$where`, `JSON.parse` 후 Mongo 쿼리 직접 전달 | SQL/NoSQL 주입 |
| JS/TS | `merge`/`extend` 에 사용자 객체 | 프로토타입 오염 |
| PHP | `eval`, `assert`, `preg_replace /e`, `create_function` | 코드 실행 |
| PHP | `system`, `exec`, `shell_exec`, `passthru`, `popen`, 백틱 | 명령 주입 |
| PHP | `include/require $var` | LFI/RFI |
| PHP | `unserialize` | 역직렬화 |
| Go | `exec.Command("sh","-c", x)`, `exec.Command(x, …)` | 명령 주입 |
| Go | `db.Query(fmt.Sprintf(…))`, 문자열 결합 SQL | SQL 주입 |
| Go | `template.HTML(x)`, `text/template` 로 HTML 출력 | XSS |
| Go | `filepath.Join(base, user)` 후 검증 없음 | 경로 탐색 |
| Java | `Runtime.exec`, `ProcessBuilder` | 명령 주입 |
| Java | `ObjectInputStream.readObject`, `XMLDecoder` | 역직렬화 |
| Java | `Statement.execute(… + x)` | SQL 주입 |
| 공통 | 사용자 URL 로 서버가 요청(`requests.get(url)`, `http.Get(url)`, `fetch(url)`) | SSRF |

## 스크립트: `scripts/ast_scan.py`

```bash
python3 <skill_dir>/scripts/ast_scan.py <소스_디렉터리> > sinks.json
```

- Python 파일은 `ast` 로 정확히 파싱해 위험 호출을 찾는다(`shell=True` 여부, `yaml.load` 의 Loader 지정 여부까지 구분).
- 모든 언어에 대해 **문자열 결합/포맷으로 만든 SQL**과 JS/PHP/Go 의 대표 싱크를 정규식으로 찾는다(정규식 결과는 오탐이 섞인다).
- 출력: `{file, line, sink, context, language, method}` JSON 배열. `method` 는 `ast` 또는 `regex`.
- `node_modules`, `vendor`, `.git`, `venv`, `dist`, `build` 등은 건너뛴다.

결과는 **후보 목록**이다. 3단계(경로 추적) 없이 바로 보고하지 않는다.

## 완료 기준

- [ ] 진입점(라우트) 목록과 인증이 빠진 라우트 확인
- [ ] 싱크 후보마다 "도달 가능 / 불가(이유)" 판정
- [ ] 도달 가능한 것은 입력 → 싱크 체인(파일:줄)과 재현 방법을 `report_finding` 의 evidence 에 기록
- [ ] 소스만으로 판단한 결론은 "동적 미검증"이라고 명시
