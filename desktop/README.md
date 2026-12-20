# ARTEX 데스크톱 앱

ARTEX 단일 바이너리(프런트엔드 내장)와 PostgreSQL 을 함께 담은 Electron 앱입니다. 설치만 하면 데이터베이스까지 자동으로 준비되어 바로 실행됩니다.
배포 안내 페이지는 [`landing/`](../landing/index.html) 에 있고 GitHub Pages 로 배포됩니다.

## 동작 방식

1. 사용자별 데이터 폴더를 `ARTEX_HOME` 으로 정합니다.
   macOS `~/Library/Application Support/ARTEX` · Windows `%APPDATA%\ARTEX` · Linux `~/.config/ARTEX`
2. 그 폴더에 `config.json`(database 항목 포함)이 있으면 그 PostgreSQL 에 접속하고, 없으면 앱에 든 PostgreSQL 17 을 `pg/` 에 초기화해 `127.0.0.1` 에서 띄웁니다(비밀번호는 무작위 생성 후 `desktop.json` 에 저장).
3. 백엔드를 빈 포트(기본 8787)로 띄우고 `/api/health` 가 응답하면 창에 엽니다. 최초 설정 토큰은 앱이 정해 설정 화면에 대신 채웁니다.
4. 종료할 때 백엔드 → PostgreSQL 순서로 정상 종료합니다. 강제 종료 뒤 남은 프로세스는 다음 실행 때 정리합니다.

데스크톱 모드(`ARTEX_DESKTOP=1`)에서는 서버의 원클릭 업데이트·롤백을 끕니다. 새 버전은 설치 파일로 배포합니다.
로그는 데이터 폴더의 `logs/`(desktop.log · artex.log · postgres.log)에 남습니다.

## 빌드

필요: Go(go.mod 버전), Node.js 22 이상.

```bash
cd web && npm ci --include=dev && cd ..
cd desktop && npm ci
npm run dist:mac      # macOS arm64 + x64 .dmg/.zip (macOS 에서)
npm run dist:win      # Windows x64 설치 프로그램 (Windows 에서)
npm run dist:linux    # Linux x64 AppImage/.deb (Linux 에서)
```

결과물은 `desktop/dist/` 에 생깁니다. 내장 PostgreSQL 이 OS·CPU 별 npm 패키지라 각 OS 에서 빌드합니다(macOS 는 `scripts/fetch-pg.mjs` 로 Intel 용 패키지를 받아 두 아키텍처를 함께 만듭니다).
개발 중 실행은 `npm run dev`(현재 기기용 백엔드를 빌드한 뒤 Electron 실행)입니다. `ARTEX_DESKTOP_HOME=/tmp/x npm start` 로 데이터 폴더를 바꿔 깨끗한 첫 실행을 시험할 수 있습니다.

## 릴리스

`desktop-v*` 태그를 올리면 [`desktop-release.yml`](../.github/workflows/desktop-release.yml) 이 세 OS 에서 빌드해 GitHub Release 에 올립니다.

```bash
git tag desktop-v1.0.0
git push origin desktop-v1.0.0
```

코드 서명 인증서가 없어 ad-hoc 서명만 합니다. Apple Developer ID 가 생기면 `CSC_LINK`·`CSC_KEY_PASSWORD`·`APPLE_ID` 등을 워크플로 비밀값으로 넣고 `electron-builder.yml` 의 `identity: "-"` 를 지우면 정식 서명·공증으로 바뀝니다.
