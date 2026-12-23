// ARTEX 데스크톱 앱 메인 프로세스.
//
// 하는 일:
//   1) 사용자별 앱 데이터 폴더(ARTEX_HOME)를 준비합니다.
//   2) 그 폴더에 config.json(database 설정 포함)이 있으면 그 DB 를 쓰고,
//      없으면 앱에 들어 있는 PostgreSQL 을 그 폴더 안에서 초기화·기동합니다.
//   3) 번들된 ARTEX 단일 바이너리(프런트엔드 내장)를 빈 포트로 띄우고
//      /api/health 가 응답하면 창에 그 주소를 엽니다.
//   4) 종료할 때 백엔드 → PostgreSQL 순서로 정상 종료합니다.
import { app, BrowserWindow, Menu, dialog, shell } from 'electron';
import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');

const EXIT_RESTART = 75; // selfupdate.ExitRestart: 백엔드가 재시작을 요청
const MAX_CRASH_RESTARTS = 5;
const HEALTH_TIMEOUT_MS = 120_000;

app.setName('ARTEX');
// 테스트·다중 프로필용: 데이터 폴더를 직접 지정할 수 있습니다.
if (process.env.ARTEX_DESKTOP_HOME) app.setPath('userData', path.resolve(process.env.ARTEX_DESKTOP_HOME));
const HOME = app.getPath('userData'); // macOS: ~/Library/Application Support/ARTEX
const LOG_DIR = path.join(HOME, 'logs');
const STATE_FILE = path.join(HOME, 'desktop.json');

let mainWindow = null;
let backend = null; // { child, port }
let pg = null; // EmbeddedPostgres 인스턴스
let quitting = false;
let crashRestarts = 0;
const setupToken = crypto.randomBytes(24).toString('base64url');

// ---------------------------------------------------------------- 유틸

function log(...args) {
  const line = `[${new Date().toISOString()}] [desktop] ${args.join(' ')}\n`;
  process.stdout.write(line);
  try {
    fs.appendFileSync(path.join(LOG_DIR, 'desktop.log'), line);
  } catch {
    /* 로그 실패는 무시 */
  }
}

function readState() {
  try {
    return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
  } catch {
    return {};
  }
}

function writeState(patch) {
  const next = { ...readState(), ...patch };
  fs.writeFileSync(STATE_FILE, JSON.stringify(next, null, 2), { mode: 0o600 });
  return next;
}

function resourcePath(...p) {
  return app.isPackaged
    ? path.join(process.resourcesPath, ...p)
    : path.join(APP_ROOT, 'resources', ...p);
}

function backendBinary() {
  const exe = process.platform === 'win32' ? 'artex.exe' : 'artex';
  if (app.isPackaged) return resourcePath('bin', exe);
  // 개발 실행: scripts/build-backend.mjs --current 결과물
  return path.join(APP_ROOT, 'resources', 'bin', 'current', exe);
}

function portFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', () => resolve(false));
    srv.once('listening', () => srv.close(() => resolve(true)));
    srv.listen(port, '127.0.0.1');
  });
}

async function pickPort(preferred) {
  for (let p = preferred; p < preferred + 50; p++) {
    if (await portFree(p)) return p;
  }
  // 근처가 다 차 있으면 OS 에 맡깁니다.
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForHealth(port, child) {
  const deadline = Date.now() + HEALTH_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`백엔드가 시작 중에 종료되었습니다 (코드 ${child.exitCode})`);
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/health`);
      if (res.ok) return;
    } catch {
      /* 아직 기동 전 */
    }
    await sleep(500);
  }
  throw new Error('백엔드가 제한 시간 안에 응답하지 않았습니다');
}

function setStatus(text) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents
      .executeJavaScript(`window.setStatus && window.setStatus(${JSON.stringify(text)})`)
      .catch(() => {});
  }
}

// ---------------------------------------------------------------- DB

function externalDatabaseConfigured() {
  try {
    const cfg = JSON.parse(fs.readFileSync(path.join(HOME, 'config.json'), 'utf8'));
    const db = cfg.database || {};
    return Boolean(db.dsn || db.host || db.dbname || db.user);
  } catch {
    return false;
  }
}

// 앱이 비정상 종료돼 남은 postgres 프로세스를 정리합니다(데이터 폴더 잠금 해제).
function killStalePostgres(dataDir) {
  const pidFile = path.join(dataDir, 'postmaster.pid');
  if (!fs.existsSync(pidFile)) return;
  const pid = Number.parseInt(fs.readFileSync(pidFile, 'utf8').split('\n')[0], 10);
  if (!pid) return;
  try {
    process.kill(pid, 0);
  } catch {
    return; // 이미 없음: postgres 가 스스로 오래된 pid 파일을 정리합니다.
  }
  log(`이전 실행에서 남은 PostgreSQL(pid ${pid})을 정리합니다`);
  try {
    if (process.platform === 'win32') execFileSync('taskkill', ['/pid', String(pid), '/t', '/f']);
    else process.kill(pid, 'SIGINT'); // fast shutdown
  } catch {
    /* 무시 */
  }
}

async function startEmbeddedPostgres() {
  const { default: EmbeddedPostgres } = await import('embedded-postgres');
  const state = readState();
  const password = state.pgPassword || crypto.randomBytes(18).toString('base64url');
  const dataDir = path.join(HOME, 'pg');
  const initialised = fs.existsSync(path.join(dataDir, 'PG_VERSION'));
  const port = await pickPort(state.pgPort || 54329);
  writeState({ pgPassword: password, pgPort: port });

  if (initialised) {
    killStalePostgres(dataDir);
    await sleep(1000);
  }

  pg = new EmbeddedPostgres({
    databaseDir: dataDir,
    user: 'artex',
    password,
    port,
    persistent: true,
    authMethod: 'scram-sha-256',
    initdbFlags: ['--encoding=UTF8', '--locale=C'],
    postgresFlags: ['-c', 'listen_addresses=127.0.0.1'],
    onLog: (m) => fs.appendFile(path.join(LOG_DIR, 'postgres.log'), `${m}`.trimEnd() + '\n', () => {}),
    onError: (m) => fs.appendFile(path.join(LOG_DIR, 'postgres.log'), `[error] ${m}`.trimEnd() + '\n', () => {}),
  });

  if (!initialised) {
    setStatus('데이터베이스를 처음 준비하는 중…');
    log('내장 PostgreSQL 데이터 폴더 초기화:', dataDir);
    await pg.initialise();
  }
  setStatus('데이터베이스 시작 중…');
  await pg.start();
  try {
    await pg.createDatabase('artex');
  } catch {
    /* 이미 있음 */
  }
  log(`내장 PostgreSQL 기동: 127.0.0.1:${port}`);
  const pw = encodeURIComponent(password);
  return `postgres://artex:${pw}@127.0.0.1:${port}/artex?sslmode=disable`;
}

async function stopEmbeddedPostgres() {
  if (!pg) return;
  try {
    await pg.stop();
    log('내장 PostgreSQL 종료');
  } catch (e) {
    log('PostgreSQL 종료 실패:', e?.message || e);
  }
  pg = null;
}

// ---------------------------------------------------------------- 백엔드

// 앱이 강제 종료돼 남은 백엔드 프로세스를 정리합니다.
async function killStaleBackend(bin) {
  const { backendPid } = readState();
  if (!backendPid) return;
  try {
    process.kill(backendPid, 0);
  } catch {
    return;
  }
  let cmd = '';
  try {
    cmd =
      process.platform === 'win32'
        ? execFileSync('wmic', ['process', 'where', `ProcessId=${backendPid}`, 'get', 'ExecutablePath'], { encoding: 'utf8' })
        : execFileSync('ps', ['-o', 'command=', '-p', String(backendPid)], { encoding: 'utf8' });
  } catch {
    return;
  }
  if (!cmd.includes(path.basename(bin)) || !cmd.includes(HOME)) return;
  log(`이전 실행에서 남은 백엔드(pid ${backendPid})를 정리합니다`);
  try {
    process.kill(backendPid, 'SIGTERM');
  } catch {
    /* 무시 */
  }
  for (let i = 0; i < 30; i++) {
    try {
      process.kill(backendPid, 0);
    } catch {
      return;
    }
    await sleep(300);
  }
  try {
    process.kill(backendPid, 'SIGKILL');
  } catch {
    /* 무시 */
  }
}

async function startBackend(pgDsn) {
  const bin = backendBinary();
  if (!fs.existsSync(bin)) throw new Error(`백엔드 실행 파일이 없습니다: ${bin}`);
  await killStaleBackend(bin);
  const state = readState();
  const port = await pickPort(state.port || 8787);
  const proxyPort = await pickPort(port === 8787 ? 8788 : port + 1);
  writeState({ port });

  const env = {
    ...process.env,
    ARTEX_HOME: HOME,
    ARTEX_DESKTOP: '1',
    ARTEX_SKILL_DIR: process.env.ARTEX_SKILL_DIR || resourcePath('skills'),
    // 최초 설정 토큰: 데스크톱 사용자는 서버 콘솔을 볼 수 없으므로 앱이 정하고 설정 화면에 대신 채웁니다.
    ARTEX_SETUP_TOKEN: setupToken,
  };
  if (pgDsn) env.ARTEX_PG_DSN = pgDsn;
  else delete env.ARTEX_PG_DSN;

  const out = fs.openSync(path.join(LOG_DIR, 'artex.log'), 'a');
  const child = spawn(
    bin,
    ['-addr', `127.0.0.1:${port}`, '-proxy', `127.0.0.1:${proxyPort}`, '-data', path.join(HOME, 'data')],
    { cwd: HOME, env, stdio: ['ignore', out, out], windowsHide: true },
  );
  fs.closeSync(out);
  log(`백엔드 기동: pid ${child.pid}, http://127.0.0.1:${port} (프록시 ${proxyPort})`);
  backend = { child, port };
  writeState({ backendPid: child.pid });

  child.on('exit', (code, signal) => {
    log(`백엔드 종료: code=${code} signal=${signal}`);
    if (backend?.child === child) backend = null;
    if (quitting) return;
    if (code === EXIT_RESTART) {
      relaunchBackend(pgDsn, '백엔드가 재시작을 요청했습니다');
      return;
    }
    if (crashRestarts < MAX_CRASH_RESTARTS) {
      crashRestarts++;
      relaunchBackend(pgDsn, `백엔드가 예기치 않게 종료되어 다시 시작합니다 (${crashRestarts}/${MAX_CRASH_RESTARTS})`);
      return;
    }
    showFatal('ARTEX 백엔드가 반복해서 종료되었습니다.');
  });

  await waitForHealth(port, child);
  return port;
}

async function relaunchBackend(pgDsn, reason) {
  log(reason);
  showSplash(reason);
  try {
    await sleep(1000);
    const port = await startBackend(pgDsn);
    loadApp(port);
  } catch (e) {
    showFatal(e?.message || String(e));
  }
}

function stopBackend() {
  return new Promise((resolve) => {
    if (!backend) return resolve();
    const { child } = backend;
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        /* 무시 */
      }
    }, 15_000);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    try {
      if (process.platform === 'win32') execFileSync('taskkill', ['/pid', String(child.pid), '/t', '/f']);
      else child.kill('SIGTERM');
    } catch {
      try {
        child.kill();
      } catch {
        /* 무시 */
      }
    }
  });
}

// ---------------------------------------------------------------- 창

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1024,
    minHeight: 680,
    title: 'ARTEX',
    backgroundColor: '#0f1115',
    show: false,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  mainWindow.once('ready-to-show', () => mainWindow.show());

  // 앱 밖 링크는 기본 브라우저로 엽니다.
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (!isAppUrl(url)) {
      shell.openExternal(url);
      return { action: 'deny' };
    }
    return { action: 'allow' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!isAppUrl(url) && !url.startsWith('file:')) {
      event.preventDefault();
      shell.openExternal(url);
    }
  });
  mainWindow.webContents.on('did-finish-load', fillSetupToken);
  mainWindow.webContents.on('did-navigate-in-page', fillSetupToken);
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
  showSplash('ARTEX 시작 중…');
}

// 최초 비밀번호 설정 화면의 "설정 토큰" 칸을 앱이 대신 채우고 숨깁니다.
function fillSetupToken() {
  if (!mainWindow || !backend) return;
  const url = mainWindow.webContents.getURL();
  if (!isAppUrl(url)) return;
  const js = `(() => {
    const token = ${JSON.stringify(setupToken)};
    let tries = 0;
    const tick = () => {
      const input = document.getElementById('setup-token');
      if (input) {
        if (input.value !== token) {
          const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
          setter.call(input, token);
          input.dispatchEvent(new Event('input', { bubbles: true }));
          input.dispatchEvent(new Event('change', { bubbles: true }));
        }
        const group = input.parentElement;
        if (group && group.querySelectorAll('input').length === 1) group.style.display = 'none';
        const next = document.querySelector('input[type=password]');
        if (next) next.focus();
        return;
      }
      if (++tries < 40) setTimeout(tick, 150);
    };
    tick();
  })();`;
  mainWindow.webContents.executeJavaScript(js).catch(() => {});
}

function isAppUrl(url) {
  try {
    const u = new URL(url);
    return u.hostname === '127.0.0.1' && backend && Number(u.port) === backend.port;
  } catch {
    return false;
  }
}

function showSplash(status) {
  if (!mainWindow) return;
  mainWindow.loadFile(path.join(__dirname, 'splash.html'), { query: { status } });
}

function loadApp(port) {
  if (!mainWindow) createWindow();
  // 루트(/)는 공개 소개 페이지이므로 작업 화면을 바로 엽니다. 로그인 전이면 화면이 로그인으로 보냅니다.
  mainWindow.loadURL(`http://127.0.0.1:${port}/function/tasks/`);
}

function showFatal(message) {
  log('치명적 오류:', message);
  const choice = dialog.showMessageBoxSync({
    type: 'error',
    title: 'ARTEX',
    message: 'ARTEX 를 시작하지 못했습니다',
    detail: `${message}\n\n로그 폴더: ${LOG_DIR}`,
    buttons: ['로그 폴더 열기', '종료'],
    defaultId: 0,
  });
  if (choice === 0) shell.openPath(LOG_DIR);
  app.quit();
}

// ---------------------------------------------------------------- 바탕화면 바로가기

function desktopShortcutPath() {
  const desk = app.getPath('desktop');
  if (process.platform === 'darwin') return path.join(desk, 'ARTEX');
  if (process.platform === 'linux') return path.join(desk, 'artex.desktop');
  return path.join(desk, 'ARTEX.lnk');
}

function createDesktopShortcut() {
  const target = desktopShortcutPath();
  if (process.platform === 'darwin') {
    // 앱 번들 경로(…/ARTEX.app)에 대한 Finder 별칭을 바탕화면에 만듭니다.
    const bundle = path.resolve(process.execPath, '..', '..', '..');
    execFileSync('osascript', [
      '-e',
      `tell application "Finder" to make alias file to (POSIX file "${bundle}") at (path to desktop folder)`,
      '-e',
      `tell application "Finder" to set name of result to "ARTEX"`,
    ]);
  } else if (process.platform === 'linux') {
    const exec = process.env.APPIMAGE || process.execPath;
    const icon = resourcePath('icon.png');
    fs.writeFileSync(
      target,
      `[Desktop Entry]\nType=Application\nName=ARTEX\nComment=AI 자율 침투 테스트 시스템\nExec="${exec}" %U\nIcon=${icon}\nTerminal=false\nCategories=Development;Security;\n`,
      { mode: 0o755 },
    );
    try {
      execFileSync('gio', ['set', target, 'metadata::trusted', 'true']);
    } catch {
      /* 데스크톱 환경에 따라 없을 수 있음 */
    }
  } else {
    shell.writeShortcutLink(target, 'create', { target: process.execPath, description: 'ARTEX' });
  }
  log('바탕화면 바로가기 생성:', target);
}

async function offerDesktopShortcut() {
  if (!app.isPackaged) return;
  const state = readState();
  if (state.shortcutAsked) return;
  writeState({ shortcutAsked: true });
  // Windows 는 설치 프로그램이 바로가기를 만듭니다.
  if (process.platform === 'win32') return;
  if (fs.existsSync(desktopShortcutPath())) return;
  const { response } = await dialog.showMessageBox(mainWindow, {
    type: 'question',
    title: 'ARTEX',
    message: '바탕화면에 ARTEX 바로가기를 만들까요?',
    buttons: ['만들기', '나중에'],
    defaultId: 0,
    cancelId: 1,
  });
  if (response === 0) {
    try {
      createDesktopShortcut();
    } catch (e) {
      log('바로가기 생성 실패:', e?.message || e);
    }
  }
}

// ---------------------------------------------------------------- 메뉴

function buildMenu() {
  const isMac = process.platform === 'darwin';
  const template = [
    ...(isMac ? [{ role: 'appMenu' }] : []),
    { role: 'editMenu' },
    {
      label: '보기',
      submenu: [
        { role: 'reload', label: '새로 고침' },
        { role: 'forceReload', label: '강제 새로 고침' },
        { role: 'toggleDevTools', label: '개발자 도구' },
        { type: 'separator' },
        { role: 'resetZoom', label: '실제 크기' },
        { role: 'zoomIn', label: '확대' },
        { role: 'zoomOut', label: '축소' },
        { type: 'separator' },
        { role: 'togglefullscreen', label: '전체 화면' },
      ],
    },
    { role: 'windowMenu' },
    {
      label: '도움말',
      submenu: [
        {
          label: '브라우저에서 열기',
          click: () => backend && shell.openExternal(`http://127.0.0.1:${backend.port}/`),
        },
        { label: '로그 폴더 열기', click: () => shell.openPath(LOG_DIR) },
        { label: '데이터 폴더 열기', click: () => shell.openPath(HOME) },
        {
          label: '바탕화면 바로가기 만들기',
          click: () => {
            try {
              createDesktopShortcut();
            } catch (e) {
              dialog.showErrorBox('ARTEX', `바로가기를 만들지 못했습니다: ${e?.message || e}`);
            }
          },
        },
        { type: 'separator' },
        { label: 'ARTEX 홈페이지', click: () => shell.openExternal('https://happytalkman.github.io/artex-ko/') },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// ---------------------------------------------------------------- 수명 주기

async function boot() {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  fs.mkdirSync(path.join(HOME, 'data'), { recursive: true });
  log(`ARTEX 데스크톱 ${app.getVersion()} 시작 (${process.platform}/${process.arch}, ${os.release()})`);
  buildMenu();
  createWindow();

  try {
    let dsn = null;
    if (externalDatabaseConfigured()) {
      log('config.json 의 데이터베이스 설정을 사용합니다');
    } else {
      dsn = await startEmbeddedPostgres();
    }
    setStatus('ARTEX 서비스 시작 중…');
    const port = await startBackend(dsn);
    loadApp(port);
    mainWindow.webContents.once('did-finish-load', () => offerDesktopShortcut());
  } catch (e) {
    showFatal(e?.message || String(e));
  }
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  // 터미널·OS 의 종료 신호도 정상 종료 절차(백엔드 → DB)로 보냅니다.
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => app.quit());

  app.whenReady().then(boot);

  app.on('activate', () => {
    if (!mainWindow && backend) {
      createWindow();
      loadApp(backend.port);
    }
  });

  app.on('window-all-closed', () => {
    app.quit();
  });

  app.on('before-quit', (event) => {
    if (quitting) return;
    quitting = true;
    event.preventDefault();
    log('종료 중…');
    (async () => {
      await stopBackend();
      await stopEmbeddedPostgres();
      app.exit(0);
    })();
  });
}
