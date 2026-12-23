// 데스크톱 앱에 넣을 ARTEX 백엔드(프런트엔드 내장 단일 바이너리)와 skills 를 준비합니다.
//
//   node scripts/build-backend.mjs --targets darwin/arm64,darwin/amd64
//   node scripts/build-backend.mjs --current          (개발 실행용, resources/bin/current)
//
// 결과물:
//   resources/bin/<electron-os>-<electron-arch>/artex[.exe]   (electron-builder 가 ${os}-${arch} 로 고름)
//   resources/skills/                                          (저장소 skills/ 복사본)
//
// 환경 변수:
//   ARTEX_SKIP_FRONTEND=1   web/out 이 이미 있으면 프런트엔드 빌드를 건너뜀
//   ARTEX_BUILD_VERSION     바이너리에 박을 버전(기본: desktop/package.json 의 v<version>)
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DESKTOP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO = path.resolve(DESKTOP, '..');
const WEB = path.join(REPO, 'web');
const EMBED = path.join(REPO, 'server', 'webui', 'dist');
const isWin = process.platform === 'win32';

const args = process.argv.slice(2);
const current = args.includes('--current');
const targetsArg = args[args.indexOf('--targets') + 1];
const pkg = JSON.parse(fs.readFileSync(path.join(DESKTOP, 'package.json'), 'utf8'));
const version = process.env.ARTEX_BUILD_VERSION || `v${pkg.version}`;

const goOS = { darwin: 'darwin', win32: 'windows', linux: 'linux' }[process.platform];
const goArch = { arm64: 'arm64', x64: 'amd64' }[process.arch];
const targets = current
  ? [`${goOS}/${goArch}`]
  : (targetsArg || `${goOS}/${goArch}`).split(',').map((s) => s.trim()).filter(Boolean);

const run = (cmd, argv, opts = {}) => {
  console.log(`$ ${cmd} ${argv.join(' ')}`);
  // npm/npx 는 Windows 에서 .cmd 라 셸이 필요하지만, go 는 셸을 거치면 공백 든 인자(-ldflags)가 쪼개지므로 직접 실행합니다.
  execFileSync(cmd, argv, { stdio: 'inherit', shell: isWin && /^(npm|npx)$/.test(cmd), ...opts });
};

// 1) 프런트엔드 정적 빌드 → server/webui/dist
const haveOut = fs.existsSync(path.join(WEB, 'out', 'index.html'));
if (process.env.ARTEX_SKIP_FRONTEND === '1' && haveOut) {
  console.log('[frontend] 기존 web/out 재사용');
} else {
  if (!fs.existsSync(path.join(WEB, 'node_modules'))) run('npm', ['ci', '--include=dev'], { cwd: WEB });
  // web 의 build:static 스크립트(NEXT_EXPORT=1 next build)는 POSIX 셸 문법이라 Windows 에서 못 돌므로 직접 실행합니다.
  run('npx', ['next', 'build'], { cwd: WEB, env: { ...process.env, NEXT_EXPORT: '1', NODE_ENV: 'production' } });
}
fs.rmSync(EMBED, { recursive: true, force: true });
fs.mkdirSync(EMBED, { recursive: true });
fs.cpSync(path.join(WEB, 'out'), EMBED, { recursive: true });

// 2) Go 바이너리 (CGO 없이 교차 컴파일)
const electronOS = { darwin: 'mac', windows: 'win', linux: 'linux' };
const electronArch = { amd64: 'x64', arm64: 'arm64' };
for (const t of targets) {
  const [os_, arch] = t.split('/');
  const dir = current
    ? path.join(DESKTOP, 'resources', 'bin', 'current')
    : path.join(DESKTOP, 'resources', 'bin', `${electronOS[os_]}-${electronArch[arch]}`);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const out = path.join(dir, os_ === 'windows' ? 'artex.exe' : 'artex');
  run(
    'go',
    ['build', '-tags', 'embedui', '-trimpath', '-ldflags', `-s -w -buildid= -X main.version=${version}`, '-o', out, './cmd/artex'],
    { cwd: REPO, env: { ...process.env, CGO_ENABLED: '0', GOOS: os_, GOARCH: arch } },
  );
  console.log(`[backend] ${t} → ${path.relative(DESKTOP, out)}`);
}

// 3) skills
const skillsOut = path.join(DESKTOP, 'resources', 'skills');
fs.rmSync(skillsOut, { recursive: true, force: true });
fs.cpSync(path.join(REPO, 'skills'), skillsOut, {
  recursive: true,
  filter: (src) => !/(__pycache__|\.pyc$|\.DS_Store$)/.test(src),
});
console.log('[skills] resources/skills 준비 완료');
