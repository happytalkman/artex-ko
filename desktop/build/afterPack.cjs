// electron-builder afterPack 훅: 패키징된 앱에서 내장 PostgreSQL 을 정리해 용량을 줄입니다.
//   1) 대상 OS/아키텍처가 아닌 @embedded-postgres/* 패키지 삭제
//   2) native/lib 안에서 내용이 같은 공유 라이브러리 복사본(libfoo.dylib / libfoo.68.dylib …)을
//      하나만 남기고 나머지는 상대 심볼릭 링크로 바꿈(Windows 제외)
// 서명은 이 훅 다음에 진행되므로 서명이 깨지지 않습니다.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { Arch } = require('builder-util');

const PLATFORM = { darwin: 'darwin', mas: 'darwin', win32: 'windows', linux: 'linux' };

function appDir(context) {
  const name = context.packager.appInfo.productFilename;
  if (context.electronPlatformName === 'darwin') {
    return path.join(context.appOutDir, `${name}.app`, 'Contents', 'Resources', 'app');
  }
  return path.join(context.appOutDir, 'resources', 'app');
}

function sha1(file) {
  return crypto.createHash('sha1').update(fs.readFileSync(file)).digest('hex');
}

function dedupe(libDir) {
  if (!fs.existsSync(libDir)) return 0;
  const groups = new Map();
  for (const name of fs.readdirSync(libDir)) {
    const full = path.join(libDir, name);
    const st = fs.lstatSync(full);
    if (!st.isFile() || st.size < 64 * 1024) continue;
    const key = `${st.size}:${sha1(full)}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(name);
  }
  let saved = 0;
  for (const names of groups.values()) {
    if (names.length < 2) continue;
    // 가장 구체적인(긴) 이름을 원본으로 남깁니다. 예: libicudata.68.2.dylib
    names.sort((a, b) => b.length - a.length || a.localeCompare(b));
    const [keep, ...rest] = names;
    for (const name of rest) {
      const full = path.join(libDir, name);
      saved += fs.statSync(full).size;
      fs.rmSync(full);
      fs.symlinkSync(keep, full);
    }
  }
  return saved;
}

exports.default = async function afterPack(context) {
  const platform = PLATFORM[context.electronPlatformName];
  const arch = Arch[context.arch]; // 'x64' | 'arm64' …
  const want = `${platform}-${arch}`;
  const pgRoot = path.join(appDir(context), 'node_modules', '@embedded-postgres');
  if (!fs.existsSync(pgRoot)) throw new Error(`내장 PostgreSQL 패키지가 없습니다: ${pgRoot}`);

  for (const name of fs.readdirSync(pgRoot)) {
    if (name !== want) fs.rmSync(path.join(pgRoot, name), { recursive: true, force: true });
  }
  if (!fs.existsSync(path.join(pgRoot, want))) {
    throw new Error(`@embedded-postgres/${want} 가 없습니다. scripts/fetch-pg.mjs ${want} 를 먼저 실행하세요.`);
  }
  let saved = 0;
  if (platform !== 'windows') saved = dedupe(path.join(pgRoot, want, 'native', 'lib'));
  console.log(`  • afterPack: @embedded-postgres/${want} 만 유지, 중복 라이브러리 ${(saved / 1048576).toFixed(0)}MB 정리`);
};
