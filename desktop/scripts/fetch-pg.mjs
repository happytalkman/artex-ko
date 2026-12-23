// 현재 기기와 다른 아키텍처용 내장 PostgreSQL 바이너리 패키지를 node_modules 에 받아 둡니다.
// (npm 은 현재 OS/CPU 에 맞는 @embedded-postgres/* 만 설치하므로, Apple Silicon 에서 Intel 용 .dmg 를
//  만들려면 darwin-x64 패키지를 따로 넣어야 합니다.)
//
//   node scripts/fetch-pg.mjs darwin-arm64 darwin-x64
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DESKTOP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(fs.readFileSync(path.join(DESKTOP, 'package.json'), 'utf8'));
const version = pkg.dependencies['embedded-postgres'];

for (const platform of process.argv.slice(2)) {
  const name = `@embedded-postgres/${platform}`;
  const dest = path.join(DESKTOP, 'node_modules', '@embedded-postgres', platform);
  if (fs.existsSync(path.join(dest, 'package.json'))) {
    console.log(`[pg] ${name} 이미 있음`);
    continue;
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'artex-pg-'));
  console.log(`[pg] ${name}@${version} 받는 중…`);
  const tgz = execFileSync('npm', ['pack', `${name}@${version}`, '--silent'], { cwd: tmp, encoding: 'utf8' })
    .trim()
    .split('\n')
    .pop();
  execFileSync('tar', ['-xzf', tgz], { cwd: tmp });
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.cpSync(path.join(tmp, 'package'), dest, { recursive: true, verbatimSymlinks: true });
  fs.rmSync(tmp, { recursive: true, force: true });
  // 패키지에 담긴 심볼릭 링크 목록을 되살립니다(postinstall 과 같은 작업).
  execFileSync(process.execPath, [path.join(dest, 'scripts', 'hydrate-symlinks.js')], { stdio: 'inherit' });
  console.log(`[pg] ${name} 준비 완료`);
}
