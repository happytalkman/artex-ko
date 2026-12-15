#!/usr/bin/env node
// Sync CyberStrike skills into ARTEX's skills/ directory.
//
// Source of truth stays in the sibling we-CyberStrike clone
// (https://github.com/happytalkman/we-CyberStrike, `.cyberstrike/skill/`).
// This script flattens CyberStrike's nested layout into the one-level layout
// ARTEX (norma `skill.LoadDir`) expects: `skills/<name>/SKILL.md`, where
// <name> is the skill's frontmatter name — ARTEX matches agent visibility by
// directory base name, so directory and frontmatter name must agree.
//
// Default scope: the curated top-level skills (attack-*, recon-methodology,
// *-postexploit, assessments, ...) plus the WEB/OWASP WSTG set. The bulk
// reference libraries (CIS_benchmarks ~5,000, NIST ~1,600, mitre_attack* ~900)
// are opt-in with --all because LoadDir reads every SKILL.md on each run.
//
// Re-running is idempotent: files listed in the previous manifest are
// updated in place; pre-existing ARTEX-native skills are never overwritten.
//
// Usage:
//   node scripts/sync-cyberstrike-skills.mjs [--source <path>] [--all] [--dry-run]
// Env: CYBERSTRIKE_SKILLS overrides the source path.

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const source =
  opt("--source") ||
  process.env.CYBERSTRIKE_SKILLS ||
  path.resolve(repoRoot, "..", "we-CyberStrike", ".cyberstrike", "skill");
const includeAll = args.includes("--all");
const dryRun = args.includes("--dry-run");
// Bun-internal helper (Bun.file APIs for the CyberStrike repo itself) —
// meaningless inside ARTEX's Go runtime, so it is never imported.
const EXCLUDE = new Set(["bun-file-io"]);

const skillsDir = path.join(repoRoot, "skills");
const manifestPath = path.join(repoRoot, "scripts", "cyberstrike-skills-manifest.json");

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name === "SKILL.md") out.push(p);
  }
  return out;
}

function skillName(file) {
  const head = fs.readFileSync(file, "utf8").slice(0, 3000);
  const m = head.match(/^name:\s*"?([^"\n]+)"?\s*$/m);
  return m ? m[1].trim() : null;
}

if (!fs.existsSync(source)) {
  console.error(`source not found: ${source}`);
  console.error("clone we-CyberStrike next to this repo or pass --source <path>");
  process.exit(1);
}

let previous = new Set();
try {
  const prev = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  previous = new Set((prev.skills || []).map((s) => s.name));
} catch {}

const topLevel = fs
  .readdirSync(source, { withFileTypes: true })
  .filter((e) => e.isDirectory() && fs.existsSync(path.join(source, e.name, "SKILL.md")))
  .map((e) => path.join(source, e.name, "SKILL.md"));
const webDir = path.join(source, "WEB");
const web = fs.existsSync(webDir) ? walk(webDir) : [];
const files = includeAll ? walk(source) : [...topLevel, ...web];

let added = 0, updated = 0, skipped = 0;
const imported = [];
const seen = new Set();
for (const file of files) {
  const name = skillName(file);
  if (!name) { console.warn(`skip (no frontmatter name): ${file}`); skipped++; continue; }
  if (EXCLUDE.has(name) || seen.has(name)) { skipped++; continue; }
  seen.add(name);
  const destDir = path.join(skillsDir, name);
  const dest = path.join(destDir, "SKILL.md");
  if (fs.existsSync(dest) && !previous.has(name)) {
    console.warn(`skip (exists, not from CyberStrike): ${name}`);
    skipped++;
    continue;
  }
  const existed = fs.existsSync(dest);
  if (!dryRun) {
    fs.mkdirSync(destDir, { recursive: true });
    // Copy the whole leaf directory so upstream reference files travel along.
    for (const e of fs.readdirSync(path.dirname(file), { withFileTypes: true })) {
      if (e.isFile()) fs.copyFileSync(path.join(path.dirname(file), e.name), path.join(destDir, e.name));
    }
  }
  imported.push({ name, src: path.relative(source, file) });
  if (existed) updated++; else added++;
}

let head = "unknown";
try {
  head = execFileSync("git", ["-C", path.resolve(source, "..", ".."), "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
} catch {}

if (!dryRun) {
  fs.writeFileSync(manifestPath, JSON.stringify({
    source: "https://github.com/happytalkman/we-CyberStrike",
    sourceSkillsPath: path.relative(repoRoot, source),
    sourceHead: head,
    scope: includeAll ? "all" : "top-level + WEB (OWASP WSTG)",
    excluded: [...EXCLUDE],
    skills: imported.sort((a, b) => a.name.localeCompare(b.name)),
  }, null, 2) + "\n");
}
console.log(`${dryRun ? "[dry-run] " : ""}source: ${source}`);
console.log(`added=${added} updated=${updated} skipped=${skipped} total=${imported.length}`);
