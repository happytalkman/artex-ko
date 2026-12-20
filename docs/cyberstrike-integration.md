# CyberStrike integration (we-CyberStrike skills)

ARTEX (Go + Next.js) and [we-CyberStrike](https://github.com/happytalkman/we-CyberStrike)
(TypeScript/Bun monorepo) are independent offensive-security harnesses with
different stacks, so they are **not merged at the code level**. Integration
happens at two levels:

1. **Workspace level** — `we-CyberStrike/` sits next to `artex-global/` and
   `artex-ko/` under `C:\weARTex` as its own clone (its own `origin`, update
   with `git pull`). It runs independently (`cyberstrike web` → `:4096`,
   ARTEX → `:8787`), no port conflict.
2. **Skill level** — CyberStrike's methodology skills are synced into ARTEX's
   `skills/` directory, because both harnesses use the same agentskills.io
   `SKILL.md` format (frontmatter `name`/`description` + Markdown body).

## Skill sync

```bash
node scripts/sync-cyberstrike-skills.mjs            # top-level + WEB/OWASP WSTG (157 skills)
node scripts/sync-cyberstrike-skills.mjs --all      # + CIS (~5,000), NIST (~1,600), MITRE (~900)
node scripts/sync-cyberstrike-skills.mjs --dry-run  # preview only
```

- Source: `../we-CyberStrike/.cyberstrike/skill/` (override with `--source`
  or `CYBERSTRIKE_SKILLS`).
- CyberStrike nests skills (`WEB/OWASP_WSTG_4.2/wstg-*/SKILL.md`); ARTEX's
  loader (norma `skill.LoadDir`) reads exactly one level
  (`skills/<name>/SKILL.md`) and matches agent visibility by **directory
  base name**, so the script flattens by frontmatter `name` (all 7,662
  upstream names are unique).
- Default scope excludes the bulk reference libraries (CIS/NIST/MITRE):
  `LoadDir` reads every `SKILL.md` on each run, and the per-agent skill
  listing is context-budgeted. Opt in with `--all` when needed.
- `bun-file-io` is always excluded — it documents Bun APIs for the
  CyberStrike repo itself and is meaningless in ARTEX's Go runtime.
- Idempotent: re-runs update previously imported skills (tracked in
  `scripts/cyberstrike-skills-manifest.json`, which also records the source
  commit) and never overwrite ARTEX-native skills (`api-recon`,
  `playwright-cli`, `scopesentry`).
- Imported files are byte-identical copies of upstream. To update:
  `git -C ../we-CyberStrike pull`, then re-run the sync script.

After syncing, assign skills to agents in the UI (System → Skills / agent
visibility) as usual — imports are on disk but not auto-assigned.

Both projects are AGPL-3.0; keep the upstream license/copyright notices when
redistributing imported skills.
