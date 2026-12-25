# Changelog

[한국어](CHANGELOG.md) · English · [中文 (upstream original)](CHANGELOG.zh.md)

This document records the changes that the ARTEX Korean edition (this fork) adds on top of the upstream repository. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

The upstream ARTEX project's per-version release history (0.3.x and earlier) and contributor list are preserved verbatim in Chinese in [`CHANGELOG.zh.md`](CHANGELOG.zh.md). As with `README.zh.md`, the original text is kept unchanged so that it stays easy to compare against upstream changes. The detailed content and rationale for each change can be found in the repository's commit history.

## [Unreleased] · Korean edition changes

### Cost limits, signed-in testing and integrations

- **Added LLM cost and a usage limit per task.** Enter model prices to see what each task costs. A task pauses by itself when its total cost or tokens reach the limit, and can only be resumed after the limit is raised. Calls already under way can push it slightly over. Modelled on the budget limit in Strix.
- **Added test accounts with OTP sign-in.** Register test accounts on a task and the agents can test targets behind a sign-in. The AI never receives the OTP secret, only the one-time code of the moment. Passwords and codes are sent to the LLM provider and stay in the task's activity log, so register dedicated test accounts only. Modelled on Shannon.
- **ARTEX can act as a read-only MCP server.** With an `mcp` token, another AI connects to `/api/mcp-server` and reads tasks, findings, reports and fixes. No tool starts or changes anything. Modelled on HexStrike AI.
- **Added Prometheus metrics.** Read `/api/metrics` with a `metrics` token. It exposes counts only, never targets or finding text.

### Voice input

- **Added voice input to the chat.** Press the microphone button and speak; the text lands in the message box. It is never sent automatically, so host names and addresses can be checked first. Korean, English, Chinese and Spanish are recognised, following the display language.
- **Speech is processed only on the computer running ARTEX.** It needs `whisper-cli` from whisper.cpp (`brew install whisper-cpp`) and downloads a 575 MB model once. Recordings are deleted after transcription.

### Repeating a stalled plan

- **A plan that leaves nothing to do is made again at once.** When the planner only wrote that new intents were needed and stopped, the task used to sit idle until the next scheduled check, ten minutes or more. The planner is now told what was missing and tries again up to twice. If that fails too, the task's activity log says so and the task waits for the scheduled check.

### What a stopped worker had tried

- **A stopped worker leaves behind what it had already tried.** When the planner stopped a worker, only the reason and token counts remained, and the next worker sent the same requests again. The response codes of the pages it fetched and the gist of its latest commands are now saved as a fact. That fact cannot be used to close a goal, neither as met nor as "Nothing found".

### API discovery

- **Real API paths are read from the site's own JavaScript.** With the new `discover_endpoints` tool, a worker reads a page and the scripts on the same host and lists the methods and paths the code calls, plus its client-side routes. Before, scripts could not be read and agents guessed common paths such as `/api/v1/users`. The paths themselves are not requested, and only those with a known method are saved as assets. Scripts loaded on demand can be missed.
- **Databases started by earlier versions also expose the new tool to workers.** The tool catalog preserves user edits after first insertion, so an existing DB did not receive the new default binding. Startup now backfills the worker binding once, and a later operator unbind is never overridden.

### Finding verification

- **A goal to find a vulnerability is met only by a recorded finding.** Before, a fact such as "the login page has a form" could close it. Findings judged false positives and facts that are only inferred are refused too. When testing is complete and nothing was there, the goal is recorded separately as "Nothing found".
- **A goal reopens when the finding behind it is judged a false positive,** by the verifier agent or by a person. A task that has already finished is not restarted automatically.
- **Each goal shows the evidence and the reason it was closed on,** in the task overview and in Markdown, HTML and PDF reports. Goals that an earlier version closed without a finding are marked "Weak evidence".
- **Verification results are shown in the UI.** The finding list and detail pages show the verification agent's verdict (verified, unverified, refuted) and its rationale, and the list can be filtered by it.
- **The remediation board and CI gate use the verdict.** A verified finding counts as confirmed and a refuted one is ranked lower. Confirmation by a person or a reproducing retest outweighs a refutation.

### Security

- **Every agent of a task now passes the scope check.** Before, the authorized scope, exclusions, allowed hours and intercept rules applied to workers only. The planner and the main agent of the task chat could run `Bash` and `WebFetch` unchecked. Calls that need approval now wait for it in those two agents as well.
- **Added allowed hours to task scope.** Set a period, weekdays and daily hours; while scope enforcement is on, targets can be reached only then. New tool calls are blocked outside the window, but a command that is already running is not interrupted.
- **Added a scope check.** The task page shows whether targets or a command would be allowed, out of scope or excluded, without running anything.
- **Tool names in a different case are still checked.** Calls to `bash` instead of `Bash` are now accepted, and the scope check, intercept rules and audit log treat them as the same tool.
- **Unreadable intercept rules now require human approval.** A database error used to count as "no rule matched" and let the call through.
- **First-run setup stops when the password state cannot be read.** An initial password from the environment no longer overwrites an existing one.
- **Server updates come from this repository's releases.** The previous address pointed at a repository that does not exist. Desktop releases are skipped and the highest server release (`vX.Y.Z`) is chosen.
- **Blocked remote takeover of the first-run admin account.** An instance without a password accepted `POST /api/auth/init` unauthenticated, so whoever reached the port first could set the admin password and obtain a JWT (privately reported by Dangel). Initialisation now requires the setup token (`setup_token`) printed only on the server console at startup, and wrong attempts are rate-limited. Added `ARTEX_SETUP_TOKEN` and `ARTEX_ADMIN_PASSWORD` for unattended deployments and a token field on the `/setup` screen.
- **Default bind address is now 127.0.0.1.** The `artex -addr` default moves from `:8787` to `127.0.0.1:8787`, and `docker-compose.yml` publishes 8787 as `${ARTEX_BIND:-127.0.0.1}`. Deployments reached from other machines must pass `-addr :8787` or set `ARTEX_BIND=0.0.0.0` in `.env`. Starting without a password on a non-loopback address logs a warning.
- **Changing the password invalidates every existing token.** The JWT signing key is derived from the password hash, so a change through the UI, `reset-password.sh`, or a direct DB edit ends earlier sessions. Users must log in once after upgrading. The change-password response carries a fresh token so the current browser session continues.
- **Replaced wildcard CORS with an allowlist.** Instead of `Access-Control-Allow-Origin: *`, headers are only sent for origins in `ARTEX_CORS_ORIGINS` (default: `next dev` at `http://localhost:5173`). Also added server-side minimum password length (8) and audit logs for failed initialisation/login attempts (with client address).
- **Ported the authentication hardening from upstream ARTEX 0.3.15.** Password-setting reads now fail closed with 503 instead of reporting `initialized:false` (`authStatus`, `authInit`, `authLogin`, change-password). First-time setup is atomic via `INSERT ... ON CONFLICT DO NOTHING` ([`db.InsertSettingIfAbsent`](db/settings.go)), so the primary-key constraint protects the existing value even when the read check is unreliable. Passwords over 72 bytes are rejected with 400 instead of 500, and a database connection-pool cap (32) reduces the path where a `too many clients` error can masquerade as a read failure. Ported to match upstream commit `a951e4a` (0.3.15); only the parts not already covered by PR #20 were added.

### Localization (i18n)

- **Added switching to English, Chinese and Spanish.** Korean remains the default. Picking a language under "Display language" in Settings switches the web UI (`web/messages/{ko,en,zh,es}.json`), agent-written reports, summaries and chat replies, and server error messages and status labels together. Operator console logs and the server default follow `ARTEX_LANG` (or `language` in the config file). The agent's behavioural-instruction body is still left in its original language.
- **Forced user-facing output into Korean.** The benchmarked agent's behavioral-instruction body (the "brain") is left in its original language to preserve performance, and a code-level fixed segment (`langDirective`) instructs the agent to write only the user-facing output (vulnerability reports, fact summaries, final summaries, chat replies) in Korean. Commands, payloads, code, and raw logs are kept in their original form.
- **Translated the web UI into Korean.** Introduced `next-intl` into the Next App Router and split the strings into `web/messages/ko.json` and `web/messages/zh.json`. The original Chinese is preserved in `zh.json` so that it can be compared against upstream updates. Screen strings for the dashboard, vulnerabilities, chat, notification delivery, interception, LLM settings, and more were translated into Korean.
- **Translated the server API's user-facing errors and responses into Korean.** HTTP error and response text that is returned to the browser was replaced with Korean. Text that feeds back into the agent brain as input, however, was kept in its original language to prevent benchmark drift, and the reasoning behind each such decision is recorded in the repository's working documents.
- **Reorganized the documentation in Korean.** Created a Korean `README.md`, kept an English `README.en.md` alongside it, and preserved the original Chinese as `README.zh.md`.

### Defense and detection resources

- **Added a defense and detection guide.** A Korean guide ([`docs/defense-ko.md`](docs/defense-ko.md)) and an English version with the same content ([`docs/defense-en.md`](docs/defense-en.md)) that cover how an autonomous AI attack differs from a traditional scanner, the fingerprints (IoCs) a defender can observe, entry points and hardening, detection rules, and incident response.
- **Provides deployable detection rules.** The guide's fingerprints were turned into rules you can use directly. The host and log layer is covered by [Sigma](https://sigmahq.io) atomic and correlation rules ([`detections/sigma/`](detections/sigma/)), and the network layer by [Suricata](https://suricata.io) rules ([`detections/suricata/`](detections/suricata/)) that target the enrich prober and norma SDK WebFetch User-Agents.
- **Visualized ATT&CK coverage.** The techniques that the rules tag were organized into a MITRE ATT&CK Navigator layer ([`detections/attack/`](detections/attack/)).
- **Provides machine-readable indicators of compromise (IoCs) in standard formats.** The unique fingerprints that ARTEX emits were collected into a single CSV ([`detections/indicators/artex_indicators.csv`](detections/indicators/artex_indicators.csv)), along with a MISP event ([`detections/indicators/artex_indicators.misp.json`](detections/indicators/artex_indicators.misp.json)) carrying the same indicators that can be imported straight into a threat-intelligence platform. Indicators that a rule backs are marked with `to_ids`, while host-forensic ports are marked separately as triage clues.
- **Attached reproducible detection tests.** Eight test suites prove the rules by actually running them (Sigma structure and compilation checks, Sigma live event-matching, backend portability, SigmaHQ convention lint, Suricata load and firing, ATT&CK layer consistency, indicator-to-source matching, and MISP export ↔ CSV synchronization). A batch runner that runs them all at once and a pre-commit example were added and wired into the CI merge gate. Sigma live event-matching confirms that the rules not only compile but actually fire on malicious sample events and stay silent on benign ones, for both the atomic and the correlation rules.

### Repository hardening

- **Added security and misuse warnings and Korean legal notices.** The scope of use, notices under the Network Act and the Personal Information Protection Act, and a misuse-prohibition warning were added at the top of the README.
- **Replaced the screen preview with Korean UI screenshots.**
- **Set up a maintainer runbook and a contributing guide.** Added a runbook ([`MAINTAINING.en.md`](MAINTAINING.en.md)) for preventing upstream-sync and translation drift, and a detection-rule contribution contract ([`CONTRIBUTING.en.md`](CONTRIBUTING.en.md)). The runbook also documents the release pipeline's build assumptions and how to verify them locally without a tag.
- **Added push/PR merge-gate CI.** The upstream repository ran CI only on tag releases, but this fork runs — on every push and pull request — a Go build, static analysis (`go vet`), and unit tests ([`ci.yml`](.github/workflows/ci.yml)); a Korean UI static build ([`web.yml`](.github/workflows/web.yml)); and integrity checks for the documentation's repository-internal links and image references ([`docs.yml`](.github/workflows/docs.yml)), catching regressions introduced during localization before they merge. Integration tests that require a database are verified alongside a PostgreSQL service isolated per package. The documentation link check runs as a deterministic script ([`scripts/check-doc-links.py`](scripts/check-doc-links.py)) that does not depend on an external network, so the many relative links the multilingual documents point at one another — and the screen-preview images — cannot merge while broken. Documentation anchor (`#heading`) links are also checked against headings using the same slug rules as GitHub, catching table-of-contents and cross-reference links that silently break when heading text changes. The detection-rule suite is handled by the merge gate described in the "Defense and detection resources" section above.
- **Periodically checks external-link liveness.** External links the documents point at — the defense guide's incident-reporting channels and standards references — depend on remote server state and are flaky, so they are kept out of the merge gate; instead a non-blocking workflow ([`external-links`](.github/workflows/external-links.yml)) runs a browser-User-Agent, GET, redirect-following check ([`scripts/check-external-links.py`](scripts/check-external-links.py)) every Monday and on manual dispatch. A host that is alive but blocks the check method (bot protection, rate limiting) and upstream-inherited dead links we cannot fix (an allowlist) are not counted as failures, so it turns red only when an external link our documents curate newly breaks.
- **Established contribution and governance infrastructure.** Added bug, feature, and translation issue templates ([`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/)) and a pull-request template ([`PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md)), a security-vulnerability reporting policy ([`SECURITY.en.md`](SECURITY.en.md)), and a code of conduct ([`CODE_OF_CONDUCT.en.md`](CODE_OF_CONDUCT.en.md)), so that external contributors submit issues, PRs, and security reports in a consistent format.
- **Completed an English documentation layer for overseas contributors.** This repository is Korean-first, but English versions of the core documents are provided so that contributors, security researchers, and defenders who do not read Korean can reach the same information. In addition to the English `README.en.md` and the defense guide ([`docs/defense-en.md`](docs/defense-en.md)), there are English versions of the changelog ([`CHANGELOG.en.md`](CHANGELOG.en.md)), the security reporting policy ([`SECURITY.en.md`](SECURITY.en.md)), the code of conduct ([`CODE_OF_CONDUCT.en.md`](CODE_OF_CONDUCT.en.md)), the contributing guide ([`CONTRIBUTING.en.md`](CONTRIBUTING.en.md)), the maintainer runbook ([`MAINTAINING.en.md`](MAINTAINING.en.md)), the traffic-evidence design document ([`docs/finding-traffic-evidence-en.md`](docs/finding-traffic-evidence-en.md)), and the bug, feature, and translation issue templates. The Korean and English versions link to each other in their headers, so you can move to the other language from whichever one you arrive at. (The pull-request template is currently Korean-only.)

---

The upstream ARTEX project's per-version release history and contributor list can be viewed verbatim in [`CHANGELOG.zh.md`](CHANGELOG.zh.md).
