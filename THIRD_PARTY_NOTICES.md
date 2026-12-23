# Third-party notices

The Extensions menu reimplements ideas from the projects below in Go and
TypeScript. No source file was copied. ARTEX itself stays under AGPL-3.0.

| Project | License | What ARTEX takes from it | Where |
| --- | --- | --- | --- |
| [RedAmon](https://github.com/samugit83/redamon) (`c0dc5f8`) | MIT | CypherFix risk model and grouping by fix | `remediation/model.go` |
| [Strix](https://github.com/usestrix/strix) (`cd443ce`) | Apache-2.0 | Failing a CI build on findings; a spending limit per run | `remediation/gate.go`, `db/llm_cost.go` |
| [PentAGI](https://github.com/vxcontrol/pentagi) (`bfe9bf1`) | MIT | Named, expiring, revocable API tokens | `server/api_tokens.go` |
| [Faraday](https://github.com/infobyte/faraday) (`4ce6d41`) | GPL-3.0 | Collecting other scanners' reports in one place | `scanimport/` |
| [Dependency-Track](https://github.com/DependencyTrack/dependency-track) (`f1f870c`) | Apache-2.0 | Ranking CVEs with EPSS and CISA KEV | `server/extension.go` |
| [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) (`a7496a7`) | Apache-2.0 | The layer file format (4.5) | `remediation/standards.go` |
| [reNgine](https://github.com/yogeshojha/rengine) (`3d931e9`) | GPL-3.0 | Comparing two scans | `remediation/compare.go` |
| [PwnDoc](https://github.com/pwndoc/pwndoc) (`3be29ba`) | MIT | A reusable library of vulnerability texts | `server/extension.go` |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) (`a1d2157`) | BSD-3-Clause | Deadlines per severity and their default days | `server/extension.go` |
| [OSV](https://github.com/google/osv.dev) (`3e5abe4`) | Apache-2.0 | Checking an SBOM against known vulnerabilities | `sbom/`, `server/extension_watch.go` |
| [OpenCVE](https://github.com/opencve/opencve) (`a2a41c6`) | BUSL-1.1 | Watching vulnerabilities by product | `server/extension_watch.go` |
| [ARL-Next](https://github.com/owl234/ARL-Next) (`ec75ac0`) | GPL-3.0 | Watching an asset inventory for changes | `server/extension_watch.go` |
| [WSTG-Copilot](https://github.com/enesbaldemir/WSTG-Copilot) (`e1551d6`) | MIT | A WSTG checklist per engagement | `server/extension_watch.go` |
| [Shannon](https://github.com/KeygraphHQ/shannon) (`3bee258`) | AGPL-3.0 | Signing in with a test account and one-time codes | `agent/test_accounts.go`, `totp/` |
| [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) (`d689933`) | MIT | Offering a security platform over MCP | `server/mcp_server.go` |

The Apache License 2.0 is at <https://www.apache.org/licenses/LICENSE-2.0>.

Only the idea was taken from the twelve projects from Faraday down; no code or text
of theirs is in ARTEX, so their licences are named here but not reproduced.

Data shown in the CVE page comes from [EPSS](https://www.first.org/epss/) by
FIRST.org and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
Vulnerability data in the SBOM check comes from [OSV](https://osv.dev/).
OWASP WSTG test names and OWASP Top 10:2025 category names are by the OWASP Foundation (CC BY-SA 4.0).

Voice input runs the separately installed [whisper.cpp](https://github.com/ggml-org/whisper.cpp)
command line tool (MIT). On request it downloads a converted OpenAI Whisper model and
the Silero voice activity detector, both under MIT, from Hugging Face; neither ships with ARTEX.
© 2026 The MITRE Corporation: ATT&CK technique names and ids are reproduced and
distributed with the permission of The MITRE Corporation.

## RedAmon

```
MIT License

Copyright (c) 2026 Samuele Giampieri

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## PentAGI

```
MIT License

Copyright (c) 2025 PentAGI Development Team

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.```
