package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html/template"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// Task-level exports. A task report is built from the findings table (status,
// traffic evidence, CVSS, the written report), unlike Markdown(Input), which
// renders the exploration graph. One Task feeds every format the report
// endpoint serves: Markdown, HTML, PDF (printed from the HTML) and SARIF.

// Task is a task and its findings as stored.
type Task struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	Findings    []*db.DBFinding
	Goals       []db.GoalReview // optional; Markdown and HTML list each goal's result
}

// NewTask orders the findings the way every export shows them: most severe
// first, newest first within a severity.
func NewTask(title, goal string, findings []*db.DBFinding, generatedAt time.Time) Task {
	items := append([]*db.DBFinding(nil), findings...)
	sortFindingsForExport(items)
	return Task{Title: title, Goal: goal, GeneratedAt: generatedAt, Findings: items}
}

// TaskMarkdown renders the report as Markdown: the task, then the findings the
// way the findings page's export shows them.
func TaskMarkdown(t Task) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 침투 테스트 보고서: %s\n\n", nz(t.Title, "이름 없는 작업"))
	fmt.Fprintf(&b, "- **작업 목표**: %s\n", nz(t.Goal, "(지정되지 않음)"))
	fmt.Fprintf(&b, "- **생성 시각**: %s\n\n", t.GeneratedAt.Format("2006-01-02 15:04:05"))
	if goals := goalViews(t.Goals); len(goals) > 0 {
		b.WriteString("## 목표별 결과\n\n| 목표 | 결과 | 근거 |\n|---|---|---|\n")
		for _, g := range goals {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", tableCell(g.Text), g.Result, tableCell(nz(g.Evidence, "-")))
		}
		b.WriteString("\n")
	}
	// FindingsMarkdown opens with a document title and header of its own; this
	// document already has them, so only its summary and findings are taken.
	summary := FindingsMarkdown(t.Findings, t.GeneratedAt)
	_, body, ok := strings.Cut(summary, "## 요약")
	if !ok {
		return b.String() + summary
	}
	return b.String() + "## 요약" + body
}

// goalResult words the outcome of a goal. A met goal says what it rests on, so
// "tested, nothing found" and "closed without a finding" never read as a success.
var goalResult = map[string]string{
	db.GoalBasisVerified:    "달성 (검증된 취약점)",
	db.GoalBasisUnverified:  "달성 (취약점 미검증)",
	db.GoalBasisFact:        "달성",
	db.GoalBasisNotFound:    "점검했으나 발견 없음",
	db.GoalBasisRefuted:     "근거가 오탐으로 판정됨",
	db.GoalBasisUnsupported: "근거 부족 (등록된 취약점 없음)",
}

// goalView is one row of the goal results table.
type goalView struct{ Text, Result, Evidence string }

func goalViews(goals []db.GoalReview) []goalView {
	out := make([]goalView, 0, len(goals))
	for _, g := range goals {
		v := goalView{Text: g.Text, Result: goalResult[g.Basis()], Evidence: strings.TrimSpace(g.EvidenceSummary)}
		switch g.State {
		case "met":
			if g.FindingID > 0 {
				v.Evidence = fmt.Sprintf("취약점 #%d: %s", g.FindingID, v.Evidence)
			}
		case "abandoned":
			v.Result = "포기"
		default:
			v.Result = "미달성"
		}
		out = append(out, v)
	}
	return out
}

// tableCell keeps text inside one Markdown table cell.
func tableCell(s string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "|", "\\|")
}

// severityOrder is the order the HTML summary table lists severities in.
var severityOrder = []struct{ Key, Label string }{
	{"critical", "심각"}, {"high", "높음"}, {"medium", "중간"}, {"low", "낮음"},
}

// statusLabel names a triage state in Korean.
var statusLabel = map[string]string{
	"pending": "미처리", "in_progress": "처리 중", "confirmed": "확인됨", "resolved": "처리됨",
	"fixed": "수정됨", "false_positive": "오후판정", "ignored": "무시됨", "duplicate": "중복",
	"risk_accepted": "위험 허용",
}

// countView is one row of the HTML summary table.
type countView struct {
	Key, Label string
	N          int
}

// trafficView is one bound HTTP exchange as the HTML report lists it.
type trafficView struct {
	ID     int64
	Role   string
	Method string
	URL    string
	Status int
	Note   string
}

// exportFinding is a finding with its display fields resolved, so the template
// stays free of logic.
type exportFinding struct {
	Num                     int
	Title, VulnClass        string
	Severity, SeverityLabel string
	Status, StatusLabel     string
	Summary, Evidence       string
	Report                  template.HTML
	CvssScore               float64
	CvssVector              string
	FoundAt                 string
	Traffic                 []trafficView
	TrafficStale            bool
}

type htmlView struct {
	Title, Goal, GeneratedAt string
	Goals                    []goalView
	Counts                   []countView
	Total                    int
	Findings                 []exportFinding
}

// SeverityCounts counts findings per severity; unknown and empty severities
// are counted under "info".
func SeverityCounts(fs []*db.DBFinding) map[string]int {
	counts := map[string]int{}
	for _, f := range fs {
		counts[nz(f.Severity, "info")]++
	}
	return counts
}

// HTML renders the report as a standalone HTML document.
func HTML(t Task) (string, error) {
	view := htmlView{
		Title: nz(t.Title, "이름 없는 작업"), Goal: nz(t.Goal, "(지정되지 않음)"),
		GeneratedAt: t.GeneratedAt.Format("2006-01-02 15:04:05"), Total: len(t.Findings),
		Goals: goalViews(t.Goals),
	}
	counts := SeverityCounts(t.Findings)
	for _, s := range severityOrder {
		view.Counts = append(view.Counts, countView{Key: s.Key, Label: s.Label, N: counts[s.Key]})
	}
	if n := counts["info"]; n > 0 {
		view.Counts = append(view.Counts, countView{Key: "info", Label: "정보", N: n})
	}
	for i, f := range t.Findings {
		v := exportFinding{
			Num: i + 1, Title: findingTitle(f), VulnClass: f.VulnClass,
			Severity:      nz(f.Severity, "info"),
			SeverityLabel: strings.ToUpper(nz(f.Severity, "info")),
			Status:        nz(f.Status, "pending"),
			StatusLabel:   statusLabel[nz(f.Status, "pending")],
			Summary:       strings.TrimSpace(f.Summary), Evidence: strings.TrimSpace(f.Evidence),
			CvssScore: f.CvssScore, CvssVector: f.CvssVector,
			FoundAt: f.CreatedAt.Format("2006-01-02 15:04:05"),
		}
		if v.VulnClass == "" {
			v.VulnClass = "미분류"
		}
		if v.StatusLabel == "" {
			v.StatusLabel = v.Status
		}
		if report := strings.TrimSpace(f.Report); report != "" {
			v.Report = template.HTML(MarkdownHTML(report))
		}
		for _, b := range f.TrafficBindings {
			v.Traffic = append(v.Traffic, trafficView{ID: b.ID, Role: b.Role, Method: b.Snapshot.Method, URL: b.Snapshot.URL, Status: b.Snapshot.Status, Note: b.Note})
		}
		v.TrafficStale = f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
		view.Findings = append(view.Findings, v)
	}
	var b strings.Builder
	if err := taskHTMLTemplate.Execute(&b, view); err != nil {
		return "", err
	}
	return b.String(), nil
}

// The template string is the document: html/template escapes every value, and
// the only HTML passed through is the report body, which MarkdownHTML builds
// from escaped text itself.
var taskHTMLTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>침투 테스트 보고서 - {{.Title}}</title>
<style>
  :root { color-scheme: light; }
  body { margin: 0 auto; max-width: 60rem; padding: 2.5rem 1.5rem 4rem; font: 15px/1.65 -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans KR", "Malgun Gothic", sans-serif; color: #1a1a1a; background: #fff; }
  header h1 { margin: 0 0 1rem; font-size: 1.75rem; }
  h2 { margin: 2.5rem 0 0.75rem; padding-bottom: 0.35rem; border-bottom: 2px solid #e5e7eb; font-size: 1.3rem; }
  h3 { margin: 0 0 0.5rem; font-size: 1.1rem; }
  table { border-collapse: collapse; }
  th, td { padding: 0.35rem 0.75rem; border: 1px solid #e5e7eb; text-align: left; vertical-align: top; }
  th { background: #f9fafb; font-weight: 600; white-space: nowrap; }
  .meta th { width: 8rem; }
  .summary { width: 18rem; }
  article.finding { margin: 1.75rem 0; padding: 1.1rem 1.25rem; border: 1px solid #e5e7eb; border-radius: 8px; break-inside: avoid; }
  article.finding > dl { display: grid; grid-template-columns: max-content 1fr max-content 1fr; gap: 0.25rem 0.75rem; margin: 0 0 0.75rem; font-size: 0.9rem; }
  article.finding dt { color: #6b7280; }
  article.finding dd { margin: 0; }
  .badge { display: inline-block; padding: 0.05rem 0.55rem; border-radius: 999px; font-size: 0.8rem; font-weight: 700; letter-spacing: 0.02em; color: #fff; }
  .badge.critical { background: #7c2d12; }
  .badge.high { background: #c2410c; }
  .badge.medium { background: #b45309; }
  .badge.low { background: #4d7c0f; }
  .badge.info { background: #6b7280; }
  .cvss { margin-left: 0.5rem; font-size: 0.85rem; font-weight: 600; color: #374151; }
  pre { margin: 0.5rem 0; padding: 0.75rem 0.9rem; overflow-x: auto; border-radius: 6px; background: #f3f4f6; font: 0.83rem/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: pre-wrap; word-break: break-all; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9em; }
  p code, li code, h3 code, h4 code, h5 code { padding: 0.05rem 0.3rem; border-radius: 4px; background: #f3f4f6; }
  .report h4, .report h5, .report h6 { margin: 1.1rem 0 0.4rem; font-size: 1rem; }
  .report ul, .report ol { margin: 0.4rem 0; padding-left: 1.4rem; }
  .stale { color: #92400e; font-size: 0.9rem; }
  footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #e5e7eb; font-size: 0.85rem; color: #6b7280; }
  @media print { body { padding: 0; max-width: none; } article.finding { break-inside: avoid; } }
</style>
</head>
<body>
<header>
  <h1>침투 테스트 보고서</h1>
  <table class="meta">
    <tr><th>작업</th><td>{{.Title}}</td></tr>
    <tr><th>작업 목표</th><td>{{.Goal}}</td></tr>
    <tr><th>생성 시각</th><td>{{.GeneratedAt}}</td></tr>
  </table>
</header>
{{if .Goals}}
<section>
  <h2>목표별 결과</h2>
  <table>
    <thead><tr><th>목표</th><th>결과</th><th>근거</th></tr></thead>
    <tbody>
    {{range .Goals}}<tr><td>{{.Text}}</td><td>{{.Result}}</td><td>{{or .Evidence "-"}}</td></tr>
    {{end}}</tbody>
  </table>
</section>
{{end}}
<section>
  <h2>요약</h2>
  <table class="summary">
    <thead><tr><th>심각도</th><th>개수</th></tr></thead>
    <tbody>
    {{range .Counts}}<tr><td><span class="badge {{.Key}}">{{.Label}}</span></td><td>{{.N}}</td></tr>
    {{end}}<tr><th>합계</th><td>{{.Total}}</td></tr>
    </tbody>
  </table>
</section>

<section>
  <h2>취약점</h2>
  {{if not .Findings}}<p>이번에 확인된 취약점이 없습니다.</p>{{end}}
  {{range .Findings}}
  <article class="finding">
    <h3>{{.Num}}. <span class="badge {{.Severity}}">{{.SeverityLabel}}</span> {{.Title}}{{if .CvssScore}} <span class="cvss">CVSS {{printf "%.1f" .CvssScore}}{{if .CvssVector}} <small>({{.CvssVector}})</small>{{end}}</span>{{end}}</h3>
    <dl>
      <dt>유형</dt><dd>{{.VulnClass}}</dd>
      <dt>상태</dt><dd>{{.StatusLabel}}</dd>
      <dt>발견 시각</dt><dd>{{.FoundAt}}</dd>
      <dt>트래픽 증거</dt><dd>{{len .Traffic}}건의 바인딩</dd>
    </dl>
    {{with .Summary}}<p>{{.}}</p>{{end}}
    {{if .Report}}<div class="report">{{.Report}}</div>{{end}}
    {{with .Evidence}}<h4>증거 / PoC</h4><pre>{{.}}</pre>{{end}}
    {{if .Traffic}}
    <h4>관련 트래픽 증거</h4>
    <ol>
      {{range .Traffic}}<li><strong>증거 #{{.ID}} · {{.Role}}</strong>: <code>{{.Method}} {{.URL}}</code>, 상태 코드 {{.Status}}{{with .Note}} — {{.}}{{end}}</li>
      {{end}}
    </ol>
    {{end}}
    {{if .TrafficStale}}<p class="stale">증거가 변경되어 상세 보고서를 갱신해야 합니다.</p>{{end}}
  </article>
  {{end}}
</section>

<footer>ARTEX 가 생성한 보고서입니다. 발견 시각과 증거는 생성 시점의 기록을 따릅니다.</footer>
</body>
</html>
`))

// ---------------------------------------------------------------------------
// SARIF
// ---------------------------------------------------------------------------

// SARIF (https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) is
// the format code-scanning platforms ingest. Each finding is a result; each
// vulnclass is a rule.

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription *sarifMessage  `json:"shortDescription,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifLocation struct {
	Physical struct {
		Artifact struct {
			Location sarifArtifact `json:"location"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level,omitempty"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifRun struct {
	Tool struct {
		Driver sarifDriver `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

// sarifLevel maps a severity to a SARIF level. Findings the user dismissed
// (false positive, ignored) are reported at level none, so the platform shows
// them without raising an alert for them.
func sarifLevel(severity, status string) string {
	switch status {
	case db.FindingFalsePositive, db.FindingIgnored:
		return "none"
	}
	switch severity {
	case db.SeverityCritical, db.SeverityHigh:
		return "error"
	case db.SeverityMedium:
		return "warning"
	}
	return "note"
}

// SARIF renders the task as a SARIF 2.1.0 document. toolVersion names the
// build in tool.driver.version.
func SARIF(t Task, toolVersion string) ([]byte, error) {
	run := sarifRun{}
	run.Tool.Driver = sarifDriver{
		Name: "artex", Version: nz(toolVersion, "dev"),
		InformationURI: "https://github.com/jiwoochris/artex-ko",
	}
	ruleIndex := map[string]int{}
	for _, f := range t.Findings {
		ruleID := nz(f.VulnClass, "unclassified")
		if _, seen := ruleIndex[ruleID]; !seen {
			ruleIndex[ruleID] = len(run.Tool.Driver.Rules)
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
				ID: ruleID, Name: ruleID,
				ShortDescription: &sarifMessage{Text: findingTitle(f)},
				Properties:       map[string]any{"security-severity": sarifSecuritySeverity(f.Severity)},
			})
		}
		res := sarifResult{
			RuleID: ruleID, RuleIndex: ruleIndex[ruleID], Level: sarifLevel(f.Severity, f.Status),
			Message:             sarifMessage{Text: findingTitle(f)},
			PartialFingerprints: map[string]string{"artexFinding/v1": findingFingerprint(f)},
			Properties: map[string]any{
				"summary": strings.TrimSpace(f.Summary), "status": nz(f.Status, "pending"),
				"severity": nz(f.Severity, "low"), "finding-id": f.ID, "task-id": f.TaskID,
			},
		}
		if f.CvssScore > 0 {
			res.Properties["cvss"] = f.CvssVector
			res.Properties["cvss-score"] = f.CvssScore
		}
		if u := findingURL(f.Summary, f.Evidence); u != "" {
			res.Locations = []sarifLocation{{}}
			res.Locations[0].Physical.Artifact.Location.URI = u
		}
		run.Results = append(run.Results, res)
	}
	if run.Results == nil {
		run.Results = []sarifResult{}
	}
	return json.MarshalIndent(sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0", Runs: []sarifRun{run},
	}, "", "  ")
}

// sarifSecuritySeverity is the GitHub code-scanning "security-severity"
// property: CVSS 0–10, falling back to the band's top value.
func sarifSecuritySeverity(severity string) string {
	switch severity {
	case db.SeverityCritical:
		return "10.0"
	case db.SeverityHigh:
		return "8.9"
	case db.SeverityMedium:
		return "6.9"
	}
	return "3.9"
}

var findingURLRe = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>]+`)

// findingURL is the first HTTP(S) URL a finding names: summary first, then
// evidence. SARIF has no field for "an affected host", so the URL stands in as
// the artifact.
func findingURL(summary, evidence string) string {
	m := findingURLRe.FindString(summary)
	if m == "" {
		m = findingURLRe.FindString(evidence)
	}
	return strings.TrimRight(m, ".,;:!?)]}'\"")
}

// findingFingerprint identifies "this kind of finding at this spot" across
// runs, so a platform that ingests two SARIF files can match the results.
func findingFingerprint(f *db.DBFinding) string {
	h := sha256.New()
	fmt.Fprint(h, nz(f.VulnClass, ""), "\x00")
	if u, err := url.Parse(findingURL(f.Summary, f.Evidence)); err == nil && u.Host != "" {
		fmt.Fprint(h, strings.ToLower(u.Host), u.EscapedPath(), "\x00")
		for k := range u.Query() {
			fmt.Fprint(h, strings.ToLower(k), ",")
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:32]
}

// ---------------------------------------------------------------------------
// Sigma
// ---------------------------------------------------------------------------

// A Sigma rule is a detection the target's defenders can add to their SIEM.
// ARTEX derives one from a web finding: hunt the request that carried it.

type sigmaRule struct {
	Title       string   `yaml:"title"`
	ID          string   `yaml:"id"`
	Status      string   `yaml:"status"`
	Description string   `yaml:"description"`
	Date        string   `yaml:"date"`
	Modified    string   `yaml:"modified"`
	References  []string `yaml:"references,omitempty"`
	Logsource   struct {
		Category string `yaml:"category"`
	} `yaml:"logsource"`
	Detection struct {
		Selection map[string]any `yaml:"selection"`
		Condition string         `yaml:"condition"`
	} `yaml:"detection"`
	Falsepositives []string `yaml:"falsepositives"`
	Level          string   `yaml:"level"`
}

var sigmaLevel = map[string]string{
	db.SeverityCritical: "critical", db.SeverityHigh: "high", db.SeverityMedium: "medium", db.SeverityLow: "low",
}

// Sigma renders one web finding as a Sigma rule. It returns "" for a finding
// that names no HTTP(S) URL: with no request to hunt, there is nothing to
// write. The rule matches the URL path and, when the URL has a query string,
// the parameter names, in the field names IIS-style web server logs use
// (cs-uri-stem, cs-uri-query).
func Sigma(f *db.DBFinding, today time.Time) (string, bool) {
	raw := findingURL(f.Summary, f.Evidence)
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	path := u.EscapedPath()
	if path == "" {
		return "", false
	}
	rule := sigmaRule{
		Title: findingTitle(f), ID: sigmaID(f), Status: "experimental",
		Description: strings.TrimSpace(nz(f.Summary, findingTitle(f))),
		Date:        today.Format("2006-01-02"), Modified: today.Format("2006-01-02"),
		Falsepositives: []string{"정상적인 서비스 요청이 같은 경로와 파라미터를 사용할 수 있습니다. 페이로드와 응답을 함께 확인하십시오."},
		Level:          sigmaLevel[nz(f.Severity, db.SeverityLow)],
	}
	if rule.Level == "" {
		rule.Level = "low"
	}
	if rule.Description == "" {
		rule.Description = findingTitle(f)
	}
	rule.Logsource.Category = "webserver"
	rule.Detection.Selection = map[string]any{"cs-uri-stem|contains": path}
	// With a query string, the parameter names narrow the hunt to requests
	// that could carry the payload, whatever value it held.
	names := make([]string, 0, len(u.Query()))
	for name := range u.Query() {
		names = append(names, name+"=")
	}
	if len(names) > 0 {
		sort.Strings(names)
		rule.Detection.Selection["cs-uri-query|contains|all"] = names
	}
	rule.Detection.Condition = "selection"
	out, err := yaml.Marshal(rule)
	if err != nil {
		return "", false
	}
	return string(out), true
}

// sigmaID is a UUID v5 derived from the finding's id, so a rule regenerated
// for the same finding keeps its id and a SIEM treats it as the same rule.
func sigmaID(f *db.DBFinding) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("artex-finding/"+strconv.FormatInt(f.ID, 10))).String()
}
