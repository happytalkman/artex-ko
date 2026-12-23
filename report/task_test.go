package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"gopkg.in/yaml.v3"
)

func TestMarkdownHTMLKeepsSourceAsText(t *testing.T) {
	src := "# 개요\n\n`id` 파라미터에서 **SQL 오류**가 반사됨.\n\n<script>alert(1)</script> & \"quoted\"\n\n" +
		"## 재현\n\n- 요청 1\n- 요청 2\n\n1. 로그인\n2. 요청\n\n```\ncurl 'http://t.example/?id=1'\n<li>not a list</li>\n```\n\n끝."
	got := MarkdownHTML(src)
	for _, want := range []string{
		"<h3>개요</h3>", "<code>id</code>", "<strong>SQL 오류</strong>",
		"&lt;script&gt;alert(1)&lt;/script&gt; &amp; &#34;quoted&#34;",
		"<h4>재현</h4>", "<ul>\n<li>요청 1</li>\n<li>요청 2</li>\n</ul>", "<ol>\n<li>로그인</li>\n<li>요청</li>\n</ol>",
		"<pre><code>curl &#39;http://t.example/?id=1&#39;\n&lt;li&gt;not a list&lt;/li&gt;\n</code></pre>", "<p>끝.</p>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, banned := range []string{"<script>", "<li>not a list"} {
		if strings.Contains(got, banned) {
			t.Errorf("source leaked as markup: %q", banned)
		}
	}
	if strings.Count(got, "<ul>") != 1 || strings.Count(got, "<ol>") != 1 {
		t.Errorf("lists not closed properly:\n%s", got)
	}
	// A fence that is never closed runs to the end of the text.
	if got := MarkdownHTML("```\nunclosed\n"); !strings.Contains(got, "unclosed") || !strings.HasSuffix(strings.TrimSpace(got), "</code></pre>") {
		t.Errorf("unclosed fence: %q", got)
	}
}

func sampleTask() Task {
	return NewTask("과제 <A>", "목표", []*db.DBFinding{
		{ID: 2, VulnClass: "IDOR", Name: "사용자 프로필 IDOR", Severity: "medium", Status: "pending",
			Summary: "다른 사용자의 프로필을 읽을 수 있음", Evidence: "GET http://t.example/api/users/1?id=2 <b>",
			CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{ID: 1, VulnClass: "XSS", Name: "검색 반사형 XSS", Severity: "high", Status: "fixed",
			Summary: "검색 파라미터", Evidence: "curl 'http://t.example/search?q=%3Cscript%3E'", CvssVector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			Report: "# 보고서\n\n본문 <img src=x onerror=alert(1)>", CvssScore: 9.8,
			CreatedAt:       time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
			TrafficBindings: []db.FindingTrafficBinding{{ID: 7, Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "http://t.example/search?q=x", Status: 200}}},
		}}, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC))
}

func TestHTMLEscapesFindingContent(t *testing.T) {
	got, err := HTML(sampleTask())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<title>침투 테스트 보고서 - 과제 &lt;A&gt;</title>", "작업 목표", "2026-12-19 10:00:00",
		`<span class="badge high">높음</span></td><td>1</td>`, `<span class="badge medium">중간</span></td><td>1</td>`,
		"합계</th><td>2</td>", "CVSS 9.8", "(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
		"1. <span class=\"badge high\">HIGH</span> 검색 반사형 XSS", // most severe first
		"수정됨", "미처리", "<h3>보고서</h3>", "본문 &lt;img src=x onerror=alert(1)&gt;",
		"GET http://t.example/api/users/1?id=2 &lt;b&gt;",
		"<strong>증거 #7 · proof</strong>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, banned := range []string{"<img src=x", "<b>", "과제 <A>"} {
		if strings.Contains(got, banned) {
			t.Errorf("finding content leaked as markup: %q", banned)
		}
	}
	empty, err := HTML(NewTask("빈 작업", "", nil, time.Now()))
	if err != nil || !strings.Contains(empty, "확인된 취약점이 없습니다") || strings.Contains(empty, "<article") {
		t.Fatalf("empty task report (len %d) err=%v", len(empty), err)
	}
}

func TestTaskMarkdownAndCounts(t *testing.T) {
	task := sampleTask()
	md := TaskMarkdown(task)
	if !strings.HasPrefix(md, "# 침투 테스트 보고서: 과제 <A>\n") || !strings.Contains(md, "- **작업 목표**: 목표") ||
		!strings.Contains(md, "| 중간 | 1 |") || !strings.Contains(md, "### 1. [HIGH] 검색 반사형 XSS") {
		t.Fatalf("markdown report:\n%s", md)
	}
	// One document header: no second title, and the generation time once.
	if strings.Contains(md, "취약점 요약 보고서") || strings.Count(md, "생성 시각") != 1 || strings.Count(md, "## 요약") != 1 {
		t.Fatalf("the findings export's own header was repeated:\n%s", md)
	}
	counts := SeverityCounts(task.Findings)
	if counts["high"] != 1 || counts["medium"] != 1 || len(counts) != 2 {
		t.Fatalf("counts=%v", counts)
	}
	if SeverityCounts([]*db.DBFinding{{}, {Severity: "weird"}})["info"] != 1 {
		t.Fatal("unknown severity is not counted as info")
	}
}

func TestSARIFDocument(t *testing.T) {
	raw, err := SARIF(sampleTask(), "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema  string `json:"$schema"`
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name, Version string
					Rules         []struct{ ID string }
				}
			}
			Results []struct {
				RuleID, Level string
				Message       struct{ Text string }
				Locations     []struct {
					Physical struct {
						Artifact struct {
							Location struct {
								URI string `json:"uri"`
							} `json:"location"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string
				Properties          map[string]any
			}
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || !strings.Contains(doc.Schema, "sarif-schema-2.1.0.json") || len(doc.Runs) != 1 {
		t.Fatalf("envelope: version=%q runs=%d", doc.Version, len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "artex" || run.Tool.Driver.Version != "1.2.3" || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("driver=%+v rules=%d", run.Tool.Driver, len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 2 {
		t.Fatalf("results=%d", len(run.Results))
	}
	xss, idor := run.Results[0], run.Results[1]
	if xss.RuleID != "XSS" || xss.Level != "error" || xss.Locations[0].Physical.Artifact.Location.URI != "http://t.example/search?q=%3Cscript%3E" ||
		xss.Properties["cvss-score"] != 9.8 || xss.PartialFingerprints["artexFinding/v1"] == "" {
		t.Fatalf("xss result=%+v", xss)
	}
	if idor.RuleID != "IDOR" || idor.Level != "warning" || idor.Locations[0].Physical.Artifact.Location.URI != "http://t.example/api/users/1?id=2" {
		t.Fatalf("idor result=%+v", idor)
	}
	if xss.PartialFingerprints["artexFinding/v1"] == idor.PartialFingerprints["artexFinding/v1"] {
		t.Fatal("two different findings share a fingerprint")
	}
	// The same spot and class fingerprint alike across runs; a new payload changes nothing.
	again := *sampleTask().Findings[0]
	again.Evidence = "curl 'http://t.example/search?q=%3Cimg%3E'"
	if findingFingerprint(&again) != findingFingerprint(sampleTask().Findings[0]) {
		t.Fatal("fingerprint depends on the payload rather than the spot")
	}
	for _, c := range []struct{ severity, status, want string }{
		{"critical", "pending", "error"}, {"low", "pending", "note"}, {"high", "false_positive", "none"}, {"high", "ignored", "none"}, {"", "pending", "note"},
	} {
		if got := sarifLevel(c.severity, c.status); got != c.want {
			t.Errorf("level(%q,%q)=%q want %q", c.severity, c.status, got, c.want)
		}
	}
	// An empty task is still a valid document, with an empty results array.
	raw, _ = SARIF(NewTask("empty", "", nil, time.Now()), "")
	if !strings.Contains(string(raw), `"results": []`) || !strings.Contains(string(raw), `"version": "dev"`) {
		t.Fatalf("empty sarif=%s", raw)
	}
}

func TestSigmaRuleFromWebFinding(t *testing.T) {
	f := sampleTask().Findings[0] // the XSS finding: sorted first as the more severe
	rule, ok := Sigma(f, time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC))
	if !ok {
		t.Fatal("a finding with an HTTP URL yields a rule")
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rule), &doc); err != nil {
		t.Fatalf("not YAML: %v\n%s", err, rule)
	}
	detection, _ := doc["detection"].(map[string]any)
	selection, _ := detection["selection"].(map[string]any)
	if doc["title"] != "검색 반사형 XSS" || doc["level"] != "high" || doc["status"] != "experimental" || doc["date"] != "2026-12-19" {
		t.Fatalf("header=%v", doc)
	}
	if doc["logsource"].(map[string]any)["category"] != "webserver" || detection["condition"] != "selection" {
		t.Fatalf("logsource/condition=%v %v", doc["logsource"], detection["condition"])
	}
	if selection["cs-uri-stem|contains"] != "/search" || fmt.Sprint(selection["cs-uri-query|contains|all"]) != "[q=]" {
		t.Fatalf("selection=%v", selection)
	}
	if id, _ := doc["id"].(string); len(id) != 36 {
		t.Fatalf("rule id=%q", doc["id"])
	}
	// The id is derived from the finding, so a regenerated rule keeps it.
	second, _ := Sigma(f, time.Now())
	if firstID, secondID := doc["id"], func() any { var d map[string]any; _ = yaml.Unmarshal([]byte(second), &d); return d["id"] }(); firstID != secondID {
		t.Fatalf("id changed between renders: %v vs %v", firstID, secondID)
	}
	// No query string means no query clause.
	plain := &db.DBFinding{ID: 9, VulnClass: "SQLi", Severity: "critical", Summary: "로그인 SQLi", Evidence: "POST http://t.example/api/login"}
	plainRule, ok := Sigma(plain, time.Now())
	if !ok {
		t.Fatal("path-only URL yields a rule")
	}
	if err := yaml.Unmarshal([]byte(plainRule), &doc); err != nil {
		t.Fatal(err)
	}
	selection = doc["detection"].(map[string]any)["selection"].(map[string]any)
	if _, has := selection["cs-uri-query|contains|all"]; has || selection["cs-uri-stem|contains"] != "/api/login" || doc["level"] != "critical" {
		t.Fatalf("path-only selection=%v level=%v", selection, doc["level"])
	}
	for _, f := range []*db.DBFinding{
		{ID: 1, Summary: "포트 노출", Evidence: "nmap -p 22 host"},
		{ID: 2, Summary: "http://", Evidence: "nothing to parse here"},
	} {
		if rule, ok := Sigma(f, time.Now()); ok {
			t.Errorf("finding without an HTTP URL produced a rule:\n%s", rule)
		}
	}
	// YAML special characters in a title survive the round trip.
	tricky := &db.DBFinding{ID: 3, Name: "a: b [c] #d \"e\"", Severity: "low", Evidence: "GET http://t.example/x"}
	rule, _ = Sigma(tricky, time.Now())
	if err := yaml.Unmarshal([]byte(rule), &doc); err != nil || doc["title"] != tricky.Name {
		t.Fatalf("tricky title: %v %v\n%s", err, doc["title"], rule)
	}
}
