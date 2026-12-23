package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPrimaryFindingTarget(t *testing.T) {
	cases := []struct {
		name    string
		summary string
		evid    string // evidence
		want    findingTarget
		ok      bool
	}{
		{"query URL in evidence", "", "curl -i 'http://Example.com/search?q=%3Cscript%3E'\n200",
			findingTarget{host: "example.com", path: "/search", query: "q=<script>", params: "q"}, true},
		{"summary wins over evidence", "XSS at https://example.com/a?x=1", "GET https://example.com/other?y=2",
			findingTarget{host: "example.com", path: "/a", query: "x=1", params: "x"}, true},
		{"no query", "", "POST http://example.com:8080/api/login -d 'u=1'",
			findingTarget{host: "example.com:8080", path: "/api/login"}, true},
		{"empty path is /", "", "http://example.com/", findingTarget{host: "example.com", path: "/"}, true},
		{"trailing sentence punctuation", "", "see http://example.com/a?b=1).",
			findingTarget{host: "example.com", path: "/a", query: "b=1", params: "b"}, true},
		{"fragment and userinfo dropped, host lower-cased", "", "http://User@EXAMPLE.com/a?b=1#frag",
			findingTarget{host: "example.com", path: "/a", query: "b=1", params: "b"}, true},
		{"parameter order does not matter", "", "http://example.com/a?b=1&a=2",
			findingTarget{host: "example.com", path: "/a", query: "a=2&b=1", params: "a,b"}, true},
		{"no URL", "summary only", "nmap -p 22 host", findingTarget{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := primaryFindingTarget(c.summary, c.evid)
			if ok != c.ok || got != c.want {
				t.Fatalf("target=%+v ok=%v, want %+v ok=%v", got, ok, c.want, c.ok)
			}
		})
	}
}

func TestDuplicateRule(t *testing.T) {
	target := func(raw string) findingTarget {
		tt, ok := normalizeFindingURL(raw)
		if !ok {
			t.Fatalf("not a target: %s", raw)
		}
		return tt
	}
	cases := []struct {
		name             string
		report, existing dedupReport
		want             string
	}{
		{"same query URL", dedupReport{target: target("http://h.example/a?id=1"), name: "x"}, dedupReport{target: target("http://h.example/a?id=1"), name: "y"}, "url"},
		{"same query, different order", dedupReport{target: target("http://h.example/a?b=1&a=2")}, dedupReport{target: target("http://h.example/a?a=2&b=1")}, "url"},
		{"same parameter, new payload", dedupReport{target: target("http://h.example/a?id=1+OR+1")}, dedupReport{target: target("http://h.example/a?id=1")}, "params"},
		{"different parameter", dedupReport{target: target("http://h.example/a?lang=1")}, dedupReport{target: target("http://h.example/a?id=1")}, ""},
		{"same path, same name, no query", dedupReport{target: target("http://h.example/login"), name: collapse("SQLi in login")}, dedupReport{target: target("http://h.example/login"), name: collapse("  SQLi   in  LOGIN ")}, "url+name"},
		{"same path, different names", dedupReport{target: target("http://h.example/login"), name: "sqli in username"}, dedupReport{target: target("http://h.example/login"), name: "sqli in password"}, ""},
		{"same path, unnamed", dedupReport{target: target("http://h.example/login")}, dedupReport{target: target("http://h.example/login"), name: "sqli in username"}, ""},
		{"different path", dedupReport{target: target("http://h.example/a?x=1")}, dedupReport{target: target("http://h.example/b?x=1")}, ""},
		{"query on one side only", dedupReport{target: target("http://h.example/a?x=1"), name: "n"}, dedupReport{target: target("http://h.example/a"), name: "n"}, ""},
		{"same path and query on another host", dedupReport{target: target("http://app2.example/a?x=1")}, dedupReport{target: target("http://app1.example/a?x=1")}, ""},
		{"same path and name on another host", dedupReport{target: target("http://app2.example/login"), name: "n"}, dedupReport{target: target("http://app1.example/login"), name: "n"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := duplicateRule(c.report, c.existing); got != c.want {
				t.Fatalf("rule=%q, want %q", got, c.want)
			}
		})
	}
	if duplicateRule(dedupReport{target: findingTarget{}}, dedupReport{target: findingTarget{}}) != "" {
		t.Fatal("a missing target must never match")
	}
}

// TestRecordFindingRefusesDuplicate walks the rule through the real recording
// path: what is refused, what is still recorded, and what the error carries.
func TestRecordFindingRefusesDuplicate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	tk, err := d.CreateTask("dedup", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(tk.ID) })
	es := d.Exploration(tk.ExplorationID)
	ctx := context.Background()
	record := func(in RecordFindingInput) (*RecordedFinding, error) {
		in.TaskID, in.Worker = tk.ID, "test"
		if in.Severity == "" {
			in.Severity = SeverityHigh
		}
		return es.RecordFinding(ctx, in)
	}

	first, err := record(RecordFindingInput{
		VulnClass: "XSS", Name: "Reflected XSS in search", Summary: "검색 파라미터에 반사형 XSS",
		Evidence: "curl 'http://target.example/search?q=%3Cscript%3E'",
	})
	if err != nil {
		t.Fatal(err)
	}

	// The same parameter, re-tested with another payload.
	dup, err := record(RecordFindingInput{
		VulnClass: "xss", Name: "다시 보고된 검색 XSS", Summary: "같은 파라미터를 다른 페이로드로 재확인",
		Evidence: "curl 'http://target.example/search?q=%3Cimg+src%3Dx%3E'",
	})
	if dup != nil || !errors.Is(err, ErrDuplicateFinding) {
		t.Fatalf("same parameter with a new payload: recorded=%v err=%v, want a refused duplicate", dup, err)
	}
	var refused *DuplicateFindingError
	if !errors.As(err, &refused) {
		t.Fatalf("error carries no DuplicateFindingError: %v", err)
	}
	if refused.Rule != "params" || refused.FindingID != first.FindingID || refused.NodeID != first.NodeID || refused.Status != FindingPending {
		t.Fatalf("refusal names the wrong finding: %+v (first was %d/%d)", refused, first.FindingID, first.NodeID)
	}
	if n := countTaskFindings(t, d, tk.ID); n != 1 {
		t.Fatalf("refused report was stored: %d findings", n)
	}

	// Another parameter at the same path is another finding.
	if _, err := record(RecordFindingInput{
		VulnClass: "XSS", Name: "Reflected XSS in lang", Summary: "lang 파라미터",
		Evidence: "curl 'http://target.example/search?lang=%3Cscript%3E'",
	}); err != nil {
		t.Fatalf("different parameter refused: %v", err)
	}
	// Another vulnclass at the same spot is another finding.
	if _, err := record(RecordFindingInput{
		VulnClass: "SQLi", Name: "SQL injection in search", Summary: "검색 SQLi",
		Evidence: "curl 'http://target.example/search?q=1+OR+1'",
	}); err != nil {
		t.Fatalf("different vulnclass refused: %v", err)
	}
	// Finding it again after a fix is a regression and is recorded.
	if _, err := d.SetFindingStatus(first.FindingID, FindingFixed); err != nil {
		t.Fatal(err)
	}
	if _, err := record(RecordFindingInput{
		VulnClass: "XSS", Name: "Reflected XSS in search (regressed)", Summary: "수정 후 재발",
		Evidence: "curl 'http://target.example/search?q=1+OR+1'",
	}); err != nil {
		t.Fatalf("regression after a fix refused: %v", err)
	}
	// The reporter's explicit say-so records what the rule would refuse.
	if _, err := record(RecordFindingInput{
		VulnClass: "XSS", Name: "Reflected XSS in search", Summary: "다른 스크립트 컨텍스트",
		Evidence: "curl 'http://target.example/search?q=%22onload%3D1'",
	}); !errors.Is(err, ErrDuplicateFinding) {
		t.Fatalf("expected the q parameter to be refused first: %v", err)
	}
	if _, err := record(RecordFindingInput{
		VulnClass: "XSS", Name: "Reflected XSS in search", Summary: "다른 스크립트 컨텍스트", AllowDuplicate: true,
		Evidence: "curl 'http://target.example/search?q=%22onload%3D1'",
	}); err != nil {
		t.Fatalf("allow_duplicate refused: %v", err)
	}
	// A dismissed finding is not reported again either.
	idor, err := record(RecordFindingInput{
		VulnClass: "IDOR", Name: "IDOR on user profile", Severity: SeverityMedium, Summary: "사용자 프로필 IDOR",
		Evidence: "GET http://target.example/api/users/1?id=2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(idor.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, err := record(RecordFindingInput{
		VulnClass: "IDOR", Name: "IDOR on user profile", Severity: SeverityMedium, Summary: "다시 보고",
		Evidence: "GET http://target.example/api/users/1?id=2",
	}); !errors.Is(err, ErrDuplicateFinding) {
		t.Fatalf("dismissed finding was recorded again: %v", err)
	}
	// A finding without a task has nothing to repeat.
	if _, err := es.RecordFinding(ctx, RecordFindingInput{
		VulnClass: "XSS", Severity: SeverityHigh, Summary: "no task", Evidence: "curl 'http://target.example/search?q=1'",
	}); err != nil {
		t.Fatalf("task-less report refused: %v", err)
	}
}

func TestDuplicateErrorReadsAsOne(t *testing.T) {
	e := &DuplicateFindingError{FindingID: 7, NodeID: 3, VulnClass: "XSS", Rule: "url"}
	if !errors.Is(e, ErrDuplicateFinding) || !strings.Contains(e.Error(), "finding_id=7") || !strings.Contains(e.Error(), "finding_node_id=3") {
		t.Fatalf("error does not read as a duplicate or hides the ids: %v", e)
	}
}

func countTaskFindings(t *testing.T, d *DB, taskID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
