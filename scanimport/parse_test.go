package scanimport

import (
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, c := range []struct{ name, in, tool, class, title, sev, in2 string }{
		{"sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[{"id":"js/sqli","shortDescription":{"text":"SQLi"},"properties":{"security-severity":"9.1"}}]}},"results":[{"ruleId":"js/sqli","level":"error","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js"},"region":{"startLine":7}}}]},{"ruleId":"x","suppressions":[{}],"message":{"text":"hidden"}}]}]}`, "sarif", "js/sqli", "SQLi", "critical", "a.js:7"},
		{"nuclei jsonl", "\xef\xbb\xbf" + `{"template-id":"CVE-2021-44228","info":{"name":"Log4j","severity":"critical","classification":{"cve-id":["cve-2021-44228"]}},"matched-at":"http://a.example/x"}` + "\n", "nuclei", "CVE-2021-44228", "Log4j", "critical", ""},
		{"nuclei array", `[{"template-id":"tech","info":{"name":"Tech","severity":"info"},"host":"a"}]`, "nuclei", "tech", "Tech", "", ""},
		{"zap", `{"site":[{"@name":"http://a","alerts":[{"name":"CSP missing","riskcode":"2","desc":"<p>a &amp; b</p>","cweid":"693","instances":[{"uri":"http://a/x","method":"GET"}]}]}]}`, "zap", "CSP missing", "CSP missing", "medium", "GET http://a/x"},
	} {
		tool, items, err := Parse([]byte(c.in))
		if err != nil || tool != c.tool || len(items) != 1 {
			t.Errorf("%s: %s %v %v", c.name, tool, items, err)
			continue
		}
		it := items[0]
		if it.VulnClass != c.class || it.Name != c.title || it.Severity != c.sev || !strings.Contains(it.Evidence, c.in2) {
			t.Errorf("%s: %+v", c.name, it)
		}
	}
	for _, bad := range []string{"", "hello", "{}", "[]", "[1]", `{"a":1}`, `<xml/>`, `{"runs":5}`} {
		if _, _, err := Parse([]byte(bad)); !errors.Is(err, ErrFormat) {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
	line := `{"template-id":"x","info":{"severity":"low"}}` + "\n"
	if _, _, err := Parse([]byte(strings.Repeat(line, MaxItems+1))); !errors.Is(err, ErrTooMany) {
		t.Errorf("limit: %v", err)
	}
}
