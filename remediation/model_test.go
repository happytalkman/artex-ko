package remediation

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func f(id int64, class, sev, status, summary, vec string) *db.DBFinding {
	return &db.DBFinding{ID: id, VulnClass: class, Name: class, Severity: sev, Status: status, Summary: summary, CvssVector: vec, TrafficCount: 1}
}

func TestBuildGroupsByFix(t *testing.T) {
	groups := Build([]*db.DBFinding{
		f(1, "SQL Injection", "high", "pending", "http://127.0.0.1:3000/users/1?id=1", ""),
		f(2, "sql-injection", "high", "pending", "**http://localhost:3000/users/27**", ""),
		f(3, "SQL Injection", "high", "pending", "http://other.example/users/1", ""),
		f(4, "Outdated library", "medium", "pending", "http://a.example/ CVE-2021-44228", ""),
		f(5, "RCE", "critical", "pending", "http://b.example/x cve-2021-44228", ""),
		f(6, "SUID", "medium", "pending", "/usr/bin/write", ""),
		f(7, "SUID", "medium", "pending", "/usr/bin/other", ""),
	}, nil, nil)
	sizes := map[string]int{}
	for _, g := range groups {
		sizes[g.Key] = len(g.Members)
	}
	want := map[string]int{"web:sql-injection:localhost:3000/users/{id}": 2, "web:sql-injection:other.example/users/{id}": 1,
		"cve:cve-2021-44228": 2, "finding:6": 1, "finding:7": 1}
	if len(sizes) != len(want) {
		t.Fatalf("groups = %v", sizes)
	}
	for k, n := range want {
		if sizes[k] != n {
			t.Errorf("group %q has %d members, want %d (all: %v)", k, sizes[k], n, sizes)
		}
	}
}

func TestRanking(t *testing.T) {
	const worst = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	groups := Build([]*db.DBFinding{
		f(1, "a", "low", "pending", "", "AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"),
		f(2, "b", "critical", "pending", "", worst),
		f(3, "c", "critical", "fixed", "", worst),
		f(4, "d", "critical", "pending", "", worst),
		f(5, "e", "critical", "pending", "", worst),
	}, map[int64]string{4: "reproduced", 5: "fixed"}, nil)
	order := []int64{}
	for i, g := range groups {
		order = append(order, g.Members[0].ID)
		if g.Risk < 0 || g.Risk > 1 || g.Score < 0 || g.Score > 100 {
			t.Errorf("out of range: %+v", g)
		}
		if i > 0 && tierLevel[g.Tier] > tierLevel[groups[i-1].Tier] {
			t.Errorf("tier order broken at %d", i)
		}
	}
	if order[0] != 4 || groups[0].Tier != TierNow || order[1] != 2 || groups[1].Tier != TierSoon {
		t.Fatalf("order = %v, tiers %s %s", order, groups[0].Tier, groups[1].Tier)
	}
	for _, g := range groups {
		if g.Members[0].ID == 3 && (g.Score != 0 || g.OpenCount != 0) {
			t.Errorf("a fixed finding is still ranked: %+v", g)
		}
		if g.Members[0].ID == 5 && g.Tier != TierTrack {
			t.Errorf("a finding whose retest came back fixed is %s", g.Tier)
		}
	}
}

// TestVerifierVerdict covers the finding verifier's part in the ranking and in
// a gate that counts only verified findings.
func TestVerifierVerdict(t *testing.T) {
	for _, c := range []struct {
		status, verdict, retest string
		verified                bool
		confidence              float64
	}{
		{"pending", db.VerifyUnverified, "", false, 0.85},
		{"pending", db.VerifyVerified, "", true, 0.98},
		{"pending", db.VerifyVerified, "fixed", false, 0.1},
		{"pending", db.VerifyFalsePositive, "", false, 0.1},
		{"pending", db.VerifyFalsePositive, "reproduced", true, 0.98},
		{"confirmed", db.VerifyFalsePositive, "", true, 0.98},
	} {
		x := f(1, "a", "high", c.status, "", "")
		x.VerificationStatus = c.verdict
		if got := IsVerified(x, c.retest); got != c.verified {
			t.Errorf("%+v: verified = %v", c, got)
		}
		if got := confidence(x, c.retest); got != c.confidence {
			t.Errorf("%+v: confidence = %v", c, got)
		}
		want := GatePass
		if c.verified {
			want = GateFail
		}
		if got := Evaluate([]*db.DBFinding{x}, map[int64]string{1: c.retest}, true, GatePolicy{FailOn: "high", VerifiedOnly: true}); got.Verdict != want {
			t.Errorf("%+v: gate = %s, want %s", c, got.Verdict, want)
		}
	}
}

func TestCategory(t *testing.T) {
	for class, want := range map[string]string{"SQL Injection": "injection", "저장형 XSS": "xss", "SSRF": "ssrf", "Privilege Escalation": "access",
		"Broken Authentication": "auth", "Broken Authorization": "access", "약한 비밀번호": "auth", "만료된 인증서": "crypto", "Weak TLS cipher": "crypto", "무언가": "other"} {
		if got := Category(class); got != want {
			t.Errorf("Category(%q) = %s, want %s", class, got, want)
		}
	}
}

func TestEvaluate(t *testing.T) {
	findings := []*db.DBFinding{f(1, "a", "high", "pending", "", ""), f(2, "b", "medium", "confirmed", "", ""), f(3, "c", "critical", "false_positive", "", "")}
	for _, c := range []struct {
		name     string
		policy   GatePolicy
		finished bool
		extra    *db.DBFinding
		want     string
	}{
		{"high blocks", GatePolicy{FailOn: "high"}, true, nil, GateFail},
		{"allowance", GatePolicy{FailOn: "high", Max: 1}, true, nil, GatePass},
		{"false positive ignored", GatePolicy{FailOn: "critical"}, true, nil, GatePass},
		{"unfinished never passes", GatePolicy{FailOn: "critical"}, false, nil, GateIncomplete},
		{"unfinished but already failing", GatePolicy{FailOn: "high"}, false, nil, GateFail},
		{"verified only", GatePolicy{FailOn: "high", VerifiedOnly: true}, true, nil, GatePass},
		{"verified medium", GatePolicy{FailOn: "medium", VerifiedOnly: true}, true, nil, GateFail},
		{"unknown severity blocks", GatePolicy{FailOn: "critical"}, true, f(9, "x", "", "pending", "", ""), GateFail},
	} {
		in := findings
		if c.extra != nil {
			in = append(append([]*db.DBFinding{}, findings...), c.extra)
		}
		if got := Evaluate(in, nil, c.finished, c.policy); got.Verdict != c.want {
			t.Errorf("%s: %s, want %s", c.name, got.Verdict, c.want)
		}
	}
}

func TestIntelRaisesRank(t *testing.T) {
	in := []*db.DBFinding{f(1, "CVE-2021-44228", "medium", "pending", "", ""), f(2, "CVE-2020-0001", "high", "pending", "", "")}
	if got := Build(in, nil, map[string]Intel{"CVE-2021-44228": {EPSS: 0.9, KEV: true}}); got[0].Members[0].ID != 1 || got[0].Tier != TierNow {
		t.Fatalf("a KEV entry is not first: %+v", got)
	}
}

func TestCompare(t *testing.T) {
	base := []*db.DBFinding{f(1, "XSS", "low", "pending", "http://localhost/a", ""), f(2, "SUID", "low", "pending", "x", ""), f(3, "SQLi", "high", "pending", "http://h/b", "")}
	head := []*db.DBFinding{f(9, "xss", "low", "pending", "http://127.0.0.1/a", ""), f(8, "SUID", "low", "pending", "y", ""), f(7, "SSRF", "high", "pending", "http://h/c", ""), f(6, "SQLi", "high", "fixed", "http://h/b", "")}
	got := map[string]string{}
	for _, c := range Compare(base, head) {
		got[c.Name] = c.Change
	}
	if len(got) != 4 || got["xss"] != "same" || got["SUID"] != "same" || got["SQLi"] != "gone" || got["SSRF"] != "new" {
		t.Fatalf("changes = %v", got)
	}
}

func TestStandards(t *testing.T) {
	owasp, attack, unmapped := Standards([]*db.DBFinding{f(1, "SQL Injection", "high", "pending", "", ""), f(2, "XSS", "critical", "pending", "", ""),
		f(3, "SUID privilege", "low", "pending", "", ""), f(4, "??", "low", "pending", "", ""), f(5, "SSRF", "low", "fixed", "", "")})
	if len(owasp) != 2 || owasp[0].ID != "A01" || owasp[1].ID != "A05" || owasp[1].Worst != "critical" || len(owasp[1].Findings) != 2 {
		t.Errorf("owasp = %+v", owasp)
	}
	if len(attack) != 3 || attack[2].ID != "T1548.001" || len(unmapped) != 1 {
		t.Errorf("attack = %+v unmapped = %v", attack, unmapped)
	}
}
