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
	}, nil)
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
	}, map[int64]string{4: "reproduced", 5: "fixed"})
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

func TestCategory(t *testing.T) {
	for class, want := range map[string]string{"SQL Injection": "injection", "저장형 XSS": "xss", "SSRF": "ssrf", "Privilege Escalation": "access",
		"Broken Authentication": "auth", "Broken Authorization": "access", "약한 비밀번호": "auth", "무언가": "other"} {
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
