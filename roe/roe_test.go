package roe

import (
	"testing"
	"time"
)

func mustAllow(t *testing.T, d Decision, ctx string) {
	t.Helper()
	if !d.Allowed {
		t.Fatalf("%s: expected ALLOW, got DENY (%s)", ctx, d.Reason)
	}
}

func mustDeny(t *testing.T, d Decision, ctx string) {
	t.Helper()
	if d.Allowed {
		t.Fatalf("%s: expected DENY, got ALLOW", ctx)
	}
}

// --- fail-closed invariant ---

func TestUnconfiguredFailsClosed(t *testing.T) {
	cases := [][]byte{nil, {}, []byte("{}"), []byte(`{"machine_enforcement":{}}`), []byte("not json")}
	for _, data := range cases {
		e := FromJSON(data)
		if e.Configured() {
			t.Fatalf("%q should be unconfigured", data)
		}
		mustDeny(t, e.EvaluateTarget("example.com"), "unconfigured target")
		mustDeny(t, e.EvaluateCommand("ls"), "unconfigured command")
		mustDeny(t, e.WithinWindow(time.Now()), "unconfigured window")
	}
}

// TestStringShorthandRules covers the Decepticon roe.json format where
// in_scope/out_of_scope entries are bare strings, not {"pattern":…} objects.
// Before ScopeRule.UnmarshalJSON this made FromJSON fail the whole doc closed.
func TestStringShorthandRules(t *testing.T) {
	e := FromJSON([]byte(`{"machine_enforcement":{"in_scope":["10.0.0.0/24","*.lab.example.com"],"out_of_scope":["10.0.0.1"]}}`))
	if !e.Configured() {
		t.Fatal("string-shorthand doc should be configured")
	}
	if len(e.InScope) != 2 {
		t.Fatalf("in_scope = %d, want 2", len(e.InScope))
	}
	if d := e.EvaluateTarget("10.0.0.5"); !d.Allowed {
		t.Errorf("10.0.0.5 should be in scope: %s", d.Reason)
	}
	if d := e.EvaluateTarget("app.lab.example.com"); !d.Allowed {
		t.Errorf("app.lab.example.com should be in scope: %s", d.Reason)
	}
	if d := e.EvaluateTarget("10.0.0.1"); d.Allowed {
		t.Error("10.0.0.1 is out_of_scope and must be denied")
	}
	// Mixed string + object forms in one array must also parse.
	m := FromJSON([]byte(`{"machine_enforcement":{"in_scope":["1.1.1.1",{"pattern":"2.2.2.2"}]}}`))
	if len(m.InScope) != 2 {
		t.Fatalf("mixed forms: in_scope = %d, want 2", len(m.InScope))
	}
}

func TestEmptyInScopeIsDenied(t *testing.T) {
	// configured via out_of_scope but no allowlist -> target eval denies
	e := FromJSON([]byte(`{"machine_enforcement":{"out_of_scope":[{"pattern":"evil.com"}]}}`))
	if !e.Configured() {
		t.Fatal("should be configured")
	}
	mustDeny(t, e.EvaluateTarget("example.com"), "empty allowlist must deny")
}

// --- target matching ---

func newEnf(t *testing.T, body string) *Enforcement {
	t.Helper()
	e := FromJSON([]byte(`{"machine_enforcement":` + body + `}`))
	if !e.Configured() {
		t.Fatalf("expected configured ruleset for %s", body)
	}
	return e
}

func TestHostAndSubdomain(t *testing.T) {
	e := newEnf(t, `{"in_scope":[{"pattern":"example.com"}]}`)
	mustAllow(t, e.EvaluateTarget("example.com"), "apex")
	mustAllow(t, e.EvaluateTarget("api.example.com"), "subdomain")
	mustAllow(t, e.EvaluateTarget("https://api.example.com:8443/x?y=1"), "url normalize")
	mustDeny(t, e.EvaluateTarget("notexample.com"), "suffix trap")
	mustDeny(t, e.EvaluateTarget("example.com.evil.com"), "prefix trap")
}

func TestCIDRAndIP(t *testing.T) {
	e := newEnf(t, `{"in_scope":[{"pattern":"10.0.0.0/24"},{"pattern":"192.168.1.5"}]}`)
	mustAllow(t, e.EvaluateTarget("10.0.0.7"), "in cidr")
	mustDeny(t, e.EvaluateTarget("10.0.1.7"), "out of cidr")
	mustAllow(t, e.EvaluateTarget("192.168.1.5"), "exact ip")
	mustDeny(t, e.EvaluateTarget("192.168.1.6"), "other ip")
}

func TestDomainGlob(t *testing.T) {
	e := newEnf(t, `{"in_scope":[{"pattern":"*.example.com"}]}`)
	mustAllow(t, e.EvaluateTarget("a.example.com"), "wildcard sub")
	mustAllow(t, e.EvaluateTarget("example.com"), "wildcard apex")
	mustDeny(t, e.EvaluateTarget("a.b.evil.com"), "wildcard no match")

	e2 := newEnf(t, `{"in_scope":[{"pattern":"api-*.example.com"}]}`)
	mustAllow(t, e2.EvaluateTarget("api-1.example.com"), "label glob")
	mustDeny(t, e2.EvaluateTarget("api.x.example.com"), "star must not cross dot")
}

func TestOutOfScopePrecedesAllow(t *testing.T) {
	e := newEnf(t, `{"in_scope":[{"pattern":"example.com"}],"out_of_scope":[{"pattern":"secret.example.com"}]}`)
	mustAllow(t, e.EvaluateTarget("api.example.com"), "normal sub")
	mustDeny(t, e.EvaluateTarget("secret.example.com"), "denied sub beats allow")
}

// --- default-deny of cloud metadata and sensitive TLDs ---

func TestCloudMetadataDefaultDeny(t *testing.T) {
	// even if the operator scopes the whole /16, metadata is denied by default
	e := newEnf(t, `{"in_scope":[{"pattern":"169.254.0.0/16"}]}`)
	mustDeny(t, e.EvaluateTarget("169.254.169.254"), "metadata default deny")
	mustAllow(t, e.EvaluateTarget("169.254.1.1"), "other link-local allowed")

	e2 := newEnf(t, `{"in_scope":[{"pattern":"169.254.0.0/16"}],"allow_cloud_metadata":true}`)
	mustAllow(t, e2.EvaluateTarget("169.254.169.254"), "metadata explicitly allowed")
}

func TestSensitiveTLDDefaultDeny(t *testing.T) {
	e := newEnf(t, `{"in_scope":[{"pattern":"*.gov"}]}`)
	mustDeny(t, e.EvaluateTarget("agency.gov"), "gov default deny")
	e2 := newEnf(t, `{"in_scope":[{"pattern":"agency.gov"}],"allow_sensitive_tlds":true}`)
	mustAllow(t, e2.EvaluateTarget("agency.gov"), "gov explicitly allowed")
}

// --- commands ---

func TestForbiddenCommand(t *testing.T) {
	e := newEnf(t, `{"in_scope":[{"pattern":"example.com"}],"forbidden_command_patterns":["rm\\s+-rf\\s+/","mkfs"]}`)
	mustDeny(t, e.EvaluateCommand("sudo rm -rf /"), "rm -rf")
	mustDeny(t, e.EvaluateCommand("mkfs.ext4 /dev/sda"), "mkfs")
	mustAllow(t, e.EvaluateCommand("nmap example.com"), "benign")
}

// --- time windows ---

func TestWindows(t *testing.T) {
	body := `{"in_scope":[{"pattern":"example.com"}],` +
		`"authorized_windows":[["2026-01-01T00:00:00Z","2026-12-31T23:59:59Z"]],` +
		`"blackout_windows":[["2026-06-01T00:00:00Z","2026-06-02T00:00:00Z"]]}`
	e := newEnf(t, body)
	in, _ := time.Parse(time.RFC3339, "2026-03-15T12:00:00Z")
	out, _ := time.Parse(time.RFC3339, "2027-01-02T12:00:00Z")
	black, _ := time.Parse(time.RFC3339, "2026-06-01T12:00:00Z")
	mustAllow(t, e.WithinWindow(in), "inside authorized")
	mustDeny(t, e.WithinWindow(out), "outside authorized")
	mustDeny(t, e.WithinWindow(black), "inside blackout")
}

func TestMalformedWindowIgnored(t *testing.T) {
	// end before start -> dropped; only in_scope remains -> time not gated
	e := newEnf(t, `{"in_scope":[{"pattern":"example.com"}],"authorized_windows":[["2026-12-31T00:00:00Z","2026-01-01T00:00:00Z"]]}`)
	if len(e.AuthorizedWindows) != 0 {
		t.Fatal("malformed window should be dropped")
	}
	mustAllow(t, e.WithinWindow(time.Now()), "no valid windows -> ungated")
}
