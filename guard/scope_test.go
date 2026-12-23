package guard

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/roe"
)

// fakeResolver answers TaskScope with one policy and records the tasks asked about.
type fakeResolver struct {
	policy  roe.Policy
	err     error
	taskIDs []string
}

func (f *fakeResolver) TaskScope(_ context.Context, taskID string) (roe.Policy, error) {
	f.taskIDs = append(f.taskIDs, taskID)
	return f.policy, f.err
}

// fakeSink stands in for the intercept layer: it records the decisions that
// would go to the intercept history and answers approval requests outright.
type fakeSink struct {
	logged  []intercept.Decision
	asks    []intercept.Decision
	approve bool
}

func (s *fakeSink) Log(_ context.Context, _ int64, dec intercept.Decision, _ string, _ []byte, _ string) {
	s.logged = append(s.logged, dec)
}

func (s *fakeSink) HandleAsk(_ context.Context, _ int64, dec intercept.Decision, _ string, _ []byte) bool {
	s.asks = append(s.asks, dec)
	return s.approve
}

func (s *fakeSink) AskTimeout() (int, string) { return 42, "deny" }

// scopeFixture is a guard with scope enforcement wired to fakes.
type scopeFixture struct {
	g     *Guard
	sink  *fakeSink
	solve *fakeResolver
}

func newScopeFixture(policy roe.Policy) *scopeFixture {
	f := &scopeFixture{sink: &fakeSink{}, solve: &fakeResolver{policy: policy}}
	f.g = newGuard(nil, nil)
	f.g.scope, f.g.scopeSink = f.solve, f.sink
	return f
}

// workerCtx is the context of a tool call made by a worker of task 7.
func workerCtx() context.Context {
	return intercept.WithTaskContext(context.Background(), "7", "worker · #3", nil)
}

func bashInput(t *testing.T, command string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// call runs one tool call through the guard's PreToolUse hooks.
func (f *scopeFixture) call(ctx context.Context, tool string, input []byte) (bool, string) {
	blocked, message, _ := f.g.Hooks().PreToolUse(ctx, tool, input)
	return blocked, message
}

func lastAudit(g *Guard) (AuditEntry, bool) {
	entries := g.Audit()
	if len(entries) == 0 {
		return AuditEntry{}, false
	}
	return entries[len(entries)-1], true
}

var acmeOnly = roe.Policy{Enforce: true, Basis: "manual", Entries: []roe.Entry{{RootDomain: "acme.com"}}}

func TestScopeDeniesUnauthorizedDestination(t *testing.T) {
	for _, tc := range []struct {
		tool  string
		input []byte
		want  string
	}{
		{"Bash", bashInput(t, `curl https://evil.com/admin`), "evil.com"},
		{"Bash", bashInput(t, `nmap -sV 10.10.10.5`), "10.10.10.5"},
		{"Bash", bashInput(t, `curl https://acme.com.evil.com/`), "acme.com.evil.com"},
		{"WebFetch", json.RawMessage(`{"url":"https://evil.com/docs"}`), "evil.com"},
		{"interactive_shell", json.RawMessage(`{"action":"run","input":"curl https://evil.com/"}`), "evil.com"},
		{"interactive_shell", json.RawMessage(`{"action":"send","input":"curl https://evil.com/"}`), "evil.com"},
	} {
		f := newScopeFixture(acmeOnly)
		blocked, message := f.call(workerCtx(), tc.tool, tc.input)
		if !blocked {
			t.Errorf("%s %s: out-of-scope destination %s was not blocked", tc.tool, tc.input, tc.want)
			continue
		}
		// The model gets the platform-governance framing, so it does not read
		// the block as a defense of the target.
		if !strings.Contains(message, "【ARTEX 平台管控·非目标防御】") || !strings.Contains(message, tc.want) {
			t.Errorf("block message = %q, want the governance framing naming %s", message, tc.want)
		}
		// The operator gets the reason in Korean, in the audit log and on the
		// intercept history.
		if last, ok := lastAudit(f.g); !ok || last.Action != "block" || !strings.HasPrefix(last.Reason, "[범위] 인가 범위 밖 대상 차단: "+tc.want) {
			t.Errorf("audit = %+v, want a block whose reason names %s", last, tc.want)
		}
		if len(f.sink.logged) != 1 || f.sink.logged[0].Action != "deny" || !strings.HasPrefix(f.sink.logged[0].Message, "[범위]") {
			t.Errorf("intercept history = %+v, want one denied scope decision", f.sink.logged)
		}
		if len(f.sink.asks) != 0 {
			t.Errorf("a call with no authorized target must be denied outright, got %d approval requests", len(f.sink.asks))
		}
		if !slices.Equal(f.solve.taskIDs, []string{"7"}) {
			t.Errorf("resolver was asked about %q, want the calling task only", f.solve.taskIDs)
		}
	}
}

func TestScopeAllowsAuthorizedLocalAndUtilityDestinations(t *testing.T) {
	for _, command := range []string{
		`curl https://www.acme.com/api`,
		`curl http://127.0.0.1:8787/api/health`,
		`curl https://github.com/org/repo/releases/download/v1/tool`,
		`dig +short TXT records.acme.com @1.1.1.1`,
	} {
		f := newScopeFixture(roe.Policy{Enforce: true, Entries: []roe.Entry{{RootDomain: "acme.com"}}})
		blocked, message := f.call(workerCtx(), "Bash", bashInput(t, command))
		if blocked {
			t.Errorf("%s was blocked: %s", command, message)
		}
		if len(f.sink.logged) != 0 || len(f.sink.asks) != 0 {
			t.Errorf("%s produced scope decisions %+v %+v, want none", command, f.sink.logged, f.sink.asks)
		}
	}
}

func TestScopeIsNotConsultedWhenItDoesNotApply(t *testing.T) {
	// Each case is a call scope enforcement must not judge. Nothing is ever
	// recorded; enforcement being off is itself something the guard learns
	// from the resolver, so only that case involves a lookup.
	tests := []struct {
		name    string
		fix     func() *scopeFixture
		ctx     func() context.Context
		tool    string
		input   []byte
		lookups bool
	}{
		{"scope not enforced", func() *scopeFixture { return newScopeFixture(roe.Policy{}) }, workerCtx, "Bash", bashInput(t, `curl https://evil.com`), true},
		{"chat session has no task", func() *scopeFixture { return newScopeFixture(acmeOnly) }, context.Background, "Bash", bashInput(t, `curl https://evil.com`), false},
		{"call names no destination", func() *scopeFixture { return newScopeFixture(acmeOnly) }, workerCtx, "Bash", bashInput(t, `ls -la`), false},
		{"tool is not inspected", func() *scopeFixture { return newScopeFixture(acmeOnly) }, workerCtx, "web_search", json.RawMessage(`{"query":"evil.com"}`), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.fix()
			blocked, message := f.call(tt.ctx(), tt.tool, tt.input)
			if blocked {
				t.Errorf("call was blocked: %s", message)
			}
			if got := len(f.solve.taskIDs) > 0; got != tt.lookups {
				t.Errorf("resolver looked up = %v, want %v", got, tt.lookups)
			}
			if len(f.sink.logged) != 0 || len(f.sink.asks) != 0 {
				t.Errorf("scope decisions %+v %+v were recorded, want none", f.sink.logged, f.sink.asks)
			}
		})
	}
}

func TestScopeIsOffWithoutAResolverOrASink(t *testing.T) {
	// New() and NewWithInterceptor() predate scope enforcement; a task context
	// alone must not turn it on, and a resolver without the intercept layer
	// cannot record its decisions, so it too stays off.
	input := bashInput(t, `curl https://evil.com`)
	for name, wire := range map[string]func(g *Guard){
		"no resolver": func(g *Guard) { g.scopeSink = &fakeSink{} },
		"no sink":     func(g *Guard) { g.scope = &fakeResolver{policy: acmeOnly} },
		"neither":     func(*Guard) {},
	} {
		g := newGuard(nil, nil)
		wire(g)
		if blocked, _, _ := g.Hooks().PreToolUse(workerCtx(), "Bash", input); blocked {
			t.Errorf("%s: the call was blocked", name)
		}
	}
}

func TestScopeFailsClosedWhenTheScopeCannotBeResolved(t *testing.T) {
	f := newScopeFixture(roe.Policy{})
	f.solve.err = errors.New("db down")
	blocked, message := f.call(workerCtx(), "Bash", bashInput(t, `curl https://acme.com`))
	if !blocked || !strings.Contains(message, scopeUnavailable) {
		t.Errorf("blocked = %v, message = %q; want a block naming the unavailable scope", blocked, message)
	}
	if last, _ := lastAudit(f.g); !strings.HasPrefix(last.Reason, scopeUnavailableAudit) {
		t.Errorf("audit reason = %q, want %q", last.Reason, scopeUnavailableAudit)
	}
	if len(f.sink.logged) != 1 {
		t.Errorf("intercept history = %+v, want the unavailable decision recorded", f.sink.logged)
	}
}

func TestScopeMixedDestinationsAskTheOperator(t *testing.T) {
	// A foreign host beside an authorized target is usually a payload, so the
	// operator decides rather than a pattern.
	input := bashInput(t, `curl -X POST https://app.acme.com/login -d "url=http://evil.com/cb"`)

	f := newScopeFixture(acmeOnly)
	if blocked, _ := f.call(workerCtx(), "Bash", input); !blocked {
		t.Fatalf("a declined approval request must block the call")
	}
	if len(f.sink.asks) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(f.sink.asks))
	}
	ask := f.sink.asks[0]
	if ask.Action != "ask" || !ask.TimeoutEnabled || ask.TimeoutSeconds != 42 || ask.TimeoutAction != "deny" {
		t.Errorf("approval decision = %+v, want an ask carrying the interceptor's ask timeout", ask)
	}
	if !strings.Contains(ask.Message, "evil.com") || !strings.Contains(ask.Message, "app.acme.com") {
		t.Errorf("approval reason = %q, want it to name both destinations", ask.Message)
	}
	if last, _ := lastAudit(f.g); last.Action != "block" || !strings.HasPrefix(last.Reason, "[범위]") {
		t.Errorf("audit = %+v, want a block with the scope reason", last)
	}
	// The declined request is itself on the history; nothing extra is logged.
	if len(f.sink.logged) != 0 {
		t.Errorf("intercept history = %+v, want only the approval request", f.sink.logged)
	}

	f = newScopeFixture(acmeOnly)
	f.sink.approve = true
	if blocked, message := f.call(workerCtx(), "Bash", input); blocked {
		t.Fatalf("an approved call was blocked: %s", message)
	}
	if last, _ := lastAudit(f.g); last.Action != "allow" || last.Reason != scopeApprovedAudit {
		t.Errorf("audit = %+v, want an allow recording the operator's approval", last)
	}
}

func TestScopeRaisesNoApprovalForACanceledWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(workerCtx())
	cancel()
	f := newScopeFixture(acmeOnly)
	blocked, _ := f.call(ctx, "Bash", bashInput(t, `curl https://app.acme.com -d "url=http://evil.com"`))
	if !blocked {
		t.Fatalf("a canceled worker's call was not blocked")
	}
	// A canceled worker would never see the answer, so no request may be left
	// waiting for the operator.
	if len(f.sink.asks) != 0 {
		t.Errorf("approval requests = %d, want none", len(f.sink.asks))
	}
}

func TestScopeDenialRecordsASingleBlock(t *testing.T) {
	f := newScopeFixture(acmeOnly)
	if blocked, _ := f.call(workerCtx(), "Bash", bashInput(t, `curl https://evil.com && rm -rf /tmp/x`)); !blocked {
		t.Fatalf("call was not blocked")
	}
	var blocks int
	for _, e := range f.g.Audit() {
		if e.Action == "block" {
			blocks++
		}
	}
	if blocks != 1 {
		t.Errorf("audit has %d block entries, want exactly one for the scope denial", blocks)
	}
}

// An excluded target is blocked outright, even in a call that also names an
// authorized one and would otherwise only ask the operator.
func TestScopeExcludedTargetIsBlockedWithoutAsking(t *testing.T) {
	policy := acmeOnly
	policy.Exclude = []roe.Entry{{RootDomain: "pay.acme.com"}}
	for _, command := range []string{
		`curl https://pay.acme.com/`,
		`curl https://www.acme.com/ https://api.pay.acme.com/`,
	} {
		f := newScopeFixture(policy)
		f.sink.approve = true
		blocked, message := f.call(workerCtx(), "Bash", bashInput(t, command))
		if !blocked || !strings.Contains(message, "【ARTEX 平台管控·非目标防御】") || !strings.Contains(message, "pay.acme.com") {
			t.Errorf("%s: blocked=%v message=%q, want a governance block naming the target", command, blocked, message)
		}
		if len(f.sink.asks) != 0 {
			t.Errorf("%s: raised an approval request for an excluded target", command)
		}
		if last, ok := lastAudit(f.g); !ok || last.Action != "block" || !strings.HasPrefix(last.Reason, "[범위] 제외 대상 차단: ") {
			t.Errorf("%s: audit = %+v, want the exclusion reason", command, last)
		}
		if len(f.sink.logged) != 1 {
			t.Errorf("%s: intercept history = %+v, want one entry", command, f.sink.logged)
		}
	}
	f := newScopeFixture(policy)
	if blocked, message := f.call(workerCtx(), "Bash", bashInput(t, `curl https://www.acme.com/`)); blocked {
		t.Errorf("an authorized target was blocked: %s", message)
	}
}

// TestToolAliasIsChecked: the hooks receive the spelling the model used, which
// must not let a call past the scope check or out of the audit log's vocabulary.
func TestToolAliasIsChecked(t *testing.T) {
	RegisterToolAlias("bash", "Bash")
	f := newScopeFixture(acmeOnly)
	if blocked, _ := f.call(workerCtx(), "bash", bashInput(t, "curl https://evil.com/")); !blocked {
		t.Fatal("an aliased tool name bypassed the scope check")
	}
	if last, ok := lastAudit(f.g); !ok || last.Tool != "Bash" || !strings.Contains(last.Command, "evil.com") {
		t.Errorf("audit = %+v, want the official name and the command", last)
	}
}

func TestScopeWindow(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	closed, open := acmeOnly, acmeOnly
	closed.Window = roe.Window{Until: &past}
	open.Window = roe.Window{From: &past}
	for _, c := range []struct {
		name    string
		policy  roe.Policy
		command string
		blocked bool
	}{
		{"open", open, "curl https://acme.com/", false},
		{"closed", closed, "curl https://acme.com/", true},
		{"closed, own machine", closed, "curl http://127.0.0.1:8080/", false},
		{"closed, no destination", closed, "ls -la", false},
	} {
		f := newScopeFixture(c.policy)
		blocked, message := f.call(workerCtx(), "Bash", bashInput(t, c.command))
		if blocked != c.blocked {
			t.Errorf("%s: blocked = %v (%s)", c.name, blocked, message)
		}
		if blocked && (len(f.sink.logged) != 1 || !strings.Contains(f.sink.logged[0].Message, "시간대") || !strings.Contains(message, "授权测试时段")) {
			t.Errorf("%s: message = %q, history = %+v", c.name, message, f.sink.logged)
		}
	}
}
