package db

import (
	"errors"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/roe"
)

func TestNormalizeScopePatterns(t *testing.T) {
	got, err := NormalizeScopePatterns([]string{" Example.COM. ", "example.com", "", "10.0.0.9/24", "::1", "dc01", "app.example.com"})
	want := []string{"example.com", "10.0.0.0/24", "::1", "dc01", "app.example.com"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %q err=%v, want %q", got, err, want)
	}
	for _, bad := range []string{"*.example.com", "https://example.com", "https://example.com/a", "10.0.0.300", "10.0.0", "10.0.0.0/33", "a b.com", "example.com:443", "-x.com"} {
		if _, err := NormalizeScopePatterns([]string{bad}); !errors.Is(err, ErrScopePattern) {
			t.Errorf("%q: err=%v, want ErrScopePattern", bad, err)
		}
	}
	if _, err := NormalizeScopePatterns(make([]string, MaxScopePatterns+1)); err != nil {
		t.Errorf("blank entries must not count: %v", err)
	}
}

func TestScopeDefaultAppliesToNewTasksOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first so that it runs last: the cleanups below need the database.
	t.Cleanup(func() { _ = d.Close() })
	prior, had, err := d.GetSetting(scopeDefaultKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(scopeDefaultKey, prior)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, scopeDefaultKey)
		}
	})
	as := d.Assets()
	create := func(opts TaskCreateOptions) *Task {
		t.Helper()
		task, err := d.CreateTaskWithOptions("기본 범위", "목표", opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task
	}
	if err := d.SetSetting(scopeDefaultKey, ""); err != nil {
		t.Fatal(err)
	}
	before := create(TaskCreateOptions{})

	if _, err := d.SetScopeDefault(ScopeDefault{Enabled: true, Allow: []string{"acme.com", "app.other.com", "10.1.0.0/16", "10.2.0.5"}, Exclude: []string{"pay.acme.com", "10.1.0.1"}}); err != nil {
		t.Fatal(err)
	}
	policy, err := as.TaskScopePolicy(create(TaskCreateOptions{}).ID)
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Enforce || policy.Basis != "manual" {
		t.Fatalf("policy = %+v, want an enforced operator scope", policy)
	}
	for dest, want := range map[string]roe.Class{
		"www.acme.com": roe.Allowed, "app.other.com": roe.Allowed, "other.com": roe.Denied, "x.app.other.com": roe.Denied,
		"10.1.2.3": roe.Allowed, "10.2.0.5": roe.Allowed, "10.2.0.6": roe.Denied,
		"pay.acme.com": roe.Excluded, "api.pay.acme.com": roe.Excluded, "10.1.0.1": roe.Excluded, "10.1.0.0/24": roe.Excluded,
	} {
		if got := policy.Classify(dest); got != want {
			t.Errorf("Classify(%q) = %v, want %v", dest, got, want)
		}
	}
	if p, err := as.TaskScopePolicy(before.ID); err != nil || p.Enforce {
		t.Errorf("an existing task changed: %+v err=%v", p, err)
	}

	// An explicit choice at creation wins over the switch, but the lists stay
	// registered so that switching enforcement on later has them.
	off := create(TaskCreateOptions{ScopeEnforce: boolPtr(false)})
	if off.ScopeEnforce {
		t.Error("an explicit scope_enforce=false was overridden")
	}
	if ex, err := as.TaskScopeExclude(off.ID); err != nil || len(ex) != 2 {
		t.Errorf("exclusions = %q err=%v", ex, err)
	}

	// A task must not start without a boundary the operator configured.
	if err := d.SetSetting(scopeDefaultKey, "{broken"); err != nil {
		t.Fatal(err)
	}
	if task, err := d.CreateTaskWithOptions("깨진 기본 범위", "목표", TaskCreateOptions{}); err == nil {
		_ = d.DeleteTask(task.ID)
		t.Error("a task was created although the default scope is unreadable")
	}
}
