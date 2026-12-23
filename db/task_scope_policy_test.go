package db

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/roe"
)

func TestTaskScopeEnforceFlagRoundTrips(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	off, err := d.CreateTask("범위 강제 꺼짐", "목표", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(off.ID) //nolint:errcheck
	if off.ScopeEnforce {
		t.Fatalf("a task must start with scope enforcement off: %+v", off)
	}

	on, err := d.CreateTaskWithOptions("범위 강제 켜짐", "목표", TaskCreateOptions{Name: "범위 테스트", ScopeEnforce: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(on.ID) //nolint:errcheck
	if !on.ScopeEnforce {
		t.Fatalf("scope_enforce was not persisted at creation: %+v", on)
	}
	if got, err := d.GetTask(on.ID); err != nil || got == nil || !got.ScopeEnforce {
		t.Fatalf("GetTask lost scope_enforce: %+v err=%v", got, err)
	}
	list, err := d.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tk := range list {
		if tk.ID == on.ID {
			found = true
			if !tk.ScopeEnforce {
				t.Fatalf("ListTasks lost scope_enforce: %+v", tk)
			}
		}
	}
	if !found {
		t.Fatalf("task %d missing from ListTasks", on.ID)
	}

	// Turning it off is a metadata patch: the task's other fields stay put.
	updated, err := d.UpdateTask(on.ID, TaskPatch{ScopeEnforce: boolPtr(false)})
	if err != nil || updated == nil {
		t.Fatalf("UpdateTask: %+v err=%v", updated, err)
	}
	if updated.ScopeEnforce || updated.Name != "범위 테스트" || updated.Description != "범위 강제 켜짐" || updated.Goal != "목표" {
		t.Fatalf("UpdateTask changed more than scope_enforce: %+v", updated)
	}
}

func TestTaskScopePolicy(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	as := d.Assets()

	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("acme%d.com", stamp)
	newTask := func(t *testing.T, enforce bool) *Task {
		t.Helper()
		task, err := d.CreateTaskWithOptions("범위 정책", "목표", TaskCreateOptions{ScopeEnforce: &enforce})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task
	}
	add := func(t *testing.T, taskID int64, kind, value, source string) {
		t.Helper()
		if _, err := as.AddAgentScope(taskID, kind, value, "test", source); err != nil {
			t.Fatalf("AddAgentScope(%s, %s, %s): %v", kind, value, source, err)
		}
	}
	// describe renders entries as sorted strings so a policy compares
	// regardless of row order.
	describe := func(entries []roe.Entry) []string {
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			switch {
			case e.RootDomain != "":
				out = append(out, "root:"+e.RootDomain)
			case e.Host != "":
				out = append(out, "host:"+e.Host)
			default:
				out = append(out, "net:"+e.Net)
			}
		}
		slices.Sort(out)
		return out
	}

	t.Run("off until the task enforces it", func(t *testing.T) {
		task := newTask(t, false)
		add(t, task.ID, "root_domain", root, "manual")
		policy, err := as.TaskScopePolicy(task.ID)
		if err != nil || policy.Enforce || len(policy.Entries) != 0 {
			t.Fatalf("policy = %+v err=%v, want enforcement off with no entries", policy, err)
		}
	})

	t.Run("the operator's rows are the scope", func(t *testing.T) {
		task := newTask(t, true)
		add(t, task.ID, "root_domain", root, "manual")
		add(t, task.ID, "subdomain", "api."+root, "manual")
		add(t, task.ID, "cidr", "10.10.10.0/24", "manual")
		add(t, task.ID, "ip", "192.0.2.7", "manual")
		// Rows the agent registered on its own must not widen what the
		// operator authorized.
		add(t, task.ID, "root_domain", fmt.Sprintf("other%d.com", stamp), "agent")
		if err := as.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: "drift." + root, Source: "auto"}); err != nil {
			t.Fatal(err)
		}
		policy, err := as.TaskScopePolicy(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !policy.Enforce || policy.Basis != "manual" {
			t.Fatalf("policy = enforce %v basis %q, want on / manual", policy.Enforce, policy.Basis)
		}
		want := []string{"host:api." + root, "net:10.10.10.0/24", "net:192.0.2.7/32", "root:" + root}
		if got := describe(policy.Entries); !slices.Equal(got, want) {
			t.Fatalf("entries = %v, want %v", got, want)
		}
	})

	t.Run("agent rows stand in only when the operator registered nothing", func(t *testing.T) {
		task := newTask(t, true)
		add(t, task.ID, "subdomain", "lab."+root, "agent")
		policy, err := as.TaskScopePolicy(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if policy.Basis != "agent" {
			t.Fatalf("basis = %q, want agent", policy.Basis)
		}
		if got := describe(policy.Entries); !slices.Equal(got, []string{"host:lab." + root}) {
			t.Fatalf("entries = %v, want the agent's row", got)
		}
	})

	t.Run("a company row contributes the company's asset scope", func(t *testing.T) {
		companyID, _, _, _, _, err := d.Companies().CreateCompanyWithScope(
			fmt.Sprintf("Scope Policy Co %d", stamp), "",
			[]ScopeInput{{Kind: "domain", Value: root}, {Kind: "cidr", Value: "10.20.0.0/16"}}, "test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Companies().DeleteCompany(companyID) })
		task := newTask(t, true)
		add(t, task.ID, "company", fmt.Sprint(companyID), "manual")
		add(t, task.ID, "keyword", "acme", "manual") // names no host
		policy, err := as.TaskScopePolicy(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"net:10.20.0.0/16", "root:" + root}
		if got := describe(policy.Entries); !slices.Equal(got, want) {
			t.Fatalf("entries = %v, want %v", got, want)
		}
	})

	t.Run("an enforcing task with no scope authorizes nothing", func(t *testing.T) {
		task := newTask(t, true)
		policy, err := as.TaskScopePolicy(task.ID)
		if err != nil || !policy.Enforce || policy.Basis != "agent" || len(policy.Entries) != 0 {
			t.Fatalf("policy = %+v err=%v, want enforcement on with no entries", policy, err)
		}
		if policy.Classify("acme.com") != roe.Denied {
			t.Fatalf("an empty scope must not authorize %q", root)
		}
	})

	t.Run("unknown task is an error, and a non-task id enforces nothing", func(t *testing.T) {
		// GetTask recognizes a missing row by this text (see db/tasks.go).
		if _, err := as.TaskScopePolicy(1 << 40); err == nil || err.Error() != "sql: no rows in result set" {
			t.Fatalf("TaskScopePolicy(unknown) err = %v, want sql.ErrNoRows", err)
		}
		policy, err := as.TaskScopePolicy(0)
		if err != nil || policy.Enforce {
			t.Fatalf("TaskScopePolicy(0) = %+v err=%v, want an unenforced policy", policy, err)
		}
	})
}

func boolPtr(b bool) *bool { return &b }
