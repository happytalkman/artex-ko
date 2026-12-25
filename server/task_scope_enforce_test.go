package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// TestTaskScopeEnforceSwitchAndGuard covers the switch end to end against the
// database: the API reports and changes it, and the task's guard acts on the
// change without the task being restarted.
func TestTaskScopeEnforceSwitchAndGuard(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	task, err := m.CreateTaskWithOptions("범위 강제", "목표", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := &Server{m: m}
	root := fmt.Sprintf("acme%d.example", time.Now().UnixNano())

	listEnforce := func(t *testing.T) scopeEnforceState {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/scope", nil)
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.taskScopeList(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("scope list status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Scope   []json.RawMessage `json:"scope"`
			Enforce scopeEnforceState `json:"enforce"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("scope list body %s: %v", rec.Body.String(), err)
		}
		return body.Enforce
	}
	switchEnforce := func(t *testing.T, body string) (int, scopeEnforceState) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/scope-enforce", strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.updateTaskScopeEnforce(rec, req)
		var state scopeEnforceState
		_ = json.Unmarshal(rec.Body.Bytes(), &state)
		return rec.Code, state
	}
	// workerCall is one Bash call by a worker of the task, through the guard
	// the manager wired for it.
	workerCall := func(t *testing.T, command string) (bool, string) {
		t.Helper()
		live, ok := m.Task(task.ID)
		if !ok {
			t.Fatalf("task %s is not loaded", task.ID)
		}
		ctx := intercept.WithTaskContext(context.Background(), task.ID, "worker · #1", nil)
		input, _ := json.Marshal(map[string]string{"command": command})
		blocked, message, _ := live.Guard.Hooks().PreToolUse(ctx, "Bash", input)
		return blocked, message
	}

	if state := listEnforce(t); state.Enabled || state.Basis != "" {
		t.Fatalf("a new task reports %+v, want enforcement off", state)
	}
	if code, _ := switchEnforce(t, `{"enabled":"yes"}`); code != http.StatusBadRequest {
		t.Fatalf("a non-boolean enabled switch got status %d, want 400", code)
	}

	// On, with nothing registered: the scope is empty, so nothing is a target.
	code, state := switchEnforce(t, `{"enabled":true}`)
	if code != http.StatusOK || !state.Enabled || state.Basis != "agent" {
		t.Fatalf("switch on: status=%d state=%+v", code, state)
	}
	if state := listEnforce(t); !state.Enabled || state.Basis != "agent" {
		t.Fatalf("scope list reports %+v, want enforcement on with the agent basis", state)
	}
	blocked, _ := workerCall(t, "curl https://"+root+"/")
	if !blocked {
		t.Fatalf("an enforcing task with an empty scope let %s be reached", root)
	}

	// The operator registers a domain: it and its subdomains become targets,
	// and the scope is now the operator's own.
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.Assets().AddAgentScope(taskNum, "root_domain", root, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if state := listEnforce(t); state.Basis != "manual" {
		t.Fatalf("scope list basis = %q, want manual once the operator registered a row", state.Basis)
	}
	if blocked, message := workerCall(t, "curl https://app."+root+"/login"); blocked {
		t.Fatalf("a subdomain of the authorized domain was blocked: %s", message)
	}
	blocked, message := workerCall(t, "curl https://evil.example/")
	if !blocked || !strings.Contains(message, "evil.example") {
		t.Fatalf("blocked=%v message=%q, want a block naming evil.example", blocked, message)
	}
	// discover_endpoints requests its page as WebFetch does, so it is judged as one.
	live, _ := m.Task(task.ID)
	ctx := intercept.WithTaskContext(context.Background(), task.ID, "worker", nil)
	for target, want := range map[string]bool{"https://elsewhere.example/": true, "https://app." + root + "/": false} {
		input, _ := json.Marshal(map[string]string{"url": target})
		if blocked, message, _ := live.toolHooks().PreToolUse(ctx, "discover_endpoints", input); blocked != want {
			t.Errorf("discover_endpoints %s: blocked=%v (%s), want %v", target, blocked, message, want)
		}
	}
	// The denial is on the task's intercept history for the operator to read.
	history, err := m.pg.ListTaskIntercepts(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var denied int
	for _, row := range history {
		if row.Status == "denied" && strings.HasPrefix(row.Reason, "[범위] 인가 범위 밖 대상 차단: evil.example") {
			denied++
		}
	}
	if denied != 1 {
		t.Fatalf("history has %d matching denials, want exactly 1 (rows: %+v)", denied, history)
	}

	// Off again: the next call is no longer judged.
	if code, state := switchEnforce(t, `{"enabled":false}`); code != http.StatusOK || state.Enabled {
		t.Fatalf("switch off: status=%d state=%+v", code, state)
	}
	if blocked, message := workerCall(t, "curl https://evil.example/"); blocked {
		t.Fatalf("enforcement was switched off but the call was still blocked: %s", message)
	}
}

func TestTaskScopeEnforceRejectsUnknownTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	req := httptest.NewRequest(http.MethodPut, "/api/tasks/999999999/scope-enforce", bytes.NewReader([]byte(`{"enabled":true}`)))
	req.SetPathValue("id", "999999999")
	rec := httptest.NewRecorder()
	(&Server{m: m}).updateTaskScopeEnforce(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s, want 404 for an unknown task", rec.Code, rec.Body.String())
	}
}

func TestTaskScopeResolverLeavesNonTasksAlone(t *testing.T) {
	// A guard without an asset store must never enforce: that would turn a
	// task on an installation without the asset store into a blocked one.
	r := taskScopeResolver{}
	for _, id := range []string{"", "abc", "0", "-3", "7"} {
		policy, err := r.TaskScope(context.Background(), id)
		if err != nil || policy.Enforce {
			t.Errorf("TaskScope(%q) = %+v err=%v, want an unenforced policy", id, policy, err)
		}
	}
}
