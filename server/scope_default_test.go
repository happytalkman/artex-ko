package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// TestScopeDefaultAndExcludeHTTP follows the operator's path: save a default
// scope, create a task, and have its guard act on both lists.
func TestScopeDefaultAndExcludeHTTP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	prior, err := m.pg.GetScopeDefault()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.SetScopeDefault(prior) }()

	call := func(h http.HandlerFunc, id, body string) (int, string) {
		req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code, rec.Body.String()
	}
	for _, bad := range []string{`{"enabled":true}`, `{"enabled":true,"allow":["*.acme.example"]}`, `{"exclude":["https://a.example"]}`, `not json`} {
		if code, body := call(s.putScopeDefault, "", bad); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d %s, want 400", bad, code, body)
		}
	}
	if code, body := call(s.putScopeDefault, "", `{"enabled":true,"allow":["Acme.example"],"exclude":["pay.acme.example"]}`); code != 200 || !strings.Contains(body, `"acme.example"`) {
		t.Fatalf("PUT default = %d %s", code, body)
	}
	task, err := m.CreateTaskWithOptions("기본 범위", "목표", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	blocked := func(command string) bool {
		input, _ := json.Marshal(map[string]string{"command": command})
		ctx := intercept.WithTaskContext(context.Background(), task.ID, "worker · #1", nil)
		b, _, _ := task.Guard.Hooks().PreToolUse(ctx, "Bash", input)
		return b
	}
	for command, want := range map[string]bool{
		"curl https://www.acme.example/": false, "curl https://pay.acme.example/": true, "curl https://evil.example/": true,
		"curl http://169.254.169.254/latest/": true,
	} {
		if got := blocked(command); got != want {
			t.Errorf("%s: blocked=%v, want %v", command, got, want)
		}
	}

	if code, _ := call(s.updateTaskScopeExclude, "999999999", `{"exclude":[]}`); code != http.StatusNotFound {
		t.Errorf("unknown task = %d, want 404", code)
	}
	for _, bad := range []string{`{}`, `{"exclude":["*.x.example"]}`} {
		if code, _ := call(s.updateTaskScopeExclude, task.ID, bad); code != http.StatusBadRequest {
			t.Errorf("PUT exclude %s = %d, want 400", bad, code)
		}
	}
	if !blocked("curl https://pay.acme.example/") {
		t.Error("a rejected update changed the exclusions")
	}
	if code, body := call(s.updateTaskScopeExclude, task.ID, `{"exclude":["www.acme.example"]}`); code != 200 {
		t.Fatalf("PUT exclude = %d %s", code, body)
	}
	if !blocked("curl https://www.acme.example/") || blocked("curl https://pay.acme.example/") {
		t.Error("the new exclusions did not apply to the next call")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskScopeList(rec, req)
	if !strings.Contains(rec.Body.String(), `"exclude":["www.acme.example"]`) {
		t.Errorf("scope list lacks the exclusions: %s", rec.Body.String())
	}
}

// TestScopeWindowAndCheckHTTP covers the time window and the dry-run check over
// HTTP, down to the guard of the task's workers.
func TestScopeWindowAndCheckHTTP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	task, err := m.CreateTaskWithOptions("허용 시간대", "목표", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.Assets().SetTaskScopeExclude(id, []string{"pay.acme.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1,'root_domain','acme.example','manual')`, id); err != nil {
		t.Fatal(err)
	}
	call := func(h http.HandlerFunc, id, body string) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code, rec.Body.String()
	}
	blocked := func(tool string) bool {
		ctx := intercept.WithTaskContext(context.Background(), task.ID, "worker · #1", nil)
		b, _, _ := task.Guard.Hooks().PreToolUse(ctx, tool, []byte(`{"command":"curl https://www.acme.example/"}`))
		return b
	}

	// The check answers before enforcement is switched on, and says so.
	code, body := call(s.checkTaskScope, task.ID, `{"input":"curl https://www.acme.example/ pay.acme.example evil.example 127.0.0.1"}`)
	var check struct {
		Results []struct{ Target, Verdict string }
		Enforced   bool
		WindowOpen bool `json:"window_open"`
	}
	if err := json.Unmarshal([]byte(body), &check); err != nil || code != 200 {
		t.Fatalf("check = %d %s (%v)", code, body, err)
	}
	got := map[string]string{}
	for _, r := range check.Results {
		got[r.Target] = r.Verdict
	}
	want := map[string]string{"www.acme.example": "allowed", "pay.acme.example": "excluded", "evil.example": "denied", "127.0.0.1": "ignored"}
	if !maps.Equal(got, want) || check.Enforced || !check.WindowOpen {
		t.Errorf("check = %s, want %v, not enforced, window open", body, want)
	}
	for _, bad := range []string{`{}`, `{"input":"   "}`, `nope`} {
		if code, _ := call(s.checkTaskScope, task.ID, bad); code != http.StatusBadRequest {
			t.Errorf("check %s = %d, want 400", bad, code)
		}
	}

	if _, err := m.pg.Exec(`UPDATE tasks SET scope_enforce=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if blocked("Bash") {
		t.Fatal("a task without a window is limited")
	}
	if code, body := call(s.updateTaskScopeWindow, task.ID, `{"until":"2020-01-01T00:00:00Z"}`); code != 200 || !strings.Contains(body, `"window_open":false`) {
		t.Fatalf("PUT window = %d %s", code, body)
	}
	if !blocked("Bash") {
		t.Error("a closed window did not block the next call")
	}
	for _, bad := range []string{`{"start":"09:00"}`, `{"days":[9]}`, `{"days":[1],"tz":"Mars/Base"}`, `{"from":"tomorrow"}`} {
		if code, _ := call(s.updateTaskScopeWindow, task.ID, bad); code != http.StatusBadRequest {
			t.Errorf("PUT window %s = %d, want 400", bad, code)
		}
	}
	if !blocked("Bash") {
		t.Error("a rejected update changed the window")
	}
	if code, body := call(s.updateTaskScopeWindow, task.ID, `{}`); code != 200 || blocked("Bash") {
		t.Errorf("clearing the window = %d %s, still blocked", code, body)
	}
	if code, _ := call(s.updateTaskScopeWindow, "999999999", `{}`); code != http.StatusNotFound {
		t.Errorf("unknown task = %d, want 404", code)
	}
}
