package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
