package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestAPITokenAllowlist pins what an API token may reach. Everything not named
// in the allowlist is refused, including every write.
func TestAPITokenAllowlist(t *testing.T) {
	for _, c := range []struct {
		scope, method, path string
		want                bool
	}{
		{"ci", "GET", "/api/ci/gate", true},
		{"ci", "GET", "/api/tasks/3/sarif", true},
		{"ci", "GET", "/api/tasks/3/report", false},
		{"report", "GET", "/api/tasks/3/report", true},
		{"report", "GET", "/api/remediations", true},
		{"report", "PUT", "/api/remediations", false},
		{"report", "GET", "/api/api-tokens", false},
		{"report", "POST", "/api/api-tokens", false},
		{"report", "GET", "/api/settings", false},
		{"report", "GET", "/api/tasks/3/../../settings", false},
		{"report", "GET", "/api/tasks", false},
		{"report", "GET", "/api/tasks/3/sarif/x", false},
		{"", "GET", "/api/ci/gate", false},
		{"report", "POST", "/api/extension/import", false},
		{"report", "GET", "/api/extension/cves", false},
		{"report", "GET", "/api/extension/guidance", false},
		{"report", "POST", "/api/extension/sbom", false},
		{"report", "GET", "/api/extension/wstg", false},
	} {
		if got := apiTokenAllows(c.scope, c.method, c.path); got != c.want {
			t.Errorf("%s %s %s = %v, want %v", c.scope, c.method, c.path, got, c.want)
		}
	}
}

func TestExtensionHTTP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	admin, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	call := func(tok, method, path, body string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	want := func(label string, got, code int) {
		t.Helper()
		if got != code {
			t.Fatalf("%s: status %d, want %d", label, got, code)
		}
	}

	task, err := m.CreateTask("gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	fid, err := m.pg.AddFinding(taskID, 0, "XSS", "검색 XSS", db.SeverityHigh, "http://gate.example/search?q=1", "e", "test", nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, fid) })

	// tokens
	for _, bad := range []string{`{"name":"","scope":"ci","days":1}`, `{"name":"x","scope":"admin","days":1}`, `{"name":"x","scope":"ci","days":0}`, `{"name":"x","scope":"ci","days":366}`} {
		code, _ := call(admin, "POST", "/api/api-tokens", bad)
		want("bad token request "+bad, code, 400)
	}
	code, out := call(admin, "POST", "/api/api-tokens", `{"name":"pipeline","scope":"ci","days":7}`)
	want("create token", code, 201)
	tok, _ := out["token"].(string)
	id := int64(out["item"].(map[string]any)["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM api_tokens WHERE id=$1`, id) })
	if !strings.HasPrefix(tok, apiTokenPrefix) {
		t.Fatalf("token %q", tok)
	}
	var stored int
	if err := m.pg.QueryRow(`SELECT count(*) FROM api_tokens a WHERE a::text LIKE '%'||$1||'%'`, strings.TrimPrefix(tok, apiTokenPrefix)).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("the secret is stored in the clear (%d, %v)", stored, err)
	}
	gate := "/api/ci/gate?task=" + task.ID
	code, _ = call("", "GET", gate, "")
	want("no credential", code, 401)
	code, _ = call(tok+"x", "GET", gate, "")
	want("wrong token", code, 401)
	code, _ = call("", "GET", gate+"&token="+tok, "")
	want("token in URL", code, 401)
	for _, p := range []string{"/api/settings", "/api/api-tokens", "/api/remediations", "/api/tasks"} {
		code, _ = call(tok, "GET", p, "")
		want("ci token on "+p, code, 403)
	}
	code, _ = call(tok, "POST", "/api/api-tokens", `{"name":"x","scope":"report","days":7}`)
	want("ci token minting a token", code, 403)
	code, _ = call(tok, "POST", "/api/auth/change-password", `{"old_password":"a","new_password":"bbbbbbbbb"}`)
	want("ci token changing the password", code, 401)

	// gate: the high finding fails; with a higher bar the unfinished task is still no pass
	code, out = call(tok, "GET", gate, "")
	want("gate", code, 200)
	if out["verdict"] != "fail" {
		t.Fatalf("gate = %v", out)
	}
	code, _ = call(tok, "GET", gate+"&strict=1", "")
	want("strict fail", code, 422)
	code, out = call(tok, "GET", gate+"&strict=1&fail_on=critical", "")
	want("strict incomplete", code, 409)
	if out["verdict"] != "incomplete" {
		t.Fatalf("gate = %v", out)
	}
	for _, bad := range []string{"", "?task=active", "?task=" + task.ID + "&fail_on=none", "?task=" + task.ID + "&max=-1", "?task=" + task.ID + "&max=x"} {
		code, _ = call(tok, "GET", "/api/ci/gate"+bad, "")
		want("gate"+bad, code, 400)
	}
	code, _ = call(tok, "GET", "/api/ci/gate?task=999999999", "")
	want("gate on a missing task", code, 404)

	// remediation board
	code, out = call(admin, "GET", "/api/remediations?task="+task.ID, "")
	want("list", code, 200)
	items := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items = %v", items)
	}
	key := items[0].(map[string]any)["key"].(string)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM remediation_states WHERE group_key=$1`, key) })
	put := func(state, due, k string) int {
		c, _ := call(admin, "PUT", "/api/remediations", fmt.Sprintf(`{"key":%q,"state":%q,"assignee":"kim","due_on":%q,"note":"n"}`, k, state, due))
		return c
	}
	want("save", put("doing", "2026-12-31", key), 200)
	want("bad state", put("gone", "", key), 400)
	want("bad date", put("doing", "2026-02-31", key), 400)
	want("unknown key", put("doing", "", "web:none"), 404)
	_, out = call(admin, "GET", "/api/remediations?task="+task.ID, "")
	if it := out["items"].([]any)[0].(map[string]any); it["state"] != "doing" || it["due_on"] != "2026-12-31" || it["assignee"] != "kim" {
		t.Fatalf("saved item = %v", it)
	}

	// revoke and expiry take effect at once
	code, _ = call(admin, "DELETE", fmt.Sprintf("/api/api-tokens/%d", id), "")
	want("revoke", code, 200)
	code, _ = call(tok, "GET", gate, "")
	want("revoked token", code, 401)
	code, _ = call(admin, "DELETE", fmt.Sprintf("/api/api-tokens/%d", id), "")
	want("revoke twice", code, 404)
	if _, err := m.pg.Exec(`UPDATE api_tokens SET revoked_at=NULL, expires_at=now()-interval '1 second' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	code, _ = call(tok, "GET", gate, "")
	want("expired token", code, 401)
}
