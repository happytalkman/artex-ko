package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type parityEnv struct {
	*testing.T
	s     *Server
	h     http.Handler
	admin string
	task  *Task
}

func newParityEnv(t *testing.T) *parityEnv {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("parity", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key='extension.llm_prices'`)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFindings: true})
	})
	return &parityEnv{t, s, s.Handler(), token, task}
}

func (e *parityEnv) call(token, method, path, body string, code int) string {
	e.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != code {
		e.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, code, rec.Body)
	}
	return rec.Body.String()
}

func (e *parityEnv) token(scope string) string {
	e.Helper()
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal([]byte(e.call(e.admin, "POST", "/api/api-tokens", `{"name":"t","scope":"`+scope+`","days":1}`, 201)), &out)
	e.Cleanup(func() { _, _ = e.s.m.pg.Exec(`DELETE FROM api_tokens WHERE token_hash=$1`, hashAPIToken(out.Token)) })
	return out.Token
}

func TestTaskBudgetPauses(t *testing.T) {
	e := newParityEnv(t)
	base := "/api/tasks/" + e.task.ID
	if err := e.s.m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: e.task.ID, Model: "m1", InputTokens: 900_000, OutputTokens: 100_000, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	paused := func() bool { return e.task.lifecycleSnapshot().Paused }

	// A cost limit cannot bite while the model has no price, and says so.
	out := e.call(e.admin, "PUT", base+"/budget", `{"usd":1}`, 200)
	if !strings.Contains(out, `"unpriced":["m1"]`) || !strings.Contains(out, `"exceeded":false`) {
		t.Fatalf("unpriced model not reported: %s", out)
	}
	e.s.enforceBudgets()
	if paused() {
		t.Fatal("paused below the limit")
	}
	e.call(e.admin, "PUT", "/api/llm/prices", `{"m1":{"input":1,"output":10}}`, 200)
	if out = e.call(e.admin, "GET", base+"/cost", "", 200); !strings.Contains(out, `"cost_usd":1.9`) || !strings.Contains(out, `"exceeded":true`) {
		t.Fatalf("cost: %s", out)
	}
	e.s.enforceBudgets()
	if !paused() {
		t.Fatal("task over its budget kept running")
	}
	if _, err := e.s.applyTaskControl(e.task, "resume"); err == nil || err.Error() != errBudgetExceeded {
		t.Fatalf("resume over budget: %v", err)
	}
	e.call(e.admin, "PUT", base+"/budget", `{"tokens":2000000}`, 200)
	if _, err := e.s.applyTaskControl(e.task, "resume"); err != nil {
		t.Fatalf("resume after raising the limit: %v", err)
	}
	e.s.enforceBudgets()
	if paused() {
		t.Fatal("paused again below the new limit")
	}
	e.call(e.admin, "PUT", base+"/budget", `{"usd":-1}`, 400)
	e.call(e.admin, "PUT", "/api/llm/prices", `{"m1":{"input":-1}}`, 400)
	if out = e.call(e.admin, "GET", "/api/llm/cost", "", 200); !strings.Contains(out, `"name":"parity"`) {
		t.Fatalf("cost overview: %s", out)
	}
}

func TestTestAccountsHTTP(t *testing.T) {
	e := newParityEnv(t)
	base := "/api/tasks/" + e.task.ID + "/test-accounts"
	good := `{"name":"일반","username":"u1","password":"pw-secret","totp":"GEZDGNBVGY3TQOJQ","login_url":"https://example.com/login"}`
	added := e.call(e.admin, "POST", base, good, 201)
	list := e.call(e.admin, "GET", base, "", 200)
	for _, out := range []string{added, list} {
		if strings.Contains(out, "pw-secret") || strings.Contains(out, "GEZDGNBV") || !strings.Contains(out, `"has_totp":true`) {
			t.Fatalf("response leaks a secret or misses a flag: %s", out)
		}
	}
	e.call(e.admin, "POST", base, good, 409)
	for _, bad := range []string{`{"name":"x"}`, `{"name":"x","username":"u","totp":"!!"}`, `{"name":"x","username":"u","login_url":"javascript:alert(1)"}`} {
		e.call(e.admin, "POST", base, bad, 400)
	}
	accounts, err := e.task.Store.TestAccounts()
	if err != nil || len(accounts) != 1 || accounts[0].Password != "pw-secret" {
		t.Fatalf("agent view: %+v %v", accounts, err)
	}
	other, err := e.s.m.CreateTask("other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.s.m.DeleteTask(other.ID, DeleteTaskOptions{}) })
	if accounts, _ := other.Store.TestAccounts(); len(accounts) != 0 {
		t.Fatal("accounts visible from another task")
	}
	var a db.TestAccount
	_ = json.Unmarshal([]byte(added), &a)
	id := strconv.FormatInt(a.ID, 10)
	e.call(e.admin, "DELETE", "/api/tasks/"+other.ID+"/test-accounts/"+id, "", 404)
	e.call(e.admin, "DELETE", base+"/"+id, "", 200)
}

func TestMetricsHTTP(t *testing.T) {
	e := newParityEnv(t)
	if err := e.s.m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: e.task.ID, Model: "a\"b\n", InputTokens: 7, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	tok := e.token("metrics")
	out := e.call(tok, "GET", "/api/metrics", "", 200)
	for _, want := range []string{"# TYPE artex_tasks gauge", `artex_llm_tokens{model="a\"b\n",kind="input"} 7`, "artex_approvals_pending "} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "parity") {
		t.Error("metrics name a task")
	}
	e.call(tok, "GET", "/api/tasks", "", 403)
	e.call(tok, "POST", "/api/mcp-server", "{}", 403)
}

func TestMCPServer(t *testing.T) {
	e := newParityEnv(t)
	taskID, _ := strconv.ParseInt(e.task.ID, 10, 64)
	fid, err := e.s.m.pg.AddFinding(taskID, 0, "sqli", "SQL injection", "high", "summary", "proof", "w", nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	tok := e.token("mcp")
	rpc := func(method, params string) string {
		t.Helper()
		return e.call(tok, "POST", "/api/mcp-server", `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`, 200)
	}
	tool := func(name, args string, isErr bool, want string) {
		t.Helper()
		var out struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		raw := rpc("tools/call", `{"name":"`+name+`","arguments":`+args+`}`)
		if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out.Result.Content) != 1 {
			t.Fatalf("%s: %s", name, raw)
		}
		if out.Result.IsError != isErr || !strings.Contains(out.Result.Content[0].Text, want) {
			t.Errorf("%s = %s, want %q", name, raw, want)
		}
	}
	if out := rpc("initialize", `{"protocolVersion":"2025-03-26"}`); !strings.Contains(out, `"protocolVersion":"2025-03-26"`) {
		t.Errorf("initialize: %s", out)
	}
	if out := rpc("initialize", `{"protocolVersion":"1999"}`); !strings.Contains(out, mcpLatest) {
		t.Errorf("unknown version: %s", out)
	}
	if out := rpc("tools/list", `{}`); strings.Count(out, `"readOnlyHint":true`) != len(mcpTools) {
		t.Errorf("tools/list: %s", out)
	}
	id, f := e.task.ID, strconv.FormatInt(fid, 10)
	tool("list_tasks", `{}`, false, `"description":"parity"`)
	tool("list_findings", `{"task_id":`+id+`,"severity":"high"}`, false, `"total":1`)
	tool("list_findings", `{"task_id":`+id+`,"severity":"low"}`, false, `"total":0`)
	tool("get_finding", `{"finding_id":`+f+`}`, false, `"evidence":"proof"`)
	tool("get_finding", `{}`, true, "not found")
	tool("get_task_report", `{"task_id":`+id+`}`, false, "SQL injection")
	tool("get_task_report", `{"task_id":999999999}`, true, "404")
	tool("list_remediations", `{"task_id":`+id+`}`, false, `"open_count":1`)
	tool("check_gate", `{"task_id":`+id+`}`, false, `"verdict":"fail"`)
	tool("compare_tasks", `{"task_id":`+id+`,"other_task_id":`+id+`}`, true, "400")

	if out := rpc("tools/call", `{"name":"delete_task"}`); !strings.Contains(out, "-32602") {
		t.Errorf("unknown tool: %s", out)
	}
	if out := rpc("resources/list", `{}`); !strings.Contains(out, "-32601") {
		t.Errorf("unknown method: %s", out)
	}
	if out := e.call(tok, "POST", "/api/mcp-server", `{`, 200); !strings.Contains(out, "-32700") {
		t.Errorf("parse error: %s", out)
	}
	e.call(tok, "POST", "/api/mcp-server", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202)
	e.call(tok, "GET", "/api/mcp-server", "", 405)
	// The token opens this one route and nothing else, least of all the settings of MCP clients.
	for _, c := range [][2]string{{"GET", "/api/mcp"}, {"POST", "/api/mcp"}, {"GET", "/api/tasks"}, {"GET", "/api/metrics"}, {"POST", "/api/tasks"}} {
		e.call(tok, c[0], c[1], "{}", 403)
	}
	e.call(e.token("ci"), "POST", "/api/mcp-server", `{}`, 403)
}
