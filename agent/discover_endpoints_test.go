package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// spaServer is a single-page app: every unknown path answers with the page, and
// the API is only named in the scripts. It records the paths requested.
func spaServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	scripts := map[string]string{
		"/main.js":    `import"./chunk-A.js";class U{host=Q.h+"/api/Users";save(e){return this.http.post(this.host,e)}get(e){return this.http.get(this.host+"/"+e)}}`,
		"/chunk-A.js": `x.get(b+"/rest/products/search?q="+e);[{path:"administration",component:A}]`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "http://other.invalid/", http.StatusFound)
			return
		}
		if r.URL.Path == "/port" {
			http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusFound)
			return
		}
		if js, ok := scripts[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(js))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><script src="main.js"></script><script src="/gone.js"></script><script src="https://cdn.invalid/x.js"></script><form action="/legacy" method="post"></form></html>`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(hits) }
}

func callDiscover(t *testing.T, ts *ToolSet, target string) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"url": target})
	res, err := ts.discoverEndpoints().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

func TestDiscoverEndpoints(t *testing.T) {
	srv, hits := spaServer(t)
	text, isErr := callDiscover(t, NewToolSet(nil, ""), srv.URL)
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Endpoints []struct{ Method, Path string }
		Routes    []string `json:"client_routes"`
		Skipped   []string `json:"scripts_not_read"`
		Read      int      `json:"scripts_read"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range out.Endpoints {
		got = append(got, e.Method+" "+e.Path)
	}
	want := []string{"POST /api/Users", "GET /api/Users/:param", "POST /legacy", "GET /rest/products/search"}
	if !slices.Equal(got, want) || !slices.Equal(out.Routes, []string{"/administration"}) || out.Read != 2 || len(out.Skipped) != 2 {
		t.Fatalf("got %s", text)
	}
	// Only the page and its own scripts are requested, never what they mention.
	if h := hits(); !slices.Equal(h, []string{"GET /", "GET /main.js", "GET /gone.js", "GET /chunk-A.js"}) {
		t.Fatalf("requested %q", h)
	}
	if text, isErr := callDiscover(t, NewToolSet(nil, ""), srv.URL+"/away"); !isErr || !strings.Contains(text, "other.invalid") {
		t.Fatalf("a redirect to another host was followed: %s", text)
	}
	if text, isErr := callDiscover(t, NewToolSet(nil, ""), srv.URL+"/port"); !isErr || !strings.Contains(text, "127.0.0.1:1") {
		t.Fatalf("a redirect to another port was followed: %s", text)
	}
	if _, isErr := callDiscover(t, NewToolSet(nil, ""), "file:///etc/passwd"); !isErr {
		t.Fatal("a non-http address was accepted")
	}
}

func TestDiscoverEndpointsSavesAssets(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	srv, _ := spaServer(t)
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE url LIKE $1`, srv.URL+"/%") }()
	task, err := d.CreateTask("discover", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	for range 2 { // a second call must not add duplicates
		if text, isErr := callDiscover(t, ts, srv.URL); isErr || !strings.Contains(text, `"saved_assets":4`) {
			t.Fatalf("got %s", text)
		}
	}
	var n, withIP int
	if err := d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE ip='127.0.0.1' AND $2=ANY(task_ids)) FROM assets WHERE type='endpoint' AND url LIKE $1`, srv.URL+"/%", task.ID).Scan(&n, &withIP); err != nil || n != 4 || withIP != 4 {
		t.Fatalf("saved %d endpoints, %d on the task (%v)", n, withIP, err)
	}
	var scope int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, task.ID).Scan(&scope); err != nil || scope != 0 {
		t.Fatalf("reading a page changed the task's scope: %d rows (%v)", scope, err)
	}
}

// denyAll blocks every tool call and records the names it was asked about.
type denyAll struct{ asked []string }

func (h *denyAll) PreToolUse(_ context.Context, name string, _ []byte) (bool, string, []byte) {
	h.asked = append(h.asked, name)
	return true, "blocked by guard", nil
}
func (*denyAll) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (*denyAll) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

// The planner and the main agent hold WebFetch and Bash as well, so a call of
// theirs must reach the task's guard before it reaches the target.
func TestPlannerAndMainAgentRunUnderTheGuard(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	srv, hits := spaServer(t)
	task, err := d.CreateTask("guard", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(expID)
	provider := func() captureUsageProvider {
		turn := 0
		return captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
			turn++
			events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
			if turn == 1 {
				input, _ := json.Marshal(map[string]string{"url": srv.URL})
				events = []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "WebFetch"},
					{Type: llm.SEToolInputJSON, Text: string(input)}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}}
			}
			for _, e := range events {
				if !yield(e, nil) {
					return
				}
			}
		}}
	}
	run := map[string]func(*denyAll) error{
		"planner": func(h *denyAll) error {
			_, _, err := NewPlanner(provider(), "m", t.TempDir(), nil, 0, 3).Plan(t.Context(), task.ID, d.Assets(), store, "goal", nil, h, nil)
			return err
		},
		"mainagent": func(h *denyAll) error {
			_, err := NewMainAgent(provider(), "m", t.TempDir(), nil, 0, 3).Chat(t.Context(), task.ID, 0, d.Assets(), store, "goal", "hi", h, nil, nil, nil, nil, nil)
			return err
		},
	}
	for name, start := range run {
		h := &denyAll{}
		if err := start(h); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Contains(h.asked, "WebFetch") {
			t.Errorf("%s: WebFetch did not go through the guard (asked %q)", name, h.asked)
		}
	}
	if h := hits(); len(h) != 0 {
		t.Fatalf("a blocked call still reached the target: %q", h)
	}
}
