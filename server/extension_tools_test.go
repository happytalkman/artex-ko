package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtensionToolsHTTP(t *testing.T) {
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
	h := s.Handler()
	call := func(method, path string, body any, code int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, code, rec.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	var ids []string
	for range 2 {
		task, err := m.CreateTask("ext", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = m.pg.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ExpID)
			_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFindings: true})
		})
		ids = append(ids, task.ID)
	}

	// import: dry run writes nothing, a second import adds nothing
	file := `{"template-id":"CVE-2099-10001","info":{"name":"Old lib","severity":"high","classification":{"cvss-metrics":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},"matched-at":"http://ext.example/a"}
{"template-id":"tech","info":{"name":"Tech","severity":"info"},"host":"ext.example"}`
	for _, step := range []struct {
		dry             bool
		added, repeated float64
	}{{true, 1, 0}, {false, 1, 0}, {false, 0, 1}} {
		out := call("POST", "/api/extension/import", importRequest{Task: ids[0], Content: file, DryRun: step.dry}, 200)
		if out["tool"] != "nuclei" || out["added"] != step.added || out["duplicate"] != step.repeated || out["info"] != 1.0 {
			t.Fatalf("import %+v = %v", step, out)
		}
	}
	call("POST", "/api/extension/import", importRequest{Task: ids[0], Content: "nope"}, 400)
	call("POST", "/api/extension/import", importRequest{Task: "999999999", Content: file}, 404)

	// comparison
	if out := call("GET", "/api/extension/compare?base="+ids[1]+"&head="+ids[0], nil, 200); len(out["items"].([]any)) != 1 || out["items"].([]any)[0].(map[string]any)["change"] != "new" {
		t.Fatalf("compare = %v", out)
	}
	call("GET", "/api/extension/compare?base="+ids[0]+"&head="+ids[0], nil, 400)

	// standards
	out := call("GET", "/api/extension/standards?task="+ids[0], nil, 200)
	if o := out["owasp"].([]any); len(o) != 1 || o[0].(map[string]any)["id"] != "A03" || out["layer"].(map[string]any)["domain"] != "enterprise-attack" {
		t.Fatalf("standards = %v", out)
	}

	// CVE feeds: the request carries only ids; a broken feed changes nothing
	kevBody := `{"vulnerabilities":[{"cveID":"CVE-2099-10001","vulnerabilityName":"Old","knownRansomwareCampaignUse":"Known"}]}`
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			fmt.Fprint(w, kevBody)
			return
		}
		fmt.Fprintf(w, `{"data":[{"cve":%q,"epss":"0.42"}]}`, r.URL.Query().Get("cve"))
	}))
	defer feed.Close()
	oldEPSS, oldKEV := epssURL, kevURL
	epssURL, kevURL = feed.URL+"/epss", feed.URL+"/kev"
	defer func() { epssURL, kevURL = oldEPSS, oldKEV }()
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM cve_intel WHERE cve LIKE 'CVE-2099-%'`) })
	call("POST", "/api/extension/cves", map[string]any{"cves": []string{"cve-2099-10001"}}, 200)
	call("POST", "/api/extension/cves", map[string]any{"cves": []string{"x"}}, 400)
	kevBody = `{}`
	call("POST", "/api/extension/cves", map[string]any{"cves": []string{"CVE-2099-10001"}}, 502)
	cache, err := m.pg.ListCVEIntel()
	if c := cache["CVE-2099-10001"]; err != nil || !c.KEV || !c.Ransomware || c.EPSS == nil || *c.EPSS != 0.42 {
		t.Fatalf("cached = %+v %v", c, err)
	}
	if it := call("GET", "/api/remediations?task="+ids[0], nil, 200)["items"].([]any)[0].(map[string]any); it["tier"] != "T1" {
		t.Fatalf("a KEV finding ranks %v", it["tier"])
	}

	// deadlines
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, slaSettingKey) })
	call("PUT", "/api/extension/sla", slaDays{1, 2, 3, 0}, 400)
	call("PUT", "/api/extension/sla", slaDays{1, 2, 3, 4}, 200)
	if out := call("GET", "/api/extension/sla", nil, 200); out["low"] != 4.0 {
		t.Fatalf("sla = %v", out)
	}

	// guidance
	call("POST", "/api/extension/guidance", map[string]any{"keyword": "x", "title": "", "body": "b"}, 400)
	call("POST", "/api/extension/guidance", map[string]any{"keyword": " ExtTest ", "title": "t", "body": "b"}, 200)
	notes, err := m.pg.ListGuidanceNotes()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range notes {
		if n.Keyword == "exttest" {
			call("POST", "/api/extension/guidance", map[string]any{"id": n.ID, "keyword": "exttest", "title": "t2", "body": "b"}, 200)
			call("DELETE", fmt.Sprintf("/api/extension/guidance/%d", n.ID), nil, 200)
			call("DELETE", fmt.Sprintf("/api/extension/guidance/%d", n.ID), nil, 404)
			return
		}
	}
	t.Fatal("the note was not stored")
}
