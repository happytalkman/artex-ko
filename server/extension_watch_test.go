package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestKEVMatch(t *testing.T) {
	k := db.KEVEntry{Vendor: "Cisco", Product: "IOS XE Web UI"}
	for kw, want := range map[string]bool{"cisco": true, "ios xe": true, "Cisco web": true, "os": false, "cisco asa": false, "-": false} {
		if got := kevMatch(k, []string{kw}) != ""; got != want {
			t.Errorf("%q = %v, want %v", kw, got, want)
		}
	}
	if kevMatch(db.KEVEntry{Vendor: "Kiosk Inc"}, []string{"ios"}) != "" {
		t.Error("a keyword matched inside a word")
	}
}

func TestExtensionWatchHTTP(t *testing.T) {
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
	task, err := m.CreateTask("watch", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM skill_usage WHERE task_id::text=$1`, task.ID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFindings: true})
	})

	// Both databases know the CVE: one finding, from the entry with a vector.
	// The second page of a package is followed, a withdrawn entry is dropped.
	var sent string
	broken := false
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case broken:
			w.WriteHeader(http.StatusInternalServerError)
		case r.URL.Path == "/kev":
			fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2099-1","vendorProject":"Cisco","product":"IOS XE","vulnerabilityName":"A","dateAdded":"2099-01-02","knownRansomwareCampaignUse":"Known"},{"cveID":"CVE-2099-2","vendorProject":"Other","product":"Thing","dateAdded":"2099-01-01"}]}`)
		case r.URL.Path == "/querybatch":
			raw, _ := io.ReadAll(r.Body)
			sent += string(raw)
			if strings.Contains(string(raw), "page_token") {
				fmt.Fprint(w, `{"results":[{"vulns":[{"id":"GONE-1"},{"id":"PYSEC-1"}]}]}`)
			} else {
				fmt.Fprint(w, `{"results":[{"vulns":[{"id":"GO-1"},{"id":"GHSA-1"}],"next_page_token":"n"}]}`)
			}
		case r.URL.Path == "/vulns/GO-1":
			fmt.Fprint(w, `{"id":"GO-1","aliases":["CVE-2099-20001"]}`)
		case r.URL.Path == "/vulns/GHSA-1":
			fmt.Fprint(w, `{"id":"GHSA-1","summary":"bad","aliases":["GO-1","CVE-2099-20001"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`)
		case r.URL.Path == "/vulns/PYSEC-1":
			fmt.Fprint(w, `{"id":"PYSEC-1"}`)
		default:
			fmt.Fprint(w, `{"id":"GONE-1","withdrawn":"2020-01-01T00:00:00Z"}`)
		}
	}))
	defer feed.Close()
	oldOSV, oldKEV := osvURL, kevURL
	osvURL, kevURL = feed.URL, feed.URL+"/kev"
	defer func() { osvURL, kevURL = oldOSV, oldKEV }()

	bom := `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/lib@1.0.0?repository_url=https://npm.corp.example"},{"name":"x"}]}`
	for _, step := range []struct {
		dry              bool
		added, duplicate float64
	}{{true, 2, 0}, {false, 2, 0}, {false, 0, 2}} {
		out := call("POST", "/api/extension/sbom", importRequest{Task: task.ID, Content: bom, DryRun: step.dry}, 200)
		if out["added"] != step.added || out["duplicate"] != step.duplicate || out["packages"] != 1.0 || out["skipped"] != 1.0 {
			t.Fatalf("sbom %+v = %v", step, out)
		}
		if step.dry {
			top := out["preview"].([]any)[0].(map[string]any)
			if top["name"] != "lib 1.0.0: CVE-2099-20001" || top["severity"] != "critical" {
				t.Fatalf("worst first: %v", top)
			}
		}
	}
	if strings.Contains(sent, "corp.example") {
		t.Fatalf("a private host was sent: %s", sent)
	}
	call("POST", "/api/extension/sbom", importRequest{Content: "{}"}, 400)
	broken = true
	call("POST", "/api/extension/sbom", importRequest{Content: bom, DryRun: true}, 502)
	broken = false

	// KEV watch: a failed refresh keeps the last catalog
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM kev_catalog`)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, kevWatchKey, kevCheckedKey)
	})
	call("PUT", "/api/extension/kev-watch", map[string]any{"keywords": []string{"x"}}, 400)
	call("PUT", "/api/extension/kev-watch", map[string]any{"keywords": []string{" cisco  ios ", "Cisco IOS"}}, 200)
	call("POST", "/api/extension/kev-watch", nil, 200)
	broken = true
	call("POST", "/api/extension/kev-watch", nil, 502)
	out := call("GET", "/api/extension/kev-watch", nil, 200)
	if it := out["items"].([]any); len(it) != 1 || it[0].(map[string]any)["cve"] != "CVE-2099-1" || out["total"] != 2.0 || len(out["keywords"].([]any)) != 1 || out["checked_at"] == "" {
		t.Fatalf("watch = %v", out)
	}

	// asset changes: one asset recorded now, one last seen long ago
	for _, q := range []string{
		`INSERT INTO assets (type, ip, port, service_type) VALUES ('service','192.0.2.77',8443,'other')`,
		`INSERT INTO assets (type, root_domain, created_at, last_seen) VALUES ('root_domain','watch-old.example', now()-interval '90 days', now()-interval '60 days')`,
	} {
		if _, err := m.pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM assets WHERE ip='192.0.2.77' OR root_domain='watch-old.example'`)
	})
	out = call("GET", "/api/extension/asset-changes?days=30", nil, 200)
	has := func(list, label string) bool {
		for _, a := range out[list].([]any) {
			if a.(map[string]any)["label"] == label {
				return true
			}
		}
		return false
	}
	if !has("new", "192.0.2.77:8443") || !has("stale", "watch-old.example") || has("new", "watch-old.example") {
		t.Fatalf("asset changes = %v", out)
	}
	call("GET", "/api/extension/asset-changes?days=0", nil, 400)

	// WSTG
	if _, err := m.pg.Exec(`INSERT INTO skill_usage (skill, task_id) VALUES ('wstg-inpv-05.1', $1::text::bigint)`, task.ID); err != nil {
		t.Fatal(err)
	}
	call("PUT", "/api/extension/wstg", map[string]any{"task": task.ID, "id": "WSTG-INPV-05", "status": "fail", "note": " n "}, 200)
	call("PUT", "/api/extension/wstg", map[string]any{"task": task.ID, "id": "WSTG-NOPE-01", "status": "fail"}, 400)
	call("PUT", "/api/extension/wstg", map[string]any{"task": task.ID, "id": "WSTG-INPV-05", "status": "ok"}, 400)
	call("GET", "/api/extension/wstg?task=999999999", nil, 404)
	marked := 0
	for _, r := range call("GET", "/api/extension/wstg?task="+task.ID, nil, 200)["items"].([]any) {
		row := r.(map[string]any)
		if row["status"] != "" || row["agent_used"] == true {
			marked++
			if row["id"] != "WSTG-INPV-05" || row["status"] != "fail" || row["note"] != "n" || row["agent_used"] != true {
				t.Fatalf("row = %v", row)
			}
		}
	}
	if marked != 1 {
		t.Fatalf("%d rows are marked", marked)
	}
}
