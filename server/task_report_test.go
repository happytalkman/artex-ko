package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"gopkg.in/yaml.v3"
)

// TestTaskReportFormatsAndSigmaHook records findings the way the task agents
// do — through the hooking recorder — and checks what that leaves behind (a
// Sigma rule for the web finding, none for the other) and every export format
// the report route serves.
func TestTaskReportFormatsAndSigmaHook(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	task, err := m.CreateTask("보고서 <작업>", "목표", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	recorder := s.taskFindingRecorder()
	ctx := context.Background()
	for _, in := range []db.RecordFindingInput{
		{TaskID: taskID, ExplorationID: task.ExpID, Worker: "test", VulnClass: "XSS", Name: "검색 XSS", Severity: "high",
			Summary: "검색 파라미터 반사", Evidence: "curl 'http://t.example/search?q=%3Cscript%3E'", CvssVector: "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"},
		{TaskID: taskID, ExplorationID: task.ExpID, Worker: "test", VulnClass: "SSH", Name: "SSH 약한 알고리즘", Severity: "low",
			Summary: "약력한 MAC", Evidence: "nmap --script ssh2-enum-algos -p 22 host"},
	} {
		if out, err := recorder.Record(ctx, in, nil); err != nil || out == nil || out.FindingID <= 0 {
			t.Fatalf("record %s: %v %v", in.VulnClass, out, err)
		}
	}
	sigmaDir := filepath.Join(m.dir, "detections", "sigma")
	entries, err := os.ReadDir(sigmaDir)
	if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "xss_") || !strings.HasSuffix(entries[0].Name(), ".yml") {
		t.Fatalf("sigma rules written: %v %v (want exactly xss_<id>.yml)", entries, err)
	}
	var rule map[string]any
	raw, _ := os.ReadFile(filepath.Join(sigmaDir, entries[0].Name()))
	if err := yaml.Unmarshal(raw, &rule); err != nil || rule["title"] != "검색 XSS" || rule["status"] != "experimental" {
		t.Fatalf("sigma rule: %v %v\n%s", err, rule, raw)
	}

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		body, _ := io.ReadAll(rec.Result().Body)
		return rec, string(body)
	}
	base := "/api/tasks/" + task.ID

	rec, body := get(base + "/report")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/markdown") ||
		!strings.Contains(body, "# 침투 테스트 보고서: 보고서 <작업>") || !strings.Contains(body, "| 높음 | 1 |") || !strings.Contains(body, "| 낮음 | 1 |") ||
		!strings.Contains(body, "CVSS") {
		t.Fatalf("md: status=%d type=%q body=%s", rec.Code, rec.Header().Get("Content-Type"), body)
	}
	rec, body = get(base + "/report?format=html")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") ||
		!strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment;") || rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(body, "보고서 &lt;작업&gt;") || !strings.Contains(body, "CVSS ") || strings.Contains(body, "보고서 <작업>") {
		t.Fatalf("html: status=%d headers=%v body=%s", rec.Code, rec.Header(), body)
	}
	rec, body = get(base + "/sarif")
	var doc struct {
		Version string
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			}
		}
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || rec.Code != http.StatusOK ||
		rec.Header().Get("Content-Type") != "application/sarif+json" || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment;") ||
		doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 {
		t.Fatalf("sarif shortcut: status=%d type=%q err=%v doc=%+v body=%s", rec.Code, rec.Header().Get("Content-Type"), err, doc, body)
	}
	rec, body = get(base + "/report?format=sigma")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/yaml" || !strings.Contains(body, "cs-uri-stem|contains: /search") || strings.Contains(body, "SSH") {
		t.Fatalf("sigma: status=%d type=%q body=%s", rec.Code, rec.Header().Get("Content-Type"), body)
	}
	if rec, body := get(base + "/report?format=docx"); rec.Code != http.StatusBadRequest || !strings.Contains(body, "지원하지 않는 보고서 형식") {
		t.Fatalf("bad format: status=%d body=%s", rec.Code, body)
	}
	if rec, _ := get("/api/tasks/999999999/report"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing task: status=%d", rec.Code)
	}
}

// TestHTMLToPDF exercises the converter when one is installed, and the
// documented refusal when none is.
func TestHTMLToPDF(t *testing.T) {
	if _, ok := findPDFTool(); !ok {
		if _, err := htmlToPDF(t.Context(), "<html><body>x</body></html>"); !errors.Is(err, errNoPDFTool) {
			t.Fatalf("without a converter: %v", err)
		}
		t.Skip("no HTML-to-PDF tool installed")
	}
	pdf, err := htmlToPDF(t.Context(), "<!DOCTYPE html><html><body><h1>보고서</h1><p>내용</p></body></html>")
	if err != nil || !strings.HasPrefix(string(pdf), "%PDF") || len(pdf) < 200 {
		t.Fatalf("pdf: %d bytes, err=%v", len(pdf), err)
	}
	if _, err := htmlToPDF(t.Context(), strings.Repeat("x", maxPDFReportBytes+1)); err == nil {
		t.Fatal("an oversized report was handed to the converter")
	}
}

func TestTaskStampNameAndSigmaSlug(t *testing.T) {
	for in, want := range map[string]string{
		"API 점검 2026": "API-2026", "linuxdata.org": "linuxdata-org", "태스크": "task",
		strings.Repeat("abcdefghij", 9): strings.Repeat("abcdefghij", 4) + "abcdefgh",
	} {
		if got := taskStampName(in); got != want {
			t.Errorf("taskStampName(%q)=%q want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"XSS": "xss", "SQL Injection": "sql-injection", "SQL注入": "sql", "취약점": "finding", "a/b\\c": "a-b-c",
	} {
		if got := sigmaSlug(in); got != want {
			t.Errorf("sigmaSlug(%q)=%q want %q", in, got, want)
		}
	}
}
