package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestResourceLibraryHTTP walks the shelf through its routes: upload, list,
// meta, download (always an attachment) and delete, including what a hostile
// file name may not do.
func TestResourceLibraryHTTP(t *testing.T) {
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
	do := func(method, path string, body io.Reader, contentType string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Authorization", "Bearer "+token)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}
	upload := func(filename, content, name string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		form := multipart.NewWriter(&buf)
		part, err := form.CreateFormFile("file", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if name != "" {
			if err := form.WriteField("name", name); err != nil {
				t.Fatal(err)
			}
		}
		form.Close()
		return do(http.MethodPost, "/api/resources", &buf, form.FormDataContentType())
	}

	content := "admin\nroot\ntest\n"
	rec, created := upload("..\\..\\etc\\passwd", content, "기본 계정 목록")
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	id, _ := created["id"].(float64)
	if id <= 0 || created["filename"] != "passwd" || created["name"] != "기본 계정 목록" || created["size"] != float64(len(content)) {
		t.Fatalf("upload response=%v", created)
	}
	// The stored name is the server's; the directory part of the client's name went nowhere.
	stored, _ := created["path"].(string)
	if !strings.HasPrefix(stored, "resources/") || strings.Contains(stored, "..") || strings.Contains(stored, "etc") {
		t.Fatalf("stored path=%q", stored)
	}
	if _, err := os.Stat(filepath.Join(m.dir, filepath.FromSlash(stored))); err != nil {
		t.Fatalf("body not stored under the data directory: %v", err)
	}
	base := "/api/resources/" + strconv.FormatInt(int64(id), 10)

	if rec, out := do(http.MethodGet, "/api/resources", nil, ""); rec.Code != http.StatusOK || len(out["resources"].([]any)) != 1 {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, _ := do(http.MethodGet, base, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("meta status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec, _ = do(http.MethodGet, base+"/download", nil, "")
	if rec.Code != http.StatusOK || rec.Body.String() != content {
		t.Fatalf("download status=%d body=%q", rec.Code, rec.Body.String())
	}
	// User-supplied content must never render on the application's origin.
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") || !strings.Contains(cd, "filename*=UTF-8''passwd") {
		t.Fatalf("Content-Disposition=%q", cd)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("Content-Type=%q nosniff=%q", ct, rec.Header().Get("X-Content-Type-Options"))
	}

	// A name is optional; the file's own name is used.
	rec, unnamed := upload("notes.txt", "x", "")
	if rec.Code != http.StatusCreated || unnamed["name"] != "notes.txt" {
		t.Fatalf("unnamed upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, out := do(http.MethodPost, "/api/resources", strings.NewReader("not multipart"), "text/plain"); rec.Code != http.StatusBadRequest || out["error"] == nil {
		t.Fatalf("non-multipart upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, _ := do(http.MethodGet, "/api/resources/999999999/download", nil, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing resource status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, _ := do(http.MethodGet, "/api/resources/abc", nil, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad id status=%d body=%s", rec.Code, rec.Body.String())
	}

	if rec, _ := do(http.MethodDelete, base, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(m.dir, filepath.FromSlash(stored))); !os.IsNotExist(err) {
		t.Fatalf("body survived its row: %v", err)
	}
	if rec, _ := do(http.MethodGet, base, nil, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted resource status=%d body=%s", rec.Code, rec.Body.String())
	}
	// A row whose body is gone reports that, instead of a bare download failure.
	other, _ := unnamed["path"].(string)
	if err := os.Remove(filepath.Join(m.dir, filepath.FromSlash(other))); err != nil {
		t.Fatal(err)
	}
	otherID := "/api/resources/" + strconv.FormatInt(int64(unnamed["id"].(float64)), 10)
	if rec, _ := do(http.MethodGet, otherID+"/download", nil, ""); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "자원 파일이 디스크에") {
		t.Fatalf("missing body status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Deleting the row still succeeds, so the shelf can be cleaned up.
	if rec, _ := do(http.MethodDelete, otherID, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete of a bodiless row status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// TestResourceToolsCoversSeedingAndPaging checks the two agent tools: the
// catalog rows they start from, the listing's path, paging through a text
// resource without splitting a character, and what a binary resource returns.
func TestResourceToolsSeededAndReadable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())

	for _, key := range []string{"list_resources", "read_resource"} {
		row, err := m.pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("tool %s not seeded: %v", key, err)
		}
		if !row.Enabled || !contains(row.Agents, "worker") || !contains(row.Agents, "pentest") {
			t.Fatalf("tool %s default binding/enabled=%v %v", key, row.Enabled, row.Agents)
		}
	}
	call := func(name, body string) (string, bool) {
		t.Helper()
		for _, tool := range s.resourceTools() {
			if tool.Name() != name {
				continue
			}
			res, err := tool.Call(t.Context(), json.RawMessage(body), nil)
			if err != nil {
				t.Fatal(err)
			}
			return res.Flatten(), res.IsError
		}
		t.Fatalf("tool %s missing", name)
		return "", false
	}

	if text, _ := call("list_resources", `{}`); !strings.Contains(text, "资源库为空") {
		t.Fatalf("empty shelf: %q", text)
	}
	dir := s.resourceDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	// A 70,000-character text: more than one default page, with a multi-byte
	// character straddling the page edge.
	page := strings.Repeat("가", defaultResourcePage) // 3 bytes each: the first page ends inside a character
	textBody := page + "끝"
	textID, err := m.pg.CreateResource("계정 목록", "accounts.txt", "fixture_accounts.txt", "text/plain", "테스트 계정", int64(len(textBody)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture_accounts.txt"), []byte(textBody), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteResource(textID) })
	binID, err := m.pg.CreateResource("소스 코드", "src.zip", "fixture_src.zip", "application/zip", "", 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture_src.zip"), append([]byte("PK\x03\x04\x00\x00"), bytes.Repeat([]byte{0}, 4090)...), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteResource(binID) })

	listed, _ := call("list_resources", `{}`)
	var items []resourceDTO
	if err := json.Unmarshal([]byte(listed), &items); err != nil || len(items) != 2 {
		t.Fatalf("listing=%s err=%v", listed, err)
	}
	if items[1].ID != textID || items[1].Path != "resources/fixture_accounts.txt" || items[1].Description != "테스트 계정" {
		t.Fatalf("text resource in listing=%+v", items[1])
	}

	id := strconv.FormatInt(textID, 10)
	first, isErr := call("read_resource", `{"id":`+id+`}`)
	if isErr {
		t.Fatalf("first page: %s", first)
	}
	var page1 struct {
		Offset, Length int64
		Next           *int64 `json:"next_offset"`
		Content        string
	}
	if err := json.Unmarshal([]byte(first), &page1); err != nil {
		t.Fatal(err)
	}
	// One page, less at most the unfinished character it was cut inside.
	if page1.Offset != 0 || page1.Next == nil || page1.Length < defaultResourcePage-utf8.UTFMax || page1.Length > defaultResourcePage {
		t.Fatalf("first page shape: offset=%d length=%d next=%v", page1.Offset, page1.Length, page1.Next)
	}
	if !utf8.ValidString(page1.Content) || !strings.HasSuffix(page1.Content, "가") {
		t.Fatalf("first page ends inside a character: %q", tail(page1.Content, 12))
	}
	// Follow next_offset to the end; the pages must reassemble the file.
	var whole strings.Builder
	whole.WriteString(page1.Content)
	for offset, pages := *page1.Next, 1; ; pages++ {
		text, isErr := call("read_resource", fmt.Sprintf(`{"id":%s,"offset":%d}`, id, offset))
		if isErr || pages > 8 {
			t.Fatalf("page at %d: isErr=%v %s", offset, isErr, tail(text, 80))
		}
		var page struct {
			Offset  int64  `json:"offset"`
			Next    *int64 `json:"next_offset"`
			Content string
		}
		if err := json.Unmarshal([]byte(text), &page); err != nil || page.Offset != offset {
			t.Fatalf("page at %d: offset=%d err=%v", offset, page.Offset, err)
		}
		if !utf8.ValidString(page.Content) {
			t.Fatalf("page at %d splits a character: %q", offset, tail(page.Content, 12))
		}
		whole.WriteString(page.Content)
		if page.Next == nil {
			break
		}
		offset = *page.Next
	}
	if whole.String() != textBody {
		t.Fatalf("pages do not reassemble the file: %d bytes read, want %d", whole.Len(), len(textBody))
	}
	// A one-byte page still makes progress instead of reading as the end.
	tiny, _ := call("read_resource", `{"id":`+id+`,"length":1}`)
	var tinyPage struct {
		Length int64
		Next   *int64 `json:"next_offset"`
	}
	if err := json.Unmarshal([]byte(tiny), &tinyPage); err != nil || tinyPage.Length < minResourcePage-utf8.UTFMax || tinyPage.Next == nil {
		t.Fatalf("one-byte page: length=%d next=%v err=%v", tinyPage.Length, tinyPage.Next, err)
	}

	binIDText := strconv.FormatInt(binID, 10)
	notice, _ := call("read_resource", `{"id":`+binIDText+`}`)
	if !strings.Contains(notice, "二进制") || !strings.Contains(notice, "resources/fixture_src.zip") {
		t.Fatalf("binary notice=%q", notice)
	}
	if text, isErr := call("read_resource", `{"id":0}`); !isErr || !strings.Contains(text, "list_resources") {
		t.Fatalf("bad id=%q isErr=%v", text, isErr)
	}
	if text, isErr := call("read_resource", `{"id":999999999}`); !isErr || !strings.Contains(text, "不存在") {
		t.Fatalf("missing id=%q isErr=%v", text, isErr)
	}
	for _, tool := range s.resourceTools() {
		if !tool.IsReadOnly(json.RawMessage(`{}`)) {
			t.Fatalf("%s must be read-only", tool.Name())
		}
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
