package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

// Resource library — the shelf of files the user hands to the agents
// (wordlists, account lists, API documents, source archives, the authorization
// letter). Rows live in the resources table (db/resources.go); the bodies live
// under <data>/resources/. Two read-only agent tools expose the shelf to the
// workers. Every route sits behind requireAuth (see Handler()).

const (
	maxResourceUpload = 50 << 20 // 50 MiB per file
	maxResourceName   = 200      // runes
	maxResourceDesc   = 2000     // runes
	// The original name keeps this many bytes in the stored name, after the
	// server's own prefix. Most filesystems cap a name at 255 bytes.
	maxResourceFilename = 120
	// A text resource reaches the model one page at a time; a whole wordlist
	// in one tool result would crowd out the conversation it was read for.
	defaultResourcePage = 32 << 10 // bytes returned when length is omitted
	minResourcePage     = 512      // however small a page is asked for
	maxResourcePage     = 256 << 10
	// How much of a file is read to decide whether it is text.
	resourceSniffLen = 8 << 10
)

// 사용자에게 노출되는 오류 문구(한국어).
const (
	errResourceNotFound     = "자원을 찾을 수 없습니다"
	errResourceFileMissing  = "자원 파일이 디스크에 없습니다. 목록에서 지운 뒤 다시 올려 주세요"
	errResourceBadID        = "자원 ID가 올바르지 않습니다"
	errResourceTooLarge     = "파일이 너무 큽니다 (최대 50MB)"
	errResourceUploadParse  = "업로드 처리에 실패했습니다: " // 뒤에 err.Error() 를 이어 붙인다
	errResourceNameEmpty    = "자원 이름은 비워 둘 수 없습니다"
	errResourceNameTooLong  = "자원 이름은 최대 200자까지 입력할 수 있습니다"
	errResourceDescTooLong  = "자원 설명은 최대 2000자까지 입력할 수 있습니다"
	errResourceStoreFailure = "자원 저장에 실패했습니다"
)

// resourceDir is where the bodies live, under the data directory like the
// evidence and traffic stores.
func (s *Server) resourceDir() string { return filepath.Join(s.m.dir, "resources") }

// GET /api/resources
func (s *Server) listResources(w http.ResponseWriter, r *http.Request) {
	items, err := s.m.pg.ListResources()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resources": newResourceDTOs(items)})
}

// GET /api/resources/{id}
func (s *Server) getResourceMeta(w http.ResponseWriter, r *http.Request) {
	item, ok := s.resourceFromPath(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, newResourceDTO(item))
}

// POST /api/resources — multipart: file (required), name, description.
// The server picks the name of the stored file, so a path or an odd name in the
// request never reaches the filesystem.
func (s *Server) uploadResource(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxResourceUpload+(1<<20)) // the multipart envelope rides along
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, resourceUploadStatus(err), resourceUploadMessage(err))
		return
	}
	if r.MultipartForm == nil || len(r.MultipartForm.File["file"]) != 1 {
		writeErr(w, http.StatusBadRequest, errWsNoUploadFile)
		return
	}
	header := r.MultipartForm.File["file"][0]
	filename := resourceBaseName(header.Filename)
	name := strings.TrimSpace(r.FormValue("name"))
	description := strings.TrimSpace(r.FormValue("description"))
	if name == "" {
		name = filename
	}
	if name == "" {
		writeErr(w, http.StatusBadRequest, errResourceNameEmpty)
		return
	}
	if utf8.RuneCountInString(name) > maxResourceName {
		writeErr(w, http.StatusBadRequest, errResourceNameTooLong)
		return
	}
	if utf8.RuneCountInString(description) > maxResourceDesc {
		writeErr(w, http.StatusBadRequest, errResourceDescTooLong)
		return
	}
	src, err := header.Open()
	if err != nil {
		writeErr(w, http.StatusBadRequest, errResourceUploadParse+err.Error())
		return
	}
	defer src.Close()

	storedName := resourceStoredName(filename)
	if err := os.MkdirAll(s.resourceDir(), 0o750); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	bodyPath := filepath.Join(s.resourceDir(), storedName)
	size, err := saveResourceFile(src, bodyPath)
	if err != nil {
		if isResourceTooLarge(err) {
			writeErr(w, http.StatusRequestEntityTooLarge, errResourceTooLarge)
			return
		}
		log.Printf("[resources] store %q: %v", storedName, err)
		writeErr(w, http.StatusInternalServerError, errResourceStoreFailure)
		return
	}
	id, err := s.m.pg.CreateResource(name, filename, storedName, resourceMimeType(header, bodyPath), description, size)
	if err != nil {
		// The row is what makes a file a resource; without it the body is litter.
		os.Remove(bodyPath)
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	item, err := s.m.pg.GetResource(id)
	if err != nil || item == nil {
		writeErr(w, http.StatusInternalServerError, errResourceStoreFailure)
		return
	}
	writeJSON(w, http.StatusCreated, newResourceDTO(item))
}

// DELETE /api/resources/{id}
func (s *Server) deleteResource(w http.ResponseWriter, r *http.Request) {
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	item, err := s.m.pg.DeleteResource(id)
	if errors.Is(err, db.ErrResourceNotFound) {
		writeErr(w, http.StatusNotFound, errResourceNotFound)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The row is gone either way; a body that cannot be removed is left for
	// the operator rather than reported as a failed delete.
	os.Remove(filepath.Join(s.resourceDir(), item.StoredName))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /api/resources/{id}/download — always an attachment. A resource is
// user-supplied content: served inline, an uploaded HTML page would run its
// script on the application's origin.
func (s *Server) downloadResource(w http.ResponseWriter, r *http.Request) {
	item, ok := s.resourceFromPath(w, r)
	if !ok {
		return
	}
	file, err := os.Open(filepath.Join(s.resourceDir(), item.StoredName))
	if err != nil {
		writeErr(w, http.StatusNotFound, errResourceFileMissing)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(item.Filename)+"\"; filename*=UTF-8''"+url.PathEscape(item.Filename))
	http.ServeContent(w, r, item.Filename, item.UpdatedAt, file)
}

// resourceID reads the {id} path value and writes the error when it is bad.
func resourceID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, errResourceBadID)
		return 0, false
	}
	return id, true
}

// resourceFromPath resolves the row behind {id} and confirms its body is on
// disk, writing the error when either is missing.
func (s *Server) resourceFromPath(w http.ResponseWriter, r *http.Request) (*db.Resource, bool) {
	id, ok := resourceID(w, r)
	if !ok {
		return nil, false
	}
	item, err := s.m.pg.GetResource(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if item == nil {
		writeErr(w, http.StatusNotFound, errResourceNotFound)
		return nil, false
	}
	if _, err := os.Stat(filepath.Join(s.resourceDir(), item.StoredName)); err != nil {
		writeErr(w, http.StatusNotFound, errResourceFileMissing)
		return nil, false
	}
	return item, true
}

// resourceUploadStatus and resourceUploadMessage map a failed upload onto the
// response: a body over the cap is the user's to fix, anything else is a
// request that could not be parsed.
func resourceUploadStatus(err error) int {
	if isResourceTooLarge(err) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func resourceUploadMessage(err error) string {
	if isResourceTooLarge(err) {
		return errResourceTooLarge
	}
	return errResourceUploadParse + err.Error()
}

func isResourceTooLarge(err error) bool {
	var tooLarge *http.MaxBytesError
	return errors.As(err, &tooLarge)
}

// resourceDTO is a resource as the API and the agent tools return it. Path is
// where an agent (or the workspace browser) finds the body, relative to the
// data directory.
type resourceDTO struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Filename    string `json:"filename"`
	Size        int64  `json:"size"`
	MimeType    string `json:"mime_type"`
	Description string `json:"description"`
	Path        string `json:"path"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

func newResourceDTOs(items []*db.Resource) []resourceDTO {
	out := make([]resourceDTO, 0, len(items))
	for _, item := range items {
		out = append(out, newResourceDTO(item))
	}
	return out
}

func newResourceDTO(item *db.Resource) resourceDTO {
	return resourceDTO{
		ID: item.ID, Name: item.Name, Filename: item.Filename, Size: item.Size,
		MimeType: item.MimeType, Description: item.Description, Path: resourceRelPath(item),
		CreatedAt: item.CreatedAt.UTC().Format(time.RFC3339), UpdatedAt: item.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

// resourceRelPath is the body's path relative to the data directory, with
// forward slashes: what the agents' file and shell tools accept.
func resourceRelPath(item *db.Resource) string {
	return path.Join("resources", item.StoredName)
}

// resourceBaseName keeps only the final component of a client-supplied file
// name, whichever separator it used, and drops control characters.
func resourceBaseName(name string) string {
	name = path.Base(strings.ReplaceAll(strings.TrimSpace(name), "\\", "/"))
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
}

// resourceStoredName is the name under resources/: the server's own unique
// prefix, then as much of the original name as fits, cut on a rune boundary.
func resourceStoredName(filename string) string {
	base := filename
	if len(base) > maxResourceFilename {
		cut := maxResourceFilename
		for cut > 0 && !utf8.RuneStart(base[cut]) {
			cut--
		}
		base = base[:cut]
	}
	return uuid.NewString() + "_" + sanitizeFilename(base)
}

// saveResourceFile streams an upload to bodyPath, refusing a body over the cap
// and leaving nothing behind on any failure.
func saveResourceFile(src multipart.File, bodyPath string) (int64, error) {
	out, err := os.OpenFile(bodyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	n, err := io.Copy(out, io.LimitReader(src, maxResourceUpload+1))
	if err != nil || n > maxResourceUpload {
		os.Remove(bodyPath)
		if err != nil {
			return 0, err
		}
		return 0, &http.MaxBytesError{Limit: maxResourceUpload}
	}
	return n, nil
}

// resourceMimeType prefers what the browser sent, then the file extension.
func resourceMimeType(header *multipart.FileHeader, bodyPath string) string {
	ct := header.Header.Get("Content-Type")
	if ct == "" {
		ct = mime.TypeByExtension(strings.ToLower(filepath.Ext(bodyPath)))
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

// ---------------------------------------------------------------------------
// Agent tools
// ---------------------------------------------------------------------------

// resourceTools are the read-only tools through which agents use the shelf.
func (s *Server) resourceTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolListResources(), s.toolReadResource()}
}

// resourceToolAgents are the agents the resource tools are bound to by default:
// the ones that work a target.
var resourceToolAgents = []string{"worker", "pentest"}

// seedResourceTools puts the resource tools in the tools catalog. SeedTool is
// first-insert-only, so an operator's later rebinding or disabling of either
// tool survives restarts.
func (s *Server) seedResourceTools() {
	for _, t := range s.resourceTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(resourceToolAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[resources] seed %s: %v", t.Name(), err)
		}
	}
}

func (s *Server) toolListResources() actool.CoreTool {
	return roTool("list_resources", "列出用户上传到「资源库」的参考文件（字典、账号清单、接口文档、源码包、授权说明等）。开始猜解、模糊测试或需要业务背景时先查这里，优先使用用户提供的资源而不是自行下载。返回每项的 id、名称、类型、大小、说明和 path（数据目录下的相对路径，可直接用文件/shell 工具打开）。",
		objSchema(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			items, err := s.m.pg.ListResources()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(items) == 0 {
				return actool.Text("资源库为空。"), nil
			}
			return jsonResult(newResourceDTOs(items))
		})
}

func (s *Server) toolReadResource() actool.CoreTool {
	return roTool("read_resource", "读取「资源库」中一个文件的内容（id 来自 list_resources）。文本文件分页返回：offset/length 为字节位置，省略 length 取一页，单次上限 256KiB；next_offset 为 null 表示已读完。二进制文件不返回内容，只给出 path 与类型，请用 shell 工具（file、strings、unzip 等）处理。",
		objSchema(map[string]any{
			"id":     map[string]any{"type": "integer", "description": "资源 id（list_resources 返回）"},
			"offset": map[string]any{"type": "integer", "description": "起始字节位置，省略为 0"},
			"length": map[string]any{"type": "integer", "description": "读取字节数，省略为一页，最大 262144"},
		}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID     json.RawMessage `json:"id"`
				Offset int64           `json:"offset"`
				Length int64           `json:"length"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(a.ID)
			if id <= 0 {
				return actool.Errorf("id 必须是 list_resources 返回的资源 id"), nil
			}
			item, err := s.m.pg.GetResource(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if item == nil {
				return actool.Errorf(fmt.Sprintf("资源 %d 不存在，请先调用 list_resources", id)), nil
			}
			file, err := os.Open(filepath.Join(s.resourceDir(), item.StoredName))
			if err != nil {
				return actool.Errorf(fmt.Sprintf("资源「%s」(%d) 的文件已不在磁盘上", item.Name, id)), nil
			}
			defer file.Close()
			rel := resourceRelPath(item)
			if !resourceIsText(file) {
				kind := item.MimeType
				if kind == "" {
					kind = "binary"
				}
				return actool.Text(fmt.Sprintf("资源「%s」(%s, %d 字节) 是二进制文件，不返回内容。文件路径：%s —— 请用 shell 工具处理（file / strings / unzip / 7z 等）。",
					item.Name, kind, item.Size, rel)), nil
			}
			offset := max(a.Offset, 0)
			// A page shorter than one character could trim to nothing and read
			// as the end of the file, so a requested length has a floor.
			var length int64 = defaultResourcePage
			if a.Length > 0 {
				length = min(max(a.Length, minResourcePage), maxResourcePage)
			}
			if _, err := file.Seek(offset, io.SeekStart); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			buf := make([]byte, length)
			n, err := io.ReadFull(file, buf)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return actool.Errorf(err.Error()), nil
			}
			// Do not cut a multi-byte character in half at the end of a page.
			buf = buf[:n]
			for len(buf) > 0 && !utf8.Valid(buf) {
				buf = buf[:len(buf)-1]
			}
			n = len(buf)
			var next *int64
			if n > 0 && offset+int64(n) < item.Size {
				v := offset + int64(n)
				next = &v
			}
			return jsonResult(map[string]any{
				"id": item.ID, "name": item.Name, "path": rel, "size": item.Size,
				"offset": offset, "length": n, "next_offset": next,
				"content": string(buf),
			})
		})
}

// resourceIsText reports whether the file's beginning is UTF-8 text. A NUL
// byte or an invalid sequence makes it binary.
func resourceIsText(file *os.File) bool {
	buf := make([]byte, resourceSniffLen)
	n, _ := io.ReadFull(file, buf)
	buf = trimIncompleteRune(buf[:n])
	return bytes.IndexByte(buf, 0) < 0 && utf8.Valid(buf)
}

// trimIncompleteRune drops the unfinished multi-byte character, if any, from
// the end of a prefix of a text, so that a Korean or Chinese file still reads
// as text when the prefix happens to end inside one.
func trimIncompleteRune(b []byte) []byte {
	for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			return b
		}
	}
	return b
}
