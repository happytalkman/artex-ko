package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/roe"
)

const (
	errScopeWindowInvalid = "허용 시간대 형식이 올바르지 않습니다(시작·종료 시각은 HH:MM, 종료일은 시작일 이후): "
	errScopeCheckEmpty    = "확인할 도메인, IP, CIDR 또는 명령을 입력하세요"
	errScopeCheckNone     = "입력에서 네트워크 대상을 찾지 못했습니다"
)

// scopeClassNames are the verdicts of the scope check as the API reports them.
var scopeClassNames = map[roe.Class]string{
	roe.Allowed: "allowed", roe.Denied: "denied", roe.Excluded: "excluded", roe.Ignored: "ignored",
}

// updateTaskScopeWindow replaces the time during which a task may reach its
// targets while its scope is enforced. It applies from the next tool call.
func (s *Server) updateTaskScopeWindow(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scopeTask(w, r)
	if !ok {
		return
	}
	var window roe.Window
	if err := decode(r, &window); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	saved, err := s.m.Assets().SetTaskScopeWindow(id, window)
	if errors.Is(err, roe.ErrWindow) {
		writeErr(w, http.StatusBadRequest, errScopeWindowInvalid+err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"window": saved, "window_open": saved.Open(time.Now())})
}

// checkTaskScope reports how the task's scope judges the destinations named in
// a target list or a command, without running anything. It answers for the scope
// as registered even while enforcement is off, so it can be checked beforehand.
func (s *Server) checkTaskScope(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scopeTask(w, r)
	if !ok {
		return
	}
	var request struct {
		Input string `json:"input"`
	}
	if err := decode(r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(request.Input) == "" {
		writeErr(w, http.StatusBadRequest, errScopeCheckEmpty)
		return
	}
	policy, err := s.m.Assets().TaskScopePreview(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// WebFetch is the reading under which bare names and addresses always count.
	raw, _ := json.Marshal(map[string]string{"url": request.Input})
	results := []map[string]string{}
	for _, dest := range roe.Destinations("WebFetch", raw) {
		results = append(results, map[string]string{"target": dest, "verdict": scopeClassNames[policy.Classify(dest)]})
	}
	if len(results) == 0 {
		writeErr(w, http.StatusBadRequest, errScopeCheckNone)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"results": results, "enforced": policy.Enforce, "basis": policy.Basis, "window_open": policy.Window.Open(time.Now()),
	})
}

// scopeTask resolves the task of a scope request, answering the request itself
// when the task or the asset store is missing.
func (s *Server) scopeTask(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return 0, false
	}
	if s.m.Assets() == nil {
		writeErr(w, http.StatusServiceUnavailable, errAssetStoreDisabled)
		return 0, false
	}
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	return id, true
}
