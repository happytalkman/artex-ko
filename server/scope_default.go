package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

const (
	errScopePatternInvalid = "도메인, IP, CIDR 형식만 쓸 수 있습니다(와일드카드와 URL 은 쓸 수 없습니다): "
	errScopeDefaultEmpty   = "기본 범위를 켜려면 허용 대상이나 제외 대상을 하나 이상 입력해야 합니다"
)

// writeScopeErr answers 400 for operator input and 500 for anything else.
func writeScopeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrScopePattern) {
		writeErr(w, http.StatusBadRequest, errScopePatternInvalid+err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

// updateTaskScopeExclude replaces the targets a task may never reach while its
// scope is enforced. Like the switch, it applies from the next tool call.
func (s *Server) updateTaskScopeExclude(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, errAssetStoreDisabled)
		return
	}
	var request struct {
		Exclude *[]string `json:"exclude"`
	}
	if err := decode(r, &request); err != nil || request.Exclude == nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	exclude, err := as.SetTaskScopeExclude(id, *request.Exclude)
	if err != nil {
		writeScopeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exclude": exclude})
}

// getScopeDefault returns the authorization scope new tasks start with.
func (s *Server) getScopeDefault(w http.ResponseWriter, _ *http.Request) {
	sd, err := s.m.PG().GetScopeDefault()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sd)
}

// putScopeDefault replaces it. Tasks that already exist keep their own scope.
func (s *Server) putScopeDefault(w http.ResponseWriter, r *http.Request) {
	var sd db.ScopeDefault
	if err := decode(r, &sd); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	allow, err := db.NormalizeScopePatterns(sd.Allow)
	if err != nil {
		writeScopeErr(w, err)
		return
	}
	exclude, err := db.NormalizeScopePatterns(sd.Exclude)
	if err != nil {
		writeScopeErr(w, err)
		return
	}
	if sd.Enabled && len(allow) == 0 && len(exclude) == 0 {
		writeErr(w, http.StatusBadRequest, errScopeDefaultEmpty)
		return
	}
	saved, err := s.m.PG().SetScopeDefault(db.ScopeDefault{Enabled: sd.Enabled, Allow: allow, Exclude: exclude})
	if err != nil {
		writeScopeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}
