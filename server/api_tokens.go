package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// API tokens let a script call a few read-only routes without the admin
// password. Named, expiring, revocable tokens follow the API token feature of
// PentAGI (https://github.com/vxcontrol/pentagi, MIT); unlike its signed JWTs
// these are random strings looked up by hash, so revoking one is immediate.

const (
	apiTokenPrefix  = "artex_pat_"
	maxAPITokenDays = 365
	maxAPITokenName = 80

	scopeCI      = "ci"      // gate verdict and SARIF
	scopeReport  = "report"  // ci, plus task reports and the remediation list
	scopeMetrics = "metrics" // Prometheus metrics only
	scopeMCP     = "mcp"     // the read-only MCP server only

	metricsPath   = "/api/metrics"
	mcpServerPath = "/api/mcp-server"
)

const (
	errAPITokenName  = "토큰 이름은 1~80자로 입력해 주세요"
	errAPITokenScope = "토큰 권한이 올바르지 않습니다"
	errAPITokenDays  = "토큰 유효 기간은 1~365일이어야 합니다"
	errAPITokenGone  = "사용 중인 토큰을 찾을 수 없습니다"
	errAPITokenDeny  = "이 API 토큰으로는 호출할 수 없는 경로입니다"
	errExtStore      = "데이터를 읽거나 저장하지 못했습니다"
)

var (
	ciPaths     = regexp.MustCompile(`^/api/(ci/gate|tasks/[0-9]+/sarif)$`)
	reportPaths = regexp.MustCompile(`^/api/(remediations|tasks/[0-9]+/report)$`)
)

// apiTokenAllows is an allowlist: a route added later is closed to API tokens
// until it is named here.
func apiTokenAllows(scope, method, path string) bool {
	if scope == scopeMCP { // JSON-RPC needs POST; every tool behind it only reads
		return path == mcpServerPath
	}
	if method != http.MethodGet {
		return false
	}
	switch scope {
	case scopeCI:
		return ciPaths.MatchString(path)
	case scopeReport:
		return ciPaths.MatchString(path) || reportPaths.MatchString(path)
	case scopeMetrics:
		return path == metricsPath
	}
	return false
}

func hashAPIToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// serveWithAPIToken handles a request that carries an API token. Only the
// Authorization header is accepted: a URL ends up in logs and CI output.
func (s *Server) serveWithAPIToken(w http.ResponseWriter, r *http.Request, tok string, h http.Handler) {
	if r.Header.Get("Authorization") != "Bearer "+tok {
		writeErr(w, http.StatusUnauthorized, authErrTokenInvalid)
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, err := pg.UseAPIToken(r.Context(), hashAPIToken(tok))
	if err != nil {
		log.Printf("[auth] api token lookup: %v", err)
		writeErr(w, http.StatusServiceUnavailable, authErrDataSourceUnavailable)
		return
	}
	if t == nil {
		writeErr(w, http.StatusUnauthorized, authErrTokenInvalid)
		return
	}
	if !apiTokenAllows(t.Scope, r.Method, r.URL.Path) {
		writeErr(w, http.StatusForbidden, errAPITokenDeny)
		return
	}
	h.ServeHTTP(w, r)
}

func (s *Server) listAPITokens(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListAPITokens()
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createAPIToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
		Days  int    `json:"days"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	switch {
	case req.Name == "" || utf8.RuneCountInString(req.Name) > maxAPITokenName:
		writeErr(w, http.StatusBadRequest, errAPITokenName)
		return
	case !slices.Contains([]string{scopeCI, scopeReport, scopeMetrics, scopeMCP}, req.Scope):
		writeErr(w, http.StatusBadRequest, errAPITokenScope)
		return
	case req.Days < 1 || req.Days > maxAPITokenDays:
		writeErr(w, http.StatusBadRequest, errAPITokenDays)
		return
	}
	secret, err := randomToken(40)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, authErrTokenGen)
		return
	}
	tok := apiTokenPrefix + secret
	item, err := pg.CreateAPIToken(req.Name, req.Scope, hashAPIToken(tok), "…"+secret[len(secret)-4:],
		time.Now().AddDate(0, 0, req.Days))
	if err != nil {
		extStoreError(w, err)
		return
	}
	log.Printf("[auth] api token %d created (scope=%s, client=%s)", item.ID, item.Scope, clientLogID(r))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "item": item})
}

func (s *Server) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	ok, err := pg.RevokeAPIToken(id)
	if err != nil {
		extStoreError(w, err)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, errAPITokenGone)
		return
	}
	log.Printf("[auth] api token %d revoked (client=%s)", id, clientLogID(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// extStoreError logs a storage failure and answers without its details.
func extStoreError(w http.ResponseWriter, err error) {
	log.Printf("[extension] store: %v", err)
	writeErr(w, http.StatusInternalServerError, errExtStore)
}
