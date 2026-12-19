package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/roe"
)

// roeDefaultKey is the settings-KV key holding the operator's default engagement
// scope (a whole plan/roe.json document). New tasks created without an inline
// `roe` inherit it (see createTask), so "attack only authorized targets" holds by
// default once an operator curates the scope on the /scope management page.
// Ported concept: Decepticon's engagement RoE (Apache-2.0).
const roeDefaultKey = "roe_default"

// registerROE mounts the RoE/scope management API. All routes sit on the
// JWT-protected mux (see wiring in server.go), so they require a valid token.
func (s *Server) registerROE(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/roe", s.getROE)
	mux.HandleFunc("PUT /api/roe", s.putROE)
	mux.HandleFunc("POST /api/roe/check", s.checkROE)
}

// roeStatus is the shared view model: the stored doc plus its fail-closed state.
func roeStatus(doc string) map[string]any {
	enf := roe.FromJSON([]byte(doc))
	return map[string]any{
		"doc":            doc,
		"configured":     enf.Configured(),
		"in_scope_count": len(enf.InScope),
		"summary":        enf.Summarize(),
	}
}

func (s *Server) getROE(w http.ResponseWriter, r *http.Request) {
	doc, _, err := s.m.pg.GetSetting(roeDefaultKey)
	if err != nil {
		writeErr(w, 500, "기본 RoE 범위를 불러오지 못했습니다")
		return
	}
	writeJSON(w, 200, roeStatus(doc))
}

func (s *Server) putROE(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Doc json.RawMessage `json:"doc"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "요청 본문 형식이 올바르지 않습니다")
		return
	}
	docStr := strings.TrimSpace(string(body.Doc))
	// Empty / null clears the default (back to the old no-gate behavior).
	if docStr == "" || docStr == "null" {
		if err := s.m.pg.SetSetting(roeDefaultKey, ""); err != nil {
			writeErr(w, 500, "기본 RoE 범위를 저장하지 못했습니다")
			return
		}
		writeJSON(w, 200, roeStatus(""))
		return
	}
	// Must be a JSON object; a malformed doc is rejected rather than silently
	// stored as an unconfigured (fail-closed) ruleset the operator can't see.
	var probe map[string]any
	if json.Unmarshal(body.Doc, &probe) != nil {
		writeErr(w, 400, "JSON 형식이 올바르지 않습니다: machine_enforcement 를 포함한 객체여야 합니다")
		return
	}
	if err := s.m.pg.SetSetting(roeDefaultKey, docStr); err != nil {
		writeErr(w, 500, "기본 RoE 범위를 저장하지 못했습니다")
		return
	}
	writeJSON(w, 200, roeStatus(docStr))
}

func (s *Server) checkROE(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target  string `json:"target"`
		Command string `json:"command"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "요청 본문 형식이 올바르지 않습니다")
		return
	}
	doc, _, err := s.m.pg.GetSetting(roeDefaultKey)
	if err != nil {
		writeErr(w, 500, "기본 RoE 범위를 불러오지 못했습니다")
		return
	}
	enf := roe.FromJSON([]byte(doc))
	resp := map[string]any{"configured": enf.Configured()}
	if t := strings.TrimSpace(body.Target); t != "" {
		d := enf.EvaluateTarget(t)
		resp["target"] = map[string]any{"input": t, "allowed": d.Allowed, "reason": d.Reason}
	}
	if c := strings.TrimSpace(body.Command); c != "" {
		d := enf.EvaluateCommand(c)
		resp["command"] = map[string]any{"input": c, "allowed": d.Allowed, "reason": d.Reason}
	}
	writeJSON(w, 200, resp)
}
