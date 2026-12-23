package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
)

const (
	errRemediationKey   = "조치 항목을 찾을 수 없습니다"
	errRemediationState = "조치 상태가 올바르지 않습니다"
	errRemediationText  = "담당자는 100자, 메모는 2000자까지 입력할 수 있습니다"
	errRemediationDue   = "기한은 YYYY-MM-DD 형식이어야 합니다"
	errGateTask         = "task 에 작업 번호를 지정해 주세요"
	errGatePolicy       = "fail_on 은 critical, high, medium, low 중 하나, max 는 0 이상의 정수여야 합니다"
)

type remediationItem struct {
	remediation.Group
	State    string `json:"state"`
	Assignee string `json:"assignee"`
	DueOn    string `json:"due_on"`
	Note     string `json:"note"`
}

// remediationInputs loads findings (all, or one task's) with their retest verdicts.
func remediationInputs(pg *db.DB, task string) ([]*db.DBFinding, map[int64]string, error) {
	findings, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: task}, nil)
	if err != nil {
		return nil, nil, err
	}
	retests, err := pg.LatestRetestVerdicts()
	return findings, retests, err
}

// listRemediations handles GET /api/remediations[?task=<id>].
func (s *Server) listRemediations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	task := r.URL.Query().Get("task")
	if task != "" && !isTaskNumber(task) {
		writeErr(w, http.StatusBadRequest, errGateTask)
		return
	}
	findings, retests, err := remediationInputs(pg, task)
	if err != nil {
		extStoreError(w, err)
		return
	}
	states, err := pg.ListRemediationStates()
	if err != nil {
		extStoreError(w, err)
		return
	}
	intel, err := remediationIntel(pg)
	if err != nil {
		extStoreError(w, err)
		return
	}
	items := []remediationItem{}
	for _, g := range remediation.Build(findings, retests, intel) {
		it := remediationItem{Group: g, State: "todo"}
		if st, ok := states[g.Key]; ok {
			it.State, it.Assignee, it.DueOn, it.Note = st.State, st.Assignee, st.DueOn, st.Note
		}
		items = append(items, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// saveRemediation handles PUT /api/remediations. It records the work on a fix
// and never touches the findings: closing those needs a retest or a person.
func (s *Server) saveRemediation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var st db.RemediationState
	if err := decode(r, &st); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	st.Assignee, st.Note = strings.TrimSpace(st.Assignee), strings.TrimSpace(st.Note)
	switch st.State {
	case "todo", "doing", "verify", "done":
	default:
		writeErr(w, http.StatusBadRequest, errRemediationState)
		return
	}
	if utf8.RuneCountInString(st.Assignee) > 100 || utf8.RuneCountInString(st.Note) > 2000 {
		writeErr(w, http.StatusBadRequest, errRemediationText)
		return
	}
	if st.DueOn != "" {
		if _, err := time.Parse(time.DateOnly, st.DueOn); err != nil {
			writeErr(w, http.StatusBadRequest, errRemediationDue)
			return
		}
	}
	findings, retests, err := remediationInputs(pg, "")
	if err != nil {
		extStoreError(w, err)
		return
	}
	known := false
	for _, g := range remediation.Build(findings, retests, nil) {
		known = known || g.Key == st.Key
	}
	if !known {
		writeErr(w, http.StatusNotFound, errRemediationKey)
		return
	}
	if err := pg.SaveRemediationState(st); err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ciGate handles GET /api/ci/gate?task=<id>&fail_on=high&max=0&verified=1.
// With strict=1 the verdict is also the HTTP status (200 pass, 422 fail,
// 409 incomplete), so `curl --fail` alone can stop a pipeline.
func (s *Server) ciGate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	// The active task is a UI notion; a pipeline must name the scan it trusts.
	if !isTaskNumber(q.Get("task")) {
		writeErr(w, http.StatusBadRequest, errGateTask)
		return
	}
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeErr(w, http.StatusNotFound, errReportTaskNotFound)
		return
	}
	policy := remediation.GatePolicy{FailOn: q.Get("fail_on"), VerifiedOnly: q.Get("verified") == "1"}
	if policy.FailOn == "" {
		policy.FailOn = db.SeverityHigh
	}
	var err error
	if v := q.Get("max"); v != "" {
		policy.Max, err = strconv.Atoi(v)
	}
	if err != nil || policy.Max < 0 || !db.ValidSeverity(policy.FailOn) {
		writeErr(w, http.StatusBadRequest, errGatePolicy)
		return
	}
	findings, retests, err := remediationInputs(pg, t.ID)
	if err != nil {
		extStoreError(w, err)
		return
	}
	status := s.resolvedTaskStatus(t)
	res := remediation.Evaluate(findings, retests, status == "done", policy)
	code := http.StatusOK
	if q.Get("strict") == "1" {
		switch res.Verdict {
		case remediation.GateFail:
			code = http.StatusUnprocessableEntity
		case remediation.GateIncomplete:
			code = http.StatusConflict
		}
	}
	writeJSON(w, code, struct {
		TaskID     string `json:"task_id"`
		TaskStatus string `json:"task_status"`
		remediation.GateResult
	}{t.ID, status, res})
}

func isTaskNumber(v string) bool {
	n, err := strconv.ParseInt(v, 10, 64)
	return err == nil && n > 0
}
