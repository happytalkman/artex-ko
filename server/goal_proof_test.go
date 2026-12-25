package server

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type goalList struct {
	Goals []GoalDTO `json:"goals"`
}

func (e *parityEnv) goal(id int64) GoalDTO {
	e.Helper()
	var out goalList
	if err := json.Unmarshal([]byte(e.call(e.admin, "GET", "/api/tasks/"+e.task.ID+"/goals", "", 200)), &out); err != nil {
		e.Fatal(err)
	}
	for _, g := range out.Goals {
		if g.ID == strconv.FormatInt(id, 10) {
			return g
		}
	}
	e.Fatalf("goal %d not listed", id)
	return GoalDTO{}
}

// A vulnerability goal closes only on a finding, and reopens when that finding
// is refuted, by the verifier or by a person.
func TestGoalNeedsStandingFinding(t *testing.T) {
	e := newParityEnv(t)
	ctx := context.Background()
	es := e.task.Store
	taskID, _ := strconv.ParseInt(e.task.ID, 10, 64)
	goal, err := es.AddGoal(map[string]any{"text": "SQL 인젝션 확보", "vulnclass": "SQLi"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	other, err := es.AddGoal(map[string]any{"text": "XSS 확보", "vulnclass": "XSS"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	fact, err := es.AddNode(db.KindFact, map[string]any{"summary": "로그인 폼 | 확인", "evidence": "200 OK", "confidence": "observed"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tsx := agent.NewToolSet(es, "planner")
	tsx.SetTaskID(taskID)
	prove := workflowTool(t, tsx.PlannerTools(), "prove_goal")

	args := map[string]any{"goal_id": goal, "evidence_id": fact, "reason": "폼이 있음"}
	if msg := workflowCall(t, ctx, prove, args, true); !strings.Contains(msg, "report_finding") {
		t.Fatalf("refusal does not say what to do: %s", msg)
	}
	if g := e.goal(goal); g.State != "open" || g.Basis != "" || g.Evidence != nil {
		t.Fatalf("refused goal changed: %+v", g)
	}

	rec, err := es.RecordFinding(ctx, db.RecordFindingInput{TaskID: taskID, VulnClass: "SQLi", Name: "로그인 SQLi", Severity: "high",
		Summary: "http://t.example/login 인증 우회", Evidence: "' OR 1=1--", Worker: "work#1"})
	if err != nil {
		t.Fatal(err)
	}
	args["evidence_id"], args["reason"] = rec.NodeID, ""
	workflowCall(t, ctx, prove, args, true) // a judgement needs a reason
	args["reason"] = "인증 우회 재현"
	workflowCall(t, ctx, prove, args, false)
	g := e.goal(goal)
	if g.State != "met" || g.Basis != db.GoalBasisUnverified || g.Reason != "인증 우회 재현" || g.Evidence.FindingID != strconv.FormatInt(rec.FindingID, 10) {
		t.Fatalf("met goal = %+v", g)
	}
	args["evidence_id"], args["outcome"] = fact, db.GoalNotFound
	workflowCall(t, ctx, prove, args, true) // an achieved goal is not downgraded
	delete(args, "outcome")

	// The other goal was tested and nothing was found: closed, but never as a success.
	workflowCall(t, ctx, prove, map[string]any{"goal_id": other, "evidence_id": fact, "reason": "모든 입력 점검", "outcome": db.GoalNotFound}, false)
	if g := e.goal(other); g.State != "met" || g.Basis != db.GoalBasisNotFound {
		t.Fatalf("not_found goal = %+v", g)
	}
	md := e.call(e.admin, "GET", "/api/tasks/"+e.task.ID+"/report?format=md", "", 200)
	for _, want := range []string{"## 목표별 결과", "달성 (취약점 미검증)", "점검했으나 발견 없음", `로그인 폼 \| 확인`} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}

	verify := func(verdict string) (reopened int64) {
		t.Helper()
		n, reopened, err := es.RecordFindingVerification(rec.FindingID, verdict, "근거")
		if err != nil || n != 1 {
			t.Fatalf("verify %s: n=%d err=%v", verdict, n, err)
		}
		return reopened
	}
	if verify(db.VerifyVerified) != 0 || e.goal(goal).Basis != db.GoalBasisVerified {
		t.Fatal("a verified finding must keep its goal and show as verified")
	}
	if verify(db.VerifyFalsePositive) != 1 {
		t.Fatal("a refuted finding must reopen its goal")
	}
	if g := e.goal(goal); g.State != "open" || g.Reason != "" || g.Evidence != nil {
		t.Fatalf("reopened goal = %+v", g)
	}
	if e.goal(other).State != "met" {
		t.Fatal("an unrelated goal was reopened")
	}
	args["evidence_id"] = rec.NodeID
	workflowCall(t, ctx, prove, args, true)

	// A person's confirmation overrules the verifier; their false_positive reopens.
	patch := func(status string) {
		e.call(e.admin, "PATCH", "/api/exploration/findings/"+strconv.FormatInt(rec.FindingID, 10), `{"status":"`+status+`"}`, 200)
	}
	patch("confirmed")
	workflowCall(t, ctx, prove, args, false)
	if g := e.goal(goal); g.Basis != db.GoalBasisVerified {
		t.Fatalf("confirmed finding: %+v", g)
	}
	patch("false_positive")
	if g := e.goal(goal); g.State != "open" {
		t.Fatalf("goal kept a finding a person refuted: %+v", g)
	}
}

// Goals met before proofs were kept are shown for what they rest on, and editing
// a met goal puts it back up for judgement only when the wording changes.
func TestGoalReviewLegacyAndEdit(t *testing.T) {
	e := newParityEnv(t)
	es := e.task.Store
	fact, err := es.AddNode(db.KindFact, map[string]any{"summary": "/admin 404"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	add := func(payload map[string]any) int64 {
		id, err := es.AddGoal(payload, "goals")
		if err != nil {
			t.Fatal(err)
		}
		if err := es.Link(fact, db.RelProves, id); err != nil {
			t.Fatal(err)
		}
		if err := es.SetNodeState(id, "met"); err != nil {
			t.Fatal(err)
		}
		return id
	}
	vuln := add(map[string]any{"text": "접근제어 결함 확보", "vulnclass": "AccessControl"})
	plain := add(map[string]any{"text": "호스트 확인"})
	if g := e.goal(vuln); g.Basis != db.GoalBasisUnsupported || g.Evidence == nil || g.Evidence.Summary != "/admin 404" {
		t.Fatalf("legacy vulnerability goal = %+v", g)
	}
	if g := e.goal(plain); g.Basis != db.GoalBasisFact {
		t.Fatalf("legacy plain goal = %+v", g)
	}
	if err := es.UpdateGoalPayload(vuln, "접근제어 결함 확보", "AccessControl"); err != nil || e.goal(vuln).State != "met" {
		t.Fatalf("saving a goal unchanged must keep it met (err=%v)", err)
	}
	if err := es.UpdateGoalPayload(vuln, "관리자 접근 확보", "AccessControl"); err != nil || e.goal(vuln).State != "open" {
		t.Fatalf("a reworded goal must be judged again (err=%v)", err)
	}
	if err := es.UpdateGoalPayload(fact, "x", ""); err == nil {
		t.Fatal("a fact was edited as a goal")
	}
}

// An older database gains discover_endpoints' worker binding once, while a later
// operator unbind survives because the flag stays true.
func TestSeedDiscoverEndpointsTool(t *testing.T) {
	e := newParityEnv(t)
	// Simulate a database that predates the tool: the row exists, but the flag does
	// not, so the migration has not run yet.
	e.s.seedDiscoverEndpointsTool()
	var agents []string
	if err := e.s.m.pg.QueryRow(`SELECT agents FROM tools WHERE key='discover_endpoints'`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(agents, "worker") {
		t.Errorf("worker binding missing: %v", agents)
	}
	// An operator's later unbind must survive the next startup.
	if err := e.s.m.pg.RemoveAgentFromTool("worker", "discover_endpoints"); err != nil {
		t.Fatal(err)
	}
	e.s.seedDiscoverEndpointsTool()
	if err := e.s.m.pg.QueryRow(`SELECT agents FROM tools WHERE key='discover_endpoints'`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(agents, "worker") {
		t.Errorf("an operator unbind was overridden: %v", agents)
	}
}

func TestSeedGoalOutcomeTool(t *testing.T) {
	e := newParityEnv(t)
	pg := e.s.m.pg
	var before []byte
	var desc string
	if err := pg.QueryRow(`SELECT schema, description FROM tools WHERE key='prove_goal'`).Scan(&before, &desc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`UPDATE tools SET schema=$1::jsonb, description=$2 WHERE key='prove_goal'`, string(before), desc)
	})
	if _, err := pg.Exec(`UPDATE tools SET schema=schema #- '{properties,outcome}', description='custom' WHERE key='prove_goal'`); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("goal_outcome_tool_v1", ""); err != nil {
		t.Fatal(err)
	}
	e.s.seedGoalOutcomeTool()
	var has bool
	if err := pg.QueryRow(`SELECT schema->'properties' ? 'outcome', description FROM tools WHERE key='prove_goal'`).Scan(&has, &desc); err != nil || !has || desc != "custom" {
		t.Fatalf("outcome=%v description=%q err=%v", has, desc, err)
	}
}
