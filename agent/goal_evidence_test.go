package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCheckGoalEvidence(t *testing.T) {
	node := func(kind, state, payload string) *db.Node {
		return &db.Node{ID: 1, Kind: kind, State: state, Payload: json.RawMessage(payload)}
	}
	observed := `{"summary":"로그인 페이지에 입력 폼이 존재함","evidence":"curl … 200 OK","confidence":"observed"}`
	fact := node(db.KindFact, "confirmed", observed)
	finding := node(db.KindFinding, "confirmed", `{"summary":"SQLi","evidence":{"poc":"' OR 1=1--"}}`)
	for _, c := range []struct {
		name, vulnclass, outcome string
		node                     *db.Node
		refuted, active, ok      bool
	}{
		{"vulnerability goal on a bare fact", "SQLi", db.GoalAchieved, fact, false, false, false},
		{"vulnerability goal on a finding", "SQLi", db.GoalAchieved, finding, false, true, true},
		{"refuted finding", "SQLi", db.GoalAchieved, finding, true, false, false},
		{"refuted finding on another goal", "", db.GoalAchieved, finding, true, false, false},
		{"dismissed finding", "SQLi", db.GoalAchieved, node(db.KindFinding, "dismissed", `{}`), false, false, false},
		{"other goal on a fact", "", db.GoalAchieved, fact, false, true, true},
		{"other goal on an inference", "", db.GoalAchieved, node(db.KindFact, "confirmed", `{"evidence":"x","confidence":"inferred"}`), false, false, false},
		{"task root", "", db.GoalAchieved, node(db.KindFact, "origin", `{}`), false, false, false},
		{"not found after testing", "SQLi", db.GoalNotFound, fact, false, false, true},
		{"not found while testing", "SQLi", db.GoalNotFound, fact, false, true, false},
		{"not found without output", "SQLi", db.GoalNotFound, node(db.KindFact, "confirmed", `{"summary":"x"}`), false, false, false},
		{"not found citing a finding", "SQLi", db.GoalNotFound, finding, false, false, false},
	} {
		if why := checkGoalEvidence(c.vulnclass, c.outcome, c.node, c.refuted, c.active); (why == "") != c.ok {
			t.Errorf("%s: refusal %q, want accepted=%v", c.name, why, c.ok)
		}
	}
}
