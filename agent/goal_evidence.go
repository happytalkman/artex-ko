package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// goalEvidenceNote states what prove_goal accepts. It is appended when tools are
// assembled, so a description edited in the UI still carries it.
const goalEvidenceNote = "\n★证据门槛（不满足会被拒绝）：带 vulnclass 的目标，达成证据必须是已登记且未被判为误报的【漏洞节点】(finding_node_id)；「页面存在」「有输入框」「返回 404」之类的事实不算。" +
	"事实已能证实漏洞但尚未登记 → 先 report_finding 再来证明。若该方向已充分测试、确认没有此类漏洞 → 传 outcome=not_found，以有证据的 observed 事实为依据，且此时不得还有 open/running 意图；结果会如实显示为「未发现」，不算找到漏洞。"

// checkGoalEvidence returns why the evidence cannot close the goal, or "".
func checkGoalEvidence(vulnclass, outcome string, evidence *db.Node, refuted, activeIntents bool) string {
	var p struct {
		Evidence   string `json:"evidence"`
		Confidence string `json:"confidence"`
	}
	// The evidence of a finding node may be an object; only a fact's text matters here.
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(evidence.Payload, &raw)
	_ = json.Unmarshal(raw["evidence"], &p.Evidence)
	_ = json.Unmarshal(raw["confidence"], &p.Confidence)

	if evidence.State == "dismissed" {
		return "该证据节点已被否决，不能证明目标"
	}
	if evidence.Kind == db.KindFact {
		if evidence.State == "origin" {
			return "任务起点不是证据，请选择探索中得到的事实或漏洞"
		}
		if p.Confidence == "inferred" {
			return "该事实只是推断(confidence=inferred)，不能证明目标；先派意图复核，取得直接观察到的证据"
		}
	}
	if outcome == db.GoalNotFound {
		switch {
		case evidence.Kind != db.KindFact:
			return "outcome=not_found 须以事实为依据；已有漏洞节点时应使用 outcome=achieved"
		case strings.TrimSpace(p.Evidence) == "":
			return "outcome=not_found 的依据事实没有 evidence，无法说明确实测试过；请选择带有实际测试输出的事实"
		case activeIntents:
			return "仍有 open/running 意图，不能断定未发现；等它们结束后再判定"
		}
		return ""
	}
	if evidence.Kind == db.KindFinding {
		if refuted {
			return "该漏洞已被判为误报，不能证明目标；请另寻证据"
		}
		return ""
	}
	if strings.TrimSpace(vulnclass) != "" {
		return fmt.Sprintf("目标要求找到漏洞(vulnclass=%s)，事实节点不能证明它达成。若该事实已证实漏洞，先用 report_finding 登记，再以返回的 finding_node_id 证明；证据还不够则派意图去验证；若已充分测试且确无此类漏洞，传 outcome=not_found", vulnclass)
	}
	return ""
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
			"outcome": map[string]any{"type": "string", "enum": []string{db.GoalAchieved, db.GoalNotFound},
				"description": "achieved（默认）=目标已达成；not_found=已充分测试，确认没有该漏洞"},
		}, "goal_id", "evidence_id", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
				Outcome    string          `json:"outcome"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason 必填：说明该证据为什么满足目标，会原样展示给用户"), nil
			}
			outcome := strings.TrimSpace(a.Outcome)
			if outcome == "" {
				outcome = db.GoalAchieved
			}
			if outcome != db.GoalAchieved && outcome != db.GoalNotFound {
				return actool.Errorf("outcome 只能是 achieved 或 not_found"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id 必须是本任务的目标节点（关联任务目标只读）"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"), nil
			}
			var gp struct {
				VulnClass string `json:"vulnclass"`
			}
			_ = json.Unmarshal(goalNode.Payload, &gp)
			refuted, err := t.ts.FindingNodeRefuted(ev)
			if err != nil {
				return actool.Errorf("读取漏洞判定失败，目标未标记：" + err.Error()), nil
			}
			active, err := t.ts.HasActiveIntent()
			if err != nil {
				return actool.Errorf("读取意图状态失败，目标未标记：" + err.Error()), nil
			}
			if why := checkGoalEvidence(gp.VulnClass, outcome, evidenceNode, refuted, active); why != "" {
				return actool.Errorf(fmt.Sprintf("goal %d 未标记：%s", goal, why)), nil
			}
			err = t.ts.ProveGoal(goal, db.GoalProof{Outcome: outcome, EvidenceID: ev, Reason: reason})
			if errors.Is(err, db.ErrGoalAlreadyAchieved) {
				return actool.Errorf(fmt.Sprintf("goal %d 已达成，不能改判为 not_found", goal)), nil
			}
			if err != nil {
				return actool.Errorf("标记目标失败：" + err.Error()), nil
			}
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met (%s)；本任务所有目标均已判定，任务自动完成", goal, outcome)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met (%s)", goal, outcome)), nil
		})
}
