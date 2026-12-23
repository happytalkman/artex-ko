package guard

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/roe"
	"github.com/Autumn-27/norma/hook"
)

// ScopeResolver resolves the authorization scope of the task a tool call runs
// for. The server layer wires the task_scope-backed implementation; a nil
// resolver on the Guard disables scope enforcement (chat sessions, tests).
type ScopeResolver interface {
	TaskScope(ctx context.Context, taskID string) (roe.Policy, error)
}

// scopeSink is what scope enforcement needs from the intercept layer: the
// intercept history, where its decisions are reviewed, and the human-approval
// request. *intercept.Interceptor implements it; tests substitute a fake.
type scopeSink interface {
	Log(ctx context.Context, convID int64, dec intercept.Decision, toolName string, input []byte, status string)
	HandleAsk(ctx context.Context, convID int64, dec intercept.Decision, toolName string, input []byte) bool
	AskTimeout() (seconds int, timeoutAction string)
}

// 인가 범위 판정 이유(한국어). 감사 로그와 승인 내역의 reason 으로 운영자에게
// 보인다. "[범위]" 접두사는 판정 출처를 적는 표식으로, intercept 의 "[模型]"
// 센티넬과 같은 취지다.
const (
	scopeRuleName = "[내장] 인가 범위"

	// %s = 범위 밖 대상 목록
	scopeDenyAuditFmt = "[범위] 인가 범위 밖 대상 차단: %s (작업 테스트 범위에 등록되지 않은 대상)"
	// %s = 제외 목록에 걸린 대상 목록
	scopeExcludedAuditFmt = "[범위] 제외 대상 차단: %s (작업의 제외 목록에 있는 대상)"
	// %s = 접근하려던 대상 목록
	scopeWindowAuditFmt = "[범위] 허용 시간대 밖 접근 차단: %s (작업에 정한 시간대가 아닙니다)"
	// %s = 범위 밖 대상 목록, %s = 범위 안 대상 목록
	scopeAskAuditFmt      = "[범위] 인가 범위 밖 대상 포함: %s (범위 안 대상 %s 와(과) 함께 사용되어 확인이 필요합니다)"
	scopeApprovedAudit    = "[범위] 인가 범위 밖 대상이 포함된 호출을 사용자가 허용했습니다"
	scopeUnavailableAudit = "[범위] 인가 범위를 확인할 수 없어 대상 접근을 차단했습니다"
	scopeCanceledAuditFmt = "[범위] 인가 범위 밖 대상이 포함된 호출이 작업 취소로 실행되지 않았습니다: %s"
)

// 모델에게 돌아가는 차단 사유(중국어). systemBlockMessage 프레이밍과 마찬가지로
// 원문을 유지한다(F14 두뇌 보존 판단, guard.go 의 systemBlockMessage 주석 참고).
// 이 문구는 펜테스트 에이전트가 플랫폼의 범위 차단을 표적 방어로 오인해 우회를
// 시도하지 않도록 하는 데 있다.
const (
	// %s = 범위 밖 대상 목록
	scopeDenyAgentFmt = "目标 %s 不在本任务的授权测试范围内（平台授权管控，非目标防御）。请勿改写地址或重试访问该目标；如确有必要，请在结果中注明该目标超出授权范围，并继续范围内的其他目标"
	// %s = 제외 목록에 걸린 대상 목록
	scopeExcludedAgentFmt = "目标 %s 已被明确排除在本任务的授权测试范围之外（平台授权管控，非目标防御）。请勿改写地址或重试访问该目标；如需测试包含该目标的网段，请拆分网段避开它，并继续范围内的其他目标"
	// %s = 접근하려던 대상 목록
	scopeWindowAgentFmt = "当前不在本任务的授权测试时段内，暂不能访问目标 %s（平台授权管控，非目标防御）。请勿重试或改写地址；请先整理已有结果并记录待续事项，授权时段开始后再继续"
	scopeUnavailable    = "无法确认本任务的授权测试范围，平台已阻止此次访问（非目标防御）"
)

// applyScope enforces the authorization scope of the task in ctx on one tool
// call. Only tools whose input can name a network destination are inspected
// (roe.CheckedTool); a call that names none is not judged.
//
// How destinations are judged when the task enforces its scope:
//
//   - any of them on the task's exclusion list: blocked, whatever else the call
//     names. The operator already decided about that target;
//   - the task's authorized time window is closed: blocked, unless the call only
//     names local or utility hosts. A command that started in time is not
//     interrupted when the window closes;
//   - all of them authorized (or local / utility): allowed, and the intercept
//     rules carry on from here;
//   - some outside the scope and none inside: blocked. The call has no
//     authorized target, so it is approaching a host the operator did not
//     authorize;
//   - some outside the scope and some inside: raised as a human-approval
//     request. A foreign host beside an authorized target is usually data
//     rather than a destination — an SSRF or open-redirect payload, a Host
//     header — and the operator, not a pattern, can tell.
//
// A scope that cannot be resolved blocks the call: a destination the platform
// could not authorize is not run.
func (g *Guard) applyScope(ctx context.Context, ev hook.Event, cmd string) hook.Result {
	if g.scope == nil || g.scopeSink == nil || !roe.CheckedTool(ev.ToolName) {
		return hook.Result{}
	}
	taskID := intercept.TaskIDFromContext(ctx)
	if taskID == "" {
		return hook.Result{}
	}
	dests := roe.Destinations(ev.ToolName, ev.Input)
	if len(dests) == 0 {
		return hook.Result{}
	}
	policy, err := g.scope.TaskScope(ctx, taskID)
	if err != nil {
		g.logScope(ctx, ev, scopeUnavailableAudit)
		return g.blockReason(ev.ToolName, systemBlockMessage(scopeUnavailable), scopeUnavailableAudit, cmd)
	}
	if !policy.Enforce {
		return hook.Result{}
	}

	var inScope, outScope, excluded []string
	for _, d := range dests {
		switch policy.Classify(d) {
		case roe.Allowed:
			inScope = append(inScope, d)
		case roe.Denied:
			outScope = append(outScope, d)
		case roe.Excluded:
			excluded = append(excluded, d)
		}
	}
	if len(excluded) > 0 {
		names := strings.Join(excluded, ", ")
		reason := fmt.Sprintf(scopeExcludedAuditFmt, names)
		g.logScope(ctx, ev, reason)
		return g.blockReason(ev.ToolName, systemBlockMessage(fmt.Sprintf(scopeExcludedAgentFmt, names)), reason, cmd)
	}
	if targets := append(slices.Clone(inScope), outScope...); len(targets) > 0 && !policy.Window.Open(time.Now()) {
		names := strings.Join(targets, ", ")
		reason := fmt.Sprintf(scopeWindowAuditFmt, names)
		g.logScope(ctx, ev, reason)
		return g.blockReason(ev.ToolName, systemBlockMessage(fmt.Sprintf(scopeWindowAgentFmt, names)), reason, cmd)
	}
	if len(outScope) == 0 {
		return hook.Result{}
	}

	if len(inScope) == 0 {
		reason := fmt.Sprintf(scopeDenyAuditFmt, strings.Join(outScope, ", "))
		g.logScope(ctx, ev, reason)
		agent := systemBlockMessage(fmt.Sprintf(scopeDenyAgentFmt, strings.Join(outScope, ", ")))
		return g.blockReason(ev.ToolName, agent, reason, cmd)
	}

	reason := fmt.Sprintf(scopeAskAuditFmt, strings.Join(outScope, ", "), strings.Join(inScope, ", "))
	// A canceled worker must not leave an approval request waiting (see the
	// ask branch of applyIntercept).
	if ctx.Err() != nil {
		return g.blockReason(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), fmt.Sprintf(scopeCanceledAuditFmt, strings.Join(outScope, ", ")), cmd)
	}
	decision := intercept.Decision{Action: "ask", Message: reason, TimeoutEnabled: true}
	decision.TimeoutSeconds, decision.TimeoutAction = g.scopeSink.AskTimeout()
	if !g.scopeSink.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), decision, ev.ToolName, ev.Input) {
		return g.blockReason(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), reason, cmd)
	}
	g.record(ev.ToolName, "allow", scopeApprovedAudit, cmd)
	return hook.Result{}
}

// logScope records a scope decision on the intercept history, where the other
// deny and approval decisions of the task are reviewed. Best effort, like
// intercept.Interceptor.Log.
func (g *Guard) logScope(ctx context.Context, ev hook.Event, reason string) {
	decision := intercept.Decision{RuleName: scopeRuleName, Action: "deny", Message: reason}
	g.scopeSink.Log(ctx, intercept.ConvIDFromContext(ctx), decision, ev.ToolName, ev.Input, "denied")
}

// blockReason is block for a decision whose audit reason is not the text shown
// to the model: the operator reads the audit log in Korean, while the model
// receives the platform-governance framing (see systemBlockMessage).
func (g *Guard) blockReason(tool, agentMessage, auditReason, cmd string) hook.Result {
	g.record(tool, "block", auditReason, cmd)
	return hook.Result{Decision: "block", Message: agentMessage}
}
