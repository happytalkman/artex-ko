package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// CTF 모드: task_type=ctf 인 작업은 플래그 획득이 1차 목표다. 워커/플래너 시스템
// 프롬프트에 ctfModeGuidance 를 붙이고, 워커의 모든 도구 출력을 훑어 플래그
// 패턴이 보이면 즉시 critical 취약점으로 자동 기록한다(모델이 report_finding 을
// 깜빡해도 플래그가 유실되지 않게).

// ctfFlagRe matches common CTF flag formats: flag{...}, HTB{...}, CTF{...},
// picoCTF{...}, THM{...}, root{...} (case-insensitive prefix). The body may not
// contain braces, whitespace, quotes or backslashes, which keeps matches tight
// and lets the pattern survive the JSON encoding of tool results.
var ctfFlagRe = regexp.MustCompile(`(?i)\b(?:flag|htb|ctf|picoctf|thm|root)\{[^{}\s"\\]{1,200}\}`)

// detectCTFFlag returns the first CTF flag found in text.
func detectCTFFlag(text string) (string, bool) {
	m := ctfFlagRe.FindString(text)
	return m, m != ""
}

// detectCTFFlags returns every distinct CTF flag in text, in order of appearance.
func detectCTFFlags(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range ctfFlagRe.FindAllString(text, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

const ctfModeGuidance = "\n\n**CTF 模式（本任务 task_type=ctf）**：本任务是夺旗赛，首要目标是拿到 flag（常见格式 flag{...}、HTB{...}、CTF{...}、picoCTF{...}、THM{...}）。" +
	"优先沿最可能通向 flag 的路径推进（源码/配置泄露、默认凭据、注入、提权、读取 /flag、/root/flag.txt、环境变量等），不必追求全面覆盖。" +
	"一旦在任何输出中看到 flag，立即用 report_finding 上报（vulnclass=CTF Flag，severity=critical，evidence 原样保留 flag 和获取步骤）；系统也会自动识别工具输出中的 flag 并登记，但仍须在结论中写明获取路径。" +
	"flag 已拿到即视为对应目标达成，不要为同一个 flag 重复上报。"

// ctfSeen deduplicates auto-reported flags per task for the life of the process
// (a restart may report an already-recorded flag once more; harmless).
var ctfSeen sync.Map // key "taskID\x00flag" → struct{}

// ctfHook wraps the task's Guard hook. It delegates every call unchanged and,
// after each tool call, auto-records any newly seen CTF flag as a finding.
type ctfHook struct {
	inner  harness.HookRunner // may be nil
	tsx    *ToolSet
	worker string
}

func (h *ctfHook) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner == nil {
		return false, "", nil
	}
	return h.inner.PreToolUse(ctx, name, input)
}

func (h *ctfHook) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner == nil {
		return false, nil, ""
	}
	return h.inner.Stop(ctx, messages)
}

func (h *ctfHook) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	// 플래그를 '보고'하는 도구 자체의 입력/출력은 다시 보고하지 않는다.
	if name == "report_finding" || name == "update_finding_report" {
		return
	}
	text := string(result)
	var s string
	if json.Unmarshal(result, &s) == nil {
		text = s
	}
	for _, flag := range detectCTFFlags(text) {
		key := fmt.Sprintf("%d\x00%s", h.tsx.taskID, flag)
		if _, dup := ctfSeen.LoadOrStore(key, struct{}{}); dup {
			continue
		}
		if err := h.tsx.recordAutoFinding(ctx, db.RecordFindingInput{
			VulnClass: "CTF Flag",
			Name:      "CTF 플래그 획득: " + flag,
			Severity:  db.SeverityCritical,
			Summary:   fmt.Sprintf("도구 %s 의 출력에서 CTF 플래그 %s 를 자동 감지했습니다.", name, flag),
			Evidence:  fmt.Sprintf("flag: %s\n\n자동 감지 출처: 도구 %s\n입력: %s\n출력(발췌): %s", flag, name, truncBytes(string(input), 2000), excerptAround(text, flag, 1500)),
			Worker:    h.worker,
		}); err != nil {
			ctfSeen.Delete(key) // 다음 출력에서 다시 시도할 수 있게
			log.Printf("[ctf] task %d 플래그 자동 기록 실패: %v", h.tsx.taskID, err)
		}
	}
}

// excerptAround returns up to max bytes of text centred on needle.
func excerptAround(text, needle string, max int) string {
	if len(text) <= max {
		return text
	}
	i := strings.Index(text, needle)
	if i < 0 {
		return truncBytes(text, max)
	}
	start := i - max/2
	if start < 0 {
		start = 0
	}
	end := start + max
	if end > len(text) {
		end = len(text)
		start = end - max
	}
	return strings.ToValidUTF8("…"+text[start:end]+"…", "")
}

func truncBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "…"
}

// recordAutoFinding records a finding the host detected on its own (no model
// tool call), through the same recorder / notify path as report_finding.
func (t *ToolSet) recordAutoFinding(ctx context.Context, in db.RecordFindingInput) error {
	in.TaskID, in.ExplorationID = t.taskID, t.ts.ID()
	if in.Worker == "" {
		in.Worker = t.worker
	}
	var err error
	if t.findingRecorder != nil {
		_, err = t.findingRecorder.Record(ctx, in, nil)
	} else {
		_, err = t.ts.RecordFinding(ctx, in)
	}
	if err != nil {
		return err
	}
	if t.notifyFinding != nil {
		t.notifyFinding(t.ownerNode, in.Summary)
	} else if t.notify != nil {
		t.notify()
	}
	t.writes.Findings++
	return nil
}

// isCTFTask reports whether fn resolves taskID to the ctf task type.
func isCTFTask(fn func(int64) string, taskID int64) bool {
	return fn != nil && fn(taskID) == db.TaskTypeCTF
}
