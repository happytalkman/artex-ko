package server

import (
	"encoding/json"
	"fmt"
	"html"
	"log"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	keptCommands    = 12
	keptPages       = 40
	keptCommandText = 240
	keptOutputText  = 400
)

var (
	fetchStatus   = regexp.MustCompile(`^\[(\d{3})[^\]]*\] (\S+)`)
	hiddenMarkup  = regexp.MustCompile(`(?is)<(style|script|svg)\b.*?(?:</(?:style|script|svg)>|$)`)
	anyTag        = regexp.MustCompile(`<[^<>]*>`)
	stackFrames   = regexp.MustCompile(`(?:\s+at (?:[^()]{1,80}\()?[^\s()]+:\d+:\d+\)?)+`)
	repeatedSpace = regexp.MustCompile(`\s+`)
)

// recordKilledWork keeps what a worker had tried when the planner stopped it.
// Its result says only that it was stopped, so the next worker would send the
// same requests again. The note is taken from the activity log without asking the
// model. It is marked inferred and carries no evidence, so it can prove neither
// that a goal was reached nor that nothing was found, and it names no asset, so
// nothing counts as tested because of it.
func recordKilledWork(t *Task, intentID int64) {
	detail, tries := killedWorkDetail(t.Store, intentID)
	if tries == 0 {
		return
	}
	id, err := t.Store.AddNode(db.KindFact, map[string]any{
		"summary":    fmt.Sprintf("의도 #%d 은(는) 결론 없이 중단됨. 이미 시도한 요청·명령 %d건을 detail 에 기록(같은 시도를 반복하지 말 것)", intentID, tries),
		"detail":     detail,
		"confidence": "inferred",
	}, 5, "confirmed", "system", nil)
	if err == nil {
		err = t.Store.Link(intentID, db.RelYields, id)
	}
	if err != nil {
		log.Printf("[engine] task %s 意图 #%d 中止记录落库失败: %v", t.ID, intentID, err)
	}
}

// killedWorkDetail lists the pages fetched, by status, and the last commands with
// the gist of their output. tries is how many of both there were.
func killedWorkDetail(store *db.ExplorationStore, intentID int64) (detail string, tries int) {
	acts, _, err := store.ActivityList(&intentID, 0, 2000)
	if err != nil {
		return "", 0
	}
	calls := map[string]int64{} // tool_use_id → the activity holding the command
	pages := map[string][]string{}
	type command struct{ use, result int64 }
	var commands []command
	lastText := ""
	for _, a := range acts {
		switch {
		case a.Kind == "text":
			lastText = a.Summary
		case a.Kind == "tool_use" && a.Tool == "Bash":
			calls[a.ToolUseID] = a.ID
		case a.Kind == "tool_result" && a.Tool == "Bash" && calls[a.ToolUseID] > 0:
			commands = append(commands, command{calls[a.ToolUseID], a.ID})
		case a.Kind == "tool_result" && a.Tool == "WebFetch":
			if m := fetchStatus.FindStringSubmatch(a.Summary); m != nil && !slices.Contains(pages[m[1]], m[2]) {
				pages[m[1]] = append(pages[m[1]], m[2])
			}
		}
	}
	var b strings.Builder
	statuses := make([]string, 0, len(pages))
	for status, urls := range pages {
		statuses = append(statuses, status)
		tries += len(urls)
	}
	slices.Sort(statuses)
	for _, status := range statuses {
		urls := pages[status]
		fmt.Fprintf(&b, "HTTP %s: %s", status, strings.Join(urls[:min(len(urls), keptPages)], ", "))
		if len(urls) > keptPages {
			fmt.Fprintf(&b, " 외 %d건", len(urls)-keptPages)
		}
		b.WriteString("\n")
	}
	tries += len(commands)
	if skipped := len(commands) - keptCommands; skipped > 0 {
		commands = commands[skipped:]
		fmt.Fprintf(&b, "(앞선 명령 %d건 생략)\n", skipped)
	}
	for _, c := range commands {
		input, _ := store.ActivityDetail(c.use)
		output, _ := store.ActivityDetail(c.result)
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal([]byte(input), &in)
		fmt.Fprintf(&b, "$ %s\n  → %s\n", gist(in.Command, keptCommandText), gist(output, keptOutputText))
	}
	if tries > 0 && lastText != "" {
		fmt.Fprintf(&b, "중단 직전 워커의 말(검증되지 않음): %s\n", gist(lastText, 300))
	}
	return strings.TrimSpace(b.String()), tries
}

// gist is the readable text of s on one line. Error pages carry their message
// after a screen of markup and styles, and before a stack trace.
func gist(s string, limit int) string {
	s = anyTag.ReplaceAllString(hiddenMarkup.ReplaceAllString(s, " "), " ")
	s = repeatedSpace.ReplaceAllString(strings.ReplaceAll(html.UnescapeString(s), "\u00a0", " "), " ")
	r := []rune(strings.TrimSpace(stackFrames.ReplaceAllString(s, "")))
	if len(r) == 0 {
		return "(출력 없음)"
	}
	if len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return string(r)
}
