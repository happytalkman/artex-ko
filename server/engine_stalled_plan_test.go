package server

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// scriptedPlanner answers each planning round with the next script step: the
// name of a tool to call, or "" to only write text. It keeps what each round was
// told.
type scriptedPlanner struct {
	mu     sync.Mutex
	script []string
	rounds []string
}

func (p *scriptedPlanner) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		var told strings.Builder
		first := true // no reply yet: this request opens a round
		for _, m := range req.Messages {
			told.WriteString(m.Text())
			first = first && m.Role != llm.RoleAssistant
		}
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "새 의도를 만들어야 합니다."}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if first {
			p.mu.Lock()
			n := len(p.rounds)
			p.rounds = append(p.rounds, told.String())
			if n < len(p.script) && p.script[n] != "" {
				input, _ := json.Marshal(map[string]any{"intents": []map[string]any{{"summary": "로그인 API 점검"}}})
				events = []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: "c", ToolName: p.script[n]},
					{Type: llm.SEToolInputJSON, Text: string(input)}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}}
			}
			p.mu.Unlock()
		}
		for _, e := range events {
			if !yield(e, nil) {
				return
			}
		}
	}
}

func (p *scriptedPlanner) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *scriptedPlanner) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.rounds...)
}

// A round that ends without an intent is repeated at once, told why, and stops
// being repeated once an intent exists or the retries run out.
func TestStalledPlanIsRetried(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	for _, tc := range []struct {
		name   string
		script []string
		rounds int
		warned bool
	}{
		{"second round plans", []string{"", "add_intent"}, 2, false},
		{"first round plans", []string{"add_intent"}, 1, false},
		{"never plans", nil, 1 + maxStalledPlanRetries, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := m.CreateTaskWithOptions("멈춘 계획", "목표", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
			if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"text": "SQLi"}, 0, "open", "test", nil); err != nil {
				t.Fatal(err)
			}
			provider := &scriptedPlanner{script: tc.script}
			planner := agent.NewPlanner(provider, "m", t.TempDir(), nil, 0, 5)
			e := NewEngine(m)
			e.debounce = time.Millisecond
			e.resolve = func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil }
			e.resolveAuthoritative = true
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); e.plannerLoop(ctx, task) }()
			task.Notify()
			deadline := time.Now().Add(15 * time.Second)
			for len(provider.seen()) < tc.rounds && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(400 * time.Millisecond) // a round too many would start here
			cancel()
			<-done
			rounds := provider.seen()
			if len(rounds) != tc.rounds {
				t.Fatalf("%d planning rounds, want %d", len(rounds), tc.rounds)
			}
			for i, told := range rounds {
				if strings.Contains(told, "没有写入任何意图") != (i > 0) {
					t.Errorf("round %d: wrong stalled notice in %q", i+1, told)
				}
			}
			var warnings int
			if err := m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND worker='system' AND is_error`, task.ExpID).Scan(&warnings); err != nil || (warnings == 1) != tc.warned {
				t.Fatalf("%d warnings (%v), want one=%v", warnings, err, tc.warned)
			}
		})
	}
}
