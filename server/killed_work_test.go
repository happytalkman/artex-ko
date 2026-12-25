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

func TestGist(t *testing.T) {
	page := "<html>\n<head><title>Error: Unexpected path: /api/x</title><style>* { margin: 0 }</style></head><body><h1>Express</h1><li> &nbsp; &nbsp;at /app/a.js:18:18</li><li> &nbsp; &nbsp;at Layer.handle [as handle_request] (/app/b.js:2:6)</li></body>"
	if got := gist(page, 100); got != "Error: Unexpected path: /api/x Express" {
		t.Errorf("got %q", got)
	}
	if got := gist("<style>a{", 10); got != "(출력 없음)" {
		t.Errorf("unclosed style: got %q", got)
	}
	if got := gist("가나다라", 2); got != "가나…" {
		t.Errorf("got %q", got)
	}
}

// stuckWorker runs one command and then never answers again.
type stuckWorker struct {
	once  sync.Once
	stuck chan struct{}
}

func (p *stuckWorker) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, m := range req.Messages {
			if m.Role == llm.RoleAssistant {
				p.once.Do(func() { close(p.stuck) })
				<-ctx.Done()
				yield(llm.StreamEvent{}, ctx.Err())
				return
			}
		}
		input, _ := json.Marshal(map[string]string{"command": "echo '<title>Unexpected path: /api/Auth/login</title>'"})
		for _, e := range []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: "c", ToolName: "Bash"},
			{Type: llm.SEToolInputJSON, Text: string(input)}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}} {
			if !yield(e, nil) {
				return
			}
		}
	}
}

func (p *stuckWorker) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

// The planner stopping a worker that had written nothing leaves a fact on the
// intent that says what was tried.
func TestKilledWorkKeepsWhatWasTried(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("중단된 워커", "목표", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "로그인 점검"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	provider := &stuckWorker{stuck: make(chan struct{})}
	worker := agent.NewWorker(provider, "m", t.TempDir(), nil, 0, 5)
	e := NewEngine(m)
	done := make(chan struct{})
	go func() { defer close(done); e.runWorkerStep(t.Context(), task, "work#1", worker) }()
	select {
	case <-provider.stuck:
	case <-time.After(20 * time.Second):
		t.Fatal("the worker never ran its command")
	}
	if err := e.KillWork(intentID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the worker did not stop")
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node.State != "stopped" {
		t.Fatalf("intent %+v (%v), want stopped", node, err)
	}
	var payload string
	if err := m.pg.QueryRow(`SELECT n.payload::text FROM exploration_edges e JOIN exploration_nodes n ON n.id=e.dst_id
WHERE e.src_id=$1 AND e.rel=$2 AND n.kind='fact'`, intentID, db.RelYields).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var fact struct{ Summary, Detail, Evidence, Confidence string }
	if err := json.Unmarshal([]byte(payload), &fact); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fact.Summary, "1건") || !strings.Contains(fact.Detail, "→ Unexpected path: /api/Auth/login") {
		t.Errorf("the fact does not say what was tried: %s", payload)
	}
	// checkGoalEvidence refuses a fact that is only inferred.
	if fact.Confidence != "inferred" || fact.Evidence != "" {
		t.Errorf("the note could be used as proof: %s", payload)
	}
}
