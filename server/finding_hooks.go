package server

import (
	"context"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// Work the server does with a finding once it is committed. The task agents
// record findings through taskFindingRecorder: the evidence store's atomic
// write, then afterFindingRecorded. Keeping the two apart means the evidence
// layer knows nothing about defense rules or memory, and a failure in either
// cannot fail a finding that is already stored.

// taskFindingRecorder is the evidence store followed by a post-commit step.
type taskFindingRecorder struct {
	*evidence.Store
	after func(*db.RecordedFinding, db.RecordFindingInput)
}

func (h taskFindingRecorder) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	out, err := h.Store.Record(ctx, in, refs)
	if err == nil && out != nil && h.after != nil {
		h.after(out, in)
	}
	return out, err
}

// taskFindingRecorder wires the evidence store with the server's post-commit
// step. It is what the task agents get as their FindingRecorder.
func (s *Server) taskFindingRecorder() agent.FindingRecorder {
	return taskFindingRecorder{Store: s.evidenceStore(), after: s.afterFindingRecorded}
}

// afterFindingRecorded runs for every finding a task agent records. It must
// stay quick: it runs inside the agent's report_finding call.
func (s *Server) afterFindingRecorded(out *db.RecordedFinding, _ db.RecordFindingInput) {
	if out == nil || out.FindingID <= 0 {
		return
	}
	// A web finding also yields a Sigma rule the target's defenders can hunt
	// with. The rule is marked experimental: it is derived from the first URL
	// in the finding, which is usually the affected request and not always.
	if f, err := s.m.pg.GetFinding(out.FindingID); err != nil {
		log.Printf("[sigma] finding %d: load: %v", out.FindingID, err)
	} else if f != nil {
		s.saveSigmaRule(f)
	}
}
