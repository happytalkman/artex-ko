package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("fixture persistence failed")
}

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for _, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TCP","severity":"low","summary":"verified TCP fixture","evidence":"command output proves the finding"`+refs+`}`), nil)
		if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("optional traffic rejected: %v %s", err, res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		f, err := d.GetFinding(out.FindingID)
		if err != nil || f == nil || len(out.Traffic.Bindings) != 0 || f.Evidence != "command output proves the finding" {
			t.Fatalf("lost non-HTTP evidence: %+v %v", f, err)
		}
	}
	if notices != 3 {
		t.Fatalf("successful reports notified %d times", notices)
	}
}

func TestReportFindingAtomicContract(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	got := call(`{"vulnclass":"TEST","summary":"legacy report","severity":"low"}`)
	lines := strings.SplitN(got, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(got)
	}
	var out db.RecordedFinding
	if err = json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatal(err)
	}
	if lines[0] != fmt.Sprintf("finding recorded: %d", out.NodeID) || out.FindingID <= 0 || notices != 1 {
		t.Fatal(got)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != out.NodeID {
		t.Fatalf("wrong finding/node mapping: %+v %v", f, err)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "未登记") {
		t.Fatal(got)
	}
	if notices != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}

// A report the recording layer refuses as a duplicate comes back as a tool
// error that names the finding to keep working on — in both ids, since each
// evidence tool takes a different one — and the way to insist. Nothing is
// notified or counted as written, and allow_duplicate records it.
func TestReportFindingDuplicateNamesExistingFinding(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("dedup contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) (string, bool) {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	const report = `{"vulnclass":"XSS","name":"search xss","severity":"high","summary":"s","evidence":"curl 'http://t.example/search?q=%s'"%s}`

	text, isErr := call(fmt.Sprintf(report, "%3Cscript%3E", ""))
	if isErr || !strings.HasPrefix(text, "finding recorded: ") {
		t.Fatalf("first report: %q", text)
	}
	var first db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(text, "\n", 2)[1]), &first); err != nil {
		t.Fatal(err)
	}

	text, isErr = call(fmt.Sprintf(report, "%3Cimg%3E", ""))
	if !isErr || !strings.HasPrefix(text, "重复漏洞，未登记") {
		t.Fatalf("repeat report: isErr=%v %q", isErr, text)
	}
	for _, want := range []string{
		fmt.Sprintf("finding_id=%d", first.FindingID), fmt.Sprintf("finding_node_id=%d", first.NodeID),
		"bind_finding_traffic", "update_finding_report", "allow_duplicate=true",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("refusal does not tell the reporter how to go on (%s missing): %q", want, text)
		}
	}
	if notices != 1 || ts.writes.Findings != 1 {
		t.Fatalf("refused report notified=%d counted=%d", notices, ts.writes.Findings)
	}
	if n := taskFindingCount(t, d, task.ID); n != 1 {
		t.Fatalf("refused report was stored: %d findings", n)
	}

	text, isErr = call(fmt.Sprintf(report, "%3Csvg%2Fonload%3D1", `,"allow_duplicate":true`))
	if isErr || !strings.HasPrefix(text, "finding recorded: ") {
		t.Fatalf("allow_duplicate report: isErr=%v %q", isErr, text)
	}
	if notices != 2 || ts.writes.Findings != 2 || taskFindingCount(t, d, task.ID) != 2 {
		t.Fatalf("allowed report: notified=%d counted=%d stored=%d", notices, ts.writes.Findings, taskFindingCount(t, d, task.ID))
	}
}

func taskFindingCount(t *testing.T, d *db.DB, taskID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
