package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDetectCTFFlag(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"flag{test_123}", "flag{test_123}", true},
		{"no flag here", "", false},
		{"output: HTB{s0me-th1ng} done", "HTB{s0me-th1ng}", true},
		{"picoCTF{abc} then flag{def}", "picoCTF{abc}", true},
		{"FLAG{UPPER}", "FLAG{UPPER}", true},
		{"flag{}", "", false},                // 빈 본문은 플래그가 아님
		{"flag{has space}", "", false},       // 공백 불가
		{"myflag{x}", "", false},             // 단어 경계 필요
		{"cat /root/flag.txt", "", false},    // 경로는 플래그가 아님
		{`{"out":"CTF{q}"}`, "CTF{q}", true}, // JSON 안에서도 감지
	}
	for _, c := range cases {
		got, ok := detectCTFFlag(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("detectCTFFlag(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
	if got := detectCTFFlags("flag{a} flag{b} flag{a}"); len(got) != 2 || got[0] != "flag{a}" || got[1] != "flag{b}" {
		t.Errorf("detectCTFFlags 중복 제거/순서 실패: %v", got)
	}
}

type captureRecorder struct {
	mu   sync.Mutex
	got  []db.RecordFindingInput
	fail bool
}

func (c *captureRecorder) Record(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	if c.fail {
		return nil, errors.New("boom")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, in)
	return &db.RecordedFinding{}, nil
}

func TestCTFHookAutoRecordsFlagsOnce(t *testing.T) {
	rec := &captureRecorder{}
	tsx := NewToolSet((*db.DB)(nil).Exploration(77), "worker")
	tsx.SetFindingRecorder(rec)
	tsx.SetTaskID(987654) // 다른 테스트와 ctfSeen 키가 겹치지 않게
	var notified int
	tsx.SetNotifyFinding(func(int64, string) { notified++ })
	h := &ctfHook{tsx: tsx, worker: "work#1"}

	out, _ := json.Marshal("uid=0(root)\nflag{r00t_0wn3d}\n")
	h.PostToolUse(context.Background(), "Bash", []byte(`{"command":"cat /root/flag.txt"}`), out, false)
	h.PostToolUse(context.Background(), "Bash", []byte(`{}`), out, false)                                   // 같은 플래그 재출현 → 무시
	h.PostToolUse(context.Background(), "report_finding", []byte(`{"evidence":"flag{other}"}`), out, false) // 보고 도구 자체는 스캔 안 함

	if len(rec.got) != 1 {
		t.Fatalf("기록 건수 = %d, 기대 1: %+v", len(rec.got), rec.got)
	}
	in := rec.got[0]
	if in.Severity != db.SeverityCritical || in.VulnClass != "CTF Flag" || in.TaskID != 987654 || in.ExplorationID != 77 {
		t.Fatalf("기록 내용이 예상과 다름: %+v", in)
	}
	if !strings.Contains(in.Evidence, "flag{r00t_0wn3d}") || !strings.Contains(in.Name, "flag{r00t_0wn3d}") {
		t.Fatalf("증거/이름에 플래그가 없음: %+v", in)
	}
	if notified != 1 || tsx.Writes().Findings != 1 {
		t.Fatalf("notify=%d writes=%d, 기대 1/1", notified, tsx.Writes().Findings)
	}
}

func TestCTFHookRetriesAfterRecordFailure(t *testing.T) {
	rec := &captureRecorder{fail: true}
	tsx := NewToolSet((*db.DB)(nil).Exploration(1), "worker")
	tsx.SetFindingRecorder(rec)
	tsx.SetTaskID(987655)
	h := &ctfHook{tsx: tsx}
	out := []byte(`"HTB{retry_me}"`)
	h.PostToolUse(context.Background(), "Bash", nil, out, false)
	rec.fail = false
	h.PostToolUse(context.Background(), "Bash", nil, out, false)
	if len(rec.got) != 1 {
		t.Fatalf("실패 후 재시도로 1건 기록되어야 함, got %d", len(rec.got))
	}
}

func TestIsCTFTask(t *testing.T) {
	if isCTFTask(nil, 1) {
		t.Fatal("resolver 가 없으면 pentest 로 간주해야 함")
	}
	if !isCTFTask(func(int64) string { return db.TaskTypeCTF }, 1) {
		t.Fatal("ctf 판정 실패")
	}
}
