package server

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// metrics handles GET /api/metrics in the Prometheus text format. It carries
// counts only: no target, finding text or task name. Everything is a gauge
// because archiving or deleting a task takes its rows out of the totals.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	findings, err := pg.FindingCounts()
	var calls []db.CountRow
	var spend map[string]*db.Spend
	var pending int64
	if err == nil {
		calls, err = pg.LLMCallCounts()
	}
	if err == nil {
		spend, err = pg.LLMSpend()
	}
	if err == nil {
		pending, err = pg.PendingApprovals()
	}
	if err != nil {
		extStoreError(w, err)
		return
	}
	var b strings.Builder
	metric(&b, "artex_build_info", "Version of the running ARTEX server.")
	sample(&b, "artex_build_info", 1, "version", BuildVersion)

	tasks := map[string]int{}
	for _, t := range s.m.List() {
		tasks[s.resolvedTaskStatus(t)]++
	}
	metric(&b, "artex_tasks", "Tasks by status.")
	for _, st := range sortedKeys(tasks) {
		sample(&b, "artex_tasks", float64(tasks[st]), "status", st)
	}
	metric(&b, "artex_findings", "Findings by severity and handling status.")
	for _, c := range findings {
		sample(&b, "artex_findings", float64(c.N), "severity", c.A, "status", c.B)
	}
	metric(&b, "artex_approvals_pending", "Tool calls waiting for a person's decision.")
	sample(&b, "artex_approvals_pending", float64(pending))

	metric(&b, "artex_llm_calls", "LLM calls by model and outcome.")
	for _, c := range calls {
		sample(&b, "artex_llm_calls", float64(c.N), "model", c.A, "status", c.B)
	}
	total := map[string]*db.ModelSpend{}
	for _, sp := range spend {
		for _, m := range sp.Models {
			t := total[m.Model]
			if t == nil {
				t = &db.ModelSpend{Priced: m.Priced}
				total[m.Model] = t
			}
			t.InputTokens += m.InputTokens
			t.OutputTokens += m.OutputTokens
			t.CacheReadTokens += m.CacheReadTokens
			t.CacheWriteTokens += m.CacheWriteTokens
			t.CostUSD += m.CostUSD
		}
	}
	models := sortedKeys(total)
	metric(&b, "artex_llm_tokens", "LLM tokens by model. Input includes the cached kinds.")
	for _, m := range models {
		t := total[m]
		sample(&b, "artex_llm_tokens", float64(t.InputTokens), "model", m, "kind", "input")
		sample(&b, "artex_llm_tokens", float64(t.OutputTokens), "model", m, "kind", "output")
		sample(&b, "artex_llm_tokens", float64(t.CacheReadTokens), "model", m, "kind", "cache_read")
		sample(&b, "artex_llm_tokens", float64(t.CacheWriteTokens), "model", m, "kind", "cache_write")
	}
	metric(&b, "artex_llm_cost_usd", "LLM cost by model, for models with a price.")
	for _, m := range models {
		if total[m].Priced {
			sample(&b, "artex_llm_cost_usd", total[m].CostUSD, "model", m)
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

func metric(b *strings.Builder, name, help string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

func sample(b *strings.Builder, name string, v float64, labels ...string) {
	b.WriteString(name)
	for i := 0; i+1 < len(labels); i += 2 {
		b.WriteString(map[bool]string{true: "{", false: ","}[i == 0])
		fmt.Fprintf(b, `%s="%s"`, labels[i], labelEscaper.Replace(strings.ToValidUTF8(labels[i+1], "?")))
	}
	if len(labels) > 0 {
		b.WriteByte('}')
	}
	fmt.Fprintf(b, " %g\n", v)
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
