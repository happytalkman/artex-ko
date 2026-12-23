package db

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
)

// The per-run budget follows Strix (https://github.com/usestrix/strix,
// Apache-2.0); the implementation is ARTEX's own and works on the always-on
// llm_usage ledger.

const llmPricesKey = "extension.llm_prices"

// MaxLLMPrice bounds a price, in USD per million tokens.
const MaxLLMPrice = 10000

// ErrLLMPrice reports a price outside 0..MaxLLMPrice.
var ErrLLMPrice = errors.New("invalid model price")

// ModelPrice is what one model costs in USD per million tokens. A cache price
// left out is charged as ordinary input.
type ModelPrice struct {
	Input      float64  `json:"input"`
	Output     float64  `json:"output"`
	CacheRead  *float64 `json:"cache_read,omitempty"`
	CacheWrite *float64 `json:"cache_write,omitempty"`
}

func (p ModelPrice) valid() bool {
	ok := func(v float64) bool { return v >= 0 && v <= MaxLLMPrice } // false for NaN
	return ok(p.Input) && ok(p.Output) && (p.CacheRead == nil || ok(*p.CacheRead)) && (p.CacheWrite == nil || ok(*p.CacheWrite))
}

// Cost prices one model's usage. Cached tokens are a subset of InputTokens.
func (p ModelPrice) Cost(u ModelTokenStat) float64 {
	read, write := p.Input, p.Input
	if p.CacheRead != nil {
		read = *p.CacheRead
	}
	if p.CacheWrite != nil {
		write = *p.CacheWrite
	}
	plain := max(u.InputTokens-u.CacheReadTokens-u.CacheWriteTokens, 0)
	return (float64(plain)*p.Input + float64(u.CacheReadTokens)*read +
		float64(u.CacheWriteTokens)*write + float64(u.OutputTokens)*p.Output) / 1e6
}

// LLMPrices returns the prices the user entered, by model name.
func (d *DB) LLMPrices() (map[string]ModelPrice, error) {
	out := map[string]ModelPrice{}
	raw, ok, err := d.GetSetting(llmPricesKey)
	if err != nil || !ok {
		return out, err
	}
	return out, json.Unmarshal([]byte(raw), &out)
}

// SetLLMPrices replaces the whole price table.
func (d *DB) SetLLMPrices(prices map[string]ModelPrice) error {
	for model, p := range prices {
		if model == "" || len(model) > 200 || !p.valid() {
			return ErrLLMPrice
		}
	}
	raw, err := json.Marshal(prices)
	if err != nil {
		return err
	}
	return d.SetSetting(llmPricesKey, string(raw))
}

// TaskBudget is the most a task may spend over its lifetime; 0 means no limit.
type TaskBudget struct {
	USD    float64 `json:"usd"`
	Tokens int64   `json:"tokens"`
}

// Valid reports whether the budget can be stored.
func (b TaskBudget) Valid() bool {
	return b.USD >= 0 && !math.IsInf(b.USD, 0) && b.Tokens >= 0
}

// ModelSpend is one model's usage with its cost. Priced is false when the user
// has entered no price for the model; its cost is then 0 and must not be read as free.
type ModelSpend struct {
	ModelTokenStat
	CostUSD float64 `json:"cost_usd"`
	Priced  bool    `json:"priced"`
}

// Spend is the usage of one task, or of everything outside a task when TaskID is "".
type Spend struct {
	TaskID   string       `json:"task_id"`
	Tokens   int64        `json:"tokens"` // input + output
	CostUSD  float64      `json:"cost_usd"`
	Unpriced []string     `json:"unpriced"` // models left out of CostUSD
	Models   []ModelSpend `json:"models"`
}

// Exceeds reports whether the spend has reached the budget.
func (s Spend) Exceeds(b TaskBudget) bool {
	return b.USD > 0 && s.CostUSD >= b.USD || b.Tokens > 0 && s.Tokens >= b.Tokens
}

// LLMSpend returns the spend per task from the usage ledger. With no ids it
// covers the whole ledger, which does not include archived tasks.
func (d *DB) LLMSpend(taskIDs ...string) (map[string]*Spend, error) {
	prices, err := d.LLMPrices()
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`
SELECT COALESCE(task_id,''), COALESCE(NULLIF(model,''),'(unknown)') AS m, COUNT(*),
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage WHERE $1 OR task_id = ANY($2)
GROUP BY 1, m ORDER BY SUM(input_tokens)+SUM(output_tokens) DESC, m`, len(taskIDs) == 0, taskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Spend{}
	for _, id := range taskIDs {
		out[id] = &Spend{TaskID: id, Unpriced: []string{}, Models: []ModelSpend{}}
	}
	for rows.Next() {
		var id string
		var m ModelSpend
		if err := rows.Scan(&id, &m.Model, &m.Calls, &m.InputTokens, &m.OutputTokens,
			&m.CacheReadTokens, &m.CacheWriteTokens); err != nil {
			return nil, err
		}
		s := out[id]
		if s == nil {
			s = &Spend{TaskID: id, Unpriced: []string{}, Models: []ModelSpend{}}
			out[id] = s
		}
		tokens := int64(m.InputTokens) + int64(m.OutputTokens)
		var price ModelPrice
		if price, m.Priced = prices[m.Model]; m.Priced {
			m.CostUSD = price.Cost(m.ModelTokenStat)
		} else if tokens > 0 && !slices.Contains(s.Unpriced, m.Model) {
			s.Unpriced = append(s.Unpriced, m.Model)
		}
		s.Tokens += tokens
		s.CostUSD += m.CostUSD
		s.Models = append(s.Models, m)
	}
	return out, rows.Err()
}

// TaskBudgets returns the live tasks that have a budget, by task id.
func (d *DB) TaskBudgets() (map[string]TaskBudget, error) {
	rows, err := d.Query(`SELECT id::text, budget_usd, budget_tokens FROM tasks
WHERE deleted_at IS NULL AND (budget_usd > 0 OR budget_tokens > 0)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]TaskBudget{}
	for rows.Next() {
		var id string
		var b TaskBudget
		if err := rows.Scan(&id, &b.USD, &b.Tokens); err != nil {
			return nil, err
		}
		out[id] = b
	}
	return out, rows.Err()
}

// TaskBudget returns one task's budget; the zero value when it has none.
func (d *DB) TaskBudget(taskID string) (b TaskBudget, err error) {
	err = d.QueryRow(`SELECT budget_usd, budget_tokens FROM tasks WHERE id::text=$1 AND deleted_at IS NULL`, taskID).
		Scan(&b.USD, &b.Tokens)
	return b, err
}

// SetTaskBudget stores a task's budget.
func (d *DB) SetTaskBudget(taskID string, b TaskBudget) error {
	_, err := d.Exec(`UPDATE tasks SET budget_usd=$2, budget_tokens=$3 WHERE id::text=$1 AND deleted_at IS NULL`,
		taskID, b.USD, b.Tokens)
	return err
}
