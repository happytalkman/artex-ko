package server

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	errBudgetInvalid  = "한도는 0 이상의 숫자여야 합니다"
	errBudgetExceeded = "LLM 사용 한도에 도달한 작업입니다. 한도를 올리거나 없앤 뒤 재개하세요"
	errPriceInvalid   = "단가는 0~10000 사이의 숫자여야 합니다 (100만 토큰당 달러)"
)

// enforceBudgets pauses running tasks that have reached their budget. It runs on
// the scheduler tick, so calls already under way can go slightly past the limit.
func (s *Server) enforceBudgets() {
	budgets, err := s.m.pg.TaskBudgets()
	if err != nil {
		log.Printf("[budget] read: %v", err)
		return
	}
	for id := range budgets {
		t, ok := s.m.Task(id)
		if !ok {
			delete(budgets, id)
			continue
		}
		if st := t.lifecycleSnapshot(); st.Paused || isTerminalStatus(st.Status) {
			delete(budgets, id)
		}
	}
	if len(budgets) == 0 {
		return
	}
	ids := make([]string, 0, len(budgets))
	for id := range budgets {
		ids = append(ids, id)
	}
	spend, err := s.m.pg.LLMSpend(ids...)
	if err != nil {
		log.Printf("[budget] spend: %v", err)
		return
	}
	for id, budget := range budgets {
		if !spend[id].Exceeds(budget) {
			continue
		}
		t, ok := s.m.Task(id)
		if !ok {
			continue
		}
		if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortBudgetExceeded); err != nil {
			log.Printf("[budget] pause task %s: %v", id, err)
			continue
		}
		log.Printf("[budget] task %s paused: %d tokens, $%.4f", id, spend[id].Tokens, spend[id].CostUSD)
	}
}

// overBudget reports whether a task has already used up its budget.
func (s *Server) overBudget(taskID string) (bool, error) {
	if s.m.pg == nil {
		return false, nil
	}
	budget, err := s.m.pg.TaskBudget(taskID)
	if err != nil || budget == (db.TaskBudget{}) {
		return false, err
	}
	spend, err := s.m.pg.LLMSpend(taskID)
	if err != nil {
		return false, err
	}
	return spend[taskID].Exceeds(budget), nil
}

type taskCost struct {
	*db.Spend
	Budget   db.TaskBudget `json:"budget"`
	Exceeded bool          `json:"exceeded"`
}

// taskCost handles GET /api/tasks/{id}/cost.
func (s *Server) taskCost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	spend, err := pg.LLMSpend(t.ID)
	if err != nil {
		extStoreError(w, err)
		return
	}
	budget, err := pg.TaskBudget(t.ID)
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, taskCost{spend[t.ID], budget, spend[t.ID].Exceeds(budget)})
}

// putTaskBudget handles PUT /api/tasks/{id}/budget.
func (s *Server) putTaskBudget(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var budget db.TaskBudget
	if err := decode(r, &budget); err != nil || !budget.Valid() {
		writeErr(w, http.StatusBadRequest, errBudgetInvalid)
		return
	}
	if err := pg.SetTaskBudget(t.ID, budget); err != nil {
		extStoreError(w, err)
		return
	}
	s.taskCost(w, r)
}

// llmCost handles GET /api/llm/cost: the price table and the spend per task.
func (s *Server) llmCost(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	prices, err := pg.LLMPrices()
	if err != nil {
		extStoreError(w, err)
		return
	}
	spend, err := pg.LLMSpend()
	if err != nil {
		extStoreError(w, err)
		return
	}
	budgets, err := pg.TaskBudgets()
	if err != nil {
		extStoreError(w, err)
		return
	}
	type row struct {
		taskCost
		Name   string `json:"name"` // "" = not (or no longer) a task
		Status string `json:"status"`
	}
	items := []row{}
	for _, t := range s.m.List() {
		sp, budget := spend[t.ID], budgets[t.ID]
		if sp == nil {
			continue
		}
		delete(spend, t.ID)
		name := t.lifecycleSnapshot().Name
		if strings.TrimSpace(name) == "" {
			name = t.Description
		}
		items = append(items, row{taskCost{sp, budget, sp.Exceeds(budget)}, name, s.resolvedTaskStatus(t)})
	}
	// What is left belongs to conversations, deleted tasks and background agents.
	for _, sp := range spend {
		items = append(items, row{taskCost: taskCost{Spend: sp}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"prices": prices, "items": items})
}

// putLLMPrices handles PUT /api/llm/prices and replaces the price table.
func (s *Server) putLLMPrices(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	prices := map[string]db.ModelPrice{}
	if err := decode(r, &prices); err != nil {
		writeErr(w, http.StatusBadRequest, errPriceInvalid)
		return
	}
	err := pg.SetLLMPrices(prices)
	if errors.Is(err, db.ErrLLMPrice) {
		writeErr(w, http.StatusBadRequest, errPriceInvalid)
		return
	}
	if err != nil {
		extStoreError(w, err)
		return
	}
	s.llmCost(w, r)
}
