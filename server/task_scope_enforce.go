package server

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/roe"
	"github.com/Autumn-27/norma/harness"
)

// scopeEnforceState is a task's scope-enforcement switch as the API reports it.
// Basis is empty while enforcement is off, "manual" when the scope is what the
// operator registered, and "agent" when the operator registered nothing and the
// agent's own registrations stand in.
type scopeEnforceState struct {
	Enabled bool   `json:"enabled"`
	Basis   string `json:"basis,omitempty"`
}

// taskScopeResolver backs the scope check of every task guard with the
// task_scope table. A nil asset store resolves to a policy that enforces
// nothing, which leaves tasks on an installation without the asset store
// behaving as before.
type taskScopeResolver struct{ assets *db.AssetStore }

func (r taskScopeResolver) TaskScope(_ context.Context, taskID string) (roe.Policy, error) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 || r.assets == nil {
		return roe.Policy{}, nil
	}
	return r.assets.TaskScopePolicy(id)
}

// newTaskGuard builds the guard a task's agents run under: the intercept
// rules, plus the task's authorization scope resolved from the asset store.
func newTaskGuard(ic *intercept.Interceptor, assets *db.AssetStore) *guard.Guard {
	return guard.NewWithScope(ic, taskScopeResolver{assets: assets})
}

// toolHooks returns the guard every agent of the task runs its tools under:
// workers, the planner, and the main agent. nil when the task has no guard.
func (t *Task) toolHooks() harness.HookRunner {
	if t.Guard == nil {
		return nil
	}
	return t.Guard.Hooks()
}

// updateTaskScopeEnforce switches a task's authorization scope enforcement on
// or off. It takes effect on the worker's next tool call: the guard reads the
// switch from the database on every call, so nothing in the running task has
// to be restarted.
func (s *Server) updateTaskScopeEnforce(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, errAssetStoreDisabled)
		return
	}
	var request struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &request); err != nil || request.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if _, err := s.m.UpdateTaskMetadata(taskID, db.TaskPatch{ScopeEnforce: request.Enabled}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	policy, err := as.TaskScopePolicy(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, scopeEnforceState{Enabled: policy.Enforce, Basis: policy.Basis})
}
