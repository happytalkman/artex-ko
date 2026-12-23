package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/roe"
)

// scopeDefaultKey is the settings row holding the ScopeDefault document.
const scopeDefaultKey = "scope_default"

// MaxScopePatterns bounds one allow or exclude list.
const MaxScopePatterns = 500

// ErrScopePattern marks operator input that names no host, IP, or CIDR.
var ErrScopePattern = errors.New("invalid scope pattern")

// ScopeDefault is the authorization scope new tasks start with. While Enabled,
// every created task, whichever path creates it, has scope enforcement on, the
// Allow targets registered as its operator scope, and the Exclude list applied.
type ScopeDefault struct {
	Enabled bool     `json:"enabled"`
	Allow   []string `json:"allow"`
	Exclude []string `json:"exclude"`
}

var scopeHostName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// numericName matches dotted digits, which are a mistyped address, not a host.
var numericName = regexp.MustCompile(`^[0-9.]+$`)

// NormalizeScopePattern returns the canonical form of a host name, IP address,
// or CIDR. Wildcards and URLs are rejected rather than guessed at: a pattern
// read differently from what the operator meant would misplace the boundary.
func NormalizeScopePattern(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if strings.Contains(v, "/") {
		_, ipnet, err := net.ParseCIDR(v)
		if err != nil {
			return "", fmt.Errorf("%w: %q", ErrScopePattern, raw)
		}
		return ipnet.String(), nil
	}
	v = DomainKey(v)
	if ip := net.ParseIP(v); ip != nil {
		return ip.String(), nil
	}
	if len(v) > 253 || numericName.MatchString(v) || !scopeHostName.MatchString(v) {
		return "", fmt.Errorf("%w: %q", ErrScopePattern, raw)
	}
	return v, nil
}

// NormalizeScopePatterns normalizes a list, dropping blanks and duplicates.
func NormalizeScopePatterns(raw []string) ([]string, error) {
	out := []string{}
	for _, r := range raw {
		if strings.TrimSpace(r) == "" {
			continue
		}
		p, err := NormalizeScopePattern(r)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) > MaxScopePatterns {
		return nil, fmt.Errorf("%w: more than %d entries", ErrScopePattern, MaxScopePatterns)
	}
	return out, nil
}

// scopeRowFor maps a normalized pattern to the task_scope row that authorizes
// it: a registrable domain covers its subdomains, any other host only itself.
func scopeRowFor(pattern string) (kind, domain, cidr string) {
	if strings.Contains(pattern, "/") {
		return "cidr", "", pattern
	}
	if c := ipToHostCIDR(pattern); c != "" {
		return "ip", "", c
	}
	if _, apex := RootDomain(pattern); apex {
		return "root_domain", pattern, ""
	}
	return "subdomain", pattern, ""
}

// excludeEntry is the policy entry of one excluded pattern. An excluded host
// takes its subdomains with it.
func excludeEntry(pattern string) roe.Entry {
	if strings.Contains(pattern, "/") {
		return roe.Entry{Net: pattern}
	}
	if c := ipToHostCIDR(pattern); c != "" {
		return roe.Entry{Net: c}
	}
	return roe.Entry{RootDomain: pattern}
}

func parseScopeDefault(raw string) (ScopeDefault, error) {
	sd := ScopeDefault{Allow: []string{}, Exclude: []string{}}
	if strings.TrimSpace(raw) == "" {
		return sd, nil
	}
	if err := json.Unmarshal([]byte(raw), &sd); err != nil {
		return ScopeDefault{}, fmt.Errorf("stored default scope is unreadable: %w", err)
	}
	return normalizeScopeDefault(sd)
}

func normalizeScopeDefault(sd ScopeDefault) (ScopeDefault, error) {
	var err error
	if sd.Allow, err = NormalizeScopePatterns(sd.Allow); err != nil {
		return ScopeDefault{}, err
	}
	if sd.Exclude, err = NormalizeScopePatterns(sd.Exclude); err != nil {
		return ScopeDefault{}, err
	}
	return sd, nil
}

// GetScopeDefault returns the default scope of new tasks (disabled when unset).
func (d *DB) GetScopeDefault() (ScopeDefault, error) {
	raw, _, err := d.GetSetting(scopeDefaultKey)
	if err != nil {
		return ScopeDefault{}, err
	}
	return parseScopeDefault(raw)
}

// SetScopeDefault validates and stores the default scope, returning what was
// stored. Existing tasks are not changed.
func (d *DB) SetScopeDefault(sd ScopeDefault) (ScopeDefault, error) {
	sd, err := normalizeScopeDefault(sd)
	if err != nil {
		return ScopeDefault{}, err
	}
	raw, err := json.Marshal(sd)
	if err != nil {
		return ScopeDefault{}, err
	}
	return sd, d.SetSetting(scopeDefaultKey, string(raw))
}

// scopeDefaultTx reads the default scope inside a task-creating transaction. An
// unreadable default is an error: the task must not start without the boundary
// the operator configured.
func scopeDefaultTx(tx *sql.Tx) (ScopeDefault, error) {
	var raw string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, scopeDefaultKey).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ScopeDefault{}, err
	}
	return parseScopeDefault(raw)
}

// applyScopeDefault registers an enabled default scope on a new task.
func applyScopeDefault(tx *sql.Tx, taskID int64, sd ScopeDefault) error {
	for _, pattern := range sd.Allow {
		kind, domain, cidr := scopeRowFor(pattern)
		if _, err := tx.Exec(`
INSERT INTO task_scope(task_id, kind, domain, net, source, reason)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,'')::cidr,'manual','기본 작업 범위')
ON CONFLICT DO NOTHING`, taskID, kind, domain, cidr); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(sd.Exclude)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE tasks SET scope_exclude=$2::jsonb WHERE id=$1`, taskID, string(raw))
	return err
}

// TaskScopeExclude returns the task's excluded targets.
func (s *AssetStore) TaskScopeExclude(taskID int64) ([]string, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT scope_exclude::text FROM tasks WHERE id=$1`, taskID).Scan(&raw); err != nil {
		return nil, err
	}
	out := []string{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("stored scope exclusions are unreadable: %w", err)
	}
	return out, nil
}

// SetTaskScopeExclude replaces the task's excluded targets and returns the
// normalized list. It takes effect on the next tool call.
func (s *AssetStore) SetTaskScopeExclude(taskID int64, patterns []string) ([]string, error) {
	out, err := NormalizeScopePatterns(patterns)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	res, err := s.db.Exec(`UPDATE tasks SET scope_exclude=$2::jsonb WHERE id=$1 AND deleted_at IS NULL`, taskID, string(raw))
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, sql.ErrNoRows
	}
	return out, nil
}

// TaskScopeWindow returns the time during which the task may reach its targets.
func (s *AssetStore) TaskScopeWindow(taskID int64) (roe.Window, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT scope_window::text FROM tasks WHERE id=$1`, taskID).Scan(&raw); err != nil {
		return roe.Window{}, err
	}
	var w roe.Window
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		return roe.Window{}, fmt.Errorf("stored scope window is unreadable: %w", err)
	}
	return w, nil
}

// SetTaskScopeWindow validates and replaces the task's time window, returning
// what was stored. It takes effect on the next tool call.
func (s *AssetStore) SetTaskScopeWindow(taskID int64, w roe.Window) (roe.Window, error) {
	w, err := w.Normalize()
	if err != nil {
		return roe.Window{}, err
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return roe.Window{}, err
	}
	res, err := s.db.Exec(`UPDATE tasks SET scope_window=$2::jsonb WHERE id=$1 AND deleted_at IS NULL`, taskID, string(raw))
	if err != nil {
		return roe.Window{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return roe.Window{}, err
	} else if n == 0 {
		return roe.Window{}, sql.ErrNoRows
	}
	return w, nil
}
