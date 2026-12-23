package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// RemediationState is what a person recorded about one group of findings.
type RemediationState struct {
	Key       string    `json:"key"`
	State     string    `json:"state"`
	Assignee  string    `json:"assignee"`
	DueOn     string    `json:"due_on"` // YYYY-MM-DD, "" when unset
	Note      string    `json:"note"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListRemediationStates returns every recorded state by group key.
func (d *DB) ListRemediationStates() (map[string]RemediationState, error) {
	rows, err := d.Query(`SELECT group_key, state, assignee, COALESCE(to_char(due_on,'YYYY-MM-DD'),''), note, updated_at FROM remediation_states`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]RemediationState{}
	for rows.Next() {
		var s RemediationState
		if err := rows.Scan(&s.Key, &s.State, &s.Assignee, &s.DueOn, &s.Note, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out[s.Key] = s
	}
	return out, rows.Err()
}

// SaveRemediationState creates or replaces the state of one group.
func (d *DB) SaveRemediationState(s RemediationState) error {
	_, err := d.Exec(`INSERT INTO remediation_states (group_key, state, assignee, due_on, note)
		VALUES ($1, $2, $3, NULLIF($4,'')::date, $5)
		ON CONFLICT (group_key) DO UPDATE SET state=EXCLUDED.state, assignee=EXCLUDED.assignee,
			due_on=EXCLUDED.due_on, note=EXCLUDED.note, updated_at=now()`,
		s.Key, s.State, s.Assignee, s.DueOn, s.Note)
	return err
}

// LatestRetestVerdicts maps each finding to the verdict of its latest completed retest.
func (d *DB) LatestRetestVerdicts() (map[int64]string, error) {
	rows, err := d.Query(`SELECT DISTINCT ON (finding_id) finding_id, verdict FROM finding_retests
		WHERE status='completed' AND verdict<>'' ORDER BY finding_id, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var verdict string
		if err := rows.Scan(&id, &verdict); err != nil {
			return nil, err
		}
		out[id] = verdict
	}
	return out, rows.Err()
}

// APIToken is an automation credential. Its secret is never stored.
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Scope      string     `json:"scope"`
	Hint       string     `json:"hint"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

const apiTokenCols = `id, name, scope, hint, created_at, expires_at, revoked_at, last_used_at`

func scanAPIToken(sc interface{ Scan(...any) error }) (*APIToken, error) {
	t := &APIToken{}
	err := sc.Scan(&t.ID, &t.Name, &t.Scope, &t.Hint, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt)
	return t, err
}

// ListAPITokens returns every token, newest first.
func (d *DB) ListAPITokens() ([]*APIToken, error) {
	rows, err := d.Query(`SELECT ` + apiTokenCols + ` FROM api_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*APIToken{}
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CreateAPIToken stores a token by the hash of its secret.
func (d *DB) CreateAPIToken(name, scope, hash, hint string, expiresAt time.Time) (*APIToken, error) {
	return scanAPIToken(d.QueryRow(`INSERT INTO api_tokens (name, scope, token_hash, hint, expires_at)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+apiTokenCols, name, scope, hash, hint, expiresAt))
}

// RevokeAPIToken makes a token unusable. It reports whether an active token had that id.
func (d *DB) RevokeAPIToken(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE api_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UseAPIToken returns the usable token with this hash, or nil. The last-used
// time is kept to the minute, so a polling client does not write on every call.
func (d *DB) UseAPIToken(ctx context.Context, hash string) (*APIToken, error) {
	t, err := scanAPIToken(d.QueryRowContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens
		WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>now()`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, err = d.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=now()
		WHERE id=$1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, t.ID)
	return t, err
}
