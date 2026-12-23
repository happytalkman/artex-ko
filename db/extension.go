package db

import "time"

// CVEIntel is the cached exploit information about one CVE.
type CVEIntel struct {
	CVE        string    `json:"cve"`
	EPSS       *float64  `json:"epss"` // nil when FIRST has no score
	KEV        bool      `json:"kev"`
	KEVName    string    `json:"kev_name"`
	Ransomware bool      `json:"ransomware"`
	FetchedAt  time.Time `json:"fetched_at"`
}

// ListCVEIntel returns the whole cache by CVE id.
func (d *DB) ListCVEIntel() (map[string]CVEIntel, error) {
	rows, err := d.Query(`SELECT cve, epss, kev, kev_name, ransomware, fetched_at FROM cve_intel`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CVEIntel{}
	for rows.Next() {
		var c CVEIntel
		if err := rows.Scan(&c.CVE, &c.EPSS, &c.KEV, &c.KEVName, &c.Ransomware, &c.FetchedAt); err != nil {
			return nil, err
		}
		out[c.CVE] = c
	}
	return out, rows.Err()
}

// SaveCVEIntel stores one refresh as a whole or not at all.
func (d *DB) SaveCVEIntel(items []CVEIntel) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, c := range items {
		if _, err := tx.Exec(`INSERT INTO cve_intel (cve, epss, kev, kev_name, ransomware) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (cve) DO UPDATE SET epss=EXCLUDED.epss, kev=EXCLUDED.kev, kev_name=EXCLUDED.kev_name,
				ransomware=EXCLUDED.ransomware, fetched_at=now()`, c.CVE, c.EPSS, c.KEV, c.KEVName, c.Ransomware); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GuidanceNote is remediation advice written by the team.
type GuidanceNote struct {
	ID        int64     `json:"id"`
	Keyword   string    `json:"keyword"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListGuidanceNotes returns every note by keyword.
func (d *DB) ListGuidanceNotes() ([]GuidanceNote, error) {
	rows, err := d.Query(`SELECT id, keyword, title, body, updated_at FROM guidance_notes ORDER BY keyword, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GuidanceNote{}
	for rows.Next() {
		var n GuidanceNote
		if err := rows.Scan(&n.ID, &n.Keyword, &n.Title, &n.Body, &n.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SaveGuidanceNote creates a note, or replaces the one with n.ID. It reports
// whether a row was written.
func (d *DB) SaveGuidanceNote(n GuidanceNote) (bool, error) {
	q, args := `INSERT INTO guidance_notes (keyword, title, body) VALUES ($1,$2,$3)`, []any{n.Keyword, n.Title, n.Body}
	if n.ID != 0 {
		q, args = `UPDATE guidance_notes SET keyword=$1, title=$2, body=$3, updated_at=now() WHERE id=$4`, append(args, n.ID)
	}
	res, err := d.Exec(q, args...)
	if err != nil {
		return false, err
	}
	c, err := res.RowsAffected()
	return c > 0, err
}

// DeleteGuidanceNote reports whether a note had that id.
func (d *DB) DeleteGuidanceNote(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM guidance_notes WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	c, err := res.RowsAffected()
	return c > 0, err
}
