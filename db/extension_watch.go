package db

import (
	"strings"
	"time"
)

// KEVEntry is one row of the CISA Known Exploited Vulnerabilities catalog.
type KEVEntry struct {
	CVE        string `json:"cve"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	Name       string `json:"name"`
	AddedOn    string `json:"added_on"` // YYYY-MM-DD
	Ransomware bool   `json:"ransomware"`
}

// ReplaceKEVCatalog swaps the stored catalog for items, or keeps the old one.
func (d *DB) ReplaceKEVCatalog(items []KEVEntry) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM kev_catalog`); err != nil {
		return err
	}
	for _, k := range items {
		if _, err := tx.Exec(`INSERT INTO kev_catalog (cve, vendor, product, name, added_on, ransomware) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (cve) DO NOTHING`, k.CVE, k.Vendor, k.Product, k.Name, k.AddedOn, k.Ransomware); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListKEVCatalog returns the stored catalog, newest entry first.
func (d *DB) ListKEVCatalog() ([]KEVEntry, error) {
	rows, err := d.Query(`SELECT cve, vendor, product, name, added_on, ransomware FROM kev_catalog ORDER BY added_on DESC, cve DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KEVEntry{}
	for rows.Next() {
		var k KEVEntry
		if err := rows.Scan(&k.CVE, &k.Vendor, &k.Product, &k.Name, &k.AddedOn, &k.Ransomware); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// AssetChange is an asset that appeared or stopped being seen.
type AssetChange struct {
	ID       int64     `json:"id"`
	Type     string    `json:"type"`
	Label    string    `json:"label"`
	Created  time.Time `json:"created_at"`
	LastSeen time.Time `json:"last_seen"`
}

// AssetChanges lists the assets first recorded after since (fresh), or those
// not seen after it, with the full count beside at most limit rows.
func (d *DB) AssetChanges(since time.Time, fresh bool, limit int) ([]AssetChange, int, error) {
	where, order := `created_at >= $1`, `created_at DESC`
	if !fresh {
		where, order = `last_seen < $1`, `last_seen DESC`
	}
	rows, err := d.Query(`SELECT id, type,
			COALESCE(NULLIF(url,''), NULLIF(app_name,''), NULLIF(domain,''), NULLIF(root_domain,''), NULLIF(ip,''), '#'||id::text)
				|| CASE WHEN type='service' AND COALESCE(url,'')='' AND port IS NOT NULL THEN ':'||port ELSE '' END,
			created_at, last_seen, count(*) OVER ()
		FROM assets WHERE `+where+` ORDER BY `+order+`, id DESC LIMIT $2`, since, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, total := []AssetChange{}, 0
	for rows.Next() {
		var a AssetChange
		if err := rows.Scan(&a.ID, &a.Type, &a.Label, &a.Created, &a.LastSeen, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// WSTGCheck is what a person recorded for one test of a task.
type WSTGCheck struct {
	Status string `json:"status"` // "" | pass | fail | na
	Note   string `json:"note"`
}

// ListWSTGChecks returns the task's records by test id.
func (d *DB) ListWSTGChecks(taskID int64) (map[string]WSTGCheck, error) {
	rows, err := d.Query(`SELECT test_id, status, note FROM wstg_checks WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]WSTGCheck{}
	for rows.Next() {
		var id string
		var c WSTGCheck
		if err := rows.Scan(&id, &c.Status, &c.Note); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}

// SaveWSTGCheck records one test of a task.
func (d *DB) SaveWSTGCheck(taskID int64, testID string, c WSTGCheck) error {
	_, err := d.Exec(`INSERT INTO wstg_checks (task_id, test_id, status, note) VALUES ($1,$2,$3,$4)
		ON CONFLICT (task_id, test_id) DO UPDATE SET status=EXCLUDED.status, note=EXCLUDED.note, updated_at=now()`,
		taskID, testID, c.Status, c.Note)
	return err
}

// WSTGSkillsUsed returns the test ids whose skill the task's agents opened.
// A skill for a variant (WSTG-INPV-05.1) counts for its test.
func (d *DB) WSTGSkillsUsed(taskID int64) (map[string]bool, error) {
	rows, err := d.Query(`SELECT DISTINCT split_part(upper(skill), '.', 1) FROM skill_usage WHERE task_id=$1 AND found AND skill ILIKE 'wstg-%'`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[strings.TrimSpace(id)] = true
	}
	return out, rows.Err()
}
