package db

// CountRow is one labelled count.
type CountRow struct {
	A, B string
	N    int64
}

func (d *DB) countRows(query string) ([]CountRow, error) {
	rows, err := d.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CountRow
	for rows.Next() {
		var c CountRow
		if err := rows.Scan(&c.A, &c.B, &c.N); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FindingCounts counts findings by severity and handling status.
func (d *DB) FindingCounts() ([]CountRow, error) {
	return d.countRows(`SELECT COALESCE(severity,''), COALESCE(status,''), COUNT(*) FROM findings GROUP BY 1,2 ORDER BY 1,2`)
}

// LLMCallCounts counts LLM calls by model and outcome.
func (d *DB) LLMCallCounts() ([]CountRow, error) {
	return d.countRows(`SELECT COALESCE(NULLIF(model,''),'(unknown)'), COALESCE(status,''), COUNT(*) FROM llm_usage GROUP BY 1,2 ORDER BY 1,2`)
}

// PendingApprovals counts tool calls waiting for a person's decision.
func (d *DB) PendingApprovals() (n int64, err error) {
	err = d.QueryRow(`SELECT COUNT(*) FROM intercept_pending WHERE status='pending'`).Scan(&n)
	return n, err
}
