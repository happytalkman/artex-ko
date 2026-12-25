package db

import "database/sql"

// TestAccount is a sign-in for the system under test. The secrets are kept out
// of its JSON form; only the agent tool that signs in reads them.
type TestAccount struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Username    string `json:"username"`
	LoginURL    string `json:"login_url"`
	Note        string `json:"note"`
	HasPassword bool   `json:"has_password"`
	HasTOTP     bool   `json:"has_totp"`
	Password    string `json:"-"`
	TOTP        string `json:"-"`
}

const testAccountCols = `id, name, username, login_url, note, password, totp`

func scanTestAccounts(rows *sql.Rows, err error) ([]*TestAccount, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TestAccount{}
	for rows.Next() {
		a := &TestAccount{}
		if err := rows.Scan(&a.ID, &a.Name, &a.Username, &a.LoginURL, &a.Note, &a.Password, &a.TOTP); err != nil {
			return nil, err
		}
		a.HasPassword, a.HasTOTP = a.Password != "", a.TOTP != ""
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListTestAccounts returns a task's accounts.
func (d *DB) ListTestAccounts(taskID int64) ([]*TestAccount, error) {
	return scanTestAccounts(d.Query(`SELECT `+testAccountCols+` FROM task_test_accounts WHERE task_id=$1 ORDER BY id`, taskID))
}

// TestAccounts returns the accounts of the task this store belongs to. Those of
// linked source tasks are not included.
func (s *ExplorationStore) TestAccounts() ([]*TestAccount, error) {
	return scanTestAccounts(s.db.Query(`SELECT `+testAccountCols+` FROM task_test_accounts
WHERE task_id IN (SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL) ORDER BY id`, s.expID))
}

// AddTestAccount stores an account; ok is false when the task already has one
// with that name.
func (d *DB) AddTestAccount(taskID int64, a *TestAccount) (ok bool, err error) {
	err = d.QueryRow(`INSERT INTO task_test_accounts(task_id,name,username,password,totp,login_url,note)
VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (task_id,name) DO NOTHING RETURNING id`,
		taskID, a.Name, a.Username, a.Password, a.TOTP, a.LoginURL, a.Note).Scan(&a.ID)
	if err == sql.ErrNoRows {
		return false, nil
	}
	a.HasPassword, a.HasTOTP = a.Password != "", a.TOTP != ""
	return err == nil, err
}

// DeleteTestAccount removes one of a task's accounts.
func (d *DB) DeleteTestAccount(taskID, id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM task_test_accounts WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
