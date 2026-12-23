package db

import (
	"database/sql"
	"errors"
	"time"
)

// The resource shelf: files the user hands to the agents (wordlists, account
// lists, API documents, source archives, the authorization letter). This file
// keeps the rows; the file bodies live under the data directory and are written
// by the server layer (server/resources.go).

// ErrResourceNotFound is returned by DeleteResource when the id matches no row,
// so the caller can tell "already gone" from a failed statement.
var ErrResourceNotFound = errors.New("resource not found")

// Resource is one file on the shelf.
type Resource struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Filename    string    `json:"filename"` // the name the user's file had; for display and download
	StoredName  string    `json:"-"`        // name of the file under resources/; server-chosen
	Size        int64     `json:"size"`
	MimeType    string    `json:"mime_type"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

const resourceCols = `id, name, filename, stored_name, size, mime_type, description, created_at, updated_at`

func scanResource(sc interface{ Scan(...any) error }) (*Resource, error) {
	var r Resource
	if err := sc.Scan(&r.ID, &r.Name, &r.Filename, &r.StoredName, &r.Size, &r.MimeType, &r.Description, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListResources returns the shelf, newest first.
func (d *DB) ListResources() ([]*Resource, error) {
	rows, err := d.Query(`SELECT ` + resourceCols + ` FROM resources ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Resource{}
	for rows.Next() {
		r, err := scanResource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetResource returns one resource, or nil when there is none with that id.
func (d *DB) GetResource(id int64) (*Resource, error) {
	r, err := scanResource(d.QueryRow(`SELECT `+resourceCols+` FROM resources WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateResource inserts a row for a file the caller has already written as
// storedName, and returns its id.
func (d *DB) CreateResource(name, filename, storedName, mimeType, description string, size int64) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO resources(name, filename, stored_name, size, mime_type, description)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, name, filename, storedName, size, mimeType, description).Scan(&id)
	return id, err
}

// DeleteResource removes one row and returns it, so the caller can remove the
// file it names. ErrResourceNotFound when the id matches no row.
func (d *DB) DeleteResource(id int64) (*Resource, error) {
	r, err := scanResource(d.QueryRow(`DELETE FROM resources WHERE id=$1 RETURNING `+resourceCols, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrResourceNotFound
	}
	return r, err
}
