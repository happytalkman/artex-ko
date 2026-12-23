package evidence

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Initialize an explicitly configured database, then run the suite under the
// same lock as db, agent and server. Hold it on one pinned connection.
func TestMain(m *testing.M) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		os.Exit(m.Run())
	}
	os.Exit(runEvidenceSuite(m))
}
func runEvidenceSuite(m *testing.M) int {
	dsn := os.Getenv("ARTEX_PG_DSN")
	// Take the suite lock BEFORE db.Open. Open applies the whole schema in one
	// statement, which takes ACCESS EXCLUSIVE locks on nearly every table; done
	// ahead of the lock it ran while db, agent or server was mid-run and
	// deadlocked against their DML (the Postgres log showed every deadlock of
	// `go test ./...` as this DDL against one of their INSERT/SELECT
	// statements, and one side always aborted a test). A plain connection
	// holds the lock so the DDL itself runs inside it.
	lockDB, err := sql.Open("pgx", dsn)
	if err != nil {
		panic(err)
	}
	defer lockDB.Close()
	conn, err := lockDB.Conn(context.Background())
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(7337741002)`); err != nil {
		panic(err)
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(7337741002)`)
	pg, err := db.Open(dsn)
	if err != nil {
		panic(err)
	}
	defer pg.Close()
	return m.Run()
}
