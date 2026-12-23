package server

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// server.New starts the realtime notifier's background delivery loop
	// (notifyTick) unless this env var is set. The notify integration tests
	// drive stepRealtime/stepDigest directly (see newNotifyFixture) and only
	// that fixture disabled the loop per-test. Other tests construct a server
	// with a live context.Background() that is never cancelled, so their
	// notifier goroutine leaks and keeps ticking for the rest of the binary;
	// when it fires inside a later test's window it claims that test's
	// deliveries out of band and corrupts the exact per-delivery attempt
	// accounting. That is what made TestNotifyDeliveriesHistoryAndRetry flake
	// intermittently ("重试耗尽后应为 failed，得到 pending"). No test asserts on the
	// background loop itself, so disable it suite-wide for determinism; the
	// loop's dispatch is covered through direct stepRealtime/stepDigest calls.
	os.Setenv(notifyBackgroundDisabledEnv, "1")

	// server.New otherwise restores every unfinished task the configured
	// database already holds: planner/worker loops, a deadline coordinator and
	// the startup concurrency reconcile. A test binary shares that database
	// with every other test, so those are tasks earlier tests failed to clean
	// up — or, when config.json points the suite at a developer's working
	// database, that developer's real tasks. The restored loops outlived the
	// test, kept writing into its t.TempDir after the test returned (the
	// intermittent "TempDir RemoveAll cleanup: directory not empty" failure of
	// TestConversationPatchReturnsPinState) and called the configured LLM
	// provider for real. No test can assert on loops started for a task it did
	// not create, so disable the restore suite-wide; the restore path itself
	// is covered by tests that call restoreTaskRuntimes directly.
	os.Setenv(taskRestoreDisabledEnv, "1")

	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
