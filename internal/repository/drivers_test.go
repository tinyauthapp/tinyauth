package repository

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupSQLiteBusyTimeout(t *testing.T) {
	db, err := SetupSQLite(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, db.Close())
	})

	var busyTimeout int
	err = db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout)
	require.NoError(t, err)
	assert.Equal(t, 5000, busyTimeout)

	var journalMode string
	err = db.QueryRow("PRAGMA journal_mode").Scan(&journalMode)
	require.NoError(t, err)
	assert.Equal(t, "wal", journalMode)
}

func TestSetupSQLiteConcurrentWriteWaitsForLock(t *testing.T) {
	ctx := context.Background()

	db, err := SetupSQLite(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, db.Close())
	})

	_, err = db.ExecContext(ctx, "CREATE TABLE lock_test (id INTEGER PRIMARY KEY, value TEXT)")
	require.NoError(t, err)

	// Hold the write lock on a dedicated connection.
	blocker, err := db.Conn(ctx)
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, blocker.Close())
	})

	_, err = blocker.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)

	_, err = blocker.ExecContext(ctx, "INSERT INTO lock_test (value) VALUES ('blocker')")
	require.NoError(t, err)

	// A write from another pooled connection must wait for the lock
	// instead of failing immediately with SQLITE_BUSY.
	writeErr := make(chan error, 1)
	go func() {
		_, err := db.ExecContext(ctx, "INSERT INTO lock_test (value) VALUES ('writer')")
		writeErr <- err
	}()

	select {
	case err := <-writeErr:
		t.Fatalf("write did not wait for the lock, returned: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	_, err = blocker.ExecContext(ctx, "ROLLBACK")
	require.NoError(t, err)

	select {
	case err := <-writeErr:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("write did not complete after the lock was released")
	}
}
