package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/repository"
	"github.com/tinyauthapp/tinyauth/internal/test"
	modernsqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

func newTestStoreFactory(t *testing.T) *StoreFactory {
	t.Helper()

	tdb, err := test.NewTestDatabase()
	require.NoError(t, err)

	t.Cleanup(func() {
		err := tdb.Close()
		require.NoError(t, err)
	})

	return NewStoreFactory(StoreFactoryInput{
		Database:     tdb.DB(),
		DatabaseType: model.DatabaseTypeSQLite,
	})
}

func TestStoreFactory_ProvideTransaction(t *testing.T) {
	factory := newTestStoreFactory(t)
	store, err := factory.ProvideStore()
	require.NoError(t, err)

	serialization := &pgconn.PgError{Code: "40001"}
	wrapped := fmt.Errorf("failed to create user: %w", serialization)
	other := errors.New("login failed")
	unique := &pgconn.PgError{Code: "23505"}

	type testCase struct {
		description string
		failures    int
		err         error
		calls       int
		expectErr   error
	}

	testCases := []testCase{
		{
			description: "commit succeeds",
			calls:       1,
		},
		{
			description: "retry serialization failure",
			failures:    1,
			err:         serialization,
			calls:       2,
		},
		{
			description: "retry wrapped serialization failure",
			failures:    1,
			err:         wrapped,
			calls:       2,
		},
		{
			description: "stop after retry budget",
			failures:    100,
			err:         wrapped,
			expectErr:   wrapped,
		},
		{
			description: "other errors are not retried",
			failures:    1,
			err:         other,
			calls:       1,
			expectErr:   other,
		},
		{
			description: "other SQL states are not retried",
			failures:    1,
			err:         unique,
			calls:       1,
			expectErr:   unique,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()

			userID := t.Name()
			calls := 0

			err := factory.ProvideTransaction(ctx, func(store repository.Store) error {
				calls++

				// Reusing the UUID verifies that failed attempts were rolled back.
				_, err := store.CreateUser(ctx, repository.CreateUserParams{
					UUID:     userID,
					Username: "alice",
					Email:    "alice@example.com",
					Name:     "Alice",
				})
				if err != nil {
					return err
				}

				if calls <= tc.failures {
					return tc.err
				}

				return nil
			})

			if tc.calls != 0 {
				assert.Equal(t, tc.calls, calls)
			} else {
				assert.Greater(t, calls, 1)
				assert.Less(t, calls, tc.failures)
			}

			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
			} else {
				require.NoError(t, err)
			}

			user, err := store.GetUserByUUID(t.Context(), userID)

			if tc.expectErr != nil {
				require.ErrorIs(t, err, repository.ErrNotFound)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, repository.User{
				UUID:     userID,
				Username: "alice",
				Email:    "alice@example.com",
				Name:     "Alice",
			}, user)
		})
	}
}

func TestStoreFactory_SQLiteWriteConflict(t *testing.T) {
	// WAL snapshots require a file-backed database.
	db, err := repository.SetupSQLite(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)

	t.Cleanup(func() {
		err := db.Close()
		require.NoError(t, err)
	})

	factory := NewStoreFactory(StoreFactoryInput{
		Database:     db,
		DatabaseType: model.DatabaseTypeSQLite,
	})

	store, err := factory.ProvideStore()
	require.NoError(t, err)

	testCases := []struct {
		description string
		snapshot    bool
		wrapped     bool
		code        int
	}{
		{
			description: "busy writer",
			code:        sqlite3.SQLITE_BUSY,
		},
		{
			description: "stale snapshot",
			snapshot:    true,
			code:        sqlite3.SQLITE_BUSY_SNAPSHOT,
		},
		{
			description: "wrapped snapshot error",
			snapshot:    true,
			wrapped:     true,
			code:        sqlite3.SQLITE_BUSY_SNAPSHOT,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			userID := t.Name()
			newUserID := userID + "-new"

			_, err := store.CreateUser(t.Context(), repository.CreateUserParams{
				UUID:     userID,
				Username: "alice",
				Email:    "alice@example.com",
				Name:     "Alice",
			})
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()

			writer, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer writer.Rollback()

			if !tc.snapshot {
				_, err = writer.ExecContext(ctx, `UPDATE users SET name = 'Updated' WHERE uuid = ?`, userID)
				require.NoError(t, err)
			}

			calls := 0
			err = factory.ProvideTransaction(ctx, func(store repository.Store) error {
				calls++

				user, err := store.GetUserByUUID(ctx, userID)
				if err != nil {
					return err
				}

				if calls > 1 {
					assert.Equal(t, "Updated", user.Name)
				}

				if calls == 1 && tc.snapshot {
					_, err = writer.ExecContext(ctx, `UPDATE users SET name = 'Updated' WHERE uuid = ?`, userID)
					require.NoError(t, err)

					err = writer.Commit()
					require.NoError(t, err)
				}

				_, err = store.CreateUser(ctx, repository.CreateUserParams{
					UUID:     newUserID,
					Username: "bob",
					Email:    "bob@example.com",
					Name:     "Bob",
				})

				if calls > 1 {
					return err
				}

				var sqliteErr *modernsqlite.Error
				require.ErrorAs(t, err, &sqliteErr)
				require.Equal(t, tc.code, sqliteErr.Code())

				if !tc.snapshot {
					require.NoError(t, writer.Commit())
				}

				if tc.wrapped {
					return fmt.Errorf("failed to create user: %w", err)
				}

				return err
			})
			require.NoError(t, err)
			assert.Equal(t, 2, calls)

			user, err := store.GetUserByUUID(t.Context(), newUserID)
			require.NoError(t, err)
			assert.Equal(t, "bob", user.Username)
		})
	}
}

func TestStoreFactory_SQLiteConstraint(t *testing.T) {
	factory := newTestStoreFactory(t)
	store, err := factory.ProvideStore()
	require.NoError(t, err)

	alice := repository.CreateUserParams{
		UUID:     "user",
		Username: "alice",
		Email:    "alice@example.com",
		Name:     "Alice",
	}
	_, err = store.CreateUser(t.Context(), alice)
	require.NoError(t, err)

	testCases := []struct {
		description string
		wrapped     bool
	}{
		{
			description: "constraint error",
		},
		{
			description: "wrapped constraint error",
			wrapped:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			calls := 0
			err := factory.ProvideTransaction(t.Context(), func(store repository.Store) error {
				calls++

				_, err := store.CreateUser(t.Context(), repository.CreateUserParams{
					UUID:     "transient-user",
					Username: "bob",
					Email:    "bob@example.com",
					Name:     "Bob",
				})
				if err != nil {
					return err
				}

				_, err = store.CreateUser(t.Context(), alice)
				if tc.wrapped && err != nil {
					return fmt.Errorf("failed to create user: %w", err)
				}

				return err
			})

			var sqliteErr *modernsqlite.Error
			require.ErrorAs(t, err, &sqliteErr)
			assert.Equal(t, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY, sqliteErr.Code())
			assert.Equal(t, 1, calls)

			_, err = store.GetUserByUUID(t.Context(), "transient-user")
			require.ErrorIs(t, err, repository.ErrNotFound)
		})
	}
}

func TestStoreFactory_Cancellation(t *testing.T) {
	type testCase struct {
		description  string
		cancelBefore bool
		calls        int
		expectErr    error
	}

	testCases := []testCase{
		{
			description:  "cancel before begin",
			cancelBefore: true,
			expectErr:    context.Canceled,
		},
		{
			description: "cancel during backoff",
			calls:       1,
			expectErr:   context.Canceled,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				factory := newTestStoreFactory(t)

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				if tc.cancelBefore {
					cancel()
				}

				watchdog := time.NewTimer(6 * time.Second)
				defer watchdog.Stop()

				done := make(chan error, 1)
				calls := 0

				go func() {
					err := factory.ProvideTransaction(ctx, func(store repository.Store) error {
						calls++
						return &pgconn.PgError{Code: "40001"}
					})

					done <- err
				}()

				// Wait for the first failed attempt to block on the retry timer.
				synctest.Wait()

				if !tc.cancelBefore {
					require.Equal(t, 1, calls)
					cancel()
				}

				select {
				case err := <-done:
					require.ErrorIs(t, err, tc.expectErr)
				case <-watchdog.C:
					t.Fatal("transaction cancellation timed out")
				}

				assert.Equal(t, tc.calls, calls)
			})
		})
	}
}
