package repository

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	pgxmigrate "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/database/sqlite3"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/tinyauthapp/tinyauth/internal/assets"
	_ "modernc.org/sqlite"
)

func SetupSQLite(databasePath string) (*sql.DB, error) {
	dir := filepath.Dir(databasePath)

	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create database directory %s: %w", dir, err)
	}

	dsn := databasePath

	if databasePath != ":memory:" {
		separator := "?"
		if strings.Contains(dsn, "?") {
			separator = "&"
		}
		dsn += separator + "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	}

	if databasePath == ":memory:" {
		dsn = "file::memory:?cache=shared"
	}

	dsn += "&_pragma=foreign_keys(1)"

	db, err := sql.Open("sqlite", dsn)

	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	cleanup := true
	defer func() {
		if cleanup {
			db.Close()
		}
	}()

	migrations, err := iofs.New(assets.Migrations, "migrations/sqlite")

	if err != nil {
		return nil, fmt.Errorf("failed to create migrations: %w", err)
	}

	target, err := sqlite3.WithInstance(db, &sqlite3.Config{})

	if err != nil {
		return nil, fmt.Errorf("failed to create sqlite3 instance: %w", err)
	}

	migrator, err := migrate.NewWithInstance("iofs", migrations, "sqlite3", target)

	if err != nil {
		return nil, fmt.Errorf("failed to create migrator: %w", err)
	}

	if err = migrator.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return nil, fmt.Errorf("failed to migrate database: %w", err)
	}

	if err := restrictSQLitePermissions(databasePath); err != nil {
		return nil, err
	}

	cleanup = false
	return db, nil
}

// restrictSQLitePermissions limits the database file to the owner (0600),
// matching how the OIDC private key is stored. The database holds password
// hashes, TOTP secrets and sessions, so it must not be left at the
// umask-default mode on shared hosts. The -wal and -shm sidecars are
// restricted too when they exist; SQLite recreates them with the process
// umask if they are deleted while running, but SetupSQLite runs on every
// startup so the restriction is reapplied on each start. In-memory
// databases have no file on disk and are skipped.
func restrictSQLitePermissions(databasePath string) error {
	filePath, _, _ := strings.Cut(databasePath, "?")
	filePath = strings.TrimPrefix(filePath, "file:")

	if filePath == "" || filePath == ":memory:" || strings.Contains(databasePath, "mode=memory") {
		return nil
	}

	for _, path := range []string{filePath, filePath + "-wal", filePath + "-shm"} {
		if err := os.Chmod(path, 0600); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("failed to restrict permissions of database file %s: %w", path, err)
		}
	}

	return nil
}

func SetupPostgres(databaseURL string) (*sql.DB, error) {
	db, err := sql.Open("pgx", databaseURL)

	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	cleanup := true
	defer func() {
		if cleanup {
			db.Close()
		}
	}()

	migrations, err := iofs.New(assets.Migrations, "migrations/postgres")

	if err != nil {
		return nil, fmt.Errorf("failed to create migrations: %w", err)
	}

	target, err := pgxmigrate.WithInstance(db, &pgxmigrate.Config{})

	if err != nil {
		return nil, fmt.Errorf("failed to create postgres instance: %w", err)
	}

	migrator, err := migrate.NewWithInstance("iofs", migrations, "pgx", target)

	if err != nil {
		return nil, fmt.Errorf("failed to create migrator: %w", err)
	}

	if err = migrator.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return nil, fmt.Errorf("failed to migrate database: %w", err)
	}

	cleanup = false
	return db, nil
}
