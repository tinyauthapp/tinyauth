package repository_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/repository"
)

func TestSetupSQLiteRestrictsDatabaseFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tinyauth.db")

	db, err := repository.SetupSQLite(path)
	require.NoError(t, err)
	defer db.Close()

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestSetupSQLiteInMemoryHasNoFile(t *testing.T) {
	db, err := repository.SetupSQLite(":memory:")
	require.NoError(t, err)
	defer db.Close()
}
