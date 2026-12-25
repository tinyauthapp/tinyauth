package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/morfo"
	"github.com/tinyauthapp/tinyauth/internal/repository"
)

func TestMorfoDatabaseWrapper_OptionalRefreshToken(t *testing.T) {
	ctx := t.Context()
	factory := newTestStoreFactory(t)
	db := newMorfoDatabaseWrapper(factory)
	store, err := factory.ProvideStore()
	require.NoError(t, err)

	for _, id := range []string{"first", "second"} {
		session := morfo.DatabaseSessionEntry{
			SessionID:          id,
			AccessTokenHash:    "access-" + id,
			RefreshTokenExpiry: 200,
		}

		created, err := db.CreateSession(ctx, session)
		require.NoError(t, err)
		assert.Zero(t, created.RefreshTokenExpiry)

		stored, err := store.GetOIDCSessionBySID(ctx, id)
		require.NoError(t, err)
		assert.False(t, stored.RefreshTokenHash.Valid)
		assert.False(t, stored.RefreshTokenExpiresAt.Valid)

		got, err := db.GetSessionByAccessToken(ctx, session.AccessTokenHash)
		require.NoError(t, err)
		assert.Equal(t, created, got)
	}

	_, err = db.GetSessionByRefreshToken(ctx, "")
	assert.ErrorIs(t, err, morfo.StorageErrorNotFound)

	update := morfo.DatabaseUpdateSessionEntryParams{
		SessionID:          "first",
		AccessTokenHash:    "access-first",
		RefreshTokenHash:   "refresh-first",
		RefreshTokenExpiry: 300,
	}
	err = db.UpdateSession(ctx, update)
	require.NoError(t, err)

	got, err := db.GetSessionByRefreshToken(ctx, update.RefreshTokenHash)
	require.NoError(t, err)
	assert.Equal(t, update.SessionID, got.SessionID)
	assert.Equal(t, update.RefreshTokenHash, got.RefreshTokenHash)
	assert.Equal(t, update.RefreshTokenExpiry, got.RefreshTokenExpiry)

	update.RefreshTokenHash = ""
	err = db.UpdateSession(ctx, update)
	require.NoError(t, err)

	stored, err := store.GetOIDCSessionBySID(ctx, update.SessionID)
	require.NoError(t, err)
	assert.False(t, stored.RefreshTokenHash.Valid)
	assert.False(t, stored.RefreshTokenExpiresAt.Valid)

	_, err = db.GetSessionByRefreshToken(ctx, "refresh-first")
	assert.ErrorIs(t, err, morfo.StorageErrorNotFound)
}

func TestDeleteExpiredOIDCSessions(t *testing.T) {
	factory := newTestStoreFactory(t)
	db := newMorfoDatabaseWrapper(factory)
	store, err := factory.ProvideStore()
	require.NoError(t, err)

	const cutoff = 100
	tests := []struct {
		name          string
		accessExpiry  int64
		refreshHash   string
		refreshExpiry int64
		expired       bool
	}{
		{name: "expired access token only", accessExpiry: 90, expired: true},
		{name: "active access token only", accessExpiry: 110},
		{name: "active refresh token", accessExpiry: 90, refreshHash: "active", refreshExpiry: 110},
		{name: "both tokens expired", accessExpiry: 80, refreshHash: "expired", refreshExpiry: 90, expired: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			_, err := db.CreateSession(ctx, morfo.DatabaseSessionEntry{
				SessionID:          tc.name,
				AccessTokenHash:    tc.name,
				AccessTokenExpiry:  tc.accessExpiry,
				RefreshTokenHash:   tc.refreshHash,
				RefreshTokenExpiry: tc.refreshExpiry,
			})
			require.NoError(t, err)

			err = store.DeleteExpiredOIDCSessions(ctx, cutoff)
			require.NoError(t, err)

			_, err = store.GetOIDCSessionBySID(ctx, tc.name)
			if tc.expired {
				assert.ErrorIs(t, err, repository.ErrNotFound)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
