package service

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/repository"
)

type sessionsFixture struct {
	service      *SessionsService
	config       *model.Config
	store        repository.Store
	identityUUID string
}

func newSessionsFixture(t *testing.T) sessionsFixture {
	t.Helper()

	cfg := &model.Config{
		Auth: model.AuthConfig{
			LinkingMode:   "both",
			SessionExpiry: 7200,
		},
	}

	factory := newTestStoreFactory(t)
	store, err := factory.ProvideStore()
	require.NoError(t, err)

	identity, err := NewIdentityService(IdentityServiceInput{
		Config:       cfg,
		StoreFactory: factory,
	})
	require.NoError(t, err)

	local, err := identity.Store(t.Context(), StoreIdentityParams{
		Username:       "alice",
		Email:          "alice@example.com",
		Name:           "Alice",
		ProviderType:   model.ProviderLocal,
		ProviderID:     "local",
		ProviderUserID: "local:alice",
	})
	require.NoError(t, err)

	sessions := NewSessionsService(SessionsServiceInput{
		Config:       cfg,
		StoreFactory: factory,
		Identity:     identity,
	})

	return sessionsFixture{
		service:      sessions,
		config:       cfg,
		store:        store,
		identityUUID: local.UUID,
	}
}

func (f sessionsFixture) seedSession(t *testing.T, id string, age, remaining time.Duration, contextJSON string) repository.Session {
	t.Helper()

	now := time.Now()
	session, err := f.store.CreateSession(t.Context(), repository.CreateSessionParams{
		UUID:         id,
		IdentityUUID: f.identityUUID,
		ContextJSON:  contextJSON,
		CreatedAt:    now.Add(-age).Unix(),
		ExpiresAt:    now.Add(remaining).Unix(),
	})
	require.NoError(t, err)

	return session
}

func TestSessionsService_Create(t *testing.T) {
	f := newSessionsFixture(t)

	type testCase struct {
		description string
		context     model.SessionContext
		maxLifetime time.Duration
		lifetime    time.Duration
		missing     bool
	}

	pending := model.SessionContext{
		Local: model.SessionLocalContext{TOTPPending: true},
	}

	testCases := []testCase{
		{
			description: "configured expiry without maximum",
			lifetime:    2 * time.Hour,
		},
		{
			description: "configured expiry capped",
			maxLifetime: time.Hour,
			lifetime:    time.Hour,
		},
		{
			description: "pending TOTP without maximum",
			context:     pending,
			lifetime:    10 * time.Minute,
		},
		{
			description: "pending TOTP capped",
			context:     pending,
			maxLifetime: 5 * time.Minute,
			lifetime:    5 * time.Minute,
		},
		{
			description: "pending TOTP expires before maximum",
			context:     pending,
			maxLifetime: 3 * time.Hour,
			lifetime:    10 * time.Minute,
		},
		{
			description: "missing identity",
			missing:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.config.Auth.SessionMaxLifetime = int(tc.maxLifetime / time.Second)

			identityUUID := f.identityUUID
			if tc.missing {
				identityUUID = "missing"
			}

			before := time.Now().Unix()
			session, err := f.service.Create(t.Context(), identityUUID, tc.context)

			if tc.missing {
				require.ErrorIs(t, err, repository.ErrNotFound)
				assert.Empty(t, session)
				return
			}

			require.NoError(t, err)

			assert.NotEmpty(t, session.UUID)
			assert.Equal(t, identityUUID, session.IdentityUUID)

			assert.GreaterOrEqual(t, session.CreatedAt, before)
			assert.LessOrEqual(t, session.CreatedAt, time.Now().Unix())
			assert.Equal(t, int64(tc.lifetime/time.Second), session.ExpiresAt-session.CreatedAt)

			var context model.SessionContext
			err = json.Unmarshal([]byte(session.ContextJSON), &context)
			require.NoError(t, err)

			assert.Equal(t, tc.context, context)

			stored, err := f.store.GetSessionByUUID(t.Context(), session.UUID)
			require.NoError(t, err)
			assert.Equal(t, session, stored)
		})
	}
}

func TestSessionsService_Get(t *testing.T) {
	f := newSessionsFixture(t)

	type testCase struct {
		description string
		expiresIn   time.Duration
		maxLifetime time.Duration
		capped      bool
		contextJSON string
		context     model.SessionContext
		missing     bool
		expectErr   error
	}

	testCases := []testCase{
		{
			description: "active session without maximum",
			expiresIn:   time.Hour,
			contextJSON: `{}`,
		},
		{
			description: "active session with overlong stored expiry",
			expiresIn:   2 * time.Hour,
			maxLifetime: 3 * time.Hour,
			capped:      true,
			contextJSON: `{}`,
		},
		{
			description: "absolute deadline reached despite future stored expiry",
			expiresIn:   time.Hour,
			maxLifetime: 2 * time.Hour,
			contextJSON: `{}`,
			expectErr:   ErrSessionNotFound,
		},
		{
			description: "pending TOTP",
			expiresIn:   30 * time.Minute,
			contextJSON: `{"local":{"totp_pending":true}}`,
			context: model.SessionContext{
				Local: model.SessionLocalContext{TOTPPending: true},
			},
		},
		{
			description: "expired session",
			expiresIn:   -time.Minute,
			contextJSON: `{}`,
			expectErr:   ErrSessionNotFound,
		},
		{
			description: "missing session",
			missing:     true,
			expectErr:   ErrSessionNotFound,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.config.Auth.SessionMaxLifetime = int(tc.maxLifetime / time.Second)

			var original repository.Session
			if !tc.missing {
				original = f.seedSession(t, t.Name(), 2*time.Hour, tc.expiresIn, tc.contextJSON)
			}

			session, err := f.service.Get(t.Context(), t.Name())

			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
				assert.Empty(t, session)
				return
			}

			require.NoError(t, err)

			if tc.capped {
				original.ExpiresAt = original.CreatedAt + int64(tc.maxLifetime/time.Second)
			}

			assert.Equal(t, model.SessionGetResult{
				Session:        original,
				SessionContext: tc.context,
			}, session)
		})
	}
}

func TestSessionsService_Refresh(t *testing.T) {
	f := newSessionsFixture(t)

	type testCase struct {
		description string
		expiry      time.Duration
		maxLifetime time.Duration
		age         time.Duration
		remaining   time.Duration
		extension   time.Duration
		missing     bool
		expectErr   error
	}

	testCases := []testCase{
		{
			description: "outside hourly window",
			expiry:      24 * time.Hour,
			age:         22 * time.Hour,
			remaining:   2 * time.Hour,
		},
		{
			description: "unlimited lifetime",
			expiry:      24 * time.Hour,
			age:         7 * 24 * time.Hour,
			remaining:   30 * time.Minute,
			extension:   time.Hour,
		},
		{
			description: "outside short window",
			expiry:      30 * time.Minute,
			age:         10 * time.Minute,
			remaining:   20 * time.Minute,
		},
		{
			description: "within short window",
			expiry:      30 * time.Minute,
			age:         20 * time.Minute,
			remaining:   10 * time.Minute,
			extension:   15 * time.Minute,
		},
		{
			description: "one-hour expiry",
			expiry:      time.Hour,
			age:         40 * time.Minute,
			remaining:   20 * time.Minute,
			extension:   30 * time.Minute,
		},
		{
			description: "below lifetime cap",
			expiry:      2 * time.Hour,
			maxLifetime: 4 * time.Hour,
			age:         2 * time.Hour,
			remaining:   30 * time.Minute,
			extension:   time.Hour,
		},
		{
			description: "capped at lifetime",
			expiry:      2 * time.Hour,
			maxLifetime: 3 * time.Hour,
			age:         150 * time.Minute,
			remaining:   20 * time.Minute,
			extension:   10 * time.Minute,
		},
		{
			description: "already at lifetime cap",
			expiry:      2 * time.Hour,
			maxLifetime: 3 * time.Hour,
			age:         160 * time.Minute,
			remaining:   20 * time.Minute,
		},
		{
			description: "overlong stored expiry outside refresh window",
			expiry:      2 * time.Hour,
			maxLifetime: 4 * time.Hour,
			age:         2 * time.Hour,
			remaining:   3 * time.Hour,
			extension:   -time.Hour,
		},
		{
			description: "past lifetime despite future stored expiry",
			expiry:      2 * time.Hour,
			maxLifetime: 3 * time.Hour,
			age:         4 * time.Hour,
			remaining:   2 * time.Hour,
			expectErr:   ErrSessionNotFound,
		},
		{
			description: "missing session",
			expiry:      2 * time.Hour,
			missing:     true,
			expectErr:   ErrSessionNotFound,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.config.Auth.SessionExpiry = int(tc.expiry / time.Second)
			f.config.Auth.SessionMaxLifetime = int(tc.maxLifetime / time.Second)

			var original repository.Session
			if !tc.missing {
				original = f.seedSession(t, t.Name(), tc.age, tc.remaining, `{"local":{"totp_pending":false}}`)
			}

			session, err := f.service.Refresh(t.Context(), t.Name())

			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
				assert.Empty(t, session)
				return
			}

			require.NoError(t, err)

			expect := original
			expect.ExpiresAt += int64(tc.extension / time.Second)
			assert.Equal(t, expect, session)

			stored, err := f.store.GetSessionByUUID(t.Context(), original.UUID)
			require.NoError(t, err)
			assert.Equal(t, expect, stored)
		})
	}
}

func TestSessionsService_Update(t *testing.T) {
	f := newSessionsFixture(t)

	type testCase struct {
		description string
		pending     bool
		context     model.SessionContext
		resetExpiry bool
		maxLifetime time.Duration
		capped      bool
		missing     bool
		expired     bool
		expectErr   error
	}

	testCases := []testCase{
		{
			description: "expiry preserved",
		},
		{
			description: "TOTP still pending",
			pending:     true,
			context: model.SessionContext{
				Local: model.SessionLocalContext{TOTPPending: true},
			},
		},
		{
			description: "TOTP completed without maximum",
			pending:     true,
			resetExpiry: true,
		},
		{
			description: "TOTP completed well before maximum",
			pending:     true,
			resetExpiry: true,
			maxLifetime: 3 * time.Hour,
		},
		{
			description: "TOTP completion capped from original creation",
			pending:     true,
			maxLifetime: 2 * time.Hour,
			capped:      true,
		},
		{
			description: "TOTP completion after absolute deadline",
			pending:     true,
			maxLifetime: 30 * time.Minute,
			expectErr:   ErrSessionNotFound,
		},
		{
			description: "missing session",
			missing:     true,
			expectErr:   ErrSessionNotFound,
		},
		{
			description: "expired TOTP session",
			pending:     true,
			expired:     true,
			expectErr:   ErrSessionNotFound,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.config.Auth.SessionMaxLifetime = int(tc.maxLifetime / time.Second)

			var original repository.Session
			if !tc.missing {
				contextJSON, err := json.Marshal(model.SessionContext{
					Local: model.SessionLocalContext{TOTPPending: tc.pending},
				})
				require.NoError(t, err)

				remaining := 30 * time.Minute
				if tc.expired {
					remaining = -time.Minute
				}

				original = f.seedSession(t, t.Name(), 30*time.Minute, remaining, string(contextJSON))
			}

			before := time.Now().Unix()
			session, err := f.service.Update(t.Context(), t.Name(), tc.context)

			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
				assert.Empty(t, session)

				if !tc.missing {
					stored, err := f.store.GetSessionByUUID(t.Context(), original.UUID)
					require.NoError(t, err)
					assert.Equal(t, original, stored)
				}
				return
			}

			require.NoError(t, err)

			assert.Equal(t, original.UUID, session.UUID)
			assert.Equal(t, original.IdentityUUID, session.IdentityUUID)
			assert.Equal(t, original.CreatedAt, session.CreatedAt)

			switch {
			case tc.capped:
				assert.Equal(t, original.CreatedAt+int64(tc.maxLifetime/time.Second), session.ExpiresAt)
			case tc.resetExpiry:
				lifetime := int64(f.config.Auth.SessionExpiry)
				assert.GreaterOrEqual(t, session.ExpiresAt, before+lifetime)
				assert.LessOrEqual(t, session.ExpiresAt, time.Now().Unix()+lifetime)
			default:
				assert.Equal(t, original.ExpiresAt, session.ExpiresAt)
			}

			var context model.SessionContext
			err = json.Unmarshal([]byte(session.ContextJSON), &context)
			require.NoError(t, err)

			assert.Equal(t, tc.context, context)

			stored, err := f.store.GetSessionByUUID(t.Context(), original.UUID)
			require.NoError(t, err)
			assert.Equal(t, session, stored)
		})
	}
}

func TestSessionsService_Delete(t *testing.T) {
	f := newSessionsFixture(t)
	other := f.seedSession(t, "other-session", 0, time.Hour, `{}`)

	type testCase struct {
		description string
		missing     bool
		remaining   time.Duration
	}

	testCases := []testCase{
		{
			description: "active session",
			remaining:   time.Hour,
		},
		{
			description: "expired session",
			remaining:   -time.Minute,
		},
		{
			description: "missing session",
			missing:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			if !tc.missing {
				f.seedSession(t, t.Name(), time.Hour, tc.remaining, `{}`)
			}

			err := f.service.Delete(t.Context(), t.Name())
			require.NoError(t, err)

			_, err = f.store.GetSessionByUUID(t.Context(), t.Name())
			require.ErrorIs(t, err, repository.ErrNotFound)

			stored, err := f.store.GetSessionByUUID(t.Context(), other.UUID)
			require.NoError(t, err)
			assert.Equal(t, other, stored)
		})
	}
}
