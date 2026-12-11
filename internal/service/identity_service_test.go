package service

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/repository"
)

type identityFixture struct {
	factory *StoreFactory
	store   repository.Store
	runtime model.RuntimeConfig
}

func newIdentityFixture(t *testing.T) *identityFixture {
	t.Helper()

	factory := newTestStoreFactory(t)
	store, err := factory.ProvideStore()
	require.NoError(t, err)

	return &identityFixture{
		factory: factory,
		store:   store,
	}
}

func (f *identityFixture) service(t *testing.T, mode string) *IdentityService {
	t.Helper()

	svc, err := NewIdentityService(IdentityServiceInput{
		Config: &model.Config{
			Auth: model.AuthConfig{LinkingMode: mode},
		},
		Runtime:      &f.runtime,
		StoreFactory: f.factory,
	})
	require.NoError(t, err)

	return svc
}

func (f *identityFixture) clearUsers(t *testing.T) {
	t.Helper()

	// Identities are deleted with their users, so each case starts unlinked.
	_, err := f.factory.db.ExecContext(t.Context(), `DELETE FROM users`)
	require.NoError(t, err)
}

func TestIdentityService_Store(t *testing.T) {
	f := newIdentityFixture(t)
	svc := f.service(t, "both")

	type testCase struct {
		description string
		provider    model.ProviderType
		providerID  string
		userID      string
		context     model.IdentityContext
		providers   []model.Provider
		errContains string
	}

	testCases := []testCase{
		{
			description: "local identity",
			provider:    model.ProviderLocal,
			providerID:  "local",
			userID:      "local:alice",
			context: model.IdentityContext{
				Local: model.IdentityLocalContext{
					Attributes: model.UserAttributes{Name: "Alice Smith"},
				},
			},
		},
		{
			description: "OAuth identity",
			provider:    model.ProviderOAuth,
			providerID:  "github",
			userID:      "github-alice",
			context: model.IdentityContext{
				OAuth: model.IdentityOAuthContext{
					Groups:      "admins,users",
					DisplayName: "Alice",
				},
			},
		},
		{
			description: "LDAP identity",
			provider:    model.ProviderLDAP,
			providerID:  "ldap",
			userID:      "uid=alice,dc=example,dc=com",
			context: model.IdentityContext{
				LDAP: model.IdentityLDAPContext{
					Groups: []string{"admins", "users"},
				},
			},
		},
		{
			description: "Tailscale identity",
			provider:    model.ProviderTailscale,
			providerID:  "tailscale",
			userID:      "tailscale-alice",
			context: model.IdentityContext{
				Tailscale: model.IdentityTailscaleContext{NodeName: "alice-laptop"},
			},
			providers: []model.Provider{
				{Name: "Tailscale", ID: "tailscale"},
			},
		},
		{
			description: "Tailscale not configured",
			provider:    model.ProviderTailscale,
			providerID:  "tailscale",
			userID:      "tailscale-alice",
			errContains: "tailscale provider not configured",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.clearUsers(t)
			f.runtime.ConfiguredProviders = tc.providers

			identity, err := svc.Store(t.Context(), StoreIdentityParams{
				Username:        "alice",
				Email:           "alice@example.com",
				Name:            "Alice",
				ProviderType:    tc.provider,
				ProviderID:      tc.providerID,
				ProviderUserID:  tc.userID,
				IdentityContext: tc.context,
			})

			if tc.errContains != "" {
				require.ErrorContains(t, err, tc.errContains)
				assert.Empty(t, identity)
				return
			}

			require.NoError(t, err)

			assert.NotEmpty(t, identity.UUID)
			assert.NotEmpty(t, identity.UserUUID)
			assert.Equal(t, tc.provider.String(), identity.ProviderType)
			assert.Equal(t, tc.providerID, identity.Provider)
			assert.Equal(t, tc.userID, identity.ProviderUserID)

			var context model.IdentityContext
			err = json.Unmarshal([]byte(identity.ContextJSON), &context)
			require.NoError(t, err)

			assert.Equal(t, tc.context, context)

			stored, err := f.store.GetIdentityByUUID(t.Context(), identity.UUID)
			require.NoError(t, err)
			assert.Equal(t, identity, stored)

			user, err := f.store.GetUserByUUID(t.Context(), identity.UserUUID)
			require.NoError(t, err)
			assert.Equal(t, repository.User{
				UUID:     identity.UserUUID,
				Username: "alice",
				Email:    "alice@example.com",
				Name:     "Alice",
			}, user)
		})
	}
}

func TestIdentityService_SyncLinkingMode(t *testing.T) {
	f := newIdentityFixture(t)

	startWithLinkingMode := func(t *testing.T, mode string) *IdentityService {
		t.Helper()

		svc := f.service(t, mode)
		err := svc.SyncLinkingMode(t.Context())
		require.NoError(t, err)

		stored, err := f.store.GetTinyauthContext(t.Context())
		require.NoError(t, err)
		require.Equal(t, mode, stored.LinkingMode)

		return svc
	}

	svc := startWithLinkingMode(t, "both")

	identity, err := svc.Store(t.Context(), StoreIdentityParams{
		Username:       "alice",
		Email:          "alice@example.com",
		ProviderType:   model.ProviderLocal,
		ProviderID:     "local",
		ProviderUserID: "local:alice",
	})
	require.NoError(t, err)

	sessions := NewSessionsService(SessionsServiceInput{
		Config:       &model.Config{Auth: model.AuthConfig{SessionExpiry: 3600}},
		StoreFactory: f.factory,
		Identity:     svc,
	})

	testCases := []struct {
		description string
		previous    string
		mode        string
		expectErr   error
	}{
		{
			description: "same mode preserves sessions",
			previous:    "both",
			mode:        "both",
		},
		{
			description: "switch to email invalidates sessions",
			previous:    "both",
			mode:        "email",
			expectErr:   repository.ErrNotFound,
		},
		{
			description: "switch to username invalidates sessions",
			previous:    "email",
			mode:        "username",
			expectErr:   repository.ErrNotFound,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			err := f.store.SetLinkingMode(t.Context(), tc.previous)
			require.NoError(t, err)

			active, err := sessions.Create(t.Context(), identity.UUID, model.SessionContext{})
			require.NoError(t, err)

			pending, err := sessions.Create(t.Context(), identity.UUID, model.SessionContext{
				Local: model.SessionLocalContext{TOTPPending: true},
			})
			require.NoError(t, err)

			startWithLinkingMode(t, tc.mode)

			for _, id := range []string{active.UUID, pending.UUID} {
				_, err = f.store.GetSessionByUUID(t.Context(), id)
				assert.ErrorIs(t, err, tc.expectErr)
			}

			_, err = svc.Load(t.Context(), identity.UUID)
			require.NoError(t, err)
		})
	}
}

func TestIdentityService_Linking(t *testing.T) {
	f := newIdentityFixture(t)
	services := map[string]*IdentityService{
		"both":     f.service(t, "both"),
		"email":    f.service(t, "email"),
		"username": f.service(t, "username"),
	}

	type testCase struct {
		description string
		mode        string
		username    string
		email       string
		linked      bool
		errContains string
	}

	testCases := []testCase{
		{
			description: "both match",
			mode:        "both",
			username:    "alice",
			email:       "alice@example.com",
			linked:      true,
		},
		{
			description: "both requires matching username",
			mode:        "both",
			username:    "alice-github",
			email:       "alice@example.com",
		},
		{
			description: "both requires matching email",
			mode:        "both",
			username:    "alice",
			email:       "other@example.com",
		},
		{
			description: "email ignores username",
			mode:        "email",
			username:    "alice-github",
			email:       "alice@example.com",
			linked:      true,
		},
		{
			description: "email requires matching email",
			mode:        "email",
			username:    "alice",
			email:       "other@example.com",
		},
		{
			description: "username ignores email",
			mode:        "username",
			username:    "alice",
			email:       "other@example.com",
			linked:      true,
		},
		{
			description: "username requires matching username",
			mode:        "username",
			username:    "alice-github",
			email:       "alice@example.com",
		},
		{
			description: "both rejects missing username",
			mode:        "both",
			email:       "alice@example.com",
			errContains: "email and username are required",
		},
		{
			description: "both rejects missing email",
			mode:        "both",
			username:    "alice",
			errContains: "email and username are required",
		},
		{
			description: "email rejects missing email",
			mode:        "email",
			username:    "alice",
			errContains: "email is required",
		},
		{
			description: "username rejects missing username",
			mode:        "username",
			email:       "alice@example.com",
			errContains: "username is required",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.clearUsers(t)
			svc := services[tc.mode]

			local, err := svc.Store(t.Context(), StoreIdentityParams{
				Username:       "alice",
				Email:          "alice@example.com",
				Name:           "Alice",
				ProviderType:   model.ProviderLocal,
				ProviderID:     "local",
				ProviderUserID: "local:alice",
			})
			require.NoError(t, err)

			identity, err := svc.Store(t.Context(), StoreIdentityParams{
				Username:       tc.username,
				Email:          tc.email,
				Name:           "Alice Smith",
				ProviderType:   model.ProviderOAuth,
				ProviderID:     "github",
				ProviderUserID: "github-alice",
			})

			if tc.errContains != "" {
				require.ErrorContains(t, err, tc.errContains)
				assert.Empty(t, identity)
				return
			}

			require.NoError(t, err)
			assert.NotEqual(t, local.UUID, identity.UUID)

			if tc.linked {
				assert.Equal(t, local.UserUUID, identity.UserUUID)
			} else {
				assert.NotEqual(t, local.UserUUID, identity.UserUUID)
			}

			user, err := f.store.GetUserByUUID(t.Context(), identity.UserUUID)
			require.NoError(t, err)
			assert.Equal(t, repository.User{
				UUID:     identity.UserUUID,
				Username: tc.username,
				Email:    tc.email,
				Name:     "Alice Smith",
			}, user)

			if !tc.linked {
				original, err := f.store.GetUserByUUID(t.Context(), local.UserUUID)
				require.NoError(t, err)
				assert.Equal(t, repository.User{
					UUID:     local.UserUUID,
					Username: "alice",
					Email:    "alice@example.com",
					Name:     "Alice",
				}, original)
			}

			stored, err := f.store.GetIdentityByUUID(t.Context(), local.UUID)
			require.NoError(t, err)
			assert.Equal(t, local, stored)
		})
	}
}

func TestIdentityService_Update(t *testing.T) {
	f := newIdentityFixture(t)
	svc := f.service(t, "both")

	type testCase struct {
		description string
		name        string
		context     model.IdentityContext
	}

	testCases := []testCase{
		{
			description: "unchanged login",
			name:        "Alice",
		},
		{
			description: "updated profile",
			name:        "Alice Smith",
		},
		{
			description: "updated identity context",
			name:        "Alice",
			context: model.IdentityContext{
				OAuth: model.IdentityOAuthContext{Groups: "admins", DisplayName: "Alice Smith"},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.clearUsers(t)

			params := StoreIdentityParams{
				Username:       "alice",
				Email:          "alice@example.com",
				Name:           "Alice",
				ProviderType:   model.ProviderOAuth,
				ProviderID:     "github",
				ProviderUserID: "github-alice",
			}
			original, err := svc.Store(t.Context(), params)
			require.NoError(t, err)

			params.Name = tc.name
			params.IdentityContext = tc.context

			identity, err := svc.Store(t.Context(), params)
			require.NoError(t, err)

			assert.Equal(t, original.UUID, identity.UUID)
			assert.Equal(t, original.UserUUID, identity.UserUUID)

			stored, err := f.store.GetIdentityByUUID(t.Context(), original.UUID)
			require.NoError(t, err)
			assert.Equal(t, identity, stored)

			var context model.IdentityContext
			err = json.Unmarshal([]byte(stored.ContextJSON), &context)
			require.NoError(t, err)

			assert.Equal(t, tc.context, context)

			user, err := f.store.GetUserByUUID(t.Context(), original.UserUUID)
			require.NoError(t, err)
			assert.Equal(t, repository.User{
				UUID:     original.UserUUID,
				Username: "alice",
				Email:    "alice@example.com",
				Name:     tc.name,
			}, user)
		})
	}
}

func TestIdentityService_Relinking(t *testing.T) {
	f := newIdentityFixture(t)
	svc := f.service(t, "email")

	type testCase struct {
		description string
		existing    bool
	}

	testCases := []testCase{
		{
			description: "move to existing user",
			existing:    true,
		},
		{
			description: "move to new user",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.clearUsers(t)

			params := StoreIdentityParams{
				Username:       "alice",
				Email:          "alice@example.com",
				Name:           "Alice",
				ProviderType:   model.ProviderOAuth,
				ProviderID:     "github",
				ProviderUserID: "github-alice",
			}
			original, err := svc.Store(t.Context(), params)
			require.NoError(t, err)

			if tc.existing {
				_, err = f.store.CreateUser(t.Context(), repository.CreateUserParams{
					UUID:     "matched-user",
					Username: "alice",
					Email:    "new@example.com",
					Name:     "Alice",
				})
				require.NoError(t, err)
			}

			params.Email = "new@example.com"
			identity, err := svc.Store(t.Context(), params)
			require.NoError(t, err)
			assert.Equal(t, original.UUID, identity.UUID)
			assert.NotEqual(t, original.UserUUID, identity.UserUUID)

			user, err := f.store.GetUserByEmail(t.Context(), params.Email)
			require.NoError(t, err)
			assert.Equal(t, user.UUID, identity.UserUUID)
			if tc.existing {
				assert.Equal(t, "matched-user", user.UUID)
			}

			stored, err := f.store.GetIdentityByUUID(t.Context(), original.UUID)
			require.NoError(t, err)
			assert.Equal(t, identity, stored)
		})
	}
}

func TestIdentityService_Load(t *testing.T) {
	f := newIdentityFixture(t)
	svc := f.service(t, "both")

	user, err := f.store.CreateUser(t.Context(), repository.CreateUserParams{
		UUID:     "user",
		Username: "alice",
		Email:    "alice@example.com",
		Name:     "Alice",
	})
	require.NoError(t, err)

	type testCase struct {
		description string
		contextJSON string
		expect      model.IdentityContext
		missing     bool
	}

	testCases := []testCase{
		{
			description: "identity with context",
			contextJSON: `{"oauth":{"groups":"admins,users","display_name":"Alice Smith"}}`,
			expect: model.IdentityContext{
				OAuth: model.IdentityOAuthContext{Groups: "admins,users", DisplayName: "Alice Smith"},
			},
		},
		{
			description: "identity without context",
		},
		{
			description: "missing identity",
			missing:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			if !tc.missing {
				_, err := f.store.CreateIdentity(t.Context(), repository.CreateIdentityParams{
					UUID:           t.Name(),
					UserUUID:       user.UUID,
					ProviderType:   "oauth",
					Provider:       "github",
					ProviderUserID: "github-alice",
					ContextJSON:    tc.contextJSON,
				})
				require.NoError(t, err)
			}

			identity, err := svc.Load(t.Context(), t.Name())

			if tc.missing {
				require.ErrorIs(t, err, repository.ErrNotFound)
				assert.Empty(t, identity)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, model.IdentityResult{
				Username:        "alice",
				Email:           "alice@example.com",
				Name:            "Alice",
				Provider:        "github",
				ProviderType:    model.ProviderOAuth,
				ProviderUserID:  "github-alice",
				IdentityContext: tc.expect,
			}, identity)
		})
	}
}

func TestIdentityService_StoreWithOwnTransaction(t *testing.T) {
	f := newIdentityFixture(t)
	svc := f.service(t, "both")
	rollback := errors.New("cancel login")

	type testCase struct {
		description string
		rollback    bool
	}

	testCases := []testCase{
		{
			description: "commit stores user and identity",
		},
		{
			description: "rollback removes user and identity",
			rollback:    true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			f.clearUsers(t)

			var identity repository.Identity
			var err error

			err = f.factory.ProvideTransaction(t.Context(), func(store repository.Store) error {
				identity, err = svc.StoreWithOwnTransaction(t.Context(), store, StoreIdentityParams{
					Username:       "alice",
					Email:          "alice@example.com",
					Name:           "Alice",
					ProviderType:   model.ProviderLocal,
					ProviderID:     "local",
					ProviderUserID: "local:alice",
				})
				if err != nil {
					return err
				}

				if tc.rollback {
					return rollback
				}

				return nil
			})

			if tc.rollback {
				require.ErrorIs(t, err, rollback)
			} else {
				require.NoError(t, err)
			}

			require.NotEmpty(t, identity.UUID)
			require.NotEmpty(t, identity.UserUUID)

			stored, err := f.store.GetIdentityByUUID(t.Context(), identity.UUID)

			if tc.rollback {
				require.ErrorIs(t, err, repository.ErrNotFound)

				_, err = f.store.GetUserByUUID(t.Context(), identity.UserUUID)
				require.ErrorIs(t, err, repository.ErrNotFound)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, identity, stored)

			user, err := f.store.GetUserByUUID(t.Context(), identity.UserUUID)
			require.NoError(t, err)
			assert.Equal(t, repository.User{
				UUID:     identity.UserUUID,
				Username: "alice",
				Email:    "alice@example.com",
				Name:     "Alice",
			}, user)
		})
	}
}
