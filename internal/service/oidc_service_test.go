package service

import (
	"context"
	"testing"

	"github.com/steveiliop56/ding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/test"

	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

func newTestUser() UserinfoResponse {
	return UserinfoResponse{
		Sub:               "test-sub",
		Name:              "Test User",
		PreferredUsername: "testuser",
		Email:             "test@example.com",
		Groups:            []string{"admins", "users"},
		UpdatedAt:         1234567890,
		GivenName:         "Test",
		FamilyName:        "User",
		MiddleName:        "M",
		Nickname:          "testy",
		Profile:           "https://example.com/testuser",
		Picture:           "https://example.com/testuser.jpg",
		Website:           "https://testuser.example.com",
		Gender:            "male",
		Birthdate:         "1990-01-01",
		Zoneinfo:          "America/Chicago",
		Locale:            "en-US",
		PhoneNumber:       "+15555550100",
		Address: &model.AddressClaim{
			Formatted:     "123 Main St",
			StreetAddress: "123 Main St",
			Locality:      "Springfield",
			Region:        "IL",
			PostalCode:    "62701",
			Country:       "US",
		},
	}
}

func TestCompileUserinfo(t *testing.T) {
	dir := t.TempDir()

	cfg := model.Config{
		OIDC: model.OIDCConfig{
			PrivateKeyPath: dir + "/key.pem",
			PublicKeyPath:  dir + "/key.pub",
		},
		Auth: model.AuthConfig{
			SessionExpiry: 3600,
		},
	}

	runtime := model.RuntimeConfig{
		AppURL: "https://tinyauth.example.com",
	}

	log := logger.NewLogger().WithTestConfig()
	log.Init()

	ctx := context.TODO()
	dg := ding.New(ctx)

	tdb, err := test.NewTestDatabase()
	require.NoError(t, err)

	storeFactory := NewStoreFactory(StoreFactoryInput{
		DatabaseType: model.DatabaseTypeSQLite,
		Database:     tdb.DB(),
	})

	svc, err := NewOIDCService(OIDCServiceInput{
		Log:          log,
		Config:       &cfg,
		Runtime:      &runtime,
		StoreFactory: storeFactory,
		Ding:         dg,
	})
	require.NoError(t, err)

	type testCase struct {
		description string
		mutate      func(u *UserinfoResponse)
		scope       string
		run         func(t *testing.T, info UserinfoResponse)
	}

	tests := []testCase{
		{
			description: "openid scope only returns sub and updated_at",
			scope:       "openid",
			run: func(t *testing.T, info UserinfoResponse) {
				assert.Equal(t, "test-sub", info.Sub)
				assert.Equal(t, int64(1234567890), info.UpdatedAt)
				assert.Empty(t, info.Name)
				assert.Empty(t, info.Email)
				assert.Nil(t, info.Groups)
				assert.Nil(t, info.PhoneNumberVerified)
				assert.Nil(t, info.Address)
			},
		},
		{
			description: "profile scope returns all profile fields",
			scope:       "openid profile",
			run: func(t *testing.T, info UserinfoResponse) {
				assert.Equal(t, "Test User", info.Name)
				assert.Equal(t, "testuser", info.PreferredUsername)
				assert.Equal(t, "Test", info.GivenName)
				assert.Equal(t, "User", info.FamilyName)
				assert.Equal(t, "M", info.MiddleName)
				assert.Equal(t, "testy", info.Nickname)
				assert.Equal(t, "https://example.com/testuser", info.Profile)
				assert.Equal(t, "https://example.com/testuser.jpg", info.Picture)
				assert.Equal(t, "https://testuser.example.com", info.Website)
				assert.Equal(t, "male", info.Gender)
				assert.Equal(t, "1990-01-01", info.Birthdate)
				assert.Equal(t, "America/Chicago", info.Zoneinfo)
				assert.Equal(t, "en-US", info.Locale)
				assert.Empty(t, info.Email)
			},
		},
		{
			description: "email scope sets email and email_verified true when email present",
			scope:       "openid email",
			run: func(t *testing.T, info UserinfoResponse) {
				assert.Equal(t, "test@example.com", info.Email)
				assert.True(t, info.EmailVerified)
				assert.Empty(t, info.Name)
			},
		},
		{
			description: "email scope sets email_verified false when email absent",
			scope:       "openid email",
			mutate:      func(u *UserinfoResponse) { u.Email = "" },
			run: func(t *testing.T, info UserinfoResponse) {
				assert.Empty(t, info.Email)
				assert.False(t, info.EmailVerified)
			},
		},
		{
			description: "phone scope sets phone_number_verified true when phone present",
			scope:       "openid phone",
			run: func(t *testing.T, info UserinfoResponse) {
				assert.Equal(t, "+15555550100", info.PhoneNumber)
				require.NotNil(t, info.PhoneNumberVerified)
				assert.True(t, *info.PhoneNumberVerified)
			},
		},
		{
			description: "phone scope sets phone_number_verified false when phone absent",
			scope:       "openid phone",
			mutate:      func(u *UserinfoResponse) { u.PhoneNumber = "" },
			run: func(t *testing.T, info UserinfoResponse) {
				require.NotNil(t, info.PhoneNumberVerified)
				assert.False(t, *info.PhoneNumberVerified)
			},
		},
		{
			description: "address scope returns parsed address",
			scope:       "openid address",
			run: func(t *testing.T, info UserinfoResponse) {
				require.NotNil(t, info.Address)
				assert.Equal(t, "123 Main St", info.Address.Formatted)
				assert.Equal(t, "123 Main St", info.Address.StreetAddress)
				assert.Equal(t, "Springfield", info.Address.Locality)
				assert.Equal(t, "IL", info.Address.Region)
				assert.Equal(t, "62701", info.Address.PostalCode)
				assert.Equal(t, "US", info.Address.Country)
			},
		},
		{
			description: "groups scope returns split groups",
			scope:       "openid groups",
			run: func(t *testing.T, info UserinfoResponse) {
				assert.Equal(t, []string{"admins", "users"}, info.Groups)
			},
		},
		{
			description: "all scopes return all fields",
			scope:       "openid profile email phone address groups",
			run: func(t *testing.T, info UserinfoResponse) {
				assert.Equal(t, "Test User", info.Name)
				assert.Equal(t, "test@example.com", info.Email)
				assert.Equal(t, "+15555550100", info.PhoneNumber)
				require.NotNil(t, info.PhoneNumberVerified)
				assert.True(t, *info.PhoneNumberVerified)
				require.NotNil(t, info.Address)
				assert.Equal(t, "Springfield", info.Address.Locality)
				assert.Equal(t, []string{"admins", "users"}, info.Groups)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			user := newTestUser()
			if test.mutate != nil {
				test.mutate(&user)
			}
			info := svc.CompileUserinfo(user, test.scope)
			test.run(t, info)
		})
	}

	t.Cleanup(func() {
		tdb.Close()
	})
}

func TestOIDCService_CreateSub(t *testing.T) {
	testCases := []struct {
		description string
		provider    model.ProviderType
		basicAuth   bool
		legacySub   bool
		providerID  string
		id          string
		username    string
		client      string
		expect      string
		errContains string
	}{
		{
			description: "local identity", id: "local:alice", username: "alice",
			expect: "e8fe3122-5641-50d8-a6f8-4bd1b3727993",
		},
		{
			description: "local profile rename", id: "local:alice", username: "admin",
			expect: "e8fe3122-5641-50d8-a6f8-4bd1b3727993",
		},
		{
			description: "different local identity", id: "local:bob", username: "alice",
			expect: "ec695a4c-cacb-5dd1-ad41-10913120de53",
		},
		{
			description: "local Basic Auth cannot create an OIDC subject", basicAuth: true,
			id: "local:alice", username: "alice", errContains: ErrOIDCBasicAuth.Error(),
		},
		{
			description: "LDAP Basic Auth cannot create a legacy subject", provider: model.ProviderLDAP,
			basicAuth: true, legacySub: true, id: "uid=alice,dc=example,dc=com", username: "alice", errContains: ErrOIDCBasicAuth.Error(),
		},
		{
			description: "OAuth subject", provider: model.ProviderOAuth, providerID: "github",
			id: "alice-id", username: "alice",
			expect: "75a97f88-b66e-5b3b-b483-35de352cbbba",
		},
		{
			description: "OAuth profile rename", provider: model.ProviderOAuth, providerID: "github",
			id: "alice-id", username: "admin",
			expect: "75a97f88-b66e-5b3b-b483-35de352cbbba",
		},
		{
			description: "different OAuth identity", provider: model.ProviderOAuth, providerID: "github",
			id: "bob-id", username: "alice",
			expect: "c2e19ff9-58b0-586c-bc53-8d5ae7575892",
		},
		{
			description: "different OAuth provider", provider: model.ProviderOAuth, providerID: "gitlab",
			id: "alice-id", username: "alice",
			expect: "412512cc-5eb6-51f8-875e-0de6f53ca726",
		},
		{
			description: "LDAP DN", provider: model.ProviderLDAP,
			id: "uid=alice,dc=example,dc=com", username: "alice",
			expect: "0bc9afbb-30a5-5ca0-8b75-80748098d738",
		},
		{
			description: "different provider type", provider: model.ProviderOAuth, providerID: "ldap",
			id: "uid=alice,dc=example,dc=com", username: "alice",
			expect: "be39dfe4-8292-5a14-b97d-deecbfb6eaf7",
		},
		{
			description: "Tailscale identity", provider: model.ProviderTailscale,
			id: "tailscale-alice", username: "alice",
			expect: "51f8337c-57eb-575f-ade2-bb8e6c9f07d9",
		},
		{
			description: "different client", id: "local:alice", username: "alice", client: "other-client",
			expect: "25275726-0be7-5b21-9f8a-643acbe1d19e",
		},
		{
			description: "colon in user ID", provider: model.ProviderOAuth, providerID: "example",
			id: "alice:github", username: "alice",
			expect: "06a3ba4d-ecdf-5962-90ba-9b486e2bba90",
		},
		{
			description: "colon in provider ID", provider: model.ProviderOAuth, providerID: "github:example",
			id: "alice", username: "alice",
			expect: "1d0555f4-0e27-5f15-9704-fcfdd6709c5f",
		},
		{description: "missing local ID", username: "admin", errContains: "invalid local provider user ID"},
		{description: "wrong local prefix", id: "alice", username: "admin", errContains: "invalid local provider user ID"},
		{
			description: "missing OAuth ID", provider: model.ProviderOAuth, providerID: "github",
			username: "alice", errContains: "missing provider user ID",
		},
		{
			description: "missing OAuth provider", provider: model.ProviderOAuth, id: "alice-id",
			username: "alice", errContains: "missing provider ID",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			cfg, _ := test.CreateTestConfigs(t)
			cfg.OIDC.LegacySubEnabled = tc.legacySub
			svc := &OIDCService{config: &cfg}
			context := model.UserContext{Provider: tc.provider, BasicAuth: tc.basicAuth}
			base := model.BaseContext{ProviderUserID: tc.id, Username: tc.username}
			switch tc.provider {
			case model.ProviderLocal:
				context.Local = &model.LocalContext{BaseContext: base}
			case model.ProviderOAuth:
				context.OAuth = &model.OAuthContext{BaseContext: base, ProviderID: tc.providerID}
			case model.ProviderLDAP:
				context.LDAP = &model.LDAPContext{BaseContext: base}
			case model.ProviderTailscale:
				context.Tailscale = &model.TailscaleContext{BaseContext: base}
			}
			client := "client"
			if tc.client != "" {
				client = tc.client
			}

			sub, err := svc.CreateSub(context, client)
			if tc.errContains != "" {
				require.ErrorContains(t, err, tc.errContains)
				assert.Empty(t, sub)
				code, err := svc.CreateCode(AuthorizeRequest{ClientID: client}, context)
				require.ErrorContains(t, err, tc.errContains)
				assert.Empty(t, code)
				return
			}
			require.NoError(t, err)
			assert.Len(t, sub, 36)
			assert.Equal(t, tc.expect, sub)
		})
	}
}

func TestOIDCService_CreateSubLegacy(t *testing.T) {
	testCases := []struct {
		description string
		provider    model.ProviderType
		id          string
		username    string
		expect      string
	}{
		{
			description: "local username", id: "local:alice", username: "alice",
			expect: "53e2221d-9447-5472-acec-3a8bf8f4cbe2",
		},
		{
			description: "linked local username", id: "local:alice", username: "admin",
			expect: "8563041c-1064-5570-8409-2e6ce4432e04",
		},
		{
			description: "OAuth username", provider: model.ProviderOAuth, id: "alice-id", username: "admin",
			expect: "8563041c-1064-5570-8409-2e6ce4432e04",
		},
		{
			description: "provider identity is not required", provider: model.ProviderOAuth, username: "alice",
			expect: "53e2221d-9447-5472-acec-3a8bf8f4cbe2",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			cfg := model.NewDefaultConfiguration(model.RuntimeEnvUnknown)
			svc := &OIDCService{config: cfg}
			context := model.UserContext{Provider: tc.provider}
			base := model.BaseContext{ProviderUserID: tc.id, Username: tc.username}
			if tc.provider == model.ProviderOAuth {
				context.OAuth = &model.OAuthContext{BaseContext: base, ProviderID: "github"}
			} else {
				context.Local = &model.LocalContext{BaseContext: base}
			}

			sub, err := svc.CreateSub(context, "client")
			require.NoError(t, err)
			assert.Equal(t, tc.expect, sub)
		})
	}
}

func TestOIDCService_ConsentIdentity(t *testing.T) {
	local := model.UserContext{
		Provider: model.ProviderLocal,
		Local: &model.LocalContext{BaseContext: model.BaseContext{
			ProviderUserID: "local:alice", Username: "alice",
		}},
	}
	oauth := model.UserContext{
		Provider: model.ProviderOAuth,
		OAuth: &model.OAuthContext{
			BaseContext: model.BaseContext{ProviderUserID: "alice-id", Username: "alice"},
			ProviderID:  "github",
		},
	}

	testCases := []struct {
		description string
		grant       model.UserContext
		user        model.UserContext
		client      string
		shared      bool
		wantErr     error
	}{
		{
			description: "local profile rename", grant: local, shared: true,
			user: model.UserContext{
				Provider: model.ProviderLocal,
				Local: &model.LocalContext{BaseContext: model.BaseContext{
					ProviderUserID: "local:alice", Username: "admin",
				}},
			},
		},
		{
			description: "different local account", grant: local,
			user: model.UserContext{
				Provider: model.ProviderLocal,
				Local: &model.LocalContext{BaseContext: model.BaseContext{
					ProviderUserID: "local:bob", Username: "alice",
				}},
			},
		},
		{
			description: "local and OAuth isolation", grant: local,
			user: model.UserContext{
				Provider: model.ProviderOAuth,
				OAuth: &model.OAuthContext{
					BaseContext: model.BaseContext{ProviderUserID: "local:alice", Username: "alice"},
					ProviderID:  "github",
				},
			},
		},
		{
			description: "different OAuth account", grant: oauth,
			user: model.UserContext{
				Provider: model.ProviderOAuth,
				OAuth: &model.OAuthContext{
					BaseContext: model.BaseContext{ProviderUserID: "bob-id", Username: "alice"},
					ProviderID:  "github",
				},
			},
		},
		{
			description: "different OAuth provider", grant: oauth,
			user: model.UserContext{
				Provider: model.ProviderOAuth,
				OAuth: &model.OAuthContext{
					BaseContext: model.BaseContext{ProviderUserID: "alice-id", Username: "alice"},
					ProviderID:  "gitlab",
				},
			},
		},
		{
			description: "OAuth profile rename", grant: oauth, shared: true,
			user: model.UserContext{
				Provider: model.ProviderOAuth,
				OAuth: &model.OAuthContext{
					BaseContext: model.BaseContext{ProviderUserID: "alice-id", Username: "admin"},
					ProviderID:  "github",
				},
			},
		},
		{
			description: "Basic Auth cannot read or update the local session's consent", grant: local,
			user: model.UserContext{Provider: model.ProviderLocal, Local: local.Local, BasicAuth: true}, wantErr: ErrOIDCBasicAuth,
		},
		{description: "different client", grant: local, user: local, client: "trusted-client-id"},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			cfg, runtime := test.CreateTestConfigs(t)
			cfg.Auth.LinkingMode = "email"
			log := logger.NewLogger().WithTestConfig()
			log.Init()
			tdb, err := test.NewTestDatabase()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, tdb.Close()) })
			factory := NewStoreFactory(StoreFactoryInput{
				Database: tdb.DB(), DatabaseType: model.DatabaseTypeSQLite,
			})
			identity, err := NewIdentityService(IdentityServiceInput{
				Config: &cfg, Runtime: &runtime, StoreFactory: factory,
			})
			require.NoError(t, err)
			for _, user := range []model.UserContext{tc.grant, tc.user} {
				_, err = identity.Store(t.Context(), StoreIdentityParams{
					Username: user.GetUsername(), Email: "alice@example.com", Name: "Alice",
					ProviderType: user.Provider, ProviderID: user.GetProviderID(), ProviderUserID: user.GetProviderUserID(),
				})
				require.NoError(t, err)
			}
			svc, err := NewOIDCService(OIDCServiceInput{
				Config: &cfg, Runtime: &runtime, StoreFactory: factory, Log: log, Ding: ding.New(t.Context()),
			})
			require.NoError(t, err)
			_, err = svc.UpsertOIDCConsent(t.Context(), tc.grant, "openid", "some-client-id")
			require.NoError(t, err)

			client := "some-client-id"
			if tc.client != "" {
				client = tc.client
			}
			consent, err := svc.GetOIDCConsent(t.Context(), tc.user, client)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, consent)
				_, err = svc.UpsertOIDCConsent(t.Context(), tc.user, "profile", client)
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			if tc.shared {
				require.NotNil(t, consent)
				assert.Equal(t, "openid", consent.Scope)
			} else {
				assert.Nil(t, consent)
			}

			updated, err := svc.UpsertOIDCConsent(t.Context(), tc.user, "profile", client)
			require.NoError(t, err)
			original, err := svc.GetOIDCConsent(t.Context(), tc.grant, "some-client-id")
			require.NoError(t, err)
			require.NotNil(t, original)
			if tc.shared {
				assert.Equal(t, "openid profile", updated.Scope)
				assert.Equal(t, updated, *original)
			} else {
				assert.Equal(t, "profile", updated.Scope)
				assert.Equal(t, "openid", original.Scope)
			}
		})
	}
}
