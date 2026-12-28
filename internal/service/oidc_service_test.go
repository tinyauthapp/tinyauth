package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/steveiliop56/ding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/test"

	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/repository"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

func TestOIDCService_DecodeIDToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	const issuer = "https://tinyauth.example.com"
	svc := &OIDCService{issuer: issuer, publicKey: &key.PublicKey}
	past := jwt.NewNumericDate(time.Now().Add(-time.Hour))
	future := jwt.NewNumericDate(time.Now().Add(time.Hour))

	cases := []struct {
		name           string
		withExpiration bool
		issuer         string
		exp, nbf       *jwt.NumericDate
		wantErr        error
	}{
		{"expired logout hint", false, issuer, past, nil, nil},
		{"expired hint with wrong issuer", false, "https://other.example.com", past, nil, jwt.ErrTokenInvalidIssuer},
		{"expired hint with future not-before", false, issuer, past, future, jwt.ErrTokenNotValidYet},
		{"valid token", true, issuer, future, nil, nil},
		{"expired token", true, issuer, past, nil, jwt.ErrTokenExpired},
		{"missing expiration", true, issuer, nil, nil, jwt.ErrTokenRequiredClaimMissing},
		{"missing issuer", true, "", future, nil, jwt.ErrTokenRequiredClaimMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwt.RegisteredClaims{Issuer: tc.issuer, ExpiresAt: tc.exp, NotBefore: tc.nbf}
			token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
			require.NoError(t, err)

			got, err := svc.DecodeIDToken(token, tc.withExpiration)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, claims, got.RegisteredClaims)
		})
	}
}

func newTestUser() Userinfo {
	return Userinfo{
		Subject:   "test-sub",
		UpdatedAt: 1234567890,
		UserinfoClaims: UserinfoClaims{
			Name:              "Test User",
			PreferredUsername: "testuser",
			Email:             "test@example.com",
			Groups:            jwt.ClaimStrings{"admins", "users"},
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
			Address: UserinfoAddressClaims{
				Formatted:     "123 Main St",
				StreetAddress: "123 Main St",
				Locality:      "Springfield",
				Region:        "IL",
				PostalCode:    "62701",
				Country:       "US",
			},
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
		mutate      func(u *Userinfo)
		scope       string
		run         func(t *testing.T, info Userinfo)
	}

	tests := []testCase{
		{
			description: "openid scope only returns sub and updated_at",
			scope:       "openid",
			run: func(t *testing.T, info Userinfo) {
				assert.Equal(t, int64(1234567890), info.UpdatedAt)
				assert.Equal(t, "test-sub", info.Subject)
				assert.Empty(t, info.Name)
				assert.Empty(t, info.Email)
				assert.Nil(t, info.Groups)
				assert.False(t, info.PhoneNumberVerified)
				assert.Equal(t, UserinfoAddressClaims{}, info.Address)
			},
		},
		{
			description: "profile scope returns all profile fields",
			scope:       "openid profile",
			run: func(t *testing.T, info Userinfo) {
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
			run: func(t *testing.T, info Userinfo) {
				assert.Equal(t, "test@example.com", info.Email)
				assert.True(t, info.EmailVerified)
				assert.Empty(t, info.Name)
			},
		},
		{
			description: "email scope sets email_verified false when email absent",
			scope:       "openid email",
			mutate:      func(u *Userinfo) { u.Email = "" },
			run: func(t *testing.T, info Userinfo) {
				assert.Empty(t, info.Email)
				assert.False(t, info.EmailVerified)
			},
		},
		{
			description: "phone scope sets phone_number_verified true when phone present",
			scope:       "openid phone",
			run: func(t *testing.T, info Userinfo) {
				assert.Equal(t, "+15555550100", info.PhoneNumber)
				require.NotNil(t, info.PhoneNumberVerified)
				assert.True(t, info.PhoneNumberVerified)
			},
		},
		{
			description: "phone scope sets phone_number_verified false when phone absent",
			scope:       "openid phone",
			mutate:      func(u *Userinfo) { u.PhoneNumber = "" },
			run: func(t *testing.T, info Userinfo) {
				require.NotNil(t, info.PhoneNumberVerified)
				assert.False(t, info.PhoneNumberVerified)
			},
		},
		{
			description: "address scope returns parsed address",
			scope:       "openid address",
			run: func(t *testing.T, info Userinfo) {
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
			run: func(t *testing.T, info Userinfo) {
				assert.Equal(t, jwt.ClaimStrings{"admins", "users"}, info.Groups)
			},
		},
		{
			description: "all scopes return all fields",
			scope:       "openid profile email phone address groups",
			run: func(t *testing.T, info Userinfo) {
				assert.Equal(t, "Test User", info.Name)
				assert.Equal(t, "test@example.com", info.Email)
				assert.Equal(t, "+15555550100", info.PhoneNumber)
				require.NotNil(t, info.PhoneNumberVerified)
				assert.True(t, info.PhoneNumberVerified)
				require.NotNil(t, info.Address)
				assert.Equal(t, "Springfield", info.Address.Locality)
				assert.Equal(t, jwt.ClaimStrings{"admins", "users"}, info.Groups)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			user := newTestUser()
			if test.mutate != nil {
				test.mutate(&user)
			}
			res := svc.compileScopedUserinfo(user, test.scope)
			test.run(t, res)
		})
	}

	t.Cleanup(func() {
		tdb.Close()
	})
}

func oidcTestUser(t *testing.T, provider model.ProviderType, providerID, id, username string) model.UserContext {
	t.Helper()

	user, err := new(model.UserContext).NewFromSession(model.SessionGetResult{}, model.IdentityResult{
		ProviderType:   provider,
		Provider:       providerID,
		ProviderUserID: id,
		Username:       username,
	})
	require.NoError(t, err)

	return *user
}

func TestOIDCService_CreateSub(t *testing.T) {
	svc := &OIDCService{config: &model.Config{}}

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
			description: "local identity",
			id:          "local:alice",
			username:    "alice",
			expect:      "e8fe3122-5641-50d8-a6f8-4bd1b3727993",
		},
		{
			description: "local profile rename",
			id:          "local:alice",
			username:    "admin",
			expect:      "e8fe3122-5641-50d8-a6f8-4bd1b3727993",
		},
		{
			description: "different local identity",
			id:          "local:bob",
			username:    "alice",
			expect:      "ec695a4c-cacb-5dd1-ad41-10913120de53",
		},
		{
			description: "local Basic Auth cannot create an OIDC subject",
			basicAuth:   true,
			id:          "local:alice",
			username:    "alice",
			errContains: ErrOIDCBasicAuth.Error(),
		},
		{
			description: "LDAP Basic Auth cannot create a legacy subject",
			provider:    model.ProviderLDAP,
			basicAuth:   true,
			legacySub:   true,
			id:          "uid=alice,dc=example,dc=com",
			username:    "alice",
			errContains: ErrOIDCBasicAuth.Error(),
		},
		{
			description: "OAuth subject",
			provider:    model.ProviderOAuth,
			providerID:  "github",
			id:          "alice-id",
			username:    "alice",
			expect:      "75a97f88-b66e-5b3b-b483-35de352cbbba",
		},
		{
			description: "OAuth profile rename",
			provider:    model.ProviderOAuth,
			providerID:  "github",
			id:          "alice-id",
			username:    "admin",
			expect:      "75a97f88-b66e-5b3b-b483-35de352cbbba",
		},
		{
			description: "different OAuth identity",
			provider:    model.ProviderOAuth,
			providerID:  "github",
			id:          "bob-id",
			username:    "alice",
			expect:      "c2e19ff9-58b0-586c-bc53-8d5ae7575892",
		},
		{
			description: "different OAuth provider",
			provider:    model.ProviderOAuth,
			providerID:  "gitlab",
			id:          "alice-id",
			username:    "alice",
			expect:      "412512cc-5eb6-51f8-875e-0de6f53ca726",
		},
		{
			description: "LDAP DN",
			provider:    model.ProviderLDAP,
			id:          "uid=alice,dc=example,dc=com",
			username:    "alice",
			expect:      "0bc9afbb-30a5-5ca0-8b75-80748098d738",
		},
		{
			description: "different provider type",
			provider:    model.ProviderOAuth,
			providerID:  "ldap",
			id:          "uid=alice,dc=example,dc=com",
			username:    "alice",
			expect:      "be39dfe4-8292-5a14-b97d-deecbfb6eaf7",
		},
		{
			description: "Tailscale identity",
			provider:    model.ProviderTailscale,
			id:          "tailscale-alice",
			username:    "alice",
			expect:      "51f8337c-57eb-575f-ade2-bb8e6c9f07d9",
		},
		{
			description: "different client",
			id:          "local:alice",
			username:    "alice",
			client:      "other-client",
			expect:      "25275726-0be7-5b21-9f8a-643acbe1d19e",
		},
		{
			description: "colon in user ID",
			provider:    model.ProviderOAuth,
			providerID:  "example",
			id:          "alice:github",
			username:    "alice",
			expect:      "06a3ba4d-ecdf-5962-90ba-9b486e2bba90",
		},
		{
			description: "colon in provider ID",
			provider:    model.ProviderOAuth,
			providerID:  "github:example",
			id:          "alice",
			username:    "alice",
			expect:      "1d0555f4-0e27-5f15-9704-fcfdd6709c5f",
		},
		{
			description: "missing local ID",
			username:    "admin",
			errContains: "invalid local provider user ID",
		},
		{
			description: "wrong local prefix",
			id:          "alice",
			username:    "admin",
			errContains: "invalid local provider user ID",
		},
		{
			description: "missing OAuth ID",
			provider:    model.ProviderOAuth,
			providerID:  "github",
			username:    "alice",
			errContains: "missing provider user ID",
		},
		{
			description: "missing OAuth provider",
			provider:    model.ProviderOAuth,
			id:          "alice-id",
			username:    "alice",
			errContains: "missing provider ID",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			svc.config.OIDC.LegacySubEnabled = tc.legacySub

			user := oidcTestUser(t, tc.provider, tc.providerID, tc.id, tc.username)
			user.BasicAuth = tc.basicAuth

			client := "client"
			if tc.client != "" {
				client = tc.client
			}

			sub, err := svc.CreateSub(user, client)

			if tc.errContains != "" {
				require.ErrorContains(t, err, tc.errContains)
				assert.Empty(t, sub)

				code, err := svc.CreateCode(AuthorizeRequest{ClientID: client}, user)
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
	cfg := model.NewDefaultConfiguration(model.RuntimeEnvUnknown)
	svc := &OIDCService{config: cfg}

	testCases := []struct {
		description string
		provider    model.ProviderType
		id          string
		username    string
		expect      string
	}{
		{
			description: "local username",
			id:          "local:alice",
			username:    "alice",
			expect:      "53e2221d-9447-5472-acec-3a8bf8f4cbe2",
		},
		{
			description: "linked local username",
			id:          "local:alice",
			username:    "admin",
			expect:      "8563041c-1064-5570-8409-2e6ce4432e04",
		},
		{
			description: "OAuth username",
			provider:    model.ProviderOAuth,
			id:          "alice-id",
			username:    "admin",
			expect:      "8563041c-1064-5570-8409-2e6ce4432e04",
		},
		{
			description: "provider identity is not required",
			provider:    model.ProviderOAuth,
			username:    "alice",
			expect:      "53e2221d-9447-5472-acec-3a8bf8f4cbe2",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			user := oidcTestUser(t, tc.provider, "github", tc.id, tc.username)

			sub, err := svc.CreateSub(user, "client")
			require.NoError(t, err)

			assert.Equal(t, tc.expect, sub)
		})
	}
}

func TestOIDCService_ConsentIdentity(t *testing.T) {
	cfg, runtime := test.CreateTestConfigs(t)
	cfg.Auth.LinkingMode = "email"

	log := logger.NewLogger().WithTestConfig()
	log.Init()

	factory := newTestStoreFactory(t)
	identity, err := NewIdentityService(IdentityServiceInput{
		Config:       &cfg,
		Runtime:      &runtime,
		StoreFactory: factory,
	})
	require.NoError(t, err)

	svc, err := NewOIDCService(OIDCServiceInput{
		Config:       &cfg,
		Runtime:      &runtime,
		StoreFactory: factory,
		Log:          log,
		Ding:         ding.New(t.Context()),
	})
	require.NoError(t, err)

	store, err := factory.ProvideStore()
	require.NoError(t, err)

	local := oidcTestUser(t, model.ProviderLocal, "local", "local:alice", "alice")
	oauth := oidcTestUser(t, model.ProviderOAuth, "github", "alice-id", "alice")

	basic := local
	basic.BasicAuth = true

	testCases := []struct {
		description string
		grant       model.UserContext
		user        model.UserContext
		client      string
		shared      bool
		wantErr     error
	}{
		{
			description: "local profile rename",
			grant:       local,
			shared:      true,
			user:        oidcTestUser(t, model.ProviderLocal, "local", "local:alice", "admin"),
		},
		{
			description: "different local account",
			grant:       local,
			user:        oidcTestUser(t, model.ProviderLocal, "local", "local:bob", "alice"),
		},
		{
			description: "local and OAuth isolation",
			grant:       local,
			user:        oidcTestUser(t, model.ProviderOAuth, "github", "local:alice", "alice"),
		},
		{
			description: "different OAuth account",
			grant:       oauth,
			user:        oidcTestUser(t, model.ProviderOAuth, "github", "bob-id", "alice"),
		},
		{
			description: "different OAuth provider",
			grant:       oauth,
			user:        oidcTestUser(t, model.ProviderOAuth, "gitlab", "alice-id", "alice"),
		},
		{
			description: "OAuth profile rename",
			grant:       oauth,
			shared:      true,
			user:        oidcTestUser(t, model.ProviderOAuth, "github", "alice-id", "admin"),
		},
		{
			description: "Basic Auth cannot read or update the local session's consent",
			grant:       local,
			user:        basic,
			wantErr:     ErrOIDCBasicAuth,
		},
		{
			description: "different client",
			grant:       local,
			user:        local,
			client:      "trusted-client-id",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			err := store.DeleteOIDCConsentByClientID(t.Context(), "some-client-id")
			require.NoError(t, err)

			err = store.DeleteOIDCConsentByClientID(t.Context(), "trusted-client-id")
			require.NoError(t, err)

			for _, user := range []model.UserContext{tc.grant, tc.user} {
				_, err = identity.Store(t.Context(), StoreIdentityParams{
					Username:       user.GetUsername(),
					Email:          "alice@example.com",
					Name:           "Alice",
					ProviderType:   user.Provider,
					ProviderID:     user.GetProviderID(),
					ProviderUserID: user.GetProviderUserID(),
				})
				require.NoError(t, err)
			}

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

func TestOIDCService_RefreshAccessTokenRotation(t *testing.T) {
	dir := t.TempDir()

	cfg := model.Config{
		OIDC: model.OIDCConfig{
			PrivateKeyPath: dir + "/key.pem",
			PublicKeyPath:  dir + "/key.pub",
			Clients: map[string]model.OIDCClientConfig{
				"test-client": {
					ClientID:     "test-client",
					ClientSecret: "test-secret",
				},
			},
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

	ctx := context.Background()
	dg := ding.New(ctx)

	tdb, err := test.NewTestDatabase()
	require.NoError(t, err)

	t.Cleanup(func() {
		tdb.Close()
	})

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
	require.NotNil(t, svc)

	// createSession issues a token pair for its own subject and returns the
	// refresh token, so every case rotates its own session.
	createSession := func(t *testing.T, sub string) string {
		t.Helper()

		user := newTestUser()
		user.Subject = sub

		res, err := svc.GenerateAccessToken(GenerateAccessTokenParams{
			Ctx:    ctx,
			Client: &model.OIDCClientConfig{ClientID: "test-client"},
			CodeEntry: &AuthorizeCodeEntry{
				Scope:    "openid",
				ClientID: "test-client",
				Nonce:    "test-nonce",
				Userinfo: user,
				AuthTime: time.Now(),
			},
		})
		require.NoError(t, err)

		return res.RefreshToken
	}

	t.Run("rotation issues a new token and the new token works", func(t *testing.T) {
		tokenA := createSession(t, "rotation-sub")

		resB, err := svc.RefreshAccessToken(ctx, tokenA, "test-client")
		require.NoError(t, err)
		require.NotEmpty(t, resB.RefreshToken)
		assert.NotEqual(t, tokenA, resB.RefreshToken)

		resC, err := svc.RefreshAccessToken(ctx, resB.RefreshToken, "test-client")
		require.NoError(t, err)
		assert.NotEqual(t, resB.RefreshToken, resC.RefreshToken)
	})

	t.Run("second refresh with the same token fails", func(t *testing.T) {
		tokenA := createSession(t, "double-refresh-sub")

		_, err := svc.RefreshAccessToken(ctx, tokenA, "test-client")
		require.NoError(t, err)

		_, err = svc.RefreshAccessToken(ctx, tokenA, "test-client")
		require.ErrorIs(t, err, ErrRefreshTokenReuse)
	})

	t.Run("replaying a rotated-out token revokes the session", func(t *testing.T) {
		tokenA := createSession(t, "replay-sub")

		resB, err := svc.RefreshAccessToken(ctx, tokenA, "test-client")
		require.NoError(t, err)

		_, err = svc.RefreshAccessToken(ctx, tokenA, "test-client")
		require.ErrorIs(t, err, ErrRefreshTokenReuse)

		// The session the legitimate rotation created is revoked too, so
		// the current token is dead as well.
		_, err = svc.RefreshAccessToken(ctx, resB.RefreshToken, "test-client")
		require.ErrorIs(t, err, ErrTokenNotFound)

		store, err := storeFactory.ProvideStore()
		require.NoError(t, err)

		_, err = store.GetOIDCSessionBySub(ctx, "replay-sub")
		require.ErrorIs(t, err, repository.ErrNotFound)
	})

	t.Run("unknown token is not treated as reuse", func(t *testing.T) {
		_, err := svc.RefreshAccessToken(ctx, "never-issued-token", "test-client")
		require.ErrorIs(t, err, ErrTokenNotFound)
	})

	t.Run("concurrent refreshes of one token succeed exactly once", func(t *testing.T) {
		tokenA := createSession(t, "concurrent-sub")

		var wg sync.WaitGroup

		errs := make([]error, 2)

		for i := range errs {
			wg.Add(1)

			go func() {
				defer wg.Done()
				_, errs[i] = svc.RefreshAccessToken(ctx, tokenA, "test-client")
			}()
		}

		wg.Wait()

		successes := 0

		for _, err := range errs {
			if err == nil {
				successes++
			}
		}

		assert.Equal(t, 1, successes)
	})
}
