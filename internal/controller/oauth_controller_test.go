package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/steveiliop56/ding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"github.com/tinyauthapp/tinyauth/internal/test"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

func TestOAuthCallback_Subject(t *testing.T) {
	claims := map[string]gin.H{
		"Bearer first":  {"email": "alice@example.com"},
		"Bearer second": {"email": "alice@other.example", "sub": nil},
		"Bearer third":  {"email": "bob@example.com", "sub": "upstream-id"},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(gin.H{"access_token": r.FormValue("code"), "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(claims[r.Header.Get("Authorization")])
	})
	provider := httptest.NewServer(mux)
	t.Cleanup(provider.Close)

	cfg, runtime := test.CreateTestConfigs(t)
	runtime.OAuthFlowCookieName = "test-oauth-flow"
	runtime.OAuthProviders = map[string]model.OAuthServiceConfig{
		"test": {TokenURL: provider.URL + "/token", UserinfoURL: provider.URL + "/user"},
	}
	var logs bytes.Buffer
	log := logger.NewLogger().WithTestConfig().WithWriter(&logs)
	log.Init()
	dg := ding.New(t.Context())
	broker := service.NewOAuthBrokerService(service.OAuthBrokerServiceInput{Log: log, Runtime: &runtime, Ding: dg, Ctx: t.Context()})
	policy, err := service.NewPolicyEngine(service.PolicyEngineInput{Config: &cfg, Log: log})
	require.NoError(t, err)
	auth, err := service.NewAuthService(service.AuthServiceInput{Config: &cfg, Runtime: &runtime, Log: log, Ding: dg, PolicyEngine: policy})
	require.NoError(t, err)
	tdb, err := test.NewTestDatabase()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tdb.Close()) })
	factory := service.NewStoreFactory(service.StoreFactoryInput{Database: tdb.DB(), DatabaseType: model.DatabaseTypeSQLite})
	identity, err := service.NewIdentityService(service.IdentityServiceInput{Config: &cfg, Runtime: &runtime, StoreFactory: factory})
	require.NoError(t, err)
	sessions := service.NewSessionsService(service.SessionsServiceInput{Config: &cfg, Runtime: &runtime, StoreFactory: factory, Identity: identity})
	router := gin.New()
	NewOAuthController(OAuthControllerInput{
		Log: log, Config: &cfg, RuntimeConfig: &runtime, RouterGroup: router.Group("/api"),
		AuthService: auth, OAuthBroker: broker, IdentityService: identity, SessionsService: sessions,
	})

	login := func(code string) string {
		t.Helper()
		flowID, ok := broker.BeginOAuthFlow("test", service.OAuthCallbackParams{})
		require.True(t, ok)
		flow, ok := broker.GetFlow(flowID)
		require.True(t, ok)
		req := httptest.NewRequest(http.MethodGet, "/api/oauth/callback/test?code="+code+"&state="+flow.State, nil)
		req.AddCookie(&http.Cookie{Name: runtime.OAuthFlowCookieName, Value: flowID})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, runtime.AppURL, rec.Header().Get("Location"))
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Name == runtime.SessionCookieName {
				session, err := sessions.Get(t.Context(), cookie.Value)
				require.NoError(t, err)
				return session.Session.IdentityUUID
			}
		}
		t.Fatal("missing session cookie")
		return ""
	}
	first := login("first")
	second := login("second")
	assert.NotEqual(t, first, second)
	assert.Equal(t, first, login("first"))
	assert.Contains(t, logs.String(), "should return a stable sub claim")
	for _, tc := range []struct{ id, sub string }{
		{first, "oauth:test:alice@example.com"},
		{second, "oauth:test:alice@other.example"},
		{login("third"), "upstream-id"},
	} {
		stored, err := identity.Load(t.Context(), tc.id)
		require.NoError(t, err)
		assert.Equal(t, tc.sub, stored.ProviderUserID)
	}
}

func TestOAuthController_isRedirectSafe(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	cfg, runtime := test.CreateTestConfigs(t)

	type testCase struct {
		description       string
		appURL            string
		cookieDomain      string
		subdomainsEnabled bool
		redirectURI       string
		expected          bool
	}

	tests := []testCase{
		{
			description:       "Exact host match returns true",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://tinyauth.example.com",
			expected:          true,
		},
		{
			description:       "Exact host match is case insensitive",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://TinyAuth.Example.com",
			expected:          true,
		},
		{
			description:       "Exact host match with subdomains disabled returns true",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: false,
			redirectURI:       "https://tinyauth.example.com",
			expected:          true,
		},
		{
			description:       "Subdomain of cookie domain returns true when subdomains enabled",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://sub.example.com",
			expected:          true,
		},
		{
			description:       "Subdomain of cookie domain is case insensitive",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "Example.COM",
			subdomainsEnabled: true,
			redirectURI:       "https://SUB.example.com",
			expected:          true,
		},
		{
			description:       "Subdomain not matching cookie domain returns false",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://sub.evil.com",
			expected:          false,
		},
		{
			description:       "Subdomain returns false when subdomains disabled",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: false,
			redirectURI:       "https://sub.example.com",
			expected:          false,
		},
		{
			description:       "Different port returns false",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://tinyauth.example.com:8080",
			expected:          false,
		},
		{
			description:       "Empty redirect URI returns false",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "",
			expected:          false,
		},
		{
			description:       "Redirect URI without host returns false",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https:/malicious",
			expected:          false,
		},
		{
			description:       "Relative redirect URI returns false",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "/some/path",
			expected:          false,
		},
		{
			description:       "Userinfo trick with malicious host returns false",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://malicious.example.com@evil.com",
			expected:          false,
		},
		{
			description:       "Unparseable redirect URI returns false",
			appURL:            "https://tinyauth.example.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://exa\x7fmple.com",
			expected:          false,
		},
		{
			description:       "Unparseable app URL returns false",
			appURL:            "https://tinyauth.\x7fexample.com",
			cookieDomain:      "example.com",
			subdomainsEnabled: true,
			redirectURI:       "https://tinyauth.example.com",
			expected:          false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			router := gin.Default()
			group := router.Group("/api")
			gin.SetMode(gin.TestMode)

			// Overwrite the app URL, cookie domain and subdomain setting for each test case
			runtime.AppURL = tc.appURL
			runtime.CookieDomain = tc.cookieDomain
			cfg.Auth.SubdomainsEnabled = tc.subdomainsEnabled

			ctrl := NewOAuthController(OAuthControllerInput{
				Log:           log,
				Config:        &cfg,
				RuntimeConfig: &runtime,
				RouterGroup:   group,
			})

			assert.Equal(t, tc.expected, ctrl.isRedirectSafe(tc.redirectURI))
		})
	}
}
