package model

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/repository"
)

func TestContext(t *testing.T) {
	newGinCtx := func(value any, set bool) *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		if set {
			c.Set("context", value)
		}
		return c
	}

	tests := []struct {
		description string
		context     *UserContext
		run         func(*testing.T, *UserContext) any
		expected    any
	}{
		{
			description: "IsAuthenticated reflects Authenticated field",
			context:     &UserContext{Authenticated: true},
			run:         func(t *testing.T, c *UserContext) any { return c.IsAuthenticated() },
			expected:    true,
		},
		{
			description: "IsLocal returns true for ProviderLocal",
			context:     &UserContext{Provider: ProviderLocal, Local: &LocalContext{}},
			run:         func(t *testing.T, c *UserContext) any { return c.IsLocal() },
			expected:    true,
		},
		{
			description: "IsOAuth returns true for ProviderOAuth",
			context:     &UserContext{Provider: ProviderOAuth, OAuth: &OAuthContext{}},
			run:         func(t *testing.T, c *UserContext) any { return c.IsOAuth() },
			expected:    true,
		},
		{
			description: "IsLDAP returns true for ProviderLDAP",
			context:     &UserContext{Provider: ProviderLDAP, LDAP: &LDAPContext{}},
			run:         func(t *testing.T, c *UserContext) any { return c.IsLDAP() },
			expected:    true,
		},
		{
			description: "IsBasicAuth recognizes LDAP users authenticated with Basic credentials",
			context:     &UserContext{Provider: ProviderLDAP, LDAP: &LDAPContext{}, BasicAuth: true},
			run:         func(t *testing.T, c *UserContext) any { return c.IsBasicAuth() },
			expected:    true,
		},
		{
			description: "NewFromSession local session is authenticated and ProviderLocal",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				got, err := c.NewFromSession(SessionGetResult{
					Session: repository.Session{
						CreatedAt: time.Now().Unix(),
					},
				}, IdentityResult{
					Username:     "alice",
					Email:        "alice@example.com",
					Name:         "Alice",
					Provider:     "local",
					ProviderType: ProviderLocal,
				})
				require.NoError(t, err)
				return [2]any{got.Provider, got.Authenticated}
			},
			expected: [2]any{ProviderLocal, true},
		},
		{
			description: "NewFromSession local session with TotpPending is not authenticated",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				got, err := c.NewFromSession(SessionGetResult{
					Session: repository.Session{
						CreatedAt: time.Now().Unix(),
					},
					SessionContext: SessionContext{
						Local: SessionLocalContext{
							TOTPPending: true,
						},
					},
				}, IdentityResult{
					Username:     "bob",
					Provider:     "local",
					ProviderType: ProviderLocal,
				})
				require.NoError(t, err)
				return got.Authenticated
			},
			expected: false,
		},
		{
			description: "NewFromSession ldap session is ProviderLDAP",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				got, err := c.NewFromSession(SessionGetResult{
					Session: repository.Session{
						CreatedAt: time.Now().Unix(),
					},
				}, IdentityResult{
					Username:     "carol",
					Provider:     "ldap",
					ProviderType: ProviderLDAP,
				})
				require.NoError(t, err)
				return got.Provider
			},
			expected: ProviderLDAP,
		},
		{
			description: "NewFromSession unknown provider defaults to OAuth and populates oauth fields",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				got, err := c.NewFromSession(SessionGetResult{
					Session: repository.Session{
						CreatedAt: time.Now().Unix(),
					},
				}, IdentityResult{
					Username:       "dave",
					Provider:       "github",
					ProviderType:   ProviderOAuth,
					ProviderUserID: "sub-123",
					IdentityContext: IdentityContext{
						OAuth: IdentityOAuthContext{
							DisplayName: "GitHub",
							Groups:      "devs,admins",
						},
					},
				})
				require.NoError(t, err)
				return [5]any{got.Provider, got.OAuth.ProviderID, got.OAuth.ProviderUserID, got.OAuth.DisplayName, got.OAuth.Groups}
			},
			expected: [5]any{ProviderOAuth, "github", "sub-123", "GitHub", []string{"devs", "admins"}},
		},
		{
			description: "Local getters return BaseContext fields",
			context: &UserContext{
				Provider: ProviderLocal,
				Local:    &LocalContext{BaseContext: BaseContext{Username: "alice", Email: "alice@example.com", Name: "Alice"}},
			},
			run: func(t *testing.T, c *UserContext) any {
				return [3]string{c.GetUsername(), c.GetEmail(), c.GetName()}
			},
			expected: [3]string{"alice", "alice@example.com", "Alice"},
		},
		{
			description: "Basic Auth local users retain local profile fields",
			context: &UserContext{
				BasicAuth: true,
				Provider:  ProviderLocal,
				Local:     &LocalContext{BaseContext: BaseContext{Username: "bob", Email: "bob@example.com", Name: "Bob"}},
			},
			run: func(t *testing.T, c *UserContext) any {
				return [3]string{c.GetUsername(), c.GetEmail(), c.GetName()}
			},
			expected: [3]string{"bob", "bob@example.com", "Bob"},
		},
		{
			description: "LDAP getters return LDAP fields",
			context: &UserContext{
				Provider: ProviderLDAP,
				LDAP:     &LDAPContext{BaseContext: BaseContext{Username: "carol", Email: "carol@example.com", Name: "Carol"}},
			},
			run: func(t *testing.T, c *UserContext) any {
				return [3]string{c.GetUsername(), c.GetEmail(), c.GetName()}
			},
			expected: [3]string{"carol", "carol@example.com", "Carol"},
		},
		{
			description: "OAuth getters return OAuth fields",
			context: &UserContext{
				Provider: ProviderOAuth,
				OAuth:    &OAuthContext{BaseContext: BaseContext{Username: "dave", Email: "dave@example.com", Name: "Dave"}},
			},
			run: func(t *testing.T, c *UserContext) any {
				return [3]string{c.GetUsername(), c.GetEmail(), c.GetName()}
			},
			expected: [3]string{"dave", "dave@example.com", "Dave"},
		},
		{
			description: "ProviderName returns 'local' for ProviderLocal",
			context:     &UserContext{Provider: ProviderLocal},
			run:         func(t *testing.T, c *UserContext) any { return c.GetProviderID() },
			expected:    "local",
		},
		{
			description: "ProviderName returns 'ldap' for LDAP users authenticated with Basic credentials",
			context:     &UserContext{Provider: ProviderLDAP, BasicAuth: true},
			run:         func(t *testing.T, c *UserContext) any { return c.GetProviderID() },
			expected:    "ldap",
		},
		{
			description: "ProviderName returns 'ldap' for ProviderLDAP",
			context:     &UserContext{Provider: ProviderLDAP},
			run:         func(t *testing.T, c *UserContext) any { return c.GetProviderID() },
			expected:    "ldap",
		},
		{
			description: "ProviderName returns OAuth provider ID for ProviderOAuth",
			context: &UserContext{
				Provider: ProviderOAuth,
				OAuth:    &OAuthContext{ProviderID: "github"},
			},
			run:      func(t *testing.T, c *UserContext) any { return c.GetProviderID() },
			expected: "github",
		},
		{
			description: "TOTPPending returns true when local context is pending",
			context: &UserContext{
				Provider: ProviderLocal,
				Local:    &LocalContext{TOTPPending: true},
			},
			run:      func(t *testing.T, c *UserContext) any { return c.TOTPPending() },
			expected: true,
		},
		{
			description: "TOTPPending returns false when local context is not pending",
			context: &UserContext{
				Provider: ProviderLocal,
				Local:    &LocalContext{TOTPPending: false},
			},
			run:      func(t *testing.T, c *UserContext) any { return c.TOTPPending() },
			expected: false,
		},
		{
			description: "TOTPPending returns false for non-local providers",
			context:     &UserContext{Provider: ProviderOAuth, OAuth: &OAuthContext{}},
			run:         func(t *testing.T, c *UserContext) any { return c.TOTPPending() },
			expected:    false,
		},
		{
			description: "OAuthName returns DisplayName for ProviderOAuth",
			context: &UserContext{
				Provider: ProviderOAuth,
				OAuth:    &OAuthContext{DisplayName: "Google"},
			},
			run:      func(t *testing.T, c *UserContext) any { return c.OAuthName() },
			expected: "Google",
		},
		{
			description: "OAuthName returns empty string for non-oauth providers",
			context:     &UserContext{Provider: ProviderLocal, Local: &LocalContext{}},
			run:         func(t *testing.T, c *UserContext) any { return c.OAuthName() },
			expected:    "",
		},
		{
			description: "NewFromGin populates context from gin value",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				stored := &UserContext{
					Authenticated: true,
					Provider:      ProviderLocal,
					Local:         &LocalContext{BaseContext: BaseContext{Username: "alice"}},
				}
				got, err := c.NewFromGin(newGinCtx(stored, true))
				require.NoError(t, err)
				return [2]any{got.Authenticated, got.GetUsername()}
			},
			expected: [2]any{true, "alice"},
		},
		{
			description: "NewFromGin returns error when context value is missing",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				_, err := c.NewFromGin(newGinCtx(nil, false))
				return err.Error()
			},
			expected: ErrUserContextNotFound.Error(),
		},
		{
			description: "NewFromGin returns error when context value has wrong type",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				_, err := c.NewFromGin(newGinCtx("not a user context", true))
				return err.Error()
			},
			expected: "invalid user context type",
		},
		{
			description: "NewFromGin returns an error when context doesn't include user information",
			context:     &UserContext{},
			run: func(t *testing.T, c *UserContext) any {
				_, err := c.NewFromGin(newGinCtx(&UserContext{Provider: ProviderLocal}, true))
				return err.Error()
			},
			expected: "incomplete user context",
		},
		{
			description: "Getters should not panic if provider context is empty",
			context:     &UserContext{Provider: ProviderLocal},
			run: func(t *testing.T, c *UserContext) any {
				return [3]string{c.GetUsername(), c.GetEmail(), c.GetName()}
			},
			expected: [3]string{"", "", ""},
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			assert.Equal(t, test.expected, test.run(t, test.context))
		})
	}
}

func TestUserContext_GetProviderUserID(t *testing.T) {
	testCases := []struct {
		description string
		provider    ProviderType
		id          string
	}{
		{description: "local username keeps prefix", provider: ProviderLocal, id: "local:alice"},
		{description: "OAuth subject is unchanged", provider: ProviderOAuth, id: "local:alice"},
		{description: "LDAP DN is unchanged", provider: ProviderLDAP, id: "uid=alice,dc=example,dc=com"},
		{description: "Tailscale user ID is unchanged", provider: ProviderTailscale, id: "tailscale-alice"},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			context, err := new(UserContext).NewFromSession(SessionGetResult{}, IdentityResult{
				ProviderType: tc.provider, ProviderUserID: tc.id,
			})
			require.NoError(t, err)
			assert.Equal(t, tc.id, context.GetProviderUserID())
		})
	}
}

func TestUserContext_GetAuthUsername(t *testing.T) {
	testCases := []struct {
		description string
		context     UserContext
		expect      string
		expectErr   bool
	}{
		{
			description: "local identity overrides linked username",
			context: UserContext{
				Provider: ProviderLocal,
				Local: &LocalContext{BaseContext: BaseContext{
					ProviderUserID: "local:alice", Username: "admin",
				}},
			},
			expect: "alice",
		},
		{
			description: "basic auth uses local identity",
			context: UserContext{
				Provider:  ProviderLocal,
				BasicAuth: true,
				Local: &LocalContext{BaseContext: BaseContext{
					ProviderUserID: "local:alice", Username: "admin",
				}},
			},
			expect: "alice",
		},
		{
			description: "missing local ID is rejected",
			context: UserContext{
				Provider: ProviderLocal, Local: &LocalContext{BaseContext: BaseContext{Username: "admin"}},
			},
			expectErr: true,
		},
		{
			description: "wrong local prefix is rejected",
			context: UserContext{
				Provider: ProviderLocal,
				Local: &LocalContext{BaseContext: BaseContext{
					ProviderUserID: "alice", Username: "admin",
				}},
			},
			expectErr: true,
		},
		{
			description: "empty local username is rejected",
			context: UserContext{
				Provider: ProviderLocal,
				Local: &LocalContext{BaseContext: BaseContext{
					ProviderUserID: "local:", Username: "admin",
				}},
			},
			expectErr: true,
		},
		{
			description: "OAuth username is unchanged",
			context: UserContext{
				Provider: ProviderOAuth,
				OAuth: &OAuthContext{BaseContext: BaseContext{
					ProviderUserID: "subject-123", Username: "alice",
				}},
			},
			expect: "alice",
		},
		{
			description: "LDAP username is not its DN",
			context: UserContext{
				Provider: ProviderLDAP,
				LDAP: &LDAPContext{BaseContext: BaseContext{
					ProviderUserID: "uid=alice,dc=example,dc=com", Username: "alice",
				}},
			},
			expect: "alice",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			username, err := tc.context.GetAuthUsername()
			if tc.expectErr {
				require.Error(t, err)
				assert.Empty(t, username)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expect, username)
		})
	}
}
