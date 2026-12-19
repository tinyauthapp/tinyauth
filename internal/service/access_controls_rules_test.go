package service

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

func TestUserAllowedRule(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	rule := &UserAllowedRule{Log: log}

	tests := []struct {
		name     string
		ctx      *ACLContext
		expected Effect
	}{
		{
			name: "denies when user context is nil",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Whitelist: "alice"},
				},
				UserContext: nil,
			},
			expected: EffectDeny,
		},
		{
			name: "abstains when ACLs are nil",
			ctx: &ACLContext{
				ACLs: nil,
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:alice", Username: "alice"},
					},
				},
			},
			expected: EffectAbstain,
		},
		{
			name: "abstains when filter is empty",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Whitelist: ""},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						BaseContext: model.BaseContext{Username: "alice"},
					},
				},
			},
			expected: EffectAbstain,
		},
		{
			name: "denies missing local ID without ACLs",
			ctx: &ACLContext{
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{Username: "admin"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "allows OAuth user when email matches whitelist",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Whitelist: "allowed@example.com"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						BaseContext: model.BaseContext{
							Username: "different-username",
							Email:    "allowed@example.com",
						},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "denies OAuth user when email does not match whitelist",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Whitelist: "allowed@example.com"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						BaseContext: model.BaseContext{Email: "denied@example.com"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "denies for OAuth user when whitelist filter is invalid",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Whitelist: "/[/"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						BaseContext: model.BaseContext{Email: "allowed@example.com"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "denies local user when username matches block list",
			ctx: &ACLContext{
				ACLs: &model.App{
					Users: model.AppUsers{Block: "alice,bob"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:alice", Username: "alice"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "allows local user when username does not match block list",
			ctx: &ACLContext{
				ACLs: &model.App{
					Users: model.AppUsers{Block: "alice,bob"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:charlie", Username: "charlie"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "denies when block list filter is invalid",
			ctx: &ACLContext{
				ACLs: &model.App{
					Users: model.AppUsers{Block: "/[/"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:alice", Username: "alice"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "abstains when allow list is empty",
			ctx: &ACLContext{
				ACLs: &model.App{
					Users: model.AppUsers{Allow: ""},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:alice", Username: "alice"},
					},
				},
			},
			expected: EffectAbstain,
		},
		{
			name: "allows local user when username matches allow list",
			ctx: &ACLContext{
				ACLs: &model.App{
					Users: model.AppUsers{Allow: "alice,bob"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:alice", Username: "alice"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "denies local user when username does not match allow list",
			ctx: &ACLContext{
				ACLs: &model.App{
					Users: model.AppUsers{Allow: "alice,bob"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:charlie", Username: "charlie"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "denies when allow list filter is invalid",
			ctx: &ACLContext{
				ACLs: &model.App{
					Users: model.AppUsers{Allow: "/[/"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{ProviderUserID: "local:alice", Username: "alice"},
					},
				},
			},
			expected: EffectDeny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, rule.Evaluate(tt.ctx))
		})
	}
}

func TestUserAllowedRule_LocalIdentity(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	rule := &UserAllowedRule{Log: log}

	testCases := []struct {
		description string
		id          string
		users       model.AppUsers
		expect      Effect
	}{
		{
			description: "allow local name",
			id:          "local:alice",
			users:       model.AppUsers{Allow: "alice"},
			expect:      EffectAllow,
		},
		{
			description: "alias cannot grant access",
			id:          "local:alice",
			users:       model.AppUsers{Allow: "admin"},
			expect:      EffectDeny,
		},
		{
			description: "alias cannot bypass block",
			id:          "local:alice",
			users:       model.AppUsers{Block: "alice"},
			expect:      EffectDeny,
		},
		{
			description: "alias does not match block",
			id:          "local:alice",
			users:       model.AppUsers{Block: "admin"},
			expect:      EffectAllow,
		},
		{
			description: "missing ID is denied",
			users:       model.AppUsers{Allow: "/.*/"},
			expect:      EffectDeny,
		},
		{
			description: "wrong prefix is denied",
			id:          "alice",
			users:       model.AppUsers{Allow: "/.*/"},
			expect:      EffectDeny,
		},
		{
			description: "empty local name is denied",
			id:          "local:",
			users:       model.AppUsers{Block: "other"},
			expect:      EffectDeny,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			context := &ACLContext{
				ACLs: &model.App{Users: tc.users},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{
							ProviderUserID: tc.id,
							Username:       "admin",
						},
					},
				},
			}

			effect := rule.Evaluate(context)

			assert.Equal(t, tc.expect, effect)
		})
	}
}

func TestOAuthGroupRule(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	rule := &OAuthGroupRule{Log: log}

	tests := []struct {
		name     string
		ctx      *ACLContext
		expected Effect
	}{
		{
			name: "denies when user context is nil",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Whitelist: "alice"},
				},
				UserContext: nil,
			},
			expected: EffectDeny,
		},
		{
			name: "allows when ACLs are nil",
			ctx: &ACLContext{
				ACLs: nil,
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						Groups: []string{"admins"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "allows when user is not OAuth",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Groups: "admins"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{Username: "alice"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "allows when group filter is empty",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Groups: ""},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						BaseContext: model.BaseContext{Username: "alice"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "allows when provider is an override provider regardless of groups",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Groups: "admins"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						ProviderID: "google",
						Groups:     []string{"unrelated"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "allows OAuth user when a group matches",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Groups: "admins,users"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						ProviderID: "custom",
						Groups:     []string{"users"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "denies OAuth user when no group matches",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Groups: "admins"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						ProviderID: "custom",
						Groups:     []string{"users", "guests"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "denies OAuth user when user has no groups",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Groups: "admins"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						ProviderID: "custom",
						Groups:     nil,
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "denies when groups filter is invalid",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Groups: "/[/"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderOAuth,
					OAuth: &model.OAuthContext{
						ProviderID: "custom",
						Groups:     []string{"admins"},
					},
				},
			},
			expected: EffectDeny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, rule.Evaluate(tt.ctx))
		})
	}
}

func TestLDAPGroupRule(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	rule := &LDAPGroupRule{Log: log}

	tests := []struct {
		name     string
		ctx      *ACLContext
		expected Effect
	}{
		{
			name: "denies when user context is nil",
			ctx: &ACLContext{
				ACLs: &model.App{
					OAuth: model.AppOAuth{Whitelist: "alice"},
				},
				UserContext: nil,
			},
			expected: EffectDeny,
		},
		{
			name: "allows when acls are nil",
			ctx: &ACLContext{
				ACLs: nil,
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{Username: "alice"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "allows when user is not LDAP",
			ctx: &ACLContext{
				ACLs: &model.App{
					LDAP: model.AppLDAP{Groups: "admins"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLocal,
					Local: &model.LocalContext{
						BaseContext: model.BaseContext{Username: "alice"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "allows when group filter is empty",
			ctx: &ACLContext{
				ACLs: &model.App{
					LDAP: model.AppLDAP{Groups: ""},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLDAP,
					LDAP: &model.LDAPContext{
						BaseContext: model.BaseContext{Username: "alice"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "allows LDAP user when a group matches",
			ctx: &ACLContext{
				ACLs: &model.App{
					LDAP: model.AppLDAP{Groups: "admins,users"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLDAP,
					LDAP: &model.LDAPContext{
						Groups: []string{"users"},
					},
				},
			},
			expected: EffectAllow,
		},
		{
			name: "denies LDAP user when no group matches",
			ctx: &ACLContext{
				ACLs: &model.App{
					LDAP: model.AppLDAP{Groups: "admins"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLDAP,
					LDAP: &model.LDAPContext{
						Groups: []string{"users", "guests"},
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "denies LDAP user when user has no groups",
			ctx: &ACLContext{
				ACLs: &model.App{
					LDAP: model.AppLDAP{Groups: "admins"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLDAP,
					LDAP: &model.LDAPContext{
						Groups: nil,
					},
				},
			},
			expected: EffectDeny,
		},
		{
			name: "denies when groups filter is invalid",
			ctx: &ACLContext{
				ACLs: &model.App{
					LDAP: model.AppLDAP{Groups: "/[/"},
				},
				UserContext: &model.UserContext{
					Provider: model.ProviderLDAP,
					LDAP: &model.LDAPContext{
						Groups: []string{"admins"},
					},
				},
			},
			expected: EffectDeny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, rule.Evaluate(tt.ctx))
		})
	}
}

func TestAuthEnabledRule(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	rule := &AuthEnabledRule{Log: log}

	tests := []struct {
		name     string
		ctx      *ACLContext
		expected Effect
	}{
		{
			name: "deny when ACLs are nil",
			ctx: &ACLContext{
				ACLs: nil,
				Path: "/anything",
			},
			expected: EffectDeny,
		},
		{
			name: "allows when path does not match block regex",
			ctx: &ACLContext{
				ACLs: &model.App{
					Path: model.AppPath{Block: "^/admin"},
				},
				Path: "/public",
			},
			expected: EffectAllow,
		},
		{
			name: "denies when path matches block regex and no allow regex",
			ctx: &ACLContext{
				ACLs: &model.App{
					Path: model.AppPath{Block: "^/admin"},
				},
				Path: "/admin/users",
			},
			expected: EffectDeny,
		},
		{
			name: "allows when path matches allow regex",
			ctx: &ACLContext{
				ACLs: &model.App{
					Path: model.AppPath{Allow: "^/public"},
				},
				Path: "/public/index",
			},
			expected: EffectAllow,
		},
		{
			name: "denies when path does not match allow regex",
			ctx: &ACLContext{
				ACLs: &model.App{
					Path: model.AppPath{Allow: "^/public"},
				},
				Path: "/private",
			},
			expected: EffectDeny,
		},
		{
			name: "allows when blocked path is also explicitly allowed",
			ctx: &ACLContext{
				ACLs: &model.App{
					Path: model.AppPath{
						Block: "^/admin",
						Allow: "^/admin/public",
					},
				},
				Path: "/admin/public/page",
			},
			expected: EffectAllow,
		},
		{
			name: "denies when block regex fails to compile",
			ctx: &ACLContext{
				ACLs: &model.App{
					Path: model.AppPath{Block: "[invalid"},
				},
				Path: "/anything",
			},
			expected: EffectDeny,
		},
		{
			name: "denies when allow regex fails to compile",
			ctx: &ACLContext{
				ACLs: &model.App{
					Path: model.AppPath{Allow: "[invalid"},
				},
				Path: "/anything",
			},
			expected: EffectDeny,
		},
		{
			name: "denies when no path rules are configured",
			ctx: &ACLContext{
				ACLs: &model.App{},
				Path: "/anything",
			},
			expected: EffectDeny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, rule.Evaluate(tt.ctx))
		})
	}
}

func TestIPAllowedRule(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	tests := []struct {
		name     string
		config   model.Config
		ctx      *ACLContext
		expected Effect
	}{
		{
			name: "when trusted proxies are not configured, IP is allowed",
			ctx: &ACLContext{
				ACLs: &model.App{},
				IP:   net.ParseIP("10.0.0.1"),
			},
			expected: EffectAllow,
		},
		{
			name: "allows when ACLs are nil and no global lists configured",
			ctx: &ACLContext{
				ACLs:                     nil,
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "denies when IP matches app block list",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Block: []string{"10.0.0.1"}},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "denies when IP matches global block list",
			config: model.Config{
				Auth: model.AuthConfig{
					IP: model.IPConfig{Block: []string{"10.0.0.0/24"}},
				},
			},
			ctx: &ACLContext{
				ACLs:                     &model.App{},
				IP:                       net.ParseIP("10.0.0.5"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "allows when IP matches app allow list",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Allow: []string{"192.168.1.0/24"}},
				},
				IP:                       net.ParseIP("192.168.1.10"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "allows when IP matches global allow list",
			config: model.Config{
				Auth: model.AuthConfig{
					IP: model.IPConfig{Allow: []string{"192.168.1.10"}},
				},
			},
			ctx: &ACLContext{
				ACLs:                     &model.App{},
				IP:                       net.ParseIP("192.168.1.10"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "denies when allow list is set and IP does not match",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Allow: []string{"192.168.1.0/24"}},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "allows when no block or allow lists are configured",
			ctx: &ACLContext{
				ACLs:                     &model.App{},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "block list takes precedence over allow list",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{
						Block: []string{"10.0.0.1"},
						Allow: []string{"10.0.0.1"},
					},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "denies when block list contains an invalid entry",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{
						Block: []string{"not-an-ip"},
						Allow: []string{"10.0.0.1"},
					},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "denies when block list mixes valid and invalid entries",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{
						Block: []string{"192.168.0.0/24", "not-an-ip"},
					},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "denies when IP is inside a block range",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Block: []string{"10.0.0.5-10.0.0.9"}},
				},
				IP:                       net.ParseIP("10.0.0.7"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "allows when IP is outside a block range",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Block: []string{"10.0.0.5-10.0.0.9"}},
				},
				IP:                       net.ParseIP("10.0.0.10"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "allows when IP is inside an allow range",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Allow: []string{"192.168.1.5-192.168.1.9"}},
				},
				IP:                       net.ParseIP("192.168.1.7"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "denies when IP is outside an allow range",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Allow: []string{"192.168.1.5-192.168.1.9"}},
				},
				IP:                       net.ParseIP("192.168.1.10"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "allows on a valid allow entry when the allow list also contains an invalid entry",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Allow: []string{"not-an-ip", "10.0.0.1"}},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "denies when the allow list contains only an invalid entry",
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Allow: []string{"not-an-ip"}},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &IPAllowedRule{Log: log, Config: tt.config}
			assert.Equal(t, tt.expected, rule.Evaluate(tt.ctx))
		})
	}
}

func TestIPBypassedRule(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	defaultIPBR := &IPBypassedRule{Log: log}
	globBypassIPBR := &IPBypassedRule{
		Log:    log,
		Config: model.Config{Auth: model.AuthConfig{IP: model.IPConfig{Bypass: []string{"10.0.0.0/24"}}}},
	}

	tests := []struct {
		name     string
		rule     *IPBypassedRule
		ctx      *ACLContext
		expected Effect
	}{
		{
			name: "when trusted proxies are not configured, IP is not bypassed",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs:                     &model.App{},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: false,
			},
			expected: EffectDeny,
		},
		{
			name: "deny when ACLs are nil and no global bypass",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs:                     nil,
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "allows when ACLs are nil but IP matches global bypass",
			rule: globBypassIPBR,
			ctx: &ACLContext{
				ACLs:                     nil,
				IP:                       net.ParseIP("10.0.0.5"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "denies when ACLs are nil and IP does not match global bypass",
			rule: globBypassIPBR,
			ctx: &ACLContext{
				ACLs:                     nil,
				IP:                       net.ParseIP("192.168.1.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "allows when IP matches per-app bypass but not global bypass",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Bypass: []string{"10.0.0.0/24"}},
				},
				IP:                       net.ParseIP("10.0.0.5"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "allows when IP matches global bypass but not per-app bypass",
			rule: globBypassIPBR,
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Bypass: []string{"172.16.0.0/24"}},
				},
				IP:                       net.ParseIP("10.0.0.5"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "allows when IP matches bypass list",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Bypass: []string{"10.0.0.0/24"}},
				},
				IP:                       net.ParseIP("10.0.0.5"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "denies when IP does not match bypass list",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Bypass: []string{"10.0.0.0/24"}},
				},
				IP:                       net.ParseIP("192.168.1.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "denies when bypass list is empty",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs:                     &model.App{},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
		{
			name: "skips invalid bypass entries and allows on later match",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Bypass: []string{"not-an-ip", "10.0.0.1"}},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "allows when IP is inside a bypass range",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Bypass: []string{"10.0.0.5-10.0.0.9"}},
				},
				IP:                       net.ParseIP("10.0.0.7"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectAllow,
		},
		{
			name: "denies when the bypass list contains only an invalid entry",
			rule: defaultIPBR,
			ctx: &ACLContext{
				ACLs: &model.App{
					IP: model.AppIP{Bypass: []string{"not-an-ip"}},
				},
				IP:                       net.ParseIP("10.0.0.1"),
				TrustedProxiesConfigured: true,
			},
			expected: EffectDeny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.rule.Evaluate(tt.ctx))
		})
	}
}
