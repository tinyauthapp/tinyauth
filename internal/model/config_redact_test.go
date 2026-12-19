package model

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestConfigRedacted(t *testing.T) {
	secrets := []string{
		"ldap-bind-password",
		"ts-api-token",
		"oauth-client-secret",
		"oidc-client-secret",
		"app-basic-auth-password",
		"$2a$10$abcdefghijklmnopqrstuu",
		"db-password",
	}

	config := &Config{
		AppURL: "https://auth.example.com",
		Database: DatabaseConfig{
			Driver: "postgres",
			Path:   "postgres://tinyauth:db-password@db.internal:5432/tinyauth",
		},
		Auth: AuthConfig{
			Users: []string{
				"alice:$2a$10$abcdefghijklmnopqrstuu",
				"malformed-entry",
			},
		},
		LDAP: LDAPConfig{
			Address:      "ldap://ldap.internal:389",
			BindDN:       "cn=admin,dc=example,dc=com",
			BindPassword: "ldap-bind-password",
		},
		Tailscale: TailscaleConfig{
			APIToken: "ts-api-token",
			Tailnet:  "example.ts.net",
		},
		OAuth: OAuthConfig{
			Providers: map[string]OAuthServiceConfig{
				"github": {
					ClientID:     "oauth-client-id",
					ClientSecret: "oauth-client-secret",
				},
				"empty": {},
			},
		},
		OIDC: OIDCConfig{
			Clients: map[string]OIDCClientConfig{
				"app": {
					ClientID:     "oidc-client-id",
					ClientSecret: "oidc-client-secret",
				},
			},
		},
		Apps: map[string]App{
			"whoami": {
				Config: AppConfig{Domain: "whoami.example.com"},
				Response: AppResponse{
					BasicAuth: AppBasicAuth{
						Username: "app-user",
						Password: "app-basic-auth-password",
					},
				},
			},
		},
	}

	redacted := config.Redacted()

	out, err := yaml.Marshal(redacted)
	require.NoError(t, err)

	// No secret value may appear anywhere in the rendered output.
	for _, secret := range secrets {
		assert.NotContains(t, string(out), secret)
	}

	// Non-secret values are rendered unchanged.
	for _, expected := range []string{
		"https://auth.example.com",
		"ldap://ldap.internal:389",
		"cn=admin,dc=example,dc=com",
		"example.ts.net",
		"oauth-client-id",
		"oidc-client-id",
		"whoami.example.com",
		"app-user",
		"alice:",
		"postgres://tinyauth:",
		"@db.internal:5432/tinyauth",
	} {
		assert.Contains(t, string(out), expected)
	}

	assert.Contains(t, string(out), RedactedPlaceholder)

	// Empty secrets stay empty instead of turning into placeholders.
	assert.Empty(t, redacted.OAuth.Providers["empty"].ClientSecret)

	// The postgres URL keeps everything but the password.
	assert.Equal(t, "postgres://tinyauth:"+RedactedPlaceholder+"@db.internal:5432/tinyauth", redacted.Database.Path)

	// The users entries keep the username and redact the hash, malformed
	// entries are redacted entirely.
	assert.Equal(t, "alice:"+RedactedPlaceholder, redacted.Auth.Users[0])
	assert.Equal(t, RedactedPlaceholder, redacted.Auth.Users[1])

	// The loaded configuration is never modified.
	assert.Equal(t, "ldap-bind-password", config.LDAP.BindPassword)
	assert.Equal(t, "ts-api-token", config.Tailscale.APIToken)
	assert.Equal(t, "oauth-client-secret", config.OAuth.Providers["github"].ClientSecret)
	assert.Equal(t, "oidc-client-secret", config.OIDC.Clients["app"].ClientSecret)
	assert.Equal(t, "app-basic-auth-password", config.Apps["whoami"].Response.BasicAuth.Password)
	assert.Equal(t, "alice:$2a$10$abcdefghijklmnopqrstuu", config.Auth.Users[0])
	assert.Contains(t, config.Database.Path, "db-password")
}

// stringFieldPaths walks a configuration type and returns the path of every
// string or string-slice field along with whether the field is tagged
// `secret:"true"`.
func stringFieldPaths(t reflect.Type, prefix string, depth int, out map[string]bool) {
	if depth > 12 {
		return
	}

	switch t.Kind() {
	case reflect.Pointer:
		stringFieldPaths(t.Elem(), prefix, depth+1, out)
	case reflect.Map, reflect.Slice, reflect.Array:
		stringFieldPaths(t.Elem(), prefix, depth+1, out)
	case reflect.Struct:
		for i := range t.NumField() {
			field := t.Field(i)

			path := field.Name
			if prefix != "" {
				path = prefix + "." + field.Name
			}

			fieldType := field.Type
			for fieldType.Kind() == reflect.Pointer {
				fieldType = fieldType.Elem()
			}

			isString := fieldType.Kind() == reflect.String ||
				((fieldType.Kind() == reflect.Slice || fieldType.Kind() == reflect.Array) &&
					fieldType.Elem().Kind() == reflect.String)

			if isString {
				out[path] = field.Tag.Get("secret") == "true"
				continue
			}

			stringFieldPaths(field.Type, path, depth+1, out)
		}
	}
}

// Every string-bearing field of the configuration must be classified as
// either a secret (tagged, or redacted explicitly in Config.Redacted) or a
// known non-secret. Adding a new string field to the configuration fails
// this test until it is classified, so a new secret cannot silently start
// leaking through the config command output.
func TestConfigRedactedClassifiesAllStringFields(t *testing.T) {
	// Fields that hold credential material inside a composite value and are
	// redacted explicitly in Config.Redacted instead of via the secret tag.
	compositeSecrets := map[string]bool{
		"Auth.Users":    true, // username:password-hash entries
		"Database.Path": true, // postgres connection URL with embedded password
	}

	// Fields reviewed and classified as not secret: identifiers, paths to
	// secret files (not the secrets themselves), URLs, names and profile
	// attributes.
	nonSecrets := map[string]bool{
		"AppURL":                                     true,
		"Apps.Config.Domain":                         true,
		"Apps.IP.Allow":                              true,
		"Apps.IP.Block":                              true,
		"Apps.IP.Bypass":                             true,
		"Apps.LDAP.Groups":                           true,
		"Apps.OAuth.Groups":                          true,
		"Apps.OAuth.Whitelist":                       true,
		"Apps.Path.Allow":                            true,
		"Apps.Path.Block":                            true,
		"Apps.Response.BasicAuth.PasswordFile":       true,
		"Apps.Response.BasicAuth.Username":           true,
		"Apps.Response.Headers":                      true,
		"Apps.Users.Allow":                           true,
		"Apps.Users.Block":                           true,
		"Auth.ACLs.Policy":                           true,
		"Auth.IP.Allow":                              true,
		"Auth.IP.Block":                              true,
		"Auth.IP.Bypass":                             true,
		"Auth.LinkingMode":                           true,
		"Auth.TrustedProxies":                        true,
		"Auth.UserAttributes.Address.Country":        true,
		"Auth.UserAttributes.Address.Formatted":      true,
		"Auth.UserAttributes.Address.Locality":       true,
		"Auth.UserAttributes.Address.PostalCode":     true,
		"Auth.UserAttributes.Address.Region":         true,
		"Auth.UserAttributes.Address.StreetAddress":  true,
		"Auth.UserAttributes.Birthdate":              true,
		"Auth.UserAttributes.Email":                  true,
		"Auth.UserAttributes.FamilyName":             true,
		"Auth.UserAttributes.Gender":                 true,
		"Auth.UserAttributes.GivenName":              true,
		"Auth.UserAttributes.Locale":                 true,
		"Auth.UserAttributes.MiddleName":             true,
		"Auth.UserAttributes.Name":                   true,
		"Auth.UserAttributes.Nickname":               true,
		"Auth.UserAttributes.PhoneNumber":            true,
		"Auth.UserAttributes.Picture":                true,
		"Auth.UserAttributes.Profile":                true,
		"Auth.UserAttributes.Website":                true,
		"Auth.UserAttributes.Zoneinfo":               true,
		"Auth.UsersFile":                             true,
		"ConfigFile":                                 true,
		"Database.Driver":                            true,
		"LDAP.Address":                               true,
		"LDAP.AuthCert":                              true,
		"LDAP.AuthKey":                               true,
		"LDAP.BaseDN":                                true,
		"LDAP.BindDN":                                true,
		"LDAP.BindPasswordFile":                      true,
		"LDAP.GroupSearchFilter":                     true,
		"LDAP.SearchFilter":                          true,
		"LabelProvider":                              true,
		"Log.Level":                                  true,
		"Log.Streams.App.Level":                      true,
		"Log.Streams.Audit.Level":                    true,
		"Log.Streams.HTTP.Level":                     true,
		"OAuth.AutoRedirect":                         true,
		"OAuth.Providers.AuthURL":                    true,
		"OAuth.Providers.Claims.Email":               true,
		"OAuth.Providers.Claims.EmailVerified":       true,
		"OAuth.Providers.Claims.Groups":              true,
		"OAuth.Providers.Claims.Name":                true,
		"OAuth.Providers.Claims.Username":            true,
		"OAuth.Providers.ClientID":                   true,
		"OAuth.Providers.ClientSecretFile":           true,
		"OAuth.Providers.Name":                       true,
		"OAuth.Providers.RedirectURL":                true,
		"OAuth.Providers.Scopes":                     true,
		"OAuth.Providers.TokenURL":                   true,
		"OAuth.Providers.UserinfoURL":                true,
		"OAuth.Providers.Whitelist":                  true,
		"OAuth.Providers.WhitelistFile":              true,
		"OAuth.Whitelist":                            true,
		"OAuth.WhitelistFile":                        true,
		"OIDC.Clients.ClientID":                      true,
		"OIDC.Clients.ClientSecretFile":              true,
		"OIDC.Clients.ID":                            true,
		"OIDC.Clients.Name":                          true,
		"OIDC.Clients.TrustedPostLogoutRedirectURIs": true,
		"OIDC.Clients.TrustedRedirectURIs":           true,
		"OIDC.PrivateKeyPath":                        true,
		"OIDC.PublicKeyPath":                         true,
		"Resources.Path":                             true,
		"Server.Address":                             true,
		"Server.SocketPath":                          true,
		"Tailscale.APITokenFile":                     true,
		"Tailscale.Tailnet":                          true,
		"UI.BackgroundCSS":                           true,
		"UI.BackgroundImage":                         true,
		"UI.ForgotPasswordMessage":                   true,
		"UI.Title":                                   true,
	}

	fields := make(map[string]bool)
	stringFieldPaths(reflect.TypeOf(Config{}), "", 0, fields)

	var unclassified, stale []string

	for path, tagged := range fields {
		if tagged || compositeSecrets[path] || nonSecrets[path] {
			continue
		}
		unclassified = append(unclassified, path)
	}

	for path := range nonSecrets {
		if _, ok := fields[path]; !ok {
			stale = append(stale, path)
		}
	}

	sort.Strings(unclassified)
	sort.Strings(stale)

	assert.Empty(t, unclassified, "unclassified string fields, tag them with secret:\"true\" or classify them in this test: %s", strings.Join(unclassified, ", "))
	assert.Empty(t, stale, "classified fields that no longer exist: %s", strings.Join(stale, ", "))
}
