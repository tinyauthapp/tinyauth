package service

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

type mockProvider struct {
	acls        map[string]model.App
	shouldError bool
}

func newMockProvider(acls map[string]model.App, shouldError bool) *mockProvider {
	return &mockProvider{acls: acls, shouldError: shouldError}
}

func (m *mockProvider) Lookup(locator func(name string, app *model.App)) error {
	if m.shouldError {
		return errors.New("mock error")
	}
	for name, app := range m.acls {
		locator(name, &app)
	}
	return nil
}

func TestAccessControlsService(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	runtime := model.RuntimeConfig{CookieDomain: "example.com"}

	tests := []struct {
		name    string
		domain  string
		acls    map[string]model.App
		want    *model.App
		wantErr string
	}{
		{
			name:   "returns ACLs for domain",
			domain: "app.example.com",
			acls: map[string]model.App{
				"foo": {Config: model.AppConfig{Domain: "app.example.com"}},
			},
			want: &model.App{Config: model.AppConfig{Domain: "app.example.com"}},
		},
		{
			name:   "returns ACLs for root domain",
			domain: "example.com",
			acls: map[string]model.App{
				"foo": {Config: model.AppConfig{Domain: "example.com"}},
			},
			want: &model.App{Config: model.AppConfig{Domain: "example.com"}},
		},
		{
			name:   "returns ACLs for domain with port",
			domain: "example.com:8080",
			acls: map[string]model.App{
				"foo": {Config: model.AppConfig{Domain: "example.com"}},
			},
			want: &model.App{Config: model.AppConfig{Domain: "example.com"}},
		},
		{
			name:   "returns ACLs for domain with trailing dot",
			domain: "example.com.",
			acls: map[string]model.App{
				"foo": {Config: model.AppConfig{Domain: "example.com"}},
			},
			want: &model.App{Config: model.AppConfig{Domain: "example.com"}},
		},
		{
			name:    "returns error for non-ascii domain",
			domain:  "bücher.example.com",
			wantErr: "domain contains non-ascii characters",
		},
		{
			name:   "returns ACLs with case-insensitive matching",
			domain: "Example.com",
			acls: map[string]model.App{
				"foo": {Config: model.AppConfig{Domain: "example.com"}},
			},
			want: &model.App{Config: model.AppConfig{Domain: "example.com"}},
		},
		{
			name:   "falls back to name matching when domain fails",
			domain: "app.example.com",
			acls: map[string]model.App{
				"app": {Path: model.AppPath{Allow: "/foo"}},
			},
			want: &model.App{Path: model.AppPath{Allow: "/foo"}},
		},
		{
			name:   "name matching is case-insensitive",
			domain: "aPp.example.com",
			acls: map[string]model.App{
				"APP": {Path: model.AppPath{Allow: "/foo"}},
			},
			want: &model.App{Path: model.AppPath{Allow: "/foo"}},
		},
		{
			name:   "returns nil when no ACLs are found",
			domain: "example.com",
			acls:   map[string]model.App{},
			want:   nil,
		},
		{
			name:   "App in domain not matching with the cookie domain should return nothing with name matching",
			domain: "foo.bad_example.com",
			acls: map[string]model.App{
				"foo": {
					Path: model.AppPath{Allow: "/foo"},
				},
			},
			wantErr: "domain does not match cookie domain",
		},
		{
			name:   "App in domain not matching with the cookie domain should return nothing with domain matching",
			domain: "foo.bad_example.com",
			acls: map[string]model.App{
				"foo": {
					Path:   model.AppPath{Allow: "/foo"},
					Config: model.AppConfig{Domain: "foo.bad_example.com"},
				},
			},
			wantErr: "domain does not match cookie domain",
		},
		{
			name:   "rejects multiple matching name prefixes",
			domain: "foo.bar.example.com",
			acls: map[string]model.App{
				"foo":     {Path: model.AppPath{Allow: "/foo"}},
				"foo.bar": {Path: model.AppPath{Allow: "/bar"}},
			},
			wantErr: "domain matched multiple apps by name prefix, use explicit domain config",
		},
		{
			name:   "rejects multiple matching explicit domains",
			domain: "app.example.com",
			acls: map[string]model.App{
				"foo": {Config: model.AppConfig{Domain: "app.example.com"}},
				"bar": {Config: model.AppConfig{Domain: "app.example.com"}},
			},
			wantErr: "domain matched multiple apps, use explicit domain config",
		},
	}

	for _, tc := range tests {
		for _, source := range []string{"static", "labels"} {
			t.Run(tc.name+"/"+source, func(t *testing.T) {
				input := AccessControlServiceInput{
					Log:     log,
					Runtime: &runtime,
					Config:  &model.Config{},
				}
				if source == "static" {
					input.Config.Apps = tc.acls
				} else {
					input.LabelProvider = newMockProvider(tc.acls, false)
				}
				acls, err := NewAccessControlsService(input)
				require.NoError(t, err)

				app, err := acls.GetAccessControls(tc.domain)

				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
				} else {
					require.NoError(t, err)
				}
				assert.Equal(t, tc.want, app)
			})
		}
	}

	t.Run("only consults the label provider when no static app matches", func(t *testing.T) {
		static := model.App{Config: model.AppConfig{Domain: "foo.example.com"}}
		acls, err := NewAccessControlsService(AccessControlServiceInput{
			Log:           log,
			Runtime:       &runtime,
			Config:        &model.Config{Apps: map[string]model.App{"foo": static}},
			LabelProvider: newMockProvider(nil, true),
		})
		require.NoError(t, err)

		app, err := acls.GetAccessControls("foo.example.com")
		require.NoError(t, err)
		assert.Equal(t, &static, app)

		app, err = acls.GetAccessControls("bar.example.com")
		assert.ErrorContains(t, err, "mock error")
		assert.Nil(t, app)
	})

	t.Run("checks the selected label app again when its password file changes", func(t *testing.T) {
		app := model.App{Config: model.AppConfig{Domain: "app.example.com"}}
		app.Response.BasicAuth.PasswordFile = "/secrets/password"
		labels := newMockProvider(map[string]model.App{"foo": app}, false)
		acls, err := NewAccessControlsService(AccessControlServiceInput{
			Log:     log,
			Runtime: &runtime,
			Config: &model.Config{
				Auth: model.AuthConfig{
					ACLs: model.ACLsConfig{PathAllow: []string{"/secrets"}},
				},
			},
			LabelProvider: labels,
		})
		require.NoError(t, err)

		got, err := acls.GetAccessControls("app.example.com")
		require.NoError(t, err)
		assert.Equal(t, &app, got)

		app.Response.BasicAuth.PasswordFile = "/private/password"
		labels.acls["foo"] = app

		got, err = acls.GetAccessControls("app.example.com")
		assert.ErrorContains(t, err, "access denied")
		assert.Nil(t, got)

		got, err = acls.GetAccessControls("other.example.com")
		require.NoError(t, err)
		assert.Nil(t, got)
	})
}

func TestAccessControlsServicePasswordFile(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()
	runtime := model.RuntimeConfig{CookieDomain: "example.com"}

	secrets, err := filepath.Abs("secrets")
	require.NoError(t, err)

	tests := []struct {
		name         string
		config       model.ACLsConfig
		passwordFile string
		denied       bool
	}{
		{
			name:   "no password file needs no path permission",
			config: model.ACLsConfig{PathAllow: []string{"/secrets"}},
		},
		{
			name:         "empty policy allows any file",
			passwordFile: "/secrets/password",
		},
		{
			name:         "denies an exact file",
			config:       model.ACLsConfig{PathDeny: []string{"/other", "/secrets/password"}},
			passwordFile: "/secrets/password",
			denied:       true,
		},
		{
			name:         "denies descendants of a directory with a trailing slash",
			config:       model.ACLsConfig{PathDeny: []string{"/secrets/"}},
			passwordFile: "/secrets/app/password",
			denied:       true,
		},
		{
			name:         "denies files outside the allow list",
			config:       model.ACLsConfig{PathAllow: []string{"/secrets", "/other"}},
			passwordFile: "/private/password",
			denied:       true,
		},
		{
			name:         "empty entries do not grant access",
			config:       model.ACLsConfig{PathAllow: []string{"", "/secrets"}},
			passwordFile: "/private/password",
			denied:       true,
		},
		{
			name:         "allows an exact file matching the first entry",
			config:       model.ACLsConfig{PathAllow: []string{"/secrets/password", "/other"}},
			passwordFile: "/secrets/password",
		},
		{
			name:         "allows a directory matching the second entry",
			config:       model.ACLsConfig{PathAllow: []string{"/other", "/secrets"}},
			passwordFile: "/secrets/app/password",
		},
		{
			name:         "an allowed directory does not include similarly named siblings",
			config:       model.ACLsConfig{PathAllow: []string{"/secrets"}},
			passwordFile: "/secrets-old/password",
			denied:       true,
		},
		{
			name:         "a denied directory does not include similarly named siblings",
			config:       model.ACLsConfig{PathDeny: []string{"/secrets"}},
			passwordFile: "/secrets-old/password",
		},
		{
			name: "a denied parent overrides an explicitly allowed file",
			config: model.ACLsConfig{
				PathAllow: []string{"/secrets/password"},
				PathDeny:  []string{"/secrets"},
			},
			passwordFile: "/secrets/password",
			denied:       true,
		},
		{
			name: "a denied file overrides an allowed parent",
			config: model.ACLsConfig{
				PathAllow: []string{"/secrets"},
				PathDeny:  []string{"/secrets/password"},
			},
			passwordFile: "/secrets/password",
			denied:       true,
		},
		{
			name:         "cleans dot segments before checking the allow list",
			config:       model.ACLsConfig{PathAllow: []string{"/secrets"}},
			passwordFile: "/secrets/../private/password",
			denied:       true,
		},
		{
			name:         "resolves relative files against the working directory",
			config:       model.ACLsConfig{PathAllow: []string{secrets}},
			passwordFile: "./secrets/password",
		},
		{
			name:         "resolves relative rules against the working directory",
			config:       model.ACLsConfig{PathDeny: []string{"./secrets"}},
			passwordFile: filepath.Join(secrets, "password"),
			denied:       true,
		},
		{
			name:         "root matches all descendants",
			config:       model.ACLsConfig{PathDeny: []string{"/"}},
			passwordFile: "/secrets/password",
			denied:       true,
		},
		{
			name:         "root allows a direct child",
			config:       model.ACLsConfig{PathAllow: []string{"/"}},
			passwordFile: "/password",
		},
		{
			name: "root denial overrides an allowed direct child",
			config: model.ACLsConfig{
				PathAllow: []string{"/password"},
				PathDeny:  []string{"/"},
			},
			passwordFile: "/password",
			denied:       true,
		},
		{
			name:         "default policy denies Kubernetes service account files",
			config:       model.NewDefaultConfiguration(model.RuntimeEnvUnknown).Auth.ACLs,
			passwordFile: "/var/run/secrets/kubernetes.io/serviceaccount/token",
			denied:       true,
		},
	}

	for _, tc := range tests {
		app := model.App{
			Response: model.AppResponse{
				BasicAuth: model.AppBasicAuth{PasswordFile: tc.passwordFile},
			},
		}
		apps := map[string]model.App{"app": app}

		t.Run(tc.name+"/static", func(t *testing.T) {
			acls, err := NewAccessControlsService(AccessControlServiceInput{
				Log:     log,
				Runtime: &runtime,
				Config: &model.Config{
					Auth: model.AuthConfig{ACLs: tc.config},
					Apps: apps,
				},
			})
			if tc.denied {
				assert.ErrorContains(t, err, "access denied")
				assert.Nil(t, acls)
				return
			}
			require.NoError(t, err)

			got, err := acls.GetAccessControls("app.example.com")
			require.NoError(t, err)
			assert.Equal(t, &app, got)
		})

		t.Run(tc.name+"/labels", func(t *testing.T) {
			acls, err := NewAccessControlsService(AccessControlServiceInput{
				Log:           log,
				Runtime:       &runtime,
				Config:        &model.Config{Auth: model.AuthConfig{ACLs: tc.config}},
				LabelProvider: newMockProvider(apps, false),
			})
			require.NoError(t, err)

			got, err := acls.GetAccessControls("app.example.com")
			if tc.denied {
				assert.ErrorContains(t, err, "access denied")
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, &app, got)
		})
	}
}
