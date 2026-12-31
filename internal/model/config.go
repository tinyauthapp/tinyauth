package model

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

var supportedLinkingModes = []string{"username", "email", "both"}

type RuntimeEnv int

const (
	RuntimeEnvUnknown RuntimeEnv = iota
	RuntimeEnvDocker
)

func DetectRuntimeEnv() RuntimeEnv {
	env := os.Getenv("RUNTIME_ENV")
	switch env {
	case "docker":
		return RuntimeEnvDocker
	default:
		return RuntimeEnvUnknown
	}
}

// Default configuration
func NewDefaultConfiguration(runtimeEnv RuntimeEnv) *Config {
	cfg := &Config{
		Database: DatabaseConfig{
			Driver: "sqlite",
			Path:   "./tinyauth.db",
		},
		Analytics: AnalyticsConfig{
			Enabled: true,
		},
		Resources: ResourcesConfig{
			Enabled: true,
			Path:    "./resources",
		},
		Server: ServerConfig{
			Port:    3000,
			Address: "0.0.0.0",
		},
		Auth: AuthConfig{
			LinkingMode:        "both",
			SubdomainsEnabled:  true,
			SessionExpiry:      86400, // 1 day
			SessionMaxLifetime: 0,     // disabled
			LoginTimeout:       300,   // 5 minutes
			LoginMaxRetries:    3,
			ACLs: ACLsConfig{
				Policy: "allow",
				PathDeny: []string{
					"/proc",
					"/sys",
					"/dev",
					"/etc",
					"/run/secrets/kubernetes.io",
					"/var/run/secrets/kubernetes.io",
				},
			},
		},
		UI: UIConfig{
			Title:                 "Tinyauth",
			ForgotPasswordMessage: "You can change your password by changing the configuration.",
			BackgroundImage:       "/background.webp",
			WarningsEnabled:       true,
		},
		LDAP: LDAPConfig{
			Insecure:          false,
			SearchFilter:      "(uid=%s)",
			GroupSearchFilter: "(&(objectclass=groupOfUniqueNames)(uniquemember=%s))",
			GroupCacheTTL:     900, // 15 minutes
		},
		Log: LogConfig{
			Level: "info",
			Json:  false,
			Streams: LogStreams{
				HTTP: LogStreamConfig{
					Enabled: true,
					Level:   "",
				},
				App: LogStreamConfig{
					Enabled: true,
					Level:   "",
				},
				Audit: LogStreamConfig{
					Enabled: false,
					Level:   "",
				},
			},
		},
		OIDC: OIDCConfig{
			LegacySubEnabled:  true,
			UserInfoInIDToken: true,
			PrivateKeyPath:    "./tinyauth_oidc_key",
			PublicKeyPath:     "./tinyauth_oidc_key.pub",
		},
		Tailscale: TailscaleConfig{
			CacheDuration: int((5 * time.Minute).Seconds()),
		},
		LabelProvider: "auto",
	}

	// apply path overrides for docker runtime
	if runtimeEnv == RuntimeEnvDocker {
		cfg.Database.Path = "/data/tinyauth.db"
		cfg.Resources.Path = "/data/resources"
		cfg.OIDC.PrivateKeyPath = "/data/oidc/key.pem"
		cfg.OIDC.PublicKeyPath = "/data/oidc/key.pub"
	}

	return cfg
}

type Config struct {
	AppURL        string          `description:"The base URL where the app is hosted." yaml:"appUrl,omitempty"`
	ConfigFile    string          `description:"Path to config file." yaml:"-" gen:"include"`
	LabelProvider string          `description:"Label provider to use for ACLs (auto, docker, kubernetes or none to disable). auto detects the environment." yaml:"labelProvider,omitempty"`
	Database      DatabaseConfig  `description:"Database configuration." yaml:"database,omitempty"`
	Analytics     AnalyticsConfig `description:"Analytics configuration." yaml:"analytics,omitempty"`
	Resources     ResourcesConfig `description:"Resources configuration." yaml:"resources,omitempty"`
	Server        ServerConfig    `description:"Server configuration." yaml:"server,omitempty"`
	Auth          AuthConfig      `description:"Authentication configuration." yaml:"auth,omitempty"`
	Apps          map[string]App  `description:"Application ACLs configuration." yaml:"apps,omitempty"`
	OAuth         OAuthConfig     `description:"OAuth configuration." yaml:"oauth,omitempty"`
	OIDC          OIDCConfig      `description:"OIDC configuration." yaml:"oidc,omitempty"`
	UI            UIConfig        `description:"UI customization." yaml:"ui,omitempty"`
	LDAP          LDAPConfig      `description:"LDAP configuration." yaml:"ldap,omitempty"`
	// enable the cli warning on experimental features
	Experimental ExperimentalConfig `description:"Experimental features, use with caution." yaml:"experimental,omitempty"`
	Tailscale    TailscaleConfig    `description:"Tailscale configuration." yaml:"tailscale,omitempty"`
	Log          LogConfig          `description:"Logging configuration." yaml:"log,omitempty"`
}

type DatabaseConfig struct {
	Driver string `description:"The database driver to use. Valid values: sqlite, postgres, memory." yaml:"driver,omitempty"`
	Path   string `description:"The path to the SQLite database file, or connection URL when driver is postgres." yaml:"path,omitempty"`
}

type AnalyticsConfig struct {
	Enabled bool `description:"Enable periodic version information collection." yaml:"enabled,omitempty"`
}

type ResourcesConfig struct {
	Enabled bool   `description:"Enable the resources server." yaml:"enabled,omitempty"`
	Path    string `description:"The directory where resources are stored." yaml:"path,omitempty"`
}

type ServerConfig struct {
	Port       int    `description:"The port on which the server listens." yaml:"port,omitempty"`
	Address    string `description:"The address on which the server listens." yaml:"address,omitempty"`
	SocketPath string `description:"The path to the Unix socket." yaml:"socketPath,omitempty"`
}

type AuthConfig struct {
	LinkingMode        string                    `description:"Linking mode for users (username, email, both). Changing it signs out all browser sessions." yaml:"linkingMode,omitempty"`
	IP                 IPConfig                  `description:"IP whitelisting config options." yaml:"ip,omitempty"`
	Users              []string                  `description:"Comma-separated list of users (username:hashed_password)." yaml:"users,omitempty"`
	SubdomainsEnabled  bool                      `description:"Enable subdomains support." yaml:"subdomainsEnabled,omitempty"`
	UserAttributes     map[string]UserAttributes `description:"Map of per-user OIDC attributes (username -> attributes)." yaml:"userAttributes,omitempty"`
	UsersFile          string                    `description:"Path to the users file." yaml:"usersFile,omitempty"`
	SecureCookie       bool                      `description:"Enable secure cookies." yaml:"secureCookie,omitempty"`
	SessionExpiry      int                       `description:"Session expiry time in seconds." yaml:"sessionExpiry,omitempty"`
	SessionMaxLifetime int                       `description:"Maximum session lifetime in seconds." yaml:"sessionMaxLifetime,omitempty"`
	LoginTimeout       int                       `description:"Login timeout in seconds." yaml:"loginTimeout,omitempty"`
	LoginMaxRetries    int                       `description:"Maximum login retries." yaml:"loginMaxRetries,omitempty"`
	TrustedProxies     []string                  `description:"Comma-separated list of trusted proxy addresses." yaml:"trustedProxies,omitempty"`
	ACLs               ACLsConfig                `description:"ACLs configuration." yaml:"acls,omitempty"`
}

type UserAttributes struct {
	Name        string       `description:"Full name of the user." yaml:"name,omitempty"`
	GivenName   string       `description:"Given (first) name of the user." yaml:"givenName,omitempty"`
	FamilyName  string       `description:"Family (last) name of the user." yaml:"familyName,omitempty"`
	MiddleName  string       `description:"Middle name of the user." yaml:"middleName,omitempty"`
	Nickname    string       `description:"Nickname of the user." yaml:"nickname,omitempty"`
	Profile     string       `description:"URL of the user's profile page." yaml:"profile,omitempty"`
	Picture     string       `description:"URL of the user's profile picture." yaml:"picture,omitempty"`
	Website     string       `description:"URL of the user's website." yaml:"website,omitempty"`
	Email       string       `description:"Email address of the user." yaml:"email,omitempty"`
	Gender      string       `description:"Gender of the user." yaml:"gender,omitempty"`
	Birthdate   string       `description:"Birthdate of the user (YYYY-MM-DD)." yaml:"birthdate,omitempty"`
	Zoneinfo    string       `description:"Time zone of the user (e.g. Europe/Athens)." yaml:"zoneinfo,omitempty"`
	Locale      string       `description:"Locale of the user (e.g. en-US)." yaml:"locale,omitempty"`
	PhoneNumber string       `description:"Phone number of the user." yaml:"phoneNumber,omitempty"`
	Address     AddressClaim `description:"Address of the user." yaml:"address,omitempty"`
}

type AddressClaim struct {
	Formatted     string `description:"Full mailing address, formatted for display." yaml:"formatted,omitempty" json:"formatted,omitempty"`
	StreetAddress string `description:"Street address." yaml:"streetAddress,omitempty" json:"street_address,omitempty"`
	Locality      string `description:"City or locality." yaml:"locality,omitempty" json:"locality,omitempty"`
	Region        string `description:"State, province, or region." yaml:"region,omitempty" json:"region,omitempty"`
	PostalCode    string `description:"Zip or postal code." yaml:"postalCode,omitempty" json:"postal_code,omitempty"`
	Country       string `description:"Country." yaml:"country,omitempty" json:"country,omitempty"`
}

type IPConfig struct {
	Allow  []string `description:"List of allowed IPs or CIDR ranges." yaml:"allow,omitempty"`
	Block  []string `description:"List of blocked IPs or CIDR ranges." yaml:"block,omitempty"`
	Bypass []string `description:"List of IPs or CIDR ranges that bypass authentication entirely." yaml:"bypass,omitempty"`
}

type OAuthConfig struct {
	Whitelist     []string                      `description:"Comma-separated list of allowed OAuth domains." yaml:"whitelist,omitempty"`
	WhitelistFile string                        `description:"Path to the OAuth whitelist file." yaml:"whitelistFile,omitempty"`
	AutoRedirect  string                        `description:"The OAuth provider to use for automatic redirection." yaml:"autoRedirect,omitempty"`
	Providers     map[string]OAuthServiceConfig `description:"OAuth providers configuration." yaml:"providers,omitempty"`
}

type OIDCConfig struct {
	LegacySubEnabled  bool                        `description:"Enable legacy username-based OIDC subject identifiers for backwards compatibility." yaml:"legacySubEnabled,omitempty"`
	UserInfoInIDToken bool                        `description:"Enable user info in id_token." yaml:"userInfoInIDToken,omitempty"`
	PrivateKeyPath    string                      `description:"Path to the private key file, including file name." yaml:"privateKeyPath,omitempty"`
	PublicKeyPath     string                      `description:"Path to the public key file, including file name." yaml:"publicKeyPath,omitempty"`
	Clients           map[string]OIDCClientConfig `description:"OIDC clients configuration." yaml:"clients,omitempty"`
}

type UIConfig struct {
	Title                 string `description:"The title of the UI." yaml:"title,omitempty"`
	ForgotPasswordMessage string `description:"Message displayed on the forgot password page." yaml:"forgotPasswordMessage,omitempty"`
	BackgroundImage       string `description:"Path to the background image." yaml:"backgroundImage,omitempty"`
	BackgroundCSS         string `description:"Value of the CSS background property, takes precedence over the background image." yaml:"backgroundCss,omitempty"`
	WarningsEnabled       bool   `description:"Enable UI warnings." yaml:"warningsEnabled,omitempty"`
}

type LDAPConfig struct {
	Address           string `description:"LDAP server address." yaml:"address,omitempty"`
	BindDN            string `description:"Bind DN for LDAP authentication." yaml:"bindDn,omitempty"`
	BindPassword      string `description:"Bind password for LDAP authentication." yaml:"bindPassword,omitempty"`
	BindPasswordFile  string `description:"Path to the Bind password." yaml:"bindPasswordFile,omitempty"`
	BaseDN            string `description:"Base DN for LDAP searches." yaml:"baseDn,omitempty"`
	Insecure          bool   `description:"Allow insecure LDAP connections." yaml:"insecure,omitempty"`
	SearchFilter      string `description:"LDAP user search filter. Use %s as the username placeholder." yaml:"searchFilter,omitempty"`
	GroupSearchFilter string `description:"LDAP group search filter. Use %s as the user DN placeholder." yaml:"groupSearchFilter,omitempty"`
	AuthCert          string `description:"Certificate for mTLS authentication." yaml:"authCert,omitempty"`
	AuthKey           string `description:"Certificate key for mTLS authentication." yaml:"authKey,omitempty"`
	GroupCacheTTL     int    `description:"Cache duration for LDAP group membership in seconds." yaml:"groupCacheTTL,omitempty"`
}

type LogConfig struct {
	Level   string     `description:"Log level (trace, debug, info, warn, error)." yaml:"level,omitempty"`
	Json    bool       `description:"Enable JSON formatted logs." yaml:"json,omitempty"`
	Streams LogStreams `description:"Configuration for specific log streams." yaml:"streams,omitempty"`
}

type LogStreams struct {
	HTTP  LogStreamConfig `description:"HTTP request logging." yaml:"http,omitempty"`
	App   LogStreamConfig `description:"Application logging." yaml:"app,omitempty"`
	Audit LogStreamConfig `description:"Audit logging." yaml:"audit,omitempty"`
}

type LogStreamConfig struct {
	Enabled bool   `description:"Enable this log stream." yaml:"enabled,omitempty"`
	Level   string `description:"Log level for this stream. Use global if empty." yaml:"level,omitempty"`
}

type ExperimentalConfig struct {
	DisableAuthModuleFallback bool `description:"Disable the fallback to forward_auth modules when auth_request or ext_authz fail." yaml:"disableAuthModuleFallback,omitempty"`
	NoOAuthUserinfoGen        bool `description:"Disable the generation of additional OAuth user information, avoids things like myuser_myprovider." yaml:"noOAuthUserInfoGen,omitempty"`
}

type TailscaleConfig struct {
	Enabled       bool   `description:"Enable Tailscale integration." yaml:"enabled,omitempty"`
	APIToken      string `description:"Tailscale API token." yaml:"apiToken,omitempty"`
	APITokenFile  string `description:"Path to the file containing the Tailscale API token." yaml:"apiTokenFile,omitempty"`
	Tailnet       string `description:"Tailnet name." yaml:"tailnet,omitempty"`
	CacheDuration int    `description:"Cache duration for Tailscale device and user lists in seconds." yaml:"cacheDuration,omitempty"`
}

// OAuth/OIDC config

type OAuthServiceConfig struct {
	ClientID         string                `description:"OAuth client ID." yaml:"clientId,omitempty"`
	ClientSecret     string                `description:"OAuth client secret." yaml:"clientSecret,omitempty"`
	ClientSecretFile string                `description:"Path to the file containing the OAuth client secret." yaml:"clientSecretFile,omitempty"`
	Whitelist        []string              `description:"Comma-separated list of allowed OAuth domains for this provider." yaml:"whitelist,omitempty"`
	WhitelistFile    string                `description:"Path to the OAuth whitelist file for this provider." yaml:"whitelistFile,omitempty"`
	Scopes           []string              `description:"OAuth scopes." yaml:"scopes,omitempty"`
	RedirectURL      string                `description:"OAuth redirect URL." yaml:"redirectUrl,omitempty"`
	AuthURL          string                `description:"OAuth authorization URL." yaml:"authUrl,omitempty"`
	TokenURL         string                `description:"OAuth token URL." yaml:"tokenUrl,omitempty"`
	UserinfoURL      string                `description:"OAuth userinfo URL." yaml:"userinfoUrl,omitempty"`
	Insecure         bool                  `description:"Allow insecure OAuth connections." yaml:"insecure,omitempty"`
	Name             string                `description:"Provider name in UI." yaml:"name,omitempty"`
	ForceVerified    bool                  `description:"Force verified emails." yaml:"forceVerified,omitempty"`
	Claims           OAuthServiceClaimsMap `description:"Map of claims to extract from the userinfo response." yaml:"claims,omitempty"`
}

type OAuthServiceClaimsMap struct {
	Username      string `description:"Username claim." yaml:"username,omitempty"`
	Email         string `description:"Email claim." yaml:"email,omitempty"`
	Name          string `description:"Name claim." yaml:"name,omitempty"`
	Groups        string `description:"Groups claim." yaml:"groups,omitempty"`
	EmailVerified string `description:"Email verified claim." yaml:"emailVerified,omitempty"`
}

type OIDCClientConfig struct {
	ID                            string   `description:"OIDC client ID." yaml:"-" tinyauth:"-"`
	ClientID                      string   `description:"OIDC client ID." yaml:"clientId,omitempty"`
	ClientSecret                  string   `description:"OIDC client secret." yaml:"clientSecret,omitempty"`
	ClientSecretFile              string   `description:"Path to the file containing the OIDC client secret." yaml:"clientSecretFile,omitempty"`
	TrustedRedirectURIs           []string `description:"List of trusted redirect URIs." yaml:"trustedRedirectUris,omitempty"`
	TrustedPostLogoutRedirectURIs []string `description:"List of trusted post logout redirect URIs." yaml:"trustedPostLogoutRedirectUris,omitempty"`
	Trusted                       bool     `description:"Skip the consent screen for this trusted OIDC client." yaml:"trusted,omitempty"`
	Name                          string   `description:"Client name in UI." yaml:"name,omitempty"`
	SectorIdentifier              string   `description:"Sector identifier." yaml:"sectorIdentifier,omitempty"`
}

type ACLsConfig struct {
	PathAllow []string `description:"Comma-separated list of files or directories allowed for ACL secrets. If set, a path must match at least one entry." yaml:"pathAllow,omitempty"`
	PathDeny  []string `description:"Comma-separated list of files or directories denied for ACL secrets. Takes precedence over pathAllow." yaml:"pathDeny,omitempty"`
	Policy    string   `description:"ACL policy for allow-by-default or deny-by-default, available options are allow and deny, default is allow." yaml:"policy,omitempty"`
}

// ACLs

type Apps struct {
	Apps map[string]App `description:"App ACLs configuration." yaml:"apps,omitempty"`
}

type App struct {
	Config   AppConfig   `description:"App configuration." yaml:"config,omitempty"`
	Users    AppUsers    `description:"User access configuration." yaml:"users,omitempty"`
	OAuth    AppOAuth    `description:"OAuth access configuration." yaml:"oauth,omitempty"`
	IP       AppIP       `description:"IP access configuration." yaml:"ip,omitempty"`
	Response AppResponse `description:"Response customization." yaml:"response,omitempty"`
	Path     AppPath     `description:"Path access configuration." yaml:"path,omitempty"`
	LDAP     AppLDAP     `description:"LDAP access configuration." yaml:"ldap,omitempty"`
}

type AppConfig struct {
	Domain string `description:"The domain of the app." yaml:"domain,omitempty"`
}

type AppUsers struct {
	Allow string `description:"Comma-separated list of allowed users." yaml:"allow,omitempty"`
	Block string `description:"Comma-separated list of blocked users." yaml:"block,omitempty"`
}

type AppOAuth struct {
	Whitelist string `description:"Comma-separated list of allowed OAuth groups." yaml:"whitelist,omitempty"`
	Groups    string `description:"Comma-separated list of required OAuth groups." yaml:"groups,omitempty"`
}

type AppLDAP struct {
	Groups string `description:"Comma-separated list of required LDAP groups." yaml:"groups,omitempty"`
}

type AppIP struct {
	Allow  []string `description:"List of allowed IPs or CIDR ranges." yaml:"allow,omitempty"`
	Block  []string `description:"List of blocked IPs or CIDR ranges." yaml:"block,omitempty"`
	Bypass []string `description:"List of IPs or CIDR ranges that bypass authentication." yaml:"bypass,omitempty"`
}

type AppResponse struct {
	Headers   []string     `description:"Custom headers to add to the response." yaml:"headers,omitempty"`
	BasicAuth AppBasicAuth `description:"Basic authentication for the app." yaml:"basicAuth,omitempty"`
}

type AppBasicAuth struct {
	Username     string `description:"Basic auth username." yaml:"username,omitempty"`
	Password     string `description:"Basic auth password." yaml:"password,omitempty"`
	PasswordFile string `description:"Path to the file containing the basic auth password." yaml:"passwordFile,omitempty"`
}

type AppPath struct {
	Allow string `description:"Disable authentication for only paths that match the regex string." yaml:"allow,omitempty"`
	Block string `description:"Enable authentication for only paths that match the regex string." yaml:"block,omitempty"`
}

type ValidateResult struct {
	Warnings []string `json:"warnings"`
	Errors   []string `json:"errors"`
}

// Helper config functions

func (c *Config) Validate() ValidateResult {
	res := ValidateResult{
		Warnings: make([]string, 0),
		Errors:   make([]string, 0),
	}
	env := DetectRuntimeEnv()

	// warn on experimental features
	if !reflect.DeepEqual(NewDefaultConfiguration(env).Experimental, c.Experimental) {
		res.Warnings = append(res.Warnings, "Experimental features are enabled, use with caution. Experimental features may change with each release")
	}

	// warn on subdomains disabled
	if !c.Auth.SubdomainsEnabled {
		res.Warnings = append(res.Warnings, "Subdomains are disabled, cookies will be set for the current domain only")
	}

	// warn on legacy sub
	if c.OIDC.LegacySubEnabled {
		res.Warnings = append(res.Warnings, "Legacy username-based OIDC subject identifiers are enabled, this is insecure and will be removed in the next major release")
	}

	// fail on invalid auth linking mode
	if !slices.Contains(supportedLinkingModes, c.Auth.LinkingMode) {
		res.Errors = append(res.Errors, "Invalid linking mode, supported values are: "+strings.Join(supportedLinkingModes, ", "))
	}

	return res
}
