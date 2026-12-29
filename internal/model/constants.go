package model

const DefaultNamePrefix = "TINYAUTH_"

const APIServer = "https://api.tinyauth.app"

type Claims struct {
	Sub               string `json:"sub"`
	Name              string `json:"name"`
	Email             string `json:"email"`
	PreferredUsername string `json:"preferred_username"`
	Groups            any    `json:"groups"`
	EmailVerified     bool   `json:"email_verified"`
}

var OverrideProviders = map[string]string{
	"google": "Google",
	"github": "GitHub",
}

var ProvidersWithoutGroups = map[string]bool{
	"google": true,
}

var ReservedProviderNames = []string{"local", "ldap", "tailscale"}

const SessionCookieName = "tinyauth-session"
const OAuthFlowCookieName = "tinyauth-oauth"
const CSRFCookieName = "tinyauth-csrf"

const GracefulShutdownTimeout = 5 // seconds
