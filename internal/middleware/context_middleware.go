package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
	"go.uber.org/dig"

	"github.com/gin-gonic/gin"
)

// Gin won't let us set a middleware on a specific route (at least it doesn't work,
// see https://github.com/gin-gonic/gin/issues/531) so we have to do some hackery
var (
	contextSkipPathsPrefix = []string{
		"GET /api/context/app",
		"GET /api/healthz",
		"HEAD /api/healthz",
		"GET /api/oauth/url",
		"GET /api/oauth/callback",
		"GET /api/oidc/clients",
		"POST /api/oidc/token",
		"GET /api/oidc/userinfo",
		"POST /api/oidc/userinfo",
		"GET /resources",
		"POST /api/user/login",
		"GET /.well-known/openid-configuration",
		"GET /.well-known/jwks.json",
	}
)

type ContextMiddleware struct {
	log       *logger.Logger
	runtime   *model.RuntimeConfig
	config    *model.Config
	auth      *service.AuthService
	broker    *service.OAuthBrokerService
	tailscale *service.TailscaleService
	session   *service.SessionsService
	identity  *service.IdentityService
}

type ContextMiddlewareInput struct {
	dig.In

	Log              *logger.Logger
	RuntimeConfig    *model.RuntimeConfig
	StaticConfig     *model.Config
	AuthService      *service.AuthService
	BrokerService    *service.OAuthBrokerService
	TailscaleService *service.TailscaleService
	Session          *service.SessionsService
	Identity         *service.IdentityService
}

func NewContextMiddleware(i ContextMiddlewareInput) *ContextMiddleware {
	return &ContextMiddleware{
		log:       i.Log,
		runtime:   i.RuntimeConfig,
		config:    i.StaticConfig,
		auth:      i.AuthService,
		broker:    i.BrokerService,
		tailscale: i.TailscaleService,
		session:   i.Session,
		identity:  i.Identity,
	}
}

func (m *ContextMiddleware) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if m.isIgnorePath(c.Request.Method + " " + c.Request.URL.Path) {
			c.Next()
			return
		}

		uuid, err := c.Cookie(m.runtime.SessionCookieName)

		if err == nil {
			userContext, err := m.cookieAuth(c, uuid)

			if err == nil && userContext != nil {
				m.log.App.Debug().Msgf("Authenticated user %s via session cookie", userContext.GetUsername())
				c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), "userContext", userContext))
				c.Next()
				return
			}

			if err != nil {
				m.log.App.Debug().Err(err).Msg("Error authenticating session cookie")
			}
		}

		authHeader := c.GetHeader("x-tinyauth-authorization")

		if authHeader == "" {
			authHeader = c.GetHeader("Authorization")
		}

		if authHeader != "" {
			username, password, ok := utils.ParseBasicAuth(authHeader)

			if !ok {
				m.log.App.Debug().Msg("Error authenticating with basic auth")
				c.Next()
				return
			}

			userContext, err := m.basicAuth(c, username, password)

			if err != nil {
				m.log.App.Error().Msgf("Error authenticating basic auth: %v", err)
				c.Next()
				return
			}

			c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), "userContext", userContext))
			c.Next()
			return
		}

		// Lastly, check if we have a tailscale session to add
		if m.tailscale != nil {
			tailscaleContext, err := m.tailscaleWhois(c.ClientIP())

			if err != nil {
				m.log.App.Error().Err(err).Msgf("Error performing Tailscale whois for IP %s: %v", c.ClientIP(), err)
			}

			if tailscaleContext != nil {
				c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), "userContext", &model.UserContext{
					Authenticated: false,
					Provider:      model.ProviderTailscale,
					Tailscale:     tailscaleContext,
				}))
			}
		}

		c.Next()
	}
}

func (m *ContextMiddleware) cookieAuth(c *gin.Context, uuid string) (*model.UserContext, error) {
	session, err := m.session.Get(c, uuid)

	if err != nil {
		if errors.Is(err, service.ErrSessionNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("error retrieving session: %w", err)
	}

	identity, err := m.identity.Load(c, session.Session.IdentityUUID)

	if err != nil {
		return nil, fmt.Errorf("error retrieving identity: %w", err)
	}

	userContext, err := new(model.UserContext).NewFromSession(session, identity)

	if err != nil {
		return nil, fmt.Errorf("error creating user context from session: %w", err)
	}

	switch userContext.Provider {
	case model.ProviderLocal:
		// We extract the actual username from the provider user ID, which for local sessions
		// is local:config-username
		actualUsername, ok := strings.CutPrefix(userContext.GetProviderUserID(), "local:")

		if !ok || actualUsername == "" {
			return nil, fmt.Errorf("local user from session cookie has invalid provider user ID: %s", userContext.GetProviderUserID())
		}

		user := m.auth.GetLocalUser(actualUsername)

		if user == nil {
			return nil, fmt.Errorf("local user not found")
		}

		if userContext.Local.TOTPPending {
			return userContext, nil
		}

		userContext.Local.Attributes = user.Attributes

		if userContext.Local.Attributes.Name != "" {
			userContext.Local.Name = userContext.Local.Attributes.Name
		}

		if userContext.Local.Attributes.Email != "" {
			userContext.Local.Email = userContext.Local.Attributes.Email
		}
	case model.ProviderTailscale:
		tailscaleContext, err := m.tailscaleWhois(c.ClientIP())

		if err != nil {
			return nil, fmt.Errorf("error performing tailscale whois: %w", err)
		}

		if tailscaleContext == nil {
			return nil, fmt.Errorf("tailscale whois returned no result for IP: %s", c.ClientIP())
		}

		if identity.ProviderUserID != tailscaleContext.ProviderUserID {
			return nil, fmt.Errorf("device owner mismatch, login again")
		}

		userContext.Tailscale = tailscaleContext
	case model.ProviderLDAP:
		user, err := m.auth.GetLDAPUser(userContext.LDAP.LookupUsername)

		if err != nil {
			return nil, fmt.Errorf("error retrieving ldap user details: %w", err)
		}
		if user.DN == "" || user.DN != identity.ProviderUserID {
			return nil, errors.New("ldap user DN does not match session identity")
		}

		userContext.LDAP.Groups = user.Groups
		if user.Name != "" {
			userContext.LDAP.Name = user.Name
		}

		userContext.LDAP.Email = utils.CompileUserEmail(userContext.LDAP.LookupUsername, m.runtime.CookieDomain)
		if user.Email != "" {
			userContext.LDAP.Email = user.Email
		}

	case model.ProviderOAuth:
		_, exists := m.broker.GetService(userContext.OAuth.ProviderID)

		if !exists {
			return nil, fmt.Errorf("oauth provider from session cookie not found: %s", userContext.OAuth.ProviderID)
		}

		if !m.auth.IsEmailWhitelisted(userContext.OAuth.ProviderID, userContext.OAuth.Email) {
			err := m.session.Delete(c, uuid)
			if err != nil {
				return nil, fmt.Errorf("error deleting session: %w", err)
			}
			return nil, fmt.Errorf("email from session cookie not whitelisted: %s", userContext.OAuth.Email)
		}

	default:
		return nil, fmt.Errorf("unknown provider type: %s", userContext.Provider)
	}

	refreshed, err := m.session.Refresh(c, uuid)

	if err != nil {
		return nil, fmt.Errorf("error refreshing session: %w", err)
	}

	cookie := m.auth.CreateCookie(service.CreateCookieParams{
		Name:      m.runtime.SessionCookieName,
		Value:     refreshed.UUID,
		ExpiresAt: time.Unix(refreshed.ExpiresAt, 0),
	})

	http.SetCookie(c.Writer, cookie)
	return userContext, nil
}

// basicAuth authenticates a local or LDAP user for this request.
func (m *ContextMiddleware) basicAuth(c *gin.Context, username, password string) (*model.UserContext, error) {
	userContext := new(model.UserContext)
	user, err := m.auth.Authenticate(username, password)

	if err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			m.log.App.Warn().Str("username", username).Msg("User not found during login attempt")
			m.log.AuditLoginFailure(username, "unknown", c.ClientIP(), "user not found")
			return nil, errors.New("user not found")
		}
		if locked, ok := errors.AsType[service.AccountLockedError](err); ok {
			m.log.App.Warn().Str("username", username).Msg("Account is locked due to too many failed login attempts")
			m.log.AuditLoginFailure(username, user.Type.String(), c.ClientIP(), "account locked")
			c.Header("x-tinyauth-lock-locked", "true")
			c.Header("x-tinyauth-lock-reset", locked.Until.Format(time.RFC3339))
			return nil, errors.New("account locked")
		}
		if errors.Is(err, service.ErrUserInvalidPassword) {
			m.log.App.Warn().Str("username", username).Msg("Invalid password during login attempt")
			m.log.AuditLoginFailure(username, user.Type.String(), c.ClientIP(), "invalid password")
			return nil, errors.New("invalid password")
		}
		m.log.App.Error().Err(err).Str("username", username).Msg("Error while trying to authenticate user")
		return nil, fmt.Errorf("error authenticating user: %w", err)
	}

	switch user.Type {
	case model.UserTypeLocal:
		if user.Local.TOTPSecret != "" {
			return nil, errors.New("cannot use basic auth for totp users")
		}

		userContext.Provider = model.ProviderLocal
		userContext.Local = &model.LocalContext{
			BaseContext: model.BaseContext{
				ProviderUserID: "local:" + user.Local.Username,
				Username:       user.Local.Username,
				Name:           user.Local.Attributes.Name,
				Email:          user.Local.Attributes.Email,
			},
			Attributes: user.Local.Attributes,
		}

		if userContext.Local.Name == "" {
			userContext.Local.Name = utils.Capitalize(user.Local.Username)
		}

		if userContext.Local.Email == "" {
			userContext.Local.Email = utils.CompileUserEmail(user.Local.Username, m.runtime.CookieDomain)
		}
	case model.UserTypeLDAP:
		userContext.Provider = model.ProviderLDAP
		userContext.LDAP = &model.LDAPContext{
			BaseContext: model.BaseContext{
				ProviderUserID: user.LDAP.DN,
				Username:       username,
				Name:           user.LDAP.Name,
				Email:          user.LDAP.Email,
			},
			Groups:         user.LDAP.Groups,
			LookupUsername: username,
		}

		if userContext.LDAP.Name == "" {
			userContext.LDAP.Name = utils.Capitalize(username)
		}

		if user.LDAP.Email == "" {
			userContext.LDAP.Email = utils.CompileUserEmail(username, m.runtime.CookieDomain)
		}
	}

	userContext.Authenticated = true
	userContext.BasicAuth = true
	return userContext, nil
}

func (m *ContextMiddleware) isIgnorePath(path string) bool {
	for _, prefix := range contextSkipPathsPrefix {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (m *ContextMiddleware) tailscaleWhois(ip string) (*model.TailscaleContext, error) {
	if m.tailscale == nil {
		return nil, nil
	}

	whois, err := m.tailscale.Whois(ip)

	if err != nil {
		m.log.App.Error().Err(err).Msgf("Error performing Tailscale whois for IP %s: %v", ip, err)
		return nil, err
	}

	if whois == nil {
		return nil, nil
	}

	uctx := model.TailscaleContext{
		BaseContext: model.BaseContext{
			ProviderUserID: whois.UserID,
			Email:          whois.LoginName,
			Name:           whois.DisplayName,
		},
		NodeName: whois.NodeName,
	}

	if m.config.Experimental.NoOAuthUserinfoGen {
		uctx.BaseContext.Username = strings.SplitN(whois.LoginName, "@", 2)[0]
	} else {
		uctx.BaseContext.Username = strings.Replace(whois.LoginName, "@", "_", 1)
	}

	return &uctx, nil
}
