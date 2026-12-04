package model

import (
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
)

var (
	ErrUserContextNotFound = errors.New("user context not found")
	ErrCSRFContextNotFound = errors.New("csrf context not found")
)

type ProviderType int

const (
	ProviderLocal ProviderType = iota
	ProviderOAuth
	ProviderLDAP
	ProviderTailscale
)

func (t ProviderType) String() string {
	switch t {
	case ProviderLocal:
		return "local"
	case ProviderOAuth:
		return "oauth"
	case ProviderLDAP:
		return "ldap"
	case ProviderTailscale:
		return "tailscale"
	default:
		return "unknown"
	}
}

func ProviderFromString(s string) (ProviderType, error) {
	switch s {
	case "local":
		return ProviderLocal, nil
	case "oauth":
		return ProviderOAuth, nil
	case "ldap":
		return ProviderLDAP, nil
	case "tailscale":
		return ProviderTailscale, nil
	default:
		return ProviderLocal, errors.New("unknown provider")
	}
}

type UserContext struct {
	Authenticated bool
	BasicAuth     bool // This request was authenticated using HTTP Basic credentials.
	Provider      ProviderType
	AuthTime      int64
	Local         *LocalContext
	OAuth         *OAuthContext
	LDAP          *LDAPContext
	Tailscale     *TailscaleContext
}

type CSRFContext struct {
	Secret string
}

type BaseContext struct {
	ProviderUserID string
	Username       string
	Name           string
	Email          string
}

type LocalContext struct {
	BaseContext
	TOTPPending bool
	Attributes  UserAttributes
}

type OAuthContext struct {
	BaseContext
	Groups      []string
	DisplayName string
	ProviderID  string
}

type LDAPContext struct {
	BaseContext
	Groups []string
	// LookupUsername is the username used during the original lookup;
	// it may be different from the username in the identity.
	LookupUsername string
}

type TailscaleContext struct {
	BaseContext
	NodeName string
}

func (c *UserContext) IsAuthenticated() bool {
	return c.Authenticated
}

func (c *UserContext) IsLocal() bool {
	return c.Provider == ProviderLocal && c.Local != nil
}

func (c *UserContext) IsOAuth() bool {
	return c.Provider == ProviderOAuth && c.OAuth != nil
}

func (c *UserContext) IsLDAP() bool {
	return c.Provider == ProviderLDAP && c.LDAP != nil
}

func (c *UserContext) IsBasicAuth() bool {
	return c.BasicAuth
}

func (c *UserContext) IsTailscale() bool {
	return c.Provider == ProviderTailscale && c.Tailscale != nil
}

func (c *UserContext) NewFromGin(ginctx *gin.Context) (*UserContext, error) {
	userContextValue, exists := ginctx.Get("context")

	if !exists {
		return nil, ErrUserContextNotFound
	}

	userContext, ok := userContextValue.(*UserContext)

	if !ok || userContext == nil {
		return nil, errors.New("invalid user context type")
	}

	if userContext.LDAP == nil && userContext.Local == nil && userContext.OAuth == nil && userContext.Tailscale == nil {
		return nil, errors.New("incomplete user context")
	}

	*c = *userContext
	return c, nil
}

func (c *UserContext) NewFromSession(session SessionGetResult, identity IdentityResult) (*UserContext, error) {
	*c = UserContext{
		Authenticated: !session.SessionContext.Local.TOTPPending,
		AuthTime:      session.Session.CreatedAt,
	}

	switch identity.ProviderType {
	case ProviderLocal:
		c.Provider = ProviderLocal
		c.Local = &LocalContext{
			BaseContext: BaseContext{
				ProviderUserID: identity.ProviderUserID,
				Username:       identity.Username,
				Name:           identity.Name,
				Email:          identity.Email,
			},
			TOTPPending: session.SessionContext.Local.TOTPPending,
		}
	case ProviderLDAP:
		c.Provider = ProviderLDAP
		c.LDAP = &LDAPContext{
			BaseContext: BaseContext{
				ProviderUserID: identity.ProviderUserID,
				Username:       identity.Username,
				Name:           identity.Name,
				Email:          identity.Email,
			},
			Groups:         identity.IdentityContext.LDAP.Groups,
			LookupUsername: identity.IdentityContext.LDAP.Username,
		}
	case ProviderTailscale:
		c.Provider = ProviderTailscale
		c.Tailscale = &TailscaleContext{
			BaseContext: BaseContext{
				ProviderUserID: identity.ProviderUserID,
				Username:       identity.Username,
				Name:           identity.Name,
				Email:          identity.Email,
			},
			NodeName: identity.IdentityContext.Tailscale.NodeName,
		}
	case ProviderOAuth:
		c.Provider = ProviderOAuth
		c.OAuth = &OAuthContext{
			BaseContext: BaseContext{
				ProviderUserID: identity.ProviderUserID,
				Username:       identity.Username,
				Name:           identity.Name,
				Email:          identity.Email,
			},
			Groups: func() []string {
				if identity.IdentityContext.OAuth.Groups == "" {
					return nil
				}
				return strings.Split(identity.IdentityContext.OAuth.Groups, ",")
			}(),
			DisplayName: identity.IdentityContext.OAuth.DisplayName,
			ProviderID:  identity.Provider,
		}
	default:
		return nil, errors.New("unknown provider")
	}

	return c, nil
}

func (c *UserContext) getBaseContext() *BaseContext {
	switch c.Provider {
	case ProviderLocal:
		if c.Local == nil {
			return nil
		}
		return &c.Local.BaseContext
	case ProviderLDAP:
		if c.LDAP == nil {
			return nil
		}
		return &c.LDAP.BaseContext
	case ProviderOAuth:
		if c.OAuth == nil {
			return nil
		}
		return &c.OAuth.BaseContext
	case ProviderTailscale:
		if c.Tailscale == nil {
			return nil
		}
		return &c.Tailscale.BaseContext
	default:
		return nil
	}
}

// GetProviderUserID returns the raw user ID scoped to its provider.
func (c *UserContext) GetProviderUserID() string {
	base := c.getBaseContext()
	if base == nil {
		return ""
	}
	return base.ProviderUserID
}

func (c *UserContext) GetUsername() string {
	base := c.getBaseContext()
	if base == nil {
		return ""
	}
	return base.Username
}

// GetAuthUsername uses the local identity, not the mutable linked profile, for security decisions.
func (c *UserContext) GetAuthUsername() (string, error) {
	if c.Provider == ProviderLocal {
		username, ok := strings.CutPrefix(c.GetProviderUserID(), "local:")
		if !ok || username == "" {
			return "", errors.New("invalid local provider user ID")
		}
		return username, nil
	}
	return c.GetUsername(), nil
}

func (c *UserContext) GetEmail() string {
	base := c.getBaseContext()
	if base == nil {
		return ""
	}
	return base.Email
}

func (c *UserContext) GetName() string {
	base := c.getBaseContext()
	if base == nil {
		return ""
	}
	return base.Name
}

func (c *UserContext) GetProviderID() string {
	switch c.Provider {
	case ProviderLocal:
		return "local"
	case ProviderLDAP:
		return "ldap"
	case ProviderOAuth:
		return c.OAuth.ProviderID
	case ProviderTailscale:
		return "tailscale"
	default:
		return "unknown"
	}
}

func (c *UserContext) TOTPPending() bool {
	if c.Provider == ProviderLocal && c.Local != nil {
		return c.Local.TOTPPending
	}
	return false
}

func (c *UserContext) OAuthName() string {
	if c.Provider == ProviderOAuth && c.OAuth != nil {
		return c.OAuth.DisplayName
	}
	return ""
}

func (c *UserContext) TailscaleNodeName() string {
	if c.Tailscale != nil {
		return c.Tailscale.NodeName
	}
	return ""
}

func (c *CSRFContext) NewFromGin(ginctx *gin.Context) (*CSRFContext, error) {
	csrfContextValue, exists := ginctx.Get("csrf")

	if !exists {
		return nil, ErrCSRFContextNotFound
	}

	csrfContext, ok := csrfContextValue.(*CSRFContext)

	if !ok || csrfContext == nil {
		return nil, errors.New("invalid csrf context type")
	}

	*c = *csrfContext
	return c, nil
}
