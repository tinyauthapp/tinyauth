package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/steveiliop56/ding"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
	"github.com/tinyauthapp/tinyauth/pkg/cache"
	"go.uber.org/dig"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrUserNotFound        = errors.New("user not found")
	ErrUserInvalidPassword = errors.New("invalid password")
)

type AccountLockedError struct {
	Until time.Time
}

func (e AccountLockedError) Error() string {
	return fmt.Sprintf("account locked until %s", e.Until.Format(time.RFC3339))
}

type LoginAttempt struct {
	FailedAttempts int
	LastAttempt    time.Time
	LockedUntil    time.Time
}

type AuthService struct {
	log     *logger.Logger
	config  *model.Config
	runtime *model.RuntimeConfig

	ldap         *LDAPService
	tailscale    *TailscaleService
	policyEngine *PolicyEngine

	dummyHash string

	caches struct {
		login *cache.CacheStore[LoginAttempt]
	}
}

type AuthServiceInput struct {
	dig.In

	Log          *logger.Logger
	Config       *model.Config
	Runtime      *model.RuntimeConfig
	Ding         *ding.Ding
	LDAP         *LDAPService      `optional:"true"`
	Tailscale    *TailscaleService `optional:"true"`
	PolicyEngine *PolicyEngine
}

func NewAuthService(i AuthServiceInput) (*AuthService, error) {
	service := &AuthService{
		log:          i.Log,
		runtime:      i.Runtime,
		config:       i.Config,
		ldap:         i.LDAP,
		tailscale:    i.Tailscale,
		policyEngine: i.PolicyEngine,
	}

	// dummy hash
	dummyHash, err := bcrypt.GenerateFromPassword([]byte(utils.GenerateSecureString(8)), bcrypt.DefaultCost)

	if err != nil {
		return nil, fmt.Errorf("failed to generate dummy hash: %w", err)
	}

	service.dummyHash = string(dummyHash)

	// caches setup
	service.caches.login = cache.NewCacheStore[LoginAttempt](service.calculateLockdownLimit())

	i.Ding.Go(func(ctx context.Context) {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				service.caches.login.Sweep()
			case <-ctx.Done():
				return
			}
		}
	}, ding.RingMinor)

	i.Ding.Go(func(ctx context.Context) {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				service.log.App.Debug().Msg("Updating login cache limits")
				service.caches.login.SetMaxSize(service.calculateLockdownLimit())
				service.log.App.Debug().Msg("Login cache limits updated")
			case <-ctx.Done():
				return
			}
		}

	}, ding.RingMinor)

	return service, nil
}

// User management functions

func (auth *AuthService) resolveUser(username string) (*model.User, error) {
	localUser := auth.GetLocalUser(username)

	if localUser != nil {
		return &model.User{
			Type:  model.UserTypeLocal,
			Local: localUser,
		}, nil
	}

	if auth.ldap == nil {
		return nil, ErrUserNotFound
	}

	ldapUser, err := auth.ldap.LookupUser(username)

	if err != nil {
		if errors.Is(err, ErrLDAPNoUsers) {
			return nil, ErrUserNotFound
		}
		if errors.Is(err, ErrLDAPMultipleUsers) {
			return nil, fmt.Errorf("multiple ldap users found for username %s", username)
		}
		return nil, err
	}

	return &model.User{
		Type: model.UserTypeLDAP,
		LDAP: &model.LDAPUser{
			DN:     ldapUser.DN,
			Name:   ldapUser.CN,
			Email:  ldapUser.Email,
			Groups: ldapUser.Groups,
		},
	}, nil
}

func (auth *AuthService) verifyPassword(user model.User, password string) error {
	switch user.Type {
	case model.UserTypeLocal:
		if user.Local == nil {
			return ErrUserNotFound
		}

		err := bcrypt.CompareHashAndPassword([]byte(user.Local.Password), []byte(password))

		if err != nil {
			if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
				return ErrUserInvalidPassword
			}
			return fmt.Errorf("failed to compare local user password: %w", err)
		}

		return nil
	case model.UserTypeLDAP:
		if user.LDAP == nil {
			return ErrUserNotFound
		}

		err := auth.ldap.EnsureBind(user.LDAP.DN, password)

		if err != nil {
			if errors.Is(err, ErrLDAPInvalidCredentials) {
				return ErrUserInvalidPassword
			}
			return fmt.Errorf("failed to bind to ldap user: %w", err)
		}

		return nil
	default:
		return errors.New("unknown user type")
	}
}

func (auth *AuthService) Authenticate(username string, password string) (*model.User, error) {
	user, err := auth.resolveUser(username)

	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			_ = bcrypt.CompareHashAndPassword([]byte(auth.dummyHash), []byte(password))
			return nil, err
		}
		return nil, fmt.Errorf("failed to resolve user: %w", err)
	}

	err = auth.WithLoginAttempt(username, func(actions cache.CacheStoreActions[LoginAttempt]) error {
		locked, until := auth.IsAccountLocked(username, actions)

		if locked {
			return AccountLockedError{
				Until: *until,
			}
		}

		err = auth.verifyPassword(*user, password)

		if err != nil {
			if errors.Is(err, ErrUserInvalidPassword) {
				auth.RecordLoginAttempt(username, false, actions)
			}
			return err
		}

		if user.Type == model.UserTypeLocal {
			if user.Local.TOTPSecret != "" {
				return nil
			}
		}

		auth.RecordLoginAttempt(username, true, actions)
		return nil
	})

	return user, err
}

func (auth *AuthService) GetLocalUser(username string) *model.LocalUser {
	if auth.runtime.LocalUsers == nil {
		return nil
	}
	user, ok := auth.runtime.LocalUsers[username]
	if !ok {
		return nil
	}
	return &user
}

func (auth *AuthService) GetLDAPUser(username string) (*model.LDAPUser, error) {
	if auth.ldap == nil {
		return nil, errors.New("ldap service not configured")
	}
	res, err := auth.ldap.LookupUser(username)
	if err != nil {
		if errors.Is(err, ErrLDAPNoUsers) {
			return nil, ErrUserNotFound
		}
		if errors.Is(err, ErrLDAPMultipleUsers) {
			return nil, fmt.Errorf("multiple ldap users found for username %s", username)
		}
		return nil, fmt.Errorf("failed to get ldap user: %w", err)
	}
	return &model.LDAPUser{
		DN:     res.DN,
		Name:   res.CN,
		Email:  res.Email,
		Groups: res.Groups,
	}, nil
}

func (auth *AuthService) DummyPasswordCheck(password string) {
	_ = bcrypt.CompareHashAndPassword([]byte(auth.dummyHash), []byte(password))
}

// Account rate limiting

func (auth *AuthService) IsAccountLocked(identifier string, actions cache.CacheStoreActions[LoginAttempt]) (bool, *time.Time) {
	if !auth.rateLimitEnabled() {
		return false, nil
	}

	attempt, exists := actions.Get(identifier)
	if !exists {
		return false, nil
	}

	if attempt.LockedUntil.After(time.Now()) {
		return true, &attempt.LockedUntil
	}

	return false, nil
}

func (auth *AuthService) RecordLoginAttempt(identifier string, success bool, actions cache.CacheStoreActions[LoginAttempt]) {
	if !auth.rateLimitEnabled() {
		return
	}

	entry, ok := actions.Get(identifier)

	if !ok {
		attempt := LoginAttempt{
			LastAttempt: time.Now(),
		}
		if !success {
			attempt.FailedAttempts = 1
			if attempt.FailedAttempts >= auth.config.Auth.LoginMaxRetries {
				attempt.LockedUntil = time.Now().Add(time.Duration(auth.config.Auth.LoginTimeout) * time.Second)
				auth.log.App.Warn().Str("identifier", identifier).Int("failed_attempts", attempt.FailedAttempts).Msg("Account locked due to too many failed login attempts")
			}
		}
		actions.Set(identifier, attempt, time.Duration(auth.config.Auth.LoginTimeout)*time.Second)
		return
	}

	entry.LastAttempt = time.Now()

	if success {
		entry.FailedAttempts = 0
		entry.LockedUntil = time.Time{}
	} else {
		entry.FailedAttempts++

		if entry.FailedAttempts >= auth.config.Auth.LoginMaxRetries {
			entry.LockedUntil = time.Now().Add(time.Duration(auth.config.Auth.LoginTimeout) * time.Second)
			auth.log.App.Warn().Str("identifier", identifier).Int("failed_attempts", entry.FailedAttempts).Msg("Account locked due to too many failed login attempts")
		}
	}

	actions.Set(identifier, entry, time.Duration(auth.config.Auth.LoginTimeout)*time.Second)
}

func (auth *AuthService) WithLoginAttempt(identifier string, f func(actions cache.CacheStoreActions[LoginAttempt]) error) error {
	var err error
	auth.caches.login.WithKeyedLock(identifier, func(actions cache.CacheStoreActions[LoginAttempt]) {
		err = f(actions)
	})
	return err
}

func (auth *AuthService) rateLimitEnabled() bool {
	return auth.config.Auth.LoginMaxRetries > 0 && auth.config.Auth.LoginTimeout > 0
}

func (auth *AuthService) calculateLockdownLimit() int {
	userCount := len(auth.runtime.LocalUsers)

	if auth.ldap != nil {
		ldapUsers, err := auth.ldap.GetUserCount()
		if err != nil {
			auth.log.App.Warn().Err(err).Msg("Failed to get LDAP user count")
		} else {
			userCount += ldapUsers
		}
	}

	limit := userCount * auth.config.Auth.LoginMaxRetries

	jitter, err := rand.Int(rand.Reader, big.NewInt(64))

	if err != nil {
		auth.log.App.Warn().Err(err).Msg("Failed to generate jitter for lockdown limit")
	} else {
		limit += int(jitter.Int64())
	}

	if limit < 256 {
		limit = 256
	}

	return limit
}

// Cookie management

type CreateCookieParams struct {
	Name      string
	Value     string
	ExpiresAt time.Time
}

func (auth *AuthService) CreateCookie(args CreateCookieParams) *http.Cookie {
	domain := auth.runtime.CookieDomain

	if !auth.config.Auth.SubdomainsEnabled {
		domain = ""
	}

	return &http.Cookie{
		Name:     args.Name,
		Value:    args.Value,
		Path:     "/",
		Domain:   domain,
		Expires:  args.ExpiresAt,
		MaxAge:   int(time.Until(args.ExpiresAt).Seconds()),
		Secure:   auth.config.Auth.SecureCookie,
		HttpOnly: true,
		// We want lax for both forward-auth and OAuth
		SameSite: http.SameSiteLaxMode,
	}
}

// Configured providers

func (auth *AuthService) LocalAuthConfigured() bool {
	return len(auth.runtime.LocalUsers) > 0
}

func (auth *AuthService) LDAPAuthConfigured() bool {
	return auth.ldap != nil
}

// BasicAuthConfigured reports whether any configured provider can
// authenticate a username and password supplied via basic auth. LDAP users
// always qualify while local users only qualify when they don't require TOTP.
func (auth *AuthService) BasicAuthConfigured() bool {
	if auth.LDAPAuthConfigured() {
		return true
	}

	for _, user := range auth.runtime.LocalUsers {
		if user.TOTPSecret == "" {
			return true
		}
	}

	return false
}

func (auth *AuthService) TailscaleAuthConfigured() bool {
	return auth.tailscale != nil
}

// OAuth management

func (auth *AuthService) IsEmailWhitelisted(provider string, email string) bool {
	return auth.policyEngine.EvaluateFunc(func() Effect {
		whitelist := auth.runtime.OAuthWhitelist

		if providerConfig, ok := auth.runtime.OAuthProviders[provider]; ok && len(providerConfig.Whitelist) > 0 {
			whitelist = providerConfig.Whitelist
		}

		match, err := utils.CheckFilter(strings.Join(whitelist, ","), email)

		if err != nil {
			if errors.Is(err, utils.ErrFilterEmpty) {
				return EffectAbstain
			}
			auth.log.App.Error().Err(err).Str("email", email).Msg("Failed to evaluate email whitelist filter, defaulting to deny")
			return EffectDeny
		}

		if match {
			return EffectAllow
		}

		return EffectDeny
	})
}

// Testing functions, not useful for anything else

func (auth *AuthService) ClearLoginAttempts() {
	auth.caches.login.Clear()
}
