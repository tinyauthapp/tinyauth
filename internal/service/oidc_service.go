package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/go-querystring/query"
	"github.com/rs/zerolog"
	"github.com/steveiliop56/ding"
	"github.com/tinyauthapp/morfo"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/repository"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
	"github.com/tinyauthapp/tinyauth/pkg/cache"
	"go.uber.org/dig"
)

type authorizeScreenParams struct {
	Scope    string `url:"oidc_scope"`
	Ticket   string `url:"oidc_ticket"`
	Name     string `url:"oidc_name"`
	Prompt   string `url:"oidc_prompt,omitempty"`
	LoginFor string `url:"login_for"`
}

type OIDCService struct {
	log          *logger.Logger
	config       *model.Config
	runtime      *model.RuntimeConfig
	storeFactory *StoreFactory
	identity     *IdentityService

	clients []morfo.Client
	cache   *cache.CacheStore[[]byte]
	morfo   *morfo.Morfo
}

type OIDCServiceInput struct {
	dig.In

	Log          *logger.Logger
	Config       *model.Config
	Runtime      *model.RuntimeConfig
	StoreFactory *StoreFactory
	Ding         *ding.Ding
	Context      context.Context
}

func NewOIDCService(i OIDCServiceInput) (*OIDCService, error) {
	// if no clients return
	if len(i.Config.OIDC.Clients) == 0 {
		return nil, nil
	}

	// service
	svc := OIDCService{
		log:          i.Log,
		config:       i.Config,
		runtime:      i.Runtime,
		storeFactory: i.StoreFactory,
	}

	// setup clients
	clients := make([]morfo.Client, 0)

	for id, c := range i.Config.OIDC.Clients {
		secret := utils.GetSecret(c.ClientSecret, c.ClientSecretFile)
		if secret != "" {
			c.ClientSecret = secret
		}
		if c.Name == "" {
			c.Name = utils.Capitalize(id)
		}
		sector := c.SectorIdentifier
		if !i.Config.OIDC.LegacySubEnabled {
			if sector == "" {
				for _, ru := range c.TrustedRedirectURIs {
					u, err := url.Parse(ru)

					if err != nil || u.Hostname() == "" {
						return nil, errors.New("cannot determine sector identifier, set one manually in config")
					}

					hostname := strings.ToLower(u.Hostname())

					if sector != "" && hostname != sector {
						return nil, errors.New("cannot determine sector identifier, set one manually in config")
					}

					sector = hostname
				}
			}
			if sector == "" {
				return nil, errors.New("cannot determine sector identifier, set one manually in config")
			}
		}
		clients = append(clients, morfo.Client{
			ClientID:                      c.ClientID,
			ClientSecret:                  c.ClientSecret,
			TrustedRedirectURIs:           c.TrustedRedirectURIs,
			TrustedPostLogoutRedirectURIs: c.TrustedPostLogoutRedirectURIs,
			SkipConsent:                   c.Trusted,
			Name:                          c.Name,
			SectorIdentifier:              sector,
		})
		i.Log.App.Debug().Str("client_id", c.ClientID).Msg("Loaded OIDC client configuration")
	}

	svc.clients = clients

	// reconcile consents
	err := svc.reconcileOIDCConsents(i.Context)
	if err != nil {
		return nil, err
	}

	// cache store
	cacheStore := cache.NewCacheStore[[]byte](256)
	cacheWrapper := newMorfoCacheWrapper(cacheStore)
	svc.cache = cacheStore

	// db store
	dbStore := newMorfoDatabaseWrapper(i.StoreFactory)

	// setup morfo
	m, err := morfo.New(morfo.Options{
		Issuer: i.Runtime.AppURL,
		Logger: slog.New(zerolog.NewSlogHandler(i.Log.App)),

		PrivateKey: morfo.CryptoKey{
			Path: i.Config.OIDC.PrivateKeyPath,
		},
		PublicKey: morfo.CryptoKey{
			Path: i.Config.OIDC.PublicKeyPath,
		},

		TokenExpiry:       time.Duration(i.Config.Auth.SessionExpiry) * time.Second,
		UserInfoInIDToken: i.Config.OIDC.UserInfoInIDToken,
		Clients:           clients,
		// only support code, implicit later
		ResponseTypes: []morfo.ResponseType{morfo.ResponseTypeCode},

		Discovery: morfo.Discovery{
			AuthorizationPath:    "/authorize",
			TokenPath:            "/api/oidc/token",
			UserInfoPath:         "/api/oidc/userinfo",
			JWKSPath:             "/.well-known/jwks.json",
			EndSessionPath:       "/api/oidc/end-session",
			ServiceDocumentation: "https://tinyauth.app/docs/guides/oidc",
		},

		Handlers: morfo.Handlers{
			Error:     svc.handleError,
			Authorize: svc.authorize,
			Logout:    svc.logout,
		},
		Providers: morfo.Providers{
			User: svc.userInfo,
		},
		Helpers: morfo.Helpers{
			Sub:    svc.generateSub,
			Logout: svc.handleLogout,
		},

		Cache:   cacheWrapper,
		Storage: dbStore,
	})

	if err != nil {
		return nil, fmt.Errorf("failed to setup morfo: %w", err)
	}

	svc.morfo = m

	// start cleanup routine
	i.Ding.Go(svc.cleanupRoutine, ding.RingMinor)

	return &svc, nil
}

func (service *OIDCService) Routes(main *gin.RouterGroup, group *gin.RouterGroup) {
	main.GET("/authorize", service.wrapHandler(service.morfo.BeginAuthorizationHandler))
	main.POST("/authorize", service.wrapHandler(service.morfo.BeginAuthorizationHandler))

	main.GET("/.well-known/openid-configuration", service.wrapHandler(service.morfo.DiscoveryHandler))
	main.GET("/.well-known/jwks.json", service.wrapHandler(service.morfo.JWKSHandler))

	oidc := group.Group("/oidc")

	oidc.GET("/skip-consent", service.wrapHandler(service.morfo.ConsentStatusHandler))
	oidc.POST("/authorize-complete", service.wrapHandler(service.morfo.CompleteAuthorizationHandler))
	oidc.POST("/token", service.wrapHandler(service.morfo.TokenHandler))

	oidc.GET("/userinfo", service.wrapHandler(service.morfo.UserInfoHandler))
	oidc.POST("/userinfo", service.wrapHandler(service.morfo.UserInfoHandler))

	oidc.GET("/end-session", service.wrapHandler(service.morfo.EndSessionHandler))
	oidc.POST("/end-session", service.wrapHandler(service.morfo.EndSessionHandler))
}

func (service *OIDCService) wrapHandler(h func(w http.ResponseWriter, r *http.Request)) gin.HandlerFunc {
	return func(c *gin.Context) {
		h(c.Writer, c.Request)
	}
}

func (service *OIDCService) handleError(w http.ResponseWriter, r *http.Request, l morfo.LocalError) {
	u, err := url.Parse(service.runtime.AppURL)

	if err != nil {
		http.Error(w, "Failed to parse app URL", http.StatusInternalServerError)
		return
	}

	u.Path = "/error"
	q := u.Query()
	q.Set("error", l.Description)
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (service *OIDCService) authorize(w http.ResponseWriter, r *http.Request, l morfo.AuthorizeScreenHandlerParams) {
	u, err := url.Parse(service.runtime.AppURL)

	if err != nil {
		http.Error(w, "Failed to parse app URL", http.StatusInternalServerError)
		return
	}

	var scopes []string

	for _, s := range l.Scopes {
		scopes = append(scopes, s.String())
	}

	values, err := query.Values(authorizeScreenParams{
		Scope:    strings.Join(scopes, " "),
		Ticket:   l.Ticket,
		Name:     l.Name,
		Prompt:   l.Prompt.String(),
		LoginFor: "oidc",
	})

	if err != nil {
		service.handleError(w, r, morfo.LocalError{
			Description: "Failed to compile authorize response",
			Status:      http.StatusInternalServerError,
		})
		return
	}

	u.Path = "/oidc/authorize"
	u.RawQuery = values.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (service *OIDCService) logout(w http.ResponseWriter, r *http.Request, l morfo.LogoutScreenParams) {
	u, err := url.Parse(service.runtime.AppURL)

	if err != nil {
		http.Error(w, "Failed to parse app URL", http.StatusInternalServerError)
		return
	}

	u.Path = "/logout"
	q := u.Query()
	q.Set("logout_reason", l.Reason.String())
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (service *OIDCService) userInfo(r *http.Request) (morfo.UserInformation, error) {
	val, ok := model.GetRequestValue[*model.UserContext](r, model.UserContextKey)
	if !ok {
		return morfo.UserInformation{
			Authenticated: false,
		}, nil
	}

	if val.IsBasicAuth() {
		return morfo.UserInformation{}, errors.New("cannot use basic auth for oidc")
	}

	return morfo.UserInformation{
		Authenticated: val.Authenticated,
		AuthTime:      &val.AuthTime,
		UserID:        val.Meta.IdentityUUID,
		Claims:        service.claimsFromContext(val),
	}, nil
}

func (service *OIDCService) claimsFromContext(uc *model.UserContext) morfo.UserInfoClaims {
	claims := morfo.UserInfoClaims{
		Name:              uc.GetName(),
		Email:             uc.GetEmail(),
		EmailVerified:     true,
		PreferredUsername: uc.GetUsername(),
	}

	if uc.IsLocal() {
		attrs := uc.Local.Attributes

		claims.GivenName = attrs.GivenName
		claims.FamilyName = attrs.FamilyName
		claims.MiddleName = attrs.MiddleName
		claims.Nickname = attrs.Nickname
		claims.Profile = attrs.Profile
		claims.Picture = attrs.Picture
		claims.Website = attrs.Website
		claims.Gender = attrs.Gender
		claims.Birthdate = attrs.Birthdate
		claims.ZoneInfo = attrs.Zoneinfo
		claims.Locale = attrs.Locale
		claims.PhoneNumber = attrs.PhoneNumber
		claims.PhoneNumberVerified = attrs.PhoneNumber != ""

		claims.Address.Formatted = attrs.Address.Formatted
		claims.Address.StreetAddress = attrs.Address.StreetAddress
		claims.Address.Locality = attrs.Address.Locality
		claims.Address.Region = attrs.Address.Region
		claims.Address.PostalCode = attrs.Address.PostalCode
		claims.Address.Country = attrs.Address.Country

		if attrs.Email != "" {
			claims.Email = attrs.Email
		}

		if attrs.Name != "" {
			claims.Name = attrs.Name
		}
	}

	// Pass through groups from upstream identity providers.
	if uc.IsLDAP() {
		claims.Groups = uc.LDAP.Groups
	}

	if uc.IsOAuth() {
		claims.Groups = uc.OAuth.Groups
	}

	return claims
}

func writeHashUnit(hasher hash.Hash, unit []byte) {
	hasher.Write(binary.AppendUvarint(nil, uint64(len(unit))))
	hasher.Write(unit)
}

func (service *OIDCService) generateSub(opts morfo.SubOptions) (string, error) {
	if service.config.OIDC.LegacySubEnabled {
		// Preserve the original username-based subject until the next breaking release.
		return utils.GenerateUUID(fmt.Sprintf("%s:%s", opts.User.Claims.PreferredUsername, opts.Client.ClientID)), nil
	}

	hasher := sha256.New()

	writeHashUnit(hasher, []byte(opts.User.UserID))
	writeHashUnit(hasher, []byte(opts.Client.SectorIdentifier))

	subject := base64.RawURLEncoding.EncodeToString(hasher.Sum(nil))

	service.log.App.Warn().Msgf("Generated sub subject: %s", subject)
	return subject, nil
}

func (service *OIDCService) handleLogout(opts morfo.LogoutOptions) (bool, error) {
	cookie, err := opts.Request.Cookie(service.runtime.SessionCookieName)
	if err != nil {
		if errors.Is(err, http.ErrNoCookie) {
			return false, nil
		}
		return false, fmt.Errorf("could not get session cookie: %w", err)
	}

	store, err := service.storeFactory.ProvideStore()
	if err != nil {
		return false, fmt.Errorf("could not get store: %w", err)
	}

	err = store.DeleteSessionByUUID(opts.Request.Context(), cookie.Value)

	if err != nil {
		return false, fmt.Errorf("could not delete session: %w", err)
	}

	return true, nil
}

type morfoCacheWrapper struct {
	store *cache.CacheStore[[]byte]
}

func newMorfoCacheWrapper(store *cache.CacheStore[[]byte]) *morfoCacheWrapper {
	return &morfoCacheWrapper{
		store: store,
	}
}

func (m *morfoCacheWrapper) Store(key string, value []byte, ttl time.Duration) error {
	m.store.Set(key, value, ttl)
	return nil
}

func (m *morfoCacheWrapper) Load(key string) ([]byte, error) {
	val, ok := m.store.Get(key)
	if !ok {
		return nil, morfo.CacheErrorNotFound
	}
	return val, nil
}

func (m *morfoCacheWrapper) Delete(key string) error {
	m.store.Delete(key)
	return nil
}

func (m *morfoCacheWrapper) Consume(key string) ([]byte, error) {
	var bytes []byte
	var ok bool

	m.store.WithLock(func(actions cache.CacheStoreActions[[]byte]) {
		bytes, ok = actions.Get(key)
		if !ok {
			return
		}
		actions.Delete(key)
	})

	if !ok {
		return nil, morfo.CacheErrorNotFound
	}

	return bytes, nil
}

type morfoDatabaseWrapper struct {
	storeFactory *StoreFactory
}

func newMorfoDatabaseWrapper(storeFactory *StoreFactory) *morfoDatabaseWrapper {
	return &morfoDatabaseWrapper{
		storeFactory: storeFactory,
	}
}

func (m *morfoDatabaseWrapper) GetConsent(ctx context.Context, params morfo.DatabaseGetConsentEntryParams) (morfo.DatabaseConsentEntry, error) {
	store, err := m.storeFactory.ProvideStore()
	if err != nil {
		return morfo.DatabaseConsentEntry{}, err
	}

	entry, err := store.GetOIDCConsentByIdentityAndClientID(ctx, repository.GetOIDCConsentByIdentityAndClientIDParams{
		IdentityUUID: params.UserID,
		ClientID:     params.ClientID,
	})
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return morfo.DatabaseConsentEntry{}, morfo.StorageErrorNotFound
		}
		return morfo.DatabaseConsentEntry{}, fmt.Errorf("could not get oidc consent entry: %w", err)
	}

	return morfo.DatabaseConsentEntry{
		ClientID:  entry.ClientID,
		UserID:    entry.IdentityUUID,
		Scope:     entry.Scope,
		CreatedAt: entry.CreatedAt,
	}, nil
}

func (m *morfoDatabaseWrapper) UpsertConsent(ctx context.Context, params morfo.DatabaseUpsertConsentEntryParams) error {
	return m.storeFactory.ProvideTransaction(ctx, func(store repository.Store) error {
		return mergeAndStoreConsent(ctx, store, params)
	})
}

func mergeAndStoreConsent(ctx context.Context, store repository.Store, params morfo.DatabaseUpsertConsentEntryParams) error {
	existing, err := store.GetOIDCConsentByIdentityAndClientID(ctx, repository.GetOIDCConsentByIdentityAndClientIDParams{
		IdentityUUID: params.UserID,
		ClientID:     params.ClientID,
	})
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return err
	}

	if errors.Is(err, repository.ErrNotFound) {
		existing.IdentityUUID = params.UserID
		existing.ClientID = params.ClientID
		existing.Scope = params.Scope
		existing.CreatedAt = time.Now().UTC().Unix()
	}

	set := make(map[string]bool)

	for s := range strings.SplitSeq(params.Scope, " ") {
		set[s] = true
	}

	for s := range strings.SplitSeq(existing.Scope, " ") {
		set[s] = true
	}

	sl := make([]string, 0, len(set))

	for s := range set {
		sl = append(sl, s)
	}

	sort.Strings(sl)
	existing.Scope = strings.Join(sl, " ")

	_, err = store.UpsertOIDCConsent(ctx, repository.UpsertOIDCConsentParams{
		IdentityUUID: existing.IdentityUUID,
		ClientID:     existing.ClientID,
		Scope:        existing.Scope,
		CreatedAt:    existing.CreatedAt,
	})

	if err != nil {
		return fmt.Errorf("could not upsert oidc consent: %w", err)
	}

	return nil
}

func (m *morfoDatabaseWrapper) DeleteSession(ctx context.Context, sid string) error {
	store, err := m.storeFactory.ProvideStore()
	if err != nil {
		return err
	}

	err = store.DeleteOIDCSessionBySID(ctx, sid)
	if err != nil {
		return fmt.Errorf("could not delete session: %w", err)
	}

	return nil
}

func nullableRefreshToken(hash string, expiry int64) (sql.NullString, sql.NullInt64) {
	if hash == "" {
		return sql.NullString{}, sql.NullInt64{}
	}

	return sql.NullString{String: hash, Valid: true}, sql.NullInt64{Int64: expiry, Valid: true}
}

func (m *morfoDatabaseWrapper) CreateSession(ctx context.Context, params morfo.DatabaseSessionEntry) (morfo.DatabaseSessionEntry, error) {
	store, err := m.storeFactory.ProvideStore()
	if err != nil {
		return morfo.DatabaseSessionEntry{}, err
	}

	refreshHash, refreshExpiry := nullableRefreshToken(params.RefreshTokenHash, params.RefreshTokenExpiry)
	entry, err := store.CreateOIDCSession(ctx, repository.CreateOIDCSessionParams{
		SessionID:             params.SessionID,
		Subject:               params.Subject,
		AccessTokenHash:       params.AccessTokenHash,
		RefreshTokenHash:      refreshHash,
		Scope:                 params.Scope,
		ClientID:              params.ClientID,
		AccessTokenExpiresAt:  params.AccessTokenExpiry,
		RefreshTokenExpiresAt: refreshExpiry,
		Nonce:                 params.Nonce,
		UserinfoJson:          params.UserInfoJSON,
	})

	if err != nil {
		return morfo.DatabaseSessionEntry{}, fmt.Errorf("could not create oidc session: %w", err)
	}

	return morfoSessionEntry(entry), nil
}

func (m *morfoDatabaseWrapper) UpdateSession(ctx context.Context, params morfo.DatabaseUpdateSessionEntryParams) error {
	store, err := m.storeFactory.ProvideStore()
	if err != nil {
		return err
	}

	refreshHash, refreshExpiry := nullableRefreshToken(params.RefreshTokenHash, params.RefreshTokenExpiry)
	_, err = store.UpdateOIDCSession(ctx, repository.UpdateOIDCSessionParams{
		SessionID:             params.SessionID,
		AccessTokenHash:       params.AccessTokenHash,
		RefreshTokenHash:      refreshHash,
		AccessTokenExpiresAt:  params.AccessTokenExpiry,
		RefreshTokenExpiresAt: refreshExpiry,
	})

	if err != nil {
		return fmt.Errorf("could not update oidc session: %w", err)
	}

	return nil
}

func (m *morfoDatabaseWrapper) GetSessionByRefreshToken(ctx context.Context, refreshToken string) (morfo.DatabaseSessionEntry, error) {
	if refreshToken == "" {
		return morfo.DatabaseSessionEntry{}, morfo.StorageErrorNotFound
	}

	store, err := m.storeFactory.ProvideStore()
	if err != nil {
		return morfo.DatabaseSessionEntry{}, err
	}

	entry, err := store.GetOIDCSessionByRefreshToken(ctx, sql.NullString{String: refreshToken, Valid: true})
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return morfo.DatabaseSessionEntry{}, morfo.StorageErrorNotFound
		}
		return morfo.DatabaseSessionEntry{}, fmt.Errorf("could not get oidc session: %w", err)
	}

	return morfoSessionEntry(entry), nil
}

func (m *morfoDatabaseWrapper) GetSessionByAccessToken(ctx context.Context, accessToken string) (morfo.DatabaseSessionEntry, error) {
	store, err := m.storeFactory.ProvideStore()
	if err != nil {
		return morfo.DatabaseSessionEntry{}, err
	}

	entry, err := store.GetOIDCSessionByAccessToken(ctx, accessToken)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return morfo.DatabaseSessionEntry{}, morfo.StorageErrorNotFound
		}
		return morfo.DatabaseSessionEntry{}, fmt.Errorf("could not get oidc session: %w", err)
	}

	return morfoSessionEntry(entry), nil
}

func morfoSessionEntry(entry repository.OIDCSession) morfo.DatabaseSessionEntry {
	return morfo.DatabaseSessionEntry{
		SessionID:          entry.SessionID,
		Subject:            entry.Subject,
		AccessTokenHash:    entry.AccessTokenHash,
		RefreshTokenHash:   entry.RefreshTokenHash.String,
		AccessTokenExpiry:  entry.AccessTokenExpiresAt,
		RefreshTokenExpiry: entry.RefreshTokenExpiresAt.Int64,
		ClientID:           entry.ClientID,
		Scope:              entry.Scope,
		Nonce:              entry.Nonce,
		UserInfoJSON:       entry.UserinfoJson,
	}
}

func (service *OIDCService) cleanupRoutine(ctx context.Context) {
	service.log.App.Debug().Msg("Starting OIDC cleanup routine")
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			service.log.App.Debug().Msg("Performing OIDC cleanup routine")

			currentTime := time.Now().Unix()

			store, err := service.storeFactory.ProvideStore()

			if err != nil {
				service.log.App.Warn().Err(err).Msg("Failed to get OIDC store")
				return
			}

			err = store.DeleteExpiredOIDCSessions(ctx, currentTime)

			if err != nil {
				service.log.App.Warn().Err(err).Msg("Failed to delete expired OIDC sessions")
			}

			service.cache.Sweep()

			service.log.App.Debug().Msg("Finished OIDC cleanup routine")
		case <-ctx.Done():
			service.log.App.Debug().Msg("Stopping OIDC cleanup routine")
			return
		}
	}
}

func (service *OIDCService) reconcileOIDCConsents(ctx context.Context) error {
	store, err := service.storeFactory.ProvideStore()

	if err != nil {
		return err
	}

	consents, err := store.ListOIDCConsents(ctx)

	if err != nil {
		return fmt.Errorf("failed to list oidc consents: %w", err)
	}

	cleaned := make(map[string]struct{})

	for _, consent := range consents {
		if _, ok := cleaned[consent.ClientID]; ok {
			continue
		}

		cleaned[consent.ClientID] = struct{}{}

		var ok bool

		for _, c := range service.clients {
			if c.ClientID == consent.ClientID {
				ok = true
				break
			}
		}

		if ok {
			continue
		}

		service.log.App.Info().Str("client_id", consent.ClientID).Msg("Removed OIDC client no longer in configuration, deleting its consents")

		if err := store.DeleteOIDCConsentByClientID(ctx, consent.ClientID); err != nil {
			service.log.App.Warn().Err(err).Str("client_id", consent.ClientID).Msg("Failed to delete OIDC consents for removed client")
		}
	}

	return nil
}
