package service

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/steveiliop56/ding"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/repository"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
	"github.com/tinyauthapp/tinyauth/pkg/cache"
	"go.uber.org/dig"
)

var (
	SupportedScopes        = []string{"openid", "profile", "email", "phone", "address", "groups"}
	SupportedResponseTypes = []string{"code"}
	SupportedGrantTypes    = []string{"authorization_code", "refresh_token"}
)

var (
	ErrTokenNotFound     = errors.New("token_not_found")
	ErrTokenExpired      = errors.New("token_expired")
	ErrInvalidClient     = errors.New("invalid_client")
	ErrRefreshTokenReuse = errors.New("refresh_token_reuse")
	ErrOIDCBasicAuth     = errors.New("basic auth is not supported for OIDC user authorization")
)

type OIDCPrompt string

const (
	OIDCPromptLogin OIDCPrompt = "login"
	OIDCPromptNone  OIDCPrompt = "none"
)

func (p OIDCPrompt) String() string {
	switch p {
	case OIDCPromptLogin:
		return "login"
	case OIDCPromptNone:
		return "none"
	default:
		return "login"
	}
}

var SupportedPrompts = []string{string(OIDCPromptLogin), string(OIDCPromptNone)}

type UserinfoAddressClaims struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"street_address,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
	Country       string `json:"country,omitempty"`
}

type UserinfoClaims struct {
	Name                string                `json:"name,omitempty"`
	GivenName           string                `json:"given_name,omitempty"`
	FamilyName          string                `json:"family_name,omitempty"`
	MiddleName          string                `json:"middle_name,omitempty"`
	Nickname            string                `json:"nickname,omitempty"`
	PreferredUsername   string                `json:"preferred_username,omitempty"`
	Profile             string                `json:"profile,omitempty"`
	Picture             string                `json:"picture,omitempty"`
	Website             string                `json:"website,omitempty"`
	Email               string                `json:"email,omitempty"`
	EmailVerified       bool                  `json:"email_verified,omitempty"`
	Gender              string                `json:"gender,omitempty"`
	Birthdate           string                `json:"birthdate,omitempty"`
	Zoneinfo            string                `json:"zoneinfo,omitempty"`
	Locale              string                `json:"locale,omitempty"`
	PhoneNumber         string                `json:"phone_number,omitempty"`
	PhoneNumberVerified bool                  `json:"phone_number_verified,omitempty"`
	Address             UserinfoAddressClaims `json:"address,omitzero"`
	Groups              jwt.ClaimStrings      `json:"groups,omitempty"`
}

type Userinfo struct {
	UserinfoClaims
	Subject   string `json:"sub,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

func (u Userinfo) ToClaims() UserinfoClaims {
	return u.UserinfoClaims
}

type IDTokenClaims struct {
	jwt.RegisteredClaims
	UserinfoClaims
	AuthTime *jwt.NumericDate `json:"auth_time,omitempty"`
	Nonce    string           `json:"nonce,omitempty"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
}

type AuthorizeRequest struct {
	Scope               string `form:"scope" json:"scope" url:"scope"`
	ResponseType        string `form:"response_type" json:"response_type" url:"response_type"`
	ClientID            string `form:"client_id" json:"client_id" url:"client_id"`
	RedirectURI         string `form:"redirect_uri" json:"redirect_uri" url:"redirect_uri"`
	State               string `form:"state" json:"state" url:"state"`
	Nonce               string `form:"nonce" json:"nonce" url:"nonce"`
	CodeChallenge       string `form:"code_challenge" json:"code_challenge" url:"code_challenge"`
	CodeChallengeMethod string `form:"code_challenge_method" json:"code_challenge_method" url:"code_challenge_method"`
	Prompt              string `form:"prompt" json:"prompt" url:"prompt"`
	MaxAge              string `form:"max_age" json:"max_age" url:"max_age"`
}

type AuthorizeCodeEntry struct {
	CodeHash      string
	Scope         string
	RedirectURI   string
	ClientID      string
	Nonce         string
	CodeChallenge string
	Userinfo      Userinfo
	AuthTime      time.Time
}

type UsedCodeEntry struct {
	Sub string
}

type RotatedRefreshTokenEntry struct {
	Sub string
}

type OIDCService struct {
	log          *logger.Logger
	config       *model.Config
	runtime      *model.RuntimeConfig
	storeFactory *StoreFactory

	clients    map[string]model.OIDCClientConfig
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	issuer     string

	caches struct {
		code                *cache.CacheStore[AuthorizeCodeEntry]
		usedCode            *cache.CacheStore[UsedCodeEntry]
		rotatedRefreshToken *cache.CacheStore[RotatedRefreshTokenEntry]
		authorize           *cache.CacheStore[AuthorizeRequest]
	}

	mus struct {
		consent sync.RWMutex
	}
}

type OIDCServiceInput struct {
	dig.In

	Log          *logger.Logger
	Config       *model.Config
	Runtime      *model.RuntimeConfig
	StoreFactory *StoreFactory
	Ding         *ding.Ding
}

func NewOIDCService(i OIDCServiceInput) (*OIDCService, error) {
	// If not configured, skip init
	if len(i.Config.OIDC.Clients) == 0 {
		return nil, nil
	}

	// Ensure issuer is https
	uissuer, err := url.Parse(i.Runtime.AppURL)

	if err != nil {
		return nil, fmt.Errorf("failed to parse app url: %w", err)
	}

	if uissuer.Scheme != "https" {
		return nil, errors.New("issuer must be https")
	}

	issuer := fmt.Sprintf("%s://%s", uissuer.Scheme, uissuer.Host)

	// Create/load private and public keys
	if strings.TrimSpace(i.Config.OIDC.PrivateKeyPath) == "" ||
		strings.TrimSpace(i.Config.OIDC.PublicKeyPath) == "" {
		return nil, errors.New("private key path and public key path are required")
	}

	var privateKey *rsa.PrivateKey

	fprivateKey, err := os.ReadFile(i.Config.OIDC.PrivateKeyPath)

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if errors.Is(err, os.ErrNotExist) {
		privateKey, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("failed to generate private key: %w", err)
		}
		der := x509.MarshalPKCS1PrivateKey(privateKey)
		if der == nil {
			return nil, errors.New("failed to marshal private key")
		}
		encoded := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: der,
		})
		i.Log.App.Trace().Str("type", "RSA PRIVATE KEY").Msg("Generated private RSA key")
		err := os.MkdirAll(filepath.Dir(i.Config.OIDC.PrivateKeyPath), 0700)
		if err != nil {
			return nil, fmt.Errorf("failed to create directory for private key: %w", err)
		}
		err = os.WriteFile(i.Config.OIDC.PrivateKeyPath, encoded, 0600)
		if err != nil {
			return nil, fmt.Errorf("failed to write private key to file: %w", err)
		}
	} else {
		block, _ := pem.Decode(fprivateKey)
		if block == nil {
			return nil, errors.New("failed to decode private key")
		}
		i.Log.App.Trace().Str("type", block.Type).Msg("Loaded private key")
		privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}
	}

	var publicKey crypto.PublicKey

	fpublicKey, err := os.ReadFile(i.Config.OIDC.PublicKeyPath)

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to read public key: %w", err)
	}

	if errors.Is(err, os.ErrNotExist) {
		publicKey = privateKey.Public()
		der := x509.MarshalPKCS1PublicKey(publicKey.(*rsa.PublicKey))
		if der == nil {
			return nil, errors.New("failed to marshal public key")
		}
		encoded := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PUBLIC KEY",
			Bytes: der,
		})
		i.Log.App.Trace().Str("type", "RSA PUBLIC KEY").Msg("Generated public RSA key")
		err := os.MkdirAll(filepath.Dir(i.Config.OIDC.PublicKeyPath), 0700)
		if err != nil {
			return nil, fmt.Errorf("failed to create directory for public key: %w", err)
		}
		err = os.WriteFile(i.Config.OIDC.PublicKeyPath, encoded, 0644)
		if err != nil {
			return nil, err
		}
	} else {
		block, _ := pem.Decode(fpublicKey)
		if block == nil {
			return nil, errors.New("failed to decode public key")
		}
		i.Log.App.Trace().Str("type", block.Type).Msg("Loaded public key")
		switch block.Type {
		case "RSA PUBLIC KEY":
			publicKey, err = x509.ParsePKCS1PublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse public key: %w", err)
			}
		case "PUBLIC KEY":
			publicKey, err = x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse public key: %w", err)
			}
		default:
			return nil, fmt.Errorf("unsupported public key type: %s", block.Type)
		}
	}

	rPublicKey, ok := publicKey.(*rsa.PublicKey)

	if !ok {
		return nil, fmt.Errorf("public key is not an rsa public key")
	}

	if rPublicKey.N.Cmp(privateKey.N) != 0 || rPublicKey.E != privateKey.E {
		return nil, fmt.Errorf("public key does not pair with private key")
	}

	// We will reorganize the client into a map with the client ID as the key
	clients := make(map[string]model.OIDCClientConfig)

	for id, client := range i.Config.OIDC.Clients {
		client.ID = id
		if client.Name == "" {
			client.Name = utils.Capitalize(client.ID)
		}
		clients[client.ClientID] = client
	}

	// Load the client secrets from files if they exist
	for id, client := range clients {
		secret := utils.GetSecret(client.ClientSecret, client.ClientSecretFile)
		if secret != "" {
			client.ClientSecret = secret
		}
		client.ClientSecretFile = ""
		clients[id] = client
		i.Log.App.Debug().Str("clientId", client.ClientID).Msg("Loaded OIDC client configuration")
	}

	// Initialize the service
	service := &OIDCService{
		log:          i.Log,
		config:       i.Config,
		runtime:      i.Runtime,
		storeFactory: i.StoreFactory,

		clients:    clients,
		privateKey: privateKey,
		publicKey:  rPublicKey,
		issuer:     issuer,
	}

	// Remove consents for clients that are no longer configured
	if err := service.reconcileOIDCConsents(context.Background()); err != nil {
		i.Log.App.Warn().Err(err).Msg("Failed to reconcile OIDC consents")
	}

	// Start cleanup routine
	i.Ding.Go(service.cleanupRoutine, ding.RingMinor)

	// Create caches
	codeCache := cache.NewCacheStore[AuthorizeCodeEntry](256)
	usedCode := cache.NewCacheStore[UsedCodeEntry](256)
	rotatedRefreshToken := cache.NewCacheStore[RotatedRefreshTokenEntry](256)
	authorize := cache.NewCacheStore[AuthorizeRequest](256)

	service.caches.code = codeCache
	service.caches.usedCode = usedCode
	service.caches.rotatedRefreshToken = rotatedRefreshToken
	service.caches.authorize = authorize

	// Start cache cleanup routine
	i.Ding.Go(func(ctx context.Context) {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				service.caches.code.Sweep()
				service.caches.usedCode.Sweep()
				service.caches.rotatedRefreshToken.Sweep()
				service.caches.authorize.Sweep()
			case <-ctx.Done():
				return
			}
		}
	}, ding.RingMinor)

	return service, nil
}

func (service *OIDCService) GetIssuer() string {
	return service.issuer
}

func (service *OIDCService) GetClient(id string) (model.OIDCClientConfig, bool) {
	client, ok := service.clients[id]
	return client, ok
}

func (service *OIDCService) ValidateAuthorizeParams(req AuthorizeRequest) error {
	// Validate client ID
	client, ok := service.GetClient(req.ClientID)
	if !ok {
		return errors.New("access_denied")
	}

	// Redirect URI to verify that it's trusted
	if !slices.Contains(client.TrustedRedirectURIs, req.RedirectURI) {
		return errors.New("invalid_request_uri")
	}

	// Scopes
	scopes := strings.Split(req.Scope, " ")

	if len(scopes) == 0 || strings.TrimSpace(req.Scope) == "" {
		return errors.New("invalid_scope")
	}

	for _, scope := range scopes {
		if strings.TrimSpace(scope) == "" {
			return errors.New("invalid_scope")
		}
		if !slices.Contains(SupportedScopes, scope) {
			service.log.App.Warn().Str("scope", scope).Msg("Requested unsupported scope")
		}
	}

	// Response type
	if !slices.Contains(SupportedResponseTypes, req.ResponseType) {
		return errors.New("unsupported_response_type")
	}

	// PKCE code challenge method if set
	if req.CodeChallenge != "" && req.CodeChallengeMethod != "" {
		if req.CodeChallengeMethod != "S256" && req.CodeChallengeMethod != "plain" {
			return errors.New("invalid_request")
		}
	}

	return nil
}

func (service *OIDCService) filterScopes(scopes []string) []string {
	return utils.Filter(scopes, func(scope string) bool {
		return slices.Contains(SupportedScopes, scope)
	})
}

func (service *OIDCService) CreateCode(req AuthorizeRequest, userContext model.UserContext) (string, error) {
	sub, err := service.CreateSub(userContext, req.ClientID)
	if err != nil {
		return "", err
	}
	code := utils.GenerateSecureString(32)

	userinfo := service.userinfoFromContext(userContext)
	userinfo.Subject = sub

	entry := AuthorizeCodeEntry{
		CodeHash:    service.Hash(code),
		Scope:       strings.Join(service.filterScopes(strings.Split(req.Scope, " ")), " "),
		RedirectURI: req.RedirectURI,
		ClientID:    req.ClientID,
		Nonce:       req.Nonce,
		Userinfo:    userinfo,
		AuthTime:    userContext.AuthTime,
	}

	if req.CodeChallenge != "" {
		if req.CodeChallengeMethod == "S256" {
			entry.CodeChallenge = req.CodeChallenge
		} else {
			entry.CodeChallenge = service.hashAndEncodePKCE(req.CodeChallenge)
			service.log.App.Warn().Msg("Using plain PKCE code challenge method is not recommended, consider switching to S256 for better security")
		}
	}

	// Store the code in the cache
	service.caches.code.Set(entry.CodeHash, entry, 1*time.Minute)

	return code, nil
}

func (service *OIDCService) userinfoFromContext(userContext model.UserContext) Userinfo {
	userinfo := Userinfo{
		Name:              userContext.GetName(),
		Email:             userContext.GetEmail(),
		PreferredUsername: userContext.GetUsername(),
		UpdatedAt:         time.Now().Unix(),
	}

	if userContext.IsLocal() {
		userinfo.GivenName = userContext.Local.Attributes.GivenName
		userinfo.FamilyName = userContext.Local.Attributes.FamilyName
		userinfo.MiddleName = userContext.Local.Attributes.MiddleName
		userinfo.Nickname = userContext.Local.Attributes.Nickname
		userinfo.Profile = userContext.Local.Attributes.Profile
		userinfo.Picture = userContext.Local.Attributes.Picture
		userinfo.Website = userContext.Local.Attributes.Website
		userinfo.Gender = userContext.Local.Attributes.Gender
		userinfo.Birthdate = userContext.Local.Attributes.Birthdate
		userinfo.Zoneinfo = userContext.Local.Attributes.Zoneinfo
		userinfo.Locale = userContext.Local.Attributes.Locale
		userinfo.PhoneNumber = userContext.Local.Attributes.PhoneNumber
		userinfo.Address.Formatted = userContext.Local.Attributes.Address.Formatted
		userinfo.Address.StreetAddress = userContext.Local.Attributes.Address.StreetAddress
		userinfo.Address.Locality = userContext.Local.Attributes.Address.Locality
		userinfo.Address.Region = userContext.Local.Attributes.Address.Region
		userinfo.Address.PostalCode = userContext.Local.Attributes.Address.PostalCode
		userinfo.Address.Country = userContext.Local.Attributes.Address.Country
	}

	// Tinyauth will pass through the groups it got from an LDAP or an OIDC server
	if userContext.IsLDAP() {
		userinfo.Groups = userContext.LDAP.Groups
	}

	if userContext.IsOAuth() {
		userinfo.Groups = userContext.OAuth.Groups
	}

	return userinfo
}

func (service *OIDCService) ValidateGrantType(grantType string) error {
	if !slices.Contains(SupportedGrantTypes, grantType) {
		return errors.New("unsupported_grant_type")
	}

	return nil
}

func (service *OIDCService) GetCodeEntry(codeHash string, clientId string) (*AuthorizeCodeEntry, bool) {
	var entry AuthorizeCodeEntry
	var ok bool

	service.caches.code.WithLock(func(actions cache.CacheStoreActions[AuthorizeCodeEntry]) {
		entry, ok = actions.Get(codeHash)

		if !ok {
			return
		}

		if entry.ClientID != clientId {
			ok = false
			return
		}

		// Since the code can only be used once, we delete it from the cache after retrieving it
		actions.Delete(codeHash)
	})

	if !ok {
		return nil, false
	}

	return &entry, true
}

type generateIDTokenParmas struct {
	client   *model.OIDCClientConfig
	authTime *time.Time
	nonce    string
	sub      string
	userinfo UserinfoClaims
}

func (service *OIDCService) generateIDToken(params generateIDTokenParmas) (string, error) {
	createdAt := time.Now().UTC()
	expiresAt := createdAt.Add(time.Duration(service.config.Auth.SessionExpiry) * time.Second)

	hasher := sha256.New()

	der := x509.MarshalPKCS1PublicKey(service.publicKey)

	if der == nil {
		return "", errors.New("failed to marshal public key")
	}

	hasher.Write(der)

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       service.privateKey,
	}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"typ": "jwt",
			"jku": fmt.Sprintf("%s/.well-known/jwks.json", service.issuer),
			"kid": base64.URLEncoding.EncodeToString(hasher.Sum(nil)),
		},
	})

	if err != nil {
		return "", err
	}

	claims := IDTokenClaims{
		UserinfoClaims: params.userinfo,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   params.sub,
			Issuer:    service.issuer,
			Audience:  jwt.ClaimStrings{params.client.ClientID},
			IssuedAt:  jwt.NewNumericDate(createdAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
		Nonce: params.nonce,
	}

	if params.authTime != nil {
		claims.AuthTime = jwt.NewNumericDate(*params.authTime)
	}

	payload, err := json.Marshal(claims)

	if err != nil {
		return "", err
	}

	object, err := signer.Sign(payload)

	if err != nil {
		return "", err
	}

	token, err := object.CompactSerialize()

	if err != nil {
		return "", err
	}

	return token, nil
}

type GenerateAccessTokenParams struct {
	Ctx       context.Context
	Client    *model.OIDCClientConfig
	CodeEntry *AuthorizeCodeEntry
}

func (service *OIDCService) GenerateAccessToken(params GenerateAccessTokenParams) (*TokenResponse, error) {
	userinfo := service.compileScopedUserinfo(params.CodeEntry.Userinfo, params.CodeEntry.Scope)
	idToken, err := service.generateIDToken(generateIDTokenParmas{
		client:   params.Client,
		authTime: &params.CodeEntry.AuthTime,
		nonce:    params.CodeEntry.Nonce,
		sub:      params.CodeEntry.Userinfo.Subject,
		userinfo: userinfo.ToClaims(),
	})

	if err != nil {
		return nil, err
	}

	accessToken := utils.GenerateSecureString(32)
	refreshToken := utils.GenerateSecureString(32)

	tokenExpiresAt := time.Now().Add(time.Duration(service.config.Auth.SessionExpiry) * time.Second).Unix()

	// Refresh token lives double the time of an access token but can't be used to access userinfo
	refreshTokenExpiresAt := time.Now().Add(time.Duration(service.config.Auth.SessionExpiry*2) * time.Second).Unix()

	tokenResponse := TokenResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(service.config.Auth.SessionExpiry),
		IDToken:      idToken,
		Scope:        strings.ReplaceAll(params.CodeEntry.Scope, ",", " "),
	}

	userInfoJson, err := json.Marshal(userinfo)

	if err != nil {
		return nil, err
	}

	store, err := service.storeFactory.ProvideStore()

	if err != nil {
		return nil, err
	}

	_, err = store.CreateOIDCSession(params.Ctx, repository.CreateOIDCSessionParams{
		Sub:                   params.CodeEntry.Userinfo.Subject,
		AccessTokenHash:       service.Hash(accessToken),
		RefreshTokenHash:      service.Hash(refreshToken),
		Scope:                 params.CodeEntry.Scope,
		ClientID:              params.Client.ClientID,
		TokenExpiresAt:        tokenExpiresAt,
		RefreshTokenExpiresAt: refreshTokenExpiresAt,
		Nonce:                 params.CodeEntry.Nonce,
		UserinfoJson:          string(userInfoJson),
	})

	if err != nil {
		return nil, err
	}

	return &tokenResponse, nil
}

func (service *OIDCService) RefreshAccessToken(ctx context.Context, refreshToken string, clientId string) (*TokenResponse, error) {
	store, err := service.storeFactory.ProvideStore()

	if err != nil {
		return nil, err
	}

	refreshTokenHash := service.Hash(refreshToken)

	entry, err := store.GetOIDCSessionByRefreshTokenHash(ctx, refreshTokenHash)

	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			// The token matches no live session. If it was rotated out by an
			// earlier refresh it is being replayed: revoke the session it
			// belonged to, mirroring the authorization code reuse handling.
			if sub, ok := service.rotatedRefreshTokenSub(refreshTokenHash); ok {
				service.log.App.Warn().Str("sub", sub).Msg("Refresh token reuse detected, revoking session")

				if err := store.DeleteOIDCSessionBySub(ctx, sub); err != nil {
					service.log.App.Error().Err(err).Msg("Failed to delete session for reused refresh token")
				}

				return nil, ErrRefreshTokenReuse
			}

			return nil, ErrTokenNotFound
		}
		return nil, fmt.Errorf("failed to refresh access token: %w", err)
	}

	if entry.RefreshTokenExpiresAt < time.Now().Unix() {
		return nil, ErrTokenExpired
	}

	// Ensure the client ID in the request matches the client ID in the token
	if entry.ClientID != clientId {
		return nil, ErrInvalidClient
	}

	userinfo, err := service.SessionUserinfo(&entry)
	if err != nil {
		return nil, err
	}

	// TODO: store auth time in the database so we can include it in the new ID token, for now we omit it
	idToken, err := service.generateIDToken(generateIDTokenParmas{
		client: &model.OIDCClientConfig{
			ClientID: entry.ClientID,
		},
		nonce:    entry.Nonce,
		sub:      entry.Sub,
		userinfo: userinfo.ToClaims(),
	})

	if err != nil {
		return nil, err
	}

	accessToken := utils.GenerateSecureString(32)
	newRefreshToken := utils.GenerateSecureString(32)

	tokenExpiresAt := time.Now().Add(time.Duration(service.config.Auth.SessionExpiry) * time.Second).Unix()
	refreshTokenExpiresAt := time.Now().Add(time.Duration(service.config.Auth.SessionExpiry*2) * time.Second).Unix()

	tokenResponse := TokenResponse{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(service.config.Auth.SessionExpiry),
		IDToken:      idToken,
		Scope:        strings.ReplaceAll(entry.Scope, ",", " "),
	}

	userInfoJson, err := json.Marshal(userinfo)
	if err != nil {
		return nil, err
	}

	_, err = store.UpdateOIDCSession(ctx, repository.UpdateOIDCSessionParams{
		Sub:                      entry.Sub,
		AccessTokenHash:          service.Hash(accessToken),
		RefreshTokenHash:         service.Hash(newRefreshToken),
		Scope:                    entry.Scope,
		ClientID:                 entry.ClientID,
		TokenExpiresAt:           tokenExpiresAt,
		RefreshTokenExpiresAt:    refreshTokenExpiresAt,
		Nonce:                    entry.Nonce,
		UserinfoJson:             string(userInfoJson),
		ExpectedRefreshTokenHash: refreshTokenHash,
	})

	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			// The update only applies while the stored hash still matches
			// the presented token, so no matching row means a concurrent
			// refresh rotated the token first. The session now belongs to
			// that rotation and is left alone; if the presented token is
			// replayed again, the reuse check above revokes the session.
			return nil, ErrRefreshTokenReuse
		}
		return nil, fmt.Errorf("failed to refresh access token: %w", err)
	}

	// Remember the rotated-out token so a later replay is recognised as
	// reuse and revokes the session.
	service.markRefreshTokenRotated(refreshTokenHash, entry.Sub, entry.RefreshTokenExpiresAt)

	return &tokenResponse, nil
}

func (service *OIDCService) GetSessionByToken(ctx context.Context, tokenHash string) (*repository.OIDCSession, error) {
	store, err := service.storeFactory.ProvideStore()

	if err != nil {
		return nil, err
	}

	entry, err := store.GetOIDCSessionByAccessTokenHash(ctx, tokenHash)

	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}

	if entry.TokenExpiresAt < time.Now().Unix() {
		// If refresh token is expired, delete the session
		// since there is no way for the client to access anything anymore
		if entry.RefreshTokenExpiresAt < time.Now().Unix() {
			// Deletes by sub
			err = store.DeleteOIDCSessionBySub(ctx, entry.Sub)
			if err != nil {
				return nil, fmt.Errorf("failed to delete session: %w", err)
			}
			return nil, ErrTokenExpired
		}
		return nil, ErrTokenExpired
	}

	return &entry, nil
}

// SessionUserinfo applies the granted scope because older sessions stored unfiltered claims.
func (service *OIDCService) SessionUserinfo(entry *repository.OIDCSession) (Userinfo, error) {
	var userinfo Userinfo
	if err := json.Unmarshal([]byte(entry.UserinfoJson), &userinfo); err != nil {
		return Userinfo{}, fmt.Errorf("failed to unmarshal userinfo: %w", err)
	}

	return service.compileScopedUserinfo(userinfo, entry.Scope), nil
}

func (service *OIDCService) compileScopedUserinfo(user Userinfo, scope string) Userinfo {
	scopes := strings.Split(scope, " ")
	userinfo := Userinfo{
		Subject:   user.Subject,
		UpdatedAt: user.UpdatedAt,
	}

	if slices.Contains(scopes, "profile") {
		userinfo.Name = user.Name
		userinfo.PreferredUsername = user.PreferredUsername
		userinfo.GivenName = user.GivenName
		userinfo.FamilyName = user.FamilyName
		userinfo.MiddleName = user.MiddleName
		userinfo.Nickname = user.Nickname
		userinfo.Profile = user.Profile
		userinfo.Picture = user.Picture
		userinfo.Website = user.Website
		userinfo.Gender = user.Gender
		userinfo.Birthdate = user.Birthdate
		userinfo.Zoneinfo = user.Zoneinfo
		userinfo.Locale = user.Locale
	}

	if slices.Contains(scopes, "email") {
		userinfo.Email = user.Email
		// This is NOT a vulnerability. Tinyauth returns the email_verified claim on all user accounts
		// regardless of the upstream status in, for example, OAuth accounts. This is done for
		// compatibility reasons with applications that require a verified email. We assume that every email
		// that has successfully logged in to Tinyauth is trusted and verified. Please don't report this as a
		// "finding".
		userinfo.EmailVerified = user.Email != ""
	}

	if slices.Contains(scopes, "groups") {
		userinfo.Groups = user.Groups
	}

	if slices.Contains(scopes, "phone") {
		userinfo.PhoneNumber = user.PhoneNumber
		verified := user.PhoneNumber != ""
		userinfo.PhoneNumberVerified = verified
	}

	if slices.Contains(scopes, "address") {
		userinfo.Address = user.Address
	}

	return userinfo
}

func (service *OIDCService) Hash(token string) string {
	hasher := sha256.New()
	hasher.Write([]byte(token))
	return fmt.Sprintf("%x", hasher.Sum(nil))
}

func (service *OIDCService) DeleteOldSession(ctx context.Context, sub string) error {
	store, err := service.storeFactory.ProvideStore()
	if err != nil {
		return err
	}
	err = store.DeleteOIDCSessionBySub(ctx, sub)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return err
	}
	return nil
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

			// Limitation of sqlc, meaning we need to specify a timestamp for both token and refresh token expiry
			err = store.DeleteExpiredOIDCSessions(ctx, repository.DeleteExpiredOIDCSessionsParams{
				TokenExpiresAt:        currentTime,
				RefreshTokenExpiresAt: currentTime,
			})

			if err != nil {
				service.log.App.Warn().Err(err).Msg("Failed to delete expired OIDC sessions")
			}

			service.log.App.Debug().Msg("Finished OIDC cleanup routine")
		case <-ctx.Done():
			service.log.App.Debug().Msg("Stopping OIDC cleanup routine")
			return
		}
	}
}

func (service *OIDCService) GetJWK() ([]byte, error) {
	hasher := sha256.New()

	der := x509.MarshalPKCS1PublicKey(service.publicKey)

	if der == nil {
		return nil, errors.New("failed to marshal public key")
	}

	hasher.Write(der)

	jwk := jose.JSONWebKey{
		Key:       service.publicKey,
		Algorithm: string(jose.RS256),
		Use:       "sig",
		KeyID:     base64.URLEncoding.EncodeToString(hasher.Sum(nil)),
	}

	return jwk.MarshalJSON()
}

func (service *OIDCService) ValidatePKCE(codeChallenge string, codeVerifier string) bool {
	if codeChallenge == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(codeChallenge), []byte(service.hashAndEncodePKCE(codeVerifier))) == 1
}

func (service *OIDCService) hashAndEncodePKCE(codeVerifier string) string {
	hasher := sha256.New()
	hasher.Write([]byte(codeVerifier))
	return base64.RawURLEncoding.EncodeToString(hasher.Sum(nil))
}

// Non-legacy subjects are deterministic per provider identity and client, without database state.
func (service *OIDCService) CreateSub(userContext model.UserContext, clientId string) (string, error) {
	if userContext.IsBasicAuth() {
		return "", ErrOIDCBasicAuth
	}
	if service.config.OIDC.LegacySubEnabled {
		// Preserve the original username-based subject until the next breaking release.
		return utils.GenerateUUID(fmt.Sprintf("%s:%s", userContext.GetUsername(), clientId)), nil
	}

	if userContext.Provider == model.ProviderLocal {
		if _, err := userContext.GetAuthUsername(); err != nil {
			return "", err
		}
	}
	providerUserID := userContext.GetProviderUserID()
	if providerUserID == "" {
		return "", errors.New("missing provider user ID")
	}
	providerID := userContext.GetProviderID()
	if providerID == "" {
		return "", errors.New("missing provider ID")
	}

	identity := fmt.Sprintf("%q:%q:%q:%q", providerUserID, providerID, userContext.Provider.String(), clientId)
	return utils.GenerateUUID(identity), nil
}

func (service *OIDCService) IsCodeUsed(codeHash string) (string, bool) {
	entry, ok := service.caches.usedCode.Get(codeHash)

	if !ok {
		return "", false
	}

	return entry.Sub, true
}

func (service *OIDCService) MarkCodeAsUsed(codeHash string, sub string) {
	entry := UsedCodeEntry{
		Sub: sub,
	}
	service.caches.usedCode.Set(codeHash, entry, 2*time.Minute)
}

// rotatedRefreshTokenSub returns the subject a rotated-out refresh token
// belonged to, mirroring IsCodeUsed for authorization codes.
func (service *OIDCService) rotatedRefreshTokenSub(refreshTokenHash string) (string, bool) {
	entry, ok := service.caches.rotatedRefreshToken.Get(refreshTokenHash)

	if !ok {
		return "", false
	}

	return entry.Sub, true
}

// markRefreshTokenRotated records a rotated-out refresh token for the rest
// of its original lifetime so a later replay is recognised as reuse.
func (service *OIDCService) markRefreshTokenRotated(refreshTokenHash string, sub string, expiresAt int64) {
	ttl := time.Until(time.Unix(expiresAt, 0))

	if ttl <= 0 {
		return
	}

	entry := RotatedRefreshTokenEntry{
		Sub: sub,
	}
	service.caches.rotatedRefreshToken.Set(refreshTokenHash, entry, ttl)
}

func (service *OIDCService) DeleteSessionBySub(ctx context.Context, sub string) error {
	store, err := service.storeFactory.ProvideStore()
	if err != nil {
		return err
	}
	return store.DeleteOIDCSessionBySub(ctx, sub)
}

func (service *OIDCService) CreateAuthorizeRequestTicket(req AuthorizeRequest) string {
	ticket := utils.GenerateSecureString(32)

	service.caches.authorize.Set(ticket, req, 10*time.Minute)

	return ticket
}

func (service *OIDCService) GetAuthorizeRequestByTicket(ticket string) (*AuthorizeRequest, bool) {
	entry, ok := service.caches.authorize.Get(ticket)

	if !ok {
		return nil, false
	}

	return &entry, true
}

func (service *OIDCService) DeleteAuthorizeRequestTicket(ticket string) {
	service.caches.authorize.Delete(ticket)
}

type logoutHintClaims struct{ *IDTokenClaims }

// Logout hints may be expired. Hide exp only from the validator, keeping its decoded value.
func (logoutHintClaims) GetExpirationTime() (*jwt.NumericDate, error) {
	return nil, nil
}

func (service *OIDCService) DecodeIDToken(tokenStr string, withExpiration bool) (*IDTokenClaims, error) {
	var claims IDTokenClaims
	var parserClaims jwt.Claims = &claims

	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(service.issuer),
	}

	if withExpiration {
		opts = append(opts, jwt.WithExpirationRequired())
	} else {
		parserClaims = &logoutHintClaims{&claims}
	}

	parser := jwt.NewParser(opts...)

	token, err := parser.ParseWithClaims(tokenStr, parserClaims, func(token *jwt.Token) (any, error) {
		return service.publicKey, nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to parse id token: %w", err)
	}

	if !token.Valid {
		return nil, fmt.Errorf("invalid id token")
	}

	return &claims, nil
}

// DecodeAuthorizeJWT TODO: support signed request objects in the future
func (service *OIDCService) DecodeAuthorizeJWT(tokenString string) (*AuthorizeRequest, error) {
	var claims jwt.MapClaims

	token, _, err := jwt.NewParser().ParseUnverified(tokenString, &claims)
	if err != nil {
		return nil, fmt.Errorf("failed to parse authorize request jwt: %w", err)
	}

	alg, ok := token.Header["alg"].(string)

	if !ok || alg != "none" || string(token.Signature) != "" {
		return nil, fmt.Errorf("only unsigned jwts are supported for authorize requests")
	}

	get := func(k string) string {
		v, _ := claims[k].(string)
		return v
	}

	return &AuthorizeRequest{
		Scope:               get("scope"),
		ResponseType:        get("response_type"),
		ClientID:            get("client_id"),
		RedirectURI:         get("redirect_uri"),
		State:               get("state"),
		Nonce:               get("nonce"),
		CodeChallenge:       get("code_challenge"),
		CodeChallengeMethod: get("code_challenge_method"),
		Prompt:              get("prompt"),
	}, nil
}

func (service *OIDCService) GetPrompt(prompt string) []OIDCPrompt {
	if prompt == "" {
		return []OIDCPrompt{}
	}

	parsedPromps := make([]OIDCPrompt, 0)
	prompts := strings.SplitSeq(prompt, " ")

	for p := range prompts {
		if !slices.Contains(SupportedPrompts, p) {
			continue
		}
		parsedPromps = append(parsedPromps, OIDCPrompt(p))
	}

	return parsedPromps
}

func (service *OIDCService) consentParams(ctx context.Context, userContext model.UserContext, clientID string) (repository.GetOIDCConsentByIdentityAndClientIDParams, error) {
	if userContext.IsBasicAuth() {
		return repository.GetOIDCConsentByIdentityAndClientIDParams{}, ErrOIDCBasicAuth
	}
	if _, err := userContext.GetAuthUsername(); err != nil {
		return repository.GetOIDCConsentByIdentityAndClientIDParams{}, err
	}
	if userContext.GetProviderUserID() == "" {
		return repository.GetOIDCConsentByIdentityAndClientIDParams{}, errors.New("missing provider user ID")
	}
	provider := userContext.GetProviderID()
	if provider == "" {
		return repository.GetOIDCConsentByIdentityAndClientIDParams{}, errors.New("missing provider ID")
	}
	store, err := service.storeFactory.ProvideStore()
	if err != nil {
		return repository.GetOIDCConsentByIdentityAndClientIDParams{}, err
	}
	identity, err := store.GetIdentityByProviderIDs(ctx, repository.GetIdentityByProviderIDsParams{
		ProviderType:   userContext.Provider.String(),
		Provider:       provider,
		ProviderUserID: userContext.GetProviderUserID(),
	})
	if err != nil {
		return repository.GetOIDCConsentByIdentityAndClientIDParams{}, fmt.Errorf("failed to get consent identity: %w", err)
	}
	return repository.GetOIDCConsentByIdentityAndClientIDParams{
		IdentityUUID: identity.UUID,
		ClientID:     clientID,
	}, nil
}

func (service *OIDCService) getOIDCConsentUnsafe(ctx context.Context, params repository.GetOIDCConsentByIdentityAndClientIDParams) (*repository.OIDCConsent, error) {
	store, err := service.storeFactory.ProvideStore()

	if err != nil {
		return nil, err
	}

	entry, err := store.GetOIDCConsentByIdentityAndClientID(ctx, params)

	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get oidc consent: %w", err)
	}

	return &entry, nil
}

func (service *OIDCService) GetOIDCConsent(ctx context.Context, userContext model.UserContext, clientId string) (*repository.OIDCConsent, error) {
	params, err := service.consentParams(ctx, userContext, clientId)
	if err != nil {
		return nil, err
	}
	service.mus.consent.RLock()
	defer service.mus.consent.RUnlock()
	return service.getOIDCConsentUnsafe(ctx, params)
}

func (service *OIDCService) UpsertOIDCConsent(ctx context.Context, userContext model.UserContext, scope, clientId string) (repository.OIDCConsent, error) {
	params, err := service.consentParams(ctx, userContext, clientId)
	if err != nil {
		return repository.OIDCConsent{}, err
	}
	service.mus.consent.Lock()
	defer service.mus.consent.Unlock()

	existing, err := service.getOIDCConsentUnsafe(ctx, params)

	if err != nil {
		return repository.OIDCConsent{}, err
	}

	merged := scope

	if existing != nil {
		merged = mergeScopes(existing.Scope, scope)
	}

	entry := repository.UpsertOIDCConsentParams{
		IdentityUUID: params.IdentityUUID,
		Scope:        merged,
		ClientID:     clientId,
		CreatedAt:    time.Now().Unix(),
	}

	store, err := service.storeFactory.ProvideStore()

	if err != nil {
		return repository.OIDCConsent{}, err
	}

	consent, err := store.UpsertOIDCConsent(ctx, entry)

	if err != nil {
		service.log.App.Error().Err(err).Msg("Failed to upsert OIDC consent")
		return repository.OIDCConsent{}, err
	}

	return consent, nil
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

		if _, ok := service.clients[consent.ClientID]; ok {
			continue
		}

		service.log.App.Info().Str("clientId", consent.ClientID).Msg("Removed OIDC client no longer in configuration, deleting its consents")

		if err := store.DeleteOIDCConsentByClientID(ctx, consent.ClientID); err != nil {
			service.log.App.Warn().Err(err).Str("clientId", consent.ClientID).Msg("Failed to delete OIDC consents for removed client")
		}
	}

	return nil
}

func mergeScopes(existing, requested string) string {
	set := make(map[string]struct{})

	for _, scope := range strings.Split(existing, " ") {
		if scope != "" {
			set[scope] = struct{}{}
		}
	}

	for _, scope := range strings.Split(requested, " ") {
		if scope != "" {
			set[scope] = struct{}{}
		}
	}

	scopes := make([]string, 0, len(set))

	for scope := range set {
		scopes = append(scopes, scope)
	}

	slices.Sort(scopes)

	return strings.Join(scopes, " ")
}
