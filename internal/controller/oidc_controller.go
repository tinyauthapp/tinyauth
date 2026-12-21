package controller

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/go-querystring/query"
	"go.uber.org/dig"

	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

type authorizeErrorParams struct {
	err           error
	reason        string
	reasonPublic  string
	callback      string
	callbackError string
	state         string
	json          bool
}

type OIDCController struct {
	log     *logger.Logger
	oidc    *service.OIDCService
	runtime *model.RuntimeConfig
	session *service.SessionsService
}

type AuthorizeCallback struct {
	Code  string `url:"code"`
	State string `url:"state,omitempty"`
}

type TokenRequest struct {
	GrantType    string `form:"grant_type" binding:"required" url:"grant_type"`
	Code         string `form:"code" url:"code"`
	RedirectURI  string `form:"redirect_uri" url:"redirect_uri"`
	RefreshToken string `form:"refresh_token" url:"refresh_token"`
	ClientSecret string `form:"client_secret" url:"client_secret"`
	ClientID     string `form:"client_id" url:"client_id"`
	CodeVerifier string `form:"code_verifier" url:"code_verifier"`
}

type EndSessionRequest struct {
	IDTokenHint           string `form:"id_token_hint" url:"id_token_hint"`
	ClientID              string `form:"client_id" url:"client_id"`
	PostLogoutRedirectURI string `form:"post_logout_redirect_uri" url:"post_logout_redirect_uri"`
	State                 string `form:"state" url:"state"`
}

type CallbackError struct {
	Error            string `url:"error"`
	ErrorDescription string `url:"error_description"`
	State            string `url:"state"`
}

type ErrorScreen struct {
	Error string `url:"error"`
}

type ClientCredentials struct {
	ClientID     string
	ClientSecret string
}

type SkipConsentRequest struct {
	OIDCTicket string `form:"oidc_ticket" binding:"required"`
}

type SkipConsentResponse struct {
	SkipConsent bool `json:"skipConsent"`
}

type AuthorizeScreenParams struct {
	LoginFor   FrontendLoginFor   `url:"login_for"`
	OIDCTicket string             `url:"oidc_ticket"`
	OIDCScope  string             `url:"oidc_scope"`
	OIDCName   string             `url:"oidc_name"`
	OIDCPrompt service.OIDCPrompt `url:"oidc_prompt,omitempty"`
}

type AuthorizeCompleteRequest struct {
	Ticket string `json:"ticket" binding:"required"`
}

type OIDCControllerInput struct {
	dig.In

	Log             *logger.Logger
	OIDCService     *service.OIDCService
	RuntimeConfig   *model.RuntimeConfig
	SessionsService *service.SessionsService
	RouterGroup     *gin.RouterGroup `name:"apiRouterGroup"`
	MainRouter      *gin.RouterGroup `name:"mainRouterGroup"`
}

func NewOIDCController(i OIDCControllerInput) *OIDCController {
	controller := &OIDCController{
		log:     i.Log,
		oidc:    i.OIDCService,
		session: i.SessionsService,
		runtime: i.RuntimeConfig,
	}

	i.MainRouter.POST("/authorize", controller.authorize)
	i.MainRouter.GET("/authorize", controller.authorize)

	oidcGroup := i.RouterGroup.Group("/oidc")
	oidcGroup.POST("/authorize-complete", controller.authorizeComplete)
	oidcGroup.GET("/skip-consent", controller.skipConsent)
	oidcGroup.POST("/token", controller.token)
	oidcGroup.GET("/userinfo", controller.userinfo)
	oidcGroup.POST("/userinfo", controller.userinfo)
	oidcGroup.GET("/end-session", controller.endSession)
	oidcGroup.POST("/end-session", controller.endSession)

	return controller
}

// This endpoint does **not** return a code, it handles param validation, ticket creation
// and then redirects to the frontend to handle the consent screen. It performs no destructive
// actions (like logging out an existing session)
func (controller *OIDCController) authorize(c *gin.Context) {
	if controller.oidc == nil {
		controller.authorizeError(c, authorizeErrorParams{
			err:          errors.New("err_oidc_not_configured"),
			reason:       "OIDC not configured",
			reasonPublic: "This instance is not configured for OIDC",
		})
		return
	}

	req, err := controller.resolveAuthorizeRequest(c)

	if err != nil {
		controller.log.App.Warn().Err(err).Msg("Failed to resolve authorize request")
		controller.authorizeError(c, authorizeErrorParams{
			err:          err,
			reason:       "Failed to resolve authorize request",
			reasonPublic: "The authorization request is invalid",
		})
		return
	}

	client, ok := controller.oidc.GetClient(req.ClientID)

	if !ok {
		controller.authorizeError(c, authorizeErrorParams{
			err:          fmt.Errorf("client not found: %s", req.ClientID),
			reason:       "Client not found",
			reasonPublic: "The client ID is invalid",
		})
		return
	}

	err = controller.oidc.ValidateAuthorizeParams(*req)

	if err != nil {
		controller.log.App.Warn().Err(err).Msg("Failed to validate authorize params")
		if err.Error() != "invalid_request_uri" {
			controller.authorizeError(c, authorizeErrorParams{
				err:           err,
				reason:        "Failed validate authorize params",
				reasonPublic:  "Invalid request parameters",
				callback:      req.RedirectURI,
				callbackError: err.Error(),
				state:         req.State,
			})
			return
		}
		controller.authorizeError(c, authorizeErrorParams{
			err:          err,
			reason:       "Redirect URI not trusted",
			reasonPublic: "The provided redirect URI is not trusted",
		})
		return
	}

	prompts := controller.oidc.GetPrompt(req.Prompt)

	if slices.Contains(prompts, service.OIDCPromptNone) && len(prompts) > 1 {
		controller.authorizeError(c, authorizeErrorParams{
			err:           errors.New("invalid prompt"),
			reason:        "Invalid prompt",
			reasonPublic:  "The prompt parameters are invalid",
			callback:      req.RedirectURI,
			callbackError: "invalid_request",
			state:         req.State,
		})
		return
	}

	userContext, err := new(model.UserContext).NewFromGin(c)

	if err != nil {
		if !errors.Is(err, model.ErrUserContextNotFound) {
			controller.log.App.Warn().Err(err).Msg("Failed to get user context")
		}
	}

	if err == nil && userContext.IsBasicAuth() {
		controller.authorizeError(c, authorizeErrorParams{
			err:           service.ErrOIDCBasicAuth,
			reason:        "Invalid request",
			reasonPublic:  "The user is authenticated with basic auth",
			callback:      req.RedirectURI,
			callbackError: "invalid_request",
			state:         req.State,
		})
		return
	}

	if (err != nil || !userContext.Authenticated) && slices.Contains(prompts, service.OIDCPromptNone) {
		controller.authorizeError(c, authorizeErrorParams{
			err:           errors.New("user not logged in"),
			reason:        "User not logged in",
			reasonPublic:  "The user is not logged in",
			callback:      req.RedirectURI,
			callbackError: "login_required",
			state:         req.State,
		})
		return
	}

	ticket := controller.oidc.CreateAuthorizeRequestTicket(*req)

	values := AuthorizeScreenParams{
		LoginFor:   FrontendLoginForOIDC,
		OIDCTicket: ticket,
		OIDCScope:  req.Scope,
		OIDCName:   client.Name,
	}

	if slices.Contains(prompts, service.OIDCPromptLogin) {
		values.OIDCPrompt = service.OIDCPromptLogin
	} else if slices.Contains(prompts, service.OIDCPromptNone) {
		values.OIDCPrompt = service.OIDCPromptNone
	}

	if req.MaxAge != "" && userContext != nil {
		maxAge, err := strconv.Atoi(req.MaxAge)
		if err != nil {
			controller.authorizeError(c, authorizeErrorParams{
				err:           err,
				reason:        "Invalid max_age",
				reasonPublic:  "The max_age parameter is invalid",
				callback:      req.RedirectURI,
				callbackError: "invalid_request",
				state:         req.State,
			})
			return
		}

		if userContext.Authenticated {
			if userContext.AuthTime.Add(time.Duration(maxAge) * time.Second).Before(time.Now()) {
				values.OIDCPrompt = service.OIDCPromptLogin
			}
		}
	}

	queries, err := query.Values(values)

	if err != nil {
		controller.authorizeError(c, authorizeErrorParams{
			err:           err,
			reason:        "Failed to compile authorize queries",
			reasonPublic:  "An internal error occured while processing your request",
			callback:      req.RedirectURI,
			callbackError: "server_error",
			state:         req.State,
		})
		return
	}

	redirectUrl := fmt.Sprintf("%s/oidc/authorize?%s", controller.oidc.GetIssuer(), queries.Encode())
	c.Redirect(http.StatusFound, redirectUrl)
}

func (controller *OIDCController) skipConsent(c *gin.Context) {
	c.Header("cache-control", "no-store")
	c.Header("pragma", "no-cache")

	if controller.oidc == nil {
		c.JSON(500, SimpleResponse{
			Status:  500,
			Message: "OIDC not configured",
		})
		return
	}

	userContext, err := new(model.UserContext).NewFromGin(c)

	if err != nil {
		if !errors.Is(err, model.ErrUserContextNotFound) {
			controller.log.App.Warn().Err(err).Msg("Failed to get user context")
		}
	}

	if err != nil || !userContext.Authenticated || userContext.IsBasicAuth() {
		c.JSON(401, SimpleResponse{
			Status:  401,
			Message: "User not logged in",
		})
		return
	}

	var req SkipConsentRequest

	err = c.BindQuery(&req)

	if err != nil {
		c.JSON(400, SimpleResponse{
			Status:  400,
			Message: "Bad request",
		})
		return
	}

	controller.log.App.Debug().Interface("req", req).Msg("Received skip consent request")

	authorizeReq, ok := controller.oidc.GetAuthorizeRequestByTicket(req.OIDCTicket)

	if !ok {
		c.JSON(200, SkipConsentResponse{
			SkipConsent: false,
		})
		return
	}

	controller.log.App.Debug().Str("client", authorizeReq.ClientID).Str("user", userContext.GetUsername()).Msg("User consented to OIDC")

	if authorizeReq.Prompt == service.OIDCPromptLogin.String() {
		c.JSON(200, SkipConsentResponse{
			SkipConsent: false,
		})
		return
	}

	client, ok := controller.oidc.GetClient(authorizeReq.ClientID)
	if ok && client.Trusted {
		c.JSON(200, SkipConsentResponse{
			SkipConsent: true,
		})
		return
	}

	consent, err := controller.oidc.GetOIDCConsent(c, *userContext, authorizeReq.ClientID)

	if err != nil || consent == nil {
		if err != nil {
			controller.log.App.Warn().Err(err).Msg("Failed to get OIDC consent")
		}
		c.JSON(200, SkipConsentResponse{
			SkipConsent: false,
		})
		return
	}

	if !scopesGranted(consent.Scope, authorizeReq.Scope) {
		c.JSON(200, SkipConsentResponse{
			SkipConsent: false,
		})
		return
	}

	c.JSON(200, SkipConsentResponse{
		SkipConsent: true,
	})
}

// The actual **internal** endpoint that actually creates the code and session.
// It is called by the frontend after the user has logged in and given consent.
func (controller *OIDCController) authorizeComplete(c *gin.Context) {
	if controller.oidc == nil {
		// For this endpoint we return JSON errors since it's called
		// by the frontend and not an external client, so there's
		// no redirect_uri to send the user to in case of error
		controller.authorizeError(c, authorizeErrorParams{
			err:          errors.New("err_oidc_not_configured"),
			reason:       "OIDC not configured",
			reasonPublic: "This instance is not configured for OIDC",
			json:         true,
		})
		return
	}

	userContext, err := new(model.UserContext).NewFromGin(c)

	if err != nil {
		if !errors.Is(err, model.ErrUserContextNotFound) {
			controller.log.App.Warn().Err(err).Msg("Failed to get user context")
		}
	}

	if err != nil || !userContext.Authenticated || userContext.IsBasicAuth() {
		controller.authorizeError(c, authorizeErrorParams{
			err:          errors.New("err user not logged in"),
			reason:       "User not logged in",
			reasonPublic: "The user is not logged in",
			json:         true,
		})
		return
	}

	var req AuthorizeCompleteRequest

	err = c.BindJSON(&req)

	if err != nil {
		controller.authorizeError(c, authorizeErrorParams{
			err:          err,
			reason:       "Failed to bind JSON",
			reasonPublic: "The client provided an invalid authorization request",
			json:         true,
		})
		return
	}

	authorizeReq, ok := controller.oidc.GetAuthorizeRequestByTicket(req.Ticket)

	if !ok {
		controller.authorizeError(c, authorizeErrorParams{
			err:          errors.New("authorize request not found for ticket"),
			reason:       "Invalid or expired ticket",
			reasonPublic: "The authorization request has expired or is invalid",
			json:         true,
		})
		return
	}

	// We no longer need the ticket
	controller.oidc.DeleteAuthorizeRequestTicket(req.Ticket)

	// Get the client
	client, ok := controller.oidc.GetClient(authorizeReq.ClientID)

	if !ok {
		controller.authorizeError(c, authorizeErrorParams{
			err:          errors.New("client not found"),
			reason:       "Client not found",
			reasonPublic: "The client is not configured",
			json:         true,
		})
		return
	}

	// Create the sub to find and delete old sessions
	sub, err := controller.oidc.CreateSub(*userContext, authorizeReq.ClientID)
	if err != nil {
		controller.authorizeError(c, authorizeErrorParams{
			err:          err,
			reason:       "Invalid user identity",
			reasonPublic: "The user identity is invalid",
			json:         true,
		})
		return
	}

	// Before storing the code, delete old session
	err = controller.oidc.DeleteOldSession(c, sub)
	if err != nil {
		controller.authorizeError(c, authorizeErrorParams{
			err:           err,
			reason:        "Failed to delete old sessions",
			reasonPublic:  "Failed to delete old sessions",
			callback:      authorizeReq.RedirectURI,
			callbackError: "server_error",
			state:         authorizeReq.State,
			json:          true,
		})
		return
	}

	// Create the authorization code
	code, err := controller.oidc.CreateCode(*authorizeReq, *userContext)
	if err != nil {
		controller.authorizeError(c, authorizeErrorParams{
			err:          err,
			reason:       "Invalid user identity",
			reasonPublic: "The user identity is invalid",
			json:         true,
		})
		return
	}

	cu, err := url.Parse(authorizeReq.RedirectURI)

	if err != nil {
		controller.authorizeError(c, authorizeErrorParams{
			err:          err,
			reason:       "Failed to parse redirect URI",
			reasonPublic: "Failed to parse redirect URI",
			json:         true,
		})
		return
	}

	// Store the consent granted by the user for this client
	if _, err := controller.oidc.UpsertOIDCConsent(c, *userContext, authorizeReq.Scope, client.ClientID); err != nil {
		controller.log.App.Warn().Err(err).Msg("Failed to store OIDC consent")
	}

	q := cu.Query()

	q.Set("code", code)

	if authorizeReq.State != "" {
		q.Set("state", authorizeReq.State)
	}

	cu.RawQuery = q.Encode()

	c.JSON(200, gin.H{
		"status":       200,
		"redirect_uri": cu.String(),
	})
}

func (controller *OIDCController) token(c *gin.Context) {
	if controller.oidc == nil {
		controller.log.App.Warn().Msg("Received OIDC request but OIDC server is not configured")
		c.JSON(500, gin.H{
			"error": "server_error",
		})
		return
	}

	var req TokenRequest

	err := c.Bind(&req)
	if err != nil {
		controller.log.App.Warn().Err(err).Msg("Failed to bind token request")
		c.JSON(400, gin.H{
			"error": "invalid_request",
		})
		return
	}

	err = controller.oidc.ValidateGrantType(req.GrantType)
	if err != nil {
		controller.log.App.Warn().Err(err).Msg("Invalid grant type")
		c.JSON(400, gin.H{
			"error": err.Error(),
		})
		return
	}

	// First we try form values
	creds := ClientCredentials{
		ClientID:     req.ClientID,
		ClientSecret: req.ClientSecret,
	}

	// If it fails, we try basic auth
	if creds.ClientID == "" || creds.ClientSecret == "" {
		controller.log.App.Debug().Msg("Client credentials not found in form, trying basic auth")

		clientId, clientSecret, ok := utils.ParseFormEncodedBasicAuth(c.GetHeader("Authorization"))

		if !ok {
			controller.log.App.Warn().Msg("Client credentials not found in basic auth")
			c.Header("www-authenticate", `Basic realm="Tinyauth OIDC Token Endpoint"`)
			c.JSON(400, gin.H{
				"error": "invalid_client",
			})
			return
		}

		// Only fill in the credentials that are missing from the form, a
		// value that was sent in the form should never be silently
		// overwritten by the basic auth header.
		if creds.ClientID == "" {
			creds.ClientID = clientId
		}

		if creds.ClientSecret == "" {
			creds.ClientSecret = clientSecret
		}
	}

	// END - we don't support other authentication methods

	client, ok := controller.oidc.GetClient(creds.ClientID)

	if !ok {
		controller.log.App.Warn().Str("clientId", creds.ClientID).Msg("Client not found")
		c.JSON(400, gin.H{
			"error": "invalid_client",
		})
		return
	}

	clientSecretHash := sha256.Sum256([]byte(client.ClientSecret))
	providedSecretHash := sha256.Sum256([]byte(creds.ClientSecret))
	if subtle.ConstantTimeCompare(clientSecretHash[:], providedSecretHash[:]) != 1 {
		controller.log.App.Warn().Str("clientId", creds.ClientID).Msg("Invalid client secret")
		c.JSON(400, gin.H{
			"error": "invalid_client",
		})
		return
	}

	var tokenResponse service.TokenResponse

	switch req.GrantType {
	case "authorization_code":
		entry, ok := controller.oidc.GetCodeEntry(controller.oidc.Hash(req.Code), client.ClientID)

		if !ok {
			// ensure no code reuse
			usedCodeSub, ok := controller.oidc.IsCodeUsed(controller.oidc.Hash(req.Code))

			if ok {
				controller.log.App.Warn().Msg("Code reuse detected")
				err := controller.oidc.DeleteSessionBySub(c, usedCodeSub)
				if err != nil {
					controller.log.App.Error().Err(err).Msg("Failed to delete session for reused code")
				}
				c.JSON(400, gin.H{
					"error": "invalid_grant",
				})
				return
			}

			controller.log.App.Warn().Msg("Code not found")
			c.JSON(400, gin.H{
				"error": "invalid_grant",
			})
			return
		}

		// mark code as used to prevent reuse
		controller.oidc.MarkCodeAsUsed(controller.oidc.Hash(req.Code), entry.Userinfo.Subject)

		if entry.RedirectURI != req.RedirectURI {
			controller.log.App.Warn().Msg("Redirect URI does not match")
			c.JSON(400, gin.H{
				"error": "invalid_grant",
			})
			return
		}

		ok = controller.oidc.ValidatePKCE(entry.CodeChallenge, req.CodeVerifier)

		if !ok {
			controller.log.App.Warn().Msg("PKCE validation failed")
			c.JSON(400, gin.H{
				"error": "invalid_grant",
			})
			return
		}

		tokenRes, err := controller.oidc.GenerateAccessToken(service.GenerateAccessTokenParams{
			Ctx:       c,
			Client:    &client,
			CodeEntry: entry,
		})

		if err != nil {
			controller.log.App.Error().Err(err).Msg("Failed to generate access token")
			c.JSON(400, gin.H{
				"error": "server_error",
			})
			return
		}

		tokenResponse = *tokenRes
	case "refresh_token":
		tokenRes, err := controller.oidc.RefreshAccessToken(c, req.RefreshToken, creds.ClientID)

		if err != nil {
			if errors.Is(err, service.ErrTokenExpired) {
				controller.log.App.Warn().Msg("Refresh token expired")
				c.JSON(400, gin.H{
					"error": "invalid_grant",
				})
				return
			}

			if errors.Is(err, service.ErrInvalidClient) {
				controller.log.App.Warn().Msg("Refresh token does not belong to client")
				c.JSON(400, gin.H{
					"error": "invalid_grant",
				})
				return
			}

			controller.log.App.Error().Err(err).Msg("Failed to refresh access token")
			c.JSON(400, gin.H{
				"error": "server_error",
			})
			return
		}

		tokenResponse = *tokenRes
	}

	c.Header("cache-control", "no-store")
	c.Header("pragma", "no-cache")

	c.JSON(200, tokenResponse)
}

func (controller *OIDCController) userinfo(c *gin.Context) {
	if controller.oidc == nil {
		controller.log.App.Warn().Msg("Received OIDC userinfo request but OIDC server is not configured")
		c.JSON(500, gin.H{
			"error": "server_error",
		})
		return
	}

	var token string

	authorization := c.GetHeader("Authorization")
	if authorization != "" {
		tokenType, bearerToken, ok := strings.Cut(authorization, " ")
		if !ok {
			controller.log.App.Warn().Msg("OIDC userinfo accessed with invalid authorization header")
			c.JSON(401, gin.H{
				"error": "invalid_request",
			})
			return
		}

		if strings.ToLower(tokenType) != "bearer" {
			controller.log.App.Warn().Msg("OIDC userinfo accessed with non-bearer token")
			c.JSON(401, gin.H{
				"error": "invalid_request",
			})
			return
		}

		token = bearerToken
	} else if c.Request.Method == http.MethodPost {
		if c.ContentType() != "application/x-www-form-urlencoded" {
			controller.log.App.Warn().Msg("OIDC userinfo POST accessed with invalid content type")
			c.JSON(400, gin.H{
				"error": "invalid_request",
			})
			return
		}
		token = c.PostForm("access_token")
		if token == "" {
			controller.log.App.Warn().Msg("OIDC userinfo POST accessed without access_token")
			c.JSON(401, gin.H{
				"error": "invalid_request",
			})
			return
		}
	} else {
		controller.log.App.Warn().Msg("OIDC userinfo accessed without authorization header or POST body")
		c.JSON(401, gin.H{
			"error": "invalid_request",
		})
		return
	}

	entry, err := controller.oidc.GetSessionByToken(c, controller.oidc.Hash(token))

	if err != nil {
		if errors.Is(err, service.ErrTokenNotFound) {
			controller.log.App.Warn().Msg("OIDC userinfo accessed with invalid token")
			c.JSON(401, gin.H{
				"error": "invalid_grant",
			})
			return
		}

		controller.log.App.Error().Err(err).Msg("Failed to get access token")
		c.JSON(401, gin.H{
			"error": "server_error",
		})
		return
	}

	// If we don't have the openid scope, return an error
	if !slices.Contains(strings.Split(entry.Scope, " "), "openid") {
		controller.log.App.Warn().Msg("OIDC userinfo accessed with missing openid scope")
		c.JSON(401, gin.H{
			"error": "invalid_scope",
		})
		return
	}

	userinfo, err := controller.oidc.SessionUserinfo(entry)

	if err != nil {
		controller.log.App.Error().Err(err).Msg("Failed to get user info")
		c.JSON(401, gin.H{
			"error": "server_error",
		})
		return
	}

	c.JSON(200, userinfo)
}

func (controller *OIDCController) endSession(c *gin.Context) {
	if controller.oidc == nil {
		controller.log.App.Warn().Msg("Received OIDC userinfo request but OIDC server is not configured")
		controller.humanError(c, "OIDC server is not configured")
		return
	}

	var req EndSessionRequest

	err := c.Bind(&req)
	if err != nil {
		controller.log.App.Warn().Err(err).Msg("Failed to bind token request")
		controller.humanError(c, "Invalid request")
		return
	}

	ctx, err := new(model.UserContext).NewFromGin(c)

	if err != nil && !errors.Is(err, model.ErrUserContextNotFound) {
		controller.log.App.Error().Err(err).Msg("Failed to create user context")
		controller.humanError(c, "Failed to create user context")
		return
	}

	var idToken *service.IDTokenClaims

	if req.IDTokenHint != "" {
		claims, err := controller.oidc.DecodeIDToken(req.IDTokenHint, false)

		if err != nil {
			controller.log.App.Warn().Err(err).Msg("Failed to decode ID token hint")
			controller.humanError(c, "Invalid ID token")
			return
		}

		idToken = claims
	}

	clientId := req.ClientID

	if idToken != nil {
		aud, err := idToken.GetAudience()

		// will never be not nil but just in case
		if err != nil {
			controller.log.App.Warn().Err(err).Msg("Failed to get audience from ID token")
			controller.humanError(c, "Invalid ID token")
			return
		}

		if req.ClientID != "" && !slices.Contains(aud, req.ClientID) {
			controller.log.App.Warn().Str("client_id", req.ClientID).Msg("Client ID does not match audience")
			controller.humanError(c, "Client ID does not match audience")
			return
		}

		if clientId == "" && len(aud) > 0 {
			// We are only dealing with Tinyauth ID tokens which we know contain only one value
			clientId = aud[0]
		}

		if ctx != nil {
			sub, err := controller.oidc.CreateSub(*ctx, clientId)

			if err != nil {
				controller.log.App.Warn().Err(err).Msg("Failed to create sub")
				controller.humanError(c, "Failed to create sub")
				return
			}

			if subtle.ConstantTimeCompare([]byte(idToken.Subject), []byte(sub)) != 1 {
				controller.log.App.Warn().Msg("ID token does not match user-context")
				controller.humanError(c, "This ID token is for a different user-account")
				return
			}
		}

		err = controller.oidc.DeleteSessionBySub(c, idToken.Subject)

		if err != nil {
			controller.log.App.Warn().Err(err).Msg("Failed to delete session")
			controller.humanError(c, "Failed to delete session")
			return
		}
	}

	var client *model.OIDCClientConfig

	if clientId != "" {
		cli, ok := controller.oidc.GetClient(clientId)

		if !ok {
			controller.log.App.Warn().Str("clientId", clientId).Msg("Client not found")
			controller.humanError(c, "Client not found")
			return
		}

		client = &cli
	}

	if req.PostLogoutRedirectURI != "" {
		if client == nil {
			if req.ClientID == "" {
				controller.log.App.Warn().Msg("Client ID not provided in logout request for post logout redirect URI")
			} else {
				controller.log.App.Warn().Str("clientId", req.ClientID).Msg("Client not found for post logout redirect URI")
			}
			c.Redirect(http.StatusFound, fmt.Sprintf("%s/logout?logout_reason=oidc", controller.oidc.GetIssuer()))
			return
		}

		if !slices.Contains(client.TrustedPostLogoutRedirectURIs, req.PostLogoutRedirectURI) {
			controller.log.App.Warn().Str("client_id", client.ClientID).Str("post_logout_redirect_uri", req.PostLogoutRedirectURI).Msg("Post logout redirect URI not trusted")
			c.Redirect(http.StatusFound, fmt.Sprintf("%s/logout?logout_reason=oidc", controller.oidc.GetIssuer()))
			return
		}

		u, err := url.Parse(req.PostLogoutRedirectURI)

		if err != nil {
			controller.log.App.Error().Err(err).Msg("Failed to parse logout redirect URI")
			controller.humanError(c, "Invalid post logout redirect URI")
			return
		}

		uuid, err := c.Cookie(controller.runtime.SessionCookieName)

		if err == nil {
			err = controller.session.Delete(c, uuid)

			if err != nil {
				controller.log.App.Error().Err(err).Msg("Failed to delete session")
				controller.humanError(c, "Failed to end session")
				return
			}
		}

		if ctx != nil && ctx.Authenticated {
			controller.log.AuditLogout(ctx.GetUsername(), ctx.GetProviderID(), c.ClientIP())
		} else {
			controller.log.App.Warn().Err(err).Msg("Failed to get user context during logout, logging audit with unknown user")
			controller.log.AuditLogout("unknown", "unknown", c.ClientIP())
		}

		if req.State != "" {
			q := u.Query()
			q.Set("state", req.State)
			u.RawQuery = q.Encode()
		}

		c.Redirect(http.StatusFound, u.String())
		return
	}

	c.Redirect(http.StatusFound, fmt.Sprintf("%s/logout?logout_reason=oidc", controller.oidc.GetIssuer()))
}

func (controller *OIDCController) humanError(c *gin.Context, reason string) {
	base := controller.runtime.AppURL

	if controller.oidc != nil {
		base = controller.oidc.GetIssuer()
	}

	c.Redirect(http.StatusFound, fmt.Sprintf("%s/error?error=%s", base, url.QueryEscape(reason)))
}

func (controller *OIDCController) authorizeError(c *gin.Context, params authorizeErrorParams) {
	controller.log.App.Error().Err(params.err).Str("reason", params.reason).Msg("Authorization error")

	if params.callback != "" {
		cu, err := url.Parse(params.callback)

		if err != nil {
			controller.log.App.Error().Err(err).Msg("Failed to parse callback URL")
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		q := cu.Query()

		q.Set("error", params.callbackError)

		if params.reasonPublic != "" {
			q.Set("error_description", params.reasonPublic)
		}

		if params.state != "" {
			q.Set("state", params.state)
		}

		cu.RawQuery = q.Encode()

		if params.json {
			c.JSON(200, gin.H{
				"status":       200,
				"redirect_uri": cu.String(),
			})
			return
		}

		c.Redirect(http.StatusFound, cu.String())
		return
	}

	errorQueries := ErrorScreen{
		Error: params.reasonPublic,
	}

	queries, err := query.Values(errorQueries)

	if err != nil {
		controller.log.App.Error().Err(err).Msg("Failed to build error query")
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}

	redirectUrl := ""

	if controller.oidc != nil {
		redirectUrl = fmt.Sprintf("%s/error?%s", controller.oidc.GetIssuer(), queries.Encode())
	} else {
		redirectUrl = fmt.Sprintf("%s/error?%s", controller.runtime.AppURL, queries.Encode())
	}

	if params.json {
		c.JSON(200, gin.H{
			"status":       200,
			"redirect_uri": redirectUrl,
		})
		return
	}

	c.Redirect(http.StatusFound, redirectUrl)
}

func (controller *OIDCController) resolveAuthorizeRequest(c *gin.Context) (*service.AuthorizeRequest, error) {
	// step 1: if we have a request object, decode it and ignore other params. If not, bind the params as usual
	// we check both query and form parameters for the request object since this endpoint can be called with both GET and POST
	requestObject, err := controller.resolveRequestObject(c)

	if err != nil {
		return nil, err
	}

	if requestObject != nil {
		return requestObject, nil
	}

	// step 2: by default we assume normal GET query parameters
	// step 3: if it's a POST request, we try form parameters
	return controller.resolveNormalParams(c)
}

func (controller *OIDCController) resolveRequestObject(c *gin.Context) (*service.AuthorizeRequest, error) {
	raw := c.Query("request")

	if raw == "" && c.Request.Method == http.MethodPost {
		raw = c.PostForm("request")
	}

	if raw == "" {
		return nil, nil
	}

	return controller.oidc.DecodeAuthorizeJWT(raw)
}

func (controller *OIDCController) resolveNormalParams(c *gin.Context) (*service.AuthorizeRequest, error) {
	var req service.AuthorizeRequest

	var bind binding.Binding = binding.Query

	if c.Request.Method == http.MethodPost {
		bind = binding.Form
	}

	if err := c.ShouldBindWith(&req, bind); err != nil {
		return nil, err
	}

	return &req, nil
}

// scopesGranted reports whether every scope in requested is present in the
// space-separated granted scope string.
func scopesGranted(granted, requested string) bool {
	grantedScopes := strings.Split(granted, " ")

	for _, scope := range strings.Split(requested, " ") {
		if scope == "" {
			continue
		}
		if !slices.Contains(grantedScopes, scope) {
			return false
		}
	}

	return true
}
