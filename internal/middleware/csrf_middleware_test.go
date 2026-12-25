package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/steveiliop56/ding"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
)

func TestCSRFMiddleware(t *testing.T) {
	runtime := &model.RuntimeConfig{
		CSRFCookieName: "test-csrf",
	}

	auth, err := service.NewAuthService(service.AuthServiceInput{
		Config:  &model.Config{},
		Runtime: runtime,
		Ding:    ding.New(t.Context()),
	})
	require.NoError(t, err)

	csrf := service.NewCSRFService(service.CSRFServiceInput{
		Auth:          auth,
		RuntimeConfig: runtime,
	})

	middleware := NewCSRFMiddleware(CSRFMiddlewareInput{
		CSRFService:   csrf,
		RuntimeConfig: runtime,
	})

	router := gin.New()
	router.Use(middleware.Middleware())

	router.GET("/api/context/app", func(c *gin.Context) {
		token, err := csrf.Token(c.Request)

		if err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		c.String(http.StatusOK, token)
	})

	const consent = "/api/oidc/authorize-complete"

	handler := func(c *gin.Context) {
		c.String(http.StatusOK, "handled")
	}

	router.POST(consent, handler)
	router.POST("/api/oidc/token", handler)
	router.GET("/api/oidc/token", handler)
	router.Any("/api/auth/:proxy", handler)

	// Obtain a matching cookie and token the same way the frontend does.
	bootstrap := httptest.NewRecorder()
	router.ServeHTTP(bootstrap, httptest.NewRequest("GET", "/api/context/app", nil))

	require.Equal(t, http.StatusOK, bootstrap.Code)

	cookies := bootstrap.Result().Cookies()
	require.Len(t, cookies, 1)
	require.Equal(t, runtime.CSRFCookieName, cookies[0].Name)

	token := bootstrap.Body.String()
	require.NotEmpty(t, token)

	tests := []struct {
		description    string
		method         string
		path           string
		cookie         *http.Cookie
		token          string
		expectedStatus int
		expectedBody   string
		form           bool
	}{
		{
			description:    "App context reuses the cookie on reload without a header",
			method:         "GET",
			path:           "/api/context/app",
			cookie:         cookies[0],
			expectedStatus: http.StatusOK,
			expectedBody:   token,
		},
		{
			description:    "Matching cookie and token reach the consent handler",
			method:         "POST",
			path:           consent,
			cookie:         cookies[0],
			token:          token,
			expectedStatus: http.StatusOK,
			expectedBody:   "handled",
		},
		{
			description:    "Missing header is rejected",
			method:         "POST",
			path:           consent,
			cookie:         cookies[0],
			expectedStatus: http.StatusForbidden,
		},
		{
			description:    "Missing cookie is rejected",
			method:         "POST",
			path:           consent,
			token:          token,
			expectedStatus: http.StatusForbidden,
		},
		{
			description:    "Mismatched token is rejected",
			method:         "POST",
			path:           consent,
			cookie:         cookies[0],
			token:          "invalid",
			expectedStatus: http.StatusForbidden,
		},
		{
			description:    "OIDC token exchange skips verification",
			method:         "POST",
			path:           "/api/oidc/token",
			expectedStatus: http.StatusOK,
			expectedBody:   "handled",
		},
		{
			description:    "The token exchange exception only matches POST",
			method:         "GET",
			path:           "/api/oidc/token",
			expectedStatus: http.StatusForbidden,
		},
		{
			description:    "Forward-auth accepts any proxy method without a token",
			method:         "PATCH",
			path:           "/api/auth/envoy",
			expectedStatus: http.StatusOK,
			expectedBody:   "handled",
		},
		{
			description:    "Token in form values should be allowed",
			cookie:         cookies[0],
			token:          token,
			method:         "POST",
			path:           "/api/oidc/authorize-complete",
			expectedStatus: http.StatusOK,
			expectedBody:   "handled",
			form:           true,
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			var body io.Reader

			if test.form {
				form := url.Values{}
				form.Set("csrf_token", test.token)
				body = strings.NewReader(form.Encode())
			}

			request := httptest.NewRequest(test.method, test.path, body)

			if test.form {
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}

			if test.cookie != nil {
				request.AddCookie(test.cookie)
			}

			if !test.form && test.token != "" {
				request.Header.Set("x-csrf-token", test.token)
			}

			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)

			require.Equal(t, test.expectedStatus, recorder.Code)
			require.Empty(t, recorder.Result().Cookies())

			if test.expectedStatus == http.StatusForbidden {
				require.JSONEq(t, `{"status":403,"message":"Forbidden"}`, recorder.Body.String())
				return
			}

			require.Equal(t, test.expectedBody, recorder.Body.String())
		})
	}
}
