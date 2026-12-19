package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecurityHeadersMiddleware(t *testing.T) {
	middleware := NewSecurityHeadersMiddleware(SecurityHeadersMiddlewareInput{})

	handler := func(c *gin.Context) {
		c.String(http.StatusOK, "handled")
	}

	router := gin.New()
	router.Use(middleware.Middleware())

	router.GET("/", handler)
	router.GET("/login", handler)
	router.GET("/assets/*asset", handler)
	router.GET("/api/context/app", handler)
	router.GET("/.well-known/openid-configuration", handler)
	router.GET("/resources/*resource", handler)
	router.GET("/authorize", handler)

	tests := []struct {
		description string
		path        string
		expectedCSP string
	}{
		{
			description: "Root page is served with the full header set",
			path:        "/",
			expectedCSP: uiContentSecurityPolicy,
		},
		{
			description: "Login page is served with the full header set",
			path:        "/login",
			expectedCSP: uiContentSecurityPolicy,
		},
		{
			description: "Application assets are served with the full header set",
			path:        "/assets/index.js",
			expectedCSP: uiContentSecurityPolicy,
		},
		{
			description: "API responses only get the base headers",
			path:        "/api/context/app",
		},
		{
			description: "Well-known responses only get the base headers",
			path:        "/.well-known/openid-configuration",
		},
		{
			description: "Resources only get the base headers",
			path:        "/resources/background.png",
		},
		{
			description: "Forward-auth responses only get the base headers",
			path:        "/authorize",
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, test.path, nil))

			require.Equal(t, http.StatusOK, recorder.Code)

			header := recorder.Result().Header

			assert.Equal(t, "nosniff", header.Get("X-Content-Type-Options"))
			assert.Equal(t, "same-origin", header.Get("Referrer-Policy"))
			assert.Equal(t, "DENY", header.Get("X-Frame-Options"))
			assert.Equal(t, test.expectedCSP, header.Get("Content-Security-Policy"))
		})
	}
}

func TestSecurityHeadersMiddlewareWithUIMiddleware(t *testing.T) {
	securityHeaders := NewSecurityHeadersMiddleware(SecurityHeadersMiddlewareInput{})

	ui, err := NewUIMiddleware(UIMiddlewareInput{})
	require.NoError(t, err)

	router := gin.New()
	router.Use(securityHeaders.Middleware())
	router.Use(ui.Middleware())

	t.Run("Single-page application responses carry the full header set", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/login", nil))

		require.Equal(t, http.StatusOK, recorder.Code)

		header := recorder.Result().Header

		assert.Equal(t, "nosniff", header.Get("X-Content-Type-Options"))
		assert.Equal(t, "same-origin", header.Get("Referrer-Policy"))
		assert.Equal(t, "DENY", header.Get("X-Frame-Options"))
		assert.Equal(t, uiContentSecurityPolicy, header.Get("Content-Security-Policy"))
	})

	t.Run("Robots responses carry the base headers", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))

		require.Equal(t, http.StatusOK, recorder.Code)

		header := recorder.Result().Header

		assert.Equal(t, "nosniff", header.Get("X-Content-Type-Options"))
		assert.Equal(t, "same-origin", header.Get("Referrer-Policy"))
		assert.Equal(t, "DENY", header.Get("X-Frame-Options"))
	})
}
