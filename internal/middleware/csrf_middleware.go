package middleware

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"go.uber.org/dig"
)

// Match Gin's registered route patterns. A * method matches any HTTP method.
var (
	csrfIncludePaths = []string{
		"GET /api/context/app",
	}
	csrfSkipPaths = []string{
		"GET /api/healthz",
		"HEAD /api/healthz",
		"GET /resources/*resource",
		"GET /.well-known/openid-configuration",
		"GET /.well-known/jwks.json",
		"GET /.well-known/webfinger",
		"* /api/auth/:proxy",
		"GET /api/oauth/callback/:provider",
		"GET /authorize",
		"POST /authorize",
		"POST /api/oidc/token",
		"GET /api/oidc/userinfo",
		"POST /api/oidc/userinfo",
		"GET /api/oidc/end-session",
		"POST /api/oidc/end-session",
	}
)

type CSRFMiddlewareInput struct {
	dig.In

	RuntimeConfig *model.RuntimeConfig
	CSRFService   *service.CSRFService
}

type CSRFMiddleware struct {
	csrf    *service.CSRFService
	runtime *model.RuntimeConfig
}

func NewCSRFMiddleware(i CSRFMiddlewareInput) *CSRFMiddleware {
	return &CSRFMiddleware{
		csrf:    i.CSRFService,
		runtime: i.RuntimeConfig,
	}
}

func (m *CSRFMiddleware) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		route := c.FullPath()
		method := c.Request.Method

		// Unmatched routes are handled by the SPA/static file middleware or return 404.
		if route == "" || matchesCSRFRoute(csrfSkipPaths, method, route) {
			c.Next()
			return
		}

		secret, err := c.Cookie(m.runtime.CSRFCookieName)

		if matchesCSRFRoute(csrfIncludePaths, method, route) {
			if err != nil || secret == "" {
				cookie := m.csrf.Cookie()
				http.SetCookie(c.Writer, cookie)

				secret = cookie.Value
			}

			c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), "csrfContext", &model.CSRFContext{
				Secret: secret,
			}))
			c.Next()
			return
		}

		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), "csrfContext", &model.CSRFContext{
			Secret: secret,
		}))

		if err != nil || secret == "" || m.csrf.Verify(c) != nil {
			c.Header("Cache-Control", "no-store")

			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"status":  http.StatusForbidden,
				"message": "Forbidden",
			})
			return
		}

		c.Next()
	}
}

func matchesCSRFRoute(paths []string, method, route string) bool {
	reqLine := method + " " + route
	anyMethod := "* " + route

	for _, path := range paths {
		if path == reqLine || path == anyMethod {
			return true
		}
	}

	return false
}
