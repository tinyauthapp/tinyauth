package middleware

import (
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/dig"
)

// The content security policy served with the single-page application. Every
// directive is scoped to the same origin because the built frontend only loads
// its own bundles, stylesheets, fonts and images, and only talks back to the
// API of the server that served it:
//
//   - script-src stays strict since index.html has no inline scripts and the
//     bundles never evaluate code at runtime.
//   - style-src allows inline styles because React and the component library
//     set style attributes at runtime, and the operator-provided background
//     CSS value is applied as an inline style as well.
//   - img-src covers the favicons and the background image, which is a path
//     on the same origin (by default /background.webp or a resources file).
//   - connect-src covers the API calls, there are no websockets in the UI.
//   - frame-ancestors denies framing of the authentication pages entirely,
//     nothing in tinyauth is meant to be embedded in another page.
const uiContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"

type SecurityHeadersMiddleware struct{}

// for future use if we need to inject dependencies into the middleware
type SecurityHeadersMiddlewareInput struct {
	dig.In
}

func NewSecurityHeadersMiddleware(_ SecurityHeadersMiddlewareInput) *SecurityHeadersMiddleware {
	return &SecurityHeadersMiddleware{}
}

func (m *SecurityHeadersMiddleware) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.Writer.Header()

		// The base headers are safe for every response, including the API,
		// the well-known endpoints and the operator-provided resources.
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "same-origin")
		header.Set("X-Frame-Options", "DENY")

		// The document policy only applies to responses of the
		// single-page application itself.
		if isUIPath(c.Request.URL.Path) {
			header.Set("Content-Security-Policy", uiContentSecurityPolicy)
		}

		c.Next()
	}
}

// isUIPath mirrors the routing of the UI middleware: a request is served the
// single-page application unless its first path segment is one of the
// pass-through prefixes handled by the controllers.
func isUIPath(path string) bool {
	switch strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)[0] {
	case "api", "resources", ".well-known", "authorize":
		return false
	default:
		return true
	}
}
