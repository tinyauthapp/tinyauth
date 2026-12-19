package service

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"go.uber.org/dig"
)

var (
	ErrInvalidCSRFToken = errors.New("invalid csrf token")
)

type CSRFServiceInput struct {
	dig.In

	Auth          *AuthService
	RuntimeConfig *model.RuntimeConfig
}

type CSRFService struct {
	auth    *AuthService
	runtime *model.RuntimeConfig
}

func NewCSRFService(i CSRFServiceInput) *CSRFService {
	return &CSRFService{
		auth:    i.Auth,
		runtime: i.RuntimeConfig,
	}
}

func (s *CSRFService) hash(token string) string {
	hasher := sha256.New()
	hasher.Write([]byte(token))
	return base64.URLEncoding.EncodeToString(hasher.Sum(nil))
}

func (s *CSRFService) Cookie() *http.Cookie {
	token := utils.GenerateSecureString(32)
	cookie := s.auth.CreateCookie(CreateCookieParams{
		Name:      s.runtime.CSRFCookieName,
		Value:     token,
		ExpiresAt: time.Now().Add(1 * time.Hour),
	})
	return cookie
}

func (s *CSRFService) Verify(c *gin.Context) error {
	ctx, err := new(model.CSRFContext).NewFromGin(c)

	if err != nil {
		return err
	}

	token := c.GetHeader("x-csrf-token")

	if token == "" {
		token = c.PostForm("csrf_token")
	}

	if subtle.ConstantTimeCompare([]byte(s.hash(ctx.Secret)), []byte(token)) == 1 {
		return nil
	}

	return ErrInvalidCSRFToken
}

func (s *CSRFService) Token(c *gin.Context) (string, error) {
	csrf, err := new(model.CSRFContext).NewFromGin(c)

	if err != nil {
		return "", err
	}

	return s.hash(csrf.Secret), nil
}
