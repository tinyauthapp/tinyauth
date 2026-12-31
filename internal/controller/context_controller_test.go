package controller

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"github.com/tinyauthapp/tinyauth/internal/test"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

func TestContextController(t *testing.T) {
	log := logger.NewLogger().WithTestConfig()
	log.Init()

	cfg, runtime := test.CreateTestConfigs(t)
	const secret = "test-context-secret"
	digest := sha256.Sum256([]byte(secret))

	tests := []struct {
		description string
		middlewares []gin.HandlerFunc
		expected    string
		path        string
	}{
		{
			description: "Ensure context controller returns app context",
			middlewares: []gin.HandlerFunc{func(c *gin.Context) {
				c.Request = model.SetRequestValue(c.Request, model.CSRFContextKey, &model.CSRFContext{
					Secret: secret,
				})
			}},
			path: "/api/context/app",
			expected: func() string {
				expectedAppContextResponse := AppContextResponse{
					Status:  200,
					Message: "Success",
					Auth: ACRAuth{
						Providers: runtime.ConfiguredProviders,
					},
					OAuth: ACROAuth{
						AutoRedirect: cfg.OAuth.AutoRedirect,
					},
					UI: ACRUI{
						Title:                 cfg.UI.Title,
						ForgotPasswordMessage: cfg.UI.ForgotPasswordMessage,
						BackgroundImage:       cfg.UI.BackgroundImage,
						BackgroundCSS:         cfg.UI.BackgroundCSS,
						WarningsEnabled:       cfg.UI.WarningsEnabled,
					},
					App: ACRApp{
						AppURL:            runtime.AppURL,
						CookieDomain:      runtime.CookieDomain,
						SubdomainsEnabled: cfg.Auth.SubdomainsEnabled,
						CSRF:              base64.URLEncoding.EncodeToString(digest[:]),
					},
				}
				bytes, err := json.Marshal(expectedAppContextResponse)
				require.NoError(t, err)
				return string(bytes)
			}(),
		},
		{
			description: "Ensure user context returns 401 when unauthorized",
			middlewares: []gin.HandlerFunc{},
			path:        "/api/context/user",
			expected: func() string {
				expectedUserContextResponse := UserContextResponse{
					Status:  401,
					Message: "Unauthorized",
				}
				bytes, err := json.Marshal(expectedUserContextResponse)
				require.NoError(t, err)
				return string(bytes)
			}(),
		},
		{
			description: "Ensure user context returns when authorized",
			middlewares: []gin.HandlerFunc{
				func(c *gin.Context) {
					c.Request = model.SetRequestValue(c.Request, model.UserContextKey, &model.UserContext{
						Authenticated: true,
						Provider:      model.ProviderLocal,
						Local: &model.LocalContext{
							BaseContext: model.BaseContext{
								Username: "johndoe",
								Name:     "John Doe",
								Email:    utils.CompileUserEmail("johndoe", runtime.CookieDomain),
							},
						},
					})
				},
			},
			path: "/api/context/user",
			expected: func() string {
				expectedUserContextResponse := UserContextResponse{
					Status:  200,
					Message: "Success",
					Auth: UCRAuth{
						Authenticated: true,
						Username:      "johndoe",
						Name:          "John Doe",
						Email:         utils.CompileUserEmail("johndoe", runtime.CookieDomain),
						ProviderID:    "local",
					},
				}
				bytes, err := json.Marshal(expectedUserContextResponse)
				require.NoError(t, err)
				return string(bytes)
			}(),
		},
		{
			description: "Ensure version returns 401 when unauthorized",
			middlewares: []gin.HandlerFunc{},
			path:        "/api/version",
			expected: func() string {
				expectedVersionResponse := VersionResponse{
					Status:  401,
					Message: "Unauthorized",
				}
				bytes, err := json.Marshal(expectedVersionResponse)
				require.NoError(t, err)
				return string(bytes)
			}(),
		},
		{
			description: "Ensure version returns 401 when context is unauthenticated",
			middlewares: []gin.HandlerFunc{
				func(c *gin.Context) {
					c.Set("context", &model.UserContext{
						Authenticated: false,
						Provider:      model.ProviderTailscale,
					})
				},
			},
			path: "/api/version",
			expected: func() string {
				expectedVersionResponse := VersionResponse{
					Status:  401,
					Message: "Unauthorized",
				}
				bytes, err := json.Marshal(expectedVersionResponse)
				require.NoError(t, err)
				return string(bytes)
			}(),
		},
		{
			description: "Ensure version returns the build info when authorized",
			middlewares: []gin.HandlerFunc{
				func(c *gin.Context) {
					c.Set("context", &model.UserContext{
						Authenticated: true,
						Provider:      model.ProviderLocal,
						Local: &model.LocalContext{
							BaseContext: model.BaseContext{
								Username: "johndoe",
							},
						},
					})
				},
			},
			path: "/api/version",
			expected: func() string {
				expectedVersionResponse := VersionResponse{
					Status:         200,
					Message:        "Success",
					Version:        model.Version,
					CommitHash:     model.CommitHash,
					BuildTimestamp: model.BuildTimestamp,
				}
				bytes, err := json.Marshal(expectedVersionResponse)
				require.NoError(t, err)
				return string(bytes)
			}(),
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			router := gin.Default()

			for _, middleware := range test.middlewares {
				router.Use(middleware)
			}

			group := router.Group("/api")
			gin.SetMode(gin.TestMode)

			NewContextController(ContextControllerInput{
				Log:         log,
				Config:      &cfg,
				Runtime:     &runtime,
				RouterGroup: group,
				CSRFService: service.NewCSRFService(service.CSRFServiceInput{RuntimeConfig: &runtime}),
			})

			recorder := httptest.NewRecorder()

			request, err := http.NewRequest("GET", test.path, nil)
			require.NoError(t, err)

			router.ServeHTTP(recorder, request)

			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
			assert.Equal(t, test.expected, recorder.Body.String())
		})
	}
}
