package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/vahiiiid/go-rest-api-boilerplate/internal/auth"
	apiErrors "github.com/vahiiiid/go-rest-api-boilerplate/internal/errors"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/requestid"
)

func TestRequireRole(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name            string
		requiredRole    string
		userRoles       []string
		expectedStatus  int
		expectForbidden bool
	}{
		{
			name:            "user has required role",
			requiredRole:    "admin",
			userRoles:       []string{"admin"},
			expectedStatus:  http.StatusOK,
			expectForbidden: false,
		},
		{
			name:            "user missing required role",
			requiredRole:    "admin",
			userRoles:       []string{"user"},
			expectedStatus:  http.StatusForbidden,
			expectForbidden: true,
		},
		{
			name:            "user has no roles",
			requiredRole:    "admin",
			userRoles:       []string{},
			expectedStatus:  http.StatusForbidden,
			expectForbidden: true,
		},
		{
			name:            "user has multiple roles including required",
			requiredRole:    "editor",
			userRoles:       []string{"user", "editor", "viewer"},
			expectedStatus:  http.StatusOK,
			expectForbidden: false,
		},
		{
			name:            "no authenticated user",
			requiredRole:    "admin",
			userRoles:       nil,
			expectedStatus:  http.StatusForbidden,
			expectForbidden: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, router := gin.CreateTestContext(w)

			router.Use(requestid.Handler())
			router.Use(apiErrors.ErrorHandler())
			router.Use(func(c *gin.Context) {
				if tt.userRoles != nil {
					claims := &auth.Claims{
						UserID: 1,
						Email:  "test@example.com",
						Roles:  tt.userRoles,
					}
					c.Set(auth.KeyUser, claims)
				}
				c.Next()
			})

			router.Use(RequireRole(tt.requiredRole))
			router.GET("/test", func(c *gin.Context) {
				c.JSON(http.StatusOK, gin.H{"message": "success"})
			})

			c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
			router.ServeHTTP(w, c.Request)

			assert.Equal(t, tt.expectedStatus, w.Code)

			if tt.expectForbidden {
				var response map[string]interface{}
				err := json.Unmarshal(w.Body.Bytes(), &response)
				assert.NoError(t, err)
				assert.False(t, response["success"].(bool))
				errorInfo := response["error"].(map[string]interface{})
				assert.Equal(t, apiErrors.CodeForbidden, errorInfo["code"].(string))
				assert.Equal(t, "insufficient permissions", errorInfo["message"].(string))
				assert.Equal(t, "/test", errorInfo["path"].(string))
				assert.Contains(t, errorInfo, "timestamp")
				assert.Contains(t, errorInfo, "request_id")
				assert.NotEmpty(t, errorInfo["request_id"].(string))
			}
		})
	}
}

func TestRequireAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name            string
		userRoles       []string
		expectedStatus  int
		expectForbidden bool
	}{
		{
			name:            "admin user allowed",
			userRoles:       []string{"admin"},
			expectedStatus:  http.StatusOK,
			expectForbidden: false,
		},
		{
			name:            "non-admin user forbidden",
			userRoles:       []string{"user"},
			expectedStatus:  http.StatusForbidden,
			expectForbidden: true,
		},
		{
			name:            "no user forbidden",
			userRoles:       nil,
			expectedStatus:  http.StatusForbidden,
			expectForbidden: true,
		},
		{
			name:            "admin among multiple roles",
			userRoles:       []string{"user", "admin", "editor"},
			expectedStatus:  http.StatusOK,
			expectForbidden: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, router := gin.CreateTestContext(w)

			router.Use(requestid.Handler())
			router.Use(apiErrors.ErrorHandler())
			router.Use(func(c *gin.Context) {
				if tt.userRoles != nil {
					claims := &auth.Claims{
						UserID: 1,
						Email:  "admin@example.com",
						Roles:  tt.userRoles,
					}
					c.Set(auth.KeyUser, claims)
				}
				c.Next()
			})

			router.Use(RequireAdmin())
			router.GET("/admin", func(c *gin.Context) {
				c.JSON(http.StatusOK, gin.H{"message": "admin access granted"})
			})

			c.Request = httptest.NewRequest(http.MethodGet, "/admin", nil)
			router.ServeHTTP(w, c.Request)

			assert.Equal(t, tt.expectedStatus, w.Code)

			if tt.expectForbidden {
				var response map[string]interface{}
				err := json.Unmarshal(w.Body.Bytes(), &response)
				assert.NoError(t, err)
				assert.False(t, response["success"].(bool))
				errorInfo := response["error"].(map[string]interface{})
				assert.Equal(t, apiErrors.CodeForbidden, errorInfo["code"].(string))
				assert.Equal(t, "insufficient permissions", errorInfo["message"].(string))
				assert.Equal(t, "/admin", errorInfo["path"].(string))
				assert.Contains(t, errorInfo, "timestamp")
				assert.Contains(t, errorInfo, "request_id")
				assert.NotEmpty(t, errorInfo["request_id"].(string))
			}
		})
	}
}
