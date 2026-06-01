package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/vahiiiid/go-rest-api-boilerplate/internal/auth"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/config"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/health"
	"github.com/vahiiiid/go-rest-api-boilerplate/internal/user"
)

func TestSetupRouter_HealthEndpoint(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("Failed to open database: %v", err)
	}
	mockUserHandler := &user.Handler{}

	cfg := &config.JWTConfig{
		Secret:   "test-secret-for-unit-testing-123",
		TTLHours: 24,
	}
	mockAuthService := auth.NewService(cfg)

	testConfig := &config.Config{
		App: config.AppConfig{
			Version:     "1.0.0",
			Environment: "test",
		},
		Server: config.ServerConfig{
			Port: "8080",
		},
		Ratelimit: config.RateLimitConfig{
			Enabled:  true,
			Requests: 100,
			Window:   time.Minute,
		},
		Health: config.HealthConfig{
			Timeout:              5,
			DatabaseCheckEnabled: true,
		},
	}

	router := SetupRouter(mockUserHandler, mockAuthService, testConfig, db)

	assert.NotNil(t, router)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/health", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "status")
	assert.Contains(t, w.Body.String(), "healthy")
}

func TestSetupRouter_HealthReady_DatabaseCheckEnabled(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("Failed to open database: %v", err)
	}
	mockUserHandler := &user.Handler{}

	jwtCfg := &config.JWTConfig{
		Secret:   "test-secret-for-unit-testing-123",
		TTLHours: 24,
	}
	mockAuthService := auth.NewService(jwtCfg)

	testConfig := &config.Config{
		App: config.AppConfig{
			Version:     "1.0.0",
			Environment: "test",
		},
		Server: config.ServerConfig{
			Port: "8080",
		},
		Ratelimit: config.RateLimitConfig{
			Enabled: false,
		},
		Health: config.HealthConfig{
			Timeout:              5,
			DatabaseCheckEnabled: true,
		},
	}

	router := SetupRouter(mockUserHandler, mockAuthService, testConfig, db)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/health/ready", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var response health.HealthResponse
	err = json.Unmarshal(w.Body.Bytes(), &response)
	assert.NoError(t, err)

	assert.Contains(t, response.Checks, "database")
	assert.Equal(t, health.CheckPass, response.Checks["database"].Status)
}

func TestSetupRouter_HealthReady_DatabaseCheckDisabled(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("Failed to open database: %v", err)
	}
	mockUserHandler := &user.Handler{}

	jwtCfg := &config.JWTConfig{
		Secret:   "test-secret-for-unit-testing-123",
		TTLHours: 24,
	}
	mockAuthService := auth.NewService(jwtCfg)

	testConfig := &config.Config{
		App: config.AppConfig{
			Version:     "1.0.0",
			Environment: "test",
		},
		Server: config.ServerConfig{
			Port: "8080",
		},
		Ratelimit: config.RateLimitConfig{
			Enabled: false,
		},
		Health: config.HealthConfig{
			Timeout:              5,
			DatabaseCheckEnabled: false,
		},
	}

	router := SetupRouter(mockUserHandler, mockAuthService, testConfig, db)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/health/ready", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var response health.HealthResponse
	err = json.Unmarshal(w.Body.Bytes(), &response)
	assert.NoError(t, err)

	assert.NotContains(t, response.Checks, "database")
	assert.Len(t, response.Checks, 0)
	assert.Equal(t, health.StatusHealthy, response.Status)
}
