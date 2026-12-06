package http

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signTestHS256JWT(t *testing.T, secret string, tenantID, role, issuer string, exp time.Time) string {
	t.Helper()
	claims := AuthClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "11111111-1111-1111-1111-111111111112",
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-1 * time.Minute)),
		},
		Subject:  "11111111-1111-1111-1111-111111111112",
		TenantID: tenantID,
		Role:     role,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(secret))
	require.NoError(t, err)
	return signed
}

func TestAuth_RejectsTamperedJWTSignature(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	srv := NewServer(nil)
	valid := signTestHS256JWT(t, "super-secret-prod-hmac-key-32bytes!", "11111111-1111-1111-1111-111111111111", "OWNER", "pfm-auth", time.Now().Add(time.Hour))
	// Tamper signature byte
	tampered := valid[:len(valid)-4] + "XXXX"

	req := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	req.Header.Set("Authorization", "Bearer "+tampered)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestAuth_RejectsUnsignedAlgNoneJWT(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payBytes, _ := json.Marshal(map[string]any{
		"sub":       "11111111-1111-1111-1111-111111111112",
		"tenant_id": "11111111-1111-1111-1111-111111111111",
		"role":      "OWNER",
		"exp":       time.Now().Add(time.Hour).Unix(),
	})
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	unsigned := hdr + "." + pay + "."

	srv := NewServer(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	req.Header.Set("Authorization", "Bearer "+unsigned)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestAuth_RejectsExpiredJWT(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	expired := signTestHS256JWT(t, "super-secret-prod-hmac-key-32bytes!", "11111111-1111-1111-1111-111111111111", "OWNER", "pfm-auth", time.Now().Add(-5*time.Minute))

	srv := NewServer(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	req.Header.Set("Authorization", "Bearer "+expired)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestAuth_RejectsXTenantIDSpoofingAgainstVerifiedJWT(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	validTenantA := signTestHS256JWT(t, "super-secret-prod-hmac-key-32bytes!", "11111111-1111-1111-1111-111111111111", "OWNER", "pfm-auth", time.Now().Add(time.Hour))

	srv := NewServer(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	req.Header.Set("Authorization", "Bearer "+validTenantA)
	// Attacker attempts cross-tenant spoofing via X-Tenant-ID header
	req.Header.Set("X-Tenant-ID", "22222222-2222-2222-2222-222222222222")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusForbidden, rr.Code)
}

func TestAuth_RejectsHeaderFallbackWhenJWTMissingTenantClaim(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	noTenantJWT := signTestHS256JWT(t, "super-secret-prod-hmac-key-32bytes!", "", "OWNER", "pfm-auth", time.Now().Add(time.Hour))

	srv := NewServer(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	req.Header.Set("Authorization", "Bearer "+noTenantJWT)
	// Header must NOT fill missing tenant_id claim from JWT
	req.Header.Set("X-Tenant-ID", "22222222-2222-2222-2222-222222222222")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestAuth_AcceptsValidSignedJWTAndExtractsTenantExclusivelyFromClaims(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	valid := signTestHS256JWT(t, "super-secret-prod-hmac-key-32bytes!", "11111111-1111-1111-1111-111111111111", "OWNER", "pfm-auth", time.Now().Add(time.Hour))

	srv := NewServer(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	req.Header.Set("Authorization", "Bearer "+valid)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
}
