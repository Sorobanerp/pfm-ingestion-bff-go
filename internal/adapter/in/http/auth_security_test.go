package http

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

func TestAuth_VerifiesRS256AndES256AndRejectsMissingProdSecret(t *testing.T) {
	// 1. RS256 valid + invalid PEM
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER})

	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_PUBLIC_KEY_PEM", string(rsaPEM))
	t.Setenv("JWT_ISSUER", "pfm-auth")

	claims := AuthClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "pfm-auth",
			Subject:   "11111111-1111-1111-1111-111111111112",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		TenantID: "11111111-1111-1111-1111-111111111111",
		Role:     "OWNER",
	}
	rsTok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(rsaKey)
	require.NoError(t, err)

	srv := NewServer(nil)
	reqRS := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqRS.Header.Set("Authorization", "Bearer "+rsTok)
	rrRS := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrRS, reqRS)
	assert.Equal(t, http.StatusOK, rrRS.Code)

	// 2. ES256 valid
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecPubDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	require.NoError(t, err)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER})
	t.Setenv("JWT_PUBLIC_KEY_PEM", string(ecPEM))

	esTok, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(ecKey)
	require.NoError(t, err)
	reqES := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqES.Header.Set("Authorization", "Bearer "+esTok)
	rrES := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrES, reqES)
	assert.Equal(t, http.StatusOK, rrES.Code)

	// 3. Missing JWT_SECRET in prod rejects HS256
	t.Setenv("JWT_SECRET", "")
	t.Setenv("JWT_PUBLIC_KEY_PEM", "")
	hsTok := signTestHS256JWT(t, "any-key", "11111111-1111-1111-1111-111111111111", "OWNER", "pfm-auth", time.Now().Add(time.Hour))
	reqNoSec := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqNoSec.Header.Set("Authorization", "Bearer "+hsTok)
	rrNoSec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrNoSec, reqNoSec)
	assert.Equal(t, http.StatusUnauthorized, rrNoSec.Code)
}
