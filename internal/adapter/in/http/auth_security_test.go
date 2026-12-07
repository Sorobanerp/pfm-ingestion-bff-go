package http

import (
	"bytes"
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

	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/out/grpc"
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

	// 4. Invalid RSA & ECDSA PEMs fail closed
	t.Setenv("JWT_PUBLIC_KEY_PEM", "not-a-valid-pem")
	reqBadRS := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqBadRS.Header.Set("Authorization", "Bearer "+rsTok)
	rrBadRS := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrBadRS, reqBadRS)
	assert.Equal(t, http.StatusUnauthorized, rrBadRS.Code)

	reqBadES := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqBadES.Header.Set("Authorization", "Bearer "+esTok)
	rrBadES := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrBadES, reqBadES)
	assert.Equal(t, http.StatusUnauthorized, rrBadES.Code)

	// 5. Missing PEM fails closed for RS256 and ES256
	t.Setenv("JWT_PUBLIC_KEY_PEM", "")
	reqNoRS := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqNoRS.Header.Set("Authorization", "Bearer "+rsTok)
	rrNoRS := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrNoRS, reqNoRS)
	assert.Equal(t, http.StatusUnauthorized, rrNoRS.Code)

	reqNoES := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqNoES.Header.Set("Authorization", "Bearer "+esTok)
	rrNoES := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrNoES, reqNoES)
	assert.Equal(t, http.StatusUnauthorized, rrNoES.Code)
}

func TestAuth_ValidatesAudienceIssuerAndRejectsUnexpectedAlg(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")
	t.Setenv("JWT_AUDIENCE", "pfm-bff")

	srv := NewServer(nil)

	// Valid aud + iss succeeds
	validClaims := AuthClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "pfm-auth",
			Audience:  jwt.ClaimStrings{"pfm-bff"},
			Subject:   "11111111-1111-1111-1111-111111111112",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		TenantID: "11111111-1111-1111-1111-111111111111",
		Roles:    []string{"OWNER"},
	}
	validTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims).SignedString([]byte("super-secret-prod-hmac-key-32bytes!"))
	require.NoError(t, err)

	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqOK.Header.Set("Authorization", "Bearer "+validTok)
	rrOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrOK, reqOK)
	assert.Equal(t, http.StatusOK, rrOK.Code)

	// Wrong audience rejected (401)
	wrongAudClaims := validClaims
	wrongAudClaims.Audience = jwt.ClaimStrings{"other-service"}
	wrongAudTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, wrongAudClaims).SignedString([]byte("super-secret-prod-hmac-key-32bytes!"))
	require.NoError(t, err)
	reqBadAud := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqBadAud.Header.Set("Authorization", "Bearer "+wrongAudTok)
	rrBadAud := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrBadAud, reqBadAud)
	assert.Equal(t, http.StatusUnauthorized, rrBadAud.Code)

	// Unexpected alg (HS384) rejected (401)
	hs384Tok, err := jwt.NewWithClaims(jwt.SigningMethodHS384, validClaims).SignedString([]byte("super-secret-prod-hmac-key-32bytes!"))
	require.NoError(t, err)
	reqHS384 := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqHS384.Header.Set("Authorization", "Bearer "+hs384Tok)
	rrHS384 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrHS384, reqHS384)
	assert.Equal(t, http.StatusUnauthorized, rrHS384.Code)

	// Direct defense-in-depth check on resolveJWTVerificationKey for alg=none
	_, noneErr := resolveJWTVerificationKey(&jwt.Token{Method: jwt.SigningMethodNone})
	assert.Error(t, noneErr)

	// Missing Authorization header in prod rejected (401)
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqNoAuth.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
	rrNoAuth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrNoAuth, reqNoAuth)
	assert.Equal(t, http.StatusUnauthorized, rrNoAuth.Code)

	// Non-bearer or empty bearer rejected (401)
	reqBasic := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqBasic.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	rrBasic := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrBasic, reqBasic)
	assert.Equal(t, http.StatusUnauthorized, rrBasic.Code)

	reqEmptyBearer := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqEmptyBearer.Header.Set("Authorization", "Bearer   ")
	rrEmptyBearer := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrEmptyBearer, reqEmptyBearer)
	assert.Equal(t, http.StatusUnauthorized, rrEmptyBearer.Code)

	// Non-JWT opaque dev token rejected in prod (401)
	reqDevTok := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqDevTok.Header.Set("Authorization", "Bearer dev-token-tenant-a")
	rrDevTok := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrDevTok, reqDevTok)
	assert.Equal(t, http.StatusUnauthorized, rrDevTok.Code)
}

func TestAuth_ProfileEndpointAntiSpoofingAndOutboundBearerForwarding(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	var capturedAuth string
	var capturedTenant string
	coreMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		capturedTenant = r.Header.Get("X-Tenant-ID")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"displayName":"Titular PF","holderType":"PF"}`))
	}))
	defer coreMock.Close()

	srv := NewServer(nil).WithEastWestClient(grpcout.NewEastWestGrpcBridgeClient(coreMock.URL, "").WithHTTPClient(coreMock.Client()))
	validTok := signTestHS256JWT(t, "super-secret-prod-hmac-key-32bytes!", "11111111-1111-1111-1111-111111111111", "OWNER", "pfm-auth", time.Now().Add(time.Hour))

	// Cross-tenant X-Tenant-ID spoofing on /api/v1/profile returns 403 Forbidden
	reqSpoof := httptest.NewRequest(http.MethodGet, "/api/v1/profile", nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+validTok)
	reqSpoof.Header.Set("X-Tenant-ID", "22222222-2222-2222-2222-222222222222")
	rrSpoof := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrSpoof, reqSpoof)
	assert.Equal(t, http.StatusForbidden, rrSpoof.Code)

	// Valid request forwards signed Bearer token and verified tenant_id to Core Ledger
	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/profile", nil)
	reqOK.Header.Set("Authorization", "Bearer "+validTok)
	rrOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrOK, reqOK)
	assert.Equal(t, http.StatusOK, rrOK.Code)
	assert.Equal(t, "Bearer "+validTok, capturedAuth)
	assert.Equal(t, "11111111-1111-1111-1111-111111111111", capturedTenant)
}

func TestResolveCORSOrigin_ProdAndAllowedOrigins(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("ALLOWED_ORIGINS", "")
	reqNoOrigin := httptest.NewRequest(http.MethodGet, "/health", nil)
	origin, creds := resolveCORSOrigin(reqNoOrigin)
	assert.Equal(t, "https://pfmpulse.com.br", origin)
	assert.False(t, creds)

	reqWithOrigin := httptest.NewRequest(http.MethodGet, "/health", nil)
	reqWithOrigin.Header.Set("Origin", "https://app.pfmpulse.com.br")
	origin, creds = resolveCORSOrigin(reqWithOrigin)
	assert.Equal(t, "https://app.pfmpulse.com.br", origin)
	assert.False(t, creds)

	t.Setenv("ALLOWED_ORIGINS", "https://app.pfmpulse.com.br,https://admin.pfmpulse.com.br")
	origin, creds = resolveCORSOrigin(reqWithOrigin)
	assert.Equal(t, "https://app.pfmpulse.com.br", origin)
	assert.True(t, creds)

	t.Setenv("ALLOWED_ORIGINS", "*")
	origin, creds = resolveCORSOrigin(reqNoOrigin)
	assert.Equal(t, "https://pfmpulse.com.br", origin)
	assert.False(t, creds)
}

func TestServer_CoreLedgerUpstreamProxyEndpoints(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	returnErr := false
	coreMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if returnErr {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"duplicate resource"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/pfm.v1.CoreLedgerService/CreateCreditCard":
			_, _ = w.Write([]byte(`{"cardId":"card-1","last4":"4242"}`))
		case "/pfm.v1.CoreLedgerService/ListCreditCards":
			_, _ = w.Write([]byte(`{"cards":[{"cardId":"card-1"}]}`))
		case "/pfm.v1.CoreLedgerService/ListTransactions":
			_, _ = w.Write([]byte(`{"transactions":[{"id":"tx-1"}]}`))
		case "/pfm.v1.CoreLedgerService/RefundTransaction":
			_, _ = w.Write([]byte(`{"status":"REFUNDED"}`))
		case "/pfm.v1.CoreLedgerService/IngestReceipt":
			_, _ = w.Write([]byte(`{"itemsIngested":1,"inflationAlerts":[]}`))
		default:
			_, _ = w.Write([]byte(`{"status":"OK"}`))
		}
	}))
	defer coreMock.Close()

	srv := NewServer(nil).WithEastWestClient(grpcout.NewEastWestGrpcBridgeClient(coreMock.URL, "").WithHTTPClient(coreMock.Client()))
	validTok := signTestHS256JWT(t, "super-secret-prod-hmac-key-32bytes!", "11111111-1111-1111-1111-111111111111", "OWNER", "pfm-auth", time.Now().Add(time.Hour))

	doReq := func(method, path string, body string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+validTok)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, r)
		return rr
	}

	// Happy paths via Core Ledger upstream
	assert.Equal(t, http.StatusCreated, doReq(http.MethodPost, "/api/v1/cards", `{"issuer":"ITAU","last4":"4242","credit_limit":"5000.00","closing_day":10,"due_day":17}`).Code)
	assert.Equal(t, http.StatusOK, doReq(http.MethodGet, "/api/v1/cards", "").Code)
	assert.Equal(t, http.StatusOK, doReq(http.MethodGet, "/api/v1/transactions", "").Code)
	assert.Equal(t, http.StatusCreated, doReq(http.MethodPost, "/api/v1/transactions/tx-1/refund", `{"idempotency_key":"idem-1"}`).Code)
	assert.Equal(t, http.StatusOK, doReq(http.MethodPost, "/api/v1/receipts/nfce", `{"access_key":"12345678901234567890123456789012345678901234","merchant_name":"Mercado","total_amount":"50.00","items":[{"ean":"789","description":"Cafe","quantity":"1","unit_price":"50.00"}]}`).Code)

	// Upstream 409 propagated via writeUpstreamError (first 3 trip circuit breaker -> subsequent 502)
	returnErr = true
	assert.Equal(t, http.StatusConflict, doReq(http.MethodPost, "/api/v1/cards", `{"issuer":"ITAU","last4":"4242","credit_limit":"5000.00","closing_day":10,"due_day":17}`).Code)
	assert.Equal(t, http.StatusConflict, doReq(http.MethodGet, "/api/v1/cards", "").Code)
	assert.Equal(t, http.StatusConflict, doReq(http.MethodGet, "/api/v1/transactions", "").Code)
	assert.Equal(t, http.StatusBadGateway, doReq(http.MethodPost, "/api/v1/transactions/tx-1/refund", `{"idempotency_key":"idem-1"}`).Code)
	assert.Equal(t, http.StatusBadGateway, doReq(http.MethodPost, "/api/v1/receipts/nfce", `{"access_key":"12345678901234567890123456789012345678901234","merchant_name":"Mercado","total_amount":"50.00"}`).Code)
}
