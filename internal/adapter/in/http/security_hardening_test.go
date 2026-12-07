package http

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/application/port/in"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/domain"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/observability"
	"github.com/golang-jwt/jwt/v5"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubQuotaIngestUseCase struct {
	err error
}

func (s *stubQuotaIngestUseCase) IngestStatement(_ context.Context, _ in.UploadStatementCommand) (*in.UploadStatementResult, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &in.UploadStatementResult{StatementID: "stmt-1"}, nil
}

func TestSecurity_EmptyAppEnvFailsClosedAndIsolatesLocalHeaders(t *testing.T) {
	t.Setenv("APP_ENV", "")
	assert.False(t, isLocalDevEnvironment())

	srv := NewServer(nil)

	// X-User-Role / X-Tenant-ID without Bearer JWT must fail closed (401) when APP_ENV is empty
	reqAdmin := httptest.NewRequest(http.MethodGet, "/api/v1/admin/tenants", nil)
	reqAdmin.Header.Set("X-User-Role", "PLATFORM_ADMIN")
	rrAdmin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrAdmin, reqAdmin)
	assert.Equal(t, http.StatusUnauthorized, rrAdmin.Code)

	reqCards := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	reqCards.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
	rrCards := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrCards, reqCards)
	assert.Equal(t, http.StatusUnauthorized, rrCards.Code)

	// Dev token endpoint must be forbidden (403) when APP_ENV is empty
	reqDevTok := httptest.NewRequest(http.MethodPost, "/api/v1/auth/dev-token", bytes.NewBufferString(`{}`))
	rrDevTok := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrDevTok, reqDevTok)
	assert.Equal(t, http.StatusForbidden, rrDevTok.Code)
}

func TestSecurity_RejectsFutureNotBeforeJWT(t *testing.T) {
	t.Setenv("APP_ENV", "prod")
	t.Setenv("JWT_SECRET", "super-secret-prod-hmac-key-32bytes!")
	t.Setenv("JWT_ISSUER", "pfm-auth")

	claims := AuthClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "pfm-auth",
			Subject:   "11111111-1111-1111-1111-111111111112",
			NotBefore: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
		},
		TenantID: "11111111-1111-1111-1111-111111111111",
		Role:     "OWNER",
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("super-secret-prod-hmac-key-32bytes!"))
	require.NoError(t, err)

	srv := NewServer(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cards", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestSecurity_BoundedRateLimiterEvictionAndGlobalCap(t *testing.T) {
	now := time.Now()
	rl := NewBoundedTenantRateLimiter(2, 4, 2, time.Minute)
	rl.nowFn = func() time.Time { return now }

	assert.True(t, rl.Allow("t1"))
	assert.True(t, rl.Allow("t2"))
	assert.Equal(t, 2, rl.Len())

	// Adding 3rd key evicts oldest so capacity never exceeds maxEntries=2
	assert.True(t, rl.Allow("t3"))
	assert.LessOrEqual(t, rl.Len(), 2)

	// 4th request hits global cap=4, 5th is rejected
	assert.True(t, rl.Allow("t3"))
	assert.False(t, rl.Allow("t4"))

	// Advance time past window -> expired entries evicted and global count reset
	now = now.Add(2 * time.Minute)
	assert.True(t, rl.Allow("t5"))
	assert.Equal(t, 1, rl.Len())
}

func TestSecurity_PerCardDebitRefundAndDuplicateRefundRejection(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	tenantID := "55555555-5555-4555-8555-555555555555"

	localTxMu.Lock()
	delete(localTxStore, tenantID)
	delete(localCardStore, tenantID)
	localTxMu.Unlock()

	srv := NewServer(nil)
	h := srv.Handler()

	// Create Card A and Card B for same tenant
	createCard := func(last4 string) LocalCardDTO {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/cards", bytes.NewBufferString(`{"issuer":"ITAU","last4":"`+last4+`","credit_limit":"1000.00"}`))
		req.Header.Set("X-Tenant-ID", tenantID)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		require.Equal(t, http.StatusCreated, rr.Code)
		var c LocalCardDTO
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &c))
		return c
	}
	cardA := createCard("1111")
	cardB := createCard("2222")

	// Debit ONLY Card A by 200.00
	reqTx := httptest.NewRequest(http.MethodPost, "/api/v1/transactions", bytes.NewBufferString(`{"card_id":"`+cardA.CardID+`","description":"Compra A","amount":"200.00"}`))
	reqTx.Header.Set("X-Tenant-ID", tenantID)
	rrTx := httptest.NewRecorder()
	h.ServeHTTP(rrTx, reqTx)
	require.Equal(t, http.StatusCreated, rrTx.Code)
	var tx LocalTransactionDTO
	require.NoError(t, json.Unmarshal(rrTx.Body.Bytes(), &tx))

	localTxMu.RLock()
	cards := localCardStore[tenantID]
	localTxMu.RUnlock()
	assert.Equal(t, "800.00", cards[0].AvailableLimit)  // Card A debited
	assert.Equal(t, "1000.00", cards[1].AvailableLimit) // Card B untouched!

	// Refund tx -> credits ONLY Card A back to 1000.00
	reqRef := httptest.NewRequest(http.MethodPost, "/api/v1/transactions/"+tx.ID+"/refund", nil)
	reqRef.Header.Set("X-Tenant-ID", tenantID)
	rrRef := httptest.NewRecorder()
	h.ServeHTTP(rrRef, reqRef)
	require.Equal(t, http.StatusCreated, rrRef.Code)
	var refundTx LocalTransactionDTO
	require.NoError(t, json.Unmarshal(rrRef.Body.Bytes(), &refundTx))

	localTxMu.RLock()
	cards = localCardStore[tenantID]
	localTxMu.RUnlock()
	assert.Equal(t, "1000.00", cards[0].AvailableLimit)
	assert.Equal(t, "1000.00", cards[1].AvailableLimit)

	// Duplicate refund on same original tx -> 409 Conflict
	reqDup := httptest.NewRequest(http.MethodPost, "/api/v1/transactions/"+tx.ID+"/refund", nil)
	reqDup.Header.Set("X-Tenant-ID", tenantID)
	rrDup := httptest.NewRecorder()
	h.ServeHTTP(rrDup, reqDup)
	assert.Equal(t, http.StatusConflict, rrDup.Code)

	// Refund on REFUND_CREDIT -> 422 Unprocessable Entity
	reqRefOnRef := httptest.NewRequest(http.MethodPost, "/api/v1/transactions/"+refundTx.ID+"/refund", nil)
	reqRefOnRef.Header.Set("X-Tenant-ID", tenantID)
	rrRefOnRef := httptest.NewRecorder()
	h.ServeHTTP(rrRefOnRef, reqRefOnRef)
	assert.Equal(t, http.StatusUnprocessableEntity, rrRefOnRef.Code)
	_ = cardB
}

func TestSecurity_StatementUploadRequiresPDFSignatureAndQuotaMapping(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	tenantID := "66666666-6666-4666-8666-666666666666"

	// Non-PDF payload -> 415 Unsupported Media Type
	srvOK := NewServer(&stubQuotaIngestUseCase{})
	reqNonPDF := httptest.NewRequest(http.MethodPost, "/api/v1/statements/upload", bytes.NewBufferString("plain text not pdf"))
	reqNonPDF.Header.Set("X-Tenant-ID", tenantID)
	rrNonPDF := httptest.NewRecorder()
	srvOK.Handler().ServeHTTP(rrNonPDF, reqNonPDF)
	assert.Equal(t, http.StatusUnsupportedMediaType, rrNonPDF.Code)

	// Inactive subscription -> 402 Payment Required
	srvSub := NewServer(&stubQuotaIngestUseCase{err: domain.ErrSubscriptionInactive})
	reqSub := httptest.NewRequest(http.MethodPost, "/api/v1/statements/upload", bytes.NewBufferString("%PDF-1.4\nbody"))
	reqSub.Header.Set("X-Tenant-ID", tenantID)
	rrSub := httptest.NewRecorder()
	srvSub.Handler().ServeHTTP(rrSub, reqSub)
	assert.Equal(t, http.StatusPaymentRequired, rrSub.Code)

	// Quota exceeded -> 429 Too Many Requests
	srvQuota := NewServer(&stubQuotaIngestUseCase{err: domain.ErrQuotaExceeded})
	reqQuota := httptest.NewRequest(http.MethodPost, "/api/v1/statements/upload", bytes.NewBufferString("%PDF-1.4\nbody"))
	reqQuota.Header.Set("X-Tenant-ID", tenantID)
	rrQuota := httptest.NewRecorder()
	srvQuota.Handler().ServeHTTP(rrQuota, reqQuota)
	assert.Equal(t, http.StatusTooManyRequests, rrQuota.Code)
}

func TestSecurity_LGPDMaskingCoversPIIAndFinancialData(t *testing.T) {
	raw := `{"email":"alice@example.com","cnpj":"12.345.678/0001-99","amount":"9500.00","Authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"}`
	masked := observability.MaskSensitivePII(raw)
	assert.NotContains(t, masked, "alice@example.com")
	assert.NotContains(t, masked, "12.345.678/0001-99")
	assert.NotContains(t, masked, "9500.00")
	assert.NotContains(t, masked, "eyJhbGciOiJIUzI1NiJ9")
}

func TestSecurity_BoundedNfceAndEanTTLCaches(t *testing.T) {
	localTxMu.Lock()
	defer localTxMu.Unlock()

	now := time.Now()
	putLocalNfceKeyLocked("ttl-test-key", now)
	assert.True(t, hasLocalNfceKeyLocked("ttl-test-key", now))
	assert.False(t, hasLocalNfceKeyLocked("ttl-test-key", now.Add(localNfceCacheTTL+time.Minute)))

	putLocalEanPriceLocked("ttl-ean-key", decimal.RequireFromString("12.50"), now)
	v, ok := getLocalEanPriceLocked("ttl-ean-key", now)
	assert.True(t, ok)
	assert.Equal(t, "12.50", v.StringFixed(2))
	_, okExpired := getLocalEanPriceLocked("ttl-ean-key", now.Add(localNfceCacheTTL+time.Minute))
	assert.False(t, okExpired)

	// Capacity eviction path for both bounded caches
	origNfce := localNfceKeys
	origEan := localEanHistory
	defer func() {
		localNfceKeys = origNfce
		localEanHistory = origEan
	}()
	localNfceKeys = make(map[string]ttlTimestampEntry, maxLocalNfceCacheEntries)
	localEanHistory = make(map[string]ttlDecimalEntry, maxLocalEanCacheEntries)
	for i := 0; i < maxLocalNfceCacheEntries; i++ {
		k := "k-" + time.Duration(i).String()
		localNfceKeys[k] = ttlTimestampEntry{expiresAt: now.Add(time.Duration(i+1) * time.Second)}
		localEanHistory[k] = ttlDecimalEntry{value: decimal.NewFromInt(int64(i)), expiresAt: now.Add(time.Duration(i+1) * time.Second)}
	}
	putLocalNfceKeyLocked("overflow-key", now)
	assert.LessOrEqual(t, len(localNfceKeys), maxLocalNfceCacheEntries)
	putLocalEanPriceLocked("overflow-ean", decimal.NewFromInt(99), now)
	assert.LessOrEqual(t, len(localEanHistory), maxLocalEanCacheEntries)
}
