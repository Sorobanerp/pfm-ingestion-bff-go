package grpcout

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEastWestGrpcBridgeClient_FetchDashboardSummary(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	// 1. Mock server that returns 200 OK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "tenant-test", r.Header.Get("X-Tenant-ID"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	}))
	defer srv.Close()

	client := NewEastWestGrpcBridgeClient(srv.URL, srv.URL)
	ctx := context.Background()

	// Scope: HOLDER_DANTAS
	resDantas, err := client.FetchDashboardSummary(ctx, "tenant-test", "HOLDER_DANTAS")
	require.NoError(t, err)
	assert.Equal(t, "tenant-test", resDantas["tenantId"])
	assert.Equal(t, "HOLDER_DANTAS", resDantas["scope"])

	// Scope: HOLDER_SPOUSE
	resSpouse, err := client.FetchDashboardSummary(ctx, "tenant-test", "HOLDER_SPOUSE")
	require.NoError(t, err)
	assert.Equal(t, "HOLDER_SPOUSE", resSpouse["scope"])

	// Default scope
	resDefault, err := client.FetchDashboardSummary(ctx, "tenant-test", "ALL")
	require.NoError(t, err)
	assert.Equal(t, "ALL", resDefault["scope"])
}

func TestEastWestGrpcBridgeClient_SimulateContract(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	// Mock forecast server
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"simulated_installments":100,"interest_savings_amount":"5000.0000"}`))
	}))
	defer srv.Close()

	client := NewEastWestGrpcBridgeClient("", srv.URL)
	ctx := context.Background()

	req := ContractSimulateRequest{
		TenantID:                "tenant-1",
		ContractID:              "c-1",
		AmortizationSystem:      "SAC",
		PrepaymentStrategy:      "REDUCE_TERM",
		OutstandingBalance:      "100000.0000",
		RemainingInstallments:   120,
		MonthlyInterestRate:     "0.0100",
		ExtraAmortizationAmount: "10000.0000",
	}

	res, err := client.SimulateContract(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, 100, int(res["simulated_installments"].(float64)))

	// Fallback calculation when server unreachable
	clientFallback := NewEastWestGrpcBridgeClient("", "http://127.0.0.1:59999")
	clientFallback.httpClient.Timeout = 50 * time.Millisecond
	resFallback, err := clientFallback.SimulateContract(ctx, req)
	require.NoError(t, err)
	assert.NotNil(t, resFallback)
	assert.Equal(t, "tenant-1", resFallback["tenant_id"])

	// Invalid outstanding balance
	reqBad := req
	reqBad.OutstandingBalance = "0.0000"
	_, err = clientFallback.SimulateContract(ctx, reqBad)
	assert.Error(t, err)
}

func TestEastWestGrpcBridgeClient_CircuitBreaker(t *testing.T) {
	client := NewEastWestGrpcBridgeClient("", "")
	assert.False(t, client.isCircuitOpen())

	client.recordFailure()
	assert.False(t, client.isCircuitOpen())
	client.recordFailure()
	assert.False(t, client.isCircuitOpen())
	client.recordFailure()

	assert.True(t, client.isCircuitOpen())

	// Cooldown elapsed -> half open
	client.mu.Lock()
	client.openedAt = time.Now().Add(-20 * time.Second)
	client.mu.Unlock()

	assert.False(t, client.isCircuitOpen())

	client.recordSuccess()
	assert.Equal(t, "CLOSED", client.state)
}

func TestEastWestGrpcBridgeClient_CoreLedger500(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srvErr.Close()

	client := NewEastWestGrpcBridgeClient(srvErr.URL, "")
	ctx := context.Background()

	// When Core Ledger returns 500, FetchDashboardSummary propagates the error instead of returning fake mock numbers
	_, err := client.FetchDashboardSummary(ctx, "tenant-err", "ALL")
	require.Error(t, err)
}

func TestSimulateContract_EdgeCasesAnd500(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv500.Close()

	client := NewEastWestGrpcBridgeClient("", srv500.URL)
	ctx := context.Background()

	// 1. Forecast returns 500 (line 155), negative extra amount (line 168), term < 1 (line 172)
	req1 := ContractSimulateRequest{
		OutstandingBalance:      "10000.00",
		RemainingInstallments:   0,        // term < 1
		ExtraAmortizationAmount: "-50.00", // negative extra
		PrepaymentStrategy:      "REDUCE_TERM",
	}
	res1, err := client.SimulateContract(ctx, req1)
	require.NoError(t, err)
	assert.Equal(t, 120, res1["original_installments"])

	// 2. Extra prepayment reduces simTerm < 1 (line 181)
	clientLocal := NewEastWestGrpcBridgeClient("", "")
	req2 := ContractSimulateRequest{
		OutstandingBalance:      "100.00",
		RemainingInstallments:   10,
		ExtraAmortizationAmount: "100.00", // newBalance = 0 -> simTerm < 1
		PrepaymentStrategy:      "REDUCE_TERM",
	}
	res2, err := clientLocal.SimulateContract(ctx, req2)
	require.NoError(t, err)
	assert.Equal(t, 1, res2["simulated_installments"])
}

func TestEastWestGrpcBridgeClient_GobreakerAndIdempotentRetry(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	var attempts int
	srvRetry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tenants":[],"totalCount":0}`))
	}))
	defer srvRetry.Close()

	client := NewEastWestGrpcBridgeClient(srvRetry.URL, "")
	res, err := client.ListTenants(context.Background(), 10, "", "", "")
	require.NoError(t, err)
	assert.Equal(t, float64(0), res["totalCount"])
	assert.Equal(t, 3, attempts)
	assert.Equal(t, "closed", client.CircuitState().String())
}

func TestEastWestGrpcBridgeClient_AllAdminAndProfileMethods(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	}))
	defer srv.Close()

	client := NewEastWestGrpcBridgeClient(srv.URL, "")
	ctx := context.Background()

	_, err := client.ChangeTenantPlan(ctx, "t1", "BUSINESS_PJ")
	require.NoError(t, err)
	_, err = client.UpdateSubscriptionStatus(ctx, "t1", "ACTIVE", "ok")
	require.NoError(t, err)
	_, err = client.GetPlatformMetrics(ctx, "30d")
	require.NoError(t, err)
	_, err = client.GetUserProfile(ctx, "t1", "sub-1")
	require.NoError(t, err)
	_, err = client.UpdateUserProfile(ctx, "t1", "sub-1", "Nome", "PF")
	require.NoError(t, err)
	_, err = client.GetCategoryBudgets(ctx, "t1")
	require.NoError(t, err)
	_, err = client.SetCategoryBudget(ctx, "t1", "ALIMENTACAO", "Alimentação", "1000.0000", 80)
	require.NoError(t, err)
	_, err = client.SetCardPdfPassword(ctx, "t1", "c1", "1234")
	require.NoError(t, err)
	_, err = client.ExportUserData(ctx, "t1", "u1", "JSON")
	require.NoError(t, err)
	_, err = client.RequestCryptoShredding(ctx, "t1", "u1", "EXCLUIR_DEFINITIVAMENTE_MINHA_CONTA", "123456")
	require.NoError(t, err)

	// Also test 400 non-retriable error and open circuit breaker
	srv400 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request"}`))
	}))
	defer srv400.Close()
	c400 := NewEastWestGrpcBridgeClient(srv400.URL, "")
	for i := 0; i < 3; i++ {
		_, err = c400.ChangeTenantPlan(ctx, "t1", "FREE")
		assert.Error(t, err)
	}
	_, err = c400.ChangeTenantPlan(ctx, "t1", "FREE")
	assert.ErrorIs(t, err, ErrEastWestCircuitOpen)
}

func TestEastWestGrpcBridgeClient_BearerForwardingTLSAndLedgerMethods(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	var seenAuth []string
	var seenPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		seenPaths = append(seenPaths, r.URL.Path)
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/pfm.v1.CoreLedgerService/GetTenantFinancialSummary" {
			_, _ = w.Write([]byte(`{"overcommittedAlertTriggered":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	}))
	defer srv.Close()

	client := NewEastWestGrpcBridgeClient(srv.URL, srv.URL).WithServiceToken("svc-jwt-token")
	assert.True(t, client.HasCoreLedger())
	assert.False(t, NewEastWestGrpcBridgeClient("", "").HasCoreLedger())

	// Verify TLS 1.2+ and InsecureSkipVerify=false on transport
	tr, ok := client.httpClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, tr.TLSClientConfig)
	assert.GreaterOrEqual(t, tr.TLSClientConfig.MinVersion, uint16(tls.VersionTLS12))
	assert.False(t, tr.TLSClientConfig.InsecureSkipVerify)

	// Context bearer token overrides service fallback token
	ctxWithUser := WithBearerToken(context.Background(), "user-signed-jwt")
	assert.Equal(t, "user-signed-jwt", BearerTokenFromContext(ctxWithUser))
	assert.Equal(t, "", BearerTokenFromContext(nil))
	assert.Equal(t, "", BearerTokenFromContext(WithBearerToken(context.Background(), "   ")))
	assert.Equal(t, "", formatBearerHeader("  "))
	assert.Equal(t, "Bearer already-prefixed", formatBearerHeader("Bearer already-prefixed"))

	// Env fallback INTERNAL_SERVICE_TOKEN + empty auth header branch
	t.Setenv("EAST_WEST_SERVICE_TOKEN", "")
	t.Setenv("INTERNAL_SERVICE_TOKEN", "internal-svc-tok")
	envClient := NewEastWestGrpcBridgeClient(srv.URL, "")
	assert.Equal(t, "Bearer internal-svc-tok", envClient.resolveOutboundAuthHeader(context.Background()))
	envClient.WithServiceToken("")
	assert.Equal(t, "", envClient.resolveOutboundAuthHeader(context.Background()))

	summary, err := client.FetchDashboardSummary(ctxWithUser, "t1", "OWNER")
	require.NoError(t, err)
	assert.Equal(t, "RED", summary["trafficLight"])
	assert.Equal(t, "core-ledger-rds", summary["source"])

	_, err = client.CreateCreditCard(ctxWithUser, "t1", map[string]any{"last4": "4242"})
	require.NoError(t, err)
	_, err = client.ListCreditCards(ctxWithUser, "t1")
	require.NoError(t, err)
	_, err = client.RecordTransaction(ctxWithUser, "t1", map[string]any{"amount": "10.00"})
	require.NoError(t, err)
	_, err = client.RefundTransaction(ctxWithUser, "t1", "tx-1", "idem-1")
	require.NoError(t, err)
	_, err = client.ListTransactions(ctxWithUser, "t1")
	require.NoError(t, err)
	_, err = client.IngestReceipt(ctxWithUser, "t1", map[string]any{"accessKey": "123"})
	require.NoError(t, err)
	_, err = client.CreateTenant(context.Background(), "t1", "Acme", "owner@acme.com", "", "PRO")
	require.NoError(t, err)

	// SimulateContract also forwards bearer token
	_, err = client.SimulateContract(ctxWithUser, ContractSimulateRequest{
		TenantID:           "t1",
		OutstandingBalance: "10000.00",
	})
	require.NoError(t, err)

	require.GreaterOrEqual(t, len(seenAuth), 9)
	assert.Equal(t, "Bearer user-signed-jwt", seenAuth[0])
	assert.Equal(t, "Bearer svc-jwt-token", seenAuth[7]) // CreateTenant used background ctx -> fallback service token
	assert.Equal(t, "Bearer user-signed-jwt", seenAuth[8])

	// Verify UpstreamHTTPError formatting
	upErr := &UpstreamHTTPError{StatusCode: http.StatusConflict, Message: "duplicate"}
	assert.Contains(t, upErr.Error(), "409")
	assert.Contains(t, upErr.Error(), "duplicate")
}

func TestEastWestGrpcBridgeClient_ProdSecurityAndQuota(t *testing.T) {
	t.Setenv("APP_ENV", "prod")

	// 1. Plain HTTP rejected in prod
	insecureClient := NewEastWestGrpcBridgeClient("http://core-ledger.internal:8082", "")
	_, err := insecureClient.ListCreditCards(WithBearerToken(context.Background(), "tok"), "t1")
	assert.ErrorIs(t, err, ErrInsecureEastWestTransport)

	// 2. HTTPS without auth credential rejected fail-closed in prod
	quotaStatus := http.StatusOK
	quotaBody := `{"allowed":true,"subscriptionStatus":"ACTIVE"}`
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(quotaStatus)
		_, _ = w.Write([]byte(quotaBody))
	}))
	defer tlsSrv.Close()

	tlsClient := NewEastWestGrpcBridgeClient(tlsSrv.URL, "").WithHTTPClient(tlsSrv.Client()).WithServiceToken("")
	_, err = tlsClient.ListCreditCards(context.Background(), "t1")
	assert.ErrorIs(t, err, ErrMissingEastWestAuth)

	// 3. Tenant context mismatch rejected
	ctxMismatch := WithAuthenticatedTenant(WithBearerToken(context.Background(), "signed-jwt"), "tenant-a")
	_, err = tlsClient.ListCreditCards(ctxMismatch, "tenant-b")
	assert.ErrorIs(t, err, ErrTenantContextMismatch)

	// 4. Quota reservation: ACTIVE allowed, 402 inactive, 429 quota exceeded
	ctxOK := WithAuthenticatedTenant(WithBearerToken(context.Background(), "signed-jwt"), "tenant-a")
	require.NoError(t, tlsClient.ReserveMonthlyStatementQuota(ctxOK, "tenant-a"))

	quotaStatus = http.StatusPaymentRequired
	quotaBody = `{"error":"subscription suspended"}`
	err = tlsClient.ReserveMonthlyStatementQuota(ctxOK, "tenant-a")
	assert.Error(t, err)

	quotaStatus = http.StatusTooManyRequests
	quotaBody = `{"error":"monthly limit reached"}`
	err = tlsClient.ReserveMonthlyStatementQuota(ctxOK, "tenant-a")
	assert.Error(t, err)
}
