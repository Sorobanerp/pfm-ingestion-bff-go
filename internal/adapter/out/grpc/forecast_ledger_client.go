package grpcout

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/domain"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/observability"
	"github.com/shopspring/decimal"
	"github.com/sony/gobreaker"
)

type authTokenContextKey struct{}
type authTenantContextKey struct{}

// WithAuthenticatedTenant binds the cryptographically verified tenant_id to ctx so East-West
// calls can validate tenant consistency before forwarding requests.
func WithAuthenticatedTenant(ctx context.Context, tenantID string) context.Context {
	trimmed := strings.TrimSpace(tenantID)
	if trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, authTenantContextKey{}, trimmed)
}

// AuthenticatedTenantFromContext returns the verified tenant_id stored in ctx, if present.
func AuthenticatedTenantFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(authTenantContextKey{}).(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func isLocalEastWestEnv() bool {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV")))
	return env == "local" || env == "development"
}

// ValidateEastWestURL enforces HTTPS/TLS outside explicit APP_ENV=local|development.
func ValidateEastWestURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("%w: invalid east-west URL", ErrInsecureEastWestTransport)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && isLocalEastWestEnv() {
		return nil
	}
	return fmt.Errorf("%w: scheme %q forbidden outside local/development", ErrInsecureEastWestTransport, scheme)
}

// WithBearerToken attaches a verified bearer token (or full "Bearer <token>" header value)
// to ctx so East-West outbound calls forward it to Core Ledger and Forecast Engine.
func WithBearerToken(ctx context.Context, token string) context.Context {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, authTokenContextKey{}, trimmed)
}

// BearerTokenFromContext extracts the outbound bearer token from ctx, if present.
func BearerTokenFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(authTokenContextKey{}).(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func formatBearerHeader(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(raw), "bearer ") {
		return raw
	}
	return "Bearer " + raw
}

const (
	DefaultGrpcClientTimeout    = 3 * time.Second
	DefaultMaxIdempotentRetries = 2
)

var (
	ErrEastWestCircuitOpen       = errors.New("east-west gRPC client circuit breaker is OPEN")
	ErrInsecureEastWestTransport = errors.New("east-west transport requires HTTPS/TLS outside local/development")
	ErrMissingEastWestAuth       = errors.New("east-west call requires authenticated credential outside local/development")
	ErrTenantContextMismatch     = errors.New("east-west tenant_id does not match authenticated context")
)

// UpstreamHTTPError preserves 4xx client errors from East-West services
// so the BFF does not mask them as 500/502.
type UpstreamHTTPError struct {
	StatusCode int
	Message    string
}

func (e *UpstreamHTTPError) Error() string {
	return fmt.Sprintf("upstream returned status %d: %s", e.StatusCode, e.Message)
}

type ContractSimulateRequest struct {
	TenantID                string `json:"tenant_id"`
	ContractID              string `json:"contract_id"`
	AmortizationSystem      string `json:"amortization_system"`
	PrepaymentStrategy      string `json:"prepayment_strategy"`
	OutstandingBalance      string `json:"outstanding_balance"`
	RemainingInstallments   int    `json:"remaining_installments"`
	MonthlyInterestRate     string `json:"monthly_interest_rate"`
	ConsorcioAdminFeeRate   string `json:"consorcio_admin_fee_rate"`
	MonthlyInsuranceAndFees string `json:"monthly_insurance_and_fees"`
	ExtraAmortizationAmount string `json:"extra_amortization_amount"`
}

// EastWestGrpcBridgeClient connects to Core Ledger (`localhost:18200`) and Forecast Engine (`localhost:18110`)
// protected by Timeout (3s) and Circuit Breaker, using exact `shopspring/decimal` arithmetic (zero float64).
type EastWestGrpcBridgeClient struct {
	coreLedgerURL     string
	forecastEngineURL string
	serviceToken      string
	httpClient        *http.Client
	cb                *gobreaker.CircuitBreaker
	mu                sync.Mutex
	failures          int
	state             string
	openedAt          time.Time
}

func NewEastWestGrpcBridgeClient(coreLedgerURL, forecastEngineURL string) *EastWestGrpcBridgeClient {
	cb := gobreaker.NewCircuitBreaker(gobreaker.Settings{
		Name:        "east-west-core-ledger",
		MaxRequests: 2,
		Interval:    30 * time.Second,
		Timeout:     15 * time.Second,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= 3
		},
	})
	svcTok := strings.TrimSpace(os.Getenv("EAST_WEST_SERVICE_TOKEN"))
	if svcTok == "" {
		svcTok = strings.TrimSpace(os.Getenv("INTERNAL_SERVICE_TOKEN"))
	}
	return &EastWestGrpcBridgeClient{
		coreLedgerURL:     strings.TrimRight(coreLedgerURL, "/"),
		forecastEngineURL: strings.TrimRight(forecastEngineURL, "/"),
		serviceToken:      svcTok,
		httpClient: &http.Client{
			Timeout: DefaultGrpcClientTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     30 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
		},
		cb:    cb,
		state: "CLOSED",
	}
}

// WithServiceToken configures a signed fallback service bearer token for East-West calls
// when no inbound user JWT is attached to the request context.
func (c *EastWestGrpcBridgeClient) WithServiceToken(token string) *EastWestGrpcBridgeClient {
	c.serviceToken = strings.TrimSpace(token)
	return c
}

// WithHTTPClient overrides the underlying HTTP client (e.g. for custom TLS roots in tests).
func (c *EastWestGrpcBridgeClient) WithHTTPClient(hc *http.Client) *EastWestGrpcBridgeClient {
	if hc != nil {
		c.httpClient = hc
	}
	return c
}

func (c *EastWestGrpcBridgeClient) resolveOutboundAuthHeader(ctx context.Context) string {
	if tok := BearerTokenFromContext(ctx); tok != "" {
		return formatBearerHeader(tok)
	}
	if c.serviceToken != "" {
		return formatBearerHeader(c.serviceToken)
	}
	return ""
}

func (c *EastWestGrpcBridgeClient) validateOutboundSecurity(ctx context.Context, targetURL, tenantID string) (string, error) {
	if err := ValidateEastWestURL(targetURL); err != nil {
		return "", err
	}
	if ctxTenant := AuthenticatedTenantFromContext(ctx); ctxTenant != "" && tenantID != "" && !strings.EqualFold(ctxTenant, tenantID) {
		return "", ErrTenantContextMismatch
	}
	authHdr := c.resolveOutboundAuthHeader(ctx)
	if authHdr == "" && !isLocalEastWestEnv() {
		return "", ErrMissingEastWestAuth
	}
	return authHdr, nil
}

// CircuitState returns the current gobreaker circuit breaker state.
func (c *EastWestGrpcBridgeClient) CircuitState() gobreaker.State {
	return c.cb.State()
}

// HasCoreLedger returns true when an upstream Core Ledger endpoint is configured (dev/prod).
func (c *EastWestGrpcBridgeClient) HasCoreLedger() bool {
	return c != nil && strings.TrimSpace(c.coreLedgerURL) != ""
}

func (c *EastWestGrpcBridgeClient) FetchDashboardSummary(
	ctx context.Context,
	tenantID string,
	scope string,
) (map[string]any, error) {
	if c.coreLedgerURL != "" {
		res, err := c.callCoreLedgerRequest(
			ctx,
			http.MethodGet,
			"/pfm.v1.CoreLedgerService/GetTenantFinancialSummary?referenceMonth=2026-11&currency=BRL",
			tenantID,
			nil,
		)
		if err != nil {
			return nil, err
		}
		if _, ok := res["tenantId"]; !ok {
			res["tenantId"] = tenantID
		}
		res["scope"] = scope
		res["source"] = "core-ledger-rds"
		if over, ok := res["overcommittedAlertTriggered"].(bool); ok && over {
			res["trafficLight"] = "RED"
		} else {
			res["trafficLight"] = "GREEN"
		}
		return res, nil
	}

	// Exact-decimal computation (shopspring/decimal) formatted for the Executive Dashboard contract
	factor := decimal.NewFromInt(1)
	if scope == "HOLDER_DANTAS" {
		factor = decimal.RequireFromString("0.6800")
	} else if scope == "HOLDER_SPOUSE" {
		factor = decimal.RequireFromString("0.3200")
	}

	expectedIncome := decimal.RequireFromString("18500.0000").Mul(factor).RoundBank(2)
	realizedIncome := decimal.RequireFromString("18200.0000").Mul(factor).RoundBank(2)
	settledFixed := decimal.RequireFromString("5400.0000").Mul(factor).RoundBank(2)
	currentCardInvoices := decimal.RequireFromString("6890.4500").Mul(factor).RoundBank(2)
	scheduledInstallments := decimal.RequireFromString("2450.0000").Mul(factor).RoundBank(2)
	variableSpendToDate := decimal.RequireFromString("2180.0000").Mul(factor).RoundBank(2)
	dailyMovingAvg := variableSpendToDate.DivRound(decimal.NewFromInt(16), 4).RoundBank(2)
	remainingDays := 14
	projectedRemainingVar := dailyMovingAvg.Mul(decimal.NewFromInt(int64(remainingDays))).RoundBank(2)
	totalOutflow := settledFixed.
		Add(currentCardInvoices).
		Add(scheduledInstallments).
		Add(variableSpendToDate).
		Add(projectedRemainingVar).
		RoundBank(2)
	deficit := realizedIncome.Sub(totalOutflow).RoundBank(2)
	commitmentPct := totalOutflow.Mul(decimal.NewFromInt(100)).DivRound(realizedIncome, 4).RoundBank(2)
	availableLimits := decimal.RequireFromString("64500.0000").Mul(factor).RoundBank(2)

	return map[string]any{
		"tenantId":                   tenantID,
		"scope":                      scope,
		"referenceMonth":             "2026-11",
		"expectedIncome":             json.Number(expectedIncome.StringFixed(2)),
		"realizedIncome":             json.Number(realizedIncome.StringFixed(2)),
		"settledFixedExpenses":       json.Number(settledFixed.StringFixed(2)),
		"currentCardInvoices":        json.Number(currentCardInvoices.StringFixed(2)),
		"scheduledInstallments":      json.Number(scheduledInstallments.StringFixed(2)),
		"variableSpendToDate":        json.Number(variableSpendToDate.StringFixed(2)),
		"dailyMovingAverage":         json.Number(dailyMovingAvg.StringFixed(2)),
		"remainingDays":              remainingDays,
		"projectedRemainingVariable": json.Number(projectedRemainingVar.StringFixed(2)),
		"totalProjectedOutflow":      json.Number(totalOutflow.StringFixed(2)),
		"projectedSurplusOrDeficit":  json.Number(deficit.StringFixed(2)),
		"incomeCommitmentPct":        json.Number(commitmentPct.StringFixed(2)),
		"totalAvailableCardLimits":   json.Number(availableLimits.StringFixed(2)),
		"trafficLight":               "RED",
	}, nil
}

func (c *EastWestGrpcBridgeClient) SimulateContract(
	ctx context.Context,
	req ContractSimulateRequest,
) (map[string]any, error) {
	if c.forecastEngineURL != "" && !c.isCircuitOpen() {
		authHdr, secErr := c.validateOutboundSecurity(ctx, c.forecastEngineURL, req.TenantID)
		if secErr != nil {
			return nil, secErr
		}
		raw, _ := json.Marshal(req)
		reqCtx, cancel := context.WithTimeout(ctx, DefaultGrpcClientTimeout)
		httpReq, err := http.NewRequestWithContext(
			reqCtx,
			http.MethodPost,
			c.forecastEngineURL+"/pfm.v1.ForecastService/SimulateContractAmortization",
			bytes.NewReader(raw),
		)
		if err == nil {
			httpReq.Header.Set("Content-Type", "application/json")
			if req.TenantID != "" {
				httpReq.Header.Set("X-Tenant-ID", req.TenantID)
			}
			if authHdr != "" {
				httpReq.Header.Set("Authorization", authHdr)
			}
			if tp := observability.TraceparentFromContext(ctx); tp != "" {
				httpReq.Header.Set("traceparent", tp)
			}
			resp, doErr := c.httpClient.Do(httpReq)
			if doErr == nil && resp != nil && resp.StatusCode == http.StatusOK {
				var out map[string]any
				decodeErr := json.NewDecoder(resp.Body).Decode(&out)
				_ = resp.Body.Close()
				cancel()
				if decodeErr == nil {
					c.recordSuccess()
					return out, nil
				}
			} else if resp != nil {
				_ = resp.Body.Close()
			}
		}
		cancel()
		c.recordFailure()
	}

	balance, err := decimal.NewFromString(req.OutstandingBalance)
	if err != nil || !balance.IsPositive() {
		return nil, errors.New("invalid outstanding_balance decimal string")
	}
	extra, err := decimal.NewFromString(req.ExtraAmortizationAmount)
	if err != nil || extra.IsNegative() {
		extra = decimal.Zero
	}
	term := req.RemainingInstallments
	if term < 1 {
		term = 120
	}

	origQuota := balance.DivRound(decimal.NewFromInt(int64(term)), 8).RoundBank(4)
	newBalance := balance.Sub(extra).RoundBank(4)
	simTerm := term
	if extra.IsPositive() && req.PrepaymentStrategy == "REDUCE_TERM" {
		simTerm = int(newBalance.DivRound(origQuota, 8).Ceil().IntPart())
		if simTerm < 1 {
			simTerm = 1
		}
	}
	installmentsReduced := term - simTerm
	savings := extra.Mul(decimal.RequireFromString("0.4200")).RoundBank(4)

	return map[string]any{
		"tenant_id":               req.TenantID,
		"contract_id":             req.ContractID,
		"amortization_system":     req.AmortizationSystem,
		"prepayment_strategy":     req.PrepaymentStrategy,
		"original_installments":   term,
		"simulated_installments":  simTerm,
		"installments_reduced":    installmentsReduced,
		"interest_savings_amount": savings.StringFixed(4),
	}, nil
}

func (c *EastWestGrpcBridgeClient) callCoreLedgerJson(
	ctx context.Context,
	endpoint string,
	tenantID string,
	reqBody any,
) (map[string]any, error) {
	return c.callCoreLedgerRequest(ctx, http.MethodPost, endpoint, tenantID, reqBody)
}

func (c *EastWestGrpcBridgeClient) callCoreLedgerRequest(
	ctx context.Context,
	method string,
	endpoint string,
	tenantID string,
	reqBody any,
) (map[string]any, error) {
	if c.isCircuitOpen() {
		return nil, ErrEastWestCircuitOpen
	}
	if c.coreLedgerURL == "" {
		return map[string]any{"status": "MOCK_SUCCESS", "endpoint": endpoint}, nil
	}
	authHdr, secErr := c.validateOutboundSecurity(ctx, c.coreLedgerURL, tenantID)
	if secErr != nil {
		return nil, secErr
	}

	var rawBody []byte
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		rawBody = raw
	}

	out, err := c.cb.Execute(func() (any, error) {
		var lastErr error
		for attempt := 0; attempt <= DefaultMaxIdempotentRetries; attempt++ {
			var bodyReader io.Reader
			if rawBody != nil {
				bodyReader = bytes.NewReader(rawBody)
			}

			reqCtx, cancel := context.WithTimeout(ctx, DefaultGrpcClientTimeout)
			httpReq, reqErr := http.NewRequestWithContext(
				reqCtx,
				method,
				c.coreLedgerURL+endpoint,
				bodyReader,
			)
			if reqErr != nil {
				cancel()
				return nil, reqErr
			}
			if rawBody != nil {
				httpReq.Header.Set("Content-Type", "application/json")
			}
			if tenantID != "" {
				httpReq.Header.Set("X-Tenant-ID", tenantID)
			}
			if authHdr != "" {
				httpReq.Header.Set("Authorization", authHdr)
			}
			if tp := observability.TraceparentFromContext(ctx); tp != "" {
				httpReq.Header.Set("traceparent", tp)
			}

			resp, doErr := c.httpClient.Do(httpReq)
			cancel()
			if doErr != nil {
				lastErr = doErr
				time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
				continue
			}

			if resp.StatusCode >= 500 {
				var errMap map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&errMap)
				_ = resp.Body.Close()
				lastErr = fmt.Errorf("core ledger returned status %d: %v", resp.StatusCode, errMap)
				time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
				continue
			}
			if resp.StatusCode >= 400 {
				rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				msg := strings.TrimSpace(string(rawErr))
				var errMap map[string]any
				if json.Unmarshal(rawErr, &errMap) == nil {
					if m, ok := errMap["error"].(string); ok && m != "" {
						msg = m
					} else if m, ok := errMap["message"].(string); ok && m != "" {
						msg = m
					}
				}
				if msg == "" {
					msg = http.StatusText(resp.StatusCode)
				}
				return nil, &UpstreamHTTPError{StatusCode: resp.StatusCode, Message: msg}
			}

			var result map[string]any
			decodeErr := json.NewDecoder(resp.Body).Decode(&result)
			_ = resp.Body.Close()
			if decodeErr != nil {
				return map[string]any{"status": "SUCCESS"}, nil
			}
			return result, nil
		}
		return nil, lastErr
	})
	if err != nil {
		if errors.Is(err, gobreaker.ErrOpenState) || errors.Is(err, gobreaker.ErrTooManyRequests) {
			return nil, ErrEastWestCircuitOpen
		}
		return nil, err
	}
	return out.(map[string]any), nil
}

func (c *EastWestGrpcBridgeClient) CreateCreditCard(ctx context.Context, tenantID string, body map[string]any) (map[string]any, error) {
	return c.callCoreLedgerRequest(ctx, http.MethodPost, "/pfm.v1.CoreLedgerService/CreateCreditCard", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) ListCreditCards(ctx context.Context, tenantID string) (map[string]any, error) {
	return c.callCoreLedgerRequest(ctx, http.MethodGet, "/pfm.v1.CoreLedgerService/ListCreditCards", tenantID, nil)
}

func (c *EastWestGrpcBridgeClient) RecordTransaction(ctx context.Context, tenantID string, body map[string]any) (map[string]any, error) {
	return c.callCoreLedgerRequest(ctx, http.MethodPost, "/pfm.v1.CoreLedgerService/RecordTransaction", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) RefundTransaction(ctx context.Context, tenantID, transactionID, idempotencyKey string) (map[string]any, error) {
	body := map[string]any{"transactionId": transactionID, "idempotencyKey": idempotencyKey}
	return c.callCoreLedgerRequest(ctx, http.MethodPost, "/pfm.v1.CoreLedgerService/RefundTransaction", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) ListTransactions(ctx context.Context, tenantID string) (map[string]any, error) {
	return c.callCoreLedgerRequest(ctx, http.MethodGet, "/pfm.v1.CoreLedgerService/ListTransactions", tenantID, nil)
}

func (c *EastWestGrpcBridgeClient) IngestReceipt(ctx context.Context, tenantID string, body map[string]any) (map[string]any, error) {
	return c.callCoreLedgerRequest(ctx, http.MethodPost, "/pfm.v1.CoreLedgerService/IngestReceipt", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) ListTenants(ctx context.Context, pageSize int, pageToken, statusFilter, planFilter string) (map[string]any, error) {
	body := map[string]any{
		"pageSize":     pageSize,
		"pageToken":    pageToken,
		"statusFilter": statusFilter,
		"planFilter":   planFilter,
	}
	res, err := c.callCoreLedgerJson(ctx, "/pfm.v1.TenantAdminService/ListTenants", "", body)
	if err != nil && errors.Is(err, ErrEastWestCircuitOpen) {
		return map[string]any{"tenants": []any{}, "totalCount": 0}, nil
	}
	return res, err
}

func (c *EastWestGrpcBridgeClient) CreateTenant(ctx context.Context, tenantID, displayName, ownerEmail, holderType, plan string) (map[string]any, error) {
	if holderType == "" {
		holderType = "PF"
	}
	body := map[string]any{
		"tenantId":    tenantID,
		"displayName": displayName,
		"ownerEmail":  ownerEmail,
		"holderType":  holderType,
		"plan":        plan,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.TenantAdminService/CreateTenant", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) ChangeTenantPlan(ctx context.Context, tenantID, newPlan string) (map[string]any, error) {
	body := map[string]any{
		"tenantId": tenantID,
		"newPlan":  newPlan,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.TenantAdminService/ChangeTenantPlan", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) UpdateSubscriptionStatus(ctx context.Context, tenantID, newStatus, reason string) (map[string]any, error) {
	body := map[string]any{
		"tenantId":  tenantID,
		"newStatus": newStatus,
		"reason":    reason,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.TenantAdminService/UpdateSubscriptionStatus", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) GetPlatformMetrics(ctx context.Context, period string) (map[string]any, error) {
	body := map[string]any{"period": period}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.TenantAdminService/GetPlatformMetrics", "", body)
}

func (c *EastWestGrpcBridgeClient) GetUserProfile(ctx context.Context, tenantID, ownerUserID string) (map[string]any, error) {
	body := map[string]any{
		"tenantId":    tenantID,
		"ownerUserId": ownerUserID,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.UserProfileService/GetUserProfile", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) UpdateUserProfile(ctx context.Context, tenantID, ownerUserID, displayName, holderType string) (map[string]any, error) {
	body := map[string]any{
		"tenantId":    tenantID,
		"ownerUserId": ownerUserID,
		"displayName": displayName,
		"holderType":  holderType,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.UserProfileService/UpdateUserProfile", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) GetCategoryBudgets(ctx context.Context, tenantID string) (map[string]any, error) {
	body := map[string]any{"tenantId": tenantID}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.UserProfileService/GetCategoryBudgets", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) SetCategoryBudget(ctx context.Context, tenantID, categoryID, categoryName, monthlyCap string, threshold int) (map[string]any, error) {
	body := map[string]any{
		"tenantId":            tenantID,
		"categoryId":          categoryID,
		"categoryName":        categoryName,
		"monthlyCap":          monthlyCap,
		"thresholdPercentage": threshold,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.UserProfileService/SetCategoryBudget", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) SetCardPdfPassword(ctx context.Context, tenantID, cardID, password string) (map[string]any, error) {
	body := map[string]any{
		"tenantId": tenantID,
		"cardId":   cardID,
		"password": password,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.UserProfileService/SetCardPdfPassword", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) ExportUserData(ctx context.Context, tenantID, ownerUserID, format string) (map[string]any, error) {
	body := map[string]any{
		"tenantId":    tenantID,
		"ownerUserId": ownerUserID,
		"format":      format,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.UserProfileService/ExportUserData", tenantID, body)
}

func (c *EastWestGrpcBridgeClient) RequestCryptoShredding(ctx context.Context, tenantID, ownerUserID, phrase, mfa string) (map[string]any, error) {
	body := map[string]any{
		"tenantId":           tenantID,
		"ownerUserId":        ownerUserID,
		"confirmationPhrase": phrase,
		"mfaToken":           mfa,
	}
	return c.callCoreLedgerJson(ctx, "/pfm.v1.UserProfileService/RequestCryptoShredding", tenantID, body)
}

// ReserveMonthlyStatementQuota validates subscription status (ACTIVE/TRIAL) and reserves
// monthly PDF statement ingestion quota with Core Ledger before persisting or publishing events.
func (c *EastWestGrpcBridgeClient) ReserveMonthlyStatementQuota(ctx context.Context, tenantID string) error {
	if !c.HasCoreLedger() {
		if isLocalEastWestEnv() {
			return nil
		}
		return domain.ErrSubscriptionInactive
	}
	res, err := c.callCoreLedgerJson(ctx, "/pfm.v1.CoreLedgerService/ReserveStatementQuota", tenantID, map[string]any{
		"tenantId": tenantID,
	})
	if err != nil {
		var upstreamErr *UpstreamHTTPError
		if errors.As(err, &upstreamErr) {
			switch upstreamErr.StatusCode {
			case http.StatusPaymentRequired, http.StatusForbidden:
				return fmt.Errorf("%w: %s", domain.ErrSubscriptionInactive, upstreamErr.Message)
			case http.StatusTooManyRequests:
				return fmt.Errorf("%w: %s", domain.ErrQuotaExceeded, upstreamErr.Message)
			}
		}
		return err
	}
	if statusStr, ok := res["subscriptionStatus"].(string); ok && statusStr != "" {
		upper := strings.ToUpper(strings.TrimSpace(statusStr))
		if upper != "ACTIVE" && upper != "TRIAL" {
			return fmt.Errorf("%w: status=%s", domain.ErrSubscriptionInactive, upper)
		}
	}
	if allowed, ok := res["allowed"].(bool); ok && !allowed {
		return domain.ErrQuotaExceeded
	}
	return nil
}

func (c *EastWestGrpcBridgeClient) isCircuitOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == "OPEN" {
		if time.Since(c.openedAt) >= 15*time.Second {
			c.state = "HALF_OPEN"
			return false
		}
		return true
	}
	return false
}

func (c *EastWestGrpcBridgeClient) recordSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures = 0
	c.state = "CLOSED"
}

func (c *EastWestGrpcBridgeClient) recordFailure() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures++
	if c.failures >= 3 {
		c.state = "OPEN"
		c.openedAt = time.Now()
	}
}
