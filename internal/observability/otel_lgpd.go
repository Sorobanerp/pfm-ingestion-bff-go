package observability

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

const DefaultOtlpEndpoint = "https://otel-collector.pfm.internal:4318"

var (
	reCPF          = regexp.MustCompile(`\b\d{3}\.?\d{3}\.?\d{3}-\d{2}\b|\b\d{11}\b`)
	reCNPJ         = regexp.MustCompile(`\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b`)
	reCPFKV        = regexp.MustCompile(`(?i)("?(?:cpf|cnpj|tax_?id)"?\s*[:=]\s*"?)([^"\s,}]+)("?)`)
	reEmail        = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*\b`)
	reBearer       = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{4,}`)
	rePAN          = regexp.MustCompile(`\b(?:\d[ -]*?){13,16}\b`)
	reCardKV       = regexp.MustCompile(`(?i)("?(?:card_?number|pan|cvv|security_?code)"?\s*[:=]\s*"?)([^"\s,}]+)("?)`)
	reFinancialKV  = regexp.MustCompile(`(?i)("?(?:amount|total_?amount|unit_?price|credit_?limit|available_?limit|outstanding_?balance|balance|bank_?account|account_?number|pix_?key|phone|owner_?email|email|access_?key)"?\s*[:=]\s*"?)([^"\s,}]+)("?)`)
	rePasswordKV   = regexp.MustCompile(`(?i)("?(?:pdf_?password|password|token|access_?token|refresh_?token|mfa_?token|confirmation_?phrase|secret|api_?key|authorization)"?\s*[:=]\s*"?)([^"\s,}]+)("?)`)
	reW3CTrace     = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
)

type OtlpRuntimeConfig struct {
	ServiceName   string
	Endpoint      string
	Noop          bool
	LogsInjection bool
}

func InitOtlpConfig(getenv func(string) string, defaultService string) OtlpRuntimeConfig {
	svc := strings.TrimSpace(getenv("OTEL_SERVICE_NAME"))
	if svc == "" {
		svc = defaultService
	}
	ep := strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	noop := false
	if ep == "" || strings.EqualFold(ep, "noop") {
		noop = true
		ep = DefaultOtlpEndpoint
	}
	logsInj := !strings.EqualFold(strings.TrimSpace(getenv("DD_LOGS_INJECTION")), "false")
	return OtlpRuntimeConfig{
		ServiceName:   svc,
		Endpoint:      ep,
		Noop:          noop,
		LogsInjection: logsInj,
	}
}

func EnsureTraceparent(incoming string) string {
	trimmed := strings.TrimSpace(incoming)
	if reW3CTrace.MatchString(trimmed) {
		return trimmed
	}
	var traceBytes [16]byte
	var spanBytes [8]byte
	_, _ = rand.Read(traceBytes[:])
	_, _ = rand.Read(spanBytes[:])
	return "00-" + hex.EncodeToString(traceBytes[:]) + "-" + hex.EncodeToString(spanBytes[:]) + "-01"
}

func PropagateTraceHeaders(inReq *http.Request, outHeaders http.Header) string {
	var incoming string
	if inReq != nil {
		incoming = inReq.Header.Get("traceparent")
	}
	tp := EnsureTraceparent(incoming)
	if outHeaders != nil {
		outHeaders.Set("traceparent", tp)
	}
	return tp
}

func MaskSensitivePII(raw string) string {
	if raw == "" {
		return ""
	}
	masked := rePasswordKV.ReplaceAllString(raw, "${1}[REDACTED]${3}")
	masked = reBearer.ReplaceAllString(masked, "Bearer [REDACTED]")
	masked = reJWT.ReplaceAllString(masked, "[JWT_REDACTED]")
	masked = reCardKV.ReplaceAllString(masked, "${1}[PAN_MASKED]${3}")
	masked = reCPFKV.ReplaceAllString(masked, "${1}[CPF_MASKED]${3}")
	masked = reFinancialKV.ReplaceAllString(masked, "${1}[FINANCIAL_MASKED]${3}")
	masked = reEmail.ReplaceAllString(masked, "[EMAIL_MASKED]")
	masked = reCNPJ.ReplaceAllString(masked, "[CNPJ_MASKED]")
	masked = rePAN.ReplaceAllString(masked, "[PAN_MASKED]")
	masked = reCPF.ReplaceAllString(masked, "[CPF_MASKED]")
	return masked
}

func FormatStructuredJSONLog(service, env, version, tenantID, level, msg, traceparent string) string {
	tp := EnsureTraceparent(traceparent)
	parts := strings.Split(tp, "-")
	lvl := strings.ToUpper(strings.TrimSpace(level))
	if lvl == "" {
		lvl = "INFO"
	}
	payload := map[string]string{
		"level":       lvl,
		"service":     service,
		"env":         env,
		"version":     version,
		"tenant_id":   tenantID,
		"dd.service":  service,
		"dd.env":      env,
		"dd.version":  version,
		"trace_id":    parts[1],
		"span_id":     parts[2],
		"dd.trace_id": parts[1],
		"dd.span_id":  parts[2],
		"traceparent": tp,
		"message":     MaskSensitivePII(msg),
	}
	b, _ := json.Marshal(payload)
	return string(b)
}
