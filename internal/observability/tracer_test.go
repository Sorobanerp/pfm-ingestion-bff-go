package observability

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseOtlpHeaders(t *testing.T) {
	hdrs := parseOtlpHeaders("Authorization=Basic%20abc123, X-Custom = val1 , invalidpart, =empty")
	assert.Equal(t, "Basic abc123", hdrs["Authorization"])
	assert.Equal(t, "val1", hdrs["X-Custom"])
	assert.Len(t, hdrs, 2)
}

func TestInitOtlpTracer_NoopHTTPAndHTTPS(t *testing.T) {
	ctx := context.Background()

	// 1. Noop when disabled
	shutdownNoop, err := InitOtlpTracer(ctx, func(k string) string {
		if k == "OTEL_SDK_DISABLED" {
			return "true"
		}
		return ""
	}, "pfm-ingestion-bff-go")
	require.NoError(t, err)
	require.NoError(t, shutdownNoop(ctx))

	// 2. Local HTTP endpoint
	shutdownHTTP, err := InitOtlpTracer(ctx, func(k string) string {
		switch k {
		case "OTEL_EXPORTER_OTLP_ENDPOINT":
			return "http://127.0.0.1:4318"
		case "OTEL_TRACES_SAMPLER_ARG":
			return "0.5"
		case "APP_ENV":
			return "test"
		case "APP_VERSION":
			return "2.0.1"
		default:
			return ""
		}
	}, "pfm-ingestion-bff-go")
	require.NoError(t, err)
	require.NoError(t, shutdownHTTP(ctx))

	// 3. HTTPS endpoint with headers & TLS 1.2+
	shutdownHTTPS, err := InitOtlpTracer(ctx, func(k string) string {
		switch k {
		case "OTEL_EXPORTER_OTLP_ENDPOINT":
			return "https://otlp-gateway.example.com/otlp"
		case "OTEL_EXPORTER_OTLP_HEADERS":
			return "Authorization=Basic%20dGVzdDp0b2tlbg=="
		case "DD_ENV":
			return "prod"
		case "DD_VERSION":
			return "2.0.1"
		default:
			return ""
		}
	}, "pfm-ingestion-bff-go")
	require.NoError(t, err)
	require.NoError(t, shutdownHTTPS(ctx))
}

func TestInitDefaultLoggerAndWithGroup(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, func(string) string { return "test" }, "pfm-ingestion-bff-go")
	grouped := logger.WithGroup("security")
	grouped.InfoContext(WithTenant(context.Background(), "tenant-123"), "audit event", "cpf", "123.456.789-00")
	assert.Contains(t, buf.String(), "audit event")
	assert.NotContains(t, buf.String(), "123.456.789-00")

	defaultLogger := InitDefaultLogger(func(string) string { return "" }, "pfm-ingestion-bff-go")
	require.NotNil(t, defaultLogger)
}
