package observability

import (
	"context"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// InitOtlpTracer configures the global OpenTelemetry TracerProvider exporting spans over
// OTLP/HTTP (defaulting to the local Datadog Agent sidecar at http://127.0.0.1:4318) with
// W3C TraceContext propagation and Datadog Unified Service Tagging resource attributes.
func InitOtlpTracer(ctx context.Context, getenv func(string) string, defaultService string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	cfg := InitOtlpConfig(getenv, defaultService)
	if cfg.Noop || strings.Contains(cfg.Endpoint, "otel-collector.pfm.internal") {
		return func(context.Context) error { return nil }, nil
	}

	env := strings.TrimSpace(getenv("DD_ENV"))
	if env == "" {
		env = strings.TrimSpace(getenv("APP_ENV"))
	}
	if env == "" {
		env = "dev"
	}
	version := strings.TrimSpace(getenv("DD_VERSION"))
	if version == "" {
		version = "dev-v1"
	}

	sampleRate := 1.0
	if raw := strings.TrimSpace(getenv("DD_TRACE_SAMPLE_RATE")); raw != "" {
		if parsed, err := strconv.ParseFloat(raw, 64); err == nil && parsed >= 0 && parsed <= 1 {
			sampleRate = parsed
		}
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	endpoint = strings.TrimPrefix(endpoint, "http://")
	endpoint = strings.TrimPrefix(endpoint, "https://")
	endpoint = strings.TrimRight(endpoint, "/")

	exporter, err := otlptracehttp.New(
		ctx,
		otlptracehttp.WithEndpoint(endpoint),
		otlptracehttp.WithInsecure(),
	)
	if err != nil {
		return func(context.Context) error { return nil }, err
	}

	res := resource.NewSchemaless(
		attribute.String("service.name", cfg.ServiceName),
		attribute.String("service.version", version),
		attribute.String("deployment.environment", env),
		attribute.String("env", env),
	)

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(sampleRate))),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}
