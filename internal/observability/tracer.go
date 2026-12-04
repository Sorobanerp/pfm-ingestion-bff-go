package observability

import (
	"context"
	"crypto/tls"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func parseOtlpHeaders(raw string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if decoded, err := url.PathUnescape(val); err == nil {
			val = decoded
		}
		if key != "" && val != "" {
			out[key] = val
		}
	}
	return out
}

// InitOtlpTracer configures the global OpenTelemetry TracerProvider exporting spans over
// OTLP/HTTP (supporting HTTPS Grafana Cloud gateways with Basic Auth headers as well as local HTTP).
func InitOtlpTracer(ctx context.Context, getenv func(string) string, defaultService string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	cfg := InitOtlpConfig(getenv, defaultService)
	if cfg.Noop || strings.Contains(cfg.Endpoint, "otel-collector.pfm.internal") || strings.Contains(cfg.Endpoint, "svc.cluster.local") {
		return func(context.Context) error { return nil }, nil
	}

	env := strings.TrimSpace(getenv("APP_ENV"))
	if env == "" {
		env = strings.TrimSpace(getenv("DD_ENV"))
	}
	if env == "" {
		env = "dev"
	}
	version := strings.TrimSpace(getenv("APP_VERSION"))
	if version == "" {
		version = strings.TrimSpace(getenv("DD_VERSION"))
	}
	if version == "" {
		version = "dev-v1"
	}

	sampleRate := 1.0
	for _, k := range []string{"OTEL_TRACES_SAMPLER_ARG", "DD_TRACE_SAMPLE_RATE"} {
		if raw := strings.TrimSpace(getenv(k)); raw != "" {
			if parsed, err := strconv.ParseFloat(raw, 64); err == nil && parsed >= 0 && parsed <= 1 {
				sampleRate = parsed
				break
			}
		}
	}

	ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	opts := []otlptracehttp.Option{}
	if strings.HasPrefix(ep, "https://") {
		if !strings.HasSuffix(ep, "/v1/traces") {
			ep = ep + "/v1/traces"
		}
		opts = append(
			opts,
			otlptracehttp.WithEndpointURL(ep),
			otlptracehttp.WithTLSClientConfig(&tls.Config{MinVersion: tls.VersionTLS12}),
		)
	} else {
		hostPort := strings.TrimPrefix(ep, "http://")
		opts = append(opts, otlptracehttp.WithEndpoint(hostPort), otlptracehttp.WithInsecure())
	}
	if hdrs := parseOtlpHeaders(getenv("OTEL_EXPORTER_OTLP_HEADERS")); len(hdrs) > 0 {
		opts = append(opts, otlptracehttp.WithHeaders(hdrs))
	}

	exporter, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return func(context.Context) error { return nil }, err
	}

	res := resource.NewSchemaless(
		attribute.String("service.name", cfg.ServiceName),
		attribute.String("service.version", version),
		attribute.String("deployment.environment", env),
		attribute.String("env", env),
	)

	bsp := sdktrace.NewBatchSpanProcessor(
		exporter,
		sdktrace.WithMaxQueueSize(512),
		sdktrace.WithMaxExportBatchSize(128),
		sdktrace.WithBatchTimeout(5*time.Second),
	)

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(bsp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(sampleRate))),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}
