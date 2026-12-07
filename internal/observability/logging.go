package observability

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

type ctxKey int

const (
	ctxKeyTraceparent ctxKey = iota
	ctxKeyTenant
)

// TraceparentHeader is the W3C Trace Context header name.
const TraceparentHeader = "traceparent"

// sensitiveKeys are attribute keys whose values are ALWAYS redacted (substring, case-insensitive).
var sensitiveKeys = []string{
	"cpf", "cnpj", "email", "phone", "pix", "password", "pdf_password", "token", "authorization",
	"card_number", "card_pan", "cvv", "secret", "api_key", "apikey", "mfa", "payload_preview",
	"amount", "balance", "credit_limit", "available_limit", "account_number", "access_key",
}

// WithTraceparent stores a (validated or freshly generated) W3C traceparent in ctx.
func WithTraceparent(ctx context.Context, traceparent string) context.Context {
	return context.WithValue(ctx, ctxKeyTraceparent, EnsureTraceparent(traceparent))
}

// WithTenant stores the tenant id used for per-request log correlation.
func WithTenant(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, ctxKeyTenant, tenantID)
}

// TraceparentFromContext returns the traceparent stored in ctx ("" if none).
func TraceparentFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyTraceparent).(string)
	return v
}

// TenantFromContext returns the tenant id stored in ctx ("" if none).
func TenantFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyTenant).(string)
	return v
}

// TraceIDs splits a traceparent into trace_id and span_id ("" when malformed).
func TraceIDs(traceparent string) (traceID, spanID string) {
	parts := strings.Split(traceparent, "-")
	if len(parts) != 4 {
		return "", ""
	}
	return parts[1], parts[2]
}

// OutboundTraceparent returns the traceparent to propagate on outbound calls made with ctx.
// If ctx carries none, a new valid one is generated.
func OutboundTraceparent(ctx context.Context) string {
	if ctx != nil {
		if tp := TraceparentFromContext(ctx); tp != "" {
			return tp
		}
	}
	return EnsureTraceparent("")
}

// InjectTraceparent sets the `traceparent` header on an outbound HTTP request from ctx.
func InjectTraceparent(ctx context.Context, h http.Header) {
	if h != nil {
		h.Set(TraceparentHeader, OutboundTraceparent(ctx))
	}
}

// Middleware extracts/generates the W3C traceparent, echoes it on the response and stores
// trace + tenant in the request context. tenantFn may be nil.
func Middleware(next http.Handler, tenantFn func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tp := EnsureTraceparent(r.Header.Get(TraceparentHeader))
		w.Header().Set(TraceparentHeader, tp)
		ctx := WithTraceparent(r.Context(), tp)
		if tenantFn != nil {
			if t := strings.TrimSpace(tenantFn(r)); t != "" {
				ctx = WithTenant(ctx, t)
			}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	if k == "pan" {
		return true
	}
	for _, s := range sensitiveKeys {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// contextHandler enriches every record with per-request correlation fields.
type contextHandler struct{ slog.Handler }

func (h contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx != nil {
		if tp := TraceparentFromContext(ctx); tp != "" {
			traceID, spanID := TraceIDs(tp)
			r.AddAttrs(
				slog.String("traceparent", tp),
				slog.String("trace_id", traceID),
				slog.String("span_id", spanID),
				slog.String("dd.trace_id", traceID),
				slog.String("dd.span_id", spanID),
			)
		}
		if t := TenantFromContext(ctx); t != "" {
			r.AddAttrs(slog.String("tenant_id", t))
		}
	}
	return h.Handler.Handle(ctx, r)
}

func (h contextHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return contextHandler{h.Handler.WithAttrs(a)}
}

func (h contextHandler) WithGroup(n string) slog.Handler {
	return contextHandler{h.Handler.WithGroup(n)}
}

func replaceAttr(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 {
		switch a.Key {
		case slog.TimeKey:
			a.Key = "timestamp"
			if t, ok := a.Value.Any().(time.Time); ok {
				a.Value = slog.StringValue(t.UTC().Format(time.RFC3339Nano))
			}
			return a
		case slog.LevelKey:
			return a
		case slog.MessageKey:
			a.Key = "message"
			a.Value = slog.StringValue(MaskSensitivePII(a.Value.String()))
			return a
		}
	}
	a.Value = a.Value.Resolve()
	if a.Value.Kind() == slog.KindGroup {
		return a
	}
	if isSensitiveKey(a.Key) {
		a.Value = slog.StringValue("[REDACTED]")
		return a
	}
	switch a.Key {
	case "traceparent", "trace_id", "span_id", "dd.trace_id", "dd.span_id", "tenant_id":
		return a // ids (hex/UUID); masking regexes could false-positive on them
	}
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(MaskSensitivePII(a.Value.String()))
	case slog.KindAny:
		switch v := a.Value.Any().(type) {
		case error:
			a.Value = slog.StringValue(MaskSensitivePII(v.Error()))
		case fmt.Stringer:
			a.Value = slog.StringValue(MaskSensitivePII(v.String()))
		}
	}
	return a
}

// NewLogger builds the service JSON logger (stdout-style writer) with PII masking and
// context-aware correlation fields. env: DD_ENV (fallback APP_ENV); version: DD_VERSION.
func NewLogger(w io.Writer, getenv func(string) string, service string) *slog.Logger {
	if getenv == nil {
		getenv = os.Getenv
	}
	env := strings.TrimSpace(getenv("DD_ENV"))
	if env == "" {
		env = strings.TrimSpace(getenv("APP_ENV"))
	}
	version := strings.TrimSpace(getenv("DD_VERSION"))
	base := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo, ReplaceAttr: replaceAttr})
	return slog.New(contextHandler{base}).With(
		slog.String("service", service),
		slog.String("env", env),
		slog.String("version", version),
	)
}

// InitDefaultLogger installs the structured logger as slog default (also redirecting std `log`).
func InitDefaultLogger(getenv func(string) string, service string) *slog.Logger {
	l := NewLogger(os.Stdout, getenv, service)
	slog.SetDefault(l)
	return l
}
