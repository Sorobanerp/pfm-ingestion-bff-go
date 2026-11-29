package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tpFixture = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoggerFieldsAndContext(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, envMap(map[string]string{"APP_ENV": "local", "DD_VERSION": "9.9.9"}), "svc")
	ctx := WithTenant(WithTraceparent(context.Background(), tpFixture), "11111111-1111-1111-1111-111111111111")
	l.InfoContext(ctx, "hello")
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"level": "INFO", "message": "hello", "service": "svc", "env": "local", "version": "9.9.9",
		"tenant_id": "11111111-1111-1111-1111-111111111111", "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
		"span_id": "00f067aa0ba902b7", "traceparent": tpFixture,
		"dd.trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "dd.span_id": "00f067aa0ba902b7",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %s", k, m[k], v)
		}
	}
	if _, ok := m["timestamp"]; !ok {
		t.Error("timestamp missing")
	}
	// DD_ENV takes precedence
	buf.Reset()
	NewLogger(&buf, envMap(map[string]string{"APP_ENV": "local", "DD_ENV": "prod"}), "svc").Info("x")
	if !strings.Contains(buf.String(), `"env":"prod"`) {
		t.Errorf("DD_ENV precedence: %s", buf.String())
	}
}

func TestLoggerNoPIILeak(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, envMap(nil), "svc")
	l.Info("upload cpf=123.456.789-01 pdf_password=hunter2 token=abc.def authorization=Bearer-xyz",
		"cpf", "12345678901",
		"pdf_password", "hunter2",
		"password", "hunter2",
		"Authorization", "Bearer eyJsecret",
		"access_token", "tok123",
		"card_number", "4532112233445566",
		"secret", "s3cr3t",
		"api_key", "k-999",
		"note", "CPF 111.222.333-44 card 4532 1122 3344 5566",
		"err", errors.New("failed password=hunter2"),
	)
	out := buf.String()
	for _, leak := range []string{"123.456.789-01", "12345678901", "hunter2", "abc.def", "Bearer", "eyJsecret", "tok123",
		"4532", "s3cr3t", "k-999", "111.222.333-44"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %s", leak, out)
		}
	}
}

func TestMiddlewareGeneratesAndPropagates(t *testing.T) {
	var gotCtx context.Context
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gotCtx = r.Context() }),
		func(r *http.Request) string { return r.Header.Get("X-Tenant-ID") })

	// incoming valid traceparent is preserved and echoed
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("traceparent", tpFixture)
	req.Header.Set("X-Tenant-ID", "t-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("traceparent") != tpFixture || TraceparentFromContext(gotCtx) != tpFixture || TenantFromContext(gotCtx) != "t-1" {
		t.Fatalf("not propagated: hdr=%q ctx=%q", rec.Header().Get("traceparent"), TraceparentFromContext(gotCtx))
	}

	// HTTP -> outbound: same trace on outbound request
	out, _ := http.NewRequest(http.MethodGet, "http://x", nil)
	InjectTraceparent(gotCtx, out.Header)
	if out.Header.Get("traceparent") != tpFixture {
		t.Fatalf("outbound traceparent = %q", out.Header.Get("traceparent"))
	}

	// missing/invalid -> generated
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Set("traceparent", "garbage")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if !reW3CTrace.MatchString(rec2.Header().Get("traceparent")) {
		t.Fatalf("generated traceparent invalid: %q", rec2.Header().Get("traceparent"))
	}
	if TenantFromContext(gotCtx) != "" {
		t.Error("tenant should be empty")
	}
	// no ctx trace -> outbound still generates a valid one
	if !reW3CTrace.MatchString(OutboundTraceparent(context.Background())) {
		t.Error("expected generated outbound traceparent")
	}
}
