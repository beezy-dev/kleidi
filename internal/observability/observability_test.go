package observability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace/noop"
)

func TestMetricsRecordingAndRotation(t *testing.T) {
	m := NewMetrics()

	m.RecordRequest("hvault", "encrypt", 12*time.Millisecond, nil)
	m.RecordRequest("hvault", "decrypt", 5*time.Millisecond, errors.New("boom"))
	m.SetHealth("hvault", true)
	m.SetActiveKeyID("hvault", "key-v1")
	m.SetActiveKeyID("hvault", "key-v2")

	families, err := m.registry.Gather()
	if err != nil {
		t.Fatalf("Gather failed: %v", err)
	}

	foundActiveV1 := false
	foundActiveV2 := false
	foundReqTotal := false
	foundHealth := false

	for _, mf := range families {
		switch mf.GetName() {
		case "kleidi_kms_active_key_info":
			for _, metric := range mf.GetMetric() {
				for _, lp := range metric.GetLabel() {
					if lp.GetName() == "key_id" && lp.GetValue() == "key-v1" {
						foundActiveV1 = true
					}
					if lp.GetName() == "key_id" && lp.GetValue() == "key-v2" {
						foundActiveV2 = true
					}
				}
			}
		case "kleidi_kms_requests_total":
			foundReqTotal = len(mf.GetMetric()) == 2
		case "kleidi_kms_provider_healthy":
			if len(mf.GetMetric()) == 1 && mf.GetMetric()[0].GetGauge().GetValue() == 1 {
				foundHealth = true
			}
		}
	}

	if foundActiveV1 {
		t.Error("expected old key-v1 label to be deleted after rotation")
	}
	if !foundActiveV2 {
		t.Error("expected active key-v2 label to be present")
	}
	if !foundReqTotal {
		t.Error("expected two labeled request counters (ok and error)")
	}
	if !foundHealth {
		t.Error("expected provider health gauge to equal 1")
	}

	m.SetHealth("hvault", false)
	families, err = m.registry.Gather()
	if err != nil {
		t.Fatalf("Gather failed: %v", err)
	}
	for _, mf := range families {
		if mf.GetName() == "kleidi_kms_provider_healthy" {
			if got := mf.GetMetric()[0].GetGauge().GetValue(); got != 0 {
				t.Errorf("expected unhealthy gauge 0, got %v", got)
			}
		}
	}
}

func TestStartMetricsServerAndTracing(t *testing.T) {
	InitTracing()
	if h := NewGRPCServerHandler(); h == nil {
		t.Fatal("expected non-nil otelgrpc stats.Handler")
	}

	m := NewMetrics()
	m.RecordRequest("softhsm", "status", time.Millisecond, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	boundAddr, shutdown, err := StartMetricsServer(ctx, "127.0.0.1:0", m.Handler(), nil)
	if err != nil {
		t.Fatalf("StartMetricsServer failed: %v", err)
	}

	resp, err := http.Get("http://" + boundAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "kleidi_kms_requests_total") {
		t.Errorf("expected kleidi_kms_requests_total in /metrics output, got:\n%s", string(body))
	}

	healthResp, err := http.Get("http://" + boundAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", healthResp.StatusCode)
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutdownCancel()
	if err := shutdown(shutdownCtx); err != nil {
		t.Errorf("metrics server shutdown returned error: %v", err)
	}
}

func TestHealthzReflectsBackendHealth(t *testing.T) {
	m := NewMetrics()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var healthy atomic.Bool
	addr, _, err := StartMetricsServer(ctx, "127.0.0.1:0", m.Handler(), func(context.Context) error {
		if healthy.Load() {
			return nil
		}
		return errors.New("down")
	})
	if err != nil {
		t.Fatalf("StartMetricsServer failed: %v", err)
	}
	get := func() int {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(); got != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when unhealthy, got %d", got)
	}
	healthy.Store(true)
	if got := get(); got != http.StatusOK {
		t.Errorf("expected 200 when healthy, got %d", got)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:9090": true, "localhost:9090": true, "[::1]:9090": true,
		"0.0.0.0:9090": false, ":9090": false, "10.0.0.5:9090": false, "garbage": false,
	} {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q)=%v, want %v", addr, got, want)
		}
	}
}

func TestSetupTracingDisabledNoOp(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")

	shutdown, err := SetupTracing(context.Background(), TraceConfig{})
	if err != nil {
		t.Fatalf("expected nil error when OTLP endpoint unset, got %v", err)
	}
	if shutdown == nil {
		t.Fatal("expected non-nil no-op shutdown function")
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("no-op shutdown returned error: %v", err)
	}
}

func TestSetupTracingInvalidProtocol(t *testing.T) {
	_, err := SetupTracing(context.Background(), TraceConfig{
		Endpoint: "127.0.0.1:4317",
		Protocol: "invalid-proto",
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported OTLP protocol") {
		t.Fatalf("expected unsupported protocol error, got %v", err)
	}
}

func TestSetupTracingOTLPHTTPExportAndW3CPropagation(t *testing.T) {
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
	})

	var traceReqCount atomic.Int32
	var receivedBytes atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			body, _ := io.ReadAll(r.Body)
			traceReqCount.Add(1)
			receivedBytes.Add(int64(len(body)))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	shutdown, err := SetupTracing(context.Background(), TraceConfig{
		Endpoint:       collector.URL,
		Protocol:       "http",
		ServiceName:    "kleidi-test",
		ServiceVersion: "v2.0.0-test",
	})
	if err != nil {
		t.Fatalf("SetupTracing(http) failed: %v", err)
	}

	carrier := propagation.MapCarrier{
		"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	}
	parentCtx := otel.GetTextMapPropagator().Extract(context.Background(), carrier)
	_, span := otel.Tracer("kleidi-test").Start(parentCtx, "Encrypt")
	sc := span.SpanContext()
	if sc.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" || !sc.IsSampled() {
		t.Fatalf("expected extracted W3C TraceID and sampled flag, got %+v", sc)
	}
	span.End()

	flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(flushCtx); err != nil {
		t.Fatalf("OTLP tracer shutdown failed: %v", err)
	}
	if traceReqCount.Load() == 0 || receivedBytes.Load() == 0 {
		t.Fatalf("expected mock OTLP collector to receive span batch, got requests=%d bytes=%d",
			traceReqCount.Load(), receivedBytes.Load())
	}
}

func TestSetupTracingOTLPGRPCEnvFallback(t *testing.T) {
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
	})

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4317")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")

	shutdown, err := SetupTracing(context.Background(), TraceConfig{
		ServiceVersion: "v2.0.0-test",
	})
	if err != nil {
		t.Fatalf("SetupTracing(grpc) failed: %v", err)
	}

	flushCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	// Shutdown against an unstarted local collector may return deadline/connection error,
	// or nil if no spans were queued; either way it must return promptly without panic.
	_ = shutdown(flushCtx)
}

func TestSetupTracingInvalidURLAndInsecureEnvFallback(t *testing.T) {
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
	})

	if _, err := SetupTracing(context.Background(), TraceConfig{
		Endpoint: "ftp://127.0.0.1:4317",
		Protocol: "grpc",
	}); err == nil || !strings.Contains(err.Error(), "unsupported OTLP endpoint scheme") {
		t.Fatalf("expected unsupported scheme error, got %v", err)
	}

	if _, err := SetupTracing(context.Background(), TraceConfig{
		Endpoint: "http://",
		Protocol: "http",
	}); err == nil || !strings.Contains(err.Error(), "invalid OTLP endpoint URL") {
		t.Fatalf("expected invalid URL error, got %v", err)
	}

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "127.0.0.1:4317")
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")
	shutdown, err := SetupTracing(context.Background(), TraceConfig{})
	if err != nil {
		t.Fatalf("SetupTracing with OTEL_EXPORTER_OTLP_INSECURE=true failed: %v", err)
	}
	flushCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_ = shutdown(flushCtx)
}
