package observability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
