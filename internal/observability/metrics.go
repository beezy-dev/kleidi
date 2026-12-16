package observability

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds Kleidi's Prometheus collectors on an isolated registry.
type Metrics struct {
	registry        *prometheus.Registry
	requestsTotal   *prometheus.CounterVec
	requestDuration *prometheus.HistogramVec
	providerHealthy *prometheus.GaugeVec
	activeKeyInfo   *prometheus.GaugeVec

	keyMu        sync.Mutex
	activeKeyIDs map[string]string
}

// NewMetrics creates a new Metrics instance registered on an isolated Prometheus registry.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		registry: reg,
		requestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "kleidi_kms_requests_total",
				Help: "Total number of KMS operations handled by Kleidi.",
			},
			[]string{"provider", "operation", "status"},
		),
		requestDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "kleidi_kms_request_duration_seconds",
				Help:    "Duration of KMS operations handled by Kleidi in seconds.",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"provider", "operation"},
		),
		providerHealthy: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "kleidi_kms_provider_healthy",
				Help: "Health status of the configured Kleidi provider (1=healthy, 0=unhealthy).",
			},
			[]string{"provider"},
		),
		activeKeyInfo: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "kleidi_kms_active_key_info",
				Help: "Active KMS KeyID reported by the provider (always 1 for the active key).",
			},
			[]string{"provider", "key_id"},
		),
		activeKeyIDs: make(map[string]string),
	}

	reg.MustRegister(
		m.requestsTotal,
		m.requestDuration,
		m.providerHealthy,
		m.activeKeyInfo,
	)

	return m
}

// RecordRequest increments request counts and observes request duration.
func (m *Metrics) RecordRequest(provider, operation string, duration time.Duration, err error) {
	if m == nil {
		return
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	m.requestsTotal.WithLabelValues(provider, operation, status).Inc()
	m.requestDuration.WithLabelValues(provider, operation).Observe(duration.Seconds())
}

// SetHealth updates the provider health gauge.
func (m *Metrics) SetHealth(provider string, healthy bool) {
	if m == nil {
		return
	}
	val := 0.0
	if healthy {
		val = 1.0
	}
	m.providerHealthy.WithLabelValues(provider).Set(val)
}

// SetActiveKeyID sets the active KeyID gauge for the provider, removing any prior key_id label.
func (m *Metrics) SetActiveKeyID(provider, keyID string) {
	if m == nil || keyID == "" {
		return
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()

	if prev, ok := m.activeKeyIDs[provider]; ok && prev != keyID {
		m.activeKeyInfo.DeleteLabelValues(provider, prev)
	}
	m.activeKeyIDs[provider] = keyID
	m.activeKeyInfo.WithLabelValues(provider, keyID).Set(1)
}

// Handler returns an http.Handler serving /metrics from the isolated registry.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// StartMetricsServer binds addr and serves /metrics and /healthz until ctx cancels or shutdown is called.
func StartMetricsServer(ctx context.Context, addr string, metricsHandler http.Handler) (string, func(context.Context) error, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("listen metrics %q: %w", addr, err)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			_ = serveErr
		}
	}()

	shutdown := func(shutdownCtx context.Context) error {
		return srv.Shutdown(shutdownCtx)
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = shutdown(shutdownCtx)
	}()

	return ln.Addr().String(), shutdown, nil
}
