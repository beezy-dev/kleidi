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
	"go.uber.org/zap"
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

// HealthFunc reports backend health for /healthz; a nil error means healthy.
type HealthFunc func(ctx context.Context) error

// isLoopbackAddr reports whether a host:port listen address is bound only to loopback.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// StartMetricsServer binds addr and serves /metrics and /healthz until ctx cancels or shutdown is called.
// /healthz returns 200 when health is nil or returns nil, and 503 otherwise. The endpoints are
// unauthenticated, so a warning is logged when addr is not loopback-only.
func StartMetricsServer(ctx context.Context, addr string, metricsHandler http.Handler, health HealthFunc) (string, func(context.Context) error, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("listen metrics %q: %w", addr, err)
	}

	if !isLoopbackAddr(addr) {
		zap.L().Warn("Metrics endpoint is unauthenticated and not bound to loopback; restrict access at the network level",
			zap.String("addr", addr))
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if health != nil {
			hctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if err := health(hctx); err != nil {
				zap.L().Warn("healthz: backend unhealthy", zap.Error(err))
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("unhealthy\n"))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			zap.L().Error("Metrics HTTP server stopped unexpectedly", zap.Error(serveErr))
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
