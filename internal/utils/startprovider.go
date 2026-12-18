package utils

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/beezy-dev/kleidi/v2/internal/core"
	"github.com/beezy-dev/kleidi/v2/internal/observability"
	"github.com/beezy-dev/kleidi/v2/internal/providers"
	tpm2provider "github.com/beezy-dev/kleidi/v2/internal/providers/tpm2"
	"github.com/beezy-dev/kleidi/v2/internal/server/kmsv2"
	"go.uber.org/zap"
)

const (
	defaultSocketTimeout = 10 * time.Second
	socketCheckInterval  = 10 * time.Second
)

// RunConfig configures provider selection, gRPC transport, and observability endpoints.
type RunConfig struct {
	ListenAddr   string
	SocketMode   os.FileMode
	Mode         string
	Provider     string
	ConfigFile   string
	MetricsAddr  string
	OTLPEndpoint string
	OTLPProtocol string
	OTLPInsecure bool
	Version      string
	Debug        bool
}

// BuildProvider instantiates the requested core.Provider implementation.
func BuildProvider(ctx context.Context, provider, configFile string) (core.Provider, error) {
	switch provider {
	case "softhsm":
		return providers.NewPKCS11RemoteService(configFile, "kleidi-kms-plugin")
	case "hvault":
		return providers.NewVaultClientRemoteService(ctx, configFile)
	case "tpm", "tpm2":
		return tpm2provider.NewService(ctx, configFile)
	default:
		return nil, fmt.Errorf("unsupported provider %q", provider)
	}
}

// RunProvider wires tracing, optional metrics, the selected provider, and the unified KMSv2 server.
func RunProvider(ctx context.Context, cfg RunConfig) error {
	shutdownTracing, err := observability.SetupTracing(ctx, observability.TraceConfig{
		Endpoint:       cfg.OTLPEndpoint,
		Protocol:       cfg.OTLPProtocol,
		Insecure:       cfg.OTLPInsecure,
		ServiceVersion: cfg.Version,
	})
	if err != nil {
		return fmt.Errorf("configure OpenTelemetry tracing: %w", err)
	}
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if flushErr := shutdownTracing(flushCtx); flushErr != nil {
			zap.L().Warn("Error shutting down OpenTelemetry tracer provider", zap.Error(flushErr))
		}
	}()
	metrics := observability.NewMetrics()

	prov, err := BuildProvider(ctx, cfg.Provider, cfg.ConfigFile)
	if err != nil {
		return fmt.Errorf("remote KMS provider [%s] failed: %w", cfg.Provider, err)
	}

	srv, err := kmsv2.NewServer(prov, kmsv2.Config{
		Address:             cfg.ListenAddr,
		SocketMode:          cfg.SocketMode,
		RequestTimeout:      defaultSocketTimeout,
		SocketCheckInterval: socketCheckInterval,
		Metrics:             metrics,
		Mode:                cfg.Mode,
	})
	if err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = prov.Close(closeCtx)
		return err
	}

	if cfg.MetricsAddr != "" {
		health := func(hctx context.Context) error {
			resp, err := prov.Status(hctx)
			if err != nil {
				return err
			}
			if resp == nil || resp.Healthz != "ok" {
				return fmt.Errorf("provider %s reports unhealthy status", prov.Name())
			}
			return nil
		}
		boundAddr, _, err := observability.StartMetricsServer(ctx, cfg.MetricsAddr, metrics.Handler(), health)
		if err != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = prov.Close(closeCtx)
			return err
		}
		zap.L().Info("Observability HTTP server listening", zap.String("addr", boundAddr))
	}

	zap.L().Info("Starting Kleidi gRPC server",
		zap.String("mode", cfg.Mode),
		zap.String("provider", prov.Name()),
		zap.String("listen", cfg.ListenAddr),
		zap.Bool("debug", cfg.Debug),
	)
	return srv.Run(ctx)
}

// StartProvider runs RunProvider under a SIGTERM/SIGINT-managed context.
func StartProvider(cfg RunConfig) error {
	ctx, stop := withShutdownSignal(context.Background())
	defer stop()
	return RunProvider(ctx, cfg)
}

// withShutdownSignal returns a copy of ctx that cancels on SIGTERM or SIGINT.
func withShutdownSignal(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT, os.Interrupt)
}
