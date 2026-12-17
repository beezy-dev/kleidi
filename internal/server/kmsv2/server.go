package kmsv2

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	cryptov1 "github.com/beezy-dev/kleidi/v2/api/crypto/v1"
	"github.com/beezy-dev/kleidi/v2/internal/core"
	"github.com/beezy-dev/kleidi/v2/internal/observability"
	cryptosrv "github.com/beezy-dev/kleidi/v2/internal/server/crypto"
	"github.com/beezy-dev/kleidi/v2/internal/systemd"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	kmsapi "k8s.io/kms/apis/v2"
	"k8s.io/kms/pkg/service"
)

const (
	defaultSocketMode          os.FileMode = 0o600
	defaultRequestTimeout                  = 10 * time.Second
	defaultSocketCheckInterval             = 10 * time.Second
	shutdownGracePeriod                    = 5 * time.Second
	maxStandaloneGRPCMsgBytes              = 24 * 1024 * 1024 // 24 MiB (covers 16 MiB plaintext + ciphertext/envelope overhead)

	// ModeKMSv2 serves only the Kubernetes KMSv2 gRPC service (default).
	ModeKMSv2 = "kmsv2"
	// ModeStandalone serves only the standalone Linux kleidi.crypto.v1.CryptoService API.
	ModeStandalone = "standalone"
	// ModeBoth serves both KMSv2 and kleidi.crypto.v1.CryptoService on the same Unix socket.
	ModeBoth = "both"
)

// ErrSocketRemoved indicates the Unix domain socket file disappeared while serving.
var ErrSocketRemoved = errors.New("unix socket removed")

// Config configures the unified KMSv2 gRPC server.
type Config struct {
	Address             string
	SocketMode          os.FileMode
	RequestTimeout      time.Duration
	SocketCheckInterval time.Duration
	Metrics             *observability.Metrics
	NotifyFunc          func(state string) (bool, error)
	Mode                string
}

// Server adapts a core.Provider to the Kubernetes KMSv2 gRPC API.
type Server struct {
	kmsapi.UnsafeKeyManagementServiceServer
	provider core.Provider
	cfg      Config
}

// NewServer creates a KMSv2 gRPC Server for provider using cfg defaults where unset.
func NewServer(provider core.Provider, cfg Config) (*Server, error) {
	if provider == nil {
		return nil, errors.New("provider cannot be nil")
	}
	if cfg.Address == "" {
		return nil, errors.New("listen address cannot be empty")
	}
	if cfg.SocketMode == 0 {
		cfg.SocketMode = defaultSocketMode
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = defaultRequestTimeout
	}
	if cfg.SocketCheckInterval == 0 {
		cfg.SocketCheckInterval = defaultSocketCheckInterval
	}
	if cfg.NotifyFunc == nil {
		cfg.NotifyFunc = systemd.Notify
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeKMSv2
	}
	switch cfg.Mode {
	case ModeKMSv2, ModeStandalone, ModeBoth:
	default:
		return nil, fmt.Errorf("unsupported server mode %q", cfg.Mode)
	}
	return &Server{
		provider: provider,
		cfg:      cfg,
	}, nil
}

// Status handles KMSv2 Status RPCs and updates health/active-key metrics.
func (s *Server) Status(ctx context.Context, _ *kmsapi.StatusRequest) (*kmsapi.StatusResponse, error) {
	opCtx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	resp, err := s.provider.Status(opCtx)
	duration := time.Since(start)

	if s.cfg.Metrics != nil {
		name := s.provider.Name()
		s.cfg.Metrics.RecordRequest(name, "status", duration, err)
		s.cfg.Metrics.SetHealth(name, err == nil && resp != nil && resp.Healthz == "ok")
		if resp != nil && resp.KeyID != "" {
			s.cfg.Metrics.SetActiveKeyID(name, resp.KeyID)
		}
	}

	if resp == nil {
		return nil, err
	}
	// gRPC drops the response body when an error is returned, so an unhealthy
	// backend is reported to kube-apiserver via Healthz != "ok" with a nil error.
	if err != nil {
		zap.L().Error("Provider status check failed", zap.String("provider", s.provider.Name()), zap.Error(err))
		if resp.Healthz == "" || resp.Healthz == "ok" {
			resp.Healthz = "nok"
		}
	}
	return &kmsapi.StatusResponse{
		Version: resp.Version,
		Healthz: resp.Healthz,
		KeyId:   resp.KeyID,
	}, nil
}

// Encrypt handles KMSv2 Encrypt RPCs and records Prometheus metrics.
func (s *Server) Encrypt(ctx context.Context, req *kmsapi.EncryptRequest) (*kmsapi.EncryptResponse, error) {
	opCtx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	resp, err := s.provider.Encrypt(opCtx, req.GetUid(), req.GetPlaintext())
	duration := time.Since(start)

	if s.cfg.Metrics != nil {
		name := s.provider.Name()
		// The active-key gauge is owned by Status to avoid flip-flopping during rotation.
		s.cfg.Metrics.RecordRequest(name, "encrypt", duration, err)
	}

	if err != nil {
		return nil, err
	}
	return &kmsapi.EncryptResponse{
		Ciphertext:  resp.Ciphertext,
		KeyId:       resp.KeyID,
		Annotations: resp.Annotations,
	}, nil
}

// Decrypt handles KMSv2 Decrypt RPCs and records Prometheus metrics.
func (s *Server) Decrypt(ctx context.Context, req *kmsapi.DecryptRequest) (*kmsapi.DecryptResponse, error) {
	opCtx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	plaintext, err := s.provider.Decrypt(opCtx, req.GetUid(), &service.DecryptRequest{
		Ciphertext:  req.GetCiphertext(),
		KeyID:       req.GetKeyId(),
		Annotations: req.GetAnnotations(),
	})
	duration := time.Since(start)

	if s.cfg.Metrics != nil {
		s.cfg.Metrics.RecordRequest(s.provider.Name(), "decrypt", duration, err)
	}

	if err != nil {
		return nil, err
	}
	return &kmsapi.DecryptResponse{
		Plaintext: plaintext,
	}, nil
}

// Run prepares the Unix domain socket, starts the gRPC server and optional socket watchdog,
// and performs graceful shutdown of both gRPC and the underlying provider when ctx is canceled.
func (s *Server) Run(ctx context.Context) error {
	isAbstract := strings.HasPrefix(s.cfg.Address, "@")
	if !isAbstract {
		if err := os.MkdirAll(filepath.Dir(s.cfg.Address), 0o700); err != nil {
			return fmt.Errorf("create socket directory: %w", err)
		}
		if err := os.Remove(s.cfg.Address); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale socket %q: %w", s.cfg.Address, err)
		}
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", s.cfg.Address)
	if err != nil {
		return fmt.Errorf("listen unix %q: %w", s.cfg.Address, err)
	}
	defer func() { _ = ln.Close() }()

	if !isAbstract {
		if err := os.Chmod(s.cfg.Address, s.cfg.SocketMode); err != nil { // #nosec G302 -- operator-configured socket mode validated to 0600/0660
			return fmt.Errorf("chmod socket %q: %w", s.cfg.Address, err)
		}
		defer func() { _ = os.Remove(s.cfg.Address) }()
	}

	grpcOpts := []grpc.ServerOption{
		grpc.StatsHandler(observability.NewGRPCServerHandler()),
	}
	if s.cfg.Mode == ModeStandalone || s.cfg.Mode == ModeBoth {
		grpcOpts = append(grpcOpts,
			grpc.MaxRecvMsgSize(maxStandaloneGRPCMsgBytes),
			grpc.MaxSendMsgSize(maxStandaloneGRPCMsgBytes),
		)
	}
	grpcSrv := grpc.NewServer(grpcOpts...)
	if s.cfg.Mode == ModeKMSv2 || s.cfg.Mode == ModeBoth {
		kmsapi.RegisterKeyManagementServiceServer(grpcSrv, s)
	}
	if s.cfg.Mode == ModeStandalone || s.cfg.Mode == ModeBoth {
		cryptov1.RegisterCryptoServiceServer(grpcSrv, cryptosrv.NewServer(s.provider, s.cfg.RequestTimeout, s.cfg.Metrics))
	}

	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- grpcSrv.Serve(ln)
	}()
	s.notify(systemd.StateReady)

	var wg sync.WaitGroup
	if !isAbstract && s.cfg.SocketCheckInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(s.cfg.SocketCheckInterval)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					if _, statErr := os.Stat(s.cfg.Address); errors.Is(statErr, os.ErrNotExist) {
						zap.L().Error("Unix socket disappeared; initiating graceful shutdown", zap.String("socket", s.cfg.Address))
						cancelRun(fmt.Errorf("%w: %w", ErrSocketRemoved, statErr))
						return
					}
				}
			}
		}()
	}

	var serveErr error
	select {
	case <-runCtx.Done():
	case serveErr = <-serveErrCh:
		if serveErr != nil {
			cancelRun(serveErr)
		}
	}

	s.notify(systemd.StateStopping)
	gracefulStop(grpcSrv)
	wg.Wait()

	// Drain serveErrCh if Server stopped via gracefulStop rather than exiting Serve first.
	if serveErr == nil {
		select {
		case err := <-serveErrCh:
			serveErr = err
		default:
		}
	}

	closeCtx, closeCancel := context.WithTimeout(context.Background(), shutdownGracePeriod)
	defer closeCancel()
	if closeErr := s.provider.Close(closeCtx); closeErr != nil {
		zap.L().Error("Error closing provider", zap.String("provider", s.provider.Name()), zap.Error(closeErr))
	}

	if cause := context.Cause(runCtx); errors.Is(cause, ErrSocketRemoved) {
		return cause
	}
	if serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
		return serveErr
	}
	return nil
}

func (s *Server) notify(state string) {
	if s.cfg.NotifyFunc == nil {
		return
	}
	if _, err := s.cfg.NotifyFunc(state); err != nil {
		zap.L().Warn("Failed to send systemd notification", zap.String("state", state), zap.Error(err))
	}
}

func (s *Server) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.cfg.RequestTimeout > 0 {
		return context.WithTimeout(ctx, s.cfg.RequestTimeout)
	}
	return ctx, func() {}
}

func gracefulStop(srv *grpc.Server) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()

	timer := time.NewTimer(shutdownGracePeriod)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
		srv.Stop()
	}
}
