package crypto

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	cryptov1 "github.com/beezy-dev/kleidi/v2/api/crypto/v1"
	"github.com/beezy-dev/kleidi/v2/internal/core"
	"github.com/beezy-dev/kleidi/v2/internal/observability"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/kms/pkg/service"
)

// Server exposes a core.Provider over the standalone Linux kleidi.crypto.v1.CryptoService gRPC API.
type Server struct {
	cryptov1.UnimplementedCryptoServiceServer
	provider       core.Provider
	requestTimeout time.Duration
	metrics        *observability.Metrics
}

// NewServer constructs a standalone CryptoService gRPC handler backed by provider.
func NewServer(provider core.Provider, requestTimeout time.Duration, metrics *observability.Metrics) *Server {
	return &Server{
		provider:       provider,
		requestTimeout: requestTimeout,
		metrics:        metrics,
	}
}

// Status handles CryptoService Status RPCs, updates Prometheus metrics, and reports
// unhealthy backends via Healthz="nok" with a nil RPC error so callers can inspect fields.
func (s *Server) Status(ctx context.Context, _ *cryptov1.StatusRequest) (*cryptov1.StatusResponse, error) {
	if s.provider == nil {
		return nil, status.Error(codes.Internal, "provider cannot be nil")
	}

	opCtx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	resp, err := s.provider.Status(opCtx)
	duration := time.Since(start)

	name := s.provider.Name()
	if s.metrics != nil {
		s.metrics.RecordRequest(name, "crypto_status", duration, err)
		s.metrics.SetHealth(name, err == nil && resp != nil && resp.Healthz == "ok")
		if resp != nil && resp.KeyID != "" {
			s.metrics.SetActiveKeyID(name, resp.KeyID)
		}
	}

	if resp == nil {
		return nil, err
	}
	healthz := resp.Healthz
	if err != nil {
		zap.L().Error("CryptoService status check failed", zap.String("provider", name), zap.Error(err))
		if healthz == "" || healthz == "ok" {
			healthz = "nok"
		}
	}
	return &cryptov1.StatusResponse{
		Version:  resp.Version,
		Healthz:  healthz,
		KeyId:    resp.KeyID,
		Provider: name,
	}, nil
}

// Encrypt seals req.Plaintext using the provider's active key.
func (s *Server) Encrypt(ctx context.Context, req *cryptov1.EncryptRequest) (*cryptov1.EncryptResponse, error) {
	if s.provider == nil {
		return nil, status.Error(codes.Internal, "provider cannot be nil")
	}

	uid := req.GetUid()
	if uid == "" {
		uid = generateUID()
	}

	opCtx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	resp, err := s.provider.Encrypt(opCtx, uid, req.GetPlaintext())
	duration := time.Since(start)

	if s.metrics != nil {
		s.metrics.RecordRequest(s.provider.Name(), "crypto_encrypt", duration, err)
	}
	if err != nil {
		return nil, err
	}
	return &cryptov1.EncryptResponse{
		Ciphertext:  resp.Ciphertext,
		KeyId:       resp.KeyID,
		Annotations: resp.Annotations,
	}, nil
}

// Decrypt unseals req.Ciphertext using req.KeyId and req.Annotations.
func (s *Server) Decrypt(ctx context.Context, req *cryptov1.DecryptRequest) (*cryptov1.DecryptResponse, error) {
	if s.provider == nil {
		return nil, status.Error(codes.Internal, "provider cannot be nil")
	}
	if len(req.GetCiphertext()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "ciphertext cannot be empty")
	}
	if req.GetKeyId() == "" {
		return nil, status.Error(codes.InvalidArgument, "key_id cannot be empty")
	}

	uid := req.GetUid()
	if uid == "" {
		uid = generateUID()
	}

	opCtx, cancel := s.withTimeout(ctx)
	defer cancel()

	start := time.Now()
	plaintext, err := s.provider.Decrypt(opCtx, uid, &service.DecryptRequest{
		Ciphertext:  req.GetCiphertext(),
		KeyID:       req.GetKeyId(),
		Annotations: req.GetAnnotations(),
	})
	duration := time.Since(start)

	if s.metrics != nil {
		s.metrics.RecordRequest(s.provider.Name(), "crypto_decrypt", duration, err)
	}
	if err != nil {
		return nil, err
	}
	return &cryptov1.DecryptResponse{
		Plaintext: plaintext,
	}, nil
}

func (s *Server) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.requestTimeout > 0 {
		return context.WithTimeout(ctx, s.requestTimeout)
	}
	return ctx, func() {}
}

func generateUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "kleidi-standalone"
	}
	return hex.EncodeToString(b[:])
}
