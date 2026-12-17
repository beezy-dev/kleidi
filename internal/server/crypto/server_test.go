package crypto

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	cryptov1 "github.com/beezy-dev/kleidi/v2/api/crypto/v1"
	"github.com/beezy-dev/kleidi/v2/internal/observability"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/kms/pkg/service"
)

type stubProvider struct {
	name      string
	keyID     string
	statusErr error
	healthz   string
	lastUID   string
	blockWait time.Duration
}

func (s *stubProvider) Name() string          { return s.name }
func (s *stubProvider) Close(context.Context) error { return nil }

func (s *stubProvider) Status(ctx context.Context) (*service.StatusResponse, error) {
	if s.statusErr != nil {
		hz := s.healthz
		if hz == "" {
			hz = "nok"
		}
		return &service.StatusResponse{Version: "v2", Healthz: hz, KeyID: s.keyID}, s.statusErr
	}
	return &service.StatusResponse{Version: "v2", Healthz: "ok", KeyID: s.keyID}, nil
}

func (s *stubProvider) Encrypt(ctx context.Context, uid string, plaintext []byte) (*service.EncryptResponse, error) {
	if s.blockWait > 0 {
		select {
		case <-time.After(s.blockWait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s.lastUID = uid
	return &service.EncryptResponse{
		Ciphertext:  append([]byte("sealed:"), plaintext...),
		KeyID:       s.keyID,
		Annotations: map[string][]byte{"v2.kleidi.beezy.dev": []byte("1")},
	}, nil
}

func (s *stubProvider) Decrypt(_ context.Context, uid string, req *service.DecryptRequest) ([]byte, error) {
	s.lastUID = uid
	if !bytes.HasPrefix(req.Ciphertext, []byte("sealed:")) {
		return nil, errors.New("decrypt failed")
	}
	return bytes.TrimPrefix(req.Ciphertext, []byte("sealed:")), nil
}

func TestCryptoServerStatusEncryptDecrypt(t *testing.T) {
	prov := &stubProvider{name: "tpm2", keyID: "key-v1"}
	srv := NewServer(prov, 2*time.Second, observability.NewMetrics())
	ctx := context.Background()

	st, err := srv.Status(ctx, &cryptov1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if st.GetHealthz() != "ok" || st.GetProvider() != "tpm2" || st.GetKeyId() != "key-v1" {
		t.Fatalf("unexpected StatusResponse: %+v", st)
	}

	binaryPayload := []byte{0x00, 0xff, 0x10, 0x20, 'k', 'l', 'e', 'i', 'd', 'i'}
	enc, err := srv.Encrypt(ctx, &cryptov1.EncryptRequest{Plaintext: binaryPayload})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if prov.lastUID == "" {
		t.Fatal("expected Encrypt to auto-populate UID when omitted")
	}
	if enc.GetKeyId() != "key-v1" {
		t.Fatalf("expected key_id key-v1, got %q", enc.GetKeyId())
	}

	dec, err := srv.Decrypt(ctx, &cryptov1.DecryptRequest{
		Ciphertext:  enc.GetCiphertext(),
		KeyId:       enc.GetKeyId(),
		Annotations: enc.GetAnnotations(),
		Uid:         "caller-uid",
	})
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if prov.lastUID != "caller-uid" {
		t.Errorf("expected caller-uid, got %q", prov.lastUID)
	}
	if !bytes.Equal(dec.GetPlaintext(), binaryPayload) {
		t.Fatalf("plaintext mismatch: got %x want %x", dec.GetPlaintext(), binaryPayload)
	}
}

func TestCryptoServerDegradedValidationAndTimeout(t *testing.T) {
	prov := &stubProvider{name: "hvault", keyID: "key-v1", statusErr: errors.New("vault sealed")}
	srv := NewServer(prov, 30*time.Millisecond, observability.NewMetrics())

	degraded, err := srv.Status(context.Background(), &cryptov1.StatusRequest{})
	if err != nil {
		t.Fatalf("expected nil RPC error on degraded status, got %v", err)
	}
	if degraded.GetHealthz() != "nok" || degraded.GetProvider() != "hvault" {
		t.Fatalf("unexpected degraded response: %+v", degraded)
	}

	if _, err := srv.Decrypt(context.Background(), &cryptov1.DecryptRequest{KeyId: "key-v1"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for empty ciphertext, got %v", err)
	}
	if _, err := srv.Decrypt(context.Background(), &cryptov1.DecryptRequest{Ciphertext: []byte("abc")}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for empty key_id, got %v", err)
	}

	prov.blockWait = 200 * time.Millisecond
	if _, err := srv.Encrypt(context.Background(), &cryptov1.EncryptRequest{Plaintext: []byte("slow")}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on slow provider, got %v", err)
	}

	nilSrv := NewServer(nil, time.Second, nil)
	if _, err := nilSrv.Status(context.Background(), &cryptov1.StatusRequest{}); status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal for nil provider on Status, got %v", err)
	}
	if _, err := nilSrv.Encrypt(context.Background(), &cryptov1.EncryptRequest{}); status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal for nil provider on Encrypt, got %v", err)
	}
	if _, err := nilSrv.Decrypt(context.Background(), &cryptov1.DecryptRequest{Ciphertext: []byte("a"), KeyId: "k"}); status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal for nil provider on Decrypt, got %v", err)
	}
}
