//go:build cgo

/*
Forked from the KMSv2 mockup example
Source: https://github.com/kubernetes/kms.git
Apache 2.0 License
*/

package providers

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/beezy-dev/kleidi/v2/internal/core"
	"github.com/eclipse-keypont/crypto11"
	"go.uber.org/zap"
	"k8s.io/kms/pkg/service"
)

var _ core.Provider = &pkcs11RemoteService{}

type pkcs11KeyConfig struct {
	ActiveKeyLabel string   `json:"activeKeyLabel"`
	KeyLabels      []string `json:"keyLabels"`
}

type pkcs11RemoteService struct {
	p11Ctx      *crypto11.Context
	closeOnce   sync.Once
	closeDone   chan struct{}
	closeErr    error
	mu          sync.RWMutex
	activeKeyID string
	keys        map[string]cipher.AEAD
	healthCheck func(context.Context) error
}

// Name returns the provider identifier.
func (s *pkcs11RemoteService) Name() string {
	return "pkcs11"
}

// Close releases the underlying PKCS#11 context once. It returns early with the
// context error if the HSM does not release within ctx; the release then continues
// in the background.
func (s *pkcs11RemoteService) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.closeDone = make(chan struct{})
		go func() {
			defer close(s.closeDone)
			if s.p11Ctx != nil {
				s.closeErr = s.p11Ctx.Close()
			}
		}()
	})
	select {
	case <-s.closeDone:
		return s.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// parsePKCS11KeyConfig reads the Kleidi-specific keys (activeKeyLabel, keyLabels) from the
// same JSON file that crypto11.ConfigureFromFile consumes; crypto11 ignores unknown fields.
func parsePKCS11KeyConfig(configFilePath, defaultKeyID string) (string, []string, error) {
	cleanPath := filepath.Clean(configFilePath)
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- configFilePath is an operator-supplied CLI flag path
	if err != nil {
		return "", nil, fmt.Errorf("failed to read PKCS#11 config file %q: %w", cleanPath, err)
	}

	var cfg pkcs11KeyConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", nil, fmt.Errorf("invalid PKCS#11 JSON config %q: %w", cleanPath, err)
	}

	activeID := cfg.ActiveKeyLabel
	if activeID == "" {
		activeID = defaultKeyID
	}
	if activeID == "" {
		return "", nil, errors.New("/!\\ invalid keyID")
	}

	seen := map[string]struct{}{activeID: {}}
	labels := []string{activeID}
	for _, label := range cfg.KeyLabels {
		if label == "" {
			continue
		}
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			labels = append(labels, label)
		}
	}
	return activeID, labels, nil
}

// NewPKCS11RemoteService creates a new PKCS11 core.Provider with SoftHSMv2 configuration and key labels.
func NewPKCS11RemoteService(configFilePath, keyID string) (core.Provider, error) {
	activeID, labels, err := parsePKCS11KeyConfig(configFilePath, keyID)
	if err != nil {
		return nil, err
	}

	ctx, err := crypto11.ConfigureFromFile(filepath.Clean(configFilePath))
	if err != nil {
		return nil, fmt.Errorf("/!\\ %v", err)
	}

	keys := make(map[string]cipher.AEAD, len(labels))
	for _, label := range labels {
		key, findErr := ctx.FindKey(nil, []byte(label))
		if findErr != nil {
			_ = ctx.Close()
			return nil, findErr
		}
		if key == nil {
			_ = ctx.Close()
			return nil, fmt.Errorf("/!\\ key %q not found", label)
		}
		aead, gcmErr := key.NewGCM()
		if gcmErr != nil {
			_ = ctx.Close()
			return nil, gcmErr
		}
		keys[label] = aead
	}

	svc := &pkcs11RemoteService{
		p11Ctx:      ctx,
		activeKeyID: activeID,
		keys:        keys,
	}
	svc.healthCheck = svc.probeActiveKey
	return svc, nil
}

// probeActiveKey verifies the HSM is reachable and the active key usable by
// performing a real AEAD seal/open round-trip on the active key.
func (s *pkcs11RemoteService) probeActiveKey(context.Context) error {
	activeID, aead := s.getActiveKey()
	if aead == nil {
		return fmt.Errorf("/!\\ active key %q unavailable", activeID)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	probe := []byte(healthy)
	sealed := aead.Seal(nil, nonce, probe, []byte(activeID))
	opened, err := aead.Open(nil, nonce, sealed, []byte(activeID))
	if err != nil {
		return fmt.Errorf("/!\\ active key %q round-trip failed: %w", activeID, err)
	}
	if !bytes.Equal(opened, probe) {
		return fmt.Errorf("/!\\ active key %q round-trip mismatch", activeID)
	}
	return nil
}

func (s *pkcs11RemoteService) getActiveKey() (string, cipher.AEAD) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeKeyID, s.keys[s.activeKeyID]
}

func (s *pkcs11RemoteService) getKey(id string) (cipher.AEAD, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	aead, ok := s.keys[id]
	return aead, ok
}

func (s *pkcs11RemoteService) Encrypt(ctx context.Context, uid string, plaintext []byte) (*service.EncryptResponse, error) {
	zap.L().Debug("Received encrypt request", zap.String("uid", uid))
	activeID, aead := s.getActiveKey()
	if aead == nil {
		return nil, fmt.Errorf("/!\\ active key %q unavailable", activeID)
	}

	nonceSize := aead.NonceSize()
	nonce := make([]byte, nonceSize)

	n, err := rand.Read(nonce)
	if err != nil {
		return nil, err
	}

	if n != nonceSize {
		return nil, fmt.Errorf("/!\\ unable to read sufficient random bytes")
	}

	cipherText := aead.Seal(nonce, nonce, plaintext, []byte(activeID))

	return &service.EncryptResponse{
		Ciphertext: cipherText,
		KeyID:      activeID,
		Annotations: map[string][]byte{
			annotationKey: []byte("1"),
		},
	}, nil
}

func (s *pkcs11RemoteService) Decrypt(ctx context.Context, uid string, req *service.DecryptRequest) ([]byte, error) {
	zap.L().Debug("Received decrypt request", zap.String("uid", uid))

	if len(req.Annotations) != 1 {
		return nil, fmt.Errorf("/!\\ invalid annotations")
	}

	if v, ok := req.Annotations[annotationKey]; !ok || string(v) != "1" {
		return nil, fmt.Errorf("/!\\ invalid version in annotations")
	}

	aead, ok := s.getKey(req.KeyID)
	if !ok || aead == nil {
		return nil, fmt.Errorf("/!\\ invalid keyID")
	}

	nonceSize := aead.NonceSize()

	data := req.Ciphertext
	if len(data) < nonceSize {
		return nil, fmt.Errorf("/!\\ stored data was shorter than the required size")
	}

	plaintext, err := aead.Open(nil, data[:nonceSize], data[nonceSize:], []byte(req.KeyID))
	if err != nil {
		zap.L().Error("PKCS#11 decrypt failed", zap.String("uid", uid), zap.String("keyID", req.KeyID), zap.Error(err))
		return nil, errors.New("/!\\ decryption failed")
	}
	return plaintext, nil
}

func (s *pkcs11RemoteService) Status(ctx context.Context) (*service.StatusResponse, error) {
	activeID, _ := s.getActiveKey()
	if s.healthCheck != nil {
		if err := s.healthCheck(ctx); err != nil {
			zap.L().Error("PKCS#11 health check failed", zap.Error(err))
			return &service.StatusResponse{
				Version: "v2",
				Healthz: healthNOK,
				KeyID:   activeID,
			}, err
		}
	}
	return &service.StatusResponse{
		Version: "v2",
		Healthz: healthOK,
		KeyID:   activeID,
	}, nil
}
