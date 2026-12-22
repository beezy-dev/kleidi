package tpm2provider

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/beezy-dev/kleidi/v2/internal/core"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"go.uber.org/zap"
	"k8s.io/kms/pkg/service"
)

const (
	keyIDPrefix       = "kleidi-kms-plugin"
	annotationKey     = "v2.kleidi.beezy.dev"
	annotationVersion = "1"
	healthOK          = "ok"
	healthNOK         = "nok"
	kekByteSize       = 32
	statusLockWait    = 2 * time.Second
)

var _ core.Provider = &Service{}

// Service implements core.Provider backed by a TPM 2.0 device and sealed AES-256-GCM KEKs.
type Service struct {
	cfg *Config

	tpmMu        sync.Mutex
	rwc          transport.TPMCloser
	srkHandle    tpm2.TPMHandle
	srkName      tpm2.TPM2BName
	srkTransient bool
	closeOnce    sync.Once

	keyMu       sync.RWMutex
	activeKeyID string
	keys        map[string]cipher.AEAD
	records     []*SealedKeyRecord
}

// Name returns the provider identifier.
func (s *Service) Name() string {
	return "tpm2"
}

// NewService opens a TPM 2.0 provider from a JSON config file path.
func NewService(ctx context.Context, configPath string) (core.Provider, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	return NewServiceWithConfig(ctx, cfg)
}

// NewServiceWithConfig initializes a TPM 2.0 provider from an in-memory Config.
func NewServiceWithConfig(ctx context.Context, cfg *Config) (*Service, error) {
	cfgCopy := *cfg
	cfgCopy.ApplyDefaults()
	if err := cfgCopy.Validate(); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	srkCfgHandle, err := cfgCopy.ParseSRKHandle()
	if err != nil {
		return nil, err
	}

	rwc, err := OpenTransport(cfgCopy.Device)
	if err != nil {
		return nil, fmt.Errorf("open TPM transport %q: %w", cfgCopy.Device, err)
	}

	svc := &Service{
		cfg:  &cfgCopy,
		rwc:  rwc,
		keys: make(map[string]cipher.AEAD),
	}

	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = svc.Close(context.Background())
		}
	}()

	srkHandle, srkName, _, transient, err := ensureSRK(rwc, srkCfgHandle)
	if err != nil {
		return nil, err
	}
	svc.srkHandle = srkHandle
	svc.srkName = srkName
	svc.srkTransient = transient

	if err := svc.loadOrInitKeys(); err != nil {
		return nil, err
	}

	closeOnErr = false
	zap.L().Info("Initialized TPM 2.0 provider",
		zap.String("device", cfgCopy.Device),
		zap.String("activeKeyID", svc.getActiveKeyID()),
	)
	return svc, nil
}

func (s *Service) loadOrInitKeys() error {
	records, err := LoadAllKeyRecords(s.cfg.KeyDir)
	if err != nil {
		return err
	}

	authValue := s.cfg.ResolveAuthValue()
	defer zeroBytes(authValue)

	if len(records) == 0 {
		if !s.cfg.AutoInitEnabled() {
			return fmt.Errorf("no sealed TPM keys found in %q and autoInit is false", s.cfg.KeyDir)
		}
		rec, aead, initErr := s.createSealedKeyVersion(1, authValue)
		if initErr != nil {
			return initErr
		}
		records = []*SealedKeyRecord{rec}
		s.keyMu.Lock()
		s.records = records
		s.keys[rec.KeyID] = aead
		s.activeKeyID = rec.KeyID
		s.keyMu.Unlock()
		return nil
	}

	loaded := make(map[string]cipher.AEAD, len(records))
	for _, rec := range records {
		kek, unsealErr := unsealKEK(s.rwc, s.srkHandle, s.srkName, rec, authValue)
		if unsealErr != nil {
			return unsealErr
		}
		aead, aeadErr := newAESGCMAEAD(kek)
		zeroBytes(kek)
		if aeadErr != nil {
			return aeadErr
		}
		loaded[rec.KeyID] = aead
	}

	activeID := s.cfg.ActiveKeyID
	if activeID == "" {
		ptrID, ptrErr := LoadActiveKeyID(s.cfg.KeyDir)
		if ptrErr != nil {
			return ptrErr
		}
		activeID = ptrID
	}
	if activeID == "" {
		activeID = records[len(records)-1].KeyID
	}
	if _, ok := loaded[activeID]; !ok {
		return fmt.Errorf("active keyID %q not found in keyDir %q", activeID, s.cfg.KeyDir)
	}

	s.keyMu.Lock()
	s.records = records
	s.keys = loaded
	s.activeKeyID = activeID
	s.keyMu.Unlock()
	return nil
}

func newAESGCMAEAD(kek []byte) (cipher.AEAD, error) {
	if len(kek) != kekByteSize {
		return nil, fmt.Errorf("invalid KEK length %d (expected %d bytes)", len(kek), kekByteSize)
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Service) createSealedKeyVersion(version int, authValue []byte) (*SealedKeyRecord, cipher.AEAD, error) {
	kek, err := getHybridRandom(s.rwc, kekByteSize)
	if err != nil {
		return nil, nil, err
	}
	defer zeroBytes(kek)

	aead, err := newAESGCMAEAD(kek)
	if err != nil {
		return nil, nil, err
	}

	var pcrCfg *PCRPolicyConfig
	if s.cfg.PCRPolicy.Enabled {
		c := s.cfg.PCRPolicy
		pcrCfg = &c
	}

	pubB64, privB64, err := sealKEK(s.rwc, s.srkHandle, s.srkName, kek, authValue, pcrCfg)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	rec := &SealedKeyRecord{
		KeyID:      FormatKeyID(version, now.Unix()),
		Version:    version,
		CreatedAt:  now.Format(time.RFC3339),
		PublicB64:  pubB64,
		PrivateB64: privB64,
		PCRPolicy:  pcrCfg,
	}
	if err := SaveKeyRecord(s.cfg.KeyDir, rec); err != nil {
		return nil, nil, err
	}
	if err := SaveActiveKeyID(s.cfg.KeyDir, rec.KeyID); err != nil {
		// Roll back so disk never holds a record the in-memory state does not know about.
		_ = RemoveKeyRecord(s.cfg.KeyDir, rec.KeyID)
		return nil, nil, err
	}
	return rec, aead, nil
}

// Rotate generates and seals a new active KEK version while keeping prior versions decryptable.
func (s *Service) Rotate(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	s.tpmMu.Lock()
	defer s.tpmMu.Unlock()

	if s.rwc == nil {
		return "", errors.New("tpm2 transport is closed")
	}

	s.keyMu.RLock()
	nextVer := NextKeyVersion(s.records)
	s.keyMu.RUnlock()

	authValue := s.cfg.ResolveAuthValue()
	defer zeroBytes(authValue)

	rec, aead, err := s.createSealedKeyVersion(nextVer, authValue)
	if err != nil {
		return "", err
	}

	s.keyMu.Lock()
	s.records = append(s.records, rec)
	s.keys[rec.KeyID] = aead
	s.activeKeyID = rec.KeyID
	s.keyMu.Unlock()

	zap.L().Info("Rotated TPM 2.0 active key", zap.String("keyID", rec.KeyID))
	return rec.KeyID, nil
}

func (s *Service) getActiveKey() (string, cipher.AEAD) {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return s.activeKeyID, s.keys[s.activeKeyID]
}

func (s *Service) getActiveKeyID() string {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return s.activeKeyID
}

func (s *Service) getKey(keyID string) (cipher.AEAD, bool) {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	aead, ok := s.keys[keyID]
	return aead, ok
}

// Encrypt seals plaintext under the active TPM-protected AES-256-GCM key.
//
// Nonces are random 96-bit values, so a single key must not protect more than
// ~2^32 messages (NIST SP 800-38D); operators must rotate keys well before that.
func (s *Service) Encrypt(ctx context.Context, uid string, plaintext []byte) (*service.EncryptResponse, error) {
	zap.L().Debug("Received encrypt request", zap.String("uid", uid))
	if err := ctx.Err(); err != nil {
		return nil, err
	}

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
		return nil, errors.New("/!\\ unable to read sufficient random bytes")
	}

	cipherText := aead.Seal(nonce, nonce, plaintext, []byte(activeID))
	return &service.EncryptResponse{
		Ciphertext: cipherText,
		KeyID:      activeID,
		Annotations: map[string][]byte{
			annotationKey: []byte(annotationVersion),
		},
	}, nil
}

// Decrypt verifies KMSv2 annotations and decrypts ciphertext using the historical or active KeyID.
func (s *Service) Decrypt(ctx context.Context, uid string, req *service.DecryptRequest) ([]byte, error) {
	zap.L().Debug("Received decrypt request", zap.String("uid", uid))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req == nil || len(req.Annotations) != 1 {
		return nil, errors.New("/!\\ decrypt failed")
	}
	if v, ok := req.Annotations[annotationKey]; !ok || string(v) != annotationVersion {
		return nil, errors.New("/!\\ decrypt failed")
	}

	aead, ok := s.getKey(req.KeyID)
	if !ok || aead == nil {
		return nil, errors.New("/!\\ decrypt failed")
	}

	nonceSize := aead.NonceSize()
	if len(req.Ciphertext) < nonceSize {
		return nil, errors.New("/!\\ decrypt failed")
	}

	plaintext, err := aead.Open(nil, req.Ciphertext[:nonceSize], req.Ciphertext[nonceSize:], []byte(req.KeyID))
	if err != nil {
		return nil, errors.New("/!\\ decrypt failed")
	}
	return plaintext, nil
}

// tryLockTPM attempts to acquire tpmMu within wait, honoring ctx.
func (s *Service) tryLockTPM(ctx context.Context, wait time.Duration) bool {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if s.tpmMu.TryLock() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
}

// Status probes the live TPM 2.0 device and verifies the active AEAD key.
func (s *Service) Status(ctx context.Context) (*service.StatusResponse, error) {
	activeID, aead := s.getActiveKey()
	respNOK := &service.StatusResponse{
		Version: "v2",
		Healthz: healthNOK,
		KeyID:   activeID,
	}

	if err := ctx.Err(); err != nil {
		return respNOK, err
	}
	if aead == nil || activeID == "" {
		return respNOK, errors.New("no active TPM key loaded")
	}

	// Never let a long TPM operation (e.g. rotation) stall health probes: if the
	// TPM is busy, the in-flight operation is itself proof of liveness, so fall
	// back to the in-memory AEAD self-test below.
	if s.tryLockTPM(ctx, statusLockWait) {
		rwc := s.rwc
		var probeErr error
		if rwc == nil {
			probeErr = errors.New("tpm2 transport is closed")
		} else {
			probeErr = probeCapability(rwc)
		}
		s.tpmMu.Unlock()

		if probeErr != nil {
			zap.L().Error("TPM 2.0 capability probe failed", zap.Error(probeErr))
			return respNOK, probeErr
		}
	} else {
		zap.L().Debug("TPM busy; skipping capability probe for this health check")
	}

	if _, err := s.Encrypt(ctx, "healthz", []byte("healthy")); err != nil {
		zap.L().Error("TPM 2.0 active AEAD self-test failed", zap.Error(err))
		return respNOK, err
	}

	return &service.StatusResponse{
		Version: "v2",
		Healthz: healthOK,
		KeyID:   activeID,
	}, nil
}

// Close flushes any transient SRK handle and closes the TPM transport connection once.
func (s *Service) Close(ctx context.Context) error {
	done := make(chan error, 1)
	go func() {
		var closeErr error
		s.closeOnce.Do(func() {
			s.tpmMu.Lock()
			defer s.tpmMu.Unlock()
			if s.rwc != nil {
				if s.srkTransient && s.srkHandle != 0 {
					_, _ = tpm2.FlushContext{FlushHandle: s.srkHandle}.Execute(s.rwc)
				}
				closeErr = s.rwc.Close()
				s.rwc = nil
			}
		})
		done <- closeErr
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
