package tpm2provider

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/go-tpm/tpm2"
)

const (
	escrowFormatVersion = 1
	escrowKDFName       = "pbkdf2-sha256"
	escrowIterations    = 600000
	escrowSaltBytes     = 32

	// escrowMinPassphraseLen guards the offline-brute-forceable DR bundle.
	escrowMinPassphraseLen = 16
	// Accepted PBKDF2 iteration bounds when reading a bundle (DoS / downgrade guard).
	escrowMinIterations = 100000
	escrowMaxIterations = 10000000
)

// EscrowBundle stores an offline passphrase-encrypted disaster-recovery backup of a KEK.
type EscrowBundle struct {
	Version       int              `json:"version"`
	KeyID         string           `json:"keyID"`
	KeyVersion    int              `json:"keyVersion"`
	CreatedAt     string           `json:"createdAt"`
	KDF           string           `json:"kdf"`
	Iterations    int              `json:"iterations"`
	SaltB64       string           `json:"saltB64"`
	NonceB64      string           `json:"nonceB64"`
	CiphertextB64 string           `json:"ciphertextB64"`
	PCRPolicy     *PCRPolicyConfig `json:"pcrPolicy,omitempty"`
}

// ExportEscrow unseals the configured TPM key (or active key when keyID is empty)
// and encrypts it with a PBKDF2-SHA256 derived AES-256-GCM wrapping key.
func ExportEscrow(cfg *Config, keyID, passphrase string) (*EscrowBundle, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if len(passphrase) < escrowMinPassphraseLen {
		return nil, fmt.Errorf("escrow passphrase must be at least %d characters", escrowMinPassphraseLen)
	}

	records, err := LoadAllKeyRecords(cfg.KeyDir)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("no sealed keys found in %q", cfg.KeyDir)
	}
	rec, err := findTargetRecord(cfg, records, keyID)
	if err != nil {
		return nil, err
	}

	srkCfgHandle, err := cfg.ParseSRKHandle()
	if err != nil {
		return nil, err
	}
	rwc, err := OpenTransport(cfg.Device)
	if err != nil {
		return nil, fmt.Errorf("open TPM transport %q: %w", cfg.Device, err)
	}
	defer func() { _ = rwc.Close() }()

	srkHandle, srkName, _, transient, err := ensureSRK(rwc, srkCfgHandle)
	if err != nil {
		return nil, err
	}

	authValue := cfg.ResolveAuthValue()
	defer zeroBytes(authValue)

	kek, err := unsealKEK(rwc, srkHandle, srkName, rec, authValue)
	if transient {
		_, _ = tpm2.FlushContext{FlushHandle: srkHandle}.Execute(rwc)
	}
	if err != nil {
		return nil, err
	}
	defer zeroBytes(kek)

	salt := make([]byte, escrowSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate escrow salt: %w", err)
	}

	wrapKey, err := pbkdf2.Key(sha256.New, passphrase, salt, escrowIterations, kekByteSize)
	if err != nil {
		return nil, fmt.Errorf("derive escrow key: %w", err)
	}
	defer zeroBytes(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate escrow nonce: %w", err)
	}

	ct := aead.Seal(nil, nonce, kek, []byte(rec.KeyID))
	return &EscrowBundle{
		Version:       escrowFormatVersion,
		KeyID:         rec.KeyID,
		KeyVersion:    rec.Version,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		KDF:           escrowKDFName,
		Iterations:    escrowIterations,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
		PCRPolicy:     rec.PCRPolicy,
	}, nil
}

// RecoverFromEscrow decrypts an EscrowBundle with passphrase and reseals the KEK
// under the replacement node's TPM SRK.
func RecoverFromEscrow(cfg *Config, bundle *EscrowBundle, passphrase string) (*SealedKeyRecord, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if bundle == nil || bundle.KeyID == "" {
		return nil, errors.New("escrow bundle cannot be empty")
	}
	if bundle.Version != escrowFormatVersion || bundle.KDF != escrowKDFName {
		return nil, fmt.Errorf("unsupported escrow bundle format version=%d kdf=%q", bundle.Version, bundle.KDF)
	}
	if bundle.Iterations < escrowMinIterations || bundle.Iterations > escrowMaxIterations {
		return nil, fmt.Errorf("escrow bundle iterations %d outside accepted range [%d, %d]", bundle.Iterations, escrowMinIterations, escrowMaxIterations)
	}
	if passphrase == "" {
		return nil, errors.New("passphrase cannot be empty")
	}

	salt, err := base64.StdEncoding.DecodeString(bundle.SaltB64)
	if err != nil {
		return nil, fmt.Errorf("decode escrow salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(bundle.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode escrow nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(bundle.CiphertextB64)
	if err != nil {
		return nil, fmt.Errorf("decode escrow ciphertext: %w", err)
	}

	wrapKey, err := pbkdf2.Key(sha256.New, passphrase, salt, bundle.Iterations, kekByteSize)
	if err != nil {
		return nil, fmt.Errorf("derive escrow key: %w", err)
	}
	defer zeroBytes(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("invalid escrow nonce size")
	}

	kek, err := aead.Open(nil, nonce, ct, []byte(bundle.KeyID))
	if err != nil {
		return nil, errors.New("escrow decryption failed (invalid passphrase or tampered bundle)")
	}
	defer zeroBytes(kek)

	srkCfgHandle, err := cfg.ParseSRKHandle()
	if err != nil {
		return nil, err
	}
	rwc, err := OpenTransport(cfg.Device)
	if err != nil {
		return nil, fmt.Errorf("open TPM transport %q: %w", cfg.Device, err)
	}
	defer func() { _ = rwc.Close() }()

	srkHandle, srkName, _, transient, err := ensureSRK(rwc, srkCfgHandle)
	if err != nil {
		return nil, err
	}
	if transient {
		defer func() {
			_, _ = tpm2.FlushContext{FlushHandle: srkHandle}.Execute(rwc)
		}()
	}

	authValue := cfg.ResolveAuthValue()
	defer zeroBytes(authValue)

	pubB64, privB64, err := sealKEK(rwc, srkHandle, srkName, kek, authValue, bundle.PCRPolicy)
	if err != nil {
		return nil, err
	}

	rec := &SealedKeyRecord{
		KeyID:      bundle.KeyID,
		Version:    bundle.KeyVersion,
		CreatedAt:  bundle.CreatedAt,
		PublicB64:  pubB64,
		PrivateB64: privB64,
		PCRPolicy:  bundle.PCRPolicy,
	}
	if err := persistImportedRecord(cfg.KeyDir, rec); err != nil {
		return nil, err
	}
	return rec, nil
}
