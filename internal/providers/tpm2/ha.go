package tpm2provider

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// SRKPublicBundle exports a target node's public Storage Root Key so a seed node
// can wrap a cluster KEK specifically for that target TPM using TPM2_Duplicate.
type SRKPublicBundle struct {
	Handle       string `json:"handle"`
	SRKPublicB64 string `json:"srkPublicB64"`
}

// DuplicateBundle carries a TPM2_Duplicate-wrapped cluster KEK targeted to a
// specific node's SRK public key for import via TPM2_Import.
type DuplicateBundle struct {
	KeyID           string           `json:"keyID"`
	Version         int              `json:"version"`
	CreatedAt       string           `json:"createdAt"`
	ObjectPublicB64 string           `json:"objectPublicB64"`
	DuplicateB64    string           `json:"duplicateB64"`
	InSymSeedB64    string           `json:"inSymSeedB64"`
	PCRPolicy       *PCRPolicyConfig `json:"pcrPolicy,omitempty"`
}

// ExportSRKPublic reads or creates the local node's SRK and returns its public bundle.
func ExportSRKPublic(cfg *Config) (*SRKPublicBundle, error) {
	if err := cfg.Validate(); err != nil {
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

	srkHandle, _, pub, transient, err := ensureSRK(rwc, srkCfgHandle)
	if err != nil {
		return nil, err
	}
	if transient {
		defer func() {
			_, _ = tpm2.FlushContext{FlushHandle: srkHandle}.Execute(rwc)
		}()
	}

	pub2B := tpm2.New2B(*pub)
	return &SRKPublicBundle{
		Handle:       fmt.Sprintf("0x%08x", uint32(srkHandle)),
		SRKPublicB64: base64.StdEncoding.EncodeToString(tpm2.Marshal(pub2B)),
	}, nil
}

// WrapKeyForNode unseals the seed node's keyID (or active key when keyID is empty) and
// wraps it via tpm2.CreateDuplicate for targetSRK so another control-plane node can import it.
func WrapKeyForNode(cfg *Config, keyID string, targetSRK *SRKPublicBundle) (*DuplicateBundle, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if targetSRK == nil || targetSRK.SRKPublicB64 == "" {
		return nil, errors.New("target SRK public bundle cannot be empty")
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
	if transient {
		defer func() {
			_, _ = tpm2.FlushContext{FlushHandle: srkHandle}.Execute(rwc)
		}()
	}

	authValue := cfg.ResolveAuthValue()
	defer zeroBytes(authValue)

	kek, err := unsealKEK(rwc, srkHandle, srkName, rec, authValue)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(kek)

	targetPubRaw, err := base64.StdEncoding.DecodeString(targetSRK.SRKPublicB64)
	if err != nil {
		return nil, fmt.Errorf("decode target SRK public bundle: %w", err)
	}
	targetPub2B, err := tpm2.Unmarshal[tpm2.TPM2BPublic](targetPubRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal target SRK TPM2BPublic: %w", err)
	}
	targetPub, err := targetPub2B.Contents()
	if err != nil {
		return nil, fmt.Errorf("extract target SRK TPMTPublic: %w", err)
	}
	encapKey, err := tpm2.ImportEncapsulationKey(targetPub)
	if err != nil {
		return nil, fmt.Errorf("import target encapsulation key: %w", err)
	}

	return wrapDuplicateBlob(encapKey, rec, kek, authValue, rwc)
}

func wrapDuplicateBlob(encapKey tpm2.LabeledEncapsulationKey, rec *SealedKeyRecord, kek, authValue []byte, rwc transport.TPM) (*DuplicateBundle, error) {
	dupPub, sensBytes, err := makeDuplicableSealedBlob(rwc, kek, authValue, rec.PCRPolicy)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(sensBytes)

	dupName, err := tpm2.ObjectName(dupPub)
	if err != nil {
		return nil, fmt.Errorf("compute duplicated object name: %w", err)
	}

	duplicate, encSecret, err := tpm2.CreateDuplicate(rand.Reader, encapKey, dupName.Buffer, sensBytes)
	if err != nil {
		return nil, fmt.Errorf("tpm2.CreateDuplicate failed: %w", err)
	}

	return &DuplicateBundle{
		KeyID:           rec.KeyID,
		Version:         rec.Version,
		CreatedAt:       rec.CreatedAt,
		ObjectPublicB64: base64.StdEncoding.EncodeToString(tpm2.Marshal(tpm2.New2B(*dupPub))),
		DuplicateB64:    base64.StdEncoding.EncodeToString(duplicate),
		InSymSeedB64:    base64.StdEncoding.EncodeToString(encSecret),
		PCRPolicy:       rec.PCRPolicy,
	}, nil
}

// ImportDuplicateBundle imports a DuplicateBundle into the target node's local TPM
// using TPM2_Import, verifies it unseals cleanly, and saves it into KeyDir.
func ImportDuplicateBundle(cfg *Config, bundle *DuplicateBundle) (*SealedKeyRecord, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if bundle == nil || bundle.KeyID == "" {
		return nil, errors.New("duplicate bundle cannot be empty")
	}

	pubRaw, err := base64.StdEncoding.DecodeString(bundle.ObjectPublicB64)
	if err != nil {
		return nil, fmt.Errorf("decode objectPublicB64: %w", err)
	}
	dupRaw, err := base64.StdEncoding.DecodeString(bundle.DuplicateB64)
	if err != nil {
		return nil, fmt.Errorf("decode duplicateB64: %w", err)
	}
	seedRaw, err := base64.StdEncoding.DecodeString(bundle.InSymSeedB64)
	if err != nil {
		return nil, fmt.Errorf("decode inSymSeedB64: %w", err)
	}

	pub2B, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pubRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal duplicated TPM2BPublic: %w", err)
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
	if transient {
		defer func() {
			_, _ = tpm2.FlushContext{FlushHandle: srkHandle}.Execute(rwc)
		}()
	}

	impRsp, err := tpm2.Import{
		ParentHandle: tpm2.NamedHandle{
			Handle: srkHandle,
			Name:   srkName,
		},
		ObjectPublic: *pub2B,
		Duplicate:    tpm2.TPM2BPrivate{Buffer: dupRaw},
		InSymSeed:    tpm2.TPM2BEncryptedSecret{Buffer: seedRaw},
	}.Execute(rwc)
	if err != nil {
		return nil, fmt.Errorf("TPM2_Import failed: %w", err)
	}

	rec := &SealedKeyRecord{
		KeyID:      bundle.KeyID,
		Version:    bundle.Version,
		CreatedAt:  bundle.CreatedAt,
		PublicB64:  base64.StdEncoding.EncodeToString(tpm2.Marshal(*pub2B)),
		PrivateB64: base64.StdEncoding.EncodeToString(tpm2.Marshal(impRsp.OutPrivate)),
		PCRPolicy:  bundle.PCRPolicy,
	}

	authValue := cfg.ResolveAuthValue()
	defer zeroBytes(authValue)

	kek, err := unsealKEK(rwc, srkHandle, srkName, rec, authValue)
	if err != nil {
		return nil, fmt.Errorf("imported key failed verification unseal: %w", err)
	}
	zeroBytes(kek)

	if err := persistImportedRecord(cfg.KeyDir, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func persistImportedRecord(keyDir string, rec *SealedKeyRecord) error {
	existing, err := LoadAllKeyRecords(keyDir)
	if err != nil {
		return err
	}
	if err := SaveKeyRecord(keyDir, rec); err != nil {
		return err
	}
	currentActive, err := LoadActiveKeyID(keyDir)
	if err != nil {
		return err
	}
	highest := 0
	for _, r := range existing {
		if r.KeyID == currentActive && r.Version > highest {
			highest = r.Version
		}
	}
	if currentActive == "" || rec.Version >= highest {
		return SaveActiveKeyID(keyDir, rec.KeyID)
	}
	return nil
}

func findTargetRecord(cfg *Config, records []*SealedKeyRecord, keyID string) (*SealedKeyRecord, error) {
	targetID := keyID
	if targetID == "" {
		targetID = cfg.ActiveKeyID
	}
	if targetID == "" {
		ptrID, err := LoadActiveKeyID(cfg.KeyDir)
		if err != nil {
			return nil, err
		}
		targetID = ptrID
	}
	if targetID == "" {
		return records[len(records)-1], nil
	}
	for _, r := range records {
		if r.KeyID == targetID {
			return r, nil
		}
	}
	return nil, fmt.Errorf("keyID %q not found in %q", targetID, cfg.KeyDir)
}

// WriteJSONFile writes any HA/escrow bundle to path with mode 0600.
func WriteJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	cleanPath := filepath.Clean(path)
	return os.WriteFile(cleanPath, data, 0o600) // #nosec G304 -- operator-supplied output file path
}

// ReadJSONFile reads a JSON bundle from path into target.
func ReadJSONFile[T any](path string) (*T, error) {
	cleanPath := filepath.Clean(path)
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- operator-supplied input file path
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
