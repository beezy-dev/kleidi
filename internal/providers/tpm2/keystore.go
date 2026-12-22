package tpm2provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const activePointerFile = "active.json"

// SealedKeyRecord persists one versioned TPM-sealed KEK blob on disk.
type SealedKeyRecord struct {
	KeyID      string           `json:"keyID"`
	Version    int              `json:"version"`
	CreatedAt  string           `json:"createdAt"`
	PublicB64  string           `json:"publicB64"`
	PrivateB64 string           `json:"privateB64"`
	PCRPolicy  *PCRPolicyConfig `json:"pcrPolicy,omitempty"`
}

// ActivePointer records which KeyID is currently active for Encrypt().
type ActivePointer struct {
	ActiveKeyID string `json:"activeKeyID"`
	UpdatedAt   string `json:"updatedAt"`
}

// FormatKeyID constructs a KMSv2-compliant versioned key ID.
func FormatKeyID(version int, unixTS int64) string {
	return fmt.Sprintf("%s_v%d_%d", keyIDPrefix, version, unixTS)
}

func validateRecordFilename(keyID string) error {
	if keyID == "" || strings.Contains(keyID, "/") || strings.Contains(keyID, `\`) || strings.Contains(keyID, "..") {
		return fmt.Errorf("invalid keyID %q", keyID)
	}
	return nil
}

func writeJSONAtomic(dir, filename string, value any) error {
	cleanDir := filepath.Clean(dir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return fmt.Errorf("create key directory %q: %w", cleanDir, err)
	}

	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(cleanDir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	target := filepath.Join(cleanDir, filename)
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanupTmp = false
	return syncDir(cleanDir)
}

// syncDir fsyncs a directory so a preceding rename survives power loss.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- directory derived from configured KeyDir
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync directory %q: %w", dir, syncErr)
	}
	return closeErr
}

// RemoveKeyRecord deletes a persisted key record (used to roll back a failed rotation).
func RemoveKeyRecord(keyDir, keyID string) error {
	if err := validateRecordFilename(keyID); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(filepath.Clean(keyDir), keyID+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Clean(keyDir))
}

// SaveKeyRecord atomically persists a sealed KEK record in keyDir.
func SaveKeyRecord(keyDir string, rec *SealedKeyRecord) error {
	if rec == nil {
		return errors.New("key record cannot be nil")
	}
	if err := validateRecordFilename(rec.KeyID); err != nil {
		return err
	}
	return writeJSONAtomic(keyDir, rec.KeyID+".json", rec)
}

// SaveActiveKeyID atomically updates active.json in keyDir.
func SaveActiveKeyID(keyDir, activeKeyID string) error {
	if err := validateRecordFilename(activeKeyID); err != nil {
		return err
	}
	ptr := ActivePointer{
		ActiveKeyID: activeKeyID,
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	return writeJSONAtomic(keyDir, activePointerFile, ptr)
}

// LoadActiveKeyID reads active.json from keyDir, returning empty string if absent.
func LoadActiveKeyID(keyDir string) (string, error) {
	cleanPath := filepath.Clean(filepath.Join(keyDir, activePointerFile))
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- active pointer path is derived from configured KeyDir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	var ptr ActivePointer
	if err := json.Unmarshal(data, &ptr); err != nil {
		return "", fmt.Errorf("invalid %s: %w", cleanPath, err)
	}
	return ptr.ActiveKeyID, nil
}

// LoadAllKeyRecords loads and version-sorts all sealed key records from keyDir.
func LoadAllKeyRecords(keyDir string) ([]*SealedKeyRecord, error) {
	cleanDir := filepath.Clean(keyDir)
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read keyDir %q: %w", cleanDir, err)
	}

	var records []*SealedKeyRecord
	seen := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == activePointerFile || !strings.HasSuffix(name, ".json") {
			continue
		}
		recPath := filepath.Join(cleanDir, name)
		data, readErr := os.ReadFile(recPath) // #nosec G304 -- record path is enumerated inside configured KeyDir
		if readErr != nil {
			return nil, fmt.Errorf("read key record %q: %w", recPath, readErr)
		}
		var rec SealedKeyRecord
		if unmarshalErr := json.Unmarshal(data, &rec); unmarshalErr != nil {
			return nil, fmt.Errorf("invalid key record %q: %w", recPath, unmarshalErr)
		}
		if err := validateRecordFilename(rec.KeyID); err != nil {
			return nil, err
		}
		if want := rec.KeyID + ".json"; name != want {
			return nil, fmt.Errorf("key record %q does not match its keyID %q (expected filename %q)", recPath, rec.KeyID, want)
		}
		if prev, dup := seen[rec.KeyID]; dup {
			return nil, fmt.Errorf("duplicate keyID %q in %q and %q", rec.KeyID, prev, recPath)
		}
		seen[rec.KeyID] = recPath
		records = append(records, &rec)
	}

	sort.Slice(records, func(i, j int) bool {
		if records[i].Version != records[j].Version {
			return records[i].Version < records[j].Version
		}
		return records[i].KeyID < records[j].KeyID
	})
	return records, nil
}

// NextKeyVersion returns one higher than the highest version in records.
func NextKeyVersion(records []*SealedKeyRecord) int {
	maxVer := 0
	for _, r := range records {
		if r.Version > maxVer {
			maxVer = r.Version
		}
	}
	return maxVer + 1
}
