package tpm2provider

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustRec(t *testing.T, dir string, ver int, ts int64) *SealedKeyRecord {
	t.Helper()
	rec := &SealedKeyRecord{KeyID: FormatKeyID(ver, ts), Version: ver, PublicB64: "a", PrivateB64: "b"}
	if err := SaveKeyRecord(dir, rec); err != nil {
		t.Fatalf("SaveKeyRecord: %v", err)
	}
	return rec
}

func TestLoadAllKeyRecordsRejectsFilenameMismatch(t *testing.T) {
	dir := t.TempDir()
	rec := mustRec(t, dir, 1, 100)
	if err := os.Rename(filepath.Join(dir, rec.KeyID+".json"), filepath.Join(dir, "other.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAllKeyRecords(dir); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected filename mismatch error, got %v", err)
	}
}

func TestRemoveKeyRecord(t *testing.T) {
	dir := t.TempDir()
	rec := mustRec(t, dir, 1, 100)
	if err := RemoveKeyRecord(dir, rec.KeyID); err != nil {
		t.Fatal(err)
	}
	if err := RemoveKeyRecord(dir, rec.KeyID); err != nil {
		t.Fatalf("removing absent record must be a no-op: %v", err)
	}
	if err := RemoveKeyRecord(dir, "../evil"); err == nil {
		t.Fatal("expected traversal keyID to be rejected")
	}
}

func TestPersistImportedRecordPolicy(t *testing.T) {
	dir := t.TempDir()
	first := &SealedKeyRecord{KeyID: FormatKeyID(1, 100), Version: 1}
	if err := persistImportedRecord(dir, first); err != nil {
		t.Fatal(err)
	}
	if id, _ := LoadActiveKeyID(dir); id != first.KeyID {
		t.Fatalf("first import should be active, got %q", id)
	}

	// Duplicate KeyID must be refused.
	if err := persistImportedRecord(dir, first); err == nil {
		t.Fatal("expected duplicate keyID import to be refused")
	}

	// Equal version, different KeyID: stored but must not displace the active key.
	same := &SealedKeyRecord{KeyID: FormatKeyID(1, 200), Version: 1}
	if err := persistImportedRecord(dir, same); err != nil {
		t.Fatal(err)
	}
	if id, _ := LoadActiveKeyID(dir); id != first.KeyID {
		t.Fatalf("equal version must not take over active, got %q", id)
	}

	newer := &SealedKeyRecord{KeyID: FormatKeyID(2, 300), Version: 2}
	if err := persistImportedRecord(dir, newer); err != nil {
		t.Fatal(err)
	}
	if id, _ := LoadActiveKeyID(dir); id != newer.KeyID {
		t.Fatalf("newer version should become active, got %q", id)
	}
}

func TestRecoverFromEscrowRejectsBadIterations(t *testing.T) {
	cfg := &Config{KeyDir: t.TempDir()}
	cfg.ApplyDefaults()
	for _, iters := range []int{1, escrowMinIterations - 1, escrowMaxIterations + 1} {
		b := &EscrowBundle{Version: escrowFormatVersion, KeyID: "k", KDF: escrowKDFName, Iterations: iters}
		if _, err := RecoverFromEscrow(cfg, b, "a-long-enough-passphrase"); err == nil || !strings.Contains(err.Error(), "iterations") {
			t.Fatalf("iterations=%d: expected range error, got %v", iters, err)
		}
	}
}

func TestExportEscrowRejectsShortPassphrase(t *testing.T) {
	cfg := &Config{KeyDir: t.TempDir()}
	cfg.ApplyDefaults()
	if _, err := ExportEscrow(cfg, "", "short-pass-12"); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("expected short passphrase rejection, got %v", err)
	}
}

func TestAuthValueFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth")
	if err := os.WriteFile(path, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KLEIDI_TEST_AUTH", "from-env")
	cfg := &Config{AuthValueFile: path, AuthValueEnv: "KLEIDI_TEST_AUTH"}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := string(cfg.ResolveAuthValue()); got != "s3cret" {
		t.Fatalf("file must win and be newline-trimmed, got %q", got)
	}

	cfg.AuthValueFile = filepath.Join(dir, "missing")
	if err := cfg.Validate(); err == nil {
		t.Fatal("missing authValueFile must fail closed")
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.AuthValueFile = empty
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty authValueFile must fail")
	}
}

func TestWriteJSONFileAtomicMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil { // #nosec G306 -- test fixture
		t.Fatal(err)
	}
	if err := WriteJSONFile(path, map[string]string{"a": "b"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %v", info.Mode().Perm())
	}
	got, err := ReadJSONFile[map[string]string](path)
	if err != nil || (*got)["a"] != "b" {
		t.Fatalf("roundtrip failed: %v %v", got, err)
	}
}

func TestTryLockTPMTimesOutWhenBusy(t *testing.T) {
	s := &Service{}
	s.tpmMu.Lock()
	defer s.tpmMu.Unlock()
	start := time.Now()
	if s.tryLockTPM(context.Background(), 50*time.Millisecond) {
		t.Fatal("must not acquire a held lock")
	}
	if time.Since(start) > time.Second {
		t.Fatal("tryLockTPM did not honor its deadline")
	}
}
