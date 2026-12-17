//go:build cgo

package providers

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/kms/pkg/service"
)

func newTestAEAD(t *testing.T, seed byte) cipher.AEAD {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i) ^ seed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher failed: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM failed: %v", err)
	}
	return aead
}

func newTestGCMService(t *testing.T, id string) *pkcs11RemoteService {
	t.Helper()
	aead := newTestAEAD(t, 0)
	return &pkcs11RemoteService{
		activeKeyID: id,
		keys: map[string]cipher.AEAD{
			id: aead,
		},
	}
}

func TestPKCS11RemoteServiceEncryptDecrypt(t *testing.T) {
	svc := newTestGCMService(t, keyID)
	ctx := context.Background()
	plaintext := []byte("sensitive-dek-payload")

	encResp, err := svc.Encrypt(ctx, "uid-1", plaintext)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if encResp.KeyID != keyID {
		t.Errorf("expected KeyID %q, got %q", keyID, encResp.KeyID)
	}
	if v, ok := encResp.Annotations[annotationKey]; !ok || string(v) != "1" {
		t.Errorf("expected annotation %q=\"1\", got %v", annotationKey, encResp.Annotations)
	}

	got, err := svc.Decrypt(ctx, "uid-1", &service.DecryptRequest{
		Ciphertext:  encResp.Ciphertext,
		KeyID:       encResp.KeyID,
		Annotations: encResp.Annotations,
	})
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("expected plaintext %q, got %q", plaintext, got)
	}
}

func TestPKCS11RemoteServiceDecryptErrors(t *testing.T) {
	svc := newTestGCMService(t, keyID)
	ctx := context.Background()

	encResp, err := svc.Encrypt(ctx, "uid-2", []byte("secret-data"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	tampered := append([]byte(nil), encResp.Ciphertext...)
	tampered[len(tampered)-1] ^= 0xff

	testCases := []struct {
		name string
		req  *service.DecryptRequest
	}{
		{
			name: "missing annotations",
			req: &service.DecryptRequest{
				Ciphertext: encResp.Ciphertext,
				KeyID:      keyID,
			},
		},
		{
			name: "extra annotations",
			req: &service.DecryptRequest{
				Ciphertext: encResp.Ciphertext,
				KeyID:      keyID,
				Annotations: map[string][]byte{
					annotationKey: []byte("1"),
					"extra":       []byte("2"),
				},
			},
		},
		{
			name: "wrong annotation key",
			req: &service.DecryptRequest{
				Ciphertext: encResp.Ciphertext,
				KeyID:      keyID,
				Annotations: map[string][]byte{
					"wrong.key": []byte("1"),
				},
			},
		},
		{
			name: "wrong annotation version",
			req: &service.DecryptRequest{
				Ciphertext: encResp.Ciphertext,
				KeyID:      keyID,
				Annotations: map[string][]byte{
					annotationKey: []byte("2"),
				},
			},
		},
		{
			name: "mismatched keyID",
			req: &service.DecryptRequest{
				Ciphertext:  encResp.Ciphertext,
				KeyID:       "other-key",
				Annotations: encResp.Annotations,
			},
		},
		{
			name: "ciphertext shorter than nonce size",
			req: &service.DecryptRequest{
				Ciphertext:  []byte("short"),
				KeyID:       keyID,
				Annotations: encResp.Annotations,
			},
		},
		{
			name: "tampered ciphertext",
			req: &service.DecryptRequest{
				Ciphertext:  tampered,
				KeyID:       keyID,
				Annotations: encResp.Annotations,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.Decrypt(ctx, "uid-err", tc.req); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestPKCS11RemoteServiceStatus(t *testing.T) {
	svc := newTestGCMService(t, keyID)
	resp, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if resp.Version != "v2" || resp.Healthz != healthOK || resp.KeyID != keyID {
		t.Errorf("unexpected StatusResponse: %+v", resp)
	}
}

func TestNewPKCS11RemoteServiceMissingConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	if _, err := NewPKCS11RemoteService(missing, keyID); err == nil {
		t.Fatal("expected error for missing config file, got nil")
	}
}

func TestPKCS11MultiKeyRotationAndHealth(t *testing.T) {
	svc := &pkcs11RemoteService{
		activeKeyID: "kleidi-v1",
		keys: map[string]cipher.AEAD{
			"kleidi-v1": newTestAEAD(t, 1),
			"kleidi-v2": newTestAEAD(t, 2),
		},
	}
	if svc.Name() != "pkcs11" {
		t.Fatalf("expected Name() \"pkcs11\", got %q", svc.Name())
	}

	ctx := context.Background()
	encV1, err := svc.Encrypt(ctx, "u1", []byte("secret-v1"))
	if err != nil {
		t.Fatalf("Encrypt v1 failed: %v", err)
	}
	if encV1.KeyID != "kleidi-v1" {
		t.Fatalf("expected KeyID \"kleidi-v1\", got %q", encV1.KeyID)
	}

	// Simulate rotation to kleidi-v2 while keeping kleidi-v1 available for decryption.
	svc.mu.Lock()
	svc.activeKeyID = "kleidi-v2"
	svc.mu.Unlock()

	encV2, err := svc.Encrypt(ctx, "u2", []byte("secret-v2"))
	if err != nil {
		t.Fatalf("Encrypt v2 failed: %v", err)
	}
	if encV2.KeyID != "kleidi-v2" {
		t.Fatalf("expected rotated KeyID \"kleidi-v2\", got %q", encV2.KeyID)
	}

	gotV1, err := svc.Decrypt(ctx, "u1", &service.DecryptRequest{
		Ciphertext:  encV1.Ciphertext,
		KeyID:       "kleidi-v1",
		Annotations: encV1.Annotations,
	})
	if err != nil || string(gotV1) != "secret-v1" {
		t.Fatalf("historical v1 Decrypt failed: got %q, err=%v", gotV1, err)
	}

	gotV2, err := svc.Decrypt(ctx, "u2", &service.DecryptRequest{
		Ciphertext:  encV2.Ciphertext,
		KeyID:       "kleidi-v2",
		Annotations: encV2.Annotations,
	})
	if err != nil || string(gotV2) != "secret-v2" {
		t.Fatalf("active v2 Decrypt failed: got %q, err=%v", gotV2, err)
	}

	if _, err := svc.Decrypt(ctx, "u3", &service.DecryptRequest{
		Ciphertext:  encV2.Ciphertext,
		KeyID:       "kleidi-v3",
		Annotations: encV2.Annotations,
	}); err == nil {
		t.Error("expected error for unknown KeyID \"kleidi-v3\"")
	}

	svc.healthCheck = func(context.Context) error {
		return errors.New("hsm token offline")
	}
	degraded, err := svc.Status(ctx)
	if err == nil {
		t.Fatal("expected Status error when healthCheck fails")
	}
	if degraded == nil || degraded.Healthz != healthNOK {
		t.Fatalf("expected Healthz=\"nok\", got %+v", degraded)
	}

	if err := svc.Close(ctx); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := svc.Close(ctx); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
}

func TestParsePKCS11KeyConfig(t *testing.T) {
	dir := t.TempDir()

	legacyPath := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(legacyPath, []byte(`{"tokenLabel":"kleidi-kms-plugin","pin":"1234","path":"/usr/lib64/softhsm/libsofthsm.so"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	active, labels, err := parsePKCS11KeyConfig(legacyPath, keyID)
	if err != nil {
		t.Fatalf("legacy config failed: %v", err)
	}
	if active != keyID || len(labels) != 1 || labels[0] != keyID {
		t.Fatalf("unexpected legacy parsed labels: active=%q labels=%v", active, labels)
	}

	multiPath := filepath.Join(dir, "multi.json")
	if err := os.WriteFile(multiPath, []byte(`{"activeKeyLabel":"kleidi-v2","keyLabels":["kleidi-v1","kleidi-v2",""]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	active, labels, err = parsePKCS11KeyConfig(multiPath, keyID)
	if err != nil {
		t.Fatalf("multi-key config failed: %v", err)
	}
	if active != "kleidi-v2" || len(labels) != 2 || labels[0] != "kleidi-v2" || labels[1] != "kleidi-v1" {
		t.Fatalf("unexpected multi-key parsed labels: active=%q labels=%v", active, labels)
	}
}

func TestPKCS11DecryptReturnsGenericErrorOnTamper(t *testing.T) {
	svc := newTestGCMService(t, keyID)
	ctx := context.Background()
	enc, err := svc.Encrypt(ctx, "u", []byte("payload"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	enc.Ciphertext[len(enc.Ciphertext)-1] ^= 0xff
	_, err = svc.Decrypt(ctx, "u", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID, Annotations: enc.Annotations})
	if err == nil {
		t.Fatal("expected error for tampered ciphertext")
	}
	if strings.Contains(err.Error(), "authentication failed") {
		t.Errorf("crypto internals leaked in error: %v", err)
	}
}

func TestPKCS11ProbeActiveKey(t *testing.T) {
	svc := newTestGCMService(t, keyID)
	if err := svc.probeActiveKey(context.Background()); err != nil {
		t.Fatalf("expected healthy probe, got %v", err)
	}
	empty := &pkcs11RemoteService{activeKeyID: "missing", keys: map[string]cipher.AEAD{}}
	if err := empty.probeActiveKey(context.Background()); err == nil {
		t.Fatal("expected probe error when active key is unavailable")
	}
}

func TestPKCS11CloseHonoursContext(t *testing.T) {
	svc := newTestGCMService(t, keyID)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// With no p11 context the background close completes immediately; either result is acceptable
	// but Close must return promptly and never panic.
	done := make(chan struct{})
	go func() {
		_ = svc.Close(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return promptly")
	}
}
