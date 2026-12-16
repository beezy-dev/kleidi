package providers

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"path/filepath"
	"testing"

	"k8s.io/kms/pkg/service"
)

func newTestGCMService(t *testing.T, id string) *pkcs11RemoteService {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher failed: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM failed: %v", err)
	}
	return &pkcs11RemoteService{
		keyID: id,
		aead:  aead,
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
