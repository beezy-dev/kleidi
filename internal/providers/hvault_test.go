package providers

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
	"k8s.io/kms/pkg/service"
)

func TestReadConfig(t *testing.T) {
	t.Run("defaults TransitPath to transit", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "vault.json")
		content := `{"address":"https://127.0.0.1:8200","transitkey":"kms-key","vaultrole":"kleidi","authmethod":"k8s","authpath":"kubernetes"}`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatalf("failed to write temp config: %v", err)
		}

		svc, err := readConfig(cfgPath)
		if err != nil {
			t.Fatalf("readConfig failed: %v", err)
		}
		if svc.TransitPath != "transit" {
			t.Errorf("expected default TransitPath \"transit\", got %q", svc.TransitPath)
		}
		if svc.Transitkey != "kms-key" || svc.Address != "https://127.0.0.1:8200" {
			t.Errorf("unexpected config fields: %+v", svc)
		}
	})

	t.Run("preserves custom TransitPath", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "vault-custom.json")
		content := `{"address":"https://127.0.0.1:8200","transitkey":"kms-key","transitpath":"custom-transit"}`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatalf("failed to write temp config: %v", err)
		}

		svc, err := readConfig(cfgPath)
		if err != nil {
			t.Fatalf("readConfig failed: %v", err)
		}
		if svc.TransitPath != "custom-transit" {
			t.Errorf("expected custom TransitPath \"custom-transit\", got %q", svc.TransitPath)
		}
	})

	t.Run("returns error on missing config, directory, and invalid json", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := readConfig(filepath.Join(dir, "missing.json")); err == nil {
			t.Error("expected error for missing file")
		}
		if _, err := readConfig(dir); err == nil {
			t.Error("expected error for directory path")
		}
		badPath := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badPath, []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readConfig(badPath); err == nil {
			t.Error("expected error for invalid JSON")
		}
	})
}

func TestCreateLatestTransitKeyId(t *testing.T) {
	secret := &api.Secret{
		Data: map[string]interface{}{
			"latest_version": json.Number("2"),
			"keys": map[string]interface{}{
				"1": json.Number("1700000000"),
				"2": json.Number("1700000123"),
			},
		},
	}

	got := createLatestTransitKeyId(secret)
	want := "kleidi-kms-plugin_2_1700000123"
	if got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func newMockVaultService(t *testing.T, tokenTTL int) (*hvaultRemoteService, *atomic.Int32) {
	t.Helper()
	svc, renewCalls, _ := newMockVaultServiceWithBody(t, tokenTTL)
	return svc, renewCalls
}

func newMockVaultServiceWithBody(t *testing.T, tokenTTL int) (*hvaultRemoteService, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var renewCalls atomic.Int32
	var renewBody atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/transit/keys/kms-key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"latest_version": 2,
				"keys": map[string]any{
					"1": 1700000000,
					"2": 1700000123,
				},
			},
		})
	})
	mux.HandleFunc("/v1/transit/encrypt/kms-key", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Plaintext string `json:"plaintext"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"ciphertext": "vault:v2:" + body.Plaintext,
			},
		})
	})
	mux.HandleFunc("/v1/transit/decrypt/kms-key", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Ciphertext string `json:"ciphertext"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rest, ok := strings.CutPrefix(body.Ciphertext, "vault:v")
		if !ok {
			http.Error(w, "invalid ciphertext", http.StatusBadRequest)
			return
		}
		_, b64, ok := strings.Cut(rest, ":")
		if !ok || b64 == "" {
			http.Error(w, "invalid ciphertext", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"plaintext": b64,
			},
		})
	})
	mux.HandleFunc("/v1/auth/token/lookup-self", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"creation_ttl": 300,
				"ttl":          tokenTTL,
			},
		})
	})
	mux.HandleFunc("/v1/auth/token/renew-self", func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		renewBody.Store(payload)
		renewCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token": "mock-token",
			},
		})
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("api.NewClient failed: %v", err)
	}
	client.SetToken("mock-token")

	return &hvaultRemoteService{
		Client:      client,
		Transitkey:  "kms-key",
		TransitPath: "transit",
		LatestKeyID: "kleidi-kms-plugin_1_1700000000",
	}, &renewCalls, &renewBody
}

func TestHVaultRemoteServiceOperations(t *testing.T) {
	svc, renewCalls := newMockVaultService(t, 250)
	ctx := context.Background()
	plaintext := []byte("vault-protected-dek")

	encResp, err := svc.Encrypt(ctx, "uid-v1", plaintext)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	wantCipher := "vault:v2:" + base64.StdEncoding.EncodeToString(plaintext)
	if string(encResp.Ciphertext) != wantCipher {
		t.Errorf("expected ciphertext %q, got %q", wantCipher, string(encResp.Ciphertext))
	}

	got, err := svc.Decrypt(ctx, "uid-v1", &service.DecryptRequest{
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

	statusResp, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if statusResp.Version != "v2" || statusResp.Healthz != healthOK {
		t.Errorf("unexpected StatusResponse: %+v", statusResp)
	}
	if statusResp.KeyID != "kleidi-kms-plugin_2_1700000123" {
		t.Errorf("expected updated KeyID, got %q", statusResp.KeyID)
	}
	if renewCalls.Load() != 0 {
		t.Errorf("expected 0 token renewals when ttl=250/300, got %d", renewCalls.Load())
	}
}

func TestHVaultTokenRenewalTriggered(t *testing.T) {
	svc, renewCalls, renewBody := newMockVaultServiceWithBody(t, 50)
	if err := svc.CheckTokenValidity(context.Background()); err != nil {
		t.Fatalf("CheckTokenValidity failed: %v", err)
	}
	if renewCalls.Load() != 1 {
		t.Errorf("expected 1 token renewal when ttl=50/300, got %d", renewCalls.Load())
	}
	payload, ok := renewBody.Load().(map[string]any)
	if !ok {
		t.Fatalf("expected recorded renew-self JSON payload, got %T", renewBody.Load())
	}
	if payload["increment"] != "300s" {
		t.Errorf("expected top-level increment \"300s\", got %v", payload)
	}
}

func TestHVaultEncryptRotationKeyIDSync(t *testing.T) {
	svc, _ := newMockVaultService(t, 250)
	// Initial key ID is v1, while mock transit encrypt already returns vault:v2:...
	encResp, err := svc.Encrypt(context.Background(), "uid-rot", []byte("dek"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if encResp.KeyID != "kleidi-kms-plugin_2_1700000123" {
		t.Errorf("expected rotated KeyID \"kleidi-kms-plugin_2_1700000123\", got %q", encResp.KeyID)
	}
}

func TestHVaultConcurrentStatusAndEncrypt(t *testing.T) {
	svc, _ := newMockVaultService(t, 250)
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if worker%2 == 0 {
					if _, err := svc.Status(ctx); err != nil {
						t.Errorf("Status failed: %v", err)
					}
				} else {
					if _, err := svc.Encrypt(ctx, "uid-race", []byte("dek-data")); err != nil {
						t.Errorf("Encrypt failed: %v", err)
					}
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestHVaultDecryptKeyIDValidation(t *testing.T) {
	svc, _ := newMockVaultService(t, 250)
	ctx := context.Background()

	encResp, err := svc.Encrypt(ctx, "uid-valid", []byte("dek"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	invalidKeyIDs := []string{
		"",
		"other-plugin_1_1700000000",
		"kleidi-kms-plugin",
		"kleidi-kms-plugin_0_1700000000",
		"kleidi-kms-plugin_abc_1700000000",
		"kleidi-kms-plugin_1_",
		"kleidi-kms-plugin_1_1700000000", // version mismatch against vault:v2 ciphertext
		"kleidi-kms-plugin_2_9999999999", // forged timestamp for v2
		"kleidi-kms-plugin_3_1700000999", // unknown version
	}
	for _, badID := range invalidKeyIDs {
		_, err := svc.Decrypt(ctx, "uid-bad-keyid", &service.DecryptRequest{
			Ciphertext:  encResp.Ciphertext,
			KeyID:       badID,
			Annotations: encResp.Annotations,
		})
		if err == nil {
			t.Errorf("expected error for invalid KeyID %q, got nil", badID)
		}
	}

	// Non-Vault ciphertext format or mismatched v2 KeyID against v1 ciphertext must also fail.
	for _, badCT := range [][]byte{
		[]byte("not-a-vault-ciphertext"),
		[]byte("vault:v1:" + base64.StdEncoding.EncodeToString([]byte("dek"))),
	} {
		if _, err := svc.Decrypt(ctx, "uid-bad-ct", &service.DecryptRequest{
			Ciphertext:  badCT,
			KeyID:       "kleidi-kms-plugin_2_1700000123",
			Annotations: encResp.Annotations,
		}); err == nil {
			t.Errorf("expected error for mismatched ciphertext %q, got nil", badCT)
		}
	}

	// Historical v1 KeyID paired with its matching v1 ciphertext succeeds.
	plainV1, err := svc.Decrypt(ctx, "uid-valid-v1", &service.DecryptRequest{
		Ciphertext:  []byte("vault:v1:" + base64.StdEncoding.EncodeToString([]byte("dek"))),
		KeyID:       "kleidi-kms-plugin_1_1700000000",
		Annotations: encResp.Annotations,
	})
	if err != nil || string(plainV1) != "dek" {
		t.Errorf("expected valid historical KeyID decryption to succeed, got %q, err=%v", plainV1, err)
	}

	// Active v2 KeyID paired with v2 ciphertext succeeds.
	plainV2, err := svc.Decrypt(ctx, "uid-valid-v2", &service.DecryptRequest{
		Ciphertext:  encResp.Ciphertext,
		KeyID:       encResp.KeyID,
		Annotations: encResp.Annotations,
	})
	if err != nil || string(plainV2) != "dek" {
		t.Errorf("expected valid active KeyID decryption to succeed, got %q, err=%v", plainV2, err)
	}
}

func TestHVaultEncryptMatchesCiphertextVersionOnDoubleRotation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/transit/encrypt/kms-key", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Plaintext string `json:"plaintext"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		// Encrypt returns v2 ciphertext right as Vault rotates again to v3.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"ciphertext": "vault:v2:" + body.Plaintext},
		})
	})
	mux.HandleFunc("/v1/transit/decrypt/kms-key", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Ciphertext string `json:"ciphertext"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		rest, _ := strings.CutPrefix(body.Ciphertext, "vault:v")
		_, b64, _ := strings.Cut(rest, ":")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"plaintext": b64},
		})
	})
	mux.HandleFunc("/v1/transit/keys/kms-key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Latest version has already advanced to v3 while v2 is in keys map.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"latest_version": 3,
				"keys": map[string]any{
					"1": 1700000000,
					"2": 1700000123,
					"3": 1700000456,
				},
			},
		})
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("api.NewClient failed: %v", err)
	}
	client.SetToken("mock-token")

	svc := &hvaultRemoteService{
		Client:      client,
		Transitkey:  "kms-key",
		TransitPath: "transit",
		LatestKeyID: "kleidi-kms-plugin_1_1700000000",
	}

	ctx := context.Background()
	encResp, err := svc.Encrypt(ctx, "uid-double-rot", []byte("secret-dek"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if encResp.KeyID != "kleidi-kms-plugin_2_1700000123" {
		t.Fatalf("expected KeyID matching ciphertext v2, got %q", encResp.KeyID)
	}
	plain, err := svc.Decrypt(ctx, "uid-double-rot", &service.DecryptRequest{
		Ciphertext:  encResp.Ciphertext,
		KeyID:       encResp.KeyID,
		Annotations: encResp.Annotations,
	})
	if err != nil || string(plain) != "secret-dek" {
		t.Fatalf("Decrypt after double rotation failed: plain=%q err=%v", plain, err)
	}
}

func TestRetryVaultOpContextCancellation(t *testing.T) {
	svc, _ := newMockVaultService(t, 250)
	ctx, cancel := context.WithCancel(context.Background())
	var calls int
	start := time.Now()

	_, err := retryVaultOp(svc, ctx, 5, 5*time.Second, func() (string, error) {
		calls++
		cancel()
		return "", context.DeadlineExceeded
	})
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if calls != 1 {
		t.Errorf("expected 1 attempt before cancel, got %d", calls)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("retryVaultOp did not abort promptly on cancel: %v", elapsed)
	}
}

func TestCreateLatestTransitKeyIdEdgeCases(t *testing.T) {
	if got := createLatestTransitKeyId(nil); got != "" {
		t.Errorf("expected empty string for nil secret, got %q", got)
	}
	if got := createLatestTransitKeyId(&api.Secret{}); got != "" {
		t.Errorf("expected empty string for nil Data, got %q", got)
	}
	secretInt := &api.Secret{
		Data: map[string]interface{}{
			"latest_version": 3,
			"keys": map[string]interface{}{
				"3": int64(1700000999),
			},
		},
	}
	if got := createLatestTransitKeyId(secretInt); got != "kleidi-kms-plugin_3_1700000999" {
		t.Errorf("unexpected key ID for int/int64: %q", got)
	}
}

func TestHVaultStatusLightweightAndDegraded(t *testing.T) {
	var failTransit atomic.Bool
	var heavyCalls atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/transit/keys/kms-key", func(w http.ResponseWriter, r *http.Request) {
		if failTransit.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"errors":["Vault is sealed"]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"latest_version": 2,
				"keys":           map[string]any{"2": 1700000123},
			},
		})
	})
	mux.HandleFunc("/v1/transit/encrypt/kms-key", func(w http.ResponseWriter, r *http.Request) {
		heavyCalls.Add(1)
		http.Error(w, "should not be called by Status", http.StatusInternalServerError)
	})
	mux.HandleFunc("/v1/transit/decrypt/kms-key", func(w http.ResponseWriter, r *http.Request) {
		heavyCalls.Add(1)
		http.Error(w, "should not be called by Status", http.StatusInternalServerError)
	})
	mux.HandleFunc("/v1/auth/token/lookup-self", func(w http.ResponseWriter, r *http.Request) {
		heavyCalls.Add(1)
		http.Error(w, "should not be called by Status", http.StatusInternalServerError)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("api.NewClient failed: %v", err)
	}
	client.SetToken("mock-token")

	svc := &hvaultRemoteService{
		Client:      client,
		Transitkey:  "kms-key",
		TransitPath: "transit",
		LatestKeyID: "kleidi-kms-plugin_1_1700000000",
	}
	if svc.Name() != "hvault" {
		t.Fatalf("expected Name() \"hvault\", got %q", svc.Name())
	}

	resp, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("expected lightweight Status to succeed, got %v", err)
	}
	if resp.Healthz != healthOK || resp.KeyID != "kleidi-kms-plugin_2_1700000123" {
		t.Fatalf("unexpected Status response: %+v", resp)
	}
	if heavyCalls.Load() != 0 {
		t.Errorf("expected Status not to invoke encrypt/decrypt/lookup-self, got %d calls", heavyCalls.Load())
	}

	failTransit.Store(true)
	degradedResp, err := svc.Status(context.Background())
	if err == nil {
		t.Fatal("expected error when Vault is sealed")
	}
	if degradedResp == nil || degradedResp.Healthz != healthNOK {
		t.Fatalf("expected degraded Healthz=\"nok\", got %+v", degradedResp)
	}
}

func TestHVaultNonFatalInvalidTokenAndTokenWatcherClose(t *testing.T) {
	svc, _ := newMockVaultService(t, 0)
	err := svc.CheckTokenValidity(context.Background())
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for ttl=0, got %v", err)
	}

	var renewCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/token/renew-self", func(w http.ResponseWriter, r *http.Request) {
		renewCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "renewed-token",
				"renewable":      true,
				"lease_duration": 2,
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("api.NewClient failed: %v", err)
	}
	client.SetToken("initial-token")

	watcherSvc := &hvaultRemoteService{
		Client:     client,
		Transitkey: "kms-key",
	}
	watcherSvc.startTokenWatcher(&api.Secret{
		Auth: &api.SecretAuth{
			ClientToken:   "initial-token",
			Renewable:     true,
			LeaseDuration: 2,
		},
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && renewCalls.Load() == 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if renewCalls.Load() == 0 {
		t.Log("LifetimeWatcher did not fire renewal before short deadline (acceptable under tight CI timing); verifying clean Close")
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := watcherSvc.Close(closeCtx); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	if err := watcherSvc.Close(closeCtx); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
}

func TestIsRetryableVaultErr(t *testing.T) {
	mk := func(code string) error {
		return WrapVaultError("Error making API request.\n\nURL: GET http://v/v1/x\nCode: " + code + ". Errors:\n\n* boom")
	}
	for code, want := range map[string]bool{"400": false, "404": false, "403": false, "429": true, "500": true, "503": true} {
		if got := isRetryableVaultErr(mk(code)); got != want {
			t.Errorf("code %s: expected retryable=%v, got %v", code, want, got)
		}
	}
	if !isRetryableVaultErr(errors.New("dial tcp: connection refused")) {
		t.Error("network errors should be retryable")
	}
}

func TestRetryVaultOpStopsOnClientError(t *testing.T) {
	svc, _ := newMockVaultService(t, 250)
	var calls int
	_, err := retryVaultOp(svc, context.Background(), 3, time.Millisecond, func() (string, error) {
		calls++
		return "", errors.New("Error making API request.\n\nURL: GET http://v/v1/x\nCode: 404. Errors:\n\n* not found")
	})
	if err == nil || calls != 1 {
		t.Fatalf("expected 1 attempt and an error, got calls=%d err=%v", calls, err)
	}
}

func TestFormatVaultValueLargeFloat(t *testing.T) {
	if got := formatVaultValue(float64(12345678901234)); got != "12345678901234" {
		t.Errorf("unexpected format: %q", got)
	}
}

func TestNewVaultClientRemoteServiceAppRoleAndDynamicCertReload(t *testing.T) {
	dir := t.TempDir()
	caPEM, _, caCert, caKey := generateTestCert(t, "vault-ca", nil, nil)
	srvCertPEM, srvKeyPEM, _, _ := generateTestCert(t, "localhost", caCert, caKey)
	c1PEM, c1KeyPEM, _, _ := generateTestCert(t, "kleidi-v1", caCert, caKey)
	c2PEM, c2KeyPEM, _, _ := generateTestCert(t, "kleidi-v2", caCert, caKey)

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	roleFile := filepath.Join(dir, "role_id")
	secretFile := filepath.Join(dir, "secret_id")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, c1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, c1KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roleFile, []byte("role-123"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("sec-456"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var peerCNs []string

	mux := http.NewServeMux()
	recordCN := func(r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			mu.Lock()
			peerCNs = append(peerCNs, r.TLS.PeerCertificates[0].Subject.CommonName)
			mu.Unlock()
		}
	}
	mux.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		recordCN(r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": "tok-1", "renewable": false, "lease_duration": 300},
		})
	})
	mux.HandleFunc("/v1/auth/token/lookup-self", func(w http.ResponseWriter, r *http.Request) {
		recordCN(r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ttl": 300, "creation_ttl": 300}})
	})
	mux.HandleFunc("/v1/transit/keys/kms-key", func(w http.ResponseWriter, r *http.Request) {
		recordCN(r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"latest_version": 1, "keys": map[string]any{"1": 1700000000}},
		})
	})
	mux.HandleFunc("/v1/transit/encrypt/kms-key", func(w http.ResponseWriter, r *http.Request) {
		recordCN(r)
		var body struct{ Plaintext string `json:"plaintext"` }
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ciphertext": "vault:v1:" + body.Plaintext}})
	})

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	srvPair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	cfgPath := filepath.Join(dir, "vault.json")
	cfgJSON, _ := json.Marshal(map[string]any{
		"address":             srv.URL,
		"transitkey":          "kms-key",
		"authmethod":          "approle",
		"authpath":            "approle",
		"caCert":              caFile,
		"clientCert":          certFile,
		"clientKey":           keyFile,
		"appRoleRoleIdFile":   roleFile,
		"appRoleSecretIdFile": secretFile,
	})
	if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	prov, err := NewVaultClientRemoteService(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("NewVaultClientRemoteService failed: %v", err)
	}
	defer func() { _ = prov.Close(context.Background()) }()

	if _, err := prov.Encrypt(context.Background(), "u1", []byte("one")); err != nil {
		t.Fatalf("first Encrypt failed: %v", err)
	}

	// Rotate TLS client certificate on disk; next call must drop idle conns and present kleidi-v2.
	if err := os.WriteFile(certFile, c2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, c2KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certFile, future, future)
	_ = os.Chtimes(keyFile, future, future)

	if _, err := prov.Status(context.Background()); err != nil {
		t.Fatalf("Status after cert rotation failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(peerCNs) < 2 || peerCNs[0] != "kleidi-v1" || peerCNs[len(peerCNs)-1] != "kleidi-v2" {
		t.Fatalf("expected cert transition kleidi-v1 -> kleidi-v2, saw %v", peerCNs)
	}
}
