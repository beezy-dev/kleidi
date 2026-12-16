package providers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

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

		svc := readConfig(cfgPath)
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

		svc := readConfig(cfgPath)
		if svc.TransitPath != "custom-transit" {
			t.Errorf("expected custom TransitPath \"custom-transit\", got %q", svc.TransitPath)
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
	var renewCalls atomic.Int32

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
		const prefix = "vault:v2:"
		if len(body.Ciphertext) < len(prefix) {
			http.Error(w, "invalid ciphertext", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"plaintext": body.Ciphertext[len(prefix):],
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
	}, &renewCalls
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
	svc, renewCalls := newMockVaultService(t, 50)
	if err := svc.CheckTokenValidity(context.Background()); err != nil {
		t.Fatalf("CheckTokenValidity failed: %v", err)
	}
	if renewCalls.Load() != 1 {
		t.Errorf("expected 1 token renewal when ttl=50/300, got %d", renewCalls.Load())
	}
}
