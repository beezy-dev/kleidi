package providers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"
)

func TestCreateAuthMethod(t *testing.T) {
	t.Run("kubernetes auth", func(t *testing.T) {
		auth, err := createAuthMethod(authConfig{Method: "k8s", RoleName: "kleidi-role", MountPath: "kubernetes"})
		if _, statErr := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); statErr == nil {
			if err != nil {
				t.Fatalf("expected no error for k8s auth when service account token exists, got %v", err)
			}
			if auth == nil {
				t.Fatal("expected non-nil AuthMethod for k8s")
			}
			return
		}
		if err == nil {
			t.Fatal("expected error reading default service account token outside Kubernetes, got nil")
		}
		if !strings.Contains(err.Error(), "/var/run/secrets/kubernetes.io/serviceaccount/token") {
			t.Errorf("expected error referencing default service account token path, got %v", err)
		}
	})

	t.Run("cert auth", func(t *testing.T) {
		auth, err := createAuthMethod(authConfig{Method: "cert", RoleName: "kleidi-role", MountPath: "cert"})
		if err != nil {
			t.Fatalf("expected no error for cert auth, got %v", err)
		}
		if auth == nil {
			t.Fatal("expected non-nil AuthMethod for cert")
		}
	})

	t.Run("approle auth", func(t *testing.T) {
		auth, err := createAuthMethod(authConfig{Method: "approle", MountPath: "approle", AppRoleRoleID: "role-1"})
		if err != nil {
			t.Fatalf("expected no error for approle auth, got %v", err)
		}
		if auth == nil {
			t.Fatal("expected non-nil AuthMethod for approle")
		}
	})

	t.Run("unsupported auth method", func(t *testing.T) {
		auth, err := createAuthMethod(authConfig{Method: "invalid", RoleName: "kleidi-role", MountPath: "path"})
		if err == nil {
			t.Fatal("expected error for unsupported auth method, got nil")
		}
		if auth != nil {
			t.Errorf("expected nil AuthMethod on error, got %v", auth)
		}
		if !strings.Contains(err.Error(), "Unsupported auth method") {
			t.Errorf("unexpected error message: %v", err)
		}
	})
}

func TestAppRoleAuthLoginModes(t *testing.T) {
	var lastPath string
	var lastBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.Path
		lastBody = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&lastBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "approle-tok-1",
				"renewable":      true,
				"lease_duration": 60,
			},
		})
	}))
	defer srv.Close()

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	roleFile := filepath.Join(dir, "role_id")
	secretFile := filepath.Join(dir, "secret_id")
	if err := os.WriteFile(roleFile, []byte("file-role-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("file-sec-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. File-based role_id + secret_id
	auth, err := createAuthMethod(authConfig{
		Method:            "approle",
		MountPath:         "custom-approle",
		AppRoleRoleFile:   roleFile,
		AppRoleSecretFile: secretFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	sec, err := client.Auth().Login(context.Background(), auth)
	if err != nil {
		t.Fatalf("AppRole file login failed: %v", err)
	}
	if sec.Auth.ClientToken != "approle-tok-1" {
		t.Fatalf("expected token approle-tok-1, got %q", sec.Auth.ClientToken)
	}
	if lastPath != "/v1/auth/custom-approle/login" {
		t.Fatalf("unexpected mount path: %q", lastPath)
	}
	if lastBody["role_id"] != "file-role-1" || lastBody["secret_id"] != "file-sec-1" {
		t.Fatalf("unexpected AppRole payload: %+v", lastBody)
	}

	// Rotate secret_id file on disk and re-login cleanly without recreating AuthMethod.
	if err := os.WriteFile(secretFile, []byte("file-sec-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Auth().Login(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	if lastBody["secret_id"] != "file-sec-2" {
		t.Fatalf("expected rotated secret_id file-sec-2, got %v", lastBody["secret_id"])
	}

	// 2. Env-based role_id without secret_id (CIDR-only AppRole)
	t.Setenv("TEST_ROLE_ID", "env-role-only")
	cidrAuth, err := createAuthMethod(authConfig{
		Method:         "approle",
		AppRoleRoleEnv: "TEST_ROLE_ID",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Auth().Login(context.Background(), cidrAuth); err != nil {
		t.Fatalf("CIDR-only AppRole login failed: %v", err)
	}
	if lastPath != "/v1/auth/approle/login" {
		t.Fatalf("expected default approle path, got %q", lastPath)
	}
	if _, hasSecret := lastBody["secret_id"]; hasSecret || lastBody["role_id"] != "env-role-only" {
		t.Fatalf("expected role_id only for CIDR mode, got %+v", lastBody)
	}

	// 3. Missing role_id returns clear error
	emptyAuth, _ := createAuthMethod(authConfig{Method: "approle"})
	if _, err := client.Auth().Login(context.Background(), emptyAuth); err == nil {
		t.Fatal("expected error when role_id is missing")
	}

	// 4. Explicitly configured secret_id file or env that is empty returns error
	emptySecretFile := filepath.Join(dir, "empty_secret")
	if err := os.WriteFile(emptySecretFile, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptySecFileAuth, _ := createAuthMethod(authConfig{
		Method:            "approle",
		AppRoleRoleFile:   roleFile,
		AppRoleSecretFile: emptySecretFile,
	})
	if _, err := client.Auth().Login(context.Background(), emptySecFileAuth); err == nil {
		t.Fatal("expected error when configured secret_id file is empty")
	}

	t.Setenv("TEST_EMPTY_SECRET_ID", "")
	emptySecEnvAuth, _ := createAuthMethod(authConfig{
		Method:           "approle",
		AppRoleRoleFile:  roleFile,
		AppRoleSecretEnv: "TEST_EMPTY_SECRET_ID",
	})
	if _, err := client.Auth().Login(context.Background(), emptySecEnvAuth); err == nil {
		t.Fatal("expected error when configured secret_id env var is empty")
	}
}
