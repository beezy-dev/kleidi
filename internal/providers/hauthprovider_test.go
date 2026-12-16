package providers

import (
	"os"
	"strings"
	"testing"
)

func TestCreateAuthMethod(t *testing.T) {
	t.Run("kubernetes auth", func(t *testing.T) {
		auth, err := createAuthMethod("k8s", "kleidi-role", "kubernetes")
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
		auth, err := createAuthMethod("cert", "kleidi-role", "cert")
		if err != nil {
			t.Fatalf("expected no error for cert auth, got %v", err)
		}
		if auth == nil {
			t.Fatal("expected non-nil AuthMethod for cert")
		}
	})

	t.Run("unsupported auth method", func(t *testing.T) {
		auth, err := createAuthMethod("invalid", "kleidi-role", "path")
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
