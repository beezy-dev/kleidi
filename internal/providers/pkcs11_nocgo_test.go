//go:build !cgo

package providers

import (
	"errors"
	"testing"
)

func TestNewPKCS11RemoteServiceNoCGO(t *testing.T) {
	svc, err := NewPKCS11RemoteService("/nonexistent/config.json", keyID)
	if svc != nil {
		t.Fatalf("expected nil provider, got %#v", svc)
	}
	if !errors.Is(err, ErrPKCS11Unsupported) {
		t.Fatalf("expected ErrPKCS11Unsupported, got %v", err)
	}
}
