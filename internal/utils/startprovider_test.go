package utils

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildProviderErrors(t *testing.T) {
	if _, err := BuildProvider(context.Background(), "unknown", "/tmp/unused.json"); err == nil || !strings.Contains(err.Error(), "unsupported provider") {
		t.Fatalf("expected unsupported provider error, got %v", err)
	}

	missingCfg := filepath.Join(t.TempDir(), "missing.json")
	if _, err := BuildProvider(context.Background(), "softhsm", missingCfg); err == nil {
		t.Fatal("expected error for missing softhsm config, got nil")
	}
	if _, err := BuildProvider(context.Background(), "hvault", missingCfg); err == nil {
		t.Fatal("expected error for missing hvault config, got nil")
	}
	if _, err := BuildProvider(context.Background(), "tpm", missingCfg); err == nil {
		t.Fatal("expected error for missing tpm config, got nil")
	}
	if _, err := BuildProvider(context.Background(), "tpm2", missingCfg); err == nil {
		t.Fatal("expected error for missing tpm2 config, got nil")
	}
}

func TestRunProviderLifecycleAndErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := RunProvider(ctx, RunConfig{
		ListenAddr:  filepath.Join(t.TempDir(), "kleidi.socket"),
		SocketMode:  0o600,
		Provider:    "tpm",
		ConfigFile:  filepath.Join(t.TempDir(), "missing-tpm.json"),
		MetricsAddr: "127.0.0.1:0",
		Debug:       true,
	})
	if err == nil || !strings.Contains(err.Error(), "remote KMS provider [tpm] failed") {
		t.Fatalf("expected provider error from RunProvider, got %v", err)
	}

	if err := RunProvider(ctx, RunConfig{
		ListenAddr:   filepath.Join(t.TempDir(), "kleidi-otlp.socket"),
		Provider:     "tpm",
		ConfigFile:   filepath.Join(t.TempDir(), "missing-tpm.json"),
		OTLPEndpoint: "127.0.0.1:4317",
		OTLPProtocol: "bad-proto",
	}); err == nil || !strings.Contains(err.Error(), "configure OpenTelemetry tracing") {
		t.Fatalf("expected tracing config error from RunProvider, got %v", err)
	}
}

func TestWithShutdownSignalCancel(t *testing.T) {
	ctx, stop := withShutdownSignal(context.Background())
	stop()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("expected context from withShutdownSignal to close on stop()")
	}
}

func TestRunTPMSubcommandValidation(t *testing.T) {
	if err := RunTPMSubcommand(nil); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("expected usage error for empty subcommand, got %v", err)
	}
	if err := RunTPMSubcommand([]string{"unknown"}); err == nil || !strings.Contains(err.Error(), "unknown tpm subcommand") {
		t.Fatalf("expected unknown subcommand error, got %v", err)
	}
	if err := RunTPMSubcommand([]string{"wrap-for-node"}); err == nil || !strings.Contains(err.Error(), "-target-srk") {
		t.Fatalf("expected missing -target-srk error, got %v", err)
	}
	if err := RunTPMSubcommand([]string{"import-bundle"}); err == nil || !strings.Contains(err.Error(), "-in") {
		t.Fatalf("expected missing -in error, got %v", err)
	}
	if err := RunTPMSubcommand([]string{"escrow-recover"}); err == nil || !strings.Contains(err.Error(), "-in") {
		t.Fatalf("expected missing -in error, got %v", err)
	}
}
