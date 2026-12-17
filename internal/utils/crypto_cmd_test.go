package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beezy-dev/kleidi/v2/internal/server/kmsv2"
	"k8s.io/kms/pkg/service"
)

type cliMockProvider struct {
	name      string
	keyID     string
	unhealthy atomic.Bool
}

func (m *cliMockProvider) Name() string          { return m.name }
func (m *cliMockProvider) Close(context.Context) error { return nil }

func (m *cliMockProvider) Status(context.Context) (*service.StatusResponse, error) {
	if m.unhealthy.Load() {
		return &service.StatusResponse{Version: "v2", Healthz: "nok", KeyID: m.keyID}, errors.New("backend unhealthy")
	}
	return &service.StatusResponse{Version: "v2", Healthz: "ok", KeyID: m.keyID}, nil
}

func (m *cliMockProvider) Encrypt(_ context.Context, _ string, plaintext []byte) (*service.EncryptResponse, error) {
	return &service.EncryptResponse{
		Ciphertext:  append([]byte("env:"), plaintext...),
		KeyID:       m.keyID,
		Annotations: map[string][]byte{"v2.kleidi.beezy.dev": []byte("1")},
	}, nil
}

func (m *cliMockProvider) Decrypt(_ context.Context, _ string, req *service.DecryptRequest) ([]byte, error) {
	if !bytes.HasPrefix(req.Ciphertext, []byte("env:")) {
		return nil, errors.New("decrypt failed")
	}
	return bytes.TrimPrefix(req.Ciphertext, []byte("env:")), nil
}

func startMockCryptoDaemon(t *testing.T, prov *cliMockProvider) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "crypto.socket")
	srv, err := kmsv2.NewServer(prov, kmsv2.Config{
		Address:             sockPath,
		SocketCheckInterval: -1,
		Mode:                kmsv2.ModeStandalone,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if runErr := <-errCh; runErr != nil {
			t.Errorf("Server.Run returned error: %v", runErr)
		}
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			return sockPath
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for socket %s", sockPath)
	return ""
}

func TestCryptoCLIDaemonFileAndPipeRoundTrip(t *testing.T) {
	prov := &cliMockProvider{name: "tpm2", keyID: "key-cli-1"}
	sockPath := startMockCryptoDaemon(t, prov)

	var statusBuf bytes.Buffer
	if err := runStatusCmd([]string{"-socket=unix://" + sockPath}, &statusBuf); err != nil {
		t.Fatalf("runStatusCmd failed: %v", err)
	}
	if !strings.Contains(statusBuf.String(), "provider=tpm2") || !strings.Contains(statusBuf.String(), "healthz=ok") {
		t.Fatalf("unexpected status output: %q", statusBuf.String())
	}

	// File-based binary round-trip verifying 0600 output permissions.
	tmpDir := t.TempDir()
	inFile := filepath.Join(tmpDir, "secret.bin")
	envFile := filepath.Join(tmpDir, "secret.enc.json")
	outFile := filepath.Join(tmpDir, "secret.dec.bin")
	wantBytes := []byte{0x00, 0x01, 0x80, 0xff, 'k', 'l', 'e', 'i', 'd', 'i'}
	if err := os.WriteFile(inFile, wantBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runEncryptCmd([]string{"-socket=" + sockPath, "-in=" + inFile, "-out=" + envFile}, nil, nil); err != nil {
		t.Fatalf("runEncryptCmd file failed: %v", err)
	}
	info, err := os.Stat(envFile)
	if err != nil {
		t.Fatalf("stat envelope file failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions on encrypted envelope, got %o", perm)
	}

	if err := runDecryptCmd([]string{"-socket=" + sockPath, "-in=" + envFile, "-out=" + outFile}, nil, nil); err != nil {
		t.Fatalf("runDecryptCmd file failed: %v", err)
	}
	gotBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("decrypted bytes mismatch: got %x want %x", gotBytes, wantBytes)
	}

	// Stdin/stdout pipe round-trip.
	var pipeEnc bytes.Buffer
	if err := runEncryptCmd([]string{"-socket=" + sockPath}, bytes.NewReader([]byte("piped-secret")), &pipeEnc); err != nil {
		t.Fatalf("runEncryptCmd pipe failed: %v", err)
	}
	var pipeDec bytes.Buffer
	if err := runDecryptCmd([]string{"-socket=" + sockPath}, bytes.NewReader(pipeEnc.Bytes()), &pipeDec); err != nil {
		t.Fatalf("runDecryptCmd pipe failed: %v", err)
	}
	if pipeDec.String() != "piped-secret" {
		t.Fatalf("expected \"piped-secret\", got %q", pipeDec.String())
	}

	// Unhealthy backend causes non-nil error while still printing status line.
	prov.unhealthy.Store(true)
	statusBuf.Reset()
	if err := runStatusCmd([]string{"-socket=" + sockPath}, &statusBuf); err == nil {
		t.Fatal("expected error when provider reports unhealthy")
	}
	if !strings.Contains(statusBuf.String(), "healthz=nok") {
		t.Fatalf("expected healthz=nok in output, got %q", statusBuf.String())
	}
}

func TestCryptoCLIValidationAndTamperErrors(t *testing.T) {
	if err := runEncryptCmd([]string{}, bytes.NewReader([]byte("x")), &bytes.Buffer{}); err == nil {
		t.Fatal("expected error when neither -socket nor -provider is given")
	}
	if err := runEncryptCmd([]string{"-socket=/tmp/x.sock", "-provider=tpm2"}, bytes.NewReader([]byte("x")), &bytes.Buffer{}); err == nil {
		t.Fatal("expected error when both -socket and -provider are given")
	}
	if err := runStatusCmd([]string{"-provider=tpm2"}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error when -provider is given without -configfile")
	}

	badVersion, _ := json.Marshal(Envelope{Version: "unknown", KeyID: "k", Ciphertext: "AA=="})
	if err := runDecryptCmd([]string{"-socket=/tmp/unused.sock"}, bytes.NewReader(badVersion), &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unsupported envelope version")
	}
	if err := runDecryptCmd([]string{"-socket=/tmp/unused.sock"}, bytes.NewReader([]byte("{not-json")), &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for malformed JSON envelope")
	}

	prov := &cliMockProvider{name: "tpm2", keyID: "key-cli-2"}
	sockPath := startMockCryptoDaemon(t, prov)
	tampered, _ := json.Marshal(Envelope{Version: EnvelopeVersion, KeyID: "key-cli-2", Ciphertext: "dGFtcGVy"})
	if err := runDecryptCmd([]string{"-socket=" + sockPath}, bytes.NewReader(tampered), &bytes.Buffer{}); err == nil {
		t.Fatal("expected decrypt error for invalid ciphertext")
	}

	// Reject unexpected positional arguments and non-positive timeout.
	if err := runEncryptCmd([]string{"-socket=" + sockPath, "extra.bin"}, bytes.NewReader([]byte("x")), &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unexpected positional argument in encrypt")
	}
	if err := runDecryptCmd([]string{"-socket=" + sockPath, "extra.json"}, bytes.NewReader(tampered), &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unexpected positional argument in decrypt")
	}
	if err := runStatusCmd([]string{"-socket=" + sockPath, "extra"}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unexpected positional argument in status")
	}
	if err := runStatusCmd([]string{"-socket=" + sockPath, "-timeout=0s"}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for non-positive timeout")
	}

	// Bounded input check on both stdin and file.
	if _, err := readBoundedInput("-", bytes.NewReader([]byte("123456")), 5); err == nil {
		t.Fatal("expected error when stdin exceeds maxBytes")
	}
	bigFile := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(bigFile, []byte("123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedInput(bigFile, nil, 5); err == nil {
		t.Fatal("expected error when file exceeds maxBytes")
	}
}

func TestCryptoCLILargePayloadAboveDefaultGRPC4MiB(t *testing.T) {
	prov := &cliMockProvider{name: "tpm2", keyID: "key-large"}
	sockPath := startMockCryptoDaemon(t, prov)

	// 5 MiB exceeds default 4 MiB gRPC limit and produces ~6.7 MiB base64 JSON envelope.
	payload := bytes.Repeat([]byte{0x42, 0x00, 0xff, 0x13}, (5*1024*1024)/4)
	var encBuf bytes.Buffer
	if err := runEncryptCmd([]string{"-socket=" + sockPath}, bytes.NewReader(payload), &encBuf); err != nil {
		t.Fatalf("large payload encrypt failed: %v", err)
	}
	var decBuf bytes.Buffer
	if err := runDecryptCmd([]string{"-socket=" + sockPath}, bytes.NewReader(encBuf.Bytes()), &decBuf); err != nil {
		t.Fatalf("large payload decrypt failed: %v", err)
	}
	if !bytes.Equal(decBuf.Bytes(), payload) {
		t.Fatalf("large payload round-trip mismatch: got %d bytes, want %d bytes", decBuf.Len(), len(payload))
	}
}
