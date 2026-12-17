package tpm2provider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"k8s.io/kms/pkg/service"
)

type testSWTPM struct {
	device string
	keyDir string
	cmd    *exec.Cmd
	stop   func()
}

func startTestSWTPM(tb testing.TB) *testSWTPM {
	tb.Helper()
	swtpmBin, err := exec.LookPath("swtpm")
	if err != nil {
		tb.Skip("swtpm not installed; skipping TPM 2.0 integration test")
	}

	root := tb.TempDir()
	stateDir := filepath.Join(root, "state")
	keyDir := filepath.Join(root, "keys")
	sockPath := filepath.Join(root, "swtpm.sock")
	ctrlPath := filepath.Join(root, "swtpm-ctrl.sock")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		tb.Fatalf("mkdir stateDir: %v", err)
	}

	cmd := exec.Command( // #nosec G204 -- invoking swtpm from LookPath in isolated TempDir for testing
		swtpmBin,
		"socket",
		"--tpm2",
		"--tpmstate", "dir="+stateDir,
		"--server", "type=unixio,path="+sockPath,
		"--ctrl", "type=unixio,path="+ctrlPath,
		"--flags", "not-need-init,startup-clear",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		tb.Fatalf("start swtpm failed: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, sErr := os.Stat(sockPath)
		cInfo, cErr := os.Stat(ctrlPath)
		if sErr == nil && cErr == nil && (info.Mode()&os.ModeSocket != 0) && (cInfo.Mode()&os.ModeSocket != 0) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, statErr := os.Stat(sockPath); statErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		tb.Fatalf("swtpm socket did not become ready (%v): %s", statErr, stderr.String())
	}

	var stopOnce sync.Once
	stopFn := func() {
		stopOnce.Do(func() {
			if cc, dialErr := net.DialTimeout("unix", ctrlPath, time.Second); dialErr == nil {
				// swtpm CMD_STOP (PTM_CMD_STOP = 3 in big-endian uint32)
				_, _ = cc.Write([]byte{0, 0, 0, 3})
				_ = cc.Close()
			} else if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})
	}
	tb.Cleanup(stopFn)

	return &testSWTPM{
		device: "unix://" + sockPath,
		keyDir: keyDir,
		cmd:    cmd,
		stop:   stopFn,
	}
}

func (s *testSWTPM) config() *Config {
	cfg := &Config{
		Device: s.device,
		KeyDir: s.keyDir,
	}
	cfg.ApplyDefaults()
	return cfg
}

func TestTPM2ServiceLifecycleEncryptDecrypt(t *testing.T) {
	tpm := startTestSWTPM(t)
	ctx := context.Background()

	cfgPath := filepath.Join(t.TempDir(), "tpm2.json")
	cfgBytes, err := json.Marshal(tpm.config())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	prov, err := NewService(ctx, cfgPath)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer func() { _ = prov.Close(ctx) }()

	if prov.Name() != "tpm2" {
		t.Fatalf("expected Name() \"tpm2\", got %q", prov.Name())
	}

	st, err := prov.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if st.Version != "v2" || st.Healthz != healthOK || st.KeyID == "" {
		t.Fatalf("unexpected Status: %+v", st)
	}

	plaintext := []byte("sensitive-k8s-dek-seed")
	encResp, err := prov.Encrypt(ctx, "uid-1", plaintext)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if encResp.KeyID != st.KeyID {
		t.Fatalf("expected KeyID %q, got %q", st.KeyID, encResp.KeyID)
	}

	got, err := prov.Decrypt(ctx, "uid-1", &service.DecryptRequest{
		Ciphertext:  encResp.Ciphertext,
		KeyID:       encResp.KeyID,
		Annotations: encResp.Annotations,
	})
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt mismatch: got=%q err=%v", got, err)
	}

	// Negative Decrypt cases must all return the generic error.
	tampered := append([]byte(nil), encResp.Ciphertext...)
	tampered[len(tampered)-1] ^= 0xff
	for _, neg := range []*service.DecryptRequest{
		nil,
		{Ciphertext: encResp.Ciphertext, KeyID: encResp.KeyID},
		{Ciphertext: encResp.Ciphertext, KeyID: encResp.KeyID, Annotations: map[string][]byte{annotationKey: []byte("2")}},
		{Ciphertext: encResp.Ciphertext, KeyID: "unknown-key", Annotations: encResp.Annotations},
		{Ciphertext: []byte("short"), KeyID: encResp.KeyID, Annotations: encResp.Annotations},
		{Ciphertext: tampered, KeyID: encResp.KeyID, Annotations: encResp.Annotations},
	} {
		if _, dErr := prov.Decrypt(ctx, "uid-neg", neg); dErr == nil || dErr.Error() != "/!\\ decrypt failed" {
			t.Errorf("expected generic decrypt error for %+v, got %v", neg, dErr)
		}
	}

	if err := prov.Close(ctx); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := prov.Close(ctx); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
}

func TestTPM2KeyRotation(t *testing.T) {
	tpm := startTestSWTPM(t)
	ctx := context.Background()

	svc, err := NewServiceWithConfig(ctx, tpm.config())
	if err != nil {
		t.Fatalf("NewServiceWithConfig failed: %v", err)
	}
	defer func() { _ = svc.Close(ctx) }()

	encV1, err := svc.Encrypt(ctx, "u1", []byte("secret-v1"))
	if err != nil {
		t.Fatalf("Encrypt v1 failed: %v", err)
	}

	v2KeyID, err := svc.Rotate(ctx)
	if err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	if v2KeyID == encV1.KeyID {
		t.Fatalf("expected rotated KeyID to differ from %q", encV1.KeyID)
	}

	st, err := svc.Status(ctx)
	if err != nil || st.KeyID != v2KeyID {
		t.Fatalf("expected Status KeyID %q, got %+v err=%v", v2KeyID, st, err)
	}

	encV2, err := svc.Encrypt(ctx, "u2", []byte("secret-v2"))
	if err != nil || encV2.KeyID != v2KeyID {
		t.Fatalf("Encrypt v2 failed: resp=%+v err=%v", encV2, err)
	}

	// Re-open service from persisted sealed keys on disk to prove restart durability.
	if err := svc.Close(ctx); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewServiceWithConfig(ctx, tpm.config())
	if err != nil {
		t.Fatalf("re-open NewServiceWithConfig failed: %v", err)
	}
	defer func() { _ = reloaded.Close(ctx) }()

	pt1, err := reloaded.Decrypt(ctx, "u1-reload", &service.DecryptRequest{
		Ciphertext:  encV1.Ciphertext,
		KeyID:       encV1.KeyID,
		Annotations: encV1.Annotations,
	})
	if err != nil || string(pt1) != "secret-v1" {
		t.Fatalf("reloaded historical v1 decrypt failed: pt=%q err=%v", pt1, err)
	}

	pt2, err := reloaded.Decrypt(ctx, "u2-reload", &service.DecryptRequest{
		Ciphertext:  encV2.Ciphertext,
		KeyID:       encV2.KeyID,
		Annotations: encV2.Annotations,
	})
	if err != nil || string(pt2) != "secret-v2" {
		t.Fatalf("reloaded active v2 decrypt failed: pt=%q err=%v", pt2, err)
	}
}

func TestTPM2ThreeNodeHAClusterDuplicateImport(t *testing.T) {
	ctx := context.Background()
	node1 := startTestSWTPM(t)
	node2 := startTestSWTPM(t)
	node3 := startTestSWTPM(t)

	// Bootstrap Seed Node 1 (v1 KEK).
	cfg1 := node1.config()
	svc1, err := NewServiceWithConfig(ctx, cfg1)
	if err != nil {
		t.Fatalf("node1 init failed: %v", err)
	}
	v1Enc, err := svc1.Encrypt(ctx, "n1", []byte("ha-cluster-secret-v1"))
	if err != nil {
		t.Fatalf("node1 encrypt v1 failed: %v", err)
	}
	_ = svc1.Close(ctx)

	// Export SRK public keys from Node 2 and Node 3, wrap on Node 1, import on Nodes 2 & 3.
	cfg2 := node2.config()
	cfg3 := node3.config()
	for i, targetCfg := range []*Config{cfg2, cfg3} {
		srkPub, err := ExportSRKPublic(targetCfg)
		if err != nil {
			t.Fatalf("node %d ExportSRKPublic failed: %v", i+2, err)
		}
		dupBundle, err := WrapKeyForNode(cfg1, v1Enc.KeyID, srkPub)
		if err != nil {
			t.Fatalf("WrapKeyForNode for node %d failed: %v", i+2, err)
		}
		if _, err := ImportDuplicateBundle(targetCfg, dupBundle); err != nil {
			t.Fatalf("ImportDuplicateBundle on node %d failed: %v", i+2, err)
		}
	}

	svc2, err := NewServiceWithConfig(ctx, cfg2)
	if err != nil {
		t.Fatalf("node2 start failed: %v", err)
	}
	defer func() { _ = svc2.Close(ctx) }()

	svc3, err := NewServiceWithConfig(ctx, cfg3)
	if err != nil {
		t.Fatalf("node3 start failed: %v", err)
	}
	defer func() { _ = svc3.Close(ctx) }()

	// Cross-node decrypt: Node 2 and Node 3 decrypt Node 1's ciphertext.
	for i, s := range []*Service{svc2, svc3} {
		pt, err := s.Decrypt(ctx, "cross-v1", &service.DecryptRequest{
			Ciphertext:  v1Enc.Ciphertext,
			KeyID:       v1Enc.KeyID,
			Annotations: v1Enc.Annotations,
		})
		if err != nil || string(pt) != "ha-cluster-secret-v1" {
			t.Fatalf("node %d failed to decrypt node1 v1 ciphertext: pt=%q err=%v", i+2, pt, err)
		}
	}

	// Cross-node reverse: Node 3 encrypts and Node 1 decrypts after reopening.
	n3Enc, err := svc3.Encrypt(ctx, "n3", []byte("written-by-node3"))
	if err != nil {
		t.Fatalf("node3 encrypt failed: %v", err)
	}

	svc1Reopened, err := NewServiceWithConfig(ctx, cfg1)
	if err != nil {
		t.Fatalf("node1 reopen failed: %v", err)
	}
	pt3on1, err := svc1Reopened.Decrypt(ctx, "n3->n1", &service.DecryptRequest{
		Ciphertext:  n3Enc.Ciphertext,
		KeyID:       n3Enc.KeyID,
		Annotations: n3Enc.Annotations,
	})
	if err != nil || string(pt3on1) != "written-by-node3" {
		t.Fatalf("node1 failed to decrypt node3 ciphertext: pt=%q err=%v", pt3on1, err)
	}

	// Rotate on Node 1 -> distribute v2 -> verify Nodes 2 & 3 decrypt both v1 and v2.
	v2KeyID, err := svc1Reopened.Rotate(ctx)
	if err != nil {
		t.Fatalf("node1 rotate failed: %v", err)
	}
	v2Enc, err := svc1Reopened.Encrypt(ctx, "n1-v2", []byte("ha-cluster-secret-v2"))
	if err != nil {
		t.Fatalf("node1 encrypt v2 failed: %v", err)
	}
	_ = svc1Reopened.Close(ctx)

	srk2, err := ExportSRKPublic(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	dupV2, err := WrapKeyForNode(cfg1, v2KeyID, srk2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportDuplicateBundle(cfg2, dupV2); err != nil {
		t.Fatal(err)
	}

	_ = svc2.Close(ctx)
	svc2Rot, err := NewServiceWithConfig(ctx, cfg2)
	if err != nil {
		t.Fatalf("node2 reload after v2 import failed: %v", err)
	}
	defer func() { _ = svc2Rot.Close(ctx) }()

	if pt, err := svc2Rot.Decrypt(ctx, "n2-v1", &service.DecryptRequest{
		Ciphertext:  v1Enc.Ciphertext,
		KeyID:       v1Enc.KeyID,
		Annotations: v1Enc.Annotations,
	}); err != nil || string(pt) != "ha-cluster-secret-v1" {
		t.Fatalf("node2 v1 decrypt after v2 import failed: pt=%q err=%v", pt, err)
	}

	if pt, err := svc2Rot.Decrypt(ctx, "n2-v2", &service.DecryptRequest{
		Ciphertext:  v2Enc.Ciphertext,
		KeyID:       v2Enc.KeyID,
		Annotations: v2Enc.Annotations,
	}); err != nil || string(pt) != "ha-cluster-secret-v2" {
		t.Fatalf("node2 v2 decrypt failed: pt=%q err=%v", pt, err)
	}
}

func TestTPM2DisasterRecoveryEscrow(t *testing.T) {
	ctx := context.Background()
	originTPM := startTestSWTPM(t)
	cfg1 := originTPM.config()

	svc1, err := NewServiceWithConfig(ctx, cfg1)
	if err != nil {
		t.Fatalf("origin init failed: %v", err)
	}
	enc, err := svc1.Encrypt(ctx, "dr-enc", []byte("etcd-recovery-secret"))
	if err != nil {
		t.Fatal(err)
	}
	_ = svc1.Close(ctx)

	const pass = "correct-horse-battery-staple"
	escrow, err := ExportEscrow(cfg1, enc.KeyID, pass)
	if err != nil {
		t.Fatalf("ExportEscrow failed: %v", err)
	}
	// Destroy original TPM instance completely to simulate hardware failure.
	originTPM.stop()

	replacementTPM := startTestSWTPM(t)
	cfgRep := replacementTPM.config()

	if _, err := RecoverFromEscrow(cfgRep, escrow, "wrong-passphrase-value"); err == nil {
		t.Fatal("expected wrong escrow passphrase to fail")
	}
	if _, err := RecoverFromEscrow(cfgRep, escrow, pass); err != nil {
		t.Fatalf("RecoverFromEscrow failed: %v", err)
	}

	svcRep, err := NewServiceWithConfig(ctx, cfgRep)
	if err != nil {
		t.Fatalf("replacement NewServiceWithConfig failed: %v", err)
	}
	defer func() { _ = svcRep.Close(ctx) }()

	got, err := svcRep.Decrypt(ctx, "dr-dec", &service.DecryptRequest{
		Ciphertext:  enc.Ciphertext,
		KeyID:       enc.KeyID,
		Annotations: enc.Annotations,
	})
	if err != nil || string(got) != "etcd-recovery-secret" {
		t.Fatalf("recovered TPM failed to decrypt original ciphertext: got=%q err=%v", got, err)
	}
}

func TestTPM2PCRPolicyBindingAndDefaultSafety(t *testing.T) {
	ctx := context.Background()

	// 1. Default policy (Enabled=false) must survive PCR 7 extension.
	defaultTPM := startTestSWTPM(t)
	cfgDefault := defaultTPM.config()
	svcDef, err := NewServiceWithConfig(ctx, cfgDefault)
	if err != nil {
		t.Fatal(err)
	}
	encDef, err := svcDef.Encrypt(ctx, "def", []byte("survives-upgrade"))
	if err != nil {
		t.Fatal(err)
	}
	_ = svcDef.Close(ctx)

	extendPCR7(t, cfgDefault.Device)

	svcDefAfter, err := NewServiceWithConfig(ctx, cfgDefault)
	if err != nil {
		t.Fatalf("default non-PCR policy should still unseal after PCR extend: %v", err)
	}
	gotDef, err := svcDefAfter.Decrypt(ctx, "def2", &service.DecryptRequest{
		Ciphertext:  encDef.Ciphertext,
		KeyID:       encDef.KeyID,
		Annotations: encDef.Annotations,
	})
	_ = svcDefAfter.Close(ctx)
	if err != nil || string(gotDef) != "survives-upgrade" {
		t.Fatalf("expected default policy decrypt after PCR extend, got %q err=%v", gotDef, err)
	}

	// 2. Opt-in PCR 7 policy must unseal before extension and FAIL after PCR 7 change.
	t.Setenv("KLEIDI_TEST_TPM_AUTH", "pcr-pin-secret")
	pcrTPM := startTestSWTPM(t)
	cfgPCR := pcrTPM.config()
	cfgPCR.AuthValueEnv = "KLEIDI_TEST_TPM_AUTH"
	cfgPCR.PCRPolicy = PCRPolicyConfig{
		Enabled: true,
		Bank:    "sha256",
		PCRs:    []uint{7},
	}

	svcPCR, err := NewServiceWithConfig(ctx, cfgPCR)
	if err != nil {
		t.Fatalf("PCR-bound init failed: %v", err)
	}
	encPCR, err := svcPCR.Encrypt(ctx, "pcr", []byte("pcr7-bound"))
	if err != nil {
		t.Fatal(err)
	}
	_ = svcPCR.Close(ctx)

	// Before extend: re-opening with matching PCR 7 succeeds.
	svcPCRMatch, err := NewServiceWithConfig(ctx, cfgPCR)
	if err != nil {
		t.Fatalf("PCR-bound reopen before extend failed: %v", err)
	}
	gotPCR, err := svcPCRMatch.Decrypt(ctx, "pcr-ok", &service.DecryptRequest{
		Ciphertext:  encPCR.Ciphertext,
		KeyID:       encPCR.KeyID,
		Annotations: encPCR.Annotations,
	})
	_ = svcPCRMatch.Close(ctx)
	if err != nil || string(gotPCR) != "pcr7-bound" {
		t.Fatalf("expected PCR-bound decrypt before extend, got %q err=%v", gotPCR, err)
	}

	// Extend PCR 7 -> unseal must fail!
	extendPCR7(t, cfgPCR.Device)
	if _, err := NewServiceWithConfig(ctx, cfgPCR); err == nil {
		t.Fatal("expected PCR-bound unseal to fail after PCR 7 extension")
	}
}

func extendPCR7(t *testing.T, device string) {
	t.Helper()
	rwc, err := OpenTransport(device)
	if err != nil {
		t.Fatalf("OpenTransport for PCRExtend failed: %v", err)
	}
	defer func() { _ = rwc.Close() }()

	digest := sha256.Sum256([]byte("simulated-kernel-upgrade"))
	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(7),
			Auth:   tpm2.PasswordAuth(nil),
		},
		Digests: tpm2.TPMLDigestValues{
			Digests: []tpm2.TPMTHA{
				{
					HashAlg: tpm2.TPMAlgSHA256,
					Digest:  digest[:],
				},
			},
		},
	}).Execute(rwc); err != nil {
		t.Fatalf("TPM2_PCRExtend failed: %v", err)
	}
}

func TestTPM2DegradedStatusWhenTPMStopped(t *testing.T) {
	tpm := startTestSWTPM(t)
	ctx := context.Background()

	svc, err := NewServiceWithConfig(ctx, tpm.config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close(ctx) }()

	tpm.stop()

	resp, err := svc.Status(ctx)
	if err == nil {
		t.Fatal("expected Status error when swtpm process is stopped")
	}
	if resp == nil || resp.Healthz != healthNOK {
		t.Fatalf("expected Healthz=\"nok\", got %+v", resp)
	}

	if !errors.Is(err, err) {
		t.Fatal("unexpected error comparison failure")
	}
}

func TestTPM2ConcurrentOperations(t *testing.T) {
	tpm := startTestSWTPM(t)
	ctx := context.Background()

	svc, err := NewServiceWithConfig(ctx, tpm.config())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close(ctx) }()

	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if i == 0 && id%4 == 0 {
					if st, sErr := svc.Status(ctx); sErr != nil || st.Healthz != healthOK {
						t.Errorf("concurrent Status failed: st=%+v err=%v", st, sErr)
						return
					}
				}
				pt := []byte("concurrent-dek-payload")
				enc, eErr := svc.Encrypt(ctx, "conc", pt)
				if eErr != nil {
					t.Errorf("concurrent Encrypt failed: %v", eErr)
					return
				}
				dec, dErr := svc.Decrypt(ctx, "conc", &service.DecryptRequest{
					Ciphertext:  enc.Ciphertext,
					KeyID:       enc.KeyID,
					Annotations: enc.Annotations,
				})
				if dErr != nil || !bytes.Equal(dec, pt) {
					t.Errorf("concurrent Decrypt failed: err=%v", dErr)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

func BenchmarkTPM2Encrypt(b *testing.B) {
	tpm := startTestSWTPM(b)

	ctx := context.Background()
	svc, err := NewServiceWithConfig(ctx, tpm.config())
	if err != nil {
		b.Fatalf("init failed: %v", err)
	}
	defer func() { _ = svc.Close(ctx) }()

	payload := []byte("32-byte-kubernetes-dek-seed-data")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.Encrypt(ctx, "bench", payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTPM2Decrypt(b *testing.B) {
	tpm := startTestSWTPM(b)

	ctx := context.Background()
	svc, err := NewServiceWithConfig(ctx, tpm.config())
	if err != nil {
		b.Fatalf("init failed: %v", err)
	}
	defer func() { _ = svc.Close(ctx) }()

	enc, err := svc.Encrypt(ctx, "bench", []byte("32-byte-kubernetes-dek-seed-data"))
	if err != nil {
		b.Fatal(err)
	}
	req := &service.DecryptRequest{
		Ciphertext:  enc.Ciphertext,
		KeyID:       enc.KeyID,
		Annotations: enc.Annotations,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.Decrypt(ctx, "bench", req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTPM2Status(b *testing.B) {
	tpm := startTestSWTPM(b)

	ctx := context.Background()
	svc, err := NewServiceWithConfig(ctx, tpm.config())
	if err != nil {
		b.Fatalf("init failed: %v", err)
	}
	defer func() { _ = svc.Close(ctx) }()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.Status(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
