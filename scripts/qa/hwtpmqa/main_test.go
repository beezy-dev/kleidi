package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tpm2provider "github.com/beezy-dev/kleidi/v2/internal/providers/tpm2"
	"github.com/google/go-tpm/tpm2"
)

func TestComputeStats(t *testing.T) {
	empty := computeStats("empty", nil)
	if empty.Count != 0 || empty.Min != 0 || empty.Max != 0 {
		t.Fatalf("unexpected empty stats: %+v", empty)
	}

	single := computeStats("single", []time.Duration{42 * time.Millisecond})
	if single.Count != 1 || single.Min != 42*time.Millisecond || single.P50 != 42*time.Millisecond || single.P95 != 42*time.Millisecond || single.Avg != 42*time.Millisecond || single.Max != 42*time.Millisecond {
		t.Fatalf("unexpected single stats: %+v", single)
	}

	samples := []time.Duration{
		50 * time.Millisecond,
		10 * time.Millisecond,
		30 * time.Millisecond,
		20 * time.Millisecond,
		40 * time.Millisecond,
	}
	st := computeStats("five", samples)
	if st.Count != 5 || st.Min != 10*time.Millisecond || st.P50 != 30*time.Millisecond || st.P95 != 50*time.Millisecond || st.Avg != 30*time.Millisecond || st.Max != 50*time.Millisecond {
		t.Fatalf("unexpected five-sample stats: %+v", st)
	}
}

func TestDecodeASCIIUint32(t *testing.T) {
	tests := []struct {
		in   uint32
		want string
	}{
		{0x53544D20, "STM "},
		{0x494E5443, "INTC"},
		{0x322E3000, "2.0"},
		{0x00000000, ""},
	}
	for _, tc := range tests {
		if got := decodeASCIIUint32(tc.in); got != tc.want {
			t.Errorf("decodeASCIIUint32(0x%08x) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseSRKHandle(t *testing.T) {
	h, hexStr, err := parseSRKHandle("0x81000081")
	if err != nil {
		t.Fatalf("parseSRKHandle valid failed: %v", err)
	}
	if uint32(h) != 0x81000081 || hexStr != "0x81000081" {
		t.Fatalf("unexpected result: handle=0x%08x hex=%q", uint32(h), hexStr)
	}

	defH, defHex, err := parseSRKHandle("")
	if err != nil {
		t.Fatalf("parseSRKHandle default failed: %v", err)
	}
	if uint32(defH) != 0x81000081 || defHex != "0x81000081" {
		t.Fatalf("unexpected default result: handle=0x%08x hex=%q", uint32(defH), defHex)
	}

	for _, bad := range []string{"not-hex", "0x80000001", "0x40000000", "0x82000000"} {
		if _, _, err := parseSRKHandle(bad); err == nil {
			t.Errorf("expected error for invalid handle %q", bad)
		}
	}
}

func TestRenderMarkdownReport(t *testing.T) {
	r := &qaReport{
		TimestampUTC:  time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		Hostname:      "testhost",
		OSRelease:     "Ubuntu 26.04.1 LTS",
		KernelRelease: "7.3.4",
		Arch:          "linux/amd64",
		Device:        "/dev/tpmrm0",
		TestSRKHandle: "0x81000081",
		Hardware: tpmHardwareInfo{
			Family:            "2.0",
			Manufacturer:      "STM",
			VendorString:      "ST33HTPH",
			FirmwareVersion:   "1.2.3.4",
			PersistentHandles: []tpm2.TPMHandle{0x81000001},
		},
		PostTestHandles:    []tpm2.TPMHandle{0x81000001},
		HandlesMatchPre:    true,
		PCR16RestoredClean: true,
		Results: []testResult{
			{ID: "HW-01", Name: "Handle Safety", Status: "PASS", Evidence: "ok"},
		},
		Benchmarks: []latencyStats{
			{Name: "Direct Status()", Count: 10, Min: 10 * time.Millisecond, P50: 12 * time.Millisecond, P95: 15 * time.Millisecond, Avg: 12 * time.Millisecond, Max: 15 * time.Millisecond},
		},
	}

	md := renderMarkdownReport(r)
	for _, want := range []string{
		"# Kleidi Hardware TPM 2.0 QA Report — testhost",
		"Manufacturer `STM`",
		"exact match: `true`",
		"Debug PCR 16 Clean After Exit:** `true`",
		"| `HW-01` | Handle Safety | **PASS** | ok |",
		"| Direct Status() | 10 |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("rendered Markdown missing %q:\n%s", want, md)
		}
	}
}

func startSWTPM(t *testing.T) string {
	t.Helper()
	swtpmBin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not installed; skipping TPM 2.0 QA suite integration test")
	}

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	sockPath := filepath.Join(root, "swtpm.sock")
	ctrlPath := filepath.Join(root, "swtpm-ctrl.sock")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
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
		t.Fatalf("start swtpm: %v", err)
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
	if _, err := os.Stat(sockPath); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("swtpm socket did not appear (%v): %s", err, stderr.String())
	}

	var stopOnce sync.Once
	t.Cleanup(func() {
		stopOnce.Do(func() {
			if cc, dialErr := net.DialTimeout("unix", ctrlPath, time.Second); dialErr == nil {
				_, _ = cc.Write([]byte{0, 0, 0, 3})
				_ = cc.Close()
			} else if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})
	})
	return "unix://" + sockPath
}

func TestRunSuiteOnSWTPMAndHandleCollisionSafety(t *testing.T) {
	dev := startSWTPM(t)
	ctx := context.Background()

	// Pre-occupy 0x81000001 on the test TPM to verify we leave pre-existing SRKs untouched
	// and verify handle collision guard refuses to run on 0x81000001.
	existingCfg := &tpm2provider.Config{
		Device:    dev,
		KeyDir:    filepath.Join(t.TempDir(), "existing-keys"),
		SRKHandle: "0x81000001",
	}
	existingSvc, err := tpm2provider.NewServiceWithConfig(ctx, existingCfg)
	if err != nil {
		t.Fatalf("seed existing SRK failed: %v", err)
	}
	_ = existingSvc.Close(ctx)

	// Guard: colliding with an occupied handle must refuse without modifying anything.
	if _, err := runSuite(ctx, options{
		device:     dev,
		srkHandle:  "0x81000001",
		benchIters: 5,
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected handle collision refusal for 0x81000001, got err=%v", err)
	}

	// Clean full run on dedicated handle 0x81000081 must pass HW-01, HW-02, HW-03
	// and leave ONLY pre-existing handle 0x81000001 plus clean PCR 16.
	report, err := runSuite(ctx, options{
		device:     dev,
		srkHandle:  "0x81000081",
		benchIters: 10,
	})
	if err != nil {
		t.Fatalf("runSuite failed: %v", err)
	}
	if !report.HandlesMatchPre || !report.PCR16RestoredClean {
		t.Fatalf("cleanup verification failed: HandlesMatchPre=%t PCR16RestoredClean=%t", report.HandlesMatchPre, report.PCR16RestoredClean)
	}
	if len(report.PostTestHandles) != 1 || report.PostTestHandles[0] != 0x81000001 {
		t.Fatalf("expected only pre-existing 0x81000001 to remain, got %v", report.PostTestHandles)
	}
	if len(report.Results) != 3 {
		t.Fatalf("expected 3 test results, got %d", len(report.Results))
	}
	for _, r := range report.Results {
		if r.Status != "PASS" {
			t.Fatalf("expected PASS for %s, got %s (%s)", r.ID, r.Status, r.Evidence)
		}
	}
	if len(report.Benchmarks) != 6 {
		t.Fatalf("expected 6 benchmark rows, got %d", len(report.Benchmarks))
	}
}
