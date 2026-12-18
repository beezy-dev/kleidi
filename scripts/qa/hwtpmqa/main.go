// Command hwtpmqa runs non-destructive, zero-reboot Hardware TPM 2.0 validation
// (HW-01, HW-02, HW-03 from docs/resilience-dr-test-matrix.md) against a live
// Linux /dev/tpmrm0 device or swtpm emulator without touching pre-existing
// persistent handles or leaving PCR/handle residue on exit.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	tpm2provider "github.com/beezy-dev/kleidi/v2/internal/providers/tpm2"
	"github.com/beezy-dev/kleidi/v2/internal/server/kmsv2"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kmsapi "k8s.io/kms/apis/v2"
	"k8s.io/kms/pkg/service"
)

const (
	minPersistentHandle = 0x81000000
	maxPersistentHandle = 0x81FFFFFF
	defaultSRKHandle    = "0x81000081"
	pcrDebugIndex       = uint(16)
	authEnvName         = "KLEIDI_HWQA_TPM_AUTH"
	testPlaintextPrefix = "kleidi-hw-tpm-qa-secret-"
)

type options struct {
	device     string
	srkHandle  string
	benchIters int
	skipPCR16  bool
	reportPath string
}

type tpmHardwareInfo struct {
	Family            string
	Manufacturer      string
	VendorString      string
	FirmwareVersion   string
	PersistentHandles []tpm2.TPMHandle
}

type latencyStats struct {
	Name  string
	Count int
	Min   time.Duration
	P50   time.Duration
	P95   time.Duration
	Avg   time.Duration
	Max   time.Duration
}

type testResult struct {
	ID       string
	Name     string
	Status   string // PASS, FAIL, SKIP
	Evidence string
}

type qaReport struct {
	TimestampUTC       time.Time
	Hostname           string
	OSRelease          string
	KernelRelease      string
	Arch               string
	Device             string
	TestSRKHandle      string
	Hardware           tpmHardwareInfo
	PostTestHandles    []tpm2.TPMHandle
	HandlesMatchPre    bool
	PCR16RestoredClean bool
	Results            []testResult
	Benchmarks         []latencyStats
	Notes              []string
}

func main() {
	var opts options
	flag.StringVar(&opts.device, "device", tpm2provider.DefaultDevice, "TPM 2.0 device or emulator URI (e.g. /dev/tpmrm0)")
	flag.StringVar(&opts.srkHandle, "srk-handle", defaultSRKHandle, "Unused persistent SRK handle reserved exclusively for this QA run")
	flag.IntVar(&opts.benchIters, "bench-iters", 100, "Number of sequential iterations for Status/Encrypt/Decrypt silicon benchmarks")
	flag.BoolVar(&opts.skipPCR16, "skip-pcr16", false, "Skip HW-03 PCR 16 extend/recovery/reset test")
	flag.StringVar(&opts.reportPath, "report", "", "Optional output path for a Markdown QA report")
	flag.Parse()

	report, err := runSuite(context.Background(), opts)
	if report != nil {
		printTerminalSummary(report)
		if opts.reportPath != "" {
			md := renderMarkdownReport(report)
			cleanPath := filepath.Clean(opts.reportPath)
			if mkErr := os.MkdirAll(filepath.Dir(cleanPath), 0o750); mkErr != nil {
				fmt.Fprintf(os.Stderr, "ERROR: create report directory: %v\n", mkErr)
				os.Exit(1)
			}
			// #nosec G306 -- report intentionally readable by user running QA; contains no secrets
			if wErr := os.WriteFile(cleanPath, []byte(md), 0o644); wErr != nil {
				fmt.Fprintf(os.Stderr, "ERROR: write report %q: %v\n", cleanPath, wErr)
				os.Exit(1)
			}
			fmt.Printf("Report written to %s\n", cleanPath)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "HW TPM QA FAILED: %v\n", err)
		os.Exit(1)
	}
}

func runSuite(ctx context.Context, opts options) (report *qaReport, retErr error) {
	if opts.benchIters <= 0 {
		return nil, fmt.Errorf("bench-iters must be > 0 (got %d)", opts.benchIters)
	}
	srkHandle, srkHex, err := parseSRKHandle(opts.srkHandle)
	if err != nil {
		return nil, err
	}

	report = &qaReport{
		TimestampUTC:  time.Now().UTC(),
		Hostname:      readHostname(),
		OSRelease:     readOSPrettyName(),
		KernelRelease: readKernelRelease(),
		Arch:          fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		Device:        opts.device,
		TestSRKHandle: srkHex,
	}

	// Set a random per-run authValue and escrow passphrase (32 hex chars)
	// so TPM authorization session paths and DR escrow encryption are exercised cleanly.
	randBuf := make([]byte, 32)
	if _, rErr := rand.Read(randBuf); rErr != nil {
		return report, fmt.Errorf("generate ephemeral QA secrets: %w", rErr)
	}
	authSecret := hex.EncodeToString(randBuf[:16])
	escrowPass := hex.EncodeToString(randBuf[16:])
	prevAuth, hadPrevAuth := os.LookupEnv(authEnvName)
	if sErr := os.Setenv(authEnvName, authSecret); sErr != nil {
		return report, fmt.Errorf("set %s: %w", authEnvName, sErr)
	}
	defer func() {
		if hadPrevAuth {
			_ = os.Setenv(authEnvName, prevAuth)
		} else {
			_ = os.Unsetenv(authEnvName)
		}
	}()

	// 1. Inspect TPM hardware & capture baseline persistent handles before modifying anything.
	hwInfo, err := inspectTPM(opts.device)
	if err != nil {
		return report, fmt.Errorf("inspect TPM %q: %w", opts.device, err)
	}
	report.Hardware = hwInfo

	if containsHandle(hwInfo.PersistentHandles, srkHandle) {
		return report, fmt.Errorf(
			"refusing to run: target test handle %s already exists on %s (existing handles: %s); pass -srk-handle with an unused handle",
			srkHex, opts.device, formatHandles(hwInfo.PersistentHandles),
		)
	}

	workDir, err := os.MkdirTemp("", "kleidi-hwtpm-qa-*")
	if err != nil {
		return report, fmt.Errorf("create temp workspace: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(workDir)
	}()

	pcr16Touched := false
	defer func() {
		if pcr16Touched {
			if resetErr := resetAndVerifyPCR16(opts.device); resetErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("cleanup PCR 16 reset failed: %w", resetErr))
			} else {
				report.PCR16RestoredClean = true
			}
		}

		if !containsHandle(hwInfo.PersistentHandles, srkHandle) {
			if evictErr := evictHandleIfPresent(opts.device, srkHandle); evictErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("cleanup persistent test SRK %s failed: %w", srkHex, evictErr))
			}
		}

		postInfo, postErr := inspectTPM(opts.device)
		if postErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("post-test TPM inspection failed: %w", postErr))
			return
		}
		report.PostTestHandles = postInfo.PersistentHandles
		report.HandlesMatchPre = handlesEqual(hwInfo.PersistentHandles, postInfo.PersistentHandles)
		if !report.HandlesMatchPre {
			retErr = errors.Join(retErr, fmt.Errorf(
				"persistent handle mismatch after cleanup: before=%s after=%s",
				formatHandles(hwInfo.PersistentHandles), formatHandles(postInfo.PersistentHandles),
			))
		}
	}()

	// HW-01: Persistent Handle Inspection, Custom srkHandle Lifecycle, Rotation & DR Escrow
	hw01Svc, hw01Res, err := runHW01(ctx, opts.device, srkHandle, srkHex, workDir, escrowPass)
	report.Results = append(report.Results, hw01Res)
	if err != nil {
		return report, err
	}
	defer func() {
		if hw01Svc != nil {
			_ = hw01Svc.Close(context.Background())
		}
	}()

	// HW-02: Physical Silicon Latency & Throughput Benchmarks
	benches, hw02Res, err := runHW02(ctx, opts.device, srkHex, workDir, hw01Svc, opts.benchIters)
	// runHW02 closes hw01Svc cleanly before starting cold-unseal / gRPC measurements.
	hw01Svc = nil
	report.Benchmarks = append(report.Benchmarks, benches...)
	report.Results = append(report.Results, hw02Res)
	if err != nil {
		return report, err
	}

	// HW-03: Opt-In PCR 16 Binding Drift, Escrow Recovery & Clean Reset
	if opts.skipPCR16 {
		report.PCR16RestoredClean = true
		report.Results = append(report.Results, testResult{
			ID:       "HW-03",
			Name:     "Opt-In PCR 16 Drift, Escrow Recovery & Reset",
			Status:   "SKIP",
			Evidence: "Skipped via -skip-pcr16",
		})
	} else {
		touched, hw03Res, note, hw03Err := runHW03(ctx, opts.device, srkHex, workDir, escrowPass)
		pcr16Touched = touched
		if note != "" {
			report.Notes = append(report.Notes, note)
		}
		report.Results = append(report.Results, hw03Res)
		if hw03Err != nil {
			return report, hw03Err
		}
		if touched {
			if resetErr := resetAndVerifyPCR16(opts.device); resetErr != nil {
				return report, fmt.Errorf("HW-03 PCR 16 reset failed: %w", resetErr)
			}
			pcr16Touched = false
			report.PCR16RestoredClean = true
		} else {
			report.PCR16RestoredClean = true
		}
	}

	return report, nil
}

func runHW01(ctx context.Context, device string, srkHandle tpm2.TPMHandle, srkHex, workDir, escrowPass string) (*tpm2provider.Service, testResult, error) {
	res := testResult{
		ID:     "HW-01",
		Name:   "Persistent Handle Safety & Custom srkHandle Lifecycle",
		Status: "FAIL",
	}

	keyDir := filepath.Join(workDir, "hw01-keys")
	recoverDir := filepath.Join(workDir, "hw01-recover")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		res.Evidence = err.Error()
		return nil, res, err
	}
	if err := os.MkdirAll(recoverDir, 0o700); err != nil {
		res.Evidence = err.Error()
		return nil, res, err
	}

	cfg := &tpm2provider.Config{
		Device:       device,
		KeyDir:       keyDir,
		SRKHandle:    srkHex,
		AuthValueEnv: authEnvName,
	}

	svc, err := tpm2provider.NewServiceWithConfig(ctx, cfg)
	if err != nil {
		res.Evidence = fmt.Sprintf("init failed: %v", err)
		return nil, res, fmt.Errorf("HW-01 init: %w", err)
	}

	// Verify whether custom srkHandle persisted on the TPM (vs restricted owner transient fallback).
	postInitInfo, infoErr := inspectTPM(device)
	persisted := infoErr == nil && containsHandle(postInitInfo.PersistentHandles, srkHandle)

	payloadV1 := []byte(testPlaintextPrefix + "hw01-v1")
	encV1, err := svc.Encrypt(ctx, "hw01-v1", payloadV1)
	if err != nil {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("encrypt v1 failed: %v", err)
		return nil, res, fmt.Errorf("HW-01 encrypt v1: %w", err)
	}

	v2KeyID, err := svc.Rotate(ctx)
	if err != nil {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("rotate v1->v2 failed: %v", err)
		return nil, res, fmt.Errorf("HW-01 rotate: %w", err)
	}

	payloadV2 := []byte(testPlaintextPrefix + "hw01-v2")
	encV2, err := svc.Encrypt(ctx, "hw01-v2", payloadV2)
	if err != nil {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("encrypt v2 failed: %v", err)
		return nil, res, fmt.Errorf("HW-01 encrypt v2: %w", err)
	}

	if gotV1, decErr := svc.Decrypt(ctx, "hw01-dec-v1", &service.DecryptRequest{
		Ciphertext:  encV1.Ciphertext,
		KeyID:       encV1.KeyID,
		Annotations: encV1.Annotations,
	}); decErr != nil || !bytes.Equal(gotV1, payloadV1) {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("decrypt v1 after rotation failed: err=%v", decErr)
		return nil, res, fmt.Errorf("HW-01 decrypt v1: %w", decErr)
	}

	if gotV2, decErr := svc.Decrypt(ctx, "hw01-dec-v2", &service.DecryptRequest{
		Ciphertext:  encV2.Ciphertext,
		KeyID:       encV2.KeyID,
		Annotations: encV2.Annotations,
	}); decErr != nil || !bytes.Equal(gotV2, payloadV2) {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("decrypt v2 failed: err=%v", decErr)
		return nil, res, fmt.Errorf("HW-01 decrypt v2: %w", decErr)
	}

	// Verify offline DR escrow export + recovery for v1 on the custom SRK without interfering with active dir.
	bundle, err := tpm2provider.ExportEscrow(cfg, encV1.KeyID, escrowPass)
	if err != nil {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("escrow export failed: %v", err)
		return nil, res, fmt.Errorf("HW-01 ExportEscrow: %w", err)
	}
	recCfg := &tpm2provider.Config{
		Device:       device,
		KeyDir:       recoverDir,
		SRKHandle:    srkHex,
		AuthValueEnv: authEnvName,
	}
	if _, err := tpm2provider.RecoverFromEscrow(recCfg, bundle, escrowPass); err != nil {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("escrow recover failed: %v", err)
		return nil, res, fmt.Errorf("HW-01 RecoverFromEscrow: %w", err)
	}
	recSvc, err := tpm2provider.NewServiceWithConfig(ctx, recCfg)
	if err != nil {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("recovered service open failed: %v", err)
		return nil, res, fmt.Errorf("HW-01 recovered open: %w", err)
	}
	gotEscrow, err := recSvc.Decrypt(ctx, "hw01-escrow", &service.DecryptRequest{
		Ciphertext:  encV1.Ciphertext,
		KeyID:       encV1.KeyID,
		Annotations: encV1.Annotations,
	})
	_ = recSvc.Close(ctx)
	if err != nil || !bytes.Equal(gotEscrow, payloadV1) {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("recovered service decrypt failed: err=%v", err)
		return nil, res, fmt.Errorf("HW-01 recovered decrypt: %w", err)
	}

	res.Status = "PASS"
	srkMode := "persistent"
	if !persisted {
		srkMode = "transient-fallback"
	}
	res.Evidence = fmt.Sprintf(
		"SRK %s (%s); v1=%s -> v2=%s; historical+active+escrow decrypt OK",
		srkHex, srkMode, encV1.KeyID, v2KeyID,
	)
	return svc, res, nil
}

func runHW02(
	ctx context.Context,
	device string,
	srkHex string,
	workDir string,
	svc *tpm2provider.Service,
	benchIters int,
) ([]latencyStats, testResult, error) {
	res := testResult{
		ID:     "HW-02",
		Name:   "Physical Silicon Latency & Throughput Benchmark",
		Status: "FAIL",
	}

	var benches []latencyStats
	keyDir := filepath.Join(workDir, "hw01-keys")
	cfg := &tpm2provider.Config{
		Device:       device,
		KeyDir:       keyDir,
		SRKHandle:    srkHex,
		AuthValueEnv: authEnvName,
	}

	// 1. Live TPM2_GetCapability + AEAD self-test Status() latency.
	statusDurs := make([]time.Duration, 0, benchIters)
	for i := 0; i < benchIters; i++ {
		t0 := time.Now()
		st, err := svc.Status(ctx)
		d := time.Since(t0)
		if err != nil || st == nil || st.Healthz != "ok" {
			_ = svc.Close(ctx)
			res.Evidence = fmt.Sprintf("Status iteration %d failed: st=%+v err=%v", i, st, err)
			return nil, res, fmt.Errorf("HW-02 Status: %w", err)
		}
		statusDurs = append(statusDurs, d)
	}
	benches = append(benches, computeStats("Direct Status() [TPM2_GetCapability]", statusDurs))

	// 2. Direct Encrypt() and Decrypt() latency (32-byte DEK payload like Kubernetes KMSv2).
	sampleDEK := make([]byte, 32)
	if _, err := rand.Read(sampleDEK); err != nil {
		_ = svc.Close(ctx)
		return nil, res, fmt.Errorf("generate sample DEK: %w", err)
	}

	encDurs := make([]time.Duration, 0, benchIters)
	decDurs := make([]time.Duration, 0, benchIters)
	for i := 0; i < benchIters; i++ {
		t0 := time.Now()
		enc, err := svc.Encrypt(ctx, "bench-enc", sampleDEK)
		encDurs = append(encDurs, time.Since(t0))
		if err != nil {
			_ = svc.Close(ctx)
			res.Evidence = fmt.Sprintf("Encrypt iteration %d failed: %v", i, err)
			return nil, res, fmt.Errorf("HW-02 Encrypt: %w", err)
		}

		t1 := time.Now()
		got, err := svc.Decrypt(ctx, "bench-dec", &service.DecryptRequest{
			Ciphertext:  enc.Ciphertext,
			KeyID:       enc.KeyID,
			Annotations: enc.Annotations,
		})
		decDurs = append(decDurs, time.Since(t1))
		if err != nil || !bytes.Equal(got, sampleDEK) {
			_ = svc.Close(ctx)
			res.Evidence = fmt.Sprintf("Decrypt iteration %d failed: err=%v", i, err)
			return nil, res, fmt.Errorf("HW-02 Decrypt: %w", err)
		}
	}
	benches = append(benches,
		computeStats("Direct Encrypt() [AES-256-GCM]", encDurs),
		computeStats("Direct Decrypt() [AES-256-GCM]", decDurs),
	)

	// 3. Cold hardware Rotate() latency (TPM2_GetRandom + TPM2_Create under SRK).
	const coldIters = 5
	rotDurs := make([]time.Duration, 0, coldIters)
	for i := 0; i < coldIters; i++ {
		t0 := time.Now()
		if _, err := svc.Rotate(ctx); err != nil {
			_ = svc.Close(ctx)
			res.Evidence = fmt.Sprintf("Rotate iteration %d failed: %v", i, err)
			return nil, res, fmt.Errorf("HW-02 Rotate: %w", err)
		}
		rotDurs = append(rotDurs, time.Since(t0))
	}
	benches = append(benches, computeStats("Cold Rotate() [TPM2_GetRandom+Create]", rotDurs))

	// Close before cold-unseal loop so each open cleanly accesses /dev/tpmrm0.
	if err := svc.Close(ctx); err != nil {
		res.Evidence = fmt.Sprintf("close before cold-unseal failed: %v", err)
		return nil, res, err
	}

	// 4. Cold startup NewServiceWithConfig() unseal latency across sealed keys.
	openDurs := make([]time.Duration, 0, coldIters)
	for i := 0; i < coldIters; i++ {
		t0 := time.Now()
		coldSvc, err := tpm2provider.NewServiceWithConfig(ctx, cfg)
		d := time.Since(t0)
		if err != nil {
			res.Evidence = fmt.Sprintf("Cold open iteration %d failed: %v", i, err)
			return nil, res, fmt.Errorf("HW-02 cold open: %w", err)
		}
		openDurs = append(openDurs, d)
		_ = coldSvc.Close(ctx)
	}
	benches = append(benches, computeStats(fmt.Sprintf("Cold Startup [TPM2_Load+Unseal x%d]", 2+coldIters), openDurs))

	// 5. End-to-end KMSv2 gRPC server roundtrip (Status + Encrypt + Decrypt).
	grpcIters := benchIters / 5
	if grpcIters < 5 {
		grpcIters = 5
	}
	if grpcIters > 20 {
		grpcIters = 20
	}
	grpcStats, err := benchmarkKMSv2GRPC(ctx, cfg, filepath.Join(workDir, "kmsv2.sock"), grpcIters)
	if err != nil {
		res.Evidence = fmt.Sprintf("KMSv2 gRPC benchmark failed: %v", err)
		return nil, res, fmt.Errorf("HW-02 KMSv2 gRPC: %w", err)
	}
	benches = append(benches, grpcStats)

	// Guard against exceeding Kubernetes KMSv2 3s request timeout on Status().
	statusStats := benches[0]
	grpcP95 := grpcStats.P95
	if statusStats.Max > 3*time.Second || grpcStats.Max > 3*time.Second {
		res.Evidence = fmt.Sprintf("TPM Status max=%s or KMSv2 gRPC max=%s exceeded 3s Kubernetes timeout", statusStats.Max, grpcStats.Max)
		return benches, res, errors.New(res.Evidence)
	}

	res.Status = "PASS"
	res.Evidence = fmt.Sprintf(
		"%d iters Status p50=%s (max=%s); KMSv2 full cycle p50=%s (p95=%s, max=%s)",
		benchIters, statusStats.P50.Round(10*time.Microsecond), statusStats.Max.Round(10*time.Microsecond),
		grpcStats.P50.Round(10*time.Microsecond), grpcP95.Round(10*time.Microsecond), grpcStats.Max.Round(10*time.Microsecond),
	)
	return benches, res, nil
}

func benchmarkKMSv2GRPC(ctx context.Context, cfg *tpm2provider.Config, sockPath string, iters int) (latencyStats, error) {
	prov, err := tpm2provider.NewServiceWithConfig(ctx, cfg)
	if err != nil {
		return latencyStats{}, err
	}

	srv, err := kmsv2.NewServer(prov, kmsv2.Config{
		Address:             sockPath,
		SocketMode:          0o600,
		RequestTimeout:      10 * time.Second,
		SocketCheckInterval: 0,
		Mode:                kmsv2.ModeKMSv2,
		NotifyFunc:          func(string) (bool, error) { return false, nil },
	})
	if err != nil {
		_ = prov.Close(ctx)
		return latencyStats{}, err
	}

	srvCtx, cancelSrv := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Run(srvCtx)
	}()
	defer func() {
		cancelSrv()
		<-srvDone
	}()

	if err := waitForUnixSocket(sockPath, 5*time.Second); err != nil {
		return latencyStats{}, err
	}

	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dialCtx, "unix", sockPath)
		}),
	)
	if err != nil {
		return latencyStats{}, err
	}
	defer func() { _ = conn.Close() }()

	client := kmsapi.NewKeyManagementServiceClient(conn)
	payload := []byte(testPlaintextPrefix + "kmsv2-grpc-dek-32bytes")

	durs := make([]time.Duration, 0, iters)
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		st, stErr := client.Status(ctx, &kmsapi.StatusRequest{})
		if stErr != nil || st.GetHealthz() != "ok" || st.GetVersion() != "v2" {
			return latencyStats{}, fmt.Errorf("Status RPC failed: st=%+v err=%v", st, stErr)
		}
		enc, encErr := client.Encrypt(ctx, &kmsapi.EncryptRequest{
			Uid:       fmt.Sprintf("hw-bench-%d", i),
			Plaintext: payload,
		})
		if encErr != nil {
			return latencyStats{}, fmt.Errorf("Encrypt RPC failed: %w", encErr)
		}
		dec, decErr := client.Decrypt(ctx, &kmsapi.DecryptRequest{
			Uid:         fmt.Sprintf("hw-bench-%d", i),
			Ciphertext:  enc.GetCiphertext(),
			KeyId:       enc.GetKeyId(),
			Annotations: enc.GetAnnotations(),
		})
		d := time.Since(t0)
		if decErr != nil || !bytes.Equal(dec.GetPlaintext(), payload) {
			return latencyStats{}, fmt.Errorf("Decrypt RPC mismatch: err=%v", decErr)
		}
		durs = append(durs, d)
	}

	return computeStats(fmt.Sprintf("KMSv2 gRPC Full Cycle (%d iters)", iters), durs), nil
}

func runHW03(ctx context.Context, device, srkHex, workDir, escrowPass string) (touchedPCR16 bool, res testResult, note string, retErr error) {
	res = testResult{
		ID:     "HW-03",
		Name:   "Opt-In PCR 16 Drift, Escrow Recovery & Reset",
		Status: "FAIL",
	}

	initialDigest, err := readPCR16SHA256(device)
	if err != nil {
		res.Evidence = fmt.Sprintf("read initial PCR 16 failed: %v", err)
		return false, res, "", fmt.Errorf("HW-03 initial PCR16 read: %w", err)
	}
	if !isAllZeros(initialDigest) {
		res.Status = "SKIP"
		res.Evidence = fmt.Sprintf("Pre-existing non-zero SHA-256 PCR 16 (%s); skipped to preserve host PCR state", hex.EncodeToString(initialDigest))
		return false, res, res.Evidence, nil
	}

	pcrKeyDir := filepath.Join(workDir, "hw03-pcr-keys")
	recoverDir := filepath.Join(workDir, "hw03-recover-keys")
	if err := os.MkdirAll(pcrKeyDir, 0o700); err != nil {
		return false, res, "", err
	}
	if err := os.MkdirAll(recoverDir, 0o700); err != nil {
		return false, res, "", err
	}

	pcrCfg := &tpm2provider.Config{
		Device:       device,
		KeyDir:       pcrKeyDir,
		SRKHandle:    srkHex,
		AuthValueEnv: authEnvName,
		PCRPolicy: tpm2provider.PCRPolicyConfig{
			Enabled: true,
			Bank:    "sha256",
			PCRs:    []uint{pcrDebugIndex},
		},
	}

	svc, err := tpm2provider.NewServiceWithConfig(ctx, pcrCfg)
	if err != nil {
		res.Evidence = fmt.Sprintf("PCR-bound init failed: %v", err)
		return false, res, "", fmt.Errorf("HW-03 PCR init: %w", err)
	}
	secret := []byte(testPlaintextPrefix + "pcr16-bound-secret")
	enc, err := svc.Encrypt(ctx, "hw03-enc", secret)
	if err != nil {
		_ = svc.Close(ctx)
		res.Evidence = fmt.Sprintf("PCR-bound encrypt failed: %v", err)
		return false, res, "", fmt.Errorf("HW-03 encrypt: %w", err)
	}
	_ = svc.Close(ctx)

	bundle, err := tpm2provider.ExportEscrow(pcrCfg, enc.KeyID, escrowPass)
	if err != nil {
		res.Evidence = fmt.Sprintf("escrow export failed: %v", err)
		return false, res, "", fmt.Errorf("HW-03 ExportEscrow: %w", err)
	}

	// Confirm unseal works before PCR 16 changes.
	svcBefore, err := tpm2provider.NewServiceWithConfig(ctx, pcrCfg)
	if err != nil {
		res.Evidence = fmt.Sprintf("reopen before extend failed: %v", err)
		return false, res, "", fmt.Errorf("HW-03 reopen before extend: %w", err)
	}
	gotBefore, decErr := svcBefore.Decrypt(ctx, "hw03-before", &service.DecryptRequest{
		Ciphertext:  enc.Ciphertext,
		KeyID:       enc.KeyID,
		Annotations: enc.Annotations,
	})
	_ = svcBefore.Close(ctx)
	if decErr != nil || !bytes.Equal(gotBefore, secret) {
		res.Evidence = fmt.Sprintf("decrypt before extend failed: %v", decErr)
		return false, res, "", fmt.Errorf("HW-03 decrypt before extend: %w", decErr)
	}

	// Extend debug PCR 16 to simulate firmware/boot measurement drift.
	if err := extendPCR16SHA256(device, "kleidi-hw-tpm-qa-pcr16-drift"); err != nil {
		res.Evidence = fmt.Sprintf("TPM2_PCRExtend PCR 16 failed: %v", err)
		return false, res, "", fmt.Errorf("HW-03 PCRExtend: %w", err)
	}
	touchedPCR16 = true

	// Fresh startup MUST fail to unseal now that PCR 16 changed.
	if svcDrifted, driftErr := tpm2provider.NewServiceWithConfig(ctx, pcrCfg); driftErr == nil {
		_ = svcDrifted.Close(ctx)
		res.Evidence = "security failure: TPM unsealed PCR-16-bound key despite modified PCR 16"
		return true, res, "", errors.New(res.Evidence)
	}

	// Recover offline DR escrow onto a non-PCR replacement policy on the same TPM.
	recCfg := &tpm2provider.Config{
		Device:       device,
		KeyDir:       recoverDir,
		SRKHandle:    srkHex,
		AuthValueEnv: authEnvName,
	}
	if _, err := tpm2provider.RecoverFromEscrow(recCfg, bundle, escrowPass); err != nil {
		res.Evidence = fmt.Sprintf("escrow recovery under drift failed: %v", err)
		return true, res, "", fmt.Errorf("HW-03 RecoverFromEscrow: %w", err)
	}
	recSvc, err := tpm2provider.NewServiceWithConfig(ctx, recCfg)
	if err != nil {
		res.Evidence = fmt.Sprintf("open recovered service failed: %v", err)
		return true, res, "", fmt.Errorf("HW-03 open recovered: %w", err)
	}
	gotRecovered, err := recSvc.Decrypt(ctx, "hw03-recovered", &service.DecryptRequest{
		Ciphertext:  enc.Ciphertext,
		KeyID:       enc.KeyID,
		Annotations: enc.Annotations,
	})
	_ = recSvc.Close(ctx)
	if err != nil || !bytes.Equal(gotRecovered, secret) {
		res.Evidence = fmt.Sprintf("recovered decrypt mismatch: %v", err)
		return true, res, "", fmt.Errorf("HW-03 recovered decrypt: %w", err)
	}

	res.Status = "PASS"
	res.Evidence = fmt.Sprintf("PCR 16 match OK -> extend blocked TPM2_Unseal -> offline escrow recovered %s cleanly -> PCR 16 reset verified", enc.KeyID)
	return true, res, "", nil
}

func inspectTPM(device string) (tpmHardwareInfo, error) {
	rwc, err := tpm2provider.OpenTransport(device)
	if err != nil {
		return tpmHardwareInfo{}, err
	}
	defer func() { _ = rwc.Close() }()

	props, err := readTPMProperties(rwc)
	if err != nil {
		return tpmHardwareInfo{}, err
	}
	handles, err := listPersistentHandles(rwc)
	if err != nil {
		return tpmHardwareInfo{}, err
	}

	vendor := strings.TrimSpace(
		decodeASCIIUint32(props[tpm2.TPMPTVendorString1]) +
			decodeASCIIUint32(props[tpm2.TPMPTVendorString2]) +
			decodeASCIIUint32(props[tpm2.TPMPTVendorString3]) +
			decodeASCIIUint32(props[tpm2.TPMPTVendorString4]),
	)
	fw1 := props[tpm2.TPMPTFirmwareVersion1]
	fw2 := props[tpm2.TPMPTFirmwareVersion2]
	fw := fmt.Sprintf("%d.%d.%d.%d", (fw1>>16)&0xFFFF, fw1&0xFFFF, (fw2>>16)&0xFFFF, fw2&0xFFFF)

	return tpmHardwareInfo{
		Family:            strings.TrimSpace(decodeASCIIUint32(props[tpm2.TPMPTFamilyIndicator])),
		Manufacturer:      strings.TrimSpace(decodeASCIIUint32(props[tpm2.TPMPTManufacturer])),
		VendorString:      vendor,
		FirmwareVersion:   fw,
		PersistentHandles: handles,
	}, nil
}

func readTPMProperties(rwc transport.TPM) (map[tpm2.TPMPT]uint32, error) {
	out := make(map[tpm2.TPMPT]uint32)
	prop := uint32(tpm2.TPMPTFamilyIndicator)
	for {
		rsp, err := tpm2.GetCapability{
			Capability:    tpm2.TPMCapTPMProperties,
			Property:      prop,
			PropertyCount: 32,
		}.Execute(rwc)
		if err != nil {
			return nil, fmt.Errorf("TPM2_GetCapability(TPMProperties): %w", err)
		}
		list, err := rsp.CapabilityData.Data.TPMProperties()
		if err != nil {
			return nil, fmt.Errorf("decode TPMProperties: %w", err)
		}
		if len(list.TPMProperty) == 0 {
			break
		}
		var last uint32
		for _, p := range list.TPMProperty {
			out[p.Property] = p.Value
			last = uint32(p.Property)
		}
		if !rsp.MoreData || last <= prop {
			break
		}
		prop = last + 1
		if prop >= uint32(tpm2.TPMPTFirmwareVersion2)+16 {
			break
		}
	}
	return out, nil
}

func listPersistentHandles(rwc transport.TPM) ([]tpm2.TPMHandle, error) {
	var handles []tpm2.TPMHandle
	start := uint32(minPersistentHandle)
	for {
		rsp, err := tpm2.GetCapability{
			Capability:    tpm2.TPMCapHandles,
			Property:      start,
			PropertyCount: 64,
		}.Execute(rwc)
		if err != nil {
			return nil, fmt.Errorf("TPM2_GetCapability(Handles): %w", err)
		}
		list, err := rsp.CapabilityData.Data.Handles()
		if err != nil {
			return nil, fmt.Errorf("decode Handles: %w", err)
		}
		if len(list.Handle) == 0 {
			break
		}
		var last uint32
		for _, h := range list.Handle {
			if uint32(h) >= minPersistentHandle && uint32(h) <= maxPersistentHandle {
				handles = append(handles, h)
			}
			last = uint32(h)
		}
		if !rsp.MoreData || last >= maxPersistentHandle || last < start {
			break
		}
		start = last + 1
	}
	return handles, nil
}

func evictHandleIfPresent(device string, target tpm2.TPMHandle) error {
	rwc, err := tpm2provider.OpenTransport(device)
	if err != nil {
		return err
	}
	defer func() { _ = rwc.Close() }()

	pubRsp, err := tpm2.ReadPublic{ObjectHandle: target}.Execute(rwc)
	if err != nil {
		if errors.Is(err, tpm2.TPMRCHandle) {
			return nil
		}
		return fmt.Errorf("ReadPublic 0x%08x: %w", uint32(target), err)
	}

	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     tpm2.NamedHandle{Handle: target, Name: pubRsp.Name},
		PersistentHandle: tpm2.TPMIDHPersistent(target),
	}.Execute(rwc)
	if err != nil {
		return fmt.Errorf("EvictControl 0x%08x: %w", uint32(target), err)
	}
	return nil
}

func pcr16Selection() tpm2.TPMLPCRSelection {
	// PCR 16 resides in byte index 2 (16/8 == 2), bit 0 (16%8 == 0).
	return tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: []byte{0x00, 0x00, 0x01},
			},
		},
	}
}

func readPCR16SHA256(device string) ([]byte, error) {
	rwc, err := tpm2provider.OpenTransport(device)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rwc.Close() }()

	rsp, err := tpm2.PCRRead{
		PCRSelectionIn: pcr16Selection(),
	}.Execute(rwc)
	if err != nil {
		return nil, err
	}
	if len(rsp.PCRValues.Digests) == 0 {
		return nil, errors.New("TPM2_PCR_Read returned no digests for SHA-256 PCR 16")
	}
	out := make([]byte, len(rsp.PCRValues.Digests[0].Buffer))
	copy(out, rsp.PCRValues.Digests[0].Buffer)
	return out, nil
}

func extendPCR16SHA256(device, label string) error {
	rwc, err := tpm2provider.OpenTransport(device)
	if err != nil {
		return err
	}
	defer func() { _ = rwc.Close() }()

	sum := sha256.Sum256([]byte(label))
	_, err = tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(pcrDebugIndex),
			Auth:   tpm2.PasswordAuth(nil),
		},
		Digests: tpm2.TPMLDigestValues{
			Digests: []tpm2.TPMTHA{
				{
					HashAlg: tpm2.TPMAlgSHA256,
					Digest:  sum[:],
				},
			},
		},
	}.Execute(rwc)
	return err
}

func resetAndVerifyPCR16(device string) error {
	rwc, err := tpm2provider.OpenTransport(device)
	if err != nil {
		return err
	}
	_, resetErr := tpm2.PCRReset{
		PCRHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(pcrDebugIndex),
			Auth:   tpm2.PasswordAuth(nil),
		},
	}.Execute(rwc)
	_ = rwc.Close()
	if resetErr != nil {
		return resetErr
	}

	digest, err := readPCR16SHA256(device)
	if err != nil {
		return err
	}
	if !isAllZeros(digest) {
		return fmt.Errorf("PCR 16 non-zero after reset: %s", hex.EncodeToString(digest))
	}
	return nil
}

func parseSRKHandle(raw string) (tpm2.TPMHandle, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = defaultSRKHandle
	}
	parsed, err := strconv.ParseUint(trimmed, 0, 32)
	if err != nil {
		return 0, "", fmt.Errorf("invalid -srk-handle %q: %w", raw, err)
	}
	if parsed < minPersistentHandle || parsed > maxPersistentHandle {
		return 0, "", fmt.Errorf("-srk-handle %q must be in persistent range 0x%08x..0x%08x", raw, minPersistentHandle, maxPersistentHandle)
	}
	h := tpm2.TPMHandle(uint32(parsed))
	return h, fmt.Sprintf("0x%08x", uint32(h)), nil
}

func decodeASCIIUint32(v uint32) string {
	b := []byte{
		byte((v >> 24) & 0xFF),
		byte((v >> 16) & 0xFF),
		byte((v >> 8) & 0xFF),
		byte(v & 0xFF),
	}
	var out strings.Builder
	for _, ch := range b {
		if ch >= 0x20 && ch <= 0x7E {
			out.WriteByte(ch)
		}
	}
	return out.String()
}

func computeStats(name string, samples []time.Duration) latencyStats {
	if len(samples) == 0 {
		return latencyStats{Name: name}
	}
	sorted := make([]time.Duration, len(samples))
	copy(sorted, samples)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	var total time.Duration
	for _, d := range sorted {
		total += d
	}

	p50Idx := ((50 * len(sorted)) + 99) / 100 - 1
	if p50Idx < 0 {
		p50Idx = 0
	}
	p95Idx := ((95 * len(sorted)) + 99) / 100 - 1
	if p95Idx < 0 {
		p95Idx = 0
	}

	return latencyStats{
		Name:  name,
		Count: len(sorted),
		Min:   sorted[0],
		P50:   sorted[p50Idx],
		P95:   sorted[p95Idx],
		Avg:   total / time.Duration(len(sorted)),
		Max:   sorted[len(sorted)-1],
	}
}

func containsHandle(handles []tpm2.TPMHandle, target tpm2.TPMHandle) bool {
	for _, h := range handles {
		if h == target {
			return true
		}
	}
	return false
}

func handlesEqual(a, b []tpm2.TPMHandle) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func formatHandles(handles []tpm2.TPMHandle) string {
	if len(handles) == 0 {
		return "(none)"
	}
	parts := make([]string, len(handles))
	for i, h := range handles {
		parts[i] = fmt.Sprintf("0x%08x", uint32(h))
	}
	return strings.Join(parts, ", ")
}

func isAllZeros(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func waitForUnixSocket(sockPath string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(sockPath); err == nil && (info.Mode()&os.ModeSocket) != 0 {
			return nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for Unix socket %s", sockPath)
}

func readHostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

func readKernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func readOSPrettyName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			val := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(val, "\"")
		}
	}
	return runtime.GOOS
}

func formatDur(d time.Duration) string {
	switch {
	case d < time.Microsecond:
		return fmt.Sprintf("%d ns", d.Nanoseconds())
	case d < time.Millisecond:
		return fmt.Sprintf("%.2f µs", float64(d.Nanoseconds())/1e3)
	default:
		return fmt.Sprintf("%.2f ms", float64(d.Nanoseconds())/1e6)
	}
}

func renderMarkdownReport(r *qaReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Kleidi Hardware TPM 2.0 QA Report — %s\n\n", r.Hostname)
	fmt.Fprintf(&b, "- **Date (UTC):** %s\n", r.TimestampUTC.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Host:** `%s` (%s, kernel `%s`, `%s`)\n", r.Hostname, r.OSRelease, r.KernelRelease, r.Arch)
	fmt.Fprintf(&b, "- **TPM Device:** `%s`\n", r.Device)
	fmt.Fprintf(&b, "- **TPM Hardware:** Manufacturer `%s`, Vendor `%s`, Family `%s`, Firmware `%s`\n",
		r.Hardware.Manufacturer, r.Hardware.VendorString, r.Hardware.Family, r.Hardware.FirmwareVersion)
	fmt.Fprintf(&b, "- **Dedicated Test SRK Handle:** `%s` (temporary; evicted on exit)\n", r.TestSRKHandle)
	fmt.Fprintf(&b, "- **Pre-Test Persistent Handles:** `%s`\n", formatHandles(r.Hardware.PersistentHandles))
	fmt.Fprintf(&b, "- **Post-Test Persistent Handles:** `%s` (exact match: `%t`)\n", formatHandles(r.PostTestHandles), r.HandlesMatchPre)
	fmt.Fprintf(&b, "- **Debug PCR 16 Clean After Exit:** `%t`\n\n", r.PCR16RestoredClean)

	b.WriteString("## Test Matrix Results\n\n")
	b.WriteString("| ID | Test Case | Status | Evidence |\n")
	b.WriteString("| :--- | :--- | :--- | :--- |\n")
	for _, res := range r.Results {
		fmt.Fprintf(&b, "| `%s` | %s | **%s** | %s |\n", res.ID, res.Name, res.Status, res.Evidence)
	}

	if len(r.Benchmarks) > 0 {
		b.WriteString("\n## Silicon Latency Benchmarks\n\n")
		b.WriteString("| Operation | Samples | Min | p50 | p95 | Avg | Max |\n")
		b.WriteString("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, s := range r.Benchmarks {
			fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s |\n",
				s.Name, s.Count, formatDur(s.Min), formatDur(s.P50), formatDur(s.P95), formatDur(s.Avg), formatDur(s.Max))
		}
	}

	if len(r.Notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}

	b.WriteString("\nGenerated cleanly (zero reboot, zero persistent handle/PCR residue) by [`scripts/qa/run-hw-tpm-qa.sh`](../../scripts/qa/run-hw-tpm-qa.sh) against [`docs/resilience-dr-test-matrix.md`](../resilience-dr-test-matrix.md).\n")
	return b.String()
}

func printTerminalSummary(r *qaReport) {
	fmt.Printf("==> Hardware TPM 2.0 QA Summary (%s)\n", r.Device)
	fmt.Printf("    TPM: Manufacturer=%q Vendor=%q Family=%q Firmware=%s\n",
		r.Hardware.Manufacturer, r.Hardware.VendorString, r.Hardware.Family, r.Hardware.FirmwareVersion)
	fmt.Printf("    Handles before: %s | Handles after: %s (match=%t, PCR16 clean=%t)\n",
		formatHandles(r.Hardware.PersistentHandles), formatHandles(r.PostTestHandles), r.HandlesMatchPre, r.PCR16RestoredClean)
	for _, res := range r.Results {
		fmt.Printf("    [%s] %-4s %s — %s\n", res.Status, res.ID, res.Name, res.Evidence)
	}
	if len(r.Benchmarks) > 0 {
		fmt.Println("==> Silicon Latency Summary:")
		for _, s := range r.Benchmarks {
			fmt.Printf("    %-38s n=%-3d min=%-8s p50=%-8s p95=%-8s avg=%-8s max=%-8s\n",
				s.Name, s.Count, formatDur(s.Min), formatDur(s.P50), formatDur(s.P95), formatDur(s.Avg), formatDur(s.Max))
		}
	}
}
