package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kmsapi "k8s.io/kms/apis/v2"
)

const expectedAnnotationKey = "v2.kleidi.beezy.dev"

type envelope struct {
	CiphertextB64  string            `json:"ciphertext_b64"`
	KeyID          string            `json:"key_id"`
	AnnotationsB64 map[string]string `json:"annotations_b64"`
}

func dial(socketPath string) (*grpc.ClientConn, kmsapi.KeyManagementServiceClient, error) {
	conn, err := grpc.NewClient(
		"unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		}),
	)
	if err != nil {
		return nil, nil, err
	}
	return conn, kmsapi.NewKeyManagementServiceClient(conn), nil
}

func runStatus(client kmsapi.KeyManagementServiceClient, label string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := client.Status(ctx, &kmsapi.StatusRequest{})
	if err != nil {
		return "", fmt.Errorf("%s status RPC failed: %w", label, err)
	}
	if resp.GetVersion() != "v2" || resp.GetHealthz() != "ok" || resp.GetKeyId() == "" {
		return "", fmt.Errorf("%s unhealthy status: %+v", label, resp)
	}
	fmt.Printf("%s version=%s healthz=%s key_id=%s\n", label, resp.GetVersion(), resp.GetHealthz(), resp.GetKeyId())
	return resp.GetKeyId(), nil
}

func runFull(client kmsapi.KeyManagementServiceClient, workers, iters int) error {
	if _, err := runStatus(client, "STATUS_INITIAL"); err != nil {
		return err
	}

	binaryPayload := make([]byte, 256)
	for i := range binaryPayload {
		binaryPayload[i] = byte(i)
	}
	largePayload := bytes.Repeat([]byte("kleidi-qa-64k-block-"), 3277)[:65534]

	cases := []struct {
		name      string
		plaintext []byte
	}{
		{name: "small-string", plaintext: []byte("kleidi-qa-secret")},
		{name: "binary-bytes", plaintext: binaryPayload},
		{name: "large-64k", plaintext: largePayload},
	}

	var sampleEnc *kmsapi.EncryptResponse
	for _, tc := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		encResp, err := client.Encrypt(ctx, &kmsapi.EncryptRequest{
			Uid:       "qa-enc-" + tc.name,
			Plaintext: tc.plaintext,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("encrypt %s failed: %w", tc.name, err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		decResp, err := client.Decrypt(ctx, &kmsapi.DecryptRequest{
			Uid:         "qa-dec-" + tc.name,
			Ciphertext:  encResp.GetCiphertext(),
			KeyId:       encResp.GetKeyId(),
			Annotations: encResp.GetAnnotations(),
		})
		cancel()
		if err != nil {
			return fmt.Errorf("decrypt %s failed: %w", tc.name, err)
		}
		if !bytes.Equal(decResp.GetPlaintext(), tc.plaintext) {
			return fmt.Errorf("plaintext mismatch for %s", tc.name)
		}
		if sampleEnc == nil {
			sampleEnc = encResp
		}
		fmt.Printf("ROUNDTRIP_OK case=%s key_id=%s pt_bytes=%d ct_bytes=%d\n",
			tc.name, encResp.GetKeyId(), len(tc.plaintext), len(encResp.GetCiphertext()))
	}

	tampered := append([]byte(nil), sampleEnc.GetCiphertext()...)
	tampered[len(tampered)-1] ^= 0xff

	negCases := []struct {
		name string
		req  *kmsapi.DecryptRequest
	}{
		{
			name: "missing_annotations",
			req: &kmsapi.DecryptRequest{
				Uid:        "qa-neg-missing-ann",
				Ciphertext: sampleEnc.GetCiphertext(),
				KeyId:      sampleEnc.GetKeyId(),
			},
		},
		{
			name: "wrong_annotation_version",
			req: &kmsapi.DecryptRequest{
				Uid:         "qa-neg-wrong-ver",
				Ciphertext:  sampleEnc.GetCiphertext(),
				KeyId:       sampleEnc.GetKeyId(),
				Annotations: map[string][]byte{expectedAnnotationKey: []byte("99")},
			},
		},
		{
			name: "tampered_ciphertext",
			req: &kmsapi.DecryptRequest{
				Uid:         "qa-neg-tampered",
				Ciphertext:  tampered,
				KeyId:       sampleEnc.GetKeyId(),
				Annotations: sampleEnc.GetAnnotations(),
			},
		},
		{
			name: "mismatched_keyid",
			req: &kmsapi.DecryptRequest{
				Uid:         "qa-neg-keyid",
				Ciphertext:  sampleEnc.GetCiphertext(),
				KeyId:       "invalid-key-id",
				Annotations: sampleEnc.GetAnnotations(),
			},
		},
	}

	for _, nc := range negCases {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := client.Decrypt(ctx, nc.req)
		cancel()
		if err == nil {
			return fmt.Errorf("expected negative test %s to fail, got nil error", nc.name)
		}
		fmt.Printf("NEG_TEST_OK %s\n", nc.name)
	}

	if _, err := runStatus(client, "STATUS_FINAL"); err != nil {
		return err
	}

	errCh := make(chan error, workers*iters)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for it := 0; it < iters; it++ {
				pt := []byte(fmt.Sprintf("worker-%d-iter-%d", workerID, it))
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				encResp, err := client.Encrypt(ctx, &kmsapi.EncryptRequest{
					Uid:       fmt.Sprintf("qa-conc-enc-%d-%d", workerID, it),
					Plaintext: pt,
				})
				cancel()
				if err != nil {
					errCh <- fmt.Errorf("worker %d encrypt %d: %w", workerID, it, err)
					return
				}

				ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
				decResp, err := client.Decrypt(ctx, &kmsapi.DecryptRequest{
					Uid:         fmt.Sprintf("qa-conc-dec-%d-%d", workerID, it),
					Ciphertext:  encResp.GetCiphertext(),
					KeyId:       encResp.GetKeyId(),
					Annotations: encResp.GetAnnotations(),
				})
				cancel()
				if err != nil {
					errCh <- fmt.Errorf("worker %d decrypt %d: %w", workerID, it, err)
					return
				}
				if !bytes.Equal(decResp.GetPlaintext(), pt) {
					errCh <- fmt.Errorf("worker %d iter %d plaintext mismatch", workerID, it)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	fmt.Printf("CONCURRENT_OK workers=%d iters=%d\n", workers, iters)
	return nil
}

func runEncrypt(client kmsapi.KeyManagementServiceClient, plaintext, outFile string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := client.Encrypt(ctx, &kmsapi.EncryptRequest{
		Uid:       "qa-encrypt",
		Plaintext: []byte(plaintext),
	})
	if err != nil {
		return fmt.Errorf("encrypt failed: %w", err)
	}

	if outFile != "" {
		env := envelope{
			CiphertextB64:  base64.StdEncoding.EncodeToString(resp.GetCiphertext()),
			KeyID:          resp.GetKeyId(),
			AnnotationsB64: make(map[string]string, len(resp.GetAnnotations())),
		}
		for k, v := range resp.GetAnnotations() {
			env.AnnotationsB64[k] = base64.StdEncoding.EncodeToString(v)
		}
		data, err := json.Marshal(env)
		if err != nil {
			return err
		}
		cleanOut := filepath.Clean(outFile)
		if err := os.WriteFile(cleanOut, data, 0o600); err != nil { // #nosec G304 -- QA test helper output file path
			return err
		}
		fmt.Printf("ENCRYPTED key_id=%s bytes=%d -> %s\n", resp.GetKeyId(), len(resp.GetCiphertext()), cleanOut)
		return nil
	}

	fmt.Printf("ENCRYPTED key_id=%s bytes=%d\n", resp.GetKeyId(), len(resp.GetCiphertext()))
	return nil
}

func runDecrypt(client kmsapi.KeyManagementServiceClient, inFile, expected string) error {
	cleanIn := filepath.Clean(inFile)
	data, err := os.ReadFile(cleanIn) // #nosec G304 -- QA test helper input file path
	if err != nil {
		return err
	}
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	ct, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return err
	}
	ann := make(map[string][]byte, len(env.AnnotationsB64))
	for k, v := range env.AnnotationsB64 {
		raw, decErr := base64.StdEncoding.DecodeString(v)
		if decErr != nil {
			return decErr
		}
		ann[k] = raw
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.Decrypt(ctx, &kmsapi.DecryptRequest{
		Uid:         "qa-decrypt",
		Ciphertext:  ct,
		KeyId:       env.KeyID,
		Annotations: ann,
	})
	if err != nil {
		return fmt.Errorf("decrypt failed: %w", err)
	}
	got := string(resp.GetPlaintext())
	if expected != "" && got != expected {
		return fmt.Errorf("expected plaintext %q, got %q", expected, got)
	}
	fmt.Printf("DECRYPTED_OK key_id=%s plaintext=%q\n", env.KeyID, got)
	return nil
}

func main() {
	var (
		socket    = flag.String("socket", "/tmp/kleidi/kleidi-kms-plugin.socket", "Unix socket path")
		mode      = flag.String("mode", "full", "Mode: full, status, expect-status-fail, encrypt, decrypt")
		plaintext = flag.String("plaintext", "qa-secret", "Plaintext string for encrypt/decrypt verification")
		inFile    = flag.String("in", "", "Input JSON envelope file for decrypt")
		outFile   = flag.String("out", "", "Output JSON envelope file for encrypt")
		workers   = flag.Int("workers", 16, "Concurrent workers for stress test")
		iters     = flag.Int("iters", 5, "Iterations per concurrent worker")
	)
	flag.Parse()

	conn, client, err := dial(*socket)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial error: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = conn.Close() }()

	switch *mode {
	case "full":
		err = runFull(client, *workers, *iters)
	case "status":
		_, err = runStatus(client, "STATUS")
	case "expect-status-fail":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		resp, sErr := client.Status(ctx, &kmsapi.StatusRequest{})
		cancel()
		if sErr == nil && resp != nil && resp.GetHealthz() == "ok" {
			err = fmt.Errorf("expected degraded/failing Status, got ok (%+v)", resp)
		} else {
			healthz := ""
			if resp != nil {
				healthz = resp.GetHealthz()
			}
			fmt.Printf("STATUS_DEGRADED err=%v healthz=%s\n", sErr, healthz)
		}
	case "encrypt":
		err = runEncrypt(client, *plaintext, *outFile)
	case "decrypt":
		err = runDecrypt(client, *inFile, *plaintext)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "QA check failed: %v\n", err)
		os.Exit(1)
	}
}
