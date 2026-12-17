package utils

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	cryptov1 "github.com/beezy-dev/kleidi/v2/api/crypto/v1"
	"github.com/beezy-dev/kleidi/v2/internal/core"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"k8s.io/kms/pkg/service"
)

const (
	// EnvelopeVersion identifies JSON envelopes emitted and consumed by `kleidi encrypt`/`decrypt`.
	EnvelopeVersion        = "kleidi.crypto.v1"
	maxCryptoInputBytes    = 16 * 1024 * 1024 // 16 MiB plaintext input
	maxCryptoEnvelopeBytes = 32 * 1024 * 1024 // 32 MiB JSON envelope (covers 16 MiB plaintext even with Vault base64 ciphertext)
	maxCryptoGRPCMsgBytes  = 24 * 1024 * 1024 // 24 MiB gRPC message size limit
	defaultCLITimeout      = 15 * time.Second
)

// Envelope is the portable JSON format produced by `kleidi encrypt` and read by `kleidi decrypt`.
type Envelope struct {
	Version     string            `json:"version"`
	KeyID       string            `json:"keyId"`
	Ciphertext  string            `json:"ciphertext"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// RunEncryptSubcommand executes `kleidi encrypt ...`.
func RunEncryptSubcommand(args []string) error {
	return runEncryptCmd(args, os.Stdin, os.Stdout)
}

// RunDecryptSubcommand executes `kleidi decrypt ...`.
func RunDecryptSubcommand(args []string) error {
	return runDecryptCmd(args, os.Stdin, os.Stdout)
}

// RunStatusSubcommand executes `kleidi status ...`.
func RunStatusSubcommand(args []string) error {
	return runStatusCmd(args, os.Stdout)
}

type cryptoBackend interface {
	Status(ctx context.Context) (provider, version, healthz, keyID string, err error)
	Encrypt(ctx context.Context, uid string, plaintext []byte) (ciphertext []byte, keyID string, annotations map[string][]byte, err error)
	Decrypt(ctx context.Context, uid string, ciphertext []byte, keyID string, annotations map[string][]byte) ([]byte, error)
	Close(ctx context.Context) error
}

type grpcCryptoBackend struct {
	conn   *grpc.ClientConn
	client cryptov1.CryptoServiceClient
}

func (b *grpcCryptoBackend) Status(ctx context.Context) (string, string, string, string, error) {
	resp, err := b.client.Status(ctx, &cryptov1.StatusRequest{})
	if err != nil {
		return "", "", "", "", err
	}
	return resp.GetProvider(), resp.GetVersion(), resp.GetHealthz(), resp.GetKeyId(), nil
}

func (b *grpcCryptoBackend) Encrypt(ctx context.Context, uid string, plaintext []byte) ([]byte, string, map[string][]byte, error) {
	resp, err := b.client.Encrypt(ctx, &cryptov1.EncryptRequest{Plaintext: plaintext, Uid: uid})
	if err != nil {
		return nil, "", nil, err
	}
	return resp.GetCiphertext(), resp.GetKeyId(), resp.GetAnnotations(), nil
}

func (b *grpcCryptoBackend) Decrypt(ctx context.Context, uid string, ciphertext []byte, keyID string, annotations map[string][]byte) ([]byte, error) {
	resp, err := b.client.Decrypt(ctx, &cryptov1.DecryptRequest{
		Ciphertext:  ciphertext,
		KeyId:       keyID,
		Annotations: annotations,
		Uid:         uid,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetPlaintext(), nil
}

func (b *grpcCryptoBackend) Close(context.Context) error {
	return b.conn.Close()
}

type directCryptoBackend struct {
	provider core.Provider
}

func (b *directCryptoBackend) Status(ctx context.Context) (string, string, string, string, error) {
	resp, err := b.provider.Status(ctx)
	if resp == nil {
		return b.provider.Name(), "", "", "", err
	}
	return b.provider.Name(), resp.Version, resp.Healthz, resp.KeyID, err
}

func (b *directCryptoBackend) Encrypt(ctx context.Context, uid string, plaintext []byte) ([]byte, string, map[string][]byte, error) {
	resp, err := b.provider.Encrypt(ctx, uid, plaintext)
	if err != nil {
		return nil, "", nil, err
	}
	return resp.Ciphertext, resp.KeyID, resp.Annotations, nil
}

func (b *directCryptoBackend) Decrypt(ctx context.Context, uid string, ciphertext []byte, keyID string, annotations map[string][]byte) ([]byte, error) {
	return b.provider.Decrypt(ctx, uid, &service.DecryptRequest{
		Ciphertext:  ciphertext,
		KeyID:       keyID,
		Annotations: annotations,
	})
}

func (b *directCryptoBackend) Close(ctx context.Context) error {
	return b.provider.Close(ctx)
}

func openCryptoBackend(ctx context.Context, sockFlag, providerFlag, configFlag string) (cryptoBackend, error) {
	hasSock := strings.TrimSpace(sockFlag) != ""
	hasProv := strings.TrimSpace(providerFlag) != ""
	if hasSock == hasProv {
		return nil, errors.New("specify exactly one of -socket or -provider")
	}

	if hasSock {
		addr, err := normalizeUnixSocketAddr(sockFlag)
		if err != nil {
			return nil, err
		}
		conn, err := grpc.NewClient(
			"unix://"+addr,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithDefaultCallOptions(
				grpc.MaxCallRecvMsgSize(maxCryptoGRPCMsgBytes),
				grpc.MaxCallSendMsgSize(maxCryptoGRPCMsgBytes),
			),
			grpc.WithContextDialer(func(dctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "unix", addr)
			}),
		)
		if err != nil {
			return nil, fmt.Errorf("dial crypto socket %q: %w", addr, err)
		}
		return &grpcCryptoBackend{
			conn:   conn,
			client: cryptov1.NewCryptoServiceClient(conn),
		}, nil
	}

	if strings.TrimSpace(configFlag) == "" {
		return nil, errors.New("-configfile is required with -provider")
	}
	validProv, err := ValidateProvider(providerFlag)
	if err != nil {
		return nil, err
	}
	prov, err := BuildProvider(ctx, validProv, configFlag)
	if err != nil {
		return nil, err
	}
	return &directCryptoBackend{provider: prov}, nil
}

func normalizeUnixSocketAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("socket address cannot be empty")
	}
	if strings.Contains(s, "://") {
		return ValidateListenAddr(s)
	}
	return s, nil
}

func runEncryptCmd(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	sock := fs.String("socket", "", "Unix socket path for standalone kleidi CryptoService")
	prov := fs.String("provider", "", "Direct provider mode: tpm, tpm2, hvault, or softhsm")
	cfg := fs.String("configfile", "", "Provider config file path (required with -provider)")
	inPath := fs.String("in", "", "Input file path (defaults to stdin)")
	outPath := fs.String("out", "", "Output JSON envelope file path (defaults to stdout)")
	uid := fs.String("uid", "", "Optional audit UID")
	timeout := fs.Duration("timeout", defaultCLITimeout, "Operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v (use -in to specify an input file)", fs.Args())
	}
	if *timeout <= 0 {
		return errors.New("-timeout must be positive")
	}

	plaintext, err := readBoundedInput(*inPath, stdin, maxCryptoInputBytes)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	backend, err := openCryptoBackend(ctx, *sock, *prov, *cfg)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		_ = backend.Close(closeCtx)
	}()

	reqUID := *uid
	if reqUID == "" {
		reqUID = "cli-encrypt"
	}
	ct, keyID, ann, err := backend.Encrypt(ctx, reqUID, plaintext)
	if err != nil {
		return err
	}

	encAnn := make(map[string]string, len(ann))
	for k, v := range ann {
		encAnn[k] = base64.StdEncoding.EncodeToString(v)
	}
	env := Envelope{
		Version:     EnvelopeVersion,
		KeyID:       keyID,
		Ciphertext:  base64.StdEncoding.EncodeToString(ct),
		Annotations: encAnn,
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return writeOutput(*outPath, stdout, encoded)
}

func runDecryptCmd(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	sock := fs.String("socket", "", "Unix socket path for standalone kleidi CryptoService")
	prov := fs.String("provider", "", "Direct provider mode: tpm, tpm2, hvault, or softhsm")
	cfg := fs.String("configfile", "", "Provider config file path (required with -provider)")
	inPath := fs.String("in", "", "Input JSON envelope file path (defaults to stdin)")
	outPath := fs.String("out", "", "Output plaintext file path (defaults to stdout)")
	uid := fs.String("uid", "", "Optional audit UID")
	timeout := fs.Duration("timeout", defaultCLITimeout, "Operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v (use -in to specify an input file)", fs.Args())
	}
	if *timeout <= 0 {
		return errors.New("-timeout must be positive")
	}

	raw, err := readBoundedInput(*inPath, stdin, maxCryptoEnvelopeBytes)
	if err != nil {
		return err
	}

	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("parse crypto envelope: %w", err)
	}
	if env.Version != "" && env.Version != EnvelopeVersion {
		return fmt.Errorf("unsupported envelope version %q", env.Version)
	}
	if env.KeyID == "" || env.Ciphertext == "" {
		return errors.New("envelope missing required keyId or ciphertext")
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return fmt.Errorf("decode envelope ciphertext: %w", err)
	}
	ann := make(map[string][]byte, len(env.Annotations))
	for k, v := range env.Annotations {
		b, decErr := base64.StdEncoding.DecodeString(v)
		if decErr != nil {
			return fmt.Errorf("decode envelope annotation %q: %w", k, decErr)
		}
		ann[k] = b
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	backend, err := openCryptoBackend(ctx, *sock, *prov, *cfg)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		_ = backend.Close(closeCtx)
	}()

	reqUID := *uid
	if reqUID == "" {
		reqUID = "cli-decrypt"
	}
	plaintext, err := backend.Decrypt(ctx, reqUID, ct, env.KeyID, ann)
	if err != nil {
		return err
	}
	return writeOutput(*outPath, stdout, plaintext)
}

func runStatusCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	sock := fs.String("socket", "", "Unix socket path for standalone kleidi CryptoService")
	prov := fs.String("provider", "", "Direct provider mode: tpm, tpm2, hvault, or softhsm")
	cfg := fs.String("configfile", "", "Provider config file path (required with -provider)")
	timeout := fs.Duration("timeout", defaultCLITimeout, "Operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *timeout <= 0 {
		return errors.New("-timeout must be positive")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	backend, err := openCryptoBackend(ctx, *sock, *prov, *cfg)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		_ = backend.Close(closeCtx)
	}()

	provName, ver, healthz, keyID, statusErr := backend.Status(ctx)
	_, _ = fmt.Fprintf(stdout, "provider=%s version=%s healthz=%s key_id=%s\n", provName, ver, healthz, keyID)
	if statusErr != nil {
		return statusErr
	}
	if healthz != "ok" {
		return fmt.Errorf("provider %s unhealthy: healthz=%s", provName, healthz)
	}
	return nil
}

func readBoundedInput(path string, stdin io.Reader, maxBytes int64) ([]byte, error) {
	var r io.Reader
	label := "input"
	if path == "" || path == "-" {
		r = stdin
	} else {
		clean := filepath.Clean(path)
		f, err := os.Open(clean) // #nosec G304 -- operator-supplied CLI input file path
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
		label = fmt.Sprintf("input file %q", clean)
	}

	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds maximum allowed size of %d bytes", label, maxBytes)
	}
	return data, nil
}

func writeOutput(path string, stdout io.Writer, data []byte) error {
	if path == "" || path == "-" {
		_, err := stdout.Write(data)
		return err
	}

	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".kleidi-out-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil { // #nosec G703 -- operator-supplied CLI output path cleaned above
		return err
	}
	success = true
	return nil
}
