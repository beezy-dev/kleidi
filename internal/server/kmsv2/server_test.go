package kmsv2

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cryptov1 "github.com/beezy-dev/kleidi/v2/api/crypto/v1"
	"github.com/beezy-dev/kleidi/v2/internal/observability"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	kmsapi "k8s.io/kms/apis/v2"
	"k8s.io/kms/pkg/service"
)

type mockProvider struct {
	name   string
	keyID  string
	closed atomic.Bool
}

func (m *mockProvider) Name() string { return m.name }

func (m *mockProvider) Close(context.Context) error {
	m.closed.Store(true)
	return nil
}

func (m *mockProvider) Status(context.Context) (*service.StatusResponse, error) {
	return &service.StatusResponse{
		Version: "v2",
		Healthz: "ok",
		KeyID:   m.keyID,
	}, nil
}

func (m *mockProvider) Encrypt(_ context.Context, _ string, plaintext []byte) (*service.EncryptResponse, error) {
	ct := append([]byte("enc:"), plaintext...)
	return &service.EncryptResponse{
		Ciphertext:  ct,
		KeyID:       m.keyID,
		Annotations: map[string][]byte{"v2.kleidi.beezy.dev": []byte("1")},
	}, nil
}

func (m *mockProvider) Decrypt(_ context.Context, _ string, req *service.DecryptRequest) ([]byte, error) {
	if !bytes.HasPrefix(req.Ciphertext, []byte("enc:")) {
		return nil, errors.New("bad ciphertext")
	}
	return bytes.TrimPrefix(req.Ciphertext, []byte("enc:")), nil
}

func dialUnixKMS(t *testing.T, sockPath string) kmsapi.KeyManagementServiceClient {
	t.Helper()
	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return kmsapi.NewKeyManagementServiceClient(conn)
}

func waitForSocket(t *testing.T, sockPath string) os.FileInfo {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(sockPath); err == nil {
			return info
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for socket %s", sockPath)
	return nil
}

func TestServerLifecycleAndSocketPermissions(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{name: "default_0600", mode: 0o600},
		{name: "group_0660", mode: 0o660},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sockPath := filepath.Join(t.TempDir(), "nested", "kleidi.socket")
			prov := &mockProvider{name: "mock", keyID: "key-1"}
			metrics := observability.NewMetrics()

			srv, err := NewServer(prov, Config{
				Address:             sockPath,
				SocketMode:          tc.mode,
				SocketCheckInterval: -1,
				Metrics:             metrics,
			})
			if err != nil {
				t.Fatalf("NewServer failed: %v", err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				errCh <- srv.Run(ctx)
			}()

			info := waitForSocket(t, sockPath)
			if got := info.Mode().Perm(); got != tc.mode {
				cancel()
				wg.Wait()
				t.Fatalf("expected socket mode %o, got %o", tc.mode, got)
			}

			client := dialUnixKMS(t, sockPath)
			statusResp, err := client.Status(context.Background(), &kmsapi.StatusRequest{})
			if err != nil {
				t.Fatalf("Status RPC failed: %v", err)
			}
			if statusResp.GetHealthz() != "ok" || statusResp.GetKeyId() != "key-1" {
				t.Fatalf("unexpected StatusResponse: %+v", statusResp)
			}

			encResp, err := client.Encrypt(context.Background(), &kmsapi.EncryptRequest{
				Uid:       "u1",
				Plaintext: []byte("dek-seed"),
			})
			if err != nil {
				t.Fatalf("Encrypt RPC failed: %v", err)
			}

			decResp, err := client.Decrypt(context.Background(), &kmsapi.DecryptRequest{
				Uid:         "u1",
				Ciphertext:  encResp.GetCiphertext(),
				KeyId:       encResp.GetKeyId(),
				Annotations: encResp.GetAnnotations(),
			})
			if err != nil {
				t.Fatalf("Decrypt RPC failed: %v", err)
			}
			if string(decResp.GetPlaintext()) != "dek-seed" {
				t.Fatalf("expected plaintext \"dek-seed\", got %q", decResp.GetPlaintext())
			}

			cancel()
			wg.Wait()
			if runErr := <-errCh; runErr != nil {
				t.Fatalf("Server.Run returned unexpected error: %v", runErr)
			}
			if !prov.closed.Load() {
				t.Error("expected provider.Close to be called on shutdown")
			}
			if _, statErr := os.Stat(sockPath); !os.IsNotExist(statErr) {
				t.Errorf("expected socket %s to be removed on shutdown", sockPath)
			}
		})
	}
}

func TestServerSocketWatchdogShutdown(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "watchdog.socket")
	prov := &mockProvider{name: "mock", keyID: "key-w"}

	srv, err := NewServer(prov, Config{
		Address:             sockPath,
		SocketCheckInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx)
	}()

	waitForSocket(t, sockPath)
	if err := os.Remove(sockPath); err != nil {
		t.Fatalf("failed to remove socket: %v", err)
	}

	runErr := <-errCh
	if !errors.Is(runErr, ErrSocketRemoved) {
		t.Fatalf("expected ErrSocketRemoved, got %v", runErr)
	}
	if !prov.closed.Load() {
		t.Error("expected provider.Close to be called when watchdog triggers")
	}
}

type unhealthyProvider struct{ mockProvider }

func (u *unhealthyProvider) Status(context.Context) (*service.StatusResponse, error) {
	return &service.StatusResponse{Version: "v2", Healthz: "nok", KeyID: "key-x"}, errors.New("backend down")
}

func TestServerStatusReportsUnhealthyWithoutRPCError(t *testing.T) {
	prov := &unhealthyProvider{mockProvider{name: "mock", keyID: "key-x"}}
	srv, err := NewServer(prov, Config{Address: "unused", Metrics: observability.NewMetrics()})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	resp, err := srv.Status(context.Background(), &kmsapi.StatusRequest{})
	if err != nil {
		t.Fatalf("expected nil error so kube-apiserver sees the response, got %v", err)
	}
	if resp.GetHealthz() != "nok" {
		t.Fatalf("expected Healthz nok, got %q", resp.GetHealthz())
	}
}

func TestServerSystemdNotifyLifecycle(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify-lifecycle.socket")
	prov := &mockProvider{name: "mock", keyID: "key-n"}

	var mu sync.Mutex
	var states []string
	readyCh := make(chan struct{}, 1)
	stoppingCh := make(chan struct{}, 1)

	srv, err := NewServer(prov, Config{
		Address:             sockPath,
		SocketCheckInterval: -1,
		NotifyFunc: func(state string) (bool, error) {
			mu.Lock()
			states = append(states, state)
			mu.Unlock()
			switch state {
			case "READY=1":
				select {
				case readyCh <- struct{}{}:
				default:
				}
			case "STOPPING=1":
				select {
				case stoppingCh <- struct{}{}:
				default:
				}
			}
			return true, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx)
	}()

	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for READY=1 notification")
	}

	client := dialUnixKMS(t, sockPath)
	resp, err := client.Status(context.Background(), &kmsapi.StatusRequest{})
	if err != nil || resp.GetHealthz() != "ok" {
		cancel()
		t.Fatalf("expected healthy Status after READY=1, got resp=%+v err=%v", resp, err)
	}

	cancel()
	select {
	case <-stoppingCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for STOPPING=1 notification")
	}
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("Server.Run returned unexpected error: %v", runErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(states) != 2 || states[0] != "READY=1" || states[1] != "STOPPING=1" {
		t.Fatalf("expected [READY=1 STOPPING=1], got %v", states)
	}
}

func dialUnixConn(t *testing.T, sockPath string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestServerModesStandaloneAndBoth(t *testing.T) {
	if _, err := NewServer(&mockProvider{name: "mock"}, Config{Address: "unused", Mode: "invalid"}); err == nil {
		t.Fatal("expected NewServer to reject invalid mode")
	}

	t.Run("standalone", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "standalone.socket")
		srv, err := NewServer(&mockProvider{name: "tpm2", keyID: "key-s"}, Config{
			Address:             sockPath,
			SocketCheckInterval: -1,
			Mode:                ModeStandalone,
		})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Run(ctx) }()
		waitForSocket(t, sockPath)

		conn := dialUnixConn(t, sockPath)
		cryptoClient := cryptov1.NewCryptoServiceClient(conn)
		st, err := cryptoClient.Status(context.Background(), &cryptov1.StatusRequest{})
		if err != nil || st.GetHealthz() != "ok" || st.GetProvider() != "tpm2" {
			t.Fatalf("CryptoService Status failed: resp=%+v err=%v", st, err)
		}
		enc, err := cryptoClient.Encrypt(context.Background(), &cryptov1.EncryptRequest{Plaintext: []byte("solo")})
		if err != nil {
			t.Fatalf("CryptoService Encrypt failed: %v", err)
		}
		dec, err := cryptoClient.Decrypt(context.Background(), &cryptov1.DecryptRequest{
			Ciphertext: enc.GetCiphertext(), KeyId: enc.GetKeyId(), Annotations: enc.GetAnnotations(),
		})
		if err != nil || string(dec.GetPlaintext()) != "solo" {
			t.Fatalf("CryptoService Decrypt failed: resp=%+v err=%v", dec, err)
		}

		// KMSv2 must NOT be registered in standalone mode.
		kmsClient := kmsapi.NewKeyManagementServiceClient(conn)
		if _, err := kmsClient.Status(context.Background(), &kmsapi.StatusRequest{}); status.Code(err) != codes.Unimplemented {
			t.Fatalf("expected Unimplemented for KMSv2 in standalone mode, got %v", err)
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("Server.Run returned error: %v", err)
		}
	})

	t.Run("both", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "both.socket")
		srv, err := NewServer(&mockProvider{name: "hvault", keyID: "key-b"}, Config{
			Address:             sockPath,
			SocketCheckInterval: -1,
			Mode:                ModeBoth,
		})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Run(ctx) }()
		waitForSocket(t, sockPath)

		conn := dialUnixConn(t, sockPath)
		kmsClient := kmsapi.NewKeyManagementServiceClient(conn)
		cryptoClient := cryptov1.NewCryptoServiceClient(conn)

		kst, err := kmsClient.Status(context.Background(), &kmsapi.StatusRequest{})
		if err != nil || kst.GetHealthz() != "ok" {
			t.Fatalf("KMSv2 Status failed in both mode: resp=%+v err=%v", kst, err)
		}
		cst, err := cryptoClient.Status(context.Background(), &cryptov1.StatusRequest{})
		if err != nil || cst.GetHealthz() != "ok" || cst.GetProvider() != "hvault" {
			t.Fatalf("CryptoService Status failed in both mode: resp=%+v err=%v", cst, err)
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("Server.Run returned error: %v", err)
		}
	})
}
