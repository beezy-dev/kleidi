package providers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, cn string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte, parsed *x509.Certificate, priv *ecdsa.PrivateKey) {
	t.Helper()
	var err error
	priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	signerCert := tmpl
	signerKey := priv
	if caCert == nil {
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
		tmpl.BasicConstraintsValid = true
	} else {
		signerCert = caCert
		signerKey = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &priv.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, parsed, priv
}

func TestReloadableClientCertLiveMTLSAndFallback(t *testing.T) {
	if _, err := NewReloadableClientCert("/nonexistent/client.crt", "/nonexistent/client.key"); err == nil {
		t.Fatal("expected error loading missing initial cert/key")
	}

	dir := t.TempDir()
	caPEM, _, caCert, caKey := generateTestCert(t, "test-ca", nil, nil)
	srvCertPEM, srvKeyPEM, _, _ := generateTestCert(t, "localhost", caCert, caKey)
	c1PEM, c1KeyPEM, _, _ := generateTestCert(t, "kleidi-v1", caCert, caKey)
	c2PEM, c2KeyPEM, _, _ := generateTestCert(t, "kleidi-v2-rotated", caCert, caKey)

	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, c1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, c1KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewReloadableClientCert(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewReloadableClientCert failed: %v", err)
	}
	if reloader.HasChanged() {
		t.Fatal("expected HasChanged=false right after load")
	}

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	srvPair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var lastCN string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if len(r.TLS.PeerCertificates) > 0 {
			lastCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:           tls.VersionTLS12,
			RootCAs:              caPool,
			GetClientCertificate: reloader.GetClientCertificate,
		},
	}
	client := &http.Client{Transport: transport}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("initial mTLS request failed: %v", err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	gotCN1 := lastCN
	mu.Unlock()
	if gotCN1 != "kleidi-v1" {
		t.Fatalf("expected peer CN kleidi-v1, got %q", gotCN1)
	}

	// Rotate client cert + key on disk with distinct mtime/size.
	if err := os.WriteFile(certPath, c2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, c2KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	if !reloader.HasChanged() {
		t.Fatal("expected HasChanged=true after cert rotation")
	}
	transport.CloseIdleConnections()

	resp2, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("rotated mTLS request failed: %v", err)
	}
	_ = resp2.Body.Close()
	mu.Lock()
	gotCN2 := lastCN
	mu.Unlock()
	if gotCN2 != "kleidi-v2-rotated" {
		t.Fatalf("expected peer CN kleidi-v2-rotated after reload, got %q", gotCN2)
	}

	// Corrupting cert mid-rotation falls back cleanly to cached certificate.
	if err := os.WriteFile(certPath, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certPath, future.Add(2*time.Second), future.Add(2*time.Second))
	fallbackPair, err := reloader.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil || fallbackPair == nil {
		t.Fatalf("expected cached cert fallback on transient corrupt write, got err=%v pair=%v", err, fallbackPair)
	}
}

func TestReloadableClientCertAtomicRenameSameMtimeAndSize(t *testing.T) {
	dir := t.TempDir()
	_, _, caCert, caKey := generateTestCert(t, "test-ca", nil, nil)
	c1PEM, c1KeyPEM, _, _ := generateTestCert(t, "kleidi-node-1", caCert, caKey)
	c2PEM, c2KeyPEM, _, _ := generateTestCert(t, "kleidi-node-2", caCert, caKey)

	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	fixedTime := time.Now().Truncate(time.Second)

	if err := os.WriteFile(certPath, c1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, c1KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certPath, fixedTime, fixedTime)
	_ = os.Chtimes(keyPath, fixedTime, fixedTime)

	reloader, err := NewReloadableClientCert(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewReloadableClientCert failed: %v", err)
	}

	// Atomically swap in new files with the exact same mtime.
	tmpCert := filepath.Join(dir, "client.crt.new")
	tmpKey := filepath.Join(dir, "client.key.new")
	if err := os.WriteFile(tmpCert, c2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpKey, c2KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(tmpCert, fixedTime, fixedTime)
	_ = os.Chtimes(tmpKey, fixedTime, fixedTime)
	if err := os.Rename(tmpCert, certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		t.Fatal(err)
	}

	if !reloader.HasChanged() {
		t.Fatal("expected HasChanged=true after atomic rename with identical mtime")
	}
	loaded, err := reloader.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil {
		t.Fatalf("GetClientCertificate failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(loaded.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "kleidi-node-2" {
		t.Fatalf("expected rotated CN kleidi-node-2, got %q", leaf.Subject.CommonName)
	}
}
