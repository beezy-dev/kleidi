package providers

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"
)

// ReloadableClientCert loads an X.509 client certificate and private key from disk
// and transparently reloads them on TLS handshakes whenever either file changes.
type ReloadableClientCert struct {
	certPath string
	keyPath  string

	mu       sync.RWMutex
	cert     *tls.Certificate
	certMeta fileVersion
	keyMeta  fileVersion
}

type fileVersion struct {
	modTime time.Time
	size    int64
	ino     uint64
}

func readFileVersion(path string) (fileVersion, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileVersion{}, err
	}
	v := fileVersion{
		modTime: info.ModTime(),
		size:    info.Size(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		v.ino = st.Ino
	}
	return v, nil
}

// NewReloadableClientCert validates and loads the initial TLS client keypair from disk.
func NewReloadableClientCert(certPath, keyPath string) (*ReloadableClientCert, error) {
	cleanCert := filepath.Clean(certPath)
	cleanKey := filepath.Clean(keyPath)
	if cleanCert == "" || cleanCert == "." || cleanKey == "" || cleanKey == "." {
		return nil, errors.New("client cert and key paths must both be non-empty")
	}

	r := &ReloadableClientCert{
		certPath: cleanCert,
		keyPath:  cleanKey,
	}
	if _, err := r.reloadLocked(); err != nil {
		return nil, fmt.Errorf("load initial Vault TLS client certificate: %w", err)
	}
	return r, nil
}

// HasChanged reports whether either the certificate or private key file changed on disk
// since the currently cached keypair was loaded.
func (r *ReloadableClientCert) HasChanged() bool {
	if r == nil {
		return false
	}
	certMeta, err := readFileVersion(r.certPath)
	if err != nil {
		return false
	}
	keyMeta, err := readFileVersion(r.keyPath)
	if err != nil {
		return false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	return certMeta != r.certMeta || keyMeta != r.keyMeta
}

// GetClientCertificate satisfies tls.Config.GetClientCertificate, reloading the keypair
// when mtime or file size changes on disk and falling back to the last valid certificate
// if a concurrent rotation leaves a partially written pair.
func (r *ReloadableClientCert) GetClientCertificate(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if !r.HasChanged() {
		r.mu.RLock()
		cached := r.cert
		r.mu.RUnlock()
		if cached != nil {
			return cached, nil
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if certMeta, err := readFileVersion(r.certPath); err == nil {
		if keyMeta, kerr := readFileVersion(r.keyPath); kerr == nil {
			if r.cert != nil && certMeta == r.certMeta && keyMeta == r.keyMeta {
				return r.cert, nil
			}
		}
	}

	loaded, err := r.reloadLocked()
	if err != nil {
		if r.cert != nil {
			zap.L().Warn("Vault TLS client cert reload failed; keeping cached certificate", zap.Error(err))
			return r.cert, nil
		}
		return nil, err
	}
	zap.L().Info("Reloaded Vault TLS client certificate", zap.String("cert", r.certPath))
	return loaded, nil
}

func (r *ReloadableClientCert) reloadLocked() (*tls.Certificate, error) {
	certMeta, err := readFileVersion(r.certPath)
	if err != nil {
		return nil, err
	}
	keyMeta, err := readFileVersion(r.keyPath)
	if err != nil {
		return nil, err
	}

	pair, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return nil, err
	}
	r.cert = &pair
	r.certMeta = certMeta
	r.keyMeta = keyMeta
	return r.cert, nil
}
