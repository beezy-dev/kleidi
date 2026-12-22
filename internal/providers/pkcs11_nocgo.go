//go:build !cgo

package providers

import (
	"errors"

	"github.com/beezy-dev/kleidi/v2/internal/core"
)

// ErrPKCS11Unsupported is returned when SoftHSM / PKCS#11 is requested in a pure-Go (!cgo) binary.
var ErrPKCS11Unsupported = errors.New("softhsm/pkcs11 provider requires a CGO-enabled build (CGO_ENABLED=1)")

// NewPKCS11RemoteService returns ErrPKCS11Unsupported in pure-Go (!cgo) builds.
func NewPKCS11RemoteService(_, _ string) (core.Provider, error) {
	return nil, ErrPKCS11Unsupported
}
