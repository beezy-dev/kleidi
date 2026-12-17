package tpm2provider

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	"github.com/google/go-tpm/tpm2/transport/tcp"
	"go.uber.org/zap"
)

// OpenTransport opens a pure-Go TPM 2.0 transport connection.
// Supported targets:
//   - Physical Linux device paths: "/dev/tpmrm0", "/dev/tpm0"
//   - Unix domain socket emulators (e.g. swtpm): "unix:///path/to/sock", "swtpm+unix:///path/to/sock"
//   - TCP emulators: "tcp://host:port" or "swtpm+tcp://host:port?ctrl=host:ctrlPort"
func OpenTransport(device string) (transport.TPMCloser, error) {
	target := strings.TrimSpace(device)
	if target == "" {
		target = DefaultDevice
	}

	switch {
	case strings.HasPrefix(target, "unix://"):
		warnEmulator(target)
		sockPath := strings.TrimPrefix(target, "unix://")
		return linuxudstpm.Open(sockPath)
	case strings.HasPrefix(target, "swtpm+unix://"):
		warnEmulator(target)
		sockPath := strings.TrimPrefix(target, "swtpm+unix://")
		return linuxudstpm.Open(sockPath)
	case strings.HasPrefix(target, "tcp://"), strings.HasPrefix(target, "swtpm+tcp://"):
		warnEmulator(target)
		return openTCPTransport(target)
	default:
		return linuxtpm.Open(target)
	}
}

func warnEmulator(target string) {
	zap.L().Warn("Using a TPM emulator transport; this must not be used in production", zap.String("device", target))
}

func openTCPTransport(raw string) (transport.TPMCloser, error) {
	normalized := strings.Replace(raw, "swtpm+tcp://", "tcp://", 1)
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid TPM TCP address %q: %w", raw, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("missing host:port in TPM TCP address %q", raw)
	}

	ctrlAddr := u.Query().Get("ctrl")
	if ctrlAddr == "" {
		host, portStr, splitErr := net.SplitHostPort(u.Host)
		if splitErr != nil {
			return nil, fmt.Errorf("invalid host:port %q in TPM TCP address: %w", u.Host, splitErr)
		}
		portNum, convErr := strconv.Atoi(portStr)
		if convErr != nil || portNum <= 0 || portNum >= 65535 {
			return nil, fmt.Errorf("invalid port %q in TPM TCP address", portStr)
		}
		ctrlAddr = net.JoinHostPort(host, strconv.Itoa(portNum+1))
	}

	return tcp.Open(tcp.Config{
		CommandAddress:  u.Host,
		PlatformAddress: ctrlAddr,
	})
}
