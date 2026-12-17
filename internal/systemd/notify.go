package systemd

import (
	"errors"
	"net"
	"os"
	"time"
)

const (
	// StateReady signals systemd that the service has initialized and is ready to serve requests.
	StateReady = "READY=1"
	// StateStopping signals systemd that the service has begun graceful shutdown.
	StateStopping = "STOPPING=1"

	notifyWriteTimeout = 2 * time.Second
)

// Notify sends state to the systemd notification socket pointed to by NOTIFY_SOCKET.
// If NOTIFY_SOCKET is unset or empty, it returns (false, nil).
func Notify(state string) (bool, error) {
	sockPath := os.Getenv("NOTIFY_SOCKET")
	if sockPath == "" {
		return false, nil
	}
	return NotifySocket(sockPath, state)
}

// NotifySocket sends a sd_notify datagram containing state to sockPath.
// Per sd_notify(3), sockPath must be an absolute path (starting with '/') or
// an abstract namespace socket (starting with '@') of length at least 2.
func NotifySocket(sockPath, state string) (bool, error) {
	if sockPath == "" {
		return false, errors.New("systemd notify socket path cannot be empty")
	}
	if len(sockPath) < 2 || (sockPath[0] != '/' && sockPath[0] != '@') {
		return false, errors.New("systemd notify socket path must start with '/' or '@'")
	}
	if state == "" {
		return false, errors.New("systemd notify state cannot be empty")
	}

	addr := &net.UnixAddr{
		Name: sockPath,
		Net:  "unixgram",
	}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetWriteDeadline(time.Now().Add(notifyWriteTimeout)); err != nil {
		return false, err
	}
	if _, err := conn.Write([]byte(state)); err != nil {
		return false, err
	}
	return true, nil
}
