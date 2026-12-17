package systemd

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestNotifyUnsetEnv(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	sent, err := Notify(StateReady)
	if err != nil {
		t.Fatalf("expected nil error when NOTIFY_SOCKET is unset, got %v", err)
	}
	if sent {
		t.Fatal("expected sent=false when NOTIFY_SOCKET is unset")
	}
}

func TestNotifyUnixgramRoundTrip(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "notify.sock")

	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	ln, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatalf("ListenUnixgram failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	t.Setenv("NOTIFY_SOCKET", sockPath)

	for _, want := range []string{StateReady, StateStopping} {
		sent, err := Notify(want)
		if err != nil {
			t.Fatalf("Notify(%q) failed: %v", want, err)
		}
		if !sent {
			t.Fatalf("Notify(%q) returned sent=false", want)
		}

		if err := ln.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline failed: %v", err)
		}
		buf := make([]byte, 128)
		n, _, err := ln.ReadFromUnix(buf)
		if err != nil {
			t.Fatalf("ReadFromUnix failed: %v", err)
		}
		if got := string(buf[:n]); got != want {
			t.Fatalf("expected payload %q, got %q", want, got)
		}
	}
}

func TestNotifySocketValidationAndErrors(t *testing.T) {
	if _, err := NotifySocket("", StateReady); err == nil {
		t.Fatal("expected error for empty socket path")
	}
	if _, err := NotifySocket("/nonexistent/notify.sock", ""); err == nil {
		t.Fatal("expected error for empty state")
	}

	missing := filepath.Join(t.TempDir(), "missing.sock")
	sent, err := NotifySocket(missing, StateReady)
	if err == nil {
		t.Fatal("expected error dialing nonexistent notify socket")
	}
	if sent {
		t.Fatal("expected sent=false on error")
	}
}
