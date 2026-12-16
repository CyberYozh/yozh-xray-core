//go:build darwin

package tun

import (
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// The packet-tunnel extension owns the descriptor it hands over through
// xray.tun.fd; the engine must work on its own duplicate so that closing the
// engine's file never closes the provider's descriptor.
func TestNewTunFromProvidedFdUsesADuplicate(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	t.Setenv("xray.tun.fd", strconv.Itoa(fds[0]))
	tun, err := NewTun(&Config{Name: "utun99", MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	if tun.(*DarwinTun).tunFd == fds[0] {
		t.Fatal("the engine must work on its own duplicate")
	}
	_ = tun.Close()
	if _, err := unix.Write(fds[0], []byte{0, 0, 0, 2, 0x45}); err != nil {
		t.Fatalf("the provider's fd was closed: %v", err)
	}
}

// In fd mode the provider owns the interface: Start touches neither system
// routes nor the package-level interface updater (the route monitor).
func TestFdModeStartTouchesNoRoutes(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	t.Setenv("xray.tun.fd", strconv.Itoa(fds[0]))
	tun, err := NewTun(&Config{Name: "utun99", MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	dt := tun.(*DarwinTun)
	if err := dt.Start(); err != nil {
		t.Fatal(err)
	}
	if len(dt.systemRoutes) != 0 {
		t.Fatalf("fd mode installed routes: %v", dt.systemRoutes)
	}
	if updater != nil {
		t.Fatal("fd mode started the route monitor")
	}
	if err := dt.Close(); err != nil {
		t.Fatal(err)
	}
}
