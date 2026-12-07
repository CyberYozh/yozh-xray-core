//go:build ios

package tun

import "testing"

// A test binary built with -tags ios cannot start on a macOS host (the iOS
// runtime variant has no sigaltstack), so the sizes are also pinned at compile
// time: each constant is an unsigned conversion of a difference, which fails to
// compile unless the difference is exactly zero. Check with `go test -c -tags ios`.
const (
	_ = uint(tcpBufferDefaultSize - 64<<10)
	_ = uint(64<<10 - tcpBufferDefaultSize)
	_ = uint(tcpReceiveBufferMaxSize - 256<<10)
	_ = uint(256<<10 - tcpReceiveBufferMaxSize)
	_ = uint(tcpSendBufferMaxSize - 256<<10)
	_ = uint(256<<10 - tcpSendBufferMaxSize)
)

func TestTCPBufferSizes(t *testing.T) {
	if tcpBufferDefaultSize != 64<<10 || tcpReceiveBufferMaxSize != 256<<10 || tcpSendBufferMaxSize != 256<<10 {
		t.Fatalf("iOS buffers = %d/%d/%d, want 64KiB/256KiB/256KiB",
			tcpBufferDefaultSize, tcpReceiveBufferMaxSize, tcpSendBufferMaxSize)
	}
}

// The flow cap is pinned the same way: compiles only when tcpFlowLimit is 128.
const (
	_ = uint(tcpFlowLimit - 128)
	_ = uint(128 - tcpFlowLimit)
)

func TestTCPFlowLimit(t *testing.T) {
	if tcpFlowLimit != 128 {
		t.Fatalf("iOS tcpFlowLimit = %d, want 128", tcpFlowLimit)
	}
}
