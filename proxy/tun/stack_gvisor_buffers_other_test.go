//go:build !ios

package tun

import "testing"

func TestTCPBufferSizes(t *testing.T) {
	if tcpBufferDefaultSize != 1<<20 || tcpReceiveBufferMaxSize != 8<<20 || tcpSendBufferMaxSize != 6<<20 {
		t.Fatalf("buffers = %d/%d/%d, want 1MiB/8MiB/6MiB",
			tcpBufferDefaultSize, tcpReceiveBufferMaxSize, tcpSendBufferMaxSize)
	}
}

func TestTCPFlowLimitIsOffOutsideIOS(t *testing.T) {
	if tcpFlowLimit != 0 {
		t.Fatalf("tcpFlowLimit = %d, want 0 (no cap) outside iOS", tcpFlowLimit)
	}
}
