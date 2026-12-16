//go:build ios

package tun

// Buffer sizes for TCP connections terminated by the stack. The iOS
// packet-tunnel extension has a memory ceiling of about 50 MiB, and memory is
// driven by live TCP buffers times the number of flows, so the buffers are
// small here.
const (
	tcpBufferDefaultSize    = 64 << 10  // 64 KiB
	tcpReceiveBufferMaxSize = 256 << 10 // 256 KiB
	tcpSendBufferMaxSize    = 256 << 10 // 256 KiB
)

// tcpFlowLimit caps the TCP flows alive at once: every live flow holds stack
// buffers, and the extension has about 50 MiB. A flow over the cap is reset
// before any endpoint is created. This is the build value: the process may
// replace it with SetTCPFlowLimit.
const tcpFlowLimit = 128
