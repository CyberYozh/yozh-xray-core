//go:build !ios

package tun

// Buffer sizes for TCP connections terminated by the stack.
const (
	tcpBufferDefaultSize    = 1 << 20 // 1 MiB
	tcpReceiveBufferMaxSize = 8 << 20 // 8 MiB
	tcpSendBufferMaxSize    = 6 << 20 // 6 MiB
)

// tcpFlowLimit is zero: no cap on concurrent TCP flows. This is the build
// value: the process may replace it with SetTCPFlowLimit.
const tcpFlowLimit = 0
