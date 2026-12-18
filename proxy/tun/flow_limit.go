package tun

import "sync/atomic"

// processFlowCap is the cap set by the process; zero or less means the build
// value tcpFlowLimit applies.
var processFlowCap atomic.Int64

// SetTCPFlowLimit sets the cap on TCP flows alive at once for every bridge
// made after the call. A bridge that is already running keeps the cap it was
// made with. n <= 0 goes back to the build value.
func SetTCPFlowLimit(n int) {
	if n < 0 {
		n = 0
	}
	processFlowCap.Store(int64(n))
}

// processFlowLimit is the cap a new bridge takes.
func processFlowLimit() int64 {
	if n := processFlowCap.Load(); n > 0 {
		return n
	}
	return tcpFlowLimit
}
