package tun

import (
	"sync"
	"time"
)

// TCPFlowStats is the TCP flow count of the process: Live and Limit are summed
// over the running bridges, Refused and Cut over the same bridges since each
// of them started.
type TCPFlowStats struct{ Live, Limit, Refused, Cut int64 }

// runningBridges is the set of bridges that have started and not yet closed.
// Its lock is taken after a bridge's mu, never before, and never while a
// bridge's table or an endpoint is called.
var runningBridges = struct {
	mu sync.Mutex
	m  map[*netBridge]struct{}
}{m: make(map[*netBridge]struct{})}

func registerBridge(b *netBridge) {
	runningBridges.mu.Lock()
	runningBridges.m[b] = struct{}{}
	runningBridges.mu.Unlock()
}

func unregisterBridge(b *netBridge) {
	runningBridges.mu.Lock()
	delete(runningBridges.m, b)
	runningBridges.mu.Unlock()
}

// registeredBridges is a copy of the set, so callers work without its lock.
func registeredBridges() []*netBridge {
	runningBridges.mu.Lock()
	defer runningBridges.mu.Unlock()
	out := make([]*netBridge, 0, len(runningBridges.m))
	for b := range runningBridges.m {
		out = append(out, b)
	}
	return out
}

// ReadTCPFlowStats sums the flow counts over the running bridges.
func ReadTCPFlowStats() TCPFlowStats {
	var s TCPFlowStats
	for _, b := range registeredBridges() {
		s.Live += b.flows.live()
		// The limit is set before Start and never changes after, so it is read without a lock.
		s.Limit += b.flows.limit
		s.Refused += b.flows.refused()
		s.Cut += b.flows.cutCount()
	}
	return s
}

// CutIdleTCPFlows resets every TCP flow of every running bridge that has
// carried no byte either way for at least idle, and returns how many it reset.
func CutIdleTCPFlows(idle time.Duration) int {
	total := 0
	for _, b := range registeredBridges() {
		total += b.flows.cutIdle(idle)
	}
	return total
}
