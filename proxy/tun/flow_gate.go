package tun

import "sync/atomic"

// flowGate bounds the TCP flows that are alive at once. The zero value has no
// limit. A flow that is admitted by enter must call leave exactly once; a flow
// that enter refused must not call it.
type flowGate struct {
	// limit is the most flows admitted at once; zero or less means no limit.
	limit int64
	n     atomic.Int64
}

// enter admits one flow, or reports false when the limit is reached.
func (g *flowGate) enter() bool {
	if g.limit <= 0 {
		g.n.Add(1)
		return true
	}
	if g.n.Add(1) > g.limit {
		g.n.Add(-1)
		return false
	}
	return true
}

// leave ends a flow admitted by enter.
func (g *flowGate) leave() {
	g.n.Add(-1)
}
