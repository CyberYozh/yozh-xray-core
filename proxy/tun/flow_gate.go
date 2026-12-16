package tun

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

// flowClockBase is the origin of the flow marks. Marks are offsets from it
// taken with the monotonic clock, so a change of the wall clock neither cuts
// nor keeps a flow wrongly.
var flowClockBase = time.Now()

// flowNow is the current time as an offset from flowClockBase.
func flowNow() int64 { return int64(time.Since(flowClockBase)) }

// flowEntry stands for one TCP flow the table admitted.
type flowEntry struct {
	// last is the mark of the latest moment the flow carried a byte, or the
	// moment its endpoint became ready. It is written without any lock.
	last atomic.Int64
	// ep and cut are guarded by the mu of the table that made the entry. ep
	// stays nil until the stack has made the endpoint of the flow.
	ep tcpip.Endpoint
	// cut is set when the flow was reset for being idle.
	cut bool
}

// touch marks the flow as having carried a byte just now.
func (e *flowEntry) touch() { e.last.Store(flowNow()) }

// flowTable bounds the TCP flows that are alive at once, counts the flows the
// bound turned away and the flows reset for being idle, and knows the live
// ones. The zero value has no limit. A flow admitted by enter must be passed
// to leave exactly once; a flow that enter refused has no entry and leaves
// nothing behind.
type flowTable struct {
	// limit is the most flows admitted at once; zero or less means no limit.
	limit int64
	// n is the number of flows alive.
	n atomic.Int64
	// turnedAway counts the flows refused because of the limit.
	turnedAway atomic.Int64
	// idleCut counts the flows reset for being idle.
	idleCut atomic.Int64

	// mu guards entries and the ep and cut fields of every entry. It is never
	// held while an endpoint is called.
	mu      sync.Mutex
	entries map[*flowEntry]struct{}
}

// enter admits one flow and returns its entry, or reports false when the limit
// is reached.
func (g *flowTable) enter() (*flowEntry, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.limit > 0 && g.n.Load() >= g.limit {
		g.turnedAway.Add(1)
		return nil, false
	}
	e := &flowEntry{}
	if g.entries == nil {
		g.entries = make(map[*flowEntry]struct{})
	}
	g.entries[e] = struct{}{}
	g.n.Add(1)
	return e, true
}

// leave ends a flow admitted by enter.
func (g *flowTable) leave(e *flowEntry) {
	g.mu.Lock()
	delete(g.entries, e)
	e.ep = nil
	g.n.Add(-1)
	g.mu.Unlock()
}

// attach gives the entry the endpoint the stack made for the flow.
func (g *flowTable) attach(e *flowEntry, ep tcpip.Endpoint) {
	g.mu.Lock()
	// TCP handshake time is not idle time on the established connection.
	e.touch()
	e.ep = ep
	g.mu.Unlock()
}

// cutIdle resets the flows that carried no byte for at least idle and returns
// how many it reset. A flow is reset once, and a flow without an endpoint yet
// is left alone. The endpoints are called with no lock held; the flow leaves
// the table when its handler is done.
func (g *flowTable) cutIdle(idle time.Duration) int {
	limit := flowNow() - int64(idle)
	var victims []tcpip.Endpoint
	g.mu.Lock()
	for e := range g.entries {
		if e.ep != nil && !e.cut && e.last.Load() <= limit {
			e.cut = true
			victims = append(victims, e.ep)
		}
	}
	g.mu.Unlock()
	g.idleCut.Add(int64(len(victims)))
	for _, ep := range victims {
		ep.Abort()
	}
	return len(victims)
}

// live is the number of flows alive.
func (g *flowTable) live() int64 { return g.n.Load() }

// refused is the number of flows the limit has turned away so far.
func (g *flowTable) refused() int64 { return g.turnedAway.Load() }

// cutCount is the number of flows reset for being idle so far.
func (g *flowTable) cutCount() int64 { return g.idleCut.Load() }

// markedConn is a connection that marks its flow whenever a read or a write
// moves at least one byte.
type markedConn struct {
	net.Conn
	flow *flowEntry
}

func (c *markedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.flow.touch()
	}
	return n, err
}

func (c *markedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.flow.touch()
	}
	return n, err
}
