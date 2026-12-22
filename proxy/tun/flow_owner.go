package tun

import (
	"context"
	"slices"
	"sync"

	"github.com/xtls/xray-core/common/net"
)

type flowOwnerKey struct{}

// FlowOwnerFromContext returns the verified owner of the original TUN flow.
func FlowOwnerFromContext(ctx context.Context) (string, bool) {
	owner, ok := ctx.Value(flowOwnerKey{}).(string)
	return owner, ok
}

// SetFlowOwnerResolver configures this handler before Start. A nonempty key
// must identify the same owner and routing policy for this handler's lifetime.
// Unknown endpoints are dropped. Both endpoints use the original TUN addresses.
// Close waits for calls into the resolver to finish.
func (t *Handler) SetFlowOwnerResolver(resolve func(src, dst net.Destination) (string, bool)) {
	if resolve == nil {
		t.owners = nil
		return
	}
	t.owners = &flowOwners{resolve: resolve, queues: make(map[net.Destination][]ownerJob)}
}

const maxOwnerLookups = 32

type flowOwners struct {
	resolve func(net.Destination, net.Destination) (string, bool)
	mu      sync.Mutex
	closed  bool
	active  int
	running sync.WaitGroup
	queues  map[net.Destination][]ownerJob
	pending int
	udp     *udpConnectionHandler
}

// answered distinguishes a negative platform verdict from a lookup that could
// not run. Both drop the packet, but only a verdict can retire a live source.
func (o *flowOwners) lookup(src, dst net.Destination) (key string, answered bool) {
	o.mu.Lock()
	if o.closed || o.active >= maxOwnerLookups {
		o.mu.Unlock()
		return "", false
	}
	o.active++
	o.running.Add(1)
	o.mu.Unlock()

	key, known := o.resolve(src, dst)

	o.mu.Lock()
	defer o.mu.Unlock()
	o.active--
	o.running.Done()
	if o.closed {
		return "", false
	}
	if !known {
		return "", true
	}
	return key, true
}

type ownerJob struct {
	run   func()
	reply bool
}

// Serialize both directions of each UDP source. The stack's receive goroutine
// only enqueues and never calls the platform or waits for space. Workers exit
// when their source has no outstanding work.
func (o *flowOwners) enqueue(src net.Destination, job ownerJob) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	q, running := o.queues[src]
	if o.closed {
		return false
	}
	if running {
		if o.pending >= udpHeldLimit {
			return false
		}
		o.queues[src] = append(q, job)
		o.pending++
		return true
	}
	if len(o.queues) >= maxOwnerLookups {
		return false
	}
	o.queues[src] = nil
	o.running.Add(1)
	go o.work(src, job)
	return true
}

func (c *udpConn) bindOwner(cancel context.CancelFunc) string {
	u := c.handler
	u.Lock()
	defer u.Unlock()
	if c.retired.Load() {
		return ""
	}
	c.cancel = cancel
	return c.source.owner
}

func (c *udpConn) writeOwnedReply(data []byte, peer net.Destination) error {
	if c.retired.Load() {
		return errUDPFlowRetired
	}
	u := c.handler
	// The outbound presents the peer as it must appear on the TUN, after any
	// reverse FakeDNS mapping. The caller's peer policy has already run.
	key, answered := u.owners.lookup(c.src, peer)
	if !answered {
		return c.dropOwnerReply()
	}
	if key != c.source.owner {
		u.Lock()
		defer u.Unlock()
		if c.retired.Load() {
			return errUDPFlowRetired
		}
		if peer != c.dst && c.source.dests[peer] != c {
			// A full-cone reply may introduce a new peer. Failure to
			// attribute that tuple says nothing about the established peers.
			return nil
		}
		u.owners.dropPendingDatagrams(c.src)
		u.endLocked(c.source)
		return errUDPFlowRetired
	}
	if c.retired.Load() {
		return errUDPFlowRetired
	}
	return u.writePacket(data, peer, c.src)
}

// A full queue loses this datagram; signaling a write error would tear down
// a healthy dispatch link. A retired flow still tells its writer to stop.
func (c *udpConn) dropOwnerReply() error {
	o := c.handler.owners
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || c.retired.Load() {
		return errUDPFlowRetired
	}
	return nil
}

func (o *flowOwners) work(src net.Destination, job ownerJob) {
	defer o.running.Done()
	for {
		job.run()
		o.mu.Lock()
		q := o.queues[src]
		if len(q) == 0 {
			delete(o.queues, src)
			o.mu.Unlock()
			return
		}
		job, q[0] = q[0], ownerJob{}
		o.queues[src] = q[1:]
		o.pending--
		o.mu.Unlock()
	}
}

// Datagrams already waiting when a handover is observed have no trustworthy
// generation. Replies keep their own flow reference and must wake their writer.
func (o *flowOwners) dropPendingDatagrams(src net.Destination) {
	o.mu.Lock()
	defer o.mu.Unlock()
	q := o.queues[src]
	kept := slices.DeleteFunc(q, func(job ownerJob) bool { return !job.reply })
	o.queues[src] = kept
	o.pending -= len(q) - len(kept)
}

func (o *flowOwners) stop() {
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
}

func (o *flowOwners) wait() {
	o.running.Wait()
	o.mu.Lock()
	u := o.udp
	o.mu.Unlock()
	if u != nil {
		u.Lock()
		for _, s := range u.sources {
			u.endLocked(s)
		}
		u.Unlock()
	}
}
