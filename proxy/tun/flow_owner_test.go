package tun

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

type ownerDispatcher struct {
	testDispatcher
	onLink func(context.Context, net.Destination, *transport.Link) error
}

func (d ownerDispatcher) DispatchLink(ctx context.Context, dst net.Destination, link *transport.Link) error {
	return d.onLink(ctx, dst, link)
}

func TestFlowOwnerUnknownTCPNeverDispatches(t *testing.T) {
	d := &testDispatcher{}
	h := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: d}
	var calls int
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		calls++
		if src != net.DestinationFromAddr(newTestConn(nil).RemoteAddr()) || dst != net.TCPDestination(poolA.Address, poolA.Port) {
			t.Errorf("incorrect original tuple %v %v", src, dst)
		}
		return "", false
	})
	h.HandleConnection(newTestConn([]byte("private")), net.TCPDestination(poolA.Address, poolA.Port))
	if d.readBytes != 0 || calls != 1 {
		t.Fatalf("dispatcher read %d bytes, owner queries %d", d.readBytes, calls)
	}
}

func TestFlowOwnerUDPPortReuse(t *testing.T) {
	var owner atomic.Value
	owner.Store("A")
	h := &Handler{}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		if src != flowSource || dst != poolA {
			t.Errorf("incorrect original tuple %v %v", src, dst)
		}
		key := owner.Load().(string)
		return key, key != ""
	})
	t.Cleanup(func() { h.Close() })
	r := &flowRecorder{}
	u := newUdpConnectionHandler(h, r.write)
	u.handleConnection = r.handle

	for i, key := range []string{"A", "B", "A"} {
		owner.Store(key)
		u.HandlePacket(flowSource, poolA, []byte(key))
		eventually(t, "separate association for "+key, func() bool { return r.payloadsOf(i) == key })
		c := r.all()[i].conn
		if _, err := c.Write([]byte(key)); err != nil {
			t.Fatal(err)
		}
		// The socket changes hands before its new owner sends a packet to the TUN.
		owner.Store("replacement")
		if _, err := c.Write([]byte("late")); err == nil {
			t.Fatal("wrote a previous owner's reply on the same tuple")
		}
	}
	if got := r.delivered(); !slices.Equal(got, []string{"A", "B", "A"}) {
		t.Fatalf("TUN received %v", got)
	}
}

func TestFlowOwnerUDPDiscardsQueuedDataOnHandover(t *testing.T) {
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	h := &Handler{}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		switch calls.Add(1) {
		case 1:
			return "A", true
		case 2:
			close(entered)
			<-release
		}
		return "B", true
	})
	r := &flowRecorder{}
	u := newUdpConnectionHandler(h, r.write)
	u.handleConnection = r.handle
	u.HandlePacket(flowSource, flowA, []byte("A"))
	eventually(t, "first packet", func() bool { return r.payloadsOf(0) == "A" })
	u.HandlePacket(flowSource, flowA, []byte("B"))
	<-entered
	u.HandlePacket(flowSource, flowA, []byte("pending-at-handover"))
	close(release)
	eventually(t, "new association", func() bool { return len(r.all()) == 2 })
	u.HandlePacket(flowSource, flowA, []byte("B2"))
	eventually(t, "new owner's second packet", func() bool { return strings.HasSuffix(r.payloadsOf(1), "B2") })
	if got := r.payloadsOf(1); got != "B,B2" {
		t.Fatalf("new owner received %s", got)
	}
	h.Close()
}

func TestFlowOwnerUDPContextAndEveryPeer(t *testing.T) {
	type tuple struct{ src, dst net.Destination }
	var observed []tuple
	h := &Handler{ctx: context.Background(), config: &Config{}}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		observed = append(observed, tuple{src, dst})
		return "app", true
	})
	d := &ownerDispatcher{}
	h.dispatcher = d
	result := make(chan string, 1)
	d.onLink = func(ctx context.Context, dst net.Destination, link *transport.Link) error {
		owner, _ := FlowOwnerFromContext(ctx)
		mb, _ := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		reply := buf.FromBytes([]byte("reply"))
		reply.UDP = &flowB
		err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{reply})
		result <- owner
		return err
	}
	r := &flowRecorder{}
	u := newUdpConnectionHandler(h, r.write)
	u.HandlePacket(flowSource, flowA, []byte("hello"))
	select {
	case owner := <-result:
		if owner != "app" || !slices.Equal(observed, []tuple{{flowSource, flowA}, {flowSource, flowB}}) || !slices.Equal(r.deliveredFrom(), []net.Destination{flowB}) {
			t.Fatalf("owner %q, queries %v, reply peers %v", owner, observed, r.deliveredFrom())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("UDP dispatch or reply stalled")
	}
	h.Close()
}

func TestFlowOwnerCloseDrainsLookupAndRejectsNewPackets(t *testing.T) {
	h := &Handler{}
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return "A", true
	})
	r := &flowRecorder{}
	u := newUdpConnectionHandler(h, r.write)
	u.handleConnection = r.handle
	u.HandlePacket(flowSource, flowA, []byte("pending"))
	<-entered
	stopped := make(chan struct{})
	go func() { h.Close(); close(stopped) }()
	eventually(t, "owner resolver is stopping", func() bool {
		h.owners.mu.Lock()
		defer h.owners.mu.Unlock()
		return h.owners.closed
	})
	select {
	case <-stopped:
		t.Error("close returned with an active callback")
	default:
	}
	u.HandlePacket(flowSource, flowA, []byte("during-stop"))
	close(release)
	<-stopped
	u.HandlePacket(flowSource, flowA, []byte("after-stop"))
	if calls.Load() != 1 || len(r.all()) != 0 {
		t.Fatalf("calls %d, flows %d", calls.Load(), len(r.all()))
	}
}

type unblockWriterTun struct {
	Tun
	closed chan struct{}
}

func (d *unblockWriterTun) Close() error { close(d.closed); return nil }

func TestFlowOwnerCloseReleasesBlockedDeviceWriter(t *testing.T) {
	device := &unblockWriterTun{closed: make(chan struct{})}
	h := &Handler{tun: device}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) { return "A", true })
	started := make(chan struct{})
	u := newUdpConnectionHandler(h, func([]byte, net.Destination, net.Destination) error {
		close(started)
		<-device.closed
		return nil
	})
	r := &flowRecorder{}
	u.handleConnection = r.handle
	u.HandlePacket(flowSource, flowA, []byte("A"))
	eventually(t, "outgoing packet", func() bool { return r.payloadsOf(0) == "A" })
	written := make(chan struct{})
	go func() { r.all()[0].conn.Write([]byte("reply")); close(written) }()
	<-started
	closed := make(chan struct{})
	go func() { h.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("device close is waiting for its own writer")
	}
	<-written
}

type sourceConn struct {
	*testConn
	address net.Addr
}

func (c sourceConn) RemoteAddr() net.Addr { return c.address }

func TestFlowOwnerTCPOriginalIPv6ContextAndDisabledHandler(t *testing.T) {
	src := net.TCPDestination(net.ParseAddress("2001:db8::2"), 54321)
	dst := net.TCPDestination(net.ParseAddress("2001:db8::3"), 443)
	keys := []string{}
	d := &ownerDispatcher{onLink: func(ctx context.Context, dest net.Destination, link *transport.Link) error {
		key, _ := FlowOwnerFromContext(ctx)
		keys = append(keys, key)
		return nil
	}}
	enabled := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: d}
	disabled := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: d}
	queries := 0
	enabled.SetFlowOwnerResolver(func(local, remote net.Destination) (string, bool) {
		queries++
		if src != local || dst != remote {
			t.Errorf("expected %v %v, received %v %v", src, dst, local, remote)
		}
		return "A", true
	})
	for _, h := range []*Handler{enabled, disabled, enabled} {
		h.HandleConnection(sourceConn{newTestConn(nil), src.RawNetAddr()}, dst)
	}
	if queries != 2 || !slices.Equal(keys, []string{"A", "", "A"}) {
		t.Fatalf("queries %d, dispatched owners %v", queries, keys)
	}
}

func TestFlowOwnerUDPRouteAndPoolGrouping(t *testing.T) {
	var calls atomic.Int32
	pool := &stubFakeDNS{pool: testPool}
	h := &Handler{fakeDNS: pool}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) { calls.Add(1); return "app", true })
	r := &flowRecorder{routes: map[net.Destination]string{flowC: "another-route"}}
	u := newUdpConnectionHandler(h, r.write)
	u.handleConnection = r.handle
	t.Cleanup(func() { h.Close() })
	for i, dst := range []net.Destination{flowA, flowA, flowB, flowC, poolA} {
		u.HandlePacket(flowSource, dst, []byte{byte('1' + i)})
	}
	eventually(t, "routed and grouped datagrams", func() bool {
		got := map[net.Destination]string{}
		for _, f := range r.all() {
			got[f.first] = f.payloads()
		}
		return len(got) == 3 && got[flowA] == "1,2,3" && got[flowC] == "4" && got[poolA] == "5"
	})
	if calls.Load() != 5 {
		t.Fatalf("lookups for five datagrams: %d", calls.Load())
	}
}

func TestFlowOwnerUDPBoundedQueueLeavesAnotherSourceRunnable(t *testing.T) {
	var firstCalls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	h := &Handler{}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		if src == flowSource && firstCalls.Add(1) == 2 {
			close(entered)
			<-release
		}
		return "A", true
	})
	r := &flowRecorder{}
	u := newUdpConnectionHandler(h, r.write)
	u.handleConnection = r.handle
	u.HandlePacket(flowSource, flowA, []byte("first"))
	eventually(t, "initial flow", func() bool { return r.payloadsOf(0) == "first" })
	c := r.all()[0].conn
	u.HandlePacket(flowSource, flowA, []byte("held"))
	<-entered
	for i := 0; i < udpHeldLimit+1; i++ {
		u.HandlePacket(flowSource, flowA, []byte("queued"))
	}
	other := flowSource
	other.Port++
	u.HandlePacket(other, flowA, []byte("other"))
	eventually(t, "independent source during blocked lookup", func() bool { return r.payloadsOf(1) == "other" })
	if _, err := c.Write([]byte("drop-on-overflow")); err != nil {
		t.Errorf("full queue closed a live writer: %v", err)
	}
	close(release)
	eventually(t, "bounded queue drained", func() bool { return strings.Count(r.payloadsOf(0), "queued") == udpHeldLimit })
	if _, err := c.Write([]byte("valid")); err != nil || !slices.Equal(r.delivered(), []string{"valid"}) {
		t.Fatalf("writer after overflow: %v %v", err, r.delivered())
	}
	h.Close()
	if got := firstCalls.Load(); got != udpHeldLimit+3 {
		t.Fatalf("lookup count %d", got)
	}
}

func TestFlowOwnerUDPLookupCapacityDoesNotRetireKnownAssociation(t *testing.T) {
	h := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: &ownerDispatcher{onLink: func(context.Context, net.Destination, *transport.Link) error { return nil }}}
	entered, release := make(chan struct{}, maxOwnerLookups), make(chan struct{})
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		if dst.Network == net.Network_TCP {
			entered <- struct{}{}
			<-release
		}
		return "A", true
	})
	r := &flowRecorder{}
	u := newUdpConnectionHandler(h, r.write)
	u.handleConnection = r.handle
	u.HandlePacket(flowSource, flowA, []byte("before"))
	eventually(t, "known flow", func() bool { return r.payloadsOf(0) == "before" })
	c := r.all()[0].conn
	var wg sync.WaitGroup
	for i := 0; i < maxOwnerLookups; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); h.HandleConnection(newTestConn(nil), net.TCPDestination(flowA.Address, 443)) }()
	}
	for i := 0; i < maxOwnerLookups; i++ {
		<-entered
	}
	u.HandlePacket(flowSource, flowA, []byte("drop"))
	_, err := c.Write([]byte("drop-reply"))
	close(release)
	wg.Wait()
	if err != nil {
		t.Errorf("overloaded lookup closed writer: %v", err)
	}
	u.HandlePacket(flowSource, flowA, []byte("after"))
	eventually(t, "resumed after overload", func() bool { return strings.Contains(r.payloadsOf(0), "after") || len(r.all()) > 1 })
	if r.payloadsOf(0) != "before,after" || len(r.all()) != 1 || len(r.delivered()) != 0 {
		t.Fatalf("flows %d, first %q, replies %v", len(r.all()), r.payloadsOf(0), r.delivered())
	}
	h.Close()
}

func TestFlowOwnerUDPUnknownRetiresPreviousAssociation(t *testing.T) {
	for _, tc := range []struct {
		key string
		ok  bool
	}{{"A", false}, {"", true}} {
		h := &Handler{}
		var rejected atomic.Bool
		h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
			if rejected.Load() {
				return tc.key, tc.ok
			}
			return "A", true
		})
		r := &flowRecorder{}
		u := newUdpConnectionHandler(h, r.write)
		u.handleConnection = r.handle
		u.HandlePacket(flowSource, flowA, []byte("A"))
		eventually(t, "known owner dispatched", func() bool { return r.payloadsOf(0) == "A" })
		c := r.all()[0].conn
		rejected.Store(true)
		u.HandlePacket(flowSource, flowA, []byte("unverified"))
		eventually(t, "unknown owner retired source", func() bool { return c.retired.Load() })
		if _, err := c.Write([]byte("late")); err == nil {
			t.Fatal("unknown owner received old reply")
		}
		h.Close()
		if r.payloadsOf(0) != "A" || len(r.all()) != 1 || len(r.delivered()) != 0 {
			t.Fatal("unverified datagram reached an endpoint")
		}
	}
}

func TestFlowOwnerUDPUnverifiedNewPeerCannotRetireKnownRoutes(t *testing.T) {
	h := &Handler{}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) {
		return "A", dst != flowB
	})
	r := &flowRecorder{routes: map[net.Destination]string{flowC: "other"}}
	u := newUdpConnectionHandler(h, r.write)
	u.handleConnection = r.handle
	t.Cleanup(func() { h.Close() })
	u.HandlePacket(flowSource, flowA, []byte("first"))
	u.HandlePacket(flowSource, flowC, []byte("second"))
	eventually(t, "both routes", func() bool { return len(r.all()) == 2 })
	c := r.all()[0].conn
	reply := buf.FromBytes([]byte("unknown-peer"))
	reply.UDP = &flowB
	if err := c.WriteMultiBuffer(buf.MultiBuffer{reply}); err != nil {
		t.Fatal(err)
	}
	for _, f := range r.all() {
		if _, err := f.conn.Write([]byte("verified")); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(r.delivered(), []string{"verified", "verified"}) {
		t.Fatalf("unexpected TUN replies %v", r.delivered())
	}
}

func TestFlowOwnerUDPRequiresVerifiedAssociation(t *testing.T) {
	d := &testDispatcher{}
	h := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: d}
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) { return "A", true })
	c := &testPacketConn{testConn: *newTestConn([]byte("data")), readDest: &flowB}
	h.HandleConnection(c, flowA)
	if d.readBytes != 0 {
		t.Fatal("unverified per-packet destination reached dispatcher")
	}
}

func TestFlowOwnerChangedCancelsInFlightDispatch(t *testing.T) {
	h := &Handler{ctx: context.Background(), config: &Config{}}
	var owner atomic.Value
	owner.Store("A")
	h.SetFlowOwnerResolver(func(src, dst net.Destination) (string, bool) { return owner.Load().(string), true })
	entered, canceled := make(chan struct{}), make(chan struct{})
	leave := make(chan struct{})
	defer close(leave)
	h.dispatcher = &ownerDispatcher{onLink: func(ctx context.Context, dst net.Destination, link *transport.Link) error {
		if key, _ := FlowOwnerFromContext(ctx); key == "A" {
			close(entered)
			select {
			case <-ctx.Done():
				close(canceled)
			case <-leave:
			}
		}
		return nil
	}}
	u := newUdpConnectionHandler(h, discardReplies)
	u.HandlePacket(flowSource, flowA, []byte("A"))
	<-entered
	owner.Store("B")
	u.HandlePacket(flowSource, flowA, []byte("B"))
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("old owner's outbound context is still active")
	}
	h.Close()
}
