package tun

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// requireNoRunningBridge fails the test when another test left a bridge
// registered: the sums of the process would then be wrong for a reason that is
// not the test's own.
func requireNoRunningBridge(t *testing.T) {
	t.Helper()
	if n := len(registeredBridges()); n != 0 {
		t.Fatalf("%d bridge(s) of other tests are still registered", n)
	}
}

// resetLog records the RSTs the stack sends to the device, by client port.
type resetLog struct {
	mu   sync.Mutex
	rsts map[uint16]int
}

func (l *resetLog) count(port uint16) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rsts[port]
}

// watchResets drains the outbound side of dev for the rest of the test.
func watchResets(t *testing.T, dev *pipeDevice) *resetLog {
	t.Helper()
	l := &resetLog{rsts: map[uint16]int{}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case raw := <-dev.outbound:
				if len(raw) < header.IPv4MinimumSize || raw[0]>>4 != header.IPv4Version {
					continue
				}
				ip := header.IPv4(raw)
				if ip.TransportProtocol() != header.TCPProtocolNumber {
					continue
				}
				seg := header.TCP(ip.Payload())
				if seg.Flags()&header.TCPFlagRst != 0 {
					l.mu.Lock()
					l.rsts[seg.DestinationPort()]++
					l.mu.Unlock()
				}
			case <-stop:
				return
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
	return l
}

// openFlow completes a handshake for a client port and returns the held conn
// with the next client sequence number and the acknowledgement to send.
type openedFlow struct {
	client  netip.AddrPort
	held    handledConn
	nextSeq uint32
	ack     uint32
}

func openFlow(t *testing.T, tun *countingTun, conns *recordingHandler, port uint16) *openedFlow {
	t.Helper()
	client := netip.AddrPortFrom(testClient.Addr(), port)
	serverSeq := handshake(t, tun.dev, client, testServer, 10)
	f := &openedFlow{client: client, held: conns.next(t), nextSeq: 11, ack: serverSeq + 1}
	t.Cleanup(f.held.release)
	return f
}

// send puts one data segment from the client into the device.
func (f *openedFlow) send(tun *countingTun, payload []byte) {
	tun.dev.inbound <- tcpPacket(f.client, testServer, f.nextSeq, f.ack, header.TCPFlagAck, payload)
	f.nextSeq += uint32(len(payload))
}

// readAll reads the conn of the flow in the background and counts the bytes.
func (f *openedFlow) readAll() *atomicCounter {
	c := &atomicCounter{}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := f.held.conn.Read(buf)
			c.add(n)
			if err != nil {
				return
			}
		}
	}()
	return c
}

type atomicCounter struct {
	mu sync.Mutex
	n  int
}

func (c *atomicCounter) add(n int) { c.mu.Lock(); c.n += n; c.mu.Unlock() }
func (c *atomicCounter) get() int  { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

func TestCutIdleResetsOnlyFlowsQuietForTheWholeThreshold(t *testing.T) {
	requireNoRunningBridge(t)
	br, tun, conns := startTestBridge(t)
	a := openFlow(t, tun, conns, 40001)
	b := openFlow(t, tun, conns, 40002)
	resets := watchResets(t, tun.dev)
	got := b.readAll()
	for i := 0; i < 6; i++ {
		time.Sleep(100 * time.Millisecond)
		b.send(tun, []byte{byte(i)})
	}
	// Cut right after the handler has read the last byte, so the mark of the
	// busy flow is fresh however long the reader took.
	waitFor(t, "the last byte to reach the busy flow", func() bool { return got.get() == 6 })
	if n := CutIdleTCPFlows(400 * time.Millisecond); n != 1 {
		t.Fatalf("cut %d flows, want 1", n)
	}
	waitFor(t, "a RST to the quiet flow", func() bool { return resets.count(a.client.Port()) > 0 })
	before := got.get()
	b.send(tun, []byte{9})
	waitFor(t, "a byte to reach the busy flow", func() bool { return got.get() > before })
	if n := resets.count(b.client.Port()); n != 0 {
		t.Fatalf("the busy flow got %d RSTs", n)
	}
	a.held.release()
	waitFor(t, "the cut flow to leave the table", func() bool { return br.flows.live() == 1 })
	if s := ReadTCPFlowStats(); s.Live != 1 || s.Cut != 1 {
		t.Fatalf("stats %+v, want Live 1 and Cut 1", s)
	}
}

func TestCutIdleLeavesABusyFlowCarrying(t *testing.T) {
	requireNoRunningBridge(t)
	_, tun, conns := startTestBridge(t)
	a := openFlow(t, tun, conns, 40001)
	b := openFlow(t, tun, conns, 40002)
	watchResets(t, tun.dev)
	got := b.readAll()
	time.Sleep(2 * time.Second)
	b.send(tun, []byte{1})
	waitFor(t, "the first byte to reach the busy flow", func() bool { return got.get() == 1 })
	const total = 64 * 1024
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		chunk := make([]byte, 1024)
		for i := 0; i < total/len(chunk); i++ {
			b.send(tun, chunk)
		}
	}()
	if n := CutIdleTCPFlows(1 * time.Second); n != 1 {
		t.Fatalf("cut %d flows, want 1 (the quiet one)", n)
	}
	<-sent
	waitFor(t, "all 64 KiB to reach the busy flow", func() bool { return got.get() == total+1 })
	a.held.release()
}

func TestANewFlowIsNotIdleAtOnce(t *testing.T) {
	requireNoRunningBridge(t)
	_, tun, conns := startTestBridge(t)
	openFlow(t, tun, conns, 40001)
	if n := CutIdleTCPFlows(1 * time.Second); n != 0 {
		t.Fatalf("cut %d flows, want 0", n)
	}
	if s := ReadTCPFlowStats(); s.Live != 1 || s.Cut != 0 {
		t.Fatalf("stats %+v, want Live 1 and Cut 0", s)
	}
}

func TestACutFlowLeavesTheTable(t *testing.T) {
	requireNoRunningBridge(t)
	conns := newRecordingHandler()
	br, tun := newTestBridge(t, conns)
	br.flows.limit = 1
	if err := br.Start(); err != nil {
		t.Fatal(err)
	}
	a := openFlow(t, tun, conns, 40001)
	time.Sleep(150 * time.Millisecond)
	if n := CutIdleTCPFlows(100 * time.Millisecond); n != 1 {
		t.Fatalf("cut %d flows, want 1", n)
	}
	a.held.release()
	waitFor(t, "the cut flow to leave the table", func() bool { return br.flows.live() == 0 })

	second := netip.AddrPortFrom(testClient.Addr(), 40002)
	tun.dev.inbound <- tcpPacket(second, testServer, 20, 0, header.TCPFlagSyn, nil)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case raw := <-tun.dev.outbound:
			if raw[0]>>4 != header.IPv4Version {
				continue
			}
			ip := header.IPv4(raw)
			if ip.TransportProtocol() != header.TCPProtocolNumber {
				continue
			}
			seg := header.TCP(ip.Payload())
			if seg.DestinationPort() == second.Port() {
				if seg.Flags() != header.TCPFlagSyn|header.TCPFlagAck {
					t.Fatalf("the new flow got flags %v, want SYN-ACK", seg.Flags())
				}
				return
			}
		case <-deadline:
			t.Fatal("the new flow got no answer")
		}
	}
}

func TestACutFlowIsCutOnlyOnce(t *testing.T) {
	requireNoRunningBridge(t)
	_, tun, conns := startTestBridge(t)
	openFlow(t, tun, conns, 40001)
	time.Sleep(150 * time.Millisecond)
	// The handler keeps the conn, so the flow stays in the table after the
	// first cut.
	if n := CutIdleTCPFlows(100 * time.Millisecond); n != 1 {
		t.Fatalf("first call cut %d flows, want 1", n)
	}
	if n := CutIdleTCPFlows(100 * time.Millisecond); n != 0 {
		t.Fatalf("second call cut %d flows, want 0", n)
	}
	if s := ReadTCPFlowStats(); s.Cut != 1 {
		t.Fatalf("Cut %d, want 1", s.Cut)
	}
}

func TestFlowStatsSumOverRunningBridges(t *testing.T) {
	requireNoRunningBridge(t)
	for _, limit := range []int64{3, 4} {
		conns := newRecordingHandler()
		br, tun := newTestBridge(t, conns)
		br.flows.limit = limit
		if err := br.Start(); err != nil {
			t.Fatal(err)
		}
		openFlow(t, tun, conns, 40001)
	}
	if s := ReadTCPFlowStats(); s.Live != 2 || s.Limit != 7 {
		t.Fatalf("stats %+v, want Live 2 and Limit 7", s)
	}
}

func TestFlowStatsForgetAClosedBridge(t *testing.T) {
	requireNoRunningBridge(t)
	t.Cleanup(func() { SetTCPFlowLimit(0) })
	SetTCPFlowLimit(1)
	conns := newRecordingHandler()
	br, tun := newTestBridge(t, conns)
	if err := br.Start(); err != nil {
		t.Fatal(err)
	}
	refuseSecondFlow(t, tun, conns)
	if s := ReadTCPFlowStats(); s.Refused != 1 || s.Limit != 1 {
		t.Fatalf("stats %+v, want Refused 1 and Limit 1", s)
	}
	_ = br.Close()
	if s := ReadTCPFlowStats(); s != (TCPFlowStats{}) {
		t.Fatalf("stats %+v after the bridge closed, want zeros", s)
	}

	next, _ := newTestBridge(t, newRecordingHandler())
	if err := next.Start(); err != nil {
		t.Fatal(err)
	}
	if s := ReadTCPFlowStats(); s.Refused != 0 || s.Cut != 0 || s.Live != 0 {
		t.Fatalf("stats %+v for a new bridge, want no flows, refusals or cuts", s)
	}
}

func TestAFailedStartDoesNotRegisterTheBridge(t *testing.T) {
	requireNoRunningBridge(t)
	br, tun := newTestBridge(t, newRecordingHandler())
	tun.fail = errors.New("no endpoint")
	if err := br.Start(); err == nil {
		t.Fatal("Start succeeded")
	}
	requireNoRunningBridge(t)
}

func TestCutIdleWithNoBridgeIsZero(t *testing.T) {
	requireNoRunningBridge(t)
	if n := CutIdleTCPFlows(time.Millisecond); n != 0 {
		t.Fatalf("cut %d flows with no bridge, want 0", n)
	}
	if s := ReadTCPFlowStats(); s != (TCPFlowStats{}) {
		t.Fatalf("stats %+v with no bridge, want zeros", s)
	}
}

func TestCutIdleSkipsAFlowWithNoEndpointYet(t *testing.T) {
	requireNoRunningBridge(t)
	br, _, _ := startTestBridge(t)
	// The state between enter and the making of the endpoint.
	e, ok := br.flows.enter()
	if !ok {
		t.Fatal("the flow was refused")
	}
	e.last.Store(flowNow() - int64(time.Hour))
	if n := CutIdleTCPFlows(time.Millisecond); n != 0 {
		t.Fatalf("cut %d flows, want 0", n)
	}
	if s := ReadTCPFlowStats(); s.Live != 1 || s.Cut != 0 {
		t.Fatalf("stats %+v, want Live 1 and Cut 0", s)
	}
	br.flows.leave(e)
}

func TestAbortThenHandlerCloseIsQuiet(t *testing.T) {
	requireNoRunningBridge(t)
	br, tun, conns := startTestBridge(t)
	a := openFlow(t, tun, conns, 40001)
	resets := watchResets(t, tun.dev)
	time.Sleep(150 * time.Millisecond)
	if n := CutIdleTCPFlows(100 * time.Millisecond); n != 1 {
		t.Fatalf("cut %d flows, want 1", n)
	}
	waitFor(t, "the RST", func() bool { return resets.count(a.client.Port()) > 0 })
	// The handler closes its conn and acceptTCP closes the endpoint.
	a.held.release()
	waitFor(t, "the flow to leave the table", func() bool { return br.flows.live() == 0 })
	time.Sleep(300 * time.Millisecond)
	if n := resets.count(a.client.Port()); n != 1 {
		t.Fatalf("the client got %d RSTs, want 1", n)
	}
	if n := br.flows.live(); n != 0 {
		t.Fatalf("Live %d, want 0", n)
	}
}
