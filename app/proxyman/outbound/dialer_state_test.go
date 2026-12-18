package outbound_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/pipe"
	gonet "net"
)

// hopListener accepts connections and reports its label on hits for each one. It is not
// listenOn because a test closes the listener to take the hop away.
type hopListener struct {
	port int
	l    gonet.Listener
}

func newHopListener(t *testing.T, label string, hits chan<- string) *hopListener {
	t.Helper()
	l, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			hits <- label
			c.Close()
		}
	}()
	return &hopListener{port: l.Addr().(*gonet.TCPAddr).Port, l: l}
}

// newChainedInstance builds an instance whose "exit" outbound dials through its "hop"
// outbound by the dialerProxy socket option, and whose hop leads to hopPort.
func newChainedInstance(t *testing.T, hopPort int) *core.Instance {
	t.Helper()
	return newChainedInstanceOver(t, hopPort, 1, &internet.StreamConfig{ProtocolName: "tcp"})
}

// newChainedInstanceOver is newChainedInstance with the port of the exit's server and the
// stream settings of the exit given; the socket option that names the hop is added to them.
func newChainedInstanceOver(t *testing.T, hopPort, exitPort int, stream *internet.StreamConfig) *core.Instance {
	t.Helper()
	return newChainedInstanceWith(t, hopPort, exitPort, &proxyman.SenderConfig{StreamSettings: stream})
}

// newChainedInstanceWith is newChainedInstanceOver with the whole sender configuration of
// the exit given.
func newChainedInstanceWith(t *testing.T, hopPort, exitPort int, sender *proxyman.SenderConfig) *core.Instance {
	t.Helper()
	sender.StreamSettings.SocketSettings = &internet.SocketConfig{DialerProxy: "hop"}
	v, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				Tag:           "hop",
				ProxySettings: serial.ToTypedMessage(socksTo(hopPort)),
			},
			{
				Tag:            "exit",
				ProxySettings:  serial.ToTypedMessage(socksTo(exitPort)),
				SenderSettings: serial.ToTypedMessage(sender),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

// dialThrough sends one connection attempt through the exit of v.
func dialThrough(t *testing.T, v *core.Instance) {
	t.Helper()
	dispatchTo(t, v, "exit", net.TCPDestination(net.ParseAddress("203.0.113.9"), 80), true)
}

func dialThroughDetached(t *testing.T, v *core.Instance) {
	t.Helper()
	dispatchTo(t, v, "exit", net.TCPDestination(net.ParseAddress("203.0.113.9"), 80), false)
}

// dispatchTo sends one connection attempt towards target through the outbound tag of v.
// The test ends only after the dispatch has returned, unless mustReturn is false: an XHTTP
// request stays in the transport after the dial is cancelled and its stream is closed, and
// the dispatch waiting on it has no way to be ended from here.
func dispatchTo(t *testing.T, v *core.Instance, tag string, target net.Destination, mustReturn bool) {
	t.Helper()
	dispatchFrom(t, context.WithValue(context.Background(), xrayKey, v), v, tag, target, mustReturn)
}

func dispatchFrom(t *testing.T, parent context.Context, v *core.Instance, tag string, target net.Destination, mustReturn bool) buf.Writer {
	t.Helper()
	exit := v.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler(tag)
	if exit == nil {
		t.Fatal("no handler ", tag)
	}
	ctx, cancel := context.WithCancel(parent)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	done := make(chan struct{})
	go func() {
		exit.Dispatch(ctx, &transport.Link{Reader: upR, Writer: downW})
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		upW.Close()
		common.Interrupt(upR)
		common.Interrupt(downR)
		common.Interrupt(downW)
		if !mustReturn {
			return
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Dispatch did not return")
		}
	})
	return upW
}

func expectHit(t *testing.T, hits <-chan string, want string) {
	t.Helper()
	select {
	case got := <-hits:
		if got != want {
			t.Fatalf("the dial reached the hop of %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no hop was reached, want the hop of %q", want)
	}
}

func TestEachInstanceDialsThroughItsOwnHop(t *testing.T) {
	hits := make(chan string, 16)
	hopA := newHopListener(t, "A", hits)
	hopB := newHopListener(t, "B", hits)
	a := newChainedInstance(t, hopA.port)
	b := newChainedInstance(t, hopB.port)

	dialThrough(t, a)
	expectHit(t, hits, "A")
	dialThrough(t, b)
	expectHit(t, hits, "B")
}

func TestAnInstanceKeepsItsHopAfterAnotherCloses(t *testing.T) {
	hits := make(chan string, 16)
	hopA := newHopListener(t, "A", hits)
	hopB := newHopListener(t, "B", hits)
	a := newChainedInstance(t, hopA.port)
	b := newChainedInstance(t, hopB.port)

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	hopB.l.Close()

	dialThrough(t, a)
	expectHit(t, hits, "A")
}

func TestInstancesBuiltAtOnceDoNotRace(t *testing.T) {
	const n = 8
	var wg sync.WaitGroup
	instances := make([]*core.Instance, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			instances[i], errs[i] = core.New(&core.Config{App: []*serial.TypedMessage{
				serial.ToTypedMessage(&proxyman.OutboundConfig{}),
				serial.ToTypedMessage(&policy.Config{}),
			}})
		}(i)
	}
	built := make(chan struct{})
	go func() {
		wg.Wait()
		close(built)
	}()
	select {
	case <-built:
	case <-time.After(5 * time.Second):
		t.Fatal("the instances were not built in time")
	}
	for _, v := range instances {
		if v != nil {
			t.Cleanup(func() { v.Close() })
		}
	}
	for i := range instances {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
	}
}

// Where the domain strategy of a resolving instance is set.
const (
	strategyOnTarget   = iota // the outbound's target strategy
	strategyOnFreedom         // the domain strategy of freedom
	strategyOnSocket          // the domain strategy socket option of the outbound's stream settings
	strategyOnUDP             // IPv4 on an unbound socket
	strategyOnBoundUDP        // IPv4 on a loopback socket
)

// newResolvingInstance builds an instance whose DNS maps name to addr and whose outbound
// "direct" is a freedom one with the strategy set where where says.
func newResolvingInstance(t *testing.T, name string, addr net.IP, where int) *core.Instance {
	t.Helper()
	fc := &freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}}}
	oc := &core.OutboundHandlerConfig{Tag: "direct"}
	switch where {
	case strategyOnTarget:
		oc.SenderSettings = serial.ToTypedMessage(&proxyman.SenderConfig{TargetStrategy: internet.DomainStrategy_USE_IP4})
	case strategyOnFreedom:
		fc.DomainStrategy = internet.DomainStrategy_USE_IP4
	case strategyOnUDP, strategyOnBoundUDP:
		fc.DomainStrategy = internet.DomainStrategy_FORCE_IP4
		if where == strategyOnBoundUDP {
			oc.SenderSettings = serial.ToTypedMessage(&proxyman.SenderConfig{Via: net.NewIPOrDomain(net.LocalHostIP)})
		}
	case strategyOnSocket:
		oc.SenderSettings = serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{
			ProtocolName:   "tcp",
			SocketSettings: &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_USE_IP4},
		}})
	}
	oc.ProxySettings = serial.ToTypedMessage(fc)
	v, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dns.Config{StaticHosts: []*dns.Config_HostMapping{{
				Domain: &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: name}}},
				Ip:     [][]byte{addr},
			}}}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{}),
		},
		Outbound: []*core.OutboundHandlerConfig{oc},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

func TestEachInstanceResolvesTargetsWithItsOwnDNS(t *testing.T) {
	for _, tc := range []struct {
		name  string
		where int
	}{
		{"outbound target strategy", strategyOnTarget},
		{"freedom domain strategy", strategyOnFreedom},
		{"socket option domain strategy", strategyOnSocket},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := make(chan string, 16)
			l := newHopListener(t, "A", hits)
			a := newResolvingInstance(t, "who.test", net.IP{127, 0, 0, 1}, tc.where)
			_ = newResolvingInstance(t, "who.test", net.IP{192, 0, 2, 1}, tc.where)

			dispatchTo(t, a, "direct", net.TCPDestination(net.DomainAddress("who.test"), net.Port(l.port)), true)
			expectHit(t, hits, "A")
		})
	}
}

func TestDetachedDispatchUsesHandlerDNS(t *testing.T) {
	const name = "target.example"
	for _, tc := range []struct {
		name  string
		where int
	}{
		{"target", strategyOnTarget},
		{"freedom", strategyOnFreedom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := make(chan string, 16)
			l := newHopListener(t, "A", hits)
			a := newResolvingInstance(t, name, net.IP{127, 0, 0, 1}, tc.where)
			newResolvingInstance(t, name, net.IP{127, 0, 0, 2}, tc.where)
			target := net.TCPDestination(net.DomainAddress(name), net.Port(l.port))
			dispatchFrom(t, context.Background(), a, "direct", target, true)
			expectHit(t, hits, "A")
		})
	}
}

func TestUDPAdditionalDestinationUsesHandlerDNS(t *testing.T) {
	t.Run("unbound", func(t *testing.T) { checkAdditionalDestination(t, strategyOnUDP) })
	t.Run("bound", func(t *testing.T) { checkAdditionalDestination(t, strategyOnBoundUDP) })
}

func checkAdditionalDestination(t *testing.T, where int) {
	t.Helper()
	const name = "next.example"
	l, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a := newResolvingInstance(t, name, net.IP{127, 0, 0, 1}, where)
	newResolvingInstance(t, name, net.IP{127, 0, 0, 2}, where)
	first := net.DestinationFromAddr(l.LocalAddr())
	next := net.UDPDestination(net.DomainAddress(name), first.Port)
	ctx := context.WithValue(context.Background(), xrayKey, a)
	up := dispatchFrom(t, ctx, a, "direct", first, true)
	for i, dest := range []net.Destination{first, next, next} {
		packet := buf.New()
		packet.UDP = &dest
		packet.WriteByte(byte(i))
		if err := up.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			t.Fatal(err)
		}
		if err := l.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var data [8]byte
		if n, _, err := l.ReadFrom(data[:]); err != nil || n != 1 || data[0] != byte(i) {
			t.Fatalf("packet %d did not reach the expected listener: got %v, err %v", i, data[:n], err)
		}
	}
}

func TestEachInstanceDialsThroughItsOwnHopOverGRPC(t *testing.T) {
	stream := func() *internet.StreamConfig {
		return &internet.StreamConfig{
			ProtocolName: "grpc",
			TransportSettings: []*internet.TransportConfig{{
				ProtocolName: "grpc",
				Settings:     serial.ToTypedMessage(&grpc.Config{}),
			}},
		}
	}
	chainedOver(t, stream, true)
}

func TestEachInstanceDialsThroughItsOwnHopOverXHTTP(t *testing.T) {
	stream := func() *internet.StreamConfig {
		return &internet.StreamConfig{
			ProtocolName: "splithttp",
			TransportSettings: []*internet.TransportConfig{{
				ProtocolName: "splithttp",
				Settings:     serial.ToTypedMessage(&splithttp.Config{Mode: "stream-one"}),
			}},
		}
	}
	chainedOver(t, stream, false)
}

func chainedOver(t *testing.T, stream func() *internet.StreamConfig, mustReturn bool) {
	t.Helper()
	chainedWith(t, func() *proxyman.SenderConfig { return &proxyman.SenderConfig{StreamSettings: stream()} }, mustReturn)
}

func TestEachInstanceDialsThroughItsOwnHopWithMux(t *testing.T) {
	chainedWith(t, func() *proxyman.SenderConfig {
		return &proxyman.SenderConfig{
			StreamSettings:    &internet.StreamConfig{ProtocolName: "tcp"},
			MultiplexSettings: &proxyman.MultiplexingConfig{Enabled: true, Concurrency: 8},
		}
	}, true)
}

func chainedWith(t *testing.T, sender func() *proxyman.SenderConfig, mustReturn bool) {
	t.Helper()
	dial := dialThrough
	if !mustReturn {
		dial = dialThroughDetached
	}
	// Each hop reports on its own channel: these transports retry a dial, so the hop of an
	// instance can be hit more than once.
	hitsA := make(chan string, 64)
	hitsB := make(chan string, 64)
	hopA := newHopListener(t, "A", hitsA)
	hopB := newHopListener(t, "B", hitsB)
	// The exits differ in the destination port, so that nothing a transport keeps for a
	// destination can be taken for the work of the other instance.
	a := newChainedInstanceWith(t, hopA.port, 1, sender())
	b := newChainedInstanceWith(t, hopB.port, 2, sender())

	dial(t, a)
	expectHit(t, hitsA, "A")
	if len(hitsB) != 0 {
		t.Fatal("the dial through A reached the hop of B")
	}
	dial(t, b)
	expectHit(t, hitsB, "B")
}
