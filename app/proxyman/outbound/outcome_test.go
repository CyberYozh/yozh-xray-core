package outbound_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	featstats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/pipe"
	gonet "net"
)

const outcomeTag = "exit"

type outcomeRig struct {
	v      *core.Instance
	h      outbound.Handler
	ctx    context.Context
	upW    *pipe.Writer
	downR  *pipe.Reader
	finish chan struct{}
}

func newOutcomeRig(t *testing.T, withStats bool, target net.Destination) *outcomeRig {
	t.Helper()
	return newOutcomeRigWith(t, withStats, target, serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}}}))
}

// newOutcomeRigWith is newOutcomeRig with the protocol of the outbound given.
func newOutcomeRigWith(t *testing.T, withStats bool, target net.Destination, proxySettings *serial.TypedMessage) *outcomeRig {
	t.Helper()
	apps := []*serial.TypedMessage{}
	if withStats {
		apps = append(apps, serial.ToTypedMessage(&stats.Config{}))
	}
	apps = append(apps, serial.ToTypedMessage(&policy.Config{}))
	v, err := core.New(&core.Config{App: apps})
	if err != nil {
		t.Fatal(err)
	}
	v.AddFeature(outbound.Manager(new(Manager)))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	h, err := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:           outcomeTag,
		ProxySettings: proxySettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &outcomeRig{v: v, h: h, ctx: ctx}
}

// run starts Dispatch over a fresh pair of pipes and returns once it is going.
func (r *outcomeRig) run() {
	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	r.upW, r.downR = upW, downR
	r.finish = make(chan struct{})
	go func() {
		r.h.Dispatch(r.ctx, &transport.Link{Reader: upR, Writer: downW})
		close(r.finish)
	}()
}

func (r *outcomeRig) wait(t *testing.T) {
	t.Helper()
	select {
	case <-r.finish:
	case <-time.After(15 * time.Second):
		t.Fatal("Dispatch did not return")
	}
}

func (r *outcomeRig) count(kind string) int64 {
	sm, ok := r.v.GetFeature(featstats.ManagerType()).(featstats.Manager)
	if !ok {
		return -1
	}
	c := sm.GetCounter("outbound>>>" + outcomeTag + ">>>connection>>>" + kind)
	if c == nil {
		return -1
	}
	return c.Value()
}

func listenOn(t *testing.T, serve func(c gonet.Conn)) net.Destination {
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
			go serve(c)
		}
	}()
	return net.TCPDestination(net.LocalHostIP, net.Port(l.Addr().(*gonet.TCPAddr).Port))
}

func TestAnOutboundThatReachesItsTargetCountsASuccess(t *testing.T) {
	dest := listenOn(t, func(c gonet.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})
	r := newOutcomeRig(t, true, dest)
	r.run()
	b := buf.New()
	b.WriteString("0123456789")
	if err := r.upW.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	mb, err := r.downR.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if mb.Len() != 10 {
		t.Fatalf("echo had %d bytes, want 10", mb.Len())
	}
	buf.ReleaseMulti(mb)
	r.upW.Close()
	r.wait(t)
	if s, f := r.count("succeeded"), r.count("failed"); s != 1 || f != 0 {
		t.Fatalf("succeeded=%d failed=%d, want 1 and 0", s, f)
	}
}

func TestAnOutboundThatCannotDialCountsAFailure(t *testing.T) {
	l, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*gonet.TCPAddr).Port
	l.Close()
	r := newOutcomeRig(t, true, net.TCPDestination(net.LocalHostIP, net.Port(port)))
	r.run()
	b := buf.New()
	b.WriteString("hello")
	_ = r.upW.WriteMultiBuffer(buf.MultiBuffer{b})
	r.wait(t)
	if s, f := r.count("succeeded"), r.count("failed"); s != 0 || f != 1 {
		t.Fatalf("succeeded=%d failed=%d, want 0 and 1", s, f)
	}
}

// A reset is how DPI and broken servers refuse, so it counts as a failure.
func TestAServerThatResetsCountsAFailure(t *testing.T) {
	dest := listenOn(t, func(c gonet.Conn) {
		_ = c.(*gonet.TCPConn).SetLinger(0)
		c.Close()
	})
	r := newOutcomeRig(t, true, dest)
	r.run()
	b := buf.New()
	b.WriteString("hello")
	_ = r.upW.WriteMultiBuffer(buf.MultiBuffer{b})
	r.wait(t)
	if s, f := r.count("succeeded"), r.count("failed"); s != 0 || f != 1 {
		t.Fatalf("succeeded=%d failed=%d, want 0 and 1", s, f)
	}
}

func TestAConnectionClosedWithoutAnAnswerCountsNeither(t *testing.T) {
	t.Run("the far side closes at once", func(t *testing.T) {
		// The server takes what the client sent before it closes: closing with unread data would send a reset.
		dest := listenOn(t, func(c gonet.Conn) {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.ReadFull(c, make([]byte, len("hello")))
		})
		r := newOutcomeRig(t, true, dest)
		r.run()
		b := buf.New()
		b.WriteString("hello")
		_ = r.upW.WriteMultiBuffer(buf.MultiBuffer{b})
		r.wait(t)
		if s, f := r.count("succeeded"), r.count("failed"); s != 0 || f != 0 {
			t.Fatalf("succeeded=%d failed=%d, want 0 and 0", s, f)
		}
	})
	t.Run("the program closes the uplink before any answer", func(t *testing.T) {
		dest := listenOn(t, func(c gonet.Conn) {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		})
		r := newOutcomeRig(t, true, dest)
		r.run()
		b := buf.New()
		b.WriteString("hello")
		_ = r.upW.WriteMultiBuffer(buf.MultiBuffer{b})
		r.upW.Close()
		r.wait(t)
		if s, f := r.count("succeeded"), r.count("failed"); s != 0 || f != 0 {
			t.Fatalf("succeeded=%d failed=%d, want 0 and 0", s, f)
		}
	})
}

func TestNoStatsMeansNoOutcomeCounters(t *testing.T) {
	dest := listenOn(t, func(c gonet.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})
	r := newOutcomeRig(t, false, dest)
	sm, _ := r.v.GetFeature(featstats.ManagerType()).(featstats.Manager)
	if sm == nil {
		sm = featstats.NoopManager{}
	}
	for _, kind := range []string{"succeeded", "failed"} {
		if c := sm.GetCounter("outbound>>>" + outcomeTag + ">>>connection>>>" + kind); c != nil {
			t.Fatalf("counter %s exists without a stats config", kind)
		}
	}
	r.run()
	b := buf.New()
	b.WriteString("0123456789")
	if err := r.upW.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	mb, err := r.downR.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	buf.ReleaseMulti(mb)
	r.upW.Close()
	r.wait(t)
	for _, kind := range []string{"succeeded", "failed"} {
		if c := sm.GetCounter("outbound>>>" + outcomeTag + ">>>connection>>>" + kind); c != nil {
			t.Fatalf("counter %s appeared without a stats config", kind)
		}
	}
}

func socksTo(port int) *socks.ClientConfig {
	return &socks.ClientConfig{Server: &protocol.ServerEndpoint{
		Address: net.NewIPOrDomain(net.LocalHostIP),
		Port:    uint32(port),
	}}
}

// A chain whose entry hop cannot connect never gives the exit an answer: the failure of
// the hop is the failure of the exit, and is counted once on each.
func TestAHopThatCannotDialCountsAFailureOfTheExit(t *testing.T) {
	free := func() int {
		l, err := gonet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*gonet.TCPAddr).Port
	}
	exitPort, deadPort := free(), free()
	v, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&stats.Config{}),
		serial.ToTypedMessage(&policy.Config{}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	v.AddFeature(outbound.Manager(m))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}})

	hop, err := NewHandler(ctx, &core.OutboundHandlerConfig{Tag: "hop1", ProxySettings: serial.ToTypedMessage(socksTo(deadPort))})
	if err != nil {
		t.Fatal(err)
	}
	exit, err := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:            "exit",
		ProxySettings:  serial.ToTypedMessage(socksTo(exitPort)),
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{ProxySettings: &internet.ProxyConfig{Tag: "hop1"}}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddHandler(ctx, hop); err != nil {
		t.Fatal(err)
	}
	if err := m.AddHandler(ctx, exit); err != nil {
		t.Fatal(err)
	}

	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	done := make(chan struct{})
	go func() {
		exit.Dispatch(ctx, &transport.Link{Reader: upR, Writer: downW})
		close(done)
	}()
	b := buf.New()
	b.WriteString("hello")
	_ = upW.WriteMultiBuffer(buf.MultiBuffer{b})
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Dispatch did not return")
	}
	_ = downR
	sm := v.GetFeature(featstats.ManagerType()).(featstats.Manager)
	get := func(tag, kind string) int64 {
		c := sm.GetCounter("outbound>>>" + tag + ">>>connection>>>" + kind)
		if c == nil {
			return -1
		}
		return c.Value()
	}
	if s, f := get("exit", "succeeded"), get("exit", "failed"); s != 0 || f != 1 {
		t.Fatalf("exit: succeeded=%d failed=%d, want 0 and 1", s, f)
	}
	if f := get("hop1", "failed"); f != 1 {
		t.Fatalf("hop1: failed=%d, want 1", f)
	}
}

// hangUpAfterGreeting is a SOCKS5 server that reads the greeting and closes without a reply.
func hangUpAfterGreeting(c gonet.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadFull(c, make([]byte, 3))
}

// A proxy that closes in the middle of its own handshake has refused the connection;
// the stream did not simply end.
func TestASocksProxyThatHangsUpDuringTheHandshakeCountsAFailure(t *testing.T) {
	cases := map[string]func(c gonet.Conn){
		"the server reads the greeting and closes": hangUpAfterGreeting,
		"the server answers the method, reads the request and closes": func(c gonet.Conn) {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, make([]byte, 3)); err != nil {
				return
			}
			_, _ = c.Write([]byte{5, 0})
			// A request for an IPv4 target is ten bytes long.
			_, _ = io.ReadFull(c, make([]byte, 10))
		},
	}
	for name, serve := range cases {
		t.Run(name, func(t *testing.T) {
			proxy := listenOn(t, serve)
			target := net.TCPDestination(net.LocalHostIP, 80)
			r := newOutcomeRigWith(t, true, target, serial.ToTypedMessage(socksTo(int(proxy.Port))))
			r.run()
			b := buf.New()
			b.WriteString("hello")
			_ = r.upW.WriteMultiBuffer(buf.MultiBuffer{b})
			r.wait(t)
			if s, f := r.count("succeeded"), r.count("failed"); s != 0 || f != 1 {
				t.Fatalf("succeeded=%d failed=%d, want 0 and 1", s, f)
			}
		})
	}
}

// The entry hop of a chain refuses by hanging up: the exit it carries has no answer either.
func TestAChainWhoseHopHangsUpDuringTheHandshakeCountsAFailureOfTheExit(t *testing.T) {
	hopPort := listenOn(t, hangUpAfterGreeting).Port
	exitPort := listenOn(t, func(c gonet.Conn) { c.Close() }).Port
	v, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&stats.Config{}),
		serial.ToTypedMessage(&policy.Config{}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	v.AddFeature(outbound.Manager(m))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}})

	hop, err := NewHandler(ctx, &core.OutboundHandlerConfig{Tag: "hop1", ProxySettings: serial.ToTypedMessage(socksTo(int(hopPort)))})
	if err != nil {
		t.Fatal(err)
	}
	exit, err := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:            "exit",
		ProxySettings:  serial.ToTypedMessage(socksTo(int(exitPort))),
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{ProxySettings: &internet.ProxyConfig{Tag: "hop1"}}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddHandler(ctx, hop); err != nil {
		t.Fatal(err)
	}
	if err := m.AddHandler(ctx, exit); err != nil {
		t.Fatal(err)
	}

	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	_, downW := pipe.New(pipe.WithoutSizeLimit())
	done := make(chan struct{})
	go func() {
		exit.Dispatch(ctx, &transport.Link{Reader: upR, Writer: downW})
		close(done)
	}()
	b := buf.New()
	b.WriteString("hello")
	_ = upW.WriteMultiBuffer(buf.MultiBuffer{b})
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Dispatch did not return")
	}
	sm := v.GetFeature(featstats.ManagerType()).(featstats.Manager)
	get := func(tag, kind string) int64 {
		c := sm.GetCounter("outbound>>>" + tag + ">>>connection>>>" + kind)
		if c == nil {
			return -1
		}
		return c.Value()
	}
	if s, f := get("exit", "succeeded"), get("exit", "failed"); s != 0 || f != 1 {
		t.Fatalf("exit: succeeded=%d failed=%d, want 0 and 1", s, f)
	}
}

// An error after bytes came back does not undo the success and is not a second outcome.
func TestAnErrorAfterBytesCameBackCountsNeitherAFailureNorASecondOutcome(t *testing.T) {
	dest := listenOn(t, func(c gonet.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.ReadFull(c, make([]byte, len("hello")))
		_, _ = c.Write([]byte("answer"))
		// Give the answer time to leave before the reset overtakes it.
		time.Sleep(200 * time.Millisecond)
		_ = c.(*gonet.TCPConn).SetLinger(0)
		c.Close()
	})
	r := newOutcomeRig(t, true, dest)
	r.run()
	b := buf.New()
	b.WriteString("hello")
	_ = r.upW.WriteMultiBuffer(buf.MultiBuffer{b})
	mb, err := r.downR.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	buf.ReleaseMulti(mb)
	r.wait(t)
	if s, f := r.count("succeeded"), r.count("failed"); s != 1 || f != 0 {
		t.Fatalf("succeeded=%d failed=%d, want 1 and 0", s, f)
	}
}
