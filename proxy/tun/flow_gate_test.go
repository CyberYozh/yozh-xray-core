package tun

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

type flowTestEndpoint struct {
	tcpip.Endpoint
	aborts int
}

func (e *flowTestEndpoint) Abort() { e.aborts++ }

func TestIdleStartsWhenTheEndpointIsReady(t *testing.T) {
	var g flowTable
	e, _ := g.enter()
	defer g.leave(e)
	ep := new(flowTestEndpoint)
	e.last.Store(flowNow() - int64(time.Hour))
	g.attach(e, ep)
	if n := g.cutIdle(time.Minute); n != 0 || ep.aborts != 0 {
		t.Fatalf("reset a newly established connection after a slow handshake: cuts=%d aborts=%d", n, ep.aborts)
	}
	e.last.Store(flowNow() - int64(time.Hour))
	if n := g.cutIdle(time.Minute); n != 1 || ep.aborts != 1 {
		t.Fatalf("expected one idle reset: cuts=%d aborts=%d", n, ep.aborts)
	}
}

func TestFlowTableRefusesOverItsLimitAndCountsTheRefusal(t *testing.T) {
	g := &flowTable{limit: 2}
	first, ok := g.enter()
	if !ok {
		t.Fatal("the first flow must be admitted")
	}
	if _, ok := g.enter(); !ok {
		t.Fatal("the second flow must be admitted")
	}
	if _, ok := g.enter(); ok {
		t.Fatal("a third flow must be refused at limit 2")
	}
	if got := g.n.Load(); got != 2 {
		t.Fatalf("a refused enter changed the count: %d, want 2", got)
	}
	if g.live() != 2 || g.refused() != 1 {
		t.Fatalf("live %d refused %d, want 2 and 1", g.live(), g.refused())
	}
	g.leave(first)
	if _, ok := g.enter(); !ok {
		t.Fatal("a flow must be admitted again after one left")
	}
	if g.refused() != 1 {
		t.Fatalf("refused %d after an admitted enter, want 1", g.refused())
	}
}

func TestFlowTableZeroMeansNoLimit(t *testing.T) {
	g := &flowTable{}
	for i := 0; i < 1000; i++ {
		if _, ok := g.enter(); !ok {
			t.Fatalf("enter %d refused with no limit", i)
		}
	}
	if g.refused() != 0 {
		t.Fatalf("refused %d with no limit, want 0", g.refused())
	}
}
