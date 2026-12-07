package tun

import "testing"

func TestFlowGateRefusesOverItsLimit(t *testing.T) {
	g := &flowGate{limit: 2}
	if !g.enter() || !g.enter() {
		t.Fatal("the first two flows must be admitted")
	}
	if g.enter() {
		t.Fatal("a third flow must be refused at limit 2")
	}
	if got := g.n.Load(); got != 2 {
		t.Fatalf("a refused enter changed the count: %d, want 2", got)
	}
	g.leave()
	if !g.enter() {
		t.Fatal("a flow must be admitted again after one left")
	}
}

func TestFlowGateZeroMeansNoLimit(t *testing.T) {
	g := &flowGate{}
	for i := 0; i < 10000; i++ {
		if !g.enter() {
			t.Fatalf("enter %d refused with no limit", i)
		}
	}
}
