package outbound

import (
	"context"
	goerrors "errors"
	"io"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
)

// outcomeCounters holds the two per-outbound tallies of how connections ended up:
// ones where the far side sent something back, and ones that broke without that.
type outcomeCounters struct {
	succeeded stats.Counter
	failed    stats.Counter
}

// newOutcomeCounters registers both tallies for a tagged outbound. It returns nil
// when there is no stats feature, the tag is empty, or registration is refused.
func newOutcomeCounters(v *core.Instance, tag string) *outcomeCounters {
	if len(tag) == 0 {
		return nil
	}
	f := v.GetFeature(stats.ManagerType())
	if f == nil {
		return nil
	}
	m, ok := f.(stats.Manager)
	if !ok {
		return nil
	}
	succeeded, _ := m.GetOrRegisterCounter("outbound>>>" + tag + ">>>connection>>>succeeded")
	failed, _ := m.GetOrRegisterCounter("outbound>>>" + tag + ">>>connection>>>failed")
	if succeeded == nil || failed == nil {
		return nil
	}
	return &outcomeCounters{succeeded: succeeded, failed: failed}
}

// watch wraps the writer that leads back to the program. The first write that
// carries data counts as a success. On a nil receiver the writer is returned as is.
func (o *outcomeCounters) watch(w buf.Writer) (buf.Writer, *outcome) {
	if o == nil {
		return w, nil
	}
	c := &outcome{counters: o}
	return &answerWriter{Writer: w, outcome: c}, c
}

// outcome follows a single connection through its life.
type outcome struct {
	counters *outcomeCounters
	answered atomic.Bool
	settled  atomic.Bool
}

// end reports how handling finished. A nil err (a benign end) records nothing and leaves
// the outcome open, so a later call with an error can still count a failure. A non-nil err
// is a real failure (the caller has already dropped end-of-stream, closed-pipe and cancel);
// the first one settles the outcome and is tallied only when nothing came back, and every
// later call does nothing. The result tells whether this call counted a failure. A nil
// receiver is fine.
func (c *outcome) end(err error) bool {
	if c == nil || err == nil {
		return false
	}
	if !c.settled.CompareAndSwap(false, true) {
		return false
	}
	if c.answered.Load() {
		return false
	}
	c.counters.failed.Add(1)
	return true
}

type exitOutcomeKey struct{}

// contextWithExitOutcome marks ctx with the outcome of the outermost outbound of a chain.
// A mark that is already there stays: the first outbound to see the connection owns it.
func contextWithExitOutcome(ctx context.Context, c *outcome) context.Context {
	if c == nil || exitOutcomeFrom(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, exitOutcomeKey{}, c)
}

// exitOutcomeFrom returns the outcome of the chain's exit carried by ctx, or nil.
func exitOutcomeFrom(ctx context.Context) *outcome {
	c, _ := ctx.Value(exitOutcomeKey{}).(*outcome)
	return c
}

// isBenignEnd tells endings that are normal life of a connection from real errors.
func isBenignEnd(err error) bool {
	cause := errors.Cause(err)
	return goerrors.Is(cause, io.EOF) || goerrors.Is(cause, io.ErrClosedPipe) || goerrors.Is(cause, context.Canceled)
}

type answerWriter struct {
	buf.Writer
	outcome *outcome
}

func (w *answerWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !mb.IsEmpty() && w.outcome.answered.CompareAndSwap(false, true) {
		w.outcome.counters.succeeded.Add(1)
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *answerWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *answerWriter) Interrupt() {
	common.Interrupt(w.Writer)
}
