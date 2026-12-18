// Package ratelimit is the fork's own token bucket, served at the module path
// github.com/juju/ratelimit. It provides the part of that API which
// github.com/xtls/reality calls (Bucket, NewBucketWithRate and Bucket.Wait),
// under the fork's licence; no code of the original module is in it.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// clock abstracts the time source so tests can control it.
type clock interface {
	now() time.Time
	sleep(d time.Duration)
}

type realClock struct{}

func (realClock) now() time.Time        { return time.Now() }
func (realClock) sleep(d time.Duration) { time.Sleep(d) }

// Bucket is a token bucket that refills continuously. It is safe for
// concurrent use.
type Bucket struct {
	clock    clock
	rate     float64 // tokens per second
	capacity float64

	mu     sync.Mutex
	tokens float64 // negative when callers have borrowed ahead
	mark   time.Time
}

// NewBucketWithRate returns a full bucket that refills at rate tokens per
// second, up to capacity. It panics if rate is not a positive finite number
// or capacity is not positive.
func NewBucketWithRate(rate float64, capacity int64) *Bucket {
	return newBucket(rate, capacity, realClock{})
}

func newBucket(rate float64, capacity int64, c clock) *Bucket {
	if !(rate > 0) || math.IsInf(rate, 0) {
		panic("ratelimit: rate must be a positive finite number")
	}
	if capacity <= 0 {
		panic("ratelimit: capacity must be positive")
	}
	return &Bucket{
		clock:    c,
		rate:     rate,
		capacity: float64(capacity),
		tokens:   float64(capacity),
		mark:     c.now(),
	}
}

// Wait takes count tokens from the bucket and sleeps until they are covered.
// The tokens are taken at once, so concurrent callers queue behind each
// other's debt. A count of zero or less returns immediately.
func (b *Bucket) Wait(count int64) {
	if count <= 0 {
		return
	}
	if d := b.take(count); d > 0 {
		b.clock.sleep(d)
	}
}

// take deducts count tokens and returns how long the caller must sleep.
func (b *Bucket) take(count int64) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock.now()
	if elapsed := now.Sub(b.mark); elapsed > 0 {
		b.tokens = math.Min(b.capacity, b.tokens+float64(elapsed)*b.rate/float64(time.Second))
		b.mark = now
	}

	b.tokens -= float64(count)
	if b.tokens >= 0 {
		return 0
	}
	nanos := math.Ceil(-b.tokens * float64(time.Second) / b.rate)
	if nanos >= float64(math.MaxInt64) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(nanos)
}
