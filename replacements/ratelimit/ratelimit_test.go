package ratelimit

import (
	"math"
	"sync"
	"testing"
	"time"
)

// fakeClock reports a time set by the test and records sleeps instead of
// sleeping. onSleep, when set, runs after the sleep has been recorded.
type fakeClock struct {
	mu      sync.Mutex
	current time.Time
	sleeps  []time.Duration
	onSleep func(d time.Duration)
}

func newFakeClock() *fakeClock {
	return &fakeClock{current: time.Unix(1_000_000, 0)}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

func (c *fakeClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current = t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current = c.current.Add(d)
}

func (c *fakeClock) sleep(d time.Duration) {
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	hook := c.onSleep
	c.mu.Unlock()
	if hook != nil {
		hook(d)
	}
}

func (c *fakeClock) recorded() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}

func (c *fakeClock) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sleeps = nil
}

func expectSleeps(t *testing.T, c *fakeClock, want ...time.Duration) {
	t.Helper()
	got := c.recorded()
	if len(got) != len(want) {
		t.Fatalf("sleeps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sleeps = %v, want %v", got, want)
		}
	}
	c.reset()
}

func TestANewBucketIsFull(t *testing.T) {
	c := newFakeClock()
	b := newBucket(10, 100, c)
	b.Wait(100)
	expectSleeps(t, c)
}

func TestWaitSleepsForTheMissingTokens(t *testing.T) {
	c := newFakeClock()
	b := newBucket(10, 100, c)
	b.Wait(100)
	b.Wait(50)
	expectSleeps(t, c, 5*time.Second)
}

func TestRefillIsContinuous(t *testing.T) {
	c := newFakeClock()
	b := newBucket(10, 100, c)
	b.Wait(100)
	c.advance(2500 * time.Millisecond)
	b.Wait(25)
	expectSleeps(t, c)
	b.Wait(1)
	expectSleeps(t, c, 100*time.Millisecond)
}

func TestTokensRefillUpToTheCapacityOnly(t *testing.T) {
	c := newFakeClock()
	b := newBucket(10, 100, c)
	b.Wait(100)
	c.advance(1000 * time.Second)
	b.Wait(100)
	expectSleeps(t, c)
	b.Wait(10)
	expectSleeps(t, c, time.Second)
}

func TestAWaitLargerThanTheCapacityWaitsForItAll(t *testing.T) {
	c := newFakeClock()
	b := newBucket(10, 100, c)
	b.Wait(300)
	expectSleeps(t, c, 20*time.Second)
}

func TestWaitOfZeroOrLessDoesNotSleep(t *testing.T) {
	c := newFakeClock()
	b := newBucket(10, 100, c)
	b.Wait(0)
	b.Wait(-5)
	expectSleeps(t, c)
	b.Wait(100)
	expectSleeps(t, c)
}

func TestTimeThatRunsBackwardsAddsNoTokens(t *testing.T) {
	c := newFakeClock()
	start := c.now()
	b := newBucket(10, 100, c)
	b.Wait(100)

	c.set(start.Add(-10 * time.Second))
	b.Wait(1)
	expectSleeps(t, c, 100*time.Millisecond)

	// The mark stayed at the start, so one second later ten tokens arrive.
	c.set(start.Add(time.Second))
	b.Wait(10)
	expectSleeps(t, c, 100*time.Millisecond)
}

func TestASleepingWaiterDoesNotHoldTheBucket(t *testing.T) {
	c := newFakeClock()
	b := newBucket(1000, 10, c)

	aAsleep := make(chan struct{})
	releaseA := make(chan struct{})
	bAsleep := make(chan struct{})
	c.onSleep = func(d time.Duration) {
		switch d {
		case 10 * time.Millisecond:
			close(aAsleep)
			<-releaseA
		case 20 * time.Millisecond:
			close(bAsleep)
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		b.Wait(20)
	}()
	select {
	case <-aAsleep:
	case <-time.After(5 * time.Second):
		close(releaseA)
		t.Fatal("the first waiter never went to sleep")
	}
	go func() {
		defer wg.Done()
		b.Wait(10)
	}()
	select {
	case <-bAsleep:
	case <-time.After(5 * time.Second):
		close(releaseA)
		t.Fatal("the second waiter was held back by the sleeping one")
	}
	close(releaseA)
	wg.Wait()
}

func TestAWaitBeyondTheLongestDurationSleepsTheLongest(t *testing.T) {
	c := newFakeClock()
	b := newBucket(1, 1, c)
	b.Wait(math.MaxInt64)
	expectSleeps(t, c, time.Duration(math.MaxInt64))
}

func TestConcurrentWaitsShareTheBucket(t *testing.T) {
	c := newFakeClock()
	b := newBucket(1000, 10, c)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.Wait(10)
		}()
	}
	wg.Wait()

	got := map[time.Duration]int{}
	for _, d := range c.recorded() {
		got[d]++
	}
	if len(got) != 7 {
		t.Fatalf("sleeps = %v, want seven distinct values", c.recorded())
	}
	for i := 1; i <= 7; i++ {
		if got[time.Duration(i)*10*time.Millisecond] != 1 {
			t.Fatalf("sleeps = %v, want one each of 10..70 ms", c.recorded())
		}
	}
}

func TestNonPositiveOrNonFiniteRateOrCapacityPanics(t *testing.T) {
	cases := []struct {
		name     string
		rate     float64
		capacity int64
	}{
		{"zero rate", 0, 1},
		{"negative rate", -1, 1},
		{"infinite rate", math.Inf(1), 1},
		{"NaN rate", math.NaN(), 1},
		{"zero capacity", 1, 0},
		{"negative capacity", 1, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("expected a panic")
				}
			}()
			NewBucketWithRate(tc.rate, tc.capacity)
		})
	}
}

func TestTheRealClockPaces(t *testing.T) {
	b := NewBucketWithRate(1000, 100)
	b.Wait(100)
	start := time.Now()
	b.Wait(200)
	elapsed := time.Since(start)
	if elapsed < 190*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("Wait(200) took %v, want between 190ms and 5s", elapsed)
	}
}
