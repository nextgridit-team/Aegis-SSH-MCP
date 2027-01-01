package limit

import (
	"testing"
	"time"
)

// fakeClock is a manually advanced clock so the rolling window can be tested
// without waiting a real minute.
type fakeClock struct {
	at time.Time
}

func (c *fakeClock) now() time.Time { return c.at }

func (c *fakeClock) advance(d time.Duration) { c.at = c.at.Add(d) }

func newFakeClock() *fakeClock {
	return &fakeClock{at: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func alphaRequest(perMinute, concurrent int) Request {
	return Request{
		Host:           "alpha-host",
		Caller:         "key:0123456789ab",
		Limits:         Limits{CommandsPerMinute: perMinute, Concurrent: concurrent},
		CommandTimeout: 30 * time.Second,
	}
}

func TestPerMinuteLimitRefusesWithWaitAndRecovers(t *testing.T) {
	clock := newFakeClock()
	g := NewGuard(clock.now)
	req := alphaRequest(3, 2)

	for i := 0; i < 3; i++ {
		ticket, refusal := g.Acquire(req)
		if refusal != nil {
			t.Fatalf("attempt %d was refused: %+v", i+1, refusal)
		}
		ticket.Release()
	}

	ticket, refusal := g.Acquire(req)
	if ticket != nil || refusal == nil {
		t.Fatalf("fourth attempt in the minute: ticket=%v refusal=%v, want a refusal", ticket, refusal)
	}
	if refusal.Limit != PerMinute {
		t.Fatalf("refusal limit = %q, want %q", refusal.Limit, PerMinute)
	}
	if refusal.Wait != time.Minute {
		t.Fatalf("refusal wait = %s, want 1m", refusal.Wait)
	}

	clock.advance(59 * time.Second)
	if _, refusal = g.Acquire(req); refusal == nil || refusal.Limit != PerMinute || refusal.Wait != time.Second {
		t.Fatalf("refusal one second before the window frees = %+v, want %s with 1s wait", refusal, PerMinute)
	}

	clock.advance(time.Second)
	ticket, refusal = g.Acquire(req)
	if refusal != nil {
		t.Fatalf("attempt after the window freed was refused: %+v", refusal)
	}
	ticket.Release()
}

func TestReleaseFreesOnePlaceAndIsIdempotent(t *testing.T) {
	clock := newFakeClock()
	g := NewGuard(clock.now)
	req := alphaRequest(10, 1)

	first, refusal := g.Acquire(req)
	if refusal != nil {
		t.Fatalf("first attempt refused: %+v", refusal)
	}

	ticket, refusal := g.Acquire(req)
	if ticket != nil || refusal == nil || refusal.Limit != Concurrent {
		t.Fatalf("second concurrent attempt = (%v, %+v), want a %s refusal", ticket, refusal, Concurrent)
	}
	if refusal.Wait != 30*time.Second {
		t.Fatalf("concurrency wait = %s, want 30s", refusal.Wait)
	}

	first.Release()
	first.Release()

	second, refusal := g.Acquire(req)
	if refusal != nil {
		t.Fatalf("attempt after release was refused: %+v", refusal)
	}

	ticket, refusal = g.Acquire(req)
	if ticket != nil || refusal == nil || refusal.Limit != Concurrent {
		t.Fatalf("double release freed a second place: ticket=%v refusal=%+v", ticket, refusal)
	}
	second.Release()
}

func TestConcurrencyRefusalStillCountsTowardTheMinuteBudget(t *testing.T) {
	clock := newFakeClock()
	g := NewGuard(clock.now)
	req := alphaRequest(2, 1)

	first, refusal := g.Acquire(req)
	if refusal != nil {
		t.Fatalf("first attempt refused: %+v", refusal)
	}

	ticket, refusal := g.Acquire(req)
	if ticket != nil || refusal == nil || refusal.Limit != Concurrent {
		t.Fatalf("second concurrent attempt = (%v, %+v), want a %s refusal", ticket, refusal, Concurrent)
	}

	first.Release()

	ticket, refusal = g.Acquire(req)
	if ticket != nil || refusal == nil || refusal.Limit != PerMinute {
		t.Fatalf("attempt after a concurrency refusal = (%v, %+v), want a %s refusal", ticket, refusal, PerMinute)
	}
	if refusal.Wait != time.Minute {
		t.Fatalf("per-minute wait after a concurrency refusal = %s, want 1m", refusal.Wait)
	}

	clock.advance(time.Minute)
	ticket, refusal = g.Acquire(req)
	if refusal != nil {
		t.Fatalf("attempt after the window freed was refused: %+v", refusal)
	}
	ticket.Release()
}

func TestConcurrencyWaitReportsTheLongestRemainingDeadline(t *testing.T) {
	clock := newFakeClock()
	g := NewGuard(clock.now)

	shortReq := alphaRequest(10, 2)
	shortReq.CommandTimeout = 10 * time.Second
	short, refusal := g.Acquire(shortReq)
	if refusal != nil {
		t.Fatalf("short attempt refused: %+v", refusal)
	}
	longReq := alphaRequest(10, 2)
	longReq.CommandTimeout = 40 * time.Second
	long, refusal := g.Acquire(longReq)
	if refusal != nil {
		t.Fatalf("long attempt refused: %+v", refusal)
	}

	clock.advance(5 * time.Second)
	ticket, refusal := g.Acquire(alphaRequest(10, 2))
	if ticket != nil || refusal == nil || refusal.Limit != Concurrent {
		t.Fatalf("third concurrent attempt = (%v, %+v), want a %s refusal", ticket, refusal, Concurrent)
	}
	if refusal.Wait != 35*time.Second {
		t.Fatalf("concurrency wait = %s, want 35s", refusal.Wait)
	}
	short.Release()
	long.Release()
}

func TestExpiredIdleBucketsAreDropped(t *testing.T) {
	clock := newFakeClock()
	g := NewGuard(clock.now)

	ticket, refusal := g.Acquire(alphaRequest(5, 1))
	if refusal != nil {
		t.Fatalf("attempt refused: %+v", refusal)
	}
	if got := g.Tracked(); got != 1 {
		t.Fatalf("tracked buckets after one attempt = %d, want 1", got)
	}

	ticket.Release()
	clock.advance(time.Minute)
	other := alphaRequest(5, 1)
	other.Host = "beta-host"
	otherTicket, refusal := g.Acquire(other)
	if refusal != nil {
		t.Fatalf("beta attempt refused: %+v", refusal)
	}
	if got := g.Tracked(); got != 1 {
		t.Fatalf("tracked buckets after the idle bucket expired = %d, want 1", got)
	}

	clock.advance(time.Minute)
	otherTicket.Release()
	if got := g.Tracked(); got != 0 {
		t.Fatalf("tracked buckets after the last bucket went idle = %d, want 0", got)
	}
}

func TestCallersAndHostsDoNotShareLimitState(t *testing.T) {
	clock := newFakeClock()
	g := NewGuard(clock.now)

	alpha, refusal := g.Acquire(alphaRequest(1, 1))
	if refusal != nil {
		t.Fatalf("alpha attempt refused: %+v", refusal)
	}
	alpha.Release()

	if _, refusal := g.Acquire(alphaRequest(1, 1)); refusal == nil || refusal.Limit != PerMinute {
		t.Fatalf("second alpha attempt was not refused: %+v", refusal)
	}

	otherCaller := alphaRequest(1, 1)
	otherCaller.Caller = "key:fedcba987654"
	callerTicket, refusal := g.Acquire(otherCaller)
	if refusal != nil {
		t.Fatalf("second caller on the same host was refused: %+v", refusal)
	}
	callerTicket.Release()

	otherHost := alphaRequest(1, 1)
	otherHost.Host = "beta-host"
	hostTicket, refusal := g.Acquire(otherHost)
	if refusal != nil {
		t.Fatalf("same caller on another host was refused: %+v", refusal)
	}
	hostTicket.Release()

	if got := g.Tracked(); got != 3 {
		t.Fatalf("tracked buckets = %d, want 3", got)
	}
}

func TestNonPositiveLimitsRefuseInDoubt(t *testing.T) {
	clock := newFakeClock()
	g := NewGuard(clock.now)

	if ticket, refusal := g.Acquire(alphaRequest(0, 2)); ticket != nil || refusal == nil || refusal.Limit != PerMinute {
		t.Fatalf("zero per-minute limit = (%v, %+v), want a %s refusal", ticket, refusal, PerMinute)
	}
	if ticket, refusal := g.Acquire(alphaRequest(2, 0)); ticket != nil || refusal == nil || refusal.Limit != Concurrent {
		t.Fatalf("zero concurrency limit = (%v, %+v), want a %s refusal", ticket, refusal, Concurrent)
	}
	if got := g.Tracked(); got != 0 {
		t.Fatalf("a refused configuration created %d buckets, want 0", got)
	}
}

func TestDefaultClockIsTheWallClock(t *testing.T) {
	g := NewGuard(nil)
	ticket, refusal := g.Acquire(alphaRequest(1, 1))
	if refusal != nil {
		t.Fatalf("attempt with the default clock refused: %+v", refusal)
	}
	ticket.Release()
}
