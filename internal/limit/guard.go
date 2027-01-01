// Package limit bounds how many commands one caller may send to one host.
//
// A Guard keeps, for each host and caller pair, the commands sent in a
// rolling minute and the commands running at the moment.  Every attempt the
// gateway accepts is recorded before the command is parsed or checked against
// the rule profile, so a command the gateway refuses later still spends the
// caller's budget.  An attempt over a limit is refused at once and never
// waits, and the refusal names the limit and how long to wait.  An attempt
// refused for the per-minute limit is not recorded at all; an attempt refused
// for the concurrent limit is recorded in the per-minute window before the
// running places are checked, so it still counts toward the minute budget and
// takes no running place.  State is kept only for pairs the
// caller has already been authorized for, so unknown callers and host names
// cannot make the guard grow.
package limit

import (
	"sync"
	"time"
)

// Limit names reported on a refusal.  They match the host config field names.
const (
	PerMinute  = "max_commands_per_minute"
	Concurrent = "max_concurrent_commands"
)

// window is the length of the rolling minute of the per-minute limit.
const window = time.Minute

// Limits are the two bounds configured for one host.
type Limits struct {
	// CommandsPerMinute is the number of attempts allowed in a rolling minute.
	CommandsPerMinute int
	// Concurrent is the number of commands allowed to run at the same time.
	Concurrent int
}

// Request is one attempt to run a command on a host for a caller.
type Request struct {
	Host   string
	Caller string
	Limits Limits
	// CommandTimeout bounds how long the accepted command may run.  It sizes
	// the wait reported when an attempt is refused for the concurrency limit.
	CommandTimeout time.Duration
}

// Refusal says which limit stopped an attempt and how long to wait.
type Refusal struct {
	// Limit is PerMinute or Concurrent.
	Limit string
	// Wait is how long until a place frees up.  For the concurrency limit it
	// is an upper bound taken from the running commands' time limits.
	Wait time.Duration
}

// Ticket holds one running place.  The caller must Release it when the
// command ends, on every path, including an error, a cancellation and a time
// limit.  Release is idempotent and safe to call on a nil Ticket.
type Ticket struct {
	guard    *Guard
	bucket   *bucket
	deadline time.Time
	released bool
}

type pair struct {
	host   string
	caller string
}

type bucket struct {
	key pair
	// attempts holds the admitted attempt times inside the rolling minute,
	// oldest first.
	attempts []time.Time
	slots    []*Ticket
}

// Guard is the limit state of one gateway process.  It is safe for concurrent
// use and survives a configuration reload: the server keeps one Guard for its
// lifetime and only the limits passed with each Request change.
type Guard struct {
	now func() time.Time

	mu        sync.Mutex
	buckets   map[pair]*bucket
	lastSweep time.Time
}

// NewGuard returns a Guard that reads the clock from now.  A nil now uses the
// wall clock.
func NewGuard(now func() time.Time) *Guard {
	if now == nil {
		now = time.Now
	}
	return &Guard{now: now, buckets: make(map[pair]*bucket)}
}

// Acquire decides one attempt.  On success it returns the Ticket that holds
// the running place and a nil refusal; the caller must Release the Ticket.
// Otherwise it returns a nil Ticket and the Refusal that ends the attempt.
func (g *Guard) Acquire(req Request) (*Ticket, *Refusal) {
	if req.Limits.CommandsPerMinute <= 0 {
		return nil, &Refusal{Limit: PerMinute}
	}
	if req.Limits.Concurrent <= 0 {
		return nil, &Refusal{Limit: Concurrent}
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	g.sweepLocked(now)

	key := pair{host: req.Host, caller: req.Caller}
	b := g.buckets[key]
	if b == nil {
		b = &bucket{key: key}
		g.buckets[key] = b
	}
	b.attempts = prune(b.attempts, now)

	if len(b.attempts) >= req.Limits.CommandsPerMinute {
		return nil, &Refusal{Limit: PerMinute, Wait: b.attempts[0].Add(window).Sub(now)}
	}
	b.attempts = append(b.attempts, now)

	if len(b.slots) >= req.Limits.Concurrent {
		return nil, &Refusal{Limit: Concurrent, Wait: longestDeadline(b.slots).Sub(now)}
	}

	ticket := &Ticket{guard: g, bucket: b, deadline: now.Add(req.CommandTimeout)}
	b.slots = append(b.slots, ticket)
	return ticket, nil
}

// Release frees the running place the Ticket holds.  It is idempotent and
// does nothing on a nil Ticket.
func (t *Ticket) Release() {
	if t == nil {
		return
	}
	g := t.guard
	g.mu.Lock()
	defer g.mu.Unlock()

	if t.released {
		return
	}
	t.released = true

	b := t.bucket
	for i, slot := range b.slots {
		if slot == t {
			b.slots = append(b.slots[:i], b.slots[i+1:]...)
			break
		}
	}
	if len(b.slots) == 0 && len(prune(b.attempts, g.now())) == 0 {
		delete(g.buckets, b.key)
	}
}

// Tracked reports how many host and caller pairs the Guard holds state for.
// It is used by tests and diagnostics to show that unknown callers and hosts
// do not make the guard grow.
func (g *Guard) Tracked() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.buckets)
}

// sweepLocked drops buckets that hold no running command and no attempt inside
// the rolling minute.  It runs at most once per window so the cost is spread
// over the requests instead of paid by each one.  The caller holds g.mu.
func (g *Guard) sweepLocked(now time.Time) {
	if now.Sub(g.lastSweep) < window {
		return
	}
	g.lastSweep = now
	for p, b := range g.buckets {
		if len(b.slots) == 0 && len(prune(b.attempts, now)) == 0 {
			delete(g.buckets, p)
		}
	}
}

// prune returns the attempts that are still inside the rolling minute at now.
func prune(attempts []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-window)
	kept := 0
	for kept < len(attempts) && !attempts[kept].After(cutoff) {
		kept++
	}
	return attempts[kept:]
}

func longestDeadline(slots []*Ticket) time.Time {
	latest := slots[0].deadline
	for _, slot := range slots[1:] {
		if slot.deadline.After(latest) {
			latest = slot.deadline
		}
	}
	return latest
}
