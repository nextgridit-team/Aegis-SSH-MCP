package mcp

import (
	"sync"
	"time"

	"aegis-ssh-mcp/internal/audit"
)

// The refusal recorder bounds how many audit records one caller's refused
// calls can add for one configured host in a window.  A refused call opens no
// SSH session and spends no command budget, so without a bound a caller that
// repeats refused calls can write one audit record per request.
//
// The first maxIndividualRefusals refusals for one caller and host in a
// window are recorded exactly as before.  Later refusals in the same window
// are not recorded one by one: they are counted, and a summary record is
// written each time the count held back reaches 1, 2, 4, 8 and so on, carrying
// in "repeated" how many refused calls it counts.  So every refused call is
// represented by either its own record or a summary count, while the number
// of summary records grows with the logarithm of the refused calls instead of
// with the calls themselves.  When the window ends, or the server stops, any
// count still held back is written as one summary record.
const (
	refusalWindow         = time.Minute
	maxIndividualRefusals = 10
	// refusalSummaryReason is the audit reason on a summary record.  It names
	// no refused call's own reason, because a summary can count refusals
	// refused for different reasons.
	refusalSummaryReason = "refused calls counted without an individual record"
)

// refusalKey names whose refused calls a counting state belongs to: one
// caller actor (derived from the bearer token, or "local-stdio") and one
// configured host alias.
type refusalKey struct {
	actor string
	host  string
}

// refusalState is the refusal counting state of one key inside one window.
type refusalState struct {
	windowStart time.Time
	// individual is the number of refusal records written in full this window.
	individual int
	// pending is the number of refused calls held back since the last summary
	// record.
	pending int
	// threshold is the pending count that writes the next summary record.  It
	// starts at 1 and doubles after each summary record.
	threshold int
	// check marks that every pending refused call came from the command-check
	// tool, so the summary record carries "check": true.
	check bool
}

// refusalRecorder writes audit entries and bounds the refusal records one
// caller can add for one configured host.  It keeps its counting state for
// the lifetime of the server, across configuration reloads, and is safe for
// concurrent use.
type refusalRecorder struct {
	now func() time.Time

	mu        sync.Mutex
	states    map[refusalKey]*refusalState
	lastSweep time.Time
}

// newRefusalRecorder returns a refusalRecorder that reads the clock from now.
// A nil now uses the wall clock.
func newRefusalRecorder(now func() time.Time) *refusalRecorder {
	if now == nil {
		now = time.Now
	}
	return &refusalRecorder{now: now, states: make(map[refusalKey]*refusalState)}
}

// Log writes one call's audit entry to logger.  An entry that is not a
// refusal, and a rule request record identified by its request ID, is written
// as it is.  A refusal is written in full while the
// caller's window budget for its configured host lasts; later refusals in the
// same window are counted and written as summary records.  A nil logger
// writes nothing.
func (r *refusalRecorder) Log(logger *audit.Logger, entry audit.Entry) {
	if logger == nil {
		return
	}
	if entry.Decision != "FAIL" || entry.RequestID != "" {
		logger.Log(entry)
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	r.sweepLocked(logger, now)
	key := refusalKey{actor: entry.Actor, host: entry.ConfiguredHost}
	state := r.stateLocked(logger, now, key)

	if state.individual < maxIndividualRefusals {
		state.individual++
		logger.Log(entry)
		return
	}

	if state.pending == 0 {
		state.check = entry.Check
	} else {
		state.check = state.check && entry.Check
	}
	state.pending++
	if state.pending >= state.threshold {
		r.writeSummaryLocked(logger, key, state)
		state.threshold *= 2
	}
}

// Flush writes every count still held back as a summary record, so no counted
// refusal is left out of the audit log.  The server calls it when it stops.
func (r *refusalRecorder) Flush(logger *audit.Logger) {
	if logger == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for key, state := range r.states {
		if state.pending > 0 {
			r.writeSummaryLocked(logger, key, state)
		}
	}
}

// stateLocked returns the counting state of key for the window at now,
// starting a new window when the previous one has ended.  The caller holds
// r.mu.
func (r *refusalRecorder) stateLocked(logger *audit.Logger, now time.Time, key refusalKey) *refusalState {
	state := r.states[key]
	switch {
	case state == nil:
		state = &refusalState{windowStart: now, threshold: 1}
		r.states[key] = state
	case now.Sub(state.windowStart) >= refusalWindow:
		if state.pending > 0 {
			r.writeSummaryLocked(logger, key, state)
		}
		*state = refusalState{windowStart: now, threshold: 1}
	}
	return state
}

// sweepLocked drops the counting state of keys whose window has ended,
// writing any count still held back, so the state stays as small as the
// callers active in the current window.  It runs at most once per window.
// The caller holds r.mu.
func (r *refusalRecorder) sweepLocked(logger *audit.Logger, now time.Time) {
	if now.Sub(r.lastSweep) < refusalWindow {
		return
	}
	r.lastSweep = now
	for key, state := range r.states {
		if now.Sub(state.windowStart) < refusalWindow {
			continue
		}
		if state.pending > 0 {
			r.writeSummaryLocked(logger, key, state)
		}
		delete(r.states, key)
	}
}

// writeSummaryLocked writes one summary record for key and empties the count
// it stands for.  The caller holds r.mu.
func (r *refusalRecorder) writeSummaryLocked(logger *audit.Logger, key refusalKey, state *refusalState) {
	logger.Log(audit.Entry{
		Actor:          key.actor,
		ConfiguredHost: key.host,
		OperationClass: "unclassified",
		Decision:       "FAIL",
		Check:          state.check,
		Reason:         refusalSummaryReason,
		Repeated:       state.pending,
	})
	state.pending = 0
}
