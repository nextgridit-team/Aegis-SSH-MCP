package mcp

import (
	"fmt"
	"time"

	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/limit"
)

// enforceCommandLimits refuses a call over this host's per-minute or
// concurrent command limit for its caller key.  It runs after the caller and
// host checks, so a caller that is not authorized and a host that is not
// configured never create limit state, and before parsing and rule checks, so
// a command the gateway refuses still counts against the caller's budget.
// The caller counts for its configured host alias: a dynamic profile keeps
// one count per profile and caller key, not per caller-supplied target host,
// so a target name cannot create new counters.
func (call *toolCall) enforceCommandLimits() *callOutcome {
	ticket, refusal := call.server.limits.Acquire(limit.Request{
		Host:   call.alias,
		Caller: call.actor,
		Limits: limit.Limits{
			CommandsPerMinute: call.cfg.MaxCommandsPerMinute,
			Concurrent:        call.cfg.MaxConcurrentCommands,
		},
		CommandTimeout: time.Duration(call.cfg.CommandTimeoutSeconds) * time.Second,
	})
	if refusal == nil {
		call.limitTicket = ticket
		return nil
	}

	reason := limitRefusalText(refusal, call.cfg)
	outcome := blockedOutcome(reason, "AEGIS BLOCKED - "+reason)
	return &outcome
}

// releaseLimitTicket frees the running place an accepted call holds.  The
// handler defers it so the place is returned on every exit path: an answer,
// an execution error, a cancellation and a command time limit alike.
func (call *toolCall) releaseLimitTicket() {
	call.limitTicket.Release()
}

// limitRefusalText names the limit the call reached and how long to wait.  It
// is both the audit reason and the answer to the caller.
func limitRefusalText(refusal *limit.Refusal, cfg *config.HostConfig) string {
	if refusal.Limit == limit.PerMinute {
		return fmt.Sprintf(
			"%s limit reached for host %q and caller key: at most %d commands per minute; retry in %s",
			limit.PerMinute,
			cfg.Alias,
			cfg.MaxCommandsPerMinute,
			waitSeconds(refusal.Wait),
		)
	}
	return fmt.Sprintf(
		"%s limit reached for host %q and caller key: at most %d running at the same time; retry in at most %s",
		limit.Concurrent,
		cfg.Alias,
		cfg.MaxConcurrentCommands,
		waitSeconds(refusal.Wait),
	)
}

// waitSeconds renders a wait as whole seconds, rounded up, never below one.
func waitSeconds(wait time.Duration) string {
	seconds := int((wait + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return fmt.Sprintf("%ds", seconds)
}
