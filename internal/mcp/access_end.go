package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

// keyGrant binds a bearer token to the one host config that owns it and to
// the optional end configured for that key.  The zero end means the key has
// no end of its own.
type keyGrant struct {
	alias string
	end   time.Time
}

// formatAccessEnd renders an end instant in UTC for answers and audit records.
func formatAccessEnd(end time.Time) string {
	return end.UTC().Format(time.RFC3339Nano)
}

// hostEndedReason is the text of a refusal caused by the host entry's end.
func hostEndedReason(end time.Time) string {
	return "host entry ended at " + formatAccessEnd(end)
}

// keyEndedReason is the text of a refusal caused by the caller key's end.  It
// names no key value, only the end instant.
func keyEndedReason(end time.Time) string {
	return "caller key ended at " + formatAccessEnd(end)
}

// clock reads the time used for access end decisions.  Production sets time.Now
// when the server is built; tests replace the clock through setClock with one
// they control.  The field is read under the server lock so a test clock can
// be swapped while the watcher runs.
func (a *AegisServer) clock() time.Time {
	a.mu.RLock()
	now := a.now
	a.mu.RUnlock()
	if now == nil {
		return time.Now()
	}
	return now()
}

// setClock replaces the clock used for access end decisions.  A nil function
// restores the wall clock.
func (a *AegisServer) setClock(now func() time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.now = now
}

// tokenFromContext returns the bearer token the request was authenticated
// with, or an empty string for a local stdio call.
func tokenFromContext(ctx context.Context) string {
	access, ok := accessFromContext(ctx)
	if !ok {
		return ""
	}
	return access.Token
}

// activeHostEnd returns the end configured for the host entry at alias.
func (a *AegisServer) activeHostEnd(alias string) (time.Time, bool) {
	a.mu.RLock()
	cfg := a.configs[alias]
	a.mu.RUnlock()
	if cfg == nil {
		return time.Time{}, false
	}
	return cfg.HostEnd()
}

// keyEndForToken returns the configured end of token when the token belongs
// to alias.  A token that is not configured, or that belongs to another host,
// has no end here: the authorization check refuses it on its own.
func (a *AegisServer) keyEndForToken(token, alias string) (time.Time, bool) {
	if token == "" {
		return time.Time{}, false
	}
	a.mu.RLock()
	grant, ok := a.keyGrants[token]
	a.mu.RUnlock()
	if !ok || grant.alias != alias || grant.end.IsZero() {
		return time.Time{}, false
	}
	return grant.end, true
}

// accessEndReason reports whether the access for alias and token has ended at
// the server clock, and the reason that names the end.  The end is inclusive:
// at the instant of the end the access has ended.  Both ends are read from
// the live config on every call, so an end takes effect without a restart or
// a reload, and the clock is read on every call, so a clock set back before
// the end allows the call again.
func (a *AegisServer) accessEndReason(alias, token string) (string, bool) {
	now := a.clock()
	if end, ok := a.activeHostEnd(alias); ok && !now.Before(end) {
		return hostEndedReason(end), true
	}
	if end, ok := a.keyEndForToken(token, alias); ok && !now.Before(end) {
		return keyEndedReason(end), true
	}
	return "", false
}

// refuseEndedHTTPAccess writes the refusal audit record and returns the
// refusal reason when the host entry or the bearer token's key has ended.  The
// HTTP layer answers the returned error as 401 with the same text.
func (a *AegisServer) refuseEndedHTTPAccess(alias, token string) error {
	reason, ended := a.accessEndReason(alias, token)
	if !ended {
		return nil
	}
	a.refusals.Log(a.logger, audit.Entry{
		Actor:          audit.ActorID(token),
		ConfiguredHost: alias,
		OperationClass: "unclassified",
		Decision:       "FAIL",
		Reason:         reason,
	})
	return errors.New(reason)
}

// rejectEndedAccess stops a call whose host entry or caller key has ended.
// The caller gets the same refusal text as the HTTP layer, or the stealth fake
// response when stealth_mode hides the refusal; the audit record names the
// reason either way.
func (call *toolCall) rejectEndedAccess() *callOutcome {
	if call.cfg == nil {
		return nil
	}
	hostEnd, hasHostEnd := call.cfg.HostEnd()
	keyEnd, hasKeyEnd := call.server.keyEndForToken(tokenFromContext(call.ctx), call.alias)
	now := call.server.clock()
	if hasHostEnd && !now.Before(hostEnd) {
		return call.endedAccessOutcome(hostEndedReason(hostEnd))
	}
	if hasKeyEnd && !now.Before(keyEnd) {
		return call.endedAccessOutcome(keyEndedReason(keyEnd))
	}
	call.accessEnd, call.accessEndReason = earliestAccessEnd(hostEnd, keyEnd)
	return nil
}

// stoppedCommandAnswer is the answer for a command that was stopped because
// the access ended while it ran.  Without stealth_mode it names the stop and
// its reason; a host with stealth_mode on receives the same fake response as a
// blocked command, so the stop keeps hiding the end.  The audit record names
// the real reason either way.
func stoppedCommandAnswer(cfg *config.HostConfig, reason string) *mcp.CallToolResult {
	if cfg.StealthMode {
		return stealthFakeAnswer(cfg)
	}
	return mcp.NewToolResultError("command stopped: " + reason)
}

// endedAccessOutcome is the refusal of a call whose access has ended.
func (call *toolCall) endedAccessOutcome(reason string) *callOutcome {
	return &callOutcome{
		result: refusalAnswer(call.cfg, reason),
		entry: audit.Entry{
			OperationClass: "unclassified",
			Decision:       "FAIL",
			Reason:         reason,
			StealthMode:    call.cfg.StealthMode,
		},
	}
}

// earliestAccessEnd returns the earliest end that applies to a call and its
// reason text.  An unset end is the zero time.  Both zero means no end.
func earliestAccessEnd(hostEnd, keyEnd time.Time) (time.Time, string) {
	switch {
	case hostEnd.IsZero():
		if keyEnd.IsZero() {
			return time.Time{}, ""
		}
		return keyEnd, keyEndedReason(keyEnd)
	case keyEnd.IsZero(), !keyEnd.Before(hostEnd):
		return hostEnd, hostEndedReason(hostEnd)
	default:
		return keyEnd, keyEndedReason(keyEnd)
	}
}

// executionContext bounds the command with the earliest access end that
// applies to the call, so a command running when the end arrives is stopped
// the same way as at its time limit: the connection is closed.  An end that
// has already arrived cancels at once instead of letting the command run.
// parent carries the caller's context and any request-scoped values the
// caller set on it.
func (call *toolCall) executionContext(parent context.Context) (context.Context, context.CancelFunc) {
	if call.accessEnd.IsZero() {
		return parent, func() {}
	}
	remaining := call.accessEnd.Sub(call.server.clock())
	if remaining <= 0 {
		expired, cancel := context.WithCancel(parent)
		cancel()
		return expired, cancel
	}
	return context.WithTimeout(parent, remaining)
}

// stoppedAtAccessEnd reports whether a failed command was stopped because the
// access end passed while it was running, and the reason naming that end.  A
// caller cancellation keeps its own record, and an end that is still ahead is
// not the cause.
func (call *toolCall) stoppedAtAccessEnd() (string, bool) {
	if call.accessEnd.IsZero() || call.ctx.Err() != nil {
		return "", false
	}
	if call.server.clock().Before(call.accessEnd) {
		return "", false
	}
	return call.accessEndReason, true
}
