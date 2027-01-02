// Package audit provides structured JSON logging for every command attempt
// that passes through the Aegis security filter.  All log output goes to
// stderr so that stdout remains uncontaminated for the MCP stdio transport.
//
// The record is deliberately minimal.  It identifies who asked (a stable
// actor label derived from the caller credential), which configured host was
// addressed, the operation class, the decision, how long it took and a
// per-request correlation ID.  Command arguments and command output are not
// stored by default: they can contain credentials, private data or response
// content that must not end up in a log aggregator.  A host config can opt in
// to the cleaned command text with log_commands; command output is still never
// stored.
package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Entry is the canonical audit record.  Request-scoped entries always carry a
// correlation ID, an actor label, the configured host alias and an operation
// class.  System entries describe gateway lifecycle events.
type Entry struct {
	Timestamp     string `json:"timestamp"`
	CorrelationID string `json:"correlation_id,omitempty"`
	// Actor is a non-reversible label for the caller credential.  It is
	// "local-stdio" for the stdio transport and a short SHA256 prefix of the
	// bearer token for the SSE transport.  The token itself is never logged.
	Actor string `json:"actor"`
	// ConfiguredHost is the alias of the host config that served the call,
	// never the caller-supplied target argument.
	ConfiguredHost string `json:"configured_host,omitempty"`
	// OperationClass is the validated executable name (for example "uptime")
	// when the rule profile accepted the executable, or "unclassified" when
	// the request could not be parsed or the executable was not accepted.
	OperationClass string `json:"operation_class"`
	// Decision is one of: PASS | FAIL | ERROR | CANCELLED | SYSTEM.
	Decision string `json:"decision"`
	// Check is true when the record describes a command check: a call that
	// only asked whether a command would be allowed and never ran it.  For a
	// check record Decision is PASS when the command would be allowed and
	// FAIL when it would be refused.
	Check bool `json:"check,omitempty"`
	// Reason is a short, non-sensitive explanation for a non-PASS decision.
	Reason string `json:"reason,omitempty"`
	// AgentReason is the caller-supplied claim explaining why the command was
	// sent.  It is untrusted text sanitized to one line of at most 300
	// characters and never influences a decision.
	AgentReason string `json:"agent_reason,omitempty"`
	// Command is the command text for this attempt when the host enables
	// log_commands.  It holds the normalized text that was checked or sent
	// when the command parsed, and the cleaned received text otherwise.  It
	// is omitted while log_commands is off.
	Command string `json:"command,omitempty"`
	// TargetHost is the caller-requested target host of a dynamic profile
	// while log_commands is on.  It is never set for a fixed host config.
	TargetHost string `json:"target_host,omitempty"`
	// ExitCode is the remote command exit status for executed commands.
	ExitCode   int   `json:"exit_code,omitempty"`
	DurationMs int64 `json:"duration_ms"`

	// RequestIDDelivery is present on a PASS record for a host config that
	// sets send_request_id: "accepted" when the server accepted the
	// AEGIS_REQ environment variable carrying the call's request ID, or
	// "refused" when it did not.  It is omitted when the request ID was
	// not sent.
	RequestIDDelivery string `json:"request_id_delivery,omitempty"`

	// StealthMode is true when the Aegis filter returned a honeypot response
	// instead of a real error.
	StealthMode bool `json:"stealth_mode,omitempty"`
	// Repeated is set on a summary record that counts refused calls written
	// without an individual record, and holds how many refused calls the
	// record stands for.  It is omitted on every other record.
	Repeated int `json:"repeated,omitempty"`
	// RuleRequest is true on a record for a rule request filed through the
	// per-host request tool.
	RuleRequest bool `json:"rule_request,omitempty"`
	// RequestID is the random identifier of a filed rule request.
	RequestID string `json:"request_id,omitempty"`
	// RequestedCommand is the normalized command text a rule request asks to
	// allow.  It is written on rule request records only.
	RequestedCommand string `json:"requested_command,omitempty"`
	// DerivedRule is the anchored allow-list pattern the gateway derived for
	// a rule request, or the rule the operator decided on for an approval or
	// denial record.
	DerivedRule string `json:"derived_rule,omitempty"`
	// RuleDecision is "approved" or "denied" on an operator's decision record
	// for a pending rule request.  It is omitted on every other record.
	RuleDecision string `json:"rule_decision,omitempty"`
	// ApprovedRule is the rule written to the profile when the operator
	// changed it from the derived rule.  It is omitted when the rule written
	// is the derived rule or on any other record.
	ApprovedRule string `json:"approved_rule,omitempty"`
}

// Logger serialises audit entries as newline-delimited JSON to a writer
// (default: os.Stderr).  All writes are serialised under a mutex so it is
// safe to call Log from concurrent Goroutines.  An optional Forwarder
// receives a copy of every record after the local line has been written.
type Logger struct {
	mu      sync.Mutex
	out     io.Writer
	forward *Forwarder
}

// New returns a Logger that writes to stderr.
func New() *Logger {
	return &Logger{out: os.Stderr}
}

// NewWithWriter returns a Logger that writes to w.  Used by tests and by
// embedders that already own a log sink.
func NewWithWriter(w io.Writer) *Logger {
	return &Logger{out: w}
}

// NewWithFile returns a Logger that appends to the file at path (creates it
// if absent).  Useful when running outside Docker and stderr is noisy.
func NewWithFile(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log file %s: %w", path, err)
	}
	return &Logger{out: f}, nil
}

// AttachForwarder sends a copy of every audit record written through this
// logger to f.  The local line is always written first and the forwarded
// record carries the same JSON bytes.
func (l *Logger) AttachForwarder(f *Forwarder) {
	if f == nil {
		return
	}
	f.setReporter(l.logLocal)
	l.mu.Lock()
	l.forward = f
	l.mu.Unlock()
	f.Start()
}

// Log stamps the entry with the current UTC time, marshals it to JSON and
// writes it as a single line.  Marshal errors are surfaced inline rather
// than swallowed.  When forwarding is attached, the local line is written
// first and the same record is offered to the bounded forwarding queue.
func (l *Logger) Log(e Entry) {
	now := time.Now().UTC()
	e.Timestamp = now.Format(time.RFC3339Nano)
	line := encodeEntry(e)

	l.mu.Lock()
	l.writeLineLocked(line)
	forward := l.forward
	l.mu.Unlock()

	if forward == nil {
		return
	}
	if !forward.enqueue(line, now, e.Decision) {
		l.localDrop(e)
	}
}

// encodeEntry marshals an audit entry to one JSON line.  A marshal failure is
// written as its own JSON line so the error is never swallowed.
func encodeEntry(e Entry) []byte {
	data, err := json.Marshal(e)
	if err != nil {
		return []byte(fmt.Sprintf(`{"timestamp":%q,"error":"marshal failed: %v"}`,
			e.Timestamp, err))
	}
	return data
}

// writeLineLocked writes one already-marshalled line.  The caller holds l.mu.
func (l *Logger) writeLineLocked(line []byte) {
	//nolint:revive // the local writer is the final sink; there is no separate error channel
	fmt.Fprintln(l.out, string(line))
}

// logLocal writes a local-only record that is never forwarded, so forwarding
// status and loss records cannot feed themselves back into the queue.
func (l *Logger) logLocal(e Entry) {
	e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	line := encodeEntry(e)
	l.mu.Lock()
	l.writeLineLocked(line)
	l.mu.Unlock()
}

// localDrop records a record that did not reach the syslog receiver.  It is
// local only and keeps the dropped record's correlation ID so the local log
// can still be matched to the tool answer.
func (l *Logger) localDrop(e Entry) {
	l.logLocal(Entry{
		Actor:          "aegis-system",
		CorrelationID:  e.CorrelationID,
		ConfiguredHost: e.ConfiguredHost,
		OperationClass: "audit_forward_drop",
		Decision:       "SYSTEM",
		Reason:         Reason("audit record was not sent to the syslog receiver: forwarding queue is full"),
	})
}

// System is a convenience wrapper for internal / watcher events.
func (l *Logger) System(action, decision, reason string) {
	l.Log(Entry{
		Actor:          "aegis-system",
		OperationClass: action,
		Decision:       decision,
		Reason:         reason,
	})
}

var operationClassPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// OperationClass normalises an executable name into a bounded label for the
// audit stream.  A value that does not look like a plain program name
// collapses to "unclassified".  The label bounds the shape and length of the
// text but cannot judge its meaning, so a caller must record a refused
// command's executable only when the rule profile accepted it, and record
// "unclassified" otherwise.
func OperationClass(executable string) string {
	if operationClassPattern.MatchString(executable) {
		return executable
	}
	return "unclassified"
}

// maxReasonLength bounds the free-text explanation an entry may carry.
const maxReasonLength = 300

// Reason trims a failure explanation to a bounded, single-line string.
func Reason(reason string) string {
	if len(reason) > maxReasonLength {
		reason = reason[:maxReasonLength] + " ...[truncated]"
	}
	return reason
}

// NormalizeAgentReason returns a caller-supplied reason as one line without
// applying the length limit.  It is untrusted text: every rune with no visible
// glyph (control characters, line breaks, Unicode format characters such as
// zero-width space and bidi overrides, variation selectors, fillers and other
// separators) and every combining mark that does not follow a base character
// collapses to a single space, white space runs are normalized, and the result
// is trimmed.  A reason with no visible character normalizes to the empty
// string.
func NormalizeAgentReason(reason string) string {
	var b strings.Builder
	pendingSpace := false
	canAttach := false

	for _, r := range reason {
		mark := IsAttachingMark(r)
		if IsInvisibleRune(r) || (mark && !canAttach) {
			pendingSpace = b.Len() > 0
			canAttach = false
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
		if !mark {
			canAttach = true
		}
	}
	return strings.TrimRight(b.String(), " ")
}

// AgentReason normalizes a caller-supplied reason for the audit record and
// caps it at maxReasonLength characters.  It is untrusted text: every rune
// with no visible glyph and every combining mark that does not follow a base
// character is collapsed to a space.  A reason with no visible character
// normalizes to the empty string.  The value is only a recorded claim; it
// never affects command validation or execution.
func AgentReason(reason string) string {
	normalized := NormalizeAgentReason(reason)
	runes := []rune(normalized)
	if len(runes) <= maxReasonLength {
		return normalized
	}
	return strings.TrimRight(string(runes[:maxReasonLength]), " ")
}

// ActorID derives a stable, non-reversible caller label from a bearer token.
// An empty token means the local stdio transport, which has no network caller.
func ActorID(token string) string {
	if token == "" {
		return "local-stdio"
	}
	sum := sha256.Sum256([]byte(token))
	return "key:" + hex.EncodeToString(sum[:6])
}

// NewCorrelationID returns a random 128-bit request identifier as hex.
func NewCorrelationID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// crypto/rand failure is fatal for correlation; fall back to a
		// timestamp-derived value rather than emitting an empty ID.
		return fmt.Sprintf("ts-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}
