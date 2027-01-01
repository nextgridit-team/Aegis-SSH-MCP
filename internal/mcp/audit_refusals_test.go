package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"aegis-ssh-mcp/internal/audit"
)

// refusalRecorderHarness drives a refusalRecorder with a clock the test moves.
type refusalRecorderHarness struct {
	recorder *refusalRecorder
	logger   *audit.Logger
	buf      *bytes.Buffer
	now      time.Time
	calls    int
}

func newRefusalRecorderHarness() *refusalRecorderHarness {
	h := &refusalRecorderHarness{
		buf: &bytes.Buffer{},
		now: time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC),
	}
	h.logger = audit.NewWithWriter(h.buf)
	h.recorder = newRefusalRecorder(func() time.Time { return h.now })
	return h
}

func (h *refusalRecorderHarness) record(actor, host, decision string, check bool, count int) {
	for i := 0; i < count; i++ {
		h.calls++
		h.recorder.Log(h.logger, audit.Entry{
			CorrelationID:  fmt.Sprintf("call-%04d", h.calls),
			Actor:          actor,
			ConfiguredHost: host,
			OperationClass: "unclassified",
			Decision:       decision,
			Check:          check,
			Reason:         "command executable does not match any whitelist pattern in profile test-readonly",
		})
	}
}

func (h *refusalRecorderHarness) refusals(actor, host string, count int) {
	h.record(actor, host, "FAIL", false, count)
}

func (h *refusalRecorderHarness) entries(t *testing.T) []map[string]any {
	t.Helper()
	return decodeAudit(t, h.buf)
}

// refusedCallsAccounted returns how many refused calls the audit entries stand
// for: one for each individual refusal record and the repeated count of each
// summary record.
func refusedCallsAccounted(entries []map[string]any) int {
	total := 0
	for _, entry := range entries {
		repeated, ok := entry["repeated"].(float64)
		if !ok {
			if entry["decision"] == "FAIL" {
				total++
			}
			continue
		}
		total += int(repeated)
	}
	return total
}

func stringField(entry map[string]any, field string) string {
	if value, ok := entry[field].(string); ok {
		return value
	}
	return ""
}

func summaryCounts(t *testing.T, entries []map[string]any) []int {
	t.Helper()
	var counts []int
	for _, entry := range entries {
		repeated, ok := entry["repeated"].(float64)
		if !ok {
			continue
		}
		counts = append(counts, int(repeated))
	}
	return counts
}

func assertCounts(t *testing.T, got, want []int) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("summary counts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("summary counts = %v, want %v", got, want)
		}
	}
}

func TestRefusalRecordsAreBoundedPerCallerAndHost(t *testing.T) {
	h := newRefusalRecorderHarness()
	const flood = 200

	h.refusals("key:alpha", "alpha-host", flood)

	entries := h.entries(t)
	if len(entries) != maxIndividualRefusals+7 {
		t.Fatalf("flood of %d refused calls wrote %d audit records, want %d", flood, len(entries), maxIndividualRefusals+7)
	}
	assertCounts(t, summaryCounts(t, entries), []int{1, 2, 4, 8, 16, 32, 64})
	// 127 of the 190 held back calls are counted so far; the rest is still held.
	if got, want := refusedCallsAccounted(entries), maxIndividualRefusals+127; got != want {
		t.Fatalf("records stand for %d refused calls, want %d", got, want)
	}

	// The count still held back is written as one summary when the server stops.
	h.recorder.Flush(h.logger)
	entries = h.entries(t)
	if len(entries) != maxIndividualRefusals+8 {
		t.Fatalf("after flush the flood wrote %d audit records, want %d", len(entries), maxIndividualRefusals+8)
	}
	if got := refusedCallsAccounted(entries); got != flood {
		t.Fatalf("after flush the records stand for %d refused calls, want %d", got, flood)
	}
}

func TestRefusalBudgetHoldsTenIndividualRecords(t *testing.T) {
	h := newRefusalRecorderHarness()
	h.refusals("key:alpha", "alpha-host", 10)

	entries := h.entries(t)
	if len(entries) != 10 {
		t.Fatalf("10 refused calls wrote %d audit records, want 10", len(entries))
	}
	for i, entry := range entries {
		if _, ok := entry["repeated"]; ok {
			t.Fatalf("record %d is a summary within the budget: %v", i, entry)
		}
	}

	h.refusals("key:alpha", "alpha-host", 1)
	entries = h.entries(t)
	if len(entries) != 11 {
		t.Fatalf("the 11th refused call wrote %d records in total, want 10 individual and 1 summary", len(entries))
	}
	summary := entries[10]
	if summary["repeated"] != float64(1) {
		t.Fatalf("the 11th refused call summary = %v, want repeated 1", summary)
	}
}

func TestRefusalSummaryRecordShape(t *testing.T) {
	h := newRefusalRecorderHarness()
	h.refusals("key:alpha", "alpha-host", maxIndividualRefusals)

	entries := h.entries(t)
	if len(entries) != maxIndividualRefusals {
		t.Fatalf("expected %d individual refusal records, got %d", maxIndividualRefusals, len(entries))
	}
	for i, entry := range entries {
		if _, ok := entry["repeated"]; ok {
			t.Fatalf("individual refusal record %d carries a repeated count: %v", i, entry)
		}
		if id, ok := entry["correlation_id"].(string); !ok || id == "" {
			t.Fatalf("individual refusal record %d lost its correlation_id: %v", i, entry)
		}
	}

	h.refusals("key:alpha", "alpha-host", 1)
	entries = h.entries(t)
	if len(entries) != maxIndividualRefusals+1 {
		t.Fatalf("expected one summary record after the budget, got %d records", len(entries))
	}
	summary := entries[len(entries)-1]
	if summary["decision"] != "FAIL" || summary["repeated"] != float64(1) {
		t.Fatalf("unexpected summary record: %v", summary)
	}
	if summary["reason"] != refusalSummaryReason {
		t.Fatalf("summary reason = %q, want %q", summary["reason"], refusalSummaryReason)
	}
	if summary["actor"] != "key:alpha" || summary["configured_host"] != "alpha-host" {
		t.Fatalf("summary record lost its attribution: %v", summary)
	}
	if summary["operation_class"] != "unclassified" {
		t.Fatalf("summary operation_class = %v, want unclassified", summary["operation_class"])
	}
	if _, ok := summary["correlation_id"]; ok {
		t.Fatalf("summary record carries a single request's correlation_id: %v", summary)
	}
	if _, ok := summary["check"]; ok {
		t.Fatalf("command refusal summary carries check: %v", summary)
	}
}

func TestRefusalSummaryMarksCheckToolRefusals(t *testing.T) {
	h := newRefusalRecorderHarness()
	h.record("key:alpha", "alpha-host", "FAIL", true, maxIndividualRefusals+1)

	entries := h.entries(t)
	summary := entries[len(entries)-1]
	if summary["repeated"] != float64(1) || summary["check"] != true {
		t.Fatalf("check refusal summary = %v, want repeated 1 and check true", summary)
	}

	// A count that mixes check refusals and command refusals is not a check.
	h.record("key:alpha", "alpha-host", "FAIL", false, 2)
	entries = h.entries(t)
	summary = entries[len(entries)-1]
	if summary["repeated"] != float64(2) {
		t.Fatalf("mixed refusal summary = %v, want repeated 2", summary)
	}
	if _, ok := summary["check"]; ok {
		t.Fatalf("mixed refusal summary carries check: %v", summary)
	}
}

func TestRefusalBudgetIsCountedPerCallerAndHost(t *testing.T) {
	h := newRefusalRecorderHarness()
	h.refusals("key:alpha", "alpha-host", maxIndividualRefusals+5)
	h.refusals("key:beta", "alpha-host", maxIndividualRefusals)
	h.refusals("key:alpha", "beta-host", maxIndividualRefusals)

	entries := h.entries(t)
	perPair := map[string]int{}
	for _, entry := range entries {
		perPair[stringField(entry, "actor")+"@"+stringField(entry, "configured_host")]++
	}
	// Five refused calls over the budget write the summaries 1 and 2.
	if got := perPair["key:alpha@alpha-host"]; got != maxIndividualRefusals+2 {
		t.Fatalf("alpha pair records = %d, want %d", got, maxIndividualRefusals+2)
	}
	if got := perPair["key:beta@alpha-host"]; got != maxIndividualRefusals {
		t.Fatalf("second caller on the host records = %d, want %d", got, maxIndividualRefusals)
	}
	if got := perPair["key:alpha@beta-host"]; got != maxIndividualRefusals {
		t.Fatalf("same caller on a second host records = %d, want %d", got, maxIndividualRefusals)
	}
}

func TestRefusalBudgetIgnoresReasonVariation(t *testing.T) {
	h := newRefusalRecorderHarness()
	const flood = 100
	for i := 0; i < flood; i++ {
		h.recorder.Log(h.logger, audit.Entry{
			Actor:          "key:alpha",
			ConfiguredHost: "alpha-host",
			OperationClass: "unclassified",
			Decision:       "FAIL",
			Reason:         "unknown rule profile \"profile-" + strings.Repeat("x", i%7) + "\" - check the rules directory",
		})
	}

	entries := h.entries(t)
	if len(entries) != maxIndividualRefusals+6 {
		t.Fatalf("varying refusal reasons wrote %d audit records for %d calls, want %d", len(entries), flood, maxIndividualRefusals+6)
	}
	if got, want := refusedCallsAccounted(entries), maxIndividualRefusals+63; got != want {
		t.Fatalf("records stand for %d refused calls, want %d", got, want)
	}
}

func TestRefusalBudgetKeepsRecordingOtherDecisions(t *testing.T) {
	h := newRefusalRecorderHarness()
	h.refusals("key:alpha", "alpha-host", maxIndividualRefusals+1)
	for _, decision := range []string{"PASS", "ERROR", "CANCELLED"} {
		h.record("key:alpha", "alpha-host", decision, false, 25)
	}

	perDecision := map[string]int{}
	for _, entry := range h.entries(t) {
		perDecision[stringField(entry, "decision")]++
	}
	for _, decision := range []string{"PASS", "ERROR", "CANCELLED"} {
		if perDecision[decision] != 25 {
			t.Fatalf("%s records = %d, want all 25 recorded individually", decision, perDecision[decision])
		}
	}
	if perDecision["FAIL"] != maxIndividualRefusals+1 {
		t.Fatalf("FAIL records = %d, want %d", perDecision["FAIL"], maxIndividualRefusals+1)
	}
}

func TestRefusalWindowRestoresIndividualRecords(t *testing.T) {
	h := newRefusalRecorderHarness()
	// 10 individual records, the summaries 1 and 2, then 2 held back calls.
	h.refusals("key:alpha", "alpha-host", maxIndividualRefusals+5)

	h.now = h.now.Add(refusalWindow + time.Second)
	h.refusals("key:alpha", "alpha-host", 1)

	entries := h.entries(t)
	if len(entries) != maxIndividualRefusals+2+1+1 {
		t.Fatalf("expected %d records across the window end, got %d: %s", maxIndividualRefusals+2+1+1, len(entries), h.buf.String())
	}
	heldBack := entries[maxIndividualRefusals+2]
	if heldBack["repeated"] != float64(2) {
		t.Fatalf("window end summary = %v, want the 2 held back calls", heldBack)
	}
	firstOfNewWindow := entries[len(entries)-1]
	if _, ok := firstOfNewWindow["repeated"]; ok {
		t.Fatalf("first refusal of the new window was counted instead of recorded: %v", firstOfNewWindow)
	}
	if id, ok := firstOfNewWindow["correlation_id"].(string); !ok || id == "" {
		t.Fatalf("first refusal of the new window lost its correlation_id: %v", firstOfNewWindow)
	}
}

func TestRefusalStateIsDroppedAfterTheWindow(t *testing.T) {
	h := newRefusalRecorderHarness()
	h.refusals("key:alpha", "alpha-host", maxIndividualRefusals)
	if got := len(h.recorder.states); got != 1 {
		t.Fatalf("tracked refusal states = %d, want 1", got)
	}

	h.now = h.now.Add(2 * refusalWindow)
	h.refusals("key:beta", "beta-host", 1)

	if got := len(h.recorder.states); got != 1 {
		t.Fatalf("tracked refusal states after the window = %d, want 1", got)
	}
	if _, ok := h.recorder.states[refusalKey{actor: "key:beta", host: "beta-host"}]; !ok {
		t.Fatalf("the active caller's state was dropped: %v", h.recorder.states)
	}
}

func TestRefusedCheckFloodWithVaryingTargetHostsStaysBounded(t *testing.T) {
	h := newDynamicHarness(t, false, "dynamic-up")
	handler := h.server.makeCheckHandler("alpha-dynamic")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")

	// Each unpinned target produces a different refusal reason.
	const flood = 100
	for i := 0; i < flood; i++ {
		res := callHostTool(t, handler, ctx, map[string]any{
			"host":    fmt.Sprintf("192.0.2.%d", i%250+1),
			"command": "uptime",
			"reason":  "check host availability",
		})
		if !res.IsError {
			t.Fatalf("check for unpinned target %d was allowed: %+v", i, res)
		}
	}
	h.server.Stop()

	entries := decodeAudit(t, h.audit)
	if len(entries) != maxIndividualRefusals+7 {
		t.Fatalf("flood of %d refused checks wrote %d audit records, want %d", flood, len(entries), maxIndividualRefusals+7)
	}
	if got := refusedCallsAccounted(entries); got != flood {
		t.Fatalf("audit records stand for %d refused calls, want %d", got, flood)
	}
	checks := 0
	for _, entry := range entries {
		if entry["decision"] != "FAIL" {
			t.Fatalf("unexpected decision in refused check flood: %v", entry)
		}
		if entry["check"] == true {
			checks++
		}
	}
	if checks != len(entries) {
		t.Fatalf("%d of %d records for refused checks lack check: true", len(entries)-checks, len(entries))
	}
	if auths, execs := h.host.counters(); auths != 0 || execs != 0 {
		t.Fatalf("refused check flood reached the host: auths=%d execs=%d", auths, execs)
	}
}

func TestRefusedFloodOnTheToolHandlerWritesBoundedRecords(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	handler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	args := map[string]any{"command": "uptime extra", "reason": "check host availability"}
	const flood = 200
	for i := 0; i < flood; i++ {
		res := callHostTool(t, handler, ctx, args)
		if !res.IsError {
			t.Fatalf("refused call %d ran: %+v", i, res)
		}
	}
	h.server.Stop()

	entries := decodeAudit(t, h.audit)
	if len(entries) != maxIndividualRefusals+8 {
		t.Fatalf("flood of %d refused calls wrote %d audit records, want %d", flood, len(entries), maxIndividualRefusals+8)
	}
	if got := refusedCallsAccounted(entries); got != flood {
		t.Fatalf("audit records stand for %d refused calls, want %d", got, flood)
	}
	if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
		t.Fatalf("refused flood reached the host: auths=%d execs=%d", auths, execs)
	}
	if strings.Contains(h.audit.String(), "token-alpha") {
		t.Fatalf("audit output leaked a bearer token: %s", h.audit.String())
	}
	for _, line := range strings.Split(strings.TrimSpace(h.audit.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("audit line %q is not valid JSON: %v", line, err)
		}
	}
}
