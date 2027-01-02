package mcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

// enableAlphaSendRequestID turns on send_request_id for the alpha fixture host
// and reloads the config, the way an operator would.
func enableAlphaSendRequestID(t *testing.T, h *isolationHarness) {
	t.Helper()

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["send_request_id"] = true
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
}

func TestSendRequestIDAcceptedIsRecordedAndCarriesOnlyTheID(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{
		alphaOutput:    "alpha-up",
		betaOutput:     "beta-up",
		alphaAcceptEnv: true,
	})
	enableAlphaSendRequestID(t, h)

	const reason = "check host availability"
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
		"command": "uptime",
		"reason":  reason,
	})
	if res.IsError || !strings.Contains(resultText(t, res), "alpha-up") {
		t.Fatalf("allowed call failed: %+v", res)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit record, got %d: %s", len(entries), h.audit.String())
	}
	entry := entries[0]
	id, ok := entry["correlation_id"].(string)
	if !ok || !correlationIDPattern.MatchString(id) {
		t.Fatalf("audit record has no 128-bit correlation_id: %v", entry)
	}
	if entry["decision"] != "PASS" {
		t.Fatalf("audit decision = %v, want PASS", entry["decision"])
	}
	if entry["request_id_delivery"] != "accepted" {
		t.Fatalf("audit request_id_delivery = %v, want accepted", entry["request_id_delivery"])
	}
	if answerID := answerCorrelationID(t, res); answerID != id {
		t.Fatalf("answer correlation_id %q does not match the audit record %q", answerID, id)
	}

	envs := h.alpha.offeredEnv()
	if len(envs) != 1 {
		t.Fatalf("expected one offered environment variable, got %v", envs)
	}
	if envs[0].Name != "AEGIS_REQ" || envs[0].Value != id {
		t.Fatalf("offered env = %+v, want AEGIS_REQ=%s", envs[0], id)
	}
	for _, forbidden := range []string{"alpha-host", "operator", "token-alpha", reason, "uptime"} {
		if strings.Contains(envs[0].Value, forbidden) {
			t.Fatalf("AEGIS_REQ carried more than the request ID (%q in %q)", forbidden, envs[0].Value)
		}
	}

	if commands := h.alpha.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
		t.Fatalf("command text sent to the host changed: %q", commands)
	}
}

func TestSendRequestIDRefusedIsRecordedAndCommandStillRuns(t *testing.T) {
	t.Parallel()

	// The alpha fixture refuses the env request, like sshd without AcceptEnv.
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	enableAlphaSendRequestID(t, h)

	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
		"command": "uptime",
		"reason":  "check host availability",
	})
	if res.IsError || !strings.Contains(resultText(t, res), "alpha-up") {
		t.Fatalf("a refused request ID must not stop the command: %+v", res)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit record, got %d: %s", len(entries), h.audit.String())
	}
	entry := entries[0]
	id, ok := entry["correlation_id"].(string)
	if !ok || id == "" {
		t.Fatalf("audit record has no correlation_id: %v", entry)
	}
	if entry["decision"] != "PASS" {
		t.Fatalf("audit decision = %v, want PASS", entry["decision"])
	}
	if entry["request_id_delivery"] != "refused" {
		t.Fatalf("audit request_id_delivery = %v, want refused", entry["request_id_delivery"])
	}

	envs := h.alpha.offeredEnv()
	if len(envs) != 1 || envs[0].Name != "AEGIS_REQ" || envs[0].Value != id {
		t.Fatalf("expected AEGIS_REQ=%s offered once, got %v", id, envs)
	}
	if commands := h.alpha.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
		t.Fatalf("command text sent to the host changed: %q", commands)
	}
}

func TestSendRequestIDIsOffByDefault(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{
		alphaOutput:    "alpha-up",
		betaOutput:     "beta-up",
		alphaAcceptEnv: true,
	})

	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
		"command": "uptime",
		"reason":  "check host availability",
	})
	if res.IsError || !strings.Contains(resultText(t, res), "alpha-up") {
		t.Fatalf("allowed call failed: %+v", res)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit record, got %d: %s", len(entries), h.audit.String())
	}
	if _, present := entries[0]["request_id_delivery"]; present {
		t.Fatalf("record carries request_id_delivery while the setting is off: %v", entries[0])
	}
	if envs := h.alpha.offeredEnv(); len(envs) != 0 {
		t.Fatalf("request ID was offered while the setting is off: %v", envs)
	}
	if commands := h.alpha.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
		t.Fatalf("command text sent to the host changed: %q", commands)
	}
}

func TestCheckToolNeverSendsRequestID(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{
		alphaOutput:    "alpha-up",
		betaOutput:     "beta-up",
		alphaAcceptEnv: true,
	})
	enableAlphaSendRequestID(t, h)

	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
		"command": "uptime",
		"reason":  "check host availability",
	})
	if res.IsError {
		t.Fatalf("allowed check returned an error: %+v", res)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit record, got %d: %s", len(entries), h.audit.String())
	}
	if entries[0]["check"] != true {
		t.Fatalf("expected a check record: %v", entries[0])
	}
	if _, present := entries[0]["request_id_delivery"]; present {
		t.Fatalf("a check record carries request_id_delivery: %v", entries[0])
	}
	if envs := h.alpha.offeredEnv(); len(envs) != 0 {
		t.Fatalf("a check offered an environment variable: %v", envs)
	}
	if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
		t.Fatalf("a check reached the host: auths=%d execs=%d", auths, execs)
	}
}

func TestCancelledCommandWithSendRequestIDIsRecordedCancelled(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{
		alphaOutput:    "late response",
		alphaDelay:     time.Second,
		alphaAcceptEnv: true,
		betaOutput:     "beta-up",
	})
	enableAlphaSendRequestID(t, h)

	// Cancel once the session is established and the command has started, so
	// the request ID offer and the aborted command are observed on every run:
	// a fixed deadline can expire during the handshake on a loaded runner.
	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	ctx, cancel := context.WithCancel(ctxAlpha)
	defer cancel()

	running := startHostCall(ctx, h.server.makeToolHandler("alpha-host"))
	waitForCommandStart(t, h, 1)
	cancelledAt := time.Now()
	cancel()

	res := waitForResult(t, running)
	if !res.IsError {
		t.Fatalf("cancelled call should return an error: %+v", res)
	}
	if elapsed := time.Since(cancelledAt); elapsed > 2*time.Second {
		t.Fatalf("cancellation did not return promptly: %s", elapsed)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 || entries[0]["decision"] != "CANCELLED" {
		t.Fatalf("expected a CANCELLED audit decision, got %v", entries)
	}
	if _, present := entries[0]["request_id_delivery"]; present {
		t.Fatalf("a cancelled record claims a delivery: %v", entries[0])
	}

	envs := h.alpha.offeredEnv()
	if len(envs) != 1 || envs[0].Name != "AEGIS_REQ" || envs[0].Value != entries[0]["correlation_id"] {
		t.Fatalf("expected the request ID offered once, got %v", envs)
	}
	if _, execs := h.alpha.counters(); execs != 1 {
		t.Fatalf("expected one aborted command, got execs=%d", execs)
	}
}
