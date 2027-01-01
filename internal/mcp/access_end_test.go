package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis-ssh-mcp/internal/audit"
)

// updateHostConfigFile edits one host config file through its decoded JSON
// object, so a test can add an ends_at field or rewrite api_keys.
func updateHostConfigFile(t *testing.T, dir, alias string, mutate func(map[string]any)) {
	t.Helper()

	path := filepath.Join(dir, alias+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config %s: %v", alias, err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("decode config %s: %v", alias, err)
	}
	mutate(cfg)
	updated, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config %s: %v", alias, err)
	}
	if err := os.WriteFile(path, updated, 0o600); err != nil {
		t.Fatalf("write config %s: %v", alias, err)
	}
}

// resyncConfigs after a config file edit and clear the audit buffer so the
// test reads only the records of the calls it makes.
func resyncConfigs(t *testing.T, h *isolationHarness) {
	t.Helper()

	syncConfigsKeepingAudit(t, h)
	h.audit.Reset()
}

// syncConfigsKeepingAudit rescans the configs and leaves the audit buffer
// alone, so a test can see the records a reload itself writes.
func syncConfigsKeepingAudit(t *testing.T, h *isolationHarness) {
	t.Helper()

	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
}

// keyEntry is the object form of an api_keys entry with an end.
func keyEntry(token string, end time.Time) map[string]any {
	return map[string]any{"key": token, "ends_at": end.UTC().Format(time.RFC3339)}
}

// findAuditEntry returns the first audit record whose field matches.
func findAuditEntry(t *testing.T, buf interface{ String() string }, field string, want string) map[string]any {
	t.Helper()

	for _, entry := range decodeAudit(t, buf) {
		if entry[field] == want {
			return entry
		}
	}
	t.Fatalf("no audit record with %s=%q in: %s", field, want, buf.String())
	return nil
}

func TestEarliestAccessEndSelectsTheEarlierEnd(t *testing.T) {
	t.Parallel()

	early := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	late := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)

	cases := []struct {
		name    string
		hostEnd time.Time
		keyEnd  time.Time
		wantEnd time.Time
		want    string
	}{
		{name: "no end", want: ""},
		{name: "host only", hostEnd: late, wantEnd: late, want: hostEndedReason(late)},
		{name: "key only", keyEnd: early, wantEnd: early, want: keyEndedReason(early)},
		{name: "key earlier", hostEnd: late, keyEnd: early, wantEnd: early, want: keyEndedReason(early)},
		{name: "host earlier", hostEnd: early, keyEnd: late, wantEnd: early, want: hostEndedReason(early)},
		{name: "equal", hostEnd: early, keyEnd: early, wantEnd: early, want: hostEndedReason(early)},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotEnd, gotReason := earliestAccessEnd(tc.hostEnd, tc.keyEnd)
			if !gotEnd.Equal(tc.wantEnd) || gotReason != tc.want {
				t.Fatalf("earliestAccessEnd = (%s, %q), want (%s, %q)", gotEnd, gotReason, tc.wantEnd, tc.want)
			}
		})
	}
}

func TestHostEntryEndRefusesNewCallsWithoutRestartOrReload(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	clock := newTestClock()
	h.server.setClock(clock.now)
	end := clock.now().Add(time.Hour)
	endText := end.UTC().Format(time.RFC3339)
	updateHostConfigFile(t, h.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = endText
	})
	resyncConfigs(t, h)

	handler := h.server.makeToolHandler("alpha-host")
	betaHandler := h.server.makeToolHandler("beta-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	betaCtx := withAccessContext(context.Background(), "token-beta", "beta-host")

	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")

	clock.set(end.Add(-time.Second))
	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")

	execsBefore := len(h.alpha.executedCommands())
	clock.set(end)
	h.audit.Reset()
	wantReason := "host entry ended at " + endText
	assertToolError(t, callHostTool(t, handler, ctx, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
	assertAuditRecord(t, h.audit, map[string]any{
		"actor":           audit.ActorID("token-alpha"),
		"configured_host": "alpha-host",
		"operation_class": "unclassified",
		"decision":        "FAIL",
		"reason":          wantReason,
		"agent_reason":    "check host availability",
	})
	if got := len(h.alpha.executedCommands()); got != execsBefore {
		t.Fatalf("host received %d commands after the end, want %d", got, execsBefore)
	}

	// Another host keeps working, and a clock set back before the end lets
	// the same call through again: nothing is latched.
	assertToolText(t, callHostTool(t, betaHandler, betaCtx, uptimeArgs()), "beta-up")
	clock.set(end.Add(-time.Second))
	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")
}

func TestCallerKeyEndRefusesOnlyThatKey(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	clock := newTestClock()
	h.server.setClock(clock.now)
	end := clock.now().Add(time.Hour)
	endText := end.UTC().Format(time.RFC3339)
	updateHostConfigFile(t, h.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["api_keys"] = []any{keyEntry("token-alpha", end), "token-alpha-second"}
	})
	resyncConfigs(t, h)

	handler := h.server.makeToolHandler("alpha-host")
	endingKey := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	otherKey := withAccessContext(context.Background(), "token-alpha-second", "alpha-host")

	assertToolText(t, callHostTool(t, handler, endingKey, uptimeArgs()), "alpha-up")
	assertToolText(t, callHostTool(t, handler, otherKey, uptimeArgs()), "alpha-up")

	clock.set(end)
	h.audit.Reset()
	wantReason := "caller key ended at " + endText
	assertToolError(t, callHostTool(t, handler, endingKey, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
	assertAuditRecord(t, h.audit, map[string]any{
		"actor":           audit.ActorID("token-alpha"),
		"configured_host": "alpha-host",
		"operation_class": "unclassified",
		"decision":        "FAIL",
		"reason":          wantReason,
		"agent_reason":    "check host availability",
	})
	if strings.Contains(h.audit.String(), "token-alpha") {
		t.Fatalf("audit record leaked the bearer token: %s", h.audit.String())
	}

	// The key without an end keeps working on the same host.
	assertToolText(t, callHostTool(t, handler, otherKey, uptimeArgs()), "alpha-up")

	// The check tool refuses the ended key too and opens no connection.
	checkHandler := h.server.makeCheckHandler("alpha-host")
	h.audit.Reset()
	assertToolError(t, callHostTool(t, checkHandler, endingKey, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
	assertAuditRecord(t, h.audit, map[string]any{
		"actor":           audit.ActorID("token-alpha"),
		"configured_host": "alpha-host",
		"operation_class": "unclassified",
		"decision":        "FAIL",
		"reason":          wantReason,
		"agent_reason":    "check host availability",
		"check":           true,
	})

	// A clock set back before the end lets the key work again.
	clock.set(end.Add(-time.Second))
	assertToolText(t, callHostTool(t, handler, endingKey, uptimeArgs()), "alpha-up")
}

func TestStealthModeKeepsHidingTheEndedAccessRefusal(t *testing.T) {
	t.Run("new call", func(t *testing.T) {
		h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
		clock := newTestClock()
		h.server.setClock(clock.now)
		end := clock.now().Add(time.Hour)
		endText := end.UTC().Format(time.RFC3339)
		for _, alias := range []string{"alpha-host", "beta-host"} {
			updateHostConfigFile(t, h.server.configsDir, alias, func(cfg map[string]any) {
				cfg["ends_at"] = endText
			})
		}
		updateHostConfigFile(t, h.server.configsDir, "beta-host", func(cfg map[string]any) {
			cfg["stealth_mode"] = true
		})
		resyncConfigs(t, h)
		clock.set(end)

		wantReason := "host entry ended at " + endText

		plainCtx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		assertToolError(t, callHostTool(t, h.server.makeToolHandler("alpha-host"), plainCtx, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          wantReason,
			"agent_reason":    "check host availability",
		})

		stealthCtx := withAccessContext(context.Background(), "token-beta", "beta-host")
		h.audit.Reset()
		stealthRes := callHostTool(t, h.server.makeToolHandler("beta-host"), stealthCtx, uptimeArgs())
		assertToolText(t, stealthRes, "bash: command not found")
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-beta"),
			"configured_host": "beta-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          wantReason,
			"agent_reason":    "check host availability",
			"stealth_mode":    true,
		})
		if auths, execs := h.beta.counters(); auths != 0 || execs != 0 {
			t.Fatalf("stealth host was reached after its end: auths=%d execs=%d", auths, execs)
		}
	})

	// A command that is already running when the end arrives is stopped on
	// both hosts; the answer compared side by side must name the end only
	// when stealth_mode is off, while the audit record names it either way.
	t.Run("running command", func(t *testing.T) {
		delay := 8 * time.Second
		for _, stealth := range []bool{false, true} {
			h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: delay, betaOutput: "beta-up"}, nil)
			end := time.Now().Add(1500 * time.Millisecond)
			endText := end.UTC().Format(time.RFC3339Nano)
			updateHostConfigFile(t, h.server.configsDir, "alpha-host", func(cfg map[string]any) {
				cfg["ends_at"] = endText
				cfg["stealth_mode"] = stealth
			})
			resyncConfigs(t, h)

			ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
			results := startHostCall(ctx, h.server.makeToolHandler("alpha-host"))
			waitForCommandStart(t, h, 1)
			res := waitForResult(t, results)

			wantReason := "host entry ended at " + endText
			want := "command stopped: " + wantReason
			if stealth {
				want = "bash: command not found"
			}
			if res.IsError == stealth || resultText(t, res) != want {
				t.Fatalf("stealth_mode=%v answer = (isError=%v) %q, want (isError=%v) %q",
					stealth, res.IsError, resultText(t, res), !stealth, want)
			}
			entry := findAuditEntry(t, h.audit, "decision", "CANCELLED")
			if entry["reason"] != wantReason+"; command stopped" {
				t.Fatalf("stealth_mode=%v cancelled record reason = %v, want %q", stealth, entry["reason"], wantReason+"; command stopped")
			}
			logged, hasField := entry["stealth_mode"].(bool)
			if logged != stealth || hasField != stealth {
				t.Fatalf("stealth_mode=%v cancelled record stealth_mode = %v, want %v", stealth, entry["stealth_mode"], stealth)
			}
		}
	})
}

func TestEndedAccessRefusesTheCheckToolWithoutAClockChange(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	clock := newTestClock()
	h.server.setClock(clock.now)
	end := clock.now().Add(time.Hour)
	endText := end.UTC().Format(time.RFC3339)
	updateHostConfigFile(t, h.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = endText
	})
	resyncConfigs(t, h)

	checkHandler := h.server.makeCheckHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	if res := callHostTool(t, checkHandler, ctx, uptimeArgs()); res.IsError {
		t.Fatalf("check before the end was refused: %q", resultText(t, res))
	}

	clock.set(end)
	assertToolError(t, callHostTool(t, checkHandler, ctx, uptimeArgs()), "AEGIS BLOCKED - host entry ended at "+endText)
	if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
		t.Fatalf("ended access reached the host: auths=%d execs=%d", auths, execs)
	}
}

func TestRunningCommandIsStoppedWhenTheAccessEnds(t *testing.T) {
	delay := 8 * time.Second
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: delay, betaOutput: "beta-up"}, nil)
	end := time.Now().Add(1500 * time.Millisecond)
	endText := end.UTC().Format(time.RFC3339Nano)
	updateHostConfigFile(t, h.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = endText
	})
	resyncConfigs(t, h)

	handler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	start := time.Now()
	results := startHostCall(ctx, handler)
	waitForCommandStart(t, h, 1)

	res := waitForResult(t, results)
	elapsed := time.Since(start)
	wantReason := "host entry ended at " + endText
	if !res.IsError || resultText(t, res) != "command stopped: "+wantReason {
		t.Fatalf("answer = %q, want the stopped-command error %q", resultText(t, res), "command stopped: "+wantReason)
	}
	if elapsed >= delay {
		t.Fatalf("the command ran %s instead of being stopped at the end", elapsed)
	}
	entry := findAuditEntry(t, h.audit, "decision", "CANCELLED")
	if entry["reason"] != wantReason+"; command stopped" {
		t.Fatalf("cancelled record reason = %v, want %q", entry["reason"], wantReason+"; command stopped")
	}
	if entry["configured_host"] != "alpha-host" || entry["actor"] != audit.ActorID("token-alpha") {
		t.Fatalf("cancelled record names the wrong caller or host: %v", entry)
	}
}

func TestEndedKeyRefusesAnOpenSSESession(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	clock := newTestClock()
	f.harness.server.setClock(clock.now)
	end := clock.now().Add(time.Hour)
	endText := end.UTC().Format(time.RFC3339)
	updateHostConfigFile(t, f.harness.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["api_keys"] = []any{keyEntry("token-alpha", end)}
	})
	resyncConfigs(t, f.harness)

	client := connectSSEClient(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	client.initialize(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	allowed, err := client.callTool(ctx, "aegis_ssh_alpha-host", uptimeArgs())
	if err != nil || allowed.IsError || !strings.Contains(resultText(t, allowed), "alpha-up") {
		t.Fatalf("call before the end did not succeed: %v %+v", err, allowed)
	}
	execsBefore := len(f.harness.alpha.executedCommands())

	// The end passes while the SSE connection stays open.  The next request on
	// that session is refused without a restart or a reload.
	clock.set(end)
	f.harness.audit.Reset()
	status, body, err := client.post(ctx, []byte(toolsListRequestJSON))
	if err != nil {
		t.Fatalf("post on open SSE session: %v", err)
	}
	wantReason := "caller key ended at " + endText
	if status != http.StatusUnauthorized || strings.TrimSpace(body) != wantReason {
		t.Fatalf("open SSE session answered %d %q, want 401 %q", status, body, wantReason)
	}
	entry := findAuditEntry(t, f.harness.audit, "decision", "FAIL")
	if entry["reason"] != wantReason || entry["configured_host"] != "alpha-host" || entry["actor"] != audit.ActorID("token-alpha") {
		t.Fatalf("HTTP refusal audit record = %v, want reason %q for alpha-host", entry, wantReason)
	}
	if strings.Contains(f.harness.audit.String(), "token-alpha") {
		t.Fatalf("audit record leaked the bearer token: %s", f.harness.audit.String())
	}
	if got := len(f.harness.alpha.executedCommands()); got != execsBefore {
		t.Fatalf("open SSE session ran %d commands after the end, want %d", got, execsBefore)
	}
}

func TestEndedHostEntryRefusesAnOpenStreamableSession(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	clock := newTestClock()
	f.harness.server.setClock(clock.now)
	end := clock.now().Add(time.Hour)
	endText := end.UTC().Format(time.RFC3339)
	updateHostConfigFile(t, f.harness.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = endText
	})
	resyncConfigs(t, f.harness)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client := newStreamableClient(f)
	if err := client.initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	allowed, err := client.callTool(ctx, "aegis_ssh_alpha-host", uptimeArgs())
	if err != nil || allowed.IsError || !strings.Contains(resultText(t, allowed), "alpha-up") {
		t.Fatalf("call before the end did not succeed: %v %+v", err, allowed)
	}
	execsBefore := len(f.harness.alpha.executedCommands())

	clock.set(end)
	f.harness.audit.Reset()
	reply, err := client.postBody(ctx, []byte(toolsListRequestJSON))
	if err != nil {
		t.Fatalf("request on open Streamable HTTP session: %v", err)
	}
	wantReason := "host entry ended at " + endText
	if reply.status != http.StatusUnauthorized || strings.TrimSpace(reply.body) != wantReason {
		t.Fatalf("open Streamable HTTP session answered %d %q, want 401 %q", reply.status, reply.body, wantReason)
	}
	entry := findAuditEntry(t, f.harness.audit, "decision", "FAIL")
	if entry["reason"] != wantReason || entry["configured_host"] != "alpha-host" || entry["actor"] != audit.ActorID("token-alpha") {
		t.Fatalf("HTTP refusal audit record = %v, want reason %q for alpha-host", entry, wantReason)
	}
	if got := len(f.harness.alpha.executedCommands()); got != execsBefore {
		t.Fatalf("open Streamable HTTP session ran %d commands after the end, want %d", got, execsBefore)
	}
}

// warningReasons returns the reasons of the access_end_warning records, in
// order.
func warningReasons(t *testing.T, buf interface{ String() string }) []string {
	t.Helper()

	reasons := make([]string, 0)
	for _, entry := range decodeAudit(t, buf) {
		if entry["operation_class"] == "access_end_warning" {
			reason, ok := entry["reason"].(string)
			if !ok {
				t.Fatalf("warning record has no string reason: %v", entry)
			}
			reasons = append(reasons, reason)
		}
	}
	return reasons
}

func TestAccessEndWarningIsLoggedOncePerStartBeforeTheEnd(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	clock := newTestClock()
	h.server.setClock(clock.now)
	start := clock.now()
	end := start.Add(23 * time.Hour)
	endText := end.UTC().Format(time.RFC3339)
	updateHostConfigFile(t, h.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = endText
		cfg["api_keys"] = []any{keyEntry("token-alpha", end), "token-alpha-second"}
	})
	syncConfigsKeepingAudit(t, h)

	reasons := warningReasons(t, h.audit)
	if len(reasons) != 2 {
		t.Fatalf("expected one host and one key warning, got %d: %v", len(reasons), reasons)
	}
	keyLabel := audit.ActorID("token-alpha")
	joined := strings.Join(reasons, "\n")
	if !strings.Contains(joined, `host entry of host "alpha-host" ends at `+endText) {
		t.Fatalf("host warning missing or wrong: %v", reasons)
	}
	if !strings.Contains(joined, `caller key `+keyLabel+` of host "alpha-host" ends at `+endText) {
		t.Fatalf("key warning missing or wrong: %v", reasons)
	}
	if strings.Contains(h.audit.String(), "token-alpha") {
		t.Fatalf("warning record leaked the bearer token: %s", h.audit.String())
	}
	warning := findAuditEntry(t, h.audit, "operation_class", "access_end_warning")
	if warning["actor"] != "aegis-system" || warning["decision"] != "SYSTEM" || warning["configured_host"] != "alpha-host" {
		t.Fatalf("warning record fields = %v", warning)
	}

	// A reload or another tick does not warn again for the same end.
	h.audit.Reset()
	syncConfigsKeepingAudit(t, h)
	h.server.warnUpcomingAccessEnds()
	if reasons := warningReasons(t, h.audit); len(reasons) != 0 {
		t.Fatalf("the same end warned again after reload: %v", reasons)
	}

	// A second server start warns once more for the same end.
	restarted := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	restarted.server.setClock(clock.now)
	updateHostConfigFile(t, restarted.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = endText
	})
	syncConfigsKeepingAudit(t, restarted)
	if reasons := warningReasons(t, restarted.audit); len(reasons) != 1 {
		t.Fatalf("a new start warned %d times, want 1: %v", len(reasons), reasons)
	}
}

func TestAccessEndWarningWaitsForTheLeadAndSkipsPassedEnds(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	clock := newTestClock()
	h.server.setClock(clock.now)
	start := clock.now()
	end := start.Add(25 * time.Hour)
	updateHostConfigFile(t, h.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = end.UTC().Format(time.RFC3339)
	})
	resyncConfigs(t, h)
	if reasons := warningReasons(t, h.audit); len(reasons) != 0 {
		t.Fatalf("an end 25 hours away warned already: %v", reasons)
	}

	clock.advance(2 * time.Hour)
	h.server.warnUpcomingAccessEnds()
	if reasons := warningReasons(t, h.audit); len(reasons) != 1 {
		t.Fatalf("an end 23 hours away warned %d times, want 1: %v", len(reasons), reasons)
	}
	h.server.warnUpcomingAccessEnds()
	if reasons := warningReasons(t, h.audit); len(reasons) != 1 {
		t.Fatalf("the same end warned twice: %v", reasons)
	}

	// An end that has already passed is not announced as an upcoming end.
	passed := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	passed.server.setClock(clock.now)
	updateHostConfigFile(t, passed.server.configsDir, "alpha-host", func(cfg map[string]any) {
		cfg["ends_at"] = clock.now().Add(-time.Hour).UTC().Format(time.RFC3339)
	})
	resyncConfigs(t, passed)
	passed.server.warnUpcomingAccessEnds()
	if reasons := warningReasons(t, passed.audit); len(reasons) != 0 {
		t.Fatalf("a passed end produced a warning: %v", reasons)
	}
}
