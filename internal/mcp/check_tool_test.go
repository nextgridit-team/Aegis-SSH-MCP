package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

func TestCheckToolIsListedForItsHostCaller(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})

	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_check_alpha-host,aegis_request_alpha-host,aegis_ssh_alpha-host,aegis_status" {
		t.Fatalf("unexpected alpha tool list: %q", got)
	}
	if got := visibleToolNames(t, h.server, "token-beta", "beta-host"); got != "aegis_check_beta-host,aegis_request_beta-host,aegis_ssh_beta-host,aegis_status" {
		t.Fatalf("unexpected beta tool list: %q", got)
	}
}

// TestCheckAnswerMatchesRealCallAndHidesProfilePatterns proves the check uses
// the same parser and rule profile as a real call: each refusal carries the
// exact answer a real call gives, and no answer lists the profile's patterns.
func TestCheckAnswerMatchesRealCallAndHidesProfilePatterns(t *testing.T) {
	cases := []struct {
		name               string
		command            string
		wantReason         string
		wantOperationClass string
	}{
		{
			name:               "parse error",
			command:            "uptime; id",
			wantReason:         `shell control operator ";" is not allowed - use pipelines only, without redirects or command chaining`,
			wantOperationClass: "unclassified",
		},
		{
			name:               "rule refusal for executable",
			command:            "printf synthetic-value",
			wantReason:         "command executable does not match any whitelist pattern in profile test-readonly",
			wantOperationClass: "unclassified",
		},
		{
			name:               "rule refusal for command shape",
			command:            "uptime extra",
			wantReason:         "command does not match any whitelist pattern in profile test-readonly",
			wantOperationClass: "uptime",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
			ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
			args := map[string]any{"command": tc.command, "reason": "check host availability"}

			realRes := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, args)
			h.audit.Reset()
			checkRes := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, args)

			if !checkRes.IsError {
				t.Fatalf("check of a refused command returned success: %+v", checkRes)
			}
			if got, want := resultText(t, checkRes), resultText(t, realRes); got != want {
				t.Fatalf("check answer = %q, real call answer = %q", got, want)
			}
			answer := resultText(t, checkRes)
			for _, pattern := range []string{"^uptime$", "executable_whitelist_regex", "whitelist_regex"} {
				if strings.Contains(answer, pattern) {
					t.Fatalf("check answer listed profile content %q: %q", pattern, answer)
				}
			}
			assertAuditRecord(t, h.audit, map[string]any{
				"actor":           audit.ActorID("token-alpha"),
				"configured_host": "alpha-host",
				"operation_class": tc.wantOperationClass,
				"decision":        "FAIL",
				"check":           true,
				"reason":          tc.wantReason,
				"agent_reason":    "check host availability",
			})
			if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
				t.Fatalf("refused check reached the host: auths=%d execs=%d", auths, execs)
			}
		})
	}
}

func TestAllowedCheckRunsNothingAndIsNotAPermit(t *testing.T) {
	t.Run("allowed answer", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolText(t, res,
			`AEGIS ALLOWED - the command would be allowed on host "alpha-host"; nothing was executed and a real call is checked again before it runs`)
		if strings.Contains(resultText(t, res), "^uptime$") {
			t.Fatalf("allowed check answer listed a profile pattern: %q", resultText(t, res))
		}
		if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
			t.Fatalf("allowed check reached the host: auths=%d execs=%d", auths, execs)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "uptime",
			"decision":        "PASS",
			"check":           true,
			"agent_reason":    "check host availability",
		})
	})

	t.Run("real call after allowed check still executes", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		checkHandler := h.server.makeCheckHandler("alpha-host")
		realHandler := h.server.makeToolHandler("alpha-host")

		callHostTool(t, checkHandler, ctx, map[string]any{"command": "uptime", "reason": "check host availability"})
		realRes := callHostTool(t, realHandler, ctx, map[string]any{"command": "uptime", "reason": "run the command"})

		assertToolText(t, realRes, "alpha-up")
		if auths, execs := h.alpha.counters(); auths != 1 || execs != 1 {
			t.Fatalf("real call traffic after check: auths=%d execs=%d", auths, execs)
		}
	})

	t.Run("allowed check grants no permit after the rules change", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		allowed := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})
		if allowed.IsError {
			t.Fatalf("expected the check to allow uptime: %+v", allowed)
		}

		narrowed := `{"profile_name":"test-readonly","executable_whitelist_regex":["^whoami$"],"whitelist_regex":["^whoami$"]}`
		if err := os.WriteFile(filepath.Join(h.server.rulesDir, "test-readonly.json"), []byte(narrowed), 0o600); err != nil {
			t.Fatalf("write rule profile: %v", err)
		}
		h.server.reloadRules()

		refused := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "run the command",
		})
		assertToolError(t, refused, "AEGIS BLOCKED - command executable does not match any whitelist pattern in profile test-readonly")
		if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
			t.Fatalf("refused real call reached the host: auths=%d execs=%d", auths, execs)
		}
	})
}

// TestCheckDoesNotConnectOrResolveName proves a check opens no SSH connection
// and never resolves a host name.
func TestCheckDoesNotConnectOrResolveName(t *testing.T) {
	t.Run("no connection is opened", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		listenCfg := &net.ListenConfig{}
		listener, err := listenCfg.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		var accepts atomic.Int32
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				accepts.Add(1)
				_ = conn.Close()
			}
		}()

		_, portText, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			t.Fatalf("split listener address: %v", err)
		}
		var port int
		if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
			t.Fatalf("parse listener port: %v", err)
		}
		updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
			cfg["ssh_port"] = port
		})
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}

		res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})
		assertToolText(t, res,
			`AEGIS ALLOWED - the command would be allowed on host "alpha-host"; nothing was executed and a real call is checked again before it runs`)

		deadline := time.Now().Add(100 * time.Millisecond)
		for accepts.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := accepts.Load(); got != 0 {
			t.Fatalf("check opened %d TCP connection(s) to the host", got)
		}
		if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
			t.Fatalf("check reached the SSH fixture: auths=%d execs=%d", auths, execs)
		}
	})

	t.Run("no name is resolved", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		writeDynamicCheckConfig(t, h, "alpha-resolve", "token-resolve", "check-target.invalid")
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}

		original := net.DefaultResolver
		var lookups atomic.Int32
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
				lookups.Add(1)
				return nil, fmt.Errorf("name resolution attempted in test")
			},
		}
		net.DefaultResolver = resolver
		t.Cleanup(func() { net.DefaultResolver = original })

		probeCtx, cancelProbe := context.WithTimeout(context.Background(), time.Second)
		defer cancelProbe()
		if _, err := resolver.LookupHost(probeCtx, "check-target.invalid"); err == nil {
			t.Fatal("resolver probe unexpectedly succeeded")
		}
		if lookups.Load() == 0 {
			t.Fatal("resolver probe was not recorded; the counter cannot prove a check made no lookup")
		}
		lookups.Store(0)

		ctx := withAccessContext(context.Background(), "token-resolve", "alpha-resolve")
		res := callHostTool(t, h.server.makeCheckHandler("alpha-resolve"), ctx, map[string]any{
			"host":    "check-target.invalid",
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolText(t, res,
			`AEGIS ALLOWED - the command would be allowed on host "alpha-resolve"; nothing was executed and a real call is checked again before it runs`)
		if got := lookups.Load(); got != 0 {
			t.Fatalf("check performed %d name lookup(s)", got)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-resolve"),
			"configured_host": "alpha-resolve",
			"operation_class": "uptime",
			"decision":        "PASS",
			"check":           true,
			"agent_reason":    "check host availability",
		})
	})
}

func writeDynamicCheckConfig(t *testing.T, h *isolationHarness, alias, token, pinnedHost string) {
	t.Helper()

	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	cfg := config.HostConfig{
		ConfigType:     config.ConfigTypeDynamic,
		Alias:          alias,
		SSHPort:        22,
		SSHUser:        "operator",
		AuthMethod:     config.AuthMethodKey,
		KeyPath:        filepath.Join(h.server.configsDir, "..", "keys", "alpha-host_id_ed25519"),
		RuleProfile:    "test-readonly",
		TimeoutSeconds: 5,
		PinnedHosts:    map[string]string{pinnedHost: fingerprint},
		APIKeys:        []config.APIKey{{Key: token}},
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal dynamic config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.server.configsDir, alias+".json"), data, 0o600); err != nil {
		t.Fatalf("write dynamic config: %v", err)
	}
}

func TestCheckRefusesStealthHostWithoutRevealingTheDecision(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["stealth_mode"] = true
		cfg["fake_response"] = "bash: command not found"
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	checkHandler := h.server.makeCheckHandler("alpha-host")

	allowedCommand := callHostTool(t, checkHandler, ctx, map[string]any{
		"command": "uptime",
		"reason":  "check host availability",
	})
	refusedCommand := callHostTool(t, checkHandler, ctx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "check host availability",
	})

	wantAnswer := "AEGIS BLOCKED - " + stealthCheckRefusal
	assertToolError(t, allowedCommand, wantAnswer)
	assertToolError(t, refusedCommand, wantAnswer)
	if resultText(t, allowedCommand) != resultText(t, refusedCommand) {
		t.Fatalf("stealth host check answers differ by command: %q vs %q",
			resultText(t, allowedCommand), resultText(t, refusedCommand))
	}
	if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
		t.Fatalf("stealth host check reached the host: auths=%d execs=%d", auths, execs)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 2 {
		t.Fatalf("expected two audit records, got %d: %s", len(entries), h.audit.String())
	}
	for _, entry := range entries {
		if entry["check"] != true || entry["decision"] != "FAIL" || entry["reason"] != stealthCheckRefusal {
			t.Fatalf("unexpected stealth check audit record: %v", entry)
		}
		if entry["operation_class"] != "unclassified" {
			t.Fatalf("stealth refusal recorded an operation class: %v", entry)
		}
	}

	realRes := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "run the command",
	})
	assertToolText(t, realRes, "bash: command not found")
}

func TestCheckToolSharesAuthorizationAndPreconditions(t *testing.T) {
	t.Run("unauthorized caller", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-beta", "beta-host")

		res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, `AEGIS BLOCKED - bearer token is not authorized for host "alpha-host"`)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-beta"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"check":           true,
			"reason":          "bearer token is not authorized for this host",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("removed host", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		handler := h.server.makeCheckHandler("alpha-host")
		if err := os.Remove(filepath.Join(h.server.configsDir, "alpha-host.json")); err != nil {
			t.Fatalf("remove config: %v", err)
		}
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
		h.audit.Reset()
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, handler, ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, `host "alpha-host" has been removed from the Aegis registry`)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"check":           true,
			"reason":          "host has been removed from the Aegis registry",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("empty command", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "   ",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "'command' parameter must be a non-empty string")
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"check":           true,
			"reason":          "'command' parameter must be a non-empty string",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("reason missing", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
		})

		assertToolError(t, res, "AEGIS BLOCKED - "+missingReasonMessage)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"check":           true,
			"reason":          missingReasonMessage,
		})
	})
}

func TestDynamicCheckRefusesMissingAndUnpinnedTargetAndAllowsPinnedTarget(t *testing.T) {
	t.Run("missing target host", func(t *testing.T) {
		h := newDynamicHarness(t, false, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")

		res := callHostTool(t, h.server.makeCheckHandler("alpha-dynamic"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "AEGIS BLOCKED - 'host' parameter must be a non-empty string")
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-dynamic",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"check":           true,
			"reason":          "'host' parameter must be a non-empty string",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("unpinned target host", func(t *testing.T) {
		h := newDynamicHarness(t, false, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")
		const target = "192.0.2.55"
		const pinReason = `host "192.0.2.55" has no pinned host key (add it to pinned_hosts); refusing to connect`

		realRes := callHostTool(t, h.server.makeToolHandler("alpha-dynamic"), ctx, map[string]any{
			"host":    target,
			"command": "uptime",
			"reason":  "run the command",
		})
		h.audit.Reset()
		checkRes := callHostTool(t, h.server.makeCheckHandler("alpha-dynamic"), ctx, map[string]any{
			"host":    target,
			"command": "uptime",
			"reason":  "check host availability",
		})

		if got, want := resultText(t, realRes), "SSH execution error: "+pinReason; got != want {
			t.Fatalf("real call unpinned answer = %q, want %q", got, want)
		}
		assertToolError(t, checkRes, "AEGIS BLOCKED - "+pinReason)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-dynamic",
			"operation_class": "uptime",
			"decision":        "FAIL",
			"check":           true,
			"reason":          pinReason,
			"agent_reason":    "check host availability",
		})
		if auths, execs := h.host.counters(); auths != 0 || execs != 0 {
			t.Fatalf("unpinned check reached the fixture host: auths=%d execs=%d", auths, execs)
		}
	})

	t.Run("pinned target host", func(t *testing.T) {
		h := newDynamicHarness(t, false, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")
		target, _, err := net.SplitHostPort(h.host.listener.Addr().String())
		if err != nil {
			t.Fatalf("split fixture address: %v", err)
		}
		target = config.NormalizeHost(target)

		res := callHostTool(t, h.server.makeCheckHandler("alpha-dynamic"), ctx, map[string]any{
			"host":    target,
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolText(t, res,
			`AEGIS ALLOWED - the command would be allowed on host "alpha-dynamic"; nothing was executed and a real call is checked again before it runs`)
		if auths, execs := h.host.counters(); auths != 0 || execs != 0 {
			t.Fatalf("pinned check reached the fixture host: auths=%d execs=%d", auths, execs)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-dynamic",
			"operation_class": "uptime",
			"decision":        "PASS",
			"check":           true,
			"agent_reason":    "check host availability",
		})
	})
}
