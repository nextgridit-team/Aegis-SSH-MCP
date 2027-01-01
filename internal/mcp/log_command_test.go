package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

const allowUptimeArgsProfile = `{"profile_name":"test-readonly","executable_whitelist_regex":["^uptime$"],"whitelist_regex":["^uptime( .*)?$"]}`

func writeUptimeArgsProfile(t *testing.T, h *isolationHarness) {
	t.Helper()

	path := filepath.Join(h.server.rulesDir, "test-readonly.json")
	if err := os.WriteFile(path, []byte(allowUptimeArgsProfile), 0o600); err != nil {
		t.Fatalf("write rule profile: %v", err)
	}
	if err := h.server.ruleEngine.LoadAll(); err != nil {
		t.Fatalf("reload rule profiles: %v", err)
	}
}

func enableRedaction(t *testing.T, h *isolationHarness, patterns ...string) {
	t.Helper()

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["log_commands"] = true
		cfg["redaction_enabled"] = true
		cfg["redaction_patterns"] = patterns
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()

	oldStderr := os.Stderr
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}
	os.Stderr = writer
	defer func() { os.Stderr = oldStderr }()

	fn()

	if err := writer.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stderr pipe: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close stderr reader: %v", err)
	}
	return string(data)
}

func TestAuditOmitsArgumentsWhenLogCommandsOffOrMissing(t *testing.T) {
	const argumentSecret = "SYNTHETIC-LOG-OFF-ARGUMENT-SECRET-6c2a"
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	writeUptimeArgsProfile(t, h)
	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeToolHandler("alpha-host")

	callPair := func() {
		allowed := callHostTool(t, handler, ctxAlpha, map[string]any{
			"command": "uptime secret=" + argumentSecret,
			"reason":  "check host availability",
		})
		if allowed.IsError {
			t.Fatalf("allowed command was refused: %+v", allowed)
		}
		refused := callHostTool(t, handler, ctxAlpha, map[string]any{
			"command": "printf secret=" + argumentSecret,
			"reason":  "check host availability",
		})
		if !refused.IsError {
			t.Fatalf("refused command was allowed: %+v", refused)
		}
	}
	assertOmitted := func() {
		logged := h.audit.String()
		if strings.Contains(logged, argumentSecret) {
			t.Fatalf("audit output leaked the argument while log_commands was off: %s", logged)
		}
		for _, entry := range decodeAudit(t, h.audit) {
			if _, ok := entry["command"]; ok {
				t.Fatalf("audit entry has a command field while log_commands is off: %v", entry)
			}
			if _, ok := entry["target_host"]; ok {
				t.Fatalf("audit entry has a target_host field while log_commands is off: %v", entry)
			}
		}
	}

	callPair()
	assertOmitted()

	h.audit.Reset()
	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["log_commands"] = false
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	callPair()
	assertOmitted()
}

func TestLogCommandsRecordsRedactedCommandForAllowedRefusedAndUnparsable(t *testing.T) {
	const (
		allowedSecret  = "SYNTHETIC-ALLOWED-SECRET-11a4"
		refusedSecret  = "SYNTHETIC-REFUSED-SECRET-22b5"
		unparsedSecret = "SYNTHETIC-UNPARSED-SECRET-33c6"
	)
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	writeUptimeArgsProfile(t, h)
	enableRedaction(t, h, `(?i)secret[=:\s]+\S+`)

	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeToolHandler("alpha-host")

	allowed := callHostTool(t, handler, ctxAlpha, map[string]any{
		"command": "uptime    secret=" + allowedSecret,
		"reason":  "check host availability",
	})
	if allowed.IsError {
		t.Fatalf("allowed command was refused: %+v", allowed)
	}
	refused := callHostTool(t, handler, ctxAlpha, map[string]any{
		"command": "printf secret=" + refusedSecret,
		"reason":  "check host availability",
	})
	if !refused.IsError {
		t.Fatalf("refused command was allowed: %+v", refused)
	}
	unparsable := callHostTool(t, handler, ctxAlpha, map[string]any{
		"command": `uptime "secret=` + unparsedSecret,
		"reason":  "check host availability",
	})
	if !unparsable.IsError {
		t.Fatalf("unparsable command was allowed: %+v", unparsable)
	}

	logged := h.audit.String()
	for _, secret := range []string{allowedSecret, refusedSecret, unparsedSecret} {
		if strings.Contains(logged, secret) {
			t.Fatalf("audit output leaked %q: %s", secret, logged)
		}
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 3 {
		t.Fatalf("expected three audit entries, got %d: %s", len(entries), logged)
	}
	wantCommands := []string{
		"uptime [REDACTED]",
		"printf [REDACTED]",
		`uptime "[REDACTED]`,
	}
	wantDecisions := []string{"PASS", "FAIL", "FAIL"}
	for i := range entries {
		if entries[i]["command"] != wantCommands[i] {
			t.Fatalf("entry %d command = %v, want %q", i, entries[i]["command"], wantCommands[i])
		}
		if entries[i]["decision"] != wantDecisions[i] {
			t.Fatalf("entry %d decision = %v, want %q", i, entries[i]["decision"], wantDecisions[i])
		}
	}
	if !strings.Contains(logged, "[REDACTED]") {
		t.Fatalf("expected redaction marker in audit output: %s", logged)
	}
}

func TestLogCommandsRecordsRedactedCommandForFailedAndCancelled(t *testing.T) {
	t.Run("failed", func(t *testing.T) {
		const secret = "SYNTHETIC-FAILED-SECRET-44d7"
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		writeUptimeArgsProfile(t, h)
		enableRedaction(t, h, `(?i)secret[=:\s]+\S+`)

		if err := h.alpha.listener.Close(); err != nil {
			t.Fatalf("close fixture listener: %v", err)
		}
		ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctxAlpha, map[string]any{
			"command": "uptime secret=" + secret,
			"reason":  "check host availability",
		})
		if !res.IsError {
			t.Fatalf("command against a closed listener should fail: %+v", res)
		}

		if strings.Contains(h.audit.String(), secret) {
			t.Fatalf("audit output leaked %q: %s", secret, h.audit.String())
		}
		entries := decodeAudit(t, h.audit)
		if len(entries) != 1 || entries[0]["decision"] != "ERROR" {
			t.Fatalf("expected one ERROR audit entry, got %v", entries)
		}
		if entries[0]["command"] != "uptime [REDACTED]" {
			t.Fatalf("failed command field = %v, want redacted normalized text", entries[0]["command"])
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		const secret = "SYNTHETIC-CANCELLED-SECRET-55e8"
		h := newIsolationHarness(t, harnessOptions{
			alphaOutput: "late response",
			alphaDelay:  time.Second,
			betaOutput:  "beta-up",
		})
		writeUptimeArgsProfile(t, h)
		enableRedaction(t, h, `(?i)secret[=:\s]+\S+`)

		ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		ctx, cancel := context.WithTimeout(ctxAlpha, 150*time.Millisecond)
		defer cancel()
		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime secret=" + secret,
			"reason":  "check host availability",
		})
		if !res.IsError {
			t.Fatalf("cancelled command should fail: %+v", res)
		}

		if strings.Contains(h.audit.String(), secret) {
			t.Fatalf("audit output leaked %q: %s", secret, h.audit.String())
		}
		entries := decodeAudit(t, h.audit)
		if len(entries) != 1 || entries[0]["decision"] != "CANCELLED" {
			t.Fatalf("expected one CANCELLED audit entry, got %v", entries)
		}
		if entries[0]["command"] != "uptime [REDACTED]" {
			t.Fatalf("cancelled command field = %v, want redacted normalized text", entries[0]["command"])
		}
	})
}

func TestLogCommandsRedactsCompleteTextBeforeLengthLimit(t *testing.T) {
	const secret = "SYNTHETIC-BOUNDARY-SECRET-4d81"
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	enableRedaction(t, h, `secret=[A-Za-z0-9-]+:`)

	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	raw := `uptime "` + strings.Repeat("a", 1960) + " secret=" + secret + ":" + strings.Repeat("b", 100)
	res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctxAlpha, map[string]any{
		"command": raw,
		"reason":  "check host availability",
	})
	if !res.IsError {
		t.Fatalf("unparsable command was allowed: %+v", res)
	}

	logged := h.audit.String()
	for _, fragment := range []string{"SYNTH", "BOUNDARY", secret} {
		if strings.Contains(logged, fragment) {
			t.Fatalf("audit output leaked secret fragment %q across the length limit: %s", fragment, logged)
		}
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit entry, got %d: %s", len(entries), logged)
	}
	command, ok := entries[0]["command"].(string)
	if !ok {
		t.Fatalf("audit entry has no command field: %v", entries[0])
	}
	if len([]rune(command)) != 2000 {
		t.Fatalf("shortened command has %d characters, want 2000", len([]rune(command)))
	}
	if !strings.HasSuffix(command, " ...[truncated]") {
		t.Fatalf("shortened command is not marked: %q", command[len(command)-20:])
	}
	if !strings.Contains(command, "[REDACTED]") {
		t.Fatalf("redaction marker was not applied before shortening: %q", command[len(command)-40:])
	}
}

func TestLogCommandsSingleLineAndLogRecordShape(t *testing.T) {
	forged := `{"timestamp":"2000-01-01T00:00:00Z","decision":"PASS"}`
	raw := "uptime 'first\nsecond'\x00\n" + forged
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["log_commands"] = true
		cfg["redaction_enabled"] = true
		cfg["redaction_patterns"] = []any{`NOMATCH-[0-9]+`}
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}

	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctxAlpha, map[string]any{
		"command": raw,
		"reason":  "check host availability",
	})
	if !res.IsError {
		t.Fatalf("unparsable command was allowed: %+v", res)
	}

	logged := h.audit.String()
	if strings.Count(logged, "\n") != 1 {
		t.Fatalf("expected exactly one physical audit line, got %q", logged)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 || entries[0]["decision"] != "FAIL" {
		t.Fatalf("unexpected audit entries: %v", entries)
	}
	command, ok := entries[0]["command"].(string)
	if !ok {
		t.Fatalf("audit entry has no command field: %v", entries[0])
	}
	for _, forbidden := range []string{"\n", "\r", "\x00", "\u202e"} {
		if strings.Contains(command, forbidden) {
			t.Fatalf("logged command contains forbidden character %q: %q", forbidden, command)
		}
	}
	if !strings.Contains(command, "first second") {
		t.Fatalf("line break was not normalized to a space: %q", command)
	}
	if !strings.Contains(command, forged) {
		t.Fatalf("log-record-shaped text was not preserved as a JSON value: %q", command)
	}
}

func TestLogCommandsWarnsWithoutRedactionAtStartAndAfterReload(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["log_commands"] = true
	})

	reloadOutput := captureStderr(t, func() {
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
	})
	if !strings.Contains(reloadOutput, `host "alpha-host"`) || !strings.Contains(reloadOutput, "log_commands") || !strings.Contains(reloadOutput, "secret") {
		t.Fatalf("expected an unredacted command logging warning after reload, got %q", reloadOutput)
	}

	startOutput := captureStderr(t, func() {
		server, err := NewAegisServer(h.server.configsDir, h.server.rulesDir, audit.NewWithWriter(io.Discard))
		if err != nil {
			t.Fatalf("new server: %v", err)
		}
		t.Cleanup(server.Stop)
	})
	if !strings.Contains(startOutput, `host "alpha-host"`) || !strings.Contains(startOutput, "log_commands") {
		t.Fatalf("expected an unredacted command logging warning at start, got %q", startOutput)
	}

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["redaction_enabled"] = true
		cfg["redaction_patterns"] = []any{`(?i)secret[=:\s]+\S+`}
	})
	quietOutput := captureStderr(t, func() {
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
	})
	if strings.Contains(quietOutput, "log_commands") {
		t.Fatalf("unexpected warning with redaction enabled and patterns set: %q", quietOutput)
	}

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["redaction_patterns"] = []any{}
	})
	emptyPatternsOutput := captureStderr(t, func() {
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
	})
	if !strings.Contains(emptyPatternsOutput, `host "alpha-host"`) {
		t.Fatalf("expected a warning when redaction is enabled without patterns, got %q", emptyPatternsOutput)
	}
}

func TestLogCommandsSettingFollowsConfigReload(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeToolHandler("alpha-host")

	call := func() {
		res := callHostTool(t, handler, ctxAlpha, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})
		if res.IsError {
			t.Fatalf("uptime was refused: %+v", res)
		}
	}
	entry := func() map[string]any {
		entries := decodeAudit(t, h.audit)
		if len(entries) == 0 {
			t.Fatal("audit buffer has no entries")
		}
		return entries[len(entries)-1]
	}

	call()
	if _, ok := entry()["command"]; ok {
		t.Fatalf("command logged before log_commands was enabled: %v", entry())
	}

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["log_commands"] = true
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	call()
	if got := entry()["command"]; got != "uptime" {
		t.Fatalf("command after enabling log_commands on reload = %v, want uptime", got)
	}

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["log_commands"] = false
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	call()
	if _, ok := entry()["command"]; ok {
		t.Fatalf("command still logged after disabling log_commands on reload: %v", entry())
	}
}

type dynamicHarness struct {
	server *AegisServer
	audit  *bytes.Buffer
	host   *sshFixture
}

func newDynamicHarness(t *testing.T, logCommands bool, output string) *dynamicHarness {
	t.Helper()

	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	keysDir := filepath.Join(root, "keys")
	for _, dir := range []string{configsDir, rulesDir, keysDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "test-readonly.json"), []byte(allowUptimeArgsProfile), 0o600); err != nil {
		t.Fatalf("write rule profile: %v", err)
	}

	hostKey := newFixtureKey(t)
	clientKey := newFixtureKey(t)
	fixture := newSSHFixture(t, hostKey.signer, clientKey.public, output, 0)

	host, portText, err := net.SplitHostPort(fixture.listener.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	cfg := config.HostConfig{
		ConfigType:        config.ConfigTypeDynamic,
		Alias:             "alpha-dynamic",
		SSHPort:           port,
		SSHUser:           "operator",
		AuthMethod:        config.AuthMethodKey,
		KeyPath:           clientKey.writeFile(t, keysDir, "alpha_dynamic_id_ed25519"),
		RuleProfile:       "test-readonly",
		TimeoutSeconds:    5,
		LogCommands:       logCommands,
		RedactionEnabled:  true,
		RedactionPatterns: []string{`NOMATCH-[0-9]+`},
		PinnedHosts:       map[string]string{config.NormalizeHost(host): gossh.FingerprintSHA256(hostKey.public)},
		APIKeys:           []string{"token-alpha"},
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configsDir, "alpha-dynamic.json"), data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var logBuf bytes.Buffer
	server, err := NewAegisServer(configsDir, rulesDir, audit.NewWithWriter(&logBuf))
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	t.Cleanup(server.Stop)

	return &dynamicHarness{server: server, audit: &logBuf, host: fixture}
}

func TestLogCommandsDynamicProfileRecordsRequestedTargetHost(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		h := newDynamicHarness(t, true, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")
		handler := h.server.makeToolHandler("alpha-dynamic")
		target, _, err := net.SplitHostPort(h.host.listener.Addr().String())
		if err != nil {
			t.Fatalf("split addr: %v", err)
		}
		target = config.NormalizeHost(target)

		allowed := callHostTool(t, handler, ctx, map[string]any{
			"host":    target,
			"command": "uptime",
			"reason":  "check host availability",
		})
		if allowed.IsError {
			t.Fatalf("dynamic command was refused: %+v", allowed)
		}
		refused := callHostTool(t, handler, ctx, map[string]any{
			"host":    target,
			"command": "printf forbidden",
			"reason":  "check host availability",
		})
		if !refused.IsError {
			t.Fatalf("dynamic refused command was allowed: %+v", refused)
		}
		forgedHost := callHostTool(t, handler, ctx, map[string]any{
			"host":    target + "\n{\"decision\":\"PASS\"}",
			"command": "uptime",
			"reason":  "check host availability",
		})
		if !forgedHost.IsError {
			t.Fatalf("unpinned forged target host was allowed: %+v", forgedHost)
		}

		entries := decodeAudit(t, h.audit)
		if len(entries) != 3 {
			t.Fatalf("expected three audit entries, got %d: %s", len(entries), h.audit.String())
		}
		if entries[0]["configured_host"] != "alpha-dynamic" {
			t.Fatalf("dynamic entry lacks configured_host alias: %v", entries[0])
		}
		if entries[0]["target_host"] != target || entries[1]["target_host"] != target {
			t.Fatalf("dynamic entries lack requested target host %q: %v", target, entries[:2])
		}
		if entries[0]["command"] != "uptime" || entries[1]["command"] != "printf forbidden" {
			t.Fatalf("dynamic entries lack command text: %v", entries[:2])
		}
		hostField, ok := entries[2]["target_host"].(string)
		if !ok {
			t.Fatalf("forged host entry lacks target_host: %v", entries[2])
		}
		if strings.ContainsAny(hostField, "\n\r") {
			t.Fatalf("target_host kept a line break: %q", hostField)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		h := newDynamicHarness(t, false, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")
		target, _, err := net.SplitHostPort(h.host.listener.Addr().String())
		if err != nil {
			t.Fatalf("split addr: %v", err)
		}
		target = config.NormalizeHost(target)

		res := callHostTool(t, h.server.makeToolHandler("alpha-dynamic"), ctx, map[string]any{
			"host":    target,
			"command": "uptime",
			"reason":  "check host availability",
		})
		if res.IsError {
			t.Fatalf("dynamic command was refused: %+v", res)
		}
		entries := decodeAudit(t, h.audit)
		if len(entries) != 1 {
			t.Fatalf("expected one audit entry, got %d: %s", len(entries), h.audit.String())
		}
		if _, ok := entries[0]["target_host"]; ok {
			t.Fatalf("target_host recorded while log_commands is off: %v", entries[0])
		}
		if _, ok := entries[0]["command"]; ok {
			t.Fatalf("command recorded while log_commands is off: %v", entries[0])
		}
	})
}

func TestLoggedTextIsOmittedWhenRedactionFails(t *testing.T) {
	t.Parallel()

	cfg := &config.HostConfig{
		ConfigType:        config.ConfigTypeDynamic,
		LogCommands:       true,
		RedactionEnabled:  true,
		RedactionPatterns: []string{`(secret=\S+`},
	}
	if got := loggedCommand("uptime secret=SYNTHETIC-VALUE", cfg); got != "" {
		t.Fatalf("command returned when redaction failed: %q", got)
	}
	if got := loggedTargetHost("host.example.com", cfg); got != "" {
		t.Fatalf("target host returned when redaction failed: %q", got)
	}
}

func TestLoggedTextRedactsCompleteNormalizedText(t *testing.T) {
	t.Parallel()

	const secret = "SYNTHETIC-BEARER-ARG-SECRET-5k9d"
	cfg := &config.HostConfig{
		ConfigType:        config.ConfigTypeDynamic,
		LogCommands:       true,
		RedactionEnabled:  true,
		RedactionPatterns: []string{`(?i)bearer[[:space:]]+[^[:space:]]+`},
	}

	t.Run("command", func(t *testing.T) {
		got := loggedCommand("echo bearer\u200b"+secret, cfg)
		if strings.Contains(got, secret) || got != "echo [REDACTED]" {
			t.Fatalf("unexpected redacted command: %q", got)
		}
	})
	t.Run("target_host", func(t *testing.T) {
		got := loggedTargetHost("bearer\u200b"+secret, cfg)
		if strings.Contains(got, secret) || got != "[REDACTED]" {
			t.Fatalf("unexpected redacted target host: %q", got)
		}
	})
}

func TestLoggedTextRedactsSpellingAcrossLineBreak(t *testing.T) {
	t.Parallel()

	const secret = "SYNTHETIC-LINE-ARG-SECRET-7m3v"
	cfg := &config.HostConfig{
		ConfigType:        config.ConfigTypeDynamic,
		LogCommands:       true,
		RedactionEnabled:  true,
		RedactionPatterns: []string{`token=\n\S+`},
	}

	gotCommand := loggedCommand("echo token=\n"+secret, cfg)
	if strings.Contains(gotCommand, secret) {
		t.Fatalf("redaction missed the synthetic secret in command: %q", gotCommand)
	}
	if gotCommand != "echo [REDACTED]" {
		t.Fatalf("unexpected redacted command: %q", gotCommand)
	}

	gotHost := loggedTargetHost("token=\n"+secret, cfg)
	if strings.Contains(gotHost, secret) {
		t.Fatalf("redaction missed the synthetic secret in target host: %q", gotHost)
	}
	if gotHost != "[REDACTED]" {
		t.Fatalf("unexpected redacted target host: %q", gotHost)
	}
}
