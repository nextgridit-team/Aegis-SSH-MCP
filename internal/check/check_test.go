package check

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/audit"
)

type goodHostFixture struct {
	configsDir  string
	rulesDir    string
	server      *sshFixture
	hostKey     fixtureKey
	clientKey   fixtureKey
	keyPath     string
	fingerprint string
	addr        string
	host        string
	port        int
}

func setupGoodHost(t *testing.T, alias string) goodHostFixture {
	t.Helper()

	configsDir := t.TempDir()
	rulesDir := newRulesDir(t)
	hostKey := newFixtureKey(t)
	clientKey := newFixtureKey(t)
	server := startSSHFixture(t, hostKey.signer(t), clientKey.pub)
	keyPath := writeFixtureKey(t, clientKey)
	fingerprint := gossh.FingerprintSHA256(hostKey.pub)
	host, port := addressPort(t, server.addr())
	writeHostConfig(t, configsDir, hostConfigOptions{
		alias:       alias,
		hostIP:      host,
		port:        port,
		profile:     "tight",
		keyPath:     keyPath,
		fingerprint: fingerprint,
		timeout:     3,
		apiKey:      "synthetic-bearer-token-value",
	})
	return goodHostFixture{
		configsDir: configsDir, rulesDir: rulesDir, server: server,
		hostKey: hostKey, clientKey: clientKey, keyPath: keyPath,
		fingerprint: fingerprint, addr: server.addr(), host: host, port: port,
	}
}

func TestRunChecksGoodHostWithoutRunningACommand(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-01")
	var auditLog bytes.Buffer
	logger := audit.NewWithWriter(&auditLog)
	report, err := Run(t.Context(), Options{
		ConfigsDir: fixture.configsDir,
		RulesDir:   fixture.rulesDir,
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if !report.OK || ExitCode(report) != 0 {
		t.Fatalf("expected a clean report, got %+v", report)
	}
	if len(report.Hosts) != 1 || report.Hosts[0].Alias != "web-01" {
		t.Fatalf("unexpected host report: %+v", report.Hosts)
	}
	for _, name := range []string{"settings", "name", "port", "host key", "sign-in", "rule profile"} {
		check := findCheck(t, report.Hosts[0], name)
		if !check.OK {
			t.Fatalf("check %q failed: %+v", name, check)
		}
	}
	accepts, auths, sessions, execs := fixture.server.counts()
	if accepts != 1 || auths != 1 || sessions != 0 || execs != 0 {
		t.Fatalf("unexpected server activity: accepts=%d auths=%d sessions=%d execs=%d", accepts, auths, sessions, execs)
	}

	lines := strings.Split(strings.TrimSpace(auditLog.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected one audit record, got %d: %s", len(lines), auditLog.String())
	}
	var entry audit.Entry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("decode audit record: %v", err)
	}
	if !entry.Check || entry.OperationClass != "host_check" || entry.Decision != "PASS" || entry.ConfiguredHost != "web-01" {
		t.Fatalf("unexpected audit record: %+v", entry)
	}
	if strings.Contains(auditLog.String(), "synthetic-bearer-token-value") {
		t.Fatal("audit record leaked the bearer token")
	}
	if strings.Contains(auditLog.String(), fixture.keyPath) {
		t.Fatal("audit record leaked the key path")
	}
}

func TestRunReportsUnreachableHost(t *testing.T) {
	t.Parallel()

	configsDir := t.TempDir()
	rulesDir := newRulesDir(t)
	host, port := closedPort(t)
	hostKey := newFixtureKey(t)
	clientKey := newFixtureKey(t)
	keyPath := writeFixtureKey(t, clientKey)
	writeHostConfig(t, configsDir, hostConfigOptions{
		alias:       "db-01",
		hostIP:      host,
		port:        port,
		profile:     "tight",
		keyPath:     keyPath,
		fingerprint: gossh.FingerprintSHA256(hostKey.pub),
		timeout:     2,
		apiKey:      "synthetic-bearer-token-value",
	})
	var auditLog bytes.Buffer
	report, err := Run(t.Context(), Options{
		ConfigsDir: configsDir, RulesDir: rulesDir, Logger: audit.NewWithWriter(&auditLog),
	})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if report.OK || ExitCode(report) != 1 {
		t.Fatalf("expected exit 1 for an unreachable host: %+v", report)
	}
	portCheck := findCheck(t, report.Hosts[0], "port")
	if portCheck.OK || !strings.Contains(portCheck.Message, "cannot reach") || !strings.Contains(portCheck.Message, "sshd is running") {
		t.Fatalf("unexpected port message: %+v", portCheck)
	}
	if strings.Contains(auditLog.String(), "synthetic-bearer-token-value") {
		t.Fatal("audit record leaked the bearer token")
	}
}

func TestRunSlowHostDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()

	configsDir := t.TempDir()
	rulesDir := newRulesDir(t)
	slowAddr := startStalledServer(t)
	slowHost, slowPort := addressPort(t, slowAddr)

	hostKey := newFixtureKey(t)
	clientKey := newFixtureKey(t)
	server := startSSHFixture(t, hostKey.signer(t), clientKey.pub)
	keyPath := writeFixtureKey(t, clientKey)
	fingerprint := gossh.FingerprintSHA256(hostKey.pub)
	goodHost, goodPort := addressPort(t, server.addr())

	writeHostConfig(t, configsDir, hostConfigOptions{
		alias: "slow-host", hostIP: slowHost, port: slowPort, profile: "tight",
		keyPath: keyPath, fingerprint: fingerprint, timeout: 1, apiKey: "synthetic-slow-token",
	})
	writeHostConfig(t, configsDir, hostConfigOptions{
		alias: "good-host", hostIP: goodHost, port: goodPort, profile: "tight",
		keyPath: keyPath, fingerprint: fingerprint, timeout: 3, apiKey: "synthetic-good-token",
	})

	started := time.Now()
	report, err := Run(t.Context(), Options{ConfigsDir: configsDir, RulesDir: rulesDir, Concurrency: 2})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("check took %s; a slow host must not hold the others", elapsed)
	}
	if len(report.Hosts) != 2 {
		t.Fatalf("expected two host reports, got %d", len(report.Hosts))
	}
	byAlias := map[string]HostReport{}
	for _, host := range report.Hosts {
		byAlias[host.Alias] = host
	}
	slow, good := byAlias["slow-host"], byAlias["good-host"]
	slowKeyCheck := findCheck(t, slow, "host key")
	if slowKeyCheck.OK || !strings.Contains(slowKeyCheck.Message, "limit") {
		t.Fatalf("unexpected slow host report: %+v", slow)
	}
	if !good.OK {
		t.Fatalf("expected the good host to pass: %+v", good)
	}
}

func TestRunReportsChangedHostKeyWithoutSendingCredentials(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-02")
	configsDir := t.TempDir()
	otherKey := newFixtureKey(t)
	writeHostConfig(t, configsDir, hostConfigOptions{
		alias:       "web-02",
		hostIP:      fixture.host,
		port:        fixture.port,
		profile:     "tight",
		keyPath:     fixture.keyPath,
		fingerprint: gossh.FingerprintSHA256(otherKey.pub),
		timeout:     3,
		apiKey:      "synthetic-bearer-token-value",
	})
	report, err := Run(t.Context(), Options{ConfigsDir: configsDir, RulesDir: fixture.rulesDir})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	hostKeyCheck := findCheck(t, report.Hosts[0], "host key")
	if hostKeyCheck.OK {
		t.Fatalf("expected the host key check to fail: %+v", hostKeyCheck)
	}
	for _, want := range []string{
		gossh.FingerprintSHA256(fixture.hostKey.pub),
		gossh.FingerprintSHA256(otherKey.pub),
		"never accepts or saves a new key",
	} {
		if !strings.Contains(hostKeyCheck.Message, want) {
			t.Fatalf("host key message missing %q: %s", want, hostKeyCheck.Message)
		}
	}
	_, auths, _, execs := fixture.server.counts()
	if auths != 0 || execs != 0 {
		t.Fatalf("credentials reached the server after a key mismatch: auths=%d execs=%d", auths, execs)
	}
}

func TestRunReportsRejectedKey(t *testing.T) {
	t.Parallel()

	configsDir := t.TempDir()
	rulesDir := newRulesDir(t)
	hostKey := newFixtureKey(t)
	authorized := newFixtureKey(t)
	unauthorized := newFixtureKey(t)
	server := startSSHFixture(t, hostKey.signer(t), authorized.pub)
	host, port := addressPort(t, server.addr())
	writeHostConfig(t, configsDir, hostConfigOptions{
		alias: "app-01", hostIP: host, port: port, profile: "tight",
		keyPath: writeFixtureKey(t, unauthorized), fingerprint: gossh.FingerprintSHA256(hostKey.pub),
		timeout: 3, apiKey: "synthetic-bearer-token-value",
	})
	report, err := Run(t.Context(), Options{ConfigsDir: configsDir, RulesDir: rulesDir})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if report.OK || ExitCode(report) != 1 {
		t.Fatalf("expected exit 1 for a rejected key: %+v", report)
	}
	signIn := findCheck(t, report.Hosts[0], "sign-in")
	if signIn.OK || !strings.Contains(signIn.Message, "did not accept the sign-in") || !strings.Contains(signIn.Message, "authorized_keys") {
		t.Fatalf("unexpected sign-in message: %+v", signIn)
	}
	_, _, _, execs := server.counts()
	if execs != 0 {
		t.Fatalf("check ran %d command(s)", execs)
	}
}

func TestRunReportsUnresolvedHostName(t *testing.T) {
	t.Parallel()

	configsDir := t.TempDir()
	rulesDir := newRulesDir(t)
	hostKey := newFixtureKey(t)
	clientKey := newFixtureKey(t)
	writeHostConfig(t, configsDir, hostConfigOptions{
		alias:       "name-host",
		hostIP:      "host.invalid",
		port:        22,
		profile:     "tight",
		keyPath:     writeFixtureKey(t, clientKey),
		fingerprint: gossh.FingerprintSHA256(hostKey.pub),
		timeout:     1,
		apiKey:      "synthetic-bearer-token-value",
	})
	report, err := Run(t.Context(), Options{ConfigsDir: configsDir, RulesDir: rulesDir})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if report.OK || ExitCode(report) != 1 {
		t.Fatalf("expected exit 1 for an unresolved host name: %+v", report)
	}
	nameResult := findCheck(t, report.Hosts[0], "name")
	if nameResult.OK || !strings.Contains(nameResult.Message, "did not resolve") || !strings.Contains(nameResult.Message, "Check host_ip") {
		t.Fatalf("unexpected name check message: %+v", nameResult)
	}
	port := findCheck(t, report.Hosts[0], "port")
	if port.OK || !strings.Contains(port.Message, "not checked") {
		t.Fatalf("expected later checks to be skipped after the name failed: %+v", port)
	}
}

func TestRunReportsBrokenAndMissingProfiles(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-03")
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias: "web-04", hostIP: fixture.host, port: fixture.port, profile: "missing-profile",
		keyPath: fixture.keyPath, fingerprint: fixture.fingerprint, timeout: 3, apiKey: "synthetic-token-04",
	})
	writeRuleFile(t, fixture.rulesDir, "broken.json", `{"profile_name":`)
	report, err := Run(t.Context(), Options{ConfigsDir: fixture.configsDir, RulesDir: fixture.rulesDir})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if report.OK {
		t.Fatalf("expected a failed report: %+v", report)
	}
	var missing HostReport
	var brokenProfile bool
	for _, host := range report.Hosts {
		if host.Alias == "web-04" {
			missing = host
		}
	}
	if !strings.Contains(findCheck(t, missing, "rule profile").Message, "missing-profile") {
		t.Fatalf("missing profile was not reported on the host: %+v", missing)
	}
	var missingReport bool
	for _, profile := range report.RuleProfiles {
		if profile.Name == "missing-profile" && !profile.Valid {
			missingReport = true
		}
		if profile.Name == "broken.json" && !profile.Valid && profile.Error != "" {
			brokenProfile = true
		}
	}
	if !missingReport || !brokenProfile {
		t.Fatalf("unexpected rule profile reports: %+v", report.RuleProfiles)
	}
}

func TestRunReportsBrokenHostConfigBesideGoodHost(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-05")
	brokenPath := filepath.Join(fixture.configsDir, "broken.json")
	if err := os.WriteFile(brokenPath, []byte(`{"alias":`), 0o600); err != nil {
		t.Fatalf("write broken config: %v", err)
	}
	report, err := Run(t.Context(), Options{ConfigsDir: fixture.configsDir, RulesDir: fixture.rulesDir})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if report.OK || ExitCode(report) != 1 {
		t.Fatalf("expected exit 1 with a broken config: %+v", report)
	}
	var brokenSeen, goodSeen bool
	for _, host := range report.Hosts {
		switch host.Alias {
		case "broken":
			brokenSeen = true
			settings := findCheck(t, host, "settings")
			if settings.OK || !strings.Contains(settings.Message, "Fix the file") {
				t.Fatalf("unexpected broken config message: %+v", settings)
			}
		case "web-05":
			goodSeen = host.OK
		}
	}
	if !brokenSeen || !goodSeen {
		t.Fatalf("expected both reports: %+v", report.Hosts)
	}
}

func TestRunFiltersOneHost(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-06")
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias: "web-07", hostIP: fixture.host, port: fixture.port, profile: "tight",
		keyPath: fixture.keyPath, fingerprint: fixture.fingerprint, timeout: 3, apiKey: "synthetic-token-07",
	})
	report, err := Run(t.Context(), Options{
		ConfigsDir: fixture.configsDir, RulesDir: fixture.rulesDir, HostAlias: "web-07",
	})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if len(report.Hosts) != 1 || report.Hosts[0].Alias != "web-07" {
		t.Fatalf("filter did not keep one host: %+v", report.Hosts)
	}
	if _, err := Run(t.Context(), Options{
		ConfigsDir: fixture.configsDir, RulesDir: fixture.rulesDir, HostAlias: "absent",
	}); err == nil {
		t.Fatal("expected an unknown host alias to be refused")
	}
}

func TestRunFiltersValidHostByConfigFileName(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-16")
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias: "webserver", hostIP: fixture.host, port: fixture.port, profile: "tight",
		keyPath: fixture.keyPath, fingerprint: fixture.fingerprint, timeout: 3, apiKey: "synthetic-token-16",
	})
	from := filepath.Join(fixture.configsDir, "webserver.json")
	to := filepath.Join(fixture.configsDir, "myhost.json")
	if err := os.Rename(from, to); err != nil {
		t.Fatalf("rename host config: %v", err)
	}
	for _, selection := range []string{"myhost", "webserver"} {
		report, err := Run(t.Context(), Options{
			ConfigsDir: fixture.configsDir, RulesDir: fixture.rulesDir, HostAlias: selection,
		})
		if err != nil {
			t.Fatalf("run check with --host %q: %v", selection, err)
		}
		if len(report.Hosts) != 1 || report.Hosts[0].Alias != "webserver" {
			t.Fatalf("filter by %q did not keep the valid host: %+v", selection, report.Hosts)
		}
	}
}

func TestRunReportsLooseRulesAndAcceptsTightProfile(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-08")
	writeRuleFile(t, fixture.rulesDir, "loose.json", `{
  "profile_name": "loose",
  "executable_whitelist_regex": ["^bash$"],
  "whitelist_regex": ["^bash(\\s+.*)?$"]
}`)
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias: "web-09", hostIP: fixture.host, port: fixture.port, profile: "loose",
		keyPath: fixture.keyPath, fingerprint: fixture.fingerprint, timeout: 3, apiKey: "synthetic-token-09",
	})
	report, err := Run(t.Context(), Options{ConfigsDir: fixture.configsDir, RulesDir: fixture.rulesDir})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if report.OK || ExitCode(report) != 1 {
		t.Fatalf("expected exit 1 for loose rules: %+v", report)
	}
	var looseFound bool
	for _, profile := range report.RuleProfiles {
		if profile.Name != "loose" {
			continue
		}
		if !profile.Valid || len(profile.Findings) == 0 {
			t.Fatalf("expected loose findings: %+v", profile)
		}
		for _, finding := range profile.Findings {
			if finding.Rule == "" || finding.Reason == "" || finding.TighterExample == "" {
				t.Fatalf("incomplete finding: %+v", finding)
			}
		}
		looseFound = true
	}
	if !looseFound {
		t.Fatalf("loose profile missing from report: %+v", report.RuleProfiles)
	}
}

func TestRunChecksDynamicProfileTargets(t *testing.T) {
	t.Parallel()

	configsDir := t.TempDir()
	rulesDir := newRulesDir(t)
	hostKey := newFixtureKey(t)
	clientKey := newFixtureKey(t)
	server := startSSHFixture(t, hostKey.signer(t), clientKey.pub)
	host, port := addressPort(t, server.addr())
	writeDynamicHostConfig(t, configsDir, dynamicHostOptions{
		alias: "dyn-01", keyPath: writeFixtureKey(t, clientKey), profile: "tight",
		pinned: map[string]string{host: gossh.FingerprintSHA256(hostKey.pub)}, port: port, timeout: 3,
	})

	report, err := Run(t.Context(), Options{ConfigsDir: configsDir, RulesDir: rulesDir})
	if err != nil {
		t.Fatalf("run check: %v", err)
	}
	if !report.OK || len(report.Hosts) != 1 {
		t.Fatalf("unexpected dynamic report: %+v", report)
	}
	hostReport := report.Hosts[0]
	if hostReport.Alias != "dyn-01" || hostReport.Host != host || hostReport.Address != host || !hostReport.OK {
		t.Fatalf("unexpected dynamic host report: %+v", hostReport)
	}
}

func TestRunFailsWhenDirectoriesAreMissing(t *testing.T) {
	t.Parallel()

	configsDir := t.TempDir()
	rulesDir := newRulesDir(t)
	if _, err := Run(t.Context(), Options{ConfigsDir: filepath.Join(configsDir, "absent"), RulesDir: rulesDir}); err == nil {
		t.Fatal("expected a missing configs directory to fail")
	}
	if _, err := Run(t.Context(), Options{ConfigsDir: configsDir, RulesDir: filepath.Join(rulesDir, "absent")}); err == nil {
		t.Fatal("expected a missing rules directory to fail")
	}
	if _, err := Run(t.Context(), Options{ConfigsDir: configsDir, RulesDir: rulesDir}); err != nil {
		t.Fatalf("empty configs directory should still run: %v", err)
	}
}
