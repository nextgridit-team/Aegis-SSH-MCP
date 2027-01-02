package check

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
	sshexec "aegis-ssh-mcp/internal/ssh"
)

const (
	checkSettings  = "settings"
	checkName      = "name"
	checkPort      = "port"
	checkHostKey   = "host key"
	checkSignIn    = "sign-in"
	checkProfile   = "rule profile"
	hostCheckClass = "host_check"
)

// checkTaskRun evaluates one task and writes its audit record when a
// connection was attempted.
func checkTaskRun(ctx context.Context, task checkTask, profiles *profileIndex, logger *audit.Logger) HostReport {
	if task.cfg == nil {
		message := fmt.Sprintf("config file %s: %v. Fix the file and run the check again.", task.entry.File, task.entry.Err)
		return HostReport{
			Alias: task.entry.Alias,
			OK:    false,
			Checks: []Line{{
				Name:    checkSettings,
				OK:      false,
				Message: message,
			}},
		}
	}
	report := HostReport{
		Alias:   task.cfg.Alias,
		Address: task.target,
		Port:    task.cfg.SSHPort,
		User:    task.cfg.SSHUser,
		Profile: task.cfg.RuleProfile,
	}
	if task.cfg.ConfigType == config.ConfigTypeDynamic {
		report.Host = task.target
	}

	started := time.Now()
	hostCtx, cancel := context.WithTimeout(ctx, task.timeout)
	defer cancel()

	report.Checks = append(report.Checks, Line{
		Name: checkSettings, OK: true, Message: "settings valid",
	})
	nameResult := nameCheck(hostCtx, task.target)
	report.Checks = append(report.Checks, nameResult)

	probed := false
	if nameResult.OK {
		probed = true
		probe := sshexec.ProbeContext(hostCtx, task.cfg, task.target)
		report.Checks = append(report.Checks,
			portCheck(task, probe),
			hostKeyCheck(task, probe),
			signInCheck(task, probe),
		)
	} else {
		report.Checks = append(report.Checks, skippedChecks(nameResult.Message, checkPort, checkHostKey, checkSignIn)...)
	}
	report.Checks = append(report.Checks, profileCheck(task.cfg.RuleProfile, profiles))
	report.OK = allChecksOK(report.Checks)

	if probed && logger != nil {
		recordAudit(logger, task, report, time.Since(started))
	}
	return report
}

func allChecksOK(checks []Line) bool {
	for _, check := range checks {
		if !check.OK {
			return false
		}
	}
	return true
}

func skippedChecks(reason string, names ...string) []Line {
	out := make([]Line, 0, len(names))
	for _, name := range names {
		out = append(out, Line{
			Name:    name,
			OK:      false,
			Message: fmt.Sprintf("not checked: %s", reason),
		})
	}
	return out
}

// nameCheck resolves the configured host name.  An IP literal needs no
// lookup.
func nameCheck(ctx context.Context, host string) Line {
	if _, err := netip.ParseAddr(host); err == nil {
		return Line{
			Name: checkName, OK: true,
			Message: fmt.Sprintf("%s is an IP address; no name lookup needed", host),
		}
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return Line{
			Name: checkName, OK: false,
			Message: fmt.Sprintf(
				"the host name %q did not resolve: %v. Check host_ip in the host config and that DNS works from this machine.",
				host, err),
		}
	}
	return Line{
		Name: checkName, OK: true,
		Message: fmt.Sprintf("%s resolves to %d address(es)", host, len(addrs)),
	}
}

func portCheck(task checkTask, probe sshexec.ProbeResult) Line {
	addr := net.JoinHostPort(config.NormalizeHost(task.target), strconv.Itoa(task.cfg.SSHPort))
	if probe.PortReachable && probe.PortErr == nil {
		return Line{
			Name: checkPort, OK: true,
			Message: fmt.Sprintf("TCP connection to %s succeeded", addr),
		}
	}
	detail := "the connection failed"
	if probe.PortErr != nil {
		detail = probe.PortErr.Error()
	}
	if strings.Contains(detail, "limit for this host") {
		return Line{
			Name: checkPort, OK: false,
			Message: fmt.Sprintf(
				"connecting to %s did not finish within the time limit. Check that the host is reachable and raise timeout_seconds if it is slow.",
				addr),
		}
	}
	return Line{
		Name: checkPort, OK: false,
		Message: fmt.Sprintf(
			"cannot reach %s: %s. Check that sshd is running, that ssh_port is correct, and that the host is reachable from this machine.",
			addr, detail),
	}
}

func hostKeyCheck(task checkTask, probe sshexec.ProbeResult) Line {
	if probe.HostKeyOK {
		return Line{
			Name: checkHostKey, OK: true,
			Message: fmt.Sprintf("matches the pinned fingerprint %s", pinnedFingerprint(task)),
		}
	}
	if errors.Is(probe.HostKeyErr, sshexec.ErrHostKeyMismatch) {
		return Line{
			Name: checkHostKey, OK: false,
			Message: fmt.Sprintf(
				"the host presented %s but %s is pinned. The host key changed or this is a different host. Compare the presented key with the host console and only then update the pinned host key in the host config; the check never accepts or saves a new key, and no credentials were sent.",
				probe.PresentedFingerprint, pinnedFingerprint(task)),
		}
	}
	if probe.HostKeyErr != nil {
		return Line{
			Name: checkHostKey, OK: false,
			Message: fmt.Sprintf(
				"the SSH handshake with %s did not verify the host key: %v. Check that the service on that port is SSH and raise timeout_seconds if the host is slow.",
				net.JoinHostPort(config.NormalizeHost(task.target), strconv.Itoa(task.cfg.SSHPort)), probe.HostKeyErr),
		}
	}
	if !probe.PortReachable {
		return Line{
			Name: checkHostKey, OK: false,
			Message: "not checked: the port is not reachable; fix the port check first",
		}
	}
	return Line{Name: checkHostKey, OK: false, Message: "the host key could not be verified; check the host config and try again"}
}

func signInCheck(task checkTask, probe sshexec.ProbeResult) Line {
	if probe.AuthOK {
		return Line{
			Name: checkSignIn, OK: true,
			Message: fmt.Sprintf("authentication with the configured %s succeeded as user %q", task.cfg.AuthMethod, task.cfg.SSHUser),
		}
	}
	if probe.AuthErr == nil {
		return Line{
			Name: checkSignIn, OK: false,
			Message: "not checked: the host key check did not pass; fix that first",
		}
	}
	return Line{Name: checkSignIn, OK: false, Message: signInMessage(task.cfg, probe.AuthErr)}
}

func signInMessage(cfg *config.HostConfig, err error) string {
	text := err.Error()
	switch {
	case strings.Contains(text, "configured private key"):
		return "the configured private key could not be loaded: check key_path, that the file mode is 0600 or 0400, and that it is a valid private key."
	case strings.Contains(text, "limit for this host"):
		return "sign-in did not finish within the time limit. Check that the host is responsive and raise timeout_seconds if it is slow."
	case strings.Contains(text, "did not accept the configured sign-in"):
		if cfg.AuthMethod == config.AuthMethodPassword {
			return fmt.Sprintf("the server did not accept the sign-in for user %q with the configured password. Check ssh_user and the password in the host config.", cfg.SSHUser)
		}
		return fmt.Sprintf("the server did not accept the sign-in for user %q with the configured key. Check ssh_user and that the public key is in that user's authorized_keys on the host.", cfg.SSHUser)
	default:
		return fmt.Sprintf("sign-in failed: %v. Check ssh_user and the configured credential, then run the check again.", err)
	}
}

func pinnedFingerprint(task checkTask) string {
	fingerprint, err := task.cfg.FingerprintFor(task.target)
	if err != nil {
		return "(none pinned)"
	}
	return fingerprint
}

func recordAudit(logger *audit.Logger, task checkTask, report HostReport, elapsed time.Duration) {
	entry := audit.Entry{
		Actor:          "aegis-system",
		ConfiguredHost: task.cfg.Alias,
		OperationClass: hostCheckClass,
		Decision:       "PASS",
		Check:          true,
		Reason:         "host checks passed",
		DurationMs:     elapsed.Milliseconds(),
	}
	if !report.OK {
		entry.Decision = "FAIL"
		entry.Reason = audit.Reason(firstProblem(report.Checks))
	}
	logger.Log(entry)
}

func firstProblem(checks []Line) string {
	for _, check := range checks {
		if !check.OK {
			return check.Name + ": " + check.Message
		}
	}
	return "host check failed"
}
