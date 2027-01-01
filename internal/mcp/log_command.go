package mcp

import (
	"fmt"
	"os"
	"sort"
	"strings"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/redact"
)

// requestedTargetHost extracts the trimmed host argument of a dynamic profile
// request so the audit record can name it while log_commands is on.  A fixed
// host config returns the empty string.
func requestedTargetHost(cfg *config.HostConfig, req mcpsdk.CallToolRequest) string {
	if cfg == nil || cfg.ConfigType != config.ConfigTypeDynamic {
		return ""
	}
	return strings.TrimSpace(req.GetString("host", ""))
}

// loggedCommand prepares command text for the optional audit "command" field.
// The host's redaction patterns run on the complete text first, so shortening
// afterwards cannot leave part of a secret behind.  A redaction failure omits
// the text instead of recording it unredacted.
func loggedCommand(text string, cfg *config.HostConfig) string {
	if cfg == nil || !cfg.LogCommands || text == "" {
		return ""
	}
	return prepareLoggedText(text, cfg, audit.NormalizeCommand, audit.Command)
}

// loggedTargetHost prepares the requested target host of a dynamic profile
// for the optional audit "target_host" field while log_commands is on.
func loggedTargetHost(host string, cfg *config.HostConfig) string {
	if cfg == nil || !cfg.LogCommands {
		return ""
	}
	return requestTargetHost(host, cfg)
}

// requestTargetHost prepares the caller-named target host of a dynamic
// profile for a filed rule request's audit record.  Rule request records
// always carry the target host of a dynamic profile, whether or not
// log_commands is enabled, so the deciding person can see which host the
// request concerns.  A fixed host config has no separate target host.
func requestTargetHost(host string, cfg *config.HostConfig) string {
	if cfg == nil || cfg.ConfigType != config.ConfigTypeDynamic || host == "" {
		return ""
	}
	return prepareLoggedText(host, cfg, audit.NormalizeTargetHost, audit.TargetHost)
}

// prepareLoggedText prepares untrusted text for an audit field.  When the host
// enables redaction, the patterns run over the complete received text and over
// its complete one-line form, so a secret is redacted whether its spelling is
// written against the received text or against the cleaned text that is
// logged; finalize then caps the result, so shortening cannot leave part of a
// secret behind.  A redaction failure omits the field instead of recording it
// unredacted.
func prepareLoggedText(raw string, cfg *config.HostConfig, normalize, finalize func(string) string) string {
	text := raw
	redacting := cfg != nil && cfg.RedactionEnabled && len(cfg.RedactionPatterns) > 0
	if redacting {
		redacted, err := redact.Apply(raw, cfg.RedactionPatterns)
		if err != nil {
			return ""
		}
		text = redacted
	}
	text = normalize(text)
	if text == "" {
		return ""
	}
	if redacting {
		redacted, err := redact.Apply(text, cfg.RedactionPatterns)
		if err != nil {
			return ""
		}
		text = redacted
	}
	return finalize(text)
}

// logCommandWarnings returns one warning for every loaded host that logs full
// command text without any redaction pattern, ordered by host alias.
func logCommandWarnings(cfgs []*config.HostConfig) []string {
	ordered := append([]*config.HostConfig(nil), cfgs...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Alias < ordered[j].Alias })

	var warnings []string
	for _, cfg := range ordered {
		if !cfg.LogCommands {
			continue
		}
		if cfg.RedactionEnabled && len(cfg.RedactionPatterns) > 0 {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"[AEGIS] WARNING: host %q has log_commands enabled without redaction patterns; command arguments, which can contain secrets, will be written to the audit log",
			cfg.Alias,
		))
	}
	return warnings
}

// warnUnredactedCommandLogging prints the startup and reload warnings for
// hosts that log commands without redaction patterns.
func (a *AegisServer) warnUnredactedCommandLogging(cfgs []*config.HostConfig) {
	for _, warning := range logCommandWarnings(cfgs) {
		_, _ = fmt.Fprintln(os.Stderr, warning)
	}
}
