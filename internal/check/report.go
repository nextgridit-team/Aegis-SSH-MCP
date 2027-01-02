package check

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteJSON encodes the report as indented JSON.
func WriteJSON(w io.Writer, report *Report) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

// WriteText renders the report in plain terminal text.  Every failed line
// states what is wrong and what to do next.
func WriteText(w io.Writer, report *Report) error {
	var b strings.Builder
	writeSummary(&b, report)
	for _, host := range report.Hosts {
		writeHost(&b, host)
	}
	writeProfiles(&b, report.RuleProfiles)
	_, err := io.WriteString(w, b.String())
	return err
}

func writeSummary(b *strings.Builder, report *Report) {
	hostProblems := 0
	for _, host := range report.Hosts {
		if !host.OK {
			hostProblems++
		}
	}
	profileProblems := 0
	for _, profile := range report.RuleProfiles {
		if !profile.Valid || len(profile.Findings) > 0 {
			profileProblems++
		}
	}
	fmt.Fprintf(b, "Aegis-SSH-MCP check\n")
	fmt.Fprintf(b, "Hosts: %d checked, %d with problems\n", len(report.Hosts), hostProblems)
	fmt.Fprintf(b, "Rule profiles: %d checked, %d with problems\n", len(report.RuleProfiles), profileProblems)
}

func writeHost(b *strings.Builder, host HostReport) {
	fmt.Fprintf(b, "\nHost %s", host.Alias)
	if host.Host != "" {
		fmt.Fprintf(b, " (target %s)", host.Host)
	}
	if host.Address != "" {
		fmt.Fprintf(b, " - %s:%d, user %s, rule profile %s", host.Address, host.Port, host.User, host.Profile)
	}
	b.WriteString("\n")
	for _, check := range host.Checks {
		marker := "[ok]"
		if !check.OK {
			marker = "[problem]"
		}
		fmt.Fprintf(b, "  %s %s: %s\n", marker, check.Name, check.Message)
	}
}

func writeProfiles(b *strings.Builder, profiles []ProfileReport) {
	b.WriteString("\nRule profiles\n")
	if len(profiles) == 0 {
		b.WriteString("  none in use\n")
		return
	}
	for _, profile := range profiles {
		writeProfile(b, profile)
	}
}

func writeProfile(b *strings.Builder, profile ProfileReport) {
	if !profile.Valid {
		fmt.Fprintf(b, "  [problem] %s: %s\n", profile.Name, profile.Error)
		return
	}
	if len(profile.Findings) == 0 {
		fmt.Fprintf(b, "  %s (%s): no loose rules found\n", profile.Name, profile.File)
		return
	}
	fmt.Fprintf(b, "  %s (%s): %d loose rule(s) to look at\n", profile.Name, profile.File, len(profile.Findings))
	for _, finding := range profile.Findings {
		fmt.Fprintf(b, "    [warn] %s on %q\n", finding.Rule, finding.Pattern)
		fmt.Fprintf(b, "           why: %s\n", finding.Reason)
		fmt.Fprintf(b, "           tighter example: %s\n", finding.TighterExample)
	}
}
