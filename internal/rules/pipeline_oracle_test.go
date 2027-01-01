package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

const allowAllPipelineProfile = "fuzz-pipeline-allow-all"

type pipelineFilterOptionSet struct {
	allowed    map[string]bool
	valueFlags map[string]bool
}

var pipelineFilterOptions = map[string]pipelineFilterOptionSet{
	"head": {allowed: optionSet("-q", "-v"), valueFlags: optionSet("-n", "-c")},
	"tail": {allowed: optionSet("-q", "-v", "-f"), valueFlags: optionSet("-n", "-c")},
	"sort": {allowed: optionSet("-r", "-u", "-n", "-h", "-V", "-f", "-b"), valueFlags: optionSet("-k", "-t")},
	"uniq": {allowed: optionSet("-c", "-d", "-u", "-i"), valueFlags: optionSet("-f", "-s", "-w")},
	"wc":   {allowed: optionSet("-l", "-w", "-c", "-m", "-L")},
	"cut":  {allowed: optionSet("-s", "--complement"), valueFlags: optionSet("-d", "-f", "-c", "-b")},
}

func optionSet(flags ...string) map[string]bool {
	set := make(map[string]bool, len(flags))
	for _, flag := range flags {
		set[flag] = true
	}
	return set
}

func newAllowAllPipelineEngine(tb testing.TB) *Engine {
	tb.Helper()

	dir := tb.TempDir()
	data := []byte(`{"profile_name":"` + allowAllPipelineProfile + `","allow_all_commands":true}`)
	if err := os.WriteFile(filepath.Join(dir, "allow-all.json"), data, 0o600); err != nil {
		tb.Fatalf("write allow-all profile: %v", err)
	}
	engine, err := NewEngine(dir)
	if err != nil {
		tb.Fatalf("load allow-all profile: %v", err)
	}
	return engine
}

// TestPipelineFilterOracleMatchesEngineOnDocumentedCases pins the independent
// filter reading to the engine with an allow-all profile, which leaves only
// the pipeline filter rules to decide.
func TestPipelineFilterOracleMatchesEngineOnDocumentedCases(t *testing.T) {
	t.Parallel()

	engine := newAllowAllPipelineEngine(t)
	cases := []struct {
		command string
		allowed bool
	}{
		{command: "ls | grep -i error", allowed: true},
		{command: "ls | grep error /var/log/syslog", allowed: false},
		{command: "ls | grep -m 5 error", allowed: true},
		{command: "ls | grep -m5 error", allowed: false},
		{command: "ls | head -n 5", allowed: true},
		{command: "ls | head -n", allowed: false},
		{command: "ls | head /etc/passwd", allowed: false},
		{command: "ls | sort -k 2 -t :", allowed: true},
		{command: "ls | sort -k2", allowed: false},
		{command: "ls | cut --complement -f 1", allowed: true},
		{command: "ls | cut --complement file", allowed: false},
		{command: "ls | tr -s a b", allowed: true},
		{command: "ls | tr -d '\\n'", allowed: false},
		{command: "ls | tr a b c", allowed: false},
		{command: "ls | bash", allowed: false},
		{command: "ls | grep x | sort | uniq -c", allowed: true},
	}
	for _, tc := range cases {
		parsed, err := command.Parse(tc.command)
		if err != nil {
			t.Fatalf("parse command %q: %v", tc.command, err)
		}
		if got := engine.Validate(allowAllPipelineProfile, parsed).Passed; got != tc.allowed {
			t.Errorf("engine verdict for %q is %v, want %v", tc.command, got, tc.allowed)
		}
		if got := pipelineFiltersAccepted(parsed.Segments); got != tc.allowed {
			t.Errorf("independent filter reading for %q is %v, want %v", tc.command, got, tc.allowed)
		}
	}
}

// pipelineFiltersAccepted is the independent reading of the documented
// pipeline filter rules: every segment after the first must be an allowed
// filter with its documented options and operand shape.
func pipelineFiltersAccepted(segments []command.Segment) bool {
	for _, segment := range segments[1:] {
		if !pipelineFilterAccepted(segment) {
			return false
		}
	}
	return true
}

func pipelineFilterAccepted(segment command.Segment) bool {
	switch segment.Executable {
	case "grep":
		return grepFilterAccepted(segment.Args)
	case "tr":
		return trFilterAccepted(segment.Args)
	case "head", "tail", "sort", "uniq", "wc", "cut":
		return optionOnlyFilterAccepted(segment.Args, pipelineFilterOptions[segment.Executable])
	default:
		return false
	}
}

func grepFilterAccepted(args []string) bool {
	patterns := 0
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			patterns++
			continue
		}
		if isGrepValueFlag(arg) {
			i++
			if i >= len(args) {
				return false
			}
			continue
		}
		if isGrepSimpleFlag(arg) {
			continue
		}
		if strings.HasPrefix(arg, "--") || !grepShortFlagsAccepted(arg[1:]) {
			return false
		}
	}
	return patterns == 1
}

func isGrepSimpleFlag(arg string) bool {
	return len(arg) == 2 && arg[0] == '-' && strings.ContainsRune("ivnEFGPwxoc", rune(arg[1]))
}

func isGrepValueFlag(arg string) bool {
	return len(arg) == 2 && arg[0] == '-' && strings.ContainsRune("mABC", rune(arg[1]))
}

func grepShortFlagsAccepted(flags string) bool {
	for i := 0; i < len(flags); i++ {
		if !strings.ContainsRune("ivnEFGPwxoc", rune(flags[i])) {
			return false
		}
	}
	return true
}

func optionOnlyFilterAccepted(args []string, options pipelineFilterOptionSet) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return false
		}
		if options.valueFlags[arg] {
			i++
			if i >= len(args) {
				return false
			}
			continue
		}
		if options.allowed[arg] {
			continue
		}
		if strings.HasPrefix(arg, "--") || !combinedShortFlagsAccepted(arg[1:], options.allowed) {
			return false
		}
	}
	return true
}

func combinedShortFlagsAccepted(flags string, allowed map[string]bool) bool {
	if len(flags) == 0 {
		return false
	}
	for i := 0; i < len(flags); i++ {
		if !allowed["-"+string(flags[i])] {
			return false
		}
	}
	return true
}

func trFilterAccepted(args []string) bool {
	operands := 0
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") && arg != "-" && operands == 0 {
			switch arg {
			case "-d", "-s", "-c":
				continue
			default:
				return false
			}
		}
		operands++
	}
	return operands == 2
}
