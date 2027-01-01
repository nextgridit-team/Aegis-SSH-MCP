package rules

import (
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

type ssProfileCase struct {
	name    string
	command string
	allowed bool
}

var networkDiagnosticsSSCases = []ssProfileCase{
	{name: "bare command", command: "ss", allowed: true},
	{name: "tcp display", command: "ss -t", allowed: true},
	{name: "combined display flags", command: "ss -tulpn", allowed: true},
	{name: "numeric listening", command: "ss -tnlp", allowed: true},
	{name: "separate display flags", command: "ss -t -u -l -p -n", allowed: true},
	{name: "ipv4 only", command: "ss -4", allowed: true},
	{name: "ipv6 only", command: "ss -6", allowed: true},
	{name: "packet only", command: "ss -0", allowed: true},
	{name: "all sockets", command: "ss -a", allowed: true},
	{name: "summary", command: "ss -s", allowed: true},
	{name: "summary long option refused", command: "ss --summary", allowed: false},
	{name: "no header", command: "ss -H", allowed: true},
	{name: "processes", command: "ss -p", allowed: true},
	{name: "oneline", command: "ss -O", allowed: true},
	{name: "no queues", command: "ss -Q", allowed: true},
	{name: "resolve", command: "ss -r", allowed: true},
	{name: "bound inactive", command: "ss -B", allowed: true},
	{name: "options timers", command: "ss -o", allowed: true},
	{name: "extended", command: "ss -e", allowed: true},
	{name: "memory", command: "ss -m", allowed: true},
	{name: "threads", command: "ss -T", allowed: true},
	{name: "info", command: "ss -i", allowed: true},
	{name: "context", command: "ss -Z", allowed: true},
	{name: "contexts", command: "ss -z", allowed: true},
	{name: "bpf", command: "ss -b", allowed: true},
	{name: "raw", command: "ss -w", allowed: true},
	{name: "unix", command: "ss -x", allowed: true},
	{name: "sctp", command: "ss -S", allowed: true},
	{name: "mptcp", command: "ss -M", allowed: true},
	{name: "family inet", command: "ss -f inet", allowed: true},
	{name: "family inet6", command: "ss -f inet6", allowed: true},
	{name: "family unix", command: "ss -f unix", allowed: true},
	{name: "family link", command: "ss -f link", allowed: true},
	{name: "family netlink", command: "ss -f netlink", allowed: true},
	{name: "family tipc", command: "ss -f tipc", allowed: true},
	{name: "family vsock", command: "ss -f vsock", allowed: true},
	{name: "family xdp", command: "ss -f xdp", allowed: true},
	{name: "query tcp", command: "ss -A tcp", allowed: true},
	{name: "query all", command: "ss -A all", allowed: true},
	{name: "query list", command: "ss -A tcp,udp", allowed: true},
	{name: "query unix stream", command: "ss -A unix_stream", allowed: true},
	{name: "query exclusion", command: "ss -A tcp,!udp", allowed: true},
	{name: "query with options", command: "ss -f inet -A tcp -tnlp", allowed: true},
	{name: "kill first position", command: "ss -K state established", allowed: false},
	{name: "long kill", command: "ss --kill state established", allowed: false},
	{name: "kill after display flag", command: "ss -t -K", allowed: false},
	{name: "clustered kill", command: "ss -tK", allowed: false},
	{name: "quoted kill", command: `ss '-K' state established`, allowed: false},
	{name: "kill after filter", command: "ss -t state established -K", allowed: false},
	{name: "abbreviated long kill", command: "ss --kil state established", allowed: false},
	{name: "diag dump", command: "ss -D /tmp/diag.bin", allowed: false},
	{name: "long diag equals", command: "ss --diag=/tmp/diag.bin", allowed: false},
	{name: "long diag separate", command: "ss --diag /tmp/diag.bin", allowed: false},
	{name: "abbreviated long diag", command: "ss --dia=/tmp/diag.bin", allowed: false},
	{name: "attached diag", command: "ss -D/tmp/diag.bin", allowed: false},
	{name: "diag after display flag", command: "ss -t -D /tmp/diag.bin", allowed: false},
	{name: "clustered diag", command: "ss -tD /tmp/diag.bin", allowed: false},
	{name: "filter file", command: "ss -F /etc/passwd", allowed: false},
	{name: "long filter equals", command: "ss --filter=/etc/passwd", allowed: false},
	{name: "long filter separate", command: "ss --filter /etc/passwd", allowed: false},
	{name: "abbreviated long filter", command: "ss --fil /etc/passwd", allowed: false},
	{name: "clustered filter", command: "ss -tF /etc/passwd", allowed: false},
	{name: "unknown short flag", command: "ss -d /tmp/x", allowed: false},
	{name: "events option", command: "ss -E", allowed: false},
	{name: "namespace option", command: "ss -N netns", allowed: false},
	{name: "help flag", command: "ss -h", allowed: false},
	{name: "version flag", command: "ss -V", allowed: false},
	{name: "long tcp", command: "ss --tcp", allowed: false},
	{name: "long inet sockopt", command: "ss --inet-sockopt", allowed: false},
	{name: "unknown family", command: "ss -f badfamily", allowed: false},
	{name: "missing family", command: "ss -f", allowed: false},
	{name: "family equals", command: "ss -f=inet", allowed: false},
	{name: "attached family", command: "ss -finet", allowed: false},
	{name: "clustered family", command: "ss -tf inet", allowed: false},
	{name: "unknown query table", command: "ss -A badtable", allowed: false},
	{name: "query list with bad table", command: "ss -A tcp,bad", allowed: false},
	{name: "missing query", command: "ss -A", allowed: false},
	{name: "query equals", command: "ss -A=tcp", allowed: false},
	{name: "filter operand", command: "ss -t state established", allowed: false},
	{name: "extra operand", command: "ss -t extra", allowed: false},
}

var readonlySafeSSCases = []ssProfileCase{
	{name: "bare command refused", command: "ss", allowed: false},
	{name: "tcp display", command: "ss -t", allowed: true},
	{name: "combined display flags", command: "ss -tulpn", allowed: true},
	{name: "numeric listening", command: "ss -tnlp", allowed: true},
	{name: "summary", command: "ss -s", allowed: true},
	{name: "family inet", command: "ss -f inet", allowed: true},
	{name: "query tcp", command: "ss -A tcp", allowed: true},
	{name: "query list", command: "ss -A tcp,udp", allowed: true},
	{name: "query exclusion", command: "ss -A tcp,!udp", allowed: true},
	{name: "kill first position", command: "ss -K state established", allowed: false},
	{name: "long kill", command: "ss --kill state established", allowed: false},
	{name: "kill after display flag", command: "ss -t -K", allowed: false},
	{name: "clustered kill", command: "ss -tK", allowed: false},
	{name: "diag dump", command: "ss -D /tmp/diag.bin", allowed: false},
	{name: "long diag equals", command: "ss --diag=/tmp/diag.bin", allowed: false},
	{name: "filter file", command: "ss -F /etc/passwd", allowed: false},
	{name: "clustered filter", command: "ss -tF /etc/passwd", allowed: false},
	{name: "unknown family", command: "ss -f badfamily", allowed: false},
	{name: "unknown query table", command: "ss -A badtable", allowed: false},
	{name: "filter operand", command: "ss -t state established", allowed: false},
	{name: "events option", command: "ss -E", allowed: false},
	{name: "long tcp", command: "ss --tcp", allowed: false},
}

func TestBundledProfileSSCommands(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	suites := []struct {
		profile string
		cases   []ssProfileCase
	}{
		{profile: "network-diagnostics", cases: networkDiagnosticsSSCases},
		{profile: "readonly-safe", cases: readonlySafeSSCases},
	}

	for _, suite := range suites {
		suite := suite
		t.Run(suite.profile, func(t *testing.T) {
			t.Parallel()
			for _, tc := range suite.cases {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()

					parsed, err := command.Parse(tc.command)
					if err != nil {
						t.Fatalf("parse command %q: %v", tc.command, err)
					}
					got := engine.Validate(suite.profile, parsed)
					if got.Passed != tc.allowed {
						t.Fatalf("command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
					}
				})
			}
		})
	}
}

func TestBundledProfileSSNonDisplayOptionsRefusedByBlacklist(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	commands := []string{
		"ss -K state established",
		"ss --kill state established",
		"ss -t -K",
		"ss -tK",
		"ss -t state established -K",
		"ss --kil state established",
		"ss --k state established",
		"ss -D /tmp/diag.bin",
		"ss --diag=/tmp/diag.bin",
		"ss --dia=/tmp/diag.bin",
		"ss --d=/tmp/diag.bin",
		"ss -tD /tmp/diag.bin",
		"ss -D/tmp/diag.bin",
		"ss -F /etc/passwd",
		"ss --filter=/etc/passwd",
		"ss --fil /etc/passwd",
		"ss --fi /etc/passwd",
		"ss -tF /etc/passwd",
	}

	for _, profile := range []string{"network-diagnostics", "readonly-safe"} {
		for _, raw := range commands {
			parsed, err := command.Parse(raw)
			if err != nil {
				t.Fatalf("parse command %q: %v", raw, err)
			}
			got := engine.Validate(profile, parsed)
			if got.Passed {
				t.Fatalf("profile %s command %q: got passed=true want refused", profile, raw)
			}
			if !strings.Contains(got.Reason, "blacklist pattern") {
				t.Fatalf("profile %s command %q: got reason=%q want a blacklist refusal", profile, raw, got.Reason)
			}
		}
	}
}
