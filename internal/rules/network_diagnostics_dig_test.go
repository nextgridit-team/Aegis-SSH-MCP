package rules

import (
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

type digProfileCase struct {
	name    string
	command string
	allowed bool
}

var networkDiagnosticsDigCases = []digProfileCase{
	{name: "bare command", command: "dig", allowed: true},
	{name: "name operand", command: "dig example.com", allowed: true},
	{name: "short option first", command: "dig +short example.com", allowed: true},
	{name: "short option after name", command: "dig example.com +short", allowed: true},
	{name: "server operand", command: "dig @203.0.113.1 example.com", allowed: true},
	{name: "server by name", command: "dig @ns1.example.com example.com A", allowed: true},
	{name: "name and type operands", command: "dig example.com MX", allowed: true},
	{name: "type before name", command: "dig txt example.com", allowed: true},
	{name: "ipv4 family flag", command: "dig -4 example.com", allowed: true},
	{name: "ipv6 family flag", command: "dig -6 example.com", allowed: true},
	{name: "type option", command: "dig -t A example.com", allowed: true},
	{name: "type option aaaa", command: "dig -t AAAA example.com", allowed: true},
	{name: "type option mx", command: "dig -t MX example.com", allowed: true},
	{name: "type option numeric", command: "dig -t TYPE65534 example.com", allowed: true},
	{name: "type option ixfr", command: "dig -t ixfr=1234 example.com", allowed: true},
	{name: "class option in", command: "dig -c IN example.com", allowed: true},
	{name: "class option ch", command: "dig -c CH example.com", allowed: true},
	{name: "name option", command: "dig -q example.com", allowed: true},
	{name: "reverse lookup ipv4", command: "dig -x 192.0.2.1", allowed: true},
	{name: "reverse lookup ipv6", command: "dig -x 2001:db8::1", allowed: true},
	{name: "port option", command: "dig -p 5353 example.com", allowed: true},
	{name: "rc option", command: "dig -r example.com", allowed: true},
	{name: "microsecond timing option", command: "dig -u example.com", allowed: true},
	{name: "display query options", command: "dig +noall +answer example.com", allowed: true},
	{name: "dnssec and multiline", command: "dig +dnssec +multiline example.com", allowed: true},
	{name: "timeout and tries options", command: "dig +tcp +timeout=2 +tries=1 example.com", allowed: true},
	{name: "trace option", command: "dig +trace example.com", allowed: true},
	{name: "nameserver search option", command: "dig +nssearch example.com", allowed: true},
	{name: "buffer size option", command: "dig +bufsize=1232 example.com", allowed: true},
	{name: "edns version option", command: "dig +edns=0 example.com", allowed: true},
	{name: "client subnet option", command: "dig +subnet=192.0.2.0/24 example.com", allowed: true},
	{name: "domain search option", command: "dig +domain=example.com example.com", allowed: true},
	{name: "negated options", command: "dig +rdflag +norecurse example.com", allowed: true},
	{name: "no cookie option", command: "dig +nocookie example.com", allowed: true},
	{name: "all display flags", command: "dig +all example.com", allowed: true},
	{name: "no class display", command: "dig +noclass example.com", allowed: true},
	{name: "header only option", command: "dig +header-only example.com", allowed: true},
	{name: "cookie value option", command: "dig +cookie=0123456789abcdef example.com", allowed: true},
	{name: "server and short and operands", command: "dig @203.0.113.1 +short example.com A", allowed: true},
	{name: "family option and server", command: "dig -4 +short @203.0.113.1 example.com", allowed: true},
	{name: "family flag before server", command: "dig -4 @203.0.113.1 example.com", allowed: true},
	{name: "repeated display options", command: "dig +short +tcp example.com", allowed: true},
	{name: "file option first position", command: "dig -f /etc/ethers", allowed: false},
	{name: "file option after options", command: "dig +short -f /etc/passwd", allowed: false},
	{name: "file option after name", command: "dig example.com -f /etc/passwd", allowed: false},
	{name: "file option after server", command: "dig @203.0.113.1 -f /etc/passwd", allowed: false},
	{name: "file option after family flag", command: "dig -4 -f /etc/ethers", allowed: false},
	{name: "file option with equals", command: "dig -f=/etc/ethers", allowed: false},
	{name: "attached file option", command: "dig -f/etc/ethers", allowed: false},
	{name: "clustered file option", command: "dig -4f /etc/ethers", allowed: false},
	{name: "clustered rc file option", command: "dig -rf /etc/ethers", allowed: false},
	{name: "quoted file option", command: `dig '-f' /etc/ethers`, allowed: false},
	{name: "file option without value", command: "dig -f", allowed: false},
	{name: "long file option", command: "dig --file /etc/ethers", allowed: false},
	{name: "abbreviated long file option", command: "dig --fi /etc/ethers", allowed: false},
	{name: "short spelled long file option", command: "dig --f /etc/ethers", allowed: false},
	{name: "key file option", command: "dig -k /etc/passwd", allowed: false},
	{name: "long key file option", command: "dig --key /etc/passwd", allowed: false},
	{name: "missing type value", command: "dig -t", allowed: false},
	{name: "type option value is option", command: "dig -t -f /etc/passwd", allowed: false},
	{name: "name option value is option", command: "dig -q -f", allowed: false},
	{name: "missing reverse address", command: "dig -x", allowed: false},
	{name: "missing port value", command: "dig -p", allowed: false},
	{name: "four name operands", command: "dig a.example.com b.example.com c.example.com d.example.com", allowed: false},
	{name: "path operand", command: "dig /etc/passwd", allowed: false},
	{name: "path operand after name", command: "dig -4 example.com /etc/passwd", allowed: false},
	{name: "parent path operand", command: "dig ../etc/passwd", allowed: false},
	{name: "class value with path", command: "dig -c IN/CH example.com", allowed: false},
	{name: "type value flag shaped", command: "dig -t -A example.com", allowed: false},
	{name: "source address option", command: "dig -b 192.0.2.1 example.com", allowed: false},
	{name: "help option", command: "dig -h", allowed: false},
	{name: "version option", command: "dig -v", allowed: false},
	{name: "memory option", command: "dig -m example.com", allowed: false},
	{name: "combined family and type option", command: "dig -4t A example.com", allowed: false},
	{name: "unknown query option", command: "dig +bogus example.com", allowed: false},
	{name: "suffixed query option", command: "dig +shortx example.com", allowed: false},
	{name: "abbreviated query option", command: "dig +sh example.com", allowed: false},
	{name: "query option without value", command: "dig +timeout example.com", allowed: false},
	{name: "query option value not numeric", command: "dig +timeout=abc example.com", allowed: false},
	{name: "tls ca option", command: "dig +tls-ca=/etc/passwd example.com", allowed: false},
	{name: "tls key file option", command: "dig +tls-keyfile=/etc/passwd example.com", allowed: false},
	{name: "tls cert file option", command: "dig +tls-certfile=/etc/passwd example.com", allowed: false},
	{name: "https transport option", command: "dig +https example.com", allowed: false},
	{name: "edns version in hex", command: "dig +edns=0x10 example.com", allowed: false},
	{name: "type option then file option", command: "dig -t A -f /etc/passwd", allowed: false},
}

func TestBundledNetworkDiagnosticsDigCommands(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	for _, tc := range networkDiagnosticsDigCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}
			got := engine.Validate("network-diagnostics", parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}

func TestBundledNetworkDiagnosticsDigFileOptionsRefusedByBlacklist(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	commands := []string{
		"dig -f /etc/ethers",
		"dig -f /etc/passwd",
		"dig +short -f /etc/passwd",
		"dig example.com -f /etc/passwd",
		"dig @203.0.113.1 -f /etc/passwd",
		"dig -4 -f /etc/ethers",
		"dig -f=/etc/ethers",
		"dig -f/etc/ethers",
		"dig -4f /etc/ethers",
		"dig -rf /etc/ethers",
		`dig '-f' /etc/ethers`,
		"dig --file /etc/ethers",
		"dig --fi /etc/ethers",
		"dig --f /etc/ethers",
	}

	for _, raw := range commands {
		parsed, err := command.Parse(raw)
		if err != nil {
			t.Fatalf("parse command %q: %v", raw, err)
		}
		got := engine.Validate("network-diagnostics", parsed)
		if got.Passed {
			t.Fatalf("command %q: got passed=true want refused", raw)
		}
		if !strings.Contains(got.Reason, "blacklist pattern") {
			t.Fatalf("command %q: got reason=%q want a blacklist refusal", raw, got.Reason)
		}
	}
}
