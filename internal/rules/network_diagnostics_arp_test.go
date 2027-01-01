package rules

import (
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

type arpProfileCase struct {
	name    string
	command string
	allowed bool
}

var networkDiagnosticsArpCases = []arpProfileCase{
	{name: "bare command", command: "arp", allowed: true},
	{name: "bsd display", command: "arp -a", allowed: true},
	{name: "numeric display", command: "arp -n", allowed: true},
	{name: "linux display", command: "arp -e", allowed: true},
	{name: "verbose numeric", command: "arp -v -n", allowed: true},
	{name: "verbose numeric bsd", command: "arp -v -n -a", allowed: true},
	{name: "combined numeric bsd", command: "arp -na", allowed: true},
	{name: "combined verbose numeric", command: "arp -vn -a", allowed: true},
	{name: "combined bsd linux", command: "arp -ae", allowed: true},
	{name: "all display flags", command: "arp -v -n -a -e", allowed: true},
	{name: "hardware type", command: "arp -H ether -a", allowed: true},
	{name: "hardware type alias", command: "arp -t ether -a", allowed: true},
	{name: "hardware type ax25", command: "arp -H ax25 -a", allowed: true},
	{name: "interface", command: "arp -i eth0 -a", allowed: true},
	{name: "interface with dash", command: "arp -i br-lan -a", allowed: true},
	{name: "interface with letter and digit", command: "arp -i ens3d0 -a", allowed: true},
	{name: "interface with dot", command: "arp -i eth0.100 -a", allowed: true},
	{name: "address operand", command: "arp 192.0.2.1", allowed: true},
	{name: "address after bsd flag", command: "arp -a 192.0.2.1", allowed: true},
	{name: "name operand", command: "arp -n -a host.example.com", allowed: true},
	{name: "mixed options and operand", command: "arp -H ether -i eth0 -a 192.0.2.1", allowed: true},
	{name: "interface filtered listing", command: "arp -i eth0", allowed: true},
	{name: "delete first position", command: "arp -d 192.0.2.1", allowed: false},
	{name: "delete after numeric", command: "arp -n -d 192.0.2.1", allowed: false},
	{name: "delete after display flags", command: "arp -v -a -d 192.0.2.1", allowed: false},
	{name: "set first position", command: "arp -s 192.0.2.1 02:00:00:00:00:01", allowed: false},
	{name: "set after verbose", command: "arp -v -s 192.0.2.2 02:00:00:00:00:01", allowed: false},
	{name: "set after display flags", command: "arp -a -n -s 192.0.2.2 02:00:00:00:00:01 temp", allowed: false},
	{name: "file first position", command: "arp -f /etc/ethers", allowed: false},
	{name: "file after numeric", command: "arp -n -f /tmp/arp-entries", allowed: false},
	{name: "file default path", command: "arp -f", allowed: false},
	{name: "clustered delete", command: "arp -nd 192.0.2.1", allowed: false},
	{name: "clustered delete and set", command: "arp -ds 192.0.2.1 02:00:00:00:00:01", allowed: false},
	{name: "clustered file", command: "arp -vf /tmp/arp-entries", allowed: false},
	{name: "device set cluster", command: "arp -Ds 192.0.2.2 eth1 pub", allowed: false},
	{name: "numeric device set cluster", command: "arp -nDs 192.0.2.2 eth1", allowed: false},
	{name: "use device with clustered file", command: "arp -vnD -f /tmp/arp-entries", allowed: false},
	{name: "use device before set", command: "arp -D -s 192.0.2.2 eth1", allowed: false},
	{name: "long delete", command: "arp --delete 192.0.2.1", allowed: false},
	{name: "long set", command: "arp --set 192.0.2.2 02:00:00:00:00:01", allowed: false},
	{name: "long file", command: "arp --file /tmp/arp-entries", allowed: false},
	{name: "long delete after long numeric", command: "arp --numeric --delete 192.0.2.1", allowed: false},
	{name: "long file after long verbose", command: "arp --verbose --file /tmp/arp-entries", allowed: false},
	{name: "long delete after short bsd", command: "arp -a --delete 192.0.2.1", allowed: false},
	{name: "abbreviated long delete", command: "arp --del 192.0.2.1", allowed: false},
	{name: "abbreviated long set", command: "arp --se 192.0.2.2 02:00:00:00:00:01", allowed: false},
	{name: "abbreviated long file", command: "arp --fi /tmp/arp-entries", allowed: false},
	{name: "abbreviated long file after numeric", command: "arp -n --f /tmp/arp-entries", allowed: false},
	{name: "delete after address operand", command: "arp 192.0.2.1 -d", allowed: false},
	{name: "set after address and bsd", command: "arp -a 192.0.2.1 -s 02:00:00:00:00:01", allowed: false},
	{name: "delete after numeric and address", command: "arp -n 192.0.2.1 -d", allowed: false},
	{name: "delete equals", command: "arp --delete=192.0.2.1", allowed: false},
	{name: "file equals", command: "arp --file=/tmp/arp-entries", allowed: false},
	{name: "attached file", command: "arp -f/etc/ethers", allowed: false},
	{name: "attached delete", command: "arp -d192.0.2.1", allowed: false},
	{name: "attached set", command: "arp -s192.0.2.1", allowed: false},
	{name: "quoted delete flag", command: `arp '-d' 192.0.2.1`, allowed: false},
	{name: "quoted numeric then delete", command: `arp "-n" -d 192.0.2.1`, allowed: false},
	{name: "protocol family flag", command: "arp -A inet -a", allowed: false},
	{name: "protocol family short flag", command: "arp -p inet -a", allowed: false},
	{name: "protocol family long flag", command: "arp --protocol inet -a", allowed: false},
	{name: "use device alone", command: "arp -D -a", allowed: false},
	{name: "symbolic flag", command: "arp -N -a", allowed: false},
	{name: "help flag", command: "arp -h", allowed: false},
	{name: "version flag", command: "arp -V", allowed: false},
	{name: "long help", command: "arp --help", allowed: false},
	{name: "long numeric", command: "arp --numeric -a", allowed: false},
	{name: "long bsd", command: "arp --all", allowed: false},
	{name: "long device", command: "arp --device eth0 -a", allowed: false},
	{name: "long hardware type", command: "arp --hw-type ether -a", allowed: false},
	{name: "extra operand", command: "arp -a 192.0.2.1 192.0.2.2", allowed: false},
	{name: "extra operand after interface", command: "arp -i eth0 -a 192.0.2.1 extra", allowed: false},
	{name: "two operands", command: "arp 192.0.2.1 192.0.2.2", allowed: false},
	{name: "missing interface value", command: "arp -a -i", allowed: false},
	{name: "missing hardware type value", command: "arp -H", allowed: false},
	{name: "hardware type equals", command: "arp -H=ether -a", allowed: false},
	{name: "interface equals", command: "arp -i=eth0 -a", allowed: false},
	{name: "interface flag shaped value", command: "arp -i -a", allowed: false},
	{name: "parent path operand", command: "arp -a ../etc/passwd", allowed: false},
	{name: "parent path interface", command: "arp -i ../eth0 -a", allowed: false},
	{name: "path operand", command: "arp -a /etc/passwd", allowed: false},
	{name: "bare delete mode", command: "arp -v -d", allowed: false},
	{name: "clustered file after flags", command: "arp -av -nf /tmp/arp-entries", allowed: false},
	{name: "unknown flag", command: "arp -z -a", allowed: false},
	{name: "option after operand", command: "arp -a 192.0.2.1 -n", allowed: false},
}

func TestBundledNetworkDiagnosticsArpCommands(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	for _, tc := range networkDiagnosticsArpCases {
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

func TestBundledNetworkDiagnosticsArpWriteOptionsRefusedByBlacklist(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	commands := []string{
		"arp -d 192.0.2.1",
		"arp -n -d 192.0.2.1",
		"arp -v -n -a -d 192.0.2.1",
		"arp -v -s 192.0.2.2 02:00:00:00:00:01",
		"arp -n -f /tmp/arp-entries",
		"arp -nd 192.0.2.1",
		"arp -Ds 192.0.2.2 eth1 pub",
		"arp --delete 192.0.2.1",
		"arp --set 192.0.2.2 02:00:00:00:00:01",
		"arp --file /tmp/arp-entries",
		"arp --del 192.0.2.1",
		"arp --se 192.0.2.2 02:00:00:00:00:01",
		"arp --fi /tmp/arp-entries",
		"arp 192.0.2.1 -d",
		"arp -a --delete 192.0.2.1",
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
