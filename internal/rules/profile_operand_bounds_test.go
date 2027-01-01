package rules

import (
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func TestBundledProfilesBoundLogQueryOperands(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	refusedEverywhere := []string{
		"journalctl --file=/tmp/x.journal",
		"journalctl --file /tmp/x.journal",
		"journalctl --directory /root",
		"journalctl --directory=/root",
		"journalctl --root /",
		"journalctl --image /tmp/image",
		"journalctl --machine host",
		"journalctl -D /root",
		"journalctl -M host",
		"journalctl -f",
		"journalctl --rotate",
		"journalctl --vacuum-time=1s",
		"journalctl /etc/shadow",
	}

	for _, profile := range engine.ProfileNames() {
		for _, cmdText := range refusedEverywhere {
			parsed, err := command.Parse(cmdText)
			if err != nil {
				t.Fatalf("profile %s: parse command %q: %v", profile, cmdText, err)
			}
			if got := engine.Validate(profile, parsed); got.Passed {
				t.Errorf("profile %s allows log query %q: %s", profile, cmdText, got.Reason)
			}
		}
	}

	cases := []struct {
		name    string
		profile string
		command string
	}{
		{name: "bare query", profile: "logs-readonly", command: "journalctl"},
		{name: "unit and lines", profile: "logs-readonly", command: "journalctl -u nginx -n 50"},
		{name: "output format", profile: "logs-readonly", command: "journalctl -o json -n 5"},
		{name: "boot selector", profile: "logs-readonly", command: "journalctl -b"},
		{name: "combined short flags", profile: "logs-readonly", command: "journalctl -xe"},
		{name: "combined short flags with unit", profile: "logs-readonly", command: "journalctl -xeu nginx"},
		{name: "no pager", profile: "logs-readonly", command: "journalctl --no-pager -n 20"},
		{name: "boot id", profile: "logs-readonly", command: "journalctl -b -1"},
		{name: "since quoted", profile: "logs-readonly", command: "journalctl --since '2 hours ago'"},
		{name: "attached line count", profile: "logs-readonly", command: "journalctl -n50"},
		{name: "distro unit and lines", profile: "debian-readonly", command: "journalctl -u nginx -n 50"},
		{name: "distro ops unit and lines", profile: "debian-ops", command: "journalctl -u nginx -n 100"},
		{name: "safe boot selector", profile: "readonly-safe", command: "journalctl -b"},
		{name: "systemd ops unit", profile: "systemd-ops", command: "journalctl -u sshd -n 100"},
		{name: "docker output format", profile: "docker-readonly", command: "journalctl -o json -n 5"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}
			got := engine.Validate(tc.profile, parsed)
			if !got.Passed {
				t.Fatalf("profile %s command %q: got passed=%v reason=%q want true", tc.profile, tc.command, got.Passed, got.Reason)
			}
		})
	}
}

func TestBundledProfilesBoundDirectoryListingOperands(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	refusedEverywhere := []string{
		"ls /etc/shadow",
		"ls /var/log/../etc/shadow",
		"ls /var/log /etc",
		"ls --color=always /var/log",
	}

	for _, profile := range engine.ProfileNames() {
		for _, cmdText := range refusedEverywhere {
			parsed, err := command.Parse(cmdText)
			if err != nil {
				t.Fatalf("profile %s: parse command %q: %v", profile, cmdText, err)
			}
			if got := engine.Validate(profile, parsed); got.Passed {
				t.Errorf("profile %s allows listing %q: %s", profile, cmdText, got.Reason)
			}
		}
	}

	cases := []struct {
		name    string
		profile string
		command string
	}{
		{name: "bare listing", profile: "readonly-safe", command: "ls"},
		{name: "flag listing", profile: "readonly-safe", command: "ls -l"},
		{name: "log folder listing", profile: "readonly-safe", command: "ls -l /var/log"},
		{name: "log subfolder listing", profile: "readonly-safe", command: "ls -lh /var/log/nginx"},
		{name: "distro log folder listing", profile: "debian-readonly", command: "ls -l /var/log/jellyfin"},
		{name: "distro ops log folder listing", profile: "debian-ops", command: "ls -l /var/log/jellyfin"},
		{name: "combined short flags", profile: "logs-readonly", command: "ls -fls /var/log"},
		{name: "separate short flags", profile: "logs-readonly", command: "ls -f -l -s /var/log"},
		{name: "combined short flags on file", profile: "logs-readonly", command: "ls -lsh /var/log/syslog"},
		{name: "docker log folder listing", profile: "docker-readonly", command: "ls -l /var/log"},
		{name: "docker flag listing", profile: "docker-readonly", command: "ls -l"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}
			got := engine.Validate(tc.profile, parsed)
			if !got.Passed {
				t.Fatalf("profile %s command %q: got passed=%v reason=%q want true", tc.profile, tc.command, got.Passed, got.Reason)
			}
		})
	}
}

func TestBundledReadonlySafeBoundsHardwareQueryOperands(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	cases := []struct {
		name    string
		command string
		allowed bool
	}{
		{name: "bare query", command: "dmidecode", allowed: true},
		{name: "quiet", command: "dmidecode -q", allowed: true},
		{name: "type separate", command: "dmidecode -t 0", allowed: true},
		{name: "type attached", command: "dmidecode -t0", allowed: true},
		{name: "type long", command: "dmidecode --type=system", allowed: true},
		{name: "string long", command: "dmidecode -s system-uuid", allowed: true},
		{name: "source option short", command: "dmidecode -d /dev/mem", allowed: false},
		{name: "free operand", command: "dmidecode /etc/shadow", allowed: false},
		{name: "source option long", command: "dmidecode --from-dump /tmp/x", allowed: false},
		{name: "source option equals", command: "dmidecode --from-dump=/tmp/x", allowed: false},
		{name: "binary output option", command: "dmidecode --dump-bin /tmp/out", allowed: false},
		{name: "missing option value", command: "dmidecode -t", allowed: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}
			got := engine.Validate("readonly-safe", parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("readonly-safe command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}

func TestBundledKubernetesReadonlyRefusesFileSelectionOption(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	cases := []struct {
		name    string
		command string
		allowed bool
	}{
		{name: "get pods", command: "kubectl get pods", allowed: true},
		{name: "get pods output", command: "kubectl get pods -o json", allowed: true},
		{name: "describe pod", command: "kubectl describe pod demo", allowed: true},
		{name: "logs", command: "kubectl logs demo", allowed: true},
		{name: "get file short", command: "kubectl get pods -f manifest.yml", allowed: false},
		{name: "get file short attached", command: "kubectl get pods -fmanifest.yml", allowed: false},
		{name: "get file long", command: "kubectl get pods --filename=manifest.yml", allowed: false},
		{name: "get file before resource", command: "kubectl get -f manifest.yml", allowed: false},
		{name: "describe file short", command: "kubectl describe pod demo -f manifest.yml", allowed: false},
		{name: "top file short", command: "kubectl top pods -f manifest.yml", allowed: false},
		{name: "apply already refused", command: "kubectl apply -f manifest.yml", allowed: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}
			got := engine.Validate("kubernetes-readonly", parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("kubernetes-readonly command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}
