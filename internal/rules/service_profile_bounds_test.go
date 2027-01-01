package rules

import (
	"testing"

	"aegis-ssh-mcp/internal/command"
)

// serviceEntryProfiles are the bundled profiles whose service-manager entries
// accept only a named option set and unit operands.
var serviceEntryProfiles = []string{
	"debian-readonly",
	"ubuntu-readonly",
	"rhel-readonly",
	"readonly-safe",
	"docker-readonly",
	"proxmox-readonly",
	"debian-ops",
	"ubuntu-ops",
	"rhel-ops",
	"proxmox-ops",
	"systemd-ops",
}

type serviceEntryCase struct {
	name    string
	profile string
	command string
	allowed bool
}

func validateServiceEntryCommand(t *testing.T, engine *Engine, profile, raw string) ValidationResult {
	t.Helper()

	parsed, err := command.Parse(raw)
	if err != nil {
		t.Fatalf("profile %s: parse command %q: %v", profile, raw, err)
	}
	return engine.Validate(profile, parsed)
}

func runServiceEntryCases(t *testing.T, cases []serviceEntryCase) {
	t.Helper()

	engine := loadBundledEngine(t)

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := validateServiceEntryCommand(t, engine, tc.profile, tc.command)
			if got.Passed != tc.allowed {
				t.Fatalf("profile %s command %q: got passed=%v reason=%q want %v", tc.profile, tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}

func TestBundledServiceEntriesRefuseSelectionOptions(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	refused := []string{
		"systemctl status -H remote.example.com",
		"systemctl status --host=remote.example.com nginx",
		"systemctl status --host remote.example.com nginx",
		"systemctl is-active -H remote.example.com",
		"systemctl status -M container",
		"systemctl status --machine=container",
		"systemctl status --machine container",
		"systemctl show --host=remote.example.com nginx",
		"systemctl is-enabled -Hremote.example.com nginx",
		"systemctl list-units -H remote.example.com",
		"systemctl list-unit-files --machine=container",
		"systemctl --host=remote.example.com status nginx",
		"systemctl -H remote.example.com status nginx",
		"systemctl status nginx --no-pager -H remote.example.com",
		"systemctl status nginx --no-pager --host=remote.example.com",
		"systemctl status '--host=remote.example.com' nginx",
		"systemctl status -lH remote.example.com",
		"systemctl status -qH remote.example.com",
		"systemctl status -aH remote.example.com",
		"systemctl status -rH remote.example.com",
		"hostnamectl status -H remote.example.com",
		"hostnamectl status --machine=container",
		"timedatectl status -H remote.example.com",
		"timedatectl status --host=remote.example.com",
		"journalctl -H remote.example.com",
		"journalctl --host=remote.example.com -n 5",
	}

	for _, profile := range serviceEntryProfiles {
		profile := profile
		t.Run(profile, func(t *testing.T) {
			t.Parallel()

			for _, cmdText := range refused {
				got := validateServiceEntryCommand(t, engine, profile, cmdText)
				if got.Passed {
					t.Errorf("profile %s allows %q: %s", profile, cmdText, got.Reason)
				}
			}
		})
	}
}

func TestBundledServiceEntriesRefuseOptionsAfterServiceAction(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	cases := map[string][]string{
		"debian-ops": {
			"systemctl restart nginx -H remote.example.com",
			"systemctl restart nginx --host=remote.example.com",
			"systemctl restart nginx -Hremote.example.com",
			"systemctl restart -H remote.example.com nginx",
			"systemctl stop nginx -M container",
			"systemctl enable --now nginx --machine container",
			"systemctl start nginx --host remote.example.com",
		},
		"ubuntu-ops": {
			"systemctl restart snapd -H remote.example.com",
			"systemctl restart snapd --host=remote.example.com",
			"systemctl restart -M container snapd",
		},
		"rhel-ops": {
			"systemctl restart sshd -H remote.example.com",
			"systemctl restart sshd --host=remote.example.com",
			"systemctl stop sshd --machine container",
		},
		"proxmox-ops": {
			"systemctl restart pveproxy -H remote.example.com",
			"systemctl restart pveproxy --host=remote.example.com",
			"systemctl restart --host remote.example.com pveproxy",
			"systemctl restart pveproxy -M container",
		},
		"systemd-ops": {
			"systemctl restart nginx -H remote.example.com",
			"systemctl restart nginx --host=remote.example.com",
			"systemctl restart -H remote.example.com nginx",
			"systemctl stop nginx --machine=container",
			"systemctl disable nginx -M container",
		},
		"docker-ops": {
			"systemctl restart docker -H remote.example.com",
			"systemctl restart docker --host=remote.example.com",
		},
	}

	for profile, commands := range cases {
		profile, commands := profile, commands
		t.Run(profile, func(t *testing.T) {
			t.Parallel()

			for _, cmdText := range commands {
				got := validateServiceEntryCommand(t, engine, profile, cmdText)
				if got.Passed {
					t.Errorf("profile %s allows %q: %s", profile, cmdText, got.Reason)
				}
			}
		})
	}
}

func TestBundledServiceEntriesRefuseOtherUnnamedOptions(t *testing.T) {
	t.Parallel()

	runServiceEntryCases(t, []serviceEntryCase{
		{name: "local root option", profile: "debian-readonly", command: "systemctl status --root=/mnt nginx", allowed: false},
		{name: "image option", profile: "debian-readonly", command: "systemctl status --image=/tmp/image nginx", allowed: false},
		{name: "command separator operand", profile: "debian-readonly", command: "systemctl status --", allowed: false},
		{name: "forced service action", profile: "systemd-ops", command: "systemctl restart --force nginx", allowed: false},
		{name: "signal option", profile: "systemd-ops", command: "systemctl restart --signal=TERM nginx", allowed: false},
		{name: "missing service unit", profile: "systemd-ops", command: "systemctl restart", allowed: false},
		{name: "missing service unit with option", profile: "systemd-ops", command: "systemctl restart --no-block", allowed: false},
		{name: "other unit on proxmox ops", profile: "proxmox-ops", command: "systemctl restart nginx", allowed: false},
		{name: "extra unit on proxmox ops", profile: "proxmox-ops", command: "systemctl restart pveproxy nginx", allowed: false},
		{name: "missing unit on docker readonly", profile: "docker-readonly", command: "systemctl status", allowed: false},
		{name: "service action on debian readonly", profile: "debian-readonly", command: "systemctl restart nginx", allowed: false},
		{name: "service action on readonly safe", profile: "readonly-safe", command: "systemctl restart nginx", allowed: false},
		{name: "host name change", profile: "debian-readonly", command: "hostnamectl set-hostname demo", allowed: false},
		{name: "clock change", profile: "debian-readonly", command: "timedatectl set-time 12:00", allowed: false},
	})
}

func TestBundledServiceEntriesKeepAcceptedForms(t *testing.T) {
	t.Parallel()

	runServiceEntryCases(t, []serviceEntryCase{
		{name: "status unit", profile: "debian-readonly", command: "systemctl status nginx", allowed: true},
		{name: "status full unit name", profile: "debian-readonly", command: "systemctl status nginx.service", allowed: true},
		{name: "status bare", profile: "debian-readonly", command: "systemctl status", allowed: true},
		{name: "status pager and lines", profile: "debian-readonly", command: "systemctl status --no-pager -n 50 nginx", allowed: true},
		{name: "status property", profile: "debian-readonly", command: "systemctl status nginx -p MainPID", allowed: true},
		{name: "show property value", profile: "debian-readonly", command: "systemctl show nginx --property=ActiveState --value", allowed: true},
		{name: "show output", profile: "debian-readonly", command: "systemctl show nginx -o json", allowed: true},
		{name: "is active", profile: "debian-readonly", command: "systemctl is-active nginx", allowed: true},
		{name: "is enabled", profile: "debian-readonly", command: "systemctl is-enabled nginx", allowed: true},
		{name: "list units", profile: "debian-readonly", command: "systemctl list-units", allowed: true},
		{name: "list units type and state", profile: "debian-readonly", command: "systemctl list-units --type=service --state=running", allowed: true},
		{name: "list units separate type", profile: "debian-readonly", command: "systemctl list-units --type service", allowed: true},
		{name: "list units quiet all", profile: "debian-readonly", command: "systemctl list-units -a -q", allowed: true},
		{name: "list units combined short flags", profile: "debian-readonly", command: "systemctl list-units -al", allowed: true},
		{name: "status combined short flags with unit", profile: "debian-readonly", command: "systemctl status -qr nginx", allowed: true},
		{name: "list unit files glob", profile: "debian-readonly", command: "systemctl list-unit-files 'nginx*'", allowed: true},
		{name: "unit with instance", profile: "debian-readonly", command: "systemctl status getty@tty1.service", allowed: true},
		{name: "hostname status", profile: "debian-readonly", command: "hostnamectl status", allowed: true},
		{name: "hostname status static", profile: "debian-readonly", command: "hostnamectl status --static", allowed: true},
		{name: "clock status", profile: "debian-readonly", command: "timedatectl status", allowed: true},
		{name: "clock status no pager", profile: "debian-readonly", command: "timedatectl status --no-pager", allowed: true},
		{name: "ubuntu status", profile: "ubuntu-readonly", command: "systemctl status snapd", allowed: true},
		{name: "ubuntu list units", profile: "ubuntu-readonly", command: "systemctl list-units --type=service", allowed: true},
		{name: "rhel status", profile: "rhel-readonly", command: "systemctl status sshd", allowed: true},
		{name: "proxmox readonly status", profile: "proxmox-readonly", command: "systemctl status pveproxy", allowed: true},
		{name: "readonly safe status bare", profile: "readonly-safe", command: "systemctl status", allowed: true},
		{name: "readonly safe status unit", profile: "readonly-safe", command: "systemctl status nginx", allowed: true},
		{name: "readonly safe list units", profile: "readonly-safe", command: "systemctl list-units", allowed: true},
		{name: "readonly safe list units type", profile: "readonly-safe", command: "systemctl list-units --type=service", allowed: true},
		{name: "docker readonly status", profile: "docker-readonly", command: "systemctl status docker", allowed: true},
		{name: "docker readonly is active", profile: "docker-readonly", command: "systemctl is-active docker", allowed: true},
		{name: "docker readonly status no pager", profile: "docker-readonly", command: "systemctl status docker --no-pager", allowed: true},
		{name: "debian ops restart", profile: "debian-ops", command: "systemctl restart nginx", allowed: true},
		{name: "debian ops restart no block", profile: "debian-ops", command: "systemctl restart nginx --no-block", allowed: true},
		{name: "debian ops restart two units", profile: "debian-ops", command: "systemctl restart nginx docker", allowed: true},
		{name: "debian ops enable now", profile: "debian-ops", command: "systemctl enable --now nginx", allowed: true},
		{name: "debian ops enable unit then now", profile: "debian-ops", command: "systemctl enable nginx --now", allowed: true},
		{name: "debian ops option before unit", profile: "debian-ops", command: "systemctl restart --no-block nginx", allowed: true},
		{name: "debian ops status", profile: "debian-ops", command: "systemctl status nginx", allowed: true},
		{name: "ubuntu ops restart", profile: "ubuntu-ops", command: "systemctl restart snapd", allowed: true},
		{name: "rhel ops restart", profile: "rhel-ops", command: "systemctl restart sshd", allowed: true},
		{name: "proxmox ops restart", profile: "proxmox-ops", command: "systemctl restart pveproxy", allowed: true},
		{name: "proxmox ops restart no block", profile: "proxmox-ops", command: "systemctl restart pveproxy --no-block", allowed: true},
		{name: "proxmox ops option before unit", profile: "proxmox-ops", command: "systemctl restart --no-block pveproxy", allowed: true},
		{name: "proxmox ops restart two units", profile: "proxmox-ops", command: "systemctl restart corosync pve-cluster", allowed: true},
		{name: "proxmox ops status", profile: "proxmox-ops", command: "systemctl status pveproxy", allowed: true},
		{name: "systemd ops status", profile: "systemd-ops", command: "systemctl status nginx", allowed: true},
		{name: "systemd ops show", profile: "systemd-ops", command: "systemctl show nginx", allowed: true},
		{name: "systemd ops cat", profile: "systemd-ops", command: "systemctl cat nginx", allowed: true},
		{name: "systemd ops is active", profile: "systemd-ops", command: "systemctl is-active nginx", allowed: true},
		{name: "systemd ops is enabled", profile: "systemd-ops", command: "systemctl is-enabled nginx", allowed: true},
		{name: "systemd ops list units", profile: "systemd-ops", command: "systemctl list-units --type=service", allowed: true},
		{name: "systemd ops list unit files", profile: "systemd-ops", command: "systemctl list-unit-files", allowed: true},
		{name: "systemd ops restart", profile: "systemd-ops", command: "systemctl restart nginx", allowed: true},
		{name: "systemd ops restart no block", profile: "systemd-ops", command: "systemctl restart nginx --no-block", allowed: true},
		{name: "systemd ops start", profile: "systemd-ops", command: "systemctl start nginx", allowed: true},
		{name: "systemd ops stop", profile: "systemd-ops", command: "systemctl stop nginx", allowed: true},
		{name: "systemd ops enable", profile: "systemd-ops", command: "systemctl enable nginx", allowed: true},
		{name: "systemd ops disable", profile: "systemd-ops", command: "systemctl disable nginx", allowed: true},
		{name: "journalctl unit query", profile: "debian-readonly", command: "journalctl -u nginx -n 50", allowed: true},
	})
}

func TestBundledServiceEntriesBlacklistSelectionOptions(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	selectionCommands := []string{
		"systemctl status -H remote.example.com",
		"systemctl status --host=remote.example.com nginx",
		"systemctl restart nginx -M container",
		"systemctl restart nginx --machine=container",
		"hostnamectl status -H remote.example.com",
		"timedatectl status --host remote.example.com",
	}

	for _, profileName := range serviceEntryProfiles {
		profileName := profileName
		t.Run(profileName, func(t *testing.T) {
			t.Parallel()

			engine.mu.RLock()
			profile := engine.profiles[profileName]
			engine.mu.RUnlock()
			if profile == nil {
				t.Fatalf("profile %s is not loaded", profileName)
			}

			for _, raw := range selectionCommands {
				parsed, err := command.Parse(raw)
				if err != nil {
					t.Fatalf("parse command %q: %v", raw, err)
				}
				matched := false
				for _, re := range profile.compiledBlacklist {
					if re.MatchString(parsed.Normalized) {
						matched = true
						break
					}
				}
				if !matched {
					t.Errorf("profile %s has no blacklist pattern matching %q", profileName, raw)
				}
			}
		})
	}
}
