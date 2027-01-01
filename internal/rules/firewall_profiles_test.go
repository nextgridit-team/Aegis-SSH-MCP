package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

type firewallProfileCase struct {
	profile string
	allowed []string
	refused []string
}

func TestBundledFirewallProfilesAllowAndRefuse(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)
	cases := []firewallProfileCase{
		{
			profile: "panos-readonly",
			allowed: []string{
				"show system info",
				"show system resources",
				"show system uptime",
				"show system disk-space",
				"show session info",
				"show session all",
				"show rule-hit-count vsys vsys-name vsys1 rule-base security rules all",
				"show interface all",
				"show interface logical",
				"show interface physical",
				"show interface hardware",
				"show routing route",
				"show routing fib",
			},
			refused: []string{
				"show system info extra",
				"show system info --format=json",
				"show system info -x",
				"show session all filter source 192.0.2.1",
				"show interface all extra",
				"show interface ../eth0",
				"show routing route extra",
				"show rule-hit-count vsys vsys-name vsys1 rule-base security rules all extra",
				"show rule-hit-count vsys vsys-name ../vsys1 rule-base security rules all",
				"show config running",
				"configure",
				"set system hostname fw1",
				"commit",
				"debug filter",
				"request system reboot",
				"clear session all",
				"delete rulebase security rules",
			},
		},
		{
			profile: "linux-firewall-readonly",
			allowed: []string{
				"nft list ruleset",
				"nft list tables",
				"nft list table ip filter",
				"nft list table ip6 filter",
				"nft list table inet firewall",
				"nft list chain ip filter input",
				"nft list chain inet firewall forward",
				"iptables -L",
				"iptables -L -n",
				"iptables -L -n -v",
				"iptables -L -v -n",
				"iptables -S",
				"iptables -t nat -L PREROUTING -n -v",
				"iptables -t filter -S INPUT",
				"ip6tables -L -n -v",
				"ip6tables -t nat -S PREROUTING",
				"firewall-cmd --state",
				"firewall-cmd --list-all",
				"firewall-cmd --list-all-zones",
				"firewall-cmd --get-active-zones",
				"firewall-cmd --get-default-zone",
				"firewall-cmd --list-services",
				"firewall-cmd --get-zones",
				"firewall-cmd --list-ports",
				"firewall-cmd --list-rich-rules",
			},
			refused: []string{
				"nft list ruleset extra",
				"nft list tables extra",
				"nft list table ip filter extra",
				"nft list table ip ../filter",
				"nft list table ip filter,extra",
				"nft list chain ip filter",
				"nft list chain ip filter input extra",
				"nft flush ruleset",
				"nft add rule ip filter input accept",
				"nft delete table ip filter",
				"nft -f /etc/nftables.conf",
				"nft --file=/etc/nftables.conf",
				"iptables -F",
				"iptables -Z",
				"iptables -A INPUT -j ACCEPT",
				"iptables -I INPUT 1 -j ACCEPT",
				"iptables -P INPUT DROP",
				"iptables --list",
				"iptables --table=nat -L",
				"iptables -t=nat -L",
				"iptables -Ln",
				"iptables -Lnv",
				"iptables -nv -L",
				"iptables -L INPUT -F",
				"iptables -L INPUT extra",
				"iptables -t nat -L PREROUTING -n -v extra",
				"iptables -t nat -L PREROUTING --protocol=tcp",
				"ip6tables -F",
				"ip6tables -L -nv",
				"firewall-cmd --reload",
				"firewall-cmd --complete-reload",
				"firewall-cmd --permanent --list-all",
				"firewall-cmd --list-all --permanent",
				"firewall-cmd --zone=public --list-all",
				"firewall-cmd --state=active",
				"firewall-cmd --panic-on",
				"firewall-cmd --list-all extra",
				"firewall-offline-cmd --list-all",
			},
		},
		{
			profile: "opnsense-readonly",
			allowed: []string{
				"pfctl -si",
				"pfctl -sr",
				"pfctl -st",
				"pfctl -T show",
				"pfctl -t blocklist -T show",
				"pfctl -t bogons -T show",
			},
			refused: []string{
				"pfctl",
				"pfctl -si extra",
				"pfctl -sr extra",
				"pfctl -sir",
				"pfctl -vvsr",
				"pfctl -si -sr",
				"pfctl -T show extra",
				"pfctl -T show -v",
				"pfctl -t blocklist -T show extra",
				"pfctl -t blocklist -T add 192.0.2.1",
				"pfctl -t blocklist -T flush",
				"pfctl -t blocklist -T replace -f /etc/list.txt",
				"pfctl -t=blocklist -T show",
				"pfctl -t ../blocklist -T show",
				"pfctl -T flush",
				"pfctl -T add 192.0.2.1",
				"pfctl -F all",
				"pfctl -f /etc/pf.conf",
				"pfctl -nf /etc/pf.conf",
				"pfctl -e",
				"pfctl -d",
				"pfctl -k 192.0.2.1",
				"pfctl -a anchor -sr",
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.profile, func(t *testing.T) {
			t.Parallel()

			for _, raw := range tc.allowed {
				assertProfileAllows(t, engine, tc.profile, raw)
			}
			for _, raw := range tc.refused {
				assertProfileRefuses(t, engine, tc.profile, raw)
			}
		})
	}
}

func TestBundledFirewallProfilePatternsAreAnchored(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"linux-firewall-readonly", "opnsense-readonly", "panos-readonly"} {
		name := name
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join("..", "..", "rules", name+".json")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read profile %s: %v", path, err)
			}
			var profile Profile
			if err := json.Unmarshal(data, &profile); err != nil {
				t.Fatalf("parse profile %s: %v", path, err)
			}
			if profile.ProfileName != name {
				t.Fatalf("profile name %q does not match file %s", profile.ProfileName, name)
			}

			patternGroups := map[string][]string{
				"executable_whitelist_regex": profile.ExecutableWhitelistRegex,
				"arguments_whitelist_regex":  profile.ArgumentsWhitelistRegex,
				"whitelist_regex":            profile.WhitelistRegex,
				"executable_blacklist_regex": profile.ExecutableBlacklistRegex,
				"arguments_blacklist_regex":  profile.ArgumentsBlacklistRegex,
				"blacklist_regex":            profile.BlacklistRegex,
			}
			for field, patterns := range patternGroups {
				for _, pattern := range patterns {
					if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
						t.Fatalf("profile %s %s pattern %q is not anchored at both ends", name, field, pattern)
					}
				}
			}
		})
	}
}

func assertProfileAllows(t *testing.T, engine *Engine, profile, raw string) {
	t.Helper()

	if got := evaluateFirewallProfileCommand(t, engine, profile, raw); !got.Passed {
		t.Fatalf("profile %s command %q: got passed=false reason=%q want true", profile, raw, got.Reason)
	}
}

func assertProfileRefuses(t *testing.T, engine *Engine, profile, raw string) {
	t.Helper()

	if got := evaluateFirewallProfileCommand(t, engine, profile, raw); got.Passed {
		t.Fatalf("profile %s command %q: got passed=true reason=%q want false", profile, raw, got.Reason)
	}
}

func evaluateFirewallProfileCommand(t *testing.T, engine *Engine, profile, raw string) ValidationResult {
	t.Helper()

	parsed, err := command.Parse(raw)
	if err != nil {
		t.Fatalf("parse command %q: %v", raw, err)
	}
	return engine.Validate(profile, parsed)
}
