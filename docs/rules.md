# Aegis Rule Guide

This guide explains how to create custom rule profiles for Aegis-SSH-MCP and how those rules are applied at runtime.

## What a Rule Profile Does

Each host config points at one rule profile with:

```json
"rule_profile": "readonly-safe"
```

That profile tells Aegis which commands are allowed, which are blocked, and which command shapes are suspicious enough to reject before SSH is attempted.

Rules are stored as JSON files in the `rules/` directory.

## Bundled Profiles

The repo ships with these starter profiles:

- `readonly-safe` for general Linux read-only inspection
- `debian-readonly` for Debian package, service, and host inspection
- `debian-ops` for Debian package updates and service operations
- `ubuntu-readonly` for Ubuntu package, snap, service, and host inspection
- `ubuntu-ops` for Ubuntu package, snap, and service operations
- `rhel-readonly` for RHEL-like package, service, and host inspection
- `rhel-ops` for RHEL-like package updates and service operations
- `proxmox-readonly` for Proxmox VE inventory, cluster, guest, and storage inspection
- `proxmox-ops` for Proxmox VE guest lifecycle operations and service control
- `docker-readonly` for Docker host and container inspection
- `docker-ops` for Docker inspection and lifecycle actions on existing containers and images
- `systemd-ops` for service restarts, status checks, and journal access
- `kubernetes-readonly` for safe `kubectl` inspection and log retrieval
- `network-diagnostics` for routing, sockets, DNS, and reachability checks
- `logs-readonly` for `journalctl` and `/var/log` inspection
- `package-readonly` for installed-package and repo metadata queries
- `linux-firewall-readonly` for Linux host firewall inspection with `nft`, `iptables`/`ip6tables`, and `firewalld`
- `panos-readonly` for PAN-OS operational-mode system, session, rule hit count, interface, and routing inspection
- `opnsense-readonly` for pf inspection through the OPNsense root shell

In `logs-readonly`, the `find` form accepts a path under `/var/log`, a `-maxdepth` depth, and a small set of read-only tests and actions: `-name`, `-iname`, `-path`, `-ipath`, `-type`, `-mtime`, `-mmin`, `-size`, `-user`, `-group`, `-perm`, `-empty`, `-print` and `-print0`. Other options, further path operands and other actions are refused. A host that used a different `find` form receives a refusal and should restrict the request to the listed tests.

In `readonly-safe`, `env` and `printenv` are accepted only on their own, with no arguments; a request that passes arguments or names to either is refused.

In the bundled Linux, Proxmox, systemd and log profiles, log queries accept only the selectors and output options listed in the profile, and directory listings accept short flags and paths under `/var/log`. The hardware inventory entry in `readonly-safe` accepts only its listed query options, and the Kubernetes read verbs refuse manifest selection options. A request outside those forms is refused; a host that used a different form should restrict the request to the listed options and paths.

The service-manager entries in those profiles accept the verb, unit operands and a named option set, and nothing else: `--no-pager`, `--no-legend`, `--plain`, `--full`/`-l`, `--all`/`-a`, `--quiet`/`-q`, `--value`, `--recursive`/`-r`, `--show-types`, `--reverse`, `--after`, `--before`, `--failed`, `--now`, `--no-block`, `--no-ask-password`, `--wait`, `--user`, `--system`, and the value options `--type`/`-t`, `--state`, `--property`/`-p`, `--lines`/`-n` and `--output`/`-o`. Service actions need a unit operand, the `proxmox-ops` profile accepts only its listed Proxmox units, and `docker-readonly` accepts only a unit after its service queries. The `hostnamectl` entry accepts `status` with `--static`, `--transient` or `--pretty`, and the `timedatectl` entry accepts `status` with `--no-pager`. Any other option or form is refused; a host that needs one should use a custom profile that names the exact command it allows.

In `network-diagnostics`, `arp` accepts only its display forms: the bare command, or display flags `-n`, `-v`, `-a` and `-e` (written separately or combined, as in `-na`), the hardware-type option `-H type` (or its alias `-t type`) and the interface option `-i if`, followed by at most one host name or address. Options must come before the host operand, value options take a separate value, and long option spellings are not accepted. The entry and file options `-d`, `-s` and `-f`, any other option, and extra operands are refused; a host that used a different `arp` form should restrict the request to the listed display options or use a custom profile that names the exact command it allows.

In `network-diagnostics`, `dig` accepts only the query forms and options that stay within name resolution: the bare command, an optional `@server` operand before the name operands, at most three name, type or class operands, the address-family flags `-4` and `-6`, the flags `-r` and `-u`, the value options `-t type`, `-c class`, `-q name`, `-x addr` and `-p port`, and the documented display and query options written as `+keyword` (with their `+no` forms and their documented `=value` forms). Value options take a separate value, and options and query options may appear before, between or after the name operands. Attached values, combined short flags, long option spellings, the transport, TLS and HTTP query options, any other option, and any other `+` option or value form are refused; a host that used a different `dig` form should restrict the request to the listed options or use a custom profile that names the exact command it allows.

In `network-diagnostics` and `readonly-safe`, `ss` accepts only its display options: the valueless display flags `-H`, `-Q`, `-O`, `-n`, `-r`, `-a`, `-l`, `-B`, `-o`, `-e`, `-m`, `-p`, `-T`, `-i`, `-s`, `-Z`, `-z`, `-b`, `-4`, `-6`, `-0`, `-t`, `-u`, `-w`, `-x`, `-S` and `-M` (written separately or combined, as in `-tulpn`), the family option `-f family` with `unix`, `inet`, `inet6`, `link`, `netlink`, `vsock`, `tipc` or `xdp`, and the table option `-A query` with comma-separated identifiers from `all`, `inet`, `tcp`, `udp`, `raw`, `unix`, `packet`, `netlink`, `unix_dgram`, `unix_stream`, `unix_seqpacket`, `packet_raw`, `packet_dgram`, `sctp`, `tipc`, `vsock_stream`, `vsock_dgram`, `xdp` and `mptcp`, each optionally prefixed with `!`. `network-diagnostics` also accepts the bare command, and `readonly-safe` requires at least one option. Value options take a separate value, long option spellings and filter operands are not accepted, and any other option or form is refused; a host that used a different `ss` form should restrict the request to the listed display options or use a custom profile that names the exact command it allows.

## Docker Profiles and Host Privilege

Docker socket access is root-equivalent: a member of the `docker` group can start a privileged container, mount any host directory into a container, and so read or change anything on the host. Treat any SSH account in the `docker` group, and any Aegis token allowed to run `docker` on that host, as full root on that host. Use the Docker profiles only on a dedicated host or virtual machine where that level of access is intended.

`docker-ops` allows a fixed list of subcommands and options, and every allow pattern is anchored at both ends:

- Inspection and read-only commands: `docker ps`, `images`, `inspect`, `logs`, `info`, `version`, `stats`, `top`, `port`, `diff`, `history`; `docker image ls|inspect|history`; `docker container ls|inspect|logs|stats|top|port|diff`; `docker network ls|inspect`; `docker volume ls|inspect`; `docker system df|info`.
- Lifecycle actions on existing containers and images: `docker start`, `stop`, `restart`, `kill`, `pause`, `unpause`, `rm`, `rmi`, `pull`, `tag`; and the matching `docker container` and `docker image` forms.
- Read-only Compose commands: `docker compose ps|logs|config|version|ls` and `docker-compose ps|logs|config|version`, with optional `-f`/`--file`, `-p`/`--project-name` and `--project-directory` project selection before the subcommand.
- Docker unit service control: `systemctl start|stop|restart|status|enable|disable|reload docker` (or `docker.service`).

`docker-ops` refuses commands that create or enter containers, copy files between containers and the host, build images, manage plugins, deploy Swarm services or stacks, or select another Docker daemon (`-H`, `--host`, `--context`, `--config` and short forms), whether those options come before or after a subcommand. Mount, volume, device, capability, namespace and privileged options are also refused, as are the Compose output option and the container checkpoint options.

`docker-readonly` accepts Docker and Compose inspection commands and refuses Compose options that write rendered output to a path.

If an operator needs an action this profile now refuses, such as `docker run`, `docker exec` or `docker compose up`, do not widen the bundled profile for every host. Run the action directly on the host as an operator, or add a separate custom rule profile in `rules/` that allows only the exact commands that host needs, keeping in mind that Docker group access is root-equivalent.

## Firewall Profiles

The gateway opens one short SSH session per call, runs one validated command without a PTY and without an interactive shell, and closes the session. A firewall fits when its operational CLI runs a single command over a one-shot SSH exec.

The bundled read-only firewall profiles are:

- `panos-readonly` covers PAN-OS operational mode with pinned `show` shapes only: `show system info`, `show system resources`, `show system uptime`, `show system disk-space`, `show session info`, `show session all`, `show rule-hit-count vsys vsys-name <name> rule-base security rules all`, `show interface all|logical|physical|hardware`, and `show routing route|fib`. Configuration, `set`, `commit`, `debug`, `request` and `clear` shapes are refused, and PAN-OS `| match` piping is not accepted because it is outside the gateway's pipeline filter set.
- `linux-firewall-readonly` covers read-only Linux host firewall inspection: `nft list ruleset`, `nft list tables`, `nft list table <family> <table>`, `nft list chain <family> <table> <chain>`, `iptables`/`ip6tables` with optional `-t <table>` then `-L` or `-S` with an optional chain name and at most one `-n` and one `-v` in either order, and `firewall-cmd` with one read-only query option (`--state`, `--list-all`, `--list-all-zones`, `--get-active-zones`, `--get-default-zone`, `--get-zones`, `--list-services`, `--list-ports`, `--list-rich-rules`). `--permanent`, `--reload`, `firewall-offline-cmd`, and flush, zero, policy, append or insert shapes are refused.
- `opnsense-readonly` covers pf inspection through the OPNsense root login shell: `pfctl -si`, `pfctl -sr`, `pfctl -st`, `pfctl -T show`, and `pfctl -t <table> -T show`. The OPNsense root shell (`opnsense-shell`) passes a `-c` command to `csh`, so the one-shot SSH exec model works when root SSH login is enabled. Flush, load, enable, disable, table mutation and state-kill shapes are refused.

Change-making firewall commands (rule edits, reloads, commits, table changes, counter resets) are deliberately excluded from these read-only profiles. Firewalls whose CLI requires an interactive PTY session, such as Cisco IOS/ASA-style CLIs and the pfSense SSH menu, do not fit the one-command, no-PTY execution model and are out of scope.

## How Aegis Applies Rules

Before Aegis runs any SSH command, it does this:

1. Parse the requested command into an executable and arguments.
2. Allow limited pipelines through safe text filters such as `grep`, `head`, `tail`, `sort`, `uniq`, `wc`, `cut`, and `tr`.
3. Reject shell control features such as redirects, chaining, and command substitution.
4. Rebuild the parsed command into a normalized shell-safe command string.
5. Load the rule profile named in the host config.
6. Apply blacklist checks first.
7. Apply whitelist checks second.
8. Only run the SSH command if all checks pass.

If any check fails, SSH is never attempted.

## Requesting a Rule for a Refused Command

Each host config exposes a per-host request tool named `aegis_request_<alias>` beside the command tool `aegis_ssh_<alias>` and the check tool `aegis_check_<alias>`. It takes the same `command` (and `reason`, and `host` for a dynamic profile) arguments and lets an agent file a request when a command is refused because it matches no allow-list entry.

Only an allow-list refusal can be requested:

- A command that matched a blacklist entry, failed the parent-directory operand check, was refused by a pipeline filter rule, could not be parsed, is a piped command, or is already allowed is answered with a refusal and no request is filed. A piped command is refused with `AEGIS BLOCKED - piped commands cannot be requested; request the first command by itself`: the derived rule is one anchored pattern, while a full-command whitelist matches only the first pipeline segment, so approving a rule for a piped command would admit more than the requested command. The first command by itself is still an allow-list miss and can be requested.
- The gateway parses the command and derives the proposed rule itself. The agent never supplies a rule or a pattern. The derived rule is the executable and literal arguments of the single command, with every regular-expression character quoted and anchored at both ends (`^...$`), the strictest pattern that admits only that command.
- A filed request gets a random 128-bit identifier and is stored in a bounded pending list for that host: at most 64 pending requests per host. Filing the same normalized command for the same target host again while its request is pending returns the existing request ID and adds no entry; for a dynamic profile a different caller-named target host is a separate request. When the list is full, a new request is refused and no entry is added; existing pending requests stay. A normalized command longer than 1000 characters is refused as too long to request; the bound applies to the normalized text that is stored.
- A dynamic profile requires the caller-named target host to have a pinned host key in `pinned_hosts`; a request naming an unpinned target is refused with the same local lookup the check tool uses and no request is filed.
- Pending requests are stored in `rule-requests.state` in the rule request state directory (`AEGIS_STATE_DIR`, default the `state` directory beside the configs directory; see [docs/operations.md](operations.md#deciding-pending-rule-requests)); removing a host from the configuration drops its pending requests and denials. A rule request call counts toward the host's command limits like a real call: it spends the caller's `max_commands_per_minute` budget and is subject to `max_concurrent_commands`, holding a running place only while the request call runs.
- The answer names only the request ID (`AEGIS REQUEST FILED - request id: <id>`): no pattern of the profile, no neighbouring commands and nothing about the deciding person. On a host with `stealth_mode` enabled the request tool is not offered at all, and a direct call is refused without inspecting the command.
- Every filed request writes an audit record with the caller, the configured host, the requested command, the derived rule and the request ID. For a dynamic profile it also carries `target_host` with the caller-named target host, whether or not `log_commands` is enabled.

The operator decides pending requests with the gateway's own command (`aegis-ssh-mcp requests list|approve|deny`). Approving writes the rule into the host's profile, either the derived rule or an edited pattern the operator supplies, after checking it with the same strict loader the gateway uses: a rule that does not parse or is not anchored at both ends fails the approval and never lands, and the confirmation shows what the rule allows and its nearest refusals. Denying removes the request and remembers the denied command shape for that host for 24 hours, during which filing the same shape again is refused with `AEGIS BLOCKED - a rule request for this command was denied and cannot be filed again until the denial cooldown ends`. Both decisions are written to the gateway audit log with the deciding operator, the rule and the request ID. The whole flow, including how to undo an approval, is in [docs/operations.md](operations.md#deciding-pending-rule-requests).

The approval target is a rule in the profile, not a one-time exception: once a request is approved and the rule is added to the profile, later calls go through the normal engine and no path around it is added. Approval authority stays with whoever operates the gateway, the same person who could edit the profile by hand. The request flow adds no notification channel and no new network surface. Profile evolution under human supervision is part of the product's scope. See [docs/security.md](security.md#requesting-a-rule-for-a-refused-command) for the trust model.

## Rule File Format

A rule file looks like this:

```json
{
  "profile_name": "readonly-safe",
  "executable_whitelist_regex": [
    "^ls$",
    "^cat$"
  ],
  "arguments_whitelist_regex": [
    "^(|/etc/hostname)$"
  ],
  "whitelist_regex": [
    "^ls( -l)?$",
    "^cat\\s+/etc/hostname$"
  ],
  "executable_blacklist_regex": [
    "^python$"
  ],
  "arguments_blacklist_regex": [
    "(^|\\s)--privileged(\\s|$)"
  ],
  "blacklist_regex": [
    ";",
    "&&",
    "\\$\\("
  ]
}
```

## Supported Fields

Only the fields listed below are accepted. A field name that is not listed is an error when the file is loaded, a field that appears more than once in the same file (in any letter case) is also an error, and a rule reload that fails keeps the previously loaded profiles active. Every entry in a pattern list must be a non-empty regular expression; an empty or blank entry is refused when the file loads, while a deliberate catch-all such as `.*` stays accepted as an explicit choice.

### `profile_name`

Required.
This is the name referenced by `rule_profile` in a host config.

### `executable_whitelist_regex`

Optional.
Regex patterns matched against the parsed executable only.

Example:

```json
"executable_whitelist_regex": [
  "^docker$",
  "^systemctl$"
]
```

Use this as your main allowlist boundary whenever possible.

### `executable_blacklist_regex`

Optional.
Regex patterns matched against the parsed executable only.

Example:

```json
"executable_blacklist_regex": [
  "^python$",
  "^bash$"
]
```

### `arguments_whitelist_regex`

Optional.
Regex patterns matched against the normalized argument string only.

This is useful when the executable is allowed, but only certain flags or subcommands should pass.

Example:

```json
"arguments_whitelist_regex": [
  "^ps\\s+(aux|ax|ef)$"
]
```

### `arguments_blacklist_regex`

Optional.
Regex patterns matched against the normalized argument string only.

Example:

```json
"arguments_blacklist_regex": [
  "(^|\\s)--privileged(\\s|$)",
  "(^|\\s)-v\\s+/:/"
]
```

### `whitelist_regex`

Optional.
Regex patterns matched against the full normalized command string.

Example:

```json
"whitelist_regex": [
  "^docker\\s+ps(\\s|$)",
  "^systemctl\\s+status\\s+docker$"
]
```

This is useful for matching the full command shape after parsing.

### `blacklist_regex`

Optional.
Regex patterns matched against the full normalized command string.

Example:

```json
"blacklist_regex": [
  ";",
  "&&",
  "\\|\\|",
  "\\$\\("
]
```

This is where you block shell chaining, redirects, or dangerous full-command patterns.

### `allow_all_commands`

Optional.
Default: `false`.

A profile must include at least one non-empty whitelist array: `whitelist_regex`, `executable_whitelist_regex` or `arguments_whitelist_regex`. A profile without any whitelist patterns is refused when it loads. To author a profile that intentionally restricts by blacklist only, set this field to `true` to state that choice explicitly. Blacklist checks still run first and still block matching commands.

```json
"allow_all_commands": true
```

### `lint_exceptions`

Optional.
Records why a loose-rule finding is accepted in this profile (see
[Loose-rule checks](#loose-rule-checks)). Each entry has a known `rule` name, a
non-empty `reason`, and either `pattern` (one pattern) or `patterns` (a list).
Every named pattern must exist in the profile, or be `allow_all_commands` when
that setting is true, so an exception cannot go stale silently; an unknown rule
name, a missing reason, a pattern not in the profile, or both `pattern` and
`patterns` in one entry is refused when the file loads. Existing profiles
without the field load unchanged.

```json
"lint_exceptions": [
  {
    "rule": "unrestricted-arguments",
    "pattern": "^df(\\s+.*)?$",
    "reason": "df only prints filesystem usage; options change the fields shown"
  }
]
```

The bundled profiles record the reason for every finding they accept in a
sidecar file beside the profile, named `<profile>.lint-exceptions` (for example
`debian-ops.lint-exceptions` beside `debian-ops.json`). The sidecar holds the
same `profile_name` and `lint_exceptions` entries and is read when present, so
none of the bundled profiles reports a warning. The suffix is not `.json`, so
the sidecar is not a rule file: an earlier release that does not know this
field or the sidecar still loads the bundled profile JSON unchanged, and the
new release still accepts `lint_exceptions` inside a profile you write.

## Validation Order

This is the exact order Aegis uses:

1. `executable_blacklist_regex`
2. `arguments_blacklist_regex`
3. `blacklist_regex`
4. `executable_whitelist_regex`
5. `arguments_whitelist_regex`
6. `whitelist_regex`

Important behavior:

- Blacklists always run before whitelists.
- If a whitelist section exists and nothing matches, the command is blocked.
- Within a whitelist layer, an empty or omitted array adds no restriction from that layer.
- A profile must contain at least one non-empty whitelist array unless it sets `allow_all_commands` to `true`.
- Whitelist patterns must match the complete value, so they start with `^` and end with `$`. List the operands a command may take inside the pattern; do not stop a pattern after the command name.
- Any command argument that contains a `..` path segment is refused for every profile before the profile rules are checked. This includes a value written after `=`. Use an absolute path without parent-directory segments instead.

## Loose-rule checks

`aegis-ssh-mcp check` reports, for every rule profile in use, rules that allow
more than they probably should. The checks use the same rule loader as the
gateway (a profile that fails to load is reported as invalid, not re-parsed),
and a finding gives the rule, the reason and a tighter example. A finding is a
warning: the gateway logs one short startup line with the count and the name of
the command, and never refuses to start because of it.

The checks are:

1. `unrestricted-arguments` — a whitelist pattern leaves the argument tail
   open (`(\s+.*)?$`, `\s.*$`, a character-class run or an unlimited repeated
   operand group, in any equivalent spelling or ordering), so options and
   operands the author did not review also pass. The pattern is parsed before
   it is judged, so equivalent spellings of a character class (including
   POSIX bracket classes and a class that names a path separator), a
   separator, a quoted or unquoted operand (including a quoted span that an
   enclosing group can skip) or a repeated group are judged alike, wherever
   they sit in the pattern.
   Tighter example: `^df(?: -h|-k|-T)?$`.
2. `unanchored-pattern` — a whitelist pattern does not start with `^` and end
   with `$`, so it matches part of the value and accepts trailing text or a
   longer name. Tighter example: `^ls(?: -l)?$`.
3. `catch-all-allow` — a whitelist pattern matches any command or executable,
   or the profile sets `allow_all_commands`, so there is no allowlist boundary.
   Tighter example: list the needed executables and command shapes instead of
   `^.*$`.
4. `open-path` — a whitelist pattern accepts an arbitrary path operand for a
   program that reads or writes files, with no fixed absolute folder, so the
   caller can name any file the SSH account can reach. Tighter example:
   `^cat\s+/var/log/\S+$`.
5. `program-launcher` — the executable allowlist or a whitelist pattern names
   a shell, interpreter, runner, service manager, container or cluster tool
   that can start another program from its arguments; the program it names
   runs with the same SSH access. The program token is read from the parsed
   pattern, so equivalent spellings of the same name are judged alike,
   including an absolute path, a parenthesised alternation, a member that
   can be skipped, and a character class or wildcard within the name,
   including a class that names a path separator. Tighter example: allow the
   specific program the host needs instead of the launcher, and use one exact
   command pattern.
6. `file-writer` — the executable allowlist or a whitelist pattern names a
   program that can write or change files or host state (package managers,
   `tee`, `cp`, `mv`, `rm`, `chmod`, `sed` and similar), so the profile can
   change the host rather than only inspect it. Tighter example: keep
   write-capable programs in an ops profile that names each subcommand, or
   use a read-only profile on a host that only needs inspection.
7. `sudo-open` — a whitelist pattern allows `sudo` without fixing the command
   it runs, so any program can run with elevated rights. Tighter example:
   `^sudo\s+/usr/bin/systemctl\s+restart\s+nginx\.service$`.

Use `lint_exceptions` (see [Supported Fields](#lint_exceptions)) to accept a
finding with a recorded reason in a custom profile. The bundled profiles
record their reasons in the `<profile>.lint-exceptions` sidecar beside each
rule file.

## Pattern Anchoring and Path Arguments

Every bundled profile uses whitelist patterns anchored at both ends. Each pattern names the subcommand, options, and operands it accepts:

- A command that takes no arguments ends at `$`, for example `^whoami$`.
- A command with flags or operands lists them in the pattern, for example `^df(\\s+.*)?$` or `^ls(?: -[A-Za-z]+)* /var/log(?:/\\S*)?$`.
- A single-path command lists one path operand, for example `^cat\\s+/var/log/\\S+$`. Extra operands are refused.
- `hostname` accepts only read-only options, not a new name; `date` accepts only display options; `ip` accepts only read-only `show`, `list`, and `get` forms. In the Linux, Proxmox, systemd and log profiles, `journalctl` accepts only the selectors and output options named in its pattern, and `ls` accepts short flags and paths under `/var/log`.
- In `logs-readonly`, `find` runs only under `/var/log` with `-maxdepth N` followed by the allowed predicates `-name`, `-iname`, `-path`, `-ipath`, `-type`, `-mtime`, `-mmin`, `-size`, `-user`, `-group`, `-perm`, `-empty`, `-print`, and `-print0`, with no further path operands. A `-name` or `-iname` value with a space can be written as one quoted word (for example `-name 'auth log'` or `-name "a 'quoted' log"`); the value carries no `/`. `grep` and `zgrep` accept short option flags and one search term before the required `/var/log` path, and refuse pattern-file options. A multi-word search term is one quoted word, for example `grep "connection refused" /var/log/syslog` or `grep "user's login" /var/log/syslog`; a search term cannot begin with `-`, and any further operand before the `/var/log` path is refused.

If a host previously ran a command with extra operands, an option form outside the pattern, or a relative path containing `..`, the profile now refuses it. Use the exact documented operands and an absolute path under the allowed directory.

## What the Rules Match Against

Aegis parses a command into three views:

- executable
- normalized arguments
- normalized full command

Example input:

```text
docker   ps   --format '{{.Names}}'
```

The parser turns that into a normalized form before rules are checked.

That means your regexes should be written for the normalized command shape, not for weird spacing, quoting tricks, or shell expansion behavior.

## Good Authoring Strategy

The safest pattern is:

1. Use `executable_whitelist_regex` to keep the allowed executable set small.
2. Use `arguments_whitelist_regex` to limit flags or subcommands.
3. Use `whitelist_regex` when you need to constrain the full command shape; anchor every allow pattern at both ends and name each operand it permits.
4. Use blacklists to catch broad escape hatches and shell operators.

## Example Profiles

### Read-only Linux profile

```json
{
  "profile_name": "my-readonly-linux",
  "executable_whitelist_regex": [
    "^hostname$",
    "^whoami$",
    "^uname$",
    "^df$"
  ],
  "whitelist_regex": [
    "^hostname$",
    "^whoami$",
    "^uname(\\s+--?[A-Za-z][A-Za-z0-9-]*)*$",
    "^df(\\s+.*)?$"
  ],
  "blacklist_regex": [
    ";",
    "&&",
    "\\|\\|",
    ">",
    "\\$\\("
  ]
}
```

### Docker inspection profile

```json
{
  "profile_name": "my-docker-readonly",
  "executable_whitelist_regex": [
    "^docker$"
  ],
  "whitelist_regex": [
    "^docker\\s+(ps|images|inspect|logs)(\\s+.*)?$",
    "^docker\\s+compose\\s+(ps|logs|config)(\\s+.*)?$"
  ],
  "arguments_blacklist_regex": [
    "(^|\\s)--privileged(\\s|$)",
    "(^|\\s)-v\\s+/:/"
  ],
  "blacklist_regex": [
    ";",
    "&&",
    "\\|\\|",
    "\\$\\("
  ]
}
```

## Common Mistakes

### Making a whitelist too broad

Bad:

```json
"whitelist_regex": [
  "^docker\\s+"
]
```

This allows far more than most people intend.

Better:

```json
"whitelist_regex": [
  "^docker\\s+(ps|images|inspect|logs)(\\s+.*)?$"
]
```

### Leaving an allow pattern open at the end

An allow pattern with an open tail or without an end anchor accepts operands you did not name. Anchor the pattern at both ends and list the options and path forms the command may use, as the bundled profiles do for log queries, directory listings and inventory queries.

Bad:

```json
"whitelist_regex": [
  "^ls(\\s|$)"
]
```

This matches only the start of the command and accepts any trailing text.

Better:

```json
"whitelist_regex": [
  "^ls(?: -[A-Za-z]+)* /var/log(?:/\\S*)?$",
  "^whoami$"
]
```

The first pattern names the trailing operands it allows; the second allows no operands at all.

### Forgetting that regexes are exact patterns

If you want to match the whole executable, anchor it:

```json
"executable_whitelist_regex": [
  "^ls$"
]
```

Not:

```json
"executable_whitelist_regex": [
  "ls"
]
```

### Relying only on a blacklist

Blacklists help, but the safest rule sets use a tight whitelist and then layer blacklists on top.

## Hot Reload Behavior

Rule files are hot-reloaded from the `rules/` directory.

That means:

- editing a rule file updates the active rule set
- removing a rule file removes that profile from memory
- invalid JSON, unknown fields, repeated fields, empty or invalid regex patterns, or a missing whitelist cause rule loading to fail
- a failed reload keeps the previously active rule set in place

If a rule file fails to load, fix the syntax and save it again.

## Troubleshooting

If a command is blocked:

1. Check which `rule_profile` the host config uses.
2. Look at the Aegis error message. It names the layer that failed, and for a pipeline filter the segment and the argument position; it does not repeat the rejected option or executable text.
3. Compare the requested command to the normalized command shape your regex expects.
4. Tighten the allowlist first, then add blacklist coverage for obvious escape paths.

## Recommended Workflow for New Rules

1. Start from an existing rule file like `readonly-safe.json` or `docker-readonly.json`.
2. Rename `profile_name`.
3. Remove anything you do not want to allow.
4. Test a few expected good commands.
5. Test a few obviously bad commands.
6. Assign the new profile name to the target host config.

If you are building for a mainstream Linux server, the distro starter profiles are a good first base:

- Debian and Ubuntu profiles show `apt`, `dpkg`, `systemctl`, and `journalctl` patterns
- Ubuntu adds `snap` examples
- RHEL profiles show `dnf`, `yum`, `rpm`, and SELinux inspection patterns
- Proxmox profiles show `pvesh`, `pvecm`, `qm`, `pct`, and `pvesm` patterns for virtualization hosts

## Related Files

- [README.md](../README.md)
- [docs/tech-specs/aegis-ssh-mcp-tech-spec.md](tech-specs/aegis-ssh-mcp-tech-spec.md)
- [rules/readonly-safe.json](../rules/readonly-safe.json)
- [rules/debian-readonly.json](../rules/debian-readonly.json)
- [rules/debian-ops.json](../rules/debian-ops.json)
- [rules/ubuntu-readonly.json](../rules/ubuntu-readonly.json)
- [rules/ubuntu-ops.json](../rules/ubuntu-ops.json)
- [rules/rhel-readonly.json](../rules/rhel-readonly.json)
- [rules/rhel-ops.json](../rules/rhel-ops.json)
- [rules/proxmox-readonly.json](../rules/proxmox-readonly.json)
- [rules/proxmox-ops.json](../rules/proxmox-ops.json)
- [rules/systemd-ops.json](../rules/systemd-ops.json)
- [rules/kubernetes-readonly.json](../rules/kubernetes-readonly.json)
