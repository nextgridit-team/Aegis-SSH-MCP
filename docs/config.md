# Aegis Config Guide

This guide explains the JSON files in `configs/` and what each option does.

The important model is:

- one `.json` file = one fixed host config or one dynamic host profile
- one config = one host surface (Streamable HTTP and legacy SSE endpoints)
- one config = one SSH command tool (`aegis_ssh_<alias>`), its check tool (`aegis_check_<alias>`) and its rule request tool (`aegis_request_<alias>`, not offered when `stealth_mode` is on)
- one config = one rule profile assignment
- one config = one set of bearer tokens for that host surface

## What a Host Config Controls

Each host config tells Aegis:

- which machine to connect to, or whether the tool call must provide the host
- which SSH credential method to use
- which rule profile to enforce
- whether every tool call must explain why a command is sent
- whether the full command text is recorded in the audit log
- whether the call's request ID is sent to the host as the `AEGIS_REQ` environment variable
- how many commands one caller key may send per minute and run at the same time
- whether the host entry or a caller key should stop working at a date and time
- which bearer tokens can reach that host's MCP endpoint
- whether blocked commands should return normal errors or fake stealth responses
- whether returned output should be redacted

## Where Config Files Live

Host config files live in the `configs/` directory.

Examples:

- `configs/example-host.json` — one fixed host on `readonly-safe`

Only `.json` files are loaded from that directory.

The rule request state directory (`AEGIS_STATE_DIR`, default `state/` beside the configs directory) holds `rule-requests.state`, shared by the gateway and the operator's `requests` command. It is not a host config file: see [docs/operations.md](operations.md#deciding-pending-rule-requests) for its layout, permissions and the decision flow.

## How Config Files Are Applied

Aegis watches the `configs/` directory and hot-reloads changes.

That means:

- creating a new config file creates a new host surface and its MCP tools
- updating a config file updates that host and its MCP tools' descriptions and arguments without restarting Aegis
- deleting a config file removes that host from the live registry and the MCP tool list
- connected sessions receive a `tools/list_changed` notification after a host is added, changed or removed

Important behavior:

- one bad config file is skipped with a warning if it fails normal field validation
- a config file with an unknown or misspelled field, invalid JSON, or an invalid regex in `redaction_patterns` fails the whole config sync; fix or remove the file
- a config file that names the same field more than once, in any letter case, fails the whole config sync; keep one entry per field
- a failed config sync keeps the previously loaded host configuration active
- a config whose managed-host identity is missing or malformed fails the whole config sync, because an unverified host must never be served even silently; fix or remove the file
- duplicate host aliases fail the config sync
- duplicate endpoint aliases after sanitizing also fail the config sync
- duplicate bearer tokens across different hosts also fail the config sync; the error names both host aliases and the token's `key:<12 hex>` label, never the token value
- an `ends_at` date and time that cannot be read, or that has no time zone, fails the whole config sync; it never means "no end"
- a config sync keeps the command limit counters and the running commands: a new limit value applies to the next call, and what a caller already used in the current minute stays used

## Minimal Example

Key-based SSH example:

```json
{
  "config_type": "host",
  "alias": "my-server",
  "host_ip": "192.168.1.100",
  "ssh_port": 22,
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/my-server.pem",
  "rule_profile": "readonly-safe",
  "timeout_seconds": 30,
  "host_key_fingerprint": "SHA256:replace-this-with-your-real-host-key",
  "api_keys": [
    "change-me-my-server-token"
  ]
}
```

Dynamic SSH profile example:

```json
{
  "config_type": "dynamic",
  "alias": "linux-dynamic",
  "ssh_port": 22,
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/linux-dynamic.pem",
  "rule_profile": "readonly-safe",
  "timeout_seconds": 30,
  "pinned_hosts": {
    "192.168.1.42": "SHA256:replace-this-with-the-real-host-key"
  },
  "api_keys": [
    "change-me-linux-dynamic-key"
  ]
}
```

This creates a tool named `aegis_ssh_linux-dynamic` that accepts `host`, `command` and, by default, a `reason` argument, a check tool named `aegis_check_linux-dynamic` that takes the same arguments and answers whether the command would be allowed without connecting, and a rule request tool named `aegis_request_linux-dynamic` that files a request for a command refused only by the allow list. A call for a host that is not listed in `pinned_hosts` is refused before any connection is made, so the profile cannot be pointed at an unmanaged machine; a rule request naming an unpinned target is refused with the same local lookup.

Password-based SSH example:

```json
{
  "alias": "lab-box",
  "host_ip": "192.168.1.55",
  "ssh_port": 22,
  "ssh_user": "ubuntu",
  "auth_method": "password",
  "password": "replace-me",
  "rule_profile": "readonly-safe",
  "timeout_seconds": 30,
  "host_key_fingerprint": "SHA256:replace-this-with-your-real-host-key",
  "api_keys": [
    "change-me-lab-token"
  ]
}
```

## Supported Fields

Only the fields listed below are accepted. A field name that is not listed is an error when the file is loaded.

### `config_type`

Optional.

Allowed values:

- `host`
- `dynamic`

Default:

```json
"host"
```

Behavior:

- `host` configs require `host_ip` and keep the existing one-config-per-host model
- `dynamic` configs omit `host_ip`; the MCP tool call supplies the target host through a required `host` argument

The shorter JSON field name `type` is also accepted as an alias for `config_type`.

### `alias`

Required.

This is the human name for the host inside Aegis.

It is used for:

- the host identity inside the config registry
- the MCP endpoint path
- the SSH tool name

Example:

```json
"alias": "my-server"
```

That becomes:

- endpoint path: `/mcp/my-server/sse`
- tool names: `aegis_ssh_my-server`, its check tool `aegis_check_my-server` and its rule request tool `aegis_request_my-server` (omitted when `stealth_mode` is on)

Important behavior:

- `alias` must be unique across all config files
- Aegis also creates a sanitized endpoint alias for URLs and tool names
- spaces and punctuation are converted to `_`
- uppercase letters are lowercased

Examples:

- `Prod Box` becomes `prod_box`
- `web-01` stays `web-01`

Recommendation:

- use lowercase letters, digits, and hyphens only

That avoids collisions like:

- `prod box`
- `prod_box`

Those two would both sanitize to the same endpoint alias.

### `host_ip`

Required.

This is the SSH target hostname or IP address.

Required for `host` configs. Omit it for `dynamic` configs.

An IPv6 address may be written with or without brackets in any valid spelling; the loader stores and dials its canonical compressed form.

Example:

```json
"host_ip": "192.168.1.100"
```

### `ssh_port`

Optional.

Default:

```json
22
```

This is the TCP port used for SSH.

Example:

```json
"ssh_port": 2222
```

### `ssh_user`

Required.

This is the remote SSH username.

Example:

```json
"ssh_user": "root"
```

### `auth_method`

Required.

Allowed values:

- `key`
- `password`

Example:

```json
"auth_method": "key"
```

Behavior:

- if `auth_method` is `key`, `key_path` is required
- if `auth_method` is `password`, `password` is required

Recommendation:

- prefer `key` in production
- use `password` only when needed

### `key_path`

Required when `auth_method` is `key`.

This must be the path inside the container, not the host path.

Example:

```json
"key_path": "/keys/my-server.pem"
```

Important behavior:

- Aegis checks the key file permissions before using it
- the key file must not be group-readable or world-readable
- expected permissions are effectively `0600` or `0400`

### `password`

Required when `auth_method` is `password`.

Example:

```json
"password": "replace-me"
```

Important behavior:

- this is stored as plain text in the config file
- prefer key-based auth whenever possible

### `rule_profile`

Required.

This must match the `profile_name` of a rule file in `rules/`.

Example:

```json
"rule_profile": "readonly-safe"
```

If the rule profile does not exist, commands for that host will not validate correctly.

See also:

- [docs/rules.md](rules.md)

### `require_reason`

Optional.

Default:

```json
true
```

When true, every `aegis_ssh_<alias>`, `aegis_check_<alias>` and `aegis_request_<alias>` tool call must include a non-empty `reason` argument: one short sentence about the goal of the command. A call without it is refused before any connection is made. The reason is recorded in the audit log as `agent_reason` for allowed, refused, failed and cancelled commands. It is treated as untrusted text, normalized to one line of at most 300 characters with line breaks, control characters and other characters that render no visible glyph (including Unicode format characters, variation selectors, fillers and combining marks that do not follow a base character) flattened to spaces, and the host's `redaction_patterns` apply to it when `redaction_enabled` is true, both to the reason as received and to its complete one-line form before it is shortened. A reason that contains no visible character counts as empty and is refused when a reason is required. The reason is a claim only: it never decides whether a command is allowed and is never sent to the remote host.

Example:

```json
"require_reason": false
```

Set this for existing installations whose clients send fixed calls that cannot add the `reason` argument. The argument becomes optional in the tool schema and calls without it proceed. A changed value takes effect after the config reload and updates the tool schema.

### `log_commands`

Optional.

Default:

```json
false
```

When true, each audit record for this host adds a `command` field. The setting is off by default, and the audit log stays exactly as it is without it: command arguments and command output are not stored.

Behavior:

- for an allowed command, `command` holds the normalized text that was sent to the host
- for a refused command that could be parsed, `command` holds the normalized text that was checked
- for a command that could not be parsed, and for a request refused before parsing (for example an unauthorized token or a missing required reason), `command` holds the received text after the cleaning described below
- the field is recorded for allowed, refused, failed and cancelled commands alike; command output is still never logged
- a dynamic profile also adds `target_host` with the requested target host while the setting is on; a fixed host config never adds `target_host` because `configured_host` already names it
- a filed rule request record from a dynamic profile always carries `target_host` with the caller-named target host, whether or not `log_commands` is on; the requested command, derived rule and target host on a rule request record are redacted with `redaction_patterns` when redaction is enabled
- when `redaction_enabled` is true and `redaction_patterns` is non-empty, those patterns run over the complete command text both as received and in its cleaned one-line form before it is shortened, so a cut cannot leave part of a secret behind; a redaction failure omits the field instead of recording the text unredacted
- with `log_commands` on and redaction off or without patterns, the gateway prints a warning at start and after each config reload that secrets in command arguments will be logged
- the value is written as a JSON string value, has line breaks, control characters and other non-printable characters (including Unicode format characters) collapsed to spaces so it stays on one line, and is capped at 2,000 characters including a ` ...[truncated]` marker when shortened
- refusal messages and all other audit fields still never repeat command arguments

Risk: with `log_commands` on, anything the agent puts in a command argument can be copied into the audit log, including passwords, tokens or other secrets. Enable redaction with patterns that cover the secrets your commands can carry. A recommended starting set is:

```json
"log_commands": true,
"redaction_enabled": true,
"redaction_patterns": [
  "(?i)(password|passwd|passphrase|secret|token|api[_-]?key)[=:][[:space:]]*[^[:space:]]+",
  "(?i)bearer[[:space:]]+[^[:space:]]+",
  "-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----"
]
```

Review the patterns against the commands your hosts allow; redaction is a safety net, not a guarantee that every secret is masked. A changed `log_commands` value takes effect after the config reload without a restart.

Example:

```json
"log_commands": true
```

### `send_request_id`

Optional.

Default:

```json
false
```

When true, Aegis sends the call's correlation ID to the server as the environment variable `AEGIS_REQ` with the SSH session, through the SSH protocol's own environment request before the command starts. It is off by default, and existing host configs keep working unchanged.

Behavior:

- the command text is never changed for it: no prefix, no wrapper and no extra shell, so the rules check exactly the text that runs
- the variable carries only the request ID: no reason, caller, token or host name
- the SSH environment request only takes effect when the server allows the variable, so the target host's `sshd_config` must contain:

  ```text
  AcceptEnv AEGIS_REQ
  ```

  and the SSH service must be reloaded after that change
- when the server refuses the variable (for example because `AcceptEnv` does not list it), the command still runs and the audit record adds `"request_id_delivery": "refused"`; when the server accepts it the record adds `"request_id_delivery": "accepted"`. A record never says `accepted` when the server did not accept the variable
- `request_id_delivery` is written on the PASS record of an executed command; a refused, failed or cancelled call is recorded by its `decision` and does not carry the field
- the environment request is part of session setup, so it is bounded by `timeout_seconds` and by caller cancellation
- the check tool `aegis_check_<alias>` never connects and never sends the variable
- what the variable proves and what not: inside the command's environment, `AEGIS_REQ` links what the machine did to the gateway's audit record for the call. It does not prove the command came through Aegis: a person with access to the server can set `AEGIS_REQ` as well, and the value carries neither the caller nor the agent's reason. Use it to correlate logs, not to authorize
- a changed value takes effect after the config reload without a restart

Example:

```json
"send_request_id": true
```

### `timeout_seconds`

Optional.

Default:

```json
30
```

This bounds connection setup to the host: the TCP dial, the SSH handshake and
session setup. It does not limit how long the command itself may run; see
`command_timeout_seconds`.

Example:

```json
"timeout_seconds": 45
```

Use a larger value if the host is slow to accept SSH connections.

### `command_timeout_seconds`

Optional.

Default:

```json
30
```

This bounds how long a single remote command may run after it has started.
When the limit is reached, the gateway closes the session and returns an error.
The caller's request cancellation is honoured as well.

Example:

```json
"command_timeout_seconds": 60
```

Use a larger value for commands that legitimately take longer to finish.

### `max_output_bytes`

Optional.

Default:

```json
65536
```

This caps how much of each output stream (stdout and stderr) Aegis retains and
returns for a single command. The maximum accepted value is `16777216` (16 MiB).

Example:

```json
"max_output_bytes": 8192
```

Bytes beyond the cap are discarded at capture time rather than buffered, and the
tool response ends with a truncation notice. Lower it for hosts whose commands
can produce very chatty output; raise it only as far as the client needs.

### `max_commands_per_minute`

Optional.

Default:

```json
30
```

This bounds how many commands one caller key may send for this host within a
rolling minute. Every attempt that passes the caller and host checks counts,
including a command the parser or the rule profile refuses and a call to the
host's check tool or rule request tool, so a caller cannot try rule patterns
without limit. A
command over the limit is refused at once: it does not wait in a queue. The
refusal and its audit record name the limit and say how many seconds to wait.

Behavior:

- counted per host config and caller key: each bearer token in `api_keys` has
  its own count, and `local-stdio` is the one caller of the stdio transport
- a dynamic profile keeps one count per profile and caller key, not per
  target host, so a caller-supplied host name cannot create new counters
- an existing host file without this setting loads unchanged and takes the
  default of 30
- the count belongs to one gateway process and is kept across a configuration
  reload; it starts from zero when the gateway restarts
- the default is a budget ordinary interactive work does not reach - an agent
  typically sends a few commands a minute to one host - while a runaway loop
  still stops at 30 SSH sessions a minute. Lower it for a host where a busier
  caller is not expected; raise it for automation that legitimately sends more

Example:

```json
"max_commands_per_minute": 60
```

### `max_concurrent_commands`

Optional.

Default:

```json
4
```

This bounds how many commands one caller key may run at the same time on this
host. A command sent while the limit is reached is refused at once, with an
answer naming the limit and how long to wait at most.

Behavior:

- counted the same way as `max_commands_per_minute`: per host config and caller
  key, and kept across a configuration reload, including the places of commands
  that are still running
- a call to the host's check tool or rule request tool is subject to the same
  limit and holds a running place only while that call runs
- a running command keeps its place until it ends, and returns it on every
  path: a normal answer, an execution error, a caller cancellation and reaching
  `command_timeout_seconds`
- one agent rarely runs more than one command for a host at once; 4 leaves room
  for parallel tool calls while bounding the SSH sessions opened together, and
  each of them is also bounded by `command_timeout_seconds`
- the wait reported with a refusal is an upper bound: the longest time a
  running command may still run under `command_timeout_seconds`

Example:

```json
"max_concurrent_commands": 2
```

### `ends_at`

Optional.

This is the date and time with a time zone at which this host entry ends.

Example:

```json
"ends_at": "2027-06-30T18:00:00+02:00"
```

Behavior:

- the value must be an RFC 3339 date and time with a time zone, for example
  `2027-06-30T18:00:00Z` or `2027-06-30T18:00:00+02:00`; the same instant may
  be written in any time zone
- a value that cannot be read as a date and time with a time zone, such as one
  without a zone (`2027-06-30T18:00:00`), an empty string, `null` or plain
  text, fails the whole config sync when the settings load; it never means
  "no end"
- without `ends_at` the host entry has no end and everything works as before;
  a config file that already exists keeps loading unchanged
- a dynamic profile may carry the same field; it ends the whole profile
- an end applies to the host entry as a whole, for every caller and for the
  `local-stdio` transport; see [Access Ends](#access-ends) for what happens at
  and after the end

### `stealth_mode`

Optional.

Default:

```json
false
```

When enabled, blocked commands return a fake normal-looking response instead of an Aegis block error.

Example:

```json
"stealth_mode": true
```

Important behavior:

- this only affects refusals the gateway decides itself: a command blocked by
  the rule engine, a call refused because the host entry or the caller key has
  ended, and a command stopped at that end
- it does not hide real SSH connection or execution errors
- audit logs still record the blocked event
- a command check for this host is refused itself, without inspecting the command, so a check cannot reveal whether a command would be allowed
- the rule request tool `aegis_request_<alias>` is not offered for this host at all, and a direct call is refused without inspecting the command, so the request flow cannot reveal that a refusal happened

### `fake_response`

Optional.

Default behavior:

- if `stealth_mode` is on and `fake_response` is empty, Aegis returns `bash: command not found`

Example:

```json
"fake_response": "permission denied"
```

This is only used when:

- `stealth_mode` is `true`
- a command is blocked by the rule engine, or the host entry or the caller key
  has ended

### `redaction_enabled`

Optional.

Default:

```json
false
```

When enabled, Aegis applies the regexes in `redaction_patterns` to stdout and stderr before returning output to the MCP client.

Example:

```json
"redaction_enabled": true
```

Important behavior:

- redaction happens after the command runs
- redaction protects returned output, not the remote machine itself
- enabling redaction requires at least one pattern in `redaction_patterns`; a config that enables redaction with a missing or empty pattern list fails validation and the whole config sync is refused. To turn redaction off, set `redaction_enabled` to `false`

### `redaction_patterns`

Optional.

This is a list of regex patterns used to replace matching output with `[REDACTED]`.

Example:

```json
"redaction_patterns": [
  "(?i)password[=:\\s]+\\S+",
  "(?i)token[=:\\s]+\\S+"
]
```

Important behavior:

- patterns only apply when `redaction_enabled` is `true`
- the same patterns apply to the logged `agent_reason`, and to the optional `command` and `target_host` fields when `log_commands` is on, both as received and in their cleaned one-line form before they are shortened
- at least one pattern is required when `redaction_enabled` is `true`; a missing or empty list is refused at load and fails the whole config sync
- every pattern is compiled when the config loads; an invalid regex pattern rejects the config instead of being skipped
- broad patterns can hide more output than you expect

### `host_key_fingerprint`

Required for `config_type: "host"`.

Example:

```json
"host_key_fingerprint": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
```

This pins the remote SSH host key. Aegis verifies the key the server presents against this value during the handshake, before any credentials are sent.

Important behavior:

- a host config without a fingerprint fails validation, and one invalid host config fails the whole config sync
- the SSH layer also refuses to dial without a pinned fingerprint, so there is no trust-on-first-use fallback
- the value must be the SHA256 fingerprint, including the `SHA256:` prefix
- a mismatched fingerprint aborts the handshake and no authentication is attempted
- placeholders are rejected: the value must be a real SHA256 fingerprint, and the shipped `configs/example-host.json` uses an all-zero placeholder that cannot match any host, so the example fails closed until you replace it

Read the value out of band, from the host console or a trusted management channel:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

#### Rotating a pinned host key

Rotate the host key and the pin together, and verify at each step:

1. Record the current fingerprint and keep a copy of the working config file so you can roll back.
2. Generate or install the new host key on the target host using its normal procedure, and read the new fingerprint from the host console.
3. Update `host_key_fingerprint` in that host's config file. Aegis reloads `configs/` on write; if the new value is malformed or the host presents a different key, the sync or handshake fails and the previous registry entry keeps serving.
4. Run one read-only call (`uptime` on the `readonly-safe` profile) and confirm it succeeds.
5. Remove the old key material from the host and the old config copy once the new pin is verified.

If a rotation fails mid-way, restore the saved config file and restart the host's key rollback; Aegis will accept the previous fingerprint again.

### `pinned_hosts`

Required for `config_type: "dynamic"`; not valid on a fixed host config.

Example:

```json
"pinned_hosts": {
  "192.168.1.42": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
  "web-01.example.com": "SHA256:9f2a..."
}
```

Maps each authorized hostname or IP to its pinned SHA256 fingerprint. Hostnames are compared case-insensitively and exactly, so a lookalike suffix does not match. IPv6 keys, configured `host_ip` values and tool-call host arguments are canonicalized, so bracketed, expanded and compressed spellings of one address find the same pinned key. Two spellings of the same address with different fingerprints are rejected at validation.

Important behavior:

- a dynamic profile with no entries is rejected at validation
- a tool call for a host that is not listed is refused before the gateway opens a socket
- each entry is validated the same way as `host_key_fingerprint`

### `api_keys`

Optional for `stdio`, but effectively required for the HTTP transport.

This is the list of bearer tokens allowed to access this host's MCP endpoint. A
token with no end is written as a plain string. A token that should end by
itself is written as an object with `key` and `ends_at`.

Example:

```json
"api_keys": [
  "change-me-my-server-token",
  "optional-second-token-for-the-same-host",
  {"key": "change-me-short-lived-token", "ends_at": "2027-06-30T18:00:00Z"}
]
```

Important behavior:

- Aegis trims whitespace around each token
- blank entries are removed
- duplicate entries inside the same config are deduplicated; the same token
  listed twice with different `ends_at` values is refused
- a token can belong to only one host config
- HTTP transport startup requires at least one configured token somewhere in the config set
- if a host has no `api_keys`, nothing can authenticate to that host's HTTP endpoints
- every Streamable HTTP request re-validates the token against the live config and must carry it in the `Authorization` header; a session ID alone gives no access
- every SSE request re-validates the token against the live config, so removing a token and letting the watcher reload the config revokes it immediately, including sessions that were already open
- audit records identify the caller as `key:<12 hex>` (a SHA-256 prefix of the token) or `local-stdio`; the token value is never logged, and config errors identify a token only by that label
- an `ends_at` inside a key entry is optional and follows the same rules as the
  host `ends_at` field: an RFC 3339 date and time with a time zone, refused at
  load when it cannot be read; a key entry object may not carry any other
  field, and an object without `key` is refused

Clients must send these values as:

```text
Authorization: Bearer <token>
```

## Access Ends

A host entry or a single caller key can end by itself: put an `ends_at` date and
time with a time zone on the host config, on an `api_keys` entry, or on both.
Without it nothing changes; a config file that already exists keeps working as
before.

Example: a host entry that works until the end of June, and a short-lived token
that stops working after one shift. The rest of the host config is unchanged.

```json
{
  "config_type": "host",
  "alias": "my-server",
  "host_ip": "192.168.1.100",
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/my-server.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "SHA256:replace-this-with-your-real-host-key",
  "ends_at": "2027-06-30T23:59:59+02:00",
  "api_keys": [
    "change-me-long-lived-token",
    {"key": "change-me-shift-token", "ends_at": "2027-06-01T18:00:00Z"}
  ]
}
```

Behavior:

- the value is an absolute date and time with a time zone (RFC 3339); times
  are compared as instants, so `2027-06-30T18:00:00+02:00` and
  `2027-06-30T16:00:00Z` are the same moment
- the end is inclusive: at the instant given as the end the host entry or key
  no longer works; one second before it still does
- after the end, new HTTP requests and new tool calls are refused at once,
  without a restart and without reloading the settings: the end is read from
  the loaded config and compared with the server clock on every request and
  every call
- the answer names the reason: `host entry ended at 2027-06-30T21:59:59Z` or
  `caller key ended at 2027-06-01T18:00:00Z`. An HTTP request receives `401`
  with that text; a tool call receives `AEGIS BLOCKED - <reason>` and its audit
  record has decision `FAIL` and the same reason. The token value is never in
  the answer, the audit record or the error text
- on a host with `stealth_mode` on, a refused tool call receives the same fake
  response as a blocked command (`bash: command not found` unless
  `fake_response` is set) and a check tool is refused the same way; the audit
  record still names the real reason and carries `stealth_mode: true`
- the host's check tool applies the same check and refuses an ended host entry
  or key before it looks at the command or opens a connection
- an open SSE or Streamable HTTP session does not keep an ended access alive:
  every request on it re-checks the token and the host entry against the live
  config and is refused once the end has passed
- a command that is running when the end arrives is stopped the same way as at
  its `command_timeout_seconds` limit: the connection is closed and the call
  answers `command stopped: <reason>`. Its audit record has decision
  `CANCELLED` and the reason `<reason>; command stopped`. A caller
  cancellation keeps its own `CANCELLED` record. On a host with `stealth_mode`
  on, that answer is the fake response instead, so the stop hides the end like
  a blocked command does, and the audit record still names the real reason and
  carries `stealth_mode: true`
- the gateway writes a warning audit record when an end is at most 24 hours
  away: `operation_class` `access_end_warning`, `decision` `SYSTEM`, actor
  `aegis-system`, `configured_host` set to the host alias, and a reason naming
  the host entry or the caller's `key:<12 hex>` label and the end. It is
  written once per host entry or key for each start of the gateway, never
  repeats on a reload while the end stays the same, and never contains the key
  value
- every end is read at the instant of the call: if the clock is set back before
  the end, the host entry or key works again; nothing about the end is cached
- an end only takes access away; it never makes a refused command run. A key
  with an end still needs to pass every other check exactly like one without

## Endpoint Mapping

Each host config creates one Streamable HTTP endpoint and one legacy SSE endpoint on the same port.

Example:

```json
"alias": "my-server"
```

Produces:

```text
http://localhost:8443/mcp/my-server/http    (Streamable HTTP, recommended for new clients)
http://localhost:8443/mcp/my-server/sse     (legacy SSE, unchanged)
```

And if the alias needs sanitizing:

```json
"alias": "Prod Box"
```

Produces:

```text
http://localhost:8443/mcp/prod_box/http
http://localhost:8443/mcp/prod_box/sse
```

Requests to `/mcp/<alias>/http`, `/mcp/<alias>/sse` or `/mcp/<alias>/message` for an alias that is not configured receive the same authentication response as a configured alias until a valid bearer token for that endpoint is presented.

## Origin Header and Browser Clients

Every request that carries an `Origin` header is checked against:

- the origin of `AEGIS_SSE_BASE_URL`, and
- any origins listed in `AEGIS_SSE_ALLOWED_ORIGINS` (comma-separated, for example `https://chat.example.com,https://console.example.com`).

A request with a missing, malformed, `null` or unlisted `Origin` is answered `403 Forbidden` before authentication. Each allowed entry must be a bare `http://` or `https://` origin (scheme, host and optional port; no path, wildcard or trailing slash); a malformed entry fails startup.

What this means for browser clients: browser fetch and EventSource requests always send `Origin`. Previously the gateway answered every origin with wildcard CORS headers, so any web page could call a loopback-published gateway from the browser. That is the DNS-rebinding risk the MCP specification asks servers to close. After upgrading, a browser client page served from another origin (for example a web chat UI on `http://localhost:3000`) is refused until you add its origin to `AEGIS_SSE_ALLOWED_ORIGINS`. A page served from the `AEGIS_SSE_BASE_URL` origin works without extra configuration. Non-browser MCP clients (CLI tools, server-side connectors) send no `Origin` header and keep working unchanged.

## Streamable HTTP Sessions and Limits

- `POST /mcp/<alias>/http` with an `initialize` request returns an `Mcp-Session-Id` response header. Later POST, GET and DELETE requests must send that header and a valid bearer token for the same host.
- The session belongs to the host alias and the caller token that created it. Another key of the same host or a session ID without a token is refused.
- `DELETE /mcp/<alias>/http` ends the session; later requests with that session ID receive `404`.
- At most `64` concurrent sessions are kept per host endpoint; a new `initialize` beyond the limit receives `503 Service Unavailable` with `Retry-After: 30`.
- An idle session expires after `30` minutes; a held listening stream ends when its session expires or when the server shuts down.
- Request bodies are capped at `1 MiB`; a larger POST receives `413 Request Entity Too Large`. Legacy SSE message POSTs remain bounded by the MCP SDK default (`4 MiB`).
- The listener reads request headers within `10s` and closes idle keep-alive connections after `120s`. Command execution stays bounded by the host's `timeout_seconds` and `command_timeout_seconds`.
- Closing the connection while a command runs still cancels the command and records `CANCELLED`.

## Client Connection Examples

For a host config like:

```json
{
  "alias": "docker",
  "api_keys": [
    "change-me-docker-key"
  ]
}
```

the recommended endpoint for new clients is:

```text
http://localhost:8443/mcp/docker/http
```

### Streamable HTTP Client Example

```json
{
  "mcpServers": {
    "aegis-docker": {
      "type": "http",
      "url": "http://localhost:8443/mcp/docker/http",
      "headers": {
        "Authorization": "Bearer change-me-docker-key"
      }
    }
  }
}
```

### Quick Reachability Check

Streamable HTTP initialize request (the response carries `Mcp-Session-Id` for later requests):

```bash
curl -i \
  -H "Authorization: Bearer change-me-docker-key" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl-check","version":"1"}}}' \
  http://localhost:8443/mcp/docker/http
```

Legacy SSE check (unchanged):

```bash
curl -i -N \
  -H "Authorization: Bearer change-me-docker-key" \
  http://localhost:8443/mcp/docker/sse
```

### LibreChat Example (Legacy SSE)

```yaml
mcpSettings:
  allowedDomains:
    - "192.168.100.184"

mcpServers:
  aegis-docker:
    type: sse
    url: "http://192.168.100.184:8443/mcp/docker/sse"
    headers:
      Authorization: "Bearer change-me-docker-key"
    timeout: 120000
    initTimeout: 30000
```

If you want one client or agent to access multiple hosts, add one MCP entry per host alias and token.

For a dynamic config, the endpoints still follow the config alias:

```text
http://localhost:8443/mcp/linux-dynamic/http
http://localhost:8443/mcp/linux-dynamic/sse
```

The dynamic tool call includes the target host and a reason:

```json
{
  "host": "192.168.1.42",
  "command": "uptime",
  "reason": "Check whether the host is up, because the service alert fired"
}
```

## Recommended Authoring Pattern

For most deployments:

1. use one config file per host
2. use a short lowercase alias like `web-01`
3. prefer `auth_method: "key"`
4. set a real `host_key_fingerprint`
5. assign a narrow `rule_profile`
6. give each host its own unique bearer token
7. enable redaction only when you know what output patterns you want to mask

## Common Mistakes

### Using host paths instead of container paths

Bad:

```json
"key_path": "C:\\Users\\me\\keys\\my-server.pem"
```

Better:

```json
"key_path": "/keys/my-server.pem"
```

The config must use the path visible inside the container.

### Reusing the same token across hosts

Bad:

```json
"api_keys": ["shared-token"]
```

for multiple different host configs.

Each host should have its own token set.

### Forgetting that aliases become endpoint paths

This works:

```json
"alias": "web-01"
```

This is legal but less predictable:

```json
"alias": "Web 01 (Prod)"
```

Use simple aliases unless you have a strong reason not to.

## Related Files

- [README.md](../README.md)
- [docs/rules.md](rules.md)
- [docs/tech-specs/aegis-ssh-mcp-tech-spec.md](tech-specs/aegis-ssh-mcp-tech-spec.md)
