# Aegis Security Model & Hardening Guide

Aegis is an MCP-native (Model Context Protocol) SSH bridge designed to allow AI agents to run approved commands on Linux hosts safely. It acts as an **intermediary gateway** rather than a remote shell environment. 

This document details the defense-in-depth security model of Aegis, how its validation engine prevents command injection, and why the runtime container environment is hardened using a minimal, shell-less distroless image.

---

## 1. Threat Model & Boundaries

Aegis enforces multiple clear trust boundaries to isolate clients, the gateway itself, and the remote hosts.

```text
+-------------------+
|   AI Agent/LLM    |
+---------+---------+
          |
          | Boundary 1: API Token + TLS (HTTP) + Origin check
          v
+-------------------+
|   Aegis Gateway   | <-- Hardened Distroless Sandbox (Boundary 3)
+---------+---------+
          |
          | Boundary 2: SSH Key + Host Key Pinning
          v
+-------------------+
| Remote Linux Host | <-- OS-level Permissions & sudo Policies (Boundary 4)
+-------------------+
```

### Boundary 1: Client to Aegis Gateway
- **Authentication**: Access to the Aegis HTTP endpoints requires a Bearer Authorization Token configured in `api_keys` on a per-host basis. Both the Streamable HTTP endpoint (`/mcp/<alias>/http`) and the legacy SSE endpoints (`/mcp/<alias>/sse`, `/mcp/<alias>/message`) use the same bearer check. Streamable HTTP requires the token on every request; a session ID alone gives no access.
- **Encryption**: Transport security (HTTPS/TLS) is mandatory for anything other than a same-machine client. The shipped Compose file publishes the port on `127.0.0.1` only and leaves TLS disabled; to serve LAN clients, enable TLS with a certificate in `/certs` (or terminate TLS at a reverse proxy) and publish to a specific LAN address. Cleartext HTTP must never be published beyond loopback, because bearer tokens and command output travel in it.
- **Origin validation**: Every request that carries an `Origin` header (as browser requests do) must name an allowed origin: the origin of `AEGIS_SSE_BASE_URL` or an origin listed in `AEGIS_SSE_ALLOWED_ORIGINS`. Any other, malformed or `null` origin is answered `403 Forbidden` before authentication, which blocks DNS-rebinding pages from driving a loopback-published gateway. A same-origin page or a listed browser origin receives matching CORS headers; non-browser clients send no `Origin` header and are unaffected. Browser clients that relied on the previous wildcard CORS headers must add their origin to `AEGIS_SSE_ALLOWED_ORIGINS`.
- **Tenant Isolation**: Each host configuration file behaves as a separate endpoint and authentication boundary. An API key for one host alias cannot access or execute commands on another. A Streamable HTTP session is bound to the host alias and caller token that created it.

### Boundary 2: Aegis to Remote Host
- **Authentication**: Aegis connects using standard, secure SSH protocols with strong authentication (Ed25519/RSA private keys or password auth).
- **Host Key Pinning (required)**: Every fixed-host config must set `host_key_fingerprint`, and every dynamic profile must list its authorized hosts in `pinned_hosts`. The connection is aborted during the handshake if the host presents a different key, before any credential is sent. A config without a pinned identity is rejected at load time, and the SSH layer has no trust-on-first-use fallback. See [the rotation procedure](config.md#rotating-a-pinned-host-key).
- **Credential Protection**: Private keys are kept strictly in the host's `/keys` mount and are never exposed to the client or the AI.

### Boundary 3: Aegis Container Sandbox
- **Minimal Footprint**: The Aegis service runs inside a highly restricted, shell-less distroless container.
- **Execution Level**: The container runtime does not run as `root` (uses UID/GID `65532:65532`).
- **No Local Tools**: No shells (`sh`, `bash`), package managers (`apt`), or networking tools (`curl`, `wget`) are present.

### Boundary 4: Remote Linux Target
- Aegis is a **bridge**, not a sandbox. Security boundaries on the target host are enforced by native Linux security mechanisms:
  - The login shell/account permissions.
  - Sudoer configuration (`/etc/sudoers`).
  - Standard file permission masks (chmod/chown).
  - Audit logging (`auditd` or `journald`).
- Under the least-privilege model, you should configure a dedicated, restricted SSH user on the target host that only has access to the exact binaries they need to run (e.g., via specialized sudo permissions).

---

## 2. Command Validation Engine

The Aegis validation engine applies a strict multi-layer defense to examine every command before establishing an SSH connection. If any layer fails, the command is blocked, and the attempt is logged.

```mermaid
graph TD
    A[Raw Command Request] --> B{Parse Command & Arguments}
    B -->|Parse Error / Metacharacters Found| C[BLOCK & Audit Log]
    B --> E{Check Executable Blacklist/Whitelist}
    E -->|Matches Blacklist or Misses Whitelist| C
    E --> F{Check Argument Blacklist/Whitelist}
    F -->|Matches Blacklist or Misses Whitelist| C
    F --> G{Check Full Command Blacklist/Whitelist}
    G -->|Matches Blacklist or Misses Whitelist| C
    G --> D{Validate Pipeline Segments}
    D -->|Invalid Filter, Option or Operand| C
    D -->|All Checks Pass| H[Establish Ephemeral SSH & Execute]
```

### Layer A: Shell-Style Parsing & Feature Rejection
Before running any checks, Aegis parses the command string into an executable and an array of individual arguments using shell-style quoting rules. During this parsing phase, Aegis strictly rejects unquoted shell-control metacharacters that allow command chaining, redirection, or command substitution:
- **No Command Chaining**: Semicolons (`;`), logical AND (`&&`), and logical OR (`||`) are rejected.
- **No Redirects**: Input and output redirection characters (`>`, `>>`, `<`) are completely blocked.
- **No Sub-Shells**: Command substitution using backticks (`` ` ``) or sub-shell syntax (`$(...)`) is blocked.
- **Wildcards Are Quoted, Not Rejected**: Characters such as asterisks (`*`), question marks (`?`) and brackets (`[`) are not rejected or inspected. A token containing them is single-quoted in the normalized command, so the remote shell passes it literally to the program instead of expanding it. The parser places no restriction on path operands such as `..`; constraining which paths a command may name is the job of the rule profile (Layer C).

### Layer B: Pipeline Filter Restriction
While standard shell piping (`|`) is generally unsafe because it allows arbitrary command execution, Aegis provides a **safe pipeline validation engine**. The engine only permits standard piping if every subsequent segment is on a pre-approved list of pure data-formatting utilities:
- Allowed pipeline filters: `grep`, `head`, `tail`, `sort`, `uniq`, `wc`, `cut`, and `tr`.
- **Strict Operand Rules**: To prevent an agent from reading arbitrary files using pipeline filters, the validator ensures that pipeline segments **only read from standard input (stdin)** and that no filter can be given a file to read. `head`, `tail`, `sort`, `uniq`, `wc` and `cut` reject any operand that is not an option, so `some_command | head /etc/passwd` is blocked. `grep` accepts exactly one pattern operand and rejects anything more, so `some_command | grep "secret" /etc/passwd` is blocked. `tr` accepts exactly two character-set operands.
- **Option Constraints**: Every allowed pipeline filter has a strict list of allowed flags, and any flag outside that list is rejected. For example, `tail` accepts only `-q`, `-v`, `-f` and the value options `-n` and `-c`.

### Layer C: Regex Validation Matrices
Once the command is parsed, Aegis evaluates the **first command** against the assigned **Rule Profile** from the `rules/` directory. Each profile contains several regex validation arrays:

1. **Executable Whitelist/Blacklist**: Matches the base executable name (e.g., `^ls$`, `^docker$`).
2. **Arguments Whitelist/Blacklist**: Evaluates the normalized space-separated argument list of that first command.
3. **Full Command Whitelist/Blacklist**: Evaluates the normalized command string of that first command.

For a piped command, the profile patterns are matched against the first command only; segments after the first pipe are governed by the Layer B filter rules instead.

If whitelists are configured, the command **must match** at least one pattern to proceed. If the command matches any blacklist pattern, it is **blocked immediately**.

### Checking a command without running it

Each host config also exposes a check tool named `aegis_check_<alias>`. A check answers whether a command would be allowed on that host without opening an SSH connection, resolving a host name or running anything. It runs the same parser, the same rule profile and the same ordered checks as a real call, in the same code, and shares its caller authorization, reason requirement and target handling.

The answer is `AEGIS ALLOWED - ...` when every check would accept the command, or the same `AEGIS BLOCKED - <reason>` refusal a real call gives. A check never lists the patterns of the rule profile. A dynamic profile also refuses a target that is not listed in `pinned_hosts`, with the same reason a real call gives before connecting, and the check never resolves the target name.

When `stealth_mode` is enabled for a host, the check itself is refused (`AEGIS BLOCKED - command checks are not available for this host`) without inspecting the command, so a check reveals nothing that a real call hides behind its fake response.

A check is recorded as an audit entry marked with `check: true`; its `decision` is `PASS` when the command would be allowed and `FAIL` when it would be refused. An allowed check is neither a promise nor a permit: the command tool checks the command again in full before it runs.

A check call counts toward the host's command limits like a real call: it spends the caller's `max_commands_per_minute` budget and is subject to `max_concurrent_commands`, holding a running place only while the check itself runs. A check over a limit is refused with the same refusal a real call gives.

### Checking hosts and rule profiles from the terminal

The gateway binary also has a read-only `check` subcommand for an operator:
`aegis-ssh-mcp check [--host <alias>] [--json]`. It is not an MCP tool and
agents cannot reach it over any transport. It validates each host config, the
host name, the SSH port, the pinned host key and the configured sign-in, and it
reports whether each rule profile in use is valid and which rules are loose.
It never opens an SSH session or runs a command on a host: it authenticates
and closes the connection. A host key that does not match the pin is reported
with the presented fingerprint and rejected before any credential is sent; the
check never accepts or saves a new host key. It writes no file, needs no new
port and can run beside a running gateway. Each probed host adds one audit
record with actor `aegis-system`, `operation_class` `host_check`, `check` set
to `true`, the configured host alias and decision `PASS` or `FAIL`; command
output is never captured. The report contains host names, addresses and rule
patterns, and never a bearer token, password, key material or key path; see
[operations.md](operations.md#checking-hosts-and-rule-profiles). Loose-rule
findings at startup are logged once as a short count naming the command and
never stop the gateway from starting.

### Requesting a rule for a refused command

Each host config also exposes a per-host request tool named `aegis_request_<alias>` beside the command and check tools. It takes the command text (and the same target and reason arguments as the other host tools) and lets an agent ask for a rule when a command is refused because it matches no allow-list entry.

Only that refusal can be requested. A command that matched a blacklist entry, failed the parent-directory operand check, was refused by a pipeline filter rule or did not parse is refused with no request filed: there is no path to ask a person about an explicitly forbidden command. A command that is already allowed files nothing either. A piped command is refused with no request filed (`AEGIS BLOCKED - piped commands cannot be requested; request the first command by itself`): the derived rule is one anchored pattern while a full-command whitelist matches only the first pipeline segment, so approving a rule for a piped command would admit more than the requested command; the first command by itself can still be requested.

The gateway derives the proposed rule itself from the parsed command; the agent never supplies a rule or a pattern. The rule is the executable and literal arguments of the single command, with every regular-expression character quoted, anchored at both ends (`^...$`): the strictest allow-list pattern that admits only that command. For a dynamic profile the caller-named target host must be in `pinned_hosts`: a request naming an unpinned target is refused with the same local map lookup the check tool uses, before the command is parsed, and no request is filed.

A filed request gets a random 128-bit identifier and is stored in a bounded pending list for that host. The list holds at most 64 pending requests per host. Filing the same normalized command for the same target host again while its request is pending returns the existing request ID and adds no entry; for a dynamic profile a different caller-named target host is a separate request. When the list is full, a new request is refused with `AEGIS BLOCKED - pending rule request list for this host is full; no request was filed` and no entry is added; existing pending requests stay. A normalized command longer than 1000 characters is refused as too long to request; the bound applies to the normalized command text that is stored. Pending requests live in `rule-requests.state` in the rule request state directory (`AEGIS_STATE_DIR`, default the `state` directory beside the configs directory), shared with the operator's `requests` command; a host removed from the configuration loses its pending requests and denials. If the state directory cannot be written, the gateway logs a warning at start and keeps pending requests in memory only, and the operator command cannot see them.

The operator decides requests with `aegis-ssh-mcp requests list`, `approve` and `deny`, run where the operator already controls the gateway's files (the command accepts no caller-side input and opens no listener). An approval writes the derived rule, or an edited anchored pattern the operator supplies, into the host's rule profile `whitelist_regex` array and lets the existing rule watcher reload it; a rule that does not parse or is not anchored at both ends fails the approval and nothing is written. A denial removes the request and remembers the denied command shape for that host for 24 hours; filing the same shape again during the cooldown is refused with `AEGIS BLOCKED - a rule request for this command was denied and cannot be filed again until the denial cooldown ends` and adds no request. The state file is read on each filing, so decisions apply without a restart; a state file that cannot be read or parsed refuses new filings rather than starting from an empty state. Every state change runs under an exclusive lock on a sibling lock file, waited for at most 5 seconds; a lock another process still holds after that refuses the operation instead of blocking the call (a filing is answered `AEGIS BLOCKED - the rule request could not be stored; no request was filed` and stores nothing). An approval writes the profile only while it still holds the content the confirmation was shown for and refuses, recording nothing, when another change landed meanwhile; the operator's list, approval confirmation and messages escape every stored rune with no visible glyph (control and format characters, default-ignorable code points, blank fillers and an unattached combining mark) as a `\uXXXX` escape so an invisible character cannot disguise a stored command or rule. Approval and denial write audit records linked to the request's record by `request_id`. See [docs/operations.md](operations.md#deciding-pending-rule-requests) for the operator flow and how to undo an approval.

A rule request call counts toward the host's command limits like a real call: it spends the caller's `max_commands_per_minute` budget and is subject to `max_concurrent_commands`, holding a running place only while the request call runs. A request over a limit is refused with the same refusal a real call gives.

The answer to the agent names only the request ID (`AEGIS REQUEST FILED - request id: <id>`): no pattern of the profile, no neighbouring commands and nothing about the deciding person. On a host with `stealth_mode` enabled the request tool is not offered at all, and a direct call is refused without inspecting the command (`AEGIS BLOCKED - rule requests are not available for this host`), so the flow cannot reveal that a refusal happened.

Every filed request writes one audit record carrying the caller (`actor`), the configured host (`configured_host`), the requested command (`requested_command`), the derived rule (`derived_rule`) and the request ID (`request_id`), marked with `"rule_request": true`. For a dynamic profile the record also carries `target_host` with the caller-named target host, whether or not `log_commands` is enabled, redacted with the host's `redaction_patterns` when redaction is on. Because a person has to read the request, rule request records always include the requested command and derived rule, whether or not `log_commands` is enabled; both are redacted with the host's `redaction_patterns` when redaction is enabled, so enable `redaction_enabled` with patterns covering the secrets requests may carry. Filed rule request records are always written in full rather than counted into a refusal summary.

An operator's approval or denial writes one audit record linked to the request's record by `request_id`: `actor` is `operator:<name>` for the local account that ran the `requests` command, `operation_class` is `rule_request_approval` or `rule_request_denial`, `decision` is `PASS` for an approval and `FAIL` for a denial, and `rule_decision` is `approved` or `denied`. The record repeats `configured_host`, `target_host` (dynamic profile), `requested_command` and `derived_rule`; an approval that edited the rule also carries the written pattern as `approved_rule`. Decision records wait in the shared state file until the gateway writes them to the audit log, so a decision made while the gateway is stopped is recorded at its next start. The operator command runs only where the operator already controls the gateway's files, accepts no caller-side input and opens no network listener; approval authority stays with whoever operates the gateway, the same person who could edit the profile by hand. This flow adds no notification channel and no new network surface; profile evolution under human supervision is part of the product's scope.

---

## 3. Hardened Distroless ("Scratch") Environment

The Aegis container image is built to provide maximum containment. It relies on a two-stage build process resulting in an ultra-hardened environment:

```dockerfile
# Stage 1: Build static Go binary
FROM golang:1.27-alpine AS builder
...
RUN CGO_ENABLED=0 go build -ldflags="-w -s -extldflags=-static" ...

# Stage 2: Distroless static runtime
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/aegis-ssh-mcp /usr/local/bin/aegis-ssh-mcp
...
USER nonroot
ENTRYPOINT ["/usr/local/bin/aegis-ssh-mcp"]
```

### Why we use Distroless Static
Standard container images (like Ubuntu or Alpine) contain rich operating systems with shells, system package managers, and networking clients. If a vulnerability is found in the application, an attacker can use these local tools to explore, expand privileges, or escape the container.

Aegis mitigates this threat entirely by using `gcr.io/distroless/static-debian12:nonroot`:

- **Zero Shells Available**: There is no `/bin/sh`, `/bin/bash`, `/bin/ash`, or other shell utilities inside the container. Even if an attacker achieves Remote Code Execution (RCE) via a memory or dependency vulnerability, they cannot execute shell scripts or commands locally in the container.
- **No Utilities**: There are no package managers (`apt`, `apk`), downloaders (`curl`, `wget`), or networking tools (`nc`, `telnet`). An attacker cannot download malicious payloads or easily scan your local subnet from the container.
- **Non-Root Execution**: The container runs under the default `nonroot` user (UID `65532`). Even if a container-escape vulnerability exists in the virtualization layer, it is significantly harder to exploit when starting from a low-privilege non-root account.
- **Immutable Bind Mounts**: Configurations and rules are typically bind-mounted read-only into the container (`/configs` and `/rules`), preventing modifications from within the runtime environment.

---

## 4. Ephemeral SSH Lifecycles

A common security vulnerability in remote agent interfaces is the use of persistent SSH connections, background `screen`/`tmux` sessions, or interactive pseudo-TTYs (PTYs). These persistent sessions allow agents (or attackers) to retain state, execute background commands, and hide malicious activity from direct auditing.

Aegis mandates an **ephemeral lifecycle** for every command:

1. **One Request, One Session**: For every incoming tool execution, Aegis establishes a completely new SSH connection and opens a single, non-interactive execution channel.
2. **Standard I/O Channel**: Aegis runs the validated command directly using the target user's standard non-interactive command execution path (equivalent to running `ssh user@host "command"`).
3. **Immediate Disconnect**: The moment the command finishes, standard output (stdout) and standard error (stderr) are captured, the SSH session is completely torn down, and the connection is closed.
4. **No Pseudo-TTYs**: Pseudo-terminal allocations are disabled by default. This makes it impossible for interactive prompts, password fields, or hidden background tasks to stay open in the background.

---

## 5. Audit Logging & Sensitive Data Redaction

Comprehensive auditing and data isolation are critical for ensuring accountability.

### Structured Audit Logs
Aegis emits one JSON record per command attempt to standard error (stderr), which is normally captured by container log collectors (e.g. Docker, Vector, or CloudWatch). Refused calls beyond a small budget per caller and host in a window are counted into summary records instead of one record each; see [Bounded refusal records](#bounded-refusal-records). Every request-scoped record carries:

- `timestamp`
- `correlation_id` — a random 128-bit identifier generated for that tool call, so one request can be followed across logs; omitted on a refusal summary record, which stands for several calls
- `actor` — `local-stdio`, `key:<12 hex>` derived from the SHA-256 of the caller's bearer token, `operator:<name>` on an operator's rule request decision, or `aegis-system` for gateway lifecycle records; the token itself is never stored
- `configured_host` — the alias of the host config that served the call, never a caller-supplied target
- `operation_class` — the validated executable name (for example `uptime`) when the rule profile accepted the executable, or `unclassified` when the request failed before parsing or the executable was not accepted
- `agent_reason` — the caller-supplied claim explaining why the command was sent, when one was provided
- `command` — present only when the host sets `"log_commands": true`; the normalized command text that was checked or sent, or the cleaned received text when it could not be parsed
- `target_host` — present for a dynamic profile with `"log_commands": true` on command and check records, and on a filed rule request record whether or not `log_commands` is enabled; the requested target host
- `decision` — `PASS`, `FAIL`, `ERROR` or `CANCELLED`
- `check` — `true` on a record for a command check from `aegis_check_<alias>`; omitted on records for real command calls. A check record has `decision` `PASS` when the command would be allowed and `FAIL` when it would be refused
- `rule_request`, `request_id`, `requested_command`, `derived_rule` — on a record for a filed rule request from `aegis_request_<alias>`, holding the derived anchored rule, the normalized command, the random request ID and `"rule_request": true`; `requested_command` and `derived_rule` are redacted with the host's patterns when redaction is on
- `rule_decision`, `approved_rule` — on a record for an operator's rule request decision: `rule_decision` is `approved` or `denied`, and `approved_rule` carries the edited pattern when an approval changed the derived rule
- `request_id_delivery` — present on the `PASS` record of an executed command for a host that sets `send_request_id`: `accepted` when the server accepted the `AEGIS_REQ` environment variable, `refused` when it did not; omitted when the request ID was not sent
- `duration_ms`, and `exit_code` when a command exited non-zero
- `repeated` — present only on a refusal summary record (see [Bounded refusal records](#bounded-refusal-records)); how many refused calls the record counts

### Finding the record for an answer

Every host tool answer carries the call's `correlation_id` in the MCP
`structuredContent` object, for successful, refused and failed calls alike:

```json
"structuredContent": { "correlation_id": "9f2c..." }
```

A client on a protocol version before `2025-06-18` does not read
`structuredContent`, so its answer text also ends with one short line,
`[request id: <id>]`; a rule request answer ends with `[correlation id: <id>]`
instead, because its filed line already names the request's own ID. The value
is the same one written to the audit record,
so to find the record for an answer, search the audit stream for it:

```bash
docker compose logs aegis-ssh-mcp | grep -F '"correlation_id":"<id>"'
```

The ID is a random 128-bit hex value for each tool call and does not encode
the host, the caller or the command. A disguised refusal (`stealth_mode`)
carries it exactly as a successful answer does. `aegis_status` writes no audit
record and carries no request ID. A refused call whose record was counted into
a summary record (see [Bounded refusal records](#bounded-refusal-records)) has
no record of its own, so its request ID appears only in the answer.

### Bounded refusal records

Refused calls are recorded individually up to a small budget for each caller
and configured host in each one-minute window: the first 10 refusal records.
Further refused calls for that caller and host in the same window are counted
instead of written out one by one. The gateway writes a summary record each
time the count it is holding back reaches 1, 2, 4, 8 and so on, so the records
a caller that repeats refused calls adds grow with the logarithm of the
refusal count, not with the refusal count itself.

A summary record carries `decision` `FAIL`, `operation_class` `unclassified`,
the `actor` and `configured_host` it belongs to, the `reason` `refused calls
counted without an individual record`, and `repeated` holding how many refused
calls the record counts. It carries `"check": true` when the counted refusals
came from `aegis_check_<alias>`, and it carries no `correlation_id` because it
stands for several calls. Every refused call is represented in the audit
stream either by its own record or by a summary count. When a window ends, and
when the server stops, any count still held back is written as one summary
record.

Records with any other decision (`PASS`, `ERROR`, `CANCELLED`), records for
allowed command checks, filed rule request records (which carry a
`request_id`) and gateway lifecycle records are written in full, one
per call, as before. Each caller and host pair has its own budget, and a
refused call recorded in full keeps its usual fields and its `correlation_id`.

By default the record deliberately omits the raw command, its arguments and the command output. Those can contain credentials, customer data or response content that must not be copied into a log aggregator. Failure reasons are bounded to 300 characters and never echo argument values, so a synthetic secret placed in a command argument or returned in output does not appear in the audit stream.

Gateway lifecycle events such as configuration and rule reloads are recorded separately under the `aegis-system` actor.

### Sending the request ID to the server

A host config can set `"send_request_id": true` (off by default) to send the
call's `correlation_id` to the server with the SSH session as the environment
variable `AEGIS_REQ`. Aegis uses the SSH protocol's own environment request
before the command starts, so the command text is never changed: no prefix, no
wrapper and no extra shell. The variable carries only the request ID — never
the reason, the caller, a token or the host name — and the gateway does not
offer any value that is not a plain token.

The server must allow the variable in its `sshd_config`:

```text
AcceptEnv AEGIS_REQ
```

and reload its SSH service. A server that does not accept the variable answers
the request with a refusal; the command still runs, and the audit record adds
`"request_id_delivery": "refused"` so the record never looks accepted when it
was not. When the server accepts the variable the record adds
`"request_id_delivery": "accepted"`. The environment request is part of session
setup, so it is bounded by `timeout_seconds` and by caller cancellation, and a
command check never connects or sends it.

What the variable proves, and what not: inside the command's environment it
links what the machine did to the gateway's audit record for that call, which
is what a log search or an `auditd` rule on `execve` needs. It does not prove
the command came through Aegis: a person with access to the server can set
`AEGIS_REQ` as well, and the value identifies only the request, not the caller
or the agent's reason. Use it to correlate, not to authorize.

### Optional Copy to a Syslog Receiver

A copy of every audit record can be sent to a syslog receiver (RFC 5424) over
TLS. It is off by default and configured with optional environment variables
(`AEGIS_AUDIT_SYSLOG_ADDR`, `AEGIS_AUDIT_SYSLOG_PLAIN`, `AEGIS_AUDIT_SYSLOG_CA_FILE`);
an existing `.env` and existing host configs keep working unchanged. The local
log stays the complete one and is written first; the copy carries the same JSON
record after the same secret removal and redaction. The receiver certificate is
always checked, plain TCP is allowed only to a receiver on the same machine,
and there is no option to disable verification or store a receiver password or
token. A slow or unavailable receiver never blocks a command: records wait in
a bounded queue, dropped records are recorded in the local log, and the
receiver gets the lost count when it is reachable again. There is no strict
mode that refuses commands while the copy cannot be sent; the decision and the
rsyslog example are in [docs/audit-forwarding.md](audit-forwarding.md).

### Optional Full Command Logging

With the agent's reason recorded, an operator may also want the command itself to compare what the agent said with what it did. Set `"log_commands": true` in a host config to add the `command` field to that host's audit records; it is off by default and existing installations keep the log they have today. The field is recorded for allowed, refused, failed and cancelled commands alike, but command output is still never logged. For an allowed command it holds the normalized text sent to the host, for a refused command that parsed it holds the normalized text that was checked, and for a command that could not be parsed or was refused before parsing it holds the received text after cleaning. A dynamic profile also records the requested target host in `target_host` while the setting is on.

This setting puts command arguments, which can contain passwords, tokens or other secrets, into the audit log. When `redaction_enabled` is on, the host's `redaction_patterns` run over the complete text both as received and in its cleaned one-line form before it is shortened, so a cut cannot leave part of a secret behind; if redaction fails the field is omitted instead of written unredacted. With `log_commands` on and redaction off or without patterns, the gateway prints a warning at start and after each reload that secrets in commands will be logged. Before enabling `log_commands`, enable redaction with patterns that cover the secrets your commands can carry, for example:

```json
"log_commands": true,
"redaction_enabled": true,
"redaction_patterns": [
  "(?i)(password|passwd|passphrase|secret|token|api[_-]?key)[=:][[:space:]]*[^[:space:]]+",
  "(?i)bearer[[:space:]]+[^[:space:]]+",
  "-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----"
]
```

Redaction patterns are a safety net, not a guarantee; review them against the commands each host allows. The logged command is written as a JSON string value so it cannot forge a second record, has control characters, line breaks and other non-printable characters collapsed to spaces so it stays on one line, and is capped at 2,000 characters including a ` ...[truncated]` marker when shortened. Refusal messages and other audit fields still never repeat arguments. A changed `log_commands` value takes effect after the config reload without a restart.

Every host tool takes a `reason` argument: one short sentence about the goal of the command, for example "Check whether the disk is full, because the backup failed". It is required by default, and a call without one (or with an empty one) is refused before any connection is made. Its value is untrusted text recorded as a claim only: it never changes the allow/refuse decision and is never sent to the remote host. Before it is logged it is normalized to one line, capped at 300 characters, with line breaks, control characters and other characters that render no visible glyph (including Unicode format characters, variation selectors, fillers and combining marks that do not follow a base character) flattened to spaces, and written as a JSON string value so it cannot forge a second audit record. A reason that contains no visible character counts as empty and is refused when a reason is required. When `redaction_enabled` is on, the host's `redaction_patterns` run over the complete reason both as received and in its cleaned one-line form before it is shortened, so a cut cannot leave part of a secret behind; if redaction fails the reason is omitted from the audit record instead of being written unredacted, and a host that requires a reason refuses the call before any connection. For existing installations whose clients send fixed calls without a reason, set `"require_reason": false` in that host's config to make the argument optional; the change applies on reload.

### Caller Isolation and Revocation
Each host config owns its own `api_keys` list. A bearer token belongs to exactly one host alias, is rejected on every other endpoint, and is re-validated against the live config on every HTTP request. Authentication is required for every well-formed endpoint path, whether or not that path names a configured host: a request without a valid bearer token receives the same authentication response for an unknown alias as for a configured one, and only paths outside the `/<base-path>/<alias>/(http|sse|message)` shape return `404`. To revoke a caller, remove the token from the config file; the file watcher resyncs the registry and the next request using that token is rejected with `invalid bearer token`, even if its session was established earlier.

A host entry or a single token can also end by itself: set `ends_at` (a date and time with a time zone) on the host config or on that `api_keys` entry; the example and the full behavior are in [docs/config.md](config.md#access-ends). The end is compared with the gateway clock on every HTTP request and on every tool call, so it takes effect without a restart and without a reload: the next request or call is refused with `caller key ended at <time>` or `host entry ended at <time>`, and an audit record names the reason. A command that is already running when the end arrives is stopped the same way as at its command time limit, and its record has decision `CANCELLED` with the reason `<reason>; command stopped`. An open SSE or Streamable HTTP session does not keep an ended access alive, because every request on it is re-validated. On a host with `stealth_mode` on, a refused tool call and a command stopped at the end receive the same fake response as a blocked command while the audit record still names the real reason. A value that cannot be read as a date and time with a time zone fails the whole config sync at load; it never means "no end".

Streamable HTTP sessions add two bindings. Every request must present the bearer token for the same host alias, and the session ID is bound to the caller token that created it: a session ID alone, another host's key, or another key of the same host is refused (`404 Invalid session ID` for a session owned by a different caller). `DELETE` ends the session and later requests carrying that ID receive `404`. A Streamable HTTP session ID is not accepted by the legacy SSE message endpoint, and legacy SSE session authorization behavior is unchanged.

Streamable HTTP transport resources are bounded so a caller cannot hold the gateway open indefinitely: at most `64` concurrent sessions per host endpoint (a further `initialize` receives `503 Service Unavailable` with `Retry-After: 30`), idle sessions expire after `30` minutes, held listening streams end when their session expires or the server shuts down, POST bodies are capped at `1 MiB` (`413 Request Entity Too Large`), and the listener uses a `10s` header read timeout and a `120s` idle keep-alive timeout. Legacy SSE message POST bodies remain bounded by the MCP SDK default (`4 MiB`).

### Output Limits
Every host config has a per-stream capture cap, `max_output_bytes` (default `65536`, maximum `16777216`). Output beyond the cap is discarded at capture time instead of buffered, and the tool response is marked with the matching truncation notice (`[stdout truncated at the configured output limit]` or `[stderr truncated at the configured output limit]`). This keeps a chatty or hostile command from exhausting gateway memory or flooding the model context.

### Command Rate and Concurrency Limits
A confused or taken over agent could otherwise open as many SSH sessions as it likes on a host. Each host config bounds the commands one caller key may send: `max_commands_per_minute` (default `30`) counts the attempts for that host in a rolling minute, and `max_concurrent_commands` (default `4`) counts the commands running at the same time. The count belongs to one caller key and one host config, so two tokens on the same host have separate budgets; a dynamic profile keeps one count per profile and caller key rather than per caller-supplied target host, so a target name cannot create new counters. Every attempt that passes the caller authorization and host registry checks counts, including a command the parser rejects or the rule profile refuses, so a caller cannot learn what is allowed without spending its budget. An attempt refused for a missing or unrecognized bearer token, a token used against another host's endpoint, or a host that is no longer configured is decided before the limit state is read, so such attempts cannot grow the gateway's memory; an idle counter expires with the rolling minute.

A command over a limit is refused at once and never waits in a queue. The answer and the single audit record for that attempt name the limit (`max_commands_per_minute` or `max_concurrent_commands`) and how long to wait: for the per-minute limit, the time until the oldest counted attempt leaves the window; for the concurrent limit, at most the time the longest running command may still run under `command_timeout_seconds`. The record has decision `FAIL` and operation class `unclassified`. A running command keeps its place until it ends and returns it on every path: an answer, an execution error, a cancellation and a command time limit. Both the counts and the running commands survive a configuration reload; a new value applies to the next call. The limits apply to the host command tools, the host check tools and the rule request tools: a check call or a rule request call runs the same ordered checks, so it spends the caller's per-minute budget and is subject to the concurrent limit, holding a running place only while that call runs. `aegis_status` is the only tool that is not counted; it makes no SSH connection and neither limit applies to it.

### Cancellation
When a caller disconnects or the request context expires, the gateway closes the SSH session and aborts the command. This holds for both transports: a Streamable HTTP POST that is closed while the command runs, and an SSE client whose event stream is closed, cancel the running command. The audit record for that attempt is written with decision `CANCELLED`. Connection setup is bounded by `timeout_seconds`, and an in-progress command is bounded by `command_timeout_seconds` (default `30`), so an unresponsive peer or a command that never ends cannot hold a call or its resources indefinitely.

### Output Redaction
To prevent sensitive information (such as database credentials, API keys, or private system keys) from being returned to the AI model or client, Aegis supports **regex-based output redaction**:
- Add `"redaction_enabled": true` and `"redaction_patterns": ["regex1", "regex2"]` to a host configuration file.
- Every pattern is compiled when the configuration loads; a config with an invalid pattern, or with redaction enabled but no patterns, is refused, and a failed reload keeps the previous configuration active.
- Any output matching the regex list is automatically replaced with `[REDACTED]` before being transmitted back to the MCP client.

---

## 6. Installation Surface and File Permissions

The shipped `docker-compose.yml` is written so the first install is closed by default.

### What is published

| Setting | Shipped value | Why |
| :--- | :--- | :--- |
| `ports` | `127.0.0.1:8443:8443` | The HTTP listener is reachable only from the Docker host. Publishing `8443:8443` would expose cleartext bearer tokens to every interface. |
| `AEGIS_SSE_DISABLE_TLS` | `"true"` | Accepted only because the port is loopback-only. Set to `"false"` with a certificate before publishing to a LAN address or reverse proxy. |
| `cap_drop` / `no-new-privileges` / `read_only` | `ALL`, enabled, enabled | The runtime container starts with no capabilities, cannot gain privileges, and has a read-only root filesystem with a small `/tmp` tmpfs. |

### Mounts

`configs/`, `rules/`, `keys/` and `certs/` are bind-mounted **read-only** into the container. Aegis only ever reads them, and a compromised container cannot modify the rules or host definitions that constrain it. Host-side edits still propagate through the bind mount and are picked up by the file watcher, so configuration and rule changes are hot-reloaded without a restart. The one writable mount is `state/`, holding only the rule request state file (`rule-requests.state`) shared with the operator's `requests` command; it never holds keys, tokens or output.

### Host-side permissions

The container runs as UID/GID `65532`. On the host:

- private keys: `0600` (or `0400`) owned by the account that starts the container. The SSH layer refuses to load a key that is group- or world-readable, so this is enforced at runtime, not only documented.
- host configs: `0600`. They contain bearer tokens and, for password auth, the SSH password in plain text.
- the `configs/` directory: `0700` where practical, so the filenames and aliases are not world-readable either.
- the `state/` directory: `0700` and its `rule-requests.state` file `0600` (the gateway creates the file with that mode). It holds requested commands and rules.
- `certs/`: private key `0600`, certificate `0644`.

A fresh checkout gives the example config `0644`; tighten it before use:

```bash
chmod 600 configs/*.json
chmod 600 keys/* 2>/dev/null || true
```

The optional first-start setup (`AEGIS_SETUP`) creates the host config and SSH key as `0600` and its directories as `0700` under the container user, and never replaces a file that already exists; see [operations.md](operations.md#first-start-from-container-settings).

Verify the modes on the host:

```bash
ls -l configs keys certs
```

The runtime image is distroless and carries no shell or `ls`, so there is nothing to exec inside the container. A read-only bind mount preserves the host's file modes, so the host listing is exactly what the container sees. Read-only mounts do not change file modes; they only stop writes from inside the container. Fix modes on the host, then reload.

### Published image signature

Every published image is signed keylessly with Sigstore by the `Container images` workflow (identity `https://github.com/nextgridit-team/Aegis-SSH-MCP/.github/workflows/docker-publish.yml@refs/heads/main` for `latest`, commit and digest images, or `@refs/tags/<tag>` for a release tag), by digest, for both `linux/amd64` and `linux/arm64`, with no stored signing key. An SPDX JSON SBOM and a SLSA provenance attestation are attached to the same digest. With `cosign` v3.1.3 or newer installed, verify an image with:

```bash
scripts/verify-image.sh ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:<digest>
```

The installer runs the signature check after pulling when `cosign` is installed and stops if it fails; when `cosign` is missing it states plainly that the signature was not checked. Pull requests sign and publish nothing. See [operations.md](operations.md#verifying-a-published-image) for the workflow identity and the tag ref option.
