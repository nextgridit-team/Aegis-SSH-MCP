# Aegis FAQ

This FAQ answers the questions operators usually ask before giving an agent SSH access through Aegis.

Short version:

- Aegis is a controlled SSH gateway, not a full sandbox platform
- it narrows what an agent can do through per-host endpoints, rule profiles, and bearer-token boundaries
- it does not replace host hardening, least-privilege Unix accounts, or network controls

## Who owns the SSH session?

Aegis owns the SSH session.

The MCP client or agent does not get a raw SSH socket, terminal, or shell prompt.
For each allowed tool call, Aegis:

1. parses the requested command
2. validates it against the selected rule profile
3. opens a new SSH connection
4. runs one command in one non-interactive session
5. closes the session

There is no interactive shell handoff to the agent.

## How are keys stored?

SSH keys are stored on the Aegis host and mounted into the container.

Typical pattern:

- host path like `/opt/aegis/keys`
- mounted into the container as `/keys`
- referenced from host configs with `key_path`

Aegis loads the private key from disk when it needs it.
It does not hand the private key to the MCP client.

Important limits:

- Aegis does not encrypt the key file for you
- if you use password auth, the password is stored in the host config JSON as plain text
- key files must have restrictive permissions or Aegis will refuse to use them

## Can an agent check whether a command would be allowed without running it?

Yes. Each host config exposes a read-only check tool named
`aegis_check_<alias>` beside its command tool `aegis_ssh_<alias>`. It takes the
same arguments and runs the same parser and rule profile as a real call, but it
opens no SSH connection, resolves no host name and runs nothing. The answer is
`AEGIS ALLOWED - ...` when the command would be allowed, or the same refusal a
real call gives; it never lists the patterns of the rule profile.

The check is recorded in the audit log with `"check": true`. A check call
counts toward the host's command limits like a real call: it spends the
per-minute budget and is subject to the concurrent limit, holding a running
place only while the check itself runs. An allowed check is not a permit: the
command tool checks the command again in full before it runs. On a host with
`stealth_mode` enabled the check itself is refused, so it reveals nothing that
a real call hides. See
[docs/security.md](security.md#checking-a-command-without-running-it).

## Can an agent ask for a rule when a command is refused by the allow list?

Yes. Each host config also exposes a per-host request tool named
`aegis_request_<alias>`. Only a command refused because it matches no
allow-list entry can be requested; a blacklist match, a parent-directory
refusal, a pipeline refusal, a piped command or an unparsed command files no
request. The gateway derives the anchored rule itself and stores one request
with a random request ID in a bounded per-host pending list, and the answer
names only that request ID. A rule request call counts toward the host's
command limits like a real call. On a host with `stealth_mode` enabled the
request tool is not offered at all. See
[docs/security.md](security.md#requesting-a-rule-for-a-refused-command) and
[docs/rules.md](rules.md#requesting-a-rule-for-a-refused-command).

## Are commands sandboxed?

Not in the OS-level sandbox sense.

Aegis is a command firewall, not a container sandbox or VM sandbox for remote commands.
It limits command execution by:

- parsing commands into executable plus arguments
- applying allowlist and blocklist rules
- rebuilding a normalized shell-safe command
- running one non-interactive SSH command only

But if you allow a dangerous command in the rule profile, Aegis will still run it.
The real security boundary is the combination of:

- the remote Unix account
- the selected rule profile
- the host itself

## Is sudo allowed?

Only if you allow it.

Aegis does not have a global hardcoded "sudo is always forbidden" switch.
The bundled safer profiles generally block `sudo`, but a custom rule profile could allow it.

Recommendation:

- do not allow `sudo` unless you have a very specific reason
- prefer a dedicated low-privilege service account on the target host

## Are commands logged?

Aegis writes structured audit logs for every command attempt. By default the
record is metadata about the request, not a copy of it: the raw command, its
arguments and the command output are intentionally not stored, because they can
contain credentials or private data.

The audit record includes:

- timestamp
- correlation ID (unique per tool call)
- actor (the local stdio channel, or a non-reversible label derived from the caller's bearer token)
- configured host alias
- operation class (the validated executable name when the rule profile accepted it, or `unclassified`)
- agent reason (the caller's explanation, cleaned to one line)
- decision (`PASS`, `FAIL`, `ERROR`, `CANCELLED`)
- `check` (`true` on a record for a command check from `aegis_check_<alias>`; omitted for real command calls)
- `rule_request`, `request_id`, `requested_command` and `derived_rule` (on a record for a filed rule request from `aegis_request_<alias>`; the command and rule are redacted when redaction is on, and for a dynamic profile the record also carries `target_host` whether or not `log_commands` is on)
- duration, and the exit code when a command exited non-zero
- `repeated`, only on a refusal summary record: how many refused calls the record counts. Refused calls are recorded individually up to a small budget per caller and configured host in each one-minute window; further refused calls in that window are counted into summary records instead of one record each. See [docs/security.md](security.md#bounded-refusal-records).

A host config can opt in to recording the command text with
`"log_commands": true`. The record then adds `command` (the normalized command
for parsed commands, or the cleaned received text when the command could not be
parsed) and, for a dynamic profile, `target_host` with the requested target
host. Command output is still never logged. Because arguments can hold secrets,
this is off by default: enable `redaction_enabled` with `redaction_patterns`
first, since the gateway warns at start and after reload when logging runs
without redaction patterns. The complete text is redacted before it is shortened
to one line of at most 2,000 characters, with control characters and line breaks
collapsed to spaces and a ` ...[truncated]` marker when cut. See
[docs/config.md](config.md#log_commands) for the setting and a recommended set
of patterns.

Every answer to a host tool call also carries that call's correlation ID: in
the MCP answer's `structuredContent.correlation_id`, and as a short
`[request id: <id>]` line at the end of the text for clients on a protocol
version before `2025-06-18` (a rule request answer uses `[correlation id: <id>]`
for that line instead, because its filed line already names the request's own
ID). Search the audit log for the value to find the
record for an answer. A refused call whose record was counted into a summary
record has no record of its own, so its request ID appears only in the answer.

A host config can also set `"send_request_id": true` (off by default) so the
call's correlation ID is sent to the server with the SSH session as the
`AEGIS_REQ` environment variable. The target host must allow it with
`AcceptEnv AEGIS_REQ` in its `sshd_config`; when the server refuses the
variable the command still runs and the audit record adds
`request_id_delivery` (`accepted` or `refused`). The variable does not prove
the request came through Aegis: a person with access to the server can set
`AEGIS_REQ` as well. Use it to correlate logs, not to authorize. See
[docs/config.md](config.md#send_request_id).

By default these logs go to `stderr`, which works well with Docker logging and log shippers.

An optional copy of every audit record can be sent to a syslog receiver (RFC
5424) over TLS. It is off by default; set `AEGIS_AUDIT_SYSLOG_ADDR` (and
optionally `AEGIS_AUDIT_SYSLOG_CA_FILE`) in `.env`. The receiver certificate is
always verified, plain TCP is allowed only to a receiver on the same machine,
and a slow or unreachable receiver never blocks a command. See
[docs/audit-forwarding.md](audit-forwarding.md) for the settings, behaviour and
an rsyslog example.

## Can agents exfiltrate secrets?

Aegis reduces that risk, but it does not eliminate it automatically.

Important truth:

- if a rule profile allows reading sensitive files or commands that print secrets, the agent can ask for that data
- if the remote account already has access to secrets, Aegis cannot change that fact

Aegis helps by:

- narrowing access per host
- narrowing allowed commands with rule profiles
- supporting optional output redaction patterns
- blocking a lot of shell abuse patterns

But output redaction is not a complete data-loss-prevention system.

Best practice:

- use a dedicated least-privilege remote account
- use tight allowlists
- avoid allowing broad file reads
- enable redaction where it makes sense
- treat Aegis as one layer, not the only layer

## Is there RBAC?

Not full RBAC in the IAM sense.

What Aegis has today for remote HTTP use (Streamable HTTP and legacy SSE):

- one endpoint per host config and transport
- one or more bearer tokens per host config
- tool visibility limited to that host endpoint
- command execution limited to that same host

That gives you host-scoped access control.

What it does not currently have:

- users, groups, and roles
- per-command permissions by user identity
- policy inheritance
- time-based approval roles

## Is there approval gating?

Not built in.

Aegis does not currently pause a command and wait for a human to approve it.
If a command matches the rule profile, Aegis runs it.
If it does not match, Aegis blocks it.

If you need approval gating, that has to come from:

- the MCP client
- an external orchestrator
- or a future Aegis feature

## Are commands replayable or auditable?

They are auditable.

Aegis keeps enough information to answer questions like:

- which executable was requested (the operation class)
- whether it passed validation
- whether execution failed
- how long it took
- which configured host served the call

What it does not currently do:

- store a full signed transcript
- keep a durable command replay queue
- record full stdout and stderr forever

So the answer is:

- auditable: yes
- replayable: not as a built-in workflow

## Is there host isolation?

Yes, for HTTP deployments.

Each host config becomes:

- its own endpoint path and transport
- its own SSH tool
- its own bearer-token boundary

Example:

- `/mcp/docker/http` (Streamable HTTP, recommended for new clients)
- `/mcp/docker/sse` (legacy SSE, unchanged)
- `/mcp/proxmox-node/http`

A token for one host is not allowed to call another host's endpoint. A
Streamable HTTP session is also bound to the host alias and caller token that
created it, so another key of the same host cannot use that session.

Important nuance:

- in `stdio` mode there is no HTTP bearer-token boundary, so all tools are visible to the local client process

## Which HTTP transport should a new client use?

Streamable HTTP at `/mcp/<alias>/http` is the recommended endpoint for new
clients: it is the current MCP transport, and every request carries the bearer
token. The legacy SSE endpoints (`/mcp/<alias>/sse` and `/mcp/<alias>/message`)
and the existing client examples keep working unchanged.

If the client is a browser page from another origin, add that page's origin to
`AEGIS_SSE_ALLOWED_ORIGINS`; requests with an unlisted or `null` `Origin`
header are refused with `403`. Non-browser clients send no `Origin` header and
need no change.

## Is there session persistence?

Not for SSH command execution.

Each tool call creates a fresh SSH session and closes it when the command finishes.
There is:

- no interactive terminal
- no PTY
- no shell state carried from one command to the next

For SSE transport, Aegis does keep a temporary in-memory MCP session mapping for auth continuity, but that is not the same thing as a persistent remote shell.

For Streamable HTTP, Aegis keeps bounded in-memory MCP sessions: at most 64 concurrent sessions per host endpoint, idle sessions expire after 30 minutes, and `DELETE` ends a session. A session ID alone gives no access; the bearer token is required on every request.

If Aegis restarts:

- those HTTP session bindings are lost
- clients reconnect and create new ones

## Are shell injections mitigated?

Yes, to a meaningful degree, but you should think of this as mitigation, not magic.

Aegis does not validate a raw shell string and then execute that exact raw shell string.
Instead it:

- parses the request into tokens
- validates executable and arguments separately
- rebuilds a normalized shell-safe command form
- allows limited pipelines through safe text filters
- blocks redirects, chaining, and command substitution

This is a strong improvement over naive string matching.

Still, the real safety depends on the rule profile.
If you allow broad executables or dangerous argument shapes, you weaken that protection.

## What should I rely on Aegis for?

Rely on Aegis for:

- host-scoped MCP access boundaries
- controlled SSH command execution
- rule-based allow/deny checks
- audit logging
- better protection against shell injection tricks than raw shell bridging

Do not rely on Aegis alone for:

- full endpoint security
- secret isolation
- human approvals
- full RBAC
- remote OS sandboxing

## Why is the Docker image a "scratch" / distroless image?

To eliminate the attack surface of the gateway itself.

Aegis is built using a multi-stage Dockerfile where the final runtime stage uses `gcr.io/distroless/static-debian12:nonroot`. This is essentially a "scratch" (empty) image containing only the compiled static Aegis binary, minimal SSL certificates, and low-privilege system user entries:

- **No Shells**: There is no `/bin/sh`, `/bin/bash`, `/bin/ash`, or other shell execution environments in the container.
- **No Package Managers or Utilities**: There are no tools like `apt`, `apk`, `curl`, `wget`, `nc`, or `tar`.

**The Security Benefit:**
Even if an AI agent somehow manages to bypass command validation, or if a severe remote vulnerability is exploited in the Go binary or its dependencies, there are absolutely no local utilities or shells inside the container to execute. The agent has nothing it can run, download, or script within the Aegis container context itself, severely limiting the impact of any container escape or compromise attempts.

## Related Docs

- [README.md](../README.md)
- [docs/config.md](config.md)
- [docs/rules.md](rules.md)
- [docs/security.md](security.md)
- [docs/tech-specs/aegis-ssh-mcp-tech-spec.md](tech-specs/aegis-ssh-mcp-tech-spec.md)
