# Aegis-SSH-MCP Technical Notes

This is the living technical handoff document for Aegis-SSH-MCP.
Update it whenever behavior, architecture, deployment, or repo layout changes.

## Purpose

Aegis-SSH-MCP exposes approved SSH actions to MCP clients while acting as a command firewall.

Core flow:

1. Receive an MCP tool call.
2. Map that tool call to a configured fixed host alias or dynamic profile alias.
3. Read and sanitize the `reason` argument; refuse a missing required reason before any connection.
4. Parse the command into executable plus arguments.
5. Allow limited pipelines through safe text filters for one-shot output shaping.
6. Reject redirects, chaining, and command substitution.
7. Validate the parsed command against the rule profile and the pipeline filter rules.
8. Rebuild the argv into a shell-safe normalized command string.
9. Execute that normalized command over a single SSH session only if validation passed, offering the call's correlation ID to the server as `AEGIS_REQ` first when the host config asks for it.
10. Return output with the call's correlation ID and write an audit record.

## Current Architecture

### MCP surface

The server exposes:

- one host tool per config file: `aegis_ssh_<alias>`
- one check tool per config file: `aegis_check_<alias>`, which answers whether a command would be allowed on that host without opening an SSH connection, resolving a name or running anything
- one rule request tool per config file: `aegis_request_<alias>`, which files a pending rule request for a command refused because it matches no allow-list entry; a host with `stealth_mode` enabled does not get this tool
- one status tool: `aegis_status`

Config files can be fixed host configs or dynamic profile configs. Dynamic
profiles use the same tool-name pattern, but add a required `host` argument to
the MCP tool schema and copy that value into a temporary execution config.

Tool metadata is explicit and pinned by tests:

- `initialize` advertises `capabilities.tools.listChanged: true`
- `initialize` echoes a requested `protocolVersion` when it is a known legacy revision (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`), answers `2025-11-25` for an unknown, newer or modern (`2026-07-28` or later) requested version, and answers `2025-03-26` when the request omits `protocolVersion`
- every tool carries annotations
- `aegis_status` is marked read-only: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- check tools are marked read-only too: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- rule request tools are marked `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- host command tools state their remote risk: `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`
- `tools/list` sends each input schema with `required` present, empty for `aegis_status`

Every host tool also accepts a `reason` argument: one short sentence about the
goal of the command. It is required by default and is listed as required in the
MCP tool schema; a host config with `"require_reason": false` makes it optional
in both the schema and the handler. A missing or empty required reason, or one
with no visible character, is refused before any connection is made. The
sanitized reason is recorded in the audit record as `agent_reason`; it never
affects validation and is never sent to the SSH host. A config reload rebuilds
the tool definition, so a changed `require_reason` value shows in `tools/list`.
The check tool takes the same arguments and applies the same reason rule.

The check tool, the rule request tool and the command tool share one ordered
check chain, so the parser, the rule profile, the command limits and the
caller authorization are the same code in all three.
A check answers `AEGIS ALLOWED - ...` or the same `AEGIS BLOCKED - <reason>`
refusal a real call gives, never listing the profile's patterns. It never opens
an SSH connection, resolves a name or runs a command; a dynamic profile also
refuses an unpinned target with the same reason a real call gives before
connecting. On a host with `stealth_mode` enabled the check is refused itself
without inspecting the command. A check audit record carries `"check": true`
with `decision` `PASS` when the command would be allowed or `FAIL` when it
would be refused. An allowed check is not a permit: the command tool checks the
command again in full before it runs.

The rule request tool shares the same check chain and runs no SSH connection,
resolves no name and executes nothing. Only a refusal that comes solely from
matching no allow-list entry files a request: the rule engine marks such a
result with `AllowListMiss`; a blacklist match, the parent-directory operand
check, a pipeline filter refusal, an unknown profile, a piped command or a
command that did not parse or is already allowed files nothing and gets a
refusal answer. A piped command is refused with
`AEGIS BLOCKED - piped commands cannot be requested; request the first command by itself`,
because a full-command whitelist matches only the first pipeline segment while
the derived rule is one anchored pattern, so approving a rule for a piped
command would admit more than the requested command; the first command by
itself can still be requested. A dynamic profile also requires the
caller-named target host to have a pinned host key: a request naming an
unpinned target is refused with the same local map lookup the check tool uses,
before the command is parsed, and files nothing. The gateway derives the rule
itself with `rules.DerivedRequestRule`: the executable and literal arguments of
the single parsed command, every regular-expression character quoted with
`regexp.QuoteMeta`, anchored at both ends (`^...$`), so the pattern admits only
that command. The normalized command text that is stored is bounded at 1000
characters; a longer command is refused. The request is stored in the shared
rule request state file `rule-requests.state` in the rule request state
directory (`AEGIS_STATE_DIR`, default the `state` directory beside the configs
directory; the gateway and the operator's `requests` command share it under an
exclusive file lock whose wait is bounded at 5 seconds, so a lock held longer
refuses the operation instead of blocking a tool call) in a bounded per-host
pending list: at most 64 pending requests per host; the same normalized command for the same target host
returns the existing request ID and adds no entry (a different caller-named
target host of a dynamic profile is a separate request); over the bound the
call is refused and nothing is stored; a removed host's pending requests and
denials are dropped. A state file that cannot be read or parsed refuses new
filings rather than starting empty, and the gateway keeps requests in memory
only with a startup warning when the state directory itself cannot be written.
A denied command shape cannot be filed again for the same host for 24 hours. A
rule request call counts toward the host's command limits like a
real call: it spends the caller's `max_commands_per_minute` budget and is
subject to `max_concurrent_commands`, holding a running place only while the
request call runs. The answer names only the request ID
(`AEGIS REQUEST FILED - request id: <id>`), never a pattern, neighbour or
anything about the deciding person. A host with `stealth_mode` enabled does not
get the tool and a direct call is refused without inspecting the command. A
filed request writes an audit record with `rule_request: true`, `request_id`,
`requested_command`, `derived_rule` and, for a dynamic profile, `target_host`
with the caller-named target host whether or not `log_commands` is enabled
(redacted with the host's patterns when redaction is on), and is always
written in full. Approval authority stays with the gateway operator, who
decides pending requests with the gateway's own
`aegis-ssh-mcp requests list|approve|deny` command: approve checks the derived
or edited anchored rule with the same strict rule loader and the whole rules
directory, shows what the rule allows and its nearest refusals, and writes the
rule into the host's profile's `whitelist_regex` array for the existing reload
to apply; deny removes the request and records the 24-hour denial cooldown.
Approval and denial queue an audit record in the state file that the gateway
writes (at start, on the state-file change and on stop) with `actor`
`operator:<name>`, `operation_class` `rule_request_approval` or
`rule_request_denial`, `decision` `PASS` or `FAIL`, `rule_decision`,
`approved_rule` when the rule was edited, and the request's `request_id`,
`requested_command` and `derived_rule`. The flow adds no notification channel
and no network surface, and profile evolution under human supervision is part
of the product's scope.

Refused calls, including refused checks, are recorded individually up to a
small budget per caller actor and configured host alias in each one-minute
window (10 records). Further refused calls for that pair in the window are
counted instead of written out one by one: the gateway writes a summary record
when the count held back reaches 1, 2, 4, 8 and so on, with `decision` `FAIL`,
`operation_class` `unclassified`, `reason` `refused calls counted without an
individual record`, `repeated` holding the counted refused calls, `check: true`
for counted refused checks, and no `correlation_id`. A window end or server
stop writes the count still held back as one summary record. Records for
`PASS`, `ERROR`, `CANCELLED`, filed rule requests (identified by `request_id`)
and gateway lifecycle events are written in full as before.

Every host tool answer carries the call's random 128-bit `correlation_id` in
`structuredContent` (`{"correlation_id": "<32 hex>"}`), the same value written
to the audit record, for successful, refused and failed calls alike. A client
on a protocol version before `2025-06-18` does not read structured content, so
its answer text ends with one short `[request id: <32 hex>]` line; a rule
request answer ends with `[correlation id: <32 hex>]` instead, because its
filed line already names the request's own ID with the words "request id". A
disguised refusal (`stealth_mode`) carries the ID the same way a successful
answer does. `aegis_status` writes no audit record and carries no request ID.

A host config with `"send_request_id": true` (off by default) also offers that
`correlation_id` to the server as the `AEGIS_REQ` environment variable, through
the SSH protocol's own environment request before the command starts. The
command text is never changed for it, the variable carries only the request ID,
and the target host must allow it with `AcceptEnv AEGIS_REQ` in its
`sshd_config`. When the server refuses the variable the command still runs and
the audit record of the executed command carries
`"request_id_delivery": "refused"`; when it accepts the variable the record
carries `"request_id_delivery": "accepted"`. The field is omitted when the
setting is off. The environment request is part of session setup, bounded by
`timeout_seconds` and by caller cancellation. The check tool never connects and
never sends the variable. The variable does not prove the request came through
the gateway: a person with access to the server can set `AEGIS_REQ` as well,
and the value carries neither the caller nor the agent's reason. Use it to
correlate logs, not to authorize.

Primary deployment transport:

- `HTTPS`
- `Streamable HTTP` (recommended for new clients) at `/mcp/<host-alias>/http`
- `SSE` (legacy clients unchanged) at `/mcp/<host-alias>/sse` and `/mcp/<host-alias>/message`
- one Aegis instance per port
- one host-scoped MCP endpoint per config file and transport
- one host-scoped bearer token boundary per host alias, shared by both transports

Local fallback transport:

- `stdio`
- optional insecure `HTTP + Streamable HTTP + SSE` when `AEGIS_SSE_DISABLE_TLS=true`

### HTTPS transport access model

This project treats HTTPS as the recommended operator-facing deployment model.
Both the Streamable HTTP endpoint and the legacy SSE endpoints are served by
the same listener, with the same TLS settings and the same bearer-token check.
An explicit insecure no-TLS mode also exists for local or lab use.

Connection patterns:

```text
POST /mcp/HOST_ALIAS/http               (Streamable HTTP, recommended)
GET/DELETE /mcp/HOST_ALIAS/http         (Streamable HTTP listening stream and session end)
Authorization: Bearer YOUR_TOKEN
```

```text
GET /mcp/HOST_ALIAS/sse                 (legacy SSE, unchanged)
POST /mcp/HOST_ALIAS/message?sessionId=...
Authorization: Bearer YOUR_TOKEN
```

Meaning:

- the port identifies the Aegis service instance
- the endpoint path identifies the host surface
- the bearer token must be valid for that same host surface on every transport
- a browser request carrying an `Origin` header must name an allowed origin; see
  "Origin header validation" below

Important behavior:

- a host config can define multiple API keys
- those API-key values are used as accepted bearer tokens
- each token is allowed to belong to only one host config
- each host config gets its own endpoint path derived from its alias
- `aegis_status` stays available inside the host-scoped endpoint, but only reports that host

### Bearer-token requirement

The official MCP authorization spec for HTTP transports requires:

```text
Authorization: Bearer <access-token>
```

And it explicitly says authorization must be included on every HTTP request.

This repo now aligns its documented deployment model to that standard.

Query-string tokens are not part of the recommended deployment path.

### Session auth behavior

Legacy SSE implementation notes:

- the initial SSE request authenticates with a bearer token
- that token and host alias are bound to the generated session ID
- later POSTs to the message endpoint can authorize through that session ID alone
- if a POST includes both a session ID and a token, the token must match the session's stored token
- the session must continue using the same host-scoped endpoint path
- each POST re-validates that the stored token still belongs to that same host
- each POST also re-checks the host entry's `ends_at` and the stored key's
  `ends_at` against the gateway clock, so an open SSE or Streamable HTTP
  session does not keep an ended access alive; the request is refused with
  `401` and the reason (`caller key ended at <time>` or
  `host entry ended at <time>`)

That last point matters: config changes apply to existing SSE sessions without requiring a process restart.

Message POSTs return `202 Accepted` with an empty body; the JSON-RPC response is
delivered as an SSE `message` event on the open stream.

Streamable HTTP implementation notes:

- the `initialize` POST authenticates with a bearer token and returns an
  `Mcp-Session-Id` header; every later POST, GET and DELETE requires a valid
  bearer token for the same host endpoint
- the session is bound to the host endpoint and to the caller token that created
  it; a session ID alone, another host's key, or another key of the same host is
  refused (`401` for missing/wrong/other-host keys, `404 Invalid session ID`
  for a session owned by a different caller)
- a Streamable HTTP session ID is not accepted by the legacy SSE message
  endpoint, and SSE sessions are not recorded in the Streamable HTTP session store
- `DELETE /mcp/<alias>/http` ends the session; later requests carrying that
  session ID receive `404 Invalid session ID`
- a GET listening stream requires a session ID and is ended when the session
  expires or the server shuts down
- config changes (for example a revoked token) take effect on the next request
  because the bearer token is checked against the live config every time

### Origin header validation

The MCP Streamable HTTP specification asks servers to validate the `Origin`
header against DNS rebinding. The listener applies one check to both transports:

- a request without an `Origin` header (CLI, server-side, stdio-style HTTP
  clients) is not affected by the check and still needs its bearer token
- `Origin` is parsed strictly as `http://` or `https://` with a host and optional
  port, no path, query, fragment, user info, wildcard or `null`
- the canonical origin must equal the origin of `AEGIS_SSE_BASE_URL` or one
  entry of `AEGIS_SSE_ALLOWED_ORIGINS` (comma-separated list)
- a refused origin receives `403 Forbidden` before authentication or any MCP
  handler runs; an allowed browser request receives matching CORS headers
  (`Access-Control-Allow-Origin: <origin>`, `Vary: Origin`, allowed headers
  and methods, and `Access-Control-Expose-Headers: Mcp-Session-Id`)

Consequence for browser clients that worked with the previous wildcard CORS
headers: browser requests always carry `Origin`, so a browser page served from
another origin must now be listed in `AEGIS_SSE_ALLOWED_ORIGINS`. A page served
from the `AEGIS_SSE_BASE_URL` origin is allowed without extra configuration.
Non-browser MCP clients send no `Origin` header and keep working unchanged.

### Transport limits

- Streamable HTTP sessions: at most `64` concurrent sessions per host endpoint;
  a new `initialize` beyond the limit receives `503 Service Unavailable` with
  `Retry-After: 30`; an idle session expires after `30` minutes
- Streamable HTTP request bodies: at most `1 MiB`; a larger POST receives
  `413 Request Entity Too Large` before the MCP handler runs
- Legacy SSE message POST bodies remain bounded by the MCP SDK default (`4 MiB`)
- Listener timeouts: `10s` to read request headers and `120s` idle keep-alive
  timeout between requests; held streams are not idle connections
- Command waits remain bounded by the host settings `timeout_seconds` and
  `command_timeout_seconds`; a closed connection cancels the running command
- Shutdown closes Streamable HTTP listening streams before the listener is shut
  down, so a held stream does not delay shutdown

## Repo Layout

```text
.
|-- .dockerignore
|-- .github
|   `-- workflows
|       |-- docker-publish.yml
|       |-- fuzz.yml
|       `-- vulnerability-scan.yml
|-- .gitignore
|-- .golangci.yml
|-- Dockerfile
|-- LICENSE
|-- README.md
|-- TODO.md
|-- certs
|   `-- .gitkeep
|-- ci_config_test.go
|-- cli.go
|-- configs
|   `-- example-host.json
|-- deploy
|   `-- unraid
|       `-- aegis-ssh-mcp.xml
|-- docker-compose.yml
|-- docs
|   |-- FAQ.md
|   |-- audit-forwarding.md
|   |-- auditd.md
|   |-- config.md
|   |-- operations.md
|   |-- readme-authoring.md
|   |-- rules.md
|   |-- security.md
|   |-- tech-specs
|   |   `-- aegis-ssh-mcp-tech-spec.md
|   `-- unraid.md
|-- go.mod
|-- go.sum
|-- install.sh
|-- internal
|   |-- audit
|   |   |-- agent_reason_test.go
|   |   |-- command.go
|   |   |-- command_test.go
|   |   |-- forward.go
|   |   |-- forward_test.go
|   |   |-- invisible.go
|   |   |-- logger.go
|   |   |-- logger_test.go
|   |   |-- syslog.go
|   |-- check
|   |   |-- check.go
|   |   |-- check_test.go
|   |   |-- cli.go
|   |   |-- cli_test.go
|   |   |-- fixture_test.go
|   |   |-- hosts.go
|   |   |-- profiles.go
|   |   `-- report.go
|   |-- command
|   |   |-- command.go
|   |   |-- command_test.go
|   |   |-- format.go
|   |   |-- format_test.go
|   |   |-- fuzz_test.go
|   |   `-- shellwords_test.go
|   |-- config
|   |   |-- access_end.go
|   |   |-- access_end_test.go
|   |   |-- limits_test.go
|   |   |-- loader.go
|   |   |-- loader_test.go
|   |   |-- request_id_test.go
|   |   |-- require_reason_test.go
|   |   `-- strict_config_test.go
|   |-- firststart
|   |   |-- behaviour_test.go
|   |   |-- env_test.go
|   |   |-- file.go
|   |   |-- first_test.go
|   |   |-- host.go
|   |   |-- setup.go
|   |   `-- tls.go
|   |-- limit
|   |   |-- guard.go
|   |   `-- guard_test.go
|   |-- mcp
|   |   |-- access.go
|   |   |-- access_end.go
|   |   |-- access_end_test.go
|   |   |-- access_end_warning.go
|   |   |-- access_test.go
|   |   |-- audit_forward_test.go
|   |   |-- audit_refusals.go
|   |   |-- audit_refusals_test.go
|   |   |-- audit_reason_test.go
|   |   |-- check_tool_limits_test.go
|   |   |-- check_tool_test.go
|   |   |-- isolation_test.go
|   |   |-- limits_test.go
|   |   |-- log_command.go
|   |   |-- log_command_test.go
|   |   |-- loose_rules_startup.go
|   |   |-- loose_rules_startup_test.go
|   |   |-- operation_class_test.go
|   |   |-- origin.go
|   |   |-- protocol_metadata_test.go
|   |   |-- reason.go
|   |   |-- reason_test.go
|   |   |-- request_id_test.go
|   |   |-- rule_request_decision.go
|   |   |-- rule_request_decision_test.go
|   |   |-- rule_request_limits_test.go
|   |   |-- rule_request_test.go
|   |   |-- server.go
|   |   |-- server_test.go
|   |   |-- sse.go
|   |   |-- sse_auth_test.go
|   |   |-- sse_host_protection_test.go
|   |   |-- sse_startup_test.go
|   |   |-- sse_test.go
|   |   |-- sse_transport_test.go
|   |   |-- streamable_http.go
|   |   |-- streamable_http_test.go
|   |   |-- streamable_sessions.go
|   |   |-- streamable_sessions_test.go
|   |   |-- tool_annotations.go
|   |   |-- tool_call.go
|   |   |-- tool_call_answer.go
|   |   |-- tool_call_answer_test.go
|   |   |-- tool_call_check.go
|   |   |-- tool_call_checks.go
|   |   |-- tool_call_command.go
|   |   |-- tool_call_execute.go
|   |   |-- tool_call_handler_test.go
|   |   |-- tool_call_limits.go
|   |   |-- tool_call_request.go
|   |   |-- tool_registry.go
|   |   |-- tool_registry_test.go
|   |   `-- transport_lifecycle_test.go
|   |-- redact
|   |   |-- redact.go
|   |   `-- redact_test.go
|   |-- ruleadmin
|   |   |-- approve.go
|   |   |-- cli.go
|   |   |-- deny.go
|   |   |-- display.go
|   |   |-- list.go
|   |   |-- preview.go
|   |   `-- ruleadmin_test.go
|   |-- rulerequest
|   |   |-- decisions.go
|   |   |-- state_test.go
|   |   |-- stateio.go
|   |   |-- store.go
|   |   `-- store_test.go
|   |-- rules
|   |   |-- bundled_profile_compat_test.go
|   |   |-- bundled_profiles_test.go
|   |   |-- docker_profile_test.go
|   |   |-- docker_readonly_profile_test.go
|   |   |-- engine.go
|   |   |-- engine_test.go
|   |   |-- firewall_profiles_test.go
|   |   |-- fuzz_seeds_test.go
|   |   |-- fuzz_test.go
|   |   |-- inspect.go
|   |   |-- lint.go
|   |   |-- lint_shapes.go
|   |   |-- lint_shapes_test.go
|   |   |-- lint_sidecar.go
|   |   |-- lint_sidecar_test.go
|   |   |-- lint_tail.go
|   |   |-- lint_test.go
|   |   |-- logs_readonly_find_test.go
|   |   |-- network_diagnostics_arp_test.go
|   |   |-- network_diagnostics_dig_test.go
|   |   |-- pathguard.go
|   |   |-- pathguard_test.go
|   |   |-- pipeline_fuzz_test.go
|   |   |-- pipeline_oracle_test.go
|   |   |-- profile_edit.go
|   |   |-- profile_edit_test.go
|   |   |-- profile_operand_bounds_test.go
|   |   |-- profile_strict_test.go
|   |   |-- rejection_reason_test.go
|   |   |-- requestrule.go
|   |   |-- requestrule_test.go
|   |   |-- service_profile_bounds_test.go
|   |   |-- ss_profiles_test.go
|   |   `-- validation_executable_test.go
|   |-- ssh
|   |   |-- executor.go
|   |   |-- executor_test.go
|   |   |-- permissions_test.go
|   |   |-- probe.go
|   |   |-- probe_test.go
|   |   |-- redaction_test.go
|   |   |-- request_id.go
|   |   `-- request_id_test.go
|   |-- strictjson
|   |   |-- duplicate.go
|   |   `-- duplicate_test.go
|   `-- version
|       |-- version.go
|       `-- version_test.go
|-- keys
|   `-- .gitkeep
|-- main.go
|-- main_requests.go
|-- main_requests_test.go
|-- main_test.go
|-- rules
|   |-- debian-ops.json
|   |-- debian-ops.lint-exceptions
|   |-- debian-readonly.json
|   |-- debian-readonly.lint-exceptions
|   |-- docker-ops.json
|   |-- docker-ops.lint-exceptions
|   |-- docker-readonly.json
|   |-- docker-readonly.lint-exceptions
|   |-- kubernetes-readonly.json
|   |-- kubernetes-readonly.lint-exceptions
|   |-- linux-firewall-readonly.json
|   |-- logs-readonly.json
|   |-- logs-readonly.lint-exceptions
|   |-- network-diagnostics.json
|   |-- network-diagnostics.lint-exceptions
|   |-- opnsense-readonly.json
|   |-- package-readonly.json
|   |-- package-readonly.lint-exceptions
|   |-- panos-readonly.json
|   |-- proxmox-ops.json
|   |-- proxmox-ops.lint-exceptions
|   |-- proxmox-readonly.json
|   |-- proxmox-readonly.lint-exceptions
|   |-- readonly-safe.json
|   |-- readonly-safe.lint-exceptions
|   |-- rhel-ops.json
|   |-- rhel-ops.lint-exceptions
|   |-- rhel-readonly.json
|   |-- rhel-readonly.lint-exceptions
|   |-- systemd-ops.json
|   |-- systemd-ops.lint-exceptions
|   |-- ubuntu-ops.json
|   |-- ubuntu-ops.lint-exceptions
|   |-- ubuntu-readonly.json
|   `-- ubuntu-readonly.lint-exceptions
|-- scripts
|   `-- verify-image.sh
|-- tech_spec_layout_test.go
|-- tests
|   |-- install_script_e2e.py
|   |-- install_script_test.go
|   |-- install_script_test.py
|   |-- unraid-template.py
|   |-- unraid_template.py
|   |-- unraid_template_test.go
|   |-- unraid_template_test.py
|   |-- verify_image_test.go
|   `-- verify_image_test.py
`-- versions_test.go
```

## Runtime Startup

`main.go` now supports transport selection through `AEGIS_TRANSPORT`.

When the first argument is `check`, `main` runs the read-only check subcommand
(see [`internal/check`](#internalcheck-and-the-check-subcommand)) and exits with
its status instead of starting the server. Any other invocation behaves as
before.

Supported values:

- `stdio`
- `sse`

Default:

- `stdio`

Directory resolution behavior:

- `AEGIS_CONFIGS_DIR` overrides config path
- `AEGIS_RULES_DIR` overrides rule path
- `AEGIS_STATE_DIR` overrides the rule request state directory; otherwise it is the `state` directory beside `AEGIS_CONFIGS_DIR`
- otherwise local `configs/` and `rules/` are preferred from the repo root
- final fallback is `/configs` and `/rules` for container runs

`aegis-ssh-mcp requests list|approve|deny` runs the operator's rule request command with the same directory resolution and exits 0, 1 or 2 as described in [docs/operations.md](../operations.md#deciding-pending-rule-requests).

### HTTP transport environment variables

When `AEGIS_TRANSPORT=sse`, these settings matter. The listener serves both
the Streamable HTTP endpoint (`/mcp/<alias>/http`) and the legacy SSE endpoints
(`/mcp/<alias>/sse`, `/mcp/<alias>/message`) with the same settings:

- `AEGIS_SSE_ADDR`
  - default: `:8443`
- `AEGIS_SSE_BASE_URL`
  - required
  - example: `https://aegis.example.com:8443`
- `AEGIS_SSE_BASE_PATH`
  - default: `/mcp`
- `AEGIS_SSE_TLS_CERT_FILE`
  - required
- `AEGIS_SSE_TLS_KEY_FILE`
  - required
- `AEGIS_SSE_DISABLE_TLS`
  - optional
  - default: `false`
  - when `true`, Aegis serves plain HTTP instead of HTTPS
  - when `true`, `AEGIS_SSE_BASE_URL` must use `http://`
  - when `true`, cert and key files are not required
- `AEGIS_SSE_ALLOWED_ORIGINS`
  - optional, default: empty
  - comma-separated list of browser origins allowed in addition to the
    `AEGIS_SSE_BASE_URL` origin, for example
    `https://chat.example.com,https://console.example.com`
  - each entry must be a bare `http://` or `https://` origin (scheme, host and
    optional port, no path, wildcard or `null`); a malformed entry fails start-up

If no `api_keys` are configured across the host configs, HTTP transport startup
fails intentionally.
Missing or invalid bearer tokens return `401 Unauthorized` with a `WWW-Authenticate: Bearer ...` challenge.
When TLS is disabled, the server logs a warning at startup.

### First-start setup environment variables

The optional first-start setup runs before the server loads its config and is off unless `AEGIS_SETUP` is true:

- `AEGIS_SETUP`
  - optional; default: off
  - when `true`, creates a first host config, SSH key pair and bearer token in the configs and keys directories when the host config does not exist
- `AEGIS_SETUP_HOST_NAME`, `AEGIS_SETUP_HOST_ADDRESS`, `AEGIS_SETUP_SSH_USER`, `AEGIS_SETUP_HOST_FINGERPRINT`
  - required when the host config is created; there is no default host or token, and the all-zero fingerprint placeholder is refused
- `AEGIS_SETUP_SSH_PORT` (default `22`), `AEGIS_SETUP_PROFILE` (default `readonly-safe`)
- `AEGIS_KEYS_DIR`
  - optional; default: the `keys` directory beside `AEGIS_CONFIGS_DIR`
- `AEGIS_SSE_BASE_URL`
  - with TLS enabled it must be an `https://` address and its host becomes a certificate name
- `AEGIS_SSE_TLS_CERT_FILE`, `AEGIS_SSE_TLS_KEY_FILE`
  - when both files are missing and TLS is enabled, a self-signed pair is generated there (certificate `0644`, key `0600`, directories `0700`)

Existing files are never replaced. A missing or invalid setting stops startup with a message naming the setting. See [docs/operations.md](../operations.md#first-start-from-container-settings) for the file modes and behavior.

Both MCP HTTP handlers apply the MCP SDK's DNS-rebinding protection with no
allowed-hosts list configured. A request arriving over a loopback connection
must carry a loopback `Host` header (`localhost`, `127.0.0.1` or `[::1]`, with
or without a port); any other `Host` header is answered `403 Forbidden` before
any MCP handler runs. A same-host reverse proxy must rewrite `Host` to the
loopback name it dials. The behaviour is pinned by
`TestSSELoopbackHostHeaderProtectionIsPinned` and
`TestStreamableHTTPLoopbackHostHeaderProtection`.

### Audit log copy environment variables

The optional copy of every audit record to a syslog receiver (RFC 5424 over TLS) is off by default:

- `AEGIS_AUDIT_SYSLOG_ADDR`
  - optional; `host:port` of the receiver; empty disables forwarding
- `AEGIS_AUDIT_SYSLOG_PLAIN`
  - optional
  - default: `false`
  - when `true`, sends cleartext TCP instead of TLS; accepted only when the address names a loopback receiver (`127.0.0.1`, `::1` or `localhost`)
- `AEGIS_AUDIT_SYSLOG_CA_FILE`
  - optional PEM file with the CA certificates used to verify the receiver; the system roots are used when empty

The receiver certificate and host name are always verified; there is no setting to turn the check off and no receiver password or token. Startup fails when an enabled setting is invalid, and error text names the setting without repeating its value. The local audit line is written first and the same JSON bytes are sent as the RFC 5424 message body in RFC 6587 octet-count framing. Records wait in a bounded queue of 256; a dropped record adds a local-only `audit_forward_drop` record and is counted, and the count is sent to the receiver as an `audit_forward_loss` record when it is reachable again. The strict-mode decision (not built) and an rsyslog example are in [docs/audit-forwarding.md](../audit-forwarding.md).

## Package Responsibilities

### `internal/command`

Responsibilities:

- parse shell-style quoting into argv using `github.com/google/shlex`
- support limited validated pipelines through safe text filters
- reject unquoted shell control features such as redirects, chaining, and command substitution
- reject control characters
- preserve executable, arguments, and normalized full-command views
- rebuild a shell-safe normalized command string

Security intent:

- validation is done against structured argv, not the raw shell string
- execution uses the normalized command, not the original input

### `internal/config`

Responsibilities:

- parse host config JSON files strictly, rejecting unknown fields and repeated field names
- validate required fields
- validate and compile `redaction_patterns` regexes at load time, requiring at least one pattern whenever `redaction_enabled` is true
- parse an optional `ends_at` date and time with a time zone on the host entry and on an `api_keys` entry; a value that cannot be read, has no time zone, is empty or is `null` is refused at load, so an unreadable end never means "no end"
- apply default `ssh_port=22`
- apply default `timeout_seconds=30`
- default `require_reason` to true and allow an explicit false
- default `log_commands` to false and allow an explicit true
- default `send_request_id` to false and allow an explicit true
- apply default `command_timeout_seconds=30`
- apply default `max_commands_per_minute=30` and `max_concurrent_commands=4`, and refuse negative values
- normalize and deduplicate `api_keys`, refusing the same token listed with two different ends
- scan the `configs/` directory
- reject duplicate aliases

Important behavior:

- one bad config file is skipped with a warning if it fails normal field validation
- a config file with an unknown or misspelled field, a repeated field name, invalid JSON, trailing content, an invalid regex in `redaction_patterns`, `redaction_enabled` without patterns, or an `ends_at` that cannot be read as a date and time with a time zone fails the whole config scan, so a failed reload keeps the previous configuration active
- a config whose managed-host identity is missing or malformed fails the whole scan, because an unverified host must never be served even silently
- duplicate aliases fail the full scan because tool identity collisions are unsafe

### `internal/limit`

Responsibilities:

- keep one command limit state per gateway process, keyed by host alias and caller label
- count the attempts for a host and caller in a rolling minute
- count the commands running at the same time for a host and caller, with a ticket that is released when the command ends
- refuse an attempt over a limit at once with the limit name and the wait, never queueing it
- drop idle state when the rolling minute has passed, so only authorized hosts and callers hold state
- survive a configuration reload: the server keeps the guard, and only the limits passed with each request change

### `internal/rules`

Responsibilities:

- parse rule JSON strictly, rejecting unknown fields and repeated field names
- require at least one whitelist layer unless a profile sets `allow_all_commands`
- compile regex allowlists and blocklists, rejecting empty pattern entries
- refuse any command whose operands contain a parent-directory (`..`) path segment, for every profile, before the profile rules are checked; a value written after `=` is examined as well (see [docs/rules.md](../rules.md))
- validate the first command's executable, arguments, and legacy full-command shapes, marking a whitelist-only refusal with `AllowListMiss`
- validate pipeline filter segments against the allowed filter list, options and operands
- derive the anchored rule request pattern from a single-segment command with `DerivedRequestRule`, refusing a piped command and bounding the normalized command text
- validate an operator-approved rule pattern (`ValidateRulePattern`: single line, anchored at both ends with an unescaped `$`, valid regex) and prepare a profile with it appended to `whitelist_regex` (`PrepareProfileWithRule`), checking the candidate profile and the whole rules directory through the same strict loader an Engine reload uses; refuse a pattern already present
- validate a parsed command against a loaded profile with `ValidateWithProfile`, the same checks `Engine.Validate` runs
- reload all rule profiles on disk changes, keeping the previous profiles when a reload fails
- load a whole rules directory for inspection without stopping at the first invalid file, so one broken profile is reported beside the valid ones
- require every `lint_exceptions` entry to name a known loose-rule id, a reason and a pattern present in the profile
- load an optional `<profile>.lint-exceptions` sidecar beside a rule profile and validate its entries against the profile; the suffix is not `.json`, so an earlier release ignores it and loads the bundled profile files unchanged
- compute loose-rule findings (unrestricted arguments, unanchored patterns, catch-all allow, open paths, program launchers, file writers, open sudo) for a loaded profile

Validation order:

1. parent-directory operand check (every profile)
2. executable blacklist
3. arguments blacklist
4. legacy full-command blacklist
5. executable whitelist
6. arguments whitelist
7. legacy full-command whitelist

Operator note:

- the practical authoring guide for custom rule files lives in [docs/rules.md](../rules.md)
- bundled starter profiles now include Debian, Ubuntu, RHEL, Docker, Kubernetes, Proxmox VE, logging, and network-focused examples

### `internal/rulerequest`

Responsibilities:

- keep the bounded pending rule request list per configured host, active denial cooldowns and decision records waiting for the audit log, in an in-memory store or in the shared state file `rule-requests.state` (`Open`) guarded by an exclusive lock file waited for at most 5 seconds (a lock still held is reported as an error and nothing is stored) and written atomically with mode 0600
- store the caller-named target host of a dynamic profile with the request
- assign a random 128-bit hex request ID for each new request, also used for decision records, trying at most three times
- return the existing request for a repeated normalized command and target host without adding an entry
- refuse a new request when a host holds 64 pending requests (`ErrPendingListFull`), the target host, command or rule text exceeds 4096 characters (`ErrTextTooLong`), or the command shape is inside a denial cooldown for that host and target (`ErrDenied`, 24 hours); store nothing on any error
- refuse any operation on a state file that cannot be decoded strictly (unknown fields, repeated keys, unsupported version, invalid entries) so a damaged file never starts an empty state
- record `Approve` (final rule, noting an edited rule) and `Deny` (denial with expiry) decisions, queue at most 256 (`ErrDecisionQueueFull`), and remove a host's pending requests and denials when the host is removed from the configuration while keeping undelivered decision records

### `internal/ruleadmin`

Responsibilities:

- implement the operator's `aegis-ssh-mcp requests list|approve|deny` command (`RunCLI`), reading no network input and opening no listener
- list pending requests with host, target host, command, derived rule and filing time, plus active denial cooldowns
- for approval, resolve the host config and its rule profile file, validate the derived or edited rule and the updated rules directory through `internal/rules`, refuse a command already allowed by the profile, and build the confirmation preview: the requested command, neighbouring commands the rule now allows and neighbouring commands it still refuses
- write the updated profile atomically after the operator confirms (or passes `--yes`), then record the decision; write only while the profile file still holds the content the plan was prepared from, so an edit made during the confirmation refuses the approval and records nothing, and restore the previous profile when recording fails
- escape stored command and rule text for the terminal: every rune with no visible glyph (control and format characters, default-ignorable code points, blank fillers and a combining mark with no base character to attach to) prints as a `\uXXXX` or `\UXXXXXXXX` escape, so an invisible character cannot disguise a command or a rule
- deny a pending request and report the cooldown expiry
- exit 0 on success, 1 when the command did not complete, 2 on a usage error

### `internal/ssh`

Responsibilities:

- create SSH client config
- load key or password auth
- enforce key file permission checks
- require and verify the pinned host key fingerprint before authentication
- execute one non-interactive SSH command
- when the host config sets `send_request_id`, offer the call's request ID to the server as `AEGIS_REQ` through the SSH session's env request before the command starts, never changing the command text, and report whether the server accepted it
- probe a host by dialing, verifying the pinned host key and authenticating, then closing the connection without opening a session or running a command; report the port, host key (including the presented fingerprint on a mismatch) and sign-in stage separately
- collect stdout, stderr, exit code
- apply redaction before returning output

### `internal/redact`

Responsibilities:

- apply host `redaction_patterns` regex substitutions to output and to the
  logged `agent_reason`; a pattern that does not compile returns an error, so
  output is never returned and a reason is never logged without the requested
  redaction

### `internal/audit`

Responsibilities:

- emit structured JSON audit logs to `stderr`
- serialize concurrent writes safely
- log command and system events
- normalize the untrusted `agent_reason` to one bounded line with no
  invisible character; it is stored as a claim and never used to make a
  decision; the invisible-glyph classifier (`IsInvisibleRune`, `IsAttachingMark`) is also what the operator command escapes stored text with
- when a host enables `log_commands`, record the redacted command text as
  `command` (normalized for parsed commands, cleaned received text otherwise)
  and the requested dynamic target host as `target_host`, one line, capped at
  2,000 characters; command output is still never stored
- on a filed rule request record `rule_request`, the random `request_id`, the
  normalized `requested_command` and the anchored `derived_rule`, with the
  command and rule bounded and redacted by the host's patterns, and `target_host`
  for a dynamic profile whether or not `log_commands` is enabled
- on an operator rule request decision record the `actor` as
  `operator:<name>`, `operation_class` `rule_request_approval` or
  `rule_request_denial`, `decision` `PASS` or `FAIL`, `rule_decision`
  `approved` or `denied`, the request's `request_id`, `requested_command`,
  `derived_rule` and dynamic `target_host`, and `approved_rule` when an
  approval edited the derived rule
- on the PASS record of an executed command for a host that enables
  `send_request_id`, record `request_id_delivery` as `accepted` or `refused`
  for what the server answered to the `AEGIS_REQ` env request; omit the field
  when the request ID was not sent
- optionally forward a byte-identical copy of every record to a syslog receiver
  over TLS (RFC 5424 in RFC 6587 octet-count framing) from a bounded queue,
  with verified receiver certificates, loopback-only plaintext, local-only
  forwarding status and drop records, and a lost-count record sent once the
  receiver is reachable again

### `internal/mcp`

Responsibilities:

- create the MCP server
- register host tools, check tools and rule request tools (request tools only for hosts without `stealth_mode`)
- expose `aegis_status`
- watch config and rule directories
- enforce one-host-per-endpoint behavior for SSE and Streamable HTTP sessions
- refuse an ended host entry or caller key at the HTTP auth layer and in the ordered check chain, read from the live config against the server clock on every request and call, and stop a running command when an end arrives
- start stdio or HTTPS serving (Streamable HTTP and SSE on one listener)
- write each call's audit record and bound the refusal records one caller can add for one host
- log one short startup line with the loose-rule warning count and the check command name; findings never stop startup

### `internal/check` and the `check` subcommand

`main` dispatches `aegis-ssh-mcp check [--host <alias>] [--json]` to
`internal/check` before the server starts (root `cli.go` wires the resolved
directories and audit logger). It is a terminal-only operator command, not an
MCP tool, and changes no file and needs no new port. For each host config file
it validates settings (reporting a broken config beside the valid ones),
resolves the host name, checks the SSH port, verifies the pinned host key
(reporting the presented fingerprint on a mismatch and rejecting it before any
credential is sent; a new key is never accepted or saved), checks sign-in with
the configured key or password, and checks the rule profile is found and valid.
Each dynamic profile is checked at every host listed in `pinned_hosts`. A probe
opens no SSH session and runs no command.

Profiles in use are reported with their loose-rule findings (rule id, reason,
tighter example) using the same rule loader as the gateway; rule files that
fail to load are reported as invalid. Each host has its own time limit
(`timeout_seconds`), up to four hosts are checked at the same time, and an
unreachable or slow host does not stop the others. Exit codes: 0 fine, 1
something to look at (failed check, invalid profile or loose rule), 2 the
check could not run (missing directory, bad option or invalid audit-log
setting). Text output states what is wrong and what to do; `--json` writes the
same report as JSON. Output contains host names, addresses and rule patterns
and never a bearer token, password, key material or key path. Each probed host
writes one audit record with actor `aegis-system`, `operation_class`
`host_check`, `check: true`, `configured_host` set to the host alias, decision
`PASS` or `FAIL`, the first failed check as reason when failing, and
`duration_ms`.

Key files:

- `access.go`
  - request bearer-token extraction and the shared bearer check
  - host access index building
  - host-scoped access context helpers
  - alias visibility helpers
- `access_end.go`
  - the key grant record (token to host alias plus optional end), the server clock
  - the host entry and caller key end check shared by the HTTP auth layer and
    the ordered check chain, with the refusal text and audit record
  - the earliest end that bounds a running command and the stopped-command outcome
- `access_end_warning.go`
  - the 24-hour warning lead and the once-per-start warning audit record for
    host entries and caller keys (actor label only, never the token)
- `audit_refusals.go`
  - the audit write path: ordinary records pass through, refused calls are
    recorded individually up to a per-caller, per-host budget in a one-minute
    window, and further refusals are counted into summary records carrying
    `repeated`
  - the count still held back is written at a window end and when the server
    stops
- `reason.go`
  - `reason` argument schema option and refusal message
  - untrusted reason extraction, normalization and host redaction
- `log_command.go`
  - optional redacted command and target-host preparation
  - target-host preparation for filed rule request records of dynamic profiles
  - warnings for hosts logging commands without redaction patterns
- `server.go`
  - tool registration
  - config reload handling
  - status tool
  - hook registration for filtered `tools/list`
- `tool_call.go`
  - per-call state, ordered check steps shared by the command, check and request tools, and the single audit record
- `tool_call_request.go`
  - rule request handling: stealth refusal, allow-list-only gate, piped-command
    and unpinned-target refusals, gateway-derived rule, pending store call,
    request-ID-only answer and request audit fields
- `tool_call_answer.go`
  - attach the call's correlation ID to every host tool answer in
    `structuredContent`, plus one short text line for clients on a protocol
    version before `2025-06-18`: `[request id: <id>]` for command and check
    answers and `[correlation id: <id>]` for rule request answers, whose filed
    line already names the request's own ID
- `tool_call_check.go`
  - check-only steps (stealth host refusal, pinned target check) and the allowed check answer
- `tool_call_checks.go`
  - caller, host, reason and target checks before parsing (the ended-access
    check from `access_end.go` runs right after the host-registry check and
    before the command limits, so an ended host entry or key spends no command
    budget)
- `tool_call_command.go`
  - command parsing, rule validation, the validated command type and the request-mode branch
- `tool_call_execute.go`
  - execution of the validated command and its answer, carrying the call's correlation ID to the SSH layer for the optional `AEGIS_REQ` env request
- `tool_call_limits.go`
  - per-minute and concurrent command limits per host and caller key
  - refusal text naming the limit and the wait, and release of the running place
- `tool_annotations.go`
  - explicit MCP risk annotations for the status, host command, check and rule request tools
- `sse.go`
  - HTTPS listener setup and shared HTTP timeouts
  - per-host endpoint routing for SSE and Streamable HTTP
  - Origin validation and CORS handling
  - session-aware auth wrapper for legacy SSE
- `origin.go`
  - strict Origin parsing and the allowed-origin policy
  - CORS response headers for allowed browser origins
- `streamable_http.go`
  - per-host Streamable HTTP handler setup
  - session ownership callback, session admission limits and shutdown
- `streamable_sessions.go`
  - bounded Streamable HTTP session manager (session cap, idle expiry, termination)

## Config Model

Host config schema:

```json
{
  "config_type": "host",
  "alias": "my-server",
  "host_ip": "192.168.1.100",
  "ssh_port": 22,
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/my-server.pem",
  "password": "",
  "rule_profile": "readonly-safe",
  "require_reason": true,
  "log_commands": false,
  "send_request_id": false,
  "timeout_seconds": 30,
  "command_timeout_seconds": 30,
  "max_output_bytes": 65536,
  "max_commands_per_minute": 30,
  "max_concurrent_commands": 4,
  "stealth_mode": false,
  "fake_response": "",
  "redaction_enabled": false,
  "redaction_patterns": [],
  "host_key_fingerprint": "SHA256:replace-this-with-the-real-host-key",
  "api_keys": [
    "change-me-server-key"
  ]
}
```

Dynamic profile schema:

```json
{
  "config_type": "dynamic",
  "alias": "linux-dynamic",
  "ssh_port": 22,
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/linux-dynamic.pem",
  "password": "",
  "rule_profile": "readonly-safe",
  "require_reason": true,
  "log_commands": false,
  "send_request_id": false,
  "timeout_seconds": 30,
  "command_timeout_seconds": 30,
  "stealth_mode": false,
  "fake_response": "",
  "redaction_enabled": false,
  "redaction_patterns": [],
  "max_output_bytes": 65536,
  "max_commands_per_minute": 30,
  "max_concurrent_commands": 4,
  "pinned_hosts": {
    "192.168.1.42": "SHA256:replace-this-with-the-real-host-key"
  },
  "api_keys": [
    "change-me-linux-dynamic-key"
  ]
}
```

Notes:

- `config_type` defaults to `host` for backward compatibility
- `type` is accepted as a short alias for `config_type`
- `alias` must be unique
- sanitized endpoint aliases must also be unique
- `host_ip` is required for `host` configs and omitted for `dynamic` configs
- `host_key_fingerprint` is required for `host` configs; `dynamic` configs require `pinned_hosts` and refuse any unpinned host
- `rule_profile` must match a profile in `rules/`
- `require_reason` defaults to true; a missing or empty `reason` argument is refused before any connection, and `false` makes the argument optional for fixed-call clients
- `log_commands` defaults to false; setting it true adds the redacted `command` field (and `target_host` for a dynamic profile) to that host's audit records, warns at start and after reload when redaction patterns are off or empty, and takes effect on reload; a filed rule request record from a dynamic profile always carries `target_host` whether or not the setting is on
- `send_request_id` defaults to false; setting it true offers the call's `correlation_id` to the server as the `AEGIS_REQ` environment variable through the SSH env request before the command starts, never changing the command text; the server must allow it with `AcceptEnv AEGIS_REQ`, the request is bounded by `timeout_seconds` and caller cancellation, and the PASS record of an executed command adds `request_id_delivery` (`accepted` or `refused`); it takes effect on reload
- `timeout_seconds` (default `30`) bounds connection setup, and `command_timeout_seconds` (default `30`) bounds how long a single command may run
- `max_output_bytes` bounds each output stream; it defaults to `65536` and must not exceed `16777216`
- `max_commands_per_minute` (default `30`) bounds the attempts one caller key may send for the host in a rolling minute, refused commands included; `max_concurrent_commands` (default `4`) bounds the commands one caller key may run for the host at the same time; negative values are refused
- the command limits are counted per host alias and caller key, keep their state across a config reload, refuse an attempt over a limit at once with the limit name and the wait, and create no state for an unauthorized caller or an unknown host; a dynamic profile counts per profile and caller key, not per target host; a check call and a rule request call count toward the same limits, each holding a running place only while that call runs
- a running command returns its place on every exit path: an answer, an execution error, a cancellation and `command_timeout_seconds`
- `api_keys` are normalized with trimming and de-duplication; the same token listed twice with different `ends_at` values is refused
- an `api_keys` entry is either a plain token string or an object `{"key": "...", "ends_at": "..."}`; an object may carry no other field and must have `key`
- `ends_at` on the host entry and on a key entry is optional, in RFC 3339 form with a time zone (`Z` or an offset); a value without a time zone, an empty string, `null` or unreadable text fails the whole config scan at load
- without `ends_at` a host entry or key has no end and existing config files load unchanged
- an end is inclusive and compared with the gateway clock on every HTTP request and every tool call, so it takes effect without a restart or a reload; a clock set back before the end allows access again
- after the end an HTTP request is refused with `401` and the text `host entry ended at <time>` or `caller key ended at <time>`, a tool call is refused with the same reason (or the stealth fake response when `stealth_mode` is on), and the audit record names the reason; the token value is never written
- a command running when the end arrives is stopped like at its time limit, with decision `CANCELLED` and reason `<reason>; command stopped` (or the stealth fake response when `stealth_mode` is on; that record carries `stealth_mode: true`)
- a warning record (`operation_class` `access_end_warning`, `decision` `SYSTEM`, actor `aegis-system`) is written once per start for each end at most 24 hours away, naming the host and the caller's `key:<12 hex>` label
- `api_keys` are optional for stdio mode
- `api_keys` are effectively required for HTTP transport access because HTTP start-up requires at least one configured token somewhere in the config set
- for HTTP transport, those configured values are expected to be sent as bearer tokens in the `Authorization` header on every request
- for HTTP transport, those configured values must not be reused across different host configs

Operator note:

- the practical host-config guide lives in [docs/config.md](../config.md)

## Tool Visibility Rules

For unauthenticated local stdio:

- all tools are visible

For authenticated HTTP transport (Streamable HTTP and SSE):

- Streamable HTTP endpoint path is `/mcp/<sanitized-host-alias>/http`
- legacy SSE endpoint paths are `/mcp/<sanitized-host-alias>/sse` and `/mcp/<sanitized-host-alias>/message`
- `tools/list` is filtered to the single allowed host for that endpoint/token pair
- dynamic profile endpoints still expose only that profile's tool, but the tool schema includes a required `host` argument
- authenticated requests are expected to use `Authorization: Bearer <token>`
- every Streamable HTTP request must carry the bearer token; the session ID adds no authority on its own
- `aegis_status` remains visible
- `aegis_status` only lists the host for that endpoint
- direct `tools/call` attempts against unauthorized hosts are blocked even if a client guesses a tool name

This means the auth model is not "security by hidden tool list." Visibility and execution are both enforced.

## Hot Reload Behavior

Watched directories:

- `configs/`
- `rules/`
- the rule request state directory (default `state/`)

Behavior:

- config changes trigger a full config rescan
- rule changes trigger a full rules reload
- a change to the rule request state file flushes queued operator decision records to the audit log; the gateway reads the state file fresh on each filing, so denial cooldowns apply without a restart
- host config updates refresh live config and replace the live MCP tool description and arguments
- adding a host registers its MCP tool without restarting Aegis
- removing a host deletes it from the in-memory registry and from the live MCP tool list
- adding, changing or removing a host sends `notifications/tools/list_changed` to connected sessions, and the server advertises `tools.listChanged`
- token-to-host mappings are rebuilt on every config sync
- host-endpoint routing is rebuilt on every config sync
- active SSE sessions pick up those token mapping changes on the next request
- active Streamable HTTP sessions pick up token changes on the next request because the bearer token is checked every time
- removing a host closes its SSE handlers and Streamable HTTP handlers, ending held listening streams

## Container and Deployment Model

Registry:

- `ghcr.io/nextgridit-team/aegis-ssh-mcp`

Operator quick-start expectation:

- the primary deployment path is Docker Compose
- operators should be able to deploy from the published GHCR image without building from source
- README quick start should stay copy-paste friendly and center on host-mounted config, rule, key, and cert paths

Compose behavior:

- pulls from GHCR instead of building locally
- defaults to `latest`
- checked-in example now defaults to HTTP with TLS disabled for easier local startup
- HTTPS remains available by uncommenting the TLS env vars and cert mount
- serves one host-scoped Streamable HTTP endpoint and the legacy SSE endpoints per config file on the same port
- mounts (read-only in the container):
  - `./configs` -> `/configs`
  - `./rules` -> `/rules`
  - `./keys` -> `/keys`
  - `./certs` -> `/certs` (commented out by default; see below)
- mounts writable: `./state` -> `/state` (rule request state shared with the operator's `requests` command)
- publishes the configured SSE port on the host loopback interface (`127.0.0.1`) only

Current compose env defaults:

- `AEGIS_TRANSPORT=sse`
- `AEGIS_CONFIGS_DIR=/configs`
- `AEGIS_RULES_DIR=/rules`
- `AEGIS_STATE_DIR=/state`
- `AEGIS_SSE_ADDR=:8443`
- `AEGIS_SSE_BASE_URL=http://localhost:8443`
- `AEGIS_SSE_BASE_PATH=/mcp`
- `AEGIS_SSE_DISABLE_TLS=true`
- `AEGIS_SSE_TLS_CERT_FILE` and `AEGIS_SSE_TLS_KEY_FILE` are commented out in the checked-in compose file
- `AEGIS_AUDIT_SYSLOG_ADDR` and `AEGIS_AUDIT_SYSLOG_CA_FILE` default to empty and `AEGIS_AUDIT_SYSLOG_PLAIN` defaults to `false` in the checked-in compose file
- the `/certs` mount is commented out in the checked-in compose file

Operator note:

- if you change the port, hostname, or both, update `AEGIS_SSE_BASE_URL` to match the externally reachable HTTPS address
- new clients should use `/mcp/<host-alias>/http` (Streamable HTTP, recommended) or `/mcp/<host-alias>/sse` (legacy SSE), never a shared `/mcp/sse` path
- browser clients sending an `Origin` header must have that origin in `AEGIS_SSE_ALLOWED_ORIGINS` (or match `AEGIS_SSE_BASE_URL`); non-browser clients need no Origin setting
- if you intentionally disable TLS, switch `AEGIS_SSE_BASE_URL` to `http://...` and treat that deployment as local-only or lab-only

## GitHub Actions Image Publishing

Workflows:

- `.github/workflows/docker-publish.yml` — the `verify` job runs on pull
  requests, the merge queue, pushes to `main`, tags and manual dispatch. It
  checks `gofmt`, runs `golangci-lint` with the checked-in `.golangci.yml`,
  runs `go vet`, the race tests and `govulncheck`, checks the compose file and
  builds and smoke-tests the image.
- `.github/workflows/fuzz.yml` — the `short` job runs the three Go fuzz targets
  for a fixed 60 seconds each on pull requests and the merge queue; the `long`
  job runs the same targets nightly and on manual dispatch, with the per-target
  time set by the `fuzztime` input. The `long` job refuses a `fuzztime` that is
  not a positive Go duration or exceeds 110 minutes, because three sequential
  runs must fit its 360-minute budget; the check runs before any fuzz step.
- `.github/workflows/vulnerability-scan.yml` — runs `govulncheck ./...` once a
  week on `main` and on manual dispatch.

Behavior:

- push to `main` publishes `latest`
- push a tag like `v1.2.3` publishes that version tag
- each publish also gets a `sha-...` tag
- pull requests build for validation without publishing

Important implementation detail:

- the Dockerfile builder image is aligned to Go 1.27 because `go.mod` requires 1.27
- both Dockerfile base images are pinned by digest (`golang:1.27-alpine@sha256:...`
  and `gcr.io/distroless/static-debian12:nonroot@sha256:...`); see
  [docs/operations.md](../operations.md) for how to renew them
- the build uses `TARGETOS` and `TARGETARCH` so multi-arch GHCR publishing produces correct binaries for `amd64` and `arm64`

## Security Notes

- commands are parsed before validation
- raw command strings are not executed directly
- a normalized shell-safe command is executed instead
- command validation occurs before any SSH connection attempt
- host-scoped bearer tokens and host-scoped endpoints gate tool visibility and tool execution for both Streamable HTTP and SSE sessions
- Streamable HTTP checks the bearer token on every request and binds each session to the host endpoint and caller token; a session ID alone gives no access
- the listener validates the `Origin` header against the configured allowlist plus the base URL origin and answers a refused origin `403 Forbidden`
- Streamable HTTP sessions, request bodies and listener waits are bounded (session cap, idle expiry, body size limit, header and idle timeouts)
- the `reason` argument is a claim by the agent: it never influences validation and is never sent to the host; the audit record stores at most 300 characters on one line as `agent_reason`, with host `redaction_patterns` applied when redaction is enabled
- Go fuzz targets cover `command.Parse`, the check of a parsed command against the bundled profiles, and the pipeline filters; pull requests run each for a fixed short time, and the nightly `Fuzz` workflow or a manual dispatch runs them longer
- the raw command and its arguments are not stored in the audit record by default; a host that sets `log_commands` opts in to one line of at most 2,000 characters as `command` (plus `target_host` for a dynamic profile), redacted on the complete text before cleaning or shortening, and warned at start and reload when no redaction patterns are active; command output is never stored
- `send_request_id` is off by default and sends only the call's random correlation ID as `AEGIS_REQ` through the SSH protocol's env request; the command text, the caller, the token and the agent reason never enter the environment, a value that is not a plain token is not offered, and a server refusal leaves the command running with `request_id_delivery: refused` in the audit record so a record never claims an acceptance the server did not give
- the optional syslog copy always verifies the receiver certificate, refuses plaintext to any non-loopback receiver, keeps the local record complete and written first, never blocks a command on a slow or missing receiver (bounded queue of 256) and does not offer a strict mode that refuses commands while the copy cannot be sent
- refused calls are recorded individually up to a budget of 10 records per caller actor and configured host alias in each one-minute window; further refusals for that pair are counted into summary records carrying `repeated` and no `correlation_id`, written when the held-back count reaches 1, 2, 4, 8 and so on, at a window end and when the server stops
- HTTP transport requests challenge with `WWW-Authenticate: Bearer ...` when the token is missing or invalid
- TLS can be disabled explicitly, but that mode is intended only for trusted local or lab environments
- an empty or malformed `host_key_fingerprint` is rejected; there is no insecure host-key fallback
- each host config bounds commands per caller key: `max_commands_per_minute` (default 30) counts attempts in a rolling minute and refused commands count, and `max_concurrent_commands` (default 4) counts running commands; check calls and rule request calls count toward the same limits, holding a running place only while that call runs; an attempt over a limit is refused at once with the limit name and the wait, which the audit record repeats, and the limit state is created only after the caller and host checks so unknown tokens and removed hosts cannot grow it
- TLS is required for the recommended deployment model

## Validation Performed In This Session

Completed:

- added HTTPS SSE transport support
- added bearer-token-based host access control for SSE
- changed SSE routing to one endpoint per host config
- changed bearer tokens to single-host scope
- added session-bound access behavior for SSE clients
- added config support for `api_keys`
- updated sample configs with `api_keys`
- updated docker compose for GHCR-based HTTPS SSE deployment
- added an opt-in no-TLS HTTP SSE mode
- updated README for the new operator flow
- added bundled `proxmox-readonly` and `proxmox-ops` rule profiles
- updated this tech spec for the new architecture

Verification:

- `gofmt -w internal/config/loader.go internal/config/loader_test.go internal/mcp/access.go internal/mcp/access_test.go internal/mcp/server.go internal/mcp/sse.go main.go`
- `go test ./...`
- `go build -buildvcs=false ./...`

Not performed here:

- a live HTTPS container run
- an end-to-end external SSE client handshake against a running container

### Streamable HTTP transport validation

Completed:

- added the per-host Streamable HTTP endpoint at `/mcp/<host-alias>/http`
- shared the bearer-token check, host scoping, TLS settings and Origin validation with SSE
- added session ownership binding, session cap, idle expiry, request body limit and listener timeouts
- added external HTTP tests for both transports: start, list, call, refused call, wrong key, other host key, ended session and cancelled command
- documented both transports, with Streamable HTTP recommended for new clients, and the browser Origin behaviour

Verification:

- `go test ./internal/mcp/ -count=1`
- `go test -race ./internal/mcp/ -count=1`
- `go test ./... -count=1`

## Maintenance Rules

When changing this project in future sessions:

1. Update this tech spec when architecture or deployment behavior changes.
2. Keep the README focused on deployers and operators.
3. Keep sample host configs in `configs/`.
4. Keep private keys and certificates out of git.
5. Re-run `go test ./...` and `go build -buildvcs=false ./...`.
6. Keep `docker-compose.yml` pointing at the GHCR image unless there is a deliberate release process change.
