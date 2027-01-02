# Finding a Command in the Server's Own Audit Log

The gateway's audit log records what was *asked for*. Only the target server can
record what *actually ran* on it. This page shows how to set up `auditd` on the
target so that commands Aegis runs leave a record there, and how to follow one
command across both logs.

It corrects one common expectation up front, because it changes how you search.

## What `auditd` records — and what it does not

Aegis sends the request ID to the server as the environment variable
`AEGIS_REQ` (see [`send_request_id`](config.md#send_request_id)). The kernel's
`execve` audit record captures the **argument vector** of the process being run —
the `a0`, `a1`, … fields — but **not the environment**.

So the request ID never appears in the server's `auditd` records. Searching the
audit log for a correlation ID finds nothing. Do not expect that link.

What an `execve` record does carry:

| Field | Meaning |
| :--- | :--- |
| `a0`, `a1`, `a2`, … (`EXECVE` record) | The command text. Aegis runs a command through the account's shell, so this is normally `<shell> -c "<command>"`. |
| `uid`, `auid` | The account that ran it. |
| `ses` | The login session, which ties every process to one SSH login. |
| timestamp | When the kernel ran it. |
| `exe`, `comm` | The executable that ran. |
| `key` | The rule key you tagged the rule with, for example `aegis_audit`. |

The way that works is therefore **account + login session + time window + command
text**. The gateway record gives you the UTC timestamp and the command; the server
record gives you the account, session and command arguments. You match them up.
You cannot match on the ID itself.

The command text is still a strong handle, because the command that was checked is
exactly the command that runs: the `a2` argument in the `execve` record is the text
the gateway validated. Match it against the `command` field (when `log_commands` is
on) or the `operation_class` in the gateway record. When `redaction_enabled` is on
with non-empty `redaction_patterns` — the pairing `docs/config.md` recommends with
`log_commands` — the `command` field is masked (`[REDACTED]`) where a pattern
matched, so an exact match against `a2` fails for those arguments; compare the
unredacted prefix instead, or fall back to `operation_class`.

## What the server needs

- A Linux kernel with the audit subsystem compiled in (`CONFIG_AUDIT`,
  `CONFIG_AUDITSYSCALL`) and exposed. Some kernels and containers do not expose it;
  see [What was tested here](#what-was-tested-here-and-what-was-not).
- The `auditd` user-space tools: `auditctl`, `ausearch`, `augenrules` and
  `aureport`. On Debian and Ubuntu these ship in the `auditd` package.
- Root (or `CAP_AUDIT_CONTROL`) to load rules and read `/var/log/audit`.

## The audit rule

Scope the rule to the account Aegis logs in as, not to every process on the server.
A rule on all processes records every `execve` on the machine and grows the log fast
for no benefit here.

Create `/etc/audit/rules.d/aegis.rules`:

```text
-a always,exit -F arch=b64 -S execve -F auid=1001 -k aegis_audit
```

Replace `1001` with the numeric UID of the SSH account — the `ssh_user` from the host
config; `id -u <user>` prints it. Field by field:

- `-a always,exit` — record the syscall on the way out, so a successful run and a
  failed one are both captured.
- `-F arch=b64` — the 64-bit syscall table. On a machine that also runs 32-bit
  binaries, add a matching `-F arch=b32` rule; the two tables number syscalls
  differently.
- `-S execve` — the syscall that starts a new program.
- `-F auid=1001` — scope to one account by login UID.
- `-k aegis_audit` — a key you can search by later.

**Login UID caveat.** `auid` is the login UID, which PAM sets when the SSH session
opens. If your SSH stack does not set the login UID — for example a minimal PAM
configuration — `auid` reads as `unset` (`4294967295`) and this rule will not match.
In that case scope by the process owner instead:

```text
-a always,exit -F arch=b64 -S execve -F uid=1001 -k aegis_audit
```

and search with `-ui 1001` rather than `-ul 1001`.

## How large the log can get, and how it is limited

One audited `execve` produces one event group: a `SYSCALL` record, an `EXECVE`
record, a `CWD` record and one `PATH` record per file argument. For a short command
such as `uptime` that is roughly 800 bytes of log (an estimate from the record
layout, in which a typical record line is about 150 bytes), so budget about a
kilobyte per command.

Because the rule is scoped to one account, the log grows only with that account's
executions, not with every process on the server. Aegis also bounds how fast commands
can arrive: `max_commands_per_minute` (default 30) caps one caller per host, so a
runaway loop cannot inflate the log without limit.

Disk use is bounded in `/etc/audit/auditd.conf`:

| Setting | Effect |
| :--- | :--- |
| `max_log_file` | Maximum size of one log file, in MiB. |
| `max_log_file_action rotate` | Rotate when that size is reached. |
| `num_logs` | Rotated files to keep; `0` or `1` means no rotation. Total cap ≈ `max_log_file × num_logs`. |
| `space_left` / `space_left_action` | Act when the filesystem runs low. |

A test host set `max_log_file = 8`, `num_logs = 5`, `max_log_file_action = ROTATE`,
which caps the audit log at about 40 MiB before the oldest file is dropped.

The kernel's audit backlog (`-b <n>` in the rules file, with `backlog_wait_time`)
buffers events while `auditd` is busy. If the backlog overflows, records are lost, so
size it for your busiest minute and watch the `lost` counter in `auditctl -s`.

## Loading the rules and checking they work

Merge every component rule file and load them into the kernel:

```bash
augenrules --load
```

`augenrules` concatenates the `*.rules` files in `/etc/audit/rules.d/` in natural sort
order (other files are ignored), strips comment and empty lines, and hoists the last
`-D`, `-b`, `-f` and `-e` directives. The merged result is written to
`/etc/audit/audit.rules`. To load a single file without merging the directory:

```bash
auditctl -R /etc/audit/rules.d/aegis.rules
```

Check that the rule is live:

```bash
auditctl -l    # list loaded rules; the aegis_audit rule should appear
auditctl -s    # status: enabled, backlog, lost; lost should stay at 0
```

Confirm it works: run any command the profile allows through Aegis — or, to exercise
the rule alone, run a harmless command as that account — then search the last ten
minutes:

```bash
ausearch -k aegis_audit -ts recent -i
```

`recent` means the last 10 minutes. You should see a `SYSCALL`/`EXECVE` group with
`key="aegis_audit"` and your command in the `a2` argument.

## Following one command across both logs

**1. Take the request ID from the answer.** Every host tool answer carries the call's
correlation ID in `structuredContent.correlation_id`, and, for protocol versions
before `2025-06-18`, as a `[request id: <id>]` line; a rule request answer uses
`[correlation id: <id>]` for that line instead, because its filed line already
names the request's own ID. Copy the 32-hex value.

**2. Find the record in the gateway log.**

```bash
docker compose logs aegis-ssh-mcp | grep -F '"correlation_id":"<id>"'
```

The record is one JSON line. Note from it:

- `timestamp` — UTC, RFC 3339 with nanoseconds, for example
  `2026-01-15T12:00:00.123456789Z`.
- `configured_host` — the host alias the call was served by.
- `operation_class` — the validated executable name, for example `uptime`.
- `command` — the normalized command text, present only when the host sets
  `"log_commands": true`. With `redaction_enabled` on and non-empty
  `redaction_patterns`, matching spans are masked as `[REDACTED]`; the field is
  also capped at 2,000 characters with a trailing ` ...[truncated]` marker, so
  compare its unredacted prefix rather than requiring an exact match against `a2`.
- `decision` — `PASS` for a command that ran.
- `exit_code` — present when the command exited non-zero.
- `request_id_delivery` — `accepted` or `refused` when the host sets
  `send_request_id`. This says whether the server took the `AEGIS_REQ` variable; it
  does not put the ID into the audit log.

**3. Convert the timestamp to the server's local time.** `ausearch` reads and prints
times in the **server's local time**, in the locale's date format (check it with
`date +%x`). The gateway record is UTC. Convert:

```bash
date -d '2026-01-15T12:00:00Z' +'%x %T'
```

On a test host in UTC−5 that prints `01/15/2026 07:00:00`. Use a window of a minute
or two around it to absorb clock skew between the gateway and the server.

**4. Find the processes on the server.**

```bash
ausearch -k aegis_audit -ul 1001 \
  -ts '01/15/2026' '06:59:00' -te '01/15/2026' '07:01:00' -i
```

`-ts` and `-te` take the date and the time as **two separate arguments**; a single
combined argument is rejected. `-ul 1001` matches the login UID; use `-ui 1001` if you
scoped the rule by `uid`. Add `--session <ses>` to isolate one SSH login.

In the output, find the event whose `EXECVE` argument (`a2`) is the command text you
expected and whose timestamp falls in the window. That is the server-side record of
the command. A captured event looks like this:

```text
type=EXECVE msg=audit(1768478400.456:456): argc=3 a0="bash" a1="-c" a2="uptime"
type=SYSCALL msg=audit(1768478400.456:456): arch=c000003e syscall=59 success=yes exit=0 \
  ... uid=1001 ... auid=1001 ses=42 comm="bash" exe="/usr/bin/bash" key="aegis_audit" res=success
```

**5. Confirm the match.** The `a2` argument should be the command text the gateway
checked (when `log_commands` is on) or its executable (`operation_class`); the account
and session confirm it ran as the Aegis user in an SSH login. With redaction on or a
command longer than 2,000 characters, match the unredacted prefix of the gateway's
`command` field or fall back to `operation_class`. `ausearch` exits `0` when it found
events and `1` when it found none, so the check can be scripted.

## What this does not prove

- **Log tampering.** `auditd` is not tamper-proof against root. Someone with
  administrator rights on the server can edit or delete `/var/log/audit`, stop
  `auditd`, or change the rules. This guide cannot prove the server-side record was not
  altered. The gateway's optional syslog copy exists so that control of the gateway
  machine alone cannot erase the gateway record (see
  [audit-forwarding.md](audit-forwarding.md)); there is no equivalent protection for the
  server's own log.
- **No shared identifier.** Because the request ID is not in the audit record, the link
  between the two logs is circumstantial: a matching time window, account and command
  text. Two commands by the same account within the same window are indistinguishable on
  the server side.
- **Intent and caller.** The server record shows a process ran; it does not show who
  asked for it or why. The caller (`actor`) and the agent's reason (`agent_reason`) live
  only in the gateway record.
- **Provenance.** `AEGIS_REQ` — and the command text — can be produced by anyone with
  access to the server, not only by Aegis. Matching a record is correlation, not
  authorization (see [`send_request_id`](config.md#send_request_id)).
- **Clock skew.** The time window assumes the gateway and server clocks are close. A
  skewed clock shifts events out of the window.

## Undoing everything

Remove the rule file, then rebuild and reload the merged rules:

```bash
rm /etc/audit/rules.d/aegis.rules
augenrules --load
```

Or delete the rule from the running kernel without touching the file set:

```bash
auditctl -d always,exit -F arch=b64 -S execve -F auid=1001 -k aegis_audit
```

`auditctl -l` should no longer list the rule. Existing records stay in
`/var/log/audit` until they rotate out or are removed; deleting them is a separate
decision. If you added `AcceptEnv AEGIS_REQ` to `sshd_config` only for this, that change
is independent and can be reverted on its own (see
[`send_request_id`](config.md#send_request_id)).

## What was tested here, and what was not

The commands in this guide were run on a throwaway system before being written down.
The kernel on that system does not expose the audit subsystem —
`/proc/sys/kernel/audit` does not exist, and `auditctl -s` fails with *Operation not
permitted* even inside a privileged container — so live `auditd` capture could not be
exercised.

Tested, with output in the pull request:

- `augenrules` merging `/etc/audit/rules.d/*.rules` into `/etc/audit/audit.rules`
  (sort order, comment stripping, directive hoisting).
- `ausearch` query syntax against an audit log in the real record format: `-k`,
  `-ul`/`-ui`, `--session`, the two-argument `-ts`/`-te` window, and `-ts recent`;
  exit codes `0` (match) and `1` (no match).
- The `aureport --key` summary.
- The gateway-side search `docker compose logs aegis-ssh-mcp | grep -F
  '"correlation_id":"<id>"'` capturing a record written to stderr.
- The UTC-to-local-time conversion used for the `-ts`/`-te` window, and the plain
  shell helpers `id -u <user>` and `date +%x`.

Not tested, because kernel audit was unavailable:

- Loading rules into a live kernel (`auditctl -R`, `augenrules --load`).
- Live capture of `execve` records, and the `auditctl -l` / `auditctl -s` output on a
  running `auditd`.
- Deleting the rule from the running kernel with `auditctl -d always,exit ...`.

The `rm` of the rule file in the undo section is an ordinary file deletion and needs
no audit subsystem.

The rule syntax, record format and query options above are taken from the installed
`audit.rules(7)`, `auditctl(8)`, `ausearch(8)`, `augenrules(8)`, `aureport(8)` and
`auditd.conf(5)` manual pages.
