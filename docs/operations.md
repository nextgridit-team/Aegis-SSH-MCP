# Operator Runbook: Install, Upgrade, Rollback

This runbook covers the packaged Aegis-SSH-MCP image. All commands run on the
Docker host; no command in this document reaches a managed host except through
Aegis itself.

## Prerequisites

| Item | Requirement |
| :--- | :--- |
| Docker Engine | 24 or newer, with the Compose v2 plugin (`docker compose`) |
| Platforms | `linux/amd64`, `linux/arm64` |
| Registry access | outbound HTTPS to `ghcr.io` |
| Managed hosts | reachable from the Docker host on their SSH port |
| Disk | configs, rules, keys and certs are small; the image is a distroless static binary |

Building from source additionally needs Go 1.27.x, because `go.mod` pins that
toolchain.

## Renewing pinned base images

Both `Dockerfile` base images are pinned by tag and digest: the Go builder
image (`golang:<major>.<minor>-alpine`) and the distroless runtime image
(`gcr.io/distroless/static-debian12:nonroot`). A tag alone can move, so renew
each digest deliberately.

1. Read the current multi-architecture digest for both images:

   ```bash
   docker buildx imagetools inspect golang:1.27-alpine | sed -n '/^Digest:/p'
   docker buildx imagetools inspect gcr.io/distroless/static-debian12:nonroot | sed -n '/^Digest:/p'
   ```

2. Copy each top-level `Digest:` value into the matching `FROM` line in the
   `Dockerfile`, replacing the existing `@sha256:...` suffix. If the Go minor
   version changes, update the `go.mod` Go directive, the `Dockerfile` tag and
   the README Go badge together; the repository tests check that they agree.

3. Run the checks and rebuild the image:

   ```bash
   go test ./...
   docker build --tag aegis-ssh-mcp:local .
   ```

After a release, verify the published digest and its signature with
`scripts/verify-image.sh ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:<digest>`
(see [Verifying a published image](#verifying-a-published-image)).

## One-line install

On Linux or macOS with Docker and Docker Compose v2:

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-SSH-MCP/main/install.sh | sh
```

The installer checks Docker, Compose, the port and the folder before changing
anything, and says in one sentence what is missing. It creates
`~/aegis-ssh-mcp` with `docker-compose.yml`, `compose.local.yaml`, the bundled
rule profiles, `configs/`, `keys/`, `state/` and `.env`. For the first host it asks for
the name, address, SSH port (default 22), SSH user and rule profile (default
`readonly-safe`). Because the script itself arrives on standard input, the
questions are read from the terminal.

It creates a dedicated Ed25519 key for this gateway and a random 64-character
hex bearer token. It never uses or copies a key from `~/.ssh`. The private key
is mode `0600`, `keys/`, `configs/` and `state/` are mode `0700`, configs are
mode `0600` and `.env` is mode `0600`. The generated `compose.local.yaml` runs the
container as your numeric user and group, so the container can read the `0600`
config and key through the read-only bind mounts and no permission is widened.
The image itself still uses its nonroot user `65532` in `Dockerfile`.

The script reads the host's key with `ssh-keyscan`, shows its SHA256
fingerprint and the command that prints the same value on the host console
(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), and continues only after
you confirm that they match. With `--fingerprint`, the supplied value is used
without a scan; without a terminal, `--fingerprint` is required because a
scanned key is never trusted on its own.

The gateway is published on `127.0.0.1:<port>` only. The installer starts it,
checks that the endpoint returns `401` without the bearer token and `200` with
it, and ends with the public key line to add on the host, the MCP client entry
with the URL and token, and one command that tests the first host. The token is
passed to `curl` through a temporary mode-`0600` configuration file, never in a
process argument list or a log.

### Installer options

| Option | Meaning |
| :--- | :--- |
| `--dir <folder>` | Install folder (default `~/aegis-ssh-mcp`). |
| `--version <tag>` | Image tag to install: `latest` (default) or a published tag such as `v1.2.3` or `sha-<commit>`. |
| `--file-ref <ref>` | Download `docker-compose.yml` and the bundled rule profiles from this branch, tag or commit instead of the ref that matches the image tag. The image still comes from `--version`. |
| `--port <port>` | Host port for MCP over HTTP (Streamable HTTP and SSE), published on `127.0.0.1` only (default `8443`). |
| `--host-name <name>` | Short host alias: 1 to 32 lowercase letters, digits or hyphens. |
| `--host <address>` | Hostname or IP address of the host. |
| `--ssh-port <port>` | SSH port on the host (default `22`). |
| `--ssh-user <user>` | SSH user on the host. |
| `--profile <name>` | Rule profile for the host (default `readonly-safe`). |
| `--fingerprint <SHA256:...>` | Pinned SHA256 host key fingerprint. Required without a terminal. |
| `--add-host` | Add another host to an existing installation, with its own key, token and config. |
| `--dry-run` | Show what would happen and change nothing. |
| `-h`, `--help` | Show all options. |

Answers and options are validated before they are written: aliases,
addresses, user names, ports and fingerprints must match their allowed forms,
rule profiles must exist in the release, and the JSON config is written from
those checked values. An answer is never passed to a shell command.

Non-interactive example:

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-SSH-MCP/main/install.sh | sh -s -- \
  --host-name web-01 --host 192.0.2.10 --ssh-port 22 --ssh-user ops \
  --profile readonly-safe --fingerprint SHA256:<fingerprint>
```

Without a terminal and without host options, the script prepares the folder
(Compose file, rule profiles, empty `configs/` and `keys/`, `.env`), starts
nothing and prints the next command to run with host details.

The installer downloads `docker-compose.yml` and every bundled rule profile
from the release matching the image tag, with retries for temporary server
errors and connection failures. Files are downloaded into a staging folder and
moved into place only after every download is complete and validated, so a
download that stops halfway runs nothing. A failed installation says how to
continue, and cleanup removes only temporary files and a folder this run
created.

`--file-ref <ref>` downloads those files from one branch, tag or commit
instead of the release matching the image tag, while the image still comes
from `--version`. It exists for installing a pre-release branch before its
files are on `main`. A run that downloads nothing refuses it: `--add-host`
uses the rule profiles already installed, and an installation pinned to an
image digest keeps its Compose file and rule profiles until `--version <tag>`
moves it to a published tag.

### Adding another host

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-SSH-MCP/main/install.sh | sh -s -- \
  --add-host --host-name db-01 --host 192.0.2.20 --ssh-user ops \
  --profile docker-readonly --fingerprint SHA256:<fingerprint>
```

Each host gets its own key, bearer token, config file, Streamable HTTP endpoint
`http://localhost:<port>/mcp/<alias>/http` and legacy SSE endpoint
`http://localhost:<port>/mcp/<alias>/sse`. Existing hosts, configs, keys and
tokens are kept.

## Manual install

1. Create the working tree and tighten permissions:

   ```bash
   mkdir -p aegis && cd aegis
   # copy docker-compose.yml, configs/, rules/, keys/ and certs/ from a release checkout
   chmod 700 configs keys
   chmod 600 configs/*.json keys/* 2>/dev/null || true
   chmod 644 certs/*.crt 2>/dev/null || true
   chmod 600 certs/*.key 2>/dev/null || true
   ```

2. Pick the image by digest, not by `latest`. Record the digest in the
   deployment record:

   ```bash
   export AEGIS_IMAGE='ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:<digest>'
   docker pull "$AEGIS_IMAGE"
   docker image inspect "$AEGIS_IMAGE" --format '{{range .RepoDigests}}{{println .}}{{end}}'
   ```

   `docker-compose.yml` reads `AEGIS_IMAGE`; a tag such as
   `:sha-<full-commit>` also works, but a digest cannot be retargeted.

3. Render and inspect the configuration before starting:

   ```bash
   AEGIS_IMAGE="$AEGIS_IMAGE" docker compose config | grep -E 'image:|host_ip|read_only'
   ```

   The shipped file publishes `127.0.0.1:8443` only and mounts `configs`,
   `rules` and `keys` read-only. Do not publish cleartext HTTP beyond loopback;
   see [security.md](security.md#boundary-1-client-to-aegis-gateway).

4. Start and verify:

   ```bash
   AEGIS_IMAGE="$AEGIS_IMAGE" docker compose up -d
   docker compose logs --tail=50 aegis-ssh-mcp
   ```

   A healthy start logs `Registered N host tool(s)`, the loaded rule profiles,
   and the HTTP listener address. For a stdio deployment, run the image with
   `-i` and send an MCP `initialize` request on stdin; `scripts/verify-image.sh`
   does that check.

5. Confirm the HTTP endpoint is authenticating:

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8443/mcp/<alias>/http
   # 401 without a bearer token (the SSE path /mcp/<alias>/sse returns 401 too)
   ```

## Checking hosts and rule profiles

After an installation or a change, one read-only command checks the configured
hosts and points out rule profiles that are too loose. It changes no file,
opens no new port and is not exposed to agents through MCP. Inside the
published distroless image (which has no shell) invoke the binary directly:

```bash
docker exec aegis-ssh-mcp /usr/local/bin/aegis-ssh-mcp check
docker exec aegis-ssh-mcp /usr/local/bin/aegis-ssh-mcp check --host web-01
docker exec aegis-ssh-mcp /usr/local/bin/aegis-ssh-mcp check --json
```

From a source checkout use `go run . check` with the same options. `--host`
limits the run to one configured host alias (or config file name), and `--json`
writes the report as JSON on stdout for scripts.

For each configured host (and each pinned target of a dynamic profile) it
checks: settings valid, host name resolves, SSH port reachable, host key
matches the pinned fingerprint, sign-in with the configured key or password
works, and the rule profile is found and valid. It opens the connection,
authenticates and closes it without opening a session or running any command.
A changed or unknown host key is reported with the presented and pinned
fingerprints and is never accepted or saved; no credential is sent after a
mismatch. Each failed line says in plain words what is wrong and what to do.

It also reports each rule profile in use with its loose-rule findings: the
rule, the reason and a tighter example. The checks and the optional
`lint_exceptions` entry are described in [docs/rules.md](rules.md#loose-rule-checks);
the bundled profiles carry a recorded reason wherever one is accepted, in a
`.lint-exceptions` sidecar beside the profile. At
startup the gateway logs one short line with the number of loose-rule warnings
and the command name; findings never stop it from starting.

Every host has its own time limit (`timeout_seconds` from its config), hosts
are checked at the same time with a limit of four, and an unreachable or slow
host does not stop the others. Exit codes: `0` fine, `1` something to look at
(the report lists it), `2` the check could not run (missing directory, bad
option or invalid audit-log setting). Because the report names hosts,
addresses and rule patterns, treat its output as internal documentation; it
never contains bearer tokens, passwords, key material or private key paths.
The check can run beside a running gateway without disturbing it, and each
host it probes adds one audit record with actor `aegis-system`,
`operation_class` `host_check`, `check` `true`, the host alias in
`configured_host` and decision `PASS` or `FAIL`.

## First start from container settings

Some containers, such as the Unraid template in [docs/unraid.md](unraid.md), cannot run `install.sh`. Setting `AEGIS_SETUP=true` makes the gateway create the first host before it loads its configuration. It is off by default, so existing installations and the Compose file are unchanged.

| Setting | Meaning |
| :--- | :--- |
| `AEGIS_SETUP` | `true` turns first-start setup on (default: off). |
| `AEGIS_SETUP_HOST_NAME` | Alias for the first host: 1 to 32 lowercase letters, digits or hyphens. |
| `AEGIS_SETUP_HOST_ADDRESS` | Hostname or IP address of the first SSH host. No default. |
| `AEGIS_SETUP_SSH_PORT` | SSH port on the first host (default `22`). |
| `AEGIS_SETUP_SSH_USER` | SSH user on the first host. |
| `AEGIS_SETUP_HOST_FINGERPRINT` | Pinned `SHA256:...` host key fingerprint. No default; the all-zero placeholder is refused. |
| `AEGIS_SETUP_PROFILE` | Rule profile for the first host (default `readonly-safe`); it must exist in the rules directory. |
| `AEGIS_KEYS_DIR` | Directory for generated SSH keys; default is the `keys` directory beside `AEGIS_CONFIGS_DIR`. |
| `AEGIS_SSE_BASE_URL` | Client address; required when a certificate is generated (TLS enabled, both certificate paths set, both files missing), where it must be an `https://` address and names the certificate. |
| `AEGIS_SSE_TLS_CERT_FILE`, `AEGIS_SSE_TLS_KEY_FILE` | Paths the SSE listener uses; when both are missing, a self-signed pair is generated there. |

On a start where `configs/<host-name>.json` does not exist, it creates the config (mode `0600`, with a new random 64-character hex bearer token), an Ed25519 key pair `keys/<host-name>_ed25519` and `keys/<host-name>_ed25519.pub` (mode `0600`) and, when TLS is enabled and both certificate files are missing, a self-signed certificate and key (certificate `0644`, key `0600`; valid for ten years for `localhost`, `127.0.0.1`, `::1` and the `AEGIS_SSE_BASE_URL` host). Directories are created `0700`. Files belong to the user the container runs as (`65532` in the image, `99:100` under the Unraid template).

Existing files are never replaced: when the host config exists the host step does nothing, and a key or certificate file that exists without its partner stops startup with a message instead of being overwritten. A missing or invalid setting stops startup with a message naming the setting and creates nothing. The log lists the created file paths only; the token and key material are never written to the log. Read the token from `configs/<host-name>.json` in the configs directory and the public key from `keys/<host-name>_ed25519.pub`.

## Deciding pending rule requests

When an agent files a rule request for a command refused only by the host's
allow list (`aegis_request_<alias>`), the request waits in the shared rule
request state file. The operator decides it with the gateway's own `requests`
command, run where the operator already controls the gateway's files. The
command reads no network input and opens no listener: approval authority stays
with the same person who can edit a rule profile by hand.

### State directory

The gateway and the command share one state file, `rule-requests.state`, in the
rule request state directory:

- `AEGIS_STATE_DIR` overrides the directory;
- otherwise it is the `state` directory beside `AEGIS_CONFIGS_DIR` (`/state`
  beside `/configs` in the container, `state` beside `./configs` in a checkout).

The directory is created `0700` and the state file `0600`; it holds the
requested commands and rules, so keep it as private as `configs/`. The shipped
Compose file mounts `./state` at `/state`, the one writable mount. The
installer creates that folder `0700` on new installs and updates. If the
directory cannot be written, the gateway logs a warning at start, keeps
pending requests in memory only and the operator command cannot see them;
mount a writable state directory to use the flow.

Every state change takes an exclusive lock on a sibling
`rule-requests.state.lock` file so the gateway and the command never overwrite
each other. The wait for that lock is bounded at 5 seconds: when another
process holds it longer than that (a wedged command or a stale lock on a slow
mount), the operation is refused instead of blocking. A filing answers
`AEGIS BLOCKED - the rule request could not be stored; no request was filed`,
the operator command exits `1` naming the held lock, and nothing is stored or
changed.

### List pending requests

On a checkout with Go 1.27 or newer:

```sh
go run . requests list
```

With the published image, mounted with the same directories (the running
gateway mounts `rules` read-only, so the one-shot command needs its own
writable mount to approve):

```sh
docker run --rm \
  -v "$PWD/configs:/configs:ro" \
  -v "$PWD/rules:/rules" \
  -v "$PWD/state:/state" \
  -e AEGIS_CONFIGS_DIR=/configs -e AEGIS_RULES_DIR=/rules -e AEGIS_STATE_DIR=/state \
  ghcr.io/nextgridit-team/aegis-ssh-mcp:latest requests list
```

The list prints each pending request's ID, host (and target host for a dynamic
profile), the normalized command that triggered it, the derived anchored rule
and the filing time. Active denial cooldowns are listed below it. Stored
command and rule text is escaped for the terminal: every rune with no visible
glyph (control characters, format characters, default-ignorable code points,
blank fillers and a combining mark with no base character to attach to) prints
as a `\uXXXX` or `\UXXXXXXXX` escape, so an invisible character cannot disguise
what the stored command contains.

### Approve a request

```sh
aegis-ssh-mcp requests approve <request-id>
```

The command checks the rule and the whole rules directory with the same strict
loader the gateway uses, then prints a confirmation:

- the request, host, command, derived rule and the rule profile file to edit;
- **what the rule allows**: the requested command and any neighbouring commands
  (an extra operand, an unknown option, `--help`, a shortened command or a
  replaced last argument) the rule now admits;
- **nearest commands the rule still refuses**. When none of the checked
  neighbours is refused, the confirmation says the rule is broader than the
  request, so a broader rule is a visible decision.

Type `y` to write the rule, or pass `--yes` to skip the prompt. To edit the
rule before approving, pass `--rule '<pattern>'` (for example
`--rule '^df(\s+-h)?$'`): the edited pattern replaces the derived rule, must
start with `^` and end with an unescaped `$`, must compile, must allow the
requested command and must not already be in the profile. A rule that does not
parse or is not anchored at both ends fails the approval and nothing is
written. An approval also refuses to add a rule when the command is already
allowed by a later manual edit of the profile; deny the stale request to remove
it.

An approval writes the pattern into the host's rule profile `whitelist_regex`
array, replacing the file atomically. The write happens only while the profile
still holds the content the confirmation was shown for: if another approval or
a manual edit changed the profile meanwhile, the approval refuses, writes and
records nothing, tells you to run the command again, and the request stays
pending. The gateway's existing rule watcher
reloads the profile without a restart, and a failed reload keeps the previously
active profiles. The decision is then recorded for the gateway's audit log; a
decision made while the gateway is stopped is written at its next start.

### Deny a request

```sh
aegis-ssh-mcp requests deny <request-id>
```

A denial removes the pending request and remembers the denied command shape for
that host for 24 hours. Filing the same shape again on that host during the
cooldown is refused (`AEGIS BLOCKED - a rule request for this command was
denied and cannot be filed again until the denial cooldown ends`) and adds no
request. Other commands, other hosts and, for a dynamic profile, other target
hosts are unaffected. Denials live in the same state file, so the running
gateway applies them without a restart: it reads the state file on each filing,
and a state file that cannot be parsed refuses new filings instead of starting
empty. Expired denials are pruned.

### Audit records

The gateway writes one audit record for each approval and denial, linked to the
filed request's record by `request_id`:

- `actor` is `operator:<name>`, the local account that ran the command;
- `operation_class` is `rule_request_approval` or `rule_request_denial`;
- `decision` is `PASS` for an approval and `FAIL` for a denial;
- `rule_decision` is `approved` or `denied`;
- `request_id`, `configured_host`, `target_host` (dynamic profile),
  `requested_command` and `derived_rule` repeat the request's values;
- on an approval that edited the rule, `approved_rule` holds the rule that was
  written.

Decision records wait in the state file until the gateway writes them, so a
decision made while the gateway is stopped is recorded at its next start; the
running gateway writes them when the state file changes.

### Undo an approval

An approval is an ordinary rule in the host's rule profile. To undo it, remove
the pattern from the profile's `whitelist_regex` array and save the file; the
gateway reloads the profile without a restart. Confirm the rule is gone by
checking the command through `aegis_check_<alias>`. The audit records of the
approval and of later calls stay in the audit log.

The bundled Unraid template keeps rule profiles inside the read-only image, so
`deny` works there but `approve` needs a writable rules directory: point
`AEGIS_RULES_DIR` at a folder in appdata holding the profiles you use.

### Exit codes

- `0` the command completed (listed, approved or denied);
- `1` the command did not complete (unknown request, refused rule, declined
  confirmation, state or profile problem);
- `2` usage error.

## Upgrade

### With the installer

Run the one-line installer again, or with `--dir <folder>` if you used another
folder. It downloads the Compose file and rule profiles for the selected image
tag, replaces unmodified rule profiles and keeps configs, keys, tokens and rule
profiles you changed (it says which changed profiles it kept). It then pulls
the image and restarts the gateway. Use `--version <tag>` to move to a specific
published tag; without `--version` the existing tag in `.env` is pulled again.

An `AEGIS_IMAGE` pinned to a digest (`ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:...`)
freezes the installation. A rerun keeps the pinned image, `rules/`,
`.rules.sha256` and `docker-compose.yml` unchanged, downloads nothing from
`main`, and only pulls the pinned image and restarts the gateway; the script
says when it keeps the pin. Pass `--version <tag>` to move to a published tag:
that run downloads the Compose file and rule profiles for the tag again.

If the `AEGIS_IMAGE` value in `.env` is not a tag or a valid digest for this
image (a mistyped digest, another image name or a missing value), the script
prints a warning naming the value and continues with `latest`.

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-SSH-MCP/main/install.sh | sh
```

If the download of an image fails, nothing is lost: the message prints the
`docker compose pull && docker compose up -d` command to continue. If you want
to pin a digest, edit `AEGIS_IMAGE` in `.env` as described below and run the
manual upgrade steps; a later installer run keeps that digest, the installed
rule profiles and the Compose file.

### Manual upgrade

1. Record the running digest: `docker image inspect "$AEGIS_IMAGE" --format '{{index .RepoDigests 0}}'`.
2. Read the release notes for config or audit-schema changes. New optional
   fields keep their defaults, but log consumers must be checked when the audit
   schema changes.
3. Set `AEGIS_IMAGE` to the new digest, then:

   ```bash
   docker compose pull
   docker compose up -d
   docker compose logs --tail=50 aegis-ssh-mcp
   ```

4. Repeat the install verification: `initialize` smoke test, 401 without a
   token, and one approved read-only command against a managed host.

## Digest-pinned rollback

1. Set `AEGIS_IMAGE` to the previously recorded digest.
2. `docker compose pull && docker compose up -d`.
3. Verify the digest actually in use:

   ```bash
   docker image inspect "$AEGIS_IMAGE" --format '{{index .RepoDigests 0}}'
   docker compose config | grep 'image:'
   ```

4. Re-run the install verification steps. Keep the previous config tree until
   the rollback is confirmed; a schema change that requires new config fields
   is not rollback-safe by itself.

## Configuration backup and restore

Back up the three inputs together; restoring one without the others can leave a
host pointing at a key that no longer exists.

```bash
backup_dir="aegis-backup-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 700 "$backup_dir"
tar -C aegis -czf "$backup_dir/aegis-state.tgz" configs rules keys
chmod 600 "$backup_dir/aegis-state.tgz"
sha256sum "$backup_dir/aegis-state.tgz" > "$backup_dir/aegis-state.tgz.sha256"
```

Restore:

```bash
docker compose down
sha256sum -c aegis-state.tgz.sha256
tar -C aegis -xzf aegis-state.tgz
chmod 700 aegis/configs aegis/keys
chmod 600 aegis/configs/*.json aegis/keys/* 2>/dev/null || true
docker compose up -d
```

The archive contains bearer tokens and SSH private keys; store it with the same
care as the live `keys/` directory and never commit it.

## Credential rotation

### SSH host key (client-facing)

Rotate the key pair and the container's `key_path` together. If the target host
also pins the client key, add the new public key on the target before switching
the config, then remove the old one after verification.

1. Generate a new key on the Docker host; keep it `0600`.
2. Authorize the new public key on the target host.
3. Update `key_path` in the host config (or copy the new key over the existing
   path). The file watcher reloads configs, so no restart is required; a
   restart also works and is easier to observe in the logs.
4. Run one approved read-only command and confirm it succeeds.
5. Remove the old public key from the target and delete the old private key.

### Caller bearer token

1. Add the new token to `api_keys` in the host config. Multiple tokens are
   allowed, and each host keeps its own list. A token can carry its own
   `ends_at` date and time with a time zone, and the host config can carry
   `ends_at` for the host entry, so the access ends by itself without a later
   edit; see [config.md#access-ends](config.md#access-ends).
2. Move the client to the new token and verify one call.
3. Remove the old token. The gateway re-validates the token against the live
   config on every HTTP request, so the old token is rejected as soon as the
   watcher resyncs, including on sessions that were already open.
4. Audit records identify the caller as `key:<12 hex>` derived from the token;
   the actor label changes with the token, which is expected.

Host key pinning rotation is separate; see
[config.md#rotating-a-pinned-host-key](config.md#rotating-a-pinned-host-key).

## Removing

The installer creates only the folder you chose (default `~/aegis-ssh-mcp`) and
one Docker container. It does not add system services or files outside that
folder.

1. Stop and remove the container and its network:

   ```bash
   cd ~/aegis-ssh-mcp
   docker compose down
   ```

2. Back up anything you want to keep. `configs/` holds bearer tokens and
   `keys/` holds SSH private keys; if you do not need them, remove the folder:

   ```bash
   rm -rf ~/aegis-ssh-mcp
   ```

3. On each managed host, remove the gateway's public key from the SSH user's
   `~/.ssh/authorized_keys`. Optionally remove the pulled image with
   `docker image rm ghcr.io/nextgridit-team/aegis-ssh-mcp:<tag>`.

`docker compose down` removes the container named `aegis-ssh-mcp`; it does not
remove bind-mounted configs, keys or rules.

## Audit log copy to a syslog receiver

The gateway can send a copy of every audit record to a syslog receiver (RFC
5424) over TLS. It is off by default; add the optional settings to `.env` and
recreate the container:

```sh
AEGIS_AUDIT_SYSLOG_ADDR=logserver.example.com:6514
AEGIS_AUDIT_SYSLOG_CA_FILE=/certs/audit-ca.crt
```

The receiver certificate is always verified and plain TCP is allowed only to a
receiver on the same machine. The local log stays complete and is written
first; a slow or unavailable receiver does not block commands, and the lost
count is reported when it is reachable again. Existing `.env` files need no
change. See [docs/audit-forwarding.md](audit-forwarding.md) for the settings,
the strict-mode decision and an rsyslog example.

## Compatibility notes

- **MCP protocol**: `initialize` negotiates the protocol version with the MCP
  SDK default. A requested version that is a known legacy revision
  (`2024-11-05`, `2025-03-26`, `2025-06-18` or `2025-11-25`) is echoed back.
  An unknown, newer or modern (`2026-07-28` or later) requested version is
  answered with the newest legacy revision, `2025-11-25`. A request that omits
  `protocolVersion` is answered with `2025-03-26`. The gateway does not cap
  negotiation below the SDK. Tools capability is advertised with
  `tools.listChanged: true`. stdio is the default transport; HTTP serving is
  opt-in with `AEGIS_TRANSPORT=sse`, which serves Streamable HTTP and legacy
  SSE on the same listener.
- **Streamable HTTP endpoint**: each host config now exposes
  `/mcp/<alias>/http` beside `/mcp/<alias>/sse` and `/mcp/<alias>/message`,
  using the same bearer token and TLS settings. It is the recommended endpoint
  for new clients. SSE paths, settings and client examples keep working
  unchanged. Streamable HTTP requires the bearer token on every request, binds
  each session to the host alias and caller token, caps concurrent sessions at
  `64` per host endpoint, expires idle sessions after `30` minutes, limits POST
  bodies to `1 MiB`, and rejects oversized/unknown/ended sessions with `413` or
  `404`. A closed connection still cancels the running command.
- **Origin header check**: every request carrying an `Origin` header must name
  the `AEGIS_SSE_BASE_URL` origin or an entry of the new optional
  `AEGIS_SSE_ALLOWED_ORIGINS` setting (comma-separated); other, malformed or
  `null` origins receive `403 Forbidden`. Browser clients that worked with the
  previous wildcard CORS headers must add their origin to
  `AEGIS_SSE_ALLOWED_ORIGINS`. Non-browser clients send no `Origin` header and
  are unaffected.
- **Listener timeouts**: request headers are read within `10s` and idle
  keep-alive connections are closed after `120s`; held HTTP/SSE streams are not
  idle connections.
- **MCP tool metadata**: `tools/list` sends an `annotations` object on every
  tool and `required` on every input schema. `aegis_status` and each host's
  check tool `aegis_check_<alias>` are marked read-only (`readOnlyHint: true`,
  `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`);
  host command tools are marked `readOnlyHint: false`, `destructiveHint: true`,
  `idempotentHint: false`, `openWorldHint: true`; each host's rule request tool
  `aegis_request_<alias>` (offered only when the host does not enable
  `stealth_mode`) is marked `readOnlyHint: false`, `destructiveHint: false`,
  `idempotentHint: true`, `openWorldHint: false`. Each non-stealth host config
  now exposes this additional tool; existing callers keep working. Clients that
  compare raw tool metadata should expect those fields.
- **Legacy SSE message responses**: POSTs to the host-scoped message endpoint return
  `202 Accepted` with an empty body, and the JSON-RPC response arrives as an
  SSE `message` event on the open stream. Clients must read responses from the
  stream rather than the POST body.
- **SSE Host header check**: a request that arrives over a loopback connection
  must present a loopback `Host` header (`localhost`, `127.0.0.1` or `[::1]`,
  with or without a port). Any other `Host` header is answered
  `403 Forbidden`. The shipped Compose file publishes the port on
  `127.0.0.1`, so a reverse proxy on the same host that forwards the client's
  original `Host` header is refused: configure it to rewrite `Host` to
  `localhost` (or the loopback address it dials). Requests arriving on a
  non-loopback address are not checked by this default, and no allowed-hosts
  list is configured.
- **Config schema**: `max_output_bytes` is new and optional (default 65536,
  maximum 16777216), and `send_request_id` is optional with default `false`
  (offering the call's correlation ID to the server as the `AEGIS_REQ`
  environment variable; the server must allow it with `AcceptEnv AEGIS_REQ`).
  Existing config files load unchanged. `host_key_fingerprint`
  and `pinned_hosts` remain required as of the host-identity release.
- **Rule request state and operator command**: pending rule requests and denial
  cooldowns are now kept in `rule-requests.state` in a state directory
  (`AEGIS_STATE_DIR`, default the `state` directory beside
  `AEGIS_CONFIGS_DIR`), shared with the new
  `aegis-ssh-mcp requests list|approve|deny` command. The shipped Compose file
  mounts `./state` at `/state`; an existing installation that updates only the
  image keeps working with pending requests in memory only and a warning in
  the log until the folder is mounted. Denials block a repeated request for
  the same command shape on the same host for 24 hours. Approval and denial
  add audit records with actor `operator:<name>` and the fields
  `rule_decision`, `approved_rule` (edited approvals only), `request_id`,
  `requested_command` and `derived_rule`; existing parsers ignore the new
  fields. See [Deciding pending rule requests](#deciding-pending-rule-requests).
- **Command limits on update**: the gateway now bounds commands per host and
  caller key. `max_commands_per_minute` (default 30) and
  `max_concurrent_commands` (default 4) are new optional fields, so an existing
  host file loads unchanged and takes the defaults. What changes on update is
  that a caller sending more than 30 commands a minute, or running more than 4
  commands at the same time, for one host is refused until the minute window or
  the running command frees. A check call and a rule request call count toward
  the same limits as a command call, holding a running place only while that
  call runs. The refusal names the limit and the wait, and is recorded in the
  audit log. Raise the two settings in that host's file for automation that
  legitimately sends more; the change applies on reload without a restart.
- **MCP tool answers**: every host tool answer now carries
  `structuredContent.correlation_id` with the audit record's
  `correlation_id`, and a client on a protocol version before `2025-06-18`
  also gets a `[request id: <id>]` line at the end of the answer text; a rule
  request answer gets `[correlation id: <id>]` for that line instead, because
  its filed line already names the request's own ID. Clients
  that do not know the field ignore it, so existing callers keep working.
- **Audit schema**: request records now carry `correlation_id`, `actor`,
  `configured_host`, `operation_class`, `decision` and `duration_ms`, and no
  longer carry `command_requested` or `output_summary`. A record for a command
  check from `aegis_check_<alias>` also carries `"check": true`; records for
  real command calls are unchanged and omit the field. The PASS record of an
  executed command for a host that sets `send_request_id` also carries
  `request_id_delivery` (`accepted` or `refused`); records for other calls omit
  the field. Refused calls are now recorded individually up to a small budget
  per caller and configured host in each one-minute window; further refused
  calls in that window are counted into summary records carrying `repeated`
  and no `correlation_id`, with the reason
  `refused calls counted without an individual record`. Parsers that count
  refused calls should add the `repeated` value of a summary record and accept
  a record without `correlation_id`. Rule request records (from
  `aegis_request_<alias>`) add optional fields `rule_request`, `request_id`,
  `requested_command` and `derived_rule`, and are always written in full; a
  filed rule request record from a dynamic profile also carries `target_host`
  whether or not `log_commands` is enabled. They do not affect parsers that
  ignore unknown fields. Update log parsers before upgrading a deployment that
  reads those fields.
- **Image runtime**: distroless, non-root UID/GID `65532`; configs, rules and
  keys are bind-mounted read-only; the root filesystem is read-only with a
  small `/tmp` tmpfs.
- **Architecture**: multi-arch images for `linux/amd64` and `linux/arm64`.
- **Rollback**: digest-pinned rollback is supported for the image. Config
  rollback is a separate operation; see backup/restore above.

## Version of a running gateway

The gateway reports one build version in three places, and they always agree:

- the start banner on stderr,
- the `serverInfo.version` field of the MCP `initialize` reply,
- the first line of the `aegis_status` tool answer.

Published images carry the version of the commit or tag they were built from:
`sha-<full-commit>` for `main` images and the tag name (for example `v1.1.0`)
for release images. A binary built from source with a plain `go build` reports
`dev`.

To read the version of a running container, send one `initialize` request over
stdio; the reply carries the version:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"version-check","version":"1"}}}' \
  | docker run --rm -i --network none "$AEGIS_IMAGE" \
  | grep -o '"serverInfo":{"name":"[^"]*","version":"[^"]*"'
```

The start banner prints the same value on stderr when the container starts.
`scripts/verify-image.sh` also performs this check for a digest-pinned
reference.

## Verifying a published image

Each published image is signed keylessly with Sigstore by the `Container images`
workflow, by digest, for both `linux/amd64` and `linux/arm64`, with no stored
signing key. An SPDX JSON contents list (SBOM) and a SLSA provenance
attestation are attached to the same digest.

With `cosign` installed (v3.1.3 or newer), one command checks the signature,
both attestations, the digest and the MCP `initialize` reply:

```bash
scripts/verify-image.sh ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:<digest>
```

The command checks the exact workflow identity
`https://github.com/nextgridit-team/Aegis-SSH-MCP/.github/workflows/docker-publish.yml@refs/heads/main`
for `latest`, `sha-<commit>` and digest references, and
`...@refs/tags/<tag>` for a tag reference. Pass the ref as a second argument
(for example `refs/tags/v1.2.3`) when verifying a digest published by a tag.
Without `cosign` the script stops and says the signature was not verified; it
never reports a pass it did not check.

The installer runs the same signature check after pulling the image when
`cosign` is in `PATH` and stops before starting the gateway if the check fails.
When `cosign` is not installed it says plainly that the signature was not
checked, and the installation continues.

## Published tags and recorded digests

`main` publishes `sha-<full-commit>` and `latest`; version tags (`v*` and
numeric tags) also publish their tag name. Prefer the commit tag or digest.

| Commit | Image digest | Verified |
| :--- | :--- | :--- |
| `8546e86` | `sha256:5f6e91a43947de8994044edd5370744e225554f6cc74fed37053cc29629a7ebd` | pull + stdio tool call + SSE tool call + token revocation + backup/restore |
| `8088bd2` | `sha256:60b517e5c44d6d1651568aae25aac0207ebb3c2e6d964c500726a353634a2941` | pull + stdio tool call + digest-pinned rollback, then forward to `8546e86` |

Verify any entry with:

```bash
scripts/verify-image.sh ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:<digest>
```

Entries published before image signing was added do not carry a signature;
the script reports the missing signature instead of passing.
