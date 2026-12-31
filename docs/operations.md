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

After a release, verify the published digest with
`scripts/verify-image.sh ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:<digest>`.

## Install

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
   `rules` and `keys` read-only. Do not publish cleartext SSE beyond loopback;
   see [security.md](security.md#boundary-1-client-to-aegis-gateway).

4. Start and verify:

   ```bash
   AEGIS_IMAGE="$AEGIS_IMAGE" docker compose up -d
   docker compose logs --tail=50 aegis-ssh-mcp
   ```

   A healthy start logs `Registered N host tool(s)`, the loaded rule profiles,
   and the SSE listener address. For a stdio deployment, run the image with
   `-i` and send an MCP `initialize` request on stdin; `scripts/verify-image.sh`
   does that check.

5. Confirm the SSE endpoint is authenticating:

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8443/mcp/<alias>/sse
   # 401 without a bearer token
   ```

## Upgrade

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
   allowed, and each host keeps its own list.
2. Move the client to the new token and verify one call.
3. Remove the old token. The gateway re-validates the token against the live
   config on every SSE request, so the old token is rejected as soon as the
   watcher resyncs, including on sessions that were already open.
4. Audit records identify the caller as `key:<12 hex>` derived from the token;
   the actor label changes with the token, which is expected.

Host key pinning rotation is separate; see
[config.md#rotating-a-pinned-host-key](config.md#rotating-a-pinned-host-key).

## Compatibility notes

- **MCP protocol**: `2024-11-05`, tools capability. stdio is the default
  transport; SSE is opt-in with `AEGIS_TRANSPORT=sse`.
- **Config schema**: `max_output_bytes` is new and optional (default 65536,
  maximum 16777216). Existing config files load unchanged. `host_key_fingerprint`
  and `pinned_hosts` remain required as of the host-identity release.
- **Audit schema**: request records now carry `correlation_id`, `actor`,
  `configured_host`, `operation_class`, `decision` and `duration_ms`, and no
  longer carry `command_requested` or `output_summary`. Update log parsers
  before upgrading a deployment that reads those fields.
- **Image runtime**: distroless, non-root UID/GID `65532`; configs, rules and
  keys are bind-mounted read-only; the root filesystem is read-only with a
  small `/tmp` tmpfs.
- **Architecture**: multi-arch images for `linux/amd64` and `linux/arm64`.
- **Rollback**: digest-pinned rollback is supported for the image. Config
  rollback is a separate operation; see backup/restore above.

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
