# Aegis-SSH-MCP on Unraid

> **Not tested on a real Unraid server yet.** The template and these steps have been checked against Docker and a throwaway SSH server, not on Unraid itself. Treat this as a beta guide and report anything that differs at [the Aegis-SSH-MCP issue tracker](https://github.com/nextgridit-team/Aegis-SSH-MCP/issues). The Community Apps template is marked as beta until someone has followed this guide on a real Unraid server.

Aegis-SSH-MCP gives an AI agent a limited way to run approved commands on a Linux host over SSH. It has **no web page**. You install it from Community Apps, fill in a few fields, and connect your MCP client to one HTTPS address with a bearer token.

The container does one small setup step on its first start: it creates the host config, a random bearer token, a dedicated SSH key and a self-signed TLS certificate in its appdata folder. Existing files are never replaced on a later start, and the logs name the files but never show the token or the key. You do two things by hand: add the generated public key to your SSH host, and read the token from the appdata folder.

## What you need

- Unraid with Docker and Community Applications.
- A Linux host that the Unraid server can reach over SSH, and an SSH user on it (for example `ops`).
- That host's SSH host key fingerprint, read on the host console:

  ```sh
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
  ```

  It looks like `SHA256:...`. Aegis refuses to connect without it and never trusts an unknown host key.
- The address your MCP client will use to reach the Unraid server, for example `https://192.0.2.10:8443`.

## 1. Install

In **Apps**, search for `aegis-ssh-mcp` and click **Install**. Fill in these fields:

| Setting | Value |
| --- | --- |
| Host name | A short name for the first host, for example `web-01`. Lowercase letters, digits and hyphens only. It becomes the tool name `aegis_ssh_web-01` and the endpoint `/mcp/web-01/sse`. |
| Host address | Hostname or IP address of your first SSH host, for example `192.0.2.10`. |
| SSH user | The SSH user on that host, for example `ops`. |
| SSH port | `22`, or the SSH port of that host. |
| Host key fingerprint | The `SHA256:...` value you read on the host console. |
| Rule profile | `readonly-safe` (the default) only runs read-only commands. Other bundled profiles such as `debian-ops` allow more; see [Rule profiles](rules.md). |
| Client address | `https://192.0.2.10:8443`, using your Unraid server's LAN address and the MCP port. The certificate made at first start covers this name. |
| MCP port | `8443`, or another free port. Keep it inside your home network. |
| Appdata | Leave the default `/mnt/user/appdata/aegis-ssh-mcp`. |

No field has a default host, token or key fingerprint. If a required field is empty or malformed, the container stops at start with a message naming the setting and creates nothing.

Click **Apply** and wait until the container shows as started. The template already runs the container as Unraid's usual user (99:100), with a read-only root file system, no extra capabilities and no privileged mode. The image itself runs as 65532; the template overrides that to 99:100 so the container can write its appdata folder. The files it creates are owned by 99:100 and only that user can read them.

## 2. Read the token and authorise the public key

On first start Aegis creates these files in `/mnt/user/appdata/aegis-ssh-mcp`:

- `configs/<host-name>.json` (mode 0600) holds the host settings and the bearer token in `api_keys`.
- `keys/<host-name>_ed25519` (mode 0600) and `keys/<host-name>_ed25519.pub` (mode 0600) are the SSH key pair.
- `certs/tls.crt` (mode 0644) and `certs/tls.key` (mode 0600) are the self-signed certificate and its private key.
- `state/rule-requests.state` (mode 0600) is created when the first rule request is filed; it holds pending rule requests and denial cooldowns shared with the operator's `requests` command (see [Deciding pending rule requests in the operator runbook](operations.md#deciding-pending-rule-requests)).

The bundled rule profiles live inside the read-only image, so denying a pending rule request works on Unraid but approving one needs a writable rules directory: copy the profiles you use into appdata and set the template's Rules directory (`AEGIS_RULES_DIR`) to that folder.

Open the Unraid terminal (the `>_` icon) and print the token and the public key:

```sh
cat /mnt/user/appdata/aegis-ssh-mcp/configs/<host-name>.json
cat /mnt/user/appdata/aegis-ssh-mcp/keys/<host-name>_ed25519.pub
```

The token is the 64-character value in `api_keys`. Add the public key line to the SSH user's `authorized_keys` on the host, for example:

```sh
# on the SSH host, as the SSH user
echo 'ssh-ed25519 AAAA... aegis-ssh-mcp <host-name>' >> ~/.ssh/authorized_keys
```

The container log shows only the file paths it created, never the token or the key.

## 3. Connect an MCP client

Point your MCP client at the host-scoped HTTPS endpoint:

```text
https://<unraid-address>:8443/mcp/<host-name>/sse
```

Send the token as a bearer header:

```json
{
  "mcpServers": {
    "aegis-ssh-web-01": {
      "type": "sse",
      "url": "https://192.0.2.10:8443/mcp/web-01/sse",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

A request without a valid token is refused with `401 Unauthorized`. You can check that from the Unraid terminal:

```sh
curl -sk -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8443/mcp/<host-name>/sse
# 401 without a token
```

### TLS and the home network

The gateway speaks HTTPS only. The certificate created at first start is self-signed and covers `localhost`, `127.0.0.1`, `::1` and the host name in **Client address**. Most MCP clients that verify TLS certificates need to trust `certs/tls.crt` or be told to accept this one self-signed certificate. You can also replace it with your own certificate (for example one from your local CA or Tailscale):

1. Stop the container.
2. Put your certificate in `/mnt/user/appdata/aegis-ssh-mcp/certs/tls.crt` (mode 0644) and its private key in `certs/tls.key` (mode 0600, owner `99:100`).
3. Start the container. Aegis keeps both files and uses them on every connection.

To make Aegis generate a new self-signed certificate for another address, stop the container, delete both `certs/tls.crt` and `certs/tls.key`, update **Client address**, and start it again.

**Keep the MCP port inside your home network.** Do not forward port 8443 on your router. The bearer token and command output travel over this port. For access away from home, connect through your VPN or Tailscale instead of opening the port to the internet. If you use Tailscale, its own certificate (from `tailscale cert`) can replace the self-signed files as described above.

## 4. Update

1. On the Unraid **Docker** tab, click **Update** beside `aegis-ssh-mcp` when Unraid offers a newer image. The template follows the `latest` tag, which changes with each merge to the project's main branch; the app is marked beta for that reason.
2. Wait for the container to start and run one allowed command from your MCP client.
3. The host config, key pair, token and certificate in appdata are kept: first-start setup does nothing once the files exist.

Nothing updates itself unless you enable automatic updates in Unraid. Back up first as described next.

## 5. Backup and restore

Back up the whole folder `/mnt/user/appdata/aegis-ssh-mcp` while the container is stopped, and keep the copy private. It holds the bearer token, the SSH private key and the TLS private key; anyone who can read that folder can use the gateway.

On Unraid, without a terminal:

1. On the **Docker** tab, stop `aegis-ssh-mcp`.
2. Copy `/mnt/user/appdata/aegis-ssh-mcp` to another disk, a USB drive or another server.
3. Start `aegis-ssh-mcp` again.

You can use the Community Apps **Appdata Backup** app for this, but make sure it stops the container before copying its folder. The files inside are owned by 99:100 and mode 0600; copy them as root, for example with the Unraid terminal or a backup app that runs as root.

To restore, stop the container, put the folder back in `/mnt/user/appdata/aegis-ssh-mcp`, keep the owner `99:100` and the modes (`0700` folders, `0600` keys and config, `0644` certificate), then start the container. The same token, key and host settings work again.

To add a second host, stop the container, change **Host name** and the host fields to the new host, and start it again. Aegis creates a new config, key and token for that name and leaves the first host untouched; add the new public key to the second host and read its token from its own config file.

To change an existing host's address, user, profile or fingerprint, stop the container and edit `/mnt/user/appdata/aegis-ssh-mcp/configs/<host-name>.json`. First-start setup never rewrites a config that already exists. The file looks like this; keep the token in `api_keys` so your client keeps working:

```json
{
  "config_type": "host",
  "alias": "web-01",
  "host_ip": "192.0.2.10",
  "ssh_port": 22,
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/config/keys/web-01_ed25519",
  "rule_profile": "readonly-safe",
  "timeout_seconds": 30,
  "host_key_fingerprint": "SHA256:...",
  "api_keys": [
    "<the 64-character token>"
  ]
}
```

First-start setup also refuses to recreate a host while its key file exists. To start a host fresh with a new key and token, stop the container, delete both `configs/<host-name>.json` and `keys/<host-name>_ed25519*`, then start it again.

## 6. Remove

1. On the **Docker** tab, stop and remove `aegis-ssh-mcp`.
2. On the SSH host, remove the `aegis-ssh-mcp` public key line from the SSH user's `~/.ssh/authorized_keys`.
3. Delete `/mnt/user/appdata/aegis-ssh-mcp` if you no longer need the host config, token, keys and certificate. This cannot be undone without a backup.

The container has no shell, so the **Console** button will not open a prompt; that is intended for a distroless image. Check the container log when something goes wrong.

## More information

- [Operations runbook](operations.md)
- [Host config reference](config.md)
- [Rule profiles](rules.md)
- [Security model](security.md)
- [Report a problem](https://github.com/nextgridit-team/Aegis-SSH-MCP/issues)
