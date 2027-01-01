# Audit Log Copy to a Syslog Receiver

Aegis can send a copy of every audit record to a central syslog receiver over
TLS. The local audit log stays the complete one and is written first; the copy
exists so that control of the gateway machine alone cannot erase the record.

Forwarding is optional and off by default. Existing installations and their
`.env` or host config files keep working without changes.

## Why syslog (RFC 5424) over TLS

The issue asked to compare syslog with one other way and build only one.

- Syslog RFC 5424 over TLS (RFC 5425) was chosen. It is the standard transport
  for central log collection: rsyslog, syslog-ng, Vector and most log
  appliances accept it directly, so an operator needs no custom endpoint. The
  JSON audit record travels as the RFC 5424 message body, so a receiver parses
  the same fields as the local log. TLS authenticates the receiver through its
  certificate and needs no receiver password or token to store.
- An HTTPS webhook was the alternative. It would need a custom endpoint and
  receiver implementation, an agreed request contract, and a bearer token or
  password for the receiver that must be stored, rotated and kept out of logs
  and errors. It offers nothing over syslog for one-way log delivery. It was
  not built.

## Settings

All settings are environment variables (set them in `.env` or the process
environment). They apply to the whole gateway, not to one host config.

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `AEGIS_AUDIT_SYSLOG_ADDR` | empty (off) | Receiver `host:port`. Forwarding is enabled only when this is set. |
| `AEGIS_AUDIT_SYSLOG_PLAIN` | `false` | Send cleartext TCP instead of TLS. Allowed only when the address names a receiver on this machine (`127.0.0.1`, `::1` or `localhost`); any other address is refused at startup. |
| `AEGIS_AUDIT_SYSLOG_CA_FILE` | empty (system roots) | PEM file with the CA certificate(s) that verify the receiver's certificate. |

An invalid boolean, address, port or CA file fails startup instead of silently
dropping the copy. Error messages name the setting without repeating its value,
so an address cannot leak user information into the log or an error text.

The receiver's certificate is always verified, including its host name against
the address's host. There is no option to turn the check off, and no password
or token for the receiver is stored, logged or included in error text. Plain
TCP is only offered for a receiver on this machine because it sends records
unencrypted and unauthenticated.

## Behaviour

- Every audit record is marshalled once. The local line is written first, then
  the exact same JSON bytes are sent as the RFC 5424 message body (facility 13,
  log audit). Secret removal and redaction happen before the logger, so both
  copies carry the same cleaned fields.
- Each message is framed with RFC 6587 octet counting (`<length> <message>`),
  as RFC 5425 requires for TLS. Line breaks and other control characters are
  already escaped by JSON and are replaced with spaces in the frame, so a
  command or reason cannot create a second record at the receiver.
- Records wait in a bounded queue of 256. A slow or unavailable receiver never
  blocks a command or a tool answer and never makes memory grow: when the queue
  is full the new record is dropped and a local-only `audit_forward_drop` system
  record is written. Connection setup, the TLS handshake and each write have
  time limits; the forwarder reconnects with bounded backoff.
- The local log is the complete one. A first connection failure and a later
  recovery are recorded locally as `audit_forward` system records.
- When the receiver is reachable again, it receives a JSON record with
  `"operation_class":"audit_forward_loss"` whose `reason` starts with the number
  of audit records that were not sent while it was away (and any that were
  dropped while connected). The count is kept until the receiver accepts it.

## Strict mode decision

Not built in this issue. Decision: the gateway does not refuse commands while
the syslog copy cannot be sent. The local log is written first and remains the
complete record, and blocking the command path on a secondary copy would turn a
log receiver outage into an SSH automation outage. A strict mode is a possible
later opt-in with its own design (which component refuses, how the refusal is
reported, and how it interacts with the local write); it is out of scope here.

## Example receiver: rsyslog with TLS

This example receives the copy on an rsyslog server (`logserver.example.com`)
and writes the message body, one JSON audit record per line, to a file.

1. Create a server certificate for the receiver. Its host name (or IP address
   in a subject alternative name) must match the host used in
   `AEGIS_AUDIT_SYSLOG_ADDR`. Put the certificate, its private key and the CA
   certificate that signs it on the rsyslog server, for example:
   - `/etc/rsyslog/aegis-server.crt`
   - `/etc/rsyslog/aegis-server.key`
   - `/etc/rsyslog/aegis-ca.crt`

2. Add an rsyslog configuration file such as `/etc/rsyslog.d/50-aegis.conf`:

   ```text
   global(
     DefaultNetstreamDriver="gtls"
     DefaultNetstreamDriverCAFile="/etc/rsyslog/aegis-ca.crt"
     DefaultNetstreamDriverCertFile="/etc/rsyslog/aegis-server.crt"
     DefaultNetstreamDriverKeyFile="/etc/rsyslog/aegis-server.key"
   )

   module(
     load="imtcp"
     StreamDriver.Name="gtls"
     StreamDriver.Mode="1"
     StreamDriver.AuthMode="anon"
   )

   input(type="imtcp" port="6514" ruleset="aegis-audit")

   template(name="AegisBody" type="string" string="%msg%\n")
   ruleset(name="aegis-audit") {
     action(type="omfile" file="/var/log/aegis/audit.json" template="AegisBody")
   }
   ```

   Create `/var/log/aegis/` and restart rsyslog. `AuthMode="anon"` means the
   receiver presents its certificate for Aegis to verify and does not require
   a client certificate from Aegis; it is not a setting that disables Aegis's
   own check of the receiver.

3. On the Aegis Docker host, add the receiver address and the CA certificate to
   the installation's `.env`:

   ```sh
   printf '%s\n' \
     'AEGIS_AUDIT_SYSLOG_ADDR=logserver.example.com:6514' \
     'AEGIS_AUDIT_SYSLOG_CA_FILE=/certs/audit-ca.crt' >> ~/aegis-ssh-mcp/.env
   ```

   Copy the CA certificate to `~/aegis-ssh-mcp/certs/audit-ca.crt` and make the
   `./certs` -> `/certs` bind mount in `docker-compose.yml` active (uncomment
   the `/certs` mount), then apply the change:

   ```sh
   cd ~/aegis-ssh-mcp
   docker compose up -d
   ```

   The gateway reads the settings at startup. Without `AEGIS_AUDIT_SYSLOG_CA_FILE`
   the system trust roots are used, which is the right choice for a receiver
   certificate from a public CA.

4. Run one allowed command through Aegis and confirm the new JSON line appears
   in `/var/log/aegis/audit.json` on the receiver with the same
   `correlation_id` as the local record.

Using a receiver on the same machine works only from outside a container's
network namespace or on the container's own loopback: inside the container
`127.0.0.1` is the container itself. Set `AEGIS_AUDIT_SYSLOG_ADDR=127.0.0.1:514`
and `AEGIS_AUDIT_SYSLOG_PLAIN=true` only when the receiver listens in that same
network namespace or the container uses host networking.

## Existing installations

Nothing changes unless `AEGIS_AUDIT_SYSLOG_ADDR` is set:

- an existing `.env` and `docker-compose.yml` work as before; the shipped
  Compose file passes the three optional variables through with their off and
  default values;
- host config files in `configs/` are unchanged;
- an invalid forwarding setting stops startup with an error naming the
  setting, so a typo cannot quietly turn the copy off.
