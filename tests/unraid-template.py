#!/usr/bin/env python3
"""Run the Unraid template's container options against Docker and a throwaway SSH server.

Build an image first, for example:
  docker build -t aegis-ssh-mcp:unraid-test .
Run:
  python3 tests/unraid-template.py [image]

The script reads deploy/unraid/aegis-ssh-mcp.xml, translates its ExtraParams
and Config entries into the same Docker options Unraid would pass, and starts
the image beside a throwaway SSH server container on an isolated network.  It
verifies first start (host config, SSH key, bearer token and TLS certificate
readable only by the container user and absent from the logs), a refused call
without a token, an allowed command, restart with everything kept, and a clear
refusal when a required setting is missing.  Only its own containers, image,
network and temporary folder are removed.
"""
import http.client
import json
import os
from pathlib import Path
import queue
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import unraid_template

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / unraid_template.TEMPLATE_PATH
IMAGE = sys.argv[1] if len(sys.argv) > 1 else "aegis-ssh-mcp:unraid-test"
HOST_NAME = "unraid-host"
SSH_USER = "ops"
CLIENT_HOST = "unraid.example.test"
CONFIG_REL = f"configs/{HOST_NAME}.json"
KEY_REL = f"keys/{HOST_NAME}_ed25519"
PUB_REL = f"keys/{HOST_NAME}_ed25519.pub"
CERT_REL = "certs/tls.crt"
TLS_KEY_REL = "certs/tls.key"


def run(*args, check=True, timeout=180):
    """Run one command without a shell and a bounded timeout."""
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {' '.join(args[:3])}\n{result.stderr}")
    return result


def try_run(*args, timeout=60):
    """Best-effort cleanup command that never raises."""
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"warning: cleanup failed ({' '.join(args[:3])}): {error}", file=sys.stderr)
        return None
    if result.returncode:
        print(f"warning: cleanup failed ({' '.join(args[:3])}): {result.stderr.strip()}", file=sys.stderr)
    return result


def eventually(check, seconds=120, interval=0.5):
    """Retry check until it succeeds or the deadline expires."""
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
            last = AssertionError("condition returned a false value")
        except (AssertionError, OSError, RuntimeError, urllib.error.URLError,
                http.client.HTTPException, json.JSONDecodeError) as error:
            last = error
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for condition: {last}") from last


def docker_inspect(container):
    """Return the docker inspect object of one container."""
    result = run("docker", "inspect", container)
    return json.loads(result.stdout)[0]


def create_network(name):
    """Create an isolated bridge network, using an explicit private subnet when pools are full."""
    last = None
    for _ in range(5):
        subnet = f"10.213.{secrets.randbelow(200) + 20}.0/24"
        result = run("docker", "network", "create", "--subnet", subnet, name, check=False, timeout=60)
        if result.returncode == 0:
            return
        last = result.stderr.strip()
        if "Pool overlaps" not in last and "already exists" not in last:
            break
    raise RuntimeError(f"docker network create failed: {last}")


def build_sshd_image(workdir, host_key):
    """Build a throwaway OpenSSH server image with the generated host key."""
    tag = f"aegis-unraid-sshd:{secrets.token_hex(4)}"
    context = workdir / "sshd"
    context.mkdir()
    shutil.copyfile(host_key, context / "host_ed25519")
    (context / "host_ed25519").chmod(0o600)
    (context / "Dockerfile").write_text(
        "FROM alpine:3.20\n"
        "RUN apk add --no-cache openssh && adduser -D -s /bin/sh ops && echo 'ops:*' | chpasswd -e && mkdir -p /run/sshd\n"
        "COPY sshd_config /etc/ssh/sshd_config\n"
        "COPY host_ed25519 /etc/ssh/ssh_host_ed25519_key\n"
        "RUN chmod 600 /etc/ssh/ssh_host_ed25519_key\n"
        "EXPOSE 22\n"
        'CMD ["/usr/sbin/sshd", "-D", "-e"]\n',
        encoding="utf-8",
    )
    (context / "sshd_config").write_text(
        "Port 22\n"
        "HostKey /etc/ssh/ssh_host_ed25519_key\n"
        "PidFile /tmp/sshd.pid\n"
        "AuthorizedKeysFile /etc/ssh/authorized_keys\n"
        "PubkeyAuthentication yes\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "UsePAM no\n"
        "StrictModes no\n"
        "PermitRootLogin no\n"
        "AllowUsers ops\n",
        encoding="utf-8",
    )
    run("docker", "build", "--tag", tag, str(context), timeout=300)
    return tag


def app_command(name, network, appdata, port, values, detach=True):
    """Build docker run arguments from the template's Config and ExtraParams."""
    spec = unraid_template.load_spec(TEMPLATE)
    args = ["docker", "run"]
    if detach:
        args.append("-d")
    args.extend(["--name", name, "--network", network])
    args.extend(spec.extra_params)
    for entry in spec.configs:
        if entry.kind == "Path":
            assert entry.target == "/config", f"unsupported template path {entry.target}"
            args.extend(["-v", f"{appdata}:{entry.target}"])
        elif entry.kind == "Port":
            args.extend(["-p", f"127.0.0.1:{port}:{entry.target}"])
        elif entry.kind == "Variable":
            value = values.get(entry.target, entry.default)
            args.extend(["-e", f"{entry.target}={value}"])
        else:
            raise AssertionError(f"unsupported template Config type: {entry.kind}")
    if not detach:
        args = [argument for argument in args if not argument.startswith("--restart=")]
    args.append(IMAGE)
    return args


def template_defaults():
    """Return the template's Variable defaults keyed by environment name."""
    spec = unraid_template.load_spec(TEMPLATE)
    return {entry.target: entry.default for entry in spec.configs if entry.kind == "Variable"}


def alpine_shell(alpine_image, appdata, script):
    """Run a shell script as root in a throwaway Alpine container over appdata."""
    result = run("docker", "run", "--rm", "--network", "none", "--user", "0:0",
                 "-v", f"{appdata}:/data:ro", alpine_image, "sh", "-c", script, timeout=60)
    return result.stdout


def read_appdata_file(alpine_image, appdata, relative):
    """Read one appdata file as root through a throwaway Alpine container."""
    result = run("docker", "run", "--rm", "--network", "none", "--user", "0:0",
                 "-v", f"{appdata}:/data:ro", alpine_image, "cat", f"/data/{relative}", timeout=60)
    return result.stdout


def check_modes(alpine_image, appdata):
    """Check owners and modes of the first-start files inside appdata."""
    wanted = {
        "configs": "700", "keys": "700", "certs": "700",
        CONFIG_REL: "600", KEY_REL: "600", PUB_REL: "600",
        CERT_REL: "644", TLS_KEY_REL: "600",
    }
    script = "set -e; " + "; ".join(f'stat -c "%u %g %a %n" "/data/{relative}"' for relative in wanted)
    output = alpine_shell(alpine_image, appdata, script)
    found = {}
    for line in output.splitlines():
        owner, group, mode, path = line.split(maxsplit=3)
        found[path.removeprefix("/data/")] = (owner, group, mode)
    for relative, mode in wanted.items():
        assert found.get(relative) == ("99", "100", mode), f"{relative}: {found.get(relative)}, want 99 100 {mode}"
    print("PASS: first-start files are owned by 99:100 with 0700 directories and 0600 secrets", flush=True)


def check_config_file(alpine_image, appdata, fingerprint, sshd_name, port):
    """Check the generated host config content and token shape."""
    data = json.loads(read_appdata_file(alpine_image, appdata, CONFIG_REL))
    assert data["config_type"] == "host" and data["alias"] == HOST_NAME, data
    assert data["host_ip"] == sshd_name and data["ssh_port"] == 22 and data["ssh_user"] == SSH_USER, data
    assert data["auth_method"] == "key" and data["key_path"] == f"/config/{KEY_REL}", data
    assert data["rule_profile"] == "readonly-safe", data
    assert data["host_key_fingerprint"] == fingerprint, data
    keys = data.get("api_keys")
    assert isinstance(keys, list) and len(keys) == 1, data
    token = keys[0]
    assert len(token) == 64 and all(character in "0123456789abcdef" for character in token), "token is not 64 lowercase hex"
    print("PASS: first start created a host config with a random 64-character token and pinned fingerprint", flush=True)
    return token


def check_key_pair(alpine_image, appdata, workdir):
    """Check the generated private key opens and matches its public key."""
    private = read_appdata_file(alpine_image, appdata, KEY_REL)
    public = read_appdata_file(alpine_image, appdata, PUB_REL)
    assert "BEGIN OPENSSH PRIVATE KEY" in private, "private key is not in OpenSSH format"
    copy = workdir / "generated_ed25519"
    copy.write_text(private, encoding="utf-8")
    copy.chmod(0o600)
    derived = run("ssh-keygen", "-y", "-f", str(copy), timeout=30).stdout.split()
    published = public.split()
    assert derived[:2] == published[:2], "private key does not match the public key"
    assert published[-2:] == ["aegis-ssh-mcp", HOST_NAME], f"unexpected public key comment: {public!r}"
    print("PASS: first start created an Ed25519 key pair in OpenSSH format", flush=True)
    return public


def check_certificate(alpine_image, appdata, workdir):
    """Check the generated certificate covers localhost and the client address."""
    cert = read_appdata_file(alpine_image, appdata, CERT_REL)
    assert "BEGIN CERTIFICATE" in cert, "certificate is not PEM"
    copy = workdir / "tls.crt"
    copy.write_text(cert, encoding="utf-8")
    text = run("openssl", "x509", "-noout", "-text", "-in", str(copy), timeout=30).stdout
    assert "DNS:localhost" in text and f"DNS:{CLIENT_HOST}" in text, "certificate SAN does not cover localhost and the client address"
    assert "IP Address:127.0.0.1" in text, "certificate SAN does not cover 127.0.0.1"
    print("PASS: first start created a self-signed TLS certificate for localhost, 127.0.0.1 and the client address", flush=True)


def check_logs_clean(logs, token, public_key):
    """Require the logs to hold no bearer token or private key material."""
    for value in (token, "BEGIN OPENSSH PRIVATE KEY", "BEGIN PRIVATE KEY", public_key.split()[1]):
        assert value not in logs, "the container log contains generated secret material"
    assert "First start: created host config" in logs, "the first-start log line is missing"
    print("PASS: the container log names created files without any token or key material", flush=True)


def appdata_fingerprint(alpine_image, appdata):
    """Return content hash and mtime per first-start file."""
    paths = [CONFIG_REL, KEY_REL, PUB_REL, CERT_REL, TLS_KEY_REL]
    loop = "; ".join(
        f'printf "%s " "{relative}"; sha256sum "/data/{relative}" | cut -d" " -f1 | head -c 64; '
        f'printf " "; stat -c %Y "/data/{relative}"'
        for relative in paths
    )
    output = alpine_shell(alpine_image, appdata, "set -e; " + loop)
    result = {}
    for line in output.splitlines():
        relative, digest, mtime = line.split()
        result[relative] = (digest, mtime)
    return result


def https_status(url, headers=None, timeout=10):
    """Return the HTTP status and headers of one HTTPS request without verifying the self-signed certificate."""
    context = ssl._create_unverified_context()
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, {key.lower(): value for key, value in response.headers.items()}
    except urllib.error.HTTPError as error:
        return error.code, {key.lower(): value for key, value in error.headers.items()}


def wait_ready(url, seconds=120):
    """Wait until the SSE endpoint answers 401 without a bearer token."""
    def probe():
        status, _ = https_status(url)
        assert status == 401, f"endpoint answered {status} without a token, expected 401"
        return True

    return eventually(probe, seconds=seconds)


class MCPClient:
    """Minimal MCP over HTTPS SSE client for one host endpoint."""

    def __init__(self, port, alias, token):
        self.port = port
        self.alias = alias
        self.token = token
        self.events = queue.Queue()
        self.context = ssl._create_unverified_context()
        self.conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=60, context=self.context)
        self.conn.request(
            "GET",
            f"/mcp/{alias}/sse",
            headers={"Authorization": f"Bearer {token}", "Accept": "text/event-stream"},
        )
        self.response = self.conn.getresponse()
        if self.response.status != 200:
            raise AssertionError(f"SSE connect answered HTTP {self.response.status}")
        self.thread = threading.Thread(target=self._read_events, daemon=True)
        self.thread.start()
        event, data = self.next_event(20)
        while event != "endpoint":
            event, data = self.next_event(20)
        parsed = urllib.parse.urlparse(data.strip())
        if not parsed.path:
            raise AssertionError(f"SSE endpoint event had no path: {data!r}")
        self.endpoint = parsed.path + ("?" + parsed.query if parsed.query else "")

    def _read_events(self):
        event = ""
        data = []
        try:
            while True:
                line = self.response.fp.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").rstrip("\r\n")
                if text == "":
                    if event or data:
                        self.events.put((event, "\n".join(data)))
                    event = ""
                    data = []
                elif text.startswith(":"):
                    continue
                elif text.startswith("event:"):
                    event = text[6:].strip()
                elif text.startswith("data:"):
                    data.append(text[5:].strip())
        except (OSError, ValueError):
            return

    def next_event(self, timeout):
        try:
            return self.events.get(timeout=timeout)
        except queue.Empty as error:
            raise AssertionError(f"timed out waiting for an SSE event after {timeout}s") from error

    def next_message(self, request_id, timeout=45):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(1, deadline - time.monotonic())
            event, data = self.next_event(remaining)
            if event != "message" and not data.startswith("{"):
                continue
            try:
                payload = json.loads(data)
            except json.JSONDecodeError:
                continue
            if payload.get("id") == request_id:
                return payload
        raise AssertionError(f"no JSON-RPC response for id {request_id}")

    def post(self, payload):
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=30, context=self.context)
        connection.request(
            "POST",
            self.endpoint,
            body=json.dumps(payload),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        response.read()
        status = response.status
        connection.close()
        if status >= 300:
            raise AssertionError(f"POST {self.endpoint} answered HTTP {status}")

    def initialize(self):
        self.post({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "unraid-template-test", "version": "1"}},
        })
        init = self.next_message(1)
        if "result" not in init:
            raise AssertionError(f"initialize failed: {init}")
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call_tool(self, request_id, tool, command, reason):
        self.post({
            "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": tool, "arguments": {"command": command, "reason": reason}},
        })
        return self.next_message(request_id)

    def close(self):
        for closer in (self.response.close, self.conn.close):
            try:
                closer()
            except OSError:
                pass


def result_text(response):
    result = response.get("result")
    if not isinstance(result, dict):
        return "", False, json.dumps(response)
    parts = [str(item.get("text", "")) for item in result.get("content", [])
             if isinstance(item, dict) and item.get("type") == "text"]
    return "\n".join(parts), bool(result.get("isError")), json.dumps(response)


def assert_refused_without_token(port):
    """A call without a bearer token must be refused at the transport."""
    sse_url = f"https://127.0.0.1:{port}/mcp/{HOST_NAME}/sse"
    status, headers = https_status(sse_url)
    assert status == 401, f"SSE without token answered {status}"
    assert "bearer" in headers.get("www-authenticate", "").lower(), headers
    context = ssl._create_unverified_context()
    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=20, context=context)
    try:
        connection.request("POST", f"/mcp/{HOST_NAME}/message?sessionId=missing",
                           body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        response.read()
        assert response.status == 401, f"message POST without token answered {response.status}"
    finally:
        connection.close()
    print("PASS: a call without a bearer token is refused with 401 and a Bearer challenge", flush=True)


def assert_allowed_call(port, token):
    """Initialize a client and run one allowed command through the gateway."""
    client = MCPClient(port, HOST_NAME, token)
    try:
        client.initialize()
        allowed = client.call_tool(2, f"aegis_ssh_{HOST_NAME}", "whoami", "Check the gateway reaches the SSH host")
        text, is_error, raw = result_text(allowed)
        assert not is_error and SSH_USER in text, f"allowed command failed: {raw}"
    finally:
        client.close()
    print("PASS: one allowed MCP call over HTTPS runs the command on the throwaway SSH server", flush=True)


def start_sshd(sshd_name, network, sshd_image, authorized, timeout_s=60):
    """Start the throwaway SSH server and wait until it listens."""
    run("docker", "run", "-d", "--name", sshd_name, "--network", network,
        "-v", f"{authorized}:/etc/ssh/authorized_keys:ro", sshd_image, timeout=120)
    def listening():
        logs = run("docker", "logs", sshd_name, check=False).stderr
        return "Server listening" in logs

    eventually(listening, seconds=timeout_s)
    assert network in docker_inspect(sshd_name)["NetworkSettings"]["Networks"]


def check_container_options(container, appdata, network, port, values):
    """Check the isolation, mounts and environment Unraid's template requested."""
    info = docker_inspect(container)
    host = info["HostConfig"]
    assert host["ReadonlyRootfs"] is True and host["Privileged"] is False
    assert host["CapDrop"] == ["ALL"]
    assert any(option.startswith("no-new-privileges") for option in host["SecurityOpt"])
    assert host["RestartPolicy"]["Name"] == "unless-stopped"
    assert info["Config"]["StopTimeout"] == 25
    assert host["LogConfig"]["Type"] == "json-file"
    assert host["LogConfig"]["Config"].get("max-size") == "50m"
    assert host["LogConfig"]["Config"].get("max-file") == "5"
    assert "/tmp" in host.get("Tmpfs", {})
    assert info["Config"]["User"] == "99:100"
    assert network in info["NetworkSettings"]["Networks"]
    assert "host" not in info["NetworkSettings"]["Networks"]
    mounts = [mount for mount in info["Mounts"] if mount["Destination"] == "/config"]
    assert len(mounts) == 1 and Path(mounts[0]["Source"]).resolve() == appdata.resolve() and mounts[0]["RW"] is True
    binding = host["PortBindings"].get("8443/tcp")
    assert binding and binding[0]["HostIp"] == "127.0.0.1" and binding[0]["HostPort"] == str(port), binding
    environment = {item.split("=", 1)[0]: item.split("=", 1)[1] for item in info["Config"]["Env"] if "=" in item}
    expected = template_defaults()
    for name, value in expected.items():
        want = values.get(name, value)
        assert environment.get(name) == want, f"{name}: {environment.get(name)!r}, want {want!r}"
    print("PASS: template isolation flags, uid 99:100, read-only root, /tmp, /config mount, port and literal settings", flush=True)


def container_logs(name):
    """Return the container's stdout and stderr in one call."""
    result = run("docker", "logs", name, check=False)
    return result.stdout + result.stderr


def clear_appdata(alpine_image, directory):
    """Remove container-owned files so the host can delete the temporary folder."""
    if not alpine_image or not directory.exists():
        return
    try_run("docker", "run", "--rm", "--network", "none", "--user", "0:0",
            "-v", f"{directory}:/data", alpine_image, "sh", "-c",
            "chmod -R u+rwX /data 2>/dev/null; rm -rf /data/* 2>/dev/null; true")


def main():
    if run("docker", "info", check=False).returncode != 0:
        raise AssertionError("docker is not available or not running")
    suffix = secrets.token_hex(4)
    network = f"aegis-unraid-{suffix}"
    sshd_name = f"aegis-unraid-sshd-{suffix}"
    app_name = f"aegis-unraid-app-{suffix}"
    containers = []
    network_created = False
    sshd_image = None
    with tempfile.TemporaryDirectory(prefix="aegis-unraid-", ignore_cleanup_errors=True) as temp:
        workdir = Path(temp)
        appdata = workdir / "appdata"
        appdata.mkdir(mode=0o777)
        os.chmod(appdata, 0o777)
        try:
            run("docker", "image", "inspect", IMAGE, timeout=30)
            host_key = workdir / "host_ed25519"
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "unraid-sshd", "-f", str(host_key), timeout=30)
            fingerprint = run("ssh-keygen", "-lf", str(host_key) + ".pub", timeout=30).stdout.split()[1]
            sshd_image = build_sshd_image(workdir, host_key)
            create_network(network)
            network_created = True

            port = free_port()
            values = {
                "AEGIS_SETUP_HOST_NAME": HOST_NAME,
                "AEGIS_SETUP_HOST_ADDRESS": sshd_name,
                "AEGIS_SETUP_SSH_USER": SSH_USER,
                "AEGIS_SETUP_HOST_FINGERPRINT": fingerprint,
                "AEGIS_SSE_BASE_URL": f"https://{CLIENT_HOST}:{port}",
            }
            run(*app_command(app_name, network, appdata, port, values), timeout=120)
            containers.append(app_name)
            sse_url = f"https://127.0.0.1:{port}/mcp/{HOST_NAME}/sse"
            wait_ready(sse_url)

            check_container_options(app_name, appdata, network, port, values)
            check_modes(sshd_image, appdata)
            token = check_config_file(sshd_image, appdata, fingerprint, sshd_name, port)
            public_key = check_key_pair(sshd_image, appdata, workdir)
            check_certificate(sshd_image, appdata, workdir)
            first_logs = container_logs(app_name)
            check_logs_clean(first_logs, token, public_key)

            assert_refused_without_token(port)
            authorized = workdir / "authorized_keys"
            authorized.write_text(public_key, encoding="utf-8")
            authorized.chmod(0o644)
            containers.append(sshd_name)
            start_sshd(sshd_name, network, sshd_image, authorized)
            assert_allowed_call(port, token)

            before = appdata_fingerprint(sshd_image, appdata)
            run("docker", "restart", app_name, timeout=120)
            wait_ready(sse_url)
            after = appdata_fingerprint(sshd_image, appdata)
            assert after == before, f"restart changed first-start files: {before} -> {after}"
            logs = container_logs(app_name)
            assert logs.count("First start: created host config") == first_logs.count("First start: created host config"), \
                "restart wrote first-start files again"
            check_logs_clean(logs, token, public_key)
            assert_refused_without_token(port)
            assert_allowed_call(port, token)
            print("PASS: restart keeps the host config, key pair, certificate and token without rewriting them", flush=True)

            missing_dir = workdir / "missing-appdata"
            missing_dir.mkdir(mode=0o777)
            os.chmod(missing_dir, 0o777)
            missing_values = dict(values)
            missing_values["AEGIS_SETUP_HOST_ADDRESS"] = ""
            missing_port = free_port()
            missing_name = f"{app_name}-missing"
            failed = run(*app_command(missing_name, network, missing_dir, missing_port, missing_values, detach=False),
                         check=False, timeout=60)
            containers.append(missing_name)
            assert failed.returncode != 0, "the container started with no host address"
            assert "AEGIS_SETUP_HOST_ADDRESS is required" in failed.stderr, failed.stderr[-2000:]
            leftovers = alpine_shell(sshd_image, missing_dir, "find /data -mindepth 1 -print")
            assert leftovers.strip() == "", f"files were created without a host address: {leftovers}"
            print("PASS: a missing required setting stops startup with a clear message and creates nothing", flush=True)
        except BaseException:
            for name in reversed(containers):
                output = try_run("docker", "logs", "--tail", "60", name)
                if output:
                    print(output.stdout + output.stderr, file=sys.stderr)
            raise
        finally:
            for name in reversed(containers):
                try_run("docker", "rm", "-f", "-v", name)
            if network_created:
                try_run("docker", "network", "rm", network)
            clear_appdata(sshd_image, appdata)
            clear_appdata(sshd_image, workdir / "missing-appdata")
            if sshd_image:
                try_run("docker", "image", "rm", "-f", sshd_image)
    print("Unraid template container test passed", flush=True)


def free_port():
    """Return a free local TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


if __name__ == "__main__":
    main()
