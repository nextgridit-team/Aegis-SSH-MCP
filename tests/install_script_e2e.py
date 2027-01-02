#!/usr/bin/env python3
"""End-to-end check for install.sh on a Linux host with Docker.

Runs the one-line installer with an explicit first host, points it at a
throwaway SSH server container, and calls the running gateway over MCP SSE with
one allowed command and one refused command. The installer downloads
docker-compose.yml and the rule profiles from the commit under test, so those
files match this checkout. It removes every container, image and folder it
creates.
"""
import http.client
import json
import os
from pathlib import Path
import queue
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
CONTAINER_NAME = "aegis-ssh-mcp"


def log(message):
    print(f"[install-e2e] {message}", flush=True)


def run(command, cwd=None, timeout=180, check=False):
    result = subprocess.run(
        command,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {command}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def docker(*args, timeout=300):
    return run(["docker", *args], timeout=timeout, check=True).stdout.strip()


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_tcp(port, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                return
        except OSError:
            time.sleep(0.5)
    raise AssertionError(f"nothing started listening on 127.0.0.1:{port}")


class MCPClient:
    """Minimal MCP over SSE client for the gateway's message endpoint."""

    def __init__(self, port, alias, token):
        self.port = port
        self.alias = alias
        self.token = token
        self.events = queue.Queue()
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        self.conn.request(
            "GET",
            f"/mcp/{alias}/sse",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "text/event-stream",
            },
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
        self.endpoint = parsed.path
        if parsed.query:
            self.endpoint += "?" + parsed.query

    def _read_events(self):
        event = ""
        data = []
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
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        body = json.dumps(payload)
        connection.request(
            "POST",
            self.endpoint,
            body=body,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        response.read()
        status = response.status
        connection.close()
        if status >= 300:
            raise AssertionError(f"POST {self.endpoint} answered HTTP {status}")

    def initialize(self):
        self.post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "install-e2e", "version": "1"},
                },
            }
        )
        init = self.next_message(1)
        if "result" not in init:
            raise AssertionError(f"initialize failed: {init}")
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call_tool(self, request_id, tool, command, reason):
        self.post(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": {"command": command, "reason": reason}},
            }
        )
        return self.next_message(request_id)

    def close(self):
        try:
            self.response.close()
        except Exception:
            pass
        try:
            self.conn.close()
        except Exception:
            pass


def result_text(response):
    result = response.get("result")
    if not isinstance(result, dict):
        return "", False, json.dumps(response)
    parts = []
    for item in result.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text", "")))
    return "\n".join(parts), bool(result.get("isError")), json.dumps(response)


def build_sshd_image(workdir, host_key):
    tag = f"aegis-install-e2e-sshd:{os.getpid()}"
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
    docker("build", "--tag", tag, str(context))
    return tag


def check_modes(install_dir):
    expected = [
        (install_dir, 0o700),
        (install_dir / "configs", 0o700),
        (install_dir / "keys", 0o700),
        (install_dir / "configs" / "e2e-host.json", 0o600),
        (install_dir / "keys" / "e2e-host_ed25519", 0o600),
        (install_dir / ".env", 0o600),
    ]
    for path, mode in expected:
        actual = stat.S_IMODE(path.stat().st_mode)
        if actual != mode:
            raise AssertionError(f"{path} has mode {actual:o}, expected {mode:o}")


def file_ref():
    """Return the commit under test whose files the installer must download.

    GitHub Actions sets GITHUB_SHA to the commit being verified: the pull
    request merge commit, the merge group head or the pushed commit. A local
    run can set AEGIS_E2E_FILE_REF to a pushed branch, tag or commit; without
    either the installer downloads the files from main.
    """
    for name in ("AEGIS_E2E_FILE_REF", "GITHUB_SHA"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def check_installed_rules(install_dir):
    """The downloaded rule profiles must be the ones in this checkout."""
    source = ROOT / "rules"
    installed = install_dir / "rules"
    expected = sorted(path.name for path in source.iterdir() if path.is_file())
    actual = sorted(path.name for path in installed.iterdir())
    if actual != expected:
        raise AssertionError(f"installed rule profiles {actual} do not match the checkout's {expected}")
    for name in expected:
        if (installed / name).read_bytes() != (source / name).read_bytes():
            raise AssertionError(
                f"installed rule profile rules/{name} differs from the checkout; the installer "
                "downloads the files of the commit under test, so run this test on a clean checkout"
            )


def main():
    if not Path("/bin/sh").exists():
        raise AssertionError("/bin/sh is missing")
    if run(["docker", "info"]).returncode != 0:
        raise AssertionError("docker is not available or not running")
    names = docker("ps", "-a", "--format", "{{.Names}}").splitlines()
    if CONTAINER_NAME in names:
        raise AssertionError(f"a container named {CONTAINER_NAME} already exists; remove it before running this test")
    sshd_name = "aegis-e2e-sshd"
    sshd_host = sshd_name
    if sshd_name in names:
        raise AssertionError(f"a container named {sshd_name} already exists")

    temp = Path(tempfile.mkdtemp(prefix="aegis-install-e2e-"))
    home = temp / "home"
    home.mkdir()
    tmp = temp / "tmp"
    tmp.mkdir()
    install_dir = home / "aegis-ssh-mcp"
    sshd_image = None
    sshd_started = False
    install_started = False
    try:
        gateway_port = free_port()
        while True:
            ssh_port = free_port()
            if ssh_port != gateway_port:
                break
        host_key = temp / "host_ed25519"
        run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "e2e-host", "-f", str(host_key)],
            check=True,
        )
        fingerprint = run(
            ["ssh-keygen", "-lf", str(host_key.with_suffix(".pub"))],
            check=True,
        ).stdout.split()[1]

        sshd_image = build_sshd_image(temp, host_key)
        install_args = [
            "/bin/sh",
            str(SCRIPT),
            "--dir",
            str(install_dir),
            "--port",
            str(gateway_port),
            "--host-name",
            "e2e-host",
            "--host",
            sshd_host,
            "--ssh-port",
            "22",
            "--ssh-user",
            "ops",
            "--profile",
            "readonly-safe",
            "--fingerprint",
            fingerprint,
        ]
        ref = file_ref()
        if ref:
            install_args += ["--file-ref", ref]
            log(f"running install.sh with an explicit first host, files from {ref}")
        else:
            log("running install.sh with an explicit first host, files from main")
        env = os.environ.copy()
        env["HOME"] = str(home)
        env["TMPDIR"] = str(tmp)
        result = subprocess.run(
            install_args,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(
                f"install.sh failed ({result.returncode})\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        install_started = True
        if CONTAINER_NAME not in docker("ps", "--format", "{{.Names}}").splitlines():
            raise AssertionError("the gateway container is not running after install.sh")
        check_modes(install_dir)
        if ref:
            check_installed_rules(install_dir)
        network = docker(
            "inspect",
            CONTAINER_NAME,
            "--format",
            "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}",
        ).strip()
        if not network:
            raise AssertionError("could not find the gateway container network")

        config = json.loads((install_dir / "configs" / "e2e-host.json").read_text(encoding="utf-8"))
        token = config["api_keys"][0]
        if not re_full_hex(token):
            raise AssertionError("the installed token is not 64 lowercase hex characters")
        if result.stdout.count(token) != 1:
            raise AssertionError("the token should be shown once at the end of the installation")
        private_key = (install_dir / "keys" / "e2e-host_ed25519.pub").read_text(encoding="utf-8").strip()
        if private_key not in result.stdout:
            raise AssertionError("the public key line is missing from the installation output")

        authorized = temp / "authorized_keys"
        authorized.write_text(private_key + "\n", encoding="utf-8")
        authorized.chmod(0o644)
        log("starting the throwaway SSH server container")
        docker(
            "run",
            "-d",
            "--name",
            sshd_name,
            "--network",
            network,
            "-p",
            f"127.0.0.1:{ssh_port}:22",
            "-v",
            f"{authorized}:/etc/ssh/authorized_keys:ro",
            sshd_image,
        )
        sshd_started = True
        wait_tcp(ssh_port)
        wait_tcp(gateway_port)

        log("calling one allowed and one refused command through MCP over SSE")
        client = MCPClient(gateway_port, "e2e-host", token)
        try:
            client.initialize()
            allowed = client.call_tool(
                2,
                "aegis_ssh_e2e-host",
                "whoami",
                "Check which user the gateway connects as",
            )
            allowed_text, allowed_error, allowed_raw = result_text(allowed)
            if allowed_error or "ops" not in allowed_text:
                raise AssertionError(f"allowed command failed: {allowed_raw}")
            refused = client.call_tool(
                3,
                "aegis_ssh_e2e-host",
                "echo should-not-run",
                "Confirm the gateway refuses a command outside the profile",
            )
            refused_text, refused_error, refused_raw = result_text(refused)
            if not refused_error and "AEGIS BLOCKED" not in refused_text:
                raise AssertionError(f"refused command was not refused: {refused_raw}")
            if "should-not-run" in refused_raw:
                raise AssertionError(f"the refused command argument leaked into the answer: {refused_raw}")
        finally:
            client.close()
        log("complete installation, allowed command and refused command passed")
    finally:
        if sys.exc_info()[0] is not None:
            dump_failure_logs(sshd_name if sshd_started else None)
        if sshd_started:
            run(["docker", "rm", "-f", sshd_name])
        if sshd_image:
            run(["docker", "rmi", "-f", sshd_image])
        if install_started or (install_dir / ".env").exists():
            run(["docker", "compose", "down"], cwd=install_dir)
        elif CONTAINER_NAME in docker("ps", "-a", "--format", "{{.Names}}").splitlines():
            run(["docker", "rm", "-f", CONTAINER_NAME])
        shutil.rmtree(temp, ignore_errors=True)


def dump_failure_logs(sshd_name):
    """Print the throwaway containers' logs so a failed run is diagnosable."""
    containers = []
    if sshd_name:
        containers.append(sshd_name)
    listed = run(["docker", "ps", "-a", "--format", "{{.Names}}"])
    if CONTAINER_NAME in listed.stdout.splitlines():
        containers.append(CONTAINER_NAME)
    for name in containers:
        logs = run(["docker", "logs", "--tail", "100", name])
        print(
            f"[install-e2e] docker logs {name}:\n{logs.stdout}{logs.stderr}",
            file=sys.stderr,
            flush=True,
        )


def re_full_hex(value):
    if len(value) != 64:
        return False
    return all(character in "0123456789abcdef" for character in value)


if __name__ == "__main__":
    main()
