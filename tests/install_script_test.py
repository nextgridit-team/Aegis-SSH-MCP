#!/usr/bin/env python3
"""Self-test for install.sh with stand-in docker, curl and network tools.

The script runs through its checks, host questions and options, key and token
creation, fingerprint confirmation, download retries, port handling, a second
run, adding a host and every negative path without touching a real Docker
daemon, SSH server or network.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import stat
import subprocess
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
IMAGE_NAME = "ghcr.io/nextgridit-team/aegis-ssh-mcp"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")

REAL_TOOLS = (
    "awk",
    "basename",
    "cat",
    "chmod",
    "chown",
    "cp",
    "cut",
    "dd",
    "dirname",
    "env",
    "grep",
    "head",
    "id",
    "ls",
    "mkdir",
    "mktemp",
    "mv",
    "od",
    "rm",
    "rmdir",
    "sed",
    "sha256sum",
    "sort",
    "ssh-keygen",
    "tail",
    "tr",
    "wc",
)

DOCKER_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'docker %s\n' "$*" >> "$STUB_LOG"; fi
if [ -n "${STUB_ENV_LOG:-}" ]; then env >> "$STUB_ENV_LOG"; fi
case "${1:-}" in
  info)
    case "${STUB_DOCKER_MODE:-ok}" in
      permission) echo "permission denied while trying to connect to the Docker API" >&2; exit 1 ;;
      not-running) echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2; exit 1 ;;
      *) echo "Server Version: stub"; exit 0 ;;
    esac
    ;;
  compose)
    shift
    case "${1:-}" in
      version)
        if [ "${STUB_COMPOSE:-ok}" = "ok" ]; then echo "Docker Compose version v2.29.0"; exit 0; fi
        exit 1
        ;;
      pull)
        if [ -n "${STUB_PULL_FAIL_TIMES:-}" ]; then
          pull_counter="${STUB_COUNTER_DIR:?}/docker-pull"
          pull_count=0
          if [ -f "$pull_counter" ]; then pull_count=$(cat "$pull_counter"); fi
          pull_count=$((pull_count + 1))
          echo "$pull_count" > "$pull_counter"
          if [ "$pull_count" -le "$STUB_PULL_FAIL_TIMES" ]; then
            case "${STUB_PULL_FAIL_MODE:-transient}" in
              limit) echo "Error response from daemon: toomanyrequests: You have reached your pull rate limit." >&2 ;;
              missing) echo "failed to resolve reference ghcr.io/nextgridit-team/aegis-ssh-mcp:no-such-tag: not found" >&2 ;;
              disk) echo "Error response from daemon: write /var/lib/docker/tmp/pull: no space left on device" >&2 ;;
              *) echo "Error response from daemon: Get https://ghcr.io/v2/: authentication required" >&2 ;;
            esac
            exit 1
          fi
        fi
        echo "Image pulled"
        exit 0
        ;;
      up)
        if [ "${STUB_UP:-ok}" = "fail" ]; then
          echo "Error response from daemon: container failed to start" >&2
          exit 1
        fi
        echo "Container aegis-ssh-mcp Started"
        exit 0
        ;;
      logs)
        echo "aegis-ssh-mcp log line"
        exit 0
        ;;
      *) exit 0 ;;
    esac
    ;;
  *) exit 0 ;;
esac
"""

CURL_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'curl %s\n' "$*" >> "$STUB_LOG"; fi
if [ -n "${STUB_ENV_LOG:-}" ]; then env >> "$STUB_ENV_LOG"; fi
out=""
url=""
wcode=""
cfg=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w) wcode=$2; shift 2 ;;
    -K) cfg=$2; shift 2 ;;
    -H) shift 2 ;;
    --proto|--connect-timeout|--max-time) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
emit_status() {
  if [ -n "$wcode" ]; then printf '%s' "$1"; fi
}
fail_download() {
  if [ -n "$out" ] && [ "$out" != "/dev/null" ] && [ -n "${STUB_FAIL_BODY:-}" ]; then
    printf '%s' "$STUB_FAIL_BODY" > "$out"
  fi
  case "$1" in
    connection)
      emit_status 000
      echo "curl: (7) Failed to connect" >&2
      exit 7
      ;;
    *)
      emit_status "$1"
      echo "curl: (22) The requested URL returned error: $1" >&2
      if [ "$1" = "404" ]; then
        exit 22
      fi
      exit "${STUB_FAIL_RC:-22}"
      ;;
  esac
}
case "$url" in
  */mcp/*/sse)
    if [ "${STUB_AUTH_NEVER:-0}" = "1" ]; then
      emit_status 000
      exit 7
    fi
    if [ -n "$cfg" ]; then
      if [ ! -s "$cfg" ]; then
        emit_status 000
        exit 7
      fi
      if [ -n "${STUB_AUTH_TOKEN_STATUS:-}" ]; then
        emit_status "$STUB_AUTH_TOKEN_STATUS"
        exit 0
      fi
      emit_status 200
      exit 28
    fi
    if [ -n "${STUB_AUTH_WITHOUT_TOKEN:-}" ]; then
      emit_status "$STUB_AUTH_WITHOUT_TOKEN"
      exit 0
    fi
    emit_status 401
    exit 0
    ;;
esac
if [ -n "${STUB_FAIL_STATUS:-}" ]; then
  case "$url" in
    *"${STUB_FAIL_MATCH:-}"*)
      key=$(printf '%s' "$url" | tr '/:?&=' '______')
      counter_file="${STUB_COUNTER_DIR:?}/curl-${key}"
      count=0
      if [ -f "$counter_file" ]; then count=$(cat "$counter_file"); fi
      count=$((count + 1))
      echo "$count" > "$counter_file"
      if [ "$count" -le "${STUB_FAIL_TIMES:-1}" ]; then
        if [ "$STUB_FAIL_STATUS" = "connection" ]; then
          fail_download connection
        fi
        fail_download "$STUB_FAIL_STATUS"
      fi
      ;;
  esac
fi
case "$url" in
  */docker-compose.yml)
    case "${STUB_COMPOSE_MODE:-ok}" in
      half) head -c 400 "$STUB_COMPOSE_SOURCE" > "$out" ;;
      empty) : > "$out" ;;
      broken) echo "not a compose file" > "$out" ;;
      *) cp "$STUB_COMPOSE_SOURCE" "$out" ;;
    esac
    emit_status 200
    exit 0
    ;;
  */rules/*)
    rule_name=${url##*/}
    rule_source=${STUB_RULES_SOURCE:-/nonexistent}
    if [ -f "$rule_source/$rule_name" ]; then
      case "${STUB_RULES_MODE:-ok}" in
        empty) : > "$out" ;;
        bad) printf '{ "profile_name": "wrong" }\n' > "$out" ;;
        *) cp "$rule_source/$rule_name" "$out" ;;
      esac
      emit_status 200
      exit 0
    fi
    fail_download 404
    ;;
  *)
    fail_download 404
    ;;
esac
"""

SS_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'ss %s\n' "$*" >> "$STUB_LOG"; fi
for p in ${STUB_BUSY_PORTS:-}; do
  if [ -n "${STUB_PORT_OWNER:-}" ]; then
    printf 'LISTEN 0 0 127.0.0.1:%s 0.0.0.0:* users:(("%s",pid=1,fd=3))\n' "$p" "$STUB_PORT_OWNER"
  else
    printf 'LISTEN 0 0 127.0.0.1:%s 0.0.0.0:*\n' "$p"
  fi
done
exit 0
"""

COSIGN_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'cosign %s\n' "$*" >> "$STUB_LOG"; fi
if [ -n "${STUB_ENV_LOG:-}" ]; then env >> "$STUB_ENV_LOG"; fi
case "${1:-}" in
  verify)
    if [ "${STUB_COSIGN_MODE:-ok}" = "fail" ]; then
      echo "Error: no matching signatures" >&2
      exit 1
    fi
    echo "Verified OK"
    exit 0
    ;;
  *)
    echo "Verified OK"
    exit 0
    ;;
esac
"""

LSOF_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'lsof %s\n' "$*" >> "$STUB_LOG"; fi
exit 1
"""

UNAME_STUB = r"""
case "${1:-}" in
  -s) printf '%s\n' "${STUB_OS:-Linux}" ;;
  -m) printf '%s\n' "${STUB_ARCH:-x86_64}" ;;
  *) printf 'Linux\n' ;;
esac
"""

SLEEP_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'sleep %s\n' "$*" >> "$STUB_LOG"; fi
if [ "${STUB_SLEEP_ZERO:-0}" = "1" ]; then exit 0; fi
exec @SLEEP@ "$@"
"""

SSH_KEYSCAN_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'ssh-keyscan %s\n' "$*" >> "$STUB_LOG"; fi
if [ "${STUB_KEYSCAN_FAIL:-0}" = "1" ]; then exit 1; fi
key_type=$(awk '{ print $1 }' "$STUB_HOST_PUBKEY")
key_data=$(awk '{ print $2 }' "$STUB_HOST_PUBKEY")
printf '# 192.0.2.20:22 SSH-2.0-OpenSSH_9.9\n'
printf '192.0.2.20 %s %s\n' "$key_type" "$key_data"
exit 0
"""


def find_real(name):
    found = shutil.which(name)
    if found is None:
        raise RuntimeError(f"required host tool {name!r} not found")
    return found


class InstallScriptTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="aegis-ssh-mcp-install-test-")
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.ssh_dir = self.home / ".ssh"
        self.ssh_dir.mkdir(mode=0o700)
        self.ssh_sentinel = self.ssh_dir / "id_ed25519"
        self.ssh_sentinel.write_text("do not use me\n", encoding="utf-8")
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.log = self.root / "calls.log"
        self.env_log = self.root / "env.log"
        self.rules_source = ROOT / "rules"
        self.compose_source = self.root / "fixture-compose.yml"
        self.compose_source.write_bytes((ROOT / "docker-compose.yml").read_bytes())
        self.host_key = self.root / "host_ed25519"
        subprocess.run(
            [find_real("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-C", "fixture-host", "-f", str(self.host_key)],
            check=True,
        )
        self.host_pub = self.host_key.with_suffix(".pub")
        result = subprocess.run(
            [find_real("ssh-keygen"), "-lf", str(self.host_pub)],
            check=True,
            capture_output=True,
            text=True,
        )
        self.host_fingerprint = result.stdout.split()[1]

    def write_stub(self, bin_dir, name, body):
        path = bin_dir / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def make_bin(self, omit=()):
        bin_dir = Path(tempfile.mkdtemp(dir=self.root, prefix="bin-"))
        for name in REAL_TOOLS:
            if name in omit:
                continue
            real = shutil.which(name)
            if real:
                os.symlink(real, bin_dir / name)
        stubs = (
            ("docker", DOCKER_STUB),
            ("curl", CURL_STUB),
            ("ss", SS_STUB),
            ("lsof", LSOF_STUB),
            ("uname", UNAME_STUB),
            ("sleep", SLEEP_STUB.replace("@SLEEP@", find_real("sleep"))),
            ("ssh-keyscan", SSH_KEYSCAN_STUB),
            ("cosign", COSIGN_STUB),
        )
        for name, body in stubs:
            if name in omit:
                continue
            self.write_stub(bin_dir, name, body)
        return bin_dir

    def base_env(self, bin_dir, extra=None):
        counters = Path(tempfile.mkdtemp(dir=self.root, prefix="counters-"))
        env = {
            "PATH": str(bin_dir),
            "HOME": str(self.home),
            "TMPDIR": str(self.tmp),
            "LC_ALL": "C",
            "STUB_LOG": str(self.log),
            "STUB_ENV_LOG": str(self.env_log),
            "STUB_COUNTER_DIR": str(counters),
            "STUB_COMPOSE_SOURCE": str(self.compose_source),
            "STUB_RULES_SOURCE": str(self.rules_source),
            "STUB_HOST_PUBKEY": str(self.host_pub),
        }
        if extra:
            env.update(extra)
        return env

    def run_script(self, *args, extra_env=None, timeout=60, omit=()):
        env = self.base_env(self.make_bin(omit=omit), extra_env)
        return subprocess.run(
            ["/bin/sh", str(SCRIPT), *args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            start_new_session=True,
            check=False,
        )

    def run_piped(self, text, extra_env=None, timeout=60, args=()):
        env = self.base_env(self.make_bin(), extra_env)
        return subprocess.run(
            ["/bin/sh", "-s", "--", *args],
            input=text,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            start_new_session=True,
            check=False,
        )

    def run_with_pty(self, args, answer, extra_env=None, timeout=60):
        env = self.base_env(self.make_bin(), extra_env)
        master, slave = pty.openpty()

        def setup():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        process = subprocess.Popen(
            ["/bin/sh", str(SCRIPT), *args],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
            preexec_fn=setup,
            close_fds=True,
        )
        os.close(slave)
        if answer:
            os.write(master, answer)
        output = b""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
            elif process.poll() is not None:
                break
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
        return process.returncode, output.decode("utf-8", errors="replace")

    def read_env(self, directory):
        values = {}
        for line in (Path(directory) / ".env").read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key] = value
        return values

    def snapshot(self, directory):
        items = {}
        for path in sorted(Path(directory).rglob("*")):
            rel = str(path.relative_to(directory))
            mode = stat.S_IMODE(path.stat().st_mode)
            if path.is_dir():
                items[rel] = ("dir", mode)
            else:
                items[rel] = ("file", mode, hashlib.sha256(path.read_bytes()).hexdigest())
        return items

    def host_args(self, target, name="web-01", address="192.0.2.10", user="ops", profile="readonly-safe", port="18443", ssh_port="2222", fingerprint=None):
        args = [
            "--dir",
            str(target),
            "--port",
            port,
            "--host-name",
            name,
            "--host",
            address,
            "--ssh-port",
            ssh_port,
            "--ssh-user",
            user,
            "--profile",
            profile,
            "--fingerprint",
            fingerprint or self.host_fingerprint,
        ]
        return args

    def assert_no_changes(self, target):
        self.assertFalse(Path(target).exists())

    def log_text(self):
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def test_help_and_usage_errors(self):
        result = self.run_script("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ("--host-name", "--fingerprint", "--add-host", "--dry-run", "--port", "--version", "--file-ref"):
            self.assertIn(text, result.stdout)
        bad_cases = [
            ["--unknown"],
            ["--port", "0"],
            ["--port", "70000"],
            ["--port", "08"],
            ["--host-name", "Bad Name"],
            ["--host-name", "-bad"],
            ["--host", "192.0.2.1;rm"],
            ["--ssh-user", "root;id"],
            ["--ssh-port", "0"],
            ["--profile", "Bad_Profile"],
            ["--fingerprint", "SHA256:short"],
            ["--version", "bad tag"],
            ["--file-ref"],
            ["--file-ref", ""],
            ["--file-ref", "-x"],
            ["--file-ref", "../main"],
            ["--file-ref", "bad ref"],
            ["--file-ref", "swarm/main"],
            ["--dir"],
        ]
        for args in bad_cases:
            result = self.run_script(*args)
            self.assertEqual(result.returncode, 2, f"{args}: {result.stderr}")
            self.assertIn("Run with --help", result.stderr)
        self.assertFalse(self.log.exists(), "usage errors must not touch Docker or the network")

    def test_preflight_failures(self):
        target = self.root / "install-preflight"
        cases = [
            ({"STUB_OS": "FreeBSD"}, {}, "Linux and macOS"),
            ({"STUB_ARCH": "i686"}, {}, "64-bit"),
            ({"STUB_DOCKER_MODE": "not-running"}, {}, "Docker is not running"),
            ({"STUB_DOCKER_MODE": "permission"}, {}, "cannot use Docker"),
            ({"STUB_COMPOSE": "fail"}, {}, "Docker Compose v2 is not available"),
            ({}, {"omit": ("curl",)}, "curl is not installed"),
            ({}, {"omit": ("ssh-keygen",)}, "ssh-keygen is not installed"),
        ]
        for extra_env, kwargs, message in cases:
            target = self.root / f"preflight-{len(list(self.root.iterdir()))}"
            result = self.run_script("--dir", str(target), *self.host_args(target)[2:], extra_env=extra_env, **kwargs)
            self.assertEqual(result.returncode, 1, f"{extra_env}: {result.stdout}\n{result.stderr}")
            self.assertIn(message, result.stderr)
            self.assert_no_changes(target)

    def test_fresh_install_with_options(self):
        target = self.root / "install-fresh"
        result = self.run_script(*self.host_args(target))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.is_dir())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        for name in ("docker-compose.yml", "compose.local.yaml", ".env", ".rules.sha256"):
            self.assertTrue((target / name).is_file(), name)
        self.assertEqual(stat.S_IMODE((target / ".env").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((target / "configs").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((target / "keys").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((target / "rules").stat().st_mode), 0o755)

        config_path = target / "configs" / "web-01.json"
        self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o600)
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["config_type"], "host")
        self.assertEqual(config["alias"], "web-01")
        self.assertEqual(config["host_ip"], "192.0.2.10")
        self.assertEqual(config["ssh_port"], 2222)
        self.assertEqual(config["ssh_user"], "ops")
        self.assertEqual(config["auth_method"], "key")
        self.assertEqual(config["key_path"], "/keys/web-01_ed25519")
        self.assertEqual(config["rule_profile"], "readonly-safe")
        self.assertEqual(config["host_key_fingerprint"], self.host_fingerprint)
        self.assertEqual(config["timeout_seconds"], 30)
        self.assertEqual(len(config["api_keys"]), 1)
        token = config["api_keys"][0]
        self.assertRegex(token, HEX64)

        private_key = target / "keys" / "web-01_ed25519"
        public_key = target / "keys" / "web-01_ed25519.pub"
        self.assertEqual(stat.S_IMODE(private_key.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(public_key.stat().st_mode), 0o600)
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", private_key.read_text(encoding="utf-8"))
        public_line = public_key.read_text(encoding="utf-8").strip()
        self.assertTrue(public_line.startswith("ssh-ed25519 "), public_line)
        self.assertEqual(self.ssh_sentinel.read_text(encoding="utf-8"), "do not use me\n")
        self.assertEqual(sorted(p.name for p in self.ssh_dir.iterdir()), ["id_ed25519"])

        env = self.read_env(target)
        self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE_NAME}:latest")
        self.assertEqual(env["AEGIS_SSE_PORT"], "18443")
        self.assertEqual(env["AEGIS_SSE_BASE_URL"], "http://localhost:18443")
        self.assertEqual(env["COMPOSE_FILE"], "docker-compose.yml:compose.local.yaml")
        override = (target / "compose.local.yaml").read_text(encoding="utf-8")
        self.assertIn(f'user: "{os.getuid()}:{os.getgid()}"', override)
        self.assertNotIn("127.0.0.1:18443:18443", override)

        profile_files = sorted(p.name for p in (target / "rules").iterdir())
        expected_profiles = sorted(p.name for p in (ROOT / "rules").iterdir())
        self.assertEqual(profile_files, expected_profiles)
        for name in expected_profiles:
            self.assertEqual(stat.S_IMODE((target / "rules" / name).stat().st_mode), 0o644)
        manifest = (target / ".rules.sha256").read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(manifest), len(expected_profiles))

        self.assertIn(public_line, result.stdout)
        self.assertIn("http://localhost:18443/mcp/web-01/sse", result.stdout)
        self.assertEqual(result.stdout.count(token), 1, "the token is shown once at the end")
        self.assertIn(f'"Authorization": "Bearer {token}"', result.stdout)
        self.assertIn(f"aegis_ssh_{config['alias']}", result.stdout)
        self.assertIn(
            '"arguments":{"command":"uptime","reason":"Check that the host answers after installation"}',
            result.stdout,
        )
        check_start = result.stdout.index('\'{"jsonrpc":"2.0","id":2')
        check_end = result.stdout.index("'", check_start + 1)
        check_call = json.loads(result.stdout[check_start + 1 : check_end])
        self.assertEqual(
            check_call["params"]["arguments"],
            {"command": "uptime", "reason": "Check that the host answers after installation"},
        )
        self.assertIn("docker compose run --rm -T --no-deps", result.stdout)

        calls = self.log_text()
        self.assertIn("docker compose version", calls)
        self.assertIn("docker compose pull", calls)
        self.assertIn("docker compose up -d --wait", calls)
        self.assertNotIn(token, calls, "the token must never be in a process argument list")
        env_log = self.env_log.read_text(encoding="utf-8") if self.env_log.exists() else ""
        self.assertNotIn(token, env_log)
        self.assertEqual(list(self.tmp.iterdir()), [], "temporary downloads are removed")

    def test_dry_run_changes_nothing(self):
        target = self.root / "install-dry"
        result = self.run_script("--dry-run", *self.host_args(target))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Dry run: nothing was downloaded, created or started.", result.stdout)
        self.assertIn("web-01 at 192.0.2.10:2222 as ops, profile readonly-safe", result.stdout)
        self.assert_no_changes(target)
        calls = self.log_text()
        self.assertNotIn("curl", calls)
        self.assertNotIn("docker compose pull", calls)

    def test_download_retries_then_succeeds(self):
        target = self.root / "install-retry"
        result = self.run_script(
            *self.host_args(target),
            extra_env={
                "STUB_FAIL_MATCH": "docker-compose.yml",
                "STUB_FAIL_STATUS": "503",
                "STUB_FAIL_TIMES": "2",
                "STUB_SLEEP_ZERO": "1",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.log_text()
        self.assertIn("sleep 1", calls)
        self.assertIn("sleep 2", calls)

    def test_cut_transfer_with_status_200_is_retried(self):
        target = self.root / "install-cut"
        result = self.run_script(
            *self.host_args(target),
            extra_env={
                "STUB_FAIL_MATCH": "docker-compose.yml",
                "STUB_FAIL_STATUS": "200",
                "STUB_FAIL_RC": "18",
                "STUB_FAIL_TIMES": "1",
                "STUB_FAIL_BODY": "partly written body",
                "STUB_SLEEP_ZERO": "1",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("sleep 1", self.log_text())
        self.assertNotIn("partly written body", (target / "docker-compose.yml").read_text(encoding="utf-8"))

    def test_download_404_stops_once_and_leaves_nothing(self):
        target = self.root / "install-404"
        result = self.run_script(
            *self.host_args(target),
            extra_env={
                "STUB_FAIL_MATCH": "docker-compose.yml",
                "STUB_FAIL_STATUS": "404",
                "STUB_FAIL_TIMES": "99",
                "STUB_SLEEP_ZERO": "1",
            },
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("HTTP 404", result.stderr)
        self.assertNotIn("sleep", self.log_text())
        self.assertNotIn("docker compose pull", self.log_text())
        self.assert_no_changes(target)

    def test_incomplete_compose_is_refused(self):
        target = self.root / "install-half"
        result = self.run_script(*self.host_args(target), extra_env={"STUB_COMPOSE_MODE": "half"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("incomplete or is not an Aegis-SSH-MCP release file", result.stderr)
        self.assertNotIn("docker compose pull", self.log_text())
        self.assert_no_changes(target)

    def test_compose_published_outside_loopback_is_refused(self):
        target = self.root / "install-open-compose"
        bad = self.root / "bad-compose.yml"
        bad.write_text(
            (ROOT / "docker-compose.yml").read_text(encoding="utf-8").replace("127.0.0.1", "0.0.0.0"),
            encoding="utf-8",
        )
        result = self.run_script(
            *self.host_args(target),
            extra_env={"STUB_COMPOSE_SOURCE": str(bad)},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("incomplete or is not an Aegis-SSH-MCP release file", result.stderr)
        self.assert_no_changes(target)

    def test_bad_rule_profile_content_is_refused(self):
        target = self.root / "install-bad-rule"
        result = self.run_script(*self.host_args(target), extra_env={"STUB_RULES_MODE": "bad"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("rules/", result.stderr)
        self.assertNotIn("docker compose pull", self.log_text())
        self.assert_no_changes(target)

    def test_taken_port_fails_before_changes(self):
        target = self.root / "install-busy"
        result = self.run_script(
            *self.host_args(target, port="18444"),
            extra_env={"STUB_BUSY_PORTS": "18444", "STUB_PORT_OWNER": "nginx"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Port 18444 is already in use by nginx.", result.stdout)
        self.assertIn("--port 18443", result.stderr)
        self.assertNotIn("docker compose pull", self.log_text())
        self.assert_no_changes(target)

    def test_busy_port_prompt_reads_from_terminal(self):
        target = self.root / "install-busy-tty"
        args = self.host_args(target, port="80")
        returncode, output = self.run_with_pty(
            args,
            b"y\n",
            extra_env={"STUB_BUSY_PORTS": "80", "STUB_PORT_OWNER": "nginx"},
        )
        self.assertEqual(returncode, 0, output)
        self.assertIn("Port 80 is already in use by nginx.", output)
        self.assertIn("Use port 18443 instead? [y/N]", output)
        env = self.read_env(target)
        self.assertEqual(env["AEGIS_SSE_PORT"], "18443")

    def test_non_terminal_without_host_prepares_only(self):
        target = self.root / "install-prepare"
        result = self.run_script("--dir", str(target), "--port", "18445")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.is_dir())
        self.assertTrue((target / "docker-compose.yml").is_file())
        self.assertTrue((target / "compose.local.yaml").is_file())
        self.assertTrue((target / ".env").is_file())
        self.assertTrue((target / "configs").is_dir())
        self.assertTrue((target / "keys").is_dir())
        self.assertTrue((target / "rules").is_dir())
        self.assertEqual(list((target / "configs").iterdir()), [])
        self.assertEqual(list((target / "keys").iterdir()), [])
        self.assertEqual(stat.S_IMODE((target / "configs").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((target / "keys").stat().st_mode), 0o700)
        self.assertIn("nothing was started", result.stdout)
        self.assertIn("--host-name", result.stdout)
        self.assertIn("--fingerprint", result.stdout)
        calls = self.log_text()
        self.assertNotIn("docker compose pull", calls)
        self.assertNotIn("docker compose up", calls)

    def test_printed_commands_quote_folder_with_quotes_and_dollars(self):
        prepare_target = self.root / "install-'prepared-$folder"
        quoted_prepare = "'" + str(prepare_target).replace("'", "'\\''") + "'"
        prepare = self.run_script("--dir", str(prepare_target), "--port", "18451")
        self.assertEqual(prepare.returncode, 0, prepare.stdout + prepare.stderr)
        self.assertIn(f"--dir {quoted_prepare} --host-name", prepare.stdout)

        target = self.root / "install-'quoted-$folder"
        quoted = "'" + str(target).replace("'", "'\\''") + "'"
        full = self.run_script(*self.host_args(target, port="18452"))
        self.assertEqual(full.returncode, 0, full.stdout + full.stderr)
        command_lines = [line for line in full.stdout.splitlines() if line.startswith("cd ")]
        self.assertTrue(command_lines, full.stdout)
        self.assertTrue(command_lines[0].startswith(f"cd {quoted} && printf"), full.stdout)
        self.assertIn(f"To update later: cd {quoted} && docker compose pull", full.stdout)

    def test_non_terminal_with_host_requires_fingerprint(self):
        target = self.root / "install-no-fp"
        args = [
            "--dir", str(target), "--host-name", "web-01", "--host", "192.0.2.10",
            "--ssh-user", "ops", "--profile", "readonly-safe",
        ]
        result = self.run_script(*args)
        self.assertEqual(result.returncode, 1)
        self.assertIn("--fingerprint", result.stderr)
        self.assertNotIn("docker compose pull", self.log_text())
        self.assert_no_changes(target)

    def test_unknown_profile_fails_before_downloads(self):
        target = self.root / "install-bad-profile"
        result = self.run_script(*self.host_args(target, profile="no-such-profile"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not exist", result.stderr)
        self.assertNotIn("curl", self.log_text())
        self.assertNotIn("docker compose pull", self.log_text())
        self.assert_no_changes(target)

    def test_questions_from_terminal_with_defaults(self):
        target = self.root / "install-questions"
        answer = b"web-01\n192.0.2.20\n\nops\n\ny\n"
        returncode, output = self.run_with_pty(
            ["--dir", str(target), "--port", "18446"],
            answer,
        )
        self.assertEqual(returncode, 0, output)
        self.assertIn("Host name (lowercase letters, digits and hyphens):", output)
        self.assertIn("SSH port [22]:", output)
        self.assertIn("Rule profile [readonly-safe]:", output)
        self.assertIn("Host key fingerprint for 192.0.2.20 port 22:", output)
        self.assertIn("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", output)
        self.assertIn("Does this match the fingerprint shown on the host console? [y/N]", output)
        config = json.loads((target / "configs" / "web-01.json").read_text(encoding="utf-8"))
        self.assertEqual(config["host_ip"], "192.0.2.20")
        self.assertEqual(config["ssh_port"], 22)
        self.assertEqual(config["ssh_user"], "ops")
        self.assertEqual(config["rule_profile"], "readonly-safe")
        self.assertEqual(config["host_key_fingerprint"], self.host_fingerprint)

    def test_refused_fingerprint_installs_nothing(self):
        target = self.root / "install-refused-fp"
        answer = b"web-01\n192.0.2.20\n\nops\n\nn\n"
        returncode, output = self.run_with_pty(
            ["--dir", str(target), "--port", "18447"],
            answer,
        )
        self.assertEqual(returncode, 1, output)
        self.assertIn("Nothing was installed. The host fingerprint was not confirmed", output)
        self.assertNotIn("docker compose pull", self.log_text())
        self.assertNotIn("docker compose up", self.log_text())
        self.assert_no_changes(target)

    def test_existing_non_installation_folder_is_refused(self):
        target = self.root / "not-install"
        target.mkdir()
        keep = target / "keep.txt"
        keep.write_text("keep\n", encoding="utf-8")
        result = self.run_script(*self.host_args(target))
        self.assertEqual(result.returncode, 1)
        self.assertIn("already contains files and does not look like an Aegis-SSH-MCP installation", result.stderr)
        self.assertEqual(keep.read_text(encoding="utf-8"), "keep\n")
        self.assertNotIn("docker compose pull", self.log_text())

    def test_failed_install_keeps_a_folder_it_did_not_create(self):
        target = self.root / "empty-before"
        target.mkdir()
        result = self.run_script(*self.host_args(target), extra_env={"STUB_COMPOSE_MODE": "empty"})
        self.assertEqual(result.returncode, 1)
        self.assertTrue(target.is_dir())
        self.assertEqual(list(target.iterdir()), [])

    def test_failed_install_removes_only_its_own_folder(self):
        target = self.root / "created-then-failed"
        result = self.run_script(*self.host_args(target), extra_env={"STUB_COMPOSE_MODE": "empty"})
        self.assertEqual(result.returncode, 1)
        self.assertFalse(target.exists())

    def test_version_option_selects_file_ref_and_image_tag(self):
        target = self.root / "install-version"
        result = self.run_script("--version", "v1.2.3", *self.host_args(target))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("/v1.2.3/docker-compose.yml", self.log_text())
        env = self.read_env(target)
        self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE_NAME}:v1.2.3")

    def test_file_ref_downloads_files_from_that_ref(self):
        target = self.root / "install-file-ref"
        result = self.run_script("--file-ref", "v9.9.9", *self.host_args(target))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.log_text()
        self.assertIn("/Aegis-SSH-MCP/v9.9.9/docker-compose.yml", calls)
        self.assertIn("/Aegis-SSH-MCP/v9.9.9/rules/readonly-safe.json", calls)
        self.assertIn("/Aegis-SSH-MCP/v9.9.9/rules/linux-firewall-readonly.json", calls)
        self.assertNotIn("/Aegis-SSH-MCP/main/", calls)
        self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], f"{IMAGE_NAME}:latest")

    def test_file_ref_wins_over_the_version_ref(self):
        target = self.root / "install-file-ref-version"
        result = self.run_script("--file-ref=release-1.2", "--version", "v1.2.3", *self.host_args(target))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.log_text()
        self.assertIn("/Aegis-SSH-MCP/release-1.2/rules/readonly-safe.json", calls)
        self.assertNotIn("/v1.2.3/", calls)
        self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], f"{IMAGE_NAME}:v1.2.3")

    def test_file_ref_applies_to_an_update(self):
        target = self.root / "install-file-ref-update"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.log.unlink()
        second = self.run_script("--dir", str(target), "--file-ref", "v9.9.9")
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("/Aegis-SSH-MCP/v9.9.9/docker-compose.yml", self.log_text())
        self.assertIn("/Aegis-SSH-MCP/v9.9.9/rules/readonly-safe.json", self.log_text())

    def test_file_ref_refused_when_nothing_downloads(self):
        target = self.root / "install-file-ref-nothing"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        digest = "sha256:" + "a1" * 32
        pinned_image = f"{IMAGE_NAME}@{digest}"
        env_path = target / ".env"
        lines = [
            f"AEGIS_IMAGE={pinned_image}" if line.startswith("AEGIS_IMAGE=") else line
            for line in env_path.read_text(encoding="utf-8").splitlines()
        ]
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.log.unlink()

        pinned = self.run_script("--dir", str(target), "--file-ref", "v9.9.9")
        self.assertEqual(pinned.returncode, 1, pinned.stdout + pinned.stderr)
        self.assertIn("pinned to the image digest", pinned.stderr)
        self.assertNotIn("curl", self.log_text())

        add = self.run_script(
            "--dir", str(target), "--file-ref", "v9.9.9", "--add-host",
            "--host-name", "db-01", "--host", "192.0.2.30", "--ssh-user", "ops",
            "--fingerprint", self.host_fingerprint,
        )
        self.assertEqual(add.returncode, 1, add.stdout + add.stderr)
        self.assertIn("--add-host uses the rule profiles already installed", add.stderr)
        self.assertNotIn("curl", self.log_text())
        self.assertFalse((target / "configs" / "db-01.json").exists())

        moved = self.run_script("--dir", str(target), "--version", "latest", "--file-ref", "v9.9.9")
        self.assertEqual(moved.returncode, 0, moved.stdout + moved.stderr)
        self.assertIn("/Aegis-SSH-MCP/v9.9.9/docker-compose.yml", self.log_text())
        self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], f"{IMAGE_NAME}:latest")

    def test_second_run_updates_image_and_keeps_user_changes(self):
        target = self.root / "install-update"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        config_before = (target / "configs" / "web-01.json").read_bytes()
        key_before = (target / "keys" / "web-01_ed25519").read_bytes()
        changed_rule = target / "rules" / "docker-readonly.json"
        changed_rule.write_text(changed_rule.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        changed_bytes = changed_rule.read_bytes()
        original_compose = (target / "docker-compose.yml").read_bytes()
        (target / "docker-compose.yml").write_bytes(original_compose)

        alt_rules = self.root / "alt-rules"
        alt_rules.mkdir()
        for path in (ROOT / "rules").iterdir():
            data = path.read_text(encoding="utf-8")
            if path.name == "readonly-safe.json":
                data = data.replace('"profile_name": "readonly-safe"', '"profile_name": "readonly-safe"')
                data = data.replace('"^uptime(\\\\s+.*)?$",', '"^uptime(\\\\s+.*)?$",', 1)
                data = data.replace('"^id(\\\\s+.*)?$",', '"^uptime(\\\\s+.*)?$",\n    "^id(\\\\s+.*)?$",', 1)
            (alt_rules / path.name).write_text(data, encoding="utf-8")
        updated_before = (alt_rules / "readonly-safe.json").read_bytes()
        self.assertNotEqual(updated_before, (target / "rules" / "readonly-safe.json").read_bytes())

        old_image = self.read_env(target)["AEGIS_IMAGE"]
        result = self.run_script(
            "--dir", str(target), "--version", "v2.0.0",
            extra_env={"STUB_RULES_SOURCE": str(alt_rules)},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Kept the changed rule profile rules/docker-readonly.json.", result.stderr)
        self.assertEqual((target / "configs" / "web-01.json").read_bytes(), config_before)
        self.assertEqual((target / "keys" / "web-01_ed25519").read_bytes(), key_before)
        self.assertEqual(changed_rule.read_bytes(), changed_bytes)
        self.assertEqual((target / "rules" / "readonly-safe.json").read_bytes(), updated_before)
        self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], f"{IMAGE_NAME}:v2.0.0")
        self.assertIn("/v2.0.0/docker-compose.yml", self.log_text())
        self.assertGreaterEqual(self.log_text().count("docker compose pull"), 2)
        self.assertNotEqual(old_image, f"{IMAGE_NAME}:v2.0.0")
        app_logs = result.stdout + result.stderr
        self.assertNotIn("Nothing was installed", app_logs)

    def test_update_keeps_changed_profile_sidecar_pair(self):
        target = self.root / "install-sidecar-pair"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        profile = target / "rules" / "docker-readonly.json"
        sidecar = target / "rules" / "docker-readonly.lint-exceptions"
        profile.write_text(profile.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        sidecar.write_text(sidecar.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        profile_before = profile.read_bytes()
        sidecar_before = sidecar.read_bytes()

        alt_rules = self.root / "alt-sidecar-rules"
        alt_rules.mkdir()
        for path in (ROOT / "rules").iterdir():
            data = path.read_text(encoding="utf-8")
            if path.name.startswith("docker-readonly"):
                data += "\n\n"
            (alt_rules / path.name).write_text(data, encoding="utf-8")

        second = self.run_script(
            "--dir", str(target), "--version", "v2.1.0",
            extra_env={"STUB_RULES_SOURCE": str(alt_rules)},
        )
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("Kept the changed rule profile rules/docker-readonly.json.", second.stderr)
        self.assertEqual(profile.read_bytes(), profile_before)
        self.assertEqual(sidecar.read_bytes(), sidecar_before)

    def test_sidecar_missing_on_older_file_ref_is_tolerated(self):
        target = self.root / "install-old-rules"
        alt_rules = self.root / "old-ref-rules"
        alt_rules.mkdir()
        for path in (ROOT / "rules").glob("*.json"):
            (alt_rules / path.name).write_bytes(path.read_bytes())
        result = self.run_script(
            *self.host_args(target),
            extra_env={"STUB_RULES_SOURCE": str(alt_rules)},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        installed = sorted(p.name for p in (target / "rules").iterdir())
        self.assertEqual(installed, sorted(p.name for p in alt_rules.iterdir()))
        manifest = (target / ".rules.sha256").read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(manifest), len(installed))

    def test_rerun_keeps_digest_pinned_image(self):
        target = self.root / "install-digest"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        digest = "sha256:" + "a1" * 32
        pinned = f"{IMAGE_NAME}@{digest}"
        env_path = target / ".env"
        lines = [
            f"AEGIS_IMAGE={pinned}" if line.startswith("AEGIS_IMAGE=") else line
            for line in env_path.read_text(encoding="utf-8").splitlines()
        ]
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        alt_rules = self.root / "alt-pinned-rules"
        alt_rules.mkdir()
        for path in (ROOT / "rules").iterdir():
            data = path.read_text(encoding="utf-8")
            if path.name == "readonly-safe.json":
                data += "\n"
            (alt_rules / path.name).write_text(data, encoding="utf-8")
        alt_compose = self.root / "alt-pinned-compose.yml"
        alt_compose.write_bytes(self.compose_source.read_bytes() + b"# alternate\n")
        self.assertNotEqual(
            (alt_rules / "readonly-safe.json").read_bytes(),
            (target / "rules" / "readonly-safe.json").read_bytes(),
        )
        self.assertNotEqual(alt_compose.read_bytes(), (target / "docker-compose.yml").read_bytes())

        rules_before = self.snapshot(target / "rules")
        manifest_before = (target / ".rules.sha256").read_bytes()
        compose_before = (target / "docker-compose.yml").read_bytes()
        self.log.unlink()

        second = self.run_script(
            "--dir", str(target),
            extra_env={"STUB_RULES_SOURCE": str(alt_rules), "STUB_COMPOSE_SOURCE": str(alt_compose)},
        )
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], pinned)
        self.assertIn(
            f"pinned to the image digest {pinned}; keeping it, and keeping the installed rule profiles and docker-compose.yml unchanged",
            second.stdout,
        )
        self.assertIn("--version <tag>", second.stdout)
        self.assertGreaterEqual(self.log_text().count("docker compose pull"), 1)
        self.assertNotIn("raw.githubusercontent.com", self.log_text(), "a pinned rerun downloads nothing from main")
        self.assertEqual(self.snapshot(target / "rules"), rules_before)
        self.assertEqual((target / ".rules.sha256").read_bytes(), manifest_before)
        self.assertEqual((target / "docker-compose.yml").read_bytes(), compose_before)

        third = self.run_script(
            "--dir", str(target), "--version", "v3.0.0",
            extra_env={"STUB_RULES_SOURCE": str(alt_rules), "STUB_COMPOSE_SOURCE": str(alt_compose)},
        )
        self.assertEqual(third.returncode, 0, third.stdout + third.stderr)
        self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], f"{IMAGE_NAME}:v3.0.0")
        self.assertEqual(
            (target / "rules" / "readonly-safe.json").read_bytes(),
            (alt_rules / "readonly-safe.json").read_bytes(),
        )
        self.assertEqual((target / "docker-compose.yml").read_bytes(), alt_compose.read_bytes())

    def test_unrecognised_image_value_warns_and_uses_latest(self):
        target = self.root / "install-bad-image"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        env_path = target / ".env"
        original_lines = env_path.read_text(encoding="utf-8").splitlines()
        bad_values = [
            f"{IMAGE_NAME}@sha256:{'a1' * 31}a",
            f"{IMAGE_NAME}@sha256:{'A1' * 32}",
            "ghcr.io/example/other:1.0",
            "",
        ]
        for value in bad_values:
            self.log.unlink(missing_ok=True)
            if value:
                lines = [
                    f"AEGIS_IMAGE={value}" if line.startswith("AEGIS_IMAGE=") else line
                    for line in original_lines
                ]
            else:
                lines = [line for line in original_lines if not line.startswith("AEGIS_IMAGE=")]
            env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = self.run_script("--dir", str(target))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            shown = value or "(not set)"
            self.assertIn(f'The AEGIS_IMAGE value "{shown}"', result.stderr)
            self.assertIn(f"Using {IMAGE_NAME}:latest instead", result.stderr)
            self.assertIn("--version <tag>", result.stderr)
            self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], f"{IMAGE_NAME}:latest")
            self.assertGreaterEqual(self.log_text().count("docker compose pull"), 1)

    def test_add_host_keeps_existing_host(self):
        target = self.root / "install-add"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        config_before = (target / "configs" / "web-01.json").read_bytes()
        token_first = json.loads(config_before)["api_keys"][0]
        result = self.run_script(
            "--dir", str(target), "--add-host",
            "--host-name", "db-01", "--host", "192.0.2.30",
            "--ssh-user", "ops", "--profile", "docker-readonly",
            "--fingerprint", self.host_fingerprint,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((target / "configs" / "web-01.json").read_bytes(), config_before)
        self.assertTrue((target / "configs" / "db-01.json").is_file())
        self.assertTrue((target / "keys" / "db-01_ed25519").is_file())
        config = json.loads((target / "configs" / "db-01.json").read_text(encoding="utf-8"))
        self.assertEqual(config["rule_profile"], "docker-readonly")
        self.assertNotEqual(config["api_keys"][0], token_first)
        self.assertIn(config["api_keys"][0], result.stdout)
        self.assertIn("http://localhost:18443/mcp/db-01/sse", result.stdout)

        duplicate = self.run_script(
            "--dir", str(target), "--add-host",
            "--host-name", "web-01", "--host", "192.0.2.31",
            "--ssh-user", "ops", "--fingerprint", self.host_fingerprint,
        )
        self.assertEqual(duplicate.returncode, 1)
        self.assertIn("already exists", duplicate.stderr)

    def test_existing_incomplete_installation_is_refused(self):
        target = self.root / "install-incomplete"
        (target / "configs").mkdir(parents=True)
        (target / ".env").write_text("AEGIS_SSE_PORT=18448\n", encoding="utf-8")
        result = self.run_script("--dir", str(target))
        self.assertEqual(result.returncode, 1)
        self.assertIn("incomplete", result.stderr)
        self.assertNotIn("docker compose pull", self.log_text())

    def test_pull_and_start_failures_say_how_to_continue(self):
        target = self.root / "install-pull-fail"
        result = self.run_script(
            *self.host_args(target),
            extra_env={
                "STUB_PULL_FAIL_TIMES": "99",
                "STUB_PULL_FAIL_MODE": "transient",
                "STUB_SLEEP_ZERO": "1",
            },
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("nothing is lost", result.stderr)
        self.assertIn("docker compose pull", result.stderr)
        self.assertTrue((target / "configs" / "web-01.json").is_file())

        target2 = self.root / "install-up-fail"
        result = self.run_script(*self.host_args(target2), extra_env={"STUB_UP": "fail"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Aegis-SSH-MCP did not start", result.stderr)
        self.assertIn("docker compose up -d", result.stderr)
        self.assertIn("aegis-ssh-mcp log line", result.stderr)

    def test_gateway_must_refuse_a_call_without_token(self):
        target = self.root / "install-unauthenticated"
        result = self.run_script(
            *self.host_args(target),
            extra_env={"STUB_AUTH_WITHOUT_TOKEN": "200"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("answered without a bearer token", result.stderr)

    def test_gateway_must_accept_the_new_token(self):
        target = self.root / "install-token-rejected"
        result = self.run_script(
            *self.host_args(target),
            extra_env={"STUB_AUTH_TOKEN_STATUS": "403"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not accept the new bearer token", result.stderr)

    def test_gateway_never_becoming_ready_fails(self):
        target = self.root / "install-not-ready"
        result = self.run_script(
            *self.host_args(target),
            extra_env={"STUB_AUTH_NEVER": "1", "STUB_SLEEP_ZERO": "1"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not answer on 127.0.0.1:18443 within 60 seconds", result.stderr)

    def test_piped_script_runs_from_standard_input(self):
        target = self.root / "install-piped"
        text = SCRIPT.read_text(encoding="utf-8")
        args = [
            "--dir", str(target), "--port", "18449",
            "--host-name", "web-01", "--host", "192.0.2.10",
            "--ssh-port", "2222", "--ssh-user", "ops",
            "--profile", "readonly-safe", "--fingerprint", self.host_fingerprint,
        ]
        result = self.run_piped(text, args=args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((target / "configs" / "web-01.json").is_file())

    def test_truncated_script_defines_nothing(self):
        target = self.root / "install-truncated"
        text = SCRIPT.read_text(encoding="utf-8")
        truncated = text[: len(text) // 2]
        result = self.run_piped(truncated)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(target.exists())

    def test_image_signature_is_checked_with_the_exact_workflow_identity(self):
        target = self.root / "install-signature"
        result = self.run_script(*self.host_args(target))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        expected = (
            "cosign verify --certificate-identity "
            "https://github.com/nextgridit-team/Aegis-SSH-MCP/.github/workflows/docker-publish.yml@refs/heads/main "
            "--certificate-oidc-issuer https://token.actions.githubusercontent.com "
            f"{IMAGE_NAME}:latest"
        )
        self.assertIn(expected, self.log_text())
        self.assertIn(
            f"Verified the image signature of {IMAGE_NAME}:latest from "
            "https://github.com/nextgridit-team/Aegis-SSH-MCP/.github/workflows/docker-publish.yml@refs/heads/main",
            result.stderr,
        )

    def test_image_signature_identity_follows_the_image_tag(self):
        tag_target = self.root / "install-signature-tag"
        tag = self.run_script("--version", "v1.2.3", *self.host_args(tag_target))
        self.assertEqual(tag.returncode, 0, tag.stdout + tag.stderr)
        self.assertIn(
            "cosign verify --certificate-identity "
            "https://github.com/nextgridit-team/Aegis-SSH-MCP/.github/workflows/docker-publish.yml@refs/tags/v1.2.3 "
            "--certificate-oidc-issuer https://token.actions.githubusercontent.com "
            f"{IMAGE_NAME}:v1.2.3",
            self.log_text(),
        )

        self.log.unlink()
        sha_target = self.root / "install-signature-sha"
        commit = "a" * 40
        sha = self.run_script("--version", f"sha-{commit}", *self.host_args(sha_target))
        self.assertEqual(sha.returncode, 0, sha.stdout + sha.stderr)
        self.assertIn(
            "cosign verify --certificate-identity "
            "https://github.com/nextgridit-team/Aegis-SSH-MCP/.github/workflows/docker-publish.yml@refs/heads/main "
            "--certificate-oidc-issuer https://token.actions.githubusercontent.com "
            f"{IMAGE_NAME}:sha-{commit}",
            self.log_text(),
        )

    def test_digest_pin_checks_the_project_workflow_identity(self):
        target = self.root / "install-signature-digest"
        first = self.run_script(*self.host_args(target))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        digest = "sha256:" + "a1" * 32
        pinned = f"{IMAGE_NAME}@{digest}"
        env_path = target / ".env"
        lines = [
            f"AEGIS_IMAGE={pinned}" if line.startswith("AEGIS_IMAGE=") else line
            for line in env_path.read_text(encoding="utf-8").splitlines()
        ]
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.log.unlink()

        second = self.run_script("--dir", str(target))
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        regexp = r"^https://github\.com/nextgridit-team/Aegis-SSH-MCP/\.github/workflows/docker-publish\.yml@refs/(heads/main|tags/[^/]+)$"
        self.assertIn(
            f"cosign verify --certificate-identity-regexp {regexp} "
            f"--certificate-oidc-issuer https://token.actions.githubusercontent.com {pinned}",
            self.log_text(),
        )
        self.assertIn("Verified the image signature of", second.stderr)

    def test_installer_says_plainly_when_cosign_is_missing(self):
        target = self.root / "install-no-cosign"
        result = self.run_script(*self.host_args(target), omit=("cosign",))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            f"cosign is not installed, so the image signature of {IMAGE_NAME}:latest was not checked",
            result.stderr,
        )
        self.assertIn("was not checked", result.stderr)
        self.assertNotIn("Verified the image signature", result.stderr)
        self.assertNotIn("cosign verify", self.log_text())

    def test_failed_image_signature_check_stops_before_start(self):
        target = self.root / "install-bad-signature"
        result = self.run_script(
            *self.host_args(target),
            extra_env={"STUB_COSIGN_MODE": "fail"},
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("The image signature check failed", result.stderr)
        self.assertIn("Nothing was started", result.stderr)
        self.assertNotIn("Verified the image signature", result.stderr)
        self.assertNotIn("docker compose up", self.log_text())
        self.assertIn("docker compose pull", self.log_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
