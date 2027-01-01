#!/usr/bin/env python3
"""Self-test for scripts/verify-image.sh with stand-in docker and cosign tools.

The script must check the Sigstore signature and both attestations against the
exact publishing workflow identity before it pulls or starts anything, and it
must refuse to report success when cosign is missing or a check fails.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify-image.sh"
IMAGE_NAME = "ghcr.io/nextgridit-team/aegis-ssh-mcp"
DIGEST = "sha256:" + "a1" * 32
IMAGE_REF = f"{IMAGE_NAME}@{DIGEST}"
IDENTITY = (
    "https://github.com/nextgridit-team/Aegis-SSH-MCP/"
    ".github/workflows/docker-publish.yml@refs/heads/main"
)
ISSUER = "https://token.actions.githubusercontent.com"

COSIGN_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'cosign %s\n' "$*" >> "$STUB_LOG"; fi
case "${1:-}" in
  verify)
    if [ "${STUB_COSIGN_VERIFY:-ok}" = "fail" ]; then
      echo "Error: no matching signatures" >&2
      exit 1
    fi
    echo "Verified OK"
    exit 0
    ;;
  verify-attestation)
    type=""
    previous=""
    for argument in "$@"; do
      if [ "$previous" = "--type" ]; then type=$argument; fi
      previous=$argument
    done
    if [ "${STUB_COSIGN_ATTEST:-ok}" = "fail" ] || [ "${STUB_COSIGN_ATTEST_TYPE:-}" = "$type" ]; then
      echo "Error: no matching attestations for $type" >&2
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

DOCKER_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'docker %s\n' "$*" >> "$STUB_LOG"; fi
case "${1:-}" in
  pull)
    if [ "${STUB_DOCKER_PULL:-ok}" = "fail" ]; then
      echo "Error response from daemon: not found" >&2
      exit 1
    fi
    exit 0
    ;;
  image)
    if [ "${2:-}" = "inspect" ]; then
      printf '%s\n' "${STUB_REPO_DIGESTS:-}"
      exit 0
    fi
    exit 0
    ;;
  run)
    cat >/dev/null
    if [ "${STUB_INIT:-ok}" = "fail" ]; then
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{}}'
      exit 0
    fi
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"aegis-ssh-mcp","version":"v1.2.3"}}}'
    exit 0
    ;;
esac
exit 0
"""

REAL_TOOLS = ("cat", "grep", "head", "sed")


class VerifyImageTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="aegis-verify-image-test-")
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.log = self.root / "calls.log"
        self.repo_digests = f"{IMAGE_NAME}@{DIGEST}"

    def write_stub(self, directory, name, body):
        path = directory / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def make_bin(self, omit=()):
        directory = Path(tempfile.mkdtemp(dir=self.root, prefix="bin-"))
        for name in REAL_TOOLS:
            real = shutil.which(name)
            if real is None:
                raise RuntimeError(f"required host tool {name!r} not found")
            os.symlink(real, directory / name)
        for name, body in (("cosign", COSIGN_STUB), ("docker", DOCKER_STUB)):
            if name not in omit:
                self.write_stub(directory, name, body)
        return directory

    def run_script(self, *args, extra_env=None, omit=()):
        env = {
            "PATH": str(self.make_bin(omit=omit)),
            "LC_ALL": "C",
            "STUB_LOG": str(self.log),
            "STUB_REPO_DIGESTS": self.repo_digests,
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["/bin/sh", str(SCRIPT), *args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def log_text(self):
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def cosign_calls(self):
        return [line for line in self.log_text().splitlines() if line.startswith("cosign ")]

    def test_usage_error_checks_nothing(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("usage:", result.stderr)
        self.assertFalse(self.log.exists(), "usage errors must not call cosign or docker")

    def test_missing_cosign_refuses_to_claim_verification(self):
        result = self.run_script(IMAGE_REF, omit=("cosign",))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("cannot check the image signature: cosign is not installed", result.stderr)
        self.assertIn("was not verified", result.stderr)
        self.assertNotIn("ok:", result.stdout)
        self.assertNotIn("docker", self.log_text())

    def test_digest_reference_checks_signature_attestations_and_digest(self):
        result = self.run_script(IMAGE_REF)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.cosign_calls()
        self.assertEqual(len(calls), 3, calls)
        self.assertTrue(calls[0].startswith("cosign verify --certificate-identity "), calls[0])
        self.assertIn(f"--certificate-identity {IDENTITY} ", calls[0])
        self.assertIn(f"--certificate-oidc-issuer {ISSUER} ", calls[0])
        self.assertTrue(calls[0].endswith(f" {IMAGE_REF}"), calls[0])
        self.assertIn("cosign verify-attestation --type spdxjson ", calls[1])
        self.assertIn(f"--certificate-identity {IDENTITY} ", calls[1])
        self.assertIn("cosign verify-attestation --type slsaprovenance1 ", calls[2])
        self.assertIn(f"--certificate-identity {IDENTITY} ", calls[2])
        self.assertIn(f"ok: signature matches {IDENTITY}", result.stdout)
        self.assertIn(f"ok: SBOM and provenance attestations match {IDENTITY}", result.stdout)
        self.assertIn(f"docker pull {IMAGE_REF}", self.log_text())
        self.assertIn(f"docker run --rm -i --network none {IMAGE_REF}", self.log_text())
        self.assertIn(f"ok: digest {DIGEST}", result.stdout)
        self.assertIn("version: v1.2.3", result.stdout)

    def test_tag_reference_uses_the_tag_identity(self):
        tag_ref = f"{IMAGE_NAME}:v1.2.3"
        tag_identity = (
            "https://github.com/nextgridit-team/Aegis-SSH-MCP/"
            ".github/workflows/docker-publish.yml@refs/tags/v1.2.3"
        )
        result = self.run_script(tag_ref)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for call in self.cosign_calls():
            self.assertIn(f"--certificate-identity {tag_identity} ", call)
        self.assertIn(f"ok: signature matches {tag_identity}", result.stdout)
        self.assertIn("reference is not digest-pinned", result.stderr)
        self.assertIn(f"docker pull {tag_ref}", self.log_text())

    def test_explicit_workflow_ref_overrides_the_default(self):
        tag_identity = (
            "https://github.com/nextgridit-team/Aegis-SSH-MCP/"
            ".github/workflows/docker-publish.yml@refs/tags/v1.2.3"
        )
        result = self.run_script(IMAGE_REF, "refs/tags/v1.2.3")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"--certificate-identity {tag_identity} ", self.cosign_calls()[0])
        self.assertIn(f"ok: signature matches {tag_identity}", result.stdout)

    def test_unknown_workflow_ref_is_refused(self):
        result = self.run_script(IMAGE_REF, "refs/heads/feature")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("workflow-ref must be refs/heads/main or refs/tags/<tag>", result.stderr)
        self.assertFalse(self.log.exists())

    def test_failed_signature_check_stops_before_pull(self):
        result = self.run_script(IMAGE_REF, extra_env={"STUB_COSIGN_VERIFY": "fail"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("image signature verification failed", result.stderr)
        self.assertIn(f"expected identity {IDENTITY}", result.stderr)
        self.assertNotIn("ok:", result.stdout)
        self.assertNotIn("verify-attestation", self.log_text())
        self.assertNotIn("docker pull", self.log_text())

    def test_failed_sbom_attestation_stops_before_pull(self):
        result = self.run_script(IMAGE_REF, extra_env={"STUB_COSIGN_ATTEST_TYPE": "spdxjson"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("SBOM attestation verification failed", result.stderr)
        self.assertNotIn("attestations match", result.stdout)
        self.assertNotIn("docker pull", self.log_text())

    def test_failed_provenance_attestation_stops_before_pull(self):
        result = self.run_script(
            IMAGE_REF,
            extra_env={"STUB_COSIGN_ATTEST_TYPE": "slsaprovenance1"},
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("provenance attestation verification failed", result.stderr)
        self.assertNotIn("attestations match", result.stdout)
        self.assertNotIn("docker pull", self.log_text())

    def test_digest_mismatch_is_refused(self):
        other = "sha256:" + "b2" * 32
        result = self.run_script(IMAGE_REF, extra_env={"STUB_REPO_DIGESTS": f"{IMAGE_NAME}@{other}"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"digest mismatch: {IMAGE_REF} did not resolve to {DIGEST}", result.stderr)
        self.assertIn(f"docker pull {IMAGE_REF}", self.log_text())
        self.assertNotIn("docker run", self.log_text())

    def test_failed_initialize_is_refused(self):
        result = self.run_script(IMAGE_REF, extra_env={"STUB_INIT": "fail"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("initialize failed:", result.stderr)
        self.assertIn(f"ok: signature matches {IDENTITY}", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
