#!/usr/bin/env python3
"""Self-test for the Unraid template validation and the committed template.

The real template and the gateway repository must pass, and a set of small
mutations must each fail with the matching reason: invalid XML, an invented
environment variable, privileged mode, a capability, a missing configuration
attribute, a colliding default port, a WebUI or shell, the wrong image tag, an
unknown category, a default host or token, a missing backup warning, a missing
firewall note and a loosened TLS setting.
"""
from pathlib import Path
import tempfile
import unittest

import unraid_template

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / unraid_template.TEMPLATE_PATH


class UnraidTemplateTest(unittest.TestCase):
    """Validate the committed template and prove each check rejects a mutation."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aegis-unraid-template-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.original = TEMPLATE.read_text(encoding="utf-8")

    def mutate(self, old: str, new: str) -> list[str]:
        """Write a copy with one replacement and return its validation problems."""
        self.assertIn(old, self.original, f"mutation anchor not found: {old!r}")
        changed = self.original.replace(old, new, 1)
        path = self.tmp / "aegis-ssh-mcp.xml"
        path.write_text(changed, encoding="utf-8")
        return unraid_template.validate_template(path, ROOT)

    def test_committed_template_is_valid(self) -> None:
        problems = unraid_template.validate_template(TEMPLATE, ROOT)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_reads_all_config_entries_for_the_runtime_test(self) -> None:
        spec = unraid_template.load_spec(TEMPLATE)
        self.assertEqual(spec.name, "aegis-ssh-mcp")
        self.assertEqual(spec.repository, "ghcr.io/nextgridit-team/aegis-ssh-mcp:latest")
        self.assertIn("--user=99:100", spec.extra_params)
        targets = {(entry.kind, entry.target) for entry in spec.configs}
        self.assertIn(("Path", "/config"), targets)
        self.assertIn(("Port", "8443"), targets)
        self.assertIn(("Variable", "AEGIS_SETUP_HOST_NAME"), targets)
        self.assertIn(("Variable", "AEGIS_SSE_BASE_URL"), targets)

    def test_rejects_invalid_xml(self) -> None:
        problems = self.mutate("<Name>aegis-ssh-mcp</Name>", "<Name>aegis & mcp</Name>")
        self.assertTrue(any("not valid XML" in problem for problem in problems), problems)

    def test_rejects_unknown_gateway_setting(self) -> None:
        problems = self.mutate(
            'Target="AEGIS_SETUP_SSH_PORT"',
            'Target="AEGIS_SETUP_SSH_PORRT"',
        )
        self.assertTrue(
            any("AEGIS_SETUP_SSH_PORRT" in problem and "does not exist in Aegis" in problem for problem in problems),
            problems,
        )

    def test_rejects_privileged_and_added_capability(self) -> None:
        problems = self.mutate("--cap-drop=ALL", "--cap-drop=ALL --cap-add=NET_ADMIN")
        self.assertTrue(any("--cap-add=NET_ADMIN" in problem for problem in problems), problems)
        problems = self.mutate("<Privileged>false</Privileged>", "<Privileged>true</Privileged>")
        self.assertTrue(any("Privileged" in problem for problem in problems), problems)

    def test_rejects_missing_read_only_root(self) -> None:
        problems = self.mutate(" --read-only", "")
        self.assertTrue(any("--read-only" in problem for problem in problems), problems)

    def test_rejects_missing_config_attribute(self) -> None:
        problems = self.mutate(
            'Name="Appdata" Target="/config" Default="/mnt/user/appdata/aegis-ssh-mcp" Mode="rw"',
            'Name="Appdata" Target="/config" Default="/mnt/user/appdata/aegis-ssh-mcp"',
        )
        self.assertTrue(any("missing attributes: Mode" in problem for problem in problems), problems)

    def test_rejects_colliding_port_and_missing_warning(self) -> None:
        problems = self.mutate(
            'Name="MCP port" Target="8443" Default="8443"',
            'Name="MCP port" Target="8443" Default="22"',
        )
        self.assertTrue(any("collides with Unraid" in problem for problem in problems), problems)
        problems = self.mutate("do not forward it on your router", "keep it private")
        self.assertTrue(any("do not forward" in problem for problem in problems), problems)

    def test_rejects_webui_and_shell(self) -> None:
        problems = self.mutate(
            "<Network>bridge</Network>",
            "<Network>bridge</Network>\n  <WebUI>https://[IP]:[PORT:8443]/</WebUI>",
        )
        self.assertTrue(any("WebUI" in problem for problem in problems), problems)
        problems = self.mutate(
            "<Network>bridge</Network>",
            "<Network>bridge</Network>\n  <Shell>bash</Shell>",
        )
        self.assertTrue(any("Shell" in problem for problem in problems), problems)

    def test_rejects_wrong_image_tag_beta_and_category(self) -> None:
        problems = self.mutate("aegis-ssh-mcp:latest", "aegis-ssh-mcp:stable")
        self.assertTrue(any("latest" in problem for problem in problems), problems)
        problems = self.mutate("<Beta>true</Beta>", "<Beta>false</Beta>")
        self.assertTrue(any("Beta" in problem for problem in problems), problems)
        problems = self.mutate("Security: Network:Management", "MadeUpCategory:")
        self.assertTrue(any("unknown Community Apps category" in problem for problem in problems), problems)

    def test_rejects_default_host_and_default_token(self) -> None:
        problems = self.mutate(
            'Name="Host address" Target="AEGIS_SETUP_HOST_ADDRESS" Default=""',
            'Name="Host address" Target="AEGIS_SETUP_HOST_ADDRESS" Default="192.168.1.10"',
        )
        self.assertTrue(any("no default token or host" in problem for problem in problems), problems)
        problems = self.mutate(
            '<Config Name="Rule profile" Target="AEGIS_SETUP_PROFILE"',
            '  <Config Name="API token" Target="AEGIS_API_TOKEN" Default="abc123" Mode="" Description="x" Type="Variable" Display="advanced" Required="false" Mask="true"/>\n  <Config Name="Rule profile" Target="AEGIS_SETUP_PROFILE"',
        )
        self.assertTrue(any("default credential" in problem for problem in problems), problems)

    def test_rejects_cleartext_tls_override(self) -> None:
        problems = self.mutate(
            "</Container>",
            '  <Config Name="Disable TLS" Target="AEGIS_SSE_DISABLE_TLS" Default="true" Mode="" Description="x" Type="Variable" Display="advanced" Required="false" Mask="false"/>\n</Container>',
        )
        self.assertTrue(any("AEGIS_SSE_DISABLE_TLS" in problem for problem in problems), problems)

    def test_rejects_missing_backup_note(self) -> None:
        problems = self.mutate("Back it up: ", "Keep it somewhere: ")
        self.assertTrue(any("back it up" in problem for problem in problems), problems)
        problems = self.mutate("runs as 65532", "runs as a low user")
        self.assertTrue(any("65532" in problem for problem in problems), problems)

    def test_rejects_missing_icon_or_bad_icon_host(self) -> None:
        problems = self.mutate(
            unraid_template.ICON_URL,
            "https://example.com/aegis-ssh-mcp.png",
        )
        self.assertTrue(any("Icon" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
