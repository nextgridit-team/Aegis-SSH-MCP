#!/usr/bin/env python3
"""Read and validate the Unraid template stored under deploy/unraid.

The repository keeps the template as the source for its own public template
repository.  This module holds the checks shared by the static self-test and
the Docker runtime test; every setting the template passes is checked against
the gateway source, so a typo, a removed setting or a loosened default fails
here.
"""
from pathlib import Path
from typing import NamedTuple
import re
import shlex
import xml.etree.ElementTree as ET

TEMPLATE_PATH = Path("deploy/unraid/aegis-ssh-mcp.xml")
CONFIG_ATTRIBUTES = ("Name", "Target", "Default", "Mode", "Description", "Type", "Display", "Required", "Mask")
CONFIG_TYPES = {"Path", "Port", "Variable", "Label", "Device"}
IMAGE = "ghcr.io/nextgridit-team/aegis-ssh-mcp"
IMAGE_TAG = "latest"
RAW_TEMPLATE_HOST = "https://raw.githubusercontent.com/nextgridit-team/unraid-templates/main/"
ICON_URL = RAW_TEMPLATE_HOST + "images/aegis-ssh-mcp.png"
TEMPLATE_URL = RAW_TEMPLATE_HOST + "templates/aegis-ssh-mcp.xml"
README_URL = "https://github.com/nextgridit-team/Aegis-SSH-MCP/blob/main/docs/unraid.md"
ALLOWED_CATEGORIES = {
    "AI:", "Backup:", "Cloud:", "Crypto:", "Downloaders:", "Drivers:", "GameServers:",
    "HomeAutomation:", "MediaApp:", "MediaApp:Books", "MediaApp:Music", "MediaApp:Photos",
    "MediaApp:Video", "MediaApp:Other", "MediaServer:", "MediaServer:Books", "MediaServer:Music",
    "MediaServer:Photos", "MediaServer:Video", "MediaServer:Other", "Network:", "Network:DNS",
    "Network:FTP", "Network:Management", "Network:Messenger", "Network:Proxy", "Network:Voip",
    "Network:VPN", "Network:Privacy", "Network:Web", "Network:Other", "Plugins:", "Productivity:",
    "Security:", "Tools:", "Tools:System", "Tools:Utilities", "Other:",
}
UNRAID_RESERVED_PORTS = {
    22: "SSH service",
    80: "web interface",
    139: "SMB service",
    443: "web interface",
    445: "SMB service",
}
ALLOWED_EXTRA_PARAMS = {
    "--user", "--read-only", "--tmpfs", "--cap-drop", "--security-opt", "--restart",
    "--stop-timeout", "--log-driver", "--log-opt",
}
VALUE_OPTIONS = {
    "--user", "--tmpfs", "--cap-drop", "--security-opt", "--restart", "--stop-timeout",
    "--log-driver", "--log-opt",
}
REQUIRED_TAGS = (
    "Name", "Repository", "Registry", "Support", "Project", "ReadMe", "Overview", "Category",
    "License", "Beta", "Privileged", "Icon", "TemplateURL", "ExtraParams",
)
REQUIRED_VARIABLE_DEFAULTS = {
    "AEGIS_SETUP": "true",
    "AEGIS_TRANSPORT": "sse",
    "AEGIS_CONFIGS_DIR": "/config/configs",
    "AEGIS_KEYS_DIR": "/config/keys",
    "AEGIS_RULES_DIR": "/rules",
    "AEGIS_SSE_TLS_CERT_FILE": "/config/certs/tls.crt",
    "AEGIS_SSE_TLS_KEY_FILE": "/config/certs/tls.key",
    "AEGIS_SETUP_SSH_PORT": "22",
    "AEGIS_SETUP_PROFILE": "readonly-safe",
}
EMPTY_REQUIRED_VARIABLES = (
    "AEGIS_SETUP_HOST_NAME",
    "AEGIS_SETUP_HOST_ADDRESS",
    "AEGIS_SETUP_SSH_USER",
    "AEGIS_SETUP_HOST_FINGERPRINT",
    "AEGIS_SSE_BASE_URL",
)
REQUIRED_VARIABLES = set(REQUIRED_VARIABLE_DEFAULTS) | set(EMPTY_REQUIRED_VARIABLES)


class TemplateError(Exception):
    """The template file cannot be read or parsed as XML."""


class ConfigEntry(NamedTuple):
    """One Config element of an Unraid template with all nine attributes."""

    name: str
    target: str
    default: str
    mode: str
    description: str
    kind: str
    display: str
    required: str
    mask: str


class TemplateSpec(NamedTuple):
    """The template fields the runtime test needs to run the container."""

    name: str
    repository: str
    extra_params: list[str]
    configs: list[ConfigEntry]


def parse_xml(path: Path) -> ET.Element:
    """Parse one XML file, turning parse and read failures into TemplateError."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise TemplateError(f"cannot read {path}: {error}") from error
    try:
        return ET.fromstring(text)
    except ET.ParseError as error:
        raise TemplateError(f"{path} is not valid XML: {error}") from error


def text_of(root: ET.Element, tag: str) -> str:
    """Return the stripped text of the first child with this tag, or empty."""
    element = root.find(tag)
    return (element.text or "").strip() if element is not None else ""


def configs_of(root: ET.Element) -> list[ConfigEntry]:
    """Return every Config element as a ConfigEntry; missing attributes stay empty."""
    entries = []
    for element in root.findall("Config"):
        values = [element.attrib.get(attribute, "") for attribute in CONFIG_ATTRIBUTES]
        entries.append(ConfigEntry(*values))
    return entries


def load_spec(path: Path) -> TemplateSpec:
    """Read the container name, repository, ExtraParams and Config entries."""
    root = parse_xml(path)
    if root.tag != "Container":
        raise TemplateError(f"{path}: root element must be Container")
    params = shlex.split(text_of(root, "ExtraParams"))
    return TemplateSpec(text_of(root, "Name"), text_of(root, "Repository"), params, configs_of(root))


def gateway_environment_names(repo_root: Path) -> set[str]:
    """Return AEGIS_* environment variable names referenced by Go sources."""
    names: set[str] = set()
    for path in repo_root.rglob("*.go"):
        if path.name.endswith("_test.go") or ".git" in path.parts:
            continue
        source = path.read_text(encoding="utf-8")
        names.update(re.findall(r'"(AEGIS_[A-Z0-9_]+)"', source))
    return names


def gateway_listener_port(repo_root: Path) -> str:
    """Return the default container port from AEGIS_SSE_ADDR in main.go."""
    source = (repo_root / "main.go").read_text(encoding="utf-8")
    match = re.search(r'envOrDefault\("AEGIS_SSE_ADDR", ":(\d+)"\)', source)
    if match is None:
        raise TemplateError("main.go no longer defines a default for AEGIS_SSE_ADDR")
    return match.group(1)


def check_common_fields(root: ET.Element) -> list[str]:
    """Check the metadata tags every Unraid Docker template needs."""
    problems = []
    for tag in REQUIRED_TAGS:
        if not text_of(root, tag):
            problems.append(f"missing or empty <{tag}>")
    name = text_of(root, "Name")
    if name and name != "aegis-ssh-mcp":
        problems.append(f"<Name> must be aegis-ssh-mcp, not {name!r}")
    if name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        problems.append(f"<Name> contains characters Community Apps does not allow: {name!r}")
    repository = text_of(root, "Repository")
    if repository:
        image, _, tag = repository.rpartition(":")
        if image != IMAGE:
            problems.append(f"<Repository> must point at {IMAGE}")
        if tag != IMAGE_TAG:
            problems.append(f"<Repository> must use the {IMAGE_TAG} tag, not {tag!r}")
    if text_of(root, "Privileged").lower() != "false":
        problems.append("<Privileged> must be false")
    if text_of(root, "Beta").lower() != "true":
        problems.append("<Beta> must be true")
    if text_of(root, "WebUI"):
        problems.append("<WebUI> must be absent: the gateway has no web interface")
    if text_of(root, "Shell"):
        problems.append("<Shell> must be absent: the image has no shell")
    icon = text_of(root, "Icon")
    if icon and icon != ICON_URL:
        problems.append(f"<Icon> must be {ICON_URL!r}")
    if text_of(root, "TemplateURL") != TEMPLATE_URL:
        problems.append(f"<TemplateURL> must be {TEMPLATE_URL!r}")
    for tag in ("Icon", "Screenshot", "Photo"):
        for element in root.findall(tag):
            url = (element.text or "").strip()
            if not url.startswith(RAW_TEMPLATE_HOST):
                problems.append(f"<{tag}> must be in the template repository: {url!r}")
    if text_of(root, "ReadMe") != README_URL:
        problems.append(f"<ReadMe> must be {README_URL!r}")
    for tag in ("Support", "Project"):
        url = text_of(root, tag)
        if url and not url.startswith("https://"):
            problems.append(f"<{tag}> must be an https address")
    if text_of(root, "License") != "MIT":
        problems.append("<License> must be MIT")
    categories = text_of(root, "Category").split()
    if not categories:
        problems.append("<Category> is empty")
    for category in categories:
        if category not in ALLOWED_CATEGORIES:
            problems.append(f"unknown Community Apps category: {category!r}")
    return problems


def check_config_entries(entries: list[ConfigEntry]) -> list[str]:
    """Check each Config has a known type and boolean Required and Mask."""
    problems = []
    for index, entry in enumerate(entries, 1):
        if not entry.name or not entry.target or entry.kind not in CONFIG_TYPES:
            problems.append(f"Config {index} ({entry.name}) has unknown Type {entry.kind!r}")
        if entry.kind == "Path" and not entry.target.startswith("/"):
            problems.append(f"Path Config {entry.name} needs an absolute container Target")
        if entry.required not in ("true", "false"):
            problems.append(f"Config {entry.name} Required must be true or false")
        if entry.mask not in ("true", "false"):
            problems.append(f"Config {entry.name} Mask must be true or false")
    return problems


def check_paths(entries: list[ConfigEntry]) -> list[str]:
    """Require the single /config appdata path with its backup and user notes."""
    paths = [entry for entry in entries if entry.kind == "Path"]
    if len(paths) != 1:
        return ["the template must map exactly one Path, /config"]
    path = paths[0]
    problems = []
    if path.target != "/config":
        problems.append(f"Path Target must be /config, not {path.target!r}")
    if path.mode != "rw":
        problems.append(f"/config Mode must be rw, not {path.mode!r}")
    if path.default != "/mnt/user/appdata/aegis-ssh-mcp":
        problems.append("/config Default must be /mnt/user/appdata/aegis-ssh-mcp")
    if path.required != "true" or path.display != "always":
        problems.append("/config must be required and always visible")
    description = path.description.lower()
    if "back it up" not in description:
        problems.append("/config description must warn to back it up")
    if "read" not in description:
        problems.append("/config description must say who can read the folder")
    for marker in ("99:100", "65532"):
        if marker not in description:
            problems.append(f"/config description must name the container users 65532 and 99:100, missing {marker}")
    return problems


def check_ports(entries: list[ConfigEntry], repo_root: Path) -> list[str]:
    """Match the Port Target to the listener and keep it off Unraid's ports."""
    expected = gateway_listener_port(repo_root)
    ports = [entry for entry in entries if entry.kind == "Port"]
    problems = []
    if {entry.target for entry in ports} != {expected}:
        problems.append(f"Port Targets must be [{expected!r}], got {sorted(entry.target for entry in ports)}")
    host_ports = []
    for entry in ports:
        if entry.mode != "tcp":
            problems.append(f"Port {entry.name} Mode must be tcp")
        if not entry.default.isdigit() or not 1 <= int(entry.default) <= 65535:
            problems.append(f"Port {entry.name} Default is not a valid port: {entry.default!r}")
            continue
        host_ports.append(int(entry.default))
        service = UNRAID_RESERVED_PORTS.get(int(entry.default))
        if service:
            problems.append(f"Port {entry.name} default {entry.default} collides with Unraid's {service}")
        description = entry.description.lower()
        for phrase in ("do not forward", "tls", "vpn"):
            if phrase not in description:
                problems.append(f"Port {entry.name} description must mention {phrase!r}")
    if len(host_ports) != len(set(host_ports)):
        problems.append("Port defaults must be distinct")
    return problems


def check_variables(entries: list[ConfigEntry], repo_root: Path) -> list[str]:
    """Check every Variable exists in the gateway and keeps safe defaults."""
    known = gateway_environment_names(repo_root)
    variables = {entry.target: entry for entry in entries if entry.kind == "Variable"}
    problems = []
    for target in sorted(variables):
        if target not in known:
            problems.append(f"Variable {target!r} does not exist in Aegis")
    for required in sorted(REQUIRED_VARIABLES):
        if required not in variables:
            problems.append(f"missing Variable {required}")
    for target, want in REQUIRED_VARIABLE_DEFAULTS.items():
        entry = variables.get(target)
        if entry and entry.default != want:
            problems.append(f"{target} must default to {want!r}, not {entry.default!r}")
    for target in EMPTY_REQUIRED_VARIABLES:
        entry = variables.get(target)
        if entry and (entry.default != "" or entry.required != "true"):
            problems.append(f"{target} must have no default and be required: no default token or host")
    for target, entry in variables.items():
        if entry.kind == "Variable" and entry.default and re.search(r"token|password|secret|passwd", target, re.IGNORECASE):
            problems.append(f"{target} must not ship a default credential")
    cleartext = variables.get("AEGIS_SSE_DISABLE_TLS")
    if cleartext and cleartext.default.lower() != "false":
        problems.append("AEGIS_SSE_DISABLE_TLS must not disable TLS for a network-published port")
    return problems


def extra_param_options(params: list[str]) -> list[tuple[str, str]]:
    """Split ExtraParams words into (option, value) pairs, including separate values."""
    options = []
    index = 0
    while index < len(params):
        token = params[index]
        index += 1
        option, separator, value = token.partition("=")
        if option not in ALLOWED_EXTRA_PARAMS:
            options.append((option, value))
            continue
        if separator:
            options.append((option, value))
        elif option in VALUE_OPTIONS and index < len(params):
            options.append((option, params[index]))
            index += 1
        else:
            options.append((option, ""))
    return options


def check_extra_params(params: list[str]) -> list[str]:
    """Require the hardened compose flags and refuse privileged additions."""
    problems = []
    options = extra_param_options(params)
    for option, value in options:
        if option in ("--privileged", "--cap-add", "--device", "--pid", "--ipc", "--network"):
            problems.append(f"disallowed container option: {option}={value}".rstrip("="))
        elif option not in ALLOWED_EXTRA_PARAMS:
            problems.append(f"unknown container option: {option or params}")
    values = dict(options)
    if values.get("--user") != "99:100":
        problems.append("ExtraParams must run the container as --user=99:100")
    if "--read-only" not in values:
        problems.append("ExtraParams must set --read-only")
    if values.get("--cap-drop") != "ALL":
        problems.append("ExtraParams must set --cap-drop=ALL")
    if values.get("--security-opt") != "no-new-privileges:true":
        problems.append("ExtraParams must set --security-opt=no-new-privileges:true")
    if not (values.get("--tmpfs", "").startswith("/tmp:") and "rw" in values.get("--tmpfs", "")):
        problems.append("ExtraParams must mount a writable /tmp tmpfs")
    if any("docker.sock" in value for _, value in options):
        problems.append("ExtraParams must not mount the Docker socket")
    return problems


def validate_template(path: Path, repo_root: Path) -> list[str]:
    """Return every problem found in one Unraid template file."""
    try:
        root = parse_xml(path)
    except TemplateError as error:
        return [str(error)]
    if root.tag != "Container" or root.attrib.get("version") != "2":
        return ["template root must be <Container version='2'>"]
    problems = []
    for index, element in enumerate(root.findall("Config"), 1):
        missing = [attribute for attribute in CONFIG_ATTRIBUTES if attribute not in element.attrib]
        if missing:
            label = element.attrib.get("Name") or f"#{index}"
            problems.append(f"Config {label} is missing attributes: {', '.join(missing)}")
    entries = configs_of(root)
    problems.extend(check_common_fields(root))
    problems.extend(check_config_entries(entries))
    problems.extend(check_paths(entries))
    problems.extend(check_ports(entries, repo_root))
    problems.extend(check_variables(entries, repo_root))
    try:
        params = shlex.split(text_of(root, "ExtraParams"))
    except ValueError as error:
        problems.append(f"ExtraParams is not valid shell word syntax: {error}")
        params = []
    problems.extend(check_extra_params(params))
    return problems
