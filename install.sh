#!/bin/sh
# Install Aegis-SSH-MCP on a computer with Docker.
#
# Read this file before running it:
#   curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-SSH-MCP/main/install.sh | sh
#
# Everything is in functions and the last line starts the install, so a
# download that stops halfway defines nothing and runs nothing.

set -eu

set_defaults() {
    AEGIS_REPO="nextgridit-team/Aegis-SSH-MCP"
    AEGIS_IMAGE_NAME="ghcr.io/nextgridit-team/aegis-ssh-mcp"
    AEGIS_WORKFLOW_PATH=".github/workflows/docker-publish.yml"
    AEGIS_SIGSTORE_ISSUER="https://token.actions.githubusercontent.com"
    AEGIS_ACTION="install"
    AEGIS_DIR_ARG=""
    AEGIS_VERSION=""
    AEGIS_VERSION_SET=0
    AEGIS_FILE_REF_ARG=""
    AEGIS_PORT=8443
    AEGIS_PORT_SET=0
    AEGIS_DRY_RUN=0
    AEGIS_TTY=0
    AEGIS_ADD_HOST=0
    AEGIS_HOST_OPTION_SET=0
    AEGIS_HOST_NAME=""
    AEGIS_HOST_ADDR=""
    AEGIS_SSH_PORT=22
    AEGIS_SSH_PORT_SET=0
    AEGIS_SSH_USER=""
    AEGIS_PROFILE=""
    AEGIS_FINGERPRINT=""
    AEGIS_OS=""
    AEGIS_ARCH=""
    AEGIS_INSTALL_DIR=""
    AEGIS_STAGE=""
    AEGIS_CREATED_DIR=0
    AEGIS_EXISTING=0
    AEGIS_EFFECTIVE_VERSION=""
    AEGIS_FILE_REF=""
    AEGIS_IMAGE=""
    AEGIS_DIGEST_PIN=0
    AEGIS_PINNED_IMAGE=""
    AEGIS_DOWNLOAD_DIR=""
    AEGIS_DOWNLOAD_REASON=""
    AEGIS_DOWNLOAD_ATTEMPTS=4
    AEGIS_DOWNLOAD_FIRST_WAIT=1
    AEGIS_IMAGE_ATTEMPTS=4
    AEGIS_CONTAINER_USER=""
    AEGIS_EXISTING_PORT=""
    AEGIS_NEW_TOKEN=""
    AEGIS_NEW_KEY_NAME=""
    AEGIS_NEW_ALIAS=""
    AEGIS_NEW_PUBLIC_KEY=""
    AEGIS_PROFILES='debian-ops
debian-readonly
docker-ops
docker-readonly
kubernetes-readonly
linux-firewall-readonly
logs-readonly
network-diagnostics
opnsense-readonly
package-readonly
panos-readonly
proxmox-ops
proxmox-readonly
readonly-safe
rhel-ops
rhel-readonly
systemd-ops
ubuntu-ops
ubuntu-readonly'
}

usage() {
    printf '%s\n' \
        "Install Aegis-SSH-MCP with Docker, create a key and token for the first host and start it." \
        "" \
        "Usage: sh install.sh [options]" \
        "" \
        "  --dir <folder>        Install folder (default: ~/aegis-ssh-mcp)" \
        "  --version <tag>       Image tag to install: latest or a published tag (default: latest)" \
        "  --file-ref <ref>      Download docker-compose.yml and the rule profiles from this branch, tag or commit instead of the ref that matches the image tag" \
        "  --port <port>         Host port for MCP over SSE, on 127.0.0.1 only (default: 8443)" \
        "  --host-name <name>    Short host alias, lowercase letters, digits and hyphens" \
        "  --host <address>      Hostname or IP address of the first host" \
        "  --ssh-port <port>     SSH port on the first host (default: 22)" \
        "  --ssh-user <user>     SSH user on the first host" \
        "  --profile <name>      Rule profile for the first host (default: readonly-safe)" \
        "  --fingerprint <fp>    Pinned SHA256 host key fingerprint of the first host" \
        "  --add-host            Add another host to an existing installation" \
        "  --dry-run             Show what would happen and change nothing" \
        "  -h, --help            Show this help" \
        "" \
        "Without a terminal and without host options the script prepares the folder, starts" \
        "nothing and prints the next command. Without a terminal, adding a host requires" \
        "--fingerprint: a scanned host key is never trusted on its own." \
        "The Compose file and bundled rule profiles are downloaded from the release that matches" \
        "the image tag, or from --file-ref when it is given." \
        "The script never uses sudo, never installs Docker or other software, and publishes the" \
        "gateway on 127.0.0.1 only. Running it again updates the image and keeps configs, keys," \
        "tokens and changed rule profiles. A digest-pinned AEGIS_IMAGE is kept, together with the installed rule profiles and docker-compose.yml." \
        "When cosign is installed, the image signature is checked against the project publishing workflow."
}

usage_error() {
    printf 'Aegis-SSH-MCP install: %s\nRun with --help for the options.\n' "$1" >&2
    exit 2
}

die() {
    printf 'Aegis-SSH-MCP install: %s\n' "$1" >&2
    exit 1
}

warn() {
    printf 'Aegis-SSH-MCP install: %s\n' "$1" >&2
}

shell_quote() {
    # Print $1 single-quoted for a POSIX shell, escaping embedded single quotes.
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

validate_port_value() {
    case "$2" in
        '' | 0* | *[!0-9]*)
            return 1
            ;;
    esac
    if [ "$2" -gt 65535 ]; then
        return 1
    fi
    return 0
}

validate_port_option() {
    if ! validate_port_value "$1" "$2"; then
        usage_error "$1 needs a port number between 1 and 65535."
    fi
}

validate_alias() {
    case "$1" in
        '' | - | -* | *[!a-z0-9-]*)
            return 1
            ;;
    esac
    if [ "${#1}" -gt 32 ]; then
        return 1
    fi
    return 0
}

alias_help() {
    usage_error "The host name \"$1\" is not valid. Use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit."
}

validate_host_address() {
    case "$1" in
        '' | -* | *[!A-Za-z0-9._:-]*)
            return 1
            ;;
    esac
    if [ "${#1}" -gt 253 ]; then
        return 1
    fi
    return 0
}

validate_ssh_user() {
    case "$1" in
        '' | -* | *[!A-Za-z0-9._-]*)
            return 1
            ;;
    esac
    if [ "${#1}" -gt 32 ]; then
        return 1
    fi
    return 0
}

validate_profile_syntax() {
    case "$1" in
        '' | -* | *[!a-z0-9-]*)
            return 1
            ;;
    esac
    if [ "${#1}" -gt 64 ]; then
        return 1
    fi
    return 0
}

validate_fingerprint_text() {
    case "$1" in
        SHA256:*) ;;
        *) return 1 ;;
    esac
    fingerprint_body=${1#SHA256:}
    fingerprint_body=${fingerprint_body%=}
    if [ "${#fingerprint_body}" -ne 43 ]; then
        return 1
    fi
    case "$fingerprint_body" in
        *[!A-Za-z0-9+/]*)
            return 1
            ;;
    esac
    case "$fingerprint_body" in
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)
            return 1
            ;;
    esac
    return 0
}

validate_fingerprint_option() {
    if ! validate_fingerprint_text "$1"; then
        usage_error "The fingerprint \"$1\" is not a SHA256 host key fingerprint. It must start with SHA256: and encode a 32-byte digest, for example the output of ssh-keygen -lf."
    fi
}

validate_version_value() {
    case "$1" in
        '' | -* | *[!A-Za-z0-9._-]*)
            return 1
            ;;
    esac
    return 0
}

validate_version_option() {
    if ! validate_version_value "$1"; then
        usage_error "The version \"$1\" is not an image tag this script can use. Omit --version to install latest, or pass latest or a published tag."
    fi
}

validate_file_ref_value() {
    case "$1" in
        '' | -* | '.' | *..* | *[!A-Za-z0-9._-]*)
            return 1
            ;;
    esac
    if [ "${#1}" -gt 128 ]; then
        return 1
    fi
    return 0
}

validate_file_ref_option() {
    if ! validate_file_ref_value "$1"; then
        usage_error "The file ref \"$1\" is not a branch, tag or commit this script can use. Use one name of letters, digits, dots, hyphens or underscores, for example a commit id, or omit --file-ref to use the ref of the image tag."
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --dir)
                [ "$#" -ge 2 ] || usage_error "--dir needs a folder."
                AEGIS_DIR_ARG=$2
                shift 2
                ;;
            --dir=*)
                AEGIS_DIR_ARG=${1#*=}
                shift
                ;;
            --version)
                [ "$#" -ge 2 ] || usage_error "--version needs an image tag."
                validate_version_option "$2"
                AEGIS_VERSION=$2
                AEGIS_VERSION_SET=1
                shift 2
                ;;
            --version=*)
                validate_version_option "${1#*=}"
                AEGIS_VERSION=${1#*=}
                AEGIS_VERSION_SET=1
                shift
                ;;
            --file-ref)
                [ "$#" -ge 2 ] || usage_error "--file-ref needs a branch, tag or commit."
                validate_file_ref_option "$2"
                AEGIS_FILE_REF_ARG=$2
                shift 2
                ;;
            --file-ref=*)
                validate_file_ref_option "${1#*=}"
                AEGIS_FILE_REF_ARG=${1#*=}
                shift
                ;;
            --port)
                [ "$#" -ge 2 ] || usage_error "--port needs a port number."
                validate_port_option "--port" "$2"
                AEGIS_PORT=$2
                AEGIS_PORT_SET=1
                shift 2
                ;;
            --port=*)
                validate_port_option "--port" "${1#*=}"
                AEGIS_PORT=${1#*=}
                AEGIS_PORT_SET=1
                shift
                ;;
            --host-name)
                [ "$#" -ge 2 ] || usage_error "--host-name needs a host name."
                validate_alias "$2" || alias_help "$2"
                AEGIS_HOST_NAME=$2
                AEGIS_HOST_OPTION_SET=1
                shift 2
                ;;
            --host-name=*)
                validate_alias "${1#*=}" || alias_help "${1#*=}"
                AEGIS_HOST_NAME=${1#*=}
                AEGIS_HOST_OPTION_SET=1
                shift
                ;;
            --host)
                [ "$#" -ge 2 ] || usage_error "--host needs an address."
                validate_host_address "$2" || usage_error "The host address \"$2\" is not valid. Use a hostname or IP address with letters, digits, dots, colons or hyphens only."
                AEGIS_HOST_ADDR=$2
                AEGIS_HOST_OPTION_SET=1
                shift 2
                ;;
            --host=*)
                validate_host_address "${1#*=}" || usage_error "The host address \"${1#*=}\" is not valid. Use a hostname or IP address with letters, digits, dots, colons or hyphens only."
                AEGIS_HOST_ADDR=${1#*=}
                AEGIS_HOST_OPTION_SET=1
                shift
                ;;
            --ssh-port)
                [ "$#" -ge 2 ] || usage_error "--ssh-port needs a port number."
                validate_port_option "--ssh-port" "$2"
                AEGIS_SSH_PORT=$2
                AEGIS_SSH_PORT_SET=1
                AEGIS_HOST_OPTION_SET=1
                shift 2
                ;;
            --ssh-port=*)
                validate_port_option "--ssh-port" "${1#*=}"
                AEGIS_SSH_PORT=${1#*=}
                AEGIS_SSH_PORT_SET=1
                AEGIS_HOST_OPTION_SET=1
                shift
                ;;
            --ssh-user)
                [ "$#" -ge 2 ] || usage_error "--ssh-user needs a user name."
                validate_ssh_user "$2" || usage_error "The SSH user \"$2\" is not valid. Use a plain user name with letters, digits, dots, underscores or hyphens."
                AEGIS_SSH_USER=$2
                AEGIS_HOST_OPTION_SET=1
                shift 2
                ;;
            --ssh-user=*)
                validate_ssh_user "${1#*=}" || usage_error "The SSH user \"${1#*=}\" is not valid. Use a plain user name with letters, digits, dots, underscores or hyphens."
                AEGIS_SSH_USER=${1#*=}
                AEGIS_HOST_OPTION_SET=1
                shift
                ;;
            --profile)
                [ "$#" -ge 2 ] || usage_error "--profile needs a rule profile name."
                validate_profile_syntax "$2" || usage_error "The rule profile \"$2\" is not valid. Use a bundled profile name such as readonly-safe."
                AEGIS_PROFILE=$2
                AEGIS_HOST_OPTION_SET=1
                shift 2
                ;;
            --profile=*)
                validate_profile_syntax "${1#*=}" || usage_error "The rule profile \"${1#*=}\" is not valid. Use a bundled profile name such as readonly-safe."
                AEGIS_PROFILE=${1#*=}
                AEGIS_HOST_OPTION_SET=1
                shift
                ;;
            --fingerprint)
                [ "$#" -ge 2 ] || usage_error "--fingerprint needs a SHA256 host key fingerprint."
                validate_fingerprint_option "$2"
                AEGIS_FINGERPRINT=$2
                AEGIS_HOST_OPTION_SET=1
                shift 2
                ;;
            --fingerprint=*)
                validate_fingerprint_option "${1#*=}"
                AEGIS_FINGERPRINT=${1#*=}
                AEGIS_HOST_OPTION_SET=1
                shift
                ;;
            --add-host)
                AEGIS_ADD_HOST=1
                shift
                ;;
            --dry-run)
                AEGIS_DRY_RUN=1
                shift
                ;;
            -h | --help)
                AEGIS_ACTION="help"
                shift
                ;;
            *)
                usage_error "Unknown option: $1."
                ;;
        esac
    done
}

cleanup() {
    if [ -n "${AEGIS_DOWNLOAD_DIR:-}" ] && [ -d "$AEGIS_DOWNLOAD_DIR" ]; then
        rm -rf "${AEGIS_DOWNLOAD_DIR:?}"
    fi
    if [ -n "${AEGIS_STAGE:-}" ] && [ -d "$AEGIS_STAGE" ]; then
        rm -rf "${AEGIS_STAGE:?}"
    fi
    if [ "${AEGIS_CREATED_DIR:-0}" = 1 ] && [ -n "${AEGIS_INSTALL_DIR:-}" ] && [ -d "$AEGIS_INSTALL_DIR" ]; then
        rmdir "$AEGIS_INSTALL_DIR" 2>/dev/null || true
    fi
}

detect_tty() {
    if ( : < /dev/tty ) 2>/dev/null; then
        AEGIS_TTY=1
    else
        AEGIS_TTY=0
    fi
}

detect_platform() {
    AEGIS_OS=$(uname -s 2>/dev/null || true)
    AEGIS_ARCH=$(uname -m 2>/dev/null || true)
}

select_platform() {
    case "$AEGIS_OS" in
        Linux | Darwin) ;;
        *)
            die "Aegis-SSH-MCP runs on Linux and macOS, and this computer reports ${AEGIS_OS:-an unknown system}. On Windows, run this command inside WSL, or use a Linux or macOS computer."
            ;;
    esac
    case "$AEGIS_ARCH" in
        x86_64 | amd64 | arm64 | aarch64) ;;
        *)
            die "Aegis-SSH-MCP needs a 64-bit Intel/AMD or ARM processor, and this computer reports ${AEGIS_ARCH:-an unknown processor}. Use a 64-bit computer."
            ;;
    esac
}

check_tools() {
    if ! command -v curl >/dev/null 2>&1; then
        die "curl is not installed, so Aegis-SSH-MCP cannot be downloaded or checked. Install curl and run this command again."
    fi
    if ! command -v ssh-keygen >/dev/null 2>&1; then
        die "ssh-keygen is not installed, and Aegis-SSH-MCP needs it to create the gateway key. Install the OpenSSH client and run this command again."
    fi
    if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
        die "Neither sha256sum nor shasum is installed, and Aegis-SSH-MCP needs one to track rule profile changes. Install coreutils and run this command again."
    fi
    for tool in awk basename cat chmod chown cp dd dirname grep head id mkdir mktemp mv od rm rmdir sed sleep tail tr; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            die "The $tool tool is missing, and Aegis-SSH-MCP needs it. Install $tool and run this command again."
        fi
    done
}

check_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        die "Docker is not installed. Install Docker from https://docs.docker.com/get-started/get-docker/ and run this command again."
    fi
    docker_output=""
    if ! docker_output=$(docker info 2>&1); then
        case "$docker_output" in
            *ermission\ denied* | *permission*)
                die "Your user cannot use Docker. Add your user to the docker group, sign in again, then run this command again."
                ;;
            *)
                if [ "$AEGIS_OS" = "Darwin" ]; then
                    die "Docker is installed but not running. Start Docker Desktop, OrbStack or Colima, then run this command again."
                fi
                die "Docker is not running. Start Docker, then run this command again."
                ;;
        esac
    fi
}

check_compose() {
    if ! docker compose version >/dev/null 2>&1; then
        die "Docker Compose v2 is not available. Install or update Docker Compose v2 (it comes with Docker Desktop and the docker-compose-plugin package), then run this command again."
    fi
}

resolve_install_dir() {
    dir=$AEGIS_DIR_ARG
    if [ -z "$dir" ]; then
        if [ -z "${HOME:-}" ]; then
            die "HOME is not set, so the default install folder is unknown. Pass --dir with a folder."
        fi
        dir="${HOME}/aegis-ssh-mcp"
    fi
    tilde="~"
    case "$dir" in
        "$tilde"/*)
            if [ -z "${HOME:-}" ]; then
                die "HOME is not set, so ~ cannot be expanded. Pass --dir with an absolute folder."
            fi
            dir="${HOME}/${dir#"$tilde"/}"
            ;;
    esac
    case "$dir" in
        /*) ;;
        *) dir="$(pwd)/${dir}" ;;
    esac
    while [ "$dir" != "/" ] && [ "${dir%/}" != "$dir" ]; do
        dir=${dir%/}
    done
    if [ -z "$dir" ] || [ "$dir" = "/" ]; then
        die "Choose an installation folder other than / with --dir."
    fi
    if [ -e "$dir" ] && [ ! -d "$dir" ]; then
        die "$dir is a file, not a folder. Choose another installation folder with --dir."
    fi
    ancestor=$dir
    while [ ! -d "$ancestor" ]; do
        ancestor=$(dirname "$ancestor")
    done
    if [ ! -w "$ancestor" ]; then
        die "$ancestor is not writable, so Aegis-SSH-MCP cannot create $dir. Choose another folder with --dir or fix its permissions."
    fi
    AEGIS_INSTALL_DIR=$dir
}

listening_addresses() {
    if command -v ss >/dev/null 2>&1 && ss -ltnH >/dev/null 2>&1; then
        ss -ltnH 2>/dev/null | awk '{ print $4 }'
        return 0
    fi
    if command -v netstat >/dev/null 2>&1; then
        if [ "$AEGIS_OS" = "Darwin" ]; then
            netstat -an -p tcp 2>/dev/null | awk 'tolower($6) == "listen" { print $4 }'
        else
            netstat -ltn 2>/dev/null | awk 'tolower($6) == "listen" { print $4 }'
        fi
        return 0
    fi
    if command -v lsof >/dev/null 2>&1; then
        lsof -nP -iTCP -sTCP:LISTEN -Fn 2>/dev/null | sed -n 's/^n//p'
        return 0
    fi
    return 1
}

port_in_use() {
    if ! addresses=$(listening_addresses); then
        die "Cannot check whether port $1 is free because ss, netstat and lsof are all missing. Install one of them and run this command again."
    fi
    printf '%s\n' "$addresses" | awk -v target="$1" '
        {
            count = split($0, parts, "[:.]")
            if (parts[count] == target) { found = 1 }
        }
        END { exit !found }
    '
}

port_owner() {
    owner=""
    if command -v lsof >/dev/null 2>&1; then
        owner=$(lsof -nP -iTCP:"$1" -sTCP:LISTEN -F c 2>/dev/null | sed -n 's/^c//p' | head -n 1)
        if [ -n "$owner" ]; then
            printf '%s\n' "$owner"
            return 0
        fi
    fi
    if command -v ss >/dev/null 2>&1; then
        owner=$(ss -ltnpH 2>/dev/null | awk -v target="$1" '
            {
                count = split($4, parts, ":")
                if (parts[count] == target && match($0, /users:\(\("[^"]+"/)) {
                    name = substr($0, RSTART, RLENGTH)
                    sub(/^.*\("/, "", name)
                    sub(/".*$/, "", name)
                    print name
                    exit
                }
            }
        ')
        if [ -n "$owner" ]; then
            printf '%s\n' "$owner"
        fi
    fi
    return 0
}

next_free_port() {
    candidate=$1
    skip_a=${2:-}
    skip_b=${3:-}
    tries=0
    while [ "$tries" -lt 100 ]; do
        if [ "$candidate" != "$skip_a" ] && [ "$candidate" != "$skip_b" ] && ! port_in_use "$candidate"; then
            printf '%s\n' "$candidate"
            return 0
        fi
        candidate=$((candidate + 1))
        tries=$((tries + 1))
    done
    return 1
}

check_port() {
    port=$1
    if ! port_in_use "$port"; then
        return 0
    fi
    owner=$(port_owner "$port")
    if [ -n "$owner" ]; then
        printf 'Port %s is already in use by %s.\n' "$port" "$owner"
    else
        printf 'Port %s is already in use.\n' "$port"
    fi
    alternative=$(next_free_port 18443) || alternative=""
    if [ -z "$alternative" ]; then
        die "Port $port is in use, and no free replacement port was found near 18443. Free the port or choose another with --port."
    fi
    if [ "$AEGIS_DRY_RUN" = 1 ]; then
        printf 'Dry run: would offer port %s instead.\n' "$alternative"
        exit 1
    fi
    if [ "$AEGIS_TTY" != 1 ]; then
        die "Port $port is in use and there is no terminal to ask for another port. Free the port, or choose another with --port $alternative."
    fi
    printf 'Use port %s instead? [y/N] ' "$alternative"
    answer=""
    if ! IFS= read -r answer < /dev/tty; then
        answer=""
    fi
    case "$answer" in
        y | Y | yes | YES)
            AEGIS_PORT=$alternative
            ;;
        *)
            die "Nothing was installed. Free port $port or choose another with --port."
            ;;
    esac
}

inspect_existing() {
    if [ -e "$AEGIS_INSTALL_DIR/docker-compose.yml" ] || [ -f "$AEGIS_INSTALL_DIR/.env" ] || [ -d "$AEGIS_INSTALL_DIR/configs" ] || [ -d "$AEGIS_INSTALL_DIR/keys" ]; then
        AEGIS_EXISTING=1
    fi
    if [ "$AEGIS_EXISTING" = 1 ]; then
        for required in docker-compose.yml .env configs keys rules; do
            if [ ! -e "$AEGIS_INSTALL_DIR/$required" ]; then
                die "The Aegis-SSH-MCP installation in $AEGIS_INSTALL_DIR is incomplete: $required is missing. Restore the folder from a backup, or remove $AEGIS_INSTALL_DIR and run this command again."
            fi
        done
        return 0
    fi
    if [ -d "$AEGIS_INSTALL_DIR" ] && [ -n "$(ls -A "$AEGIS_INSTALL_DIR" 2>/dev/null)" ]; then
        die "The folder $AEGIS_INSTALL_DIR already contains files and does not look like an Aegis-SSH-MCP installation. Choose an empty folder with --dir."
    fi
}

read_env_value() {
    sed -n "s/^$1=//p" "$AEGIS_INSTALL_DIR/.env" 2>/dev/null | tail -n 1
}

warn_unrecognised_image() {
    image_value=$1
    if [ -z "$image_value" ]; then
        image_value="(not set)"
    fi
    warn "The AEGIS_IMAGE value \"$image_value\" in $AEGIS_INSTALL_DIR/.env is not an image tag or digest for $AEGIS_IMAGE_NAME. Using ${AEGIS_IMAGE_NAME}:latest instead; pass --version <tag> to choose a published tag."
}

existing_settings() {
    AEGIS_EXISTING_PORT=$(read_env_value AEGIS_SSE_PORT)
    case "$AEGIS_EXISTING_PORT" in
        '' | *[!0-9]*) AEGIS_EXISTING_PORT=8443 ;;
    esac
    if [ "$AEGIS_PORT_SET" = 0 ]; then
        AEGIS_PORT=$AEGIS_EXISTING_PORT
    fi
    if [ "$AEGIS_VERSION_SET" = 0 ]; then
        existing_image=$(read_env_value AEGIS_IMAGE)
        case "$existing_image" in
            "${AEGIS_IMAGE_NAME}:"?*)
                AEGIS_EFFECTIVE_VERSION=${existing_image#"${AEGIS_IMAGE_NAME}:"}
                ;;
            "${AEGIS_IMAGE_NAME}@sha256:"?*)
                existing_digest=${existing_image#"${AEGIS_IMAGE_NAME}@sha256:"}
                case "$existing_digest" in
                    *[!0-9a-f]*)
                        warn_unrecognised_image "$existing_image"
                        AEGIS_EFFECTIVE_VERSION="latest"
                        ;;
                    *)
                        if [ "${#existing_digest}" -eq 64 ]; then
                            AEGIS_DIGEST_PIN=1
                            AEGIS_PINNED_IMAGE=$existing_image
                        else
                            warn_unrecognised_image "$existing_image"
                            AEGIS_EFFECTIVE_VERSION="latest"
                        fi
                        ;;
                esac
                ;;
            *)
                warn_unrecognised_image "$existing_image"
                AEGIS_EFFECTIVE_VERSION="latest"
                ;;
        esac
        if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
            printf 'Aegis-SSH-MCP is pinned to the image digest %s; keeping it, and keeping the installed rule profiles and docker-compose.yml unchanged. Pass --version <tag> to move to a published tag.\n' "$AEGIS_PINNED_IMAGE"
        fi
    fi
    if [ "$AEGIS_PORT_SET" = 1 ] && [ "$AEGIS_PORT" != "$AEGIS_EXISTING_PORT" ]; then
        check_port "$AEGIS_PORT"
    fi
}

resolve_version() {
    if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
        # A digest pin freezes the installation: no file is downloaded from main.
        AEGIS_IMAGE=$AEGIS_PINNED_IMAGE
        return 0
    fi
    if [ -z "$AEGIS_EFFECTIVE_VERSION" ]; then
        AEGIS_EFFECTIVE_VERSION=$AEGIS_VERSION
    fi
    if [ -z "$AEGIS_EFFECTIVE_VERSION" ]; then
        AEGIS_EFFECTIVE_VERSION="latest"
    fi
    validate_version_value "$AEGIS_EFFECTIVE_VERSION" || die "The version \"$AEGIS_EFFECTIVE_VERSION\" is not an image tag this script can use."
    AEGIS_IMAGE="${AEGIS_IMAGE_NAME}:${AEGIS_EFFECTIVE_VERSION}"
    case "$AEGIS_EFFECTIVE_VERSION" in
        latest)
            AEGIS_FILE_REF="main"
            ;;
        sha-*)
            AEGIS_FILE_REF=${AEGIS_EFFECTIVE_VERSION#sha-}
            ;;
        *)
            AEGIS_FILE_REF=$AEGIS_EFFECTIVE_VERSION
            ;;
    esac
    if [ -n "$AEGIS_FILE_REF_ARG" ]; then
        AEGIS_FILE_REF=$AEGIS_FILE_REF_ARG
    fi
}

check_file_ref_target() {
    if [ -z "$AEGIS_FILE_REF_ARG" ]; then
        return 0
    fi
    if [ "$AEGIS_ADD_HOST" = 1 ]; then
        die "--add-host uses the rule profiles already installed and downloads nothing, so --file-ref has no effect. Run the installer again without --add-host to download the Compose file and rule profiles from $AEGIS_FILE_REF_ARG."
    fi
    if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
        die "--file-ref cannot change the Compose file or rule profiles because this installation is pinned to the image digest $AEGIS_PINNED_IMAGE. Pass --version <tag> to move to a published tag, or run without --file-ref."
    fi
    return 0
}

version_label() {
    if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
        printf '%s' "$AEGIS_PINNED_IMAGE"
        return 0
    fi
    printf '%s' "$AEGIS_EFFECTIVE_VERSION"
}

download_dir() {
    if [ -z "$AEGIS_DOWNLOAD_DIR" ]; then
        AEGIS_DOWNLOAD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aegis-ssh-mcp-download.XXXXXX") || AEGIS_DOWNLOAD_DIR=""
        if [ -z "$AEGIS_DOWNLOAD_DIR" ]; then
            die "Could not create a temporary download folder in ${TMPDIR:-/tmp}. Check the free disk space and permissions, then run this command again."
        fi
        chmod 700 "$AEGIS_DOWNLOAD_DIR" || true
    fi
}

download_attempt() {
    download_error_kind=""
    download_error_status=""
    download_rc=0
    status_file="$2.status"
    error_file="$2.error"
    curl -fsSL --proto '=https' --connect-timeout 10 --max-time "$3" -o "$2" -w '%{http_code}' "$1" > "$status_file" 2> "$error_file" || download_rc=$?
    if [ "$download_rc" = 0 ]; then
        return 0
    fi
    download_error_status=$(cat "$status_file" 2>/dev/null || true)
    case "$download_rc" in
        22)
            case "$download_error_status" in
                '' | 000) download_error_kind="connection" ;;
                *) download_error_kind="http" ;;
            esac
            ;;
        1 | 2 | 3 | 23 | 26 | 27) download_error_kind="local" ;;
        *) download_error_kind="connection" ;;
    esac
    return "$download_rc"
}

download_retryable_status() {
    case "$1" in
        408 | 429 | 5[0-9][0-9]) return 0 ;;
    esac
    return 1
}

download_wait() {
    case "$1" in
        1) sleep "$AEGIS_DOWNLOAD_FIRST_WAIT" ;;
        2) sleep "$((AEGIS_DOWNLOAD_FIRST_WAIT * 2))" ;;
        *) sleep "$((AEGIS_DOWNLOAD_FIRST_WAIT * 4))" ;;
    esac
}

download_set_reason() {
    case "$1" in
        http)
            case "$2" in
                404)
                    AEGIS_DOWNLOAD_REASON="the server answered HTTP 404, so the file does not exist for this version; check the version and run this command again"
                    ;;
                408 | 429 | 5[0-9][0-9])
                    AEGIS_DOWNLOAD_REASON="the server answered HTTP $2 on every attempt; this is usually a temporary server problem, so try again in a few minutes"
                    ;;
                *)
                    AEGIS_DOWNLOAD_REASON="the server answered HTTP $2; check the version and run this command again"
                    ;;
            esac
            ;;
        connection)
            AEGIS_DOWNLOAD_REASON="the connection failed; check your network connection and run this command again"
            ;;
        *)
            AEGIS_DOWNLOAD_REASON="the file could not be written; check the free disk space and permissions, then run this command again"
            ;;
    esac
}

fetch_to_file() {
    AEGIS_DOWNLOAD_REASON=""
    part_file="$2.part"
    attempt=1
    rm -f "$part_file" "$part_file.status" "$part_file.error" 2>/dev/null || true
    while [ "$attempt" -le "$AEGIS_DOWNLOAD_ATTEMPTS" ]; do
        if download_attempt "$1" "$part_file" "$3"; then
            rm -f "$part_file.status" "$part_file.error" 2>/dev/null || true
            if mv -f "$part_file" "$2"; then
                return 0
            fi
            rm -f "$part_file" 2>/dev/null || true
            AEGIS_DOWNLOAD_REASON="the file could not be saved; check the free disk space and permissions, then run this command again"
            return 1
        fi
        rm -f "$part_file" "$part_file.status" "$part_file.error" 2>/dev/null || true
        if [ "$download_error_kind" = "local" ]; then
            break
        fi
        if [ "$download_error_kind" = "http" ] && ! download_retryable_status "$download_error_status"; then
            break
        fi
        if [ "$attempt" -lt "$AEGIS_DOWNLOAD_ATTEMPTS" ]; then
            download_wait "$attempt"
        fi
        attempt=$((attempt + 1))
    done
    download_set_reason "$download_error_kind" "$download_error_status"
    return 1
}

fetch_file() {
    download_dir
    fetch_to_file "$1" "$2" 300
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print $1 }'
    else
        shasum -a 256 "$1" | awk '{ print $1 }'
    fi
}

compute_container_user() {
    if [ "$(id -u)" = "0" ]; then
        AEGIS_CONTAINER_USER="65532:65532"
    else
        AEGIS_CONTAINER_USER="$(id -u):$(id -g)"
    fi
}

prepare_stage() {
    if [ ! -d "$AEGIS_INSTALL_DIR" ]; then
        AEGIS_CREATED_DIR=1
    fi
    if ! mkdir -p "$AEGIS_INSTALL_DIR"; then
        die "Could not create $AEGIS_INSTALL_DIR. Choose another folder with --dir or fix its permissions."
    fi
    chmod 700 "$AEGIS_INSTALL_DIR" 2>/dev/null || true
    AEGIS_STAGE="${AEGIS_INSTALL_DIR}/.aegis-staging.$$"
    if ! mkdir "$AEGIS_STAGE" 2>/dev/null; then
        die "Could not write in $AEGIS_INSTALL_DIR. Check its permissions or choose another folder with --dir."
    fi
    chmod 700 "$AEGIS_STAGE" || true
}

download_compose() {
    compose_url="https://raw.githubusercontent.com/${AEGIS_REPO}/${AEGIS_FILE_REF}/docker-compose.yml"
    if ! fetch_file "$compose_url" "$AEGIS_STAGE/docker-compose.yml"; then
        die "Downloading ${compose_url} failed: ${AEGIS_DOWNLOAD_REASON}."
    fi
    if [ ! -s "$AEGIS_STAGE/docker-compose.yml" ] \
        || ! grep -q '^services:' "$AEGIS_STAGE/docker-compose.yml" \
        || ! grep -q 'aegis-ssh-mcp:' "$AEGIS_STAGE/docker-compose.yml" \
        || ! grep -q "$AEGIS_IMAGE_NAME" "$AEGIS_STAGE/docker-compose.yml"; then
        die "The downloaded docker-compose.yml is incomplete or is not an Aegis-SSH-MCP release file. Check your network connection and run this command again."
    fi
    # shellcheck disable=SC2016 # the pattern must match the literal ${...} text in the compose file
    if ! grep -Fq '127.0.0.1:${AEGIS_SSE_PORT:-8443}:${AEGIS_SSE_PORT:-8443}' "$AEGIS_STAGE/docker-compose.yml"; then
        die "The downloaded docker-compose.yml is incomplete or is not an Aegis-SSH-MCP release file. Check your network connection and run this command again."
    fi
    if ! chmod 644 "$AEGIS_STAGE/docker-compose.yml"; then
        die "Could not set the permissions on docker-compose.yml. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

download_rules() {
    rules_dir="$AEGIS_STAGE/rules"
    if ! mkdir "$rules_dir"; then
        die "Could not create $rules_dir. Check the free disk space and permissions, then run this command again."
    fi
    chmod 755 "$rules_dir" || true
    manifest_file="$AEGIS_STAGE/.rules.sha256"
    : > "$manifest_file" || die "Could not write $manifest_file. Check the free disk space and permissions, then run this command again."
    # shellcheck disable=SC2086 # profiles is a newline-separated list
    for profile in $AEGIS_PROFILES; do
        rule_url="https://raw.githubusercontent.com/${AEGIS_REPO}/${AEGIS_FILE_REF}/rules/${profile}.json"
        if ! fetch_file "$rule_url" "$rules_dir/${profile}.json"; then
            die "Downloading ${rule_url} failed: ${AEGIS_DOWNLOAD_REASON}."
        fi
        if [ ! -s "$rules_dir/${profile}.json" ] \
            || ! grep -q "\"profile_name\"[[:space:]]*:[[:space:]]*\"${profile}\"" "$rules_dir/${profile}.json"; then
            die "The downloaded rules/${profile}.json is incomplete or is not an Aegis-SSH-MCP profile. Check your network connection and run this command again."
        fi
        chmod 644 "$rules_dir/${profile}.json" || die "Could not set the permissions on rules/${profile}.json. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
        rule_hash=$(sha256_file "$rules_dir/${profile}.json")
        printf '%s  %s.json\n' "$rule_hash" "$profile" >> "$manifest_file"
        sidecar_url="https://raw.githubusercontent.com/${AEGIS_REPO}/${AEGIS_FILE_REF}/rules/${profile}.lint-exceptions"
        sidecar_file="$rules_dir/${profile}.lint-exceptions"
        if fetch_file "$sidecar_url" "$sidecar_file"; then
            if [ ! -s "$sidecar_file" ] \
                || ! grep -q "\"profile_name\"[[:space:]]*:[[:space:]]*\"${profile}\"" "$sidecar_file"; then
                die "The downloaded rules/${profile}.lint-exceptions is incomplete or is not an Aegis-SSH-MCP lint exception file. Check your network connection and run this command again."
            fi
            chmod 644 "$sidecar_file" || die "Could not set the permissions on rules/${profile}.lint-exceptions. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
            sidecar_hash=$(sha256_file "$sidecar_file")
            printf '%s  %s.lint-exceptions\n' "$sidecar_hash" "$profile" >> "$manifest_file"
        elif [ "$download_error_kind" = "http" ] && [ "$download_error_status" = "404" ]; then
            rm -f "$sidecar_file" 2>/dev/null || true
        else
            die "Downloading ${sidecar_url} failed: ${AEGIS_DOWNLOAD_REASON}."
        fi
    done
    chmod 644 "$manifest_file" || true
}

write_compose_override() {
    compute_container_user
    if ! printf '%s\n' \
        "# Written by install.sh: run the container as the user that owns the" \
        "# 0600 configs and keys, so it can read them without widening permissions." \
        'services:' \
        '  aegis-ssh-mcp:' \
        "    user: \"${AEGIS_CONTAINER_USER}\"" > "$AEGIS_STAGE/compose.local.yaml"; then
        die "Could not write compose.local.yaml. Check the free disk space and permissions, then run this command again."
    fi
    if ! chmod 644 "$AEGIS_STAGE/compose.local.yaml"; then
        die "Could not set the permissions on compose.local.yaml. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

ensure_state_dir() {
    if ! mkdir -p "$AEGIS_INSTALL_DIR/state"; then
        die "Could not create the state folder in $AEGIS_INSTALL_DIR. Check the free disk space and permissions, then run this command again."
    fi
    if ! chmod 700 "$AEGIS_INSTALL_DIR/state"; then
        die "Could not set the permissions on the state folder in $AEGIS_INSTALL_DIR."
    fi
    if [ "$AEGIS_CONTAINER_USER" = "65532:65532" ]; then
        chown 65532:65532 "$AEGIS_INSTALL_DIR/state" 2>/dev/null || true
    fi
}

write_env_file() {
    env_file=$1
    env_port=$2
    if ! printf '%s\n' \
        "# Written by install.sh for Aegis-SSH-MCP $(version_label)." \
        "AEGIS_IMAGE=${AEGIS_IMAGE}" \
        "AEGIS_SSE_PORT=${env_port}" \
        "AEGIS_SSE_BASE_URL=http://localhost:${env_port}" \
        "COMPOSE_FILE=docker-compose.yml:compose.local.yaml" > "$env_file"; then
        die "Could not write $env_file. Check the free disk space and permissions, then run this command again."
    fi
    if ! chmod 600 "$env_file"; then
        die "Could not set the permissions on $env_file. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

generate_token() {
    dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -A n -t x1 | tr -d ' \t\n'
}

check_token_value() {
    case "$1" in
        '' | *[!0-9a-f]*)
            die "Could not create a random token from /dev/urandom. Check that /dev/urandom is readable, then run this command again."
            ;;
    esac
    if [ "${#1}" -ne 64 ]; then
        die "Could not create a random token from /dev/urandom. Check that /dev/urandom is readable, then run this command again."
    fi
}

write_host_config() {
    config_file=$1
    alias=$2
    host=$3
    port=$4
    user=$5
    profile=$6
    key_path=$7
    fingerprint=$8
    token=$9
    if ! printf '%s\n' \
        '{' \
        '  "config_type": "host",' \
        "  \"alias\": \"${alias}\"," \
        "  \"host_ip\": \"${host}\"," \
        "  \"ssh_port\": ${port}," \
        "  \"ssh_user\": \"${user}\"," \
        '  "auth_method": "key",' \
        "  \"key_path\": \"${key_path}\"," \
        "  \"rule_profile\": \"${profile}\"," \
        '  "timeout_seconds": 30,' \
        "  \"host_key_fingerprint\": \"${fingerprint}\"," \
        '  "api_keys": [' \
        "    \"${token}\"" \
        '  ]' \
        '}' > "$config_file"; then
        die "Could not write $config_file. Check the free disk space and permissions, then run this command again."
    fi
    if ! chmod 600 "$config_file"; then
        die "Could not set the permissions on $config_file. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

create_host_files() {
    keys_dir=$1
    configs_dir=$2
    rules_source=$3
    profile=$AEGIS_PROFILE
    if [ ! -f "$rules_source/${profile}.json" ]; then
        die "The rule profile \"$profile\" does not exist. Bundled profiles are: $(printf '%s' "$AEGIS_PROFILES" | tr '\n' ' ')."
    fi
    if ! mkdir -p "$keys_dir" "$configs_dir"; then
        die "Could not create the keys or configs folder in $AEGIS_INSTALL_DIR. Check the free disk space and permissions, then run this command again."
    fi
    chmod 700 "$keys_dir" "$configs_dir" || die "Could not set the permissions on the keys or configs folder in $AEGIS_INSTALL_DIR."
    key_name="${AEGIS_HOST_NAME}_ed25519"
    if [ -e "$keys_dir/$key_name" ] || [ -e "$configs_dir/${AEGIS_HOST_NAME}.json" ]; then
        die "Host \"$AEGIS_HOST_NAME\" already exists in $AEGIS_INSTALL_DIR. Choose another name with --host-name."
    fi
    umask 077
    if ! ssh-keygen -q -t ed25519 -N "" -C "aegis-ssh-mcp ${AEGIS_HOST_NAME}" -f "$keys_dir/$key_name" >/dev/null 2>&1; then
        die "Could not create an SSH key with ssh-keygen. Check that ssh-keygen works, then run this command again."
    fi
    if [ ! -s "$keys_dir/$key_name" ] || [ ! -s "$keys_dir/${key_name}.pub" ]; then
        die "Could not create an SSH key with ssh-keygen. Check the free disk space and permissions, then run this command again."
    fi
    chmod 600 "$keys_dir/$key_name" || die "Could not set the permissions on the private key."
    chmod 600 "$keys_dir/${key_name}.pub" || die "Could not set the permissions on the public key."
    token=$(generate_token)
    check_token_value "$token"
    write_host_config "$configs_dir/${AEGIS_HOST_NAME}.json" "$AEGIS_HOST_NAME" "$AEGIS_HOST_ADDR" "$AEGIS_SSH_PORT" "$AEGIS_SSH_USER" "$profile" "/keys/${key_name}" "$AEGIS_FINGERPRINT" "$token"
    AEGIS_NEW_TOKEN=$token
    token=""
    AEGIS_NEW_KEY_NAME=$key_name
    AEGIS_NEW_ALIAS=$AEGIS_HOST_NAME
    AEGIS_NEW_PUBLIC_KEY=$(cat "$keys_dir/${key_name}.pub")
}

ask_line() {
    ask_prompt=$1
    ask_value=""
    printf '%s' "$ask_prompt" > /dev/tty
    if ! IFS= read -r ask_value < /dev/tty; then
        die "No answer was read from the terminal. Run the command again with the options shown by --help."
    fi
    printf '%s\n' "$ask_value"
}

ask_host_name() {
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        value=$(ask_line "Host name (lowercase letters, digits and hyphens): ")
        if validate_alias "$value"; then
            AEGIS_HOST_NAME=$value
            return 0
        fi
        printf 'Use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit.\n' > /dev/tty
        attempts=$((attempts + 1))
    done
    die "No valid host name was given. Use 1 to 32 lowercase letters, digits or hyphens."
}

ask_host_address() {
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        value=$(ask_line "Host address (hostname or IP): ")
        if validate_host_address "$value"; then
            AEGIS_HOST_ADDR=$value
            return 0
        fi
        printf 'Use a hostname or IP address with letters, digits, dots, colons or hyphens only.\n' > /dev/tty
        attempts=$((attempts + 1))
    done
    die "No valid host address was given."
}

ask_ssh_port() {
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        value=$(ask_line "SSH port [22]: ")
        if [ -z "$value" ]; then
            AEGIS_SSH_PORT=22
            return 0
        fi
        if validate_port_value "SSH port" "$value"; then
            AEGIS_SSH_PORT=$value
            return 0
        fi
        printf 'Use a port number between 1 and 65535.\n' > /dev/tty
        attempts=$((attempts + 1))
    done
    die "No valid SSH port was given."
}

ask_ssh_user() {
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        value=$(ask_line "SSH user: ")
        if validate_ssh_user "$value"; then
            AEGIS_SSH_USER=$value
            return 0
        fi
        printf 'Use a plain user name with letters, digits, dots, underscores or hyphens.\n' > /dev/tty
        attempts=$((attempts + 1))
    done
    die "No valid SSH user was given."
}

ask_profile() {
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        value=$(ask_line "Rule profile [readonly-safe]: ")
        if [ -z "$value" ]; then
            value="readonly-safe"
        fi
        if validate_profile_syntax "$value"; then
            AEGIS_PROFILE=$value
            return 0
        fi
        printf 'Use a bundled profile name such as readonly-safe.\n' > /dev/tty
        attempts=$((attempts + 1))
    done
    die "No valid rule profile was given."
}

scan_host_fingerprint() {
    download_dir
    host_key_file="$AEGIS_DOWNLOAD_DIR/hostkey"
    : > "$host_key_file" || true
    chmod 600 "$host_key_file" || true
    if command -v ssh-keyscan >/dev/null 2>&1; then
        ssh-keyscan -T 5 -p "$AEGIS_SSH_PORT" -t ed25519 "$AEGIS_HOST_ADDR" > "$host_key_file" 2>/dev/null || true
        if ! grep -q '^[^#].*ssh-' "$host_key_file" 2>/dev/null; then
            ssh-keyscan -T 5 -p "$AEGIS_SSH_PORT" "$AEGIS_HOST_ADDR" > "$host_key_file" 2>/dev/null || true
        fi
        awk '!/^#/ && NF >= 3 { print $2 " " $3; exit }' "$host_key_file" > "${host_key_file}.public" || true
        if [ -s "${host_key_file}.public" ]; then
            if scanned_fingerprint=$(ssh-keygen -lf "${host_key_file}.public" 2>/dev/null | awk '{ print $2 }'); then
                if [ -n "$scanned_fingerprint" ]; then
                    printf '%s\n' "$scanned_fingerprint"
                    return 0
                fi
            fi
        fi
    fi
    return 1
}

confirm_fingerprint_from_host() {
    host_key_path="/etc/ssh/ssh_host_ed25519_key.pub"
    if scanned=$(scan_host_fingerprint); then
        printf 'Host key fingerprint for %s port %s:\n  %s\n' "$AEGIS_HOST_ADDR" "$AEGIS_SSH_PORT" "$scanned"
        printf 'On the host console, print the same value with:\n  ssh-keygen -lf %s\n' "$host_key_path"
        printf 'Does this match the fingerprint shown on the host console? [y/N] ' > /dev/tty
        answer=""
        if ! IFS= read -r answer < /dev/tty; then
            answer=""
        fi
        case "$answer" in
            y | Y | yes | YES)
                AEGIS_FINGERPRINT=$scanned
                return 0
                ;;
            *)
                die "Nothing was installed. The host fingerprint was not confirmed; compare the host key on its console and run this command again."
                ;;
        esac
    fi
    printf 'Could not read a host key from %s port %s.\n' "$AEGIS_HOST_ADDR" "$AEGIS_SSH_PORT" >&2
    printf 'On the host console, print the fingerprint with:\n  ssh-keygen -lf %s\n' "$host_key_path" >&2
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        entered=$(ask_line "Enter the host fingerprint: ")
        if validate_fingerprint_text "$entered"; then
            AEGIS_FINGERPRINT=$entered
            return 0
        fi
        printf 'That is not a SHA256 host key fingerprint. It starts with SHA256: and encodes a 32-byte digest.\n' > /dev/tty
        attempts=$((attempts + 1))
    done
    die "No valid host fingerprint was given. Nothing was installed."
}

resolve_host_inputs() {
    if [ "$AEGIS_TTY" = 1 ]; then
        if [ -z "$AEGIS_HOST_NAME" ]; then
            ask_host_name
        fi
        if [ -z "$AEGIS_HOST_ADDR" ]; then
            ask_host_address
        fi
        if [ "$AEGIS_SSH_PORT_SET" = 0 ]; then
            ask_ssh_port
        fi
        if [ -z "$AEGIS_SSH_USER" ]; then
            ask_ssh_user
        fi
        if [ -z "$AEGIS_PROFILE" ]; then
            ask_profile
        fi
        if [ -z "$AEGIS_FINGERPRINT" ]; then
            confirm_fingerprint_from_host
        fi
    else
        if [ -z "$AEGIS_PROFILE" ]; then
            AEGIS_PROFILE="readonly-safe"
        fi
        resolve_noninteractive_host_inputs
    fi
    check_profile_exists
    return 0
}

resolve_noninteractive_host_inputs() {
    if [ -z "$AEGIS_HOST_NAME" ]; then
        die "Without a terminal the host needs --host-name. Run with --help for the options."
    fi
    if [ -z "$AEGIS_HOST_ADDR" ]; then
        die "Without a terminal the host needs --host. Run with --help for the options."
    fi
    if [ -z "$AEGIS_SSH_USER" ]; then
        die "Without a terminal the host needs --ssh-user. Run with --help for the options."
    fi
    if [ -z "$AEGIS_FINGERPRINT" ]; then
        die "Without a terminal the host needs --fingerprint: a scanned host key is never trusted on its own. Read it on the host console with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub and pass it with --fingerprint."
    fi
}

check_profile_exists() {
    if ! printf '%s\n' "$AEGIS_PROFILES" | grep -qx "$AEGIS_PROFILE"; then
        die "The rule profile \"$AEGIS_PROFILE\" does not exist. Bundled profiles are: $(printf '%s' "$AEGIS_PROFILES" | tr '\n' ' ')."
    fi
}

move_fresh_into_place() {
    if ! mv "$AEGIS_STAGE/configs" "$AEGIS_INSTALL_DIR/configs"; then
        die "Could not move the configs into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/keys" "$AEGIS_INSTALL_DIR/keys"; then
        die "Could not move the keys into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/rules" "$AEGIS_INSTALL_DIR/rules"; then
        die "Could not move the rules into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/docker-compose.yml" "$AEGIS_INSTALL_DIR/docker-compose.yml"; then
        die "Could not move docker-compose.yml into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/compose.local.yaml" "$AEGIS_INSTALL_DIR/compose.local.yaml"; then
        die "Could not move compose.local.yaml into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/.env" "$AEGIS_INSTALL_DIR/.env"; then
        die "Could not move .env into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/.rules.sha256" "$AEGIS_INSTALL_DIR/.rules.sha256"; then
        die "Could not move the rule profile record into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if [ "$AEGIS_CONTAINER_USER" = "65532:65532" ]; then
        chown -R 65532:65532 "$AEGIS_INSTALL_DIR/configs" "$AEGIS_INSTALL_DIR/keys" 2>/dev/null || true
    fi
}

move_prepare_into_place() {
    if ! mkdir "$AEGIS_STAGE/configs" "$AEGIS_STAGE/keys"; then
        die "Could not create the configs and keys folders. Check the free disk space and permissions, then run this command again."
    fi
    chmod 700 "$AEGIS_STAGE/configs" "$AEGIS_STAGE/keys" || true
    if ! mv "$AEGIS_STAGE/configs" "$AEGIS_INSTALL_DIR/configs"; then
        die "Could not move the configs folder into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/keys" "$AEGIS_INSTALL_DIR/keys"; then
        die "Could not move the keys folder into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/rules" "$AEGIS_INSTALL_DIR/rules"; then
        die "Could not move the rules into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/docker-compose.yml" "$AEGIS_INSTALL_DIR/docker-compose.yml"; then
        die "Could not move docker-compose.yml into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/compose.local.yaml" "$AEGIS_INSTALL_DIR/compose.local.yaml"; then
        die "Could not move compose.local.yaml into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/.env" "$AEGIS_INSTALL_DIR/.env"; then
        die "Could not move .env into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/.rules.sha256" "$AEGIS_INSTALL_DIR/.rules.sha256"; then
        die "Could not move the rule profile record into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
}

manifest_hash() {
    awk -v name="$1" '$2 == name { print $1; exit }' "$AEGIS_INSTALL_DIR/.rules.sha256" 2>/dev/null || true
}

rule_file_changed() {
    rule_name=$1
    new_file=$2
    dest_file=$3
    if [ ! -f "$dest_file" ]; then
        return 1
    fi
    new_hash=$(sha256_file "$new_file")
    current_hash=$(sha256_file "$dest_file")
    if [ "$current_hash" = "$new_hash" ]; then
        return 1
    fi
    old_hash=$(manifest_hash "$rule_name")
    if [ -n "$old_hash" ] && [ "$current_hash" = "$old_hash" ]; then
        return 1
    fi
    return 0
}

update_rule_file() {
    rule_name=$1
    new_file=$2
    dest_file=$3
    new_manifest=$4
    new_hash=$(sha256_file "$new_file")
    if [ -f "$dest_file" ] && [ "$(sha256_file "$dest_file")" = "$new_hash" ]; then
        printf '%s  %s\n' "$new_hash" "$rule_name" >> "$new_manifest"
        return 0
    fi
    if ! cp "$new_file" "$dest_file"; then
        die "Could not update rules/${rule_name}. Check the free space and permissions, then run this command again."
    fi
    chmod 644 "$dest_file" || true
    printf '%s  %s\n' "$new_hash" "$rule_name" >> "$new_manifest"
}

record_manifest_entry() {
    rule_name=$1
    new_manifest=$2
    old_hash=$(manifest_hash "$rule_name")
    if [ -n "$old_hash" ]; then
        printf '%s  %s\n' "$old_hash" "$rule_name" >> "$new_manifest"
    fi
}

update_rules() {
    new_manifest="$AEGIS_STAGE/.rules.sha256.new"
    : > "$new_manifest" || die "Could not write $new_manifest. Check the free disk space and permissions, then run this command again."
    # shellcheck disable=SC2086 # profiles is a newline-separated list
    for profile in $AEGIS_PROFILES; do
        rule_name="${profile}.json"
        new_file="$AEGIS_STAGE/rules/${rule_name}"
        dest_file="$AEGIS_INSTALL_DIR/rules/${rule_name}"
        sidecar_name="${profile}.lint-exceptions"
        new_sidecar="$AEGIS_STAGE/rules/${sidecar_name}"
        dest_sidecar="$AEGIS_INSTALL_DIR/rules/${sidecar_name}"
        if rule_file_changed "$rule_name" "$new_file" "$dest_file"; then
            warn "Kept the changed rule profile rules/${rule_name}."
            record_manifest_entry "$rule_name" "$new_manifest"
            record_manifest_entry "$sidecar_name" "$new_manifest"
            continue
        fi
        update_rule_file "$rule_name" "$new_file" "$dest_file" "$new_manifest"
        if [ -f "$new_sidecar" ]; then
            if rule_file_changed "$sidecar_name" "$new_sidecar" "$dest_sidecar"; then
                warn "Kept the changed rule profile rules/${sidecar_name}."
                record_manifest_entry "$sidecar_name" "$new_manifest"
                continue
            fi
            update_rule_file "$sidecar_name" "$new_sidecar" "$dest_sidecar" "$new_manifest"
        elif [ -f "$dest_sidecar" ]; then
            rm -f "$dest_sidecar" || die "Could not remove the old rules/${sidecar_name}. Check the permissions, then run this command again."
        fi
    done
    mv -f "$new_manifest" "$AEGIS_INSTALL_DIR/.rules.sha256" || die "Could not update .rules.sha256 in $AEGIS_INSTALL_DIR. Check the permissions, then run this command again."
}

print_prepare_finish() {
    printf '\nAegis-SSH-MCP is prepared in %s; nothing was started.\n\n' "$AEGIS_INSTALL_DIR"
    printf 'Next, add your first host and start it:\n'
    printf '  curl -fsSL https://raw.githubusercontent.com/%s/main/install.sh | sh -s -- --dir %s --host-name <name> --host <address> --ssh-user <user> --fingerprint SHA256:<fingerprint>\n' "$AEGIS_REPO" "$(shell_quote "$AEGIS_INSTALL_DIR")"
    printf 'Read the host fingerprint on the host console with: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n'
}

install_prepare_only() {
    prepare_stage
    download_compose
    download_rules
    write_compose_override
    write_env_file "$AEGIS_STAGE/.env" "$AEGIS_PORT"
    if [ "$AEGIS_DRY_RUN" = 1 ]; then
        printf 'Dry run: would prepare %s with configs/, keys/, rules/, state/, docker-compose.yml and .env, and start nothing.\n' "$AEGIS_INSTALL_DIR"
        printf '  Version: %s\n' "$(version_label)"
        printf '  Port:    %s on 127.0.0.1\n' "$AEGIS_PORT"
        return 0
    fi
    move_prepare_into_place
    ensure_state_dir
    print_prepare_finish
}

print_plan() {
    printf 'Dry run: nothing was downloaded, created or started.\n\n'
    printf '  Folder:    %s\n' "$AEGIS_INSTALL_DIR"
    printf '  Version:   %s\n' "$(version_label)"
    printf '  Image:     %s\n' "$AEGIS_IMAGE"
    printf '  Port:      %s on 127.0.0.1 (HTTP SSE)\n' "$AEGIS_PORT"
    if [ "$AEGIS_ADD_HOST" = 1 ]; then
        printf '  Host:      %s at %s:%s as %s, profile %s\n' "$AEGIS_HOST_NAME" "$AEGIS_HOST_ADDR" "$AEGIS_SSH_PORT" "$AEGIS_SSH_USER" "$AEGIS_PROFILE"
        printf '\nIt would then create a key and token for this host and reload the running gateway.\n'
        return 0
    fi
    printf '  Host:      %s at %s:%s as %s, profile %s\n' "$AEGIS_HOST_NAME" "$AEGIS_HOST_ADDR" "$AEGIS_SSH_PORT" "$AEGIS_SSH_USER" "$AEGIS_PROFILE"
    printf '  Fingerprint: %s\n' "$AEGIS_FINGERPRINT"
    printf '\nIt would then create a key and token, start the gateway and check its authentication.\n'
}

image_pull_failure_kind() {
    if grep -Eqi 'toomanyrequests|pull rate limit|download limit|too many requests' "$1"; then
        printf 'limit'
    elif grep -Eqi 'manifest unknown|manifest for .* not found|: not found|pull access denied|repository does not exist' "$1"; then
        printf 'missing'
    elif grep -Eqi 'no space left on device|disk quota exceeded' "$1"; then
        printf 'disk'
    else
        printf 'transient'
    fi
}

show_image_download_failure() {
    continue_command="cd $(shell_quote "$AEGIS_INSTALL_DIR") && docker compose pull && docker compose up -d"
    case "$1" in
        limit)
            printf 'Aegis-SSH-MCP install: Docker Hub refused the download because this computer has reached a download limit, and nothing is lost: wait for the limit to reset, then continue the installation with %s\n' "$continue_command" >&2
            ;;
        missing)
            if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
                printf 'Aegis-SSH-MCP install: The pinned image %s is not available in the GitHub Container Registry (ghcr.io), and nothing is lost: pass --version <tag> to choose a published version, then continue the installation with %s\n' "$AEGIS_IMAGE" "$continue_command" >&2
            else
                printf 'Aegis-SSH-MCP install: The image tag %s does not exist in the GitHub Container Registry (ghcr.io), and nothing is lost: choose a published version, then continue the installation with %s\n' "$AEGIS_EFFECTIVE_VERSION" "$continue_command" >&2
            fi
            ;;
        disk)
            printf 'Aegis-SSH-MCP install: Downloading the image from ghcr.io stopped because the disk is full, and nothing is lost: free some space, then continue the installation with %s\n' "$continue_command" >&2
            ;;
        *)
            printf 'Aegis-SSH-MCP install: Downloading the image from ghcr.io failed after %s tries, and nothing is lost: continue the installation with %s\n' "$2" "$continue_command" >&2
            ;;
    esac
}

signature_identity() {
    workflow_url="https://github.com/${AEGIS_REPO}/${AEGIS_WORKFLOW_PATH}"
    case "$AEGIS_EFFECTIVE_VERSION" in
        latest | sha-*)
            printf '%s@refs/heads/main' "$workflow_url"
            ;;
        *)
            printf '%s@refs/tags/%s' "$workflow_url" "$AEGIS_EFFECTIVE_VERSION"
            ;;
    esac
}

verify_image_signature() {
    if ! command -v cosign >/dev/null 2>&1; then
        warn "cosign is not installed, so the image signature of $AEGIS_IMAGE was not checked. Install cosign and run scripts/verify-image.sh $AEGIS_IMAGE to check it."
        return 0
    fi
    if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
        identity_regexp='^https://github\.com/nextgridit-team/Aegis-SSH-MCP/\.github/workflows/docker-publish\.yml@refs/(heads/main|tags/[^/]+)$'
        if ! cosign verify --certificate-identity-regexp "$identity_regexp" --certificate-oidc-issuer "$AEGIS_SIGSTORE_ISSUER" "$AEGIS_IMAGE" >/dev/null; then
            die "The image signature check failed for $AEGIS_IMAGE: no valid signature from the Aegis-SSH-MCP publishing workflow. Nothing was started; check the image digest and the registry."
        fi
        printf 'Aegis-SSH-MCP install: Verified the image signature of %s from the Aegis-SSH-MCP publishing workflow.\n' "$AEGIS_IMAGE" >&2
        return 0
    fi
    identity=$(signature_identity)
    if ! cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$AEGIS_SIGSTORE_ISSUER" "$AEGIS_IMAGE" >/dev/null; then
        die "The image signature check failed for $AEGIS_IMAGE: no valid signature from $identity. Nothing was started; install a published image or check the registry."
    fi
    printf 'Aegis-SSH-MCP install: Verified the image signature of %s from %s.\n' "$AEGIS_IMAGE" "$identity" >&2
}

pull_image() {
    download_dir
    pull_log="$AEGIS_DOWNLOAD_DIR/pull.log"
    pull_attempt=1
    while [ "$pull_attempt" -le "$AEGIS_IMAGE_ATTEMPTS" ]; do
        if ( cd "$AEGIS_INSTALL_DIR" && docker compose pull ) > "$pull_log" 2>&1; then
            rm -f "$pull_log" 2>/dev/null || true
            verify_image_signature
            return 0
        fi
        pull_kind=$(image_pull_failure_kind "$pull_log")
        if [ "$pull_kind" != "transient" ]; then
            show_image_download_failure "$pull_kind" "$pull_attempt"
            exit 1
        fi
        if [ "$pull_attempt" -lt "$AEGIS_IMAGE_ATTEMPTS" ]; then
            download_wait "$pull_attempt"
        fi
        pull_attempt=$((pull_attempt + 1))
    done
    show_image_download_failure transient "$AEGIS_IMAGE_ATTEMPTS"
    exit 1
}

compose_up_and_wait() {
    up_log=$1
    if ! ( cd "$AEGIS_INSTALL_DIR" && docker compose up -d --wait --wait-timeout 120 --pull never ) > "$up_log" 2>&1; then
        printf 'Aegis-SSH-MCP did not start.\n\n' >&2
        if [ -s "$up_log" ]; then
            tail -n 15 "$up_log" >&2 || true
        fi
        app_log=$( ( cd "$AEGIS_INSTALL_DIR" && docker compose logs --tail 25 aegis-ssh-mcp 2>&1 ) ) || app_log=""
        if [ -n "$app_log" ]; then
            printf '\nThe last lines of the Aegis-SSH-MCP log:\n%s\n' "$app_log" >&2
        fi
        printf '\nTry again in %s with:\n  docker compose up -d\n' "$AEGIS_INSTALL_DIR" >&2
        exit 1
    fi
}

curl_status() {
    # $1 url, $2 optional curl config file
    curl_status_output=""
    if [ -n "$2" ]; then
        curl_status_output=$(curl -sS --max-time 2 -K "$2" -o /dev/null -w '%{http_code}' "$1" 2>/dev/null) || true
    else
        curl_status_output=$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null) || true
    fi
    case "$curl_status_output" in
        '' | *[!0-9]*) printf '000' ;;
        *) printf '%s' "$curl_status_output" ;;
    esac
}

wait_for_auth() {
    verify_alias=$1
    verify_token=$2
    verify_port=$3
    verify_url="http://127.0.0.1:${verify_port}/mcp/${verify_alias}/sse"
    auth_config=""
    if [ -n "$verify_token" ]; then
        download_dir
        auth_config="$AEGIS_DOWNLOAD_DIR/curl-auth.cfg"
        umask 077
        if ! printf 'header = "Authorization: Bearer %s"\n' "$verify_token" > "$auth_config"; then
            die "Could not write a temporary curl configuration file in $AEGIS_DOWNLOAD_DIR. Check the free disk space, then run this command again."
        fi
        chmod 600 "$auth_config" || true
    fi
    tries=0
    ready=0
    while [ "$tries" -lt 30 ]; do
        code=$(curl_status "$verify_url" "")
        if [ "$code" = "401" ]; then
            ready=1
            break
        fi
        if [ "$code" = "200" ]; then
            printf 'Aegis-SSH-MCP answered without a bearer token; refusing to continue.\n' >&2
            if [ -n "$auth_config" ]; then
                rm -f "$auth_config" 2>/dev/null || true
            fi
            exit 1
        fi
        tries=$((tries + 1))
        sleep 2
    done
    if [ "$ready" != 1 ]; then
        printf 'Aegis-SSH-MCP did not answer on 127.0.0.1:%s within 60 seconds.\n' "$verify_port" >&2
        if [ -n "$auth_config" ]; then
            rm -f "$auth_config" 2>/dev/null || true
        fi
        exit 1
    fi
    if [ -n "$verify_token" ]; then
        code=$(curl_status "$verify_url" "$auth_config")
        rm -f "$auth_config" 2>/dev/null || true
        if [ "$code" != "200" ]; then
            printf 'Aegis-SSH-MCP did not accept the new bearer token (HTTP %s).\n' "$code" >&2
            exit 1
        fi
    fi
}

print_host_finish() {
    finish_alias=$1
    finish_token=$2
    finish_public_key=$3
    finish_port=$4
    printf '\nAegis-SSH-MCP is running in %s.\n\n' "$AEGIS_INSTALL_DIR"
    printf '1. Add this public key line to ~/.ssh/authorized_keys for %s on %s:\n' "$AEGIS_SSH_USER" "$AEGIS_HOST_ADDR"
    printf '%s\n\n' "$finish_public_key"
    printf '2. MCP client entry for %s:\n' "$finish_alias"
    printf '{\n'
    printf '  "mcpServers": {\n'
    printf '    "aegis-%s": {\n' "$finish_alias"
    printf '      "type": "sse",\n'
    printf '      "url": "http://localhost:%s/mcp/%s/sse",\n' "$finish_port" "$finish_alias"
    printf '      "headers": {\n'
    printf '        "Authorization": "Bearer %s"\n' "$finish_token"
    printf '      }\n'
    printf '    }\n'
    printf '  }\n'
    printf '}\n\n'
    printf '3. Test the first host with this command:\n'
    printf "cd %s && printf '%%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"install-check\",\"version\":\"1\"}}}' '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}' '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"aegis_ssh_%s\",\"arguments\":{\"command\":\"uptime\",\"reason\":\"Check that the host answers after installation\"}}}' | docker compose run --rm -T --no-deps -e AEGIS_TRANSPORT=stdio aegis-ssh-mcp\n\n" "$(shell_quote "$AEGIS_INSTALL_DIR")" "$finish_alias"
    printf 'Keep %s/keys and %s/configs private: they hold the private key and bearer tokens.\n' "$AEGIS_INSTALL_DIR" "$AEGIS_INSTALL_DIR"
    printf 'To add another host: run this command again with --add-host.\n'
    printf 'To update later: cd %s && docker compose pull && docker compose up -d\n' "$(shell_quote "$AEGIS_INSTALL_DIR")"
}

print_existing_commands() {
    printf 'Existing hosts and tokens were kept in %s/configs and %s/keys.\n' "$AEGIS_INSTALL_DIR" "$AEGIS_INSTALL_DIR"
    printf 'To add another host: run this command again with --add-host.\n'
    printf 'To see or change a host config: %s/configs/<alias>.json\n' "$AEGIS_INSTALL_DIR"
}

install_fresh() {
    prepare_stage
    download_compose
    download_rules
    write_compose_override
    mkdir "$AEGIS_STAGE/configs" "$AEGIS_STAGE/keys" || die "Could not create the configs and keys folders. Check the free disk space and permissions, then run this command again."
    chmod 700 "$AEGIS_STAGE/configs" "$AEGIS_STAGE/keys" || true
    create_host_files "$AEGIS_STAGE/keys" "$AEGIS_STAGE/configs" "$AEGIS_STAGE/rules"
    write_env_file "$AEGIS_STAGE/.env" "$AEGIS_PORT"
    move_fresh_into_place
    ensure_state_dir
    pull_image
    compose_up_and_wait "$AEGIS_DOWNLOAD_DIR/up.log"
    wait_for_auth "$AEGIS_NEW_ALIAS" "$AEGIS_NEW_TOKEN" "$AEGIS_PORT"
    print_host_finish "$AEGIS_NEW_ALIAS" "$AEGIS_NEW_TOKEN" "$AEGIS_NEW_PUBLIC_KEY" "$AEGIS_PORT"
    AEGIS_NEW_TOKEN=""
}

install_add_host() {
    if [ -e "$AEGIS_INSTALL_DIR/keys/${AEGIS_HOST_NAME}_ed25519" ] || [ -e "$AEGIS_INSTALL_DIR/configs/${AEGIS_HOST_NAME}.json" ]; then
        die "Host \"$AEGIS_HOST_NAME\" already exists in $AEGIS_INSTALL_DIR. Choose another name with --host-name."
    fi
    prepare_stage
    mkdir "$AEGIS_STAGE/configs" "$AEGIS_STAGE/keys" || die "Could not create the configs and keys folders. Check the free disk space and permissions, then run this command again."
    chmod 700 "$AEGIS_STAGE/configs" "$AEGIS_STAGE/keys" || true
    create_host_files "$AEGIS_STAGE/keys" "$AEGIS_STAGE/configs" "$AEGIS_INSTALL_DIR/rules"
    if ! cp "$AEGIS_STAGE/keys/${AEGIS_NEW_KEY_NAME}" "$AEGIS_INSTALL_DIR/keys/${AEGIS_NEW_KEY_NAME}"; then
        die "Could not add the new key to $AEGIS_INSTALL_DIR/keys. Check the free space and permissions, then run this command again."
    fi
    if ! cp "$AEGIS_STAGE/keys/${AEGIS_NEW_KEY_NAME}.pub" "$AEGIS_INSTALL_DIR/keys/${AEGIS_NEW_KEY_NAME}.pub"; then
        rm -f "$AEGIS_INSTALL_DIR/keys/${AEGIS_NEW_KEY_NAME}" 2>/dev/null || true
        die "Could not add the new public key to $AEGIS_INSTALL_DIR/keys. Check the free space and permissions, then run this command again."
    fi
    if ! cp "$AEGIS_STAGE/configs/${AEGIS_NEW_ALIAS}.json" "$AEGIS_INSTALL_DIR/configs/${AEGIS_NEW_ALIAS}.json"; then
        rm -f "$AEGIS_INSTALL_DIR/keys/${AEGIS_NEW_KEY_NAME}" "$AEGIS_INSTALL_DIR/keys/${AEGIS_NEW_KEY_NAME}.pub" 2>/dev/null || true
        die "Could not add the new host config to $AEGIS_INSTALL_DIR/configs. Check the free space and permissions, then run this command again."
    fi
    chmod 600 "$AEGIS_INSTALL_DIR/keys/${AEGIS_NEW_KEY_NAME}" "$AEGIS_INSTALL_DIR/keys/${AEGIS_NEW_KEY_NAME}.pub" "$AEGIS_INSTALL_DIR/configs/${AEGIS_NEW_ALIAS}.json" || true
    chmod 700 "$AEGIS_INSTALL_DIR/keys" "$AEGIS_INSTALL_DIR/configs" || true
    if [ "$AEGIS_CONTAINER_USER" = "65532:65532" ]; then
        chown -R 65532:65532 "$AEGIS_INSTALL_DIR/configs" "$AEGIS_INSTALL_DIR/keys" 2>/dev/null || true
    fi
    ensure_state_dir
    download_dir
    compose_up_and_wait "$AEGIS_DOWNLOAD_DIR/up.log"
    wait_for_auth "$AEGIS_NEW_ALIAS" "$AEGIS_NEW_TOKEN" "$AEGIS_PORT"
    print_host_finish "$AEGIS_NEW_ALIAS" "$AEGIS_NEW_TOKEN" "$AEGIS_NEW_PUBLIC_KEY" "$AEGIS_PORT"
    AEGIS_NEW_TOKEN=""
}

update_existing_pinned() {
    # Keep the installed rule profiles, .rules.sha256 and docker-compose.yml:
    # the pin freezes the installation, and --version <tag> moves it.
    prepare_stage
    write_compose_override
    write_env_file "$AEGIS_STAGE/.env" "$AEGIS_PORT"
    if ! mv -f "$AEGIS_STAGE/compose.local.yaml" "$AEGIS_INSTALL_DIR/compose.local.yaml"; then
        die "Could not update compose.local.yaml in $AEGIS_INSTALL_DIR. Check the permissions and free space, then run this command again."
    fi
    if ! mv -f "$AEGIS_STAGE/.env" "$AEGIS_INSTALL_DIR/.env"; then
        die "Could not update .env in $AEGIS_INSTALL_DIR. Check the permissions and free space, then run this command again."
    fi
    ensure_state_dir
}

update_existing() {
    if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
        update_existing_pinned
    else
        prepare_stage
        download_compose
        download_rules
        write_compose_override
        write_env_file "$AEGIS_STAGE/.env" "$AEGIS_PORT"
        if ! mv -f "$AEGIS_STAGE/docker-compose.yml" "$AEGIS_INSTALL_DIR/docker-compose.yml"; then
            die "Could not update docker-compose.yml in $AEGIS_INSTALL_DIR. Check the permissions and free space, then run this command again."
        fi
        if ! mv -f "$AEGIS_STAGE/compose.local.yaml" "$AEGIS_INSTALL_DIR/compose.local.yaml"; then
            die "Could not update compose.local.yaml in $AEGIS_INSTALL_DIR. Check the permissions and free space, then run this command again."
        fi
        if ! mv -f "$AEGIS_STAGE/.env" "$AEGIS_INSTALL_DIR/.env"; then
            die "Could not update .env in $AEGIS_INSTALL_DIR. Check the permissions and free space, then run this command again."
        fi
        update_rules
    fi
    ensure_state_dir
    pull_image
    compose_up_and_wait "$AEGIS_DOWNLOAD_DIR/up.log"
    first_alias=""
    for config_file in "$AEGIS_INSTALL_DIR"/configs/*.json; do
        if [ -f "$config_file" ]; then
            first_alias=$(basename "$config_file" .json)
            break
        fi
    done
    if [ -n "$first_alias" ]; then
        wait_for_auth "$first_alias" "" "$AEGIS_PORT"
    fi
    printf '\nAegis-SSH-MCP is running in %s with the updated image %s.\n' "$AEGIS_INSTALL_DIR" "$(version_label)"
    print_existing_commands
}

run_install() {
    if [ "$AEGIS_EXISTING" = 1 ]; then
        existing_settings
        resolve_version
        check_file_ref_target
        if [ "$AEGIS_ADD_HOST" = 1 ]; then
            if [ "$AEGIS_PORT_SET" = 1 ] && [ "$AEGIS_PORT" != "$AEGIS_EXISTING_PORT" ]; then
                die "--add-host keeps the existing gateway port $AEGIS_EXISTING_PORT. Run a normal update with --port to change the port."
            fi
            if [ "$AEGIS_HOST_OPTION_SET" = 0 ] && [ "$AEGIS_TTY" != 1 ]; then
                die "Without a terminal, --add-host needs --host-name, --host, --ssh-user and --fingerprint. Run with --help for the options."
            fi
            resolve_host_inputs
            if [ "$AEGIS_DRY_RUN" = 1 ]; then
                print_plan
                return 0
            fi
            compute_container_user
            install_add_host
            return 0
        fi
        if [ "$AEGIS_DRY_RUN" = 1 ]; then
            if [ "$AEGIS_DIGEST_PIN" = 1 ]; then
                printf 'Dry run: Aegis-SSH-MCP is already installed in %s and pinned to the image digest %s. Would pull that image and keep configs, keys, tokens, rules and docker-compose.yml.\n' "$AEGIS_INSTALL_DIR" "$AEGIS_IMAGE"
            else
                printf 'Dry run: Aegis-SSH-MCP is already installed in %s. Would pull image %s and keep configs, keys, tokens and changed rule profiles.\n' "$AEGIS_INSTALL_DIR" "$AEGIS_IMAGE"
            fi
            return 0
        fi
        update_existing
        return 0
    fi
    if [ "$AEGIS_ADD_HOST" = 1 ]; then
        die "There is no Aegis-SSH-MCP installation in $AEGIS_INSTALL_DIR to add a host to. Run the command without --add-host first."
    fi
    if [ "$AEGIS_HOST_OPTION_SET" = 0 ] && [ "$AEGIS_TTY" != 1 ]; then
        resolve_version
        if [ "$AEGIS_DRY_RUN" = 1 ]; then
            printf 'Dry run: would prepare %s with configs/, keys/, rules/, state/, docker-compose.yml and .env, and start nothing.\n' "$AEGIS_INSTALL_DIR"
            printf '  Version: %s\n' "$(version_label)"
            printf '  Port:    %s on 127.0.0.1\n' "$AEGIS_PORT"
            return 0
        fi
        install_prepare_only
        return 0
    fi
    resolve_host_inputs
    resolve_version
    if [ "$AEGIS_DRY_RUN" = 1 ]; then
        print_plan
        return 0
    fi
    compute_container_user
    install_fresh
}

main() {
    set_defaults
    trap cleanup 0
    trap 'exit 130' INT
    trap 'exit 143' TERM
    parse_args "$@"
    if [ "$AEGIS_ACTION" = "help" ]; then
        usage
        return 0
    fi
    detect_tty
    detect_platform
    select_platform
    check_docker
    check_compose
    check_tools
    resolve_install_dir
    inspect_existing
    if [ "$AEGIS_EXISTING" = 1 ]; then
        if [ "$AEGIS_PORT_SET" = 0 ]; then
            existing_port=$(read_env_value AEGIS_SSE_PORT)
            case "$existing_port" in
                '' | *[!0-9]*) existing_port=8443 ;;
            esac
            AEGIS_PORT=$existing_port
        fi
        if [ "$AEGIS_ADD_HOST" = 1 ] && [ "$AEGIS_PORT_SET" = 1 ]; then
            existing_port=$(read_env_value AEGIS_SSE_PORT)
            if [ "$AEGIS_PORT" != "$existing_port" ]; then
                check_port "$AEGIS_PORT"
            fi
        fi
        run_install
        return 0
    fi
    check_port "$AEGIS_PORT"
    run_install
}

main "$@"
