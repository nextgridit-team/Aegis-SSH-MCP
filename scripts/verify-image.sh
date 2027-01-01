#!/bin/sh
# Verify a published Aegis-SSH-MCP image reference.
#
# Usage: scripts/verify-image.sh <image-ref>
#
# For a digest reference (repo@sha256:...), this pulls the exact image, checks
# that the local RepoDigests contain that digest, and sends one MCP initialize
# request over stdio with no network. It never connects to a managed host.
set -eu

ref="${1:-}"
if [ -z "$ref" ]; then
    echo "usage: $0 <image-ref>" >&2
    exit 2
fi

case "$ref" in
    *@sha256:*)
        expected="${ref##*@}"
        ;;
    *)
        expected=""
        echo "note: reference is not digest-pinned; record the resolved digest after pulling" >&2
        ;;
esac

docker pull "$ref" >/dev/null

if [ -n "$expected" ]; then
    if ! docker image inspect "$ref" --format '{{range .RepoDigests}}{{println .}}{{end}}' \
        | grep -q "@${expected}$"; then
        echo "digest mismatch: $ref did not resolve to $expected" >&2
        exit 1
    fi
fi

reply="$(
    printf '%s\n' \
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"release-check","version":"1"}}}' \
        | docker run --rm -i --network none "$ref"
)"

if ! printf '%s' "$reply" | grep -q '"serverInfo"'; then
    echo "initialize failed: $reply" >&2
    exit 1
fi

version="$(printf '%s' "$reply" | grep -o '"serverInfo":{"name":"[^"]*","version":"[^"]*"' | head -1 | sed 's/.*"version":"\([^"]*\)".*/\1/')"
echo "ok: $ref answered MCP initialize (version: ${version:-unknown})"
if [ -n "$expected" ]; then
    echo "ok: digest $expected"
fi
