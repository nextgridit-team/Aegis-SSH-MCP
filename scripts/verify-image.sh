#!/bin/sh
# Verify a published Aegis-SSH-MCP image reference.
#
# Usage: scripts/verify-image.sh <image-ref> [workflow-ref]
#
# Checks the Sigstore signature and the SPDX SBOM and SLSA provenance
# attestations against the exact identity of this project's publishing
# workflow. For a digest reference it also pulls the exact image, checks that
# the local RepoDigests contain that digest, and sends one MCP initialize
# request over stdio with no network. It never connects to a managed host.
#
# The workflow-ref is optional. It defaults to refs/heads/main for latest,
# sha-<commit> and digest references, and to refs/tags/<tag> for a tag
# reference. Pass refs/tags/<tag> when verifying a digest published by a tag.
set -eu

REPO_SLUG="nextgridit-team/Aegis-SSH-MCP"
WORKFLOW_PATH=".github/workflows/docker-publish.yml"
SIGSTORE_ISSUER="https://token.actions.githubusercontent.com"

ref="${1:-}"
if [ -z "$ref" ]; then
    echo "usage: $0 <image-ref> [workflow-ref]" >&2
    exit 2
fi

expected=""
image_tag=""
case "$ref" in
    *@sha256:*)
        expected="${ref##*@}"
        ;;
    *)
        echo "note: reference is not digest-pinned; record the resolved digest after pulling" >&2
        case "$ref" in
            *:latest | *:sha-*)
                ;;
            *:*)
                image_tag="${ref##*:}"
                ;;
        esac
        ;;
esac

workflow_ref="${2:-}"
if [ -z "$workflow_ref" ]; then
    if [ -n "$image_tag" ]; then
        workflow_ref="refs/tags/${image_tag}"
    else
        workflow_ref="refs/heads/main"
    fi
fi
case "$workflow_ref" in
    refs/heads/main | refs/tags/*)
        ;;
    *)
        echo "workflow-ref must be refs/heads/main or refs/tags/<tag>" >&2
        exit 2
        ;;
esac

identity="https://github.com/${REPO_SLUG}/${WORKFLOW_PATH}@${workflow_ref}"

if ! command -v cosign >/dev/null 2>&1; then
    echo "cannot check the image signature: cosign is not installed, so $ref was not verified. Install cosign and run this command again." >&2
    exit 1
fi

if ! cosign verify \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$SIGSTORE_ISSUER" \
    "$ref" >/dev/null; then
    echo "image signature verification failed for $ref: expected identity $identity from $SIGSTORE_ISSUER" >&2
    exit 1
fi
echo "ok: signature matches $identity"

if ! cosign verify-attestation --type spdxjson \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$SIGSTORE_ISSUER" \
    "$ref" >/dev/null; then
    echo "SBOM attestation verification failed for $ref: expected identity $identity" >&2
    exit 1
fi
if ! cosign verify-attestation --type slsaprovenance1 \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$SIGSTORE_ISSUER" \
    "$ref" >/dev/null; then
    echo "provenance attestation verification failed for $ref: expected identity $identity" >&2
    exit 1
fi
echo "ok: SBOM and provenance attestations match $identity"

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
