// Package main holds the gateway entry point and its repository-level checks.
package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func dockerBaseImages(t *testing.T) []string {
	t.Helper()

	var images []string
	for _, line := range strings.Split(readRepoFile(t, "Dockerfile"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "FROM ") {
			continue
		}
		if idx := strings.Index(trimmed, " AS "); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			t.Fatalf("malformed Dockerfile FROM line: %q", line)
		}
		images = append(images, fields[len(fields)-1])
	}
	return images
}

func workflowFiles(t *testing.T) []string {
	t.Helper()

	paths, err := filepath.Glob(filepath.Join(".github", "workflows", "*.y*ml"))
	if err != nil {
		t.Fatalf("glob workflows: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no workflow files found")
	}
	return paths
}

func TestDockerfileBaseImagesArePinnedByDigest(t *testing.T) {
	t.Parallel()

	images := dockerBaseImages(t)
	if len(images) != 2 {
		t.Fatalf("expected 2 base images, found %d: %v", len(images), images)
	}
	digest := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	for _, image := range images {
		if !digest.MatchString(image) {
			t.Fatalf("base image %q is not pinned by a sha256 digest", image)
		}
	}
}

func TestWorkflowActionsArePinnedToFullCommits(t *testing.T) {
	t.Parallel()

	usesLine := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s+(\S+)(?:\s+#.*)?\s*$`)
	pinned := regexp.MustCompile(`@[0-9a-f]{40}$`)
	for _, path := range workflowFiles(t) {
		for _, match := range usesLine.FindAllStringSubmatch(readRepoFile(t, path), -1) {
			if !pinned.MatchString(match[1]) {
				t.Fatalf("%s: action %q is not pinned to a full commit", path, match[1])
			}
		}
	}
}

func TestPullRequestVerifyJobRunsQualityChecks(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, filepath.Join(".github", "workflows", "docker-publish.yml"))
	for _, trigger := range []string{"  pull_request:", "  merge_group:"} {
		if !strings.Contains(text, trigger) {
			t.Fatalf("docker-publish.yml missing trigger %q", trigger)
		}
	}
	start := strings.Index(text, "\n  verify:\n")
	end := strings.Index(text, "\n  publish:\n")
	if start < 0 || end <= start {
		t.Fatal("docker-publish.yml does not define the verify job before publish")
	}
	verifyJob := text[start:end]
	for _, check := range []string{"gofmt -l", "golangci-lint", "govulncheck"} {
		if !strings.Contains(verifyJob, check) {
			t.Fatalf("verify job does not run %q", check)
		}
	}
}

func TestWeeklyWorkflowRunsGovulncheck(t *testing.T) {
	t.Parallel()

	found := false
	for _, path := range workflowFiles(t) {
		text := readRepoFile(t, path)
		if strings.Contains(text, "schedule:") &&
			strings.Contains(text, "cron:") &&
			strings.Contains(text, "govulncheck") {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a scheduled workflow that runs govulncheck")
	}
}

func TestGolangciLintConfigIsCheckedIn(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, ".golangci.yml")
	if !strings.Contains(text, `version: "2"`) {
		t.Fatal(".golangci.yml does not use the golangci-lint v2 configuration schema")
	}
}

func dockerPublishJobText(t *testing.T) string {
	t.Helper()

	text := readRepoFile(t, filepath.Join(".github", "workflows", "docker-publish.yml"))
	start := strings.Index(text, "\n  publish:\n")
	if start < 0 {
		t.Fatal("docker-publish.yml does not define the publish job")
	}
	return text[start:]
}

func TestOnlyPublishJobGetsAnIdentityToken(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, filepath.Join(".github", "workflows", "docker-publish.yml"))
	if got := strings.Count(text, "id-token: write"); got != 1 {
		t.Fatalf("expected id-token: write on exactly one job, found %d occurrences", got)
	}
	verifyStart := strings.Index(text, "\n  verify:\n")
	publishStart := strings.Index(text, "\n  publish:\n")
	jobsStart := strings.Index(text, "\njobs:\n")
	if verifyStart < 0 || publishStart <= verifyStart || jobsStart < 0 {
		t.Fatal("docker-publish.yml does not define the verify job before publish")
	}
	if strings.Contains(text[:jobsStart], "id-token") {
		t.Fatal("the workflow-level permissions must not grant id-token: write")
	}
	if strings.Contains(text[verifyStart:publishStart], "id-token") {
		t.Fatal("the verify job must not receive id-token: write")
	}
	if !strings.Contains(text[publishStart:], "id-token: write") {
		t.Fatal("the publish job needs id-token: write for keyless signing")
	}
}

func TestPublishJobSignsAndAttachesSupplyChainEvidence(t *testing.T) {
	t.Parallel()

	publish := dockerPublishJobText(t)
	for _, want := range []string{
		"sigstore/cosign-installer@",
		"anchore/sbom-action@",
		"format: spdx-json",
		"cosign sign --yes --recursive \"$image\"",
		"cosign attest --yes --type spdxjson --predicate sbom.spdx.json \"$image\"",
		"cosign attest --yes --type slsaprovenance1 --predicate provenance.json \"$image\"",
		"cosign verify --certificate-identity \"$identity\"",
		"cosign verify-attestation --type spdxjson --certificate-identity \"$identity\"",
		"cosign verify-attestation --type slsaprovenance1 --certificate-identity \"$identity\"",
		"https://github.com/${GITHUB_REPOSITORY}/.github/workflows/docker-publish.yml@${GITHUB_REF}",
		"https://token.actions.githubusercontent.com",
		"image=\"$IMAGE@$DIGEST\"",
		"Missing or invalid image signature",
	} {
		if !strings.Contains(publish, want) {
			t.Fatalf("publish job does not contain %q", want)
		}
	}
	publishIndex := strings.Index(publish, "id: publish")
	signIndex := strings.Index(publish, "cosign sign --yes --recursive")
	verifyIndex := strings.Index(publish, "cosign verify --certificate-identity")
	if publishIndex < 0 || signIndex <= publishIndex || verifyIndex <= signIndex {
		t.Fatal("the image must be published, then signed, then verified in that order")
	}
	for _, stored := range []string{"--key ", "COSIGN_KEY", "cosign.key", "cosign generate-key-pair"} {
		if strings.Contains(publish, stored) {
			t.Fatalf("publish job must sign keylessly without a stored key, found %q", stored)
		}
	}
}

func TestPullRequestsSignAndPublishNothing(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, filepath.Join(".github", "workflows", "docker-publish.yml"))
	if !strings.Contains(text, "if: github.event_name != 'pull_request' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/'))") {
		t.Fatal("publish job must not run for pull requests")
	}
	verifyStart := strings.Index(text, "\n  verify:\n")
	publishStart := strings.Index(text, "\n  publish:\n")
	if verifyStart < 0 || publishStart <= verifyStart {
		t.Fatal("docker-publish.yml does not define the verify job before publish")
	}
	verifyJob := text[verifyStart:publishStart]
	for _, forbidden := range []string{"cosign", "build-push-action", "docker/login-action", "packages: write", "id-token: write"} {
		if strings.Contains(verifyJob, forbidden) {
			t.Fatalf("verify job must not sign or publish anything, found %q", forbidden)
		}
	}
}

func TestVerifyImageScriptChecksTheExactWorkflowIdentity(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, filepath.Join("scripts", "verify-image.sh"))
	for _, want := range []string{
		`REPO_SLUG="nextgridit-team/Aegis-SSH-MCP"`,
		`WORKFLOW_PATH=".github/workflows/docker-publish.yml"`,
		`SIGSTORE_ISSUER="https://token.actions.githubusercontent.com"`,
		`identity="https://github.com/${REPO_SLUG}/${WORKFLOW_PATH}@${workflow_ref}"`,
		`--certificate-identity "$identity"`,
		`--certificate-oidc-issuer "$SIGSTORE_ISSUER"`,
		"verify-attestation --type spdxjson",
		"verify-attestation --type slsaprovenance1",
		"command -v cosign",
		"was not verified",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("verify-image.sh does not contain %q", want)
		}
	}
}

func TestInstallerChecksTheImageSignature(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, "install.sh")
	for _, want := range []string{
		`AEGIS_REPO="nextgridit-team/Aegis-SSH-MCP"`,
		`AEGIS_WORKFLOW_PATH=".github/workflows/docker-publish.yml"`,
		`AEGIS_SIGSTORE_ISSUER="https://token.actions.githubusercontent.com"`,
		`cosign verify --certificate-identity "$identity"`,
		`--certificate-oidc-issuer "$AEGIS_SIGSTORE_ISSUER"`,
		"cosign is not installed, so the image signature",
		"was not checked",
		"Verified the image signature",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("install.sh does not contain %q", want)
		}
	}
}

func TestGuideShowsTheImageVerificationCommand(t *testing.T) {
	t.Parallel()

	for _, name := range []string{filepath.Join("docs", "operations.md"), filepath.Join("docs", "security.md")} {
		text := readRepoFile(t, name)
		for _, want := range []string{
			"scripts/verify-image.sh ghcr.io/nextgridit-team/aegis-ssh-mcp@sha256:<digest>",
			"https://github.com/nextgridit-team/Aegis-SSH-MCP/.github/workflows/docker-publish.yml",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s does not contain %q", name, want)
			}
		}
	}
}
