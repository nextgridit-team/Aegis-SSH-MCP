// Package main holds the gateway entry point and its repository-level checks.
package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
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

func TestPullRequestVerifyJobRunsUnraidTemplateChecks(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, filepath.Join(".github", "workflows", "docker-publish.yml"))
	start := strings.Index(text, "\n  verify:\n")
	end := strings.Index(text, "\n  publish:\n")
	if start < 0 || end <= start {
		t.Fatal("docker-publish.yml does not define the verify job before publish")
	}
	verifyJob := text[start:end]
	for _, check := range []string{"python3 tests/unraid_template_test.py", "python3 tests/unraid-template.py mcp-check"} {
		if !strings.Contains(verifyJob, check) {
			t.Fatalf("verify job does not run %q", check)
		}
	}
	buildAt := strings.Index(verifyJob, "--tag mcp-check .")
	unraidAt := strings.Index(verifyJob, "python3 tests/unraid-template.py mcp-check")
	if buildAt < 0 || unraidAt < buildAt {
		t.Fatal("the Unraid container test must run after the mcp-check image is built")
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

func TestFuzzWorkflowRunsShortAndLongFuzzChecks(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, filepath.Join(".github", "workflows", "fuzz.yml"))
	for _, trigger := range []string{"  pull_request:", "  merge_group:", "  workflow_dispatch:", "  schedule:", "cron:"} {
		if !strings.Contains(text, trigger) {
			t.Fatalf("fuzz.yml missing trigger %q", trigger)
		}
	}

	short := workflowJob(t, text, "short", "long")
	long := workflowJob(t, text, "long", "")
	targets := []string{"FuzzParse", "FuzzBundledProfileValidation", "FuzzPipelineFilters"}
	for _, target := range targets {
		for _, job := range []string{short, long} {
			if !strings.Contains(job, "-fuzz='^"+target+"$'") {
				t.Fatalf("fuzz job does not run %s", target)
			}
		}
	}
	for _, check := range []string{"-fuzztime=60s", "-fuzzminimizetime=5s"} {
		if !strings.Contains(short, check) {
			t.Fatalf("short fuzz job does not set fixed limit %q", check)
		}
	}
	for _, check := range []string{"FUZZTIME:", "github.event.inputs.fuzztime", `-fuzztime="${FUZZTIME}"`} {
		if !strings.Contains(long, check) {
			t.Fatalf("long fuzz job does not vary the time limit with %q", check)
		}
	}
}

type fuzzTimeCheck struct {
	python   string
	script   string
	max      string
	fuzztime string
	accepted bool
}

func TestFuzzWorkflowValidatesFuzzTimeBeforeFuzzing(t *testing.T) {
	t.Parallel()

	text := readRepoFile(t, filepath.Join(".github", "workflows", "fuzz.yml"))
	long := workflowJob(t, text, "long", "")
	validateAt := strings.Index(long, "Validate the fuzz time")
	firstFuzzAt := strings.Index(long, "Fuzz the command parser")
	if validateAt < 0 || firstFuzzAt < 0 || validateAt > firstFuzzAt {
		t.Fatal("long fuzz job must validate the fuzz time before the first fuzz step")
	}
	match := regexp.MustCompile(`(?m)^\s*MAX_FUZZTIME:\s*(\S+)\s*$`).FindStringSubmatch(long)
	if match == nil {
		t.Fatal("long fuzz job does not set MAX_FUZZTIME")
	}
	script := workflowPythonBlock(t, long)

	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	cases := []fuzzTimeCheck{
		{fuzztime: "15m", accepted: true},
		{fuzztime: "30m", accepted: true},
		{fuzztime: "110m", accepted: true},
		{fuzztime: "1h30m", accepted: true},
		{fuzztime: "6600s", accepted: true},
		{fuzztime: "111m", accepted: false},
		{fuzztime: "110m1s", accepted: false},
		{fuzztime: "2h", accepted: false},
		{fuzztime: "0", accepted: false},
		{fuzztime: "0s", accepted: false},
		{fuzztime: "-30m", accepted: false},
		{fuzztime: "banana", accepted: false},
		{fuzztime: "", accepted: false},
	}
	for _, tc := range cases {
		check := tc
		check.python = python
		check.script = script
		check.max = match[1]
		runFuzzTimeCheck(t, check)
	}
}

func runFuzzTimeCheck(t *testing.T, check fuzzTimeCheck) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, check.python, "-c", check.script)
	cmd.Env = append(os.Environ(), "FUZZTIME="+check.fuzztime, "MAX_FUZZTIME="+check.max)
	out, err := cmd.CombinedOutput()
	if check.accepted {
		if err != nil {
			t.Fatalf("fuzztime %q was refused: %v\n%s", check.fuzztime, err, out)
		}
		return
	}
	if err == nil {
		t.Fatalf("fuzztime %q was accepted, want a refusal", check.fuzztime)
	}
	if !strings.Contains(string(out), "fuzztime") {
		t.Fatalf("fuzztime %q refusal does not name the input: %s", check.fuzztime, out)
	}
}

func workflowPythonBlock(t *testing.T, job string) string {
	t.Helper()

	const opener = "python3 - <<'PYTHON'\n"
	start := strings.Index(job, opener)
	if start < 0 {
		t.Fatal("long fuzz job has no inline PYTHON block")
	}
	rest := job[start+len(opener):]
	end := strings.Index(rest, "\n          PYTHON")
	if end < 0 {
		t.Fatal("inline PYTHON block is not terminated")
	}
	var code []string
	for _, line := range strings.Split(rest[:end], "\n") {
		code = append(code, strings.TrimPrefix(line, "          "))
	}
	return strings.Join(code, "\n")
}

func workflowJob(t *testing.T, text, name, next string) string {
	t.Helper()

	start := strings.Index(text, "\n  "+name+":\n")
	if start < 0 {
		t.Fatalf("workflow has no %s job", name)
	}
	rest := text[start:]
	if next == "" {
		return rest
	}
	end := strings.Index(rest, "\n  "+next+":\n")
	if end < 0 {
		t.Fatalf("workflow has no %s job after %s", next, name)
	}
	return rest[:end]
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
