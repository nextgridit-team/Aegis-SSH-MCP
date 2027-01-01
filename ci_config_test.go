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
