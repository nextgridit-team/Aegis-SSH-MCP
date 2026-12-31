package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, name string) string {
	t.Helper()

	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

func parseVersion(t *testing.T, text, source string) []int {
	t.Helper()

	parts := strings.Split(text, ".")
	if len(parts) < 2 || len(parts) > 3 {
		t.Fatalf("%s version %q must have two or three numeric parts", source, text)
	}
	numbers := make([]int, 0, len(parts))
	for _, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil {
			t.Fatalf("%s version %q has a non-numeric part %q: %v", source, text, part, err)
		}
		numbers = append(numbers, number)
	}
	return numbers
}

func goDirectiveVersion(t *testing.T) string {
	t.Helper()

	matches := regexp.MustCompile(`(?m)^go (\d+\.\d+(?:\.\d+)?)$`).FindAllStringSubmatch(readRepoFile(t, "go.mod"), -1)
	if len(matches) != 1 {
		t.Fatalf("expected one go directive in go.mod, found %d", len(matches))
	}
	return matches[0][1]
}

func TestGoVersionMatchesInModuleImageAndReadme(t *testing.T) {
	t.Parallel()

	moduleVersion := goDirectiveVersion(t)

	dockerMatches := regexp.MustCompile(`(?m)^FROM (?:--platform=\S+ )?golang:(\d+\.\d+)-alpine(?:@sha256:[0-9a-f]{64})? AS builder$`).
		FindAllStringSubmatch(readRepoFile(t, "Dockerfile"), -1)
	if len(dockerMatches) != 1 {
		t.Fatalf("expected one golang builder image in Dockerfile, found %d", len(dockerMatches))
	}
	imageVersion := dockerMatches[0][1]

	badgeMatches := regexp.MustCompile(`!\[Go (\d+\.\d+)\]\(https://img\.shields\.io/badge/Go-(\d+\.\d+)-`).
		FindAllStringSubmatch(readRepoFile(t, "README.md"), -1)
	if len(badgeMatches) != 1 {
		t.Fatalf("expected one Go badge in README.md, found %d", len(badgeMatches))
	}
	if badgeMatches[0][1] != badgeMatches[0][2] {
		t.Fatalf("README badge label %q does not match its URL version %q", badgeMatches[0][1], badgeMatches[0][2])
	}
	badgeVersion := badgeMatches[0][1]

	module := parseVersion(t, moduleVersion, "go.mod")
	image := parseVersion(t, imageVersion, "Dockerfile")
	badge := parseVersion(t, badgeVersion, "README badge")
	if module[0] != image[0] || module[1] != image[1] ||
		module[0] != badge[0] || module[1] != badge[1] {
		t.Fatalf(
			"Go version mismatch: go.mod=%s Dockerfile=%s README badge=%s",
			moduleVersion, imageVersion, badgeVersion,
		)
	}
}

func TestGoDirectiveRequiresAtLeastGo125(t *testing.T) {
	t.Parallel()

	version := parseVersion(t, goDirectiveVersion(t), "go.mod")
	if version[0] < 1 || (version[0] == 1 && version[1] < 25) {
		t.Fatalf(
			"go.mod requires Go %d.%d; the fixed x/crypto release and a supported toolchain need Go 1.25 or later",
			version[0], version[1],
		)
	}
}

func TestXCryptoRequirementIsAtLeastV0520(t *testing.T) {
	t.Parallel()

	matches := regexp.MustCompile(`(?m)^\tgolang\.org/x/crypto v(\d+\.\d+\.\d+)$`).
		FindAllStringSubmatch(readRepoFile(t, "go.mod"), -1)
	if len(matches) != 1 {
		t.Fatalf("expected one golang.org/x/crypto requirement in go.mod, found %d", len(matches))
	}

	required := parseVersion(t, matches[0][1], "golang.org/x/crypto")
	fixed := parseVersion(t, "0.52.0", "golang.org/x/crypto fix release")
	for index := range fixed {
		if required[index] > fixed[index] {
			return
		}
		if required[index] < fixed[index] {
			t.Fatalf(
				"golang.org/x/crypto v%s is older than v0.52.0, which fixes the reachable SSH vulnerabilities",
				matches[0][1],
			)
		}
	}
}
