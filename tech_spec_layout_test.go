package main

import (
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

const techSpecPath = "docs/tech-specs/aegis-ssh-mcp-tech-spec.md"

// layoutEntry is one line of the Repo Layout tree with its repository path.
type layoutEntry struct {
	path  string
	depth int
}

// layoutTreeLine matches one ASCII-tree line: a repeated "|   " or "    "
// prefix per depth level, then the "|--" or "`--" connector, a space and the
// entry name.
var layoutTreeLine = regexp.MustCompile("^((?:\\|   |    )*)(?:\\|--|`--) (.+)$")

// TestTechSpecRepoLayoutTreeMatchesTrackedFiles keeps the "Repo Layout" tree
// in the technical specification in step with the repository: every tracked
// file must appear in the tree exactly once, and the tree must not name a
// file that is not tracked. A merge that adds or removes a file without
// updating the tree fails here.
func TestTechSpecRepoLayoutTreeMatchesTrackedFiles(t *testing.T) {
	t.Parallel()

	tracked := trackedRepoFiles(t)
	listed := repoLayoutTreeFiles(t)

	trackedSet := make(map[string]bool, len(tracked))
	for _, name := range tracked {
		trackedSet[name] = true
	}
	counts := make(map[string]int, len(listed))
	for _, name := range listed {
		counts[name]++
	}

	var missing, extra, duplicated []string
	for _, name := range tracked {
		switch counts[name] {
		case 0:
			missing = append(missing, name)
		case 1:
		default:
			duplicated = append(duplicated, name)
		}
	}
	seen := make(map[string]bool)
	for _, name := range listed {
		if !trackedSet[name] && !seen[name] {
			seen[name] = true
			extra = append(extra, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	sort.Strings(duplicated)

	if len(missing) > 0 || len(extra) > 0 || len(duplicated) > 0 {
		t.Fatalf(
			"the Repo Layout tree in %s does not match the tracked files\nmissing from the tree: %s\nnamed by the tree but not tracked: %s\nlisted more than once: %s",
			techSpecPath, strings.Join(missing, ", "), strings.Join(extra, ", "), strings.Join(duplicated, ", "),
		)
	}
}

// trackedRepoFiles lists the files git tracks, from the repository root.
func trackedRepoFiles(t *testing.T) []string {
	t.Helper()

	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available; cannot compare the layout tree with the tracked files")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, git, "ls-files", "-z")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("git ls-files: %v\n%s", err, stderr.String())
	}
	fields := strings.Split(strings.TrimSuffix(stdout.String(), "\x00"), "\x00")
	files := make([]string, 0, len(fields))
	for _, field := range fields {
		if field != "" {
			files = append(files, field)
		}
	}
	if len(files) == 0 {
		t.Fatal("git ls-files returned no tracked files")
	}
	return files
}

// repoLayoutTreeFiles returns the file paths the "Repo Layout" tree lists.
func repoLayoutTreeFiles(t *testing.T) []string {
	t.Helper()

	return parseRepoLayoutTree(t, repoLayoutBlock(t))
}

// repoLayoutBlock returns the fenced text block of the "Repo Layout" section.
func repoLayoutBlock(t *testing.T) string {
	t.Helper()

	const heading = "\n## Repo Layout\n"
	text := readRepoFile(t, techSpecPath)
	start := strings.Index(text, heading)
	if start < 0 {
		t.Fatalf("%s has no %q section", techSpecPath, "## Repo Layout")
	}
	section := text[start+len(heading):]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	const fence = "```text\n"
	fenceStart := strings.Index(section, fence)
	if fenceStart < 0 {
		t.Fatalf("the Repo Layout section of %s has no fenced text block", techSpecPath)
	}
	rest := section[fenceStart+len(fence):]
	fenceEnd := strings.Index(rest, "\n```")
	if fenceEnd < 0 {
		t.Fatalf("the Repo Layout fenced block of %s is not closed", techSpecPath)
	}
	return rest[:fenceEnd]
}

// parseRepoLayoutTree walks the ASCII tree and returns the paths of its
// leaf entries. An entry is a directory when the next entry is deeper.
func parseRepoLayoutTree(t *testing.T, block string) []string {
	t.Helper()

	var entries []layoutEntry
	dirs := make(map[int]string)
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "." {
			continue
		}
		match := layoutTreeLine.FindStringSubmatch(line)
		if match == nil {
			t.Fatalf("malformed Repo Layout tree line %q", line)
		}
		depth := len(match[1]) / 4
		name := match[2]
		path := name
		if depth > 0 {
			parent, ok := dirs[depth-1]
			if !ok {
				t.Fatalf("Repo Layout tree line without a parent directory: %q", line)
			}
			path = parent + "/" + name
		}
		dirs[depth] = path
		for level := range dirs {
			if level > depth {
				delete(dirs, level)
			}
		}
		entries = append(entries, layoutEntry{path: path, depth: depth})
	}
	if len(entries) == 0 {
		t.Fatal("the Repo Layout tree lists no entries")
	}

	files := make([]string, 0, len(entries))
	for index, entry := range entries {
		if index+1 < len(entries) && entries[index+1].depth > entry.depth {
			continue
		}
		files = append(files, entry.path)
	}
	return files
}
