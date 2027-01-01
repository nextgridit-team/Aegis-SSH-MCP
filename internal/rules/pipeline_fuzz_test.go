package rules

import (
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func FuzzPipelineFilters(f *testing.F) {
	for _, seed := range pipelineFilterFuzzSeeds() {
		f.Add(seed)
	}
	engine := newAllowAllPipelineEngine(f)
	f.Fuzz(func(t *testing.T, raw string) {
		parsed, err := command.Parse(raw)
		if err != nil {
			if parsed != nil {
				t.Fatalf("refused text %q returned a command: %#v", raw, parsed)
			}
			return
		}
		if containsParentPathPart(parsed.Tokens) {
			return
		}
		assertPipelineFilterDecision(t, engine, parsed)
	})
}

func assertPipelineFilterDecision(t *testing.T, engine *Engine, parsed *command.Parsed) {
	t.Helper()

	result := engine.Validate(allowAllPipelineProfile, parsed)
	want := pipelineFiltersAccepted(parsed.Segments)
	if result.Passed != want {
		t.Fatalf("command %q: profile accepted=%v reason=%q; independent filter reading says %v",
			parsed.Normalized, result.Passed, result.Reason, want)
	}
	if !result.Passed && result.Reason == "" {
		t.Fatalf("command %q was refused without a reason", parsed.Normalized)
	}
	reparsed, err := command.Parse(parsed.Normalized)
	if err != nil {
		t.Fatalf("normalized command %q was refused: %v", parsed.Normalized, err)
	}
	if rerun := engine.Validate(allowAllPipelineProfile, reparsed); rerun != result {
		t.Fatalf("command %q changed decision after re-parsing the normalized command: %#v then %#v",
			parsed.Normalized, result, rerun)
	}
}

// containsParentPathPart reports whether any token names a parent directory
// path segment, which the path guard refuses before the profile or pipeline
// filters are consulted.
func containsParentPathPart(tokens []string) bool {
	for _, token := range tokens {
		if hasParentPathPart(token) {
			return true
		}
	}
	return false
}

func hasParentPathPart(token string) bool {
	start := 0
	for i := 0; i <= len(token); i++ {
		if i == len(token) || token[i] == '/' || token[i] == '=' {
			if i > start && token[start:i] == ".." {
				return true
			}
			start = i + 1
		}
	}
	return false
}
