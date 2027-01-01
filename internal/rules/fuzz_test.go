package rules

import (
	"path/filepath"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func FuzzBundledProfileValidation(f *testing.F) {
	for _, seed := range profileValidationFuzzSeeds() {
		f.Add(seed)
	}
	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		f.Fatalf("load bundled profiles: %v", err)
	}
	names := engine.ProfileNames()
	f.Fuzz(func(t *testing.T, raw string) {
		parsed, err := command.Parse(raw)
		if err != nil {
			if parsed != nil {
				t.Fatalf("refused text %q returned a command: %#v", raw, parsed)
			}
			return
		}
		reparsed, err := command.Parse(parsed.Normalized)
		if err != nil {
			t.Fatalf("normalized command %q of %q was refused: %v", parsed.Normalized, raw, err)
		}
		for _, name := range names {
			assertBundledProfileDecision(t, engine, name, parsed, reparsed)
		}
	})
}

func assertBundledProfileDecision(t *testing.T, engine *Engine, name string, parsed, reparsed *command.Parsed) {
	t.Helper()

	result := engine.Validate(name, parsed)
	if repeat := engine.Validate(name, parsed); repeat != result {
		t.Fatalf("profile %s decision for %q changed between calls: %#v then %#v",
			name, parsed.Normalized, result, repeat)
	}
	if rerun := engine.Validate(name, reparsed); rerun != result {
		t.Fatalf("profile %s decision for %q changed after re-parsing the normalized command: %#v then %#v",
			name, parsed.Normalized, result, rerun)
	}
	if !result.Passed {
		if result.Reason == "" {
			t.Fatalf("profile %s refused %q without a reason", name, parsed.Normalized)
		}
		return
	}
	if containsParentPathPart(parsed.Tokens) {
		t.Fatalf("profile %s accepted %q with a parent path part", name, parsed.Normalized)
	}
	if !pipelineFiltersAccepted(parsed.Segments) {
		t.Fatalf("profile %s accepted %q whose pipeline filters the independent reading refuses",
			name, parsed.Normalized)
	}
}
