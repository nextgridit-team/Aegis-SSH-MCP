// Package tests carries the repository's cross-language test harnesses.
// The Unraid template checker is a Python module with no Go surface of its
// own; this wrapper runs its unittest self-test so the template is checked by
// the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"os"
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it. Bytecode
// caching is off so the self-test leaves the working tree clean for the gate.
func TestUnraidTemplateSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	cmd := exec.CommandContext(t.Context(), python, "unraid_template_test.py")
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("unraid template self-test failed: %v\n%s", err, out)
	}
}
