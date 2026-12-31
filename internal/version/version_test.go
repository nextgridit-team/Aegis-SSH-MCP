package version

import "testing"

// TestVersionFallback pins the value a plain `go build` reports. The build
// overrides it with -ldflags; the test runs without those flags.
func TestVersionFallback(t *testing.T) {
	t.Parallel()

	if Version != "dev" {
		t.Fatalf("expected the plain-build fallback %q, got %q", "dev", Version)
	}
}
