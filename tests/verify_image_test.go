// Package tests carries the repository's cross-language test harnesses.
// verify-image.sh checks a published image's signature, attestations, digest
// and MCP initialize reply; this wrapper runs its stdlib self-test with
// stand-in docker and cosign tools so `go test ./...` enforces it.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestVerifyImageScriptSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "verify_image_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("verify image script self-test failed: %v\n%s", err, out)
	}
}
