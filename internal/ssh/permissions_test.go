package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// writePrivateKeyMaterial writes a throwaway ed25519 key and forces the file
// mode, so the permission check is exercised the same way on every umask.
func writePrivateKeyMaterial(t *testing.T, mode os.FileMode) string {
	t.Helper()

	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	block, err := gossh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod key: %v", err)
	}
	return path
}

func TestLoadPrivateKeyAcceptsOwnerOnlyModes(t *testing.T) {
	t.Parallel()

	for _, mode := range []os.FileMode{0o600, 0o400} {
		if _, err := loadPrivateKey(writePrivateKeyMaterial(t, mode)); err != nil {
			t.Fatalf("expected mode %04o to be accepted: %v", mode, err)
		}
	}
}

func TestLoadPrivateKeyRejectsSharedModes(t *testing.T) {
	t.Parallel()

	for _, mode := range []os.FileMode{0o640, 0o644, 0o660, 0o666, 0o604} {
		_, err := loadPrivateKey(writePrivateKeyMaterial(t, mode))
		if err == nil {
			t.Fatalf("expected mode %04o to be rejected", mode)
		}
		if !strings.Contains(err.Error(), "insecure permissions") {
			t.Fatalf("mode %04o: unexpected error: %v", mode, err)
		}
	}
}
