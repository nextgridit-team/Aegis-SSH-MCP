// Package firststart prepares a working first host for an empty appdata
// directory from container settings.  It runs only when AEGIS_SETUP is true,
// creates files with owner-only permissions and never replaces a file that
// already exists.
package firststart

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// dirMode keeps created directories readable only by the container user.
	dirMode os.FileMode = 0o700
	// secretFileMode keeps keys, tokens and private keys owner-readable only.
	secretFileMode os.FileMode = 0o600
	// publicFileMode is used for the self-signed certificate, which clients read.
	publicFileMode os.FileMode = 0o644
)

// fileExists reports whether path exists without following a missing parent
// as an error.  Any other filesystem failure is returned.
func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("check %s: %w", path, err)
}

// ensureDir creates dir and any missing parents with owner-only access.
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	return nil
}

// writeNewFile creates path with data and mode, refusing to replace an
// existing file.  A partial file is removed when the write fails.
func writeNewFile(path string, data []byte, mode os.FileMode) error {
	if err := ensureDir(filepath.Dir(path)); err != nil {
		return err
	}
	//nolint:gosec // G304: path is the configured appdata directory joined with an already validated alias.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	return fillNewFile(file, path, data, mode)
}

// fillNewFile writes data to a newly created file, applies its exact mode and
// removes the file if anything fails.
func fillNewFile(file *os.File, path string, data []byte, mode os.FileMode) error {
	writeErr := writeAndChmod(file, data, mode)
	closeErr := file.Close()
	if writeErr == nil && closeErr != nil {
		writeErr = closeErr
	}
	if writeErr == nil {
		return nil
	}
	if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
		return errors.Join(fmt.Errorf("write %s: %w", path, writeErr), fmt.Errorf("remove partial %s: %w", path, removeErr))
	}
	return fmt.Errorf("write %s: %w", path, writeErr)
}

// writeAndChmod writes the bytes and fixes the mode so the process umask
// cannot widen or hide them.
func writeAndChmod(file *os.File, data []byte, mode os.FileMode) error {
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Chmod(mode)
}

// rollbackFiles removes files this run created, joining any cleanup failure
// with the original error.
func rollbackFiles(cause error, created []string) error {
	errs := []error{cause}
	for index := len(created) - 1; index >= 0; index-- {
		if err := os.Remove(created[index]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove partial %s: %w", created[index], err))
		}
	}
	return errors.Join(errs...)
}
