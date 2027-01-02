package rulerequest

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"aegis-ssh-mcp/internal/strictjson"
)

// prepareStateDir creates the state file's parent directory with mode 0700.
func prepareStateDir(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create rule request state directory %s: %w", dir, err)
	}
	return nil
}

// stateLockTimeout bounds how long an operation waits for the shared state
// lock before it is refused.  The lock sits on the caller path of a rule
// request, so a holder that is wedged (a suspended operator session, a stale
// lock on a slow mount) must end in a refusal rather than a hung call.
const stateLockTimeout = 5 * time.Second

// stateLockRetryInterval is the pause between attempts to take the lock.
const stateLockRetryInterval = 20 * time.Millisecond

// lockStateFile takes an exclusive advisory lock on lockPath and returns the
// release function.  The lock serialises the gateway and the operator command
// across processes.  The wait for the lock is bounded by stateLockTimeout;
// when it runs out the operation is refused with an error instead of blocking.
func lockStateFile(lockPath string) (func(), error) {
	return lockStateFileWithin(lockPath, stateLockTimeout)
}

// lockStateFileWithin is lockStateFile with the wait bound given as timeout.
func lockStateFileWithin(lockPath string, timeout time.Duration) (func(), error) {
	//nolint:gosec // the lock file lives in the operator-controlled state directory
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := acquireStateLock(file, lockPath, timeout); err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() {
		//nolint:errcheck,gosec,revive // closing the descriptor releases the lock even when unlocking reports an error
		syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

// acquireStateLock takes the exclusive lock on file, retrying a held lock
// without blocking until timeout expires.  A lock held by another process for
// longer than timeout is reported as an error.
func acquireStateLock(file *os.File, lockPath string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("lock rule request state file %s: %w", lockPath, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf(
				"rule request state lock %s is held by another process; gave up after %s",
				lockPath, timeout,
			)
		}
		time.Sleep(stateLockRetryInterval)
	}
}

// readFileIfExists returns the file content, or nil when the file is absent.
func readFileIfExists(path string) ([]byte, error) {
	//nolint:gosec // path is the operator-configured rule request state file
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read rule request state file %s: %w", path, err)
	}
	return data, nil
}

// writeStateFile writes the state atomically: a mode-0600 temporary file in
// the same directory is renamed over path, so a reader never sees a partial
// document.
func writeStateFile(path string, st stateFile) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode rule request state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rule-requests-*.tmp")
	if err != nil {
		return fmt.Errorf("create rule request state file: %w", err)
	}
	tmpName := tmp.Name()
	if err := writeAndRename(tmp, tmpName, data, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func writeAndRename(tmp *os.File, tmpName string, data []byte, path string) error {
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set rule request state file mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write rule request state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close rule request state file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace rule request state file %s: %w", path, err)
	}
	return nil
}

func rejectDuplicateKeys(data []byte) error {
	return strictjson.RejectDuplicateKeys(data)
}
