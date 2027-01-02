package rulerequest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func openTestStore(t *testing.T, path string) *Store {
	t.Helper()
	store, err := Open(path)
	if err != nil {
		t.Fatalf("open store %s: %v", path, err)
	}
	return store
}

func TestStateLimitsArePinnedLiterally(t *testing.T) {
	if MaxPendingDecisions != 256 {
		t.Fatalf("MaxPendingDecisions = %d, want 256", MaxPendingDecisions)
	}
	if DenialCooldown != 24*time.Hour {
		t.Fatalf("DenialCooldown = %s, want 24h", DenialCooldown)
	}
	if StateVersion != 1 {
		t.Fatalf("StateVersion = %d, want 1", StateVersion)
	}
	if stateLockTimeout != 5*time.Second {
		t.Fatalf("stateLockTimeout = %s, want 5s", stateLockTimeout)
	}
}

func TestOpenStoreSharesStateBetweenInstancesAndReopen(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "state", StateFileName)
	gateway := openTestStore(t, path)
	cli := openTestStore(t, path)

	first, created, err := gateway.File("alpha-host", "", "df -i", "^df -i$")
	if err != nil || !created {
		t.Fatalf("file request: created=%v err=%v", created, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("state file mode = %o, want 600", got)
	}

	if got := len(cli.Pending("alpha-host")); got != 1 {
		t.Fatalf("second store sees %d pending requests, want 1", got)
	}
	duplicate, created, err := cli.File("alpha-host", "", "df -i", "^df -i$")
	if err != nil || created || duplicate.ID != first.ID {
		t.Fatalf("cross-store duplicate: id=%s created=%v err=%v, want existing %s", duplicate.ID, created, err, first.ID)
	}

	reopened := openTestStore(t, path)
	requests, err := reopened.List()
	if err != nil || len(requests) != 1 || requests[0].ID != first.ID || requests[0].Command != "df -i" {
		t.Fatalf("reopened store list = %+v, err=%v", requests, err)
	}
}

func TestDenyRemembersCooldownPerHostAndTarget(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "state", StateFileName)
	store := openTestStore(t, path)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	request, _, err := store.File("alpha-host", "", "df -i", "^df -i$")
	if err != nil {
		t.Fatalf("file request: %v", err)
	}
	decision, err := store.Deny(request.ID, "alice")
	if err != nil {
		t.Fatalf("deny request: %v", err)
	}
	if decision.Decision != DecisionDenied || decision.RequestID != request.ID ||
		decision.DerivedRule != "^df -i$" || decision.Operator != "alice" || decision.ApprovedRule != "" {
		t.Fatalf("denial decision = %+v", decision)
	}
	if got := len(store.Pending("alpha-host")); got != 0 {
		t.Fatalf("denied request still pending: %d", got)
	}
	denials, err := store.ActiveDenials()
	if err != nil || len(denials) != 1 {
		t.Fatalf("active denials = %+v, err=%v", denials, err)
	}
	if got := denials[0]; got.Host != "alpha-host" || got.Command != "df -i" || got.RequestID != request.ID ||
		got.Operator != "alice" || !got.DeniedAt.Equal(now) || !got.ExpiresAt.Equal(now.Add(DenialCooldown)) {
		t.Fatalf("stored denial = %+v", got)
	}

	// The denied shape cannot be filed again, but other commands and other
	// hosts are unaffected.
	if _, _, err := store.File("alpha-host", "", "df -i", "^df -i$"); !errors.Is(err, ErrDenied) {
		t.Fatalf("re-file inside cooldown error = %v, want ErrDenied", err)
	}
	if _, _, err := store.File("alpha-host", "", "df", "^df$"); err != nil {
		t.Fatalf("different command refused: %v", err)
	}
	if _, _, err := store.File("beta-host", "", "df -i", "^df -i$"); err != nil {
		t.Fatalf("same command on another host refused: %v", err)
	}

	// A dynamic profile remembers the denial per target host.
	dynRequest, _, err := store.File("alpha-dynamic", "192.0.2.10", "uptime", "^uptime$")
	if err != nil {
		t.Fatalf("file dynamic request: %v", err)
	}
	if _, err := store.Deny(dynRequest.ID, "alice"); err != nil {
		t.Fatalf("deny dynamic request: %v", err)
	}
	if _, _, err := store.File("alpha-dynamic", "192.0.2.10", "uptime", "^uptime$"); !errors.Is(err, ErrDenied) {
		t.Fatalf("dynamic re-file error = %v, want ErrDenied", err)
	}
	if _, _, err := store.File("alpha-dynamic", "192.0.2.11", "uptime", "^uptime$"); err != nil {
		t.Fatalf("same command for another target refused: %v", err)
	}

	// After the cooldown the shape may be requested again and the expired
	// denial is pruned.
	store.now = func() time.Time { return now.Add(DenialCooldown + time.Second) }
	if _, _, err := store.File("alpha-host", "", "df -i", "^df -i$"); err != nil {
		t.Fatalf("re-file after cooldown refused: %v", err)
	}
	denials, err = store.ActiveDenials()
	if err != nil {
		t.Fatalf("active denials after expiry: %v", err)
	}
	if len(denials) != 0 {
		t.Fatalf("expired denial still listed: %+v", denials)
	}
}

func TestStateFileFailuresRefuseFiling(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "state", StateFileName)
	store := openTestStore(t, path)
	if _, _, err := store.File("alpha-host", "", "df", "^df$"); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	corrupt := []string{
		"{not json",
		`{"version":2}`,
		`{"version":1,"requests":[],"unknown":true}`,
		`{"version":1,"version":1}`,
		`{"version":1,"requests":[{"id":"x"}]}`,
	}
	for _, content := range corrupt {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write corrupt state: %v", err)
		}
		if _, _, err := store.File("alpha-host", "", "uptime", "^uptime$"); err == nil {
			t.Errorf("state %q: filing succeeded against a broken state file", content)
		}
		if _, err := store.List(); err == nil {
			t.Errorf("state %q: list succeeded against a broken state file", content)
		}
		if got := len(store.Pending("alpha-host")); got != 0 {
			t.Errorf("state %q: pending returned %d entries instead of an empty list", content, got)
		}
	}

	// Removing the broken file starts an empty state rather than blocking.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove broken state: %v", err)
	}
	if _, created, err := store.File("alpha-host", "", "uptime", "^uptime$"); err != nil || !created {
		t.Fatalf("filing after removing broken state: created=%v err=%v", created, err)
	}
}

func TestOpenFailsWhenStateDirectoryIsAFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	blocker := filepath.Join(root, "state")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if _, err := Open(filepath.Join(blocker, StateFileName)); err == nil {
		t.Fatal("Open succeeded although the state directory cannot be created")
	}
}

func TestDecisionQueueIsBounded(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.now = func() time.Time { return time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC) }

	ids := make([]string, 0, MaxPendingDecisions)
	for hostIndex := 0; hostIndex < 4; hostIndex++ {
		host := fmt.Sprintf("host-%c", 'a'+hostIndex)
		for i := 0; i < MaxPendingPerHost; i++ {
			command := fmt.Sprintf("tool %d-%d", hostIndex, i)
			request, _, err := store.File(host, "", command, "^"+command+"$")
			if err != nil {
				t.Fatalf("file %s: %v", command, err)
			}
			ids = append(ids, request.ID)
		}
	}
	last, _, err := store.File("host-z", "", "tool last", "^tool last$")
	if err != nil {
		t.Fatalf("file last request: %v", err)
	}
	for i, id := range ids {
		request, ok, err := store.Lookup(id)
		if err != nil || !ok {
			t.Fatalf("lookup %d: ok=%v err=%v", i, ok, err)
		}
		if _, err := store.Approve(id, "alice", request.Rule); err != nil {
			t.Fatalf("approve %d: %v", i, err)
		}
	}
	if _, err := store.Approve(last.ID, "alice", last.Rule); !errors.Is(err, ErrDecisionQueueFull) {
		t.Fatalf("approval past the queue bound error = %v, want ErrDecisionQueueFull", err)
	}
	if _, err := store.Deny(last.ID, "alice"); !errors.Is(err, ErrDecisionQueueFull) {
		t.Fatalf("denial past the queue bound error = %v, want ErrDecisionQueueFull", err)
	}
	if found, ok, err := store.Lookup(last.ID); err != nil || !ok || found.ID != last.ID {
		t.Fatalf("refused decision removed the pending request: ok=%v err=%v", ok, err)
	}
}

func TestApproveRecordsEditedRuleAndDecisionsAreAcknowledged(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "state", StateFileName)
	store := openTestStore(t, path)
	other := openTestStore(t, path)

	request, _, err := store.File("alpha-host", "", "df -i", "^df -i$")
	if err != nil {
		t.Fatalf("file request: %v", err)
	}
	decision, err := store.Approve(request.ID, "alice", `^df(\s+-i)?$`)
	if err != nil {
		t.Fatalf("approve edited rule: %v", err)
	}
	if decision.Decision != DecisionApproved || decision.DerivedRule != "^df -i$" ||
		decision.ApprovedRule != `^df(\s+-i)?$` || decision.RequestID != request.ID {
		t.Fatalf("approval decision = %+v", decision)
	}

	plain, _, err := store.File("alpha-host", "", "df -h", "^df -h$")
	if err != nil {
		t.Fatalf("file plain request: %v", err)
	}
	plainDecision, err := store.Approve(plain.ID, "bob", plain.Rule)
	if err != nil {
		t.Fatalf("approve derived rule: %v", err)
	}
	if plainDecision.ApprovedRule != "" {
		t.Fatalf("unedited approval recorded approved_rule %q", plainDecision.ApprovedRule)
	}

	queued, err := other.PendingDecisions()
	if err != nil || len(queued) != 2 {
		t.Fatalf("queued decisions = %+v, err=%v", queued, err)
	}
	if err := other.AcknowledgeDecisions([]string{decision.ID}); err != nil {
		t.Fatalf("acknowledge one: %v", err)
	}
	queued, err = store.PendingDecisions()
	if err != nil || len(queued) != 1 || queued[0].ID != plainDecision.ID {
		t.Fatalf("queued decisions after ack = %+v, err=%v", queued, err)
	}
	if err := other.AcknowledgeDecisions([]string{plainDecision.ID}); err != nil {
		t.Fatalf("acknowledge last: %v", err)
	}
	if queued, err = store.PendingDecisions(); err != nil || len(queued) != 0 {
		t.Fatalf("queued decisions after all acked = %+v, err=%v", queued, err)
	}

	if _, err := store.Approve("missing-id", "alice", "^x$"); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("unknown request approval error = %v, want ErrRequestNotFound", err)
	}
	if _, err := store.Deny("missing-id", "alice"); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("unknown request denial error = %v, want ErrRequestNotFound", err)
	}
	for _, operator := range []string{"", "bad name", "name-too-long-012345678901234567890123456789"} {
		if _, err := store.Approve(request.ID, operator, "^x$"); err == nil {
			t.Errorf("operator %q was accepted", operator)
		}
	}
}

func TestRetainAndRemoveHostKeepAuditDecisions(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "state", StateFileName)
	store := openTestStore(t, path)
	alpha, _, err := store.File("alpha-host", "", "df -i", "^df -i$")
	if err != nil {
		t.Fatalf("file alpha: %v", err)
	}
	if _, _, err := store.File("beta-host", "", "uptime", "^uptime$"); err != nil {
		t.Fatalf("file beta: %v", err)
	}
	if _, err := store.Deny(alpha.ID, "alice"); err != nil {
		t.Fatalf("deny alpha: %v", err)
	}

	if err := store.RetainHosts(map[string]bool{"beta-host": true}); err != nil {
		t.Fatalf("retain beta: %v", err)
	}
	if got := len(store.Pending("alpha-host")); got != 0 {
		t.Fatalf("retained inactive host pending: %d", got)
	}
	denials, err := store.ActiveDenials()
	if err != nil || len(denials) != 0 {
		t.Fatalf("retained inactive host denial: %+v err=%v", denials, err)
	}
	if decisions, err := store.PendingDecisions(); err != nil || len(decisions) != 1 {
		t.Fatalf("retain dropped an undelivered audit decision: %+v err=%v", decisions, err)
	}

	beta, err := store.List()
	if err != nil || len(beta) != 1 || beta[0].Host != "beta-host" {
		t.Fatalf("remaining pending = %+v err=%v", beta, err)
	}
	if err := store.RemoveHost("beta-host"); err != nil {
		t.Fatalf("remove beta host: %v", err)
	}
	if got := len(store.Pending("beta-host")); got != 0 {
		t.Fatalf("removed host still has %d pending requests", got)
	}
	if decisions, err := store.PendingDecisions(); err != nil || len(decisions) != 1 {
		t.Fatalf("remove host dropped an undelivered audit decision: %+v err=%v", decisions, err)
	}
}

func TestConcurrentFileStoreFilingsReturnOneRequest(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "state", StateFileName)
	first := openTestStore(t, path)
	second := openTestStore(t, path)
	stores := []*Store{first, second}

	const callers = 16
	ids := make(chan string, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			request, _, err := stores[index%len(stores)].File("alpha-host", "", "df -i", "^df -i$")
			if err != nil {
				t.Errorf("file request: %v", err)
				return
			}
			ids <- request.ID
		}(i)
	}
	wg.Wait()
	close(ids)

	var one string
	for id := range ids {
		if one == "" {
			one = id
			continue
		}
		if id != one {
			t.Fatalf("concurrent duplicate filings returned different IDs: %q and %q", one, id)
		}
	}
	if got := len(first.Pending("alpha-host")); got != 1 {
		t.Fatalf("concurrent duplicate filings stored %d requests", got)
	}
}

func TestStateLockWaitIsBoundedAndFailsClosed(t *testing.T) {
	t.Parallel()

	lockPath := filepath.Join(t.TempDir(), StateFileName+".lock")
	holder, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open lock holder: %v", err)
	}
	defer func() { _ = holder.Close() }()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("take lock: %v", err)
	}
	releaseHolder := func(t *testing.T) {
		t.Helper()
		if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); err != nil {
			t.Fatalf("unlock holder: %v", err)
		}
	}

	start := time.Now()
	unlock, err := lockStateFileWithin(lockPath, 60*time.Millisecond)
	if err == nil {
		unlock()
		t.Fatal("lockStateFileWithin took a lock another process held")
	}
	if !strings.Contains(err.Error(), "held by another process") {
		t.Fatalf("lock timeout error = %v, want a message naming the held lock", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("bounded lock wait took %s, want it to give up near 60ms", elapsed)
	}

	// The same wait succeeds once the holder releases the lock.
	releaseHolder(t)
	unlock, err = lockStateFileWithin(lockPath, 60*time.Millisecond)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	unlock()
}
