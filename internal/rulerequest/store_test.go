package rulerequest

import (
	"bytes"
	"errors"
	"regexp"
	"sync"
	"testing"
	"time"
)

var requestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestFileStoresRandomIDAndReturnsExistingForSameCommand(t *testing.T) {
	t.Parallel()

	store := NewStore()
	first, created, err := store.File("alpha-host", "", "uptime", "^uptime$")
	if err != nil {
		t.Fatalf("file first request: %v", err)
	}
	if !created {
		t.Fatal("first request was not reported as created")
	}
	if !requestIDPattern.MatchString(first.ID) {
		t.Fatalf("request ID %q is not a random 128-bit hex value", first.ID)
	}
	if first.Host != "alpha-host" || first.Command != "uptime" || first.Rule != "^uptime$" {
		t.Fatalf("unexpected stored request: %+v", first)
	}

	second, created, err := store.File("alpha-host", "", "uptime", "^uptime$")
	if err != nil {
		t.Fatalf("file duplicate request: %v", err)
	}
	if created {
		t.Fatal("duplicate command was stored as a second request")
	}
	if second.ID != first.ID {
		t.Fatalf("duplicate command got a new ID: %q then %q", first.ID, second.ID)
	}
	if got := len(store.Pending("alpha-host")); got != 1 {
		t.Fatalf("pending list length = %d, want 1", got)
	}

	other, created, err := store.File("beta-host", "", "uptime", "^uptime$")
	if err != nil || !created {
		t.Fatalf("request for another host: created=%v err=%v", created, err)
	}
	if other.ID == first.ID {
		t.Fatalf("two hosts received the same request ID %q", other.ID)
	}
}

func TestPendingListIsBoundedPerHost(t *testing.T) {
	t.Parallel()

	store := NewStore()
	seen := make(map[string]bool)
	for i := 0; i < MaxPendingPerHost; i++ {
		command := "tool arg" + string(rune('a'+i%26)) + "-" + itoa(i)
		request, created, err := store.File("alpha-host", "", command, "^"+command+"$")
		if err != nil {
			t.Fatalf("file request %d: %v", i, err)
		}
		if !created {
			t.Fatalf("request %d was treated as a duplicate", i)
		}
		if seen[request.ID] {
			t.Fatalf("request ID %q was used twice", request.ID)
		}
		seen[request.ID] = true
	}

	_, _, err := store.File("alpha-host", "", "one-too-many", "^one-too-many$")
	if !errors.Is(err, ErrPendingListFull) {
		t.Fatalf("over-bound error = %v, want ErrPendingListFull", err)
	}
	if got := len(store.Pending("alpha-host")); got != MaxPendingPerHost {
		t.Fatalf("pending list grew past the bound: %d", got)
	}

	// Another host has its own list.
	if _, created, err := store.File("beta-host", "", "one-too-many", "^one-too-many$"); err != nil || !created {
		t.Fatalf("other host request: created=%v err=%v", created, err)
	}
}

func TestDropHostClearsOnlyThatHost(t *testing.T) {
	t.Parallel()

	store := NewStore()
	if _, _, err := store.File("alpha-host", "", "uptime", "^uptime$"); err != nil {
		t.Fatalf("file alpha request: %v", err)
	}
	if _, _, err := store.File("beta-host", "", "uptime", "^uptime$"); err != nil {
		t.Fatalf("file beta request: %v", err)
	}

	store.DropHost("alpha-host")
	if got := len(store.Pending("alpha-host")); got != 0 {
		t.Fatalf("alpha pending list = %d, want 0", got)
	}
	if got := len(store.Pending("beta-host")); got != 1 {
		t.Fatalf("beta pending list = %d, want 1", got)
	}
}

func TestFileRecordsTargetHostAndDeduplicatesPerTarget(t *testing.T) {
	t.Parallel()

	store := NewStore()
	first, created, err := store.File("alpha-dynamic", "192.0.2.10", "uptime", "^uptime$")
	if err != nil || !created {
		t.Fatalf("first target request: created=%v err=%v", created, err)
	}
	if first.TargetHost != "192.0.2.10" {
		t.Fatalf("stored target host = %q, want the caller-named target", first.TargetHost)
	}

	otherTarget, created, err := store.File("alpha-dynamic", "192.0.2.11", "uptime", "^uptime$")
	if err != nil || !created {
		t.Fatalf("same command for another target: created=%v err=%v", created, err)
	}
	if otherTarget.ID == first.ID {
		t.Fatalf("same command for another target reused request ID %q", first.ID)
	}

	duplicate, created, err := store.File("alpha-dynamic", "192.0.2.10", "uptime", "^uptime$")
	if err != nil || created {
		t.Fatalf("duplicate target request: created=%v err=%v", created, err)
	}
	if duplicate.ID != first.ID {
		t.Fatalf("same target and command got a new ID: %q then %q", first.ID, duplicate.ID)
	}
	if got := len(store.Pending("alpha-dynamic")); got != 2 {
		t.Fatalf("pending list length = %d, want 2", got)
	}
}

func TestFileValidatesArgumentsAndBounds(t *testing.T) {
	t.Parallel()

	literalLimit := 4096
	if MaxTextLength != literalLimit {
		t.Fatalf("MaxTextLength = %d, want %d", MaxTextLength, literalLimit)
	}
	store := NewStore()

	if _, _, err := store.File("", "", "uptime", "^uptime$"); err == nil {
		t.Fatal("empty host was accepted")
	}
	if _, _, err := store.File("alpha-host", "", "", "^uptime$"); err == nil {
		t.Fatal("empty command was accepted")
	}
	if _, _, err := store.File("alpha-host", "", "uptime", ""); err == nil {
		t.Fatal("empty rule was accepted")
	}
	atLimit := string(bytes.Repeat([]byte("x"), 4096))
	tooLong := string(bytes.Repeat([]byte("x"), 4097))
	if _, created, err := store.File("alpha-host", "", atLimit, "^x$"); err != nil || !created {
		t.Fatalf("command at the limit: created=%v err=%v", created, err)
	}
	if _, _, err := store.File("alpha-host", "", tooLong, "^x$"); !errors.Is(err, ErrTextTooLong) {
		t.Fatalf("over-limit command error = %v, want ErrTextTooLong", err)
	}
	if _, _, err := store.File("alpha-host", tooLong, "other", "^other$"); !errors.Is(err, ErrTextTooLong) {
		t.Fatalf("over-limit target host error = %v, want ErrTextTooLong", err)
	}
	if got := len(store.Pending("alpha-host")); got != 1 {
		t.Fatalf("pending list length = %d, want 1", got)
	}
}

func TestFileFailsClosedWhenRandomSourceFailsOrCollides(t *testing.T) {
	t.Parallel()

	failing := NewStore()
	failing.randRead = func([]byte) (int, error) { return 0, errors.New("synthetic entropy failure") }
	if _, _, err := failing.File("alpha-host", "", "uptime", "^uptime$"); err == nil {
		t.Fatal("request was stored even though the random source failed")
	}
	if got := len(failing.Pending("alpha-host")); got != 0 {
		t.Fatalf("failed request left %d pending entries", got)
	}

	fixed := NewStore()
	fixed.randRead = func(p []byte) (int, error) {
		for i := range p {
			p[i] = 0xab
		}
		return len(p), nil
	}
	first, created, err := fixed.File("alpha-host", "", "uptime", "^uptime$")
	if err != nil || !created {
		t.Fatalf("first fixed-ID request: created=%v err=%v", created, err)
	}
	if first.ID != "abababababababababababababababab" {
		t.Fatalf("unexpected deterministic ID %q", first.ID)
	}
	if _, _, err := fixed.File("alpha-host", "", "whoami", "^whoami$"); err == nil {
		t.Fatal("a colliding request ID was stored twice")
	}
	if got := len(fixed.Pending("alpha-host")); got != 1 {
		t.Fatalf("collision changed the pending list: %d entries", got)
	}
}

func TestConcurrentDuplicateFilingsReturnOneRequest(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.now = func() time.Time { return time.Unix(0, 0).UTC() }

	const callers = 16
	ids := make(chan string, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			request, _, err := store.File("alpha-host", "", "uptime", "^uptime$")
			if err != nil {
				t.Errorf("file request: %v", err)
				return
			}
			ids <- request.ID
		}()
	}
	wg.Wait()
	close(ids)

	var first string
	for id := range ids {
		if first == "" {
			first = id
			continue
		}
		if id != first {
			t.Fatalf("concurrent duplicate filings returned different IDs: %q and %q", first, id)
		}
	}
	if got := len(store.Pending("alpha-host")); got != 1 {
		t.Fatalf("concurrent duplicate filings stored %d requests", got)
	}
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits []byte
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
