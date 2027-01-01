// Package rulerequest stores pending rule requests: one bounded, in-memory
// list per configured host, each entry identified by a random value.
//
// The list is bounded per host by MaxPendingPerHost entries so memory cannot
// grow without bound.  Filing a request whose command shape is already pending
// for that host returns the existing request and adds no entry.  When the list
// is full a new request is refused with ErrPendingListFull and no entry is
// added.  Entries stay until the host is removed from the configuration or the
// process stops.
package rulerequest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"
)

// MaxPendingPerHost is the largest number of pending requests kept for one
// configured host.  A request filed while the list holds this many entries is
// refused.
const MaxPendingPerHost = 64

// MaxTextLength bounds the stored command and rule text in characters.
const MaxTextLength = 4096

// ErrPendingListFull is returned when a host already holds MaxPendingPerHost
// pending requests.
var ErrPendingListFull = errors.New("pending rule request list for this host is full")

// ErrTextTooLong is returned when the command or rule text exceeds
// MaxTextLength.
var ErrTextTooLong = errors.New("rule request text is too long")

// Request is one pending rule request.
type Request struct {
	// ID is the random request identifier returned to the caller.
	ID string
	// Host is the configured host alias the request belongs to.
	Host string
	// TargetHost is the caller-named target host of a dynamic profile this
	// request concerns.  It is empty for a fixed host config, whose Host
	// already names the host.
	TargetHost string
	// Command is the normalized command text that was refused.
	Command string
	// Rule is the anchored allow-list pattern derived by the gateway.
	Rule string
	// CreatedAt is when the request was filed.
	CreatedAt time.Time
}

// Store holds the pending requests for every configured host.  It is safe for
// concurrent use.
type Store struct {
	now      func() time.Time
	randRead func([]byte) (int, error)

	mu      sync.Mutex
	pending map[string][]Request
}

// NewStore returns an empty request store using the wall clock and
// crypto/rand.
func NewStore() *Store {
	return &Store{
		now:      time.Now,
		randRead: rand.Read,
		pending:  make(map[string][]Request),
	}
}

// File stores a request for host, naming targetHost for a dynamic profile,
// with the given command and derived rule.  When a pending request for the
// same target host and command already exists for the configured host, that
// request is returned with created false and no entry is added.  When the
// host's list is full, ErrPendingListFull is returned.  When text exceeds
// MaxTextLength, ErrTextTooLong is returned.  On any error nothing is stored.
func (s *Store) File(host, targetHost, command, rule string) (Request, bool, error) {
	if err := validateFileInput(host, targetHost, command, rule); err != nil {
		return Request{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.pending[host] {
		if existing.Command == command && existing.TargetHost == targetHost {
			return existing, false, nil
		}
	}
	if len(s.pending[host]) >= MaxPendingPerHost {
		return Request{}, false, ErrPendingListFull
	}

	id, err := s.newIDLocked()
	if err != nil {
		return Request{}, false, err
	}
	request := Request{
		ID:         id,
		Host:       host,
		TargetHost: targetHost,
		Command:    command,
		Rule:       rule,
		CreatedAt:  s.now(),
	}
	s.pending[host] = append(s.pending[host], request)
	return request, true, nil
}

// validateFileInput refuses a request with a missing host, command or rule, or
// with target host, command or rule text longer than MaxTextLength.
func validateFileInput(host, targetHost, command, rule string) error {
	if host == "" {
		return fmt.Errorf("rule request host must not be empty")
	}
	if command == "" || rule == "" {
		return fmt.Errorf("rule request command and rule must not be empty")
	}
	if utf8.RuneCountInString(targetHost) > MaxTextLength ||
		utf8.RuneCountInString(command) > MaxTextLength ||
		utf8.RuneCountInString(rule) > MaxTextLength {
		return ErrTextTooLong
	}
	return nil
}

// Pending returns a copy of the pending requests for host in filing order.
func (s *Store) Pending(host string) []Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]Request(nil), s.pending[host]...)
}

// DropHost removes every pending request for host, used when the host is
// removed from the configuration.
func (s *Store) DropHost(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.pending, host)
}

// newIDLocked returns a random 128-bit hex identifier that no pending request
// uses.  It tries at most three times.  The caller holds s.mu.
func (s *Store) newIDLocked() (string, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		var buf [16]byte
		if _, err := s.randRead(buf[:]); err != nil {
			lastErr = err
			continue
		}
		id := hex.EncodeToString(buf[:])
		if !s.idInUseLocked(id) {
			return id, nil
		}
		lastErr = fmt.Errorf("generated request identifier is already in use")
	}
	return "", fmt.Errorf("generate rule request identifier: %w", lastErr)
}

func (s *Store) idInUseLocked(id string) bool {
	for _, requests := range s.pending {
		for _, request := range requests {
			if request.ID == id {
				return true
			}
		}
	}
	return false
}
