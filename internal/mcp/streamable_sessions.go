package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

const streamableSessionPrefix = "aegis-session-"

// streamableSessions is the bounded session id manager for the Streamable
// HTTP transport. It keeps at most max sessions alive, expires a session after
// ttl of inactivity and refuses to mint a new one when the set is full.
type streamableSessions struct {
	mu       sync.Mutex
	sessions map[string]time.Time
	max      int
	ttl      time.Duration
	now      func() time.Time
}

// newStreamableSessions builds a session manager with a fixed session cap and
// idle lifetime. A non-positive max or ttl falls back to the defaults.
func newStreamableSessions(maxSessions int, ttl time.Duration) *streamableSessions {
	if maxSessions <= 0 {
		maxSessions = streamableDefaultMaxSessions
	}
	if ttl <= 0 {
		ttl = streamableDefaultSessionIdleTTL
	}
	return &streamableSessions{
		sessions: make(map[string]time.Time),
		max:      maxSessions,
		ttl:      ttl,
		now:      time.Now,
	}
}

// Generate mints a random session id and records it, or returns an empty
// string when the session limit is reached or randomness is unavailable.
func (s *streamableSessions) Generate() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	sessionID := streamableSessionPrefix + hex.EncodeToString(raw[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	if len(s.sessions) >= s.max {
		return ""
	}
	s.sessions[sessionID] = now
	return sessionID
}

// Validate reports whether sessionID names a live session and refreshes its
// idle timer. Expired sessions are removed first.
func (s *streamableSessions) Validate(sessionID string) (isTerminated bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	if _, ok := s.sessions[sessionID]; !ok {
		return false, fmt.Errorf("unknown session")
	}
	s.sessions[sessionID] = now
	return false, nil
}

// Terminate removes a session so later requests carrying its id are refused.
func (s *streamableSessions) Terminate(sessionID string) (isNotAllowed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sessionID)
	return false, nil
}

// atCapacity reports whether a new session cannot be admitted right now.
func (s *streamableSessions) atCapacity() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now())
	return len(s.sessions) >= s.max
}

// count returns the number of live sessions.
func (s *streamableSessions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now())
	return len(s.sessions)
}

func (s *streamableSessions) pruneLocked(now time.Time) {
	for sessionID, lastActive := range s.sessions {
		if now.Sub(lastActive) >= s.ttl {
			delete(s.sessions, sessionID)
		}
	}
}
