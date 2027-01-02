package mcp

import (
	"fmt"
	"sync"
	"time"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

const (
	// accessEndWarningLead is how long before an access end the gateway logs
	// its warning: an end at most 24 hours away is announced.
	accessEndWarningLead = 24 * time.Hour
	// accessEndWarningInterval is how often the running gateway looks for an
	// end that came within the lead since the last look.
	accessEndWarningInterval = time.Minute
)

// accessEndWarningKey names one warned end.  The subject is "host entry" or
// "caller key <actor label>", so the key value is never part of the state.
type accessEndWarningKey struct {
	host    string
	subject string
	end     string
}

// accessEndWarningSet remembers which ends were warned about since the server
// started, so each end produces one warning per start and not one per reload
// or tick.
type accessEndWarningSet struct {
	mu   sync.Mutex
	seen map[accessEndWarningKey]struct{}
}

// newAccessEndWarningSet returns an empty warning set.
func newAccessEndWarningSet() *accessEndWarningSet {
	return &accessEndWarningSet{seen: make(map[accessEndWarningKey]struct{})}
}

// add records key and reports whether it was not recorded before.
func (s *accessEndWarningSet) add(key accessEndWarningKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.seen[key]; exists {
		return false
	}
	s.seen[key] = struct{}{}
	return true
}

// warnUpcomingAccessEnds writes one warning audit record for every host entry
// and caller key whose end is at most accessEndWarningLead away and was not
// warned about since this server started.  The record names the host and,
// for a key, its actor label; the key value is never written.  The gateway
// calls it at start, after every config reload and on its warning tick.
func (a *AegisServer) warnUpcomingAccessEnds() {
	if a.accessEndWarnings == nil || a.logger == nil {
		return
	}
	now := a.clock()
	for _, cfg := range a.liveConfigs() {
		if end, ok := cfg.HostEnd(); ok {
			a.warnOneAccessEnd(cfg.Alias, "host entry", end, now)
		}
		for _, key := range cfg.APIKeys {
			if key.End.IsZero() {
				continue
			}
			a.warnOneAccessEnd(cfg.Alias, "caller key "+audit.ActorID(key.Key), key.End, now)
		}
	}
}

// liveConfigs returns a snapshot of the loaded host configs.
func (a *AegisServer) liveConfigs() []*config.HostConfig {
	a.mu.RLock()
	defer a.mu.RUnlock()
	configs := make([]*config.HostConfig, 0, len(a.configs))
	for _, cfg := range a.configs {
		configs = append(configs, cfg)
	}
	return configs
}

// warnOneAccessEnd writes the warning for one end if it is inside the lead,
// still ahead of now, and not yet warned about since the server started.
func (a *AegisServer) warnOneAccessEnd(alias, subject string, end, now time.Time) {
	if !end.After(now) || end.Sub(now) > accessEndWarningLead {
		return
	}
	key := accessEndWarningKey{host: alias, subject: subject, end: end.UTC().Format(time.RFC3339Nano)}
	if !a.accessEndWarnings.add(key) {
		return
	}
	a.logger.Log(audit.Entry{
		Actor:          "aegis-system",
		ConfiguredHost: alias,
		OperationClass: "access_end_warning",
		Decision:       "SYSTEM",
		Reason: fmt.Sprintf(
			"%s of host %q ends at %s (in %s); calls are refused from then on",
			subject, alias, formatAccessEnd(end), end.Sub(now).Round(time.Second),
		),
	})
}
