// Package rulerequest stores pending rule requests and denial cooldowns.
//
// In file-backed mode one JSON state file holds every host's pending requests,
// active denials and decision records waiting to be written to the audit log.
// The gateway process and the operator's rule request command share that file:
// every operation takes an exclusive lock on a sibling lock file, reads the
// current state, applies its change and writes the file atomically.  Changes
// therefore take effect without a restart, and a state file that cannot be
// read or parsed refuses new filings instead of starting from an empty state.
//
// The list is bounded per host by MaxPendingPerHost entries so memory cannot
// grow without bound.  Filing a request whose command shape is already pending
// for that host returns the existing request and adds no entry.  When the list
// is full a new request is refused with ErrPendingListFull and no entry is
// added.  A denied command shape cannot be filed again for the host until its
// denial cooldown expires.
package rulerequest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// StateVersion is the only state file format version this package reads and
// writes.  A file carrying another version is refused.
const StateVersion = 1

// MaxPendingPerHost is the largest number of pending requests kept for one
// configured host.  A request filed while the list holds this many entries is
// refused.
const MaxPendingPerHost = 64

// MaxTextLength bounds the stored command and rule text in characters.
const MaxTextLength = 4096

// MaxPendingDecisions bounds decision records waiting for the gateway to write
// them to its audit log.  A decision made while the queue holds this many
// records is refused so a record is never dropped.
const MaxPendingDecisions = 256

// DenialCooldown is how long a denied command shape cannot be requested again
// for the same host.
const DenialCooldown = 24 * time.Hour

// DecisionApproved and DecisionDenied are the rule_decision values recorded
// for an operator's decision.
const (
	DecisionApproved = "approved"
	DecisionDenied   = "denied"
)

// ErrPendingListFull is returned when a host already holds MaxPendingPerHost
// pending requests.
var ErrPendingListFull = errors.New("pending rule request list for this host is full")

// ErrTextTooLong is returned when the command or rule text exceeds
// MaxTextLength.
var ErrTextTooLong = errors.New("rule request text is too long")

// ErrDenied is returned when a command shape is inside its denial cooldown.
var ErrDenied = errors.New("rule request for this command was denied")

// ErrRequestNotFound is returned when a decision names a request that is no
// longer pending.
var ErrRequestNotFound = errors.New("rule request was not found")

// ErrDecisionQueueFull is returned when too many decision records are waiting
// for the gateway to write them to its audit log.
var ErrDecisionQueueFull = errors.New("rule decision audit queue is full")

// Request is one pending rule request.
type Request struct {
	// ID is the random request identifier returned to the caller.
	ID string `json:"id"`
	// Host is the configured host alias the request belongs to.
	Host string `json:"host"`
	// TargetHost is the caller-named target host of a dynamic profile this
	// request concerns.  It is empty for a fixed host config, whose Host
	// already names the host.
	TargetHost string `json:"target_host,omitempty"`
	// Command is the normalized command text that was refused.
	Command string `json:"command"`
	// Rule is the anchored allow-list pattern derived by the gateway.
	Rule string `json:"rule"`
	// CreatedAt is when the request was filed.
	CreatedAt time.Time `json:"created_at"`
}

// Denial records that a command shape was denied for a host and cannot be
// requested again until ExpiresAt.
type Denial struct {
	Host       string    `json:"host"`
	TargetHost string    `json:"target_host,omitempty"`
	Command    string    `json:"command"`
	Rule       string    `json:"rule"`
	RequestID  string    `json:"request_id"`
	Operator   string    `json:"operator"`
	DeniedAt   time.Time `json:"denied_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Decision is an operator's decision on a pending request, kept until the
// gateway writes it to the audit log.
type Decision struct {
	ID               string    `json:"id"`
	Decision         string    `json:"decision"`
	Host             string    `json:"host"`
	TargetHost       string    `json:"target_host,omitempty"`
	RequestID        string    `json:"request_id"`
	RequestedCommand string    `json:"requested_command"`
	DerivedRule      string    `json:"derived_rule"`
	ApprovedRule     string    `json:"approved_rule,omitempty"`
	Operator         string    `json:"operator"`
	DecidedAt        time.Time `json:"decided_at"`
}

// stateFile is the on-disk document shared by the gateway and the operator
// command.
type stateFile struct {
	Version   int        `json:"version"`
	Requests  []Request  `json:"requests,omitempty"`
	Denials   []Denial   `json:"denials,omitempty"`
	Decisions []Decision `json:"decisions,omitempty"`
}

func newStateFile() stateFile {
	return stateFile{Version: StateVersion}
}

func (st stateFile) clone() stateFile {
	out := stateFile{
		Version:   st.Version,
		Requests:  append([]Request(nil), st.Requests...),
		Denials:   append([]Denial(nil), st.Denials...),
		Decisions: append([]Decision(nil), st.Decisions...),
	}
	return out
}

// Store holds the pending requests, denials and undelivered decisions for
// every configured host.  It is safe for concurrent use and, when backed by a
// state file, safe for concurrent use by several processes.
type Store struct {
	now      func() time.Time
	randRead func([]byte) (int, error)

	// path is the state file; an empty path keeps state in memory only.
	path string

	mu  sync.Mutex
	mem stateFile
}

// NewStore returns an empty in-memory store using the wall clock and
// crypto/rand.
func NewStore() *Store {
	return &Store{
		now:      time.Now,
		randRead: rand.Read,
		mem:      newStateFile(),
	}
}

// Open returns a store backed by the state file at path.  The parent
// directory is created with mode 0700 when missing, and writability is proven
// by taking the lock file before Open returns.
func Open(path string) (*Store, error) {
	if err := prepareStateDir(path); err != nil {
		return nil, err
	}
	unlock, err := lockStateFile(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("rule request state file %s is not usable: %w", path, err)
	}
	unlock()
	return &Store{
		now:      time.Now,
		randRead: rand.Read,
		path:     path,
		mem:      newStateFile(),
	}, nil
}

// Path returns the state file path, or the empty string for an in-memory
// store.
func (s *Store) Path() string {
	return s.path
}

// withState runs fn against the current state.  In file-backed mode the state
// is read fresh under the file lock and written back atomically only when fn
// reports a change and no error.  In memory mode fn runs on a copy that
// replaces the stored state only on a successful change.
func (s *Store) withState(fn func(*stateFile) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.path == "" {
		st := s.mem.clone()
		changed, err := fn(&st)
		if err != nil {
			return err
		}
		if changed {
			s.mem = st
		}
		return nil
	}

	unlock, err := lockStateFile(s.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()

	st, err := readStateFile(s.path)
	if err != nil {
		return err
	}
	changed, err := fn(&st)
	if err != nil || !changed {
		return err
	}
	return writeStateFile(s.path, st)
}

// File stores a request for host, naming targetHost for a dynamic profile,
// with the given command and derived rule.  When a pending request for the
// same target host and command already exists for the configured host, that
// request is returned with created false and no entry is added.  When a denial
// for that shape is inside its cooldown, ErrDenied is returned.  When the
// host's list is full, ErrPendingListFull is returned.  When text exceeds
// MaxTextLength, ErrTextTooLong is returned.  On any error nothing is stored.
func (s *Store) File(host, targetHost, command, rule string) (Request, bool, error) {
	if err := validateFileInput(host, targetHost, command, rule); err != nil {
		return Request{}, false, err
	}

	var result Request
	var created bool
	err := s.withState(func(st *stateFile) (bool, error) {
		now := s.now()
		pruned, prunedAny := pruneDenials(st.Denials, now)
		st.Denials = pruned
		if err := checkDenied(st.Denials, host, targetHost, command, now); err != nil {
			return false, err
		}
		for _, existing := range st.Requests {
			if existing.Host == host && existing.Command == command && existing.TargetHost == targetHost {
				result = existing
				return prunedAny, nil
			}
		}
		if countHostRequests(st.Requests, host) >= MaxPendingPerHost {
			return false, ErrPendingListFull
		}
		id, err := s.newID(st)
		if err != nil {
			return false, err
		}
		result = Request{
			ID:         id,
			Host:       host,
			TargetHost: targetHost,
			Command:    command,
			Rule:       rule,
			CreatedAt:  now,
		}
		created = true
		st.Requests = append(st.Requests, result)
		return true, nil
	})
	if err != nil {
		return Request{}, false, err
	}
	return result, created, nil
}

func checkDenied(denials []Denial, host, targetHost, command string, now time.Time) error {
	for _, denial := range denials {
		if denial.Host == host && denial.TargetHost == targetHost &&
			denial.Command == command && now.Before(denial.ExpiresAt) {
			return fmt.Errorf("%w until %s", ErrDenied, denial.ExpiresAt.UTC().Format(time.RFC3339))
		}
	}
	return nil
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

// StateFileName is the shared rule request state file inside the state
// directory.
const StateFileName = "rule-requests.state"

// ResolveStateDir returns the rule request state directory: AEGIS_STATE_DIR
// when set, otherwise a "state" directory beside configsDir.  For the
// container default /configs that is /state; for a checkout's ./configs it is
// ./state.
func ResolveStateDir(configsDir string) string {
	if value := strings.TrimSpace(os.Getenv("AEGIS_STATE_DIR")); value != "" {
		return value
	}
	return filepath.Join(filepath.Dir(filepath.Clean(configsDir)), "state")
}

// Pending returns a copy of the pending requests for host in filing order.
// A state file that cannot be read yields an empty list; callers that report
// to an operator use List, which returns the error.
func (s *Store) Pending(host string) []Request {
	var out []Request
	err := s.withState(func(st *stateFile) (bool, error) {
		for _, request := range st.Requests {
			if request.Host == host {
				out = append(out, request)
			}
		}
		return false, nil
	})
	if err != nil {
		return nil
	}
	return out
}

// List returns every pending request ordered by host, filing time and ID.
func (s *Store) List() ([]Request, error) {
	var out []Request
	err := s.withState(func(st *stateFile) (bool, error) {
		out = append(out, st.Requests...)
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	sortRequests(out)
	return out, nil
}

// ActiveDenials returns the denials whose cooldown has not ended, ordered by
// host, expiry time and command.
func (s *Store) ActiveDenials() ([]Denial, error) {
	var out []Denial
	err := s.withState(func(st *stateFile) (bool, error) {
		now := s.now()
		active, _ := pruneDenials(st.Denials, now)
		out = append(out, active...)
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	sortDenials(out)
	return out, nil
}

// Lookup returns the pending request with the given ID.
func (s *Store) Lookup(id string) (Request, bool, error) {
	var found Request
	var ok bool
	err := s.withState(func(st *stateFile) (bool, error) {
		found, ok = findRequest(st.Requests, id)
		return false, nil
	})
	if err != nil {
		return Request{}, false, err
	}
	return found, ok, nil
}

// DropHost removes every pending request and denial for host.  It keeps the
// signature used by existing callers; RemoveHost reports a state write error.
func (s *Store) DropHost(host string) {
	//nolint:errcheck,gosec,revive // DropHost keeps its original signature; callers that surface a write error use RemoveHost
	s.RemoveHost(host)
}

// RemoveHost removes every pending request and denial for host and reports a
// state file failure.  Undelivered decision records stay until the gateway
// writes them to its audit log.
func (s *Store) RemoveHost(host string) error {
	return s.withState(func(st *stateFile) (bool, error) {
		return removeHostLocked(st, host), nil
	})
}

func removeHostLocked(st *stateFile, host string) bool {
	changed := false
	st.Requests, changed = dropRequestsForHost(st.Requests, host, changed)
	st.Denials, changed = dropDenialsForHost(st.Denials, host, changed)
	return changed
}

// RetainHosts removes pending requests, denials and undelivered decisions for
// every host not named in active.
func (s *Store) RetainHosts(active map[string]bool) error {
	return s.withState(func(st *stateFile) (bool, error) {
		changed := filterStateHosts(st, active)
		return changed, nil
	})
}

func filterStateHosts(st *stateFile, active map[string]bool) bool {
	changed := false
	requests := make([]Request, 0, len(st.Requests))
	for _, request := range st.Requests {
		if active[request.Host] {
			requests = append(requests, request)
		} else {
			changed = true
		}
	}
	denials := make([]Denial, 0, len(st.Denials))
	for _, denial := range st.Denials {
		if active[denial.Host] {
			denials = append(denials, denial)
		} else {
			changed = true
		}
	}
	st.Requests = requests
	st.Denials = denials
	return changed
}

// PendingDecisions returns a copy of the decision records waiting for the
// gateway to write them to its audit log.
func (s *Store) PendingDecisions() ([]Decision, error) {
	var out []Decision
	err := s.withState(func(st *stateFile) (bool, error) {
		out = append(out, st.Decisions...)
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AcknowledgeDecisions removes the named decision records after the gateway
// has written them to its audit log.
func (s *Store) AcknowledgeDecisions(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	remove := make(map[string]bool, len(ids))
	for _, id := range ids {
		remove[id] = true
	}
	return s.withState(func(st *stateFile) (bool, error) {
		kept := make([]Decision, 0, len(st.Decisions))
		changed := false
		for _, decision := range st.Decisions {
			if remove[decision.ID] {
				changed = true
				continue
			}
			kept = append(kept, decision)
		}
		st.Decisions = kept
		return changed, nil
	})
}

// newID returns a random 128-bit hex identifier that no pending request or
// undelivered decision uses.  It tries at most three times.
func (s *Store) newID(st *stateFile) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		var buf [16]byte
		if _, err := s.randRead(buf[:]); err != nil {
			lastErr = err
			continue
		}
		id := hex.EncodeToString(buf[:])
		if !idInUse(st, id) {
			return id, nil
		}
		lastErr = fmt.Errorf("generated identifier is already in use")
	}
	return "", fmt.Errorf("generate rule request identifier: %w", lastErr)
}

func idInUse(st *stateFile, id string) bool {
	for _, request := range st.Requests {
		if request.ID == id {
			return true
		}
	}
	for _, decision := range st.Decisions {
		if decision.ID == id {
			return true
		}
	}
	return false
}

func findRequest(requests []Request, id string) (Request, bool) {
	for _, request := range requests {
		if request.ID == id {
			return request, true
		}
	}
	return Request{}, false
}

func countHostRequests(requests []Request, host string) int {
	count := 0
	for _, request := range requests {
		if request.Host == host {
			count++
		}
	}
	return count
}

func dropRequestsForHost(requests []Request, host string, changed bool) ([]Request, bool) {
	kept := make([]Request, 0, len(requests))
	for _, request := range requests {
		if request.Host == host {
			changed = true
			continue
		}
		kept = append(kept, request)
	}
	return kept, changed
}

func dropDenialsForHost(denials []Denial, host string, changed bool) ([]Denial, bool) {
	kept := make([]Denial, 0, len(denials))
	for _, denial := range denials {
		if denial.Host == host {
			changed = true
			continue
		}
		kept = append(kept, denial)
	}
	return kept, changed
}

// pruneDenials returns the denials whose cooldown has not ended at now and
// reports whether any entry was removed.
func pruneDenials(denials []Denial, now time.Time) ([]Denial, bool) {
	kept := make([]Denial, 0, len(denials))
	changed := false
	for _, denial := range denials {
		if !now.Before(denial.ExpiresAt) {
			changed = true
			continue
		}
		kept = append(kept, denial)
	}
	return kept, changed
}

// readStateFile loads and validates the state file.  A missing file is an
// empty state; a file that cannot be read or parsed is an error.
func readStateFile(path string) (stateFile, error) {
	data, err := readFileIfExists(path)
	if err != nil {
		return stateFile{}, err
	}
	if data == nil {
		return newStateFile(), nil
	}
	st, err := decodeStateFile(data)
	if err != nil {
		return stateFile{}, fmt.Errorf("rule request state file %s: %w", path, err)
	}
	return st, nil
}

func decodeStateFile(data []byte) (stateFile, error) {
	if err := rejectDuplicateKeys(data); err != nil {
		return stateFile{}, err
	}
	var st stateFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return stateFile{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return stateFile{}, errors.New("unexpected trailing content")
	}
	if st.Version != StateVersion {
		return stateFile{}, fmt.Errorf("unsupported state version %d, want %d", st.Version, StateVersion)
	}
	if err := validateState(&st); err != nil {
		return stateFile{}, err
	}
	return st, nil
}

// validateState refuses a state document with missing required fields,
// oversized text, invalid decision values or duplicate identifiers.
func validateState(st *stateFile) error {
	seen := make(map[string]bool)
	if err := validateStateRequests(st.Requests, seen); err != nil {
		return err
	}
	if err := validateStateDenials(st.Denials); err != nil {
		return err
	}
	return validateStateDecisions(st.Decisions, seen)
}

func validateStateRequests(requests []Request, seen map[string]bool) error {
	for _, request := range requests {
		if request.ID == "" || request.Host == "" || request.Command == "" || request.Rule == "" || request.CreatedAt.IsZero() {
			return errors.New("pending request is missing a required field")
		}
		if seen[request.ID] {
			return fmt.Errorf("duplicate identifier %q", request.ID)
		}
		seen[request.ID] = true
		if err := validateTextFields(request.TargetHost, request.Command, request.Rule); err != nil {
			return err
		}
	}
	return nil
}

func validateStateDenials(denials []Denial) error {
	for _, denial := range denials {
		if denial.Host == "" || denial.Command == "" || denial.Rule == "" ||
			denial.RequestID == "" || denial.DeniedAt.IsZero() || denial.ExpiresAt.IsZero() {
			return errors.New("denial is missing a required field")
		}
		if err := validateOperator(denial.Operator); err != nil {
			return err
		}
		if err := validateTextFields(denial.TargetHost, denial.Command, denial.Rule); err != nil {
			return err
		}
	}
	return nil
}

func validateStateDecisions(decisions []Decision, seen map[string]bool) error {
	for _, decision := range decisions {
		if err := validateDecision(decision); err != nil {
			return err
		}
		if seen[decision.ID] {
			return fmt.Errorf("duplicate identifier %q", decision.ID)
		}
		seen[decision.ID] = true
	}
	return nil
}

func validateDecision(decision Decision) error {
	if decision.ID == "" || decision.Host == "" || decision.RequestID == "" || decision.DecidedAt.IsZero() {
		return errors.New("decision is missing a required field")
	}
	if decision.Decision != DecisionApproved && decision.Decision != DecisionDenied {
		return fmt.Errorf("decision has invalid value %q", decision.Decision)
	}
	if err := validateOperator(decision.Operator); err != nil {
		return err
	}
	return validateTextFields(decision.TargetHost, decision.RequestedCommand, decision.DerivedRule, decision.ApprovedRule)
}

func validateTextFields(values ...string) error {
	for _, value := range values {
		if utf8.RuneCountInString(value) > MaxTextLength {
			return ErrTextTooLong
		}
	}
	return nil
}

func sortRequests(requests []Request) {
	sort.Slice(requests, func(i, j int) bool {
		if requests[i].Host != requests[j].Host {
			return requests[i].Host < requests[j].Host
		}
		if !requests[i].CreatedAt.Equal(requests[j].CreatedAt) {
			return requests[i].CreatedAt.Before(requests[j].CreatedAt)
		}
		return requests[i].ID < requests[j].ID
	})
}

func sortDenials(denials []Denial) {
	sort.Slice(denials, func(i, j int) bool {
		if denials[i].Host != denials[j].Host {
			return denials[i].Host < denials[j].Host
		}
		if !denials[i].ExpiresAt.Equal(denials[j].ExpiresAt) {
			return denials[i].ExpiresAt.Before(denials[j].ExpiresAt)
		}
		return denials[i].Command < denials[j].Command
	})
}
