package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"aegis-ssh-mcp/internal/strictjson"
)

// AuthMethod is the SSH credential strategy for a host.
type AuthMethod string

const (
	AuthMethodKey      AuthMethod = "key"
	AuthMethodPassword AuthMethod = "password"
)

// DefaultTimeoutSeconds is the connection setup timeout applied when a host
// config does not set timeout_seconds.
const DefaultTimeoutSeconds = 30

// DefaultCommandTimeoutSeconds is the per-command time limit applied when a
// host config does not set command_timeout_seconds.
const DefaultCommandTimeoutSeconds = 30

// DefaultMaxOutputBytes is the per-stream output cap applied when a host
// config does not set max_output_bytes.
const DefaultMaxOutputBytes = 64 * 1024

// MaxOutputBytesLimit is the largest per-stream capture cap a config may
// request.  It keeps a misconfiguration from turning the gateway into an
// unbounded memory sink.
const MaxOutputBytesLimit = 16 * 1024 * 1024

// DefaultMaxCommandsPerMinute is the per-host, per-caller command budget for a
// rolling minute applied when a host config does not set
// max_commands_per_minute.  An interactive agent sends a handful of commands a
// minute, so 30 leaves room for ordinary work while a runaway loop still stops
// at 30 sessions a minute.
const DefaultMaxCommandsPerMinute = 30

// DefaultMaxConcurrentCommands is the number of commands one caller may run at
// the same time on one host when a host config does not set
// max_concurrent_commands.  One agent rarely runs more than one command for a
// host at once; 4 allows parallel tool calls while bounding the SSH sessions
// opened together, each of them further bounded by command_timeout_seconds.
const DefaultMaxConcurrentCommands = 4

// ConfigType controls whether a config targets one fixed host or accepts the
// SSH host as a tool-call argument.
type ConfigType string

const (
	ConfigTypeHost    ConfigType = "host"
	ConfigTypeDynamic ConfigType = "dynamic"
)

// HostConfig is the structure of a single JSON file in the configs directory.
type HostConfig struct {
	ConfigType ConfigType `json:"config_type"`
	TypeAlias  ConfigType `json:"type,omitempty"`

	Alias   string `json:"alias"`
	HostIP  string `json:"host_ip"`
	SSHPort int    `json:"ssh_port"`
	SSHUser string `json:"ssh_user"`

	AuthMethod AuthMethod `json:"auth_method"`
	KeyPath    string     `json:"key_path"`
	Password   string     `json:"password"`

	RuleProfile string `json:"rule_profile"`

	// RequireReason makes the tool's reason argument mandatory.  It defaults
	// to true when omitted, keeping the audit trail complete for existing
	// installations until they explicitly opt out for fixed-call clients.
	RequireReason *bool `json:"require_reason,omitempty"`

	// LogCommands adds the command text to each audit record for this host.
	// It is off by default because command arguments can contain secrets.
	LogCommands bool `json:"log_commands,omitempty"`

	// SendRequestID offers the call's correlation ID to the server as the
	// AEGIS_REQ environment variable through the SSH session's own env
	// request.  It is off by default.  The command text is never changed
	// for it, and the server must accept the variable (AcceptEnv AEGIS_REQ)
	// for it to reach the command's environment.
	SendRequestID bool `json:"send_request_id,omitempty"`

	TimeoutSeconds int `json:"timeout_seconds"`

	// CommandTimeoutSeconds bounds how long a single remote command may run
	// once it has started.  It is separate from timeout_seconds, which bounds
	// connection setup.
	CommandTimeoutSeconds int `json:"command_timeout_seconds,omitempty"`

	// MaxOutputBytes bounds how much of each output stream (stdout and stderr)
	// the gateway retains and returns for a single command.  Excess bytes are
	// discarded at capture time and the response is marked as truncated.
	MaxOutputBytes int `json:"max_output_bytes,omitempty"`

	// MaxCommandsPerMinute bounds how many commands one caller key may send
	// for this host within a rolling minute.  Refused commands count.  The
	// unset value (0) takes DefaultMaxCommandsPerMinute; a negative value is
	// refused.
	MaxCommandsPerMinute int `json:"max_commands_per_minute,omitempty"`

	// MaxConcurrentCommands bounds how many commands one caller key may run
	// at the same time for this host.  The unset value (0) takes
	// DefaultMaxConcurrentCommands; a negative value is refused.
	MaxConcurrentCommands int `json:"max_concurrent_commands,omitempty"`

	StealthMode  bool   `json:"stealth_mode"`
	FakeResponse string `json:"fake_response"`

	RedactionEnabled  bool     `json:"redaction_enabled"`
	RedactionPatterns []string `json:"redaction_patterns"`

	// HostKeyFingerprint pins the identity of the host named by HostIP.  It is
	// required for fixed-host configs and must be empty for dynamic configs,
	// which pin every authorized host in PinnedHosts instead.
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`

	// PinnedHosts maps an authorized hostname or IP to its pinned SHA256 host
	// key fingerprint.  Dynamic configs require at least one entry; a call for
	// a host that is not listed here is refused before any connection is made.
	PinnedHosts map[string]string `json:"pinned_hosts,omitempty"`

	// EndsAt is the optional date and time with a time zone at which this host
	// entry ends.  After the end, calls for the host are refused without a
	// restart or a reload.  An absent field means the entry has no end.
	EndsAt AccessEnd `json:"ends_at,omitzero"`

	// APIKeys are the bearer tokens allowed to reach this host's MCP endpoint.
	// An entry is a plain token string or an object with "key" and an optional
	// "ends_at" end for that one key.
	APIKeys []APIKey `json:"api_keys"`
}

// HostEnd returns the end configured for the host entry itself and whether
// one is set.  A caller key can carry its own end in addition.
func (h *HostConfig) HostEnd() (time.Time, bool) {
	if h.EndsAt.IsZero() {
		return time.Time{}, false
	}
	return h.EndsAt.At(), true
}

// IdentityError marks a configuration whose managed-host identity cannot be
// established.  Unlike other validation problems, which only skip the offending
// file, an identity error fails the whole config scan so an unverified host is
// never silently dropped from the release surface.
type IdentityError struct {
	Reason string
}

func (e *IdentityError) Error() string { return e.Reason }

// LoadError marks a configuration whose parse or strict field validation
// failed.  It also fails the whole config scan so a failed reload keeps the
// last known good configuration active instead of silently changing what is
// served.
type LoadError struct {
	Reason string
}

func (e *LoadError) Error() string { return e.Reason }

// ValidateFingerprint reports whether fp is an SHA256 host key fingerprint of
// the form produced by ssh-keyscan / ssh-keygen -lf (for example
// "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU").
func ValidateFingerprint(fp string) error {
	const prefix = "SHA256:"
	value := strings.TrimSpace(fp)
	if value == "" {
		return fmt.Errorf("host key fingerprint is empty")
	}
	if !strings.HasPrefix(value, prefix) {
		return fmt.Errorf("host key fingerprint %q must start with %q", value, prefix)
	}
	encoded := strings.TrimRight(strings.TrimPrefix(value, prefix), "=")
	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("host key fingerprint %q is not valid base64: %w", value, err)
	}
	if len(decoded) != 32 {
		return fmt.Errorf("host key fingerprint %q does not encode a 32-byte SHA256 digest", value)
	}
	return nil
}

// NormalizeHost canonicalizes a configured or requested hostname or IP
// address for comparison, lookup and dialing: it trims surrounding space,
// removes brackets around an IPv6 literal, canonicalizes an IP address to its
// standard textual form and lowercases a hostname.  Different spellings of
// the same IPv6 address therefore resolve to the same pinned host entry.
func NormalizeHost(host string) string {
	value := strings.TrimSpace(host)
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		inner := value[1 : len(value)-1]
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
			return addr.String()
		}
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.String()
	}
	return strings.ToLower(value)
}

// FingerprintFor returns the pinned SHA256 fingerprint for host, or an error
// when the host has no pinned identity.
func (h *HostConfig) FingerprintFor(host string) (string, error) {
	if fp := strings.TrimSpace(h.HostKeyFingerprint); fp != "" {
		return fp, nil
	}
	if fp, ok := h.PinnedHosts[NormalizeHost(host)]; ok {
		return fp, nil
	}
	return "", fmt.Errorf(
		"host %q has no pinned host key (add it to pinned_hosts); refusing to connect",
		host,
	)
}

// RequiresReason reports whether every tool call for this host must carry a
// non-empty reason.  An unset setting defaults to true.
func (h *HostConfig) RequiresReason() bool {
	return h.RequireReason == nil || *h.RequireReason
}

// Validate normalizes defaults and returns an error if any required field is absent.
func (h *HostConfig) Validate() error {
	if h.ConfigType == "" && h.TypeAlias != "" {
		h.ConfigType = h.TypeAlias
	}
	if h.ConfigType == "" {
		h.ConfigType = ConfigTypeHost
	}
	if h.TypeAlias != "" && h.ConfigType != h.TypeAlias {
		return fmt.Errorf("config_type and type must match when both are set")
	}
	if h.ConfigType != ConfigTypeHost && h.ConfigType != ConfigTypeDynamic {
		return fmt.Errorf(
			"config_type must be %q or %q, got %q",
			ConfigTypeHost,
			ConfigTypeDynamic,
			h.ConfigType,
		)
	}
	if strings.TrimSpace(h.Alias) == "" {
		return fmt.Errorf("alias is required")
	}
	if h.ConfigType == ConfigTypeHost && strings.TrimSpace(h.HostIP) == "" {
		return fmt.Errorf("host_ip is required")
	}
	if h.ConfigType == ConfigTypeHost {
		h.HostIP = NormalizeHost(h.HostIP)
	}
	if strings.TrimSpace(h.SSHUser) == "" {
		return fmt.Errorf("ssh_user is required")
	}
	if h.AuthMethod != AuthMethodKey && h.AuthMethod != AuthMethodPassword {
		return fmt.Errorf(
			"auth_method must be %q or %q, got %q",
			AuthMethodKey,
			AuthMethodPassword,
			h.AuthMethod,
		)
	}
	if h.AuthMethod == AuthMethodKey && strings.TrimSpace(h.KeyPath) == "" {
		return fmt.Errorf("key_path is required when auth_method is %q", AuthMethodKey)
	}
	if h.AuthMethod == AuthMethodPassword && h.Password == "" {
		return fmt.Errorf("password is required when auth_method is %q", AuthMethodPassword)
	}
	if strings.TrimSpace(h.RuleProfile) == "" {
		return fmt.Errorf("rule_profile is required")
	}
	if h.RedactionEnabled && len(h.RedactionPatterns) == 0 {
		return &LoadError{
			Reason: "redaction_enabled requires at least one pattern in redaction_patterns; " +
				"set redaction_enabled to false to turn redaction off",
		}
	}
	if err := validateRedactionPatterns(h.RedactionPatterns); err != nil {
		return err
	}
	if err := h.validateHostIdentity(); err != nil {
		return &IdentityError{Reason: err.Error()}
	}
	if h.SSHPort == 0 {
		h.SSHPort = 22
	}
	if h.TimeoutSeconds == 0 {
		h.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if h.CommandTimeoutSeconds == 0 {
		h.CommandTimeoutSeconds = DefaultCommandTimeoutSeconds
	}
	if h.CommandTimeoutSeconds < 0 {
		return fmt.Errorf("command_timeout_seconds must be greater than zero")
	}
	if h.MaxOutputBytes == 0 {
		h.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if h.MaxOutputBytes < 0 {
		return fmt.Errorf("max_output_bytes must be greater than zero")
	}
	if h.MaxOutputBytes > MaxOutputBytesLimit {
		return fmt.Errorf("max_output_bytes must not exceed %d", MaxOutputBytesLimit)
	}
	if h.MaxCommandsPerMinute == 0 {
		h.MaxCommandsPerMinute = DefaultMaxCommandsPerMinute
	}
	if h.MaxCommandsPerMinute < 0 {
		return fmt.Errorf("max_commands_per_minute must not be negative")
	}
	if h.MaxConcurrentCommands == 0 {
		h.MaxConcurrentCommands = DefaultMaxConcurrentCommands
	}
	if h.MaxConcurrentCommands < 0 {
		return fmt.Errorf("max_concurrent_commands must not be negative")
	}
	return h.normalizeAPIKeys()
}

// normalizeAPIKeys trims and deduplicates the configured bearer tokens.  A
// token repeated with a different end is refused: keeping either one silently
// would give the key more or less time than the config states.
func (h *HostConfig) normalizeAPIKeys() error {
	if len(h.APIKeys) == 0 {
		return nil
	}
	seen := make(map[string]time.Time, len(h.APIKeys))
	normalized := make([]APIKey, 0, len(h.APIKeys))
	for _, raw := range h.APIKeys {
		key := strings.TrimSpace(raw.Key)
		if key == "" {
			continue
		}
		if previous, exists := seen[key]; exists {
			if !previous.Equal(raw.End) {
				return &LoadError{
					Reason: "api_keys lists the same token more than once with different ends_at values",
				}
			}
			continue
		}
		seen[key] = raw.End
		normalized = append(normalized, APIKey{Key: key, End: raw.End})
	}
	h.APIKeys = normalized
	return nil
}

// validateHostIdentity enforces that every config pins the identity of the
// hosts it can reach.  Fixed-host configs pin one fingerprint; dynamic configs
// must enumerate every authorized host in pinned_hosts.
func (h *HostConfig) validateHostIdentity() error {
	if h.ConfigType == ConfigTypeDynamic {
		if strings.TrimSpace(h.HostKeyFingerprint) != "" {
			return fmt.Errorf(
				"host_key_fingerprint is not valid with config_type %q; use pinned_hosts",
				ConfigTypeDynamic,
			)
		}
		if len(h.PinnedHosts) == 0 {
			return fmt.Errorf(
				"pinned_hosts is required with config_type %q: list every authorized host and its SHA256 fingerprint",
				ConfigTypeDynamic,
			)
		}

		normalized := make(map[string]string, len(h.PinnedHosts))
		for host, fingerprint := range h.PinnedHosts {
			key := NormalizeHost(host)
			if key == "" {
				return fmt.Errorf("pinned_hosts contains an empty host name")
			}
			if err := ValidateFingerprint(fingerprint); err != nil {
				return fmt.Errorf("pinned_hosts[%q]: %w", host, err)
			}
			value := strings.TrimSpace(fingerprint)
			if existing, exists := normalized[key]; exists && existing != value {
				return fmt.Errorf(
					"pinned_hosts contains conflicting fingerprints for host %q", key,
				)
			}
			normalized[key] = value
		}
		h.PinnedHosts = normalized
		return nil
	}

	if strings.TrimSpace(h.HostKeyFingerprint) == "" {
		return fmt.Errorf(
			"host_key_fingerprint is required: pin the %q host key before serving this host",
			h.Alias,
		)
	}
	if err := ValidateFingerprint(h.HostKeyFingerprint); err != nil {
		return err
	}
	if len(h.PinnedHosts) > 0 {
		return fmt.Errorf(
			"pinned_hosts is only valid with config_type %q",
			ConfigTypeDynamic,
		)
	}
	return nil
}

// validateRedactionPatterns compiles every configured pattern so a broken
// pattern is refused when the config loads instead of being skipped at output
// time.
func validateRedactionPatterns(patterns []string) error {
	for _, raw := range patterns {
		if _, err := regexp.Compile(raw); err != nil {
			return &LoadError{
				Reason: fmt.Sprintf("invalid redaction pattern %q in redaction_patterns: %v", raw, err),
			}
		}
	}
	return nil
}

// LoadHostConfig reads and validates a single JSON host config file.
func LoadHostConfig(path string) (*HostConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if err := strictjson.RejectDuplicateKeys(data); err != nil {
		return nil, &LoadError{Reason: fmt.Sprintf("parsing %s: %v", path, err)}
	}

	var cfg HostConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, &LoadError{Reason: fmt.Sprintf("parsing %s: %v", path, err)}
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, &LoadError{Reason: fmt.Sprintf("parsing %s: unexpected trailing content", path)}
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config validation for %s: %w", path, err)
	}

	return &cfg, nil
}

// ScanConfigDir reads all JSON files from dir and returns parsed, validated host configs.
func ScanConfigDir(dir string) ([]*HostConfig, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("configs directory %q does not exist", dir)
		}
		return nil, fmt.Errorf("reading directory %s: %w", dir, err)
	}

	var cfgs []*HostConfig
	seenAliases := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		cfg, err := LoadHostConfig(path)
		if err != nil {
			var identityErr *IdentityError
			if errors.As(err, &identityErr) {
				return nil, fmt.Errorf(
					"host identity is not pinned in %s: %w; refusing to load the config set",
					entry.Name(), err,
				)
			}
			var loadErr *LoadError
			if errors.As(err, &loadErr) {
				return nil, fmt.Errorf(
					"config %s cannot be loaded: %w; refusing to change the loaded config set",
					entry.Name(), err,
				)
			}
			fmt.Fprintf(os.Stderr, "[AEGIS] WARNING: skipping %s: %v\n", entry.Name(), err)
			continue
		}
		if previous, exists := seenAliases[cfg.Alias]; exists {
			return nil, fmt.Errorf(
				"duplicate host alias %q in %s and %s",
				cfg.Alias,
				previous,
				path,
			)
		}

		seenAliases[cfg.Alias] = path
		cfgs = append(cfgs, cfg)
	}

	return cfgs, nil
}
