package firststart

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds one first-start run's settings, read from the environment
// before the server loads its configuration.
type Config struct {
	// ConfigsDir is the host config directory the server will read.
	ConfigsDir string
	// KeysDir is the directory for generated SSH private keys.
	KeysDir string
	// RulesDir holds the bundled rule profiles used to check AEGIS_SETUP_PROFILE.
	RulesDir string
	// HostName is the short alias for the first host.
	HostName string
	// HostAddress is the SSH hostname or IP address of the first host.
	HostAddress string
	// SSHPort is the decimal SSH port of the first host.
	SSHPort string
	// SSHUser is the SSH user on the first host.
	SSHUser string
	// Fingerprint is the pinned SHA256 host key fingerprint of the first host.
	Fingerprint string
	// Profile is the bundled rule profile assigned to the first host.
	Profile string
	// BaseURL is the SSE base URL clients use; its host name becomes a
	// certificate name when the self-signed pair is created.
	BaseURL string
	// TLSCertFile and TLSKeyFile are the certificate paths the SSE listener uses.
	TLSCertFile string
	TLSKeyFile  string
	// DisableTLS skips certificate creation when the listener serves plain HTTP.
	DisableTLS bool
	// Log receives one line per created file, never file contents.  Nil discards.
	Log io.Writer
}

// Enabled reports whether AEGIS_SETUP turns first-start setup on.  An empty
// value keeps it off; a value that is not a boolean is an error so a typo
// cannot silently skip setup.
func Enabled(getenv func(string) string) (bool, error) {
	value, err := envBool(getenv, "AEGIS_SETUP")
	if err != nil {
		return false, err
	}
	return value, nil
}

// FromEnv reads the setup settings from getenv.  configsDir and rulesDir are
// the directories the server itself will use.  The keys directory defaults to
// the sibling "keys" directory of configsDir.
func FromEnv(getenv func(string) string, configsDir, rulesDir string) (Config, error) {
	disableTLS, err := envBool(getenv, "AEGIS_SSE_DISABLE_TLS")
	if err != nil {
		return Config{}, err
	}
	return Config{
		ConfigsDir:  configsDir,
		KeysDir:     keysDirFromEnv(getenv, configsDir),
		RulesDir:    rulesDir,
		HostName:    strings.TrimSpace(getenv("AEGIS_SETUP_HOST_NAME")),
		HostAddress: strings.TrimSpace(getenv("AEGIS_SETUP_HOST_ADDRESS")),
		SSHPort:     defaultString(strings.TrimSpace(getenv("AEGIS_SETUP_SSH_PORT")), defaultSSHPort),
		SSHUser:     strings.TrimSpace(getenv("AEGIS_SETUP_SSH_USER")),
		Fingerprint: strings.TrimSpace(getenv("AEGIS_SETUP_HOST_FINGERPRINT")),
		Profile:     defaultString(strings.TrimSpace(getenv("AEGIS_SETUP_PROFILE")), defaultProfile),
		BaseURL:     strings.TrimSpace(getenv("AEGIS_SSE_BASE_URL")),
		TLSCertFile: strings.TrimSpace(getenv("AEGIS_SSE_TLS_CERT_FILE")),
		TLSKeyFile:  strings.TrimSpace(getenv("AEGIS_SSE_TLS_KEY_FILE")),
		DisableTLS:  disableTLS,
		Log:         os.Stderr,
	}, nil
}

// Run creates the first host config with its SSH key pair and bearer token,
// then ensures the TLS certificate pair exists.  Files that already exist are
// left untouched.
func Run(cfg Config) error {
	if err := cfg.validateTLSBaseURL(); err != nil {
		return err
	}
	if err := cfg.createHost(); err != nil {
		return err
	}
	return cfg.createTLS()
}

// keysDirFromEnv returns AEGIS_KEYS_DIR or the "keys" directory beside configsDir.
func keysDirFromEnv(getenv func(string) string, configsDir string) string {
	if keysDir := strings.TrimSpace(getenv("AEGIS_KEYS_DIR")); keysDir != "" {
		return keysDir
	}
	return filepath.Join(filepath.Dir(configsDir), "keys")
}

// defaultString returns fallback when value is empty.
func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// envBool reads a boolean setting, treating an empty value as false.
func envBool(getenv func(string) string, key string) (bool, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid boolean value for %s: %q", key, raw)
	}
	return value, nil
}

// logf writes one setup line to cfg.Log and reports a writer failure.
func (c Config) logf(format string, args ...any) error {
	if c.Log == nil {
		return nil
	}
	if _, err := fmt.Fprintf(c.Log, format, args...); err != nil {
		return fmt.Errorf("write first-start log: %w", err)
	}
	return nil
}
