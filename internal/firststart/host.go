package firststart

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/config"
)

const (
	defaultSSHPort = "22"
	defaultProfile = "readonly-safe"
)

var (
	hostNameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	hostAddressRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	sshUserRE     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	profileRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	digitsRE      = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// hostSettings holds the validated values that go into a first host config.
type hostSettings struct {
	alias       string
	address     string
	port        int
	user        string
	fingerprint string
	profile     string
}

// hostFile is the JSON shape written for the first host, matching install.sh.
type hostFile struct {
	ConfigType         string   `json:"config_type"`
	Alias              string   `json:"alias"`
	HostIP             string   `json:"host_ip"`
	SSHPort            int      `json:"ssh_port"`
	SSHUser            string   `json:"ssh_user"`
	AuthMethod         string   `json:"auth_method"`
	KeyPath            string   `json:"key_path"`
	RuleProfile        string   `json:"rule_profile"`
	TimeoutSeconds     int      `json:"timeout_seconds"`
	HostKeyFingerprint string   `json:"host_key_fingerprint"`
	APIKeys            []string `json:"api_keys"`
}

// createHost writes the first host config, SSH key pair and bearer token when
// the host config does not exist yet.  Existing files are never replaced.
func (c Config) createHost() error {
	if err := validateHostName(c.HostName); err != nil {
		return err
	}
	configPath := filepath.Join(c.ConfigsDir, c.HostName+".json")
	exists, err := fileExists(configPath)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	settings, err := c.hostSettings()
	if err != nil {
		return err
	}
	keyBase := filepath.Join(c.KeysDir, settings.alias+"_ed25519")
	if err := requireAbsent(keyBase); err != nil {
		return err
	}
	if err := requireAbsent(keyBase + ".pub"); err != nil {
		return err
	}
	return c.writeHost(settings, configPath, keyBase)
}

// requireAbsent refuses to continue when path exists so a first-start file is
// never mixed with or written over files from an earlier start.
func requireAbsent(path string) error {
	exists, err := fileExists(path)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("refusing to replace existing file %s; move it aside or choose another host name", path)
	}
	return nil
}

// hostSettings validates every setting needed for a new host config.
func (c Config) hostSettings() (hostSettings, error) {
	address, err := validateHostAddress(c.HostAddress)
	if err != nil {
		return hostSettings{}, err
	}
	port, err := validateSSHPort(c.SSHPort)
	if err != nil {
		return hostSettings{}, err
	}
	user, err := validateSSHUser(c.SSHUser)
	if err != nil {
		return hostSettings{}, err
	}
	fingerprint, err := validateFingerprint(c.Fingerprint)
	if err != nil {
		return hostSettings{}, err
	}
	profile, err := c.validateProfile(c.Profile)
	if err != nil {
		return hostSettings{}, err
	}
	return hostSettings{
		alias:       c.HostName,
		address:     address,
		port:        port,
		user:        user,
		fingerprint: fingerprint,
		profile:     profile,
	}, nil
}

// validateHostName checks the alias rules used by install.sh.
func validateHostName(value string) error {
	if value == "" {
		return errors.New("AEGIS_SETUP_HOST_NAME is required: set a short name for the first host, such as web-01")
	}
	if !hostNameRE.MatchString(value) {
		return errors.New("AEGIS_SETUP_HOST_NAME is not valid: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit")
	}
	return nil
}

// validateHostAddress checks the address form used by install.sh and returns
// its canonical spelling.
func validateHostAddress(value string) (string, error) {
	if value == "" {
		return "", errors.New("AEGIS_SETUP_HOST_ADDRESS is required: set the SSH hostname or IP address of the first host")
	}
	if len(value) > 253 || strings.HasPrefix(value, "-") || !hostAddressRE.MatchString(value) {
		return "", errors.New("AEGIS_SETUP_HOST_ADDRESS is not valid: use a hostname or IP address with letters, digits, dots, colons or hyphens only")
	}
	return config.NormalizeHost(value), nil
}

// validateSSHPort parses a decimal SSH port between 1 and 65535.
func validateSSHPort(value string) (int, error) {
	if strings.HasPrefix(value, "0") || !digitsRE.MatchString(value) {
		return 0, errors.New("AEGIS_SETUP_SSH_PORT is not valid: use a port number between 1 and 65535")
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("AEGIS_SETUP_SSH_PORT is not valid: use a port number between 1 and 65535")
	}
	return port, nil
}

// validateSSHUser checks the plain user name rules used by install.sh.
func validateSSHUser(value string) (string, error) {
	if value == "" {
		return "", errors.New("AEGIS_SETUP_SSH_USER is required: set the SSH user on the first host")
	}
	if strings.HasPrefix(value, "-") || !sshUserRE.MatchString(value) {
		return "", errors.New("AEGIS_SETUP_SSH_USER is not valid: use a plain user name with letters, digits, dots, underscores or hyphens, up to 32 characters")
	}
	return value, nil
}

// validateFingerprint requires a real pinned SHA256 host key fingerprint and
// rejects the all-zero placeholder.
func validateFingerprint(value string) (string, error) {
	if value == "" {
		return "", errors.New("AEGIS_SETUP_HOST_FINGERPRINT is required: pin the fingerprint printed on the host console with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
	}
	if err := config.ValidateFingerprint(value); err != nil {
		return "", fmt.Errorf("AEGIS_SETUP_HOST_FINGERPRINT is not valid: %w", err)
	}
	body := strings.TrimSuffix(strings.TrimPrefix(value, "SHA256:"), "=")
	if strings.Trim(body, "A") == "" {
		return "", errors.New("AEGIS_SETUP_HOST_FINGERPRINT is a placeholder, not a real host key fingerprint")
	}
	return value, nil
}

// validateProfile checks that the profile names a bundled rule profile file.
func (c Config) validateProfile(value string) (string, error) {
	if !profileRE.MatchString(value) {
		return "", errors.New("AEGIS_SETUP_PROFILE is not valid: use a bundled profile name such as readonly-safe")
	}
	profilePath := filepath.Join(c.RulesDir, value+".json")
	info, err := os.Stat(profilePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("AEGIS_SETUP_PROFILE %q does not exist in the rule directory %s", value, c.RulesDir)
		}
		return "", fmt.Errorf("check rule profile %s: %w", profilePath, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("AEGIS_SETUP_PROFILE %q is not a rule profile file", value)
	}
	return value, nil
}

// writeHost creates the key files and config, removing anything it created
// when a later write fails.
func (c Config) writeHost(settings hostSettings, configPath, keyBase string) error {
	token, err := generateToken()
	if err != nil {
		return err
	}
	privateKey, publicKey, err := generateKeyPair("aegis-ssh-mcp " + settings.alias)
	if err != nil {
		return err
	}
	defer clear(privateKey)
	configData, err := buildHostConfig(settings, keyBase, token)
	if err != nil {
		return err
	}
	if err := writeHostFiles(configPath, keyBase, privateKey, publicKey, configData); err != nil {
		return err
	}
	return c.logHostFiles(configPath, keyBase)
}

// writeHostFiles writes the private key, public key and config in order.
func writeHostFiles(configPath, keyBase string, privateKey, publicKey, configData []byte) error {
	created := make([]string, 0, 3)
	if err := writeNewFile(keyBase, privateKey, secretFileMode); err != nil {
		return err
	}
	created = append(created, keyBase)
	if err := writeNewFile(keyBase+".pub", publicKey, secretFileMode); err != nil {
		return rollbackFiles(err, created)
	}
	created = append(created, keyBase+".pub")
	if err := writeNewFile(configPath, configData, secretFileMode); err != nil {
		return rollbackFiles(err, created)
	}
	return nil
}

// logHostFiles reports the created paths without any token or key material.
func (c Config) logHostFiles(configPath, keyBase string) error {
	if err := c.logf("[AEGIS] First start: created host config %s (mode 0600)\n", configPath); err != nil {
		return err
	}
	if err := c.logf("[AEGIS] First start: created SSH key %s and %s.pub (mode 0600)\n", keyBase, keyBase); err != nil {
		return err
	}
	return c.logf("[AEGIS] First start: add %s.pub to the host's authorized_keys and read the bearer token from %s\n", keyBase, configPath)
}

// buildHostConfig assembles and validates the host config JSON.
func buildHostConfig(settings hostSettings, keyPath, token string) ([]byte, error) {
	check := &config.HostConfig{
		ConfigType:         config.ConfigTypeHost,
		Alias:              settings.alias,
		HostIP:             settings.address,
		SSHPort:            settings.port,
		SSHUser:            settings.user,
		AuthMethod:         config.AuthMethodKey,
		KeyPath:            keyPath,
		RuleProfile:        settings.profile,
		HostKeyFingerprint: settings.fingerprint,
		APIKeys:            []config.APIKey{{Key: token}},
	}
	if err := check.Validate(); err != nil {
		return nil, fmt.Errorf("generated host config is not valid: %w", err)
	}
	file := hostFile{
		ConfigType:         string(config.ConfigTypeHost),
		Alias:              settings.alias,
		HostIP:             settings.address,
		SSHPort:            settings.port,
		SSHUser:            settings.user,
		AuthMethod:         string(config.AuthMethodKey),
		KeyPath:            keyPath,
		RuleProfile:        settings.profile,
		TimeoutSeconds:     config.DefaultTimeoutSeconds,
		HostKeyFingerprint: settings.fingerprint,
		APIKeys:            []string{token},
	}
	//nolint:gosec // G117: the bearer token belongs in the 0600 host config file; it is never logged or returned.
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode host config: %w", err)
	}
	return append(data, '\n'), nil
}

// generateToken returns 32 random bytes as 64 lowercase hex characters.
func generateToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate bearer token: %w", err)
	}
	defer clear(raw)
	return hex.EncodeToString(raw), nil
}

// generateKeyPair returns an OpenSSH Ed25519 private key and its one-line
// authorized_keys public key with the given comment.
func generateKeyPair(comment string) ([]byte, []byte, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate SSH key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return nil, nil, fmt.Errorf("encode SSH private key: %w", err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		return nil, nil, fmt.Errorf("encode SSH public key: %w", err)
	}
	publicLine := strings.TrimRight(string(ssh.MarshalAuthorizedKey(sshPublic)), "\n") + " " + comment + "\n"
	return pem.EncodeToMemory(block), []byte(publicLine), nil
}
