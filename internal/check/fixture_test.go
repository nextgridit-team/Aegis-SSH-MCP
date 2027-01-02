package check

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

type fixtureKey struct {
	priv ed25519.PrivateKey
	pub  gossh.PublicKey
}

func newFixtureKey(t *testing.T) fixtureKey {
	t.Helper()

	pubRaw, privRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if _, err := gossh.NewSignerFromKey(privRaw); err != nil {
		t.Fatalf("signer: %v", err)
	}
	pub, err := gossh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return fixtureKey{priv: privRaw, pub: pub}
}

func (k fixtureKey) signer(t *testing.T) gossh.Signer {
	t.Helper()

	signer, err := gossh.NewSignerFromKey(k.priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return signer
}

func writeFixtureKey(t *testing.T, key fixtureKey) string {
	t.Helper()

	block, err := gossh.MarshalPrivateKey(key.priv, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

// sshFixture is an in-process SSH server.  It records how many connections,
// authentication attempts, session channels and exec requests it saw so
// tests can prove the check opens no session and runs no command.
type sshFixture struct {
	listener net.Listener

	mu        sync.Mutex
	accepts   int
	auths     int
	sessions  int
	execs     int
	hostKey   gossh.Signer
	authorize gossh.PublicKey
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()

	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return listener
}

func startSSHFixture(t *testing.T, hostKey gossh.Signer, authorize gossh.PublicKey) *sshFixture {
	t.Helper()

	listener := listenLoopback(t)
	fixture := &sshFixture{listener: listener, hostKey: hostKey, authorize: authorize}
	go fixture.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return fixture
}

func (s *sshFixture) addr() string { return s.listener.Addr().String() }

func (s *sshFixture) counts() (accepts, auths, sessions, execs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepts, s.auths, s.sessions, s.execs
}

func (s *sshFixture) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.accepts++
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func (s *sshFixture) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	serverCfg := &gossh.ServerConfig{
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			s.mu.Lock()
			s.auths++
			s.mu.Unlock()
			if !bytes.Equal(key.Marshal(), s.authorize.Marshal()) {
				return nil, fmt.Errorf("unknown client key")
			}
			return nil, nil
		},
	}
	serverCfg.AddHostKey(s.hostKey)
	serverConn, chans, reqs, err := gossh.NewServerConn(conn, serverCfg)
	if err != nil {
		return
	}
	defer func() { _ = serverConn.Close() }()
	go gossh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			if err := newChannel.Reject(gossh.UnknownChannelType, "unsupported channel"); err != nil {
				return
			}
			continue
		}
		channel, requests, acceptErr := newChannel.Accept()
		if acceptErr != nil {
			return
		}
		s.mu.Lock()
		s.sessions++
		s.mu.Unlock()
		go func() {
			defer func() { _ = channel.Close() }()
			for req := range requests {
				if req.Type == "exec" {
					s.mu.Lock()
					s.execs++
					s.mu.Unlock()
				}
				if err := req.Reply(false, nil); err != nil {
					return
				}
			}
		}()
	}
}

// startStalledServer accepts TCP connections and never sends an SSH banner.
func startStalledServer(t *testing.T) string {
	t.Helper()

	listener := listenLoopback(t)
	done := make(chan struct{})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				<-done
				_ = c.Close()
			}(conn)
		}
	}()
	t.Cleanup(func() {
		close(done)
		_ = listener.Close()
	})
	return listener.Addr().String()
}

// closedPort returns an address on 127.0.0.1 where nothing is listening.
func closedPort(t *testing.T) (string, int) {
	t.Helper()

	listener := listenLoopback(t)
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return host, port
}

type hostConfigOptions struct {
	alias       string
	hostIP      string
	port        int
	profile     string
	keyPath     string
	fingerprint string
	password    string
	timeout     int
	apiKey      string
}

func writeHostConfig(t *testing.T, dir string, opts hostConfigOptions) {
	t.Helper()

	body := map[string]any{
		"config_type":          "host",
		"alias":                opts.alias,
		"host_ip":              opts.hostIP,
		"ssh_port":             opts.port,
		"ssh_user":             "ops",
		"rule_profile":         opts.profile,
		"timeout_seconds":      opts.timeout,
		"host_key_fingerprint": opts.fingerprint,
		"api_keys":             []string{opts.apiKey},
	}
	if opts.password != "" {
		body["auth_method"] = "password"
		body["password"] = opts.password
	} else {
		body["auth_method"] = "key"
		body["key_path"] = opts.keyPath
	}
	data, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	path := filepath.Join(dir, opts.alias+".json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

type dynamicHostOptions struct {
	alias   string
	keyPath string
	profile string
	pinned  map[string]string
	port    int
	timeout int
}

func writeDynamicHostConfig(t *testing.T, dir string, opts dynamicHostOptions) {
	t.Helper()

	body := map[string]any{
		"config_type":     "dynamic",
		"alias":           opts.alias,
		"ssh_port":        opts.port,
		"ssh_user":        "ops",
		"auth_method":     "key",
		"key_path":        opts.keyPath,
		"rule_profile":    opts.profile,
		"timeout_seconds": opts.timeout,
		"pinned_hosts":    opts.pinned,
		"api_keys":        []string{"synthetic-dynamic-bearer-token"},
	}
	data, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		t.Fatalf("marshal dynamic config: %v", err)
	}
	path := filepath.Join(dir, opts.alias+".json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("write dynamic config: %v", err)
	}
}

const tightProfileBody = `{
  "profile_name": "tight",
  "executable_whitelist_regex": ["^whoami$"],
  "whitelist_regex": ["^whoami$"]
}`

func writeRuleFile(t *testing.T, dir, name, body string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatalf("write rule file: %v", err)
	}
}

func newRulesDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	writeRuleFile(t, dir, "tight.json", tightProfileBody)
	return dir
}

func findCheck(t *testing.T, report HostReport, name string) Line {
	t.Helper()

	for _, check := range report.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("host report has no %q check: %+v", name, report.Checks)
	return Line{}
}

func addressPort(t *testing.T, addr string) (string, int) {
	t.Helper()

	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return host, port
}
