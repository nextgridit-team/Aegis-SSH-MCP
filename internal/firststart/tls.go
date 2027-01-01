package firststart

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// selfSignedCertLifetime is how long a generated certificate stays valid.
const selfSignedCertLifetime = 3650 * 24 * time.Hour

// validateTLSBaseURL requires the client address used for the certificate
// host name before a certificate pair is created.  It runs only when a pair
// will be generated, so an existing certificate pair skips it like an existing
// host config skips the host settings.  With TLS disabled the SSE listener
// reports the missing AEGIS_SSE_BASE_URL itself.
func (c Config) validateTLSBaseURL() error {
	if c.DisableTLS {
		return nil
	}
	if c.BaseURL == "" {
		return errors.New("AEGIS_SSE_BASE_URL is required: set the client address the certificate should cover")
	}
	parsed, err := url.Parse(c.BaseURL)
	if err != nil {
		return fmt.Errorf("AEGIS_SSE_BASE_URL is not valid: %w", err)
	}
	if parsed.Scheme != "https" || parsed.Hostname() == "" {
		return errors.New("AEGIS_SSE_BASE_URL is not valid: use https:// followed by the host name or address your client uses")
	}
	return nil
}

// needsTLSPair reports whether a certificate pair must still be generated,
// refusing a configuration that cannot be used when it does.  The client
// address is required only here, when a certificate will actually be written:
// an existing pair leaves nothing to create, like an existing host config
// leaves nothing for the host settings.
func (c Config) needsTLSPair() (bool, error) {
	if c.tlsDisabled() {
		return false, nil
	}
	if filepath.Clean(c.TLSCertFile) == filepath.Clean(c.TLSKeyFile) {
		return false, errors.New("AEGIS_SSE_TLS_CERT_FILE and AEGIS_SSE_TLS_KEY_FILE must name different files")
	}
	missing, err := c.tlsPairMissing()
	if err != nil {
		return false, err
	}
	if !missing {
		return false, nil
	}
	if err := c.validateTLSBaseURL(); err != nil {
		return false, err
	}
	return true, nil
}

// createTLS creates a self-signed certificate and key when TLS is enabled and
// both files are missing.  Existing files are left untouched.
func (c Config) createTLS() error {
	needed, err := c.needsTLSPair()
	if err != nil {
		return err
	}
	if !needed {
		return nil
	}
	return c.writeTLSPair()
}

// tlsDisabled reports whether the TLS certificate step does not apply.
func (c Config) tlsDisabled() bool {
	return c.DisableTLS || c.TLSCertFile == "" || c.TLSKeyFile == ""
}

// tlsPairMissing reports whether both certificate files are absent.  A pair
// with exactly one file present is an error so a file is never replaced.
func (c Config) tlsPairMissing() (bool, error) {
	certExists, err := fileExists(c.TLSCertFile)
	if err != nil {
		return false, err
	}
	keyExists, err := fileExists(c.TLSKeyFile)
	if err != nil {
		return false, err
	}
	if certExists && keyExists {
		return false, nil
	}
	if certExists != keyExists {
		return false, fmt.Errorf(
			"TLS certificate files are incomplete: %s and %s must both exist or both be missing; remove the existing file so Aegis can generate a new pair",
			c.TLSCertFile, c.TLSKeyFile,
		)
	}
	return true, nil
}

// writeTLSPair generates and writes the self-signed key then certificate.
func (c Config) writeTLSPair() error {
	certPEM, keyPEM, err := selfSignedPair(c.BaseURL)
	if err != nil {
		return err
	}
	defer clear(keyPEM)
	created := make([]string, 0, 2)
	if err := writeNewFile(c.TLSKeyFile, keyPEM, secretFileMode); err != nil {
		return err
	}
	created = append(created, c.TLSKeyFile)
	if err := writeNewFile(c.TLSCertFile, certPEM, publicFileMode); err != nil {
		return rollbackFiles(err, created)
	}
	if err := c.logf("[AEGIS] First start: created self-signed TLS certificate %s and key %s\n", c.TLSCertFile, c.TLSKeyFile); err != nil {
		return err
	}
	return c.logf("[AEGIS] First start: the certificate covers localhost and the AEGIS_SSE_BASE_URL host; replace both files with your own certificate any time\n")
}

// selfSignedPair returns a PEM certificate and PEM PKCS8 private key.
func selfSignedPair(baseURL string) ([]byte, []byte, error) {
	template, err := certificateTemplate(baseURL)
	if err != nil {
		return nil, nil, err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate TLS key: %w", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return nil, nil, fmt.Errorf("create self-signed certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, fmt.Errorf("encode TLS private key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// certificateTemplate builds the certificate for the client address in baseURL.
func certificateTemplate(baseURL string) (*x509.Certificate, error) {
	template, err := newCertificateSkeleton()
	if err != nil {
		return nil, err
	}
	if baseURL == "" {
		return template, nil
	}
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse AEGIS_SSE_BASE_URL for the certificate: %w", err)
	}
	addCertificateHost(template, parsed.Hostname())
	return template, nil
}

// newCertificateSkeleton returns a self-signed server certificate template for
// localhost; the caller adds the client address host.
func newCertificateSkeleton() (*x509.Certificate, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	now := time.Now()
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"Aegis-SSH-MCP"}, CommonName: "aegis-ssh-mcp"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(selfSignedCertLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}, nil
}

// addCertificateHost adds a hostname or IP to the certificate names.
func addCertificateHost(template *x509.Certificate, host string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	if ip := net.ParseIP(host); ip != nil {
		hasIP := func(existing net.IP) bool { return existing.Equal(ip) }
		if !slices.ContainsFunc(template.IPAddresses, hasIP) {
			template.IPAddresses = append(template.IPAddresses, ip)
		}
		return
	}
	if !slices.Contains(template.DNSNames, host) {
		template.DNSNames = append(template.DNSNames, host)
	}
}
