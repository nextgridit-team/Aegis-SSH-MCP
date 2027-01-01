package mcp

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// originPolicy holds the set of browser origins allowed to call any endpoint
// on the shared listener. Requests without an Origin header (non-browser
// clients) are not subject to the check.
type originPolicy struct {
	allowed map[string]struct{}
}

// newOriginPolicy builds the allowed-origin set from the configured base URL
// origin plus any explicitly listed origins. Entries must be bare http or
// https origins ("scheme://host[:port]"); anything else is refused.
func newOriginPolicy(baseURL string, allowed []string) (originPolicy, error) {
	policy := originPolicy{allowed: make(map[string]struct{})}

	baseOrigin, err := originForBaseURL(baseURL)
	if err != nil {
		return originPolicy{}, fmt.Errorf("parse AEGIS_SSE_BASE_URL origin: %w", err)
	}
	policy.allowed[baseOrigin] = struct{}{}

	if err := policy.addAllowedOrigins(allowed); err != nil {
		return originPolicy{}, err
	}
	return policy, nil
}

func (p *originPolicy) addAllowedOrigins(allowed []string) error {
	for _, raw := range allowed {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return fmt.Errorf("invalid AEGIS_SSE_ALLOWED_ORIGINS entry %q: empty entry", raw)
		}
		origin, err := parseOrigin(entry)
		if err != nil {
			return fmt.Errorf("invalid AEGIS_SSE_ALLOWED_ORIGINS entry %q: %w", raw, err)
		}
		p.allowed[origin] = struct{}{}
	}
	return nil
}

// allows reports whether a raw Origin header value names an allowed origin.
func (p *originPolicy) allows(rawOrigin string) bool {
	origin, err := parseOrigin(rawOrigin)
	if err != nil {
		return false
	}
	_, ok := p.allowed[origin]
	return ok
}

// parseOrigin validates one origin value and returns its canonical form:
// lowercase scheme and host, default port omitted, and no path, query,
// fragment, user info or wildcard.
func parseOrigin(raw string) (string, error) {
	if err := checkOriginText(raw); err != nil {
		return "", err
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("origin is not a valid URL")
	}
	if err := validateOriginURL(parsed, "origin"); err != nil {
		return "", err
	}
	if originCarriesTarget(parsed) {
		return "", fmt.Errorf("origin must not carry a path, query or fragment")
	}

	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", fmt.Errorf("origin must name a host")
	}
	return canonicalOrigin(parsed.Scheme, host, parsed.Port()), nil
}

func checkOriginText(raw string) error {
	value := strings.TrimSpace(raw)
	if value == "" || value != raw {
		return fmt.Errorf("origin must not be empty or padded with spaces")
	}
	if strings.ContainsAny(value, "*,") {
		return fmt.Errorf("origin must not contain wildcards or multiple values")
	}
	return nil
}

func validateOriginURL(parsed *url.URL, label string) error {
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%s scheme must be http or https", label)
	}
	if parsed.Host == "" || parsed.Opaque != "" || parsed.User != nil {
		return fmt.Errorf("%s must name a host", label)
	}
	return nil
}

func originCarriesTarget(parsed *url.URL) bool {
	return parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.ForceQuery
}

// originForBaseURL derives the origin of the configured base URL. Unlike an
// Origin header entry a configured base URL may carry a path prefix; only its
// scheme, host and port form the origin.
func originForBaseURL(baseURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", fmt.Errorf("base URL is not a valid URL")
	}
	if err := validateOriginURL(parsed, "base URL"); err != nil {
		return "", err
	}
	return canonicalOrigin(parsed.Scheme, strings.ToLower(parsed.Hostname()), parsed.Port()), nil
}

func canonicalOrigin(scheme, host, port string) string {
	port = strings.TrimSpace(port)
	if port == "" || isDefaultPort(scheme, port) {
		if strings.Contains(host, ":") {
			return scheme + "://[" + host + "]"
		}
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func isDefaultPort(scheme, port string) bool {
	return (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
}

// applyCORSHeaders answers a browser request whose Origin matched the
// configured policy with the matching CORS headers.
func applyCORSHeaders(w http.ResponseWriter, origin string) {
	if origin == "" {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Add("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id")
}
