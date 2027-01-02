package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	mcpserver "github.com/mark3labs/mcp-go/server"
)

// SSEConfig defines the HTTPS listener settings shared by the SSE and
// Streamable HTTP transports.
type SSEConfig struct {
	Addr        string
	BaseURL     string
	BasePath    string
	TLSCertFile string
	TLSKeyFile  string
	DisableTLS  bool
	// AllowedOrigins lists browser origins allowed to call the listener in
	// addition to the origin of BaseURL. Requests without an Origin header
	// (non-browser clients) are not subject to the check.
	AllowedOrigins []string
	// MaxStreamableSessions bounds concurrent Streamable HTTP sessions per
	// host endpoint. Zero selects the default.
	MaxStreamableSessions int
	// StreamableSessionIdleTTL ends a Streamable HTTP session after this much
	// inactivity. Zero selects the default.
	StreamableSessionIdleTTL time.Duration
}

func (c SSEConfig) normalized() SSEConfig {
	cfg := c
	if strings.TrimSpace(cfg.Addr) == "" {
		cfg.Addr = ":8443"
	}
	if strings.TrimSpace(cfg.BasePath) == "" {
		cfg.BasePath = "/mcp"
	}
	if cfg.MaxStreamableSessions <= 0 {
		cfg.MaxStreamableSessions = streamableDefaultMaxSessions
	}
	if cfg.StreamableSessionIdleTTL <= 0 {
		cfg.StreamableSessionIdleTTL = streamableDefaultSessionIdleTTL
	}
	return cfg
}

func (c SSEConfig) validate() error {
	if strings.TrimSpace(c.BaseURL) == "" {
		return fmt.Errorf("AEGIS_SSE_BASE_URL is required for SSE transport")
	}
	parsedBaseURL, err := url.Parse(c.BaseURL)
	if err != nil {
		return fmt.Errorf("parse AEGIS_SSE_BASE_URL: %w", err)
	}
	if c.DisableTLS {
		if parsedBaseURL.Scheme != "http" {
			return fmt.Errorf("AEGIS_SSE_BASE_URL must use http:// when AEGIS_SSE_DISABLE_TLS=true")
		}
		return c.validateOriginPolicy()
	}
	if parsedBaseURL.Scheme != "https" {
		return fmt.Errorf("AEGIS_SSE_BASE_URL must use https:// when TLS is enabled")
	}
	if strings.TrimSpace(c.TLSCertFile) == "" {
		return fmt.Errorf("AEGIS_SSE_TLS_CERT_FILE is required for SSE transport unless AEGIS_SSE_DISABLE_TLS=true")
	}
	if strings.TrimSpace(c.TLSKeyFile) == "" {
		return fmt.Errorf("AEGIS_SSE_TLS_KEY_FILE is required for SSE transport unless AEGIS_SSE_DISABLE_TLS=true")
	}
	return c.validateOriginPolicy()
}

func (c SSEConfig) validateOriginPolicy() error {
	_, err := newOriginPolicy(c.BaseURL, c.AllowedOrigins)
	return err
}

// Start keeps the stdio transport as the backward-compatible default.
func (a *AegisServer) Start() error {
	return a.StartStdio()
}

// StartStdio serves MCP over stdio.
func (a *AegisServer) StartStdio() error {
	go a.runWatcher()
	return mcpserver.ServeStdio(a.mcpSrv)
}

// StartSSE serves MCP over HTTPS, or HTTP when explicitly configured, using one host-scoped endpoint per config file.
func (a *AegisServer) StartSSE(cfg SSEConfig) error {
	cfg = cfg.normalized()
	if err := cfg.validate(); err != nil {
		return err
	}

	a.mu.RLock()
	hasKeys := len(a.keyGrants) > 0
	a.mu.RUnlock()
	if !hasKeys {
		return fmt.Errorf("SSE transport requires at least one api_keys entry in the host configs")
	}

	policy, err := newOriginPolicy(cfg.BaseURL, cfg.AllowedOrigins)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           a.wrapSSEAuth(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	a.mu.Lock()
	a.httpSrv = httpSrv
	a.sseCfg = &cfg
	a.originPolicy = policy
	a.mu.Unlock()

	schemeLabel := "HTTPS"
	listen := func() error {
		return httpSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
	}
	if cfg.DisableTLS {
		schemeLabel = "HTTP"
		listen = httpSrv.ListenAndServe
		fmt.Fprintln(os.Stderr, "[AEGIS] WARNING: TLS is disabled for SSE transport. Use only in trusted local or lab environments.")
	}

	baseURL := strings.TrimRight(cfg.BaseURL, "/")
	if _, err := fmt.Fprintf(os.Stderr, "[AEGIS] %s listening at %s%s/<host-alias>/http and %s%s/<host-alias>/sse\n", schemeLabel, baseURL, cfg.BasePath, baseURL, cfg.BasePath); err != nil {
		return fmt.Errorf("write startup banner: %w", err)
	}
	go a.runWatcher()

	err = listen()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// wrapSSEAuth guards every endpoint on the listener: it validates the Origin
// header against the configured policy, answers CORS preflight requests and
// dispatches SSE and Streamable HTTP paths to their host handlers.
func (a *AegisServer) wrapSSEAuth() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.handleRequestOrigin(w, r) {
			return
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		target, ok := a.resolveSSEEndpointPath(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if target.streamable {
			a.serveStreamableRequest(w, r, target)
			return
		}
		a.serveSSERequest(w, r, target)
	})
}

// handleRequestOrigin refuses a request whose Origin header is not in the
// configured policy and answers an allowed browser request with CORS headers.
func (a *AegisServer) handleRequestOrigin(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	a.mu.RLock()
	policy := a.originPolicy
	a.mu.RUnlock()
	if !policy.allows(origin) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return false
	}
	applyCORSHeaders(w, origin)
	return true
}

func (a *AegisServer) serveSSERequest(w http.ResponseWriter, r *http.Request, target sseEndpointRequest) {
	requestedAlias := target.endpointAlias
	if target.found {
		requestedAlias = target.alias
	}

	access, err := a.authenticateSSERequest(r, requestedAlias)
	if err == nil && !target.found {
		err = fmt.Errorf("bearer token is not authorized for this endpoint")
	}
	if err != nil {
		setBearerChallenge(w, err)
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	ctx := withSSESessionContext(context.WithValue(r.Context(), accessContextKey{}, access))
	a.sseHandlerForAlias(target.alias).ServeHTTP(w, r.WithContext(ctx))
}

func (a *AegisServer) authenticateSSERequest(r *http.Request, requestedAlias string) (accessContext, error) {
	sessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if sessionID != "" {
		return a.authenticateSSESessionRequest(r, sessionID, requestedAlias)
	}
	return a.authenticateBearerRequest(r, requestedAlias)
}

func (a *AegisServer) authenticateSSESessionRequest(r *http.Request, sessionID, requestedAlias string) (accessContext, error) {
	a.mu.RLock()
	access, ok := a.sessionAccess[sessionID]
	a.mu.RUnlock()
	if !ok {
		return accessContext{}, fmt.Errorf("invalid session")
	}

	if access.Alias != requestedAlias {
		return accessContext{}, fmt.Errorf("session is not authorized for this endpoint")
	}

	if token := extractAPIKeyFromRequest(r); token != "" && token != access.Token {
		return accessContext{}, fmt.Errorf("invalid bearer token for session")
	}

	alias, ok := a.aliasForAPIKey(access.Token)
	if !ok {
		return accessContext{}, fmt.Errorf("bearer token is no longer authorized")
	}
	if alias != requestedAlias {
		return accessContext{}, fmt.Errorf("bearer token is not authorized for this endpoint")
	}
	if err := a.refuseEndedHTTPAccess(alias, access.Token); err != nil {
		return accessContext{}, err
	}

	return newAccessContext(access.Token, alias), nil
}

type sseEndpointRequest struct {
	endpointAlias string
	alias         string
	found         bool
	streamable    bool
}

func (a *AegisServer) resolveSSEEndpointPath(path string) (sseEndpointRequest, bool) {
	a.mu.RLock()
	cfg := a.sseCfg
	a.mu.RUnlock()
	if cfg == nil {
		return sseEndpointRequest{}, false
	}

	basePath := strings.TrimRight(strings.TrimSpace(cfg.BasePath), "/")
	if basePath == "" {
		basePath = "/mcp"
	}
	if !strings.HasPrefix(path, basePath+"/") {
		return sseEndpointRequest{}, false
	}

	remainder := strings.TrimPrefix(path, basePath+"/")
	parts := strings.Split(strings.Trim(remainder, "/"), "/")
	if len(parts) != 2 {
		return sseEndpointRequest{}, false
	}
	if parts[1] != "sse" && parts[1] != "message" && parts[1] != "http" {
		return sseEndpointRequest{}, false
	}

	request := sseEndpointRequest{endpointAlias: parts[0], streamable: parts[1] == "http"}
	a.mu.RLock()
	alias, ok := a.pathAliases[parts[0]]
	a.mu.RUnlock()
	if ok {
		request.alias = alias
		request.found = true
	}

	return request, true
}

func (a *AegisServer) sseHandlerForAlias(alias string) http.Handler {
	a.mu.RLock()
	if handler, exists := a.sseServers[alias]; exists {
		a.mu.RUnlock()
		return handler
	}
	cfg := a.sseCfg
	a.mu.RUnlock()

	basePath := endpointBasePath(cfg.BasePath, alias)
	handler := mcpserver.NewSSEServer(
		a.mcpSrv,
		mcpserver.WithBaseURL(cfg.BaseURL),
		mcpserver.WithStaticBasePath(basePath),
	)

	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, exists := a.sseServers[alias]; exists {
		return existing
	}
	a.sseServers[alias] = handler
	return handler
}

func setBearerChallenge(w http.ResponseWriter, err error) {
	errorCode := "invalid_token"
	if strings.Contains(strings.ToLower(err.Error()), "missing") {
		errorCode = "invalid_request"
	}

	w.Header().Set(
		"WWW-Authenticate",
		fmt.Sprintf(`Bearer realm="aegis-ssh-mcp", error="%s"`, errorCode),
	)
}
