package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	mcpserver "github.com/mark3labs/mcp-go/server"
)

const (
	streamableMaxRequestBodyBytes   = 1 << 20
	streamableDefaultMaxSessions    = 64
	streamableDefaultSessionIdleTTL = 30 * time.Minute
)

// streamableHostHandler serves the Streamable HTTP endpoint of one host alias.
type streamableHostHandler struct {
	sdk      *mcpserver.StreamableHTTPServer
	sessions *streamableSessions
}

// ServeHTTP forwards the authenticated request to the Streamable HTTP server.
func (h *streamableHostHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.sdk.ServeHTTP(w, r)
}

// Shutdown closes active listening streams and releases the handler's
// background session sweeper.
func (h *streamableHostHandler) Shutdown(ctx context.Context) error {
	return h.sdk.Shutdown(ctx)
}

// admit applies the transport's own limits before the SDK reads the request:
// a new session is refused when the endpoint is at capacity, and a GET or
// DELETE must name an existing session instead of creating an anonymous
// stream or terminating nothing.
func (h *streamableHostHandler) admit(w http.ResponseWriter, r *http.Request) bool {
	sessionID := strings.TrimSpace(r.Header.Get(mcpserver.HeaderKeySessionID))
	switch r.Method {
	case http.MethodGet, http.MethodDelete:
		if sessionID == "" {
			http.Error(w, "missing session ID", http.StatusBadRequest)
			return false
		}
	case http.MethodPost:
		if sessionID == "" && h.sessions.atCapacity() {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "too many sessions", http.StatusServiceUnavailable)
			return false
		}
	}
	return true
}

func (a *AegisServer) newStreamableHostHandler(cfg *SSEConfig) *streamableHostHandler {
	normalized := cfg.normalized()
	sessions := newStreamableSessions(normalized.MaxStreamableSessions, normalized.StreamableSessionIdleTTL)
	sdk := mcpserver.NewStreamableHTTPServer(
		a.mcpSrv,
		mcpserver.WithSessionIdManager(sessions),
		mcpserver.WithSessionOwner(streamableSessionOwner),
		mcpserver.WithSessionIdleTTL(normalized.StreamableSessionIdleTTL),
		mcpserver.WithMaxRequestBodyBytes(streamableMaxRequestBodyBytes),
	)
	return &streamableHostHandler{sdk: sdk, sessions: sessions}
}

// streamableSessionOwner binds a stateful session to the hashed caller token
// that created it, so a session id alone or another key of the same host can
// never use it.
func streamableSessionOwner(r *http.Request) string {
	access, ok := accessFromContext(r.Context())
	if !ok || access.Token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(access.Token))
	return "key:" + hex.EncodeToString(sum[:])
}

// streamableHandlerForAlias returns the host's Streamable HTTP handler,
// creating it on first use.
func (a *AegisServer) streamableHandlerForAlias(alias string) *streamableHostHandler {
	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, exists := a.streamableServers[alias]; exists {
		return existing
	}
	cfg := a.sseCfg
	if cfg == nil {
		cfg = &SSEConfig{}
	}
	handler := a.newStreamableHostHandler(cfg)
	a.streamableServers[alias] = handler
	return handler
}

// serveStreamableRequest authenticates a Streamable HTTP request and hands it
// to the host's handler. The bearer token is required on every request.
func (a *AegisServer) serveStreamableRequest(w http.ResponseWriter, r *http.Request, target sseEndpointRequest) {
	requestedAlias := target.endpointAlias
	if target.found {
		requestedAlias = target.alias
	}
	access, err := a.authenticateBearerRequest(r, requestedAlias)
	if err == nil && !target.found {
		err = fmt.Errorf("bearer token is not authorized for this endpoint")
	}
	if err != nil {
		setBearerChallenge(w, err)
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	handler := a.streamableHandlerForAlias(target.alias)
	if !handler.admit(w, r) {
		return
	}
	ctx := context.WithValue(r.Context(), accessContextKey{}, access)
	handler.ServeHTTP(w, r.WithContext(ctx))
}

// closeStreamableHosts removes and shuts down the handlers of removed hosts.
func (a *AegisServer) closeStreamableHosts(aliases []string) {
	a.mu.Lock()
	handlers := make([]*streamableHostHandler, 0, len(aliases))
	for _, alias := range aliases {
		if handler, exists := a.streamableServers[alias]; exists {
			handlers = append(handlers, handler)
			delete(a.streamableServers, alias)
		}
	}
	a.mu.Unlock()
	a.shutdownStreamableHandlers(handlers)
}

// stopStreamableHandlers closes every Streamable HTTP handler before the
// listener shuts down, so held streams do not wait out the shutdown timeout.
func (a *AegisServer) stopStreamableHandlers() {
	a.mu.Lock()
	handlers := make([]*streamableHostHandler, 0, len(a.streamableServers))
	for alias, handler := range a.streamableServers {
		handlers = append(handlers, handler)
		delete(a.streamableServers, alias)
	}
	a.mu.Unlock()
	a.shutdownStreamableHandlers(handlers)
}

func (a *AegisServer) shutdownStreamableHandlers(handlers []*streamableHostHandler) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, handler := range handlers {
		if err := handler.Shutdown(ctx); err != nil {
			a.logger.System("streamable_shutdown", "ERROR", err.Error())
		}
	}
}
