package mcp

import (
	"net/http"
	"testing"
)

type sseEndpointCase struct {
	name   string
	method string
	path   string
	body   []byte
}

func sseEndpointCases() []sseEndpointCase {
	messageBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	return []sseEndpointCase{
		{name: "configured sse", method: http.MethodGet, path: "/mcp/alpha-host/sse"},
		{name: "unknown sse", method: http.MethodGet, path: "/mcp/unknown-host/sse"},
		{name: "configured message", method: http.MethodPost, path: "/mcp/alpha-host/message", body: messageBody},
		{name: "unknown message", method: http.MethodPost, path: "/mcp/unknown-host/message", body: messageBody},
		{name: "configured streamable", method: http.MethodPost, path: "/mcp/alpha-host/http", body: messageBody},
		{name: "unknown streamable", method: http.MethodPost, path: "/mcp/unknown-host/http", body: messageBody},
	}
}

func doSSEPathRequest(t *testing.T, f *sseServerFixture, endpoint sseEndpointCase, token string) httpReply {
	t.Helper()
	return rawHTTPRequest(t, f.client, rawRequest{
		method: endpoint.method,
		target: f.baseURL + endpoint.path,
		token:  token,
		body:   endpoint.body,
	})
}

type sseAuthExpectation struct {
	body      string
	challenge string
}

func assertAuthReply(t *testing.T, got httpReply, want sseAuthExpectation) {
	t.Helper()
	if got.status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d (body=%q)", got.status, http.StatusUnauthorized, got.body)
	}
	if got.body != want.body {
		t.Fatalf("body = %q, want %q", got.body, want.body)
	}
	if challenge := got.header.Get("WWW-Authenticate"); challenge != want.challenge {
		t.Fatalf("WWW-Authenticate = %q, want %q", challenge, want.challenge)
	}
}

func assertRepliesMatch(t *testing.T, got, want httpReply) {
	t.Helper()
	if got.status != want.status || got.body != want.body || got.header.Get("WWW-Authenticate") != want.header.Get("WWW-Authenticate") {
		t.Fatalf("response differs between endpoint shapes: got %d %q %q, want %d %q %q",
			got.status, got.body, got.header.Get("WWW-Authenticate"),
			want.status, want.body, want.header.Get("WWW-Authenticate"))
	}
}

func TestSSERequiresBearerTokenOnEveryEndpointPath(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	configured := sseEndpointCases()[0]

	tokenCases := []struct {
		name  string
		token string
		want  sseAuthExpectation
	}{
		{
			name:  "missing token",
			token: "",
			want:  sseAuthExpectation{body: "missing bearer token\n", challenge: `Bearer realm="aegis-ssh-mcp", error="invalid_request"`},
		},
		{
			name:  "invalid token",
			token: "not-a-configured-token",
			want:  sseAuthExpectation{body: "invalid bearer token\n", challenge: `Bearer realm="aegis-ssh-mcp", error="invalid_token"`},
		},
		{
			name:  "other host token",
			token: "token-beta",
			want:  sseAuthExpectation{body: "bearer token is not authorized for this endpoint\n", challenge: `Bearer realm="aegis-ssh-mcp", error="invalid_token"`},
		},
	}

	for _, tokenCase := range tokenCases {
		t.Run(tokenCase.name, func(t *testing.T) {
			configuredReply := doSSEPathRequest(t, f, configured, tokenCase.token)
			assertAuthReply(t, configuredReply, tokenCase.want)
			for _, endpoint := range sseEndpointCases()[1:] {
				t.Run(endpoint.name, func(t *testing.T) {
					reply := doSSEPathRequest(t, f, endpoint, tokenCase.token)
					assertAuthReply(t, reply, tokenCase.want)
					assertRepliesMatch(t, reply, configuredReply)
				})
			}
		})
	}
}

func TestSSENonEndpointPathsAreNotFound(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	paths := []string{
		"/mcp",
		"/mcp/alpha-host/other",
		"/mcp/unknown-host/other",
		"/mcp/alpha-host/sse/extra",
		"/mcp/alpha-host/http/extra",
		"/not-the-base-path/alpha-host/sse",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			reply := rawGet(t, f.client, f.baseURL+path, "")
			if reply.status != http.StatusNotFound {
				t.Fatalf("GET %s status = %d, want 404 (body=%q)", path, reply.status, reply.body)
			}
		})
	}
}
