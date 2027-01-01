package mcp

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// TestSSELoopbackHostHeaderProtectionIsPinned pins the MCP SDK's DNS-rebinding
// protection on the SSE transport: an authorized request over a loopback
// connection must present a loopback Host header, and a foreign Host header is
// rejected before any handler runs.
func TestSSELoopbackHostHeaderProtectionIsPinned(t *testing.T) {
	t.Parallel()

	fixture := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up"})
	sseURL := fixture.baseURL + "/mcp/alpha-host/sse"

	t.Run("loopback host header is served", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, sseURL, nil)
		if err != nil {
			t.Fatalf("create SSE request: %v", err)
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Authorization", "Bearer token-alpha")
		resp, err := fixture.client.Do(req)
		if err != nil {
			t.Fatalf("request with loopback host header: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected loopback Host header to be served, got %d", resp.StatusCode)
		}
	})

	t.Run("foreign host header is refused", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, sseURL, nil)
		if err != nil {
			t.Fatalf("create SSE request: %v", err)
		}
		req.Host = "aegis.example.com"
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Authorization", "Bearer token-alpha")
		resp, err := fixture.client.Do(req)
		if err != nil {
			t.Fatalf("request with foreign host header: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected foreign Host header to be refused with 403, got %d", resp.StatusCode)
		}
	})
}
