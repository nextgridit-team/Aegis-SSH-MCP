package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func initializeSSEClient(ctx context.Context, t *testing.T, client *sseTestClient) {
	t.Helper()

	raw, err := client.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "external-sse-lifecycle-test", "version": "1.0"},
	})
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	var result struct {
		ServerInfo struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode initialize result: %v", err)
	}
	if result.ServerInfo.Name != "Aegis-SSH-MCP" {
		t.Fatalf("unexpected server name %q", result.ServerInfo.Name)
	}
	if err := client.notify(ctx, "notifications/initialized"); err != nil {
		t.Fatalf("notifications/initialized: %v", err)
	}
}

func TestSSEExternalEndedSessionIsRefused(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	client := connectSSEClient(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	initializeSSEClient(ctx, t, client)

	messageURL := client.endpoint
	client.Close()

	listBody := []byte(toolsListRequestJSON)
	for {
		reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
			method:  http.MethodPost,
			target:  messageURL,
			body:    listBody,
			headers: streamHTTPHeaders{token: "token-alpha"},
		})
		if err != nil {
			t.Fatalf("message request after stream close: %v", err)
		}
		if reply.status == http.StatusUnauthorized && strings.Contains(reply.body, "invalid session") {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("ended SSE session was not refused before the deadline: last=%d %q", reply.status, reply.body)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func TestSSEExternalClosedStreamCancelsCommand(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{
		alphaOutput: "late response",
		alphaDelay:  2 * time.Second,
		betaOutput:  "beta-up",
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	client := connectSSEClient(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	initializeSSEClient(ctx, t, client)

	callResult := make(chan error, 1)
	go func() {
		_, err := client.callTool(ctx, "aegis_ssh_alpha-host", map[string]any{
			"command": "uptime",
			"reason":  "check that closing the stream aborts the running command",
		})
		callResult <- err
	}()

	waitForExecs(ctx, t, f.harness.alpha, 1)

	closeTime := time.Now()
	client.Close()

	select {
	case err := <-callResult:
		if err == nil {
			t.Fatal("tool call succeeded after the stream closed")
		}
	case <-ctx.Done():
		t.Fatal("tool call did not return after the stream closed")
	}

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancelWait()
	waitForAuditText(waitCtx, t, f.harness.audit, `"decision":"CANCELLED"`)
	if elapsed := time.Since(closeTime); elapsed >= 2*time.Second {
		t.Fatalf("command was not aborted before its own delay: %s", elapsed)
	}

	entries := decodeAudit(t, f.harness.audit)
	if len(entries) != 1 || entries[0]["decision"] != "CANCELLED" {
		t.Fatalf("expected a CANCELLED audit decision, got %v", entries)
	}
}

func waitForExecs(ctx context.Context, t *testing.T, fixture *sshFixture, want int) {
	t.Helper()
	for {
		_, execs := fixture.counters()
		if execs >= want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %d command starts, saw %d", want, execs)
		case <-time.After(10 * time.Millisecond):
		}
	}
}
