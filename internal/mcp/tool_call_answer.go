package mcp

import (
	"context"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// requestIDTextLine renders the fallback line for clients whose protocol
// version predates structured tool content (MCP revision 2025-06-18), so
// their answer still shows the request ID.
const requestIDTextLine = "[request id: %s]"

// attachRequestID puts the call's correlation ID into the answer's structured
// content, under the same field name the audit record uses. A client on a
// protocol version before 2025-06-18 does not read structured content, so its
// answer also gets one short text line. Every outcome uses this same path, so
// a disguised refusal is indistinguishable from a successful answer by its ID.
func attachRequestID(ctx context.Context, result *mcp.CallToolResult, correlationID string) {
	if result == nil || correlationID == "" {
		return
	}
	result.StructuredContent = map[string]any{"correlation_id": correlationID}
	if requestIDTextLineNeeded(server.RequestProtocolVersion(ctx)) {
		appendRequestIDLine(result, correlationID)
	}
}

// requestIDTextLineNeeded reports whether the negotiated protocol version
// predates structured tool content. An empty version means no client session
// negotiated one (an in-process call), which reads structured content.
func requestIDTextLineNeeded(protocolVersion string) bool {
	if protocolVersion == "" {
		return false
	}
	return protocolVersion < mcp.ProtocolVersion20250618
}

// appendRequestIDLine adds the request ID line to the answer's first text
// content, or adds a text item when the answer has none.
func appendRequestIDLine(result *mcp.CallToolResult, correlationID string) {
	line := "\n" + fmt.Sprintf(requestIDTextLine, correlationID)
	for i, content := range result.Content {
		text, ok := content.(mcp.TextContent)
		if !ok {
			continue
		}
		text.Text += line
		result.Content[i] = text
		return
	}
	result.Content = append(result.Content, mcp.NewTextContent(fmt.Sprintf(requestIDTextLine, correlationID)))
}
