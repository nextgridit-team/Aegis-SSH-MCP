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

// correlationIDTextLine is the fallback line for rule request tool answers on
// the same old protocol versions.  A filed answer already names the pending
// request's ID with the words "request id", so the call's correlation ID is
// labelled with its own wording and the two identifiers cannot be confused.
const correlationIDTextLine = "[correlation id: %s]"

// attachRequestID puts the call's correlation ID into the answer's structured
// content, under the same field name the audit record uses. A client on a
// protocol version before 2025-06-18 does not read structured content, so its
// answer also gets one short text line. Every outcome uses this same path, so
// a disguised refusal is indistinguishable from a successful answer by its ID.
func attachRequestID(ctx context.Context, result *mcp.CallToolResult, correlationID string, mode toolMode) {
	if result == nil || correlationID == "" {
		return
	}
	result.StructuredContent = map[string]any{"correlation_id": correlationID}
	if requestIDTextLineNeeded(server.RequestProtocolVersion(ctx)) {
		appendRequestIDLine(result, correlationID, correlationLineFormat(mode))
	}
}

// correlationLineFormat picks the fallback line wording for a tool mode.  A
// request tool answer already names the filed request's ID as "request id",
// so its correlation line is named "correlation id"; every other tool keeps
// the "request id" wording.
func correlationLineFormat(mode toolMode) string {
	if mode == requestRule {
		return correlationIDTextLine
	}
	return requestIDTextLine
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

// appendRequestIDLine adds the correlation line to the answer's first text
// content, or adds a text item when the answer has none.
func appendRequestIDLine(result *mcp.CallToolResult, correlationID, lineFormat string) {
	line := "\n" + fmt.Sprintf(lineFormat, correlationID)
	for i, content := range result.Content {
		text, ok := content.(mcp.TextContent)
		if !ok {
			continue
		}
		text.Text += line
		result.Content[i] = text
		return
	}
	result.Content = append(result.Content, mcp.NewTextContent(fmt.Sprintf(lineFormat, correlationID)))
}
