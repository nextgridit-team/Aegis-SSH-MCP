package mcp

import "github.com/mark3labs/mcp-go/mcp"

// statusToolAnnotationOptions marks aegis_status as a read-only, repeatable
// inspection that makes no SSH connection and changes nothing.
func statusToolAnnotationOptions() []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
	}
}

// hostToolAnnotationOptions marks a host command tool with the risk of any
// allowed remote command: it is not read-only, may change or delete remote
// state, has no idempotency guarantee, and reaches an external SSH host.
func hostToolAnnotationOptions() []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(true),
		mcp.WithIdempotentHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(true),
	}
}
