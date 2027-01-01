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

// checkToolAnnotationOptions marks a command check as a read-only inspection
// that opens no SSH connection, resolves no name and changes nothing.
func checkToolAnnotationOptions() []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
	}
}

// requestToolAnnotationOptions marks the rule request tool: it changes no
// remote state, opens no network connection and filing the same command twice
// returns the same request ID.
func requestToolAnnotationOptions() []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
	}
}
