// Package version reports the build version of Aegis-SSH-MCP.
//
// The version is a single string set at build time so the start banner, the
// aegis_status tool and the MCP initialize reply all show the same value.
package version

// Version is the build version of the gateway. Image and release builds set
// it with -ldflags "-X aegis-ssh-mcp/internal/version.Version=<value>"; a
// plain `go build` keeps the fallback below.
var Version = "dev"
