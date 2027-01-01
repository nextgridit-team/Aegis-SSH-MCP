package mcp

import (
	mcpsdk "github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

// reasonArgumentDescription is the schema description shown to MCP clients.
const reasonArgumentDescription = "One short sentence about the goal of this command, for example \"Check whether the disk is full, because the backup failed\". The reason is logged in the audit record and must not contain secrets."

// missingReasonMessage is returned when the host requires a reason and the
// caller omitted it or sent an empty one.
const missingReasonMessage = "'reason' parameter is required: add one short sentence explaining the goal of this command (for example \"Check whether the disk is full, because the backup failed\"); the reason is logged and must not contain secrets"

// reasonToolOption builds the tool schema entry for the reason argument,
// marking it required or optional according to the host configuration.
func reasonToolOption(cfg *config.HostConfig) mcpsdk.ToolOption {
	opts := []mcpsdk.PropertyOption{mcpsdk.Description(reasonArgumentDescription)}
	if cfg.RequiresReason() {
		opts = append(opts, mcpsdk.Required())
	}
	return mcpsdk.WithString("reason", opts...)
}

// rawAgentReason extracts the caller-supplied reason argument, treating an
// absent or non-string value as empty.
func rawAgentReason(req mcpsdk.CallToolRequest) string {
	raw, ok := req.Params.Arguments["reason"].(string)
	if !ok {
		return ""
	}
	return raw
}

// sanitizedAgentReason applies the host's redaction patterns to the complete
// untrusted reason when redaction is enabled, both as received and as the
// one-line text that is logged, and caps it for logging, so shortening cannot
// leave part of a secret behind.  A reason with no printable character counts
// as empty before redaction, so redaction can never turn an invisible-only
// reason into a recorded value.  If a pattern cannot be applied, the reason is
// left out of the audit record rather than recorded unredacted; a host that
// requires a reason then refuses the call before any connection.
func sanitizedAgentReason(raw string, cfg *config.HostConfig) string {
	if audit.NormalizeAgentReason(raw) == "" {
		return ""
	}
	return prepareLoggedText(raw, cfg, audit.NormalizeAgentReason, audit.AgentReason)
}
