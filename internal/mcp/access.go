package mcp

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

type accessContextKey struct{}

// sseSessionContextKey marks a request handled by the legacy SSE transport so
// only its sessions are recorded in the SSE session authorization map.
type sseSessionContextKey struct{}

func withSSESessionContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, sseSessionContextKey{}, true)
}

func isSSESessionContext(ctx context.Context) bool {
	marked, ok := ctx.Value(sseSessionContextKey{}).(bool)
	return ok && marked
}

type accessContext struct {
	Token string
	Alias string
	// Actor is the non-reversible caller label written to audit records.
	Actor string
}

func buildHostAccessState(cfgs []*config.HostConfig) (map[string]keyGrant, map[string]string, error) {
	tokenAliases := make(map[string]keyGrant)
	pathAliases := make(map[string]string)

	for _, cfg := range cfgs {
		endpointAlias := sanitizeAlias(cfg.Alias)
		if previousAlias, exists := pathAliases[endpointAlias]; exists && previousAlias != cfg.Alias {
			return nil, nil, fmt.Errorf(
				"duplicate MCP endpoint alias %q from %q and %q",
				endpointAlias,
				previousAlias,
				cfg.Alias,
			)
		}
		pathAliases[endpointAlias] = cfg.Alias

		for _, key := range cfg.APIKeys {
			token := key.Key
			if previous, exists := tokenAliases[token]; exists && previous.alias != cfg.Alias {
				return nil, nil, fmt.Errorf(
					"bearer token %q is assigned to both %q and %q",
					audit.ActorID(token),
					previous.alias,
					cfg.Alias,
				)
			}
			tokenAliases[token] = keyGrant{alias: cfg.Alias, end: key.End}
		}
	}

	return tokenAliases, pathAliases, nil
}

func newAccessContext(token, alias string) accessContext {
	return accessContext{
		Token: token,
		Alias: alias,
		Actor: audit.ActorID(token),
	}
}

func withAccessContext(ctx context.Context, token, alias string) context.Context {
	return context.WithValue(ctx, accessContextKey{}, newAccessContext(token, alias))
}

// actorFromContext returns the caller label for the request.  Calls that did
// not arrive through the authenticated SSE layer are local stdio calls.
func actorFromContext(ctx context.Context) string {
	if access, ok := accessFromContext(ctx); ok && access.Actor != "" {
		return access.Actor
	}
	return audit.ActorID("")
}

func accessFromContext(ctx context.Context) (accessContext, bool) {
	access, ok := ctx.Value(accessContextKey{}).(accessContext)
	return access, ok
}

func visibleAliasesForContext(ctx context.Context, aliases []string) []string {
	access, ok := accessFromContext(ctx)
	if !ok {
		out := append([]string(nil), aliases...)
		sort.Strings(out)
		return out
	}

	visible := make([]string, 0, 1)
	for _, alias := range aliases {
		if alias == access.Alias {
			visible = append(visible, alias)
			break
		}
	}
	sort.Strings(visible)
	return visible
}

func aliasAllowedForContext(ctx context.Context, alias string) bool {
	access, ok := accessFromContext(ctx)
	if !ok {
		return true
	}
	return access.Alias == alias
}

func extractAPIKeyFromRequest(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	return ""
}

// authenticateBearerRequest validates the Authorization bearer token against
// the live config and requires it to belong to the requested host endpoint.
func (a *AegisServer) authenticateBearerRequest(r *http.Request, requestedAlias string) (accessContext, error) {
	token := extractAPIKeyFromRequest(r)
	if token == "" {
		return accessContext{}, fmt.Errorf("missing bearer token")
	}

	alias, ok := a.aliasForAPIKey(token)
	if !ok {
		return accessContext{}, fmt.Errorf("invalid bearer token")
	}
	if alias != requestedAlias {
		return accessContext{}, fmt.Errorf("bearer token is not authorized for this endpoint")
	}
	if err := a.refuseEndedHTTPAccess(alias, token); err != nil {
		return accessContext{}, err
	}

	return newAccessContext(token, alias), nil
}

func endpointBasePath(basePath, alias string) string {
	base := strings.TrimRight(strings.TrimSpace(basePath), "/")
	if base == "" {
		base = "/mcp"
	}
	return base + "/" + sanitizeAlias(alias)
}
