package ssh

import (
	"context"
	"regexp"

	"aegis-ssh-mcp/internal/config"

	gossh "golang.org/x/crypto/ssh"
)

// RequestIDEnvName is the environment variable that carries the call's
// request ID to the server when the host config sets send_request_id.
const RequestIDEnvName = "AEGIS_REQ"

// RequestIDDelivery says whether the server accepted the call's request ID as
// the AEGIS_REQ environment variable.
type RequestIDDelivery string

const (
	// RequestIDNotSent means the host config does not send the request ID.
	RequestIDNotSent RequestIDDelivery = ""
	// RequestIDAccepted means the server accepted the AEGIS_REQ variable.
	RequestIDAccepted RequestIDDelivery = "accepted"
	// RequestIDRefused means the server did not accept the AEGIS_REQ
	// variable, or the request ID was not sent because it was not a plain
	// token. The command still runs.
	RequestIDRefused RequestIDDelivery = "refused"
)

// requestIDPattern bounds the value offered to the server to a plain token.
// The gateway generates the ID itself, and the check keeps any other text
// from ever reaching the remote environment.
var requestIDPattern = regexp.MustCompile(`^[0-9A-Za-z._-]{1,64}$`)

// requestIDKey is the context key that carries a call's request ID.
type requestIDKey struct{}

// WithRequestID returns a copy of ctx that carries the call's request ID.
// ExecuteContext offers it to the server as AEGIS_REQ when the host config
// sets send_request_id; the value carries the ID and nothing else.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, requestID)
}

// requestIDFrom returns the request ID a context carries, or the empty string.
func requestIDFrom(ctx context.Context) string {
	id, ok := ctx.Value(requestIDKey{}).(string)
	if !ok {
		return ""
	}
	return id
}

// offerRequestID offers the call's request ID to the server through the SSH
// protocol's own env request before the command starts, so the command text
// stays exactly what the rules checked.  A server that refuses the variable
// leaves the session as it was: the command still runs, and the returned
// delivery says the ID was not accepted so the audit record never claims it
// was.  The request is bounded like the rest of session setup by the
// connection deadline and by caller cancellation.
func offerRequestID(session *gossh.Session, cfg *config.HostConfig, requestID string) RequestIDDelivery {
	if !cfg.SendRequestID {
		return RequestIDNotSent
	}
	if !requestIDPattern.MatchString(requestID) {
		return RequestIDRefused
	}
	if err := session.Setenv(RequestIDEnvName, requestID); err != nil {
		return RequestIDRefused
	}
	return RequestIDAccepted
}
