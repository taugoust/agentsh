package api

import (
	"context"
	"log/slog"
	"net"
	"net/http"
)

// unixPeerVerdict says whether a Unix socket API peer may use the API. It is
// computed once per connection, right after accept.
type unixPeerVerdict struct {
	Refused bool
	Reason  string
}

const ctxKeyUnixPeerVerdict ctxKey = "unix_peer_verdict"

// GuardedUnixSocketConnContext is UnixSocketConnContext plus a check that
// the peer does not run inside a strict command jail. A jailed command must
// not drive any supervisor API, its own or another session's. The verdict
// is enforced by RefuseJailedUnixPeers.
func GuardedUnixSocketConnContext(ctx context.Context, conn net.Conn) context.Context {
	ctx = UnixSocketConnContext(ctx, conn)
	return context.WithValue(ctx, ctxKeyUnixPeerVerdict, classifyUnixPeerConn(conn))
}

// RefuseJailedUnixPeers answers 403 to every request on a connection whose
// peer runs inside a command jail or could not be classified. A connection
// without a verdict is refused too, so a listener that forgets the
// ConnContext fails closed.
func RefuseJailedUnixPeers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verdict, ok := r.Context().Value(ctxKeyUnixPeerVerdict).(unixPeerVerdict)
		if !ok {
			verdict = unixPeerVerdict{Refused: true, Reason: "peer was not classified"}
		}
		if verdict.Refused {
			slog.Warn("refused unix socket API request",
				"reason", verdict.Reason,
				"method", r.Method,
				"path", r.URL.Path,
			)
			writeJSON(w, http.StatusForbidden, map[string]any{
				"ok":    false,
				"error": "unix socket peer is not allowed to use the API: " + verdict.Reason,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
