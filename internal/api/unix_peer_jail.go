package api

import (
	"context"
	"log/slog"
	"net"
	"net/http"

	"github.com/agentsh/agentsh/internal/peerns"
)

const ctxKeyUnixPeerVerdict ctxKey = "unix_peer_verdict"

// GuardedUnixSocketConnContext returns UnixSocketConnContext plus a check
// that the peer does not run in a deeper pid namespace, which every strict
// command jail does. A jailed command must not drive any supervisor API, its
// own or another session's. allowNested is the
// server.unix_socket.allow_nested_pid_namespace_peers opt-out. The verdict
// is enforced by RefuseJailedUnixPeers.
func GuardedUnixSocketConnContext(
	allowNested bool,
) func(context.Context, net.Conn) context.Context {
	opts := peerns.Options{AllowNested: allowNested}
	return func(ctx context.Context, conn net.Conn) context.Context {
		ctx = UnixSocketConnContext(ctx, conn)
		return context.WithValue(ctx, ctxKeyUnixPeerVerdict, peerns.ClassifyConn(conn, opts))
	}
}

// RefuseJailedUnixPeers answers 403 to every request on a connection whose
// peer runs inside a command jail or could not be classified. A connection
// without a verdict is refused too, so a listener that forgets the
// ConnContext fails closed.
func RefuseJailedUnixPeers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verdict, ok := r.Context().Value(ctxKeyUnixPeerVerdict).(peerns.Verdict)
		if !ok {
			verdict = peerns.Verdict{Refused: true, Reason: "peer was not classified"}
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
