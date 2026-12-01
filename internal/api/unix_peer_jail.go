package api

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sync"

	"github.com/agentsh/agentsh/internal/peerns"
)

const ctxKeyUnixPeerVerdict ctxKey = "unix_peer_verdict"

// UnixSocketPeers pins the peer of every connection on a supervisor Unix
// socket and checks that it does not run in a deeper pid namespace, which
// every strict command jail does. A jailed command must not drive any
// supervisor API, its own or another session's. The verdict is enforced by
// RefuseJailedUnixPeers. The pin lets the child peer guard tell the process
// that connected from a later process that got its pid.
//
// Wire ConnContext and ConnState into the same http.Server. Each pin holds a
// pidfd for the life of its connection, including idle keep-alive time.
// ConnState releases it when the connection closes or is hijacked.
type UnixSocketPeers struct {
	opts peerns.Options

	mu   sync.Mutex
	pins map[net.Conn]*peerns.Peer
}

// NewUnixSocketPeers returns the connection hooks for a supervisor Unix
// socket. allowNested is the
// server.unix_socket.allow_nested_pid_namespace_peers opt-out.
func NewUnixSocketPeers(allowNested bool) *UnixSocketPeers {
	return &UnixSocketPeers{
		opts: peerns.Options{AllowNested: allowNested},
		pins: make(map[net.Conn]*peerns.Peer),
	}
}

// ConnContext is the http.Server.ConnContext hook. It records the peer
// credentials, the pin and the pid namespace verdict once per connection.
func (s *UnixSocketPeers) ConnContext(ctx context.Context, conn net.Conn) context.Context {
	pin, err := peerns.Pin(conn)
	if err != nil {
		return context.WithValue(ctx, ctxKeyUnixPeerVerdict, peerns.Verdict{
			Refused: true, Reason: err.Error(),
		})
	}
	s.mu.Lock()
	if previous := s.pins[conn]; previous != nil {
		previous.Close()
	}
	s.pins[conn] = pin
	s.mu.Unlock()
	if pin.PID > 0 {
		ctx = context.WithValue(ctx, ctxKeyUnixPeer, unixHTTPPeer{
			PID: pin.PID, UID: pin.UID, Supported: true, pin: pin,
		})
	}
	return context.WithValue(ctx, ctxKeyUnixPeerVerdict, pin.Classify(s.opts))
}

// ConnState is the http.Server.ConnState hook. It releases the pin of a
// closed connection. A hijacked connection leaves the server, which reports
// no close for it, so its pin is released at the hijack. The guard has
// already run for the request that hijacked it.
func (s *UnixSocketPeers) ConnState(conn net.Conn, state http.ConnState) {
	if state != http.StateClosed && state != http.StateHijacked {
		return
	}
	s.mu.Lock()
	pin := s.pins[conn]
	delete(s.pins, conn)
	s.mu.Unlock()
	pin.Close()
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
