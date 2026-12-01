//go:build linux

package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/peerns"
)

// acceptedUnixPair returns both ends of a Unix connection made by this
// process.
func acceptedUnixPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "agentsh-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	client, err = net.Dial("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, client
}

func (s *UnixSocketPeers) pinFor(conn net.Conn) *peerns.Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pins[conn]
}

func (s *UnixSocketPeers) pinCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pins)
}

// TestUnixSocketPeersAllowSameNamespacePeer runs the real classifier on a
// real connection. The test process is the peer and shares its own pid
// namespace.
func TestUnixSocketPeersAllowSameNamespacePeer(t *testing.T) {
	server, _ := acceptedUnixPair(t)
	peers := NewUnixSocketPeers(false)
	ctx := peers.ConnContext(context.Background(), server)
	t.Cleanup(func() { peers.ConnState(server, http.StateClosed) })
	verdict, ok := ctx.Value(ctxKeyUnixPeerVerdict).(peerns.Verdict)
	if !ok || verdict.Refused {
		t.Fatalf("same-namespace peer refused: %+v", verdict)
	}

	// A connection that is not a Unix socket cannot be classified.
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	ctx = NewUnixSocketPeers(true).ConnContext(context.Background(), pipeA)
	if verdict, _ := ctx.Value(ctxKeyUnixPeerVerdict).(peerns.Verdict); !verdict.Refused {
		t.Fatal("non-unix connection was not refused")
	}
}

// TestUnixSocketPeersReleasePinWithConnection checks that a pin lives as long
// as its connection, across idle and active states, and is released when the
// connection closes or is hijacked.
func TestUnixSocketPeersReleasePinWithConnection(t *testing.T) {
	for _, final := range []http.ConnState{http.StateClosed, http.StateHijacked} {
		t.Run(final.String(), func(t *testing.T) {
			server, _ := acceptedUnixPair(t)
			peers := NewUnixSocketPeers(false)
			ctx := peers.ConnContext(context.Background(), server)
			pin := peers.pinFor(server)
			if pin == nil {
				t.Fatal("connection has no pin")
			}
			peer := unixHTTPPeerFromRequest(
				httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx),
			)
			// The pin's own SO_PEERCRED read names the peer, with or
			// without cgo.
			if !peer.Supported || peer.pin != pin || peer.PID != os.Getpid() ||
				peer.UID != uint32(os.Getuid()) {
				t.Fatalf("request peer = %+v, want pid %d with the connection's pin",
					peer, os.Getpid())
			}
			for _, state := range []http.ConnState{
				http.StateNew, http.StateActive, http.StateIdle, http.StateActive,
			} {
				peers.ConnState(server, state)
			}
			if err := pin.Alive(); err != nil && !errors.Is(err, peerns.ErrUnpinned) {
				t.Fatalf("pin of an open connection: %v", err)
			}
			if peer.pinnedPeerGone() {
				t.Fatal("live peer reported gone")
			}
			peers.ConnState(server, final)
			if peers.pinCount() != 0 {
				t.Fatal("pin was not released")
			}
			if err := pin.Alive(); !errors.Is(err, peerns.ErrPeerClosed) {
				t.Fatalf("released pin: Alive() = %v, want ErrPeerClosed", err)
			}
			// A second report for the same connection is harmless.
			peers.ConnState(server, http.StateClosed)
		})
	}
}

// TestUnixSocketPeersReleasePinWhenServerConnectionCloses serves keep-alive
// requests over a real socket and checks that the pin outlives each request
// and goes away with the connection.
func TestUnixSocketPeersReleasePinWhenServerConnectionCloses(t *testing.T) {
	dir, err := os.MkdirTemp(os.TempDir(), "agentsh-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	peers := NewUnixSocketPeers(false)
	server := &http.Server{
		Handler: RefuseJailedUnixPeers(http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		)),
		ConnContext:       peers.ConnContext,
		ConnState:         peers.ConnState,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	client := unixSocketHTTPClient(socket)
	for range 2 {
		resp, err := client.Get("http://unix/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if got := peers.pinCount(); got != 1 {
		t.Fatalf("%d pins for one keep-alive connection, want 1", got)
	}
	client.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for peers.pinCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("pin outlived its connection")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRefuseJailedUnixPeersFailsClosed(t *testing.T) {
	reached := false
	handler := RefuseJailedUnixPeers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func(ctx context.Context) int {
		reached = false
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil).
			WithContext(ctx))
		return rec.Code
	}
	allowed := context.WithValue(context.Background(), ctxKeyUnixPeerVerdict, peerns.Verdict{})
	if code := serve(allowed); code != http.StatusNoContent || !reached {
		t.Fatalf("allowed peer got %d", code)
	}
	jailed := context.WithValue(context.Background(), ctxKeyUnixPeerVerdict,
		peerns.Verdict{Refused: true, Reason: "peer runs in a nested pid namespace"})
	if code := serve(jailed); code != http.StatusForbidden || reached {
		t.Fatalf("jailed peer got %d", code)
	}
	if code := serve(context.Background()); code != http.StatusForbidden || reached {
		t.Fatalf("unclassified peer got %d", code)
	}
}
