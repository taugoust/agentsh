//go:build linux

package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/internal/peerns"
)

// TestGuardedUnixSocketConnContextAllowsSameNamespacePeer runs the real
// classifier on a real connection. The test process is the peer and shares
// its own pid namespace.
func TestGuardedUnixSocketConnContextAllowsSameNamespacePeer(t *testing.T) {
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
	client, err := net.Dial("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	defer server.Close()

	ctx := GuardedUnixSocketConnContext(false)(context.Background(), server)
	verdict, ok := ctx.Value(ctxKeyUnixPeerVerdict).(peerns.Verdict)
	if !ok || verdict.Refused {
		t.Fatalf("same-namespace peer refused: %+v", verdict)
	}

	// A connection that is not a Unix socket cannot be classified.
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	ctx = GuardedUnixSocketConnContext(true)(context.Background(), pipeA)
	if verdict, _ := ctx.Value(ctxKeyUnixPeerVerdict).(peerns.Verdict); !verdict.Refused {
		t.Fatal("non-unix connection was not refused")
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
