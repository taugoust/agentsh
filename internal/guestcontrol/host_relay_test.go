package guestcontrol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/peerns"
)

func TestHostRelayPublishesAuthenticatedGuestSupervisor(t *testing.T) {
	f := newHostSubagentFixture(t)
	info, err := os.Lstat(f.relay.Path())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("host relay mode = %v", info.Mode())
	}
	response, body := f.request(t, "/health", "", hostFixtureToken, "")
	if response.StatusCode != http.StatusOK ||
		!strings.Contains(string(body), "same guest session") {
		t.Fatalf("authenticated relay response = %d, %s", response.StatusCode, body)
	}
	guest := <-f.guestRequests
	if guest.header.Get("X-AgentSH-Detached-Control-Token") != guestFixtureToken {
		t.Fatal("guest did not receive translated frontend credential")
	}
	f.close(t)
	if _, err := os.Lstat(f.relay.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("host relay socket survived shutdown: %v", err)
	}
}

// TestHostRelayRefusesJailedPeers covers the relay half of #69: the relay
// forwards the guest supervisor API and must refuse the peers the
// supervisor's own listener refuses.
func TestHostRelayRefusesJailedPeers(t *testing.T) {
	manifest := testManifest(t.TempDir())
	dialed := make(chan struct{}, 1)
	client, err := newClient(manifest, func(context.Context, uint32, uint32) (controlConn, error) {
		dialed <- struct{}{}
		return nil, fmt.Errorf("guest must not be dialed for a refused peer")
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	classified := make(chan net.Conn, 1)
	old := classifyRelayPeer
	classifyRelayPeer = func(conn net.Conn) peerns.Verdict {
		classified <- conn
		return peerns.Verdict{Refused: true, Reason: "peer runs in a nested pid namespace"}
	}
	t.Cleanup(func() { classifyRelayPeer = old })

	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "supervisor.sock")
	relay, err := ListenHostRelay(path, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.ConfigureSubagents("fixture-session", hostFixtureToken,
		guestFixtureToken, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- relay.Serve(ctx) }()

	host, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = host.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := host.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("refused peer read = %d, %v, want EOF", n, err)
	}
	_ = host.Close()
	select {
	case <-dialed:
		t.Fatal("refused peer reached the guest supervisor")
	default:
	}
	if conn := <-classified; conn == nil {
		t.Fatal("classifier got no connection")
	} else if _, ok := conn.(*net.UnixConn); !ok {
		t.Fatalf("classifier got %T, want the accepted unix connection", conn)
	}
	cancel()
	if err := <-serveDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("host relay shutdown error = %v", err)
	}
}

func TestHostRelayUnconfiguredServeFailsWithoutGuestConnection(t *testing.T) {
	manifest := testManifest(t.TempDir())
	dialed := false
	client, err := newClient(manifest, func(context.Context, uint32, uint32) (controlConn, error) {
		dialed = true
		return nil, fmt.Errorf("unconfigured relay must not connect to guest")
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	relay, err := ListenHostRelay(filepath.Join(parent, "r"), client)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	conn, err := net.Dial("unix", relay.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: unix\r\n\r\n")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := relay.Serve(ctx); err == nil {
		t.Fatal("unconfigured relay started an anonymous byte bridge")
	}
	if dialed {
		t.Fatal("unconfigured relay opened guest connection")
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatal("unconfigured relay forwarded response bytes")
	}
}

func TestHostRelayRefusesToRemoveSubstitutedEndpoint(t *testing.T) {
	manifest := testManifest(t.TempDir())
	client, err := newClient(manifest, func(context.Context, uint32, uint32) (controlConn, error) {
		return nil, fmt.Errorf("unused")
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "supervisor.sock")
	relay, err := ListenHostRelay(path, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := relay.Close(); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("substituted endpoint cleanup error = %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "replacement" {
		t.Fatalf("replacement endpoint was removed or changed: %q, %v", data, err)
	}
}

func TestHostRelayRejectsUnsafeEndpoint(t *testing.T) {
	manifest := testManifest(t.TempDir())
	client, err := newClient(manifest, func(context.Context, uint32, uint32) (controlConn, error) {
		return nil, fmt.Errorf("unused")
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenHostRelay(filepath.Join(parent, "supervisor.sock"), client); err == nil {
		t.Fatal("host relay accepted a non-private parent directory")
	}
	privateParent := t.TempDir()
	if err := os.Chmod(privateParent, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateParent, "supervisor.sock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenHostRelay(path, client); err == nil {
		t.Fatal("host relay replaced an existing endpoint")
	}
}
