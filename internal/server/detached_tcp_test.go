package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/client"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/pkg/types"
)

// detachedControlOnlyTestConfig mirrors the transport settings that
// configureSupervisorMVP applies to a detached per-session supervisor.
func detachedControlOnlyTestConfig(t *testing.T) (*config.Config, string) {
	t.Helper()
	cfg := testServerConfig(t)
	sockDir, err := os.MkdirTemp("", "agsh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	workspace := filepath.Join(sockDir, "ws")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Server.HTTP.Addr = "127.0.0.1:0"
	cfg.Server.GRPC.Enabled = false
	cfg.Server.UnixSocket.Enabled = true
	cfg.Server.UnixSocket.Path = filepath.Join(sockDir, "s.sock")
	cfg.Server.UnixSocket.Permissions = "0600"
	cfg.Auth.Type = "none"
	cfg.Development.DisableAuth = true
	cfg.Development.DetachedControlOnly = true
	cfg.Sandbox.FUSE.Enabled = false
	cfg.Sandbox.Network.Enabled = false
	return cfg, workspace
}

func newDetachedControlOnlyTestServer(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			t.Skipf("listening not permitted in this environment: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestDetachedControlOnlyServerDoesNotServeAPIOverTCP(t *testing.T) {
	cfg, workspace := detachedControlOnlyTestConfig(t)
	s := newDetachedControlOnlyTestServer(t, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- s.Run(ctx) }()

	if s.httpLn != nil {
		// Show what an unauthenticated local process could do with the
		// listener before failing: create a session and run a command.
		tcp := client.NewWithTimeout("http://"+s.httpLn.Addr().String(), "", 5*time.Second)
		snap, err := tcp.CreateSession(ctx, workspace, "default")
		if err != nil {
			t.Fatalf("detached server keeps a TCP listener at %s: %v", s.httpLn.Addr(), err)
		}
		resp, err := tcp.Exec(ctx, snap.ID, types.ExecRequest{
			Command: "sh",
			Args:    []string{"-c", "echo tcp-exec"},
		})
		t.Fatalf(
			"detached server serves the API over TCP at %s without auth: exec stdout=%q err=%v",
			s.httpLn.Addr(),
			resp.Result.Stdout,
			err,
		)
	}

	// The private Unix socket remains the only API transport.
	unix := client.NewWithTimeout("unix://"+cfg.Server.UnixSocket.Path, "", 5*time.Second)
	deadline := time.Now().Add(5 * time.Second)
	var snap types.Session
	for {
		var err error
		snap, err = unix.CreateSession(ctx, workspace, "default")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("create session over unix socket: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if snap.ID == "" {
		t.Fatal("create session over unix socket returned no session ID")
	}

	cancel()
	select {
	case <-errCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not exit after cancel")
	}
}

func TestDetachedControlOnlyServerRequiresUnixSocket(t *testing.T) {
	cfg, _ := detachedControlOnlyTestConfig(t)
	cfg.Server.UnixSocket.Enabled = false
	s, err := New(cfg)
	if err == nil {
		_ = s.Close()
		t.Fatal("New() succeeded for a detached server without a unix socket listener")
	}
	if !strings.Contains(err.Error(), "unix socket") {
		t.Fatalf("New() error = %v, want unix socket requirement", err)
	}
}

func TestDetachedControlOnlyServerRejectsGRPC(t *testing.T) {
	cfg, _ := detachedControlOnlyTestConfig(t)
	cfg.Server.GRPC.Enabled = true
	cfg.Server.GRPC.Addr = "127.0.0.1:0"
	s, err := New(cfg)
	if err == nil {
		_ = s.Close()
		t.Fatal("New() succeeded for a detached server with gRPC enabled")
	}
	if !strings.Contains(err.Error(), "grpc") {
		t.Fatalf("New() error = %v, want grpc rejection", err)
	}
}

func TestDetachedControlOnlyServerKeepsHTTPForOtherModes(t *testing.T) {
	cfg, _ := detachedControlOnlyTestConfig(t)
	cfg.Development.DetachedControlOnly = false
	s := newDetachedControlOnlyTestServer(t, cfg)
	if s.httpLn == nil {
		t.Fatal("non-detached server has no TCP listener")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- s.Run(ctx) }()
	req, _ := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"http://"+s.httpLn.Addr().String()+"/health",
		nil,
	)
	waitForHTTP200WithClient(t, &http.Client{Timeout: 2 * time.Second}, req, 5*time.Second)
	cancel()
	select {
	case <-errCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not exit after cancel")
	}
}
