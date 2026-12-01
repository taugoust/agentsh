//go:build linux

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

type wrappedFlagFixture struct {
	app     *App
	sess    *session.Session
	handler http.Handler
	dir     string
}

// newWrappedFlagFixture configures a fake agentsh-unixwrap, so commands go
// through the real wrapper setup and launch. The fake wrapper only records
// that it started and runs until the test creates the stop file.
func newWrappedFlagFixture(t *testing.T, wrapped bool) *wrappedFlagFixture {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	dir := t.TempDir()
	st := newSQLiteStore(t)
	sessions := session.NewManager(4)
	sess, err := sessions.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, sessions, composite.New(st, st))
	if wrapped {
		wrapper := filepath.Join(dir, "fake-unixwrap")
		script := "#!" + bash + "\n" +
			": > '" + filepath.Join(dir, "started") + "'\n" +
			"while [ ! -e '" + filepath.Join(dir, "stop") + "' ]; do sleep 0.02; done\n"
		if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		enabled := true
		app.cfg.Sandbox.UnixSockets.Enabled = &enabled
		app.cfg.Sandbox.UnixSockets.WrapperBin = wrapper
	}
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600) })
	return &wrappedFlagFixture{app: app, sess: sess, handler: app.Router(), dir: dir}
}

// runningTarget waits until a command is running and returns its recorded
// signal target.
func (f *wrappedFlagFixture) runningTarget(t *testing.T) (int, bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if cmdID := f.sess.CurrentCommandID(); cmdID != "" {
			if pid, relays, running := f.sess.CommandSignalTarget(cmdID); running && pid > 0 {
				return pid, relays
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("command did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *wrappedFlagFixture) stop(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "stop"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// serve runs one request in the background and returns its recorder once it
// has finished.
func (f *wrappedFlagFixture) serve(path, body string) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(
			http.MethodPost,
			"/api/v1/sessions/"+f.sess.ID+path,
			strings.NewReader(body),
		)
		f.handler.ServeHTTP(recorder, request)
		done <- recorder
	}()
	return done
}

func waitResponse(t *testing.T, done <-chan *httptest.ResponseRecorder) {
	t.Helper()
	select {
	case recorder := <-done:
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish")
	}
}

// The exec and streamed exec paths record whether the command's process is a
// relaying wrapper, which the kill endpoints and exec_bash signal rely on.
func TestWrappedCommand_ExecPathsRecordRelayFlag(t *testing.T) {
	for _, tc := range []struct {
		name    string
		path    string
		wrapped bool
	}{
		{name: "exec_wrapped", path: "/exec", wrapped: true},
		{name: "exec_plain", path: "/exec"},
		{name: "stream_wrapped", path: "/exec/stream", wrapped: true},
		{name: "stream_plain", path: "/exec/stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWrappedFlagFixture(t, tc.wrapped)
			body := `{"command":"sleep","args":["30"]}`
			if tc.wrapped {
				body = `{"command":"true"}`
			}
			done := f.serve(tc.path, body)
			pid, relays := f.runningTarget(t)
			if tc.wrapped {
				waitForChildLanePath(t, filepath.Join(f.dir, "started"))
			}
			if relays != tc.wrapped {
				t.Fatalf("pid %d relays signals = %v, want %v", pid, relays, tc.wrapped)
			}
			if tc.wrapped {
				f.stop(t)
			} else {
				_ = killProcessGroup(pid)
			}
			waitResponse(t, done)
		})
	}
}

// The PTY path records the relay flag too.
func TestWrappedCommand_PTYPathRecordsRelayFlag(t *testing.T) {
	for _, wrapped := range []bool{true, false} {
		name := "plain"
		if wrapped {
			name = "wrapped"
		}
		t.Run(name, func(t *testing.T) {
			f := newWrappedFlagFixture(t, wrapped)
			params := ptyStartParams{Command: "sleep", Args: []string{"30"}}
			if wrapped {
				params = ptyStartParams{Command: "true"}
			}
			run, code, err := f.app.startPTY(context.Background(), f.sess.ID, params)
			if err != nil {
				t.Fatalf("startPTY: %d %v", code, err)
			}
			defer run.unlock()
			go func() {
				for range run.ps.Output() {
				}
			}()
			pid, relays := f.runningTarget(t)
			if relays != wrapped {
				t.Fatalf("pid %d relays signals = %v, want %v", pid, relays, wrapped)
			}
			if wrapped {
				f.stop(t)
			} else {
				_ = killProcessGroup(pid)
			}
			exitCode, waitErr := run.ps.Wait()
			f.app.finishPTY(
				context.Background(), run, exitCode, run.started, waitErr, nil, 0, false,
			)
		})
	}
}
