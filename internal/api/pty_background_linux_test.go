package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackgroundExclusiveOps_PTYStartsWhileBackgroundLaneRuns(t *testing.T) {
	f := newBackgroundExecFixture(t)
	dir := t.TempDir()
	release := filepath.Join(dir, "release")
	started := filepath.Join(dir, "started")
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	background := f.postAsync(map[string]any{
		"command": releaseMarkerCommand(started, release), "background": true,
		"request_id": backgroundRequestA,
	})
	waitForBackgroundStart(t, started, background)

	type ptyResult struct {
		run  *ptyRun
		code int
		err  error
	}
	result := make(chan ptyResult, 1)
	go func() {
		run, code, err := f.app.startPTY(context.Background(), f.sess.ID, ptyStartParams{
			Command: "printf",
			Args:    []string{"pty"},
		})
		result <- ptyResult{run: run, code: code, err: err}
	}()
	select {
	case got := <-result:
		if got.err != nil {
			t.Fatalf("startPTY: code = %d err = %v", got.code, got.err)
		}
		var output strings.Builder
		for chunk := range got.run.ps.Output() {
			output.Write(chunk)
		}
		if _, err := got.run.ps.Wait(); err != nil {
			t.Fatalf("PTY wait: %v", err)
		}
		got.run.unlock()
		if !strings.Contains(output.String(), "pty") {
			t.Fatalf("PTY output = %q", output.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PTY start waited for the background lane")
	}
	if _, err := os.Stat(release); err == nil {
		t.Fatal("background lane ended before the PTY check")
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireChildExecOK(t, background)
	waitForActiveExecutions(t, f.sess, 0)
}
