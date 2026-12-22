//go:build linux

package cli

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/goalresource"
)

func TestRuntimeGoalResourceInspectAndReportDoNotWaitForWriter(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("authenticated Goal record requires a non-root owner")
	}
	ref, sessionID := newRecoveryHandoffRecord(t)
	before, err := os.ReadFile(ref.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := goalresource.Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	for _, name := range []string{"inspect", "report"} {
		t.Run(name+" busy", func(t *testing.T) {
			started := time.Now()
			output, err := runGoalResourceDiagnostic(t, name, ref.RecordPath, sessionID)
			if err == nil || !errors.Is(err, goalresource.ErrJournalBusy) {
				t.Fatalf("error = %v, want ErrJournalBusy", err)
			}
			if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
				t.Fatalf("busy %s took %s", name, elapsed)
			}
			if strings.HasPrefix(output, "{") || strings.Contains(output, sessionID) {
				t.Fatalf("busy %s emitted successful output: %q", name, output)
			}
		})
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(ref.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("read-only diagnostics mutated the resource record")
	}
	for _, name := range []string{"inspect", "report"} {
		t.Run(name+" after writer release", func(t *testing.T) {
			output, err := runGoalResourceDiagnostic(t, name, ref.RecordPath, sessionID)
			if err != nil {
				t.Fatalf("%s after release: %v", name, err)
			}
			if !strings.HasPrefix(output, "{") || !strings.Contains(output, sessionID) {
				t.Fatalf("%s did not emit the authenticated record-derived JSON: %q", name, output)
			}
		})
	}
}

func runGoalResourceDiagnostic(
	t *testing.T,
	name, recordPath, sessionID string,
) (string, error) {
	t.Helper()
	type result struct {
		output string
		err    error
	}
	finished := make(chan result, 1)
	go func() {
		root := NewRoot("test")
		var output bytes.Buffer
		root.SetOut(&output)
		root.SetErr(&output)
		root.SetArgs([]string{
			"runtime", "goal-resource", name,
			"--record", recordPath,
			"--session-id", sessionID,
			"--json",
		})
		err := root.Execute()
		finished <- result{output: output.String(), err: err}
	}()
	select {
	case result := <-finished:
		return result.output, result.err
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not return within 2 seconds", name)
		return "", errors.New("diagnostic command timed out")
	}
}
