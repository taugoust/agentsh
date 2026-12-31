//go:build linux

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/draftapproval"
	"github.com/creack/pty"
)

func testDraftPublication() draftapproval.Publication {
	return draftapproval.Publication{
		DraftID:         "session-123e4567-e89b-12d3-a456-426614174000",
		Repository:      "agentsh",
		ForgeRepository: "github.com/taugoust/agentsh",
		Branch:          "fix/publication",
		BaseBranch:      "main",
		ResultCommit:    strings.Repeat("a", 40),
	}
}

func noEnv(string) string { return "" }

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *ExitError
	if errors.As(err, &exit) {
		return exit.Code()
	}
	return -1
}

var challengePattern = regexp.MustCompile(`solve: (\d+) \+ (\d+) = \?`)

// answerPrompt plays the operator on the terminal's master side.
func answerPrompt(t *testing.T, terminal io.ReadWriter, choice string) {
	t.Helper()
	reader := bufio.NewReader(terminal)
	var seen strings.Builder
	readUntil := func(marker string) {
		for !strings.Contains(seen.String(), marker) {
			b, err := reader.ReadByte()
			if err != nil {
				t.Errorf("terminal closed before %q: %v (saw %q)", marker, err, seen.String())
				return
			}
			seen.WriteByte(b)
		}
	}
	readUntil("= ?")
	match := challengePattern.FindStringSubmatch(seen.String())
	if match == nil {
		t.Errorf("no challenge in %q", seen.String())
		return
	}
	var a, b int
	_, _ = fmt.Sscan(match[1], &a)
	_, _ = fmt.Sscan(match[2], &b)
	_, _ = fmt.Fprintf(terminal, "%d\n", a+b)
	readUntil("Approve?")
	_, _ = fmt.Fprintf(terminal, "%s\n", choice)
}

func TestDraftApprovePublicationAsksOnTerminal(t *testing.T) {
	for choice, want := range map[string]int{"yes": 0, "no": draftPublicationDeniedCode} {
		t.Run(choice, func(t *testing.T) {
			master, slave, err := pty.Open()
			if err != nil {
				t.Skipf("no pty: %v", err)
			}
			defer master.Close()
			defer slave.Close()
			go answerPrompt(t, master, choice)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err = runDraftApprovePublication(
				ctx, testDraftPublication(), slave.Name(), noEnv, 10*time.Second,
			)
			if got := exitCode(err); got != want {
				t.Fatalf("exit code = %d (%v), want %d", got, err, want)
			}
		})
	}
}

func TestDraftApprovePublicationNeedsTerminal(t *testing.T) {
	notTerminal := filepath.Join(t.TempDir(), "not-a-tty")
	if err := os.WriteFile(notTerminal, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":      filepath.Join(t.TempDir(), "missing"),
		"regular file": notTerminal,
	} {
		t.Run(name, func(t *testing.T) {
			err := runDraftApprovePublication(
				context.Background(), testDraftPublication(), path, noEnv, time.Second,
			)
			if got := exitCode(err); got != 1 {
				t.Fatalf("exit code = %d (%v), want 1", got, err)
			}
		})
	}
}

func TestDraftApprovePublicationFlags(t *testing.T) {
	flags := newDraftApprovePublicationCmd().Flags()
	for _, name := range []string{"forge-repository", "base-branch", "push-destination"} {
		if flags.Lookup(name) == nil {
			t.Errorf("missing flag --%s", name)
		}
	}
}

func TestDraftApprovePublicationRefusedInsideSession(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	defer master.Close()
	defer slave.Close()
	for _, key := range []string{"AGENTSH_IN_SESSION", "AGENTSH_CHILD_CAPABILITY"} {
		getenv := func(name string) string {
			if name == key {
				return "1"
			}
			return ""
		}
		err := runDraftApprovePublication(
			context.Background(), testDraftPublication(), slave.Name(), getenv, time.Second,
		)
		if got := exitCode(err); got != 1 {
			t.Fatalf("%s: exit code = %d (%v), want 1", key, got, err)
		}
	}
}
