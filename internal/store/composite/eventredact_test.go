package composite

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
)

type recordingEventStore struct {
	fakeEventStore
	stored []types.Event
}

func (r *recordingEventStore) AppendEvent(ctx context.Context, ev types.Event) error {
	r.stored = append(r.stored, ev)
	return nil
}

// Fake credentials only. They match the token formats and the header shape
// that eventredact masks.
func TestAppendEventMasksCredentialsInStoredEventOnly(t *testing.T) {
	const (
		ghToken     = "ghp_FAKEFAKEFAKEFAKEFAKEFAKE"
		patToken    = "github_pat_FAKEFAKEFAKEFAKEFAKE"
		glToken     = "glpat-FAKEFAKEFAKEFAKEFAKE"
		skToken     = "sk-FAKEFAKEFAKEFAKEFAKE"
		basicCred   = "QUJDOkZBS0VGQUtF"
		extraHeader = "http.extraheader=AUTHORIZATION: basic " + basicCred
	)
	secrets := []string{ghToken, patToken, glToken, skToken, basicCred}

	sink := &recordingEventStore{}
	s := New(sink, nil)
	ev := types.Event{
		ID:   "evt-1",
		Type: "execve",
		Argv: []string{"git", "-c", extraHeader, "push", "https://x/" + ghToken, glToken, skToken},
		Fields: map[string]any{
			"command": "git -c \"" + extraHeader + "\" push",
			"args":    []string{"-c", extraHeader},
			"target":  patToken,
		},
	}

	if err := s.AppendEvent(context.Background(), ev); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	if len(sink.stored) != 1 {
		t.Fatalf("stored %d events, want 1", len(sink.stored))
	}

	got := sink.stored[0]
	stored := fmt.Sprint(got.Argv, got.Fields)
	for _, secret := range secrets {
		if strings.Contains(stored, secret) {
			t.Errorf("stored event still contains %q: %s", secret, stored)
		}
	}
	if !strings.Contains(stored, "[REDACTED]") {
		t.Errorf("stored event has no redaction marker: %s", stored)
	}
	if got.Argv[0] != "git" || got.Argv[3] != "push" {
		t.Errorf("non-secret argv changed: %q", got.Argv)
	}

	// The caller's event is untouched, so policy matching still sees raw args.
	if ev.Argv[2] != extraHeader || ev.Argv[4] != "https://x/"+ghToken {
		t.Errorf("caller argv was mutated: %q", ev.Argv)
	}
	if ev.Fields["target"] != patToken {
		t.Errorf("caller fields were mutated: %v", ev.Fields["target"])
	}
}
