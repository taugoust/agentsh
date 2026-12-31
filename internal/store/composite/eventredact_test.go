package composite

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/eventredact"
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

// Fake credentials only, one case per masked form.
func TestEventMasksEachCredentialForm(t *testing.T) {
	cases := []struct {
		name   string
		argv   []string
		secret string
	}{
		{
			"negotiate header",
			[]string{"curl", "-H", "Authorization: Negotiate FAKEFAKEnego"},
			"FAKEFAKEnego",
		},
		{
			"digest header",
			[]string{"curl", "-H", "Authorization: Digest username=FAKEUSER, response=FAKEDIGEST"},
			"FAKEDIGEST",
		},
		{
			"url userinfo",
			[]string{"git", "clone", "https://alice:FAKEURLPASS@example.test/repo"},
			"FAKEURLPASS",
		},
		{
			"curl -u",
			[]string{"curl", "-u", "alice:FAKEBASICPASS", "https://example.test"},
			"FAKEBASICPASS",
		},
		{
			"curl --user=",
			[]string{"curl", "--user=alice:FAKEEQPASS", "https://example.test"},
			"FAKEEQPASS",
		},
		{
			"curl -u attached",
			[]string{"curl", "-ualice:FAKEATTACHPASS", "https://example.test"},
			"FAKEATTACHPASS",
		},
		{
			"curl --user split",
			[]string{"curl", "--user", "alice:FAKESPLITPASS", "https://example.test"},
			"FAKESPLITPASS",
		},
		{
			"curl bundled -sku split",
			[]string{"curl", "-sku", "alice:FAKEBUNDLEPASS", "https://example.test"},
			"FAKEBUNDLEPASS",
		},
		{
			"curl bundled -sku attached",
			[]string{"curl", "-skualice:FAKEBUNDLEATTACH", "https://example.test"},
			"FAKEBUNDLEATTACH",
		},
		{
			"curl bundled -4u split",
			[]string{"curl", "-4u", "alice:FAKEDIGITPASS", "https://example.test"},
			"FAKEDIGITPASS",
		},
		{
			"curl bundled -4u attached",
			[]string{"curl", "-4ualice:FAKEDIGITATTACH", "https://example.test"},
			"FAKEDIGITATTACH",
		},
		{
			"curl bundled -#u split",
			[]string{"curl", "-#u", "alice:FAKEHASHPASS", "https://example.test"},
			"FAKEHASHPASS",
		},
		{
			"curl -u without a user",
			[]string{"curl", "-u", ":FAKEEMPTYUSER", "https://example.test"},
			"FAKEEMPTYUSER",
		},
		{"--password=", []string{"tool", "--password=FAKEFLAGPASS"}, "FAKEFLAGPASS"},
		{"slack bot token", []string{"notify", "xoxb-FAKE-FAKE-FAKEFAKEFAKE"}, "FAKE-FAKEFAKEFAKE"},
		{
			"aws access key",
			[]string{"aws", "--key", "AKIAFAKEFAKEFAKEFAKE"},
			"AKIAFAKEFAKEFAKEFAKE",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := eventredact.Event(
				types.Event{Argv: tc.argv, PayloadCommand: strings.Join(tc.argv, " ")},
			)
			if got := fmt.Sprint(ev.Argv, ev.PayloadCommand); strings.Contains(got, tc.secret) {
				t.Fatalf("masked event still has %q: %s", tc.secret, got)
			}
		})
	}

	// A quoted argument appears only in the command text.
	for _, payload := range []string{
		`curl -u "alice:FAKEQUOTEPASS" https://example.test`,
		`curl --user ':FAKEQUOTEPASS' https://example.test`,
		`curl -u alice:'FAKEQUOTEPASS' https://example.test`,
		`curl -u alice:"sec FAKEQUOTEPASS" https://example.test`,
		`curl -u "alice:pass FAKEQUOTEPASS" https://example.test`,
	} {
		got := eventredact.Event(types.Event{PayloadCommand: payload}).PayloadCommand
		if strings.Contains(got, "FAKEQUOTEPASS") {
			t.Fatalf("quoted credential kept: %s", got)
		}
	}

	// A -u whose argument is a file name is not a credential and stays as it is.
	plain := []string{"sort", "-u", "file.txt"}
	got := eventredact.Event(
		types.Event{Argv: plain, PayloadCommand: strings.Join(plain, " ")},
	)
	if !reflect.DeepEqual(got.Argv, plain) || got.PayloadCommand != "sort -u file.txt" {
		t.Fatalf("sort -u file.txt was masked: argv=%q payload=%q", got.Argv, got.PayloadCommand)
	}
}
