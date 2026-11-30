package approvals

import (
	"strings"
	"testing"
)

func TestNewCommandExecutableScope_NixStorePathScope(t *testing.T) {
	const (
		pytest = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-pytest-8.3.5"
		ruff   = "/nix/store/zyxwvsrqpnmlkjihgfdcba9876543210-ruff-0.6.0"
		rule   = "approve-unknown-nix-store-executables"
	)
	scope := func(t *testing.T, command, rule string) Scope {
		t.Helper()
		s, ok := NewCommandExecutableScope(command, rule)
		if !ok {
			t.Fatalf("NewCommandExecutableScope(%q, %q) returned !ok", command, rule)
		}
		return s
	}

	wrapper := scope(t, pytest+"/bin/pytest", rule)
	if !strings.HasPrefix(wrapper.Key, "command-store-path:") {
		t.Fatalf("store executable key = %q, want store path scope", wrapper.Key)
	}
	if wrapper.Label != "executables in "+pytest || wrapper.Path != pytest {
		t.Fatalf("label/path = %q/%q", wrapper.Label, wrapper.Path)
	}
	if wrapper.Kind != "command" || wrapper.Operation != "exec" || wrapper.Rule != rule {
		t.Fatalf("unexpected scope metadata: %+v", wrapper)
	}

	tests := []struct {
		name    string
		command string
		rule    string
		same    bool
	}{
		{name: "wrapped sibling", command: pytest + "/bin/.pytest-wrapped", rule: rule, same: true},
		{name: "libexec sibling", command: pytest + "/libexec/x/helper", rule: rule, same: true},
		{name: "unclean path", command: pytest + "/bin/../bin/pytest", rule: rule, same: true},
		{name: "different rule", command: pytest + "/bin/.pytest-wrapped", rule: "approve-other"},
		{name: "different store path", command: ruff + "/bin/ruff", rule: rule},
		{name: "store path itself", command: pytest, rule: rule},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scope(t, tt.command, tt.rule)
			if (got.Key == wrapper.Key) != tt.same {
				t.Fatalf("key %q vs %q, same=%v", got.Key, wrapper.Key, tt.same)
			}
		})
	}
}

func TestNewCommandExecutableScope_NonStoreUnchanged(t *testing.T) {
	tests := []string{
		"/usr/bin/python3",
		"sqlite3",
		"/nix/store/abc-sqlite-3.45/bin/sqlite3",
		"/nix/store/0123456789abcdfghijklmnpqrsvwxyz-pytest-8.3.5",
	}
	for _, command := range tests {
		t.Run(command, func(t *testing.T) {
			s, ok := NewCommandExecutableScope(command, "approve")
			if !ok {
				t.Fatal("NewCommandExecutableScope returned !ok")
			}
			if !strings.HasPrefix(s.Key, "command-executable:") {
				t.Fatalf("key = %q, want exact executable scope", s.Key)
			}
			if s.Label != command || s.Path != command {
				t.Fatalf("label/path = %q/%q, want %q", s.Label, s.Path, command)
			}
		})
	}
	a, _ := NewCommandExecutableScope("/usr/bin/python3", "approve")
	b, _ := NewCommandExecutableScope("/usr/bin/python3.12", "approve")
	if a.Key == b.Key {
		t.Fatal("non-store executables in one directory must not share a scope")
	}
}

func TestNewCommandInvocationScope_StorePathStaysExact(t *testing.T) {
	const store = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-pytest-8.3.5"
	a, _ := NewCommandInvocationScope(store+"/bin/pytest", []string{"-q"}, "approve")
	b, _ := NewCommandInvocationScope(store+"/bin/.pytest-wrapped", []string{"-q"}, "approve")
	if a.Key == b.Key || !strings.HasPrefix(a.Key, "command-invocation:") {
		t.Fatalf("invocation scopes must stay exact: %q %q", a.Key, b.Key)
	}
}
