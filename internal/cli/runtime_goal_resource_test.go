package cli

import "testing"

func TestRuntimeGoalResourceCommandsRegistered(t *testing.T) {
	root := NewRoot("test")
	command, _, err := root.Find([]string{"runtime", "goal-resource"})
	if err != nil {
		t.Fatal(err)
	}
	if command == nil || command.Name() != "goal-resource" {
		t.Fatalf("command = %#v", command)
	}
	seen := map[string]bool{}
	for _, child := range command.Commands() {
		seen[child.Name()] = true
	}
	for _, name := range []string{"init", "reserve", "reserve-run", "inspect", "probe", "report"} {
		if !seen[name] {
			t.Errorf("runtime goal-resource %s is not registered", name)
		}
	}
	for _, test := range []struct {
		command string
		flags   []string
	}{
		{"init", []string{"record", "manifest", "launcher", "session-id", "prior-record"}},
		{"reserve", []string{"record", "session-id", "kind", "resource-json"}},
		{"reserve-run", []string{"record", "session-id", "kind", "resource-json"}},
		{"inspect", []string{"record", "session-id", "json"}},
		{"probe", []string{"record", "session-id", "json"}},
		{"report", []string{"record", "session-id", "json"}},
	} {
		child, _, err := command.Find([]string{test.command})
		if err != nil {
			t.Fatal(err)
		}
		for _, flag := range test.flags {
			if child.Flags().Lookup(flag) == nil {
				t.Errorf("goal-resource %s lacks --%s", test.command, flag)
			}
		}
	}
}
