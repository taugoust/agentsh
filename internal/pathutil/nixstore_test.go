package pathutil

import "testing"

func TestNixStorePath(t *testing.T) {
	const hash = "0123456789abcdfghijklmnpqrsvwxyz"
	const store = "/nix/store/" + hash + "-pytest-8.3.5"
	tests := []struct {
		name string
		path string
		want string
		ok   bool
	}{
		{name: "binary", path: store + "/bin/pytest", want: store, ok: true},
		{name: "hidden wrapped", path: store + "/bin/.pytest-wrapped", want: store, ok: true},
		{name: "unclean", path: store + "//bin/./pytest", want: store, ok: true},
		{name: "store path itself", path: store},
		{name: "store path trailing slash", path: store + "/"},
		{name: "store dir", path: "/nix/store"},
		{name: "short hash", path: "/nix/store/abc-sqlite/bin/sqlite3"},
		{name: "uppercase hash", path: "/nix/store/0123456789ABCDFGHIJKLMNPQRSVWXYZ-x/bin/x"},
		{name: "missing name", path: "/nix/store/" + hash + "-/bin/x"},
		{name: "no dash", path: "/nix/store/" + hash + "x/bin/x"},
		{name: "outside store", path: "/usr/bin/python3"},
		{name: "dotdot escape", path: store + "/../../../usr/bin/env"},
		{name: "relative", path: "nix/store/" + hash + "-x/bin/x"},
		{name: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := NixStorePath(tt.path)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("NixStorePath(%q) = %q, %v; want %q, %v", tt.path, got, ok, tt.want, tt.ok)
			}
		})
	}
}
