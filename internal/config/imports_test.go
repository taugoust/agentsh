package config

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Config is imported by nearly every package. Pulling in nethelper drags the
// embedded eBPF objects from netmonitor/ebpf into all of them, which breaks
// builds and tests that do not generate those objects first.
func TestConfigDoesNotDependOnEBPF(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go tool not available: %v", err)
	}

	const module = "github.com/agentsh/agentsh/internal/"
	forbidden := []string{module + "nethelper", module + "netmonitor/ebpf"}

	for _, cgo := range []string{"0", "1"} {
		cmd := exec.Command(goBin, "list", "-deps", "-f", "{{.ImportPath}}", ".")
		cmd.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED="+cgo)
		out, err := cmd.Output()
		if err != nil {
			var stderr string
			if exitErr, ok := err.(*exec.ExitError); ok {
				stderr = string(exitErr.Stderr)
			}
			t.Fatalf("go list -deps (CGO_ENABLED=%s): %v\n%s", cgo, err, stderr)
		}
		for _, dep := range strings.Fields(string(out)) {
			for _, bad := range forbidden {
				if dep == bad || strings.HasPrefix(dep, bad+"/") {
					t.Errorf("config depends on %s (CGO_ENABLED=%s)", dep, cgo)
				}
			}
		}
	}
}
