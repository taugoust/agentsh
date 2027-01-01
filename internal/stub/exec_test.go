package stub

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestExecRequestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	req := ExecRequest{Path: "/bin/relay", Argv: []string{"/bin/relay", "-u", "root", "id"}}
	require.NoError(t, SendExec(&buf, req))
	got, err := ReadExec(&buf)
	require.NoError(t, err)
	require.Equal(t, req, got)
}

func TestReadExecRejectsOtherFrames(t *testing.T) {
	_, err := ReadExec(bytes.NewReader(MakeFrame(0x01, nil)))
	require.Error(t, err)
	_, err = ReadExec(bytes.NewReader(MakeFrame(MsgExec, []byte(`{"path":""}`))))
	require.Error(t, err)
}

func TestExecRequestEnviron(t *testing.T) {
	req := ExecRequest{Env: map[string]string{"A": "new", "C": "3"}}
	env := req.Environ([]string{"A=old", "B=2"})
	slices.Sort(env)
	require.Equal(t, []string{"A=new", "B=2", "C=3"}, env)
	require.Equal(t, []string{"A=old"}, ExecRequest{}.Environ([]string{"A=old"}))
}

// The helper process reads a request from stdin and execs it, like agentsh-stub.
func TestExecHelperProcess(t *testing.T) {
	if os.Getenv("AGENTSH_STUB_EXEC_HELPER") != "1" {
		return
	}
	req, err := ReadExec(os.Stdin)
	if err == nil {
		err = Exec(req)
	}
	os.Stderr.WriteString(err.Error())
	os.Exit(99)
}

func TestExecReplacesProcessInPlace(t *testing.T) {
	var frame bytes.Buffer
	require.NoError(t, SendExec(&frame, ExecRequest{
		Path: "sh",
		Argv: []string{"sh", "-c", `printf '%s %s %s' "$(pwd -P)" "$KEPT" "$SET"; exit 7`},
		Env:  map[string]string{"SET": "set"},
	}))
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecHelperProcess$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "AGENTSH_STUB_EXEC_HELPER=1", "KEPT=kept")
	cmd.Stdin = &frame
	out, err := cmd.Output()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	require.Equal(t, 7, exit.ExitCode())
	require.Equal(t, dir+" kept set", string(out))
}

func TestRedirectRequestKeepsArguments(t *testing.T) {
	argv := []string{"sudo", "-u", "root", "id"}
	req := RedirectRequest("/run/wrappers/bin/sudo", argv, &types.RedirectInfo{
		Command:     "/nix/store/x-relay/bin/sudo",
		Args:        []string{"--first"},
		ArgsAppend:  []string{"--last"},
		Environment: map[string]string{"A": "1"},
	})
	require.Equal(t, ExecRequest{
		Path: "/nix/store/x-relay/bin/sudo",
		Argv: []string{"/nix/store/x-relay/bin/sudo", "--first", "-u", "root", "id", "--last"},
		Env:  map[string]string{"A": "1"},
	}, req)
	require.Equal(t, ExecRequest{Path: "/run/wrappers/bin/sudo", Argv: argv},
		RedirectRequest("/run/wrappers/bin/sudo", argv, nil))
}
