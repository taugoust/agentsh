// agentsh-stub runs in place of a redirected execve, inside the tracee. It reads what to
// run from the socket the supervisor injected and execs it there, so the redirect target
// keeps the original command's jail, directory, environment, stdio and exit status.
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"syscall"

	"github.com/agentsh/agentsh/internal/stub"
)

// wellKnownStubFD is the socket a redirect injects. Under seccomp, stubExecFD holds this
// binary while it is exec'd through /proc/self/fd. Both are closed before the target runs.
const (
	wellKnownStubFD = 100
	stubExecFD      = 103
)

func main() {
	f := os.NewFile(wellKnownStubFD, "agentsh-stub-socket")
	req, err := stub.ReadExec(f)
	_ = f.Close()
	closeOwnExecFD()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentsh-stub: %v\n", err)
		os.Exit(126)
	}
	err = stub.Exec(req)
	fmt.Fprintf(os.Stderr, "agentsh-stub: exec %s: %v\n", req.Path, err)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
		os.Exit(127)
	}
	os.Exit(126)
}

// closeOwnExecFD closes stubExecFD if it holds this binary, and leaves the tracee's own fd
// there alone otherwise.
func closeOwnExecFD() {
	var fd, self syscall.Stat_t
	if syscall.Fstat(stubExecFD, &fd) != nil || syscall.Stat("/proc/self/exe", &self) != nil {
		return
	}
	if fd.Dev == self.Dev && fd.Ino == self.Ino {
		_ = syscall.Close(stubExecFD)
	}
}
