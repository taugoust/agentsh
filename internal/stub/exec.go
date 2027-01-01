package stub

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// SendExec tells the stub what to exec.
func SendExec(w io.Writer, req ExecRequest) error {
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	_, err = w.Write(MakeFrame(MsgExec, payload))
	return err
}

// ReadExec reads the stub's ExecRequest.
func ReadExec(r io.Reader) (ExecRequest, error) {
	var req ExecRequest
	msgType, payload, err := ReadFrame(r)
	if err != nil {
		return req, fmt.Errorf("read exec request: %w", err)
	}
	if msgType != MsgExec {
		return req, fmt.Errorf("expected exec request (0x%02x), got 0x%02x", MsgExec, msgType)
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		return req, fmt.Errorf("decode exec request: %w", err)
	}
	if req.Path == "" || len(req.Argv) == 0 {
		return req, fmt.Errorf("exec request without a program")
	}
	return req, nil
}

// Environ applies req's overrides to env.
func (req ExecRequest) Environ(env []string) []string {
	if len(req.Env) == 0 {
		return env
	}
	out := make([]string, 0, len(env)+len(req.Env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if _, ok := req.Env[name]; !ok {
			out = append(out, kv)
		}
	}
	for name, value := range req.Env {
		out = append(out, name+"="+value)
	}
	return out
}

// Exec replaces the current process with req. It returns only on failure.
func Exec(req ExecRequest) error {
	env := req.Environ(os.Environ())
	path := req.Path
	if !strings.Contains(path, "/") {
		for _, kv := range env {
			if value, ok := strings.CutPrefix(kv, "PATH="); ok {
				_ = os.Setenv("PATH", value)
			}
		}
		found, err := exec.LookPath(path)
		if err != nil {
			return err
		}
		path = found
	}
	return syscall.Exec(path, req.Argv, env)
}
