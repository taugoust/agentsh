package api

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/session"
)

// Limits for the origin attached to approval requests. Ancestry stops after
// approvalOriginMaxDepth processes and argument lists are cut to keep requests
// small.
const (
	approvalOriginMaxDepth     = 8
	approvalOriginMaxArgs      = 32
	approvalOriginMaxArgBytes  = 256
	approvalOriginMaxArgsBytes = 2048
	approvalOriginTruncated    = "..."
)

const defaultOriginProcRoot = "/proc"

// commandOrigin is what AgentSH knows about a running command when one of its
// processes triggers an approval.
type commandOrigin struct {
	sessionID string
	commandID string
	command   string
	args      []string
	cwd       string
	actor     map[string]any
	laneID    string
	sensitive bool
	// processPID returns the command's root process once it has started.
	processPID func() int
}

type commandOriginKey struct {
	sessionID string
	commandID string
}

// commandOriginRegistry maps running commands to their origin. The zero value
// is ready to use.
type commandOriginRegistry struct {
	mu      sync.Mutex
	entries map[commandOriginKey]*commandOrigin
	// procRoot is the procfs mount read for process ancestry. Tests point it
	// at a fake tree.
	procRoot string
}

func (r *commandOriginRegistry) proc() string {
	if r == nil || r.procRoot == "" {
		return defaultOriginProcRoot
	}
	return r.procRoot
}

func (r *commandOriginRegistry) add(entry commandOrigin) func() {
	if r == nil || entry.sessionID == "" || entry.commandID == "" {
		return func() {}
	}
	entry.args = slices.Clone(entry.args)
	entry.actor = maps.Clone(entry.actor)
	key := commandOriginKey{sessionID: entry.sessionID, commandID: entry.commandID}
	stored := &entry
	r.mu.Lock()
	if r.entries == nil {
		r.entries = make(map[commandOriginKey]*commandOrigin)
	}
	r.entries[key] = stored
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if r.entries[key] == stored {
				delete(r.entries, key)
			}
			r.mu.Unlock()
		})
	}
}

func (r *commandOriginRegistry) get(sessionID, commandID string) *commandOrigin {
	if r == nil || sessionID == "" || commandID == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entries[commandOriginKey{sessionID: sessionID, commandID: commandID}]
}

// byProcess returns the command of sessionID whose root process is in pids.
// The first match in pids wins, so pass the triggering process first.
func (r *commandOriginRegistry) byProcess(sessionID string, pids []int) *commandOrigin {
	if r == nil || sessionID == "" || len(pids) == 0 {
		return nil
	}
	r.mu.Lock()
	candidates := make([]*commandOrigin, 0, len(r.entries))
	for key, entry := range r.entries {
		if key.sessionID == sessionID && entry.processPID != nil {
			candidates = append(candidates, entry)
		}
	}
	r.mu.Unlock()
	roots := make(map[int]*commandOrigin, len(candidates))
	for _, entry := range candidates {
		if pid := entry.processPID(); pid > 0 {
			roots[pid] = entry
		}
	}
	for _, pid := range pids {
		if entry, ok := roots[pid]; ok {
			return entry
		}
	}
	return nil
}

// trackCommandOrigin registers a command so approvals raised while it runs can
// report its origin. The returned function unregisters it.
func (a *App) trackCommandOrigin(entry commandOrigin) func() {
	if a == nil {
		return func() {}
	}
	return a.commandOrigins.add(entry)
}

// originWorkingDir resolves a request working directory for an approval
// origin. It returns "" when the directory is invalid.
func originWorkingDir(s *session.Session, reqWorkingDir string) string {
	if s == nil {
		return ""
	}
	dir, err := resolveWorkingDir(s, reqWorkingDir)
	if err != nil {
		return ""
	}
	return filepath.FromSlash(dir)
}

// toolOriginContext records a tool request's working directory for approvals
// raised while handling it.
func toolOriginContext(
	ctx context.Context,
	s *session.Session,
	reqCwd string,
) context.Context {
	return approvals.WithOrigin(ctx, approvals.Origin{Cwd: originWorkingDir(s, reqCwd)})
}

// resolveApprovalOrigin completes req.Origin from the command registry and
// procfs. It is installed as the approval manager's origin resolver.
func (a *App) resolveApprovalOrigin(_ context.Context, req *approvals.Request) {
	if a == nil || req == nil {
		return
	}
	origin := approvals.Origin{}
	if req.Origin != nil {
		origin = *req.Origin
	}

	procRoot := a.commandOrigins.proc()
	var chain []approvals.OriginProcess
	if origin.PID > 0 && len(origin.Processes) == 0 {
		chain = readProcessAncestry(procRoot, origin.PID, approvalOriginMaxDepth)
	}
	entry := a.commandOrigins.get(req.SessionID, req.CommandID)
	if entry == nil && len(chain) > 0 {
		pids := make([]int, 0, len(chain))
		for _, proc := range chain {
			pids = append(pids, proc.PID)
		}
		entry = a.commandOrigins.byProcess(req.SessionID, pids)
	}

	rootPID := 0
	if entry != nil {
		if entry.processPID != nil {
			rootPID = entry.processPID()
		}
		if origin.CommandID == "" {
			origin.CommandID = entry.commandID
		}
		if origin.Command == "" && len(origin.Args) == 0 {
			origin.Command = entry.command
			origin.Args = truncateOriginArgs(auditArgumentValues(entry.args, entry.sensitive))
		}
		if origin.Actor == nil {
			origin.Actor = maps.Clone(entry.actor)
		}
		if entry.laneID != "" {
			origin.SubagentID = entry.laneID
		}
	}
	if len(origin.Processes) == 0 {
		if len(chain) == 0 && rootPID > 0 {
			chain = readProcessAncestry(procRoot, rootPID, 1)
		}
		origin.Processes = trimAncestryAtRoot(chain, rootPID)
	}
	if entry != nil && entry.sensitive {
		for i := range origin.Processes {
			origin.Processes[i].Args = auditArgumentValues(origin.Processes[i].Args, true)
		}
	}
	if origin.Cwd == "" && origin.PID > 0 {
		origin.Cwd = readProcessCwd(procRoot, origin.PID)
	}
	if origin.Cwd == "" && entry != nil {
		origin.Cwd = entry.cwd
	}
	req.Origin = &origin
}

// trimAncestryAtRoot drops the ancestors of the command's root process. They
// belong to AgentSH, not to the agent.
func trimAncestryAtRoot(chain []approvals.OriginProcess, rootPID int) []approvals.OriginProcess {
	if rootPID <= 0 {
		return chain
	}
	for i, proc := range chain {
		if proc.PID == rootPID {
			return chain[:i+1]
		}
	}
	return chain
}

// readProcessAncestry returns pid and up to maxDepth-1 of its ancestors. It
// stops before the AgentSH process itself and before init.
func readProcessAncestry(procRoot string, pid, maxDepth int) []approvals.OriginProcess {
	self := os.Getpid()
	var out []approvals.OriginProcess
	seen := make(map[int]struct{}, maxDepth)
	for pid > 1 && pid != self && len(out) < maxDepth {
		if _, dup := seen[pid]; dup {
			break
		}
		seen[pid] = struct{}{}
		proc, ok := readOriginProcess(procRoot, pid)
		if !ok {
			break
		}
		out = append(out, proc)
		pid = proc.PPID
	}
	return out
}

func readOriginProcess(procRoot string, pid int) (approvals.OriginProcess, bool) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return approvals.OriginProcess{}, false
	}
	comm, ppid, ok := parseProcStat(stat)
	if !ok {
		return approvals.OriginProcess{}, false
	}
	proc := approvals.OriginProcess{PID: pid, PPID: ppid, Comm: comm}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		proc.Exe = exe
	}
	if cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		proc.Args = truncateOriginArgs(splitCmdline(cmdline))
	}
	return proc, true
}

// parseProcStat extracts comm and ppid from /proc/<pid>/stat. comm may hold
// spaces and parentheses, so it ends at the last ')'.
func parseProcStat(stat []byte) (string, int, bool) {
	open := bytes.IndexByte(stat, '(')
	end := bytes.LastIndexByte(stat, ')')
	if open < 0 || end < open {
		return "", 0, false
	}
	comm := string(stat[open+1 : end])
	rest := strings.Fields(string(stat[end+1:]))
	if len(rest) < 2 {
		return "", 0, false
	}
	ppid, err := strconv.Atoi(rest[1])
	if err != nil {
		return "", 0, false
	}
	return comm, ppid, true
}

func splitCmdline(cmdline []byte) []string {
	cmdline = bytes.TrimRight(cmdline, "\x00")
	if len(cmdline) == 0 {
		return nil
	}
	parts := bytes.Split(cmdline, []byte{0})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, string(part))
	}
	return out
}

func readProcessCwd(procRoot string, pid int) string {
	cwd, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "cwd"))
	if err != nil {
		return ""
	}
	return cwd
}

// truncateOriginArgs bounds the number and size of arguments. A trailing
// "..." marks a cut list or argument.
func truncateOriginArgs(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(args), approvalOriginMaxArgs+1))
	total := 0
	for i, arg := range args {
		if i >= approvalOriginMaxArgs || total >= approvalOriginMaxArgsBytes {
			out = append(out, approvalOriginTruncated)
			break
		}
		limit := min(approvalOriginMaxArgBytes, approvalOriginMaxArgsBytes-total)
		if len(arg) > limit {
			arg = cutUTF8(arg, limit) + approvalOriginTruncated
		}
		total += len(arg)
		out = append(out, arg)
	}
	return out
}

func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
