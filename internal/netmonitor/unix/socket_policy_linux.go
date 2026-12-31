//go:build linux

package unix

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

// unresolvedUnixSocketRule names denials of socket addresses that could not
// be resolved for the calling process.
const unresolvedUnixSocketRule = "unix-socket-unresolved"

// defaultDenyUnixRule is the rule policy.CheckUnixSocket reports when no
// unix_socket_rules entry matched.
const defaultDenyUnixRule = "default-deny-unix"

// unixSocketVerdict is the answer to one trapped socket syscall.
type unixSocketVerdict struct {
	Decision policy.Decision
	// Errno is returned to the process when the call is denied.
	Errno unix.Errno
	// Audit is false for denials that only replace the kernel's own error,
	// such as connecting to a path that does not exist.
	Audit bool
}

func (v unixSocketVerdict) Allowed() bool {
	return v.Decision.EffectiveDecision == types.DecisionAllow
}

// evaluateUnixSocket checks a socket address of process pid against the
// policy. A pathname address must be allowed both as typed and after its
// symlinks are resolved in the process's own root and working directory.
// Otherwise a symlink named like an allowed socket, for example in /tmp,
// could lead to any socket the process can reach. An address that cannot be
// resolved is denied.
//
// One exception keeps policies that name system aliases working, such as
// /var/run/docker.sock where /var/run links to /run. When no rule matches
// the resolved path, the typed path decides if it is absolute and clean
// and every symlink on the way is owned by root. The process cannot create
// such links because its files belong to its own user.
//
// The check runs before the kernel performs the syscall and the handler
// then lets the syscall continue. That is racy: another thread can rewrite
// the address after the check, or the process can swap a symlink. Closing
// the race would mean performing connect in the supervisor and installing
// the socket with SECCOMP_IOCTL_NOTIF_ADDFD. The peer would then see the
// supervisor's credentials instead of the process's, which breaks peer
// checks such as the approval UI's, and options set on the original socket
// would be lost. So the race stays. The supervisor sockets do not rely on
// this check: the command jail hides every agentsh state dir and the
// supervisors refuse peers that run inside a command jail.
func evaluateUnixSocket(
	pol *policy.Engine,
	pid int,
	path string,
	abstract bool,
	op string,
) unixSocketVerdict {
	return evaluateUnixSocketOwned(pol, pid, path, abstract, op, nil)
}

// evaluateUnixSocketOwned is evaluateUnixSocket for a command whose jail
// binds the session's own temporary directory at the roots in own. A
// pathname socket that no rule names is allowed when it lies in one of them,
// so a command can bind and reach the sockets the session itself created
// there, such as a tmux -S /tmp/x.sock server. See ownSessionSocket.
func evaluateUnixSocketOwned(
	pol *policy.Engine,
	pid int,
	path string,
	abstract bool,
	op string,
	own []OwnSocketRoot,
) unixSocketVerdict {
	if abstract || (op != "connect" && op != "sendto" && op != "bind") {
		return unixSocketVerdictFor(pol.CheckUnixSocketTarget(path, nil, nil, op))
	}
	resolved, resolveErr := resolveUnixSocketPath(pid, path, op == "bind")
	typed := pol.CheckUnixSocketTarget(path, resolved.Target, nil, op)
	if typed.EffectiveDecision != types.DecisionAllow {
		if typed.Rule == defaultDenyUnixRule && len(own) > 0 {
			if v, ok := ownSessionSocketVerdict(pol, path, op, resolved, resolveErr, own); ok {
				return v
			}
		}
		return unixSocketVerdictFor(typed)
	}
	if errors.Is(resolveErr, errSocketPathTypedOnly) {
		// A relative path of a non-dumpable process outside any command jail.
		// See resolveUnixSocketPath.
		return unixSocketVerdictFor(typed)
	}
	if resolveErr != nil {
		return unresolvedUnixSocketVerdict(path, resolveErr)
	}
	if resolved.Path == path {
		return unixSocketVerdictFor(typed)
	}
	target := pol.CheckUnixSocket(resolved.Path, op)
	if target.EffectiveDecision == types.DecisionAllow {
		return unixSocketVerdictFor(target)
	}
	if target.Rule == defaultDenyUnixRule && trustedSocketAlias(pid, path, resolved.Links) {
		return unixSocketVerdictFor(typed)
	}
	target.Message = strings.TrimSpace(target.Message + " (" + path + " resolves to " +
		resolved.Path + ")")
	return unixSocketVerdictFor(target)
}

// OwnSocketRoot is a directory of a command jail that holds only the
// session's own files: Path as the command sees it, bound from Source as
// the supervisor sees it. A strict jail binds the session's temporary
// directory at /tmp and /var/tmp and keeps it at its own path too.
type OwnSocketRoot struct {
	Path   string
	Source string
}

// ownSessionSocketRule names allows of sockets in the session's own
// temporary directory.
const ownSessionSocketRule = "session-own-socket"

// ownSessionSocketVerdict decides a socket address that no rule names and
// that may lie in one of the session's own directories. ok is false when
// the address is not there, and the default deny stands.
//
// The resolved address must be in an own root, and the file the process
// reaches must be the very file at the same place below the root's source,
// as the supervisor sees it: the socket itself for connect and sendto, its
// directory for bind. Only the session's commands can create files in its
// temporary directory. A socket the jail binds back into /tmp, such as the
// approval UI's or an ssh agent's, is a mount over a placeholder there, so
// it is a different file and stays refused. So does anything the process
// reaches through a symlink or a mount of its own. Rules that name a path
// still decide it, since only the default deny is lifted. A connect to a
// missing socket gets ENOENT as from the kernel, so a client such as tmux
// goes on to start its server.
func ownSessionSocketVerdict(
	pol *policy.Engine,
	path string,
	op string,
	resolved unixSocketPath,
	resolveErr error,
	own []OwnSocketRoot,
) (unixSocketVerdict, bool) {
	if resolveErr != nil {
		if op == "bind" || !errors.Is(resolveErr, os.ErrNotExist) ||
			!filepath.IsAbs(path) || filepath.Clean(path) != path {
			return unixSocketVerdict{}, false
		}
		if _, ok := ownRootSource(path, own); !ok {
			return unixSocketVerdict{}, false
		}
		return unresolvedUnixSocketVerdict(path, resolveErr), true
	}
	if resolved.Path != path &&
		pol.CheckUnixSocket(resolved.Path, op).Rule != defaultDenyUnixRule {
		return unixSocketVerdict{}, false
	}
	if !ownSessionSocket(resolved, op == "bind", own) {
		return unixSocketVerdict{}, false
	}
	return unixSocketVerdict{
		Decision: policy.Decision{
			PolicyDecision:    types.DecisionAllow,
			EffectiveDecision: types.DecisionAllow,
			Rule:              ownSessionSocketRule,
		},
	}, true
}

// ownSessionSocket reports whether resolved names a socket, or for bind a
// directory, that is the same file as its place below an own root's source.
func ownSessionSocket(resolved unixSocketPath, bind bool, own []OwnSocketRoot) bool {
	processView := resolved.Target
	supervisorPath := resolved.Path
	if bind {
		processView = resolved.Dir
		supervisorPath = filepath.Dir(resolved.Path)
	}
	if processView == nil {
		return false
	}
	if !bind && processView.Mode()&os.ModeSocket == 0 {
		return false
	}
	for _, root := range own {
		source, ok := ownRootSource(supervisorPath, []OwnSocketRoot{root})
		if !ok {
			continue
		}
		info, err := os.Lstat(source)
		if err == nil && info.Mode()&os.ModeSymlink == 0 && os.SameFile(info, processView) {
			return true
		}
	}
	return false
}

// ownRootSource maps path, as the command sees it, to its place below the
// source of the first own root that contains it.
func ownRootSource(path string, own []OwnSocketRoot) (string, bool) {
	for _, root := range own {
		if !filepath.IsAbs(root.Path) || !filepath.IsAbs(root.Source) {
			continue
		}
		rel, err := filepath.Rel(root.Path, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return filepath.Join(root.Source, rel), true
	}
	return "", false
}

func unixSocketVerdictFor(dec policy.Decision) unixSocketVerdict {
	return unixSocketVerdict{Decision: dec, Errno: unix.EACCES, Audit: true}
}

// unresolvedUnixSocketVerdict denies an address that could not be resolved.
// The process gets the errno the kernel would most likely have returned.
// A missing path is not audited because the kernel would fail it anyway.
func unresolvedUnixSocketVerdict(path string, err error) unixSocketVerdict {
	errno := unix.EACCES
	var e unix.Errno
	switch {
	case errors.Is(err, errSocketPathLoop):
		errno = unix.ELOOP
	case errors.As(err, &e) && (e == unix.ENOENT || e == unix.ENOTDIR ||
		e == unix.ELOOP || e == unix.ENAMETOOLONG || e == unix.EINVAL):
		errno = e
	case errors.Is(err, os.ErrNotExist):
		errno = unix.ENOENT
	}
	return unixSocketVerdict{
		Decision: policy.Decision{
			PolicyDecision:    types.DecisionDeny,
			EffectiveDecision: types.DecisionDeny,
			Rule:              unresolvedUnixSocketRule,
			Message:           "cannot resolve socket path " + path + ": " + err.Error(),
		},
		Errno: errno,
		Audit: errno != unix.ENOENT && errno != unix.ENOTDIR,
	}
}

// trustedSocketAlias reports whether a typed path may stand for its resolved
// target. It must be absolute and clean, so ".." cannot walk out of a
// directory a rule allows, and every followed symlink must be owned by root
// as this process sees it. The overflow uid does not count: any unmapped
// owner shows as that uid, not only root. Links owned by the process's own
// uids never count, so a process that runs as root gets no aliases at all.
func trustedSocketAlias(pid int, path string, links []uint32) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	own, err := processUIDs(pid)
	if err != nil {
		return false
	}
	for _, owner := range links {
		if owner != 0 {
			return false
		}
		if _, mine := own[owner]; mine {
			return false
		}
	}
	return true
}

// processUIDs returns the real, effective, saved and filesystem uids of pid
// as this process sees them.
func processUIDs(pid int) (map[uint32]struct{}, error) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		uids := make(map[uint32]struct{}, 4)
		for _, field := range strings.Fields(rest) {
			uid, err := strconv.ParseUint(field, 10, 32)
			if err != nil {
				return nil, err
			}
			uids[uint32(uid)] = struct{}{}
		}
		if len(uids) > 0 {
			return uids, nil
		}
	}
	return nil, errors.New("no Uid entry")
}
