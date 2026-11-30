package policy

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/agentsh/agentsh/pkg/types"
)

// UnixSocketGuard denies connecting to protected Unix sockets whatever the
// policy's unix_socket_rules say. The session nix-daemon uses it to keep
// commands off the host daemon and the other sessions' daemons.
type UnixSocketGuard struct {
	// Rule names the decision in audit events.
	Rule string
	// Allow lists exact paths that DenyPrefixes do not cover. They still go
	// through the policy rules.
	Allow []string
	// DenyPaths are exact socket paths.
	DenyPaths []string
	// DenyPrefixes are directories whose sockets are denied.
	DenyPrefixes []string
	// DenyGlobs name protected socket files. A socket that is the same file as
	// one of them, or as a DenyPaths entry, is denied under any name, which
	// covers hard links.
	DenyGlobs []string
}

// sameFileAsProtected reports whether target is one of the protected
// sockets, under whatever name, hard link or bind mount it was reached.
func (g *UnixSocketGuard) sameFileAsProtected(target os.FileInfo) bool {
	if g == nil || target == nil || target.Mode()&os.ModeSocket == 0 {
		return false
	}
	protected := append([]string(nil), g.DenyPaths...)
	for _, pattern := range g.DenyGlobs {
		matches, _ := filepath.Glob(pattern)
		protected = append(protected, matches...)
	}
	for _, candidate := range protected {
		if g.allowed(candidate) {
			continue
		}
		if other, err := os.Stat(candidate); err == nil && os.SameFile(target, other) {
			return true
		}
	}
	return false
}

func (g *UnixSocketGuard) allowed(path string) bool {
	for _, allow := range g.Allow {
		if filepath.Clean(path) == filepath.Clean(allow) {
			return true
		}
	}
	return false
}

func (g *UnixSocketGuard) denies(path string) bool {
	if g == nil || !filepath.IsAbs(path) {
		return false
	}
	path = filepath.Clean(path)
	for _, deny := range g.DenyPaths {
		if path == filepath.Clean(deny) {
			return true
		}
	}
	if g.allowed(path) {
		return false
	}
	for _, prefix := range g.DenyPrefixes {
		prefix = filepath.Clean(prefix)
		if path == prefix || strings.HasPrefix(path, prefix+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// SetUnixSocketGuard installs guard. Call it before the engine is shared.
func (e *Engine) SetUnixSocketGuard(guard *UnixSocketGuard) {
	if e != nil {
		e.unixGuard = guard
	}
}

// HasUnixSocketGuard reports whether CheckUnixSocketTarget needs the
// resolved socket target.
func (e *Engine) HasUnixSocketGuard() bool {
	return e != nil && e.unixGuard != nil
}

// CheckUnixSocketTarget is CheckUnixSocket for a socket address the caller
// also resolved to the file it names for the calling process. With a guard,
// the raw path and the resolved file are checked against the protected
// sockets before the rules. A resolution error fails closed. Rules match the
// raw path as before.
func (e *Engine) CheckUnixSocketTarget(
	path string,
	target os.FileInfo,
	resolveErr error,
	operation string,
) Decision {
	op := strings.ToLower(strings.TrimSpace(operation))
	if e.unixGuard != nil && (op == "connect" || op == "sendto") {
		if resolveErr != nil || e.unixGuard.denies(path) ||
			e.unixGuard.sameFileAsProtected(target) {
			return e.wrapDecision(
				string(types.DecisionDeny),
				e.unixGuard.Rule,
				"connecting to this Nix daemon socket is not allowed in this session",
				nil,
			)
		}
	}
	return e.CheckUnixSocket(path, operation)
}
