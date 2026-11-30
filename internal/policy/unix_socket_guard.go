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

// sameFileAsProtected reports whether path is a socket file that is also
// reachable as a protected path.
func (g *UnixSocketGuard) sameFileAsProtected(path string) bool {
	if g == nil || !filepath.IsAbs(path) {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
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
		if other, err := os.Stat(candidate); err == nil && os.SameFile(info, other) {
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

// HasUnixSocketGuard reports whether resolved paths are needed for
// CheckUnixSocketResolved.
func (e *Engine) HasUnixSocketGuard() bool {
	return e != nil && e.unixGuard != nil
}

// CheckUnixSocketResolved is CheckUnixSocket for a socket the caller also
// resolved to absolute paths (working directory, symlinks). The guard checks
// the raw and every resolved path. Rules match the raw path as before.
func (e *Engine) CheckUnixSocketResolved(
	path string,
	resolved []string,
	operation string,
) Decision {
	op := strings.ToLower(strings.TrimSpace(operation))
	if e.unixGuard != nil && (op == "connect" || op == "sendto") {
		for _, candidate := range append([]string{path}, resolved...) {
			if e.unixGuard.denies(candidate) || e.unixGuard.sameFileAsProtected(candidate) {
				return e.wrapDecision(
					string(types.DecisionDeny),
					e.unixGuard.Rule,
					"connecting to this Nix daemon socket is not allowed in this session",
					nil,
				)
			}
		}
	}
	return e.CheckUnixSocket(path, operation)
}
