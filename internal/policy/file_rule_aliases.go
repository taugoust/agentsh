package policy

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/agentsh/agentsh/pkg/types"
	"github.com/gobwas/glob"
)

// maxRulePrefixSymlinks matches the kernel's limit on followed symlinks.
const maxRulePrefixSymlinks = 40

// globMetaChars are the characters that start the glob part of a pattern.
const globMetaChars = `*?\[]{}`

// linkMutatingOps are the file operations that can remove, replace or move
// a symlink, or a directory above it, or write through to its name.
var linkMutatingOps = []string{
	"create", "delete", "unlink", "rename", "rmdir", "mkdir",
	"link", "symlink", "mknod", "write",
}

// fileRuleAlias is a compiled resolved-prefix alias of a rule pattern.
type fileRuleAlias struct {
	pattern, written string
	glob             glob.Glob
	// links are the symlinks followed to resolve the alias.
	links []string
}

// addFileRuleAliases adds the resolved-prefix aliases of each file rule's
// patterns as extra patterns of the same rule, so a match through an alias
// keeps the rule's name, order and approval scope.
//
// A rule that denies, or requires an enforced approval, only narrows access
// and is aliased through any link. Any other rule widens access, so its
// alias is left out when the session may replace one of its links or a
// directory above one: the agent could otherwise point the rule at a
// directory of its choice and have the next engine build allow it. The
// links are checked against the written patterns plus every alias, since
// any alias kept may make a link writable at runtime and every alias that
// is dropped only removes access.
func (e *Engine) addFileRuleAliases() {
	aliases := make([][]fileRuleAlias, len(e.compiledFileRules))
	all := make([]compiledFileRule, len(e.compiledFileRules))
	for i, cr := range e.compiledFileRules {
		aliases[i] = e.fileRuleAliases(cr.rule)
		all[i] = cr
		all[i].globs = slices.Clone(cr.globs)
		for _, a := range aliases[i] {
			all[i].globs = append(all[i].globs, a.glob)
		}
	}
	widest := &Engine{
		enforceApprovals:  e.enforceApprovals,
		enforceRedirects:  e.enforceRedirects,
		compiledFileRules: all,
		messageTemplates:  e.messageTemplates,
	}
	for i := range e.compiledFileRules {
		r := e.compiledFileRules[i].rule
		restrictive := e.restrictsFileAccess(r.Decision)
		for _, a := range aliases[i] {
			if !restrictive {
				if w, ok := widest.sessionWritableLink(a.links); ok {
					slog.Warn("policy: file rule alias skipped, a link in its prefix "+
						"is writable by the session",
						"rule", r.Name, "pattern", a.written, "alias", a.pattern,
						"path", w.path, "operation", w.op, "allowed_by", w.rule)
					continue
				}
			}
			e.compiledFileRules[i].globs = append(e.compiledFileRules[i].globs, a.glob)
		}
	}
}

// restrictsFileAccess reports whether a file rule decision only narrows
// access: a deny, or an approve while approvals are enforced.
func (e *Engine) restrictsFileAccess(decision string) bool {
	switch types.Decision(strings.ToLower(decision)) {
	case types.DecisionDeny:
		return true
	case types.DecisionApprove:
		return e.enforceApprovals
	}
	return false
}

// fileRuleAliases compiles the resolved-prefix aliases of a file rule's
// patterns. Aliases that duplicate a pattern of the rule, or that do not
// compile, are left out. Failures are logged for restrictive rules only.
func (e *Engine) fileRuleAliases(r FileRule) []fileRuleAlias {
	restrictive := e.restrictsFileAccess(r.Decision)
	seen := make(map[string]bool, len(r.Paths))
	for _, pat := range r.Paths {
		seen[pat] = true
	}
	var aliases []fileRuleAlias
	for _, pat := range r.Paths {
		alias, ok, err := fileRulePatternAlias(pat)
		if err != nil && restrictive {
			slog.Warn("policy: file rule path has no resolved alias",
				"rule", r.Name, "pattern", pat, "error", err)
		}
		if !ok || seen[alias.pattern] {
			continue
		}
		seen[alias.pattern] = true
		g, err := glob.Compile(alias.pattern, '/')
		if err != nil {
			if restrictive {
				slog.Warn("policy: file rule alias does not compile",
					"rule", r.Name, "pattern", pat, "alias", alias.pattern,
					"error", err)
			}
			continue
		}
		aliases = append(aliases, fileRuleAlias{
			pattern: alias.pattern, written: pat, glob: g, links: alias.links,
		})
	}
	return aliases
}

// writableLink names a path the session may change and the rule that lets it.
type writableLink struct {
	path, op, rule string
}

// sessionWritableLink reports the first of the links, or a directory above
// one, on which e allows an operation in linkMutatingOps. Only an effective
// deny or approve counts as protected, so an approve does not while
// approvals are not enforced.
//
// Only real names are checked. A FUSE workspace mount does not add other
// names: the session engine is built before the mount, so PROJECT_ROOT is
// the real workspace, and the FUSE layer resolves each virtual path to its
// real name before it checks policy (fsmonitor/fuse.go checkWithExist). If
// FUSE starts checking mount or virtual names, this guard must check them
// too.
func (e *Engine) sessionWritableLink(links []string) (writableLink, bool) {
	seen := make(map[string]bool)
	for _, link := range links {
		for p := link; !seen[p]; p = filepath.Dir(p) {
			seen[p] = true
			for _, op := range linkMutatingOps {
				dec := e.CheckFile(p, op)
				switch dec.EffectiveDecision {
				case types.DecisionDeny, types.DecisionApprove:
					continue
				}
				return writableLink{path: p, op: op, rule: dec.Rule}, true
			}
		}
	}
	return writableLink{}, false
}

// rulePrefixAlias is the resolved form of a rule pattern.
type rulePrefixAlias struct {
	pattern string
	// links are the symlinks followed to resolve the pattern's prefix, each
	// by the name the pattern gives it, if it does, and by its resolved name.
	links []string
}

// fileRulePatternAlias returns the pattern that matches what pat matches,
// with the symlinks in its literal prefix resolved as the supervisor sees
// them. File policy is also checked on the symlink targets a syscall
// reaches, and those are named by their resolved paths, so a rule written
// through a symlinked directory such as a linked /scratch or home needs its
// resolved form too. The literal prefix ends at the last separator before
// the first glob metacharacter, or is the whole pattern if it has none.
//
// It reports false when pat is not absolute, when the prefix resolves to
// itself, or when the prefix cannot be resolved, in which case it also
// returns the error. Components below the deepest existing directory are
// kept as written, as the kernel would create them.
func fileRulePatternAlias(pat string) (rulePrefixAlias, bool, error) {
	if !strings.HasPrefix(pat, "/") {
		return rulePrefixAlias{}, false, nil
	}
	literal, rest := pat, ""
	if i := strings.IndexAny(pat, globMetaChars); i >= 0 {
		j := strings.LastIndex(pat[:i], "/")
		literal, rest = pat[:j], pat[j:]
	} else if len(pat) > 1 && strings.HasSuffix(pat, "/") {
		literal, rest = strings.TrimSuffix(pat, "/"), "/"
	}
	if literal == "" {
		return rulePrefixAlias{}, false, nil
	}
	resolved, links, err := resolveRulePrefix(literal)
	if err != nil {
		return rulePrefixAlias{}, false, err
	}
	if resolved == filepath.Clean(literal) {
		return rulePrefixAlias{}, false, nil
	}
	alias := rulePrefixAlias{links: links}
	switch {
	case resolved != "/":
		alias.pattern = glob.QuoteMeta(resolved) + rest
	case rest == "":
		alias.pattern = "/"
	default:
		alias.pattern = rest
	}
	return alias, true, nil
}

// rulePathPart is a path component still to resolve. written is its index
// in the path being resolved, or -1 if it comes from a link's target.
type rulePathPart struct {
	name    string
	written int
}

// resolveRulePrefix resolves the symlinks in an absolute path from the
// supervisor's root. A missing component ends the walk: nothing below it
// exists, so the rest is appended as written. It also returns the links it
// followed, by their written and their resolved names.
func resolveRulePrefix(path string) (string, []string, error) {
	written := splitRulePath(path)
	pending := make([]rulePathPart, len(written))
	for i, name := range written {
		pending[i] = rulePathPart{name: name, written: i}
	}
	resolved := "/"
	var links []string
	followed := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part.name {
		case ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, part.name)
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			rest := make([]string, 0, len(pending)+1)
			rest = append(rest, next)
			for _, p := range pending {
				// A ".." below a missing component fails in the kernel.
				if p.name == ".." {
					return "", nil, &os.PathError{
						Op: "resolve", Path: path, Err: syscall.ENOENT,
					}
				}
				rest = append(rest, p.name)
			}
			return filepath.Join(rest...), links, nil
		}
		if err != nil {
			return "", nil, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = next
			continue
		}
		followed++
		if followed > maxRulePrefixSymlinks {
			return "", nil, &os.PathError{Op: "resolve", Path: path, Err: syscall.ELOOP}
		}
		links = append(links, next)
		if part.written >= 0 {
			name := filepath.Join(append([]string{"/"}, written[:part.written+1]...)...)
			if name != next {
				links = append(links, name)
			}
		}
		link, err := os.Readlink(next)
		if err != nil {
			return "", nil, err
		}
		if filepath.IsAbs(link) {
			resolved = "/"
		}
		target := splitRulePath(link)
		parts := make([]rulePathPart, 0, len(target)+len(pending))
		for _, name := range target {
			parts = append(parts, rulePathPart{name: name, written: -1})
		}
		pending = append(parts, pending...)
	}
	return resolved, links, nil
}

func splitRulePath(path string) []string {
	var parts []string
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}
