package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/gobwas/glob"
)

// maxRulePrefixSymlinks matches the kernel's limit on followed symlinks.
const maxRulePrefixSymlinks = 40

// globMetaChars are the characters that start the glob part of a pattern.
const globMetaChars = `*?\[]{}`

// fileRuleAliasGlobs compiles the resolved-prefix aliases of a file rule's
// patterns. They become extra patterns of the same rule, so a match through
// an alias keeps the rule's name, order and approval scope. Aliases that
// duplicate a pattern of the rule, or that do not compile, are left out.
func fileRuleAliasGlobs(patterns []string) []glob.Glob {
	seen := make(map[string]bool, len(patterns))
	for _, pat := range patterns {
		seen[pat] = true
	}
	var globs []glob.Glob
	for _, pat := range patterns {
		alias, ok := fileRulePatternAlias(pat)
		if !ok || seen[alias] {
			continue
		}
		seen[alias] = true
		g, err := glob.Compile(alias, '/')
		if err != nil {
			continue
		}
		globs = append(globs, g)
	}
	return globs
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
// itself, or when the prefix cannot be resolved. Components below the
// deepest existing directory are kept as written, as the kernel would
// create them.
func fileRulePatternAlias(pat string) (string, bool) {
	if !strings.HasPrefix(pat, "/") {
		return "", false
	}
	literal, rest := pat, ""
	if i := strings.IndexAny(pat, globMetaChars); i >= 0 {
		j := strings.LastIndex(pat[:i], "/")
		literal, rest = pat[:j], pat[j:]
	} else if len(pat) > 1 && strings.HasSuffix(pat, "/") {
		literal, rest = strings.TrimSuffix(pat, "/"), "/"
	}
	if literal == "" {
		return "", false
	}
	resolved, err := resolveRulePrefix(literal)
	if err != nil || resolved == filepath.Clean(literal) {
		return "", false
	}
	if resolved == "/" {
		if rest == "" {
			return "/", true
		}
		return rest, true
	}
	return glob.QuoteMeta(resolved) + rest, true
}

// resolveRulePrefix resolves the symlinks in an absolute path from the
// supervisor's root. A missing component ends the walk: nothing below it
// exists, so the rest is appended as written.
func resolveRulePrefix(path string) (string, error) {
	pending := splitRulePath(path)
	resolved := "/"
	links := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, name)
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			// A ".." below a missing component fails in the kernel.
			if slices.Contains(pending, "..") {
				return "", &os.PathError{Op: "resolve", Path: path, Err: syscall.ENOENT}
			}
			return filepath.Join(append([]string{next}, pending...)...), nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = next
			continue
		}
		links++
		if links > maxRulePrefixSymlinks {
			return "", &os.PathError{Op: "resolve", Path: path, Err: syscall.ELOOP}
		}
		link, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(link) {
			resolved = "/"
		}
		pending = append(splitRulePath(link), pending...)
	}
	return resolved, nil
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
