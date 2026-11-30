package pathutil

import (
	"path/filepath"
	"regexp"
	"strings"
)

const nixStoreDir = "/nix/store"

var nixStorePathPattern = regexp.MustCompile(`^/nix/store/[0-9a-z]{32}-[^/]+$`)

// NixStorePath returns the Nix store path that strictly contains path, such
// as /nix/store/<hash>-<name> for /nix/store/<hash>-<name>/bin/tool. The path
// is cleaned first. It reports false for relative paths, paths outside
// /nix/store, malformed store path names and the store path itself.
//
// Callers that compare executables must pass canonical (symlink-resolved)
// paths: a profile such as /nix/store/<hash>-home-manager-path/bin/tool is a
// symlink into the tool's own store path and is not a package of its own.
func NixStorePath(path string) (string, bool) {
	if path == "" || !filepath.IsAbs(path) {
		return "", false
	}
	path = filepath.Clean(path)
	rest, ok := strings.CutPrefix(path, nixStoreDir+"/")
	if !ok {
		return "", false
	}
	name, inner, ok := strings.Cut(rest, "/")
	if !ok || inner == "" {
		return "", false
	}
	storePath := nixStoreDir + "/" + name
	if !nixStorePathPattern.MatchString(storePath) {
		return "", false
	}
	return storePath, true
}
