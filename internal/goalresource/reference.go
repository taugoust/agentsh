package goalresource

import (
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
)

// File names of a Goal's resource files. All three live in one directory.
const (
	ManifestName = "pi-auto-goal-manifest.json"
	LauncherName = "manifest.json"
	RecordName   = "pi-auto-goal-resources.json"
)

// Reference names a Goal's resource record and the manifests it belongs to.
type Reference struct {
	ManifestPath string `json:"manifest_path"`
	LauncherPath string `json:"launcher_path"`
	RecordPath   string `json:"record_path"`
	HeaderDigest string `json:"header_digest"`
}

// Validate checks r without touching the filesystem.
func (r Reference) Validate() error {
	if !r.pathsCanonical() || !r.namesMatch() || !validSHA256(r.HeaderDigest) {
		return fmt.Errorf("Goal resource reference is invalid")
	}
	return nil
}

// pathsCanonical reports whether all paths are clean, absolute and in one directory.
func (r Reference) pathsCanonical() bool {
	dir := filepath.Dir(r.RecordPath)
	for _, path := range []string{r.ManifestPath, r.LauncherPath, r.RecordPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != dir {
			return false
		}
	}
	return true
}

func (r Reference) namesMatch() bool {
	return filepath.Base(r.ManifestPath) == ManifestName &&
		filepath.Base(r.LauncherPath) == LauncherName &&
		filepath.Base(r.RecordPath) == RecordName
}

// validSHA256 reports whether s is a lowercase hex SHA-256 digest.
func validSHA256(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}
