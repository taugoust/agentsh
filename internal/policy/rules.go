package policy

import (
	"fmt"
	"path/filepath"

	"github.com/agentsh/agentsh/internal/pathutil"
	"gopkg.in/yaml.v3"
)

// ContextConfig defines depth constraints for rule matching.
// It enables depth-aware policy rules - allowing different policies for
// "direct" (user-typed, depth 0) vs "nested" (script-spawned, depth 1+) commands.
type ContextConfig struct {
	MinDepth int `yaml:"min_depth"`
	MaxDepth int `yaml:"max_depth"` // -1 means unlimited
	// SameStorePath restricts a runtime execve rule to executables in the same
	// Nix store path as the calling process image. See MatchesSameStorePath.
	SameStorePath bool `yaml:"same_store_path"`
}

var contextConfigYAMLFields = map[string]struct{}{
	"min_depth":       {},
	"max_depth":       {},
	"same_store_path": {},
}

// UnmarshalYAML handles both array syntax [direct, nested] and object syntax.
func (c *ContextConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.SequenceNode {
		var arr []string
		if err := value.Decode(&arr); err != nil {
			return err
		}
		return c.parseArray(arr)
	}

	// Use a pointer for max_depth to distinguish "not set" from "set to 0".
	type raw struct {
		MinDepth      int  `yaml:"min_depth"`
		MaxDepth      *int `yaml:"max_depth"`
		SameStorePath bool `yaml:"same_store_path"`
	}
	if err := validateYAMLMappingFields(
		value,
		"policy.ContextConfig",
		contextConfigYAMLFields,
	); err != nil {
		return err
	}
	var r raw
	if err := value.Decode(&r); err != nil {
		return err
	}
	c.MinDepth = r.MinDepth
	c.SameStorePath = r.SameStorePath
	if r.MaxDepth != nil {
		c.MaxDepth = *r.MaxDepth
	} else {
		c.MaxDepth = -1 // Default to unlimited when not specified
	}
	return nil
}

func (c *ContextConfig) parseArray(arr []string) error {
	hasDirect := false
	hasNested := false
	for _, v := range arr {
		switch v {
		case "direct":
			hasDirect = true
		case "nested":
			hasNested = true
		default:
			return fmt.Errorf("unknown context value: %s", v)
		}
	}

	if hasDirect && hasNested {
		// Both = all depths
		c.MinDepth = 0
		c.MaxDepth = -1
	} else if hasDirect {
		c.MinDepth = 0
		c.MaxDepth = 0
	} else if hasNested {
		c.MinDepth = 1
		c.MaxDepth = -1
	}
	return nil
}

// DefaultContext returns a context matching all depths.
func DefaultContext() ContextConfig {
	return ContextConfig{MinDepth: 0, MaxDepth: -1}
}

// MatchesDepth returns true if depth falls within the configured range.
func (c *ContextConfig) MatchesDepth(depth int) bool {
	if depth < c.MinDepth {
		return false
	}
	if c.MaxDepth >= 0 && depth > c.MaxDepth {
		return false
	}
	return true
}

// MatchesSameStorePath reports whether a same_store_path rule may match an
// execve of target from a process whose current image is caller. Both must be
// canonical (symlink-resolved) executable paths. They match only when they are
// distinct files strictly inside the same /nix/store/<hash>-<name> path, as
// when a makeWrapper script execs its bin/.name-wrapped sibling.
//
// Comparing canonical paths keeps profiles and buildEnv outputs from acting as
// one package: tools reached through the same profile bin/ resolve into their
// own store paths. Environments whose bin/ holds real wrapper files rather
// than symlinks, such as python3.withPackages, do count as one unit; that is
// accepted because the whole environment is one immutable build.
//
// The same file never matches, so multicall binaries such as coreutils or
// busybox keep their per-applet rules.
func MatchesSameStorePath(caller, target string) bool {
	if caller == "" || target == "" {
		return false
	}
	caller = filepath.Clean(caller)
	target = filepath.Clean(target)
	if caller == target {
		return false
	}
	callerStore, ok := pathutil.NixStorePath(caller)
	if !ok {
		return false
	}
	targetStore, ok := pathutil.NixStorePath(target)
	return ok && callerStore == targetStore
}
