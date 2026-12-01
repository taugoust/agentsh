package externalrunner

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

// Source roots identify host repositories, never guest mounts. The guest has
// one workspace and receives only the immutable, verified aggregate artifact.
func validateGitSourceRoots(ctx context.Context, request runtimeprovider.Request) error {
	store, err := artifact.NewStore(
		request.StateDir, request.SessionID, guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		return err
	}
	input, descriptor, err := store.Open(
		ctx, request.InputArtifact.ArtifactID, artifact.KindGitInputBundle,
	)
	if err != nil {
		return fmt.Errorf("open exact Git Draft input mapping: %w", err)
	}
	defer input.Close()
	if descriptor != *request.InputArtifact {
		return fmt.Errorf("Git Draft input artifact differs from its runtime request")
	}
	mapping, err := gitdraft.ReadInputEnvelopeFromArchive(input)
	if err != nil {
		return fmt.Errorf("read exact Git Draft source mapping: %w", err)
	}
	roots := []string{request.Session.Workspace}
	if len(request.Session.WorkspaceRoots) > 0 {
		roots = make([]string, len(request.Session.WorkspaceRoots))
		for index, root := range request.Session.WorkspaceRoots {
			roots[index] = root.Path
		}
		if roots[0] != request.Session.Workspace {
			return fmt.Errorf("Git Draft primary source differs from its root list")
		}
	}
	if len(roots) != len(mapping.Repositories) {
		return fmt.Errorf("Git Draft source roots differ from its immutable repository set")
	}
	mapped := make(map[string]bool, len(mapping.Repositories))
	for _, repository := range mapping.Repositories {
		mapped[repository.Repository] = true
	}
	seen := make(map[string]bool, len(roots))
	for _, root := range roots {
		canonical, err := filepath.EvalSymlinks(root)
		if err != nil || canonical != root || filepath.Clean(root) != root ||
			!filepath.IsAbs(root) || seen[root] || !mapped[root] {
			return fmt.Errorf("Git Draft source root is unsafe, duplicated, or not mapped")
		}
		seen[root] = true
	}
	return nil
}
