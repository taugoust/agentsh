//go:build linux

package externalrunner

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
	"github.com/agentsh/agentsh/pkg/types"
)

func testGitSourceArtifact(
	t *testing.T,
	request runtimeprovider.Request,
	roots []string,
) *artifact.Descriptor {
	t.Helper()
	bundle := []byte("source mapping fixture")
	mapping := gitdraft.InputEnvelope{SchemaVersion: gitdraft.MultiRepositorySchemaVersion}
	for index, root := range roots {
		mapping.Repositories = append(mapping.Repositories, gitdraft.RepositoryInput{
			Name: fmt.Sprintf("repo-%02d", index), Repository: root, Branch: "main",
			BaselineCommit: strings.Repeat("a", 40), BundleSHA256: digest(bundle),
			BundleSize: int64(len(bundle)),
		})
	}
	manifest, err := json.Marshal(mapping)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	writeEntry := func(name string, content []byte) {
		t.Helper()
		if err := writer.WriteHeader(&tar.Header{
			Name: name, Mode: 0o600, Size: int64(len(content)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry("manifest.json", manifest)
	for _, repository := range mapping.Repositories {
		writeEntry("repositories/"+repository.Name+".bundle", bundle)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := artifact.NewStore(
		request.StateDir, request.SessionID, guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := store.Put(context.Background(), artifact.KindGitInputBundle, &archive)
	if err != nil {
		t.Fatal(err)
	}
	return &descriptor
}

func TestProviderPreflightAdmitsV2SourceRootsMatchImmutableMapping(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("external runner provider preflight is x86_64-only")
	}
	profile := testProviderV2Profile(t)
	provider, err := NewProvider(ProviderOptions{
		Enabled:           true,
		Profiles:          map[string]string{profile.Name: writeProfile(t, profile)},
		CIDLeaseRoot:      filepath.Join(t.TempDir(), "cid-leases"),
		MonitorExecutable: filepath.Join(t.TempDir(), "agentsh"),
	})
	if err != nil {
		t.Fatal(err)
	}
	request := testProviderV2Request(t, profile)
	roots := []string{request.Session.Workspace, t.TempDir()}
	request.InputArtifact = testGitSourceArtifact(t, request, roots)
	request.Session.WorkspaceRoots = []types.WorkspaceRoot{
		{Path: roots[0]}, {Path: roots[1]},
	}
	if _, err := provider.Preflight(context.Background(), request); err != nil {
		t.Fatalf("two mapped sources were refused: %v", err)
	}
	reversed := request
	reversed.Session.Workspace = roots[1]
	reversed.Session.WorkspaceRoots = []types.WorkspaceRoot{
		{Path: roots[1]}, {Path: roots[0]},
	}
	if err := validateGitSourceRoots(context.Background(), reversed); err != nil {
		t.Fatalf("source ordering changed immutable set membership: %v", err)
	}
	cases := map[string][]types.WorkspaceRoot{
		"missing":       {{Path: roots[0]}},
		"implicit-one":  nil,
		"extra":         {{Path: roots[0]}, {Path: roots[1]}, {Path: t.TempDir()}},
		"duplicate":     {{Path: roots[0]}, {Path: roots[0]}},
		"foreign":       {{Path: roots[0]}, {Path: t.TempDir()}},
		"wrong-primary": {{Path: roots[1]}, {Path: roots[0]}},
	}
	for name, selected := range cases {
		t.Run(name, func(t *testing.T) {
			changed := request
			changed.Session.WorkspaceRoots = selected
			if err := validateGitSourceRoots(context.Background(), changed); err == nil {
				t.Fatalf("accepted %s source roster", name)
			}
		})
	}
	// Swapping a source for an alias after preparation must not redirect its identity.
	alias := filepath.Join(t.TempDir(), "source-link")
	if err := os.Symlink(roots[1], alias); err != nil {
		t.Fatal(err)
	}
	changed := request
	changed.Session.WorkspaceRoots = []types.WorkspaceRoot{{Path: roots[0]}, {Path: alias}}
	if err := validateGitSourceRoots(context.Background(), changed); err == nil {
		t.Fatal("accepted a symlink source identity")
	}
	changed.InputArtifact = testGitSourceArtifact(t, changed, []string{roots[0], alias})
	if err := validateGitSourceRoots(context.Background(), changed); err == nil {
		t.Fatal("accepted a noncanonical source recorded in the input mapping")
	}
}
