package gitdraft

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func TestGuestRejectsMalformedAndNonCanonicalInputArchives(t *testing.T) {
	git := testGitPath(t)
	source := makeRepository(t, git, "api")
	validPath := filepath.Join(t.TempDir(), "valid.bundle")
	envelope, err := PrepareInputEnvelope(
		context.Background(), git, map[string]string{"api": source}, validPath,
	)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := extractTarEntryBytes(valid, "manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := extractTarEntryBytes(valid, "repositories/api.bundle")
	if err != nil {
		t.Fatal(err)
	}
	badManifest := bytes.Replace(
		manifest,
		[]byte(`"name":"api"`),
		[]byte(`"name":"api","name":"other"`),
		1,
	)
	if bytes.Equal(badManifest, manifest) {
		t.Fatal("test manifest key was not found")
	}
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "appended garbage",
			data: append(append([]byte(nil), valid...), []byte("garbage")...),
		},
		{
			name: "duplicate JSON key",
			data: makeTestArchive(t, badManifest, bundle, tar.TypeReg, false, false),
		},
		{
			name: "duplicate bundle member",
			data: makeTestArchive(t, manifest, bundle, tar.TypeReg, true, false),
		},
		{
			name: "extra archive member",
			data: makeTestArchive(t, manifest, bundle, tar.TypeReg, false, true),
		},
		{
			name: "symlink manifest",
			data: makeTestArchive(t, manifest, bundle, tar.TypeSymlink, false, false),
		},
		{
			name: "directory manifest",
			data: makeTestArchive(t, manifest, bundle, tar.TypeDir, false, false),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			volume := t.TempDir()
			workspace := filepath.Join(volume, "workspace")
			if err := os.Mkdir(workspace, 0o700); err != nil {
				t.Fatal(err)
			}
			draft := GuestWorkspace{
				SessionID: "session-11111111-1111-4111-8111-111111111111",
				Workspace: workspace, VolumeRoot: volume, Git: git,
			}
			transfer := testTransfer(guestcontrol.ArtifactKindGitInputBundle, test.data)
			if err := draft.Import(
				context.Background(), transfer, bytes.NewReader(test.data),
			); err == nil {
				t.Fatal("malformed aggregate input was accepted")
			}
		})
	}
	if err := envelope.Validate(); err != nil {
		t.Fatal(err)
	}
}

func makeTestArchive(
	t *testing.T,
	manifest, bundle []byte,
	manifestType byte,
	duplicateBundle, extra bool,
) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	manifestHeader := &tar.Header{
		Name: "manifest.json", Mode: 0o600, Size: int64(len(manifest)),
		Typeflag: manifestType,
	}
	if manifestType == tar.TypeSymlink {
		manifestHeader.Linkname = "target"
		manifestHeader.Size = 0
	}
	if manifestType == tar.TypeDir {
		manifestHeader.Size = 0
	}
	if err := writer.WriteHeader(manifestHeader); err != nil {
		t.Fatal(err)
	}
	if manifestType == tar.TypeReg {
		if _, err := writer.Write(manifest); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeTarEntry(
		writer, "repositories/api.bundle", bytes.NewReader(bundle), int64(len(bundle)),
	); err != nil {
		t.Fatal(err)
	}
	if duplicateBundle {
		if err := writeTarEntry(
			writer, "repositories/api.bundle", bytes.NewReader(bundle), int64(len(bundle)),
		); err != nil {
			t.Fatal(err)
		}
	}
	if extra {
		if err := writeTarEntry(
			writer, "extra", strings.NewReader("x"), 1,
		); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
