package gitdraft

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeDraftResult builds a result bundle whose commit adds the given files on
// top of the input bundle's baseline, as a Draft would.
func makeDraftResult(t *testing.T, git, inputPath string, files []string) (*os.File, string) {
	t.Helper()
	work := t.TempDir()
	runTestGit(t, git, work, "init", "--quiet")
	runTestGit(t, git, work, "fetch", "--quiet", inputPath, baselineRef+":refs/heads/main")
	runTestGit(t, git, work, "checkout", "--quiet", "main")
	for _, name := range files {
		full := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("draft\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runTestGit(t, git, work, "add", "-A")
	runTestGitEnv(t, git, work, []string{
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid",
	}, "commit", "--quiet", "-m", "draft")
	head := strings.TrimSpace(runTestGit(t, git, work, "rev-parse", "HEAD"))
	runTestGit(t, git, work, "update-ref", resultRef, head)
	bundle := filepath.Join(t.TempDir(), "result.bundle")
	runTestGit(t, git, work, "bundle", "create", bundle, resultRef)
	file, err := os.Open(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file, head
}

func TestCheckIgnoredPathCollisionsRefusesOverwrites(t *testing.T) {
	git := testGitPath(t)
	ctx := context.Background()
	source := makeRepository(t, git, "collide")
	var ignoredDraftPaths []string
	for i := 1; i <= 7; i++ {
		ignoredDraftPaths = append(ignoredDraftPaths, fmt.Sprintf("build/a%d.o", i))
	}
	// build/keep.o is ignored in the source but the Draft never adds it.
	writeIgnoredPrepareFixture(t, source, append(ignoredDraftPaths, "build/keep.o")...)
	input := filepath.Join(t.TempDir(), "input.bundle")
	if _, err := PrepareInputBundle(ctx, git, source, input); err != nil {
		t.Fatalf("prepare ignored-file source: %v", err)
	}
	inputFile, err := os.Open(input)
	if err != nil {
		t.Fatal(err)
	}
	defer inputFile.Close()
	baseline := strings.TrimSpace(runTestGit(t, git, source, "rev-parse", "HEAD"))

	colliding, head := makeDraftResult(
		t, git, input, append([]string{"src/new.txt"}, ignoredDraftPaths...),
	)
	err = CheckIgnoredPathCollisions(ctx, git, source, inputFile, colliding, baseline, head)
	if err == nil {
		t.Fatal("result that adds ignored source files was accepted")
	}
	message := err.Error()
	for i := 1; i <= 5; i++ {
		if name := fmt.Sprintf("%q", ignoredDraftPaths[i-1]); !strings.Contains(message, name) {
			t.Fatalf("error %q does not name %s", message, name)
		}
	}
	if strings.Contains(message, "build/a6.o") || strings.Contains(message, "src/new.txt") ||
		strings.Contains(message, "keep.o") || !strings.Contains(message, "(and 2 more)") {
		t.Fatalf("error %q names the wrong paths", message)
	}
	if _, err := os.Stat(filepath.Join(source, "build", "a1.o")); err != nil {
		t.Fatalf("source ignored file was changed: %v", err)
	}

	plain, plainHead := makeDraftResult(t, git, input, []string{"src/new.txt"})
	if err := CheckIgnoredPathCollisions(
		ctx, git, source, inputFile, plain, baseline, plainHead,
	); err != nil {
		t.Fatalf("result without ignored collisions was refused: %v", err)
	}
}
