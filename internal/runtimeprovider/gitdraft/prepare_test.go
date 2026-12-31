package gitdraft

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeIgnoredPrepareFixture(t *testing.T, repository string, paths ...string) {
	t.Helper()
	// .git/info/exclude is not a tracked file, so it keeps the checkout clean.
	exclude := filepath.Join(repository, ".git", "info", "exclude")
	if err := os.WriteFile(exclude, []byte("__pycache__/\nbuild/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		full := filepath.Join(repository, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("generated\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrepareInputBundleAllowsIgnoredFiles(t *testing.T) {
	git := testGitPath(t)
	source := makeRepository(t, git, "ignored-build")
	writeIgnoredPrepareFixture(t, source, "__pycache__/mod.pyc", "build/out.o")
	output := filepath.Join(t.TempDir(), "input.bundle")

	report, err := PrepareInputBundle(context.Background(), git, source, output)
	if err != nil {
		t.Fatalf("ignored build output refused the Draft input: %v", err)
	}
	head := strings.TrimSpace(runTestGit(t, git, source, "rev-parse", "HEAD"))
	if report.BaselineCommit != head {
		t.Fatalf("baseline = %s, want HEAD %s", report.BaselineCommit, head)
	}
	if _, err := os.Stat(output); err != nil {
		t.Fatalf("input bundle was not written: %v", err)
	}
}

func TestPrepareInputBundleRefusesUntrackedFilesNamingPaths(t *testing.T) {
	git := testGitPath(t)
	source := makeRepository(t, git, "untracked")
	writeIgnoredPrepareFixture(t, source, "__pycache__/mod.pyc")
	var untracked []string
	for i := 1; i <= 7; i++ {
		name := fmt.Sprintf("new%d.txt", i)
		untracked = append(untracked, name)
		if err := os.WriteFile(filepath.Join(source, name), []byte("draft\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(t.TempDir(), "input.bundle")

	_, err := PrepareInputBundle(context.Background(), git, source, output)
	if err == nil {
		t.Fatal("untracked files were accepted")
	}
	message := err.Error()
	for _, name := range untracked[:5] {
		if !strings.Contains(message, `"`+name+`"`) {
			t.Fatalf("error %q does not name %s", message, name)
		}
	}
	if strings.Contains(message, "new6.txt") || strings.Contains(message, "__pycache__") ||
		!strings.Contains(message, "(and 2 more)") {
		t.Fatalf("error %q names too many paths or an ignored file", message)
	}
	if _, err := os.Stat(output); err == nil {
		t.Fatal("refused Draft input wrote an output bundle")
	}
}
