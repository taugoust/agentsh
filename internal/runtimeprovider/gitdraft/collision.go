package gitdraft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const maxNamedCollisionPaths = 5

// CheckIgnoredPathCollisions refuses a verified result that adds a path already
// present as an ignored file in the source checkout. Git overwrites ignored
// files without warning when it applies the result, so this is the only guard.
// The result must already be verified against inputBundle.
func CheckIgnoredPathCollisions(
	ctx context.Context,
	git, source string,
	inputBundle, resultBundle *os.File,
	baseline, result string,
) error {
	if !cleanAbsolute(git) || !cleanAbsolute(source) || inputBundle == nil ||
		resultBundle == nil || !validOID(baseline) || !validOID(result) || baseline == result {
		return fmt.Errorf("Git Draft collision check identity is invalid")
	}
	added, err := addedResultPaths(ctx, git, inputBundle, resultBundle, baseline, result)
	if err != nil {
		return err
	}
	colliding, err := ignoredFilesAtPaths(ctx, git, source, added)
	if err != nil {
		return err
	}
	if len(colliding) == 0 {
		return nil
	}
	shown := colliding
	if len(shown) > maxNamedCollisionPaths {
		shown = shown[:maxNamedCollisionPaths]
	}
	quoted := make([]string, 0, len(shown))
	for _, path := range shown {
		quoted = append(quoted, strconv.Quote(path))
	}
	message := "Git Draft result would overwrite ignored files in the source checkout: " +
		strings.Join(quoted, ", ")
	if extra := len(colliding) - len(shown); extra > 0 {
		message += fmt.Sprintf(" (and %d more)", extra)
	}
	return errors.New(message)
}

// CheckArchiveIgnoredCollisions runs CheckIgnoredPathCollisions for one mapped
// repository of a verified aggregate result. inputArchive and resultArchive are
// the aggregate Draft archives, not single bundles.
func CheckArchiveIgnoredCollisions(
	ctx context.Context,
	git, name string,
	inputArchive, resultArchive *os.File,
	verified RepositoryResult,
) error {
	staging, err := os.MkdirTemp("", "agentsh-git-collision-archive-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	envelope, inputFiles, _, err := readInputArchive(inputArchive, staging)
	if err != nil {
		return err
	}
	source := ""
	for _, mapping := range envelope.Repositories {
		if mapping.Name == name {
			source = mapping.Repository
		}
	}
	inputPath, hasInput := inputFiles[name]
	if source == "" || !hasInput {
		return fmt.Errorf("Git Draft result repository is not mapped")
	}
	_, resultFiles, _, err := readResultArchive(resultArchive, staging)
	if err != nil {
		return err
	}
	resultPath, hasResult := resultFiles[name]
	if !hasResult {
		return fmt.Errorf("Git Draft result bundle is missing")
	}
	inputBundle, err := os.Open(inputPath)
	if err != nil {
		return err
	}
	defer inputBundle.Close()
	resultBundle, err := os.Open(resultPath)
	if err != nil {
		return err
	}
	defer resultBundle.Close()
	return CheckIgnoredPathCollisions(
		ctx, git, source, inputBundle, resultBundle, verified.BaselineCommit, verified.ResultCommit,
	)
}

// addedResultPaths lists the paths that the result commit adds relative to the
// baseline, using a scratch repository that holds only the two bundles' commits.
func addedResultPaths(
	ctx context.Context,
	git string,
	inputBundle, resultBundle *os.File,
	baseline, result string,
) ([]string, error) {
	temporary, err := os.MkdirTemp("", "agentsh-git-collision-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temporary)
	inputPath := filepath.Join(string(filepath.Separator), "proc", "self", "fd", "3")
	resultPath := filepath.Join(string(filepath.Separator), "proc", "self", "fd", "4")
	run := func(args ...string) (string, error) {
		if _, err := inputBundle.Seek(0, 0); err != nil {
			return "", err
		}
		if _, err := resultBundle.Seek(0, 0); err != nil {
			return "", err
		}
		cmd := exec.CommandContext(
			ctx,
			git,
			append(
				[]string{"-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false"},
				args...)...)
		cmd.Dir = temporary
		cmd.ExtraFiles = []*os.File{inputBundle, resultBundle}
		cmd.Env = []string{
			"HOME=" + temporary,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_LFS_SKIP_SMUDGE=1",
			"LC_ALL=C",
		}
		output, runErr := cmd.CombinedOutput()
		if runErr != nil {
			return "", fmt.Errorf(
				"trusted Git collision check %q failed: %s",
				args[0],
				bounded(string(output)),
			)
		}
		return string(output), nil
	}
	if _, err := run("init", "--quiet", "--bare"); err != nil {
		return nil, err
	}
	if _, err := run(
		"fetch", "--quiet", "--no-tags", inputPath, baselineRef+":"+baselineRef,
	); err != nil {
		return nil, err
	}
	if _, err := run(
		"fetch", "--quiet", "--no-tags", resultPath, resultRef+":"+resultRef,
	); err != nil {
		return nil, err
	}
	names, err := run(
		"diff", "-z", "--name-only", "--no-renames", "--diff-filter=A",
		baselineRef, resultRef,
	)
	if err != nil {
		return nil, err
	}
	var added []string
	for _, name := range strings.Split(names, "\x00") {
		if name != "" {
			added = append(added, name)
		}
	}
	return added, nil
}

// ignoredFilesAtPaths returns the paths that exist in the source checkout as
// non-directory entries and are ignored by the checkout's ignore rules.
func ignoredFilesAtPaths(
	ctx context.Context,
	git, source string,
	paths []string,
) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	for _, path := range paths {
		if !filepath.IsLocal(path) {
			return nil, fmt.Errorf("Git Draft result path %q is not repository-relative", path)
		}
	}
	// The source's own ignore configuration applies, because that is what Git
	// uses when it applies the result to this checkout.
	cmd := exec.CommandContext(
		ctx, git, "check-ignore", "--no-index", "-z", "--stdin",
	)
	cmd.Dir = source
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\x00") + "\x00")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil, nil
		}
		return nil, fmt.Errorf("check ignored Git Draft result paths: %s", bounded(stderr.String()))
	}
	var colliding []string
	for _, ignored := range strings.Split(stdout.String(), "\x00") {
		if ignored == "" {
			continue
		}
		info, err := os.Lstat(filepath.Join(source, ignored))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect ignored Git Draft result path: %w", err)
		}
		if !info.IsDir() {
			colliding = append(colliding, ignored)
		}
	}
	return colliding, nil
}
