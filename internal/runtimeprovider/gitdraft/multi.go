package gitdraft

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	MultiRepositorySchemaVersion = 2
	MaxDraftRepositories         = 32
	MaxDraftEnvelopeBytes        = 1 << 20
)

var repositoryNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type RepositoryInput struct {
	Name           string `json:"name"`
	Repository     string `json:"repository"`
	Branch         string `json:"branch"`
	BaselineCommit string `json:"baseline_commit"`
	BundleSHA256   string `json:"bundle_sha256"`
	BundleSize     int64  `json:"bundle_size"`
}

type InputEnvelope struct {
	SchemaVersion int               `json:"schema_version"`
	Repositories  []RepositoryInput `json:"repositories"`
}

type RepositoryResult struct {
	Name           string `json:"name"`
	BaselineCommit string `json:"baseline_commit"`
	AssignedBranch string `json:"assigned_branch"`
	ResultCommit   string `json:"result_commit"`
	ResultSHA256   string `json:"result_sha256"`
	ResultSize     int64  `json:"result_size"`
	Changed        bool   `json:"changed"`
}

type ResultEnvelope struct {
	SchemaVersion int                `json:"schema_version"`
	Repositories  []RepositoryResult `json:"repositories"`
}

func (result *RepositoryResult) UnmarshalJSON(data []byte) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	expected := []string{
		"name", "baseline_commit", "assigned_branch", "result_commit",
		"result_sha256", "result_size", "changed",
	}
	if len(fields) != len(expected) {
		return fmt.Errorf("Git Draft result entry omits or adds fields")
	}
	values := []any{
		&result.Name, &result.BaselineCommit, &result.AssignedBranch,
		&result.ResultCommit, &result.ResultSHA256, &result.ResultSize, &result.Changed,
	}
	for index, name := range expected {
		raw, exists := fields[name]
		if !exists || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("Git Draft result entry field %q is required", name)
		}
		if err := json.Unmarshal(raw, values[index]); err != nil {
			return fmt.Errorf("Git Draft result entry field %q has the wrong type", name)
		}
	}
	return nil
}

func ValidRepositoryResult(result RepositoryResult) bool {
	return validRepositoryName(result.Name) && validOID(result.BaselineCommit) &&
		validGitBranch(result.AssignedBranch) && validOID(result.ResultCommit) &&
		(result.Changed == (result.BaselineCommit != result.ResultCommit)) &&
		((result.Changed && validSHA256(result.ResultSHA256) && result.ResultSize > 0) ||
			(!result.Changed && result.ResultSHA256 == "" && result.ResultSize == 0))
}

func (e ResultEnvelope) Validate() error {
	if e.SchemaVersion != MultiRepositorySchemaVersion || len(e.Repositories) == 0 ||
		len(e.Repositories) > MaxDraftRepositories {
		return fmt.Errorf("Git Draft result envelope size or version is invalid")
	}
	lastName := ""
	for _, result := range e.Repositories {
		if !validRepositoryName(result.Name) || result.Name <= lastName ||
			!validOID(result.BaselineCommit) || !validGitBranch(result.AssignedBranch) ||
			!validOID(result.ResultCommit) ||
			(result.Changed != (result.BaselineCommit != result.ResultCommit)) {
			return fmt.Errorf("Git Draft result mapping is invalid")
		}
		if result.Changed {
			if !validSHA256(result.ResultSHA256) || result.ResultSize <= 0 {
				return fmt.Errorf("Git Draft changed result identity is invalid")
			}
		} else if result.ResultSHA256 != "" || result.ResultSize != 0 {
			return fmt.Errorf("Git Draft unchanged result contains an artifact")
		}
		lastName = result.Name
	}
	return nil
}

func DecodeResultEnvelope(reader io.Reader) (ResultEnvelope, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxDraftEnvelopeBytes+1))
	if err != nil {
		return ResultEnvelope{}, err
	}
	if len(data) > MaxDraftEnvelopeBytes {
		return ResultEnvelope{}, fmt.Errorf("Git Draft result manifest exceeds its limit")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return ResultEnvelope{}, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var envelope ResultEnvelope
	if err := decoder.Decode(&envelope); err != nil || decoder.Decode(new(any)) != io.EOF {
		return ResultEnvelope{}, fmt.Errorf("Git Draft result manifest is invalid")
	}
	return envelope, envelope.Validate()
}

func (e InputEnvelope) Validate() error {
	if e.SchemaVersion != MultiRepositorySchemaVersion || len(e.Repositories) == 0 ||
		len(e.Repositories) > MaxDraftRepositories {
		return fmt.Errorf("Git Draft repository envelope size or version is invalid")
	}
	seenNames := make(map[string]bool, len(e.Repositories))
	seenPaths := make([]string, 0, len(e.Repositories))
	lastName := ""
	for _, repo := range e.Repositories {
		if !validRepositoryName(repo.Name) || seenNames[repo.Name] || repo.Name <= lastName ||
			!cleanAbsolute(repo.Repository) || !validGitBranch(repo.Branch) ||
			!validOID(repo.BaselineCommit) || !validSHA256(repo.BundleSHA256) ||
			repo.BundleSize <= 0 {
			return fmt.Errorf("Git Draft repository mapping is invalid")
		}
		seenNames[repo.Name] = true
		lastName = repo.Name
		for _, previous := range seenPaths {
			if pathsOverlap(previous, repo.Repository) || pathsOverlap(repo.Repository, previous) {
				return fmt.Errorf("Git Draft repository sources overlap")
			}
		}
		seenPaths = append(seenPaths, repo.Repository)
	}
	return nil
}

func canonicalTarSize(entrySizes ...int64) (int64, error) {
	total := int64(1024)
	for _, size := range entrySizes {
		if size < 0 || size > (1<<62)-512 {
			return 0, fmt.Errorf("Git Draft archive entry size is invalid")
		}
		blocks := (size + 511) / 512
		addition := int64(512) + blocks*512
		if total > (1<<62)-addition {
			return 0, fmt.Errorf("Git Draft archive size overflows")
		}
		total += addition
	}
	return total, nil
}

func ValidRepositoryName(name string) bool {
	return validRepositoryName(name)
}

func validRepositoryName(name string) bool {
	return repositoryNamePattern.MatchString(name) && name != "." && name != ".." &&
		!strings.HasPrefix(name, ".") && !strings.ContainsAny(name, "\x00\r\n")
}

func validGitBranch(branch string) bool {
	if branch == "" || len(branch) > 255 || strings.HasPrefix(branch, "-") ||
		strings.HasSuffix(branch, ".") || strings.Contains(branch, "..") ||
		strings.Contains(branch, "//") || strings.Contains(branch, "@{") ||
		strings.ContainsAny(branch, " ~^:?*[\\\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func rejectDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	if err := scanJSONValue(decoder); err != nil {
		return fmt.Errorf("Git Draft envelope JSON is invalid: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("Git Draft envelope has trailing data")
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		keys := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || keys[key] {
				return fmt.Errorf("Git Draft envelope has a duplicate object key")
			}
			keys[key] = true
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	default:
		return fmt.Errorf("Git Draft envelope JSON delimiter is invalid")
	}
}

func DecodeInputEnvelope(reader io.Reader) (InputEnvelope, error) {
	limited := io.LimitReader(reader, MaxDraftEnvelopeBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return InputEnvelope{}, err
	}
	if len(data) > MaxDraftEnvelopeBytes {
		return InputEnvelope{}, fmt.Errorf("Git Draft envelope exceeds its size limit")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return InputEnvelope{}, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var envelope InputEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return InputEnvelope{}, fmt.Errorf("decode Git Draft envelope: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return InputEnvelope{}, fmt.Errorf("Git Draft envelope has trailing data")
	}
	return envelope, envelope.Validate()
}

func PrepareInputEnvelope(
	ctx context.Context,
	git string,
	repositories map[string]string,
	output string,
) (InputEnvelope, error) {
	if len(repositories) == 0 || len(repositories) > MaxDraftRepositories ||
		!cleanAbsolute(git) || !cleanAbsolute(output) {
		return InputEnvelope{}, fmt.Errorf("Git Draft preparation identity is invalid")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		if err == nil {
			return InputEnvelope{}, fmt.Errorf("Git Draft aggregate output already exists")
		}
		return InputEnvelope{}, err
	}
	keys := make([]string, 0, len(repositories))
	for name := range repositories {
		if !validRepositoryName(name) || !cleanAbsolute(repositories[name]) {
			return InputEnvelope{}, fmt.Errorf("Git Draft repository name or path is invalid")
		}
		resolved, err := filepath.EvalSymlinks(repositories[name])
		if err != nil || resolved != repositories[name] {
			return InputEnvelope{}, fmt.Errorf("Git Draft repository path must be canonical")
		}
		for _, prior := range keys {
			if pathsOverlap(resolved, repositories[prior]) ||
				pathsOverlap(repositories[prior], resolved) {
				return InputEnvelope{}, fmt.Errorf("Git Draft repository sources overlap")
			}
		}
		keys = append(keys, name)
	}
	sort.Strings(keys)
	staging, err := os.MkdirTemp(filepath.Dir(output), ".agentsh-git-envelope-*")
	if err != nil {
		return InputEnvelope{}, err
	}
	defer os.RemoveAll(staging)
	envelope := InputEnvelope{SchemaVersion: MultiRepositorySchemaVersion}
	for _, name := range keys {
		path := repositories[name]
		bundle := filepath.Join(staging, name+".bundle")
		report, err := PrepareInputBundle(ctx, git, path, bundle)
		if err != nil {
			return InputEnvelope{}, fmt.Errorf("prepare repository %q: %w", name, err)
		}
		envelope.Repositories = append(envelope.Repositories, RepositoryInput{
			Name: name, Repository: report.Repository, Branch: report.Branch,
			BaselineCommit: report.BaselineCommit, BundleSHA256: report.SHA256,
			BundleSize: report.Size,
		})
	}
	if err := envelope.Validate(); err != nil {
		return InputEnvelope{}, err
	}
	manifest, err := json.Marshal(envelope)
	if err != nil {
		return InputEnvelope{}, err
	}
	temporary, err := os.OpenFile(output+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return InputEnvelope{}, err
	}
	published := false
	defer func() {
		_ = temporary.Close()
		if !published {
			_ = os.Remove(temporary.Name())
		}
	}()
	writer := tar.NewWriter(temporary)
	entries := []struct {
		name string
		path string
	}{{name: "manifest.json"}}
	for _, repo := range envelope.Repositories {
		entries = append(entries, struct {
			name string
			path string
		}{
			name: "repositories/" + repo.Name + ".bundle",
			path: filepath.Join(staging, repo.Name+".bundle"),
		})
	}
	for _, entry := range entries {
		var content io.Reader
		var size int64
		if entry.name == "manifest.json" {
			content = strings.NewReader(string(manifest))
			size = int64(len(manifest))
		} else {
			file, err := os.Open(entry.path)
			if err != nil {
				_ = writer.Close()
				return InputEnvelope{}, err
			}
			info, statErr := file.Stat()
			if statErr != nil {
				_ = file.Close()
				_ = writer.Close()
				return InputEnvelope{}, statErr
			}
			content, size = file, info.Size()
		}
		header := &tar.Header{Name: entry.name, Mode: 0o600, Size: size, Typeflag: tar.TypeReg}
		if err := writer.WriteHeader(header); err != nil {
			if file, ok := content.(*os.File); ok {
				_ = file.Close()
			}
			_ = writer.Close()
			return InputEnvelope{}, err
		}
		if _, err := io.CopyN(writer, content, size); err != nil {
			if file, ok := content.(*os.File); ok {
				_ = file.Close()
			}
			_ = writer.Close()
			return InputEnvelope{}, err
		}
		if file, ok := content.(*os.File); ok {
			if err := file.Close(); err != nil {
				_ = writer.Close()
				return InputEnvelope{}, err
			}
		}
	}
	if err := writer.Close(); err != nil {
		return InputEnvelope{}, err
	}
	sizes := []int64{int64(len(manifest))}
	for _, repo := range envelope.Repositories {
		sizes = append(sizes, repo.BundleSize)
	}
	expectedSize, err := canonicalTarSize(sizes...)
	if err != nil {
		return InputEnvelope{}, err
	}
	info, err := temporary.Stat()
	if err != nil || info.Size() != expectedSize {
		return InputEnvelope{}, fmt.Errorf("Git Draft aggregate archive is not canonical")
	}
	if err := temporary.Sync(); err != nil {
		return InputEnvelope{}, err
	}
	if err := temporary.Close(); err != nil {
		return InputEnvelope{}, err
	}
	if err := os.Rename(temporary.Name(), output); err != nil {
		return InputEnvelope{}, err
	}
	published = true
	if err := syncDir(filepath.Dir(output)); err != nil {
		_ = os.Remove(output)
		return InputEnvelope{}, err
	}
	return envelope, nil
}
