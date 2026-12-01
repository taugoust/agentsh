//go:build linux && cgo

package unix

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// cachingApprovalPolicy adapts a policy engine to the file handler as the
// API's wrapper does: an approval is scoped to the rule, the operation and
// the path it was asked for, and a granted one answers later checks.
type cachingApprovalPolicy struct {
	engine   *policy.Engine
	approved map[string]bool
	asked    []string
}

func approvalCacheKey(rule, operation, path string) string {
	return rule + "\x00" + operation + "\x00" + path
}

func (p *cachingApprovalPolicy) CheckFile(
	_ context.Context,
	path, operation string,
) FilePolicyDecision {
	dec := p.engine.CheckFile(path, operation)
	out := FilePolicyDecision{
		Decision:          string(dec.PolicyDecision),
		EffectiveDecision: string(dec.EffectiveDecision),
		Rule:              dec.Rule,
		Message:           dec.Message,
		CacheOutcome:      FileApprovalCacheNotApplicable,
		RuleIndex:         dec.FileRuleIndex,
	}
	if out.Decision != "approve" || out.EffectiveDecision != "approve" {
		return out
	}
	out.CacheOutcome = FileApprovalCacheMiss
	if p.approved[approvalCacheKey(dec.Rule, operation, path)] {
		out.EffectiveDecision = "allow"
		out.CacheOutcome = FileApprovalCacheAllow
	}
	return out
}

func (p *cachingApprovalPolicy) ResolveFileApproval(
	_ context.Context,
	path, operation string,
	prepared FilePolicyDecision,
) (FilePolicyDecision, error) {
	p.asked = append(p.asked, prepared.Rule+" "+path)
	p.approved[approvalCacheKey(prepared.Rule, operation, path)] = true
	prepared.EffectiveDecision = "allow"
	return prepared, nil
}

// A read through a symlinked directory whose path and target match the same
// approve rule asks once, for the target, and the next read through either
// name is answered by the cached approval. Path and target under different
// rules are still approved each.
func TestFileHandler_SameRulePathAndTargetApproveOnce(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	real := filepath.Join(base, "real")
	for _, dir := range []string{"gated", "other"} {
		require.NoError(t, os.MkdirAll(filepath.Join(real, dir), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(real, dir, "f"), []byte("x"), 0o600))
	}
	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(real, link))
	split := filepath.Join(base, "split")
	require.NoError(t, os.Symlink(filepath.Join(real, "other"), split))

	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "same-rule",
		FileRules: []policy.FileRule{
			{
				Name:       "approve-gated",
				Paths:      []string{filepath.Join(link, "gated", "**")},
				Operations: []string{"*"},
				Decision:   "approve",
			},
			{
				Name:       "approve-other",
				Paths:      []string{filepath.Join(real, "other", "**")},
				Operations: []string{"*"},
				Decision:   "approve",
			},
			{
				Name:       "approve-split",
				Paths:      []string{filepath.Join(split, "**")},
				Operations: []string{"*"},
				Decision:   "approve",
			},
		},
	}, true, false)
	require.NoError(t, err)
	pol := &cachingApprovalPolicy{engine: engine, approved: map[string]bool{}}
	open := func(path string) FileResult {
		t.Helper()
		call := SyscallArgs{
			Nr: unix.SYS_OPENAT, Arg0: atFDCWD, Arg1: cstr(path), Arg2: unix.O_RDONLY,
		}
		request, err := fileNotificationRequest(
			os.Getpid(), unix.SYS_OPENAT, extractFileArgs(call), "s",
		)
		require.NoError(t, err)
		result, _ := NewFileHandler(pol, nil, nil, true).Handle(context.Background(), request)
		return result
	}

	visible := filepath.Join(link, "gated", "f")
	target := filepath.Join(real, "gated", "f")
	requireAllowed(t, open(visible))
	require.Equal(t, []string{"approve-gated " + target}, pol.asked)
	requireAllowed(t, open(visible))
	requireAllowed(t, open(target))
	require.Len(t, pol.asked, 1, "the cached approval of the target was not used")

	// split/f and its target match different rules: each is approved.
	pol.asked = nil
	requireAllowed(t, open(filepath.Join(split, "f")))
	require.Equal(t, []string{
		"approve-split " + filepath.Join(split, "f"),
		"approve-other " + filepath.Join(real, "other", "f"),
	}, pol.asked)
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileHandler_CoveredPathTakesTargetResult(t *testing.T) {
	approve := FilePolicyDecision{
		Decision: "approve", EffectiveDecision: "approve", Rule: "r",
		CacheOutcome: FileApprovalCacheMiss,
	}
	cached := approve
	cached.EffectiveDecision = "deny"
	cached.CacheOutcome = FileApprovalCacheDeny
	other := approve
	other.Rule = "other"

	obligations := []FilePolicyObligation{
		newFilePolicyObligation("/l/f", "open", FilePolicyVisiblePath, approve),
		newFilePolicyObligation("/r/f", "open", FilePolicyResolvedTarget, cached),
		newFilePolicyObligation("/l/g", "open", FilePolicySecondPath, approve),
		newFilePolicyObligation("/r/g", "open", FilePolicyResolvedTargetSecond, other),
	}
	coverSameRuleApprovals(obligations)
	require.Equal(t, FilePolicyResolvedTarget, obligations[0].CoveredBy)
	require.Equal(t, "deny", obligations[0].EffectiveDecision)
	require.Empty(t, obligations[2].CoveredBy, "a different rule must not cover")
	require.Equal(t, "approve", obligations[2].EffectiveDecision)
}

// Rule names need not be unique in a base policy. A path and its target
// matching two rules of the same name are approved each.
func TestFileHandler_SameNameDifferentRulesApproveEach(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	real := filepath.Join(base, "real")
	require.NoError(t, os.MkdirAll(real, 0o700))
	target := filepath.Join(real, "f")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(real, link))

	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "duplicate-names",
		FileRules: []policy.FileRule{
			{
				Name:       "approve-gated",
				Paths:      []string{filepath.Join(real, "**")},
				Operations: []string{"*"},
				Decision:   "approve",
			},
			{
				Name:       "approve-gated",
				Paths:      []string{filepath.Join(link, "**")},
				Operations: []string{"*"},
				Decision:   "approve",
			},
		},
	}, true, false)
	require.NoError(t, err)
	pol := &cachingApprovalPolicy{engine: engine, approved: map[string]bool{}}
	visible := filepath.Join(link, "f")
	call := SyscallArgs{
		Nr: unix.SYS_OPENAT, Arg0: atFDCWD, Arg1: cstr(visible), Arg2: unix.O_RDONLY,
	}
	request, err := fileNotificationRequest(
		os.Getpid(), unix.SYS_OPENAT, extractFileArgs(call), "s",
	)
	require.NoError(t, err)
	result, _ := NewFileHandler(pol, nil, nil, true).Handle(context.Background(), request)
	requireAllowed(t, result)
	require.ElementsMatch(t, []string{
		"approve-gated " + visible,
		"approve-gated " + target,
	}, pol.asked)
	runtime.KeepAlive(pinnedPathnames)
}
