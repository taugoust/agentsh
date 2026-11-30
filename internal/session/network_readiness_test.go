package session

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
)

func readinessReport(status types.NetworkEnforcementStatus) *types.NetworkEnforcement {
	return &types.NetworkEnforcement{
		Requested: types.NetworkEnforcementRequestStrict,
		Readiness: status,
		Status:    status,
		CheckedAt: time.Now().UTC(),
		Preflight: &types.NetworkPreflightEvidence{Status: status, CheckedAt: time.Now().UTC()},
	}
}

func activeCommandReport(commandID string) *types.NetworkEnforcement {
	return &types.NetworkEnforcement{
		Requested: types.NetworkEnforcementRequestStrict,
		Readiness: types.NetworkEnforcementStatusReady,
		Status:    types.NetworkEnforcementStatusActive,
		CheckedAt: time.Now().UTC(),
		Attachment: &types.NetworkAttachmentEvidence{
			Status:                  types.NetworkEnforcementStatusActive,
			CommandID:               commandID,
			HelperBindingGeneration: 3,
			CheckedAt:               time.Now().UTC(),
		},
	}
}

func attachmentIDs(report *types.NetworkEnforcement) []string {
	var ids []string
	if report == nil {
		return nil
	}
	for _, attachment := range report.Attachments {
		ids = append(ids, attachment.CommandID)
	}
	return ids
}

func TestNetworkReadiness_ReplaceKeepsSiblingAttachments(t *testing.T) {
	sess := newExecutionTestSession(t)
	sess.SetNetworkEnforcement(readinessReport(types.NetworkEnforcementStatusReady))
	sess.SetNetworkEnforcement(activeCommandReport("cmd-bg"))
	sess.SetNetworkEnforcement(activeCommandReport("cmd-probe"))

	before := sess.NetworkReadinessEpoch()
	epoch := sess.ReplaceNetworkReadiness(
		readinessReport(types.NetworkEnforcementStatusDegraded),
		"cmd-probe",
	)
	if epoch == before {
		t.Fatal("ReplaceNetworkReadiness did not bump the readiness epoch")
	}
	report := sess.NetworkEnforcement()
	if ids := attachmentIDs(report); len(ids) != 1 || ids[0] != "cmd-bg" {
		t.Fatalf("attachments after replace = %v, want only cmd-bg", ids)
	}
	// Session readiness overlays the running command's attach-time readiness.
	if report.Status != types.NetworkEnforcementStatusActive ||
		report.Readiness != types.NetworkEnforcementStatusDegraded ||
		report.Preflight == nil ||
		report.Preflight.Status != types.NetworkEnforcementStatusDegraded {
		t.Fatalf("aggregated report did not overlay session readiness: %+v", report)
	}
	if attachment := sess.NetworkAttachment("cmd-bg"); attachment == nil ||
		attachment.HelperBindingGeneration != 3 {
		t.Fatalf("running attachment lost its binding generation: %+v", attachment)
	}
}

func TestNetworkReadiness_ReplaceClearsStickyFailure(t *testing.T) {
	sess := newExecutionTestSession(t)
	sess.SetNetworkEnforcement(readinessReport(types.NetworkEnforcementStatusFailed))
	sess.SetNetworkEnforcement(readinessReport(types.NetworkEnforcementStatusReady))
	if got := sess.NetworkEnforcement(); got.Status != types.NetworkEnforcementStatusFailed {
		t.Fatalf("sticky failure was erased by SetNetworkEnforcement: %+v", got)
	}
	sess.ReplaceNetworkReadiness(readinessReport(types.NetworkEnforcementStatusReady))
	if got := sess.NetworkEnforcement(); got.Status != types.NetworkEnforcementStatusReady {
		t.Fatalf("ReplaceNetworkReadiness kept the failure: %+v", got)
	}
}

func TestNetworkReadiness_StaleEpochWriteIsRejected(t *testing.T) {
	sess := newExecutionTestSession(t)
	sess.SetNetworkEnforcement(readinessReport(types.NetworkEnforcementStatusReady))
	_, stale := sess.NetworkEnforcementWithEpoch()

	// A preflight invalidates readiness after the epoch was read.
	sess.ReplaceNetworkReadiness(readinessReport(types.NetworkEnforcementStatusDegraded))
	if sess.SetNetworkReadinessIfEpoch(
		readinessReport(types.NetworkEnforcementStatusReady),
		stale,
	) {
		t.Fatal("stale readiness write was accepted")
	}
	if _, ok := sess.ReplaceNetworkReadinessIfEpoch(
		readinessReport(types.NetworkEnforcementStatusReady),
		stale,
	); ok {
		t.Fatal("stale readiness replacement was accepted")
	}
	if got := sess.NetworkEnforcement(); got.Readiness != types.NetworkEnforcementStatusDegraded {
		t.Fatalf("stale write changed readiness: %+v", got)
	}

	current := sess.NetworkReadinessEpoch()
	if !sess.SetNetworkReadinessIfEpoch(
		readinessReport(types.NetworkEnforcementStatusReady),
		current,
	) {
		t.Fatal("current-epoch readiness write was rejected")
	}
	if got := sess.NetworkEnforcement(); got.Readiness != types.NetworkEnforcementStatusReady {
		t.Fatalf("current-epoch write was not applied: %+v", got)
	}
}

func TestNetworkReadiness_PruneKeepsRunningCommands(t *testing.T) {
	sess := newExecutionTestSession(t)
	lease := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-bg", "a", 1))
	defer lease.Release()
	sess.SetNetworkEnforcement(activeCommandReport("cmd-bg"))
	sess.SetNetworkEnforcement(activeCommandReport("cmd-ended"))
	removed := sess.PruneInactiveNetworkAttachments()
	if len(removed) != 1 || removed[0] != "cmd-ended" {
		t.Fatalf("pruned = %v, want [cmd-ended]", removed)
	}
	if attachments := sess.NetworkAttachments(); len(attachments) != 1 ||
		attachments[0].CommandID != "cmd-bg" {
		t.Fatalf("remaining attachments = %+v", attachments)
	}
}

func TestNetworkReadiness_DerivedWriteKeepsEpochWhenStatusUnchanged(t *testing.T) {
	sess := newExecutionTestSession(t)
	epoch := sess.ReplaceNetworkReadiness(readinessReport(types.NetworkEnforcementStatusDegraded))
	refreshed := readinessReport(types.NetworkEnforcementStatusDegraded)
	refreshed.Detail = "observed again"
	if !sess.SetNetworkReadinessIfEpoch(refreshed, epoch) {
		t.Fatal("derived write was rejected")
	}
	if got := sess.NetworkReadinessEpoch(); got != epoch {
		t.Fatalf("derived write with unchanged status moved the epoch %d -> %d", epoch, got)
	}
	if _, ok := sess.ReplaceNetworkReadinessIfEpoch(
		readinessReport(types.NetworkEnforcementStatusReady),
		epoch,
	); !ok {
		t.Fatal("restore after an unchanged derived write was rejected")
	}
}

// Pruning runs while background lanes are admitted and released. Admission
// takes execAdmissionMu then mu; pruning must never hold mu while asking
// admission, or the two deadlock.
func TestNetworkReadiness_PruneDoesNotDeadlockWithLeaseRelease(t *testing.T) {
	sess := newExecutionTestSession(t)
	const rounds = 2000
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				id := fmt.Sprintf("cmd-%d", i)
				lease, err := sess.AcquireExecution(
					context.Background(),
					backgroundAdmission(id, id, 4),
				)
				if err != nil {
					t.Error(err)
					return
				}
				sess.SetNetworkEnforcement(activeCommandReport(id))
				lease.Release()
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				sess.PruneInactiveNetworkAttachments()
			}
		}()
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("pruning deadlocked with execution lease release")
	}
}
