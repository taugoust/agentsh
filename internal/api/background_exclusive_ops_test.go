package api

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

// provenActiveCommandReport is the report a strict command records once its
// helper gate is attached after a proven preflight.
func provenActiveCommandReport(now time.Time, commandID string) *types.NetworkEnforcement {
	report := provenRebindReport(now)
	report.Status = types.NetworkEnforcementStatusActive
	report.Attachment = &types.NetworkAttachmentEvidence{
		Status:                    types.NetworkEnforcementStatusActive,
		Tier:                      types.NetworkEnforcementTierHelperEBPFProxyRequired,
		Mode:                      "cgroup-connect-gate",
		CommandID:                 commandID,
		CgroupPath:                "cgroup-" + commandID,
		CgroupID:                  7,
		RegistrationID:            "registration-" + commandID,
		HelperAuthenticated:       true,
		ProxyEndpointID:           report.ProxyEndpointID,
		ProxyEndpointIDs:          []string{report.ProxyEndpointID},
		AllowEntries:              1,
		DefaultDeny:               true,
		InitialPolicyLocked:       true,
		PolicyUpdateFailClosed:    true,
		ChildStoppedDuringSetup:   true,
		ProxyRequired:             true,
		ExactProxyOnly:            true,
		AllowedTransport:          "tcp",
		DirectBypassBlocked:       true,
		DirectTCPBlocked:          true,
		LocalNonProxyTCPBlocked:   true,
		UDPBlocked:                true,
		QUICBlocked:               true,
		RawSocketBlockConfigured:  true,
		RawSocketsBlocked:         true,
		UnsupportedTrafficAction:  "deny",
		UnsupportedTrafficBlocked: true,
		Pinned:                    true,
		HelperBindingGeneration:   3,
		CheckedAt:                 now,
	}
	report.Normalize()
	return report
}

func newReadinessTestSession(t *testing.T) *session.Session {
	t.Helper()
	sess, err := session.NewManager(1).Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// A degraded or in-progress session preflight makes new strict commands fail
// closed even while a running sibling's attachment stays listed.
func TestBackgroundExclusiveOps_DegradedReadinessWithActiveSiblingIsNotReady(t *testing.T) {
	sess := newReadinessTestSession(t)
	now := time.Now().UTC()
	sess.SetNetworkEnforcement(provenRebindReport(now))
	sess.SetNetworkEnforcement(provenActiveCommandReport(now, "cmd-bg"))
	if report := sess.NetworkEnforcement(); !networkEnforcementReadyForCommand(report) {
		t.Fatalf("proven readiness with an active sibling is not ready: %+v", report)
	}

	for _, status := range []types.NetworkEnforcementStatus{
		types.NetworkEnforcementStatusDegraded,
		types.NetworkEnforcementStatusFailed,
	} {
		degraded := provenRebindReport(now)
		degraded.Readiness = status
		degraded.Status = status
		degraded.Preflight.Status = status
		degraded.Normalize()
		sess.ReplaceNetworkReadiness(degraded)
		report := sess.NetworkEnforcement()
		if networkEnforcementReadyForCommand(report) || report.NetworkPolicyEnforced {
			t.Fatalf("%s session readiness is ready for a new command: %+v", status, report)
		}
		if len(report.Attachments) != 1 || report.Attachments[0].CommandID != "cmd-bg" {
			t.Fatalf("%s readiness dropped the running attachment: %+v", status, report)
		}
	}

	sess.ReplaceNetworkReadiness(provenRebindReport(time.Now().UTC()))
	if report := sess.NetworkEnforcement(); !networkEnforcementReadyForCommand(report) {
		t.Fatalf("re-proven readiness with an active sibling is not ready: %+v", report)
	}
}

// A refresh that observed readiness before a preflight invalidated it must not
// write the stale ready report back, nor re-add an attachment that ended.
func TestBackgroundExclusiveOps_RefreshDoesNotWriteStaleReadinessOrSiblings(t *testing.T) {
	app, sess, _, _ := newRebindTestApp(t)
	now := time.Now().UTC()
	sess.SetNetworkEnforcement(provenRebindReport(now))
	sess.SetNetworkEnforcement(provenActiveCommandReport(now, "cmd-bg"))

	refreshed := app.refreshNetworkEnforcement(sess.ID)
	if refreshed.Attachment == nil {
		t.Fatalf("refresh did not observe the running attachment: %+v", refreshed)
	}
	if removed, _ := sess.RemoveNetworkAttachment("cmd-bg"); !removed {
		t.Fatal("attachment was not removable")
	}
	app.refreshNetworkEnforcement(sess.ID)
	if sess.NetworkAttachment("cmd-bg") != nil {
		t.Fatal("refresh re-upserted an ended sibling attachment")
	}

	// finishNetworkAttachment reads readiness, then a preflight invalidates it.
	sess.SetNetworkEnforcement(provenActiveCommandReport(now, "cmd-late"))
	_, epoch := sess.NetworkEnforcementWithEpoch()
	inProgress := provenRebindReport(now)
	inProgress.Readiness = types.NetworkEnforcementStatusDegraded
	inProgress.Status = types.NetworkEnforcementStatusDegraded
	inProgress.Normalize()
	sess.ReplaceNetworkReadiness(inProgress)
	if sess.SetNetworkReadinessIfEpoch(provenRebindReport(now), epoch) {
		t.Fatal("stale ready write after invalidation was accepted")
	}
	if networkEnforcementReadyForCommand(sess.NetworkEnforcement()) {
		t.Fatal("stale ready write re-enabled strict commands")
	}
}

// The preflight probe hook reads its own attachment by command ID even when a
// background sibling attaches after it.
func TestBackgroundExclusiveOps_ProbeReadsItsOwnAttachment(t *testing.T) {
	sess := newReadinessTestSession(t)
	now := time.Now().UTC()
	const probeID = "cmd-network-preflight-probe"
	cgroupDir := t.TempDir()
	pid := os.Getpid()
	if err := os.WriteFile(
		filepath.Join(cgroupDir, "cgroup.procs"),
		[]byte(strconv.Itoa(pid)+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	baseHook := func(int) (func() error, error) {
		probe := provenActiveCommandReport(now, probeID)
		probe.Attachment.CgroupPath = cgroupDir
		sess.SetNetworkEnforcement(probe)
		// A background command attaches while the probe is still set up.
		sibling := provenActiveCommandReport(now.Add(time.Minute), "cmd-sibling")
		sess.SetNetworkEnforcement(sibling)
		return func() error { return nil }, nil
	}
	probe := &networkPreflightProbe{}
	hook := probe.hook(sess, probeID, filepath.Join(t.TempDir(), "marker"), baseHook)
	cleanup, err := hook(pid)
	if err != nil {
		t.Fatal(err)
	}
	if newest := sess.NetworkEnforcement(); newest.Attachment.CommandID != "cmd-sibling" {
		t.Fatalf("fixture did not make the sibling newest: %+v", newest.Attachment)
	}
	if probe.attachment == nil || probe.attachment.CommandID != probeID ||
		probe.attachment.CgroupPath != cgroupDir || !probe.childStoppedDuringSetup {
		t.Fatalf("probe captured %+v, want its own attachment", probe.attachment)
	}
	if err := cleanup(); err != nil || !probe.cleanupProven {
		t.Fatalf("probe cleanup err=%v proven=%v", err, probe.cleanupProven)
	}
}
