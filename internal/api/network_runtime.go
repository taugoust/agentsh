package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/limits"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func isNetworkPolicyTestOperation(op string) bool {
	op = strings.ToLower(strings.TrimSpace(op))
	return strings.HasPrefix(op, "net_") || op == "connect"
}

func probeLoopbackProxy(endpoint string) bool {
	conn, err := net.DialTimeout("tcp", endpoint, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func requestedNetworkEnforcement(cfgStrict bool, cfgNetwork bool) types.NetworkEnforcementRequest {
	if requested := strings.TrimSpace(
		os.Getenv(detached.EnvNetworkEnforcementRequested),
	); requested != "" {
		switch types.NetworkEnforcementRequest(requested) {
		case types.NetworkEnforcementRequestNone,
			types.NetworkEnforcementRequestBestEffort,
			types.NetworkEnforcementRequestStrict:
			return types.NetworkEnforcementRequest(requested)
		}
	}
	if cfgStrict {
		return types.NetworkEnforcementRequestStrict
	}
	if cfgNetwork {
		return types.NetworkEnforcementRequestBestEffort
	}
	return types.NetworkEnforcementRequestNone
}

// observedNetworkEnforcement builds a report from runtime objects that already
// exist. It deliberately does not infer helper authentication, direct-bypass
// blocking, or the same-UID tool boundary from launch flags or environment
// variables.
func (a *App) observedNetworkEnforcement(sessionID string) *types.NetworkEnforcement {
	now := time.Now().UTC()
	report := &types.NetworkEnforcement{
		Readiness: types.NetworkEnforcementStatusNone,
		Status:    types.NetworkEnforcementStatusNone,
		Tier:      types.NetworkEnforcementTierNone,
		CheckedAt: now,
	}
	if a == nil || a.cfg == nil {
		report.Status = types.NetworkEnforcementStatusDegraded
		report.Detail = "app configuration is unavailable"
		report.Warning = "runtime network enforcement cannot be proven"
		report.Normalize()
		return report
	}

	ebpfCfg := a.cfg.Sandbox.Network.EBPF
	strict := ebpfCfg.Enforce || ebpfCfg.Required
	configured := a.cfg.Sandbox.Network.Enabled || ebpfCfg.Enabled || strict
	report.Requested = requestedNetworkEnforcement(strict, configured)
	if report.Requested != types.NetworkEnforcementRequestNone {
		report.Readiness = types.NetworkEnforcementStatusDegraded
	}
	// A strict config requests the stopped-child barrier, but configuration is
	// not evidence that the barrier ran. FailClosedSetup is set only by a
	// preflight or per-command transition below.
	report.FailClosedSetup = false

	if a.cgroupMgr != nil {
		if probe := a.cgroupMgr.Probe(); probe != nil {
			report.CgroupMode = string(probe.Mode)
			report.CgroupRoot = strings.TrimSpace(probe.OwnCgroup)
			report.CgroupDelegated = probe.Mode != "" && probe.Mode != limits.ModeUnavailable &&
				report.CgroupRoot != ""
		}
	}

	binding := a.nethelperBindingSnapshot()
	helperSocket := strings.TrimSpace(binding.SocketPath)
	if helperSocket != "" {
		if info, err := os.Stat(helperSocket); err == nil && info.Mode()&os.ModeSocket != 0 {
			report.HelperConfigured = true
		}
	}

	lifecycle, lifecycleErr := a.nethelperLifecycleEvidence(context.Background())
	report.HelperLifecycle = lifecycle
	if lifecycleErr != nil && binding.LeaseID != "" {
		report.Status = types.NetworkEnforcementStatusFailed
		report.Readiness = types.NetworkEnforcementStatusFailed
		report.HelperConfigured = false
		report.HelperAuthenticated = false
		report.Detail = "authenticated nethelper lifecycle check failed: " + boundedLifecycleReason(
			lifecycleErr,
		)
		report.Warning = "strict command execution is disabled until a fresh helper preflight " +
			"succeeds"
		report.Normalize()
		return report
	}

	var sess *session.Session
	if a.sessions != nil && strings.TrimSpace(sessionID) != "" {
		sess, _ = a.sessions.Get(sessionID)
	}
	if sess != nil {
		if proxyURL := strings.TrimSpace(sess.ProxyURL()); proxyURL != "" {
			if endpoint, err := exactLoopbackProxyAddrPort(proxyURL); err == nil {
				report.ProxyEndpointID = endpoint.String()
				report.ProxyReady = probeLoopbackProxy(endpoint.String())
				if !report.ProxyReady {
					report.Warning = "the configured AgentSH proxy endpoint did not accept a " +
						"loopback readiness connection"
				}
			} else {
				report.ProxyReady = false
				report.Warning = "configured proxy endpoint is not an exact loopback IP address " +
					"and port"
			}
		}
		if previous := sess.NetworkEnforcement(); previous != nil {
			// These fields are retained only after an explicit preflight, helper
			// response, or per-command setup transition.
			report.HelperAuthenticated = previous.HelperAuthenticated
			report.Preflight = previous.Preflight
			if previous.Readiness != "" {
				report.Readiness = previous.Readiness
			}
			if previous.Status == types.NetworkEnforcementStatusActive &&
				previous.Attachment != nil {
				report.Status = previous.Status
				report.Tier = previous.Tier
				report.CgroupDelegated = previous.CgroupDelegated
				report.HelperConfigured = previous.HelperConfigured
				report.ToolBoundaryActive = previous.ToolBoundaryActive
				report.ProxyRequired = previous.ProxyRequired
				report.ExactProxyOnly = previous.ExactProxyOnly
				report.AllowedTransport = previous.AllowedTransport
				report.ProxyEndpointID = previous.ProxyEndpointID
				report.DirectBypassBlocked = previous.DirectBypassBlocked
				report.DirectTCPBlocked = previous.DirectTCPBlocked
				report.LocalNonProxyTCPBlocked = previous.LocalNonProxyTCPBlocked
				report.UDPBlocked = previous.UDPBlocked
				report.QUICBlocked = previous.QUICBlocked
				report.CommandDNSRequired = previous.CommandDNSRequired
				report.RawSocketBlockConfigured = previous.RawSocketBlockConfigured
				report.RawSocketsBlocked = previous.RawSocketsBlocked
				report.UnsupportedTrafficAction = previous.UnsupportedTrafficAction
				report.BlockedTrafficClasses = append(
					[]string(nil),
					previous.BlockedTrafficClasses...)
				report.UnsupportedTrafficBlocked = previous.UnsupportedTrafficBlocked
				report.FailClosedSetup = previous.FailClosedSetup
				report.Attachment = previous.Attachment
				report.Attachments = previous.Attachments
				report.Detail = previous.Detail
				report.Warning = previous.Warning
				report.Normalize()
				return report
			}
			if previous.Status == types.NetworkEnforcementStatusFailed {
				report.Status = previous.Status
				report.Readiness = types.NetworkEnforcementStatusFailed
				report.Tier = previous.Tier
				report.FailClosedSetup = previous.FailClosedSetup
				report.Attachment = previous.Attachment
				report.Attachments = previous.Attachments
				report.Detail = previous.Detail
				report.Warning = previous.Warning
				report.Normalize()
				return report
			}
			if previous.Status == types.NetworkEnforcementStatusReady && previous.Proven() &&
				report.CgroupDelegated &&
				report.HelperConfigured &&
				report.ProxyReady {
				report.Status = types.NetworkEnforcementStatusReady
				report.Readiness = types.NetworkEnforcementStatusReady
				report.Tier = previous.Tier
				report.HelperAuthenticated = previous.HelperAuthenticated
				report.ToolBoundaryActive = previous.ToolBoundaryActive
				report.ProxyRequired = previous.ProxyRequired
				report.ExactProxyOnly = previous.ExactProxyOnly
				report.AllowedTransport = previous.AllowedTransport
				report.DirectBypassBlocked = previous.DirectBypassBlocked
				report.DirectTCPBlocked = previous.DirectTCPBlocked
				report.LocalNonProxyTCPBlocked = previous.LocalNonProxyTCPBlocked
				report.UDPBlocked = previous.UDPBlocked
				report.QUICBlocked = previous.QUICBlocked
				report.CommandDNSRequired = previous.CommandDNSRequired
				report.RawSocketBlockConfigured = previous.RawSocketBlockConfigured
				report.RawSocketsBlocked = previous.RawSocketsBlocked
				report.UnsupportedTrafficAction = previous.UnsupportedTrafficAction
				report.BlockedTrafficClasses = append(
					[]string(nil),
					previous.BlockedTrafficClasses...)
				report.UnsupportedTrafficBlocked = previous.UnsupportedTrafficBlocked
				report.FailClosedSetup = previous.FailClosedSetup
				report.Detail = previous.Detail
				report.Warning = previous.Warning
				report.Normalize()
				return report
			}
		}
	}

	switch {
	case report.HelperConfigured && report.ProxyReady && strict:
		report.Status = types.NetworkEnforcementStatusDegraded
		report.Tier = types.NetworkEnforcementTierHelperEBPFProxyRequired
		report.Detail = "delegated cgroup, helper socket, and proxy are available; readiness is " +
			"withheld because helper attachment, direct-bypass behavior, and the same-UID tool " +
			"boundary are not all proven"
	case report.CgroupDelegated:
		report.Status = types.NetworkEnforcementStatusDegraded
		report.Tier = types.NetworkEnforcementTierCgroupDelegated
		report.Detail = "the runtime cgroup probe succeeded, but no authenticated helper/proxy " +
			"command gate is active"
	case report.Requested != types.NetworkEnforcementRequestNone:
		report.Status = types.NetworkEnforcementStatusDegraded
		report.Detail = "network enforcement was requested but runtime prerequisites are " +
			"unavailable"
	default:
		report.Status = types.NetworkEnforcementStatusNone
		report.Detail = "no runtime network gate was requested"
		report.Warning = "no runtime network gate is active; policy decisions do not imply " +
			"traffic enforcement"
	}
	if report.Requested != types.NetworkEnforcementRequestNone {
		report.Warning = "network policy decisions are informational until status is ready; " +
			"autonomous strict startup must refuse this report"
	}
	report.Normalize()
	return report
}

// networkEnforcementReadyForCommand accepts proven session readiness while
// sibling strict commands are active. NetworkEnforcement.Ready intentionally
// remains the idle/autonomous-start predicate.
func networkEnforcementReadyForCommand(report *types.NetworkEnforcement) bool {
	if report == nil {
		return false
	}
	if report.Status == types.NetworkEnforcementStatusReady {
		return report.Ready()
	}
	return report.Status == types.NetworkEnforcementStatusActive && report.Proven()
}

func (a *App) refreshNetworkEnforcement(sessionID string) *types.NetworkEnforcement {
	var sess *session.Session
	var epoch uint64
	if a != nil && a.sessions != nil {
		if found, ok := a.sessions.Get(sessionID); ok {
			sess = found
			epoch = sess.NetworkReadinessEpoch()
		}
	}
	report := a.observedNetworkEnforcement(sessionID)
	if sess != nil && report.Attachment == nil && len(report.Attachments) == 0 {
		// Command entries are owned by their commands; a report carrying them
		// is derived from stored state and must never re-upsert an attachment
		// whose command ended meanwhile. Only session-level evidence is written
		// back, and only if no preflight or rebind replaced readiness since the
		// observation started.
		sess.SetNetworkReadinessIfEpoch(report, epoch)
	}
	return report
}

func (a *App) recordNetworkAttachment(
	sessionID, commandID, cgroupPath string,
	cgroupID uint64,
	tier types.NetworkEnforcementTier,
	registrationID string,
	helperAuthenticated bool,
	proxyEndpoints []string,
	allowEntries, denyEntries int,
	defaultDeny, proxyRequired, pinned, reloaded bool,
	helperGeneration uint64,
	helperLeaseID string,
) {
	if a == nil || a.sessions == nil {
		return
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		return
	}
	report := a.observedNetworkEnforcement(sessionID)
	preflightReady := report.Preflight != nil && report.Preflight.Proven()
	directBlocked := proxyRequired && defaultDeny
	unsupportedTrafficAction := "policy-map"
	var blockedTraffic []string
	if proxyRequired {
		unsupportedTrafficAction = "deny"
		blockedTraffic = []string{"direct-tcp", "local-non-proxy-tcp", "udp", "quic", "command-dns"}
		if preflightReady {
			blockedTraffic = append(blockedTraffic, "raw-ip", "packet")
		}
	}
	report.Status = types.NetworkEnforcementStatusActive
	report.Tier = tier
	report.CgroupDelegated = true
	report.HelperConfigured = true
	report.HelperAuthenticated = helperAuthenticated
	report.ToolBoundaryActive = preflightReady
	report.FailClosedSetup = true
	report.ProxyRequired = proxyRequired
	report.ExactProxyOnly = proxyRequired
	report.AllowedTransport = "policy-map"
	if proxyRequired {
		report.AllowedTransport = "tcp"
	}
	report.DirectBypassBlocked = directBlocked
	report.DirectTCPBlocked = directBlocked
	report.LocalNonProxyTCPBlocked = directBlocked
	report.UDPBlocked = directBlocked
	report.QUICBlocked = directBlocked
	report.CommandDNSRequired = !proxyRequired
	report.RawSocketBlockConfigured = proxyRequired
	// Raw and unsupported classes are command-scoped only after the disposable
	// command-jail probe proved the installed filter and boundary. Attachment
	// success by itself must not manufacture these observations.
	report.RawSocketsBlocked = preflightReady && proxyRequired
	report.UnsupportedTrafficAction = unsupportedTrafficAction
	report.BlockedTrafficClasses = blockedTraffic
	report.UnsupportedTrafficBlocked = preflightReady && proxyRequired
	proxyEndpoint := ""
	if len(proxyEndpoints) > 0 {
		proxyEndpoint = proxyEndpoints[0]
	} else if preflightReady {
		proxyEndpoint = report.Preflight.ProxyEndpointID
	}
	if proxyEndpoint != "" {
		report.ProxyEndpointID = proxyEndpoint
	}
	report.Attachment = &types.NetworkAttachmentEvidence{
		Status:                    types.NetworkEnforcementStatusActive,
		Tier:                      tier,
		Mode:                      string(nethelper.BuiltinModeCgroupConnectGate),
		CommandID:                 commandID,
		CgroupPath:                cgroupPath,
		CgroupID:                  cgroupID,
		RegistrationID:            registrationID,
		HelperAuthenticated:       helperAuthenticated,
		ProxyEndpointID:           proxyEndpoint,
		ProxyEndpointIDs:          append([]string(nil), proxyEndpoints...),
		AllowEntries:              allowEntries,
		DenyEntries:               denyEntries,
		DefaultDeny:               defaultDeny,
		InitialPolicyLocked:       true,
		PolicyUpdateFailClosed:    true,
		ChildStoppedDuringSetup:   true,
		ProxyRequired:             proxyRequired,
		ExactProxyOnly:            proxyRequired,
		AllowedTransport:          report.AllowedTransport,
		DirectBypassBlocked:       directBlocked,
		DirectTCPBlocked:          directBlocked,
		LocalNonProxyTCPBlocked:   directBlocked,
		UDPBlocked:                directBlocked,
		QUICBlocked:               directBlocked,
		CommandDNSRequired:        !proxyRequired,
		RawSocketBlockConfigured:  proxyRequired,
		RawSocketsBlocked:         preflightReady && proxyRequired,
		UnsupportedTrafficAction:  unsupportedTrafficAction,
		BlockedTrafficClasses:     append([]string(nil), blockedTraffic...),
		UnsupportedTrafficBlocked: preflightReady && proxyRequired,
		TransparentRedirect:       false,
		Pinned:                    pinned,
		Reloaded:                  reloaded,
		HelperBindingGeneration:   helperGeneration,
		HelperLeaseID:             helperLeaseID,
		CheckedAt:                 time.Now().UTC(),
		Detail: "helper registration, locked initial state, and exact proxy " +
			"default-deny map update succeeded before command resume",
	}
	if preflightReady {
		report.Detail = "a per-command helper proxy-required gate is active after the disposable " +
			"boundary and bypass preflight passed"
		report.Warning = ""
	} else {
		report.Detail = "a per-command helper proxy-required gate is active; full session " +
			"enforcement is not claimed without the installed same-UID boundary and " +
			"unsupported-traffic preflight"
		report.Warning = "active attachment evidence does not by itself prove the installed tool " +
			"boundary or raw-socket denial"
	}
	report.Normalize()
	sess.SetNetworkEnforcement(report)
	a.emitNetworkEnforcementEvidence("network_enforcement_active", sessionID, commandID, report)
}

func (a *App) recordDirectNetworkAttachment(
	sessionID, commandID, cgroupPath string,
	cgroupID uint64,
	proxyEndpoints []string,
	allowEntries, denyEntries int,
	defaultDeny, proxyRequired bool,
) {
	if a == nil || a.sessions == nil {
		return
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		return
	}
	report := a.observedNetworkEnforcement(sessionID)
	directBlocked := proxyRequired && defaultDeny
	blockedTraffic := []string{"direct-tcp", "local-non-proxy-tcp", "udp", "quic", "command-dns"}
	report.Status = types.NetworkEnforcementStatusActive
	report.Tier = types.NetworkEnforcementTierCgroupDelegated
	report.CgroupDelegated = true
	report.HelperAuthenticated = false
	report.FailClosedSetup = true
	report.ProxyRequired = proxyRequired
	report.ExactProxyOnly = proxyRequired
	report.AllowedTransport = "policy-map"
	if proxyRequired {
		report.AllowedTransport = "tcp"
	}
	report.DirectBypassBlocked = directBlocked
	report.DirectTCPBlocked = directBlocked
	report.LocalNonProxyTCPBlocked = directBlocked
	report.UDPBlocked = directBlocked
	report.QUICBlocked = directBlocked
	report.CommandDNSRequired = !proxyRequired
	report.RawSocketBlockConfigured = proxyRequired
	report.RawSocketsBlocked = false
	report.UnsupportedTrafficAction = "deny"
	report.BlockedTrafficClasses = blockedTraffic
	report.UnsupportedTrafficBlocked = false
	proxyEndpoint := ""
	if len(proxyEndpoints) > 0 {
		proxyEndpoint = proxyEndpoints[0]
		report.ProxyEndpointID = proxyEndpoint
	}
	report.Attachment = &types.NetworkAttachmentEvidence{
		Status:                    types.NetworkEnforcementStatusActive,
		Tier:                      types.NetworkEnforcementTierCgroupDelegated,
		Mode:                      string(nethelper.BuiltinModeCgroupConnectGate),
		CommandID:                 commandID,
		CgroupPath:                cgroupPath,
		CgroupID:                  cgroupID,
		HelperAuthenticated:       false,
		ProxyEndpointID:           proxyEndpoint,
		ProxyEndpointIDs:          append([]string(nil), proxyEndpoints...),
		AllowEntries:              allowEntries,
		DenyEntries:               denyEntries,
		DefaultDeny:               defaultDeny,
		InitialPolicyLocked:       true,
		PolicyUpdateFailClosed:    true,
		ChildStoppedDuringSetup:   true,
		ProxyRequired:             proxyRequired,
		ExactProxyOnly:            proxyRequired,
		AllowedTransport:          report.AllowedTransport,
		DirectBypassBlocked:       directBlocked,
		DirectTCPBlocked:          directBlocked,
		LocalNonProxyTCPBlocked:   directBlocked,
		UDPBlocked:                directBlocked,
		QUICBlocked:               directBlocked,
		CommandDNSRequired:        !proxyRequired,
		RawSocketBlockConfigured:  proxyRequired,
		RawSocketsBlocked:         false,
		UnsupportedTrafficAction:  "deny",
		BlockedTrafficClasses:     append([]string(nil), blockedTraffic...),
		UnsupportedTrafficBlocked: false,
		TransparentRedirect:       false,
		CheckedAt:                 time.Now().UTC(),
		Detail: "in-process locked initial state, exact proxy map update, and " +
			"fixed-program attachment succeeded before command resume",
	}
	report.Detail = "a per-command in-process proxy-required cgroup eBPF gate is active; helper " +
		"crash persistence and the installed same-UID boundary are not proven"
	report.Warning = "in-process attachment is degraded and cannot claim full network policy " +
		"enforcement"
	report.Normalize()
	sess.SetNetworkEnforcement(report)
	a.emitNetworkEnforcementEvidence(
		"network_enforcement_active_degraded",
		sessionID,
		commandID,
		report,
	)
}

func (a *App) recordNetworkAttachmentEnded(sessionID, commandID string) {
	a.finishNetworkAttachment(sessionID, commandID, false)
}

func (a *App) recordNetworkSetupRefusalCleaned(sessionID, commandID string) {
	a.finishNetworkAttachment(sessionID, commandID, true)
}

func (a *App) finishNetworkAttachment(sessionID, commandID string, resolveSetupRefusal bool) {
	if a == nil || a.sessions == nil {
		return
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		return
	}
	removed := false
	stickyFailure := false
	if resolveSetupRefusal {
		removed = sess.ResolveNetworkSetupRefusal(commandID)
	} else {
		removed, stickyFailure = sess.RemoveNetworkAttachment(commandID)
	}
	if !removed || stickyFailure {
		// Cleanup failure is sticky. A stale or reordered success callback can
		// neither erase it nor remove a sibling command's attachment.
		return
	}
	a.pruneRetiredNethelperBindings()

	report, epoch := sess.NetworkEnforcementWithEpoch()
	if report == nil {
		report = a.observedNetworkEnforcement(sessionID)
	}
	if report == nil {
		return
	}
	if report.Attachment == nil && report.Status != types.NetworkEnforcementStatusFailed {
		proven := report.Preflight != nil && report.Preflight.Proven()
		switch {
		case proven && report.Readiness != types.NetworkEnforcementStatusReady:
			// The session readiness was invalidated (a preflight or rebind is
			// in progress, or a refresh degraded it). Ending a command must
			// never promote it back to ready; only the readiness owner does.
		case proven:
			// Readiness is session-scoped and already ready. Ending the final
			// command removes only its attachment and retains the preflight.
			report.Status = types.NetworkEnforcementStatusReady
			report.Readiness = types.NetworkEnforcementStatusReady
			report.Detail = "session preflight remains ready; the completed command attachment " +
				"was cleaned successfully"
			report.Warning = ""
			report.Attachments = nil
			report.Normalize()
			sess.SetNetworkReadinessIfEpoch(report, epoch)
		default:
			report.Status = types.NetworkEnforcementStatusDegraded
			report.Readiness = types.NetworkEnforcementStatusDegraded
			report.ProxyRequired = false
			report.ExactProxyOnly = false
			report.AllowedTransport = ""
			report.DirectBypassBlocked = false
			report.DirectTCPBlocked = false
			report.LocalNonProxyTCPBlocked = false
			report.UDPBlocked = false
			report.QUICBlocked = false
			report.CommandDNSRequired = false
			report.RawSocketBlockConfigured = false
			report.RawSocketsBlocked = false
			report.UnsupportedTrafficAction = ""
			report.BlockedTrafficClasses = nil
			report.UnsupportedTrafficBlocked = false
			report.FailClosedSetup = report.Preflight != nil &&
				report.Preflight.FailClosedBarrierProven
			report.Detail = "a disposable or completed command attachment was observed; no " +
				"proven session preflight is available"
			report.Warning = "network policy enforcement is not ready for strict autonomous startup"
			report.Attachments = nil
			report.Normalize()
			sess.SetNetworkReadinessIfEpoch(report, epoch)
		}
		// The writes above preserve an attachment that may have started after
		// the exact removal and never overwrite readiness that a preflight or
		// rebind replaced after this report was read.
	}
	current := sess.NetworkEnforcement()
	if current == nil {
		current = report
	}
	if resolveSetupRefusal && a.detachedRuntime != nil {
		// The refusal was published as failed before teardown. Repair detached
		// lifecycle metadata immediately once fail-closed cleanup is proven.
		_ = a.detachedRuntime.UpdateNetwork(current)
	}
	a.emitNetworkEnforcementEvidence("network_enforcement_inactive", sessionID, commandID, current)
}

// recordNetworkCleanupDeferred ends a command attachment whose registering
// helper was retired by a rebind and is gone. The pinned gate keeps the
// command cgroup fail-closed. The gone helper cannot remove it. Only an
// ephemeral lease's pins are deferred (see nethelperBindingPinsReapable): they
// are under the lease's own pin root and stay until the next ephemeral helper
// bootstrap for the same UID runs its stale pin-lease reaper
// (reapStaleEphemeralPinLeases), which removes them once the cgroups are gone.
// This is recorded as deferred, not as a sticky failure.
func (a *App) recordNetworkCleanupDeferred(
	sessionID, commandID string,
	deferred *nethelperCleanupDeferredError,
) {
	if a == nil {
		return
	}
	fields := map[string]any{
		"phase":                   "cleanup-retired-helper",
		"cleanup_deferred_to":     "next-ephemeral-nethelper-bootstrap-stale-pin-lease-reaper",
		"network_policy_enforced": false,
	}
	if deferred != nil {
		fields["error"] = deferred.cause.Error()
		fields["helper_binding_generation"] = deferred.generation
		fields["helper_lease_id"] = deferred.leaseID
	}
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "network_enforcement_cleanup_deferred",
		SessionID: sessionID,
		CommandID: commandID,
		Fields:    fields,
	}
	if a.store != nil {
		_ = a.store.AppendEvent(context.Background(), ev)
	}
	if a.broker != nil {
		a.broker.Publish(ev)
	}
	a.finishNetworkAttachment(sessionID, commandID, false)
}

func isNetworkPreflightProbeCommand(commandID string) bool {
	return strings.HasPrefix(commandID, "cmd-network-preflight-")
}

func isNetworkPreExecFailure(err error) bool {
	if err == nil {
		return false
	}
	var typed *preExecEnforcementError
	if errors.As(err, &typed) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"post-start hook",
		"post-start cleanup",
		"pre-exec",
		"command jail",
		"command-jail",
		"command boundary",
		"command-boundary",
		"resume traced process",
		"wrapper ready",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

type networkSetupRefusalError struct {
	err             error
	cleanupComplete atomic.Bool
}

func (e *networkSetupRefusalError) Error() string { return e.err.Error() }
func (e *networkSetupRefusalError) Unwrap() error { return e.err }

func newNetworkSetupRefusalError(err error) *networkSetupRefusalError {
	return &networkSetupRefusalError{err: err}
}

func (e *networkSetupRefusalError) markCleanupComplete() {
	if e != nil {
		e.cleanupComplete.Store(true)
	}
}

func shouldRecordNetworkEnforcementFailure(err error) bool {
	if onlyNetworkNotReadyRefusal(err) {
		// Refused by the readiness gate before any resource existed.
		return false
	}
	var refusal *networkSetupRefusalError
	if errors.As(err, &refusal) && refusal.cleanupComplete.Load() {
		return false
	}
	var commandLocal *commandLocalSetupError
	if errors.As(err, &commandLocal) {
		// A per-command release step failed after enforcement succeeded and the
		// attempt was torn down; the session preflight is still valid.
		return false
	}
	if failure := commandJailFailureFrom(err); failure != nil && failure.boundaryCleanupComplete() {
		// Dispatch may remain ambiguous after an attempted GO and must not be
		// retried. It is nevertheless command-local once every process, handler,
		// helper/eBPF registration, and cgroup has been reaped or removed; the
		// session-scoped preflight remains valid for future commands.
		return false
	}
	return isNetworkPreExecFailure(err)
}

// onlyNetworkNotReadyRefusal reports whether err is a readiness-gate refusal
// and nothing else. Command-jail finalization joins wrapper reap, handler and
// cleanup failures onto the setup error; any such joined failure must still be
// recorded, so a multi-error matches only if it wraps the refusal alone.
func onlyNetworkNotReadyRefusal(err error) bool {
	for err != nil {
		if err == errNetworkNotReadyForCommand {
			return true
		}
		switch unwrapped := err.(type) {
		case interface{ Unwrap() []error }:
			var only error
			count := 0
			for _, child := range unwrapped.Unwrap() {
				if child != nil {
					only = child
					count++
				}
			}
			if count != 1 {
				return false
			}
			err = only
		case interface{ Unwrap() error }:
			err = unwrapped.Unwrap()
		default:
			return false
		}
	}
	return false
}

func (a *App) recordNetworkEnforcementFailure(sessionID, commandID string, err error) {
	if a == nil || a.sessions == nil {
		return
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		return
	}
	report := a.observedNetworkEnforcement(sessionID)
	report.Status = types.NetworkEnforcementStatusFailed
	report.Readiness = types.NetworkEnforcementStatusFailed
	report.FailClosedSetup = true
	report.ProxyRequired = false
	report.ExactProxyOnly = false
	report.AllowedTransport = ""
	report.DirectBypassBlocked = false
	report.DirectTCPBlocked = false
	report.LocalNonProxyTCPBlocked = false
	report.UDPBlocked = false
	report.QUICBlocked = false
	report.CommandDNSRequired = false
	report.RawSocketBlockConfigured = false
	report.RawSocketsBlocked = false
	report.UnsupportedTrafficAction = "deny"
	report.BlockedTrafficClasses = nil
	report.UnsupportedTrafficBlocked = false
	report.Attachment = &types.NetworkAttachmentEvidence{
		Status:    types.NetworkEnforcementStatusFailed,
		CommandID: commandID,
		CheckedAt: time.Now().UTC(),
	}
	if err != nil {
		report.Detail = "command network setup failed before resume: " + err.Error()
	} else {
		report.Detail = "command network setup failed before resume"
	}
	report.Warning = "command execution was refused because required runtime network setup failed"
	report.Normalize()
	sess.SetNetworkEnforcement(report)
	if a.detachedRuntime != nil {
		_ = a.detachedRuntime.UpdateNetwork(report)
	}
	a.emitNetworkEnforcementEvidence("network_enforcement_failed", sessionID, commandID, report)
}

func (a *App) recordNetworkCleanupFailure(sessionID, commandID string, err error) {
	if a == nil || a.sessions == nil {
		return
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		return
	}
	report := a.observedNetworkEnforcement(sessionID)
	report.Status = types.NetworkEnforcementStatusFailed
	report.Readiness = types.NetworkEnforcementStatusFailed
	report.ProxyRequired = false
	report.ExactProxyOnly = false
	report.AllowedTransport = ""
	report.DirectBypassBlocked = false
	report.DirectTCPBlocked = false
	report.LocalNonProxyTCPBlocked = false
	report.UDPBlocked = false
	report.QUICBlocked = false
	report.CommandDNSRequired = false
	report.RawSocketBlockConfigured = false
	report.RawSocketsBlocked = false
	report.UnsupportedTrafficAction = "deny"
	report.BlockedTrafficClasses = nil
	report.UnsupportedTrafficBlocked = false
	if report.Attachment == nil || report.Attachment.CommandID != commandID {
		report.Attachment = &types.NetworkAttachmentEvidence{
			Status:    types.NetworkEnforcementStatusFailed,
			CommandID: commandID,
			CheckedAt: time.Now().UTC(),
		}
	} else {
		report.Attachment.Status = types.NetworkEnforcementStatusFailed
		report.Attachment.CheckedAt = time.Now().UTC()
	}
	if err != nil {
		report.Detail = "command network cleanup failed: " + err.Error()
	} else {
		report.Detail = "command network cleanup failed"
	}
	report.Warning = "helper or cgroup resources may remain pinned fail closed; operator cleanup " +
		"may be required"
	report.Normalize()
	sess.SetNetworkEnforcement(report)
	if a.detachedRuntime != nil {
		_ = a.detachedRuntime.UpdateNetwork(report)
	}
	a.emitNetworkEnforcementEvidence(
		"network_enforcement_cleanup_failed",
		sessionID,
		commandID,
		report,
	)
}

func (a *App) emitNetworkEnforcementEvidence(
	eventType, sessionID, commandID string,
	report *types.NetworkEnforcement,
) {
	if a == nil || report == nil {
		return
	}
	fields := networkEnforcementMap(report)
	if fields == nil {
		fields = map[string]any{"network_policy_enforced": false}
	}
	// The report schema has no credential fields. Registration IDs are already
	// one-way evidence IDs, never the helper-selected opaque handle.
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      eventType,
		SessionID: sessionID,
		CommandID: commandID,
		Fields:    fields,
	}
	if a.store != nil {
		_ = a.store.AppendEvent(context.Background(), ev)
	}
	if a.broker != nil {
		a.broker.Publish(ev)
	}
}

func networkEnforcementMap(report *types.NetworkEnforcement) map[string]any {
	if report == nil {
		return nil
	}
	data, err := json.Marshal(report)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil
	}
	return out
}

type networkRuntimeProbeResult struct {
	MarkerWritten              bool   `json:"marker_written"`
	ProxyConnectProven         bool   `json:"proxy_connect_proven"`
	LocalDirectTCPBlocked      bool   `json:"local_direct_tcp_blocked"`
	UDPBlocked                 bool   `json:"udp_blocked"`
	RawSocketsBlocked          bool   `json:"raw_sockets_blocked"`
	PrivateProcProven          bool   `json:"private_proc_proven"`
	CgroupFSHidden             bool   `json:"cgroupfs_hidden"`
	HelperSocketHidden         bool   `json:"helper_socket_hidden"`
	CredentialSourceHidden     bool   `json:"credential_source_hidden"`
	ControlPathsHidden         bool   `json:"control_paths_hidden"`
	ReservedEnvScrubbed        bool   `json:"reserved_env_scrubbed"`
	InheritedDescriptorsClosed bool   `json:"inherited_descriptors_closed"`
	NoNewPrivileges            bool   `json:"no_new_privs"`
	CapabilitiesDropped        bool   `json:"capabilities_dropped"`
	Detail                     string `json:"detail,omitempty"`
}

type networkRuntimeProbeOptions struct {
	MarkerPath        string
	ProxyEndpoint     string
	DirectTCPEndpoint string
	UDPEndpoint       string
	CgroupRoot        string
	HelperSocket      string
	CredentialFile    string
	ControlPath       string
	InheritedFile     string
}

// runNetworkEnforcementPreflight executes two disposable stopped children. The
// first is intentionally refused and proves that the release barrier leaves
// user code stopped. The second traverses the production command-jail and
// cgroup hook, causing real helper registration, fixed-program attachment,
// locked default-deny map update, local-only bypass probes, and helper cleanup.
func (a *App) runNetworkEnforcementPreflight(
	ctx context.Context,
	sessionID string,
) *types.NetworkEnforcement {
	return a.runNetworkEnforcementPreflightMode(ctx, sessionID, false)
}

// runNetworkEnforcementPreflightForRebind runs the preflight against a staged
// candidate binding. The caller already holds execution admission and commits
// the returned report itself, after its own post-preflight checks, so the
// session never reports ready for a binding that may still be rolled back.
func (a *App) runNetworkEnforcementPreflightForRebind(
	ctx context.Context,
	sessionID string,
) *types.NetworkEnforcement {
	return a.runNetworkEnforcementPreflightMode(ctx, sessionID, true)
}

func (a *App) runNetworkEnforcementPreflightMode(
	ctx context.Context,
	sessionID string,
	rebind bool,
) *types.NetworkEnforcement {
	acquireExec := !rebind
	report := a.observedNetworkEnforcement(sessionID)
	if report.Requested == types.NetworkEnforcementRequestNone {
		report.Readiness = types.NetworkEnforcementStatusNone
		report.Status = types.NetworkEnforcementStatusNone
		report.Preflight = nil
		report.Normalize()
		if a != nil && a.sessions != nil {
			if sess, ok := a.sessions.Get(sessionID); ok {
				sess.SetNetworkEnforcement(report)
			}
		}
		return report
	}

	checkedAt := time.Now().UTC()
	preflight := &types.NetworkPreflightEvidence{
		Status:    types.NetworkEnforcementStatusDegraded,
		CheckedAt: checkedAt,
	}
	if a == nil || a.cfg == nil || a.sessions == nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			nil,
			report,
			preflight,
			"runtime preflight dependencies are unavailable",
			false,
		)
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			nil,
			report,
			preflight,
			"session is unavailable",
			false,
		)
	}
	// A rebind commits the result itself; finishing must not write it.
	commitTo := sess
	if rebind {
		commitTo = nil
	}
	if acquireExec {
		// Exclusive against foreground and child lanes, but running background
		// lanes keep their attachments and new ones wait until the preflight
		// has committed its result.
		unlock, err := sess.LockExecBlockingNewBackground(ctx)
		if err != nil {
			return a.finishNetworkEnforcementPreflight(
				sessionID,
				nil,
				report,
				preflight,
				"network preflight execution admission was cancelled: "+err.Error(),
				false,
			)
		}
		defer unlock()
		// Admission may have waited for foreground and child commands and
		// their attachments to drain. Re-observe only after that drain before
		// replacing readiness.
		report = a.observedNetworkEnforcement(sessionID)
	}

	// Invalidate any older ready object before touching disposable resources. A
	// failed or interrupted recheck must never leave a stale true claim behind.
	report.Readiness = types.NetworkEnforcementStatusDegraded
	report.Status = types.NetworkEnforcementStatusDegraded
	report.NetworkPolicyEnforced = false
	report.Preflight = preflight
	report.Attachment = nil
	report.Attachments = nil
	report.Warning = "runtime network preflight is in progress; previous readiness is invalid"
	report.Normalize()
	a.invalidateNetworkReadiness(sess, report)
	if a.networkPreflightProbeForTest != nil {
		evidence, detail, ready := a.networkPreflightProbeForTest(ctx, sessionID)
		if evidence != nil {
			preflight = evidence
		}
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			detail,
			ready,
		)
	}

	if runtime.GOOS != "linux" {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"proxy-required preflight is only available on Linux",
			false,
		)
	}
	if launchMode := strings.TrimSpace(
		os.Getenv(detached.EnvSupervisorLaunchMode),
	); launchMode != "systemd-user-delegated" {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the supervisor was not launched through the supported delegated systemd "+
				"user-service path",
			false,
		)
	}
	if !supportedDelegatedSupervisorCgroup(report.CgroupRoot) {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the observed cgroup root is not the delegated AgentSH transient supervisor unit",
			false,
		)
	}
	if !commandJailRequired(a.cfg) {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the strict command jail is not required by this runtime configuration",
			false,
		)
	}
	if !a.cfg.Approvals.Enabled || a.approvals == nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the synchronous AgentSH approval resolver is unavailable",
			false,
		)
	}
	if a.ptraceTracer != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"strict command-jail preflight cannot run with ptrace execution",
			false,
		)
	}
	binding := a.nethelperBindingSnapshot()
	if strings.TrimSpace(binding.Credential) == "" {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the trusted supervisor has no in-memory nethelper instance credential",
			false,
		)
	}
	if strings.TrimSpace(binding.CredentialFile) == "" {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the installed protected nethelper credential source was not supplied",
			false,
		)
	}
	helperSocket := strings.TrimSpace(binding.SocketPath)
	if helperSocket == "" {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the privileged nethelper socket is not configured",
			false,
		)
	}

	proxyURL := strings.TrimSpace(sess.ProxyURL())
	proxyAddr, err := exactLoopbackProxyAddrPort(proxyURL)
	if err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"resolve exact AgentSH proxy listener: "+err.Error(),
			false,
		)
	}
	preflight.ProxyEndpointID = proxyAddr.String()
	preflight.ProxyListenerProven = probeLoopbackProxy(proxyAddr.String())
	if !preflight.ProxyListenerProven {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the actual AgentSH proxy listener did not accept a readiness connection",
			false,
		)
	}

	tcpListener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", "0"))
	if err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"start local direct-bypass TCP listener: "+err.Error(),
			false,
		)
	}
	defer tcpListener.Close()
	tcpAccepted := make(chan bool, 1)
	go func() {
		conn, acceptErr := tcpListener.Accept()
		if acceptErr == nil {
			_ = conn.Close()
			tcpAccepted <- true
			return
		}
		tcpAccepted <- false
	}()

	udpAddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort("127.0.0.1", "0"))
	if err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"resolve local UDP probe listener: "+err.Error(),
			false,
		)
	}
	udpListener, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"start local UDP probe listener: "+err.Error(),
			false,
		)
	}
	defer udpListener.Close()

	probeDir := strings.TrimSpace(sess.RuntimeTmpPath())
	if probeDir == "" {
		probeDir = os.TempDir()
	}
	if err := os.MkdirAll(probeDir, 0o700); err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"prepare disposable preflight directory: "+err.Error(),
			false,
		)
	}
	probeID := "network-preflight-" + uuid.NewString()
	refusalMarker := filepath.Join(probeDir, probeID+"-refusal-marker")
	runtimeMarker := filepath.Join(probeDir, probeID+"-runtime-marker")
	inheritedPath := filepath.Join(probeDir, probeID+"-inherited-fd")
	defer os.Remove(refusalMarker)
	defer os.Remove(runtimeMarker)
	defer os.Remove(inheritedPath)

	probeOpts := networkRuntimeProbeOptions{
		ProxyEndpoint:     proxyAddr.String(),
		DirectTCPEndpoint: tcpListener.Addr().String(),
		UDPEndpoint:       udpListener.LocalAddr().String(),
		CgroupRoot:        report.CgroupRoot,
		HelperSocket:      helperSocket,
		CredentialFile:    binding.CredentialFile,
		ControlPath:       a.cfg.Server.UnixSocket.Path,
	}
	if strings.TrimSpace(probeOpts.ControlPath) == "" {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"the detached supervisor control socket path is unavailable for boundary probing",
			false,
		)
	}

	barrierProven, barrierDetail := a.proveNetworkPreExecRefusal(
		ctx,
		sess,
		sessionID,
		probeID+"-refusal",
		refusalMarker,
		probeOpts,
	)
	preflight.FailClosedBarrierProven = barrierProven
	preflight.RefusalLeftChildStopped = barrierProven
	if !barrierProven {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			barrierDetail,
			false,
		)
	}

	inheritedFile, err := os.OpenFile(inheritedPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"create inherited-descriptor sentinel: "+err.Error(),
			false,
		)
	}
	defer inheritedFile.Close()
	probeOpts.MarkerPath = runtimeMarker
	probeOpts.InheritedFile = inheritedPath

	commandID := "cmd-" + probeID
	preflight.CommandID = commandID
	sess.SetCurrentCommandID(commandID)
	wrappedReq, extra, err := a.prepareNetworkRuntimeProbe(sessionID, sess, commandID, probeOpts)
	if err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			err.Error(),
			false,
		)
	}
	if !commandBoundaryRequired(extra) {
		closePreStartProcessFiles(extra)
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"strict wrapper did not select the command-jail boundary",
			false,
		)
	}
	extra.extraFiles = append(extra.extraFiles, inheritedFile)

	baseHook := a.cgroupHook(sessionID, commandID, policy.Limits{}, extra)
	if baseHook == nil {
		closePreStartProcessFiles(extra)
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"runtime cgroup hook is unavailable",
			false,
		)
	}
	probe := &networkPreflightProbe{}
	probeHook := probe.hook(sess, commandID, runtimeMarker, baseHook)

	exitCode, stdout, _, _, _, _, _, _, runErr := runCommandWithResources(
		ctx,
		sess,
		commandID,
		wrappedReq,
		a.cfg,
		policy.ResolvedEnvPolicy{},
		0,
		probeHook,
		extra,
		nil,
		sessionID,
		nil,
	)
	// Cleanup may have completed even when execution, exit-status, or evidence
	// decoding fails below. Persist that proof before every post-run return.
	attachment := probe.attachment
	childStoppedDuringSetup := probe.childStoppedDuringSetup
	captureNetworkPreflightRunEvidence(preflight, report, attachment, probe.cleanupProven)
	if runErr != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"disposable runtime probe failed: "+runErr.Error(),
			false,
		)
	}
	if exitCode != 0 {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			fmt.Sprintf("disposable runtime probe exited %d", exitCode),
			false,
		)
	}
	var runtimeProbe networkRuntimeProbeResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &runtimeProbe); err != nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"decode disposable runtime probe evidence: "+err.Error(),
			false,
		)
	}

	directListenerUnreached := true
	select {
	case accepted := <-tcpAccepted:
		directListenerUnreached = !accepted
	case <-time.After(200 * time.Millisecond):
	}
	udpListenerUnreached := false
	_ = udpListener.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	udpBuffer := make([]byte, 64)
	if _, _, readErr := udpListener.ReadFromUDP(udpBuffer); readErr != nil {
		var netErr net.Error
		udpListenerUnreached = errors.As(readErr, &netErr) && netErr.Timeout()
	}

	if attachment == nil {
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			"disposable helper attachment evidence is missing",
			false,
		)
	}
	preflight.CgroupPath = attachment.CgroupPath
	preflight.CgroupID = attachment.CgroupID
	preflight.RegistrationID = attachment.RegistrationID
	preflight.CgroupPlacementProven = childStoppedDuringSetup && attachment.CgroupID != 0 &&
		strings.TrimSpace(attachment.CgroupPath) != ""
	preflight.HelperAuthenticated = attachment.HelperAuthenticated
	preflight.HelperAttachProven = attachment.Status == types.NetworkEnforcementStatusActive &&
		attachment.Tier == types.NetworkEnforcementTierHelperEBPFProxyRequired
	preflight.DefaultDenyMapProven = attachment.DefaultDeny && attachment.AllowEntries > 0
	preflight.InitialPolicyLocked = attachment.InitialPolicyLocked
	preflight.PolicyUpdateFailClosed = attachment.PolicyUpdateFailClosed
	preflight.HelperCleanupProven = probe.cleanupProven
	preflight.Pinned = attachment.Pinned
	preflight.Reloaded = attachment.Reloaded
	preflight.ProxyConnectProven = runtimeProbe.ProxyConnectProven
	preflight.ToolBoundaryProven = runtimeProbe.PrivateProcProven && runtimeProbe.CgroupFSHidden &&
		runtimeProbe.HelperSocketHidden &&
		runtimeProbe.CredentialSourceHidden &&
		runtimeProbe.ControlPathsHidden &&
		runtimeProbe.ReservedEnvScrubbed &&
		runtimeProbe.InheritedDescriptorsClosed &&
		runtimeProbe.NoNewPrivileges &&
		runtimeProbe.CapabilitiesDropped
	preflight.PrivateProcProven = runtimeProbe.PrivateProcProven
	preflight.CgroupFSHidden = runtimeProbe.CgroupFSHidden
	preflight.HelperSocketHidden = runtimeProbe.HelperSocketHidden
	preflight.CredentialSourceHidden = runtimeProbe.CredentialSourceHidden
	preflight.ControlPathsHidden = runtimeProbe.ControlPathsHidden
	preflight.ReservedEnvScrubbed = runtimeProbe.ReservedEnvScrubbed
	preflight.InheritedDescriptorsClosed = runtimeProbe.InheritedDescriptorsClosed
	preflight.NoNewPrivileges = runtimeProbe.NoNewPrivileges
	preflight.CapabilitiesDropped = runtimeProbe.CapabilitiesDropped
	preflight.LocalDirectTCPBlocked = runtimeProbe.LocalDirectTCPBlocked && directListenerUnreached
	preflight.DirectBypassProven = preflight.LocalDirectTCPBlocked
	preflight.UDPBlocked = runtimeProbe.UDPBlocked && udpListenerUnreached
	preflight.RawSocketsBlocked = runtimeProbe.RawSocketsBlocked
	preflight.UnsupportedTrafficProven = preflight.UDPBlocked && preflight.RawSocketsBlocked
	preflight.ChildStoppedDuringSetup = childStoppedDuringSetup && runtimeProbe.MarkerWritten
	preflight.Status = types.NetworkEnforcementStatusReady

	if !preflight.Proven() {
		detail := "disposable preflight completed but one or more required observations were " +
			"not proven"
		if strings.TrimSpace(runtimeProbe.Detail) != "" {
			detail += ": " + runtimeProbe.Detail
		}
		return a.finishNetworkEnforcementPreflight(
			sessionID,
			commitTo,
			report,
			preflight,
			detail,
			false,
		)
	}
	return a.finishNetworkEnforcementPreflight(
		sessionID,
		commitTo,
		report,
		preflight,
		"disposable cgroup/helper/proxy/command-jail/bypass/cleanup preflight passed",
		true,
	)
}

// invalidateNetworkReadiness replaces session readiness with an in-progress,
// unproven report. Holding the swap lock exclusively waits for strict command
// setups that already passed the readiness check, so they finish on the
// current binding and stay tracked; setups starting afterwards fail closed.
// Attachments of commands that are no longer running are forgotten, which keeps
// the historical recovery from stale command failures.
func (a *App) invalidateNetworkReadiness(
	sess *session.Session,
	report *types.NetworkEnforcement,
) uint64 {
	if sess == nil {
		return 0
	}
	a.nethelperSwapMu.Lock()
	sess.PruneInactiveNetworkAttachments()
	epoch := sess.ReplaceNetworkReadiness(report)
	a.nethelperSwapMu.Unlock()
	if a.networkPreflightInvalidatedForTest != nil {
		a.networkPreflightInvalidatedForTest(sess.ID)
	}
	return epoch
}

// networkPreflightProbe captures the disposable probe's own attachment.
type networkPreflightProbe struct {
	attachment              *types.NetworkAttachmentEvidence
	cleanupProven           bool
	childStoppedDuringSetup bool
}

// hook wraps the production cgroup hook for the disposable probe. It reads the
// probe's own attachment by command ID: background commands may attach
// concurrently, so the newest session attachment is not necessarily the
// probe's.
func (p *networkPreflightProbe) hook(
	sess *session.Session,
	commandID, runtimeMarker string,
	baseHook postStartHook,
) postStartHook {
	return func(pid int) (func() error, error) {
		_, beforeErr := os.Lstat(runtimeMarker)
		stoppedBefore := errors.Is(beforeErr, os.ErrNotExist)
		cleanup, setupErr := baseHook(pid)
		wrapCleanup := func() error {
			if cleanup == nil {
				return fmt.Errorf("preflight cgroup/helper cleanup callback is missing")
			}
			cleanupErr := cleanup()
			p.cleanupProven = cleanupErr == nil
			return cleanupErr
		}
		if setupErr != nil {
			return wrapCleanup, setupErr
		}
		attachment := sess.NetworkAttachment(commandID)
		if attachment == nil {
			return wrapCleanup, fmt.Errorf(
				"helper setup returned without per-command attachment evidence",
			)
		}
		p.attachment = attachment
		_, afterErr := os.Lstat(runtimeMarker)
		p.childStoppedDuringSetup = stoppedBefore && errors.Is(afterErr, os.ErrNotExist)
		if !p.childStoppedDuringSetup {
			return wrapCleanup, fmt.Errorf("disposable user code ran before helper setup completed")
		}
		if !cgroupContainsPID(attachment.CgroupPath, pid) {
			return wrapCleanup, fmt.Errorf(
				"disposable child PID was not observed in the attached command cgroup",
			)
		}
		return wrapCleanup, nil
	}
}

func captureNetworkPreflightRunEvidence(
	preflight *types.NetworkPreflightEvidence,
	report *types.NetworkEnforcement,
	attachment *types.NetworkAttachmentEvidence,
	cleanupProven bool,
) {
	if preflight == nil {
		return
	}
	preflight.HelperCleanupProven = cleanupProven
	// Preserve candidate registration/cgroup/pin identity even when execution or
	// cleanup fails before the normal evidence-copy path.
	if attachment != nil {
		preflight.CgroupPath = attachment.CgroupPath
		preflight.CgroupID = attachment.CgroupID
		preflight.RegistrationID = attachment.RegistrationID
		preflight.Pinned = attachment.Pinned
		if report != nil {
			report.Attachment = attachment
		}
	}
}

func (a *App) prepareNetworkRuntimeProbe(
	sessionID string,
	sess *session.Session,
	commandID string,
	opts networkRuntimeProbeOptions,
) (types.ExecRequest, *extraProcConfig, error) {
	executable, err := os.Executable()
	if err != nil {
		return types.ExecRequest{}, nil, fmt.Errorf("locate AgentSH preflight executable: %w", err)
	}
	args := []string{
		"debug", "network-runtime-probe",
		"--marker", opts.MarkerPath,
		"--proxy", opts.ProxyEndpoint,
		"--direct-tcp", opts.DirectTCPEndpoint,
		"--udp", opts.UDPEndpoint,
		"--supervisor-pid", strconv.Itoa(os.Getpid()),
		"--cgroup-root", opts.CgroupRoot,
		"--helper-socket", opts.HelperSocket,
		"--credential-file", opts.CredentialFile,
		"--control-path", opts.ControlPath,
		"--inherited-file", opts.InheritedFile,
	}
	req := types.ExecRequest{
		Command: executable,
		Args:    args,
		Timeout: "10s",
		Env: map[string]string{
			"agentsh_nethelper_instance_credential": "preflight-must-be-scrubbed",
			"AGENTSH_DETACHED_EVENT_TOKEN":          "preflight-must-be-scrubbed",
			"Agentsh_Server":                        "preflight-must-be-scrubbed",
		},
	}
	wrapper := a.setupSeccompWrapper(req, sessionID, sess)
	if wrapper.setupErr != nil {
		return types.ExecRequest{}, nil, fmt.Errorf(
			"prepare strict command-jail probe: %w",
			wrapper.setupErr,
		)
	}
	if !commandBoundaryRequired(wrapper.extraCfg) {
		closePreStartProcessFiles(wrapper.extraCfg)
		return types.ExecRequest{}, nil, fmt.Errorf(
			"strict command-jail probe did not receive a command boundary",
		)
	}
	configJSON := wrapper.wrappedReq.Env["AGENTSH_SECCOMP_CONFIG"]
	var wrapperConfig seccompWrapperConfig
	if err := json.Unmarshal([]byte(configJSON), &wrapperConfig); err != nil {
		closePreStartProcessFiles(wrapper.extraCfg)
		return types.ExecRequest{}, nil, fmt.Errorf(
			"decode strict command-jail probe config: %w",
			err,
		)
	}
	if wrapperConfig.CommandJail == nil || !wrapperConfig.CommandJail.Required {
		closePreStartProcessFiles(wrapper.extraCfg)
		return types.ExecRequest{}, nil, fmt.Errorf(
			"strict command-jail probe config omitted the required jail",
		)
	}
	if !proxyRequiredRawSocketRulesConfigured(&wrapperConfig) {
		closePreStartProcessFiles(wrapper.extraCfg)
		return types.ExecRequest{}, nil, fmt.Errorf(
			"strict command-jail probe config omitted fixed raw/packet socket creation denials",
		)
	}
	// The probe is infrastructure evidence, not a policy operation. Keep the
	// wrapper ACK and strict socket rules, while disabling file/exec policy and
	// Landlock so an unrelated command policy cannot manufacture a preflight
	// failure before the boundary checks execute.
	wrapperConfig.UnixSocketEnabled = true
	wrapperConfig.SignalFilterEnabled = false
	wrapperConfig.ExecveEnabled = false
	wrapperConfig.FileMonitorEnabled = false
	wrapperConfig.InterceptMetadata = false
	wrapperConfig.WriteOnlyOpens = false
	wrapperConfig.BlockIOUring = false
	wrapperConfig.LandlockEnabled = false
	encoded, err := json.Marshal(wrapperConfig)
	if err != nil {
		closePreStartProcessFiles(wrapper.extraCfg)
		return types.ExecRequest{}, nil, fmt.Errorf(
			"encode strict command-jail probe config: %w",
			err,
		)
	}
	wrapper.wrappedReq.Env["AGENTSH_SECCOMP_CONFIG"] = string(encoded)
	wrapper.extraCfg.env["AGENTSH_SECCOMP_CONFIG"] = string(encoded)
	return wrapper.wrappedReq, wrapper.extraCfg, nil
}

func (a *App) proveNetworkPreExecRefusal(
	ctx context.Context,
	sess *session.Session,
	sessionID, commandID, markerPath string,
	opts networkRuntimeProbeOptions,
) (bool, string) {
	_ = os.Remove(markerPath)
	opts.MarkerPath = markerPath
	wrappedReq, extra, err := a.prepareNetworkRuntimeProbe(sessionID, sess, commandID, opts)
	if err != nil {
		return false, err.Error()
	}
	forcedRefusal := errors.New("intentional network preflight barrier refusal")
	hookSawStoppedChild := false
	hook := func(int) (func() error, error) {
		_, markerErr := os.Lstat(markerPath)
		hookSawStoppedChild = errors.Is(markerErr, os.ErrNotExist)
		return nil, forcedRefusal
	}
	exitCode, _, _, _, _, _, _, _, runErr := runCommandWithResources(
		ctx,
		sess,
		commandID,
		wrappedReq,
		a.cfg,
		policy.ResolvedEnvPolicy{},
		0,
		hook,
		extra,
		nil,
		sessionID,
		nil,
	)
	_, markerErr := os.Lstat(markerPath)
	markerAbsent := errors.Is(markerErr, os.ErrNotExist)
	if !hookSawStoppedChild || !markerAbsent || !errors.Is(runErr, forcedRefusal) ||
		exitCode != 127 {
		return false, fmt.Sprintf(
			"forced setup failure did not prove that the disposable child remained stopped "+
				"(hook_observed=%t marker_absent=%t expected_error=%t exit_code=%d error=%v)",
			hookSawStoppedChild,
			markerAbsent,
			errors.Is(runErr, forcedRefusal),
			exitCode,
			runErr,
		)
	}
	return true, ""
}

func supportedDelegatedSupervisorCgroup(cgroupRoot string) bool {
	cgroupRoot = filepath.Clean(strings.TrimSpace(cgroupRoot))
	if cgroupRoot == "." || cgroupRoot == string(filepath.Separator) {
		return false
	}
	if filepath.Base(cgroupRoot) == "agentsh.leaf" {
		cgroupRoot = filepath.Dir(cgroupRoot)
	}
	unit := filepath.Base(cgroupRoot)
	return strings.HasPrefix(unit, "agentsh-supervisor-") && strings.HasSuffix(unit, ".service")
}

func cgroupContainsPID(cgroupPath string, pid int) bool {
	if strings.TrimSpace(cgroupPath) == "" || pid <= 0 {
		return false
	}
	data, err := os.ReadFile(filepath.Join(cgroupPath, "cgroup.procs"))
	if err != nil {
		return false
	}
	want := strconv.Itoa(pid)
	for _, field := range strings.Fields(string(data)) {
		if field == want {
			return true
		}
	}
	return false
}

func (a *App) finishNetworkEnforcementPreflight(
	sessionID string,
	sess *session.Session,
	report *types.NetworkEnforcement,
	preflight *types.NetworkPreflightEvidence,
	detail string,
	ready bool,
) *types.NetworkEnforcement {
	if report == nil {
		report = &types.NetworkEnforcement{}
	}
	if preflight == nil {
		preflight = &types.NetworkPreflightEvidence{}
	}
	preflight.CheckedAt = time.Now().UTC()
	preflight.Detail = strings.TrimSpace(detail)
	if ready {
		preflight.Status = types.NetworkEnforcementStatusReady
		if !preflight.Proven() {
			ready = false
			preflight.Detail = "ready preflight was rejected because required evidence was " +
				"incomplete"
			detail = preflight.Detail
		}
	}
	report.Preflight = preflight
	report.CheckedAt = preflight.CheckedAt
	report.Attachments = nil
	if ready {
		report.Attachment = nil
	}
	report.NetworkPolicyEnforced = false

	if ready {
		preflight.Status = types.NetworkEnforcementStatusReady
		report.Readiness = types.NetworkEnforcementStatusReady
		report.Status = types.NetworkEnforcementStatusReady
		report.Tier = types.NetworkEnforcementTierHelperEBPFProxyRequired
		report.CgroupDelegated = preflight.CgroupPlacementProven
		report.HelperConfigured = true
		report.HelperAuthenticated = preflight.HelperAuthenticated
		report.ToolBoundaryActive = preflight.ToolBoundaryProven
		report.ProxyReady = preflight.ProxyListenerProven && preflight.ProxyConnectProven
		report.ProxyRequired = true
		report.ExactProxyOnly = true
		report.AllowedTransport = "tcp"
		report.ProxyEndpointID = preflight.ProxyEndpointID
		report.DirectBypassBlocked = preflight.DirectBypassProven
		report.DirectTCPBlocked = preflight.LocalDirectTCPBlocked
		report.LocalNonProxyTCPBlocked = preflight.LocalDirectTCPBlocked
		report.UDPBlocked = preflight.UDPBlocked
		report.QUICBlocked = preflight.UDPBlocked
		report.CommandDNSRequired = false
		report.RawSocketBlockConfigured = true
		report.RawSocketsBlocked = preflight.RawSocketsBlocked
		report.UnsupportedTrafficAction = "deny"
		report.BlockedTrafficClasses = []string{
			"direct-tcp",
			"local-non-proxy-tcp",
			"udp",
			"quic",
			"command-dns",
			"raw-ip",
			"packet",
		}
		report.UnsupportedTrafficBlocked = preflight.UnsupportedTrafficProven
		report.FailClosedSetup = preflight.FailClosedBarrierProven
		report.TransparentRedirect = false
		report.Detail = detail
		report.Warning = ""
	} else {
		preflight.Status = types.NetworkEnforcementStatusDegraded
		report.Readiness = types.NetworkEnforcementStatusDegraded
		report.Status = types.NetworkEnforcementStatusDegraded
		if report.Requested == types.NetworkEnforcementRequestStrict {
			preflight.Status = types.NetworkEnforcementStatusFailed
			report.Readiness = types.NetworkEnforcementStatusFailed
			report.Status = types.NetworkEnforcementStatusFailed
		}
		report.HelperAuthenticated = false
		report.ToolBoundaryActive = false
		report.ProxyRequired = false
		report.ExactProxyOnly = false
		report.AllowedTransport = ""
		report.DirectBypassBlocked = false
		report.DirectTCPBlocked = false
		report.LocalNonProxyTCPBlocked = false
		report.UDPBlocked = false
		report.QUICBlocked = false
		report.CommandDNSRequired = false
		report.RawSocketBlockConfigured = false
		report.RawSocketsBlocked = false
		report.UnsupportedTrafficAction = ""
		report.BlockedTrafficClasses = nil
		report.UnsupportedTrafficBlocked = false
		report.FailClosedSetup = preflight.FailClosedBarrierProven
		report.Detail = detail
		report.Warning = "runtime network preflight did not prove every required property; " +
			"strict autonomous startup must refuse and best-effort operation remains degraded"
	}
	report.Normalize()
	if sess != nil {
		// Commit only session readiness and drop the disposable probe's own
		// entry; running commands keep their attachments.
		a.nethelperSwapMu.Lock()
		sess.ReplaceNetworkReadiness(report, preflight.CommandID)
		a.nethelperSwapMu.Unlock()
	}

	eventType := "network_enforcement_preflight_degraded"
	if report.Status == types.NetworkEnforcementStatusReady {
		eventType = "network_enforcement_preflight_ready"
	} else if report.Status == types.NetworkEnforcementStatusFailed {
		eventType = "network_enforcement_preflight_failed"
	}
	strictRefusal := report.Requested == types.NetworkEnforcementRequestStrict && !report.Ready()
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      eventType,
		SessionID: sessionID,
		Fields: map[string]any{
			"requested":                       report.Requested,
			"readiness":                       report.Readiness,
			"status":                          report.Status,
			"tier":                            report.Tier,
			"network_policy_enforced":         report.NetworkPolicyEnforced,
			"strict_startup_refusal_required": strictRefusal,
			"preflight":                       preflight,
		},
	}
	if a != nil && a.store != nil {
		_ = a.store.AppendEvent(context.Background(), ev)
	}
	if a != nil && a.broker != nil {
		a.broker.Publish(ev)
	}
	return report
}

func (a *App) getSessionNetworkEnforcement(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if a == nil || a.sessions == nil {
		writeJSON(
			w,
			http.StatusServiceUnavailable,
			map[string]any{"error": "session manager unavailable"},
		)
		return
	}
	if _, ok := a.sessions.Get(sessionID); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	writeJSON(w, http.StatusOK, a.refreshNetworkEnforcement(sessionID))
}

func (a *App) preflightSessionNetworkEnforcement(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if a == nil || a.sessions == nil {
		writeJSON(
			w,
			http.StatusServiceUnavailable,
			map[string]any{"error": "session manager unavailable"},
		)
		return
	}
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	// Background lanes keep running across a preflight; only foreground, child
	// and workspace activity make the session busy here.
	if sess.BusyIgnoringBackground() {
		writeJSON(
			w,
			http.StatusConflict,
			map[string]any{"error": "network enforcement preflight requires an idle session"},
		)
		return
	}
	report := a.runNetworkEnforcementPreflight(r.Context(), sessionID)
	if a.detachedRuntime != nil {
		_ = a.detachedRuntime.UpdateNetwork(report)
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *App) rebindSessionNethelper(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNethelperRecovery(r) {
		writeJSON(
			w,
			http.StatusForbidden,
			map[string]any{"error": "wrapper-owned Unix recovery authority is required"},
		)
		return
	}
	sessionID := chi.URLParam(r, "id")
	if a == nil || a.sessions == nil || a.nethelperBinding == nil {
		writeJSON(
			w,
			http.StatusServiceUnavailable,
			map[string]any{"error": "nethelper binding is unavailable"},
		)
		return
	}
	a.sessionTopologyMu.Lock()
	defer a.sessionTopologyMu.Unlock()
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	if a.sessions.Count() != 1 {
		writeJSON(
			w,
			http.StatusConflict,
			map[string]any{"error": "nethelper rebind requires an exact single-session supervisor"},
		)
		return
	}
	var req helperRebindRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	// Exclusive against foreground and child lanes. Background lanes keep
	// running on the old helper and are accounted for below; new background
	// lanes wait until the rebind has committed or been refused.
	unlock, err := sess.LockExecBlockingNewBackground(r.Context())
	if err != nil {
		writeJSON(
			w,
			http.StatusRequestTimeout,
			map[string]any{"error": "rebind execution admission cancelled"},
		)
		return
	}
	defer unlock()

	oldBinding := a.nethelperBindingSnapshot()
	if a.nethelperBinding.uncertainCandidate() != nil {
		if err := a.resolveCandidateCleanup(r.Context()); err != nil {
			writeJSON(
				w,
				http.StatusConflict,
				map[string]any{
					"error": "candidate cleanup remains uncertain; exact cleanup confirmation " +
						"and authenticated zero-registration status are required before rebinding",
				},
			)
			return
		}
	}
	if req.ExpectedBindingGeneration != oldBinding.Generation {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":                       errHelperGenerationConflict.Error(),
			"expected_binding_generation": req.ExpectedBindingGeneration,
			"current_binding_generation":  oldBinding.Generation,
		})
		return
	}

	// Invalidate readiness before inspecting attachments so no strict command
	// registers on either helper mid-swap. Setups already past the readiness
	// check finish first and are tracked with their binding generation, so
	// the tracked set read below can only shrink.
	// Forget attachments of commands that are no longer running, as a plain
	// preflight does, so stale evidence of ended commands cannot refuse the
	// rebind; running commands stay tracked. The session-level report is
	// unchanged by pruning, so a failed preflight still refuses below.
	a.nethelperSwapMu.Lock()
	sess.PruneInactiveNetworkAttachments()
	previous := sess.NetworkEnforcement()
	var priorReadiness *types.NetworkEnforcement
	var invalidatedEpoch uint64
	for {
		// Compare-and-set against the readiness read here, so a concurrent
		// refresh cannot make the restore below reinstate a stale report.
		prior, priorEpoch := sess.NetworkReadiness()
		epoch, replaced := sess.ReplaceNetworkReadinessIfEpoch(
			rebindInvalidatedReadiness(prior),
			priorEpoch,
		)
		if replaced {
			priorReadiness, invalidatedEpoch = prior, epoch
			break
		}
	}
	tracked := sess.NetworkAttachments()
	a.nethelperSwapMu.Unlock()
	staged := false
	defer func() {
		if staged {
			return
		}
		// Nothing was swapped: restore the previous readiness unless a
		// failure was recorded meanwhile.
		a.nethelperSwapMu.Lock()
		sess.ReplaceNetworkReadinessIfEpoch(priorReadiness, invalidatedEpoch)
		a.nethelperSwapMu.Unlock()
	}()

	// Re-check after invalidation: a setup that was in flight may have
	// recorded a failure after previous was read.
	if helperBindingCleanupUncertain(previous) ||
		helperBindingCleanupUncertain(sess.NetworkEnforcement()) {
		writeJSON(
			w,
			http.StatusConflict,
			map[string]any{
				"error": "previous helper cleanup is uncertain; retaining fail-closed " +
					"registration state",
			},
		)
		return
	}
	// Jails are recorded before their setup passes the readiness gate, so any
	// command that got past it before the invalidation above is seen here.
	if a.nethelperLeasesExposedTo(sessionID) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "a command jail in this session could not hide future nethelper " +
				"leases; rebinding would expose the new lease's credential",
		})
		return
	}
	if refusal := a.checkOldHelperRegistrations(r.Context(), oldBinding, tracked); refusal != "" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": refusal})
		return
	}

	var candidate nethelperBinding
	if a.nethelperCandidateForTest != nil {
		candidate, err = a.nethelperCandidateForTest(req, oldBinding.Generation+1)
	} else {
		candidate, err = a.loadCandidateNethelperBinding(req, oldBinding.Generation+1)
	}
	if err != nil {
		a.recordNetworkEnforcementFailure(
			sessionID,
			"",
			fmt.Errorf("candidate helper validation failed: %w", err),
		)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": boundedLifecycleReason(err)})
		return
	}
	if candidate.LeaseID == oldBinding.LeaseID || candidate.SocketPath == oldBinding.SocketPath {
		a.recordNetworkEnforcementFailure(
			sessionID,
			"",
			fmt.Errorf("candidate helper must be a distinct lease and socket"),
		)
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "candidate helper must be a distinct lease and socket"},
		)
		return
	}
	status, err := a.authenticatedNethelperStatus(r.Context(), candidate)
	if err != nil {
		a.recordNetworkEnforcementFailure(
			sessionID,
			"",
			fmt.Errorf("candidate helper authentication failed: %w", err),
		)
		writeJSON(
			w,
			http.StatusBadGateway,
			map[string]any{"error": "candidate helper authentication failed"},
		)
		return
	}
	if status.HelperKind != "ephemeral" || status.LeaseID != candidate.LeaseID ||
		status.UnitName != candidate.UnitName ||
		!status.CreatedAt.Equal(candidate.CreatedAt) ||
		!status.HardExpiresAt.Equal(candidate.HardExpiresAt) {
		a.recordNetworkEnforcementFailure(
			sessionID,
			"",
			fmt.Errorf("candidate helper status identity does not match bootstrap metadata"),
		)
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "candidate helper identity does not match bootstrap metadata"},
		)
		return
	}
	if !containsCapability(status.Capabilities, string(nethelper.OperationInstanceStatus)) ||
		!containsCapability(status.Capabilities, string(nethelper.OperationRenewInstance)) {
		a.recordNetworkEnforcementFailure(
			sessionID,
			"",
			fmt.Errorf("candidate helper lacks required lifecycle capabilities"),
		)
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "candidate helper lacks required lifecycle capabilities"},
		)
		return
	}
	if status.ActiveRegistrationCount != 0 {
		writeJSON(
			w,
			http.StatusConflict,
			map[string]any{"error": "candidate helper has active registrations"},
		)
		return
	}
	const cleanupSlack = 10 * time.Minute
	const recoveryThreshold = time.Hour
	createdAt, _ := sess.Timestamps()
	sessionLifetime := a.sessionAbsoluteTimeout
	if sessionLifetime <= 0 ||
		status.HardExpiresAt.Before(createdAt.Add(sessionLifetime).Add(cleanupSlack)) {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{
				"error": "candidate hard expiry does not cover the remaining absolute session " +
					"lifetime and cleanup slack",
			},
		)
		return
	}
	expectedInitialSoft := candidate.HardExpiresAt
	if candidate.RenewalRequired {
		expectedInitialSoft = candidate.CreatedAt.Add(candidate.SoftLease)
		if expectedInitialSoft.After(candidate.HardExpiresAt) {
			expectedInitialSoft = candidate.HardExpiresAt
		}
	}
	if status.SoftExpiresAt.After(status.HardExpiresAt) ||
		status.SoftExpiresAt.Before(expectedInitialSoft) {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{
				"error": "candidate soft expiry is inconsistent with bootstrap negotiation",
			},
		)
		return
	}
	if candidate.RenewalRequired && status.SoftExpiresAt.Sub(time.Now().UTC()) < recoveryThreshold {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "candidate soft expiry is below the recovery threshold"},
		)
		return
	}
	if !candidate.RenewalRequired && !status.SoftExpiresAt.Equal(status.HardExpiresAt) {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "runtime-only candidate unexpectedly advertises soft expiry"},
		)
		return
	}
	candidate.Capabilities = append([]string(nil), status.Capabilities...)
	candidate.SoftExpiresAt = status.SoftExpiresAt
	candidate.HardExpiresAt = status.HardExpiresAt
	candidate.RenewalGeneration = status.RenewalGeneration
	candidate.ActiveRegistrations = status.ActiveRegistrationCount
	candidate.LastStatus = status.Status
	candidate.LastReason = status.Reason
	candidate.LastCheckedAt = time.Now().UTC()

	// Stage under the exclusive session execution slot and the swap lock. All
	// production cgroup, command-jail, and preflight consumers read this
	// synchronized snapshot. The old binding is retired, not forgotten:
	// commands still running on it clean up through their setup-time client.
	a.nethelperSwapMu.Lock()
	staged = true
	a.nethelperBinding.retire(oldBinding)
	a.nethelperBinding.replace(candidate)
	a.nethelperSwapMu.Unlock()
	rollback := func() {
		a.nethelperSwapMu.Lock()
		a.nethelperBinding.restore(oldBinding)
		a.nethelperBinding.unretire(oldBinding)
		a.nethelperSwapMu.Unlock()
	}
	var report *types.NetworkEnforcement
	if a.nethelperRebindPreflightForTest != nil {
		report = a.nethelperRebindPreflightForTest(r.Context(), sessionID)
	} else {
		report = a.runNetworkEnforcementPreflightForRebind(r.Context(), sessionID)
	}
	if report == nil || !report.Ready() {
		// Retain exact registration identity only when candidate cleanup was not
		// proven. A successfully cleaned, disposable preflight must not create a
		// tombstone that would retry the helper's non-idempotent cleanup RPC.
		cleanupProven := report != nil && report.Preflight != nil &&
			report.Preflight.HelperCleanupProven
		if !cleanupProven {
			var attachment *types.NetworkAttachmentEvidence
			if report != nil {
				attachment = report.Attachment
				if attachment == nil && report.Preflight != nil {
					attachment = &types.NetworkAttachmentEvidence{
						RegistrationID: report.Preflight.RegistrationID,
						CgroupID:       report.Preflight.CgroupID,
						CgroupPath:     report.Preflight.CgroupPath,
						Pinned:         report.Preflight.Pinned,
						Status:         types.NetworkEnforcementStatusFailed,
					}
				}
			}
			a.nethelperBinding.recordUncertainCandidate(
				sessionID,
				candidate,
				attachment,
				"staged strict preflight failed",
			)
		}
		// The rebind owns the commit: record the failed preflight and restore
		// the old binding in one swap so no command observes either half.
		a.nethelperSwapMu.Lock()
		if report != nil {
			sess.ReplaceNetworkReadiness(report, preflightCommandID(report))
		}
		a.nethelperBinding.restore(oldBinding)
		a.nethelperBinding.unretire(oldBinding)
		a.nethelperSwapMu.Unlock()
		a.recordNetworkEnforcementFailure(
			sessionID,
			"",
			fmt.Errorf("candidate helper strict preflight failed"),
		)
		report = sess.NetworkEnforcement()
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "candidate helper strict preflight failed; previous binding " +
				"retained and execution remains failed",
			"network_enforcement": report,
			"binding_generation":  oldBinding.Generation,
		})
		return
	}
	lifecycle, lifecycleErr := a.nethelperLifecycleEvidence(r.Context())
	if lifecycleErr != nil || lifecycle == nil || lifecycle.Status != "active" ||
		lifecycle.ActiveRegistrationCount != 0 {
		a.nethelperBinding.recordUncertainCandidate(
			sessionID,
			candidate,
			report.Attachment,
			"post-preflight lifecycle status was uncertain",
		)
		rollback()
		a.recordNetworkEnforcementFailure(
			sessionID,
			"",
			fmt.Errorf("candidate helper lost authenticated status after preflight"),
		)
		writeJSON(
			w,
			http.StatusBadGateway,
			map[string]any{"error": "candidate helper lost authenticated status after preflight"},
		)
		return
	}
	report.HelperLifecycle = lifecycle
	report.Normalize()
	// Commit only now: until here readiness stayed invalidated, so no command
	// could register on the candidate before its lifecycle was confirmed.
	a.nethelperSwapMu.Lock()
	sess.ReplaceNetworkReadiness(report, preflightCommandID(report))
	a.nethelperSwapMu.Unlock()
	a.pruneRetiredNethelperBindings()
	if a.detachedRuntime != nil {
		if err := a.detachedRuntime.UpdateNethelperBinding(
			candidate.SocketPath,
			candidate.CredentialFile,
			candidate.BootstrapResultPath,
			candidate.Generation,
		); err != nil {
			_ = a.detachedRuntime.MarkFailed(
				"persist replacement nethelper identity: " + err.Error(),
			)
			writeJSON(
				w,
				http.StatusInternalServerError,
				map[string]any{
					"error": "replacement helper is live but its durable path/generation " +
						"identity could not be committed; exact reconciliation is required",
				},
			)
			return
		}
		if err := a.detachedRuntime.UpdateNetwork(report); err != nil {
			_ = a.detachedRuntime.MarkFailed(
				"persist replacement network readiness: " + err.Error(),
			)
			writeJSON(
				w,
				http.StatusInternalServerError,
				map[string]any{
					"error": "replacement helper readiness could not be persisted; exact " +
						"reconciliation is required",
				},
			)
			return
		}
	}
	writeJSON(w, http.StatusOK, report)
}

// rebindInvalidatedReadiness is the session readiness while a rebind is in
// progress. Like a plain preflight it carries no proven preflight: nothing
// derived from it may promote readiness back to ready.
func rebindInvalidatedReadiness(prior *types.NetworkEnforcement) *types.NetworkEnforcement {
	invalidated := &types.NetworkEnforcement{}
	if prior != nil {
		copied := *prior
		invalidated = &copied
	}
	invalidated.Readiness = types.NetworkEnforcementStatusDegraded
	invalidated.Status = types.NetworkEnforcementStatusDegraded
	invalidated.Preflight = &types.NetworkPreflightEvidence{
		Status:    types.NetworkEnforcementStatusDegraded,
		CheckedAt: time.Now().UTC(),
		Detail:    "nethelper rebind is in progress",
	}
	invalidated.Attachment = nil
	invalidated.Attachments = nil
	invalidated.Detail = "nethelper rebind is in progress"
	invalidated.Warning = "previous readiness is invalid until the rebind commits"
	invalidated.Normalize()
	return invalidated
}

func preflightCommandID(report *types.NetworkEnforcement) string {
	if report == nil || report.Preflight == nil {
		return ""
	}
	return report.Preflight.CommandID
}

// checkOldHelperRegistrations decides whether a rebind may proceed while
// commands registered on the old helper are still running. tracked must be
// read after readiness was invalidated, so it can only shrink. It returns a
// refusal message or "".
//
// A healthy old helper must report exactly as many registrations as there are
// tracked attachments on its generation; any difference means an untracked or
// leaked registration and the rebind is refused immediately. The helper status
// exposes only a count, not registration identities, so failed setups that
// may have left an untracked registration are refused outright. Session nix
// daemon gates are registered on the kernel backend directly and are not part
// of the authenticated registration count. An old helper whose status RPC
// found no socket or was refused is acceptable only when every tracked
// attachment on it is strict-pinned: the kernel gates persist without the
// helper, and for an ephemeral lease the stale pin-lease reaper of the next
// ephemeral bootstrap removes the pins once the command cgroups are gone. A
// gone persistent or legacy helper is uncertain, since no reaper covers its
// pins. Any other status error, including a missing socket reported some
// other way, is uncertain. Attachments of ended commands were pruned before
// tracked was read.
func (a *App) checkOldHelperRegistrations(
	ctx context.Context,
	oldBinding nethelperBinding,
	tracked []*types.NetworkAttachmentEvidence,
) string {
	var onOld []*types.NetworkAttachmentEvidence
	for _, attachment := range tracked {
		if attachment == nil {
			continue
		}
		if attachment.HelperBindingGeneration == 0 &&
			attachment.Status != types.NetworkEnforcementStatusActive {
			return "a failed command network setup is unresolved; its helper registration " +
				"state is uncertain"
		}
		if attachment.HelperBindingGeneration == 0 ||
			attachment.HelperBindingGeneration != oldBinding.Generation ||
			attachment.HelperLeaseID != oldBinding.LeaseID {
			continue
		}
		if attachment.Status != types.NetworkEnforcementStatusActive {
			return "a command attachment on the old helper is not active; its registration " +
				"state is uncertain"
		}
		onOld = append(onOld, attachment)
	}
	if oldBinding.LeaseID == "" {
		if len(onOld) != 0 {
			return "commands are attached to a helper without authenticated lifecycle status"
		}
		return ""
	}
	oldStatus, statusErr := a.authenticatedNethelperStatus(ctx, oldBinding)
	if statusErr == nil {
		if oldStatus.ActiveRegistrationCount != len(onOld) {
			return fmt.Sprintf(
				"old helper reports %d active registrations but %d running commands are "+
					"tracked on it",
				oldStatus.ActiveRegistrationCount,
				len(onOld),
			)
		}
		return ""
	}
	if len(onOld) == 0 {
		return ""
	}
	if !nethelperBindingPinsReapable(oldBinding) || !nethelperGone(statusErr) {
		return "old helper registration state is uncertain"
	}
	for _, attachment := range onOld {
		if !attachment.Pinned {
			return "old helper registration state is uncertain"
		}
	}
	return ""
}

// nethelperBindingPinsReapable reports whether pins left by a gone helper are
// removed by something: only an ephemeral lease has its own pin root, which
// the stale-lease reaper of a later ephemeral bootstrap for the same UID
// (reapStaleEphemeralPinLeases) removes once the command cgroups are gone.
// Pins of a persistent or legacy helper are under the shared pin root, which
// no reaper covers without a target user, so their cleanup stays a sticky
// failure.
func nethelperBindingPinsReapable(binding nethelperBinding) bool {
	return binding.Kind == "ephemeral" && binding.LeaseID != ""
}

// nethelperGone reports positive evidence that a helper is no longer serving:
// the RPC itself failed because connecting was refused or found no socket.
// A missing socket alone is not enough, since err may be an unrelated helper
// response; timeouts and authentication errors are not proof either.
func nethelperGone(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT)
}

func (a *App) policyTestRuntimeEnforcement(sessionID, op string) map[string]any {
	if !isNetworkPolicyTestOperation(op) {
		return nil
	}
	report := networkEnforcementMap(a.refreshNetworkEnforcement(sessionID))
	if report == nil {
		report = map[string]any{
			"requested":               string(types.NetworkEnforcementRequestNone),
			"readiness":               string(types.NetworkEnforcementStatusDegraded),
			"status":                  string(types.NetworkEnforcementStatusDegraded),
			"tier":                    string(types.NetworkEnforcementTierNone),
			"network_policy_enforced": false,
			"detail":                  "runtime enforcement evidence is unavailable",
		}
	}
	report["operation_executed"] = false
	report["policy_test_note"] = "policy-test evaluates a decision only; it does not execute or " +
		"attach a gate for the tested operation"
	return report
}
