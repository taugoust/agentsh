package session

import (
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
)

func TestProxyNetworkBoundary(t *testing.T) {
	var nilSession *Session
	if nilSession.ProxyNetworkBoundary() {
		t.Fatal("nil session reports a proxy boundary")
	}
	s := &Session{}
	if s.ProxyNetworkBoundary() {
		t.Fatal("new session reports a proxy boundary")
	}
	s.SetProxyNetworkBoundary(true)
	if !s.ProxyNetworkBoundary() {
		t.Fatal("recorded boundary not reported")
	}
	s.SetProxyNetworkBoundary(false)

	attach := func(commandID string, status types.NetworkEnforcementStatus, gate bool) {
		s.SetNetworkEnforcement(&types.NetworkEnforcement{
			Status: status,
			Attachment: &types.NetworkAttachmentEvidence{
				Status:           status,
				CommandID:        commandID,
				ProxyRequired:    gate,
				DirectTCPBlocked: gate,
			},
		})
	}
	attach("cmd-observe", types.NetworkEnforcementStatusActive, false)
	if s.ProxyNetworkBoundary() {
		t.Fatal("an attachment that does not require the proxy made it a boundary")
	}
	attach("cmd-failed", types.NetworkEnforcementStatusFailed, true)
	if s.ProxyNetworkBoundary() {
		t.Fatal("a failed attachment made the proxy a boundary")
	}
	attach("cmd-gated", types.NetworkEnforcementStatusActive, true)
	if !s.ProxyNetworkBoundary() {
		t.Fatal("an active proxy-required attachment did not make the proxy a boundary")
	}
	if removed, _ := s.RemoveNetworkAttachment("cmd-gated"); !removed {
		t.Fatal("remove attachment")
	}
	if s.ProxyNetworkBoundary() {
		t.Fatal("boundary kept after the proxy-required attachment ended")
	}
}

func TestCommandCgroupRegistration(t *testing.T) {
	s := &Session{}
	if s.HasCommandCgroups() || s.OwnsCommandCgroup(7) {
		t.Fatal("new session owns a command cgroup")
	}
	first := s.RegisterCommandCgroup(7)
	second := s.RegisterCommandCgroup(7)
	if !s.HasCommandCgroups() || !s.OwnsCommandCgroup(7) || s.OwnsCommandCgroup(8) {
		t.Fatal("registered cgroup not reported")
	}
	first()
	first()
	if !s.OwnsCommandCgroup(7) {
		t.Fatal("a repeated unregister dropped another registration")
	}
	second()
	if s.HasCommandCgroups() || s.OwnsCommandCgroup(7) {
		t.Fatal("cgroup still owned after every registration was removed")
	}

	s.RegisterCommandCgroup(0)()
	if s.HasCommandCgroups() || s.OwnsCommandCgroup(0) {
		t.Fatal("cgroup ID 0 registered")
	}
	var nilSession *Session
	nilSession.RegisterCommandCgroup(7)()
	if nilSession.HasCommandCgroups() || nilSession.OwnsCommandCgroup(7) {
		t.Fatal("nil session owns a command cgroup")
	}
}
