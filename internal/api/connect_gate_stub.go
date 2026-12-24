//go:build !linux || !cgo

package api

import (
	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/cilium/ebpf"
)

// Without the cgo notify loop these hooks are no-ops.

func connectGateDetach(string, *approvals.Manager, storeEmitter) {}

func connectGateAttachLocal(string, *approvals.Manager, storeEmitter, *ebpf.Collection, uint64) {}

func connectGateAttachHelper(
	string,
	*approvals.Manager,
	storeEmitter,
	*nethelper.Client,
	nethelper.UpdatePolicyMapRequest,
) {
}
