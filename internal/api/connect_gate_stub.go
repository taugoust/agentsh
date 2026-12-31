//go:build !linux || !cgo

package api

import (
	"github.com/agentsh/agentsh/internal/nethelper"
	ebpftrace "github.com/agentsh/agentsh/internal/netmonitor/ebpf"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/cilium/ebpf"
)

// Without the cgo notify loop these hooks are no-ops.

func connectGateRelease(string, string) {}

func connectGateAttachLocal(
	*App, string, string, storeEmitter, *policy.Engine, *ebpf.Collection, uint64,
	[]ebpftrace.AllowKey,
) {
}

func connectGateAttachHelper(
	*App, string, string, storeEmitter, *policy.Engine, *nethelper.Client,
	nethelper.UpdatePolicyMapRequest,
	[]nethelper.PolicyMapEntry,
	bool,
) {
}
