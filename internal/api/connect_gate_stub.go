//go:build !linux || !cgo

package api

import (
	"github.com/agentsh/agentsh/internal/nethelper"
	ebpftrace "github.com/agentsh/agentsh/internal/netmonitor/ebpf"
	"github.com/cilium/ebpf"
)

// Without the cgo notify loop these hooks are no-ops.

func connectGateDetach(*App, string, storeEmitter) {}

func connectGateAttachLocal(
	*App, string, storeEmitter, *ebpf.Collection, uint64, string, []ebpftrace.AllowKey,
) {
}

func connectGateAttachHelper(
	*App, string, storeEmitter, *nethelper.Client, nethelper.UpdatePolicyMapRequest,
	[]nethelper.PolicyMapEntry,
) {
}
