#!/usr/bin/env bash
set -euo pipefail

go test -v ./internal/netmonitor/unix -run '^(TestParseInetSockaddr|TestConnectGate|TestEvaluateUnixSocket)'
go test ./internal/netmonitor -run '^(TestClassifyLocalTarget|TestSupervisorListener|TestSessionListenerGuard)'
go test ./internal/approvals -run '^TestOnceRefused'
go test ./internal/api -run '^(TestConnectApprover|TestHelperConnectSink|TestConnectAllowKey|TestConnectGatePerCommand|TestConnectGateWrapperConfig|TestResolveOnceRefusedConnectApproval|TestAddConnectDenialHints|TestCommandJailOwnSocketRoots)'
go test ./internal/nethelper -run '^TestOnceEntryIsAddPolicyEntryOnly$'
# The eBPF map tests skip where BPF map creation is denied, as in the build sandbox.
go test -v ./internal/netmonitor/ebpf -run '^(TestAddAllowEntry|TestRemoveOnceEntry|TestPinnedAllowlistAcceptsPendingOnceEntry)'
