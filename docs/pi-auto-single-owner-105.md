# Single-owner per-run helper prototype (#105)

This is an opt-in helper API for the manual owner adapter prototype. It does not change `agentsh nethelper bootstrap` or the normal Pi-auto/provider runtime path.

## Owner-first lifecycle

The adapter first runs `pi-auto-owner --state-root /scratch/pi-auto-owner-105-2016 guard-start` and `init RUN UID GID`, then durably creates exactly one transient system service named `pi-auto-run-<id>.service` before calling AgentSH. The owner MAIN calls `start RUN`, reserves typed locator JSON with `reserve RUN KIND ID` on stdin before each acquisition, records resource transitions, and calls `ready RUN` only after all essential children are ready. The service runs the immutable adapter as root with `Type=notify`, `NotifyAccess=main`, no restart, whole-cgroup termination (`KillMode=control-group`), and a bounded stop timeout. Its `ExecStopPost` is pinned to the exact AgentSH cleanup command. Helper/relay/monitor/VM/runner descendants must stay inside this unit; no essential helper process, including any future Nix daemon, may start in another unit.

Before starting the service, the adapter reserves `helper LEASE` with exact path-locator JSON on stdin. The paths are deterministically derived from `/run/agentsh/nethelper/UID/LEASE` (runtime dir, `nethelper.sock`, `instance-credential`, `root-credential`, `bootstrap.json`, `owner-identity.json`, `composition`) and `/sys/fs/bpf/agentsh/nethelper-ephemeral/UID/LEASE` (lease pin dir and `pins` root). The locator includes `owner_unit`, UID/GID, lease ID, and each exact path; it contains no credential bytes. It passes immutable UID, GID, lease ID, and owner unit values to the service; no credential is placed in argv, unit properties, or logs. From inside the owner unit, the adapter invokes:

```text
agentsh nethelper bootstrap-foreground \
  --uid <caller-uid> --gid <caller-primary-gid> \
  --lease lease-<canonical-uuid> \
  --owner-unit pi-auto-run-<id>.service \
  --runtime <finite-duration>
```

This command checks the systemd invocation and cgroup, prepares the exact helper lease paths, then serves using a fixed `agentsh nethelper serve` child in the same cgroup. It emits the result-file path but never the secret. It waits until the protected helper socket is ready and then remains attached to the helper's lifetime. Nix daemon spawning is intentionally disabled in this prototype. The adapter starts its fixed caller-UID workload/fixture only after helper readiness and reports `READY=1` only after every required acquisition and child is ready.

At stop, systemd terminates and reaps the whole service cgroup before the pinned finalizer invokes:

```text
agentsh nethelper cleanup-owner \
  --uid <caller-uid> --gid <caller-primary-gid> \
  --lease lease-<canonical-uuid> \
  --owner-unit pi-auto-run-<id>.service
```

The command only operates on fixed lease-derived paths. It requires the exact owner invocation to be in `ActiveState=deactivating`, `SubState=stop-post`, validates the root-owned lease marker and result identity, cleans the exact helper pin tree, removes the pin lease parent while retaining the marker, then removes the marker only after confirming the runtime contains only that marker. Failed/unknown cleanup is nonzero and leaves evidence. The owner adapter acknowledges helper resource `released` only after success; it must retain the durable owner record otherwise. Volume/artifact, CID nonce/allocator lock, and guarded worktree cleanup remain owned by the adapter, not AgentSH.

## Manual MicroVM test contract

Use the farm-built AgentSH executable and owner adapter from their exact reviewed worktrees/commits; do not edit committed input pins. In an exclusive disposable NixOS test VM, create the owner record first, start the unit with the immutable adapter, and assert:

1. the helper and fixture relay/monitor plus caller-UID runner all appear under the same `pi-auto-run-<id>.service` cgroup;
2. helper socket readiness is not published until prepare and helper startup succeed;
3. failed startup and main-process SIGKILL still invoke exact cleanup, release pins/lease and adapter-owned volume/CID, and report errors rather than a clean result;
4. orderly stop completes only after unit termination and all resource acknowledgements; and
5. a power-loss/manager-loss record blocks a subsequent run until exact same-boot stop or new-boot resource/worktree recovery is explicitly acknowledged.

A power loss or killed systemd manager may skip `ExecStopPost`. On reboot, the transient owner/InvocationID and `/run` lease marker may be absent; `cleanup-owner` deliberately cannot treat that absence as cleanup proof. The persistent owner record therefore stays unresolved and blocks new runs until a separately reviewed recovery implementation verifies/removes the exact recorded resources and guarded worktrees. Missing unit, marker, or helper paths alone never prove a clean result.

Do not test the normal runtime-provider path with this prototype: its dynamic volume/CID reservations and Nix-daemon descendants are not yet bridged into the owner record. That is future work and must not be inferred from these tests.
