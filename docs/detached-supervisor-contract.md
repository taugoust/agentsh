# Detached supervisor Stage 1 contract

This document is the current Stage 1 interface contract for `pi-agent-extensions` and `nix-config` integration. It describes what exists now, not the future NDJSON protocol from `agent-refactor.md`.

## Available CLI commands

```sh
# Start an experimental detached per-session supervisor.
agentsh session start --detach --workspace . --workspace-mode shadow --json

# List sessions. If the global daemon is unavailable, this falls back to
# discovered usable detached supervisor metadata entries.
agentsh session list --json

# Stop a detached supervisor/session.
agentsh session stop <session-id>

# Watch approvals. Current implementation polls, it is not a socket stream.
agentsh approvals watch --session <session-id> --json
agentsh approvals watch --all --json

# Resolve approvals.
agentsh approvals resolve --session <session-id> --decision approve --scope once <approval-id>
agentsh approvals resolve --session <session-id> --decision deny --scope once <approval-id>

# Review shadow workspace changes.
agentsh diff <session-id>
agentsh accept <session-id>
agentsh reject <session-id>

# Run a wrapped command against the detached supervisor socket.
agentsh wrap --server unix://$SUPERVISOR_SOCK --session $SESSION_ID -- <cmd> [args...]
```

## JSON output shapes

### `agentsh session start --detach --json`

The command returns one JSON object. Top-level fields include the detached supervisor metadata plus `session` and `state_dir`.

Callers that must survive response loss may preallocate the exact identity:

```sh
agentsh session start --detach --session-id session-11111111-1111-4111-8111-111111111111 --workspace . --workspace-mode shadow --json
```

`--session-id` accepts only canonical, non-nil `session-<uuid>` values. AgentSH uses it consistently for the state directory, socket, recovery manifest, API session, and transient unit, and refuses any existing state directory rather than replacing or adopting it. Callers should durably journal that ID and the expected `<platform user-state>/agentsh/sessions/<id>/supervisor.sock` before dispatch.

```json
{
  "session_id": "session-...",
  "id": "session-...",
  "created_at": "2026-06-27T12:13:14.123456789Z",
  "state": "active",
  "policy": "agent-default",
  "real_workspace": "/absolute/real/workspace",
  "workspace_mode": "shadow",
  "worktree": "/.../agentsh/sessions/session-.../workspace/session-.../work",
  "supervisor_sock": "/.../agentsh/sessions/session-.../supervisor.sock",
  "owner_pid": 12345,
  "protocol_version": 1,
  "session": {
    "id": "session-...",
    "state": "ready",
    "created_at": "2026-06-27T12:13:14.123456789Z",
    "workspace": "/absolute/real/workspace",
    "workspace_mount": "/.../workspace/session-.../work",
    "workspace_mode": "shadow",
    "shadow": {
      "enabled": true,
      "state": "active",
      "real": "/absolute/real/workspace",
      "work": "/.../workspace/session-.../work",
      "home": "/.../workspace/session-.../home",
      "tmp": "/.../workspace/session-.../tmp",
      "created_at": "2026-06-27T12:13:14.123456789Z"
    },
    "policy": "agent-default",
    "command_timeout": {
      "default_ms": 900000,
      "maximum_ms": 900000,
      "approval_extension_ms": 300000,
      "source": "policy"
    },
    "cwd": "/workspace",
    "virtual_root": "/workspace",
    "project_root": "/.../workspace/session-.../work",
    "git_root": "/.../workspace/session-.../work"
  },
  "state_dir": "/.../agentsh/sessions/session-..."
}
```

### `metadata.json`

Located at:

```text
${XDG_STATE_HOME:-~/.local/state}/agentsh/sessions/<session-id>/metadata.json
```

Stable shape:

```json
{
  "session_id": "session-...",
  "id": "session-...",
  "created_at": "2026-06-27T12:13:14.123456789Z",
  "state": "active",
  "policy": "agent-default",
  "real_workspace": "/absolute/real/workspace",
  "workspace_mode": "shadow",
  "worktree": "/.../workspace/session-.../work",
  "supervisor_sock": "/.../supervisor.sock",
  "owner_pid": 12345,
  "network_enforcement": {
    "requested": "best-effort",
    "readiness": "degraded",
    "status": "degraded",
    "tier": "none",
    "network_policy_enforced": false,
    "cgroup_delegated": false,
    "helper_authenticated": false,
    "tool_boundary_active": false,
    "proxy_ready": false,
    "direct_bypass_blocked": false,
    "unsupported_traffic_blocked": false,
    "fail_closed_setup": false,
    "transparent_redirect": false,
    "checked_at": "2026-07-10T12:13:14Z",
    "preflight": {
      "status": "degraded",
      "cgroup_placement_proven": false,
      "helper_authenticated": false,
      "helper_attach_proven": false,
      "default_deny_map_proven": false,
      "helper_cleanup_proven": false,
      "proxy_listener_proven": false,
      "tool_boundary_proven": false,
      "direct_bypass_proven": false,
      "unsupported_traffic_proven": false,
      "fail_closed_barrier_proven": false,
      "checked_at": "2026-07-10T12:13:14Z"
    }
  },
  "protocol_version": 1
}
```

The object is runtime evidence, not launch intent. See [network-enforcement-runtime.md](network-enforcement-runtime.md). `network_policy_enforced` is defensively forced to false unless every proxy-required prerequisite is proven.

Protocol-v2 lifecycle, generation, incarnation, owner, and recovery state remain crash-durable in `metadata.json` and `recovery.json`. Advisory liveness is updated every 30 seconds in a separate mode-0600 `heartbeat.json` without forcing a full metadata and parent-directory sync. Readers merge it only when its exact protocol/session/generation/incarnation identity matches durable metadata. Terminal transitions remove the advisory heartbeat and detached event authority.

Expiry or explicit destruction of the supervisor's one exact session first persists `stopping`/`stopped`, then shuts down the server and exits successfully so `Restart=on-failure` cannot recreate it. A protocol-v2 exact stop may treat only the typed `404 {"error":"session not found"}` from an identity-verified live incarnation as already destroyed; wrong sockets, identity mismatches, arbitrary 404s, and ambiguous transport failures remain errors.

### `agentsh session list --json` detached fallback entries

When the global daemon is unavailable, `session list --json` returns an array of metadata entries discovered from the detached sessions state dir. Invalid JSON, missing sockets, and dead owner PIDs are ignored.

```json
[
  {
    "session_id": "session-...",
    "id": "session-...",
    "created_at": "2026-06-27T12:13:14.123456789Z",
    "state": "active",
    "policy": "agent-default",
    "real_workspace": "/absolute/real/workspace",
    "workspace_mode": "shadow",
    "worktree": "/.../workspace/session-.../work",
    "supervisor_sock": "/.../supervisor.sock",
    "owner_pid": 12345,
    "protocol_version": 1
  }
]
```

## Supervisor socket/API expectations

Stage 1 supervisor socket is **HTTP JSON over Unix socket**, reusing the existing AgentSH REST API transport. It is **not NDJSON**.

Clients should connect with base URL:

```text
unix:///absolute/path/to/supervisor.sock
```

The Go client already supports this via `client.New("unix:///path/to/supervisor.sock", "")`. CLI usage passes the same URL through `--server`.

Currently useful endpoints include:

```text
GET    /api/v1/sessions
POST   /api/v1/sessions
GET    /api/v1/sessions/{id}
GET    /api/v1/sessions/{id}/network-enforcement
POST   /api/v1/sessions/{id}/network-enforcement/preflight
DELETE /api/v1/sessions/{id}
POST   /api/v1/sessions/{id}/wrap-init
GET    /api/v1/sessions/{id}/overlay/diff
POST   /api/v1/sessions/{id}/overlay/accept
POST   /api/v1/sessions/{id}/overlay/reject
GET    /api/v1/approvals
POST   /api/v1/approvals/{id}
```

The POST endpoint is the detached launcher handshake. It may perform only the checks supported by the running architecture and returns degraded rather than inferring readiness from launch mode. Strict launch accepts only a proven `readiness=ready,status=ready` response.

`pi-agent-extensions` should either:

1. call these REST endpoints over the Unix socket, or
2. shell out to the CLI commands above for Stage 1.

## Experimental Stage 2 trusted-parent-Pi tool endpoints

Stage 2 adds **REST JSON over the same Unix socket** for the trusted parent Pi sandbox extension. This is still not the future NDJSON protocol from `agent-refactor.md`.

Base URL:

```text
unix:///absolute/path/to/supervisor.sock
```

Endpoints:

```text
POST /api/v1/sessions/{id}/tools/exec_bash
POST /api/v1/sessions/{id}/tools/read_file
POST /api/v1/sessions/{id}/tools/release_read_lease
POST /api/v1/sessions/{id}/tools/write_file
POST /api/v1/sessions/{id}/tools/edit_file
POST /api/v1/sessions/{id}/tools/spawn_subagent
POST /api/v1/sessions/{id}/tools/request_approval
```

Common response shape:

```json
{"ok":true,"result":{}}
{"ok":false,"error":"message"}
```

HTTP status codes are meaningful. Policy denials and denied approvals return 403. Bad path/request shapes return 400. Missing files return 404.

### `exec_bash`

Request:

```json
{
  "command": "nix flake check",
  "cwd": ".",
  "timeout_ms": 120000,
  "queue_timeout_ms": 30000,
  "stdin": "optional stdin",
  "env": {"KEY": "value"},
  "include_events": "summary",
  "request_id": "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d",
  "stream": false,
  "background": false,
  "actor": {"kind": "parent", "label": "top-level pi"}
}
```

`request_id` is optional for foreground calls and must be a canonical UUID. While the call is active, `POST /api/v1/sessions/{id}/tools/exec_bash/{request_id}/cancel` cancels it and kills the command's whole process group. Closing the HTTP connection does the same.

`POST /api/v1/sessions/{id}/tools/exec_bash/{request_id}/signal` with `{"signal":"SIGINT"}` or `{"signal":"SIGTERM"}` delivers that signal once to every process in the command's process group, like a terminal Ctrl-C to a foreground job, without cancelling the request. The command decides how to react; the buffered response or stream `done` line reports its real exit status. Other signal names are HTTP 400. The response is HTTP 202 `{"signalled":true,"request_id":"...","signal":"SIGINT"}`; when nothing was signalled, `signalled` is false and `reason` says why (unknown request, command not started yet, command already finished). `signalled` means the signal was sent; whether the command reacts is up to it.

What is guaranteed:

- The signal is sent only after the command has been released past its pre-exec barrier and before its process is reaped. Earlier requests get "command not started yet", later ones "command already finished". The recorded PID is cleared when the process is reaped, while the execution lease is still held, so a reused PID is never signalled.
- Processes that left the command's process group (for example a job started by an interactive shell with job control) are not reached.
- A plain command's group is signalled with `kill(-pgid)`. A command run through `agentsh-unixwrap` (seccomp wrapper or strict command jail) has the wrapper as its group leader; the supervisor signals the wrapper alone and the wrapper relays the signal to its group once. The wrapper also relays signals sent to its PID directly (the `agentsh wrap` CLI forwarding, a manual `kill`), does not relay terminal-generated SIGINT/SIGQUIT/SIGWINCH or signals sent from inside its group, and relays to the child's group if the child left the wrapper's group. A signal sent to the wrapper's whole group from outside it, such as `kill -INT -<pgid>` by hand, cannot be told apart from one sent to the wrapper alone and reaches group members twice: `kill(pid)` and `kill(-pgid)` produce the same siginfo. Signal the wrapper's PID instead.
- Every other supervisor path follows the same rule. The kill endpoints (`POST /api/v1/sessions/{id}/kill/{cmd_id}` and gRPC `KillCommand`) send SIGTERM to a wrapper alone and, two seconds later, SIGKILL to the whole group. Cancel, timeouts, a closed connection and session teardown kill the whole group with SIGKILL. SIGKILL cannot be caught or relayed, so it always goes to the whole group. A wrapper is signalled alone only while it is a running process that leads its group and does not ignore the signal. Otherwise the signal goes to the whole group, so a wrapper that has exited but is not reaped yet still has its remaining members signalled. A wrapper whose command has exited passes signals on to those members too. A SIGHUP or SIGINT the wrapper inherited as ignored (for example under `nohup`) stays ignored for it and its command. Go keeps no other inherited ignore.
- The kill endpoints' SIGTERM and `exec_bash` signal pin the recorded process with a pidfd before signalling. They signal a group through that pidfd where the kernel supports it (Linux 6.9 and later), and otherwise by number only while the pinned leader is not reaped. Once the recorded process has been reaped, its PID may belong to another process, so they signal nothing and `exec_bash` signal reports the command as finished. This can happen while the PID is still recorded, for example while the supervisor waits up to two seconds for descendants that kept the command's output open. Leftover group members then miss a kill endpoint's graceful SIGTERM, but its SIGKILL two seconds later still reaches them. That SIGKILL, and the SIGKILL from cancel, timeouts and teardown, is sent by number to the process group. So is every signal on a kernel without `pidfd_open`.
- Every relaying process follows one rule: a signal already delivered to its process group is not passed to a child that is still in that group. In a composed (bwrap) command the adapter, the namespace launcher and the internal child stay in the caller's group, so a group signal reaches the payload once; they forward only to a child that left the group (`--new-session`), and a signal sent to one of them alone is not passed on. No supervisor path signals them alone.
- Before signalling, the supervisor checks that the recorded process still leads its own process group (`getpgid(pid) == pid`) and that this group is not the supervisor's; otherwise nothing is sent.
- Signal and cancel authenticate an optional child capability. A request is owned by the caller that registered it: the parent, or a child Pi's execution lane. A child Pi (with its capability header) can signal and cancel only its own lane's requests; the parent's and other children's look unknown to it (`signalled`/`cancelled` false). The parent can signal and cancel every request of the session, including children's. A known child process that leaves out the header is attributed to its own lane by the child peer guard (below), so it never gets the parent's reach. An invalid or revoked capability is HTTP 403. Request IDs are scoped to their session.

A command ended by a signal reports `exit_code` 128 plus the signal number (143 for SIGTERM), on the plain, ptrace and PTY paths and behind the strict command jail.

Response result:

```json
{
  "command_id": "cmd-...",
  "session_id": "session-...",
  "exit_code": 0,
  "stdout": "...",
  "stderr": "...",
  "duration_ms": 1234,
  "stdout_truncated": false,
  "stderr_truncated": false,
  "command_timeout": {
    "requested_ms": 120000,
    "effective_ms": 120000,
    "approval_extension_ms": 300000,
    "source": "explicit_request"
  },
  "exec_response": {"...": "full existing ExecResponse"}
}
```

Implementation notes:

- Runs via the existing session exec path as `bash -c <command>`.
- Parent requests are exclusive and parallel calls therefore queue. Queue admission is bounded to 30 seconds by default; `queue_timeout_ms` may select a shorter positive bound. Expiry returns HTTP 408 with `E_QUEUE_TIMEOUT` and never starts the command.
- Without `stream`, the endpoint returns buffered stdout/stderr. See [Streaming](#exec_bash-streaming) and [Background lanes](#exec_bash-background-lanes).
- Uses the session worktree and existing command policy/precheck machinery.
- Runtime supervision is only as strong as the reported evidence. Strict detached eBPF uses the cgroup/helper setup barrier but startup refuses until all readiness prerequisites are proven; non-strict unsupported features degrade explicitly. Transparent networking and FUSE/overlay remain disabled.
- `actor` is copied into command approval/audit metadata where the existing exec path carries request metadata.
- All approvals tied to a command share one bounded extension allowance (the longer of `approvals.timeout` and the longest approve rule `timeout` in the effective policy), whether they come from seccomp, the network proxy, FUSE or a policy check before the process starts. Approval time before the process starts is charged against it. The latest deadline is the effective timeout plus that allowance, and sequential approvals cannot accumulate additional allowances. `command_timeout.approval_extension_ms` reports the bound when approvals are enabled.
- Pi's command transport slack must be greater than `approval_extension_ms` plus a cleanup/response margin. The transport deadline must not expire while AgentSH is killing descendants, persisting terminal state, and returning the response.
- AgentSH-owned child Pi processes receive a supervisor-minted `AGENTSH_CHILD_CAPABILITY`. Their extension sends it only as `X-AgentSH-Child-Capability` on `exec_bash` and `request_approval` over the supervisor Unix socket. The credential is bound to the session, subagent ID, exact peer PID, stable process identity where supported, and child lifetime; it is scrubbed from executed command environments.
- The child peer guard identifies known child processes on every Unix socket endpoint from the kernel peer credentials of the connection, whether or not they send the header. A peer is a known child when it is an active child's own process, a member of the process group the child leads, or a descendant whose PPID chain reaches the child, and the child's process still has its recorded start identity. Revoked capabilities and reused PIDs never match. A known child may call only its own session's `GET /api/v1/detached/status`, `GET /api/v1/sessions/{id}`, `GET /api/v1/sessions/{id}/network-enforcement`, `refresh_direnv` and `request_guest_egress_approval`, plus the endpoints below. `read_file`, `release_read_lease`, `write_file`, `edit_file`, `exec_bash` with its cancel and signal, `request_approval`, and `spawn_subagent` with its cancel are attributed to the child's lane even without the header: a child uses and releases only its own read leases, controls only its own requests, and its nested subagents start at its recorded depth. `request_draft_landing_approval` and `request_draft_publication_approval` are open to the child too, but their handlers still require the header from a process in the child's process group and answer HTTP 401 without it (see [pi-auto Goal resources and Draft publication](pi-auto-goal-resources.md)). Every other endpoint, including new ones, is refused with HTTP 403 `code: "child_parent_only"`. A header naming another child's capability, or a header-less process matching several children, is HTTP 403 `code: "child_capability_invalid"`. The guard fails closed: while any child capability exists, a peer whose `/proc` entry cannot be read (it exited after connecting, or it is hidden) is HTTP 403 `code: "child_capability_invalid"`. So is a peer whose PPID chain reaches an unreadable ancestor that could hide a child above it. Other users' processes, such as sudo or a root sshd, are unreadable only when `/proc` is mounted with `hidepid`. The walk may stop at such an ancestor only when it is an ancestor of the supervisor itself, or when the readable process just below it started before every child's process, because a child's descendants are always younger than the child. PID 1 ends the walk without being read. While a child is still being bound to its PID, such a peer waits for the binding, so under `hidepid` the parent can wait too. Under `hidepid` this refuses some callers that are not children: any caller whose readable process just below a hidden ancestor started after a child, such as an operator CLI run from an ssh login made after a child spawned, or a parent Pi that re-attaches from a new login while children are still in their kill grace period. A peer below the supervisor that calls while a just-started child is not yet bound to its PID waits for the binding, and gets HTTP 503 `code: "child_capability_pending"` if it does not arrive within 5 seconds. A descendant that leaves the child's group and is reparented away from it (setsid and double fork), or that outlives the child, keeps no kernel link to it and is treated like an unrelated peer.
- Each authenticated child is one serialized execution lane. Different child lanes may overlap up to `sessions.subagents.max_exec_concurrency`. The fail-closed default is `1`. Parent/root requests and unsupported transports remain exclusive. Strict Linux eBPF execution gives every overlapping command an immutable-attribution proxy listener and permits only that exact endpoint in its command cgroup. Persistent FUSE, ptrace/ESF, netns, and non-strict transparent-interception paths remain serialized.

#### `exec_bash` streaming

`"stream": true` returns `Content-Type: application/x-ndjson` with one JSON object per line. Streaming uses the same execution path as the buffered response, so policy, approvals, the per-command approval allowance, command timeout policy, output artifacts and supervisor readiness checks are unchanged.

```json
{"event":"start","session_id":"session-...","command_id":"cmd-...","request_id":"...","background":false,"command_timeout":{"effective_ms":120000,"source":"explicit_request"}}
{"event":"stdout","command_id":"cmd-...","request_id":"...","data":"partial output"}
{"event":"stderr","command_id":"cmd-...","request_id":"...","data":"warning"}
{"event":"done","ok":true,"status":200,"result":{"...":"same result as the buffered response"},"error":""}
```

- The response switches to NDJSON only once the command was admitted, passed policy and approvals and started (or wrote output). Refusals before that point keep the ordinary buffered status and JSON body: validation errors, queue timeouts, policy and approval denials, supervisor-not-ready, strict network or pre-exec boundary refusals, and background refusals.
- `start` is always the first line and precedes any output. `stdout` and `stderr` carry chunks in production order per stream. A UTF-8 sequence split across reads is held back and sent with the next chunk; invalid UTF-8 is replaced. `request_id` is present when the request had one.
- `done` is always the last line. `result` is exactly the buffered `result` object, including the bounded `stdout`/`stderr` capture, `outcome`, `termination_reason` and output artifact fields. `ok` and `status` are what the buffered response would have used for `ok` and the HTTP status; `error` is empty when `ok` is true.
- A slow client never slows or blocks the command. Output waits in a bounded queue (4 MiB) that a separate writer drains. Chunks that do not fit are dropped: the next delivered chunk of that stream is preceded by `{"event":"output_dropped","stream":"stdout","bytes":N,...}`, and `done` then carries `"output_dropped":{"stdout":N,"stderr":M}`. Dropping affects only the stream; `result.stdout`/`stderr`, totals and output artifacts are captured as usual.
- If writing to the client fails, or one write stays blocked for 30 seconds, the command is cancelled like a client disconnect. When the request ends, a blocked write is abandoned at once. Cancellation never waits for the client: the process group is killed and the execution lease released even if the client has stopped reading.

#### `exec_bash` background lanes

`"background": true` runs the command on its own background lane so long builds do not block foreground work. It is available only to the parent agent and requires `request_id`; the lane is `background:<request_id>`. It can be combined with `stream`.

- Background lanes are capped per session by `sessions.background_exec.max_concurrency` (default `4`, range 1-16). The cap counts only background lanes: background commands neither use nor wait for `sessions.subagents.max_exec_concurrency`, and child lanes are never limited by background lanes. Over the cap, the request queues and `queue_timeout_ms` applies.
- While background lanes run, foreground parent `exec_bash`, `refresh_direnv` and child `exec_bash` (shared or serialized) are admitted without waiting for them. Foreground commands still serialize with each other and with child lanes as before. Exclusive operations that need a quiescent session (network enforcement preflight, nethelper rebind, PTY, the generic `exec`/`exec/stream` endpoints, gRPC exec and `wrap`) still wait for background lanes to drain, and block new background admission while they wait. While background lanes are active such a waiter does not hold up child lanes; it starts blocking new child lanes again once the background lanes are gone.
- Background lanes require the same session gate as shared child lanes: Linux, no ptrace tracer, FUSE off, no session network namespace, and either strict network enforcement with an exact loopback session proxy, or no transparent interception, session proxy, cgroups, network monitoring or eBPF. Each background command is attributed through its own command runtime (and, in strict mode, its own command-local proxy), so foreground commands keep the session-level attribution.
- When the gate does not hold, the request fails before dispatch with HTTP 409, `code: "background_exec_unsupported"`, `result.outcome.code: "E_BACKGROUND_EXEC_UNSUPPORTED"`, `result.command_started: false` and a `reason`. Child-capability callers get HTTP 403 `code: "background_exec_forbidden"`. A missing `request_id` is HTTP 400.
- Cancel a background command with its `request_id` cancel endpoint or by closing the connection; both kill its process group. Destroying or expiring the session first closes background admission (later or queued background requests fail with HTTP 409 and outcome `E_SESSION_TERMINATING`), then kills running background commands and waits a few seconds for them to release their leases before the workspace is torn down. Supervisor shutdown also cancels them. If teardown fails and the session is retained, background admission reopens. Workspace finalization (accept/reject/seal) refuses with "workspace has active or queued writers" while a background command runs; cancel it first.

#### Session metadata

Session responses (`GET /api/v1/sessions/{id}`, create, list) advertise support so clients can refuse on supervisors without it:

```json
{
  "exec_bash_stream": true,
  "background_exec": {"supported": true, "max_concurrency": 4, "signal": true},
  "read_file": {"byte_range": true, "expect_identity": true, "lease": true, "lease_max_ttl_ms": 86400000},
  "approvals": {"request_kinds": ["pane", "process"]}
}
```

`background_exec.reason` explains why `supported` is false. Supervisors that predate these features omit the fields. `background_exec.signal` advertises the `exec_bash` signal operation, `read_file.byte_range` the `read_file` `byte_offset` mode and `read_file.expect_identity` that byte mode enforces `expect_device`/`expect_inode`; older supervisors omit them. A supervisor without `expect_identity` ignores those fields, so a client that relies on them must check it. `read_file.lease` advertises [read leases](#read-leases) and `read_file.lease_max_ttl_ms` their longest lifetime; a supervisor without `lease` ignores the `lease` field and grants nothing. `approvals.request_kinds` lists the kinds [`request_approval`](#request_approval) accepts; it is absent when the supervisor has no approval manager.

### `request_approval`

Pi raises a once-only approval before it adopts a tmux pane (`kind: "pane"`) or observes a process and its log (`kind: "process"`). The approval goes through the same approval manager as command, file and network approvals, so `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}`, detached control relays and approval UIs see and resolve it like any other approval.

Request:

```json
{
  "kind": "pane",
  "summary": "Adopt tmux pane %3 running nix build",
  "subject": {
    "tmux_socket": "/tmp/tmux-1000/default",
    "pane_id": "%3",
    "pane_start": "1764460800",
    "command": "nix build",
    "cwd": "/home/u/project",
    "title": "build"
  },
  "actor": {"kind": "tool", "tool_call_id": "call-7"}
}
```

- `kind` is `pane` or `process`.
- `summary` is 1-500 bytes of one line: no control characters (not even newlines or tabs) and no Unicode format characters (category Cf: bidi controls, zero-width characters). It becomes the approval `message`.
- `subject` describes exactly what Pi will adopt. Its only keys are `tmux_socket`, `pane_id`, `pane_start`, `command`, `cwd`, `title`, `pid`, `start_token`, `cmdline` and `log_path`. Every value is a string of at most 4096 bytes without control or format characters, and the whole subject is at most 8 KiB as encoded JSON (`<`, `>` and `&` count six bytes each). `pane_id` must match `^%[0-9]+$`; `pid` and `pane_start` must be decimal numbers. A `pane` approval needs `pane_id`; a `process` approval needs `pid`.
- The `target` is built from the subject, not the summary: `pane %3 on default: nix build` (pane id, socket basename, command) or `pid 4242: sleep 60` (pid, cmdline), on one line of at most 160 bytes.
- `actor` is optional: a flat object of at most 16 string values without control or format characters, keys of at most 64 bytes, and at most 2 KiB as encoded JSON.
- The request body is at most 64 KiB.
- An unknown `kind`, an invalid `summary`, `subject` or `actor`, or an oversize body returns HTTP 400 (413 for the body) with `code: "invalid_request"`.

The call blocks until the approval is resolved, the normal approval timeout (`approvals.timeout`) passes or the caller goes away. It then returns HTTP 200:

```json
{
  "approved": true,
  "approval_id": "approval-...",
  "reason": "operator reason",
  "kind": "pane",
  "subject": {"tmux_socket": "/tmp/tmux-1000/default", "pane_id": "%3", "...": "..."}
}
```

`kind` and `subject` are what was approved; Pi adopts exactly that subject.

`reason` is omitted when empty. A timeout returns `approved: false` with `reason: "approval timeout"`. Closing the connection cancels and removes the pending approval (HTTP 408 if anyone still reads the response). A missing session is HTTP 404. Destroying or reaping the session ends its pending approvals, and the call returns HTTP 404 `session_not_found` whenever the session is gone by the time the approval ends, even if it was approved. A supervisor without an approval manager returns HTTP 503.

At most 2 `pane`/`process` approvals may be pending per origin (the parent agent or one child lane) and 8 per session; more return HTTP 429 with `code: "approval_request_limited"`. They do not use the session's 10 slots for command, file and network approvals. After an operator denies one, new requests of the same kind from the same origin are refused for 30 seconds with HTTP 429 `approval_request_limited` and an error such as `a recent request of this kind was denied for this agent; retry in 28s`. Timeouts and cancellations do not start this cooldown; destroying the session clears it.

Child Pi processes send `X-AgentSH-Child-Capability` exactly as for `exec_bash`; a forged or revoked capability returns HTTP 403 (`child_capability_invalid` or `child_capability_revoked`). Revoking the child cancels its pending approval. The approval origin is resolved like a command approval: a child caller gets `origin.subagent_id` and `actor.subagent_id` (in both `origin.actor` and `fields.actor`) set to its lane, overriding what the actor said, so parent approval relays route it like the child's command approvals. `origin.pid` is the calling Pi process when the socket reports peer credentials.

The approval as it appears in `GET /api/v1/approvals`:

```json
{
  "id": "approval-6f0c...",
  "created_at": "2026-11-30T20:00:00Z",
  "expires_at": "2026-11-30T20:05:00Z",
  "session_id": "session-...",
  "kind": "pane",
  "target": "pane %3 on default: nix build",
  "rule": "pi-request-approval",
  "message": "Adopt tmux pane %3 running nix build",
  "fields": {
    "summary": "Adopt tmux pane %3 running nix build",
    "subject": {"tmux_socket": "/tmp/tmux-1000/default", "pane_id": "%3", "...": "..."},
    "once_only": true,
    "subagent_id": "lane-child-1",
    "pid": 4242,
    "actor": {"kind": "tool", "subagent_id": "lane-child-1", "tool_call_id": "call-7"},
    "cwd": "/home/u/project"
  },
  "origin": {
    "cwd": "/home/u/project",
    "pid": 4242,
    "actor": {"kind": "tool", "subagent_id": "lane-child-1", "tool_call_id": "call-7"},
    "subagent_id": "lane-child-1",
    "tool_call_id": "call-7"
  }
}
```

`command_id` is absent. `fields.actor` and `fields.cwd` mirror the origin as for other approvals; `fields.cwd` is the calling process's working directory, not `subject.cwd`. `origin.processes` may list the caller's ancestry. `origin.subagent_id` is present only for child lanes (or an actor that names one). `fields.subagent_id` (child lanes only) and `fields.pid` (the calling Pi process) record the authenticated caller in audit events. Local terminal and TOTP prompts show the subject fields and the subagent, with control and format characters shown as escapes.

These kinds are once-only:

- The request carries no `scope_*` fields or `scope_options`, so approval UIs offer only a one-time decision.
- Resolve with `scope` `once` (or empty) and no `scope_*` target. Any other resolution is refused with HTTP 400 `{"error": "this approval kind accepts only scope \"once\" without a scope target"}` on `POST /api/v1/approvals/{id}` (also for approvals pending in a detached supervisor), an error from the approval UI and `InvalidArgument` over gRPC. The approval stays pending.
- Stored session or command decisions and covering grants made for other approvals never resolve them.
- A detached supervisor that receives a scoped resolution for one of them (for example from an older parent) consumes and skips that resolution, so later resolutions still apply; the approval stays pending.

#### Approval sizes over the detached control exchange

Every exchange message fits in 1 MiB, the most either end reads. A journal record is at most 128 KiB as encoded JSON: an approval whose record would be larger is denied at once with a reason naming the limit, and resolution reasons are cut to 4096 bytes. A response carries a pending snapshot of at most 448 KiB (oldest approvals first; others appear once earlier ones end) and fills the rest of an 896 KiB budget with journal records, always at least one, so its cursor always advances. A parent sends at most 768 KiB of resolution records per request. Approval actors larger than 2 KiB, from any tool, are reduced to their short scalar entries with `"truncated": true`.

### Goal egress approval routing

A Draft started by `spawn_subagent` asks its host egress approvals through its parent session. A Pi Auto VM Goal is launched by the parent Pi, so the parent creates the same delegation for it:

- `POST /api/v1/sessions/{id}/tools/goal_egress_approval` with `{"goal_id": "...", "actor": {...}}` (`actor` optional) answers HTTP 201 `{"goal_id": "...", "env": {"AGENTSH_HOST_EGRESS_APPROVAL_TOKEN": "...", "AGENTSH_HOST_EGRESS_APPROVAL_SESSION_ID": "session-...", "AGENTSH_HOST_EGRESS_APPROVAL_SUPERVISOR": "unix://..."}}`. Hand `env` to the Goal's pi-auto exactly as `spawn_subagent` hands it to a Draft. A second create for the same Goal is HTTP 409.
- `DELETE /api/v1/sessions/{id}/tools/goal_egress_approval/{goal_id}` revokes it (HTTP 204, or 404 when unknown) and cancels its pending approvals. Call it when the Goal is reaped or discarded. The delegation also ends with the session and with the supervisor.
- Both require the detached control token of the session's own top-level frontend, like a Draft `spawn_subagent`. Child capabilities, known child peers and `PI_AUTO` workers are refused with HTTP 403.

### `read_file`

Request:

```json
{
  "path": "src/a.ts",
  "cwd": ".",
  "max_bytes": 1048576,
  "actor": {"kind": "parent"}
}
```

Response result:

```json
{
  "path": "/workspace/src/a.ts",
  "real_path": "/.../workspace/session-.../work/src/a.ts",
  "encoding": "utf-8",
  "content": "file text",
  "size": 9,
  "truncated": false
}
```

If the bytes are not valid UTF-8, `encoding` is `base64` and `content` is base64 text. The default read limit is 1 MiB; the hard cap is 4 MiB.

#### Byte-range reads

A request with `byte_offset` (a non-negative integer) selects byte-range mode, for example to tail a log. It reads up to `max_bytes` raw bytes starting at `byte_offset`, after the same path resolution, file policy and approval checks as a normal read. `offset` and `limit` cannot be combined with it (HTTP 400), and the path must be a regular file.

```json
{
  "path": "/workspace/app.log",
  "real_path": "/.../app.log",
  "size": 10,
  "byte_offset": 2,
  "next_byte_offset": 6,
  "eof": false,
  "device": 2049,
  "inode": 1234567,
  "max_bytes": 4,
  "encoding": "base64",
  "content": "MjM0NQ=="
}
```

`content` is always base64. `size`, `device` and `inode` come from the opened file, so a change of `inode` or `device` shows that the path was rotated. When `byte_offset` is beyond `size`, `content` is empty, `eof` is true and `next_byte_offset` equals `byte_offset`; a `size` smaller than the caller's offset shows that the file was truncated.

Optional `expect_device` and `expect_inode` (unsigned integers, both or neither, byte mode only; anything else is HTTP 400) pin the read to one file. They are compared with the identity of the file actually opened, after the same path resolution, file policy and approval checks. On a mismatch the response is HTTP 409 with `code: "file_identity_changed"` and `result` holding `path` and the actual `device` and `inode`; no content is returned. A watcher therefore never reads a rotated or swapped file under a grant made for another one:

```json
{"ok": false, "code": "file_identity_changed", "error": "file identity changed", "path": "/workspace/app.log", "result": {"path": "/workspace/app.log", "device": 2049, "inode": 7654321}}
```

#### Read leases

A watcher that polls one file in byte mode would otherwise raise an approval on every poll when policy requires approval for the file. A read lease lets it skip only the approval step for that file. The optional `lease` object is accepted in byte mode only (anything else is HTTP 400):

```json
{"path": "/var/log/app.log", "byte_offset": 0, "lease": {"ttl_ms": 3600000}}
{"path": "/var/log/app.log", "byte_offset": 4096, "expect_device": 2049, "expect_inode": 1234567, "lease": {"token": "…", "fallback": "fail"}}
```

- `ttl_ms` (positive integer) asks for a new lease. The lease lasts `ttl_ms`, at most 24 hours (`lease_max_ttl_ms`); longer requests are shortened. The approval request the read raises then carries `lease_ttl_ms` and a plain-language `lease_note` in its fields, and the note is appended to its message, so the approver sees that approving also covers repeated reads of this exact file for that long. A lease is granted only after such an approval. A read answered by a stored scoped decision gets none (`not_granted`, reason `stored_approval`): the stored decision already answers repeated reads without asking. The grant also requires that the file actually opened (as named by `/proc/self/fd`) is the symlink target the path resolved to when policy was checked, and that the path still resolves to that target when the lease is granted; otherwise it is `not_granted` with reason `target_changed`. When policy asks for approval on more than one path of the read, such as the requested path and its symlink target, each is approved separately and the lease covers all of them. The grant is recorded as one `read_file_lease_granted` audit event naming the lease id, lane, real path, target, device, inode, expiry and the approvals behind it.
- `token` presents a lease. Before any policy check the supervisor checks that the lease exists, has not expired, and was granted to this session and lane (the child capability sent in `X-AgentSH-Child-Capability`, or the parent when it is absent), for the same resolved path and symlink target, and, when `expect_device`/`expect_inode` are given, for that identity. A leased read then skips the approval step only, and only while the current policy still asks for approval on exactly paths it was granted for, each under the same rule that was approved. It covers either all the approvals the read needs or none: if any of them is for another path or rule, the lease ends and every path is approved again. File policy is evaluated as usual, so a deny still refuses it. A stored scoped decision is checked before the lease: a stored deny refuses the read and ends the lease. When the policy now asks for approval under another rule (for example after a policy reload), the lease ends; with `fallback: "fail"` the read is refused with `read_lease_policy_changed`, with `"approval"` it asks for approval as usual. The opened file must have the leased device and inode. Each use is recorded as a lightweight `read_file_lease_used` event, not an approval.
- `fallback` says what happens when the presented lease is refused: `"fail"` (default) returns the refusal; `"approval"` continues with the normal approval path as if no token was sent. With `ttl_ms` as well, an approved fallback read is granted a new lease.

A result carries `lease`:

```json
{"status": "granted", "token": "…", "lease_id": "lease-…", "ttl_ms": 3600000, "expires_at": "2026-12-01T13:00:00Z"}
{"status": "used", "lease_id": "lease-…", "expires_at": "2026-12-01T13:00:00Z"}
{"status": "not_granted", "reason": "approval_not_required"}
{"status": "refused", "code": "read_lease_expired"}
```

`not_granted` reasons are `approval_not_required` (policy allowed the read without approval), `stored_approval`, `target_changed`, `lease_limit`, `unsupported_file` and `internal_error`. `lease_limit` adds `limit`: `lane` (64 leases per lane), `session` (256 per session) or `global` (4096 per supervisor). Expired leases count toward these limits until they are dropped 10 minutes after expiry. `refused` appears after a refused token with `fallback: "approval"` and no grant; a granted fallback adds `refused_code`. The token is returned only at grant. It is 32 random bytes in unpadded base64url, kept server side only as its SHA-256 digest and never written to events or logs; events name the lease by `lease_id`.

A refused lease is HTTP 403 with no content and one of these codes:

- `read_lease_invalid`: the token is unknown, released, revoked, or its session ended.
- `read_lease_expired`: the lease expired. It is reported once; later uses are `read_lease_invalid`.
- `read_lease_mismatch`: the lease belongs to another session or lane, or names another path, symlink target or file identity. The lease stays valid for its own file.
- `read_lease_policy_changed`: the policy now asks for approval of the file under another rule. The lease has ended.

A lease ends on expiry, on release, when its session is destroyed or expires, when its child capability is revoked, when a stored deny or a policy change refuses it as above, and when a leased read finds another file at the path: that read returns `file_identity_changed` (HTTP 409) and the lease is gone. Endings other than session teardown are recorded as `read_file_lease_ended` events with a `reason`. Leases are held in memory and do not survive a supervisor restart.

Release a lease with `POST /api/v1/sessions/{id}/tools/release_read_lease` and `{"token": "…"}` from the same session and lane. The result is `{"released": true}`, or `false` when the lease was already gone; a lease of another session or lane is refused with `read_lease_mismatch`.

### `write_file`

Request:

```json
{
  "path": "src/a.ts",
  "content": "new file contents\n",
  "encoding": "utf-8",
  "create_dirs": false,
  "actor": {"kind": "parent"}
}
```

For binary content, set `encoding` to `base64` and put base64 data in `content`.

Response result:

```json
{
  "path": "/workspace/src/a.ts",
  "real_path": "/.../workspace/session-.../work/src/a.ts",
  "bytes_written": 18
}
```

### `edit_file`

Request:

```json
{
  "path": "src/a.ts",
  "oldText": "old exact text",
  "newText": "new exact text",
  "actor": {"kind": "parent"}
}
```

Response result:

```json
{
  "path": "/workspace/src/a.ts",
  "real_path": "/.../workspace/session-.../work/src/a.ts",
  "bytes_written": 123,
  "replacements": 1
}
```

`edit_file` requires `oldText` to occur exactly once. Zero matches and multiple matches return 409.

### Stage 2 file endpoint limitations

The file endpoints are a narrow safe MVP:

- They are native supervisor filesystem operations, not child processes wrapped by seccomp notify.
- They are confined to the session workspace mount/worktree and reject lexical or symlink escapes.
- They call the session file policy engine for `read`/`write` and can create normal approval requests when the effective policy decision is enforced `approve`.
- They currently do not implement soft-delete, redirect, chmod/chown metadata preservation, streaming, directory listing, image special-casing, or Pi's full read truncation/image conventions.
- `write_file` does not create missing parent directories unless `create_dirs` is true.
- `spawn_subagent` is implemented as a generic configured child-agent process runner when `AGENTSH_SUBAGENT_COMMAND` is set. It supports request-level `stream: true` using `application/x-ndjson` events for stdout/stderr and final results; true streaming `watch_approvals` and NDJSON `hello` are still not implemented.

Current approval watching remains CLI polling over the existing HTTP approvals endpoint.

## Auth expectations

The detached supervisor Unix socket is local and file-permission protected. Stage 1 configures the supervisor API with local unauthenticated HTTP over that Unix socket.

Approval resolution over this socket is therefore trusted by local socket access. Do not expose `supervisor.sock` outside the local user/session boundary.

Commands in a strict command jail run as the same user, so file permissions alone do not keep them out of AgentSH's Unix sockets. Three layers do:

- The jail hides the whole agentsh state root (`<platform user-state>/agentsh`, every session's metadata and `supervisor.sock`), resolved through symlinks. It masks each of these that exists: the state root that holds this detached session, `$XDG_STATE_HOME/agentsh` (or `~/.local/state/agentsh`) of the supervisor, the supervisor user's `$HOME/.local/state/agentsh` even when `XDG_STATE_HOME` points elsewhere, and `.local/state/agentsh` under the command's home. If one of the supervisor's roots is a symlink to a directory not named `agentsh`, strict commands fail instead of masking the target. The root under the command's home is writable by commands, so a symlink there is followed and its target masked whatever its name. It is skipped only when nothing exists there. Only the running session's `runtime/` and `workspace/` directories stay visible. A server that is not detached keeps only this session's entry of its sessions, shadow and overlay directories. After the masks are mounted the jail re-enters its starting directory without following any symlink or procfs magic link and checks that it is the same directory, so `..` from a shadow workspace or private home cannot walk the unmasked tree. The jail also hides the microVM host relay directory `/tmp/agentsh-relay-<uid>` when it exists at command start. A relay started later is protected by its own peer check.
- The Unix socket policy checks a pathname address both as typed and after resolving its symlinks in the command's own root and working directory. Both must be allowed, and an address that cannot be resolved is denied. When no rule matches the resolved path, the typed path still decides for system aliases whose symlinks are owned by root, such as `/var/run` to `/run`. This needs a supervisor that sees root as root. A detached supervisor started by the per-user systemd manager runs in a user namespace that does not map root, so there a rule must name the target, for example `/run/docker.sock` next to `/var/run/docker.sock`. A rule that names a user-owned symlink, such as an `SSH_AUTH_SOCK` link, must name the real socket instead. A process outside any command jail whose `/proc` root the supervisor may not read, such as the non-dumpable `ssh-agent`, has its absolute paths resolved in the supervisor's view and its relative paths checked as typed. The check runs before the kernel performs the call, so it is racy and the other layers do not rely on it.
- Every Unix socket API listener refuses a peer that runs in a deeper pid namespace than the supervisor, which every strict command jail does, with HTTP 403. A peer that cannot be classified is refused too, including one outside the supervisor's pid namespace. The microVM host relay applies the same check before it forwards a connection to the guest supervisor. The parent Pi, child Pi processes, the CLI and AgentSH's helpers run in the supervisor's pid namespace and are unaffected.

Clients that legitimately run in a nested pid namespace, such as an agentsh CLI in a flatpak or bubblewrap terminal or a container, are refused by default. `server.unix_socket.allow_nested_pid_namespace_peers: true` accepts them on the API listener of a shared server. It also accepts strict command jails, so it removes the third layer for them. Detached supervisors always refuse nested peers and ignore the option, because their API runs without auth. The microVM host relay has no such opt-out.

These layers cover AgentSH's own sockets. They do not cover forwarders outside AgentSH that reach a supervisor socket, such as an `ssh -L` tunnel socket in `/tmp`. Such a socket must live under the agentsh state root, where the jail hides it, or the forwarder must refuse jailed peers itself. A TCP listener for the API is a separate boundary (agentsh#66).

### Private /tmp and /run/user in strict jails

The user's other sockets are not AgentSH's to guard, but a jailed command must not reach them either: the systemd user manager and the user bus (`systemd-run --user` runs anything outside the jail), tmux servers, ssh ControlMaster sockets, X and D-Bus sockets in the abstract namespace, and shared memory. A strict jail therefore replaces the shared directories they live in (agentsh#83):

- `/tmp` and `/var/tmp` are the session's runtime temporary directory, the same directory as `TMPDIR` and `AGENT_TMP` (`<workspaces>/<session>/tmp` under the session state, hidden from other sessions with the state root). Both names show the same directory. Files persist from one command to the next for the session's lifetime. A session without a runtime temporary directory gets an empty tmpfs per command instead (mode 1777, half of memory at most).
- `/dev/shm` is an empty tmpfs per command (mode 1777, half of memory at most).
- With `sandbox.command_jail.share_tmp: true`, `/tmp` and `/var/tmp` stay the host's: no session tmp is bound, file tools and working directories keep real `/tmp` paths, and the caller's `TMPDIR`/`TEMP`/`TMP` are kept. The jail masks each `/tmp/tmux-<uid>` and `/tmp/ssh-*` directory that exists at command start (empty read-only tmpfs; policy-allowed sockets stay bound back). Directories created later are not masked: only the connect-time unix socket policy and peer check guard them. A detached supervisor started as a systemd user unit then runs without `PrivateTmp`, so the host `/tmp` it keeps is the user's, not a private one of the unit.
- `/run/user` is an empty read-only tmpfs. `/run/user/<uid>`, and the supervisor's `XDG_RUNTIME_DIR` when it lies elsewhere, is an empty writable tmpfs of 16 MiB that lasts for one command.
- A fresh writable tmpfs gets a Landlock write rule when Landlock is on, since no policy path names its new inode. It belongs to the command alone.
- Bubblewrap composition sees the replaced directories as the command does (agentsh#105). The wrapper hands the broker each one at its path in the jail, with the Landlock rights the jail holds on the mounted directory itself: the session temporary directory's rule for `/tmp` and `/var/tmp`, the write rule of a fresh writable tmpfs. The supervisor admits those paths to the composition roots that admit the session temporary directory, as written or with symlinks resolved, and admits a writable tmpfs as a write root. It tells the wrapper which root classes it admitted each path to, and the wrapper drops any right outside them. So `--bind /tmp /tmp` clones a writable `/tmp`, and a plan can mount a tmpfs below it. `/run/user`, which no rule names, gets no rights. The bound-back paths keep their read-only mounts in the clone.
- Abstract unix sockets have no path to hide. On a kernel with Landlock ABI v6 (Linux 6.12 and later) the jail scopes them: a command cannot connect or send to an abstract socket created outside its jail, such as an X server's `@/tmp/.X11-unix/X0` or a `dbus-launch` bus, whatever the unix socket policy says. Sockets the command and its descendants create stay reachable among them, but not from the next command, which is a separate jail. This works whether or not Landlock is enabled in the configuration. On an older kernel the abstract namespace stays shared with the host and only the racy unix socket policy guards it. Listeners outside every jail, such as the nethelper's Nix daemon gate, are not affected.
- A session whose workspace, home or runtime directory is one of the replaced directories itself, for example a workspace of `/tmp`, is refused with an error. Binding it back would bring back the shared directory. A replaced directory inside the workspace, for example `/tmp` in a workspace of `/`, stays replaced.
- Bound back at their own paths: every socket below a replaced directory that the session policy lets a command connect to without approval (`allow` or `audit`, exact `unix_socket_rules` paths and globs expanded at launch, owned by the user, not a symlink, not caught by an earlier rule or the session Nix daemon guard, at most 64), the directories and files that an `allow` or `audit` `file_rules` pattern for reading names below a replaced directory (the part before its first glob, so `${PI_CODING_AGENT_DIR}/skills/**` brings back the skills directory but `/tmp/**` brings back nothing), and the session's workspace, homes and runtime directories when they lie below one. Mountpoints for sockets and files in `/tmp` are created as empty files in the session temporary directory and stay there. A symlink, file or directory an earlier command left where a mountpoint belongs is renamed to `.agentsh-displaced-<random>-<name>` next to it, never followed. The sockets and paths are found when each command starts: a socket that appears later is not bound into a running command, and at most 64 sockets and 64 paths are bound. A bound directory is the live directory, so a socket created in it later is visible, but still judged by the unix socket policy. A file rule's directory is bound only when `file_rules` let a command read the directory itself without approval, and only when every socket in it (at most 4096 entries scanned) is one the socket rules allow without approval. A socket behind an `approve` rule, such as the base policy's `/run/user/*/systemd/private`, stays hidden. The unix socket check runs before the kernel resolves the address again, so a command can race it from an allowed path, and a socket the jail can see is as good as allowed.

The supervisor runs the `agentsh-unixwrap` named by `sandbox.unix_sockets.wrapper_bin`, an absolute path or a name looked up on `PATH` (default `agentsh-unixwrap`). A wrapper that does not know a jail setting ignores it, so before a strict jail starts the supervisor runs `agentsh-unixwrap --command-jail-features` once per wrapper binary (path, device, inode, size and times) with an empty environment and caches the answer. The wrapper prints `{"command_jail_features":[...]}`. The supervisor requires every feature of its own build, today `hide_directory_trees` (the state root masks of agentsh#69) and `private_directories` (this section). A wrapper that fails the probe, prints no report or lacks a feature refuses the command (and `agentsh wrap` with HTTP 503) with an error that names the wrapper path. A failed probe is not cached. Commands outside the strict jail do not probe.

The AgentSH file tools (`read_file`, `write_file`, `edit_file`) and read leases resolve a `/tmp` or `/var/tmp` path outside the workspace into the session temporary directory when the strict jail is on, so they see the files the session's commands see. This applies to sessions that use host paths (direct workspace mode). Shadow and overlay sessions keep their tools inside the workspace. The policy judges the path and its symlink target by the names the jail gives them below `/tmp`. A symlink out of the session temporary directory is refused, and the file is opened below the session temporary directory component by component without following symlinks, the last one with `openat2(RESOLVE_BENEATH)`, so a command racing the tool with a symlink cannot redirect it. Workspace paths are opened the same way below the workspace.

A command's working directory below `/tmp` or `/var/tmp`, in a session that uses host paths, is the same directory in the session temporary directory: `git worktree add /tmp/x` in one command and a working directory of `/tmp/x` in the next find the same worktree. The command starts in the directory's real path, which the jail keeps visible, so `pwd` shows that path. Policy still judges the working directory as `/tmp/x`. Subagent working directories are mapped the same way.

What Pi and its wrappers keep in these directories, and how it stays working:

| Path | Written by | Read by | In a strict jail |
| --- | --- | --- | --- |
| `$XDG_RUNTIME_DIR/agentsh-pi-supervised.*` (`PI_CODING_AGENT_DIR`: settings, auth, retarget request) | pi-supervised wrapper | host Pi, supervisor | hidden |
| `.../agentsh-pi-supervised.*/skills`, `.../ssh-config` (`SSH_CONFIG_FILE`) | pi-supervised wrapper | jailed commands (skill scripts, supervised ssh/git) | bound back, named by the nix-config file policy |
| `$XDG_RUNTIME_DIR/agentsh-pi-lifecycle.*` | pi-supervised, pi-auto | wrappers on the host | hidden |
| `$XDG_RUNTIME_DIR/pi-bg-<uid>-<key>/tmux.sock` (background_job tmux) and the job logs under the agent dir | host Pi background_job | host Pi | hidden, Pi runs them on the host and the command runs through `exec_bash` |
| logs a job or watch follows, adopted logs | jailed commands | host Pi through `read_file` byte ranges | `/tmp/...` resolves into the session temporary directory |
| adopted tmux panes | user's tmux | host Pi after approval | hidden, Pi reads panes on the host |
| `/tmp/agentsh-approval-ui-*/approval-ui.sock` | supervisor | wrapped agents | bound back when the policy allows it, the variable is still scrubbed |
| `SSH_AUTH_SOCK` (for example `/tmp/ssh-agent.<user>` or a forwarded `/tmp/ssh-*/agent.*`) | ssh-agent | jailed ssh/git | bound back by the `${SSH_AUTH_SOCK}` socket rule |
| `/tmp/agentsh-nethelper-<user>.*/master.sock` (ssh ControlMaster) | remote helper wrapper | wrapper on the host | hidden |
| `/nix/var/nix/agentsh/<uid>/<key>/socket` (session Nix daemon) | nethelper | jailed nix | not below a replaced directory, unchanged |
| `$TMPDIR` files of Pi tools (`pi-fetch-*`, `pi-guidance-*`, `pi-subagent-*`, `pi-slow-mode-*`) | host Pi | host Pi | not shared with jailed commands, unchanged |
| files Pi writes with `write_file` to `/tmp/...` | host Pi through the supervisor | jailed commands | written into the session temporary directory |

## Known unsupported / partial features

Unsupported or partial by design in the current detached supervisor:

- trusted parent Pi is only partially supported through the experimental REST tool endpoints above
- `agentsh-base` tool overrides
- built-in subagent runtimes (the REST MVP requires an explicit `AGENTSH_SUBAGENT_COMMAND` runtime)
- credential broker
- COW/FUSE workspace backend
- overlay workspace backend for detached supervisor MVP
- installed-host acceptance of the implemented same-UID command-jail isolation for helper credentials/control paths
- production/kernel acceptance of the implemented raw-socket denial and helper crash/reload lifecycle
- transparent networking (the named target tier is proxy-required, not transparent)
- NDJSON supervisor protocol
- NDJSON `spawn_subagent` supervisor operations (REST `spawn_subagent` is available when a generic runtime is configured)

## Integration TODO for `pi-agent-extensions`

Recommended environment variables for integration:

```sh
export AGENTSH_SESSION_ID="$SESSION_ID"
export AGENTSH_SESSION_SUPERVISOR="unix://$SUPERVISOR_SOCK"
```

Start command if no supervisor is already provided:

```sh
agentsh session start --detach --workspace . --workspace-mode shadow --json
```

Current mismatch with sandbox extension mock protocol:

- The mock/planned extension protocol is NDJSON with operations like `hello`, `exec_bash`, `write_file`, and `watch_approvals`.
- Real AgentSH exposes REST endpoints over HTTP on the Unix socket. Stage 2 now includes REST equivalents for `exec_bash`, `read_file`, `write_file`, and `edit_file`.
- `pi-agent-extensions` must call these REST endpoints directly, shell out to CLI for non-tool operations, or keep an adapter layer for any remaining NDJSON expectations.

## Outside-sandbox smoke commands

Do not run these inside restricted coding-agent sandboxes.

```sh
# Build binary.
nix develop --command go build -o ./agentsh ./cmd/agentsh

# Start detached supervisor.
./agentsh session start --detach --workspace . --workspace-mode shadow --policy agent-default --json \
  | tee /tmp/agentsh-detached-session.json

# Export integration variables.
export SESSION_ID=$(jq -r '.session_id' /tmp/agentsh-detached-session.json)
export SUPERVISOR_SOCK=$(jq -r '.supervisor_sock' /tmp/agentsh-detached-session.json)
export AGENTSH_SESSION_ID="$SESSION_ID"
export AGENTSH_SESSION_SUPERVISOR="unix://$SUPERVISOR_SOCK"

# Verify socket and metadata.
test -S "$SUPERVISOR_SOCK"
jq . "${XDG_STATE_HOME:-$HOME/.local/state}/agentsh/sessions/$SESSION_ID/metadata.json"

# Wrap command through supervisor.
./agentsh wrap --server "unix://$SUPERVISOR_SOCK" --session "$SESSION_ID" -- echo hello-from-wrap

# Watch approvals in another terminal if policy creates pending approvals.
./agentsh approvals watch --session "$SESSION_ID" --json

# Resolve approval if one appears.
# ./agentsh approvals resolve --session "$SESSION_ID" --decision approve --scope once <approval-id>

# Review workspace changes.
./agentsh diff "$SESSION_ID"
# Choose one when testing real changes:
# ./agentsh accept "$SESSION_ID"
# ./agentsh reject "$SESSION_ID"

# Stop supervisor.
./agentsh session stop "$SESSION_ID"
```
