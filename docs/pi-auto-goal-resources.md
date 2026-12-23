# pi-auto Goal resources and Draft publication

This page documents the AgentSH interfaces that pi-auto's Goal worker uses:
the Goal resource journal, the `--goal-resource-record` flags, the `publish`
Draft disposition, and the publication approval. AgentSH owns these formats;
pi-auto only calls them.

## Goal resource journal

Each Goal attempt has a private worker directory (`0700`) with three files:

| File | Written by |
|---|---|
| `pi-auto-goal-manifest.json` | pi-auto (raw Goal manifest) |
| `manifest.json` | pi-auto (launcher manifest) |
| `pi-auto-goal-resources.json` | AgentSH (`0600` resource journal) |

The journal lists every host resource the attempt created, so the attempt can
be cleaned up or resumed later. It holds the attempt identity, the digests of
both manifests, the captured roots, a header digest, and append-only entries
with contiguous sequence numbers. AgentSH does all parsing and writing, under
an owner lock. Unknown fields, changed payloads for a reused key, gaps and
malformed records are rejected.

### CLI

```sh
agentsh runtime goal-resource init        --record PATH --session-id ID ...
agentsh runtime goal-resource reserve     --record PATH --session-id ID --kind KIND --resource-json JSON
agentsh runtime goal-resource reserve-run --record PATH --session-id ID --kind helper --resource-json JSON -- COMMAND...
agentsh runtime goal-resource inspect     --record PATH --session-id ID
agentsh runtime goal-resource report      --record PATH --session-id ID
agentsh runtime goal-resource probe       --record PATH --session-id ID ...
```

- `init` creates the journal for a preallocated session ID.
- `reserve` records a resource before it is created.
- `reserve-run` records the nethelper bootstrap and runs it in one step, so a
  crash between the two cannot lose the entry. It only accepts the pinned
  helper command.
- `inspect` prints the full journal. It is read-only.
- `report` prints each resource as `gone`, `present` or `unknown`. It is
  read-only and is not proof that a Goal can be cleared.
- `probe` checks that every resource in the journal is gone. pi-auto uses it
  before clearing a Goal.

`reserve --kind created` is refused; `created` entries are written by
AgentSH when a creator finishes. A reservation without a matching `created`
entry is reported as `unknown`.

### Entries

Each entry is `{sequence, kind, key, resource}`. pi-auto reserves these before
the session starts:

| Kind | Resource fields |
|---|---|
| `helper` | `lease_id`, `unit_name`, `lease_dir`, `socket_path`, `credential_path`, `helper_executable`, `target_uid`, `target_gid` |
| `relay` (session-owned) | `session_id`, `socket_path` |
| `session` | `session_id`, `state_path`, `provider_kind`, `unit_name`, `supervisor_socket` |

`provider_kind` is `external` or `local`. External sessions have an empty
`unit_name`. The runtime provider adopts the pre-reserved session and relay
entries instead of reserving them again.

The runtime provider reserves these:

| Kind | Resource fields |
|---|---|
| `egress_socket` | `socket_path`, `session_id`, `launch_nonce` |
| `volume` | `session_id`, `volume_id`, `volume_path`, `artifact_path`, `generation` |
| `cid` | `session_id`, `cid`, `lease_path`, `lease_root`, `holder_nonce`, `launch_nonce` |
| `vm_launch` | `session_id`, `launch_nonce`, `runner_path`, `runtime_dir`, `monitor_status_path`, `cid`, `volume_id`, `holder_nonce`, `generation`, `record_header_digest`, `generation_archive_host_path` |
| `vm_identity` | `pid`, `starttime`, `host_boot_id`, `exe_path`, `session_id`, `launch_nonce`, `process_role`, `process_uid` |
| `vm_boot` | `session_id`, `guest_boot_id`, `cid`, `volume_id`, `launch_nonce` |
| `worktree` | `path`, `repository`, `branch`, `baseline_commit`, `session_id`, `namespace`, `volume_id` |

### `--goal-resource-record`

`agentsh session start --detach --session-id ID --goal-resource-record PATH`
starts a session that belongs to a Goal attempt. The session ID must be the
one the journal was created for.

`agentsh session recover ID --goal-resource-record PATH` resumes a Goal
session. The record must match the one in the session's runtime manifest.
Sessions started without a record cannot be given one on recovery.

An empty `--goal-resource-record` is an error.

## Draft disposition `publish`

`subagent` with `action: "publish"` and an exact `draft_id` runs the Draft
worker's publish step: apply the Draft if needed, push its result and open or
reuse the pull request. Like `apply`, it asks for approval first.

## Publication approval

Before pushing, pi-auto asks for one approval per repository. The request
names the Draft, repository, forge repository (`host/owner/repo`, nested
groups allowed), branch, PR base branch and result commit. The prompt reads:

> Push Draft REPOSITORY result COMMIT to FORGE branch BRANCH and open a PR into BASE?

The approval rule is `approve-draft-publication`. It is separate from the
landing approval: a command-wide grant from a landing approval does not cover
it.

There are two ways to ask:

- **From a Draft worker** (supervised Pi, `subagent mode:draft`):
  `POST /api/v1/sessions/{id}/tools/request_draft_publication_approval` with the
  child's `X-AgentSH-Child-Capability`. The body is
  `{draft_id, repository, forge_repository, branch, base_branch, result_commit}`
  and the answer is `{"approved": true|false}`. The prompt appears in the
  parent Pi.
- **From a terminal** (`pi-auto publish`, or `/auto` → Apply, push, and exit):

  ```sh
  agentsh draft approve-publication --draft-id ID --repository NAME \
    --forge-repository HOST/OWNER/REPO --branch BRANCH --base-branch BASE \
    --result-commit COMMIT
  ```

  It shows the same prompt on the controlling terminal and exits 0 when
  approved, 77 when denied and 1 on error. Without a terminal it exits 1 and
  never approves. It refuses to run inside an AgentSH session
  (`AGENTSH_IN_SESSION` or `AGENTSH_CHILD_CAPABILITY` set).
