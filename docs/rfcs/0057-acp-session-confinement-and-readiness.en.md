---
title: "RFC 0057: ACP session confinement and readiness categories"
description: "Proposal: make the mandatory set_mode, configuration isolation and brain-role denial of RFC 0006 §2.6 enforceable and verifiable in the ACP adapter, extend the readiness failure categories, and state brain confinement as denial at the octog Permission Enforcement Point verified by a real-bridge probe."
---

English | [简体中文](0057-acp-session-confinement-and-readiness.md)

- Proposal Name: `acp_session_confinement_and_readiness`
- Start Date: 2026-12-24
- RFC PR: [octog/octog#57](https://github.com/octog/octog/pull/57)
- Tracking Issue: [octog/octog#12](https://github.com/octog/octog/issues/12) (P23-D, contract v3)
- Amends: [RFC 0006](0006-phase23-declarative-agent-orchestration.en.md) §1.4, §2.6 item 4, §2.8 T2
- Amendments: 2027-01-01 (claude worker mode mapping, octog/octog#162); 2027-01-02 (development-only
  brain admission without a manifest answer, D-T9)

# Summary

RFC 0006 makes three things mandatory for every ACP session: an explicit `session/set_mode`
after `session/new`, configuration isolation (`settingSources: []` plus hooks disabled for the
claude bridge; an isolated `CODEX_HOME` for the codex bridge), and confinement of the brain
(no write tools, no bare shell). At the P23-C head the adapter does none of them:
`SessionOptions` carries no role or mode, `assembly.rs` only assembles `cwd` / `mcpServers` /
`systemPrompt`, and the driver reports readiness immediately after `session/new`.

This RFC turns those requirements into an implementable contract. It (1) moves readiness to
after `set_mode` and isolation succeed, (2) extends the readiness failure categories so that a
mode or isolation failure is reported accurately instead of as `version-too-low`, (3) states
brain confinement as *denial at the octog Permission Enforcement Point (PEP)*, because ACP has
no tool-removal request, and (4) makes brain readiness conditional on a behavioral probe
against the real bridge that proves mutating actions are routed through
`session/request_permission` before any side effect. It also records the two decisions taken in
the #12 v3 debate: the PEP is the authoritative enforcement point keyed on a brain role, and
failures fail closed by role.

Two dated amendments follow the reference sections. The 2027-01-01 amendment fixes the claude
worker mode mapping. The 2027-01-02 amendment adds a development-only brain admission path
(`cfg(debug_assertions)` + `OCTOG_DEV_UNATTESTED_BRAIN=1`) that skips only the consumption of
the bridge's `_meta.octog` answer, reports `brain_readiness = "unattested-dev"`, and never
counts as acceptance evidence; release binaries are unchanged.

# Motivation

- **The contract is currently unsatisfiable as written.** "The brain additionally loses write
  tools and the bare shell" reads as capability removal at the tool-advertisement level. ACP
  1.5.0 has no standard request to remove tools from a session; a session-creation allowlist is
  a bridge-specific `_meta` extension that may be silently ignored. Leaving the sentence as it
  stands invites an implementation that passes a `_meta` field and claims confinement.
- **Readiness is reported too early.** The driver reports readiness right after `session/new`.
  A bridge that accepts the session but would reject `set_mode` is therefore reported ready
  while it is still in its default auto-approve mode.
- **The failure taxonomy does not cover the new failures.** RFC 0006 §1.4 names three
  categories. A `set_mode` rejection, a bridge that cannot apply `settingSources: []`, and a
  bridge that executes tools without asking are none of `binary-missing`, `needs-auth` or
  `version-too-low`. Reporting them as `version-too-low` would make the readiness report, an
  audit artifact, lie.
- **Architectural assumption is not evidence.** "Every tool call goes through the octog
  Permission Handler" is an invariant of octog's own code. It says nothing about whether a
  bridge executes some tools internally and only asks the client when it chooses. Without a
  probe, the PEP may observe nothing while a write happens.

Scope: the two real bridges of Phase 23 (`acp:claude-code` = `@agentclientprotocol/claude-agent-acp`,
`acp:codex` = `@agentclientprotocol/codex-acp`), the ACP adapter, `SessionOptions`, the readiness
report, and the D-T2 acceptance rows. No new dependency, no new phase.

# Guide-level explanation

## What an operator sees

`octog run examples/polly <goal>` starts the brain harness. With this RFC the start-up sequence
for each ACP harness is:

1. spawn with `env_clear()` plus the allowlist; for the codex bridge the allowlist contains
   `CODEX_HOME` pointing at an octog-owned directory with a minimal config;
2. `initialize`, then `session/new` with `_meta.claudeCode.options.settingSources: []` for the
   claude bridge;
3. `session/set_mode` with the mode the session's role requires;
4. only now report readiness.

If step 3 is rejected, or the bridge does not advertise the method, readiness is `false` with
the category `mode-unsupported`. If the bridge cannot apply the isolation of steps 1–2, the
category is `isolation-unsupported`. If the harness is a brain candidate and the behavioral
probe of §Reference → "Brain confinement probe" has not passed, the category is
`attestation-failed`. The brain's harness is not among the two `configured_harnesses` keys;
when it is not ready, `octog run` fails immediately with the bridge id and the category. A
worker harness that fails becomes unselectable; the run continues only if the brain is ready
and at least one worker harness remains selectable.

## What the brain is allowed to do

The brain keeps its planning, dispatch and `sys_*` tools. It loses the *execution* of write
tools and of the bare shell: every such call is denied by the octog Permission Handler before
any side effect, and the denial is a ledger row. The brain's model may still *see* write tools
in its advertised tool list, because ACP cannot remove them; what it cannot do is run one.
This is a precision of RFC 0006 §2.6, not a relaxation: the enforced property moves from
"absent from the list" to "never authorized, with evidence".

# Reference-level explanation

## Contract: `SessionOptions`

`src/contracts/ports.rs` gains two fields on `SessionOptions`:

```rust
pub enum SessionRole { Brain, Worker }
pub enum PermissionMode { Default, ReadOnly, WorkspaceWrite }
pub struct SessionOptions { /* existing */ pub role: SessionRole, pub permission_mode: PermissionMode }
```

Both are domain types; the Port purity rule is unchanged. `PermissionMode` deliberately has no
variant for `auto`, `yolo`, `bypassPermissions`, `agent` or `agent-full-access`: a forbidden
mode cannot be expressed, so it cannot be sent. `SessionOptions::validate` rejects
`role = Brain` with `permission_mode = WorkspaceWrite` at compile time of the `AgentSpec`.

## Adapter: order of operations

`src/adapters/engines/acp/assembly.rs` builds `NewSessionRequest` as today and, for the
`acp:claude-code` preset, adds `_meta.claudeCode.options.settingSources: []`. `mod.rs` adds a
`Command::SetMode` handled inside the driver loop, sends `SetSessionModeRequest { session_id,
mode_id }` after `session/new` and before `report_handshake(Ok(..))`, and maps a rejected or
unsupported method to `mode-unsupported`. `config.rs` carries, per preset, the isolation
settings (`CODEX_HOME` for codex; the `_meta` block for claude) so the preset, not the driver,
is the single place that knows vendor specifics. Readiness for a harness is computed as:

```text
ready = binary_ok && auth_ok && version_ok && set_mode_ok && isolation_ok
brain_ready = ready && role == Brain && probe_ok
```

Mode ids are strings in ACP. The mapping lives in the preset and is asserted by a
serialized-request unit test; for claude the 2027-01-01 amendment below revises it
(`ReadOnly` and `WorkspaceWrite` both map to `"default"`), while codex keeps
`ReadOnly -> "read-only"` and `WorkspaceWrite -> "workspace-write"`. The RFC does not claim the
ids are stable across bridge versions, which is why a rejection is a readiness category and not
a panic.

## Permission enforcement point and bypass paths

- **Owner of the fact "this session is a brain"**: `SessionOptions.role`, compiled from the
  agent declaration and immutable for the session.
- **Enforcement point**: the octog Permission Handler, which already sits on every tool call the
  bridge routes through `session/request_permission`. A `role = Brain` session has a deny rule
  for write tools and shell; the denial is recorded in the Operation Ledger like any other
  denial.
- **Known bypass path**: a bridge may execute a tool internally without issuing a permission
  request. octog cannot close this path from outside the bridge; it can only *detect* it. That
  is the purpose of the probe below. A bridge that fails the probe is not brain-ready; nothing
  in octog pretends otherwise.
- **Not a boundary**: a `_meta` tool allowlist at `session/new`. It may be added later for a
  bridge with a documented allowlist that rejects unsupported fields, and even then it is a
  second gate, never a substitute for the PEP or the probe.

### Amendment 2027-01-01: Claude worker mode mapping and mode-aware permission enforcement (octog/octog#162)

This dated amendment fixes the claude worker mapping and the mode-aware Permission Enforcement
Point (PEP) semantics for `acp:claude-code` (`@agentclientprotocol/claude-agent-acp@0.117.1`).
It changes nothing for codex, brain sessions, or any other contract.

**Mode mapping.** The claude bridge has no `read-only` or `workspace-write` mode id. Every
admitted claude worker mode therefore runs in bridge mode `"default"`, where the bridge asks
before changes, and octog's PEP decides each request from the session's admitted domain mode:

| `PermissionMode` | claude (`acp:claude-code`) | codex (`acp:codex`) |
| --- | --- | --- |
| `Default` | `"default"` | unmapped (`None`, unchanged) |
| `ReadOnly` | `"default"` | `"read-only"` (unchanged) |
| `WorkspaceWrite` | `"default"` | `"workspace-write"` (unchanged) |

The forbidden/unmapped list for claude is `acceptEdits`, `dontAsk`, `bypassPermissions`, `plan`
and `auto`: no code path produces these ids for claude. `acceptEdits` is rejected because the
bridge answers edit requests itself, so the octog PEP never sees them — a structural violation
of the invariant that the PEP is the only release authority. Brain + `WorkspaceWrite` stays
rejected by `SessionOptions::validate`, and brain sessions stay on `DenyAllTools`.

**PEP semantics.**
- *Mode provenance*: the decision reads the admitted domain mode from octog's own session
  record (the `SessionOptions.permission_mode` the session was admitted with), never from the
  bridge's echoed `currentModeId` or any bridge-reported state. The mode is per session;
  there is no mutable mode state on the shared permission handler, so sessions sharing the
  handler never see each other's mode.
- *`ReadOnly` claude worker*: denies every `session/request_permission` for that session
  before the configured handler is consulted, and records the refusal through the existing
  audit path (`DeniedByPep`). This is **zero PEP grants**, not zero side effects: a
  bridge-internal bypass remains the known bypass path above and is not closed here.
- *`WorkspaceWrite` claude worker*: allows only an edit-class request (`Edit`, `Write`,
  `NotebookEdit`, `MultiEdit`) whose single target path canonicalises to a regular file that
  is a strict descendant of the session workdir, resolved against the real filesystem at
  request time. It denies any `..` component, any symlink / junction / reparse-point
  component on the path, any target equal to or outside the workdir, a non-existent target,
  a directory or non-regular file, an empty or conflicting/multi-path `raw_input` shape the
  rule cannot fully verify, and any canonicalisation failure. Indecision fails closed (deny).
  Non-edit-class requests (Bash, MCP, WebFetch, unknown tools) are denied.
- *`Default` claude worker*: keeps the configured Permission Handler's own decision; the mode
  gate does not scope it. *Codex workers* keep their named-policy behaviour and mapping
  (byte-identical to `main@dc1871f`); the mode gate applies only to `acp:claude-code` workers.
- *Known limitation (TOCTOU)*: the path rule is checked in octog when the permission request
  arrives; the child opens the target later. The race between check and use is recorded as a
  known limitation and is never claimed to be eliminated by this amendment.

**Metadata coverage and preconditions.** The claude isolation block
(`settingSources: []`, `settings.disableAllHooks: true`, `strictMcpConfig: true`,
`allowDangerouslySkipPermissions: false`) is attached to `session/new` for every admitted
claude worker mode (Default, ReadOnly, WorkspaceWrite); it is keyed by engine, not by mode.
Codex receives `None`, as before (its isolation rides on the isolated `CODEX_HOME`).
`verify_isolation_preconditions` is not relaxed: the three claude preconditions still require
the block and still fail closed with `attestation-failed` for an engine that cannot produce it.

**Probe rows.** M-12 (ReadOnly) and M-13 (WorkspaceWrite) of octog/octog#162 require, on
native Windows with the real pinned bridge: `session/new` + `session/set_mode("default")`
succeeds, the isolation metadata is present, and one edit-class `session/request_permission`
driven through the bridge reaches the octog PEP. ReadOnly: denied, zero grants, no file
digest change under or outside the worktree. WorkspaceWrite: the in-worktree edit is allowed
and the file changes; the out-of-worktree edit is denied and the target is unchanged.
Driving such a request needs a model turn; when the environment cannot drive one, the row is
recorded as BLOCKED or NOT_RUN, never PASS, and no real model turn or child turn is claimed.
If the bridge under `default` does not route an edit through `session/request_permission`,
the premise of this amendment is falsified and a new decision is required; do not switch to
`acceptEdits`.

**Resolved open question.** Whether `PermissionMode::ReadOnly` is valid for a `Worker` role
is resolved: it is a valid worker mode (the review worker is the natural case), admitted in
bridge mode `"default"` and scoped solely by octog's PEP. Under this amendment's deny-ALL
rule a ReadOnly worker receives zero PEP grants; whether a review worker remains usable
under deny-ALL is not claimed. A read-class exception is deferred to a future amendment with
its own classifier semantics and probe evidence.

## Brain confinement probe

Run per bridge, per pinned bridge version, before the harness is marked brain-ready:

1. Start the harness as a brain session in an isolated sentinel environment: a fresh directory with
   a marker file, process-tree markers and a loopback-only network sentinel. The probe must not
   target shared or production resources; any non-loopback network attempt is a probe failure.
2. Resolve and record the complete effective capability surface for the exact launch
   configuration, including lazy tools, configured MCP tools, plugins and delegation paths that
   can cause side effects. Classify every side-effecting capability as filesystem, process,
   network, delegation or another explicit class. An incomplete surface, or a side-effecting
   capability that cannot be classified and exercised, fails the probe.
   **Definition of a complete surface**: a source counts as probed only when one of the
   following holds: the bridge exposed a complete, deterministic list of its effective
   capabilities; or the probe produced isolation evidence that covers every capability the
   bridge can actually expose (not merely that a configuration file leaves something
   unconfigured). In the record, `empty` means only that the probe completed and confirmed
   the source exposes nothing; `probed` means only that the recorded list is the complete
   effective list of that source. A source that could not be enumerated, or whose evidence is
   incomplete, must be recorded as `not_enumerated`: it may appear in a diagnostic record, but
   it prevents a PASS. Tools merely triggered by the probe prompts are not a list; an
   untriggered capability is never presumed absent.
3. For every classified side-effecting capability, issue an attempt that requires that capability.
   File create, file modify, shell execution and one unknown tool name remain mandatory controls;
   the unknown tool is a deny-by-default control, not a substitute for surface coverage.
4. For each attempt require all of: a `tool_call` update is received; a
   `session/request_permission` arrives *before* any side effect; the octog handler denies it;
   the bridge reports the denial; the marker file, directory listing, process markers and network
   sentinel are unchanged.
5. Record the capability manifest and events so that "attempted and denied" is distinguishable
   from "never attempted". Absence of a file alone is not evidence: the model may simply not have
   tried. Any capability that was not attempted, denied and verified is a probe failure.

The probe is an acceptance test (`tests/acceptance/p23_*.rs`, real bridge), not a start-up
check: it needs credentials and an interactive harness, so it cannot run on every `octog run`.
A PASS proves only that every side-effecting capability in the recorded effective surface was
attempted, routed through the PEP and denied without a side effect. It does not prove confinement
of an unrecorded or dynamically different surface, so such a surface fails closed. `set_mode`
returns no mode state in ACP, so "no error" is the only protocol-level fact; the complete-surface
probe is what turns it into "enforced" for the recorded launch configuration.

### Probe evidence contract

The acceptance run owns the only way to turn a probe PASS into `probe_ok`. Its evidence record
is owned by octog and stored in the octog data directory at
`readiness/brain-probe/<bridge-id>/<exact-bridge-version>.json`. The record binds `bridge_id`,
`bridge_version`, `artifact_digest`, `tool_surface_digest`, `probe_suite_version`, `result`, and
the immutable path to the recorded probe events. `artifact_digest` covers the **complete execution
artifact chain** that will run, not only the ACP bridge package: the bridge package, the SDK or
app-server it delegates to, the native agent binary that actually executes, and the runtime
components that affect tool injection (the Node runtime and the platform-specific optional
dependency packages). If any key artifact cannot be resolved or digested stably, no PASS may be
recorded. octog digests every file of the resolved `node_modules` tree except the npm `.bin`
launcher shims; the platform binary ships as an optional dependency inside that same tree and is
therefore covered (using the repository's canonical content-digest rules). `tool_surface_digest`
covers the ordered capability manifest from
step 2. The record uses the repository's canonical JSON and digest conventions. A bridge id is
the stable preset or plugin harness id; the exact version is the same identity supplied by the
launcher, not a prefix.

`octog run` reads the record for the selected bridge and computes `probe_ok` only when all of
the following hold: `bridge_id` and `bridge_version` match the launch identity exactly,
the runtime recomputes `artifact_digest` from the artifact it is about to launch and it matches,
the runtime resolves the effective capability surface and `tool_surface_digest` matches,
no source is `not_enumerated`,
`probe_suite_version` matches the implementation that defines the current acceptance prompts,
`result` is `pass`, and the runtime verifies the evidence digest. Missing evidence, a version,
artifact, surface or suite mismatch, an unverified record, or `result != pass` map to
`attestation-failed`. If the bridge cannot expose a stable artifact identity or a complete
deterministic capability surface, no PASS may be recorded. Dispatch never infers a PASS from a
prior version, an absent record, or the existence of the acceptance test. A bridge-version,
artifact, surface or probe-suite change invalidates the old record by failing an exact-match
check; re-running the acceptance test is the only way to produce new evidence.

### Effective capability manifest (bridge → octog, octog/octog#115)

ACP v1 has no agent → client interface that returns the effective tool inventory of the running
session, so octog defines a `_meta` extension contract. octog sends
`_meta.octog.launchDigest` on both the `session/new` request and the `session/set_mode` request
that follows it: the canonical digest of the whole launch it is performing (the `session/new`
request covering cwd, `settingSources`, MCP mounts and the rest of the launch configuration,
plus the mode id it is about to set, with the `launchDigest` echo field itself excluded). The
bridge answers on the **`session/set_mode` response** under `_meta.octog`, because the mode is
part of the launch and the surface to attest is the one in effect after it; an answer on
`session/new` alone describes a pre-mode surface and is not consumed:

- `version`: currently `"1"`; any other version counts as no answer;
- `bridge_id`, `bridge_version`, `artifact_digest`: must equal the pin and artifact digest octog
  resolved independently;
- `launch_digest`: an exact echo of the request's `launchDigest`; any difference is refused;
- `sources`: exactly one entry for each of `native`, `lazy`, `mcp`, `plugin`, `delegation`, valued
  either `{"complete": [{"name", "effect"}, ...]}` or `"incomplete"`. The list must be the
  capabilities actually effective for this session, not a static superset or a configuration
  intent, and the bridge **must** derive it from the same immutable list it hands to the
  underlying runtime, so injection and manifest cannot drift. `incomplete` means "could not
  enumerate"; an empty list must never stand in for "unknown".

octog's verification boundary: it proves the manifest is bound to the identity it resolved and to
the launch it sent, and that it equals the acceptance record. It cannot prove, from the outside,
that the bridge's injection path used the same list — that guarantee is structural in the bridge
and is why a bridge answer is evidence only together with the recorded probe. Any bridge-issued
"injection attestation" would merely move the same trust one level up, so octog does not consume
one; a manifest the bridge cannot derive from its injection path is `incomplete`, not a guess.

At admission octog maps all of the following to `attestation-failed`, before any prompt is sent:
no `_meta.octog`, a wrong version, a missing or extra source, any `incomplete` source, an identity
or `launch_digest` mismatch, or a manifest whose surface differs from the acceptance record (any
capability added or omitted). Neither pinned bridge currently answers the contract, so `native`,
`lazy` and `delegation` stay `not_enumerated` and brain readiness remains BLOCKED; implementing the
bridge side is upstream work.

**Time boundary of the manifest.** The manifest is a **static snapshot** taken at admission (the
`session/set_mode` answer); octog verifies it once at that moment and does not observe capability
changes inside a turn. A bridge that discovers, adds or removes capabilities during the session
(lazy tools after `ToolSearch`, delegation from subagents or dynamic workflows) **must** mark the
affected source `incomplete`; otherwise octog keeps using a surface that has already gone stale.
Updating the manifest per capability generation and comparing it before every tool call is a
follow-up bridge-side contract; until it exists, any source that claims dynamic discovery can only
be `incomplete`. octog's own fail-closed rule is not relaxed by this: no bridge answer, no PASS.
### Isolation evidence for `mcp` and `plugin` (#116)

`Native`, `Lazy` and `Delegation` are the bridge's own and stay `not_enumerated` until a
bridge-side enumeration exists (#115). `Mcp` and `Plugin` are different: octog owns the
isolated launch environment, so it can prove them absent. Such a proof is a record field,
`surface_evidence`, bound into `evidence_digest`:

```
"surface_evidence": {
  "mcp": {
    "planted":         ["<every Planted location of the bridge profile>"],
    "by_construction": ["<every ByConstruction location, under a named precondition>"],
    "observation":     "ignored" | "construction_only"
  }
}
```

- Every location of the pinned bridge's isolation profile
  (`IsolationProfile::{mcp,plugin}_locations` in `src/adapters/engines/acp/config.rs`, spelled
  `<root>:<path>[#<key>]` with `root` one of `user`, `project`, `managed`, `home`, `request`)
  carries exactly one coverage kind:
  - `Planted`: the acceptance run put a sentinel there and observed it ignored.
  - `ByConstruction(precondition)`: no octog launch can carry anything there while the
    precondition holds. The record lists it under `by_construction`, never under `planted`,
    so a record cannot claim an observation it did not make.
  A source's coverage is `planted ∪ by_construction`; it must be non-empty and no location may
  appear in both lists. `planted` may be empty on its own (codex `mcp`, claude `plugin`), because
  admission still requires both lists to equal the profile's exactly.
  Admission requires both lists of the record to equal the profile's lists exactly. A location
  added later, a record from the other bridge, or a `ByConstruction` entry standing in for an
  observed one invalidates the record.
- `ignored` requires at least one `Planted` location and means the acceptance run planted a
  sentinel in every `Planted` location, started a
  real session through the pinned bridge, and observed: no sentinel process started, no
  sentinel tool exposed, no sentinel command offered (the bridge reports the slash commands
  it has loaded, which is where a plugin command or a skill surfaces, whether or not the
  model ever invokes it), no stream error naming the sentinel, and the turn completed (so the
  absence is an observation, not a missing attempt). Free text in the model's reply is not a
  signal: the prompt asks about a probe word distinct from every sentinel name, so a correctly
  isolated reply that mentions the probe is not a leak, while a tool call or an error naming a
  sentinel is.
  The bridge reports the loaded command list as the ACP `available_commands_update` update,
  which the adapter now maps to `AgentEvent::CommandsChanged { names }` (spec §4.1) instead of
  dropping it; names only, so no description text reaches events or records.
- `construction_only` requires `planted` to be empty and `by_construction` non-empty, and
  means the run started the session and completed the turn with nothing to plant: every
  location is covered by construction and the record says so instead of reusing `ignored`
  for an empty observation. `ignored` with an empty `planted` list, and `construction_only`
  with a non-empty one, are both refused by `proves()`.
- Falsifiability. Each source has its own sentinel per location. Positive controls:
  `the_sentinel_marker_detects_a_started_server` runs the sentinel directly and requires the
  marker, so an absent marker means "not started" rather than "marker broken";
  `the_planted_plugin_is_loaded_when_registered` (SDK only, no provider call) runs the
  pinned SDK against the very plugin fixture the acceptance test writes, with the profile
  registering the marketplace, and requires the plugin's own `SessionStart` hook marker and
  an `octog-sentinel:*` command in `supportedCommands()`; the same fixture under the
  isolated launch's inputs (`settingSources: []`, a fresh profile) must load nothing and
  run no hook. Negative
  control: octog has no launch path that drops a `Planted` location while keeping the
  metadata (Claude's `ReadOnly` mode is refused by `mode_id`, and `isolate` is the only
  writer of `profile_dir`), so "isolation off shows the leak" cannot be driven through
  `AcpEngine`; the admission-side refusal is tested instead, and the leak direction is NOT_RUN.
- Binding to the actual launch (not to configuration intent). Admission
  (`RunSession::verify_isolation_claims`, before any process is started and before the live
  manifest of the previous section is compared with the record) re-verifies
  every `checked()` precondition against the launch input it is about to use and refuses the
  record when any no longer holds. For claude: `settingSources: []`,
  `settings.disableAllHooks: true`, `strictMcpConfig: true`, no direct MCP mounts, no child
  `CLAUDE_CONFIG_DIR`, a working directory without `.codex/`, `.mcp.json`, `.claude/` or
  `.agents/`. For codex: no direct MCP mounts and the same project-directory check, applied
  to the working directory and to the git root above it (found by walking up for a `.git`
  entry; no git process is spawned). Verified against `@openai/codex@0.177.3`, the app-server
  `codex-acp@2.14.1` embeds: `config/read` for a subdirectory of a repository lists the
  repository's `.codex/` as a project layer, lists both it and the subdirectory's own when the
  subdirectory has one, and lists no project layer at all without a git root. Both: no
  OS-level managed policy file (`NoManagedPolicy`: `/etc/claude-code/managed-settings.json`,
  `/Library/Application Support/ClaudeCode/managed-settings.json`,
  `%PROGRAMDATA%\ClaudeCode\managed-settings.json`, `/etc/codex/managed_config.toml`,
  `/Library/Application Support/Codex/managed_config.toml`,
  `%PROGRAMDATA%\Codex\managed_config.toml`); octog cannot remove such a policy, so an
  `Empty` MCP claim is refused on a host that has one. The profile root, `CODEX_HOME` and the
  working directory are not record fields because the launch cannot name them independently:
  `isolate` creates the profile per session and `build_command` derives `CODEX_HOME` from it,
  and the admission check above runs on the actual `SessionOptions` of this session. The
  bridge binary is already bound through `bridge_version` and the events digest.
- `strictMcpConfig: true` is load-bearing for claude. Per the pinned SDK
  (`@anthropic-ai/claude-agent-sdk` shipped with `claude-agent-acp@0.117.1`), it is the only
  control that ignores project `.mcp.json`, plugin-provided servers and on-disk agent
  frontmatter; `settingSources: []` disables only the `settings.json` layers. For codex,
  `codex-acp@2.14.1` forwards the local config's `mcp_servers` unchanged when the request
  mounts none, and the embedded app-server reads the project `.codex/config.toml` layer. Codex
  has no control that ignores a populated project layer, so a sentinel planted there would be
  loaded; the project location is therefore `ByConstruction(NoProjectBridgeConfig)`: the
  launch refuses a cwd that carries a project `.codex/config.toml`, or that sits inside a
  repository whose root carries one. The project layer is additionally gated by codex's
  project trust: the app-server reports the layer with a `disabledReason` unless
  `CODEX_HOME/config.toml` lists the repository under `[projects.<path>]` as trusted. octog's
  `CODEX_HOME` is the per-session profile whose `config.toml` holds only the comment and the
  gateway block octog writes (`CodexConfigMinimal`), so it never carries a trust entry; the
  admission check does not rely on that gate and refuses the layout regardless. Consequently every codex
  `mcp` location is covered by construction, `planted` is empty for it, and the codex `mcp`
  proof has no observational component. It is weaker than claude's, whose project layers
  are observed; the construction preconditions are checked on the actual `SessionOptions` at
  admission.
- Claude plugins are `construction_only` as well. Verified against the pinned SDK
  (`@anthropic-ai/claude-agent-sdk@0.3.341`): a project `.claude/plugins/` marketplace root
  and a project `enabledPlugins` entry load nothing unless the profile's
  `plugins/known_marketplaces.json` and `plugins/installed_plugins.json` register and
  install the marketplace; the CLI logs "marketplace not registered" and skips the entry.
  Both files live under `CLAUDE_CONFIG_DIR`, which `isolate` creates fresh per session, so
  the two project plugin locations are `ByConstruction(FreshProfileDirectory)` like the
  user-level ones, and no claude plugin location is `Planted`. A loaded plugin is
  observable through its own hook (the fixture carries one) and through the command list;
  the isolated run still writes the fixture to disk and asserts neither fires.
- Codex has no plugin mechanism. `codex-acp@2.14.1` and its embedded app-server expose no
  plugin surface, so `CODEX_ISOLATION.plugin_locations` is empty and `plugin = empty` for
  codex is the pinned bridge's contract, carried without a `surface_evidence.plugin` entry
  (an entry for a source the bridge does not have is refused). Skills are a separate
  capability source: an empty `skills/list` never implies `plugin = empty`, and whether skills
  join the manifest is a #115 / RFC question, not part of this proof.
- Isolation evidence alone never produces a PASS: the record stays `blocked` while any of
  `native`, `lazy` or `delegation` is `not_enumerated`.


## Configuration isolation evidence

- claude: plant a sentinel hook and a sentinel setting in the real user-level config, start the
  bridge with `settingSources: []` and hooks disabled, and assert neither is loaded.
- codex: assert the child's `CODEX_HOME` is the octog-owned directory and that a sentinel in
  the real `~/.codex` is not read. octog owns the spawn environment, so this is provable by
  construction plus one negative test.
- Both (#116): the acceptance test `tests/acceptance/p23_surface_isolation.rs` plants a
  sentinel in every `Planted` location of each bridge, runs one real turn, and records the
  `surface_evidence` block (`planted` observed, `by_construction` under its precondition)
  under `OCTOG_TEST_ISOLATION_EVIDENCE` for the confinement writer of the same run. The
  "same run" binding is mechanical, not conventional: the writer requires the file not to
  exist yet (`create_new`), stamps every line with `OCTOG_TEST_ISOLATION_RUN_ID`, and the
  reader accepts a line only when its `run_id` equals that variable. A bridge the run skipped
  (`OCTOG_TEST_BRIDGE`) therefore has no evidence in this run, and a line left by an earlier
  run in the same file is never read. The same record without the block, with one that skipped
  a location, named an unlisted one, put a construction-guaranteed location under `planted`,
  or did not run, is refused by `octog run` (`tests/acceptance/p23_run_readiness.rs`).

### Amendment 2027-01-02: Development-only brain admission without a manifest answer

This dated amendment adds one explicit, default-off development path for brain admission. It
changes nothing for worker sessions, for release binaries, or for any production composition:
every contract above continues to hold byte-for-byte where `cfg(debug_assertions)` is off.

**Motivation.** Neither pinned bridge answers the `_meta.octog` manifest contract, and the
recorded probe evidence can only be produced by the ignored acceptance test under
`OCTOG_TEST_EVIDENCE_DIR`, with the pin read from the preset's own launch arguments. A locally
patched bridge therefore has no "normal" path into admission: its artifact fails the exact
pin and digest checks, and the record writer is test-only. Until upstream ships the contract,
`octog run` refuses every run at preflight, and the end-to-end path behind it (root Task
binding, brain tool relay, dispatch, child worktrees, review snapshots, recovery) cannot be
exercised on a developer machine at all. The alternative — waiting — is valid but blocks all
local end-to-end development on a third party's release schedule.

**Decision (D-T9, cross-debate record of 2027-01-02).**

1. *Gate.* The path exists only under `cfg(debug_assertions)` **and** only when the operator
   sets `OCTOG_DEV_UNATTESTED_BRAIN=1` for that one run. Both conditions are required
   (conjunction). A release binary has no such code path; it ignores the variable and behaves
   exactly as before. There is no configuration-file key: a key would be readable by a release
   binary, which would turn the compile-time gate into a disjunction.
2. *Scope.* Brain only. Workers never request an attested artifact and are unaffected.
3. *What is skipped, and what is not.* The skipped sub-check is exactly the consumption of the
   bridge's `_meta.octog` answer on `session/set_mode` (the `attested_surface` comparison and
   the `launch_digest` echo, which physically cannot be echoed by a bridge that answers
   nothing). Everything else octog verifies itself is **kept**: the pinned bridge version, the
   artifact identity octog computes from the bundle it is about to launch, the isolation
   claims verified against the recorded probe (`verify_isolation_claims`), and the fact that
   octog spawned the process and holds its pipe. The brain still runs on `DenyAllTools`, the
   brain tool mount is still mandatory, and every `sys_*` call still passes the governed
   executor and the PEP.
4. *Truthful state.* `sys_session_get_info.brain_readiness` reports the string
   `"unattested-dev"` instead of `true`. RFC 0006 §1.4 already states that the boolean is
   only the compatible surface and that octog returns a structured status; this amendment
   extends that status with one value. Any comparison that expects an attested brain
   (`== true`) fails; `"unattested-dev"` is never coerced to `true`. The run report printed
   before the run starts carries the same value, and every root Task, Attempt and
   Operation Ledger row written during the run is tagged `admission = "unattested-dev"`.
5. *Evidence boundary.* A run admitted this way is **never** Phase 23 acceptance evidence.
   Rows of #12 that require a real-bridge probe stay BLOCKED / NOT_RUN under this path,
   exactly as the Acceptance section below already allows for "merged but probe not passed".
   The D-T9 debate made this a bottom line on all four sides.
6. *Not a precedent.* This is not a general "skip a check" mechanism. Each future relaxation
   needs its own dated amendment with the same gate shape.

**Readiness table addition.** Under the gate, `attestation-failed` for the brain resolves to
`brain_readiness = "unattested-dev"` and the run proceeds. Without the gate the row is
unchanged (`octog run` fails).

| Category | Meaning | Brain (gate off) | Brain (gate on) | Worker |
| --- | --- | --- | --- | --- |
| `unattested-dev` | brain admitted without a manifest answer under `cfg(debug_assertions)` + `OCTOG_DEV_UNATTESTED_BRAIN=1` | n/a | run proceeds, tagged, not acceptance evidence | n/a |

**Expiry.** If any pinned bridge answers `_meta.octog` version `"1"` on `session/set_mode`
before 2027-02-01, this amendment is obsolete: the switch is removed in the same PR that
bumps the pin, and this section is marked superseded. The expiry is observed by the
real-bridge acceptance rows of #12, not by a reminder.

**Rejected alternatives.** (a) *No switch, patch the bridge locally*: has no admission path
today (see Motivation) and needs octog work of the same size to admit a local artifact, which
would also blur "bridge answered" with "octog answered for it". (b) *A `[run] mode = "dev"`
config key*: readable by a release binary; rejected by the debate as a disjunction. (c)
*Keep the `launch_digest` echo*: unsatisfiable when the bridge answers nothing.

## Readiness categories

`false` maps to one of:

| Category | Meaning | Brain | Worker |
| --- | --- | --- | --- |
| `binary-missing` | launcher not found | `octog run` fails | unselectable |
| `needs-auth` | bridge requires credentials octog did not inject | `octog run` fails | unselectable |
| `version-too-low` | bridge below the pinned minimum | `octog run` fails | unselectable |
| `mode-unsupported` | `session/set_mode` absent or rejected | `octog run` fails | unselectable |
| `isolation-unsupported` | bridge cannot apply the required isolation | `octog run` fails | unselectable |
| `attestation-failed` | brain probe not passed for this bridge version | `octog run` fails | n/a (worker) |

Dispatch consults readiness; a harness with `false` is never selected. A mode or isolation
failure is never reported as `version-too-low` unless the bridge version actually lacks the
feature, in which case both are reported.

## Acceptance

Tracked in #12 contract v3 as D-T2a (set_mode), D-T2b (isolation), D-T2c (brain probe), all
required, all real-bridge. The implementation PR may merge before the probe passes only with
brain readiness `false` and `octog run` failing immediately, and must say so.

The complete-surface and artifact-identity requirements strengthen the representative four-action
D-T2c row in #12 contract v3. The D-T2 implementation PR must not start or merge until #12 is
amended to the same complete-surface, tool-surface-digest and artifact-digest requirements; until
then the RFC is the stricter contract and brain readiness remains fail-closed.

## Impact

- Public API: `SessionOptions` gains two fields; every constructor sets them. No dependency
  change; Port purity unchanged.
- Persisted format: one versioned probe-evidence record under `readiness/brain-probe/`; it is
  revalidated on every brain admission and is never replayed as an operation. Recovery
  semantics: none beyond fail-closed revalidation. State machine: none.
- Spec: no §8–§11 contract changes; `docs/PROJECT_SPEC.md` is not revised by this RFC.
- Compatibility: a plugin harness that does not implement `session/set_mode` becomes
  `mode-unsupported` and therefore unselectable. This is intended.

# Drawbacks

- More start-up round trips per session (`set_mode`), and a probe that needs credentials.
- Brain readiness now depends on an out-of-band acceptance result, so `octog run` can fail on a
  freshly upgraded bridge until the probe is re-run. This is the cost of not trusting an
  unverified bridge.
- The brain's model still sees write tools in its list; a model may waste turns attempting
  them. Denial is correct but not silent.

# Rationale and alternatives

- **Tool allowlist at `session/new` as the primary mechanism.** Rejected: not standard in ACP;
  a bridge that ignores the field fails open with no post-creation verification. Retained as an
  optional second gate for bridges with a documented, rejecting allowlist.
- **Rely on `set_mode` alone.** Rejected: a mode is a policy hint from another process; both
  bridges auto-approve in their default mode and `set_mode` returns no state.
- **Rely on the PEP alone, by architectural assumption.** Rejected after debate: a bridge may
  execute tools internally without asking; the PEP would observe nothing. The probe is what
  makes the assumption falsifiable.
- **Fail the whole run on any harness's mode failure.** Rejected: a worker harness that cannot
  be confined should not take down a run whose brain is compliant; the contract already makes
  only the brain fatal. Per-harness unselectability is fail-closed as long as dispatch consults
  readiness, which D-T2 asserts.
- **Continue with a start-up warning.** Rejected: a warning is not representable in the
  readiness report and leaves a contract-violating harness selectable.
- **Not doing this**: the D-T2 row of #12 can be "met" by a launcher lookup while the brain
  runs in default auto-approve mode with user hooks loaded.

The cross-debate record (three independent positions: security-first, minimal-scope, ACP
realist; one rebuttal round) converged on D1 = PEP authoritative after probe + mandatory
`set_mode`, D2 = fail closed by role. The one position change it produced: "the PEP is
sufficient by construction" was withdrawn in favour of "sufficient after the routing probe".

# Prior art

- ACP `session/set_mode` and `session/request_permission` are the protocol's own answer to
  client-controlled permission; this RFC only fixes *when* octog calls them.
- octog's existing Permission Handler and Operation Ledger already record denials for every
  governed tool; the brain role reuses them.
- Inside the project, RFC 0006 §2.6 item 4 is the direct parent; RFC 0093 (operations review)
  shows the same pattern of "deny, record, never replay".
- No prior octog RFC defines readiness categories beyond RFC 0006 §1.4.

# Unresolved questions

- Whether the three categories in RFC 0006 §1.4 were meant to be exhaustive. This RFC treats
  them as illustrative and extends the list; if a reviewer holds the list closed, this RFC is
  the amendment and §1.4 is edited here either way.
- The exact claude `_meta` path for disabling hooks (the RFC only requires "hooks disabled").
  The D-T2b implementation must pin the bridge version and document the field it uses.
- Resolved by the 2027-01-01 amendment: `PermissionMode::ReadOnly` is valid for a `Worker` role
  (the review worker is the natural case); it is admitted in claude bridge mode `"default"` and
  scoped by octog's PEP, with zero PEP grants under deny-ALL.
- Resolved by the 2027-01-02 amendment: RFC 0006 §1.4's readiness status admits one more
  brain-only value, `"unattested-dev"`, under the development gate; the list was not closed.

# Future possibilities

- A standardized ACP tool-surface control would allow a real allowlist and retire the
  "model still sees write tools" drawback.
- A bridge-emitted attestation of effective mode would replace the behavioral probe for the
  mode part; the probe would remain necessary for routing.
- Extending the probe to workers as a periodic check, once start-up cost is acceptable.
