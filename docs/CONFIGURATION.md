# octog configuration reference

English | [简体中文](CONFIGURATION.zh-CN.md)

This document summarizes the configuration entry points that the current binaries actually read. It
does not add capabilities or present modules unreachable over HTTP as user entry points; safety
semantics follow [PROJECT_SPEC.md](PROJECT_SPEC.md), and production HTTP behavior is described in
[API.md](API.md).

## Configuration entry points

| Surface | Entry point | Notes |
| --- | --- | --- |
| Main service environment variables | `OCTOG_*` | Loaded by `Config::from_env` in `src/bootstrap/config.rs` |
| Signal / Notification Policy / Evolution / agent defaults | YAML file pointed to by `OCTOG_SIGNAL_SOURCES_FILE` | Parsed as one strict YAML document; unknown keys, missing keys, or type errors are rejected before startup |
| Supervisor | `octog-supervisor run|anchor --config <file>` | One strict YAML document with a top-level `supervisor` mapping and optional `probe` sub-mapping; no TOML compatibility layer |

See [config/octog.example.env](../config/octog.example.env) for a template. The repository ships no
complete production configuration; there is no authentication or TLS, so do not expose the service
to the public internet.

## Environment variables

### Base service and agent validation

| Variable | Default | Semantics |
| --- | --- | --- |
| `OCTOG_DATA_DIR` | `~/.octog/workspace` | Runtime data directory. Prefer an absolute path. Explicit relative paths resolve against the process working directory. Startup fails if the default is needed and no absolute home is available. |
| `OCTOG_HOME` | `~/.octog` | `octog agents validate` discovers user plugins in `$OCTOG_HOME/plugins`. An unset or empty value selects the default. A relative value resolves against the process working directory. This setting leaves `OCTOG_DATA_DIR` unchanged. |
| `OCTOG_SERVICE_BIND` | `127.0.0.1:8080` | HTTP listen address. Defaults to loopback; the code does not reject non-loopback values, so deployments must explicitly guarantee loopback-only binding |
| `OCTOG_SERVICE_SHUTDOWN_TIMEOUT_MS` | `10000` | Graceful shutdown budget; must be greater than 0. Full shutdown lasts at most roughly 3× this value |
| `OCTOG_BOOT_ID` | Randomly generated | 32-character hexadecimal boot identity. The Supervisor may inject it; ordinary deployments need not set it |
| `OCTOG_COMMIT` | Injected at build time; defaults to `unknown` | Build commit reported by `/healthz`. The Supervisor's expected-identity check requires it to be 40 lowercase hexadecimal characters |

**Development only (debug builds): `OCTOG_DEV_UNATTESTED_BRAIN=1`** lets one `octog run`
proceed past a brain `attestation-failed` refusal when the pinned bridge does not answer the
`_meta.octog` manifest contract (RFC 0057 amendment 2027-01-02). It exists only in
`cfg(debug_assertions)` builds; a release binary neither reads the variable nor contains the
string. Only the manifest answer is skipped: the pinned version, artifact identity,
isolation-claim verification and `DenyAllTools` + PEP confinement still apply, the run report
prints `"brain_readiness": "unattested-dev"` (never `true`), every root Task event and the
admission snapshot hash carry `admission = "unattested-dev"`, and such a run is never Phase 23
acceptance evidence. There is no configuration-file key for this path.

For both defaults, `~` uses the first absolute home path available. Windows checks `USERPROFILE`
then `HOME`. POSIX checks `HOME` then `USERPROFILE`. Without an absolute home, validation skips
default user plugin discovery.

### Dual engines and model providers

Engine IDs must have the form `<acp|llm>:<name>`. Default routing is determined by
`OCTOG_ENGINE_CHAT` and `OCTOG_ENGINE_TASK`; built-in defaults are used when they are unset. Model
providers are optional: supplying only the endpoint or only the model is rejected before startup.

| Variable | Semantics |
| --- | --- |
| `OCTOG_ENGINE_CHAT` | Preferred Engine for the Interactive Track |
| `OCTOG_ENGINE_TASK` | Preferred Engine for the Background Track |
| `OCTOG_ENGINE_FALLBACK_CHAT` | Interactive Track fallback |
| `OCTOG_ENGINE_FALLBACK_TASK` | Background Track fallback |
| `OCTOG_LLM_BASE_URL` / `OCTOG_LLM_MODEL` | Interactive Track model provider; both must be set together |
| `OCTOG_LLM_TASK_BASE_URL` / `OCTOG_LLM_TASK_MODEL` | Background Track model provider; both must be set together |
| `OCTOG_LLM_PROVIDER` / `OCTOG_LLM_TASK_PROVIDER` | Only `openai` or `openai-compatible` is allowed |
| `OCTOG_LLM_API_KEY_ENV` / `OCTOG_LLM_TASK_API_KEY_ENV` | Name of the variable holding the API key; key values must not be placed in octog configuration |

The variables named by `OCTOG_LLM_API_KEY_ENV` or `OCTOG_LLM_TASK_API_KEY_ENV` must actually exist
in the process environment. When running under the Supervisor, they and these selectors themselves
must be explicitly listed in `child_env`; omitting them leaves the child process without a model
Engine rather than silently using an empty key.

## Signal, Notification Policy and Evolution file

When `OCTOG_SIGNAL_SOURCES_FILE` is set, octog reads three strict configuration surfaces from a
single UTF-8 YAML file. The file may contain only some of them; the corresponding capability is
assembled into the Composition only when its `evolution` mapping is present, and it still has no
HTTP entry point.

### `signal_sources`

| Field | Applies to kind | Semantics |
| --- | --- | --- |
| `id` | All | Required, unique, validated source identifier |
| `kind` | All | Only `directory` or `feed` is allowed |
| `root` | `directory` | Required directory root |
| `feed_url` | `feed` | Required HTTPS feed URL |
| `urgency` | All | Optional `normal` (default) or `urgent` |
| Directory limits | `directory` | See source constants; polling, file count, size, depth and total bytes are all bounded |

Unknown fields are not treated as extension points; using fields from the wrong kind also rejects
startup.

For directory sources, `max_files_per_poll` counts files successfully hashed, including
empty files (RFC 0229 §2). Skipped files leave that limit untouched. They count toward
`max_dir_entries_per_poll`, and any bytes read before a skip count toward `max_total_bytes`.
Exceeding the enumeration limit fails the poll with `TooLarge` and commits no state.

When a directory scan skips a candidate, it advances past that path without adding a
manifest entry or sending a signal. A file that fits a fresh poll but exceeds the remaining
budget stays pending. After a continuation completes, the next full scan revisits skipped
paths. Check skip counters for recurring problems such as files exceeding the per-file limit.
A cancelled poll or unreliable read leaves the last successful counters and checkpoint intact.

### `notification_policy`

All fields are optional, but once present they are validated per RFC 0246: `threshold`,
`min_delta`, `normal_delta`, `urgent_delta`, `dismiss_penalty`, `cooldown_secs`, `daily_quota`,
`priority_cap`, plus `start`, `end`, and `utc_offset` under `notification_policy.quiet_hours`.
Times and UTC offsets must use the specified formats, and the offset range is bounded. A malformed
quiet gate fails before the watcher starts.

### `evolution`

The full contract for `evolution`, `evolution.tool`, and `evolution.core` is fixed by
RFC 0268. Key runtime rules:

- All four root paths must be relative to `OCTOG_DATA_DIR` and must resolve strictly inside the data
  directory.
- `worktree_root` additionally requires that no `.git` exists in any ancestor; therefore the data
  directory cannot live inside a source repository.
- `evolution.core.stable_commit` is required and must be 40 hexadecimal characters; `allowed_paths`
  is required, non-empty, and must not cover Supervisor paths.
- Skill writes to `skills_dir`; Tool writes its registry to `tools_registry`; Core uses
  `worktree_root`.
- These capabilities are used only through dedicated Composition accessors; they have no HTTP entry
  point or automatic trigger.

See [docs/rfcs/0268-phase21-controlled-evolution.en.md](rfcs/0268-phase21-controlled-evolution.en.md) for
full fields, defaults, failure semantics, and audit boundaries.

### `agent_defaults`

`agent_defaults` configures declarative agents and the child sessions they spawn. The existing keys are
`agent_dir`, `workspace_plugin_paths`, `standing_authorization_purpose`, `standing_authorization_tools` and
`standing_authorization_ttl_secs`; the four `worker_provider_*` keys below bind a model provider to a child-session
bridge ([octog/octog#156](https://github.com/octog/octog/issues/156), RFC 0006 §2.6 item 4 amendment).

| Field | Semantics |
| --- | --- |
| `worker_provider_codex_api_key_env` | Name of the host variable holding the API key for workers on the `acp:codex` bridge |
| `worker_provider_codex_base_url_env` | Name of the host variable holding the base URL for workers on the `acp:codex` bridge |
| `worker_provider_claude_code_api_key_env` | Name of the host variable holding the API key for workers on the `acp:claude-code` bridge |
| `worker_provider_claude_code_base_url_env` | Name of the host variable holding the base URL for workers on the `acp:claude-code` bridge |

```yaml
agent_defaults:
  worker_provider_codex_api_key_env: OCTOG_PROVIDER_CODEX_KEY
  worker_provider_codex_base_url_env: OCTOG_PROVIDER_CODEX_URL
```

Each value is the **name** of a host environment variable, never the key or the URL itself.

- **Scope**: child sessions only. The brain session keeps its own provider path; these keys never reach the
  brain. The binding is per bridge: every worker on the same bridge shares it. Plugin harnesses are not covered.
- **Destination mapping** is fixed by octog and not configurable: `codex` → `OPENAI_API_KEY` + `OPENAI_BASE_URL`
  (the URL is written into the isolated `CODEX_HOME/config.toml`, never into the child environment);
  `claude_code` → `ANTHROPIC_API_KEY` + `ANTHROPIC_BASE_URL`. The destination allowlist is unchanged.
- **Fail-closed validation**: a declared binding must resolve at startup, before any bridge process is launched
  (brain probe included). The key and the URL must be declared together; each name must be in the
  `OCTOG_PROVIDER_*` namespace; the referenced host variable must be set and non-empty; the URL must be absolute
  `http(s)` with a host, carry no userinfo, query or fragment, and be `https` unless the host is a literal
  loopback address (`127.0.0.1`, `localhost`, `[::1]`). Startup fails with a configuration error that names
  the bridge and the field; the error never includes the key or the resolved URL.
- **Undeclared** keeps today's behaviour: the child is launched without a key or endpoint, and a bridge that
  requires authentication refuses the session. This is the pre-#156 behaviour, not a startup error.
- **Authorization is separate**: a resolvable provider does not grant dispatch authorization. A standing
  authorization with `purpose: implement` is still required for child dispatch.

### `mcp.servers`

`mcp.servers` declares the external stdio MCP servers a brain may call (D-T8,
[octog/octog#173](https://github.com/octog/octog/issues/173); RFC 0006 §2.5). The list is empty by
default; nothing changes for an existing deployment. Spawning an executable is a deployment-trust
decision, which is why this lives in the settings file and never in an agent declaration.

```yaml
mcp:
  servers:
    - name: docs
      command: node
      args:
        - /opt/docs-mcp/server.mjs
      env:
        DOCS_ROOT: /srv/docs
```

| Field | Semantics |
| --- | --- |
| `name` | Required, unique, valid MCP identifier; `brain`, `octog` and `sys` are reserved |
| `command` | Required executable; resolved by the host exactly as for a tool call |
| `args` | Optional argument list |
| `env` | Optional explicit environment entries; everything else is cleared except the host allowlist |

- **Discovery (D1)**: at composition octog enumerates each server once (`initialize` + `tools/list`,
  bounded in time, pages, tool count, schema size and description size), validates every tool name
  and schema, and freezes the catalog for the process lifetime. The brain relay's `tools/list` then
  serves the six `sys_*` tools plus `mcp__<server>__<tool>` entries; both pinned bridges discover them
  lazily. A server that cannot be enumerated (unreachable, stalled, oversized, malformed) fails startup
  with a configuration error naming the server; nothing is retried in the background.
- **Execution**: every `mcp__*` call still goes through the one governed boundary (authorization →
  `Executing` → upstream → terminal write-back). The upstream server is spawned per call with the
  same cleared environment as the enumeration and is stopped afterwards.
- **Direct mounts are closed (D3)**: no external server qualifies for a direct mount in Phase 23-D.
  Every `SessionOptions.mcp_servers` entry, including a `ReadOnlyLocal` one, is refused before
  `session/new` with a reason naming the deferral; server annotations such as `readOnlyHint` are
  self-reported and prove nothing. Read-only direct mounting stays deferred until a proof mechanism
  exists.
- **Untrusted text**: upstream names, descriptions and schemas are untrusted input. Descriptions are
  passed to the brain only as tool descriptions, never executed as instructions; schemas are served
  verbatim and interpreted only by the upstream server.
- **No dynamic refresh**: the catalog is frozen per process; `tools/list_changed` is not handled.
## Supervisor configuration

`run` and `anchor` share the same configuration file. See [DEPLOYMENT.md](DEPLOYMENT.md) "Process
Supervisor" for a production example and per-field details. Summary:

- Required: `managed_root`, `checkout`, `child_command`, `bind`; `run` also requires an executable
  `rebuild_command`.
- `bind` must equal the `OCTOG_SERVICE_BIND` forwarded to the child process.
- `child_env` is the child process's sole allowlist. Windows additionally injects `SystemRoot` by
  default; `OCTOG_SUPERVISOR_*` is never forwarded.
- Variables named by selectors must be listed alongside the selector; otherwise the corresponding
  configuration does not reach the child process.
- Paths must not contain spaces; on Windows `.cmd` / `.bat` are not resolved, so write the full
  executable path.
- Concurrent edits inside the managed checkout are unsupported.

## Error localization

Configuration errors print only key names, field names, and sanitized reasons; they do not print
path values, credentials, or request bodies. Common exit codes and remediation steps are in
[TROUBLESHOOTING.md](TROUBLESHOOTING.md). Main service exit code `2` means configuration loading or
validation failed.
