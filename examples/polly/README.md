# examples/polly

A copy of upstream `omnigent-ai/omnigent` `examples/polly` at commit
`176d324ae36dfc3528a06120aefcf5c8c536b19e`, changed **only on the keys whitelisted by RFC 0006
§2.7** so that `octog agents validate examples/polly` passes (Phase 23, P23-B B-01).

Upstream: https://github.com/omnigent-ai/omnigent/tree/176d324ae36dfc3528a06120aefcf5c8c536b19e/examples/polly

## Changes against upstream (all inside the whitelist)

| Key (exact path) | Change | RFC 0006 §2.7 row |
| --- | --- | --- |
| `executor.config.yolo`, `executor.config.permission_mode` | Removed (codex, cursor; claude_code), with the comment block directly above | `yolo` / `permission_mode` |
| `os_env.type`, `os_env.sandbox` (every depth) | Removed; `os_env` keeps only `cwd` | `sandbox` and `os_env.type` |
| `terminals` (whole block, with its leading comment) | Removed | the whole `terminals` block |
| `guardrails.policies.*.type`, `guardrails.policies.*.function.path` (and the `on: [tool_call]` line of the workers) | Removed; `function.arguments` becomes `arguments` | `type` / `function.path` |
| `guardrails.policies.headless_subagent_purpose_guard` | Renamed to the octog named policy `purpose_guard`; same `allowed_purposes` | rewritten to octog named policies |
| Root `spawn` comment | Reworded: `config_path` custom sub-agents are rejected by octog (the key itself is not present) | `config_path` under `spawn` |
| cursor comment mentioning `yolo: false` / `permission_mode: auto` | Removed | `yolo` / `permission_mode` |

The three `skills/*/SKILL.md` files are byte-identical to upstream. No other key differs.

## What this is not

This copy proves only that the **declarations** compile (F1). It does not prove that polly runs on
octog; the end-to-end run (T1–T8) is P23-D.
