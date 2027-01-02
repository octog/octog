// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Runtime configuration (spec §3.3).
//!
//! The **program directory** and the **runtime data directory** must be kept strictly apart:
//! the program can be rolled back or cleaned up, but long-lived user data must not disappear
//! with it. Phase 0 resolves the data directory only, and only from an environment variable or
//! the default value — the unified settings file is strict YAML parsed with `yaml_serde`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

use crate::contracts::evolution::is_sha256_hex;
use crate::contracts::models::EngineKind;
use crate::contracts::notices::Urgency;
use crate::contracts::orchestration::Purpose;
use crate::contracts::signals::{SignalSourceId, SignalSourceKind};
use crate::kernel::routing::{EngineRouting, FallbackPolicy};
use crate::runtime::notification_policy::NotificationPolicyConfig;

/// Environment variable that explicitly sets the data directory.
pub const ENV_DATA_DIR: &str = "OCTOG_DATA_DIR";

/// Environment variable selecting the Interactive Track Engine (spec §2.2).
pub const ENV_ENGINE_CHAT: &str = "OCTOG_ENGINE_CHAT";

/// Environment variable selecting the Background Track Engine (spec §2.2).
pub const ENV_ENGINE_TASK: &str = "OCTOG_ENGINE_TASK";

/// Environment variable selecting the Interactive Track fallback Engine; empty disables it.
pub const ENV_ENGINE_FALLBACK_CHAT: &str = "OCTOG_ENGINE_FALLBACK_CHAT";

/// Environment variable selecting the Background Track fallback Engine; empty disables it.
pub const ENV_ENGINE_FALLBACK_TASK: &str = "OCTOG_ENGINE_FALLBACK_TASK";

/// Environment variable holding the model-provider endpoint; unset means "no LLM Engine".
pub const ENV_LLM_BASE_URL: &str = "OCTOG_LLM_BASE_URL";

/// Environment variable holding the model name for the provider endpoint.
pub const ENV_LLM_MODEL: &str = "OCTOG_LLM_MODEL";

/// Environment variable holding the **name** of the variable that carries the API key.
pub const ENV_LLM_API_KEY_ENV: &str = "OCTOG_LLM_API_KEY_ENV";

/// Prefix for named provider-dialect variables: `OCTOG_LLM_<NAME>_PROVIDER`.
pub const ENV_LLM_PROVIDER: &str = "OCTOG_LLM_PROVIDER";

/// Environment variable selecting the Background Track model provider.
pub const ENV_LLM_TASK_BASE_URL: &str = "OCTOG_LLM_TASK_BASE_URL";

/// Environment variable holding the Background Track model name.
pub const ENV_LLM_TASK_MODEL: &str = "OCTOG_LLM_TASK_MODEL";

/// Environment variable naming the variable that carries the Background Track API key.
pub const ENV_LLM_TASK_API_KEY_ENV: &str = "OCTOG_LLM_TASK_API_KEY_ENV";

/// Environment variable selecting the Background Track provider dialect.
pub const ENV_LLM_TASK_PROVIDER: &str = "OCTOG_LLM_TASK_PROVIDER";
/// Environment variable holding the HTTP bind address.
pub const ENV_SERVICE_BIND: &str = "OCTOG_SERVICE_BIND";
/// Environment variable holding the graceful shutdown timeout in milliseconds.
pub const ENV_SERVICE_SHUTDOWN_TIMEOUT_MS: &str = "OCTOG_SERVICE_SHUTDOWN_TIMEOUT_MS";
/// Environment variable naming the UTF-8 YAML file containing signal, quiet-gate and
/// evolution settings.
pub const ENV_SIGNAL_SOURCES_FILE: &str = "OCTOG_SIGNAL_SOURCES_FILE";

/// Environment variable opting a development build into unattested brain admission
/// (RFC 0057 amendment 2027-01-02, octog/octog#175). Read only under `cfg(debug_assertions)`.
pub const ENV_DEV_UNATTESTED_BRAIN: &str = "OCTOG_DEV_UNATTESTED_BRAIN";

/// Prefix every child provider host variable must carry (octog/octog#156 v2).
pub const CHILD_PROVIDER_HOST_PREFIX: &str = "OCTOG_PROVIDER_";

/// One declared child provider binding (octog/octog#156 v2, RFC 0006 §2.6 item 4 amendment).
/// Holds host environment variable NAMES only; the key value is never read into this struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildProviderBinding {
    /// Engine id of the built-in preset, e.g. `acp:codex`.
    pub engine_id: &'static str,
    /// Child destination name of the API key, e.g. `OPENAI_API_KEY`.
    pub key_target: &'static str,
    /// Host variable name that carries the API key (must be `OCTOG_PROVIDER_*`).
    pub key_host_name: String,
    /// Child destination name of the base URL, e.g. `OPENAI_BASE_URL`.
    pub url_target: &'static str,
    /// Host variable name that carries the base URL (must be `OCTOG_PROVIDER_*`).
    pub url_host_name: String,
}

/// The built-in presets a provider binding may name, with the child destination each one
/// admits (mirrors `AcpPreset::run_key` and the `isolate()` allowlist in the ACP adapter;
/// `bootstrap/config.rs` may not reference `adapters/`, and the cross-check lives in the
/// composition root tests).
const CHILD_PROVIDER_PRESETS: [(&str, &str, &str); 2] = [
    ("acp:codex", "OPENAI_API_KEY", "OPENAI_BASE_URL"),
    ("acp:claude-code", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"),
];

/// Strict shape of every configuration surface in the unified settings file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsFile {
    #[serde(default)]
    signal_sources: Vec<SignalSourceFile>,
    #[serde(default)]
    notification_policy: Option<NotificationPolicyFile>,
    #[serde(default)]
    evolution: Option<EvolutionFile>,
    #[serde(default)]
    agent_defaults: Option<AgentDefaultsFile>,
    #[serde(default)]
    mcp: Option<McpFile>,
}

/// The `mcp` mapping: external stdio MCP servers octog may enumerate and proxy (RFC 0006 §2.5,
/// octog/octog#173). A server is never mounted on a bridge; its tools are served through the
/// brain relay and executed through the governed proxy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpFile {
    #[serde(default)]
    servers: Vec<McpServerFile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpServerFile {
    name: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

/// Plain settings of one `mcp.servers` entry; the proxy adapter is built only by the
/// composition root (octog/octog#173).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerSettings {
    pub(crate) name: String,
    pub(crate) command: String,
    pub(crate) args: Vec<String>,
    pub(crate) env: BTreeMap<String, String>,
}

impl McpServerSettings {
    /// Declared server name (validated: non-empty, not reserved, unique).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Declared executable.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Declared arguments.
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Declared environment entries (the process environment is otherwise cleared).
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }
}

/// Server names the relay or the normalizer reserve; an external server may not shadow them.
const RESERVED_MCP_SERVER_NAMES: [&str; 3] = ["brain", "octog", "sys"];

fn mcp_server_error(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::InvalidMcpServer { field, reason }
}

fn mcp_servers_from_settings(mcp: Option<McpFile>) -> Result<Vec<McpServerSettings>, ConfigError> {
    let Some(mcp) = mcp else {
        return Ok(Vec::new());
    };
    let mut settings: Vec<McpServerSettings> = Vec::with_capacity(mcp.servers.len());
    for server in mcp.servers {
        if server.name.trim().is_empty() {
            return Err(mcp_server_error("mcp.servers.name", "must not be empty"));
        }
        // The name becomes the `mcp__<server>__<tool>` prefix; the same identifier rule the
        // kernel applies to a wrapper segment applies here, at parse time, so an unusable name
        // is refused before the declared command is ever spawned.
        if !crate::kernel::tool_name::valid_segment(&server.name) {
            return Err(mcp_server_error(
                "mcp.servers.name",
                "not a valid MCP identifier",
            ));
        }
        if server.command.trim().is_empty() {
            return Err(mcp_server_error("mcp.servers.command", "must not be empty"));
        }
        if RESERVED_MCP_SERVER_NAMES.contains(&server.name.as_str()) {
            return Err(mcp_server_error("mcp.servers.name", "reserved server name"));
        }
        if settings
            .iter()
            .any(|existing: &McpServerSettings| existing.name == server.name)
        {
            return Err(mcp_server_error(
                "mcp.servers.name",
                "duplicate server name",
            ));
        }
        settings.push(McpServerSettings {
            name: server.name,
            command: server.command,
            args: server.args,
            env: server.env,
        });
    }
    Ok(settings)
}

/// Parses the strict `mcp.servers` sequence (octog/octog#173 D2).
pub(super) fn mcp_servers_from_yaml(input: &str) -> Result<Vec<McpServerSettings>, ConfigError> {
    mcp_servers_from_settings(parse_settings(input)?.mcp)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignalSourceFile {
    id: String,
    kind: String,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    feed_url: Option<String>,
    #[serde(default)]
    urgency: Option<String>,
    #[serde(default)]
    max_files_per_poll: Option<u64>,
    #[serde(default)]
    max_file_bytes: Option<u64>,
    #[serde(default)]
    max_total_bytes: Option<u64>,
    #[serde(default)]
    max_dir_entries_per_poll: Option<u64>,
    #[serde(default)]
    max_depth: Option<u64>,
    #[serde(default)]
    max_body_bytes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationPolicyFile {
    #[serde(default)]
    normal_delta: Option<u32>,
    #[serde(default)]
    urgent_delta: Option<u32>,
    #[serde(default)]
    dismiss_penalty: Option<u32>,
    #[serde(default)]
    min_delta: Option<u32>,
    #[serde(default)]
    threshold: Option<u32>,
    #[serde(default)]
    priority_cap: Option<u32>,
    #[serde(default)]
    cooldown_secs: Option<u64>,
    #[serde(default)]
    daily_quota: Option<u64>,
    #[serde(default)]
    quiet_hours: Option<QuietHoursFile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuietHoursFile {
    start: String,
    end: String,
    utc_offset: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvolutionFile {
    skills_dir: String,
    audit_repo_dir: String,
    tools_registry: String,
    worktree_root: String,
    #[serde(default)]
    tool: Option<EvolutionToolFile>,
    core: EvolutionCoreFile,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvolutionToolFile {
    cpu_count: f64,
    memory_bytes: u64,
    process_limit: u64,
    timeout_millis: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvolutionCoreFile {
    stable_commit: String,
    allowed_paths: Vec<String>,
    gate_timeout_millis: u64,
    worktree_retention_millis: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentDefaultsFile {
    #[serde(default)]
    agent_dir: Option<String>,
    #[serde(default)]
    workspace_plugin_paths: Option<Vec<String>>,
    // Presence-tracked like the standing-authorization grant: an explicitly null
    // binding field is a declared-but-empty binding, never "undeclared" (#156 v2).
    #[serde(default, deserialize_with = "declared_grant_field")]
    worker_provider_codex_api_key_env: Option<Option<String>>,
    #[serde(default, deserialize_with = "declared_grant_field")]
    worker_provider_codex_base_url_env: Option<Option<String>>,
    #[serde(default, deserialize_with = "declared_grant_field")]
    worker_provider_claude_code_api_key_env: Option<Option<String>>,
    #[serde(default, deserialize_with = "declared_grant_field")]
    worker_provider_claude_code_base_url_env: Option<Option<String>>,
    #[serde(default, deserialize_with = "declared_grant_field")]
    standing_authorization_purpose: Option<Option<String>>,
    #[serde(default, deserialize_with = "declared_grant_field")]
    standing_authorization_tools: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "declared_grant_field")]
    standing_authorization_ttl_secs: Option<Option<u64>>,
}

// The outer Option tracks key presence. Otherwise an explicitly blank grant would
// look undeclared and allow startup reconciliation to change the ledger.
fn declared_grant_field<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

fn grant_field<T>(field: &'static str, value: Option<Option<T>>) -> Result<Option<T>, ConfigError> {
    match value {
        Some(None) => Err(agent_defaults_error(field, "must have a value")),
        other => Ok(other.flatten()),
    }
}

/// Parses the unified settings document in two stages so the operator learns **where** the
/// document is wrong without any configured value reaching the error text.
///
/// Stage one is the YAML parser: syntax errors carry a line/column only. Stage two binds the
/// strict shape; its error is reduced to the field path plus a fixed category, never the
/// serde message, because `invalid type: string "..."` echoes the rejected value.
fn parse_settings(input: &str) -> Result<SettingsFile, ConfigError> {
    yaml_serde::from_str::<serde::de::IgnoredAny>(input).map_err(|error| {
        ConfigError::InvalidConfigFormat {
            path: config_error_location(&error),
            reason: "not a valid YAML document",
        }
    })?;
    yaml_serde::from_str::<SettingsFile>(input).map_err(|error| {
        let message = error.to_string();
        // serde's Display is `<path>: <message> at line L column C`; the path is omitted when
        // it is the document root. Only the path and a fixed category survive: the message may
        // echo the rejected value.
        let (path, message) = message.split_once(": ").unwrap_or((".", message.as_str()));
        // `missing field` names a key from the schema, so quoting it is safe. `unknown field`
        // names a key the document used, which may itself be sensitive, so only the category
        // is kept for it.
        let quoted_field = message
            .split_once('`')
            .and_then(|(_, rest)| rest.split_once('`'))
            .map(|(field, _)| field)
            .filter(|_| message.contains("missing field"));
        let path = match quoted_field {
            Some(field) if path == "." => field.to_string(),
            Some(field) => format!("{path}.{field}"),
            None => path.trim().to_string(),
        };
        let category = if message.contains("unknown field") {
            "unknown field"
        } else if message.contains("missing field") {
            "missing required field"
        } else if message.contains("invalid type") {
            "wrong type"
        } else if message.contains("duplicate entry") {
            "duplicate key"
        } else {
            "invalid value"
        };
        ConfigError::InvalidConfigFormat {
            path,
            reason: category,
        }
    })
}

/// Line/column of a YAML syntax failure, without the offending token.
fn config_error_location(error: &yaml_serde::Error) -> String {
    match error.location() {
        Some(location) => format!("line {} column {}", location.line(), location.column()),
        None => "document".to_string(),
    }
}

/// Parses the strict `signal_sources` mapping sequence.
pub fn signal_sources_from_yaml(input: &str) -> Result<Vec<SignalSourceSettings>, ConfigError> {
    let settings = parse_settings(input)?;
    let sources = settings
        .signal_sources
        .iter()
        .map(signal_source_settings)
        .collect::<Result<Vec<_>, _>>()?;
    validate_unique_sources(&sources)?;
    Ok(sources)
}

/// Parses the strict `notification_policy` mapping, rejecting unknown fields.
pub fn notification_policy_from_yaml(input: &str) -> Result<NotificationPolicyConfig, ConfigError> {
    let settings = parse_settings(input)?;
    notification_policy_settings(settings.notification_policy)
}

/// Parses the strict `evolution` mapping, rejecting unknown fields.
pub fn evolution_from_yaml(input: &str) -> Result<Option<EvolutionSettings>, ConfigError> {
    let settings = parse_settings(input)?;
    evolution_settings(settings.evolution)
}

/// Parses the strict `agent_defaults.agent_dir` mapping.
pub fn agent_dir_from_yaml(input: &str) -> Result<Option<PathBuf>, ConfigError> {
    let settings = parse_settings(input)?;
    agent_dir_from_settings(settings.agent_defaults)
}

/// Parses the strict `agent_defaults.workspace_plugin_paths` mapping.
pub fn agent_defaults_from_yaml(input: &str) -> Result<Vec<PathBuf>, ConfigError> {
    let settings = parse_settings(input)?;
    agent_defaults_from_settings(settings.agent_defaults)
}

/// Parses the three strict standing-authorization fields together.
pub fn standing_authorization_from_yaml(
    input: &str,
) -> Result<Option<StandingAuthorizationSettings>, ConfigError> {
    let settings = parse_settings(input)?;
    Ok(standing_authorization_from_settings(settings.agent_defaults)?.map(|grant| grant.settings))
}

/// Parses the strict `agent_defaults.worker_provider_*` binding fields, validating every
/// declared host variable through `lookup`. The resolved values are validated and dropped.
pub(super) fn child_provider_bindings_from_yaml(
    input: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Vec<ChildProviderBinding>, ConfigError> {
    child_provider_bindings_from_settings(parse_settings(input)?.agent_defaults, lookup)
}

fn agent_dir_from_settings(
    defaults: Option<AgentDefaultsFile>,
) -> Result<Option<PathBuf>, ConfigError> {
    Ok(defaults
        .and_then(|defaults| defaults.agent_dir)
        .filter(|path| !path.trim().is_empty())
        .map(PathBuf::from))
}

fn agent_defaults_from_settings(
    defaults: Option<AgentDefaultsFile>,
) -> Result<Vec<PathBuf>, ConfigError> {
    let Some(paths) = defaults.and_then(|defaults| defaults.workspace_plugin_paths) else {
        return Ok(Vec::new());
    };
    if paths.is_empty() || paths.iter().any(|path| path.trim().is_empty()) {
        return Err(agent_defaults_error(
            "workspace_plugin_paths",
            "paths must not be empty",
        ));
    }
    if paths
        .iter()
        .any(|path| paths.iter().filter(|other| *other == path).count() > 1)
    {
        return Err(agent_defaults_error(
            "workspace_plugin_paths",
            "duplicate path",
        ));
    }
    Ok(paths.into_iter().map(PathBuf::from).collect())
}

fn child_provider_bindings_from_settings(
    defaults: Option<AgentDefaultsFile>,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Vec<ChildProviderBinding>, ConfigError> {
    let Some(defaults) = defaults else {
        return Ok(Vec::new());
    };
    let declared = [
        (
            CHILD_PROVIDER_PRESETS[0],
            (
                "worker_provider_codex_api_key_env",
                grant_field(
                    "worker_provider_codex_api_key_env",
                    defaults.worker_provider_codex_api_key_env,
                )?,
                "worker_provider_codex_base_url_env",
                grant_field(
                    "worker_provider_codex_base_url_env",
                    defaults.worker_provider_codex_base_url_env,
                )?,
            ),
        ),
        (
            CHILD_PROVIDER_PRESETS[1],
            (
                "worker_provider_claude_code_api_key_env",
                grant_field(
                    "worker_provider_claude_code_api_key_env",
                    defaults.worker_provider_claude_code_api_key_env,
                )?,
                "worker_provider_claude_code_base_url_env",
                grant_field(
                    "worker_provider_claude_code_base_url_env",
                    defaults.worker_provider_claude_code_base_url_env,
                )?,
            ),
        ),
    ];
    let mut bindings = Vec::new();
    for ((engine_id, key_target, url_target), (key_field, key, url_field, url)) in declared {
        match (key, url) {
            (None, None) => {}
            (Some(_), None) => {
                return Err(agent_defaults_error(
                    key_field,
                    "must be declared together with its paired provider_env field",
                ));
            }
            (None, Some(_)) => {
                return Err(agent_defaults_error(
                    url_field,
                    "must be declared together with its paired provider_env field",
                ));
            }
            (Some(key), Some(url)) => {
                check_host_name(key_field, &key)?;
                check_host_name(url_field, &url)?;
                check_host_value(key_field, &key, &lookup)?;
                check_provider_url(url_field, &url, &lookup)?;
                bindings.push(ChildProviderBinding {
                    engine_id,
                    key_target,
                    key_host_name: key,
                    url_target,
                    url_host_name: url,
                });
            }
        }
    }
    Ok(bindings)
}

fn check_host_name(field: &'static str, name: &str) -> Result<(), ConfigError> {
    let valid = name
        .strip_prefix(CHILD_PROVIDER_HOST_PREFIX)
        .is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        });
    if valid {
        Ok(())
    } else {
        Err(agent_defaults_error(
            field,
            "must name an OCTOG_PROVIDER_* host variable",
        ))
    }
}

fn check_host_value(
    field: &'static str,
    name: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<(), ConfigError> {
    match lookup(name) {
        // The value is copied verbatim into the child environment; a control character
        // could not be a credential and would only confuse the bridge's env parsing.
        Some(value) if !value.trim().is_empty() && !value.chars().any(char::is_control) => Ok(()),
        _ => Err(agent_defaults_error(
            field,
            "references a host variable that is unset, empty or carries a control character",
        )),
    }
}

fn check_provider_url(
    field: &'static str,
    name: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<(), ConfigError> {
    let Some(url) = lookup(name) else {
        return Err(agent_defaults_error(
            field,
            "references a host variable that is unset or empty",
        ));
    };
    if url.trim().is_empty() {
        return Err(agent_defaults_error(
            field,
            "references a host variable that is unset or empty",
        ));
    }
    // The value is written into a TOML basic string and handed to a bridge; anything
    // that could change the string's boundaries or the endpoint's meaning is refused
    // here, at configuration load, not at the bridge (#156 v2).
    if url
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'"' || byte == b'\\' || byte == b' ')
    {
        return Err(agent_defaults_error(
            field,
            "must not carry control characters, quotes, backslashes or spaces",
        ));
    }
    let (scheme, rest) = url
        .strip_prefix("https://")
        .map(|rest| ("https", rest))
        .or_else(|| url.strip_prefix("http://").map(|rest| ("http", rest)))
        .ok_or_else(|| {
            agent_defaults_error(field, "must be an absolute http(s) URL with a host")
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(agent_defaults_error(field, "must not carry userinfo"));
    }
    if url.contains('?') {
        return Err(agent_defaults_error(
            field,
            "must not carry a query or fragment",
        ));
    }
    if url.contains('#') {
        return Err(agent_defaults_error(
            field,
            "must not carry a query or fragment",
        ));
    }
    // One authority, one shape: either `[<ipv6>]` optionally followed by `:port`, or a
    // bare host optionally followed by `:port`. Everything else is not a usable
    // endpoint and is refused here rather than at the bridge (#156 v2).
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((literal, tail)) = bracketed.split_once(']') else {
            return Err(agent_defaults_error(field, "must carry a valid host"));
        };
        if literal.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(agent_defaults_error(field, "must carry a valid host"));
        }
        let port = match tail {
            "" => None,
            tail if tail.starts_with(':') => Some(&tail[1..]),
            _ => return Err(agent_defaults_error(field, "must carry a valid host")),
        };
        (format!("[{literal}]"), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(agent_defaults_error(field, "must carry a valid host"));
        }
        match authority.split_once(':') {
            None => (authority.to_string(), None),
            Some((host, port)) => {
                if port.contains(':') {
                    return Err(agent_defaults_error(field, "must carry a valid port"));
                }
                (host.to_string(), Some(port))
            }
        }
    };
    if host.is_empty() {
        return Err(agent_defaults_error(
            field,
            "must be an absolute http(s) URL with a host",
        ));
    }
    if let Some(port) = port
        && (port.is_empty() || port.parse::<u16>().is_err())
    {
        return Err(agent_defaults_error(field, "must carry a valid port"));
    }
    // Loopback is a property of the parsed address, not of a spelling: every
    // 127.x.x.x and ::1 is loopback; `localhost` is admitted by name only.
    let loopback = host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    if scheme == "http" && !loopback {
        return Err(agent_defaults_error(
            field,
            "must be https unless the host is a literal loopback",
        ));
    }
    Ok(())
}

fn standing_authorization_from_settings(
    defaults: Option<AgentDefaultsFile>,
) -> Result<Option<ValidatedStandingAuthorization>, ConfigError> {
    let Some(defaults) = defaults else {
        return Ok(None);
    };
    match (
        grant_field(
            "standing_authorization_purpose",
            defaults.standing_authorization_purpose,
        )?,
        grant_field(
            "standing_authorization_tools",
            defaults.standing_authorization_tools,
        )?,
        grant_field(
            "standing_authorization_ttl_secs",
            defaults.standing_authorization_ttl_secs,
        )?,
    ) {
        (None, None, None) => Ok(None),
        (Some(purpose), Some(tools), Some(ttl_secs)) => {
            let parsed = Purpose::parse(&purpose).ok_or_else(|| {
                agent_defaults_error(
                    "standing_authorization_purpose",
                    "expected one of implement, review, explore, search",
                )
            })?;
            if tools.is_empty() || tools.iter().any(|tool| tool.trim().is_empty()) {
                return Err(agent_defaults_error(
                    "standing_authorization_tools",
                    "must be a non-empty array of tool names",
                ));
            }
            if ttl_secs == 0 {
                return Err(agent_defaults_error(
                    "standing_authorization_ttl_secs",
                    "must be a positive integer",
                ));
            }
            Ok(Some(ValidatedStandingAuthorization {
                purpose: parsed,
                settings: StandingAuthorizationSettings {
                    purpose,
                    tools,
                    ttl_secs,
                },
            }))
        }
        _ => Err(agent_defaults_error(
            "standing_authorization",
            "purpose, tools and ttl_secs must be declared together",
        )),
    }
}

fn signal_source_settings(source: &SignalSourceFile) -> Result<SignalSourceSettings, ConfigError> {
    let id = validated_id(&source.id)?;
    let label = id.as_str();
    let kind = match source.kind.as_str() {
        "directory" => SignalSourceKind::Directory,
        "feed" => SignalSourceKind::Feed,
        _ => return Err(source_error(label, "kind", "must be directory or feed")),
    };
    // A field that belongs to the other kind is rejected rather than ignored: an operator who
    // typo'd `kind` must not get a silently different source.
    match kind {
        SignalSourceKind::Feed if source.root.is_some() => {
            return Err(source_error(
                label,
                "root",
                "only applies to kind directory",
            ));
        }
        SignalSourceKind::Directory if source.feed_url.is_some() => {
            return Err(source_error(label, "feed_url", "only applies to kind feed"));
        }
        _ => {}
    }
    let mut settings = match kind {
        SignalSourceKind::Directory => {
            let root = source
                .root
                .as_deref()
                .ok_or_else(|| source_error(label, "root", "required field is missing"))?;
            SignalSourceSettings::directory(label, root)?
        }
        SignalSourceKind::Feed => {
            let feed_url = source
                .feed_url
                .as_deref()
                .ok_or_else(|| source_error(label, "feed_url", "required field is missing"))?;
            SignalSourceSettings::feed(label, feed_url)?
        }
    };
    settings.max_files_per_poll = source
        .max_files_per_poll
        .unwrap_or(settings.max_files_per_poll as u64)
        .try_into()
        .map_err(|_| source_error(label, "max_files_per_poll", "value is too large"))?;
    settings.max_file_bytes = source.max_file_bytes.unwrap_or(settings.max_file_bytes);
    settings.max_total_bytes = source.max_total_bytes.unwrap_or(settings.max_total_bytes);
    settings.max_dir_entries_per_poll = source
        .max_dir_entries_per_poll
        .unwrap_or(settings.max_dir_entries_per_poll as u64)
        .try_into()
        .map_err(|_| source_error(label, "max_dir_entries_per_poll", "value is too large"))?;
    settings.max_depth = source
        .max_depth
        .unwrap_or(settings.max_depth as u64)
        .try_into()
        .map_err(|_| source_error(label, "max_depth", "value is too large"))?;
    settings.max_body_bytes = source
        .max_body_bytes
        .unwrap_or(settings.max_body_bytes as u64)
        .try_into()
        .map_err(|_| source_error(label, "max_body_bytes", "value is too large"))?;
    for (field, value) in [
        ("max_files_per_poll", settings.max_files_per_poll as u64),
        ("max_file_bytes", settings.max_file_bytes),
        ("max_total_bytes", settings.max_total_bytes),
        (
            "max_dir_entries_per_poll",
            settings.max_dir_entries_per_poll as u64,
        ),
        ("max_depth", settings.max_depth as u64),
        ("max_body_bytes", settings.max_body_bytes as u64),
    ] {
        if value == 0 {
            return Err(source_error(label, field, "must be a positive integer"));
        }
    }
    if settings.max_depth > 64 {
        return Err(source_error(label, "max_depth", "must be within 1..=64"));
    }
    settings.urgency = match source.urgency.as_deref() {
        Some("normal") | None => Urgency::Normal,
        Some("urgent") => Urgency::Urgent,
        Some(_) => return Err(source_error(label, "urgency", "must be normal or urgent")),
    };
    Ok(settings)
}

fn notification_policy_settings(
    policy: Option<NotificationPolicyFile>,
) -> Result<NotificationPolicyConfig, ConfigError> {
    let Some(policy) = policy else {
        return Ok(NotificationPolicyConfig::default());
    };
    let mut config = NotificationPolicyConfig::default();
    config.normal_delta = policy.normal_delta.unwrap_or(config.normal_delta);
    config.urgent_delta = policy.urgent_delta.unwrap_or(config.urgent_delta);
    config.dismiss_penalty = policy.dismiss_penalty.unwrap_or(config.dismiss_penalty);
    config.min_delta = policy.min_delta.unwrap_or(config.min_delta);
    config.threshold = policy.threshold.unwrap_or(config.threshold);
    config.priority_cap = policy.priority_cap.unwrap_or(config.priority_cap);
    config.cooldown_millis = policy
        .cooldown_secs
        .map(|secs| {
            secs.checked_mul(1000)
                .ok_or_else(|| notification_policy_error("cooldown_secs", "value is too large"))
        })
        .transpose()?
        .unwrap_or(config.cooldown_millis);
    config.daily_quota = policy.daily_quota.unwrap_or(config.daily_quota);
    if let Some(hours) = policy.quiet_hours {
        config.quiet_hours.start_minute = parse_minute_of_day(&hours.start)?;
        config.quiet_hours.end_minute = parse_minute_of_day(&hours.end)?;
        config.quiet_hours.utc_offset_minutes = parse_utc_offset(&hours.utc_offset)?;
    }
    config.validate().map_err(notice_config_error)?;
    Ok(config)
}

fn evolution_settings(
    evolution: Option<EvolutionFile>,
) -> Result<Option<EvolutionSettings>, ConfigError> {
    let Some(evolution) = evolution else {
        return Ok(None);
    };
    let cpu_count = evolution.tool.as_ref().map_or(1.0, |tool| tool.cpu_count);
    if !(cpu_count.is_finite() && cpu_count > 0.0) {
        return Err(evolution_error("cpu_count", "must be a positive number"));
    }
    let memory_bytes = evolution.tool.as_ref().map_or(1, |tool| tool.memory_bytes);
    if memory_bytes == 0 {
        return Err(evolution_error(
            "memory_bytes",
            "must be a positive integer",
        ));
    }
    let timeout_millis = evolution
        .tool
        .as_ref()
        .map_or(1, |tool| tool.timeout_millis);
    if timeout_millis == 0 {
        return Err(evolution_error(
            "timeout_millis",
            "must be a positive integer",
        ));
    }
    let process_limit = u32::try_from(evolution.tool.as_ref().map_or(1, |tool| tool.process_limit))
        .map_err(|_| evolution_error("process_limit", "value is too large"))?;
    if !is_sha256_hex(&evolution.core.stable_commit) {
        return Err(evolution_error(
            "stable_commit",
            "must be 40 hex characters",
        ));
    }
    let allowed_paths = &evolution.core.allowed_paths;
    if allowed_paths.is_empty() {
        return Err(evolution_error("allowed_paths", "must not be empty"));
    }
    if allowed_paths
        .iter()
        .any(|path| path.trim().is_empty() || covers_forbidden_core_path(path))
    {
        return Err(evolution_error(
            "allowed_paths",
            "must not contain a Supervisor path",
        ));
    }
    Ok(Some(EvolutionSettings {
        skills_dir: PathBuf::from(evolution.skills_dir),
        audit_repo_dir: PathBuf::from(evolution.audit_repo_dir),
        tools_registry: PathBuf::from(evolution.tools_registry),
        worktree_root: PathBuf::from(evolution.worktree_root),
        tool: EvolutionToolSettings {
            cpu_count,
            memory_bytes,
            process_limit,
            timeout_millis,
        },
        core: EvolutionCoreSettings {
            stable_commit: evolution.core.stable_commit,
            allowed_paths: evolution.core.allowed_paths,
            gate_timeout_millis: evolution.core.gate_timeout_millis,
            worktree_retention_millis: evolution.core.worktree_retention_millis,
        },
    }))
}

/// Runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    data_dir: PathBuf,
    routing: EngineRouting,
    fallback: FallbackPolicy,
    llms: BTreeMap<String, LlmSettings>,
    service: ServiceConfig,
    signal_sources: Vec<SignalSourceSettings>,
    signal_poll_interval: Duration,
    notification_policy: NotificationPolicyConfig,
    evolution: Option<EvolutionSettings>,
    workspace_plugin_paths: Vec<PathBuf>,
    agent_dir: Option<PathBuf>,
    standing_authorization: Option<ValidatedStandingAuthorization>,
    child_provider_bindings: Vec<ChildProviderBinding>,
    mcp_servers: Vec<McpServerSettings>,
}

/// Plain settings of one `signal_sources` sequence entry; concrete adapters are built only by the
/// composition root.
#[derive(Clone, PartialEq, Eq)]
pub struct SignalSourceSettings {
    pub(crate) id: SignalSourceId,
    pub(crate) kind: SignalSourceKind,
    pub(crate) root: Option<String>,
    pub(crate) feed_url: Option<String>,
    pub(crate) max_files_per_poll: usize,
    pub(crate) max_file_bytes: u64,
    pub(crate) max_total_bytes: u64,
    pub(crate) max_dir_entries_per_poll: usize,
    pub(crate) max_depth: usize,
    pub(crate) max_body_bytes: usize,
    pub(crate) urgency: Urgency,
}

impl std::fmt::Debug for SignalSourceSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignalSourceSettings")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl SignalSourceSettings {
    /// Creates directory settings with the RFC 0229 defaults; startup performs path validation.
    pub fn directory(id: &str, root: &str) -> Result<Self, ConfigError> {
        let id = validated_id(id)?;
        Ok(Self {
            id,
            kind: SignalSourceKind::Directory,
            root: Some(root.to_string()),
            feed_url: None,
            max_files_per_poll: 10_000,
            max_file_bytes: 1_048_576,
            max_total_bytes: 67_108_864,
            max_dir_entries_per_poll: 100_000,
            max_depth: 16,
            max_body_bytes: 1_048_576,
            urgency: Urgency::Normal,
        })
    }

    /// Creates feed settings with the RFC 0229 defaults; startup performs URL validation.
    pub fn feed(id: &str, feed_url: &str) -> Result<Self, ConfigError> {
        let id = validated_id(id)?;
        Ok(Self {
            id,
            kind: SignalSourceKind::Feed,
            root: None,
            feed_url: Some(feed_url.to_string()),
            max_files_per_poll: 10_000,
            max_file_bytes: 1_048_576,
            max_total_bytes: 67_108_864,
            max_dir_entries_per_poll: 100_000,
            max_depth: 16,
            max_body_bytes: 1_048_576,
            urgency: Urgency::Normal,
        })
    }

    /// Validated stable identifier.
    pub fn id(&self) -> &SignalSourceId {
        &self.id
    }

    /// Configured notice urgency.
    pub fn urgency(&self) -> Urgency {
        self.urgency
    }
}

/// Phase 7 service lifecycle configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    bind: SocketAddr,
    shutdown_timeout: Duration,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            shutdown_timeout: Duration::from_secs(10),
        }
    }
}

impl ServiceConfig {
    /// Creates a validated service configuration.
    pub fn new(bind: SocketAddr, shutdown_timeout: Duration) -> Result<Self, ConfigError> {
        if shutdown_timeout.is_zero() {
            return Err(ConfigError::InvalidServiceConfig {
                reason: "shutdown timeout must be greater than zero".to_string(),
            });
        }
        Ok(Self {
            bind,
            shutdown_timeout,
        })
    }

    /// Address the HTTP service binds.
    pub const fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// Maximum time spent on graceful resource release.
    pub const fn shutdown_timeout(&self) -> Duration {
        self.shutdown_timeout
    }
}

/// Model-provider settings, as plain values.
///
/// Deliberately **not** the adapter's own configuration type: `bootstrap/config.rs` may not name
/// an adapter (spec §3.2 item 6), so it parses and validates the environment here and leaves
/// turning these values into an engine to `composition_root.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmSettings {
    /// Endpoint root, for example `https://api.openai.com/v1`.
    pub base_url: String,
    /// Model name.
    pub model: String,
    /// Name of the variable holding the API key, never the key itself.
    pub api_key_env: Option<String>,
    /// Provider dialect: `openai` or `openai-compatible`.
    pub provider: String,
}

impl Config {
    /// Builds a configuration from the given data directory, with default engine routing.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            routing: EngineRouting::default(),
            fallback: FallbackPolicy::default(),
            llms: BTreeMap::new(),
            service: ServiceConfig::default(),
            signal_sources: Vec::new(),
            signal_poll_interval: Duration::from_secs(300),
            notification_policy: NotificationPolicyConfig::default(),
            evolution: None,
            workspace_plugin_paths: Vec::new(),
            agent_dir: None,
            standing_authorization: None,
            child_provider_bindings: Vec::new(),
            mcp_servers: Vec::new(),
        }
    }

    /// Replaces the signal source list after validating identifiers and uniqueness.
    pub fn with_signal_sources(
        mut self,
        sources: Vec<SignalSourceSettings>,
    ) -> Result<Self, ConfigError> {
        validate_unique_sources(&sources)?;
        self.signal_sources = sources;
        Ok(self)
    }

    /// Replaces the quiet-gate configuration after fail-closed validation.
    pub fn with_notification_policy(
        mut self,
        notification_policy: NotificationPolicyConfig,
    ) -> Result<Self, ConfigError> {
        notification_policy
            .validate()
            .map_err(notice_config_error)?;
        self.notification_policy = notification_policy;
        Ok(self)
    }

    /// Parses the strict signal-source, quiet-gate and evolution configuration surfaces.
    ///
    /// The evolution parser runs first so that an unknown `evolution` mapping is reported as an
    /// evolution error by the parser that owns those tables, not by the signal-source parsers.
    pub fn with_signal_sources_yaml(mut self, input: &str) -> Result<Self, ConfigError> {
        self.evolution = evolution_from_yaml(input)?;
        self.workspace_plugin_paths = agent_defaults_from_yaml(input)?;
        self.agent_dir = agent_dir_from_yaml(input)?;
        self.standing_authorization =
            standing_authorization_from_settings(parse_settings(input)?.agent_defaults)?;
        self.child_provider_bindings = child_provider_bindings_from_yaml(input, host_variable)?;
        self.mcp_servers = mcp_servers_from_yaml(input)?;
        self.signal_sources = signal_sources_from_yaml(input)?;
        self.notification_policy = notification_policy_from_yaml(input)?;
        self.resolve_evolution_paths()?;
        Ok(self)
    }

    /// Sets the global watcher interval; `SignalMonitor` enforces its ten-second minimum.
    pub fn with_signal_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.signal_poll_interval = poll_interval;
        self
    }

    /// Configures the Interactive Track model-provider engine.
    ///
    /// A provider endpoint is opt-in: without it the runtime has no LLM Engine registered, which
    /// is honest for a build that was never given a model to call.
    pub fn with_llm(self, llm: LlmSettings) -> Self {
        self.with_named_llm("chat", llm)
    }

    /// Configures a named model-provider engine.
    pub fn with_named_llm(mut self, name: impl Into<String>, llm: LlmSettings) -> Self {
        let name = provider_name_or_default(&name.into()).to_string();
        if name == "chat" {
            self.apply_llm_chat_default();
        }
        self.llms.insert(name, llm);
        self.apply_llm_task_default();
        self.apply_llm_chat_default();
        self
    }

    /// Points an Interactive Track that was left at its default at the engine the provider registers.
    ///
    /// A provider is registered under its dialect id (`llm:openai-compatible` for a compatible
    /// endpoint), so the built-in default `llm:openai` would name an engine that does not exist and
    /// every Chat turn would fail with "not found". Only a Track still holding the default is
    /// touched: an id the operator configured is never rewritten, because a wrong explicit id has
    /// to fail visibly instead of being quietly corrected.
    fn apply_llm_chat_default(&mut self) {
        if self.routing.chat() != EngineRouting::default().chat() {
            return;
        }
        let Some((name, settings)) = self.llms.get_key_value("chat") else {
            return;
        };
        self.routing =
            EngineRouting::new(settings.engine_id(name), self.routing.task().to_string());
    }

    /// Applies the Background Track default to the built-in ACP agent id.
    fn apply_llm_task_default(&mut self) {
        if self.routing.task() != EngineRouting::default().task() {
            return;
        }
        let Some((name, settings)) = self.llms.get_key_value("task") else {
            return;
        };
        self.routing =
            EngineRouting::new(self.routing.chat().to_string(), settings.engine_id(name));
    }

    /// Replaces the engine routing and fallback policy.
    pub fn with_engines(mut self, routing: EngineRouting, fallback: FallbackPolicy) -> Self {
        self.routing = routing;
        self.fallback = fallback;
        self
    }

    /// Loads the configuration from the environment.
    ///
    /// Uses `OCTOG_DATA_DIR` when it is non-empty, otherwise falls back to
    /// [`default_data_dir`]. Engine routing comes from `OCTOG_ENGINE_CHAT` /
    /// `OCTOG_ENGINE_TASK`, and the optional fallbacks from `OCTOG_ENGINE_FALLBACK_CHAT` /
    /// `OCTOG_ENGINE_FALLBACK_TASK`.
    pub fn from_env() -> Result<Self, ConfigError> {
        let data_dir = match std::env::var(ENV_DATA_DIR) {
            Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
            _ => default_data_dir()?,
        };
        let loaded = settings_from_file(std::env::var_os(ENV_SIGNAL_SOURCES_FILE).as_deref())?;
        let evolution = loaded.evolution;
        let workspace_plugin_paths = loaded.workspace_plugin_paths;
        let agent_dir = loaded.agent_dir;
        let standing_authorization = loaded.standing_authorization;
        let signal_sources = loaded.signal_sources;
        let notification_policy = loaded.notification_policy;
        let child_provider_bindings = loaded.child_provider_bindings;
        let mcp_servers = loaded.mcp_servers;
        let chat = std::env::var(ENV_ENGINE_CHAT).ok();
        let task = std::env::var(ENV_ENGINE_TASK).ok();
        let fallback_chat = std::env::var(ENV_ENGINE_FALLBACK_CHAT).ok();
        let fallback_task = std::env::var(ENV_ENGINE_FALLBACK_TASK).ok();
        let (routing, fallback) = engine_config_from_values(
            chat.as_deref(),
            task.as_deref(),
            fallback_chat.as_deref(),
            fallback_task.as_deref(),
        )?;
        let service = service_config_from_values(
            std::env::var(ENV_SERVICE_BIND).ok().as_deref(),
            std::env::var(ENV_SERVICE_SHUTDOWN_TIMEOUT_MS)
                .ok()
                .as_deref(),
        )?;
        let mut llms = BTreeMap::new();
        for (name, (base_url, model, api_key_env, provider)) in [
            (
                "chat",
                (
                    std::env::var(ENV_LLM_BASE_URL).ok(),
                    std::env::var(ENV_LLM_MODEL).ok(),
                    std::env::var(ENV_LLM_API_KEY_ENV).ok(),
                    std::env::var(ENV_LLM_PROVIDER).ok(),
                ),
            ),
            (
                "task",
                (
                    std::env::var(ENV_LLM_TASK_BASE_URL).ok(),
                    std::env::var(ENV_LLM_TASK_MODEL).ok(),
                    std::env::var(ENV_LLM_TASK_API_KEY_ENV).ok(),
                    std::env::var(ENV_LLM_TASK_PROVIDER).ok(),
                ),
            ),
        ] {
            let llm = llm_engine_from_values(
                base_url.as_deref(),
                model.as_deref(),
                api_key_env.as_deref(),
                provider.as_deref(),
            )?;
            if let Some(llm) = llm {
                llms.insert(name.to_string(), llm);
            }
        }

        // A configured provider is registered under its own dialect id, so the Interactive Track default
        // has to follow it (see `apply_llm_chat_default`). An explicitly configured id is only
        // respected, never rewritten.
        let chat = if chat.is_none() {
            llms.get("chat").map(|settings| settings.engine_id("chat"))
        } else {
            None
        };
        let task = if task.is_none() && llms.contains_key("task") {
            Some(llms["task"].engine_id("task"))
        } else {
            None
        };
        let routing = apply_llm_defaults(routing, chat, task);
        let mut config = Self {
            data_dir,
            routing,
            fallback,
            llms,
            service,
            signal_sources,
            signal_poll_interval: Duration::from_secs(300),
            notification_policy,
            evolution,
            workspace_plugin_paths,
            agent_dir,
            standing_authorization,
            child_provider_bindings,
            mcp_servers,
        };
        config.resolve_evolution_paths()?;
        Ok(config)
    }

    /// Data directory (Memory, Artifacts, Worktree and the database all live below it).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Workspace harness plugin paths enabled by `agent_defaults.workspace_plugin_paths`
    /// (RFC 0006 §2.6 item 3, source priority 2). Paths are kept exactly as written.
    pub fn workspace_plugin_paths(&self) -> &[PathBuf] {
        &self.workspace_plugin_paths
    }

    /// Agent directory declared by `agent_defaults.agent_dir` (RFC 0006 §1.1), the source
    /// of the peers `sys_session_send` / `sys_session_create` may start. `None` when no
    /// directory is declared: the tools stay registered but refuse every spawn.
    pub fn agent_dir(&self) -> Option<&Path> {
        self.agent_dir.as_deref()
    }

    /// Operator standing authorization declared under `agent_defaults` (RFC 0006 §2.3).
    /// `None` when it is not declared: no `sys_session_*` dispatch is allowed.
    pub fn standing_authorization(&self) -> Option<&StandingAuthorizationSettings> {
        self.standing_authorization
            .as_ref()
            .map(|grant| &grant.settings)
    }

    /// Child provider bindings declared under `agent_defaults.worker_provider_*`
    /// (octog/octog#156 v2). Empty when none is declared: child engines then receive no
    /// provider credential, exactly as before.
    pub fn child_provider_bindings(&self) -> &[ChildProviderBinding] {
        &self.child_provider_bindings
    }

    /// The declared external MCP servers (octog/octog#173), in file order.
    pub fn mcp_servers(&self) -> &[McpServerSettings] {
        &self.mcp_servers
    }

    /// Replaces the declared external MCP servers from the strict YAML surface.
    pub fn with_mcp_servers_yaml(mut self, input: &str) -> Result<Self, ConfigError> {
        self.mcp_servers = mcp_servers_from_yaml(input)?;
        Ok(self)
    }

    /// Declares child provider bindings from the strict settings document, resolving every
    /// declared host variable through `lookup`. The test seam of `with_signal_sources_yaml`
    /// for the `worker_provider_*` fields; production reads the process environment.
    pub fn with_child_provider_bindings_yaml(
        mut self,
        input: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        self.child_provider_bindings = child_provider_bindings_from_yaml(input, lookup)?;
        Ok(self)
    }

    /// Grant validated before storage is opened, ready for orchestration.
    pub(super) fn validated_standing_authorization(
        &self,
    ) -> Option<&ValidatedStandingAuthorization> {
        self.standing_authorization.as_ref()
    }

    /// SQLite database path: `${data_dir}/octog.db`.
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("octog.db")
    }

    /// Engine id selected per Track.
    pub fn routing(&self) -> &EngineRouting {
        &self.routing
    }

    /// Substitute Engine per Track, when one is configured.
    pub fn fallback(&self) -> &FallbackPolicy {
        &self.fallback
    }

    /// Named model-provider configurations, keyed by configuration name.
    pub fn llms(&self) -> &BTreeMap<String, LlmSettings> {
        &self.llms
    }

    /// Phase 7 service lifecycle settings.
    pub fn service(&self) -> &ServiceConfig {
        &self.service
    }

    /// Configured external signal sources.
    pub fn signal_sources(&self) -> &[SignalSourceSettings] {
        &self.signal_sources
    }

    /// Global interval shared by all signal source tasks.
    pub fn signal_poll_interval(&self) -> Duration {
        self.signal_poll_interval
    }

    /// Validated Phase 20 quiet-gate configuration.
    pub fn notification_policy(&self) -> &NotificationPolicyConfig {
        &self.notification_policy
    }

    /// Validated Phase 21 evolution configuration, absent when `evolution` is not configured.
    pub fn evolution(&self) -> Option<&EvolutionSettings> {
        self.evolution.as_ref()
    }

    /// Resolves the evolution paths against `data_dir` and applies the RFC 0268 section 6
    /// location rules. Fail-closed: a violation leaves the configuration unusable.
    fn resolve_evolution_paths(&mut self) -> Result<(), ConfigError> {
        let Some(evolution) = self.evolution.as_mut() else {
            return Ok(());
        };
        let data_dir = normalize_lexical(&absolute(&self.data_dir)?);
        for (field, target) in [
            ("skills_dir", &mut evolution.skills_dir),
            ("audit_repo_dir", &mut evolution.audit_repo_dir),
            ("tools_registry", &mut evolution.tools_registry),
            ("worktree_root", &mut evolution.worktree_root),
        ] {
            if target.is_absolute() {
                return Err(evolution_error(
                    field,
                    "must be relative to the data directory",
                ));
            }
            let resolved = normalize_lexical(&data_dir.join(&*target));
            if resolved == data_dir || !resolved.starts_with(&data_dir) {
                return Err(evolution_error(
                    field,
                    "must resolve inside the data directory",
                ));
            }
            if field == "worktree_root" && inside_git_work_tree(&resolved) {
                return Err(evolution_error(
                    field,
                    "must be outside every Git work tree",
                ));
            }
            *target = resolved
                .strip_prefix(&data_dir)
                .unwrap_or(&resolved)
                .to_path_buf();
        }
        Ok(())
    }
}

/// The operator standing authorization declared under `agent_defaults` (RFC 0006 §1.3, §2.3).
///
/// Declared as three fields that must appear together: `standing_authorization_purpose`
/// (`implement` / `review` / `explore` / `search`), `standing_authorization_tools` (an array
/// of normalized tool names) and `standing_authorization_ttl_secs`. Without all three no
/// standing authorization exists and no `sys_session_*` dispatch is allowed (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingAuthorizationSettings {
    /// Purpose category of the grant.
    pub purpose: String,
    /// Exact tool set, in declaration order.
    pub tools: Vec<String>,
    /// Lifetime of the grant, in seconds.
    pub ttl_secs: u64,
}

/// Retain the public string settings while making the parsed purpose available to
/// orchestration without a fallible conversion after startup reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ValidatedStandingAuthorization {
    pub(super) settings: StandingAuthorizationSettings,
    pub(super) purpose: Purpose,
}

/// Phase 21 `evolution.tool` Sandbox limits (RFC 0268 section 6).
#[derive(Debug, Clone, PartialEq)]
pub struct EvolutionToolSettings {
    cpu_count: f64,
    memory_bytes: u64,
    process_limit: u32,
    timeout_millis: u64,
}

impl Eq for EvolutionToolSettings {}

impl EvolutionToolSettings {
    /// Sandbox CPU fraction passed to `SandboxConfig`.
    pub fn cpu_count(&self) -> f64 {
        self.cpu_count
    }

    /// Sandbox memory limit in bytes.
    pub const fn memory_bytes(&self) -> u64 {
        self.memory_bytes
    }

    /// Sandbox process limit.
    pub const fn process_limit(&self) -> u32 {
        self.process_limit
    }

    /// Validation wall-clock budget; a timeout fails the request.
    pub const fn timeout_millis(&self) -> u64 {
        self.timeout_millis
    }
}

/// Phase 21 ``evolution.core`` Worktree policy (RFC 0268 section 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionCoreSettings {
    stable_commit: String,
    allowed_paths: Vec<String>,
    gate_timeout_millis: u64,
    worktree_retention_millis: u64,
}

impl EvolutionCoreSettings {
    /// 40-hex commit every Core gate and approval is bound to.
    pub fn stable_commit(&self) -> &str {
        &self.stable_commit
    }

    /// Path prefixes a Core patch may touch; never a Supervisor path.
    pub fn allowed_paths(&self) -> &[String] {
        &self.allowed_paths
    }

    /// Timeout of each Core gate in milliseconds.
    pub const fn gate_timeout_millis(&self) -> u64 {
        self.gate_timeout_millis
    }

    /// How long a final-state Worktree is kept, in milliseconds.
    pub const fn worktree_retention_millis(&self) -> u64 {
        self.worktree_retention_millis
    }
}

/// Phase 21 `evolution` settings with data-directory-relative paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionSettings {
    skills_dir: PathBuf,
    audit_repo_dir: PathBuf,
    tools_registry: PathBuf,
    worktree_root: PathBuf,
    tool: EvolutionToolSettings,
    core: EvolutionCoreSettings,
}

impl EvolutionSettings {
    /// Root of Skill Tier writes, relative to the data directory.
    pub fn skills_dir(&self) -> &Path {
        &self.skills_dir
    }

    /// Dedicated Git audit repository, relative to the data directory.
    pub fn audit_repo_dir(&self) -> &Path {
        &self.audit_repo_dir
    }

    /// Tool registry file, relative to the data directory.
    pub fn tools_registry(&self) -> &Path {
        &self.tools_registry
    }

    /// Root of Core Worktrees, relative to the data directory.
    pub fn worktree_root(&self) -> &Path {
        &self.worktree_root
    }

    /// Tool Sandbox limits.
    pub fn tool(&self) -> &EvolutionToolSettings {
        &self.tool
    }

    /// Core Worktree policy.
    pub fn core(&self) -> &EvolutionCoreSettings {
        &self.core
    }
}

/// A configured path is forbidden when it covers a Supervisor path or sits inside one.
fn covers_forbidden_core_path(configured: &str) -> bool {
    // A parent component is refused outright: the loader cannot resolve it and the
    // runtime policy refuses it on the raw path. Everything else goes through the shared
    // component-aware matcher, so `crates/./octog-supervisor-tools/src` stays a valid
    // sibling while `crates/octog-supervisor/src` does not.
    configured.split(['/', '\\']).any(|segment| segment == "..")
        || crate::contracts::evolution_core::covers_forbidden_core_path(configured)
}

/// Makes a path absolute against the current directory when it is relative.
fn absolute(path: &Path) -> Result<PathBuf, ConfigError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .map_err(|_| ConfigError::InvalidEvolutionConfig {
            field: "data_dir",
            reason: "cannot resolve a relative data directory",
        })
}

/// Removes `.` components and resolves `..` lexically, without touching the file system.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Whether `root` or any ancestor up to the file-system root carries a `.git` entry, which
/// means the directory lies inside a Git work tree.
fn inside_git_work_tree(root: &Path) -> bool {
    let mut current = Some(root);
    while let Some(directory) = current {
        if directory.join(".git").exists() {
            return true;
        }
        current = directory.parent();
    }
    false
}

fn agent_defaults_error(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::InvalidAgentDefaults { field, reason }
}

fn notification_policy_error(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::InvalidNotificationPolicy { field, reason }
}

fn notice_config_error(error: crate::contracts::notices::NoticeError) -> ConfigError {
    ConfigError::InvalidNotificationPolicy {
        field: error.field(),
        reason: error.reason(),
    }
}

fn evolution_error(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::InvalidEvolutionConfig { field, reason }
}

fn parse_minute_of_day(value: &str) -> Result<u32, ConfigError> {
    let mut parts = value.split(':');
    let hour = parse_two_digit_field(parts.next(), 0, 23)
        .ok_or_else(|| notification_policy_error("quiet_hours.time", "must be HH:MM"))?;
    let minute = parse_two_digit_field(parts.next(), 0, 59)
        .ok_or_else(|| notification_policy_error("quiet_hours.time", "must be HH:MM"))?;
    if parts.next().is_some() {
        return Err(notification_policy_error(
            "quiet_hours.time",
            "must be HH:MM",
        ));
    }
    Ok(hour * 60 + minute)
}

fn parse_two_digit_field(value: Option<&str>, minimum: u32, maximum: u32) -> Option<u32> {
    let value = value?;
    if value.len() != 2 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed = value.parse::<u32>().ok()?;
    (parsed >= minimum && parsed <= maximum).then_some(parsed)
}

fn parse_utc_offset(value: &str) -> Result<i32, ConfigError> {
    let (sign_digits, multiplier) = if let Some(rest) = value.strip_prefix('+') {
        (rest, 1)
    } else if let Some(rest) = value.strip_prefix('-') {
        (rest, -1)
    } else {
        return Err(notification_policy_error(
            "quiet_hours.utc_offset",
            "must be +HH:MM or -HH:MM",
        ));
    };
    let mut parts = sign_digits.split(':');
    let hour = parse_two_digit_field(parts.next(), 0, 14).ok_or_else(|| {
        notification_policy_error("quiet_hours.utc_offset", "must be +HH:MM or -HH:MM")
    })?;
    let minute = parse_two_digit_field(parts.next(), 0, 59).ok_or_else(|| {
        notification_policy_error("quiet_hours.utc_offset", "must be +HH:MM or -HH:MM")
    })?;
    if parts.next().is_some() {
        return Err(notification_policy_error(
            "quiet_hours.utc_offset",
            "must be +HH:MM or -HH:MM",
        ));
    }
    let minutes = hour * 60 + minute;
    if minutes > 14 * 60 {
        return Err(notification_policy_error(
            "quiet_hours.utc_offset",
            "must be within 14 hours",
        ));
    }
    Ok(multiplier * minutes as i32)
}

struct LoadedSettingsFile {
    signal_sources: Vec<SignalSourceSettings>,
    notification_policy: NotificationPolicyConfig,
    evolution: Option<EvolutionSettings>,
    workspace_plugin_paths: Vec<PathBuf>,
    agent_dir: Option<PathBuf>,
    standing_authorization: Option<ValidatedStandingAuthorization>,
    child_provider_bindings: Vec<ChildProviderBinding>,
    mcp_servers: Vec<McpServerSettings>,
}

/// Resolves a host variable for the production settings loader.
fn host_variable(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn settings_from_file(path: Option<&OsStr>) -> Result<LoadedSettingsFile, ConfigError> {
    let Some(path) = path else {
        return Ok(LoadedSettingsFile {
            signal_sources: Vec::new(),
            notification_policy: NotificationPolicyConfig::default(),
            evolution: None,
            workspace_plugin_paths: Vec::new(),
            agent_dir: None,
            standing_authorization: None,
            child_provider_bindings: Vec::new(),
            mcp_servers: Vec::new(),
        });
    };
    let bytes = std::fs::read(path).map_err(|_| ConfigError::InvalidSignalSourceFile {
        reason: "file cannot be read",
    })?;
    let input = String::from_utf8(bytes).map_err(|_| ConfigError::InvalidSignalSourceFile {
        reason: "file must be UTF-8",
    })?;
    let settings = parse_settings(&input)?;
    let sources = settings
        .signal_sources
        .iter()
        .map(signal_source_settings)
        .collect::<Result<Vec<_>, _>>()?;
    validate_unique_sources(&sources)?;
    let evolution = evolution_settings(settings.evolution.clone())?;
    let workspace_plugin_paths = agent_defaults_from_settings(settings.agent_defaults.clone())?;
    let agent_dir = agent_dir_from_settings(settings.agent_defaults.clone())?;
    let standing_authorization =
        standing_authorization_from_settings(settings.agent_defaults.clone())?;
    let child_provider_bindings =
        child_provider_bindings_from_settings(settings.agent_defaults, host_variable)?;
    let notification_policy = notification_policy_settings(settings.notification_policy)?;
    let mcp_servers = mcp_servers_from_settings(settings.mcp)?;
    Ok(LoadedSettingsFile {
        signal_sources: sources,
        notification_policy,
        evolution,
        workspace_plugin_paths,
        agent_dir,
        standing_authorization,
        child_provider_bindings,
        mcp_servers,
    })
}

pub(super) fn agent_defaults_from_yaml_file(
    path: Option<&OsStr>,
) -> Result<Vec<PathBuf>, ConfigError> {
    Ok(settings_from_file(path)?.workspace_plugin_paths)
}

fn validated_id(value: &str) -> Result<SignalSourceId, ConfigError> {
    SignalSourceId::new(value)
        .map_err(|_| source_error("<invalid>", "id", "must match [a-z0-9_-]{1,64}"))
}

fn validate_unique_sources(sources: &[SignalSourceSettings]) -> Result<(), ConfigError> {
    let mut ids = BTreeSet::new();
    for source in sources {
        if !ids.insert(source.id.as_str()) {
            return Err(source_error(
                source.id.as_str(),
                "id",
                "duplicate source id",
            ));
        }
    }
    Ok(())
}

fn source_error(id: &str, field: &str, reason: &str) -> ConfigError {
    ConfigError::InvalidSignalSource {
        id: id.to_string(),
        field: field.to_string(),
        reason: reason.to_string(),
    }
}

/// Parses service settings with the environment injected for deterministic tests.
pub fn service_config_from_values(
    bind: Option<&str>,
    shutdown_timeout_ms: Option<&str>,
) -> Result<ServiceConfig, ConfigError> {
    let bind = match bind.map(str::trim).filter(|value| !value.is_empty()) {
        None => ServiceConfig::default().bind(),
        Some(value) => value
            .parse()
            .map_err(|_| ConfigError::InvalidServiceConfig {
                reason: format!("{ENV_SERVICE_BIND} is not a valid socket address"),
            })?,
    };
    let timeout = match shutdown_timeout_ms
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => ServiceConfig::default().shutdown_timeout(),
        Some(value) => {
            let millis: u64 = value
                .parse()
                .map_err(|_| ConfigError::InvalidServiceConfig {
                    reason: format!(
                        "{ENV_SERVICE_SHUTDOWN_TIMEOUT_MS} is not a non-negative integer"
                    ),
                })?;
            Duration::from_millis(millis)
        }
    };
    ServiceConfig::new(bind, timeout)
}

/// [`Config::from_env`]'s engine section with the environment injected, so the rules above can be
/// tested without mutating the process environment.
///
/// `None`, an empty value and a whitespace-only value all mean "not configured": routing falls
/// back to [`EngineRouting::default`], and a fallback Track stays disabled. A value that is present
/// but malformed is an error instead of a silent default, because a typo in an engine id would
/// otherwise only surface when a Session is created.
pub fn engine_config_from_values(
    chat: Option<&str>,
    task: Option<&str>,
    fallback_chat: Option<&str>,
    fallback_task: Option<&str>,
) -> Result<(EngineRouting, FallbackPolicy), ConfigError> {
    let defaults = EngineRouting::default();
    let chat = parse_engine_id(ENV_ENGINE_CHAT, chat)?;
    let task = parse_engine_id(ENV_ENGINE_TASK, task)?;
    let routing = EngineRouting::new(
        chat.unwrap_or_else(|| defaults.chat().to_string()),
        task.unwrap_or_else(|| defaults.task().to_string()),
    );
    let fallback = FallbackPolicy::new(
        parse_engine_id(ENV_ENGINE_FALLBACK_CHAT, fallback_chat)?,
        parse_engine_id(ENV_ENGINE_FALLBACK_TASK, fallback_task)?,
    );
    Ok((routing, fallback))
}

/// [`Config::from_env`]'s model-provider section with the environment injected.
///
/// Both the endpoint and the model must be present: an endpoint without a model (or the reverse)
/// is a half-configured provider that could only fail later, so it is rejected here instead of
/// registering an engine that cannot serve a single turn.
pub fn llm_engine_from_values(
    base_url: Option<&str>,
    model: Option<&str>,
    api_key_env: Option<&str>,
    provider: Option<&str>,
) -> Result<Option<LlmSettings>, ConfigError> {
    let base_url = base_url.map(str::trim).filter(|value| !value.is_empty());
    let model = model.map(str::trim).filter(|value| !value.is_empty());

    let configured = match (base_url, model) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(ConfigError::IncompleteLlmConfig {
                missing: ENV_LLM_MODEL,
            });
        }
        (None, Some(_)) => {
            return Err(ConfigError::IncompleteLlmConfig {
                missing: ENV_LLM_BASE_URL,
            });
        }
        (Some(base_url), Some(model)) => (base_url, model),
    };

    let provider = match provider.map(str::trim).filter(|value| !value.is_empty()) {
        None | Some("openai") => "openai",
        Some("openai-compatible") => "openai-compatible",
        Some(other) => {
            return Err(ConfigError::InvalidLlmProvider {
                value: other.to_string(),
            });
        }
    };

    Ok(Some(LlmSettings {
        base_url: configured.0.to_string(),
        model: configured.1.to_string(),
        api_key_env: api_key_env
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        provider: provider.to_string(),
    }))
}

/// Validates one optional engine id.
///
/// Returns `Ok(None)` when the value is absent or empty, and a [`ConfigError`] when it is present
/// but not `<acp|llm>:<name>`.
fn parse_engine_id(env: &'static str, value: Option<&str>) -> Result<Option<String>, ConfigError> {
    let Some(raw) = value.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    if EngineKind::from_id(raw).is_none() {
        return Err(ConfigError::InvalidEngineId {
            env,
            value: raw.to_string(),
        });
    }
    Ok(Some(raw.to_string()))
}

/// Default data directory: `~/.octog/workspace`.
///
/// Note that `workspace/` inside the repository is only a local development placeholder and is
/// **not** the production default.
pub fn default_data_dir() -> Result<PathBuf, ConfigError> {
    default_data_dir_from(
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("USERPROFILE").as_deref(),
    )
}

/// [`default_data_dir`] with the environment injected, so the platform rules can be tested.
///
/// The order differs per platform, and so does what counts as absolute:
///
/// - Windows: `USERPROFILE` first. Git Bash exports `HOME=/c/Users/<name>`, which on Windows is
///   *not* an absolute path (no drive), so `HOME/.octog/workspace` would resolve against the
///   current drive instead of the user's profile.
/// - POSIX: `HOME` first; `USERPROFILE` is only a compatibility fallback for environments that
///   borrow the Windows variable.
///
/// A candidate that is present but not absolute is skipped rather than silently joined, so a
/// wrong `HOME` never turns the data directory into a path relative to the working directory.
pub fn default_data_dir_from(
    home: Option<&OsStr>,
    userprofile: Option<&OsStr>,
) -> Result<PathBuf, ConfigError> {
    default_octog_home(home, userprofile).map(|home| home.join("workspace"))
}

/// User plugins share the platform-specific home lookup, independent of the service data dir.
pub(super) fn user_plugin_dir() -> Option<PathBuf> {
    std::env::var_os("OCTOG_HOME")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            default_octog_home(
                std::env::var_os("HOME").as_deref(),
                std::env::var_os("USERPROFILE").as_deref(),
            )
            .ok()
        })
        .map(|home| home.join("plugins"))
}

fn default_octog_home(
    home: Option<&OsStr>,
    userprofile: Option<&OsStr>,
) -> Result<PathBuf, ConfigError> {
    let candidates: [(&'static str, Option<&OsStr>); 2] = if cfg!(windows) {
        [("USERPROFILE", userprofile), ("HOME", home)]
    } else {
        [("HOME", home), ("USERPROFILE", userprofile)]
    };

    let mut rejected: Option<(&'static str, String)> = None;
    for (env, value) in candidates {
        let Some(value) = value.filter(|value| !value.is_empty()) else {
            continue;
        };
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return Ok(path.join(".octog"));
        }
        rejected.get_or_insert((env, path.to_string_lossy().into_owned()));
    }

    match rejected {
        Some((env, path)) => Err(ConfigError::RelativeHome { env, path }),
        None => Err(ConfigError::NoHome),
    }
}

/// Configuration loading errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// The settings file is not the accepted strict YAML configuration document. `path` names
    /// the field or the parser position; values are never included.
    #[error("invalid configuration format at {path}: {reason}")]
    InvalidConfigFormat {
        /// Field path, or the line/column of a syntax error.
        path: String,
        /// Non-sensitive failure category.
        reason: &'static str,
    },
    /// An `mcp.servers` entry is invalid and must stop startup before any process starts.
    #[error("invalid mcp server configuration: {field}: {reason}")]
    InvalidMcpServer {
        /// Field or table defect.
        field: &'static str,
        /// Non-sensitive validation reason.
        reason: &'static str,
    },
    /// The `agent_defaults` mapping violates RFC 0006 §2.6 item 3 and must stop startup.
    #[error("invalid agent defaults configuration: {field}: {reason}")]
    InvalidAgentDefaults {
        /// Field or table defect.
        field: &'static str,
        /// Non-sensitive validation reason.
        reason: &'static str,
    },
    /// The configured signal source file cannot be loaded. The path is deliberately omitted.
    #[error("invalid signal source configuration file: {reason}")]
    InvalidSignalSourceFile {
        /// Non-sensitive loading failure.
        reason: &'static str,
    },
    /// A signal source mapping violates the strict RFC 0229 schema. Values are never included.
    #[error("invalid signal source {id}: {field}: {reason}")]
    InvalidSignalSource {
        /// Validated identifier, or a fixed placeholder for a missing/invalid identifier.
        id: String,
        /// Field or table defect.
        field: String,
        /// Non-sensitive validation reason.
        reason: String,
    },
    /// The quiet-gate mapping violates RFC 0246 and must stop startup before any watcher runs.
    #[error("invalid quiet gate configuration: {field}: {reason}")]
    InvalidNotificationPolicy {
        /// Field or table defect.
        field: &'static str,
        /// Non-sensitive validation reason.
        reason: &'static str,
    },
    /// Neither `HOME` nor `USERPROFILE` is set.
    #[error("cannot determine home directory: neither HOME nor USERPROFILE is set")]
    NoHome,
    /// A home variable is set but does not denote an absolute path.
    #[error("home directory from {env} is not an absolute path: {path}")]
    RelativeHome {
        /// Name of the environment variable that was rejected.
        env: &'static str,
        /// The rejected value, for the operator to recognise.
        path: String,
    },
    /// An engine id does not follow `<acp|llm>:<name>`.
    #[error("{env} does not hold a valid engine id: {value}")]
    InvalidEngineId {
        /// Name of the environment variable that was rejected.
        env: &'static str,
        /// The rejected value, for the operator to recognise.
        value: String,
    },
    /// The model-provider endpoint and model were not given together.
    #[error("model-provider configuration is incomplete: {missing} is not set")]
    IncompleteLlmConfig {
        /// The environment variable that is missing.
        missing: &'static str,
    },
    /// `OCTOG_LLM_PROVIDER` holds an unknown dialect.
    #[error("OCTOG_LLM_PROVIDER must be `openai` or `openai-compatible`, found {value}")]
    InvalidLlmProvider {
        /// The rejected value.
        value: String,
    },
    /// Service lifecycle configuration is invalid.
    #[error("invalid service configuration: {reason}")]
    InvalidServiceConfig {
        /// Why the configuration was rejected.
        reason: String,
    },
    /// The `evolution` mapping violates RFC 0268 section 6 and must stop startup.
    #[error("invalid evolution configuration: {field}: {reason}")]
    InvalidEvolutionConfig {
        /// Field or table defect. Values are never included.
        field: &'static str,
        /// Non-sensitive validation reason.
        reason: &'static str,
    },
}
/// LlmSettings needs an engine id without depending on the kernel type's full API.
impl LlmSettings {
    fn engine_id(&self, name: &str) -> String {
        format!(
            "{}:{name}",
            crate::kernel::routing::llm_engine_id(&self.provider)
        )
    }
}

/// Provider names become part of an engine id, so they cannot be empty.
fn provider_name_or_default(name: &str) -> &str {
    if name.trim().is_empty() { "chat" } else { name }
}

/// Applies provider-derived defaults without rewriting explicitly configured Track ids.
fn apply_llm_defaults(
    mut routing: EngineRouting,
    chat: Option<String>,
    task: Option<String>,
) -> EngineRouting {
    if let Some(chat) = chat {
        routing = EngineRouting::new(chat, routing.task().to_string());
    }
    if let Some(task) = task {
        routing = EngineRouting::new(routing.chat().to_string(), task);
    }
    routing
}

#[cfg(test)]
mod yaml_config_tests {
    use super::*;

    const MCP_YAML: &str = "mcp:\n  servers:\n    - name: docs\n      command: node\n      args:\n        - docs.mjs\n      env:\n        DOCS_ROOT: /docs\n    - name: lint\n      command: lint-mcp\n";

    /// T8-01 (octog/octog#173): `mcp.servers` parses into plain settings in file order;
    /// the default is empty; TOML notation and unknown fields are refused.
    #[test]
    fn parses_mcp_servers_and_defaults_to_empty() {
        let servers = mcp_servers_from_yaml(MCP_YAML).expect("servers");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name(), "docs");
        assert_eq!(servers[0].command(), "node");
        assert_eq!(servers[0].args(), ["docs.mjs"]);
        assert_eq!(servers[0].env()["DOCS_ROOT"], "/docs");
        assert_eq!(servers[1].args(), Vec::<String>::new());
        assert!(mcp_servers_from_yaml("").expect("empty").is_empty());
        assert!(
            mcp_servers_from_yaml("mcp:\n  servers: []\n")
                .expect("empty list")
                .is_empty()
        );
        for invalid in [
            "[[mcp.servers]]\nname = \"docs\"\ncommand = \"node\"\n",
            "mcp:\n  servers:\n    - name: docs\n      command: node\n      unexpected: true\n",
            "mcp:\n  unknown: true\n",
        ] {
            assert!(mcp_servers_from_yaml(invalid).is_err(), "{invalid}");
        }
    }

    /// T8-01: empty names / commands, reserved names and duplicates are refused at parse time,
    /// before any process starts.
    #[test]
    fn refuses_empty_reserved_and_duplicate_mcp_servers() {
        for (yaml, field) in [
            (
                "mcp:\n  servers:\n    - name: \"\"\n      command: node\n",
                "mcp.servers.name",
            ),
            (
                "mcp:\n  servers:\n    - name: docs\n      command: \"   \"\n",
                "mcp.servers.command",
            ),
            (
                "mcp:\n  servers:\n    - name: brain\n      command: node\n",
                "mcp.servers.name",
            ),
            (
                "mcp:\n  servers:\n    - name: octog\n      command: node\n",
                "mcp.servers.name",
            ),
            (
                "mcp:\n  servers:\n    - name: sys\n      command: node\n",
                "mcp.servers.name",
            ),
            (
                "mcp:\n  servers:\n    - name: bad__name\n      command: node\n",
                "mcp.servers.name",
            ),
            (
                "mcp:\n  servers:\n    - name: \u{5DE5}\u{5177}\n      command: node\n",
                "mcp.servers.name",
            ),
        ] {
            match mcp_servers_from_yaml(yaml) {
                Err(ConfigError::InvalidMcpServer { field: actual, .. }) => {
                    assert_eq!(actual, field)
                }
                other => panic!("expected InvalidMcpServer for {yaml:?}, got {other:?}"),
            }
        }
        let too_long = format!(
            "mcp:\n  servers:\n    - name: {}\n      command: node\n",
            "a".repeat(65)
        );
        assert!(matches!(
            mcp_servers_from_yaml(&too_long),
            Err(ConfigError::InvalidMcpServer {
                field: "mcp.servers.name",
                ..
            })
        ));
        let duplicate = "mcp:\n  servers:\n    - name: docs\n      command: a\n    - name: docs\n      command: b\n";
        assert!(matches!(
            mcp_servers_from_yaml(duplicate),
            Err(ConfigError::InvalidMcpServer {
                field: "mcp.servers.name",
                ..
            })
        ));
    }

    #[test]
    fn parses_the_unified_yaml_surfaces() {
        let input = "signal_sources:\n  - id: docs\n    kind: feed\n    feed_url: https://example.com/feed.json\n    urgency: urgent\nnotification_policy:\n  threshold: 61\nagent_defaults:\n  agent_dir: /agents\n  workspace_plugin_paths:\n    - ws/a\n  standing_authorization_purpose: review\n  standing_authorization_tools:\n    - sys_read_inbox\n  standing_authorization_ttl_secs: 3600\n";
        let sources = signal_sources_from_yaml(input).expect("sources");
        assert_eq!(sources[0].urgency(), Urgency::Urgent);
        let policy = notification_policy_from_yaml(input).expect("policy");
        assert_eq!(policy.threshold, 61);
        assert_eq!(
            agent_defaults_from_yaml(input).expect("paths"),
            vec![PathBuf::from("ws/a")]
        );
        assert_eq!(
            agent_dir_from_yaml(input).expect("dir"),
            Some(PathBuf::from("/agents"))
        );
        let authorization = standing_authorization_from_yaml(input)
            .expect("authorization")
            .expect("grant");
        assert_eq!(authorization.ttl_secs, 3600);
    }

    #[test]
    fn standing_authorization_requires_a_complete_grant_and_a_known_purpose() {
        let grant = |purpose: &str, tools: &str, ttl: u64| {
            format!(
                "agent_defaults:\n  standing_authorization_purpose: '{purpose}'\n  standing_authorization_tools: {tools}\n  standing_authorization_ttl_secs: {ttl}\n"
            )
        };
        let tools = "[sys_read_inbox]";
        for purpose in ["implement", "review", "explore", "search"] {
            let yaml = grant(purpose, tools, 60);
            let settings = standing_authorization_from_yaml(&yaml).unwrap().unwrap();
            assert_eq!(settings.purpose, purpose);
            let config = Config::new("unused")
                .with_signal_sources_yaml(&yaml)
                .unwrap();
            assert_eq!(config.standing_authorization(), Some(&settings));
            let validated = config.validated_standing_authorization().unwrap();
            assert_eq!(validated.purpose.as_str(), purpose);
        }
        for (yaml, field) in [
            (
                grant("PRIVATE_PURPOSE", tools, 60),
                "standing_authorization_purpose",
            ),
            (grant("", tools, 60), "standing_authorization_purpose"),
            (
                grant(" review", tools, 60),
                "standing_authorization_purpose",
            ),
            (grant("review", "[]", 60), "standing_authorization_tools"),
            (grant("review", tools, 0), "standing_authorization_ttl_secs"),
            (
                "agent_defaults:\n  standing_authorization_purpose: review\n".into(),
                "standing_authorization",
            ),
        ] {
            assert!(
                matches!(
                    standing_authorization_from_yaml(&yaml),
                    Err(ConfigError::InvalidAgentDefaults { field: actual, .. }) if actual == field
                ),
                "{field}"
            );
        }
    }

    #[test]
    fn missing_grant_is_optional_but_explicit_null_fields_are_invalid() {
        assert_eq!(
            standing_authorization_from_yaml("agent_defaults: {}\n").unwrap(),
            None
        );
        for field in [
            "standing_authorization_purpose",
            "standing_authorization_tools",
            "standing_authorization_ttl_secs",
        ] {
            for value in ["", "null", "~"] {
                let yaml = format!("agent_defaults:\n  {field}: {value}\n");
                assert!(
                    matches!(
                        standing_authorization_from_yaml(&yaml),
                        Err(ConfigError::InvalidAgentDefaults { field: actual, .. }) if actual == field
                    ),
                    "{field} = {value:?}"
                );
            }
        }
        let invalid_tag = "agent_defaults:\n  standing_authorization_purpose: !!null review\n  standing_authorization_tools: [sys_read_inbox]\n  standing_authorization_ttl_secs: 60\n";
        assert!(standing_authorization_from_yaml(invalid_tag).is_err());
    }

    /// E-15 at unit level: the error names the field and category only.
    fn assert_invalid(
        result: Result<Vec<ChildProviderBinding>, ConfigError>,
        field: &str,
        reason: &str,
        secrets: &[&str],
    ) {
        let error = result.expect_err(field);
        let text = error.to_string();
        assert!(
            matches!(
                &error,
                ConfigError::InvalidAgentDefaults { field: actual, reason: actual_reason }
                    if *actual == field && *actual_reason == reason
            ),
            "{text}"
        );
        for secret in secrets {
            assert!(!text.contains(secret), "{text} must not contain {secret:?}");
        }
    }

    fn provider_yaml(key: &str, url: &str) -> String {
        format!(
            "agent_defaults:\n  worker_provider_codex_api_key_env: {key}\n  worker_provider_codex_base_url_env: {url}\n"
        )
    }

    fn provider_lookup(name: &str) -> Option<String> {
        match name {
            "OCTOG_PROVIDER_CODEX_KEY" => Some("sk-SECRET-KEY-VALUE".to_string()),
            "OCTOG_PROVIDER_CODEX_URL" => Some("https://SECRET-HOST.example/v1".to_string()),
            "OCTOG_PROVIDER_EMPTY" => Some("   ".to_string()),
            "OCTOG_PROVIDER_CONTROL" => Some("sk-SECRET-KEY-VALUE\n".to_string()),
            _ => None,
        }
    }

    #[test]
    fn provider_binding_is_undeclared_by_default_and_resolves_both_presets() {
        let lookup: fn(&str) -> Option<String> = provider_lookup;
        assert!(
            child_provider_bindings_from_yaml("agent_defaults: {}\n", lookup)
                .unwrap()
                .is_empty()
        );
        assert!(
            child_provider_bindings_from_yaml("signal_sources: []\n", lookup)
                .unwrap()
                .is_empty()
        );
        // An explicitly null field is a declared-but-empty binding, never "undeclared"
        // (presence-tracked like the standing-authorization grant; #156 v2 fail-closed).
        for null in ["null", "~", ""] {
            let yaml = format!(
                "agent_defaults:\n  worker_provider_codex_api_key_env: {null}\n  worker_provider_codex_base_url_env: OCTOG_PROVIDER_CODEX_URL\n"
            );
            assert_invalid(
                child_provider_bindings_from_yaml(&yaml, lookup),
                "worker_provider_codex_api_key_env",
                "must have a value",
                &[],
            );
        }
        let yaml = provider_yaml("OCTOG_PROVIDER_CODEX_KEY", "OCTOG_PROVIDER_CODEX_URL");
        let bindings = child_provider_bindings_from_yaml(&yaml, lookup).unwrap();
        assert_eq!(
            bindings,
            vec![ChildProviderBinding {
                engine_id: "acp:codex",
                key_target: "OPENAI_API_KEY",
                key_host_name: "OCTOG_PROVIDER_CODEX_KEY".to_string(),
                url_target: "OPENAI_BASE_URL",
                url_host_name: "OCTOG_PROVIDER_CODEX_URL".to_string(),
            }]
        );
        let yaml = "agent_defaults:\n  worker_provider_claude_code_api_key_env: OCTOG_PROVIDER_CODEX_KEY\n  worker_provider_claude_code_base_url_env: OCTOG_PROVIDER_CODEX_URL\n";
        let bindings = child_provider_bindings_from_yaml(yaml, lookup).unwrap();
        assert_eq!(bindings[0].engine_id, "acp:claude-code");
        assert_eq!(bindings[0].key_target, "ANTHROPIC_API_KEY");
        assert_eq!(bindings[0].url_target, "ANTHROPIC_BASE_URL");
        // The Config surface exposes the same bindings without any resolved value.
        let config = Config::new("unused");
        assert!(config.child_provider_bindings().is_empty());
    }

    #[test]
    fn provider_binding_rejects_every_non_namespaced_or_unresolvable_name() {
        let lookup: fn(&str) -> Option<String> = provider_lookup;
        let valid_url = "OCTOG_PROVIDER_CODEX_URL";
        // E-13: names outside the OCTOG_PROVIDER_* namespace are refused.
        for name in [
            "AWS_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            "OCTOG_PROVIDER_",
            "octog_provider_key",
            "OCTOG_PROVIDER_KEY-VALUE",
        ] {
            let yaml = provider_yaml(name, valid_url);
            assert_invalid(
                child_provider_bindings_from_yaml(&yaml, lookup),
                "worker_provider_codex_api_key_env",
                "must name an OCTOG_PROVIDER_* host variable",
                &[],
            );
        }
        let yaml = provider_yaml("OCTOG_PROVIDER_CODEX_KEY", "OCTOG_PROVIDER_URL");
        assert_invalid(
            child_provider_bindings_from_yaml(&yaml, lookup),
            "worker_provider_codex_base_url_env",
            "references a host variable that is unset or empty",
            &[],
        );
        // E-13: an explicitly empty declaration is refused, not treated as undeclared.
        let yaml = provider_yaml("''", valid_url);
        assert_invalid(
            child_provider_bindings_from_yaml(&yaml, lookup),
            "worker_provider_codex_api_key_env",
            "must name an OCTOG_PROVIDER_* host variable",
            &[],
        );
        // E-03: a declared name that is unset or empty on the host is refused.
        for (key, url, field) in [
            (
                "OCTOG_PROVIDER_UNSET",
                valid_url,
                "worker_provider_codex_api_key_env",
            ),
            (
                "OCTOG_PROVIDER_EMPTY",
                valid_url,
                "worker_provider_codex_api_key_env",
            ),
            (
                "OCTOG_PROVIDER_CONTROL",
                valid_url,
                "worker_provider_codex_api_key_env",
            ),
            (
                "OCTOG_PROVIDER_CODEX_KEY",
                "OCTOG_PROVIDER_UNSET",
                "worker_provider_codex_base_url_env",
            ),
            (
                "OCTOG_PROVIDER_CODEX_KEY",
                "OCTOG_PROVIDER_EMPTY",
                "worker_provider_codex_base_url_env",
            ),
        ] {
            let yaml = provider_yaml(key, url);
            // The key gate and the URL gate have different categories for an unset
            // variable: only the key gate also covers control characters.
            let expected = if field.ends_with("_api_key_env") {
                "references a host variable that is unset, empty or carries a control character"
            } else {
                "references a host variable that is unset or empty"
            };
            assert_invalid(
                child_provider_bindings_from_yaml(&yaml, lookup),
                field,
                expected,
                &[],
            );
        }
    }

    #[test]
    fn provider_binding_requires_the_pair() {
        let lookup: fn(&str) -> Option<String> = provider_lookup;
        for (yaml, field) in [
            (
                "agent_defaults:\n  worker_provider_codex_api_key_env: OCTOG_PROVIDER_CODEX_KEY\n",
                "worker_provider_codex_api_key_env",
            ),
            (
                "agent_defaults:\n  worker_provider_codex_base_url_env: OCTOG_PROVIDER_CODEX_URL\n",
                "worker_provider_codex_base_url_env",
            ),
            (
                "agent_defaults:\n  worker_provider_claude_code_api_key_env: OCTOG_PROVIDER_CODEX_KEY\n",
                "worker_provider_claude_code_api_key_env",
            ),
            (
                "agent_defaults:\n  worker_provider_claude_code_base_url_env: OCTOG_PROVIDER_CODEX_URL\n",
                "worker_provider_claude_code_base_url_env",
            ),
        ] {
            assert_invalid(
                child_provider_bindings_from_yaml(yaml, lookup),
                field,
                "must be declared together with its paired provider_env field",
                &[],
            );
        }
    }

    #[test]
    fn provider_binding_validates_the_resolved_url_and_drops_it() {
        let key = "OCTOG_PROVIDER_CODEX_KEY";
        // E-14: literal loopback over http and any https host are accepted.
        for url in [
            "http://127.0.0.1:3425/v1",
            "http://localhost:3425/v1",
            "http://[::1]:3425/v1",
            "http://[::1]/v1",
            "https://example.com/v1",
        ] {
            let yaml = provider_yaml(key, "OCTOG_PROVIDER_URL");
            let lookup = |name: &str| match name {
                "OCTOG_PROVIDER_URL" => Some(url.to_string()),
                other => provider_lookup(other),
            };
            let bindings = child_provider_bindings_from_yaml(&yaml, lookup).unwrap();
            assert_eq!(bindings[0].url_host_name, "OCTOG_PROVIDER_URL");
            let debug = format!("{bindings:?}");
            assert!(!debug.contains(url), "{debug} must not carry the URL");
        }
        // E-03 / E-15: every refused URL shape names the field and category only.
        for (url, reason) in [
            (
                "api.example.com/v1",
                "must be an absolute http(s) URL with a host",
            ),
            (
                "file:///tmp/x",
                "must be an absolute http(s) URL with a host",
            ),
            ("https://", "must be an absolute http(s) URL with a host"),
            ("https://user:pw@127.0.0.1/v1", "must not carry userinfo"),
            (
                "https://SECRET-HOST.example/v1?api_key=SECRET-QUERY",
                "must not carry a query or fragment",
            ),
            (
                "https://SECRET-HOST.example/v1#SECRET-FRAGMENT",
                "must not carry a query or fragment",
            ),
            (
                "http://SECRET-HOST.example/v1",
                "must be https unless the host is a literal loopback",
            ),
            (
                "http://localhost.example.com/v1",
                "must be https unless the host is a literal loopback",
            ),
            ("http://[::1].example.com/v1", "must carry a valid host"),
            (
                "http://[2001:db8::1]/v1",
                "must be https unless the host is a literal loopback",
            ),
            ("http://localhost:99999/v1", "must carry a valid port"),
            // Every loopback spelling is loopback, not only three literals.
            ("http://127.0.0.2:3425/v1", "ACCEPT"),
            (
                "http://127.1:3425/v1",
                "must be https unless the host is a literal loopback",
            ),
            ("http://[0:0:0:0:0:0:0:1]:3425/v1", "ACCEPT"),
            // Unspecified and non-loopback-local are not loopback.
            (
                "http://0.0.0.0:8080/v1",
                "must be https unless the host is a literal loopback",
            ),
            (
                "http://[::]:8080/v1",
                "must be https unless the host is a literal loopback",
            ),
            // Malformed authorities from the web-ai review of PR #157.
            ("https://[not-ipv6]/v1", "must carry a valid host"),
            (
                "https://exa mple.com/v1",
                "must not carry control characters, quotes, backslashes or spaces",
            ),
            ("http://127.0.0.1:99999]x/v1", "must carry a valid host"),
            ("https://a]b.example/v1", "must carry a valid host"),
            ("https://[::1]evil/v1", "must carry a valid host"),
            ("https://example.com:80:80/v1", "must carry a valid port"),
            // TOML-string boundaries must never be reachable from a URL.
            (
                "https://example.com/v1\"broken",
                "must not carry control characters, quotes, backslashes or spaces",
            ),
            (
                "https://example.com/\\v1",
                "must not carry control characters, quotes, backslashes or spaces",
            ),
            (
                "https://example.com:not-a-port/v1",
                "must carry a valid port",
            ),
            ("https://[::1]:/v1", "must carry a valid port"),
        ] {
            let yaml = provider_yaml(key, "OCTOG_PROVIDER_URL");
            let lookup = |name: &str| match name {
                "OCTOG_PROVIDER_URL" => Some(url.to_string()),
                other => provider_lookup(other),
            };
            if reason == "ACCEPT" {
                assert!(
                    child_provider_bindings_from_yaml(&yaml, lookup).is_ok(),
                    "{url} must be accepted"
                );
                continue;
            }
            assert_invalid(
                child_provider_bindings_from_yaml(&yaml, lookup),
                "worker_provider_codex_base_url_env",
                reason,
                &["SECRET"],
            );
        }
        // The key value never reaches the error text either.
        let yaml = provider_yaml("https://SECRET-HOST.example/v1", "OCTOG_PROVIDER_CODEX_URL");
        assert_invalid(
            child_provider_bindings_from_yaml(&yaml, provider_lookup),
            "worker_provider_codex_api_key_env",
            "must name an OCTOG_PROVIDER_* host variable",
            &["sk-SECRET-KEY-VALUE", "SECRET-HOST"],
        );
    }

    #[test]
    fn provider_binding_validates_both_bridges_globally() {
        let lookup: fn(&str) -> Option<String> = provider_lookup;
        // A valid codex binding does not hide an invalid claude-code one.
        let yaml = "agent_defaults:\n  worker_provider_codex_api_key_env: OCTOG_PROVIDER_CODEX_KEY\n  worker_provider_codex_base_url_env: OCTOG_PROVIDER_CODEX_URL\n  worker_provider_claude_code_api_key_env: AWS_SECRET_ACCESS_KEY\n  worker_provider_claude_code_base_url_env: OCTOG_PROVIDER_CODEX_URL\n";
        assert_invalid(
            child_provider_bindings_from_yaml(yaml, lookup),
            "worker_provider_claude_code_api_key_env",
            "must name an OCTOG_PROVIDER_* host variable",
            &[],
        );
        // The Config surface refuses a binding whose host variables are not resolvable.
        let config = Config::new("unused")
            .with_child_provider_bindings_yaml(
                "agent_defaults:\n  worker_provider_codex_api_key_env: OCTOG_PROVIDER_HOST_UNSET\n  worker_provider_codex_base_url_env: OCTOG_PROVIDER_HOST_UNSET\n",
                |_| None,
            )
            .unwrap_err();
        assert!(matches!(
            config,
            ConfigError::InvalidAgentDefaults {
                field: "worker_provider_codex_api_key_env",
                reason: "references a host variable that is unset, empty or carries a control character"
            }
        ));
    }

    #[test]
    fn rejects_toml_and_unknown_yaml_fields() {
        for input in [
            "[notification_policy]\nthreshold = 61\n",
            "unknown: true\n",
            "notification_policy:\n  unknown: true\n",
            "signal_sources:\n  - id: docs\n    kind: feed\n    feed_url: https://example.com/feed.json\n    unexpected: true\n",
        ] {
            assert!(signal_sources_from_yaml(input).is_err(), "{input}");
            assert!(notification_policy_from_yaml(input).is_err(), "{input}");
        }
    }

    #[test]
    fn format_errors_name_the_field_but_never_the_value() {
        let unknown = signal_sources_from_yaml(
            "signal_sources:\n  - id: docs\n    kind: feed\n    feed_url: https://example.com/feed.json\n    PRIVATE_FIELD: 1\n",
        )
        .expect_err("unknown field")
        .to_string();
        assert!(unknown.contains("signal_sources[0]"), "{unknown}");
        assert!(unknown.contains("unknown field"), "{unknown}");
        assert!(!unknown.contains("PRIVATE_FIELD"), "{unknown}");

        let wrong_type =
            agent_defaults_from_yaml("agent_defaults:\n  workspace_plugin_paths: PRIVATE_PATH\n")
                .expect_err("wrong type")
                .to_string();
        assert!(
            wrong_type.contains("agent_defaults.workspace_plugin_paths"),
            "{wrong_type}"
        );
        assert!(wrong_type.contains("wrong type"), "{wrong_type}");
        assert!(!wrong_type.contains("PRIVATE_PATH"), "{wrong_type}");

        let missing = signal_sources_from_yaml("signal_sources:\n  - kind: feed\n")
            .expect_err("missing field")
            .to_string();
        assert!(missing.contains("signal_sources[0].id"), "{missing}");
        assert!(missing.contains("missing required field"), "{missing}");

        let syntax = signal_sources_from_yaml("signal_sources:\n  - id: [unclosed\n")
            .expect_err("syntax error")
            .to_string();
        assert!(syntax.contains("not a valid YAML document"), "{syntax}");
        assert!(syntax.contains("line 3 column 1"), "{syntax}");
        assert!(!syntax.contains("unclosed"), "{syntax}");
    }

    #[test]
    fn loads_all_surfaces_from_one_file() {
        let directory = tempfile::TempDir::new().expect("tempdir");
        let path = directory.path().join("settings.yaml");
        std::fs::write(
            &path,
            "signal_sources:\n  - id: docs\n    kind: feed\n    feed_url: https://example.com/feed.json\nnotification_policy:\n  threshold: 61\nagent_defaults:\n  workspace_plugin_paths:\n    - ws/a\n",
        )
        .expect("write settings");
        let loaded = settings_from_file(Some(path.as_os_str())).expect("load settings");
        assert_eq!(loaded.signal_sources.len(), 1);
        assert_eq!(loaded.notification_policy.threshold, 61);
        assert_eq!(loaded.workspace_plugin_paths, vec![PathBuf::from("ws/a")]);
    }
}
