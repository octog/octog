// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Declarative agent specification (RFC 0006 §1.1 F1): the value types.
//!
//! An agent directory (`config.yaml` + `agents/<name>/config.yaml` +
//! `skills/<slug>/SKILL.md`) compiles into an immutable [`AgentSpec`]. This module holds only
//! pure values; YAML is parsed in `adapters`, and the fail-closed validation rules live in
//! `kernel::agent_spec_validation`.
//!
//! Rejected semantics (RFC 0006 §1.1, §2.7) have **no type representation here**: `yolo`,
//! `permission_mode: auto`, `sandbox`, `os_env.type`, `terminals`, `spawn.config_path` and
//! function-typed policies can only be rejected as unknown keys.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use thiserror::Error;

/// The only `spec_version` this phase accepts.
pub const SPEC_VERSION: u32 = 1;

/// One dispatch purpose a `purpose_guard` policy admits (RFC 0006 §1.2 D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purpose {
    /// Make a repository change in the worker's own worktree.
    Implement,
    /// Judge an implementer's diff; read-only.
    Review,
    /// Read-only investigation returning a findings report.
    Explore,
    /// Read-only search; alias of [`Purpose::Explore`] in intent, kept distinct for the policy.
    Search,
}

impl Purpose {
    /// Stable wire name, identical to the upstream `args.purpose` vocabulary.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Implement => "implement",
            Self::Review => "review",
            Self::Explore => "explore",
            Self::Search => "search",
        }
    }

    /// Parses the wire name; anything else is `None`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "implement" => Some(Self::Implement),
            "review" => Some(Self::Review),
            "explore" => Some(Self::Explore),
            "search" => Some(Self::Search),
            _ => None,
        }
    }
}

/// The three octog named policies (RFC 0006 §2.7); upstream Python module paths are never IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyName {
    /// Force human approval for the catastrophic action set; `gate_pushes` is its only knob.
    BlastRadius,
    /// Cap dispatches per parent Attempt; counts every tool in `dispatch_tools`.
    SpawnBounds,
    /// Restrict dispatch purposes to `allowed_purposes`.
    PurposeGuard,
}

impl PolicyName {
    /// Every policy name, in stable order.
    pub const ALL: &'static [Self] = &[Self::BlastRadius, Self::PurposeGuard, Self::SpawnBounds];

    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlastRadius => "blast_radius",
            Self::SpawnBounds => "spawn_bounds",
            Self::PurposeGuard => "purpose_guard",
        }
    }

    /// Parses the wire name; anything else is `None`.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|name| name.as_str() == value)
    }
}

/// `guardrails.policies.<name>` after the RFC §2.7 rewrite: only the arguments survive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDeclaration {
    /// `blast_radius`.
    BlastRadius {
        /// Whether pushes need approval; the catastrophic set always does.
        gate_pushes: bool,
    },
    /// `spawn_bounds`.
    SpawnBounds {
        /// Maximum dispatches per parent Attempt.
        max_dispatches_per_turn: u32,
        /// Normalized tool names counted against the cap.
        dispatch_tools: Vec<String>,
    },
    /// `purpose_guard`.
    PurposeGuard {
        /// Purposes a dispatch may carry.
        allowed_purposes: Vec<Purpose>,
    },
}

impl PolicyDeclaration {
    /// The policy this declaration instantiates.
    pub fn name(&self) -> PolicyName {
        match self {
            Self::BlastRadius { .. } => PolicyName::BlastRadius,
            Self::SpawnBounds { .. } => PolicyName::SpawnBounds,
            Self::PurposeGuard { .. } => PolicyName::PurposeGuard,
        }
    }
}

/// `guardrails`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guardrails {
    /// Approval wait in seconds; `None` keeps the kernel default.
    pub ask_timeout: Option<u64>,
    /// Policies keyed by wire name; at most one per policy.
    pub policies: BTreeMap<PolicyName, PolicyDeclaration>,
}

impl Guardrails {
    /// No policies and the default approval timeout.
    pub fn empty() -> Self {
        Self {
            ask_timeout: None,
            policies: BTreeMap::new(),
        }
    }
}

/// `executor.config`: the only place external harness names may appear (RFC 0006 D1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutorConfig {
    /// External harness name or alias; resolved by the adapter, never used as an octog ID.
    pub harness: String,
}

/// `executor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executor {
    /// Runtime type; the adapter maps it (D1 alias whitelist).
    pub kind: String,
    /// Session-level default model override.
    pub model: Option<String>,
    /// Context window hint fed to the context budget.
    pub context_window: Option<u64>,
    /// Harness configuration.
    pub config: ExecutorConfig,
}

/// `os_env`: only `cwd` survives (RFC 0006 §1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsEnv {
    /// Working directory of the session, relative to the agent directory.
    pub cwd: String,
}

/// `tools`: sub-agents by directory name and MCP servers by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tools {
    /// Names under `agents/<name>/config.yaml`.
    pub agents: Vec<String>,
    /// MCP server names; resolution is out of scope for the declaration.
    pub mcp: Vec<McpToolServer>,
}

/// One `tools.mcp[]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolServer {
    /// Stable server name used in normalized tool names.
    pub name: String,
}

/// One declarative agent, root or peer (RFC 0006 §1.1 F1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSpec {
    /// Always [`SPEC_VERSION`].
    pub spec_version: u32,
    /// Agent name; for peers it must equal the `agents/<name>/` directory.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Whether `sys_session_create` is registered for this agent.
    pub spawn: bool,
    /// Executor declaration.
    pub executor: Executor,
    /// System prompt.
    pub prompt: String,
    /// Whether the agent runs asynchronously.
    pub asynchronous: bool,
    /// Whether the agent may be cancelled.
    pub cancellable: bool,
    /// Whether `sys_timer_set` is registered (P1 tool; the flag is accepted now).
    pub timers: bool,
    /// Working directory declaration.
    pub os_env: OsEnv,
    /// Tool surface.
    pub tools: Tools,
    /// Guardrails.
    pub guardrails: Guardrails,
}

/// Why a declarative agent directory was rejected.
///
/// Every variant carries the exact dotted path of the offending node so an operator can fix
/// the file without reading octog source. Messages never echo file contents beyond the key
/// or enum value that was rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AgentSpecError {
    /// A key that is not part of the schema (this is how rejected semantics surface).
    #[error("{path}: unknown field `{field}`")]
    UnknownField {
        /// Dotted path of the mapping that carries the field.
        path: String,
        /// The rejected key.
        field: String,
    },
    /// A value of the wrong YAML type or shape for its position.
    #[error("{path}: expected {expected}, found {found}")]
    TypeMismatch {
        /// Dotted path of the value.
        path: String,
        /// What the schema requires.
        expected: &'static str,
        /// What the document contained (kind only, never the value).
        found: &'static str,
    },
    /// An enum value outside the accepted set.
    #[error("{path}: unknown value `{value}` (expected one of {expected})")]
    UnknownValue {
        /// Dotted path of the value.
        path: String,
        /// The rejected value.
        value: String,
        /// The accepted values, comma-separated.
        expected: String,
    },
    /// A required key is absent.
    #[error("{path}: required field `{field}` is missing")]
    MissingField {
        /// Dotted path of the mapping.
        path: String,
        /// The missing key.
        field: String,
    },
    /// A `tools.agents` entry has no `agents/<name>/config.yaml`.
    #[error("tools.agents: `{agent}` has no agents/{agent}/config.yaml")]
    MissingAgent {
        /// The referenced agent name.
        agent: String,
    },
    /// A peer's `name` differs from its directory.
    #[error("agents.{agent}.name: `{found}` does not match the directory name")]
    AgentNameMismatch {
        /// Directory name.
        agent: String,
        /// Declared name.
        found: String,
    },
    /// The agent directory cannot be read.
    #[error("agent directory `{path}`: {reason}")]
    Directory {
        /// Directory as given by the caller.
        path: String,
        /// Sanitized reason.
        reason: String,
    },
}

/// A parsed but untyped document node: the shape-independent input every schema rule walks.
///
/// The Adapter produces this from YAML; `kernel::agent_spec_validation` is the only consumer.
/// Keeping it as plain data means the schema can be checked with one generic walk, and a test
/// can enumerate every mapping node in a reference document without a YAML crate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DocumentNode {
    /// A YAML `null` / `~`; kept distinct from an empty string so required strings reject it.
    Null,
    /// A mapping; keys are kept in document order.
    Mapping(Vec<(String, DocumentNode)>),
    /// A sequence.
    Sequence(Vec<DocumentNode>),
    /// A scalar rendered as a string; numeric/boolean typing is checked by the schema.
    Scalar(String),
}

impl DocumentNode {
    /// The mapping's value for `key`, or `None` when this is not a mapping or lacks `key`.
    pub fn get(&self, key: &str) -> Option<&DocumentNode> {
        match self {
            Self::Mapping(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// Mutable access to the mapping's value for `key`; `None` for non-mappings or a missing key.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut DocumentNode> {
        match self {
            Self::Mapping(entries) => entries
                .iter_mut()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The mapping's keys in document order, or an empty slice for non-mappings.
    pub fn keys(&self) -> Vec<&str> {
        match self {
            Self::Mapping(entries) => entries.iter().map(|(name, _)| name.as_str()).collect(),
            _ => Vec::new(),
        }
    }

    /// Every mapping node in the document with its dotted path, depth-first in document order.
    ///
    /// Used by the schema's coverage assertion: the deny-unknown walk must have visited every
    /// node this returns.
    pub fn mappings(&self) -> Vec<(String, &Self)> {
        let mut found = Vec::new();
        self.collect_mappings(String::new(), &mut found);
        found
    }

    fn collect_mappings<'a>(&'a self, path: String, found: &mut Vec<(String, &'a Self)>) {
        match self {
            Self::Mapping(_) => {
                found.push((path.clone(), self));
                if let Self::Mapping(entries) = self {
                    for (key, value) in entries {
                        let child = if path.is_empty() {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        value.collect_mappings(child, found);
                    }
                }
            }
            Self::Sequence(items) => {
                for (index, item) in items.iter().enumerate() {
                    item.collect_mappings(format!("{path}[{index}]"), found);
                }
            }
            Self::Scalar(_) | Self::Null => {}
        }
    }
}
