// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Registry of internal tool metadata (spec §6.4).
//!
//! A tool spec is the single source of truth for how a tool is described to a client and how
//! execution must be checked later. The registry stores metadata only: it does not execute tools,
//! issue tokens, filter an MCP listing, or replace the permission handler.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::contracts::models::Track;
use crate::contracts::permissions::PermissionLevel;
use crate::kernel::tool_name::valid_segment;

/// One entry of the frozen manifest the brain-tool mount serves (octog/octog#107 v1.2 §4, §5.2).
///
/// `input_schema` is a JSON Schema object the handler both serves on `tools/list` and validates
/// every `tools/call` against; the two never diverge because they are the same frozen value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrainToolSpec {
    /// Normalized tool name (`sys_*`); the bridge surfaces it as `mcp__<mount>__<name>`.
    pub name: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// Canonical JSON serialization of the tool's JSON Schema input schema.
    pub input_schema: serde_json::Value,
}

/// The seven `sys_*` tools the brain-tool mount may expose, in `tool_names::ALL` order.
///
/// `sys_os_shell` is deliberately absent: it is never mounted on a brain (T3 forbids exposing
/// a raw shell to the brain). Visibility is not authorization; every call is re-authorized
/// against the live policy at call time.
pub fn brain_tools() -> Vec<BrainToolSpec> {
    let text = |property: &str| {
        serde_json::json!({
            "type": "string",
            "description": property,
        })
    };
    vec![
        BrainToolSpec {
            name: "sys_cancel_task",
            description: "Cancel one descendant Task after its worker stop is confirmed.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": { "task_id": text("Task to cancel; must be a descendant of the caller.") },
                "required": ["task_id"],
                "additionalProperties": false,
            }),
        },
        BrainToolSpec {
            name: "sys_read_inbox",
            description: "Read and consume the caller's unread orchestration inbox.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false,
            }),
        },
        BrainToolSpec {
            name: "sys_session_create",
            description: "Start a child from an operator-admitted agent id.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "agent": text("Declared agent to start."),
                    "title": text("Slot title, unique within the parent."),
                    "message": text("Message handed to the child."),
                },
                "required": ["agent", "title", "message"],
                "additionalProperties": false,
            }),
        },
        BrainToolSpec {
            name: "sys_session_get_history",
            description: "Event history of one descendant Task.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": { "task_id": text("Task whose history is read; must be a descendant of the caller.") },
                "required": ["task_id"],
                "additionalProperties": false,
            }),
        },
        BrainToolSpec {
            name: "sys_session_get_info",
            description: "Readiness report: declared agents and the harness each resolves to.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false,
            }),
        },
        BrainToolSpec {
            name: "sys_session_send",
            description: "Send a message to a declared peer; creates the (parent, title) child slot.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "agent": text("Agent (peer) the child runs as."),
                    "title": text("Slot title, unique within the parent."),
                    "message": text("Message handed to the child."),
                    "purpose": text("Purpose the dispatched child runs under: explore, search, review or implement."),
                },
                "required": ["agent", "title", "message"],
                "additionalProperties": false,
            }),
        },
        BrainToolSpec {
            name: "sys_request_review",
            description: "Send one finished implement child's committed work to a reviewer on a snapshot.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": { "child_task_id": { "type": "string" } },
                "required": ["child_task_id"],
                "additionalProperties": false,
            }),
        },
    ]
}

/// Why a tool spec could not be registered.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ToolRegistryError {
    /// The name is absent, malformed, or could be confused with another tool.
    #[error("invalid tool name {name}: {reason}")]
    InvalidName {
        /// The rejected name.
        name: String,
        /// Why it was rejected.
        reason: String,
    },
    /// A different tool is already registered under the same normalized name.
    #[error("tool {tool} is already registered")]
    AlreadyRegistered {
        /// The contested tool name.
        tool: String,
    },
    /// The declared track and side-effect semantics contradict each other.
    #[error("tool {tool} has inconsistent track and side-effect metadata")]
    InconsistentScope {
        /// The rejected tool name.
        tool: String,
    },
}

/// Whether a tool may be called from a Track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrackScope {
    /// Callable only from the Interactive Track.
    ChatOnly,
    /// Callable only from the Background Track.
    TaskOnly,
    /// Callable from either Track.
    Both,
}

impl TrackScope {
    /// Whether the scope admits `track`.
    pub const fn allows(self, track: Track) -> bool {
        matches!(
            (self, track),
            (Self::ChatOnly, Track::Chat) | (Self::TaskOnly, Track::Task) | (Self::Both, _)
        )
    }
}

/// External side-effect safety of a tool.
///
/// The distinction matters because recovery may not replay a tool whose external effect is not
/// known (spec §11.4); this metadata is an input to that decision, not a substitute for the
/// Operations Ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SideEffect {
    /// The tool performs no external mutation.
    None,
    /// The tool may mutate state outside the process.
    Potential,
    /// The caller could not prove which of the other cases applies.
    Unknown,
}

/// Metadata describing one internal tool (spec §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalToolSpec {
    /// Stable normalized tool name.
    pub name: String,
    /// Human-readable description for tool exposure.
    pub description: String,
    /// Tracks from which the tool may be called.
    pub track_scope: TrackScope,
    /// Static permission decision required before execution.
    pub permission_level: PermissionLevel,
    /// External side-effect safety.
    pub side_effect: SideEffect,
    /// Scopes a token must carry for execution.
    pub required_scopes: BTreeSet<String>,
}

impl InternalToolSpec {
    /// Whether this spec admits a call from `track`.
    pub const fn allows_track(&self, track: Track) -> bool {
        self.track_scope.allows(track)
    }
}

/// Internal tools known to this process, keyed by their normalized names.
#[derive(Debug, Default)]
pub struct InternalToolRegistry {
    /// A `BTreeMap` keeps listings deterministic and makes duplicate names explicit.
    tools: BTreeMap<String, InternalToolSpec>,
}

impl InternalToolRegistry {
    /// Creates an empty registry.
    pub const fn new() -> Self {
        Self {
            tools: BTreeMap::new(),
        }
    }

    /// Registers a tool without overwriting an existing definition.
    ///
    /// The name must already follow the same segment rules used to normalize MCP tool calls, so
    /// the registry cannot become a path around tool-name validation. A side-effecting tool is
    /// Task-Track-only because the Interactive Track is read-only by default (spec §7.1).
    pub fn register(&mut self, spec: InternalToolSpec) -> Result<(), ToolRegistryError> {
        validate_name(&spec.name)?;
        if spec.side_effect != SideEffect::None && spec.track_scope != TrackScope::TaskOnly {
            return Err(ToolRegistryError::InconsistentScope { tool: spec.name });
        }
        if self.tools.contains_key(spec.name.as_str()) {
            return Err(ToolRegistryError::AlreadyRegistered { tool: spec.name });
        }
        self.tools.insert(spec.name.clone(), spec);
        Ok(())
    }

    /// Returns the spec registered under `name`; callers must normalize names before lookup.
    pub fn get(&self, name: &str) -> Option<&InternalToolSpec> {
        self.tools.get(name)
    }

    /// All registered specs, ordered by name.
    pub fn list(&self) -> Vec<&InternalToolSpec> {
        self.tools.values().collect()
    }

    /// Number of registered tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Whether no tool is registered.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }
}

/// Validates a registry key using the MCP tool-name segment grammar.
fn validate_name(name: &str) -> Result<(), ToolRegistryError> {
    if let Some(rest) = name.strip_prefix("mcp__") {
        let Some((server, tool)) = rest.split_once("__") else {
            return Err(invalid_name(
                name,
                "an MCP name must be mcp__<server>__<tool>",
            ));
        };
        for (segment, label) in [(&server, "server"), (&tool, "tool")] {
            if !valid_segment(segment) {
                return Err(invalid_name(
                    name,
                    &format!("{label} segment is not a valid MCP identifier"),
                ));
            }
        }
        return Ok(());
    }

    if valid_segment(name) {
        Ok(())
    } else {
        Err(invalid_name(name, "name is not a valid tool identifier"))
    }
}

fn invalid_name(name: &str, reason: &str) -> ToolRegistryError {
    ToolRegistryError::InvalidName {
        name: name.to_string(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str) -> InternalToolSpec {
        InternalToolSpec {
            name: name.to_string(),
            description: "Read a workspace file".to_string(),
            track_scope: TrackScope::Both,
            permission_level: PermissionLevel::AutoAllow,
            side_effect: SideEffect::None,
            required_scopes: BTreeSet::from(["workspace:read".to_string()]),
        }
    }

    #[test]
    fn registers_and_finds_a_valid_spec() {
        let mut registry = InternalToolRegistry::new();
        let expected = spec("workspace.read");
        registry.register(expected.clone()).unwrap();

        assert_eq!(registry.len(), 1);
        assert_eq!(registry.get("workspace.read"), Some(&expected));
        assert_eq!(registry.list(), vec![&expected]);
        assert!(expected.allows_track(Track::Chat));
        assert!(expected.allows_track(Track::Task));
    }

    #[test]
    fn duplicate_registration_is_rejected_without_overwriting() {
        let mut registry = InternalToolRegistry::new();
        let original = spec("workspace.read");
        registry.register(original.clone()).unwrap();

        let mut replacement = original.clone();
        replacement.description = "Different tool".to_string();
        let error = registry.register(replacement).unwrap_err();

        assert_eq!(
            error,
            ToolRegistryError::AlreadyRegistered {
                tool: "workspace.read".to_string()
            }
        );
        assert_eq!(registry.get("workspace.read"), Some(&original));
    }

    #[test]
    fn invalid_names_are_rejected() {
        let invalid_names = [
            "",
            "workspace read",
            "mcp__",
            "mcp__server",
            "mcp__a__",
            "mcp____b",
        ];

        for name in invalid_names {
            let mut registry = InternalToolRegistry::new();
            let error = registry.register(spec(name)).unwrap_err();
            assert!(
                matches!(error, ToolRegistryError::InvalidName { .. }),
                "{name}"
            );
            assert!(registry.is_empty());
        }
    }

    #[test]
    fn normalized_mcp_names_are_accepted() {
        let mut registry = InternalToolRegistry::new();
        let expected = spec("mcp__filesystem__read");
        registry.register(expected.clone()).unwrap();

        assert_eq!(registry.get("mcp__filesystem__read"), Some(&expected));
    }

    #[test]
    fn track_scope_and_side_effect_stay_consistent() {
        let mut registry = InternalToolRegistry::new();
        let mut write_tool = spec("workspace.write");
        write_tool.track_scope = TrackScope::Both;
        write_tool.side_effect = SideEffect::Potential;

        let error = registry.register(write_tool).unwrap_err();
        assert_eq!(
            error,
            ToolRegistryError::InconsistentScope {
                tool: "workspace.write".to_string()
            }
        );

        let mut task_tool = spec("workspace.write");
        task_tool.track_scope = TrackScope::TaskOnly;
        task_tool.side_effect = SideEffect::Unknown;
        registry.register(task_tool.clone()).unwrap();
        assert!(!task_tool.allows_track(Track::Chat));
        assert!(task_tool.allows_track(Track::Task));
    }
}
