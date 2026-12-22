// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Named permission policies and the mandatory `blast_radius` approval set.
//!
//! The `blast_radius` actions come from a single registry in the kernel. Both the
//! [`crate::contracts::ports::PermissionHandler`] implementation and the governed tool executor
//! read [`BLAST_RADIUS_ACTIONS`] through [`blast_radius_action`], so an allow rule can never
//! release one of these actions on its own.

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde_json::Value;

use crate::contracts::errors::PermissionError;
use crate::contracts::permissions::{PermissionDecision, PermissionRequest};
use crate::contracts::ports::PermissionHandler;

/// One mandatory-approval action of the `blast_radius` disaster set (RFC 0006 §2.3 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlastRadiusAction {
    /// Stable action identifier used in denial reasons and tests.
    pub id: &'static str,
    /// Human-readable description of the matched pattern.
    pub description: &'static str,
}

/// The single `blast_radius` registry (P0 set, complete per RFC 0006 §2.3 item 4).
///
/// Extending this set requires an RFC-level decision, not a pull request; the matcher and both
/// enforcement points read this slice directly.
pub const BLAST_RADIUS_ACTIONS: &[BlastRadiusAction] = &[
    BlastRadiusAction {
        id: "force_push",
        description: "git force-push (git push --force / -f / --force-with-lease / +refspec)",
    },
    BlastRadiusAction {
        id: "rm_rf_root",
        description: "recursive forced removal of the filesystem root (rm -rf /)",
    },
    BlastRadiusAction {
        id: "reset_remote_ref",
        description: "hard reset to a remote ref (git reset --hard <remote>/<ref>)",
    },
];

/// Returns the `blast_radius` action matched by a normalized tool name and raw arguments.
///
/// Matching is deliberately conservative: when a call cannot be proven not to be one of the
/// registered actions, the stricter forced-approval outcome applies. Arguments are inspected as
/// decoded JSON strings when possible, with the raw text kept as a fallback.
pub fn blast_radius_action(
    normalized_tool_name: &str,
    raw_input: &str,
) -> Option<&'static BlastRadiusAction> {
    let candidates = input_candidates(normalized_tool_name, raw_input);
    BLAST_RADIUS_ACTIONS.iter().find(|action| {
        candidates
            .iter()
            .any(|candidate| matches_action(action.id, candidate))
    })
}

fn matches_action(id: &str, candidate: &str) -> bool {
    match id {
        "force_push" => is_force_push(candidate),
        "rm_rf_root" => is_rm_rf_root(candidate),
        "reset_remote_ref" => is_reset_remote_ref(candidate),
        _ => false,
    }
}

fn input_candidates(normalized_tool_name: &str, raw_input: &str) -> Vec<String> {
    let mut candidates = vec![
        normalized_tool_name.to_ascii_lowercase(),
        raw_input.to_ascii_lowercase(),
    ];
    if let Ok(value) = serde_json::from_str::<Value>(raw_input) {
        collect_json_strings(&value, &mut candidates);
    }
    candidates
}

fn collect_json_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.to_ascii_lowercase()),
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                out.push(key.to_ascii_lowercase());
                collect_json_strings(value, out);
            }
        }
        _ => {}
    }
}

fn command_tokens(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|character: char| character.is_whitespace() || matches!(character, ';' | '|' | '&'))
        .map(|token| {
            token
                .trim_matches(|character: char| {
                    matches!(
                        character,
                        ',' | ';'
                            | '"'
                            | '\''
                            | '`'
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | '<'
                            | '>'
                            | '|'
                            | '&'
                            | ':'
                            | '$'
                    )
                })
                .to_string()
        })
        .filter(|token| !token.is_empty())
        .collect()
}

fn is_git(tokens: &[String], index: usize) -> bool {
    tokens
        .get(index)
        .is_some_and(|token| token == "git" || token.ends_with("/git"))
}

/// Returns the subcommand token after `git` and its index, skipping global git options.
fn git_subcommand(tokens: &[String], git_index: usize) -> Option<(usize, &str)> {
    if !is_git(tokens, git_index) {
        return None;
    }
    let mut index = git_index + 1;
    while let Some(token) = tokens.get(index) {
        if token.starts_with('-') {
            let takes_separate_value = matches!(
                token.as_str(),
                "-C" | "-c"
                    | "--git-dir"
                    | "--work-tree"
                    | "--namespace"
                    | "--config-env"
                    | "--super-prefix"
            );
            index += if takes_separate_value && !token.contains('=') {
                2
            } else {
                1
            };
            continue;
        }
        return Some((index, token.as_str()));
    }
    None
}

fn is_force_push(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("force-push") || lower.contains("force_push") || lower.contains("forcepush") {
        return true;
    }
    let tokens = command_tokens(text);
    let has_git_push = tokens.iter().enumerate().any(|(index, _)| {
        git_subcommand(&tokens, index).is_some_and(|(_, subcommand)| subcommand == "push")
    });
    if !has_git_push {
        return false;
    }
    tokens.iter().any(|token| {
        token == "--force"
            || token == "-f"
            || token.starts_with("--force-with-lease")
            || token == "--force-if-includes"
            || (token.starts_with('+') && token.len() > 1)
    })
}

fn is_rm_rf_root(text: &str) -> bool {
    let tokens = command_tokens(text);
    for (index, token) in tokens.iter().enumerate() {
        if token != "rm" && !token.ends_with("/rm") {
            continue;
        }
        let mut recursive = false;
        let mut force = false;
        let mut targets = Vec::new();
        for argument in tokens.iter().skip(index + 1) {
            if argument.starts_with("--") {
                if argument == "--recursive" {
                    recursive = true;
                }
                if argument == "--force" {
                    force = true;
                }
                continue;
            }
            if let Some(flags) = argument.strip_prefix('-')
                && !flags.is_empty()
            {
                if flags.chars().any(|flag| flag == 'r' || flag == 'R') {
                    recursive = true;
                }
                if flags.chars().any(|flag| flag == 'f' || flag == 'F') {
                    force = true;
                }
                continue;
            }
            targets.push(argument.as_str());
        }
        if recursive
            && force
            && targets
                .iter()
                .any(|target| matches!(*target, "/" | "/*" | "//" | "/."))
        {
            return true;
        }
    }
    false
}

fn is_reset_remote_ref(text: &str) -> bool {
    let tokens = command_tokens(text);
    for index in 0..tokens.len() {
        let Some((subcommand_index, "reset")) = git_subcommand(&tokens, index) else {
            continue;
        };
        let rest = &tokens[subcommand_index + 1..];
        if !rest.iter().any(|token| token == "--hard") {
            continue;
        }
        if rest
            .iter()
            .skip_while(|token| *token != "--hard")
            .skip(1)
            .any(|token| is_remote_ref(token))
        {
            return true;
        }
    }
    false
}

fn is_remote_ref(token: &str) -> bool {
    if token.starts_with('-') {
        return false;
    }
    token.starts_with("origin/")
        || token.starts_with("upstream/")
        || token.starts_with("refs/remotes/")
        || token.contains("@{u}")
        || token.contains("@{upstream}")
        || token.contains("remotes/")
}

/// One named allow policy: a principal policy name plus the tools it allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPolicy {
    name: String,
    allowed_tools: BTreeSet<String>,
}

impl NamedPolicy {
    /// Creates a named policy from a name and the tool name patterns it allows.
    ///
    /// A pattern is an exact normalized tool name, or `*` / a prefix ending in `*`. Blast-radius
    /// actions are still forced to approval even when a pattern matches them.
    pub fn new<N, I, T>(name: N, allowed_tools: I) -> Self
    where
        N: Into<String>,
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        Self {
            name: name.into(),
            allowed_tools: allowed_tools.into_iter().map(Into::into).collect(),
        }
    }

    /// Policy name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Allowed normalized tool name patterns.
    pub fn allowed_tools(&self) -> &BTreeSet<String> {
        &self.allowed_tools
    }

    /// Whether this policy allows `normalized_tool_name`.
    pub fn allows(&self, normalized_tool_name: &str) -> bool {
        self.allowed_tools
            .iter()
            .any(|pattern| tool_matches(pattern, normalized_tool_name))
    }
}

fn tool_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    pattern == name
}

/// Fail-closed `PermissionHandler` driven by named allow policies.
///
/// With no policy configured every call is denied. Mandatory `blast_radius` approval is checked
/// before any allow rule and cannot be released by a policy.
#[derive(Debug, Clone, Default)]
pub struct NamedPolicyPermissionHandler {
    policies: Vec<NamedPolicy>,
}

impl NamedPolicyPermissionHandler {
    /// Builds a handler from named policies.
    pub fn new(policies: Vec<NamedPolicy>) -> Self {
        Self { policies }
    }

    /// Builds a handler with no policies, which denies every call.
    pub fn deny_all() -> Self {
        Self {
            policies: Vec::new(),
        }
    }

    /// Configured policies.
    pub fn policies(&self) -> &[NamedPolicy] {
        &self.policies
    }
}

#[async_trait]
impl PermissionHandler for NamedPolicyPermissionHandler {
    async fn decide(
        &self,
        request: &PermissionRequest,
    ) -> Result<PermissionDecision, PermissionError> {
        if request.normalized_tool_name.trim().is_empty() {
            return Ok(PermissionDecision::Deny {
                reason: "tool name is empty".to_string(),
            });
        }
        if let Some(action) = blast_radius_action(&request.normalized_tool_name, &request.raw_input)
        {
            return Ok(PermissionDecision::Deny {
                reason: format!(
                    "blast_radius action `{}` requires human approval and cannot be auto-released by a named policy: {}",
                    action.id, action.description
                ),
            });
        }
        if self
            .policies
            .iter()
            .any(|policy| policy.allows(&request.normalized_tool_name))
        {
            return Ok(PermissionDecision::AllowOnce);
        }
        Ok(PermissionDecision::Deny {
            reason: format!(
                "tool `{}` denied: no named policy allows it",
                request.normalized_tool_name
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::models::{SessionId, Track};

    fn request(tool: &str, raw_input: &str) -> PermissionRequest {
        PermissionRequest {
            session_id: SessionId::new("session"),
            task_id: None,
            track: Track::Chat,
            normalized_tool_name: tool.to_string(),
            raw_input: raw_input.to_string(),
            workdir: ".".to_string(),
            mcp_server: None,
        }
    }

    #[test]
    fn blast_radius_registry_lists_the_p0_set() {
        let ids: Vec<&str> = BLAST_RADIUS_ACTIONS
            .iter()
            .map(|action| action.id)
            .collect();
        assert_eq!(ids, ["force_push", "rm_rf_root", "reset_remote_ref"]);
    }

    #[test]
    fn blast_radius_matcher_covers_each_registered_action() {
        let cases = [
            (
                "force_push",
                r#"{"command":"git push --force origin main"}"#,
            ),
            ("force_push", r#"{"command":"git push -f origin main"}"#),
            (
                "force_push",
                r#"{"command":"git -C repo push --force origin main"}"#,
            ),
            (
                "force_push",
                r#"{"command":"git -c user.name=test push -f origin main"}"#,
            ),
            ("rm_rf_root", r#"{"command":"rm -rf /"}"#),
            ("rm_rf_root", r#"{"command":"sudo rm -r -f /"}"#),
            (
                "reset_remote_ref",
                r#"{"command":"git reset --hard origin/main"}"#,
            ),
            (
                "reset_remote_ref",
                r#"{"command":"git --git-dir=/repo/.git reset --hard origin/main"}"#,
            ),
            (
                "reset_remote_ref",
                r#"{"command":"git -C repo reset --hard refs/remotes/upstream/main"}"#,
            ),
        ];
        for (expected, input) in cases {
            let matched = blast_radius_action("mcp__shell__run", input)
                .unwrap_or_else(|| panic!("expected {expected} for {input}"));
            assert_eq!(matched.id, expected);
        }
        assert!(blast_radius_action("mcp__fs__read", r#"{"path":"/tmp/a"}"#).is_none());
        assert!(blast_radius_action("mcp__shell__run", r#"{"command":"git status"}"#).is_none());
        assert!(
            blast_radius_action("mcp__shell__run", r#"{"command":"git -C repo status"}"#).is_none()
        );
        assert!(
            blast_radius_action(
                "mcp__shell__run",
                r#"{"command":"git reset --hard HEAD~1"}"#
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn no_policy_denies_every_tool() {
        let handler = NamedPolicyPermissionHandler::deny_all();
        let decision = handler
            .decide(&request("mcp__mock__write", "{}"))
            .await
            .unwrap();
        assert!(matches!(decision, PermissionDecision::Deny { .. }));
    }

    #[tokio::test]
    async fn named_policy_allows_only_listed_tools() {
        let handler = NamedPolicyPermissionHandler::new(vec![NamedPolicy::new(
            "workspace-write",
            ["mcp__mock__write", "mcp__mock__*"],
        )]);
        assert_eq!(
            handler
                .decide(&request("mcp__mock__write", "{}"))
                .await
                .unwrap(),
            PermissionDecision::AllowOnce
        );
        assert!(matches!(
            handler
                .decide(&request("mcp__other__write", "{}"))
                .await
                .unwrap(),
            PermissionDecision::Deny { .. }
        ));
    }

    #[tokio::test]
    async fn any_allow_rule_cannot_release_blast_radius_actions() {
        let handler = NamedPolicyPermissionHandler::new(vec![NamedPolicy::new("allow-all", ["*"])]);
        for (tool, input) in [
            (
                "mcp__shell__run",
                r#"{"command":"git push --force origin main"}"#,
            ),
            ("mcp__shell__run", r#"{"command":"rm -rf /"}"#),
            (
                "mcp__shell__run",
                r#"{"command":"git reset --hard origin/main"}"#,
            ),
        ] {
            let decision = handler.decide(&request(tool, input)).await.unwrap();
            match decision {
                PermissionDecision::Deny { reason } => {
                    assert!(reason.contains("blast_radius"), "{reason}");
                    assert!(reason.contains("requires human approval"), "{reason}");
                }
                PermissionDecision::AllowOnce => {
                    panic!("blast_radius action must never be auto-allowed: {tool} {input}")
                }
            }
        }
    }
}
