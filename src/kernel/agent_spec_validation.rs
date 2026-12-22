// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed compilation of a declarative agent document into an [`AgentSpec`] (RFC 0006 §1.1).
//!
//! The rule is one generic recursive deny-unknown-fields walk over the whole document, driven by
//! a table of the keys each mapping path may carry. There is no per-field test: a key that the
//! table does not list at its exact path is rejected with that path, which is also how every
//! rejected semantic (`yolo`, `permission_mode`, `sandbox`, `os_env.type`, `terminals`,
//! `spawn.config_path`, function policies) surfaces, because none of them has a table entry.

use std::collections::BTreeMap;

use crate::contracts::agent_spec::{
    AgentSpec, AgentSpecError, DocumentNode, Executor, ExecutorConfig, Guardrails, McpToolServer,
    OsEnv, PolicyDeclaration, PolicyName, Purpose, SPEC_VERSION, Tools,
};

/// Allowed keys per mapping path. An empty path is the document root.
///
/// `*` as a path segment stands for any key at that position (`guardrails.policies.*`), and
/// `[n]` indices are stripped before lookup so list items share their parent schema.
const ALLOWED_KEYS: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "spec_version",
            "name",
            "description",
            "spawn",
            "executor",
            "prompt",
            "async",
            "cancellable",
            "timers",
            "os_env",
            "tools",
            "guardrails",
        ],
    ),
    ("executor", &["type", "model", "context_window", "config"]),
    // `smart_routing_harness` is on the RFC 0006 D1 alias whitelist: upstream keeps it, octog
    // has no equivalent and ignores it in P0 (§2.7). It is accepted here and has no field in
    // `ExecutorConfig`, so it can never influence assembly.
    ("executor.config", &["harness", "smart_routing_harness"]),
    // Scalars: a mapping here is a type error, and any key it carries is reported at this path
    // (`spawn.config_path`, the RFC §2.7 rejection, surfaces exactly this way).
    ("spawn", &[]),
    ("os_env", &["cwd"]),
    ("tools", &["agents", "mcp"]),
    ("tools.mcp[*]", &["name"]),
    ("guardrails", &["ask_timeout", "policies"]),
    // A keyed collection: `*` as the only allowed key means every child key is accepted here
    // and is validated by the typed pass (`PolicyName::parse`); each child value then follows
    // the `guardrails.policies.*` row.
    ("guardrails.policies", &["*"]),
    ("guardrails.policies.*", &["arguments"]),
    // Argument keys are policy-specific and are checked by the typed pass
    // (`policy_arguments`) with the exact path; the walk treats the table as open.
    ("guardrails.policies.*.arguments", &["*"]),
];

/// Collections keyed by an open name (`guardrails.policies`): every child must be a mapping,
/// never a list, because a list item would resolve to the same open row and have any key
/// accepted. Argument tables are open too but legitimately hold lists.
const KEYED_COLLECTIONS: &[&str] = &["guardrails.policies"];

/// The `arguments` keys each policy accepts.
const POLICY_ARGUMENTS: &[(&str, &[&str])] = &[
    ("blast_radius", &["gate_pushes"]),
    (
        "spawn_bounds",
        &["max_dispatches_per_turn", "dispatch_tools"],
    ),
    ("purpose_guard", &["allowed_purposes"]),
];

/// Which agent document a path belongs to; a peer has no `spawn`, `tools`, `async`,
/// `cancellable` or `timers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    /// The directory root `config.yaml`.
    Root,
    /// One `agents/<name>/config.yaml`.
    Peer,
}

/// Compiles one already-parsed document into an [`AgentSpec`].
///
/// Reference integrity across documents (`tools.agents` -> peer directories) is checked by the
/// caller, which owns the directory; this function checks one document and its internal rules.
pub fn compile(
    document: &DocumentNode,
    kind: AgentKind,
    directory_name: Option<&str>,
) -> Result<AgentSpec, AgentSpecError> {
    deny_unknown_fields(document, kind)?;
    typed(document, kind, directory_name)
}

/// Verifies `tools.agents` against the peer names that exist on disk.
pub fn check_agent_references(
    spec: &AgentSpec,
    existing_peers: &[String],
) -> Result<(), AgentSpecError> {
    for agent in &spec.tools.agents {
        if !existing_peers.iter().any(|peer| peer == agent) {
            return Err(AgentSpecError::MissingAgent {
                agent: agent.clone(),
            });
        }
    }
    Ok(())
}

fn kind_flag(key: &str, kind: AgentKind) -> bool {
    matches!(
        (key, kind),
        ("spawn", AgentKind::Root)
            | ("tools", AgentKind::Root)
            | ("async", AgentKind::Root)
            | ("cancellable", AgentKind::Root)
            | ("timers", AgentKind::Root)
    )
}

fn allowed_keys_at(path: &str, kind: AgentKind) -> Option<Vec<&'static str>> {
    let normalized = normalize_path(path);
    for (candidate, keys) in ALLOWED_KEYS {
        if normalize_path(candidate) != normalized {
            continue;
        }
        if path.is_empty() && kind == AgentKind::Peer {
            return Some(
                keys.iter()
                    .copied()
                    .filter(|key| !kind_flag(key, AgentKind::Root))
                    .collect(),
            );
        }
        return Some(keys.to_vec());
    }
    None
}

/// Strips `[n]` indices so list items resolve to their parent's `[*]` schema entry.
fn normalize_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut depth = 0usize;
    for ch in path.chars() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Resolves a concrete path to its schema row.
///
/// `*` matches one or more segments, so a keyed collection whose key contains dots (an unknown
/// policy name such as `omnigent.inner.policies.x`) still resolves to the collection's row and
/// is then rejected by the typed pass with its exact path.
fn lookup(path: &str) -> Option<&'static str> {
    let normalized = normalize_path(path);
    let segments: Vec<&str> = normalized.split('.').collect();
    // The most specific row wins: `a.*.arguments` is preferred over `a.*` for
    // `a.x.arguments`, so a wildcard never swallows the tail of a deeper path.
    let mut best: Option<(usize, &'static str)> = None;
    for (candidate, _) in ALLOWED_KEYS {
        // `[n]` indices and the schema's `[*]` marker both vanish, so a list item resolves to
        // the same row that declares it.
        let normalized_candidate = normalize_path(candidate);
        let pattern: Vec<&str> = normalized_candidate.split('.').collect();
        if pattern_matches(&pattern, &segments) {
            let literals = pattern.iter().filter(|segment| **segment != "*").count();
            if best.is_none_or(|(current, _)| literals > current) {
                best = Some((literals, candidate));
            }
        }
    }
    best.map(|(_, candidate)| candidate)
}

/// Glob-style segment match where `*` consumes one or more segments.
fn pattern_matches(pattern: &[&str], segments: &[&str]) -> bool {
    let Some((first, rest)) = pattern.split_first() else {
        return segments.is_empty();
    };
    match *first {
        "*" => {
            if rest.is_empty() {
                return !segments.is_empty();
            }
            (1..=segments.len()).any(|take| pattern_matches(rest, &segments[take..]))
        }
        literal => {
            segments.first().is_some_and(|segment| *segment == literal)
                && pattern_matches(rest, &segments[1..])
        }
    }
}

/// The one generic walk: every mapping must be a schema-known path and carry only listed keys.
///
/// Returns every mapping path it visited so a test can assert coverage against
/// [`DocumentNode::mappings`].
pub fn deny_unknown_fields(
    document: &DocumentNode,
    kind: AgentKind,
) -> Result<Vec<String>, AgentSpecError> {
    let mut visited = Vec::new();
    walk(document, "", kind, &mut visited)?;
    Ok(visited)
}

fn walk(
    node: &DocumentNode,
    path: &str,
    kind: AgentKind,
    visited: &mut Vec<String>,
) -> Result<(), AgentSpecError> {
    match node {
        DocumentNode::Mapping(entries) => {
            // A mapping where the schema declares a scalar is a type error, reported by the
            // typed pass with this same path; the walk simply does not descend into it.
            let Some(schema_path) = lookup(path) else {
                return Ok(());
            };
            let allowed = allowed_keys_at(schema_path, kind)
                .unwrap_or_else(|| unreachable!("schema row {schema_path} has keys"));
            visited.push(if path.is_empty() {
                "<root>".to_string()
            } else {
                path.to_string()
            });
            for (key, value) in entries {
                if !allowed.contains(&key.as_str()) && !allowed.contains(&"*") {
                    return Err(AgentSpecError::UnknownField {
                        path: display_path(path),
                        field: key.clone(),
                    });
                }
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let child = match value {
                    DocumentNode::Sequence(items) => {
                        // A keyed collection (`["*"]` row) takes mappings by name, never a
                        // list: a list item would resolve to the open row and have any key
                        // accepted, so `policies: [{yolo: true}]` must fail here.
                        if lookup(&child_path).is_some_and(|row| KEYED_COLLECTIONS.contains(&row)) {
                            return Err(type_mismatch(
                                &child_path,
                                "a mapping keyed by name",
                                "a list",
                            ));
                        }
                        for (index, item) in items.iter().enumerate() {
                            walk(item, &format!("{child_path}[{index}]"), kind, visited)?;
                        }
                        continue;
                    }
                    other => other,
                };
                if matches!(child, DocumentNode::Mapping(_)) {
                    walk(child, &child_path, kind, visited)?;
                }
            }
            Ok(())
        }
        DocumentNode::Sequence(_) | DocumentNode::Scalar(_) | DocumentNode::Null => Ok(()),
    }
}

fn display_path(path: &str) -> String {
    if path.is_empty() {
        "<root>".to_string()
    } else {
        path.to_string()
    }
}

fn typed(
    document: &DocumentNode,
    kind: AgentKind,
    directory_name: Option<&str>,
) -> Result<AgentSpec, AgentSpecError> {
    let version = scalar_u32(document, "", "spec_version")?;
    if version != SPEC_VERSION {
        return Err(AgentSpecError::UnknownValue {
            path: "spec_version".to_string(),
            value: version.to_string(),
            expected: SPEC_VERSION.to_string(),
        });
    }
    let name = scalar_string(document, "", "name")?;
    if kind == AgentKind::Peer
        && let Some(directory) = directory_name
        && directory != name
    {
        return Err(AgentSpecError::AgentNameMismatch {
            agent: directory.to_string(),
            found: name,
        });
    }
    let description = scalar_string(document, "", "description")?;
    let prompt = scalar_string(document, "", "prompt")?;
    let executor_node = mapping_field(document, "", "executor")?;
    let executor = Executor {
        kind: scalar_string(executor_node, "executor", "type")?,
        model: optional_scalar_string(executor_node, "executor", "model")?,
        context_window: optional_scalar_u64(executor_node, "executor", "context_window")?,
        config: ExecutorConfig {
            harness: scalar_string(
                mapping_field(executor_node, "executor", "config")?,
                "executor.config",
                "harness",
            )?,
        },
    };
    let os_env_node = mapping_field(document, "", "os_env")?;
    let os_env = OsEnv {
        cwd: scalar_string(os_env_node, "os_env", "cwd")?,
    };
    let guardrails = guardrails(document.get("guardrails"))?;
    let root_flag = |key: &str| -> Result<bool, AgentSpecError> {
        if kind == AgentKind::Peer {
            return Ok(false);
        }
        scalar_bool(document, "", key)
    };
    let tools = if kind == AgentKind::Peer {
        Tools::default()
    } else {
        tools(document.get("tools"))?
    };
    Ok(AgentSpec {
        spec_version: version,
        name,
        description,
        spawn: root_flag("spawn")?,
        executor,
        prompt,
        asynchronous: root_flag("async")?,
        cancellable: root_flag("cancellable")?,
        timers: root_flag("timers")?,
        os_env,
        tools,
        guardrails,
    })
}

/// The required mapping `parent.key`; a missing key or a non-mapping value is an error at the
/// exact dotted path.
fn mapping_field<'a>(
    parent: &'a DocumentNode,
    parent_path: &str,
    key: &str,
) -> Result<&'a DocumentNode, AgentSpecError> {
    let node = parent.get(key).ok_or(missing(parent_path, key))?;
    if matches!(node, DocumentNode::Mapping(_)) {
        Ok(node)
    } else {
        Err(type_mismatch(
            &join(parent_path, key),
            "a mapping",
            kind_name(node),
        ))
    }
}

/// An optional mapping (`guardrails`, `tools`): absent is fine, present-but-not-mapping is not.
fn optional_mapping<'a>(
    node: Option<&'a DocumentNode>,
    path: &str,
) -> Result<Option<&'a DocumentNode>, AgentSpecError> {
    match node {
        None => Ok(None),
        Some(DocumentNode::Mapping(_)) => Ok(node),
        Some(other) => Err(type_mismatch(path, "a mapping", kind_name(other))),
    }
}

fn tools(node: Option<&DocumentNode>) -> Result<Tools, AgentSpecError> {
    let Some(node) = optional_mapping(node, "tools")? else {
        return Ok(Tools::default());
    };
    let mut agents = Vec::new();
    if let Some(list) = node.get("agents") {
        let DocumentNode::Sequence(items) = list else {
            return Err(type_mismatch("tools.agents", "a list", kind_name(list)));
        };
        for (index, item) in items.iter().enumerate() {
            let path = format!("tools.agents[{index}]");
            let DocumentNode::Scalar(name) = item else {
                return Err(type_mismatch(&path, "a string", kind_name(item)));
            };
            agents.push(name.clone());
        }
    }
    let mut mcp = Vec::new();
    if let Some(list) = node.get("mcp") {
        let DocumentNode::Sequence(items) = list else {
            return Err(type_mismatch("tools.mcp", "a list", kind_name(list)));
        };
        for (index, item) in items.iter().enumerate() {
            let path = format!("tools.mcp[{index}]");
            // `optional_mapping` rejects a non-mapping at `path`; a `Some` input never yields
            // `Ok(None)`, so the only remaining case is the mapping itself.
            let Some(server) = optional_mapping(Some(item), &path)? else {
                unreachable!("a Some input is either a mapping or an error")
            };
            let name = scalar_string(server, &path, "name")?;
            mcp.push(McpToolServer { name });
        }
    }
    Ok(Tools { agents, mcp })
}

fn guardrails(node: Option<&DocumentNode>) -> Result<Guardrails, AgentSpecError> {
    let Some(node) = optional_mapping(node, "guardrails")? else {
        return Ok(Guardrails::empty());
    };
    let ask_timeout = optional_scalar_u64(node, "guardrails", "ask_timeout")?;
    let mut policies = BTreeMap::new();
    if let Some(DocumentNode::Mapping(entries)) =
        optional_mapping(node.get("policies"), "guardrails.policies")?
    {
        for (name, body) in entries {
            let path = format!("guardrails.policies.{name}");
            let Some(policy) = PolicyName::parse(name) else {
                return Err(AgentSpecError::UnknownValue {
                    path: path.clone(),
                    value: name.clone(),
                    expected: "blast_radius, purpose_guard, spawn_bounds".to_string(),
                });
            };
            let arguments = mapping_field(body, &path, "arguments")?;
            let declaration = policy_arguments(policy, arguments, &path)?;
            policies.insert(policy, declaration);
        }
    }
    Ok(Guardrails {
        ask_timeout,
        policies,
    })
}

fn policy_arguments(
    policy: PolicyName,
    arguments: &DocumentNode,
    policy_path: &str,
) -> Result<PolicyDeclaration, AgentSpecError> {
    let path = format!("{policy_path}.arguments");
    let expected = POLICY_ARGUMENTS
        .iter()
        .find(|(candidate, _)| *candidate == policy.as_str())
        .map(|(_, keys)| *keys)
        .unwrap_or(&[]);
    for key in arguments.keys() {
        if !expected.contains(&key) {
            return Err(AgentSpecError::UnknownField {
                path: path.clone(),
                field: key.to_string(),
            });
        }
    }
    match policy {
        PolicyName::BlastRadius => Ok(PolicyDeclaration::BlastRadius {
            gate_pushes: scalar_bool(arguments, &path, "gate_pushes")?,
        }),
        PolicyName::SpawnBounds => Ok(PolicyDeclaration::SpawnBounds {
            max_dispatches_per_turn: scalar_u32(arguments, &path, "max_dispatches_per_turn")?,
            dispatch_tools: string_list(arguments, &path, "dispatch_tools")?,
        }),
        PolicyName::PurposeGuard => Ok(PolicyDeclaration::PurposeGuard {
            allowed_purposes: purposes(arguments, &path, "allowed_purposes")?,
        }),
    }
}

fn purposes(
    node: &DocumentNode,
    parent_path: &str,
    key: &str,
) -> Result<Vec<Purpose>, AgentSpecError> {
    let path = join(parent_path, key);
    let items = match node.get(key) {
        Some(DocumentNode::Sequence(items)) => items,
        Some(other) => return Err(type_mismatch(&path, "a list", kind_name(other))),
        None => return Err(missing(parent_path, key)),
    };
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let item_path = format!("{path}[{index}]");
        let DocumentNode::Scalar(value) = item else {
            return Err(type_mismatch(&item_path, "a string", kind_name(item)));
        };
        out.push(
            Purpose::parse(value).ok_or_else(|| AgentSpecError::UnknownValue {
                path: item_path.clone(),
                value: value.clone(),
                expected: "explore, implement, review, search".to_string(),
            })?,
        );
    }
    Ok(out)
}

fn string_list(
    node: &DocumentNode,
    parent_path: &str,
    key: &str,
) -> Result<Vec<String>, AgentSpecError> {
    let path = join(parent_path, key);
    match node.get(key) {
        Some(DocumentNode::Sequence(items)) => {
            let mut out = Vec::new();
            for (index, item) in items.iter().enumerate() {
                match item {
                    DocumentNode::Scalar(value) => out.push(value.clone()),
                    other => {
                        return Err(type_mismatch(
                            &format!("{path}[{index}]"),
                            "a string",
                            kind_name(other),
                        ));
                    }
                }
            }
            Ok(out)
        }
        Some(other) => Err(type_mismatch(&path, "a list", kind_name(other))),
        None => Err(missing(parent_path, key)),
    }
}

fn scalar_string(
    node: &DocumentNode,
    parent_path: &str,
    key: &str,
) -> Result<String, AgentSpecError> {
    match node.get(key) {
        Some(DocumentNode::Scalar(value)) => Ok(value.clone()),
        Some(other) => Err(type_mismatch(
            &join(parent_path, key),
            "a string",
            kind_name(other),
        )),
        None => Err(missing(parent_path, key)),
    }
}

fn optional_scalar_string(
    node: &DocumentNode,
    parent_path: &str,
    key: &str,
) -> Result<Option<String>, AgentSpecError> {
    match node.get(key) {
        None => Ok(None),
        Some(DocumentNode::Scalar(value)) => Ok(Some(value.clone())),
        Some(other) => Err(type_mismatch(
            &join(parent_path, key),
            "a string",
            kind_name(other),
        )),
    }
}

fn scalar_bool(node: &DocumentNode, parent_path: &str, key: &str) -> Result<bool, AgentSpecError> {
    let path = join(parent_path, key);
    match node.get(key) {
        Some(DocumentNode::Scalar(value)) => match value.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(AgentSpecError::UnknownValue {
                path,
                value: other.to_string(),
                expected: "false, true".to_string(),
            }),
        },
        Some(other) => Err(type_mismatch(&path, "a boolean", kind_name(other))),
        None => Err(missing(parent_path, key)),
    }
}

fn scalar_u32(node: &DocumentNode, parent_path: &str, key: &str) -> Result<u32, AgentSpecError> {
    let value = scalar_u64(node, parent_path, key)?;
    u32::try_from(value)
        .map_err(|_| type_mismatch(&join(parent_path, key), "a u32", "an integer out of range"))
}

fn scalar_u64(node: &DocumentNode, parent_path: &str, key: &str) -> Result<u64, AgentSpecError> {
    let path = join(parent_path, key);
    match node.get(key) {
        Some(DocumentNode::Scalar(value)) => value
            .parse::<u64>()
            .map_err(|_| type_mismatch(&path, "an unsigned integer", "another scalar")),
        Some(other) => Err(type_mismatch(
            &path,
            "an unsigned integer",
            kind_name(other),
        )),
        None => Err(missing(parent_path, key)),
    }
}

fn optional_scalar_u64(
    node: &DocumentNode,
    parent_path: &str,
    key: &str,
) -> Result<Option<u64>, AgentSpecError> {
    match node.get(key) {
        None => Ok(None),
        Some(_) => scalar_u64(node, parent_path, key).map(Some),
    }
}

/// `parent.key`, or `key` at the root.
fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_string()
    } else {
        format!("{parent}.{key}")
    }
}

/// The document kind of a node, for `TypeMismatch.found`; never the value itself.
fn kind_name(node: &DocumentNode) -> &'static str {
    match node {
        DocumentNode::Mapping(_) => "a mapping",
        DocumentNode::Sequence(_) => "a list",
        DocumentNode::Scalar(_) => "a scalar",
        DocumentNode::Null => "null",
    }
}

fn missing(path: &str, field: &str) -> AgentSpecError {
    AgentSpecError::MissingField {
        path: display_path(path),
        field: field.to_string(),
    }
}

fn type_mismatch(path: &str, expected: &'static str, found: &'static str) -> AgentSpecError {
    AgentSpecError::TypeMismatch {
        path: display_path(path),
        expected,
        found,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping(entries: Vec<(&str, DocumentNode)>) -> DocumentNode {
        DocumentNode::Mapping(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }

    fn scalar(value: &str) -> DocumentNode {
        DocumentNode::Scalar(value.to_string())
    }

    fn list(items: Vec<DocumentNode>) -> DocumentNode {
        DocumentNode::Sequence(items)
    }

    fn reference_root() -> DocumentNode {
        mapping(vec![
            ("spec_version", scalar("1")),
            ("name", scalar("polly")),
            ("description", scalar("brain")),
            ("spawn", scalar("true")),
            (
                "executor",
                mapping(vec![
                    ("type", scalar("omnigent")),
                    ("context_window", scalar("1000000")),
                    ("config", mapping(vec![("harness", scalar("claude-sdk"))])),
                ]),
            ),
            ("prompt", scalar("You are polly.")),
            ("async", scalar("true")),
            ("cancellable", scalar("true")),
            ("timers", scalar("true")),
            ("os_env", mapping(vec![("cwd", scalar("."))])),
            (
                "tools",
                mapping(vec![
                    ("agents", list(vec![scalar("codex"), scalar("pi")])),
                    ("mcp", list(vec![mapping(vec![("name", scalar("fs"))])])),
                ]),
            ),
            (
                "guardrails",
                mapping(vec![
                    ("ask_timeout", scalar("86400")),
                    (
                        "policies",
                        mapping(vec![
                            (
                                "blast_radius",
                                mapping(vec![(
                                    "arguments",
                                    mapping(vec![("gate_pushes", scalar("false"))]),
                                )]),
                            ),
                            (
                                "spawn_bounds",
                                mapping(vec![(
                                    "arguments",
                                    mapping(vec![
                                        ("max_dispatches_per_turn", scalar("6")),
                                        (
                                            "dispatch_tools",
                                            list(vec![
                                                scalar("sys_session_send"),
                                                scalar("sys_session_create"),
                                            ]),
                                        ),
                                    ]),
                                )]),
                            ),
                            (
                                "purpose_guard",
                                mapping(vec![(
                                    "arguments",
                                    mapping(vec![(
                                        "allowed_purposes",
                                        list(vec![
                                            scalar("implement"),
                                            scalar("review"),
                                            scalar("explore"),
                                            scalar("search"),
                                        ]),
                                    )]),
                                )]),
                            ),
                        ]),
                    ),
                ]),
            ),
        ])
    }

    /// B-15: insert one unknown key into **every** mapping node of the reference document and
    /// expect rejection at exactly that path. The walk must visit every mapping the document
    /// has; the coverage assertion fails the test if a mapping exists that it did not visit.
    #[test]
    fn b15_unknown_key_at_every_mapping_node_is_rejected_with_its_path() {
        let reference = reference_root();
        let visited = deny_unknown_fields(&reference, AgentKind::Root).expect("reference is valid");
        let all_mappings: Vec<String> = reference
            .mappings()
            .into_iter()
            .map(|(path, _)| {
                if path.is_empty() {
                    "<root>".to_string()
                } else {
                    path
                }
            })
            .collect();
        assert_eq!(
            visited.len(),
            all_mappings.len(),
            "coverage: the walk must visit every mapping node; visited {visited:?}, document has {all_mappings:?}"
        );
        assert!(visited.iter().all(|p| all_mappings.contains(p)));

        let expected_nodes = [
            "<root>",
            "executor",
            "executor.config",
            "os_env",
            "tools",
            "tools.mcp[0]",
            "guardrails",
            "guardrails.policies",
            "guardrails.policies.blast_radius",
            "guardrails.policies.blast_radius.arguments",
            "guardrails.policies.spawn_bounds",
            "guardrails.policies.spawn_bounds.arguments",
            "guardrails.policies.purpose_guard",
            "guardrails.policies.purpose_guard.arguments",
        ];
        for node in expected_nodes {
            assert!(
                visited.contains(&node.to_string()),
                "case list: `{node}` must be a visited mapping node"
            );
        }

        for (path, _) in reference.mappings() {
            let path = if path.is_empty() {
                "<root>".to_string()
            } else {
                path
            };
            let mutated = insert_unknown(&reference, &path);
            let error = compile(&mutated, AgentKind::Root, None)
                .expect_err("an unknown key must be rejected");
            if path == "guardrails.policies" {
                // The keyed collection: the inserted key is an unknown policy *name*, which the
                // typed pass rejects as an unknown value at the same exact path.
                assert_eq!(
                    error,
                    AgentSpecError::UnknownValue {
                        path: "guardrails.policies.zz_unknown".to_string(),
                        value: "zz_unknown".to_string(),
                        expected: "blast_radius, purpose_guard, spawn_bounds".to_string(),
                    }
                );
                continue;
            }
            let AgentSpecError::UnknownField {
                path: reported,
                field,
            } = &error
            else {
                panic!("expected UnknownField for `{path}`, got {error:?}");
            };
            assert_eq!(field, "zz_unknown");
            assert_eq!(
                reported, &path,
                "the error must name the exact dotted path (including list indices)"
            );
        }
    }

    /// Returns a copy of `document` with `zz_unknown: x` inserted into the mapping at `path`.
    fn insert_unknown(document: &DocumentNode, path: &str) -> DocumentNode {
        insert_unknown_at(document, path, "")
    }

    fn insert_unknown_at(node: &DocumentNode, target: &str, current: &str) -> DocumentNode {
        let here = current.to_string();
        let at_target = here == target || (here.is_empty() && target == "<root>");
        match node {
            DocumentNode::Mapping(entries) => {
                let mut out: Vec<(String, DocumentNode)> = Vec::new();
                if at_target {
                    out.push(("zz_unknown".to_string(), scalar("x")));
                }
                for (key, value) in entries {
                    let child_path = if current.is_empty() {
                        key.clone()
                    } else {
                        format!("{current}.{key}")
                    };
                    out.push((key.clone(), insert_unknown_at(value, target, &child_path)));
                }
                DocumentNode::Mapping(out)
            }
            DocumentNode::Sequence(items) => DocumentNode::Sequence(
                items
                    .iter()
                    .enumerate()
                    .map(|(index, item)| {
                        insert_unknown_at(item, target, &format!("{current}[{index}]"))
                    })
                    .collect(),
            ),
            DocumentNode::Scalar(_) | DocumentNode::Null => node.clone(),
        }
    }

    #[test]
    fn reference_compiles_into_the_typed_spec() {
        let spec = compile(&reference_root(), AgentKind::Root, None).expect("compiles");
        assert_eq!(spec.name, "polly");
        assert_eq!(spec.executor.config.harness, "claude-sdk");
        assert_eq!(spec.tools.agents, vec!["codex", "pi"]);
        assert_eq!(
            spec.guardrails.policies.len(),
            3,
            "all three named policies compile"
        );
        match &spec.guardrails.policies[&PolicyName::SpawnBounds] {
            PolicyDeclaration::SpawnBounds {
                max_dispatches_per_turn,
                dispatch_tools,
            } => {
                assert_eq!(*max_dispatches_per_turn, 6);
                assert_eq!(dispatch_tools.len(), 2);
            }
            other => panic!("wrong declaration {other:?}"),
        }
    }

    #[test]
    fn b02_rejected_semantics_surface_as_unknown_keys() {
        let cases: Vec<(&str, DocumentNode)> = vec![
            ("yolo", scalar("true")),
            ("permission_mode", scalar("auto")),
            ("sandbox", mapping(vec![("type", scalar("none"))])),
            ("terminals", mapping(vec![])),
        ];
        for (key, value) in cases {
            let mut entries = match reference_root() {
                DocumentNode::Mapping(entries) => entries,
                _ => unreachable!(),
            };
            entries.push((key.to_string(), value));
            let error = compile(&DocumentNode::Mapping(entries), AgentKind::Root, None)
                .expect_err("rejected key");
            assert_eq!(
                error,
                AgentSpecError::UnknownField {
                    path: "<root>".to_string(),
                    field: key.to_string(),
                },
                "{key}"
            );
        }
    }

    #[test]
    fn b02_spawn_config_path_and_os_env_type_are_rejected_at_depth() {
        let mut spawn_doc = reference_root();
        if let DocumentNode::Mapping(entries) = &mut spawn_doc {
            entries.retain(|(key, _)| key != "spawn");
            entries.push((
                "spawn".to_string(),
                mapping(vec![("config_path", scalar("./custom.yaml"))]),
            ));
        }
        let error = compile(&spawn_doc, AgentKind::Root, None).expect_err("spawn.config_path");
        assert_eq!(
            error,
            AgentSpecError::UnknownField {
                path: "spawn".to_string(),
                field: "config_path".to_string(),
            }
        );

        let mut os_env_doc = reference_root();
        if let DocumentNode::Mapping(entries) = &mut os_env_doc {
            entries.retain(|(key, _)| key != "os_env");
            entries.push((
                "os_env".to_string(),
                mapping(vec![
                    ("cwd", scalar(".")),
                    ("type", scalar("caller_process")),
                ]),
            ));
        }
        let error = compile(&os_env_doc, AgentKind::Root, None).expect_err("os_env.type");
        assert_eq!(
            error,
            AgentSpecError::UnknownField {
                path: "os_env".to_string(),
                field: "type".to_string(),
            }
        );
    }

    #[test]
    fn b04_unknown_policy_name_and_unknown_enum_are_rejected() {
        let mut document = reference_root();
        if let Some(DocumentNode::Mapping(entries)) = document.get("guardrails").cloned() {
            let mut guardrails = entries;
            if let Some(DocumentNode::Mapping(policies)) = guardrails
                .iter_mut()
                .find(|(k, _)| k == "policies")
                .map(|(_, v)| v)
            {
                policies.push((
                    "omnigent.inner.nessie.policies.blast_radius".to_string(),
                    mapping(vec![(
                        "arguments",
                        mapping(vec![("gate_pushes", scalar("false"))]),
                    )]),
                ));
            }
            if let DocumentNode::Mapping(entries) = &mut document {
                entries.retain(|(key, _)| key != "guardrails");
                entries.push(("guardrails".to_string(), DocumentNode::Mapping(guardrails)));
            }
        }
        let error = compile(&document, AgentKind::Root, None).expect_err("python path");
        assert_eq!(
            error,
            AgentSpecError::UnknownValue {
                path: "guardrails.policies.omnigent.inner.nessie.policies.blast_radius".to_string(),
                value: "omnigent.inner.nessie.policies.blast_radius".to_string(),
                expected: "blast_radius, purpose_guard, spawn_bounds".to_string(),
            }
        );

        let mut spec_version = reference_root();
        if let DocumentNode::Mapping(entries) = &mut spec_version {
            entries.retain(|(key, _)| key != "spec_version");
            entries.push(("spec_version".to_string(), scalar("2")));
        }
        let error = compile(&spec_version, AgentKind::Root, None).expect_err("spec_version 2");
        assert!(
            matches!(error, AgentSpecError::UnknownValue { ref path, .. } if path == "spec_version")
        );
    }

    #[test]
    fn b03_tools_function_and_missing_agent_are_rejected() {
        let mut document = reference_root();
        if let Some(DocumentNode::Mapping(entries)) = document.get("tools").cloned() {
            let mut tools = entries;
            tools.push(("function".to_string(), mapping(vec![])));
            if let DocumentNode::Mapping(entries) = &mut document {
                entries.retain(|(key, _)| key != "tools");
                entries.push(("tools".to_string(), DocumentNode::Mapping(tools)));
            }
        }
        let error = compile(&document, AgentKind::Root, None).expect_err("tools.function");
        assert_eq!(
            error,
            AgentSpecError::UnknownField {
                path: "tools".to_string(),
                field: "function".to_string(),
            }
        );

        let spec = compile(&reference_root(), AgentKind::Root, None).expect("compiles");
        let error =
            check_agent_references(&spec, &["codex".to_string()]).expect_err("pi has no directory");
        assert_eq!(
            error,
            AgentSpecError::MissingAgent {
                agent: "pi".to_string()
            }
        );
        check_agent_references(&spec, &["codex".to_string(), "pi".to_string()])
            .expect("both peers exist");
    }

    #[test]
    fn peer_documents_reject_root_only_keys_and_mismatched_names() {
        let mut peer = reference_root();
        if let DocumentNode::Mapping(entries) = &mut peer {
            entries.retain(|key| {
                !matches!(
                    key.0.as_str(),
                    "spawn" | "tools" | "async" | "cancellable" | "timers"
                )
            });
        }
        compile(&peer, AgentKind::Peer, Some("polly")).expect("valid peer");
        let error =
            compile(&peer, AgentKind::Peer, Some("codex")).expect_err("name must match directory");
        assert_eq!(
            error,
            AgentSpecError::AgentNameMismatch {
                agent: "codex".to_string(),
                found: "polly".to_string(),
            }
        );

        let error = compile(&reference_root(), AgentKind::Peer, Some("polly"))
            .expect_err("spawn is root-only");
        assert!(
            matches!(error, AgentSpecError::UnknownField { ref field, .. } if field == "spawn")
        );
    }

    /// Review finding (P1): an optional container that is present but not a mapping must be
    /// rejected, never read as "empty". A list under `policies` would otherwise let any key
    /// through the open `*` row.
    #[test]
    fn review_p1_container_with_wrong_shape_is_rejected_with_its_path() {
        let cases: Vec<(&str, DocumentNode)> = vec![
            ("guardrails", DocumentNode::Sequence(vec![])),
            ("guardrails", scalar("none")),
            ("tools", DocumentNode::Sequence(vec![])),
            ("tools", DocumentNode::Null),
        ];
        for (key, value) in cases {
            let mut document = reference_root();
            if let DocumentNode::Mapping(entries) = &mut document {
                entries.retain(|(name, _)| name != key);
                entries.push((key.to_string(), value.clone()));
            }
            let error =
                compile(&document, AgentKind::Root, None).expect_err("wrong container shape");
            assert_eq!(
                error,
                AgentSpecError::TypeMismatch {
                    path: key.to_string(),
                    expected: "a mapping",
                    found: kind_name(&value),
                },
                "{key}: {:?}",
                value
            );
        }

        // `guardrails.policies: [{yolo: true}]`: the list item must not reach the open row.
        let mut policies_list = reference_root();
        if let Some(DocumentNode::Mapping(entries)) = policies_list.get("guardrails").cloned() {
            let mut guardrails = entries;
            if let Some(slot) = guardrails.iter_mut().find(|(k, _)| k == "policies") {
                slot.1 = DocumentNode::Sequence(vec![mapping(vec![("yolo", scalar("true"))])]);
            }
            if let DocumentNode::Mapping(entries) = &mut policies_list {
                entries.retain(|(key, _)| key != "guardrails");
                entries.push(("guardrails".to_string(), DocumentNode::Mapping(guardrails)));
            }
        }
        let error = compile(&policies_list, AgentKind::Root, None)
            .expect_err("a list of policies is not a mapping");
        assert_eq!(
            error,
            AgentSpecError::TypeMismatch {
                path: "guardrails.policies".to_string(),
                expected: "a mapping keyed by name",
                found: "a list",
            }
        );

        let mut policies_scalar = reference_root();
        if let Some(DocumentNode::Mapping(entries)) = policies_scalar.get("guardrails").cloned() {
            let mut guardrails = entries;
            if let Some(slot) = guardrails.iter_mut().find(|(k, _)| k == "policies") {
                slot.1 = scalar("none");
            }
            if let DocumentNode::Mapping(entries) = &mut policies_scalar {
                entries.retain(|(key, _)| key != "guardrails");
                entries.push(("guardrails".to_string(), DocumentNode::Mapping(guardrails)));
            }
        }
        let error = compile(&policies_scalar, AgentKind::Root, None).expect_err("policies: none");
        assert_eq!(
            error,
            AgentSpecError::TypeMismatch {
                path: "guardrails.policies".to_string(),
                expected: "a mapping",
                found: "a scalar",
            }
        );
    }

    /// Review finding (P2): YAML `null` is not an empty string; required strings reject it.
    #[test]
    fn review_p2_null_is_rejected_for_required_scalars() {
        for (parent_key, field_path) in [
            ("", "name"),
            ("executor", "executor.type"),
            ("os_env", "os_env.cwd"),
        ] {
            let mut document = reference_root();
            let field = field_path.rsplit('.').next().unwrap();
            let target = if parent_key.is_empty() {
                &mut document
            } else {
                document.get_mut(parent_key).expect("parent")
            };
            if let DocumentNode::Mapping(entries) = target {
                for slot in entries.iter_mut() {
                    if slot.0 == field {
                        slot.1 = DocumentNode::Null;
                    }
                }
            }
            let error = compile(&document, AgentKind::Root, None).expect_err(field_path);
            assert_eq!(
                error,
                AgentSpecError::TypeMismatch {
                    path: field_path.to_string(),
                    expected: "a string",
                    found: "null",
                }
            );
        }
    }

    /// Review finding (P2): the typed pass reports the exact dotted path, including list
    /// indices, for missing fields, type mismatches and unknown enum values.
    #[test]
    fn review_p2_typed_pass_reports_exact_dotted_paths() {
        let mut missing_harness = reference_root();
        if let Some(DocumentNode::Mapping(entries)) = missing_harness.get("executor").cloned() {
            let mut executor = entries;
            if let Some(slot) = executor.iter_mut().find(|(k, _)| k == "config")
                && let DocumentNode::Mapping(config) = &mut slot.1
            {
                config.retain(|(k, _)| k != "harness");
            }
            if let DocumentNode::Mapping(entries) = &mut missing_harness {
                entries.retain(|(key, _)| key != "executor");
                entries.push(("executor".to_string(), DocumentNode::Mapping(executor)));
            }
        }
        let error = compile(&missing_harness, AgentKind::Root, None).expect_err("harness");
        assert_eq!(
            error,
            AgentSpecError::MissingField {
                path: "executor.config".to_string(),
                field: "harness".to_string(),
            }
        );

        let mut harness_list = reference_root();
        if let Some(DocumentNode::Mapping(entries)) = harness_list.get("executor").cloned() {
            let mut executor = entries;
            if let Some(slot) = executor.iter_mut().find(|(k, _)| k == "config")
                && let DocumentNode::Mapping(config) = &mut slot.1
            {
                for kv in config.iter_mut() {
                    if kv.0 == "harness" {
                        kv.1 = DocumentNode::Sequence(vec![]);
                    }
                }
            }
            if let DocumentNode::Mapping(entries) = &mut harness_list {
                entries.retain(|(key, _)| key != "executor");
                entries.push(("executor".to_string(), DocumentNode::Mapping(executor)));
            }
        }
        let error = compile(&harness_list, AgentKind::Root, None).expect_err("harness list");
        assert_eq!(
            error,
            AgentSpecError::TypeMismatch {
                path: "executor.config.harness".to_string(),
                expected: "a string",
                found: "a list",
            }
        );

        let mut bad_purpose = reference_root();
        if let Some(DocumentNode::Mapping(entries)) = bad_purpose.get("guardrails").cloned() {
            let mut guardrails = entries;
            if let Some(DocumentNode::Mapping(policies)) = guardrails
                .iter_mut()
                .find(|(k, _)| k == "policies")
                .map(|(_, v)| v)
            {
                for (_, policy) in policies.iter_mut() {
                    if let DocumentNode::Mapping(body) = policy {
                        for (_, arguments) in body.iter_mut() {
                            if let DocumentNode::Mapping(args) = arguments {
                                for (key, value) in args.iter_mut() {
                                    if key == "allowed_purposes" {
                                        *value = DocumentNode::Sequence(vec![
                                            scalar("implement"),
                                            scalar("yolo"),
                                        ]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let DocumentNode::Mapping(entries) = &mut bad_purpose {
                entries.retain(|(key, _)| key != "guardrails");
                entries.push(("guardrails".to_string(), DocumentNode::Mapping(guardrails)));
            }
        }
        let error = compile(&bad_purpose, AgentKind::Root, None).expect_err("bad purpose");
        assert_eq!(
            error,
            AgentSpecError::UnknownValue {
                path: "guardrails.policies.purpose_guard.arguments.allowed_purposes[1]".to_string(),
                value: "yolo".to_string(),
                expected: "explore, implement, review, search".to_string(),
            }
        );
    }

    fn reference_peer() -> DocumentNode {
        let mut peer = reference_root();
        if let DocumentNode::Mapping(entries) = &mut peer {
            entries.retain(|key| {
                !matches!(
                    key.0.as_str(),
                    "spawn" | "tools" | "async" | "cancellable" | "timers"
                )
            });
        }
        peer
    }

    /// B-15 on the peer document: the walk must visit every mapping of a peer too, and every
    /// inserted unknown key must be rejected at its exact path.
    #[test]
    fn b15_peer_document_is_covered_by_the_same_walk() {
        let reference = reference_peer();
        let visited = deny_unknown_fields(&reference, AgentKind::Peer).expect("peer is valid");
        let all_mappings: Vec<String> = reference
            .mappings()
            .into_iter()
            .map(|(path, _)| {
                if path.is_empty() {
                    "<root>".to_string()
                } else {
                    path
                }
            })
            .collect();
        assert_eq!(
            visited.len(),
            all_mappings.len(),
            "coverage: visited {visited:?}, peer has {all_mappings:?}"
        );
        for (path, _) in reference.mappings() {
            let path = if path.is_empty() {
                "<root>".to_string()
            } else {
                path
            };
            let mutated = insert_unknown(&reference, &path);
            let error = compile(&mutated, AgentKind::Peer, Some("polly"))
                .expect_err("an unknown key must be rejected on a peer");
            if path == "guardrails.policies" {
                assert!(
                    matches!(error, AgentSpecError::UnknownValue { .. }),
                    "{error}"
                );
                continue;
            }
            assert_eq!(
                error,
                AgentSpecError::UnknownField {
                    path: path.clone(),
                    field: "zz_unknown".to_string(),
                },
                "{path}"
            );
        }
    }

    /// A peer document that still carries a root-only key is rejected at the root.
    #[test]
    fn peer_with_root_only_tools_is_rejected() {
        let error = compile(&reference_root(), AgentKind::Peer, Some("polly"))
            .expect_err("tools is root-only");
        assert_eq!(
            error,
            AgentSpecError::UnknownField {
                path: "<root>".to_string(),
                field: "spawn".to_string(),
            }
        );
    }
}
