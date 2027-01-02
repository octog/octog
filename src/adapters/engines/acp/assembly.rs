// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Assembling the ACP `session/new` request from [`SessionOptions`] (RFC 0006 §2.6 item 4, P23-B B-12).
//!
//! Pure: no I/O and no process. The handshake's `InitializeResponse` decides what may be sent,
//! because the protocol forbids sending `systemPrompt` to an agent that did not advertise it and
//! forbids a mode the agent did not advertise. MCP servers are passed in the SDK's stdio form
//! with `env` as the array of `{name, value}` the schema defines (never the object form).

use std::path::PathBuf;

use agent_client_protocol::v1::schema::{
    ContentBlock, EnvVariable, McpServer, McpServerStdio, NewSessionRequest, SessionCapabilities,
    SetSessionModeRequest, SystemPrompt, SystemPromptMode, TextContent,
};

use crate::contracts::errors::{AgentError, EngineError};
use crate::contracts::ports::{SessionOptions, SessionRole, SystemPromptMode as SpecMode};
use crate::contracts::readiness::CapabilityManifest;
use crate::kernel::json_digest::canonical_sha256;

/// The one ACP mode id a harness plugin worker session runs in (octog/octog#168 D3).
pub(super) const PLUGIN_WORKER_MODE_ID: &str = "default";

/// Derive the wire mode id from the preset and the immutable session options
/// together. It is part of the launch digest and of the `session/set_mode`
/// request the driver sends right after `session/new`.
pub(super) fn mode_id(engine: &str, options: &SessionOptions) -> Option<&'static str> {
    options.validate().ok()?;
    let Some(preset) = super::preset::PRESETS
        .iter()
        .find(|preset| preset.engine_id == engine)
    else {
        // A harness plugin has no preset mode vocabulary (octog/octog#168 D3): its worker
        // session runs in the one ACP `default` mode, and octog's PermissionMode is
        // enforced by the Permission Handler, never delegated to the bridge. The id still
        // rides the launch digest and the `session/set_mode` request like a built-in's.
        return (options.role == SessionRole::Worker).then_some(PLUGIN_WORKER_MODE_ID);
    };
    preset.mode_id(options.permission_mode)
}

/// Builds the `session/new` request for `options` against the agent's advertised session
/// capabilities.
pub fn new_session_request(
    options: &SessionOptions,
    capabilities: &SessionCapabilities,
) -> NewSessionRequest {
    session_request(
        options,
        capabilities,
        true,
        super::preset::CLAUDE_CODE.engine_id,
    )
}

/// The `_meta.octog` key carrying the launch digest to the bridge.
pub(super) const LAUNCH_DIGEST_KEY: &str = "launchDigest";

/// The manifest a bridge answered under `_meta.octog` on `session/set_mode`, or
/// `None` when it answered nothing, something malformed, or something that
/// does not satisfy the contract (wrong version, missing source). Nothing
/// here repairs a partial answer: an unadmissible manifest is no manifest.
pub(super) fn answered_manifest(
    meta: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Option<CapabilityManifest> {
    let manifest: CapabilityManifest = serde_json::from_value(
        meta?
            .get(crate::contracts::readiness::CAPABILITY_MANIFEST_KEY)?
            .clone(),
    )
    .ok()?;
    manifest.is_admissible().then_some(manifest)
}

/// Build the `session/new` request for the live handshake, the launch digest
/// octog computes from the whole launch (`session/new` plus the mode octog
/// will set right after), and the `session/set_mode` request carrying the
/// same `_meta.octog.launchDigest`. The bridge echoes that digest so the
/// manifest is bound to the launch; `launch_digest` excludes the echo field,
/// so a bridge cannot influence the value octog compares against. The
/// `session_id` is filled in by the driver once `session/new` answers.
pub(super) fn launch_request(
    engine_id: &str,
    options: &SessionOptions,
    capabilities: &SessionCapabilities,
    isolated: bool,
    mode: Option<&'static str>,
) -> Result<(NewSessionRequest, SetSessionModeRequest, String), AgentError> {
    let request = session_request(options, capabilities, isolated, engine_id);
    let digest = launch_digest(&request, mode)?;
    let mut request = request;
    let mut meta = request.meta.take().unwrap_or_default();
    carry_launch_digest(&mut meta, &digest)?;
    request.meta = Some(meta);
    let set_mode = SetSessionModeRequest::new(
        String::new(),
        mode.ok_or(AgentError::Engine(EngineError::Admission(
            crate::contracts::harness::ReadinessReason::ModeUnsupported,
        )))?,
    );
    let mut set_meta = serde_json::Map::new();
    carry_launch_digest(&mut set_meta, &digest)?;
    Ok((request, set_mode.meta(set_meta), digest))
}

fn carry_launch_digest(
    meta: &mut serde_json::Map<String, serde_json::Value>,
    digest: &str,
) -> Result<(), AgentError> {
    let octog = meta
        .entry(crate::contracts::readiness::CAPABILITY_MANIFEST_KEY.to_owned())
        .or_insert_with(|| serde_json::Value::Object(Default::default()));
    octog
        .as_object_mut()
        .ok_or_else(|| {
            AgentError::Engine(EngineError::StartupFailed {
                engine: "acp".to_owned(),
                reason: "session request meta is not an object".to_owned(),
            })
        })?
        .insert(
            LAUNCH_DIGEST_KEY.to_owned(),
            serde_json::Value::String(digest.to_owned()),
        );
    Ok(())
}

/// Digest of the launch octog is about to perform: the `session/new`
/// request and the mode it will set immediately afterwards. A bridge echoes
/// it in its capability manifest so the manifest is bound to the cwd, MCP
/// mounts, settings tier and effective mode octog actually asked for
/// (octog/octog#115). Computed before anything leaves octog, so the
/// comparison value never comes from the bridge. The echo field is excluded
/// (and an `_meta.octog` left empty by that removal is dropped), so the
/// request as sent digests exactly like the bare request.
pub fn launch_digest(
    request: &NewSessionRequest,
    mode: Option<&str>,
) -> Result<String, AgentError> {
    let mut value = serde_json::to_value(request).map_err(|_| EngineError::StartupFailed {
        engine: "acp".to_owned(),
        reason: "session request is not serializable".to_owned(),
    })?;
    if let Some(meta) = value
        .get_mut("_meta")
        .and_then(serde_json::Value::as_object_mut)
    {
        let key = crate::contracts::readiness::CAPABILITY_MANIFEST_KEY;
        let emptied = meta.get_mut(key).and_then(|octog| {
            octog
                .as_object_mut()
                .map(|octog| octog.remove(LAUNCH_DIGEST_KEY).is_some() && octog.is_empty())
        }) == Some(true);
        if emptied {
            meta.remove(key);
        }
    }
    Ok(canonical_sha256(&serde_json::json!({
        "session_new": value,
        "set_mode": mode,
    })))
}

/// Generic ACP transports do not receive built-in bridge extensions.
pub(super) fn session_request(
    options: &SessionOptions,
    capabilities: &SessionCapabilities,
    isolated: bool,
    engine_id: &str,
) -> NewSessionRequest {
    // Direct mounts and the brain tool mount are two distinct sources that are both serialized
    // into `mcp_servers`; neither can widen the other (octog/octog#107 v1.2 §3). The brain
    // mount is appended after the direct mounts so a reader can tell them apart.
    let mut servers: Vec<McpServer> = options.mcp_servers.iter().map(mcp_server).collect();
    if let Some(mount) = &options.brain_tools {
        servers.push(brain_tool_server(mount));
    }
    let mut request = NewSessionRequest::new(PathBuf::from(&options.workdir)).mcp_servers(servers);
    if isolated && let Some(meta) = super::config::session_metadata(engine_id) {
        request = request.meta(meta);
    }
    if let Some(spec) = &options.system_prompt
        && let Some(prompt) = system_prompt(spec, capabilities)
    {
        request = request.system_prompt(prompt);
    }
    request
}

/// One direct mount in SDK form: stdio only, `env` as the array of `{name, value}`.
///
/// `DirectMcpServer` carries no environment today, so the array is empty; the shape is still
/// the array form so a future `env` field cannot accidentally become the rejected object form.
pub fn mcp_server(server: &crate::contracts::ports::DirectMcpServer) -> McpServer {
    McpServer::Stdio(
        McpServerStdio::new(server.name.clone(), PathBuf::from(&server.command))
            .args(server.args.clone())
            .env(Vec::<EnvVariable>::new()),
    )
}

/// The brain tool mount in SDK form: stdio, no environment (the relay reads the bridge dir).
pub fn brain_tool_server(mount: &crate::contracts::ports::BrainToolMount) -> McpServer {
    McpServer::Stdio(
        McpServerStdio::new(mount.name.clone(), PathBuf::from(&mount.command))
            .args(mount.args.clone())
            .env(Vec::<EnvVariable>::new()),
    )
}

/// The system prompt if, and only if, the agent lets octog send it.
///
/// - no `sessionCapabilities.systemPrompt` -> `None` (the protocol forbids sending it);
/// - `override` requested but not advertised -> sent as `append`, the mode every advertising
///   agent supports, rather than an error the agent would reject the session for.
pub fn system_prompt(
    spec: &crate::contracts::ports::SystemPromptSpec,
    capabilities: &SessionCapabilities,
) -> Option<SystemPrompt> {
    let advertised = capabilities.system_prompt.as_ref()?;
    let mode = match spec.mode {
        SpecMode::Append => SystemPromptMode::Append,
        SpecMode::Override => match advertised.mode.as_ref() {
            Some(mode) if mode.override_.is_some() => SystemPromptMode::Override,
            _ => SystemPromptMode::Append,
        },
    };
    Some(
        SystemPrompt::new(vec![ContentBlock::Text(TextContent::new(
            spec.text.clone(),
        ))])
        .mode(mode),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::ports::{DirectMcpAccess, DirectMcpServer, PermissionMode, SessionRole};
    use crate::contracts::skills::SkillRef;

    #[test]
    fn launch_digest_tracks_the_effective_launch_configuration() {
        let base = launch_digest(
            &new_session_request(&options(), &capabilities(None)),
            Some("default"),
        )
        .unwrap();
        let same = launch_digest(
            &new_session_request(&options(), &capabilities(None)),
            Some("default"),
        )
        .unwrap();
        assert_eq!(base, same);
        let mut moved = options();
        moved.workdir = "/elsewhere".to_owned();
        assert_ne!(
            base,
            launch_digest(
                &new_session_request(&moved, &capabilities(None)),
                Some("default")
            )
            .unwrap()
        );
        let mut mounted = options();
        mounted.mcp_servers.clear();
        assert_ne!(
            base,
            launch_digest(
                &new_session_request(&mounted, &capabilities(None)),
                Some("default")
            )
            .unwrap()
        );
        // The settings tier octog asks for rides in `_meta.claudeCode`, so
        // the bridge that receives a different tier answers a different echo.
        let mut isolated = session_request(
            &options(),
            &capabilities(None),
            true,
            crate::adapters::engines::acp::preset::CLAUDE_CODE.engine_id,
        );
        isolated = isolated.meta(
            serde_json::json!({"claudeCode": {"options": {
            "settingSources": []}}})
            .as_object()
            .cloned(),
        );
        assert_ne!(base, launch_digest(&isolated, Some("default")).unwrap());
        // The mode octog sets right after `session/new` is part of the launch:
        // a bridge attesting another mode answers another echo.
        assert_ne!(
            base,
            launch_digest(
                &new_session_request(&options(), &capabilities(None)),
                Some("read-only")
            )
            .unwrap()
        );
        assert_ne!(
            base,
            launch_digest(&new_session_request(&options(), &capabilities(None)), None).unwrap()
        );
    }

    #[test]
    fn launch_request_carries_one_digest_on_both_requests() {
        let (new, set_mode, digest) = launch_request(
            crate::adapters::engines::acp::preset::CLAUDE_CODE.engine_id,
            &options(),
            &capabilities(None),
            true,
            Some("default"),
        )
        .unwrap();
        let echo = |request: &serde_json::Value| {
            request["_meta"]["octog"]["launchDigest"]
                .as_str()
                .map(str::to_owned)
        };
        let new = serde_json::to_value(new).unwrap();
        let set_mode = serde_json::to_value(set_mode).unwrap();
        assert_eq!(echo(&new).as_deref(), Some(digest.as_str()));
        assert_eq!(echo(&set_mode).as_deref(), Some(digest.as_str()));
        // The digest octog compares against never includes the echo field: the
        // request as sent (carrying the echo) digests exactly like the bare
        // request for the same launch.
        let sent: NewSessionRequest = serde_json::from_value(new).unwrap();
        assert_eq!(
            launch_digest(&sent, Some("default")).unwrap(),
            launch_digest(
                &session_request(
                    &options(),
                    &capabilities(None),
                    true,
                    crate::adapters::engines::acp::preset::CLAUDE_CODE.engine_id,
                ),
                Some("default")
            )
            .unwrap()
        );
        assert!(
            launch_request(
                crate::adapters::engines::acp::preset::CLAUDE_CODE.engine_id,
                &options(),
                &capabilities(None),
                true,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn generic_transports_do_not_receive_preset_metadata() {
        let request = session_request(
            &options(),
            &capabilities(None),
            false,
            crate::adapters::engines::acp::preset::CLAUDE_CODE.engine_id,
        );
        assert!(
            serde_json::to_value(request)
                .unwrap()
                .get("_meta")
                .is_none()
        );
    }

    #[test]
    fn run_requests_only_encode_admitted_modes_and_isolate_settings() {
        use super::super::preset::{CLAUDE_CODE, CODEX};
        let mut options = options();
        // Mode ids do not depend on mounts, and Phase 23-D refuses every direct mount at
        // `validate()` (octog/octog#173 D3(c)); the mount is pinned by the m01 row above.
        options.mcp_servers.clear();
        for (mode, expected) in [
            (PermissionMode::Default, "default"),
            (PermissionMode::ReadOnly, "read-only"),
            (PermissionMode::WorkspaceWrite, "workspace-write"),
        ] {
            options.role = SessionRole::Worker;
            options.permission_mode = mode;
            options.validate().unwrap();
            let first = mode_id(CLAUDE_CODE.engine_id, &options);
            let second = mode_id(CODEX.engine_id, &options);
            // RFC 0057 amendment: the claude bridge has no read-only or
            // workspace-write id, so every admitted worker mode runs in `default`
            // and the octog PEP, not the bridge mode, scopes the session.
            assert_eq!(first, Some("default"));
            assert_eq!(second.is_some(), mode != PermissionMode::Default);
            // A harness plugin (octog/octog#168 D3) has no preset vocabulary: every
            // admitted worker mode rides on the one ACP `default` id.
            assert_eq!(mode_id("acp:other", &options), Some("default"));
            assert_eq!(second.or(first), Some(expected));
            // The same id rides on the `session/set_mode` request the driver
            // sends, which is the shape the bridge acknowledges.
            let claude_mode = first.unwrap();
            assert_eq!(
                serde_json::to_value(SetSessionModeRequest::new("sid", claude_mode)).unwrap(),
                serde_json::json!({"sessionId":"sid","modeId":claude_mode})
            );
            let new =
                serde_json::to_value(new_session_request(&options, &capabilities(None))).unwrap();
            // The claude isolation block rides on `session/new` for every admitted
            // mode, so a ReadOnly or WorkspaceWrite claude worker keeps it too.
            assert_eq!(
                new["_meta"]["claudeCode"]["options"],
                serde_json::json!({
                    "settingSources": [], "settings":{"disableAllHooks":true},
                    "strictMcpConfig":true,
                    "allowDangerouslySkipPermissions":false
                })
            );
            // The codex bridge receives no claude block.
            let codex_new = serde_json::to_value(session_request(
                &options,
                &capabilities(None),
                true,
                CODEX.engine_id,
            ))
            .unwrap();
            assert!(codex_new.get("_meta").is_none());
        }
        options.role = SessionRole::Brain;
        options.permission_mode = PermissionMode::WorkspaceWrite;
        assert!(matches!(
            options.validate(),
            Err(crate::contracts::errors::AgentError::Engine(
                crate::contracts::errors::EngineError::Admission(
                    crate::contracts::harness::ReadinessReason::ModeUnsupported
                )
            ))
        ));
        assert!(mode_id(CODEX.engine_id, &options).is_none());
    }

    fn options() -> SessionOptions {
        SessionOptions {
            workdir: "/work".to_string(),
            mcp_servers: vec![DirectMcpServer {
                name: "fs".to_string(),
                command: "/bin/fs-mcp".to_string(),
                args: vec!["--ro".to_string()],
                access: DirectMcpAccess::ReadOnlyLocal,
            }],
            system_prompt: Some(crate::contracts::ports::SystemPromptSpec {
                mode: SpecMode::Override,
                text: "You are the brain.".to_string(),
            }),
            skills: vec![SkillRef {
                slug: "fanout".to_string(),
            }],
            ..SessionOptions::default()
        }
    }

    fn capabilities(override_mode: Option<bool>) -> SessionCapabilities {
        let mut caps = SessionCapabilities::default();
        caps.system_prompt = override_mode.map(|_| {
            let mut mode =
                agent_client_protocol::v1::schema::SessionSystemPromptModeCapabilities::default();
            mode.override_ = Some(Default::default());
            let mut prompt =
                agent_client_protocol::v1::schema::SessionSystemPromptCapabilities::default();
            prompt.mode = Some(mode);
            prompt
        });
        caps
    }

    /// B-12: the request carries `systemPrompt` (mode honoured) and `mcpServers[].env` in the
    /// array form, recorded via the serialized request (the test double for the wire).
    #[test]
    fn b12_request_carries_system_prompt_and_array_env() {
        let request = new_session_request(&options(), &capabilities(Some(true)));
        let json = serde_json::to_value(&request).expect("serialize");
        assert_eq!(json["cwd"], "/work");
        assert_eq!(json["systemPrompt"]["mode"], "override");
        assert_eq!(
            json["systemPrompt"]["content"][0]["text"],
            "You are the brain."
        );
        let servers = json["mcpServers"].as_array().expect("array");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0]["name"], "fs");
        assert_eq!(servers[0]["command"], "/bin/fs-mcp");
        assert_eq!(servers[0]["args"], serde_json::json!(["--ro"]));
        assert_eq!(
            servers[0]["env"],
            serde_json::json!([]),
            "env must be an array"
        );
        assert!(
            servers[0]["env"].is_array(),
            "object form must never be produced"
        );
    }

    /// No advertised `systemPrompt` -> the field is omitted entirely (protocol requirement).
    #[test]
    fn b12_system_prompt_is_omitted_without_the_capability() {
        let request = new_session_request(&options(), &capabilities(None));
        let json = serde_json::to_value(&request).expect("serialize");
        assert!(json.get("systemPrompt").is_none());
    }

    /// `override` requested but only `append` advertised -> downgraded to `append`, not sent as
    /// an unsupported mode.
    #[test]
    fn b12_override_falls_back_to_append_when_not_advertised() {
        let mut caps = SessionCapabilities::default();
        caps.system_prompt = Some(Default::default());
        let request = new_session_request(&options(), &caps);
        let json = serde_json::to_value(&request).expect("serialize");
        assert_eq!(json["systemPrompt"]["mode"], "append");
    }

    /// No system prompt requested -> nothing is sent even when the agent advertises it.
    #[test]
    fn b12_no_prompt_requested_sends_none() {
        let mut opts = options();
        opts.system_prompt = None;
        let request = new_session_request(&opts, &capabilities(Some(true)));
        let json = serde_json::to_value(&request).expect("serialize");
        assert!(json.get("systemPrompt").is_none());
    }

    /// M-01 (octog/octog#107 v1.2): the brain tool mount is serialized as exactly one stdio
    /// entry after the direct mounts, and `launchDigest` covers it.
    #[test]
    fn m01_brain_tool_mount_serializes_into_mcp_servers_and_the_launch_digest() {
        use crate::contracts::ports::BrainToolMount;
        let mut mounted = options();
        mounted.role = SessionRole::Brain;
        mounted.brain_tools = Some(BrainToolMount {
            name: "octog".to_string(),
            command: "/bin/octog".to_string(),
            args: vec!["mcp".to_string(), "serve".to_string()],
        });
        mounted
            // Phase 23-D refuses every direct mount at `validate()` (octog/octog#173 D3(c));
            // this row pins the serialization order only, so the brain-mount half is
            // validated on its own.
            .validate_brain_tool_mount()
            .expect("brain mount is admitted on a brain session");
        let request = new_session_request(&mounted, &capabilities(None));
        let json = serde_json::to_value(&request).expect("serialize");
        let servers = json["mcpServers"].as_array().expect("array");
        assert_eq!(servers.len(), 2, "one direct mount plus one brain mount");
        assert_eq!(servers[0]["name"], "fs");
        assert_eq!(servers[1]["name"], "octog");
        assert_eq!(servers[1]["command"], "/bin/octog");
        assert_eq!(servers[1]["args"], serde_json::json!(["mcp", "serve"]));
        assert_eq!(servers[1]["env"], serde_json::json!([]));

        let mut bare = mounted.clone();
        bare.brain_tools = None;
        assert_ne!(
            launch_digest(&request, Some("default")).unwrap(),
            launch_digest(
                &new_session_request(&bare, &capabilities(None)),
                Some("default")
            )
            .unwrap(),
            "the launch digest must cover the brain mount"
        );
    }
}
