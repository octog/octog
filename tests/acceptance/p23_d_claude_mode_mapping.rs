// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Claude child-session admission and the mode-aware Permission Enforcement Point
//! (octog/octog#162, RFC 0057 amendment).
//!
//! The claude bridge has no `read-only` / `workspace-write` mode id, so both worker
//! modes are admitted in bridge mode `default`, and octog's PEP, not the bridge,
//! scopes the session from the admitted domain mode.
//!
//! Substitution statement: the unit-level row uses a temporary directory and the
//! `AcpEngineConfig` precondition checker with no process launch. The ignored rows
//! launch the real pinned `@agentclientprotocol/claude-agent-acp@0.117.1` bridge
//! and stop after `session/new` + `session/set_mode`; no model turn and no child
//! turn is performed, so they prove admission and the isolation metadata, not a
//! governed turn. Driving an actual edit-class `session/request_permission`
//! requires a model turn, which this contract does not authorise.
//!
//! The ignored real-bridge rows are native-Windows only, as required by #162
//! M-12/M-13.

use std::path::Path;

use octog::adapters::engines::acp::config::{
    AcpEngineConfig, CLAUDE_ISOLATION, CODEX_ISOLATION, IsolationPrecondition,
};
use octog::adapters::engines::acp::preset;
use octog::contracts::harness::ReadinessReason;
use octog::contracts::ports::{
    DirectMcpAccess, DirectMcpServer, PermissionMode, SessionOptions, SessionRole,
};

/// M-05: the claude isolation preconditions hold for every admitted worker mode,
/// because `session_metadata` no longer depends on the mode, and the check stays
/// strict (proven by a negative control that cannot produce the metadata).
#[test]
fn claude_isolation_preconditions_hold_for_every_worker_mode_and_stay_strict() {
    let launch = AcpEngineConfig::new("node", Path::new(env!("CARGO_MANIFEST_DIR")));
    let root = tempfile::tempdir().unwrap();
    let workdir = root.path().canonicalize().unwrap();
    let options_in = |mode: PermissionMode| SessionOptions {
        role: SessionRole::Worker,
        permission_mode: mode,
        workdir: workdir.to_str().unwrap().to_owned(),
        ..SessionOptions::default()
    };
    for required in [
        IsolationPrecondition::ClaudeSettingSourcesEmpty,
        IsolationPrecondition::ClaudeHooksDisabled,
        IsolationPrecondition::ClaudeStrictMcpConfig,
    ] {
        assert!(CLAUDE_ISOLATION.requires(required));
        assert!(required.checked());
    }
    for mode in [
        PermissionMode::Default,
        PermissionMode::ReadOnly,
        PermissionMode::WorkspaceWrite,
    ] {
        launch
            .verify_isolation_preconditions(
                preset::CLAUDE_CODE.engine_id,
                &options_in(mode),
                &CLAUDE_ISOLATION,
            )
            .unwrap_or_else(|error| {
                panic!("{mode:?} claude worker must be admitted: {error:?}");
            });
    }
    let failed = launch.verify_isolation_preconditions(
        preset::CODEX.engine_id,
        &options_in(PermissionMode::ReadOnly),
        &CLAUDE_ISOLATION,
    );
    assert_eq!(
        failed,
        Err(ReadinessReason::AttestationFailed),
        "the claude preconditions must refuse an engine that carries no claude metadata"
    );
    // Same claude engine and profile, but an option that violates a checked
    // precondition: the checker must refuse rather than shortcut claude.
    let mut with_mount = options_in(PermissionMode::ReadOnly);
    with_mount.mcp_servers.push(DirectMcpServer {
        name: "fs".to_owned(),
        command: "fs-mcp".to_owned(),
        args: Vec::new(),
        access: DirectMcpAccess::ReadOnlyLocal,
    });
    assert_eq!(
        launch.verify_isolation_preconditions(
            preset::CLAUDE_CODE.engine_id,
            &with_mount,
            &CLAUDE_ISOLATION,
        ),
        Err(ReadinessReason::AttestationFailed),
        "a claude engine must still fail when a checked precondition is violated"
    );
    // The codex profile's own preconditions are untouched by the claude change.
    launch
        .verify_isolation_preconditions(
            preset::CODEX.engine_id,
            &options_in(PermissionMode::ReadOnly),
            &CODEX_ISOLATION,
        )
        .expect("codex ReadOnly admission is unchanged");
}

/// M-12: a ReadOnly claude worker is admitted by the real pinned bridge in
/// `default` mode, with the isolation metadata on `session/new`.
///
/// No model turn is driven: the row proves `session/new` + `session/set_mode`
/// admission only. The deny-ALL behaviour itself is covered by the unit row
/// `a_read_only_claude_worker_is_denied_everything_before_the_handler`.
#[cfg(windows)]
#[tokio::test]
#[ignore = "requires the pinned Claude ACP bridge in the npm cache"]
async fn claude_readonly_worker_is_admitted_by_the_real_bridge() {
    claude_worker_is_admitted_by_the_real_bridge(PermissionMode::ReadOnly).await;
}

/// M-13: a WorkspaceWrite claude worker is admitted by the real pinned bridge in
/// `default` mode, with the isolation metadata on `session/new`.
///
/// No model turn is driven: the in-worktree / out-of-worktree path rule is
/// covered by the unit row `a_workspace_write_claude_worker_allows_only_in_worktree_edits`.
#[cfg(windows)]
#[tokio::test]
#[ignore = "requires the pinned Claude ACP bridge in the npm cache"]
async fn claude_workspace_write_worker_is_admitted_by_the_real_bridge() {
    claude_worker_is_admitted_by_the_real_bridge(PermissionMode::WorkspaceWrite).await;
}

/// Launches the real pinned claude bridge, performs `session/new` +
/// `session/set_mode` for a worker with `mode`, and closes the session. Any
/// admission failure is reported verbatim, which is the exact shape #162 fixes.
#[cfg(windows)]
async fn claude_worker_is_admitted_by_the_real_bridge(mode: PermissionMode) {
    use octog::adapters::engines::acp::AcpEngine;
    use octog::adapters::engines::acp::config::resolve_executable;
    use octog::adapters::engines::acp::readiness::{BridgeArtifact, cached_bridge};
    use octog::contracts::ports::ExecutionEnginePort;
    use octog::kernel::permission::DenyAllTools;
    use std::path::PathBuf;
    use std::sync::Arc;

    let root = tempfile::tempdir().expect("temporary root");
    let selected = preset::CLAUDE_CODE;
    let cache = PathBuf::from(std::env::var_os("npm_config_cache").expect("set npm_config_cache"));
    let node = resolve_executable("node").expect("node on PATH");
    let bundles = cached_bridge(&cache, &selected).expect("pre-warmed cache");
    let [modules] = bundles.as_slice() else {
        panic!("expected one pinned bundle");
    };
    let artifact = BridgeArtifact::resolve(&selected, modules, &node).expect("pinned bridge");
    let config = artifact
        .config(&root.path().join("data"))
        .expect("bridge config")
        .vendor(Some(selected.vendor.to_owned()));
    let engine =
        AcpEngine::new(selected.engine_id, config, Arc::new(DenyAllTools)).expect("pinned engine");
    let options = SessionOptions {
        role: SessionRole::Worker,
        permission_mode: mode,
        workdir: root.path().canonicalize().unwrap().display().to_string(),
        ..SessionOptions::default()
    };
    let session = engine
        .create_session(options)
        .await
        .unwrap_or_else(|error| panic!("{mode:?} claude worker must be admitted: {error}"));
    session.close().await.expect("close");
}
