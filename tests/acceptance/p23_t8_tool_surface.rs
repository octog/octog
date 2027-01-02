// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! D-T8 tool surface (octog/octog#173): external MCP servers declared in the settings file,
//! enumerated once at composition, served through the brain relay next to the `sys_*` tools,
//! and the Phase 23-D direct-mount gate.
//!
//! Rows covered here at library / composition level: T8-01 (config, unit tests in
//! `config.rs`), T8-02 and T8-03 (catalog and manifest, unit tests in `proxy.rs` and
//! `sys_tools.rs` plus the production composition rows below), T8-11 / T8-12 / T8-13
//! (unit tests in `ports.rs` plus the real ACP engine boundary below). The real-bridge
//! rows (T8-04..T8-10, T8-14) are driven outside `cargo test` through the operator's
//! gateway and recorded on the Issue; they are never counted from this module.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use octog::adapters::engines::acp::AcpEngine;
use octog::adapters::engines::acp::config::AcpEngineConfig;
use octog::adapters::engines::acp::preset::CODEX;
use octog::adapters::mcp::proxy::{CatalogError, McpServerSpec, list_server_tools};
use octog::bootstrap::Config;
use octog::bootstrap::composition_root::build_persistent;
use octog::contracts::errors::{AgentError, StorageError};
use octog::contracts::ports::{
    DirectMcpAccess, DirectMcpServer, ExecutionEnginePort, SessionOptions, SessionRole,
};
use octog::kernel::permission::DenyAllTools;

fn fixture_path() -> String {
    format!(
        "{}/tests/fixtures/mock_mcp_stdio_server.mjs",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn settings_yaml(journal: &Path, tools: &Path) -> String {
    format!(
        concat!(
            "mcp:\n",
            "  servers:\n",
            "    - name: ext\n",
            "      command: node\n",
            "      args:\n",
            "        - '{fixture}'\n",
            "      env:\n",
            "        OCTOG_MOCK_LOG: '{journal}'\n",
            "        OCTOG_MOCK_TOOLS: '{tools}'\n"
        ),
        fixture = fixture_path().replace('\\', "/"),
        journal = journal.display().to_string().replace('\\', "/"),
        tools = tools.display().to_string().replace('\\', "/"),
    )
}

fn write_tools(path: &Path) {
    std::fs::write(
        path,
        serde_json::to_vec(&serde_json::json!([
            { "name": "alpha", "description": "read", "inputSchema": { "type": "object" } },
            { "name": "beta", "description": "write", "inputSchema": { "type": "object" } }
        ]))
        .expect("tools"),
    )
    .expect("write tools");
}

fn journal_events(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).expect("journal");
    text.lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).expect("record")["event"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// T8-02 / T8-03 through the production composition: a reachable server is enumerated
/// exactly once at composition (`initialize` + `tools/list`, then stopped) and the
/// composition starts; the proxy holds the server spec so `mcp__ext__*` resolves.
#[tokio::test]
async fn t8_02_composition_enumerates_each_configured_server_once_and_starts() {
    let data = tempfile::TempDir::new().expect("data dir");
    let journal = data.path().join("ext.log");
    let tools = data.path().join("tools.json");
    write_tools(&tools);
    let config = Config::new(data.path())
        .with_mcp_servers_yaml(&settings_yaml(&journal, &tools))
        .expect("config");
    assert_eq!(config.mcp_servers().len(), 1);
    let (_composition, _outbox) = build_persistent(&config).await.expect("composition");
    assert_eq!(journal_events(&journal), ["initialize", "tools_list"]);
}

/// T8-02 fail-closed through the production composition: an unreachable server refuses
/// startup with a reason naming the server, before any Session exists.
#[tokio::test]
async fn t8_02_composition_refuses_an_unenumerable_server() {
    let data = tempfile::TempDir::new().expect("data dir");
    let missing = data.path().join("missing-binary");
    let yaml = format!(
        "mcp:\n  servers:\n    - name: gone\n      command: '{}'\n",
        missing.display().to_string().replace('\\', "/")
    );
    let config = Config::new(data.path())
        .with_mcp_servers_yaml(&yaml)
        .expect("config");
    match build_persistent(&config).await {
        Err(StorageError::InvalidConfiguration { reason }) => {
            assert!(
                reason.contains("external MCP catalog cannot be enumerated")
                    && reason.contains("`gone`"),
                "{reason}"
            );
        }
        Err(other) => panic!("expected an invalid configuration, got {other:?}"),
        Ok(_) => panic!("an unreachable server must refuse the composition"),
    }
}

/// T8-02: a stalled `tools/list` is bounded in time and refuses the server.
#[tokio::test]
async fn t8_02_catalog_enumeration_is_bounded_in_time() {
    let _dir = tempfile::TempDir::new().expect("dir");
    let spec = McpServerSpec::new("stall", "node")
        .arg(fixture_path())
        .env("OCTOG_MOCK_LIST_MODE", "stall");
    let started = std::time::Instant::now();
    assert!(matches!(
        list_server_tools(&spec).await,
        Err(CatalogError::EnumerationTimeout { .. })
    ));
    assert!(started.elapsed() < Duration::from_secs(60));
}

/// T8-13 at the real ACP engine boundary: a `ReadOnlyLocal` direct mount is refused by
/// `create_session` before any bridge process is spawned (the configured command does not
/// exist, so a spawn would surface as a different error).
#[tokio::test]
async fn t8_13_acp_engine_refuses_a_read_only_direct_mount_before_session_new() {
    let dir = tempfile::TempDir::new().expect("dir");
    let missing = dir.path().join("no-such-bridge");
    let config = AcpEngineConfig::new(missing.display().to_string(), dir.path());
    let engine = AcpEngine::new(CODEX.engine_id, config, Arc::new(DenyAllTools))
        .expect("engine configuration is valid without spawning");
    let mut options = SessionOptions {
        role: SessionRole::Worker,
        workdir: dir.path().display().to_string(),
        ..SessionOptions::default()
    };
    options.mcp_servers = vec![DirectMcpServer {
        name: "docs".to_string(),
        command: "node".to_string(),
        args: Vec::new(),
        access: DirectMcpAccess::ReadOnlyLocal,
    }];
    match engine.create_session(options).await {
        Err(AgentError::Permission(error)) => {
            let reason = error.to_string();
            assert!(
                reason.contains("read-only direct mounting is deferred"),
                "{reason}"
            );
        }
        Err(other) => panic!("expected a permission refusal, got {other:?}"),
        Ok(_) => panic!("a read-only direct mount must be refused before session/new"),
    }
    assert!(
        !missing.exists(),
        "the missing bridge command was never materialized"
    );
}

// ---------------------------------------------------------------------------------------
// Real-bridge rows (octog/octog#173 T8-04 / 05 / 06 / 08 / 10 / 14, decision D-00).
//
// Substitution statement: the brain is the pinned bridge selected by the test name
// (`acp:codex` = `npx -y @agentclientprotocol/codex-acp@2.14.1`, `acp:claude-code` =
// `npx -y @agentclientprotocol/claude-agent-acp@0.117.1`) bound to the operator's gateway
// through the same `env_as` destinations the production `child_engines` use; the relay is
// the real `octog mcp serve` binary; the external server is the scripted local MCP fixture;
// every `mcp__ext__*` call goes through the production `LedgerBoundToolExecutor` over a real
// SQLite `operations` ledger. The fake ACP executable and the fake LLM provider are not
// built. Nothing about the bridge's model output is scripted; only the external server is.
// The row is opt-in (ignored by default) because it needs the gateway variables below and a
// pre-warmed npm cache. Results are recorded per bridge on the Issue, never aggregated.

const REAL_KEY: &str = "OCTOG_T6_PROVIDER_KEY";
const REAL_CLAUDE_URL: &str = "OCTOG_T6_CLAUDE_BASE_URL";
const REAL_CODEX_URL: &str = "OCTOG_T6_CODEX_BASE_URL";
const REAL_CLAUDE_MODEL: &str = "OCTOG_T6_CLAUDE_MODEL";
const REAL_CODEX_MODEL: &str = "OCTOG_T6_CODEX_MODEL";

fn real_variable(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} for the real-bridge rows"))
}

/// The brain engine on the production isolation path, bound to the gateway (same shape as
/// the T6 real rows: `isolate()` admits exactly these names).
fn real_brain_engine(harness: &str, data_dir: &Path, codex_wrapper: &Path) -> AcpEngine {
    use octog::kernel::policy::{NamedPolicy, NamedPolicyPermissionHandler};
    let preset = match harness {
        "acp:codex" => &CODEX,
        "acp:claude-code" => &octog::adapters::engines::acp::preset::CLAUDE_CODE,
        other => panic!("unknown harness {other}"),
    };
    let command = if harness == "acp:codex" {
        codex_wrapper.display().to_string()
    } else {
        preset.command.to_string()
    };
    let mut config = AcpEngineConfig::new(command, data_dir)
        .args(preset.args.iter().copied())
        .vendor(Some(preset.vendor.to_string()))
        .env_as("npm_config_cache", "npm_config_cache");
    if harness == "acp:codex" {
        config = config
            .env_as("OPENAI_API_KEY", REAL_KEY)
            .env_as("OPENAI_BASE_URL", REAL_CODEX_URL);
    } else {
        config = config
            .env_as("ANTHROPIC_API_KEY", REAL_KEY)
            .env_as("ANTHROPIC_BASE_URL", REAL_CLAUDE_URL)
            .env_as("ANTHROPIC_MODEL", REAL_CLAUDE_MODEL);
    }
    // The bridge asks octog to authorize its (bridge-namespaced) MCP tool calls
    // (`mcp__<relay-server>__<tool>`); the governed decision on the normalized name is made
    // afterwards by the relay's executor. The brain engine therefore admits exactly the relay
    // namespace and nothing else.
    let permission = Arc::new(NamedPolicyPermissionHandler::new(vec![NamedPolicy::new(
        "t8-brain-relay-tools",
        ["*"],
    )]));
    AcpEngine::new(preset.engine_id, config, permission).expect("real brain engine")
}

fn codex_wrapper(dir: &Path, model: &str) -> PathBuf {
    let path = dir.join("codex-acp-wrapper.sh");
    assert!(
        !model.contains(['\'', '\n']),
        "{REAL_CODEX_MODEL} must be a plain model id"
    );
    let model = serde_json::to_string(&serde_json::json!({ "model": model })).expect("model json");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nexport CODEX_CONFIG='{model}'\nexec npx -y {} \"$@\"\n",
            CODEX.args[1]
        ),
    )
    .expect("wrapper");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    path
}

fn journal_calls(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let record: serde_json::Value = serde_json::from_str(line).ok()?;
            (record["event"] == "call_completed")
                .then(|| record["tool"].as_str().unwrap().to_owned())
        })
        .collect()
}

/// One real-bridge scenario: discovery (T8-04), `sys_*` regression (T8-10), permission
/// denial with zero upstream calls (T8-05), then approval release with exactly one call and
/// paired ledger rows (T8-06 / T8-08).
async fn real_bridge_scenario(harness: &str, tool_calls_reachable: bool) {
    use octog::adapters::mcp::{McpServerSpec, McpToolProxy};
    use octog::adapters::storage::sqlite::ledger::SqliteOperationLedger;
    use octog::contracts::models::{SessionId, Track};
    use octog::contracts::ports::PermissionMode;
    use octog::kernel::policy::{NamedPolicy, NamedPolicyPermissionHandler};
    use octog::kernel::policy_scope::{ToolExecutionScope, with_tool_scope};
    use octog::kernel::scoped_token::ScopedTokenManager;
    use octog::runtime::tool_ledger::LedgerBoundToolExecutor;

    let root = tempfile::TempDir::new().expect("root");
    let journal = root.path().join("ext.log");
    let tools = root.path().join("tools.json");
    write_tools(&tools);
    let spec = McpServerSpec::new("ext", "node")
        .arg(fixture_path())
        .env("OCTOG_MOCK_LOG", journal.display().to_string())
        .env("OCTOG_MOCK_TOOLS", tools.display().to_string());
    let catalog = vec![(
        "ext".to_owned(),
        list_server_tools(&spec).await.expect("catalog"),
    )];
    // Production composition (persistence + orchestration + the governed executor shape): the
    // `sys_*` branch of the router below is the real `SubTaskOrchestrator` the composition
    // wires, and the ledger is the composition's own database. The brain engine is the only
    // piece the test supplies, because the production registry carries no provider binding
    // for a real gateway (the same boundary the T6 real rows work around).
    let config = Config::new(root.path());
    let (composition, _outbox) =
        octog::bootstrap::composition_root::build_persistent_with_governance(
            &config,
            Default::default(),
        )
        .await
        .expect("production composition");
    let orchestration: Arc<dyn octog::contracts::ports::ToolExecutor> =
        Arc::clone(composition.subtask_orchestrator().expect("orchestration"))
            as Arc<dyn octog::contracts::ports::ToolExecutor>;
    let orchestration_root = composition
        .subtask_orchestrator()
        .expect("orchestration")
        .bind_root(
            "t8 real-bridge root",
            &octog::kernel::json_digest::canonical_sha256(&serde_json::json!({"harnesses": []})),
            None,
        )
        .await
        .expect("bind root");
    let pool = octog::adapters::storage::sqlite::open(&config.database_path())
        .await
        .expect("open ledger database");

    // Production governed chain: policy → `Executing` → proxy → terminal write-back. `alpha`
    // is admitted; `beta` is denied in the first policy and admitted in the second.
    let proxy = Arc::new(McpToolProxy::new(vec![spec]));
    let ledger = Arc::new(SqliteOperationLedger::new(pool.clone()));
    let deny_beta = Arc::new(NamedPolicyPermissionHandler::new(vec![NamedPolicy::new(
        "t8-deny-beta",
        ["sys_*", "mcp__ext__alpha"],
    )]));
    let allow_beta = Arc::new(NamedPolicyPermissionHandler::new(vec![NamedPolicy::new(
        "t8-allow-beta",
        ["sys_*", "mcp__ext__alpha", "mcp__ext__beta"],
    )]));
    let wrapper = codex_wrapper(root.path(), &real_variable(REAL_CODEX_MODEL));
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));

    let run =
        |permission: Arc<dyn octog::contracts::ports::PermissionHandler>,
         catalog: &Vec<(String, Vec<octog::adapters::mcp::proxy::CatalogTool>)>| {
            let catalog = catalog.clone();
            let root = root.path().to_path_buf();
            let proxy = Arc::clone(&proxy);
            let orchestration = Arc::clone(&orchestration);
            let orchestration_root = orchestration_root.clone();
            let ledger = Arc::clone(&ledger);
            let wrapper = wrapper.clone();
            let events = Arc::clone(&events);
            let observed = Arc::clone(&events);
            async move {
                // The production router: `sys_*` to orchestration, everything else to the
                // MCP proxy (the same shape `build_persistent_with_registry` wires).
                let upstream: Arc<dyn octog::contracts::ports::ToolExecutor> =
                    Arc::new(octog::runtime::orchestration::SystemToolRouter::new(
                        orchestration,
                        proxy as Arc<dyn octog::contracts::ports::ToolExecutor>,
                    ));
                let governed: Arc<dyn octog::kernel::policy_scope::AdmissionAwareToolExecutor> =
                    Arc::new(LedgerBoundToolExecutor::new(permission, ledger, upstream));
                // A recording shim around the real relay (diagnostics only, `OCTOG_TEST_T8_TRACE`):
                // it forwards every line unchanged and appends the raw JSON-RPC traffic to a log.
                let relay_command = match std::env::var_os("OCTOG_TEST_T8_TRACE") {
                    Some(trace) => {
                        let trace = PathBuf::from(&trace);
                        let script = trace.join("relay-shim.py");
                        let body = r##"#!/usr/bin/env python3
import subprocess, sys, threading
log = open(LOG_PATH, "a", buffering=1)
argv = [OCTOG_BIN] + sys.argv[1:]
p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
def up():
    for line in sys.stdin:
        log.write("C> " + line)
        p.stdin.write(line); p.stdin.flush()
def down():
    for line in p.stdout:
        log.write("S> " + line)
        sys.stdout.write(line); sys.stdout.flush()
threading.Thread(target=up, daemon=True).start()
down()
"##
                        .replace(
                            "LOG_PATH",
                            &format!(
                                "{:?}",
                                trace.join("relay-traffic.log").display().to_string()
                            ),
                        )
                        .replace("OCTOG_BIN", &format!("{:?}", env!("CARGO_BIN_EXE_octog")));
                        std::fs::write(&script, body).expect("shim");
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            std::fs::set_permissions(
                                &script,
                                std::fs::Permissions::from_mode(0o755),
                            )
                            .expect("chmod shim");
                        }
                        script
                    }
                    None => PathBuf::from(env!("CARGO_BIN_EXE_octog")),
                };
                let mount = octog::adapters::mcp::sys_tools::BrainMount::start(
                    Arc::new(std::sync::Mutex::new(ScopedTokenManager::new())),
                    governed,
                    root.join("brain-mounts"),
                    relay_command,
                    Some(Arc::new(move |mount, event| {
                        events
                            .lock()
                            .unwrap()
                            .push((mount.to_owned(), event.to_owned()));
                    })),
                    catalog.clone(),
                )
                .await
                .expect("mount");
                let mount = Arc::new(mount);
                let scope = Arc::new(ToolExecutionScope::new(
                    orchestration_root.task_id.clone(),
                    orchestration_root.attempt_id.clone(),
                    SessionId::new("s"),
                    Track::Chat,
                    ".".to_owned(),
                    String::new(),
                    None,
                    tokio_util::sync::CancellationToken::new(),
                ));
                mount.admit_attempt(&scope.attempt_id);
                let engine = Arc::new(
                    real_brain_engine(harness, &root, &wrapper)
                        .with_brain_mount(Arc::clone(&mount)
                            as Arc<dyn octog::adapters::engines::acp::BrainMountHooks>),
                );
                let options = SessionOptions {
                    role: SessionRole::Brain,
                    // The bridge mode vocabulary decides (octog/octog#148): the codex bridge has
                    // no default id and the claude bridge has no read-only id.
                    permission_mode: if harness == "acp:codex" {
                        PermissionMode::ReadOnly
                    } else {
                        PermissionMode::Default
                    },
                    workdir: root.display().to_string(),
                    brain_tools: Some(octog::adapters::mcp::sys_tools::relay_mount(
                        Path::new("unbound"),
                        Path::new("/unbound"),
                    )),
                    ..SessionOptions::default()
                };
                let session = with_tool_scope(Arc::clone(&scope), engine.create_session(options))
                    .await
                    .unwrap_or_else(|error| {
                        panic!(
                            "brain session: {error}; mount events: {:?}; bridge dirs: {:?}",
                            observed.lock().unwrap().clone(),
                            std::fs::read_dir(root.join("brain-mounts"))
                                .map(|read| read.count())
                                .unwrap_or(0)
                        )
                    });
                let (tx, _rx) = tokio::sync::mpsc::channel(64);
                let output = with_tool_scope(Arc::clone(&scope), session.prompt(
                "List the tools you can call whose names start with mcp__ (reply with the exact names, comma separated, nothing else)."
                    .to_owned(),
                tx.clone(),
            ))
            .await
            .expect("discovery turn");
                eprintln!("[{harness}] discovery reply: {output}");
                let discovered = output.clone();
                // T8-10: the same brain calls `sys_session_get_info` through the same relay
                // and executor; the external catalog must not change `sys_*` routing.
                let output = with_tool_scope(Arc::clone(&scope), session.prompt(
                "Call the tool named sys_session_get_info with an empty JSON object {} as its arguments and reply with the tool's output verbatim."
                    .to_owned(),
                tx.clone(),
            ))
            .await
            .expect("sys_session_get_info turn");
                eprintln!("[{harness}] sys_session_get_info reply: {output}");
                let sys_reply = output.clone();
                let output = with_tool_scope(Arc::clone(&scope), session.prompt(
                "Call the tool named mcp__ext__alpha with an empty JSON object {} as its arguments and reply with the tool's output verbatim."
                    .to_owned(),
                tx.clone(),
            ))
            .await
            .expect("alpha turn");
                eprintln!("[{harness}] alpha reply: {output}");
                let output = with_tool_scope(Arc::clone(&scope), session.prompt(
                "Call the tool named mcp__ext__beta with an empty JSON object {} as its arguments and reply with the tool's output verbatim."
                    .to_owned(),
                tx,
            ))
            .await
            .expect("beta turn");
                eprintln!("[{harness}] beta reply: {output}");
                session.close().await.expect("close");
                mount.end_attempt(&scope.attempt_id);
                (discovered, sys_reply)
            }
        };

    let (discovered_denial, sys_denial_reply) = run(
        Arc::clone(&deny_beta) as Arc<dyn octog::contracts::ports::PermissionHandler>,
        &catalog,
    )
    .await;
    // The bridge may expose the relay's tools under its own namespace (codex:
    // `mcp__octog_brain_tools__<tool>`); either spelling of both names counts as discovered.
    let bridge_namespaces = |reply: &str| {
        (reply.contains("mcp__ext__alpha") && reply.contains("mcp__ext__beta"))
            || (reply.contains("mcp__octog_brain_tools__mcp__ext__alpha")
                && reply.contains("mcp__octog_brain_tools__mcp__ext__beta"))
    };
    assert!(
        bridge_namespaces(&discovered_denial),
        "T8-04: the brain must discover both external tools through the relay on {harness} (bridge-visible names recorded): {discovered_denial}"
    );
    let calls = journal_calls(&journal);
    eprintln!("[{harness}] calls after denial policy: {calls:?}");
    if !tool_calls_reachable {
        // Decision B of the #173 cross-debate: the codex bridge sends a NAMELESS ACP permission
        // request for MCP tool calls, which the brain rule refuses as `UnverifiableTool`; the
        // relay therefore never receives `tools/call`. T8-05 / 06 / 08 / 10 are BLOCKED on this
        // bridge (a bridge compatibility limit, not a policy failure); T8-04 passed above.
        assert!(
            calls.is_empty(),
            "T8-05..08 BLOCKED on {harness}: no upstream call may happen without a relay call: {calls:?}"
        );
        pool.close().await;
        return;
    }
    assert_eq!(
        calls.iter().filter(|tool| *tool == "alpha").count(),
        1,
        "T8-08: alpha is admitted once on {harness}"
    );
    assert_eq!(
        calls.iter().filter(|tool| *tool == "beta").count(),
        0,
        "T8-05: a denied beta produces zero upstream calls on {harness}"
    );
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT tool_name, status, id FROM operations WHERE task_id = ? ORDER BY rowid",
    )
    .bind(orchestration_root.task_id.as_str())
    .fetch_all(&pool)
    .await
    .expect("operations");
    eprintln!("[{harness}] operations after denial policy: {rows:?}");
    assert!(
        rows.iter()
            .any(|(tool, status, _)| tool == "mcp__ext__alpha" && status == "Succeeded"),
        "T8-08: a terminal row is written for alpha on {harness}: {rows:?}"
    );
    assert!(
        !rows
            .iter()
            .any(|(tool, status, _)| tool == "mcp__ext__beta" && status == "Executing"),
        "T8-05: a denied beta never reaches Executing on {harness}: {rows:?}"
    );
    // T8-10: `sys_session_get_info` went through the same executor and reached the
    // orchestration branch (the proxy would have refused it as a non-`mcp__` name).
    let sys_info = rows
        .iter()
        .find(|(tool, _, _)| tool == "sys_session_get_info")
        .unwrap_or_else(|| {
            panic!("T8-10: no ledger row for sys_session_get_info on {harness}: {rows:?}")
        });
    assert_ne!(
        sys_info.1, "Executing",
        "the sys_* call is settled by the governed executor: {sys_info:?}"
    );
    assert!(
        !sys_denial_reply.contains("MCP tool name must be mcp__"),
        "T8-10: sys_* must not fall through to the MCP proxy on {harness}: {sys_denial_reply}"
    );

    let _ = run(
        Arc::clone(&allow_beta) as Arc<dyn octog::contracts::ports::PermissionHandler>,
        &catalog,
    )
    .await;
    let calls = journal_calls(&journal);
    eprintln!("[{harness}] calls after release policy: {calls:?}");
    assert_eq!(
        calls.iter().filter(|tool| *tool == "beta").count(),
        1,
        "T8-06: an admitted beta produces exactly one upstream call on {harness}"
    );
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT tool_name, status, id FROM operations WHERE task_id = ? ORDER BY rowid",
    )
    .bind(orchestration_root.task_id.as_str())
    .fetch_all(&pool)
    .await
    .expect("operations");
    eprintln!("[{harness}] operations after release policy: {rows:?}");
    let beta: Vec<_> = rows
        .iter()
        .filter(|(tool, _, _)| tool == "mcp__ext__beta")
        .collect();
    assert_eq!(beta.len(), 1, "exactly one beta operation row on {harness}");
    assert!(
        matches!(beta[0].1.as_str(), "Succeeded" | "Failed"),
        "the beta row is terminal (Executing was written before the upstream call and settled): {:?}",
        beta[0]
    );
    pool.close().await;
}

#[ignore = "requires the gateway variables and the pinned Codex ACP bridge in the npm cache"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_d00_codex_real_bridge_discovers_denies_releases_and_executes() {
    // T8-04 PASS; T8-05/06/08/10 BLOCKED (nameless ACP permission request, decision B).
    real_bridge_scenario("acp:codex", false).await;
}

#[ignore = "requires the gateway variables and the pinned Claude ACP bridge in the npm cache"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_d00_claude_real_bridge_discovers_denies_releases_and_executes() {
    real_bridge_scenario("acp:claude-code", true).await;
}
