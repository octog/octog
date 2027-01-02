// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-D T11: `sys_request_review` on the brain relay tool surface (octog/octog#178 v1).
//!
//! Substitution statement: the relay client is a scripted newline-delimited JSON-RPC client
//! against the composition's own loopback `BrainMount` (the same `BrainToolServer` the real
//! `octog mcp serve` relay connects to), presenting the bound token Phase A minted; the
//! executor behind it is the production `LedgerBoundToolExecutor` -> `SystemToolRouter` ->
//! `SubTaskOrchestrator` chain the composition wires. The implementer and the reviewer are
//! real child processes of the independently built fake ACP executable
//! (`octog-e2e-fake-acp`). No real bridge and no model turn is involved.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use octog::adapters::engines::acp::BrainMountHooks;
use octog::adapters::engines::acp::worker::LocalWorkerLauncher;
use octog::adapters::mcp::MCP_AUTH_META_KEY;
use octog::adapters::mcp::sys_tools::{BrainMount, FrozenManifest};
use octog::bootstrap::composition_root::build_persistent_for_run_with_release;
use octog::bootstrap::config::Config;
use octog::contracts::models::{SessionId, Track};
use octog::contracts::orchestration::{LaunchCommand, WorkerLauncher};
use octog::contracts::permissions::{PermissionDecision, PermissionRequest};
use octog::contracts::ports::{PermissionHandler, SessionOptions, ToolExecutor};
use octog::kernel::json_digest::canonical_sha256;
use octog::kernel::permission::DenyAllTools;
use octog::kernel::policy::NamedPolicy;
use octog::kernel::policy_scope::{MountState, ToolExecutionScope, Transition, with_tool_scope};
use octog::kernel::tool_registry::brain_tools;
use octog::runtime::orchestration::{Harnesses, SpawnedChild, SubTaskOrchestrator, tool_names};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_util::sync::CancellationToken;

const IMPL_HARNESS: &str = "codex-native";
const REVIEW_HARNESS: &str = "claude-native";
const FAKE: &str = "octog-e2e-fake-acp";
const OPENAI: &str = "openai";
const ANTHROPIC: &str = "anthropic";

/// The six `sys_*` tools the relay served before #178; the seventh is `sys_request_review`.
const SIX_KNOWN: [&str; 6] = [
    "sys_cancel_task",
    "sys_read_inbox",
    "sys_session_create",
    "sys_session_get_history",
    "sys_session_get_info",
    "sys_session_send",
];

/// The schema #178 v1 pins for `sys_request_review` (T11-01 / T11-02).
fn review_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": { "child_task_id": { "type": "string" } },
        "required": ["child_task_id"],
        "additionalProperties": false,
    })
}

const ROOT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
const IMPL_YAML: &str = "spec_version: 1\nname: impl-worker\ndescription: implementer\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: implement\nos_env:\n  cwd: .\n";
const REVIEW_YAML: &str = "spec_version: 1\nname: reviewer\ndescription: reviewer\nexecutor:\n  type: acp\n  config:\n    harness: claude-native\nprompt: review\nos_env:\n  cwd: .\n";

type Orchestration = Arc<
    SubTaskOrchestrator<
        octog::adapters::storage::sqlite::orchestration::SqliteSubTaskRepository,
        octog::adapters::storage::sqlite::orchestration::SqliteAgentInbox,
        octog::adapters::storage::sqlite::orchestration::SqliteParentWaitRepository,
        octog::adapters::storage::sqlite::ledger::SqliteTaskLedger,
    >,
>;

/// Builds the fake ACP executable from the workspace and returns its path (the T6 recipe).
fn fake_acp() -> PathBuf {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "-p",
            "octog-eval",
            "--bin",
            FAKE,
            "--message-format=json",
        ])
        .current_dir(workspace)
        .output()
        .expect("cargo build");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|artifact| artifact.pointer("/target/name").and_then(|v| v.as_str()) == Some(FAKE))
        .and_then(|artifact| {
            artifact
                .get("executable")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .map(PathBuf::from)
        .expect("fake ACP executable")
}

fn git(root: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        arguments,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// One production composition with one finished `implement` child, and the brain mount of
/// that root driven to `Active` as the relay would drive it.
struct Fixture {
    _temp: tempfile::TempDir,
    _root: PathBuf,
    config: Config,
    _composition: octog::bootstrap::Composition,
    orchestration: Orchestration,
    mount: Arc<BrainMount>,
    brain: octog::runtime::orchestration::ToolExecutionIdentity,
    spawned: SpawnedChild,
    scope: Arc<ToolExecutionScope>,
    token: String,
    binding: Arc<std::sync::Mutex<octog::kernel::policy_scope::BrainSessionBinding>>,
}

async fn fixture() -> Fixture {
    let temp = tempfile::TempDir::new().expect("root");
    let root = temp.path().to_path_buf();
    let fake = {
        let built = fake_acp();
        std::fs::create_dir_all(root.join("bin")).expect("bin dir");
        let copy = root.join("bin").join(
            built
                .file_name()
                .expect("fake ACP file name")
                .to_string_lossy()
                .to_string(),
        );
        std::fs::copy(&built, &copy).expect("fake ACP copy");
        copy
    };
    let control = root.join("control");
    std::fs::create_dir_all(&control).expect("control dir");
    for scenario in ["scenario-codex", "scenario-claude"] {
        std::fs::write(control.join(scenario), "complete\n").expect("scenario");
    }
    let agents = root.join("agents");
    std::fs::create_dir_all(agents.join("agents/impl-worker")).expect("agent dirs");
    std::fs::create_dir_all(agents.join("agents/reviewer")).expect("agent dirs");
    std::fs::write(agents.join("config.yaml"), ROOT_YAML).expect("root yaml");
    std::fs::write(agents.join("agents/impl-worker/config.yaml"), IMPL_YAML).expect("impl yaml");
    std::fs::write(agents.join("agents/reviewer/config.yaml"), REVIEW_YAML).expect("review yaml");
    let agent_dir = agents.display().to_string().replace('\\', "/");
    let stable_commit = git(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        &["rev-parse", "HEAD"],
    );
    let yaml = format!(
        concat!(
            "agent_defaults:\n",
            "  agent_dir: '{dir}'\n",
            "  standing_authorization_purpose: implement\n",
            "  standing_authorization_tools:\n",
            "    - sys_session_send\n",
            "    - sys_session_create\n",
            "    - sys_request_review\n",
            "  standing_authorization_ttl_secs: 3600\n",
            "evolution:\n",
            "  skills_dir: skills\n",
            "  audit_repo_dir: evolution-audit\n",
            "  tools_registry: tools/registry.json\n",
            "  worktree_root: worktrees\n",
            "  core:\n",
            "    stable_commit: '{commit}'\n",
            "    allowed_paths:\n",
            "      - src/runtime/\n",
            "    gate_timeout_millis: 1800000\n",
            "    worktree_retention_millis: 604800000\n"
        ),
        dir = agent_dir,
        commit = stable_commit.trim()
    );
    let config = Config::new(root.join("data"))
        .with_signal_sources_yaml(&yaml)
        .expect("config");
    let command = |vendor: &'static str| LaunchCommand {
        executable: fake.display().to_string(),
        arguments: vec!["--control".to_string(), control.display().to_string()],
        env_allowlist: Vec::new(),
        vendor: Some(vendor.to_string()),
    };
    // Each harness gets a fake-ACP engine (the T6 recipe): `request_review` admits a
    // reviewer only when its harness is session-capable and declares a vendor.
    let engine = |preset: &'static octog::adapters::engines::acp::preset::AcpPreset,
                  vendor: &'static str| {
        let settings = octog::adapters::engines::acp::config::AcpEngineConfig::new(
            fake.display().to_string(),
            root.join("engine-data"),
        )
        .args(["--control".to_string(), control.display().to_string()])
        .vendor(Some(vendor.to_string()));
        Arc::new(
            octog::adapters::engines::acp::AcpEngine::new(
                preset.engine_id,
                settings,
                Arc::new(DenyAllTools) as Arc<dyn PermissionHandler>,
            )
            .expect("fake engine"),
        )
    };
    let launcher: Arc<dyn WorkerLauncher> = Arc::new(
        LocalWorkerLauncher::new([
            (IMPL_HARNESS.to_string(), command(OPENAI)),
            (REVIEW_HARNESS.to_string(), command(ANTHROPIC)),
        ])
        .with_engine(
            IMPL_HARNESS,
            engine(&octog::adapters::engines::acp::preset::CODEX, OPENAI),
        )
        .with_engine(
            REVIEW_HARNESS,
            engine(
                &octog::adapters::engines::acp::preset::CLAUDE_CODE,
                ANTHROPIC,
            ),
        ),
    );
    let harnesses = Harnesses::Run(BTreeMap::from([
        (
            IMPL_HARNESS.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
        (
            REVIEW_HARNESS.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
    ]));
    let (composition, _publisher) =
        build_persistent_for_run_with_release(&config, harnesses, Some(launcher), None)
            .await
            .expect("composition");
    let orchestration = composition
        .subtask_orchestrator()
        .expect("orchestration")
        .clone();
    let mount = Arc::clone(composition.brain_mount().expect("brain mount"));
    let (brain, spawned) = implementer_child(&orchestration, &root).await;
    let scope = brain_scope(&brain);
    // Phase A under the brain's tool scope: mints the token and registers the binding.
    mount.admit_attempt(&brain.attempt_id);
    let mounted = with_tool_scope(
        Arc::clone(&scope),
        mount.phase_a(&SessionOptions::default()),
    )
    .await
    .expect("phase a");
    let dir_index = mounted
        .mount
        .args
        .iter()
        .position(|arg| arg == "--bridge-dir")
        .expect("--bridge-dir");
    let bridge_dir = PathBuf::from(&mounted.mount.args[dir_index + 1]);
    let token: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(bridge_dir.join("bridge.json")).expect("bridge.json"),
    )
    .expect("json");
    let token = token["token"].as_str().expect("token").to_owned();
    let hash = canonical_sha256(&serde_json::json!(token.as_str()));
    let binding = mount.table.lookup(&hash).expect("binding");
    Fixture {
        _temp: temp,
        _root: root,
        config,
        _composition: composition,
        orchestration,
        mount,
        brain,
        spawned,
        scope,
        token,
        binding,
    }
}

fn brain_scope(
    brain: &octog::runtime::orchestration::ToolExecutionIdentity,
) -> Arc<ToolExecutionScope> {
    Arc::new(ToolExecutionScope::new(
        brain.task_id.clone(),
        brain.attempt_id.clone(),
        SessionId::new(format!("run-{}", brain.task_id.as_str())),
        Track::Task,
        ".".to_string(),
        brain.snapshot_hash.clone(),
        None,
        CancellationToken::new(),
    ))
}

/// Binds a root, dispatches one `implement` child, launches it in its own worktree and lets
/// the test commit on the child's behalf (the T6 recipe).
async fn implementer_child(
    orchestration: &Orchestration,
    root: &Path,
) -> (
    octog::runtime::orchestration::ToolExecutionIdentity,
    SpawnedChild,
) {
    let snapshot_hash = canonical_sha256(&serde_json::json!({}));
    let brain = orchestration
        .bind_root("add one file and have it reviewed", &snapshot_hash, None)
        .await
        .expect("root");
    let scope = Arc::new(ToolExecutionScope::new(
        brain.task_id.clone(),
        brain.attempt_id.clone(),
        SessionId::new(format!("run-{}", brain.task_id.as_str())),
        Track::Task,
        ".".to_string(),
        snapshot_hash,
        None,
        CancellationToken::new(),
    ));
    let dispatched =
        with_tool_scope(
            Arc::clone(&scope),
            orchestration.execute(&octog::contracts::ports::ToolCallRequest {
                call_id: "dispatch".to_string(),
                normalized_name: tool_names::SESSION_CREATE.to_string(),
                arguments_json:
                    r#"{"agent":"impl-worker","title":"add-file","message":"add one file"}"#
                        .to_string(),
            }),
        )
        .await
        .expect("dispatch");
    assert!(dispatched.ok, "{}", dispatched.output_json);
    let child = orchestration
        .pending_children(&brain.task_id)
        .await
        .expect("children")
        .remove(0);
    let spawned = orchestration
        .spawn_worker_with_session(&child.task_id, None)
        .await
        .unwrap_or_else(|error| {
            let wire = std::fs::read_to_string(root.join("control/wire.log")).unwrap_or_default();
            panic!("implementer launch: {error}; wire:\n{wire}");
        });
    std::fs::write(
        Path::new(&spawned.workdir).join("t11.txt"),
        "reviewed change\n",
    )
    .expect("write");
    git(Path::new(&spawned.workdir), &["add", "-A"]);
    git(
        Path::new(&spawned.workdir),
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "t11 change",
        ],
    );
    let _ = orchestration.stop_child_worker(&child.task_id).await;
    orchestration
        .complete_child(&child.task_id, Some("done"), false)
        .await
        .expect("complete");
    assert!(
        orchestration
            .task_status(&child.task_id)
            .await
            .expect("status")
            .is_terminal(),
        "the implementer is terminal"
    );
    (brain, spawned)
}

/// The scripted MCP client over the composition's loopback brain-tool server.
struct Client {
    writer: tokio::net::tcp::OwnedWriteHalf,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    next_id: u64,
}

impl Client {
    async fn connect(address: std::net::SocketAddr) -> Self {
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        stream.set_nodelay(true).expect("nodelay");
        let (reader, writer) = stream.into_split();
        Self {
            writer,
            reader: BufReader::new(reader),
            next_id: 0,
        }
    }

    async fn request(
        &mut self,
        method: &str,
        params: serde_json::Value,
        token: &str,
    ) -> serde_json::Value {
        self.next_id += 1;
        let id = self.next_id;
        let mut params = params;
        // The relay adds the token to `params._meta`; the pinned SDK also needs the inline
        // protocol fields on a request sent before `initialize` resolves.
        params["_meta"]["io.modelcontextprotocol/protocolVersion"] =
            serde_json::Value::String("2025-06-18".to_owned());
        params["_meta"]["io.modelcontextprotocol/clientCapabilities"] = serde_json::json!({});
        params["_meta"][MCP_AUTH_META_KEY] = serde_json::Value::String(token.to_owned());
        let mut frame = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        frame.push('\n');
        self.writer
            .write_all(frame.as_bytes())
            .await
            .expect("write");
        self.writer.flush().await.expect("flush");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let mut line = String::new();
            let read = tokio::time::timeout_at(deadline, self.reader.read_line(&mut line))
                .await
                .expect("response deadline");
            assert!(read.unwrap_or(0) > 0, "server closed the connection");
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if value.get("id").and_then(serde_json::Value::as_u64) == Some(id) {
                return value;
            }
        }
    }

    /// Walks the mount to `Active` the way the relay does (`initialize`, `tools/list`, then
    /// the `session_id` Phase B binds) and returns the listed tools.
    async fn activate(
        &mut self,
        binding: &Arc<std::sync::Mutex<octog::kernel::policy_scope::BrainSessionBinding>>,
        token: &str,
    ) -> Vec<serde_json::Value> {
        self.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "t11-relay", "version": "0" }
            }),
            token,
        )
        .await;
        let listed = self
            .request("tools/list", serde_json::json!({}), token)
            .await;
        let tools = listed["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("tools/list: {listed}"))
            .clone();
        let mut guard = binding.lock().expect("binding");
        assert_eq!(guard.bind_session("sid"), Transition::Applied);
        assert_eq!(guard.state(), MountState::Active);
        tools
    }
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "name": name, "arguments": arguments })
}

/// Text of a `tools/call` result: the first content block, or the JSON-RPC error.
fn text_of(response: &serde_json::Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .or_else(|| response["error"]["message"].as_str())
        .unwrap_or_default()
        .to_owned()
}

async fn pool(fx: &Fixture) -> sqlx::SqlitePool {
    octog::adapters::storage::sqlite::open(&fx.config.database_path())
        .await
        .expect("pool")
}

async fn snapshot_count(fx: &Fixture) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM review_snapshots")
        .fetch_one(&pool(fx).await)
        .await
        .expect("snapshots")
}

/// Rows in `subtasks` under the brain's Task: the durable count of child Tasks. A refusal
/// that "creates no child" must leave it unchanged, independently of the launcher record.
async fn child_task_count(fx: &Fixture) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM subtasks WHERE parent_task_id = ?")
        .bind(fx.brain.task_id.as_str())
        .fetch_one(&pool(fx).await)
        .await
        .expect("subtasks")
}

/// Ledger rows of `sys_request_review` under the brain's Task, by status clause: `all`,
/// `terminal` (`Succeeded` / `Failed`) or `executing`.
async fn review_rows(fx: &Fixture, which: &str) -> i64 {
    let task = fx.brain.task_id.as_str();
    let pool = pool(fx).await;
    let sql = match which {
        "all" => {
            "SELECT COUNT(*) FROM operations WHERE task_id = ? AND tool_name = 'sys_request_review'"
        }
        "terminal" => {
            "SELECT COUNT(*) FROM operations WHERE task_id = ? AND tool_name = 'sys_request_review' AND status IN ('Succeeded', 'Failed')"
        }
        "executing" => {
            "SELECT COUNT(*) FROM operations WHERE task_id = ? AND tool_name = 'sys_request_review' AND status = 'Executing'"
        }
        other => panic!("unknown review_rows clause {other}"),
    };
    sqlx::query_scalar::<_, i64>(sql)
        .bind(task)
        .fetch_one(&pool)
        .await
        .expect("count")
}

/// The orchestrator-direct path (the T6 shape) for one `child_task_id` under one scope.
async fn direct_review(
    fx: &Fixture,
    scope: &Arc<ToolExecutionScope>,
    child_task_id: &str,
    call_id: &str,
) -> octog::contracts::ports::ToolCallOutcome {
    with_tool_scope(
        Arc::clone(scope),
        fx.orchestration
            .execute(&octog::contracts::ports::ToolCallRequest {
                call_id: call_id.to_string(),
                normalized_name: tool_names::REQUEST_REVIEW.to_string(),
                arguments_json: serde_json::json!({ "child_task_id": child_task_id }).to_string(),
            }),
    )
    .await
    .expect("direct review call")
}

/// T11-01: `FrozenManifest::new(&brain_tools())` has exactly seven names including
/// `sys_request_review`, and its schema is the pinned one.
#[test]
fn t11_01_manifest_lists_seven_tools_with_the_review_schema() {
    let manifest = FrozenManifest::new(&brain_tools());
    let names = manifest.tool_names();
    assert_eq!(names.len(), 7, "{names:?}");
    assert!(names.contains(&"sys_request_review"), "{names:?}");
    assert!(!names.contains(&"sys_os_shell"));
    assert!(!manifest.digest().is_empty());
    let specs = brain_tools();
    let spec = specs
        .iter()
        .find(|spec| spec.name == "sys_request_review")
        .expect("spec");
    assert_eq!(spec.input_schema, review_schema());
}

/// T11-02: the relay's `tools/list` with a bound token lists `sys_request_review` with the
/// pinned schema, and the other six entries are byte-identical to a manifest built from the
/// six known names (listed through a second server of the same handler shape).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_02_relay_tools_list_serves_the_review_tool() {
    let fx = fixture().await;
    let mut client = Client::connect(fx.mount.local_address()).await;
    let tools = client.activate(&fx.binding, &fx.token).await;
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(names.len(), 7, "{names:?}");
    assert_eq!(names[..6], SIX_KNOWN, "the six keep their served order");
    assert_eq!(names[6], tool_names::REQUEST_REVIEW);
    let review = tools
        .iter()
        .find(|tool| tool["name"] == tool_names::REQUEST_REVIEW)
        .expect("review entry");
    assert_eq!(review["inputSchema"], review_schema());
    // Byte-identical: the six served entries against the same handler serving a manifest
    // of exactly the six known names (the pre-#178 surface).
    let baseline = list_six_baseline(&fx).await;
    assert_eq!(baseline.len(), 6);
    let served_six: Vec<String> = tools[..6].iter().map(|tool| tool.to_string()).collect();
    let baseline_six: Vec<String> = baseline.iter().map(|tool| tool.to_string()).collect();
    assert_eq!(served_six, baseline_six);
    fx.mount.end_attempt(&fx.brain.attempt_id);
}

/// Lists a manifest of exactly the six known kernel tools through a `BrainToolServer` of
/// the same handler shape, with its own table and token (the listing never executes a tool).
async fn list_six_baseline(fx: &Fixture) -> Vec<serde_json::Value> {
    use octog::adapters::mcp::sys_tools::BrainToolServer;
    use octog::adapters::mcp::{McpServerConfig, sys_tools::BrainToolHandlerBuilder};
    use octog::kernel::policy_scope::{
        AdmissionAwareToolExecutor, AdmittedToolCall, BrainBindingTable, BrainSessionBinding,
    };
    use octog::kernel::scoped_token::ScopedTokenManager;
    struct NeverExecutes;
    #[async_trait::async_trait]
    impl AdmissionAwareToolExecutor for NeverExecutes {
        async fn execute_admitted(
            &self,
            _admitted: AdmittedToolCall,
            _request: &octog::contracts::ports::ToolCallRequest,
        ) -> Result<octog::contracts::ports::ToolCallOutcome, octog::contracts::errors::ToolError>
        {
            unreachable!("tools/list never executes a tool")
        }
    }
    let six: Vec<_> = brain_tools()
        .into_iter()
        .filter(|spec| SIX_KNOWN.contains(&spec.name))
        .collect();
    assert_eq!(six.len(), 6);
    let table = Arc::new(BrainBindingTable::new());
    let handler = BrainToolHandlerBuilder::new(
        Arc::clone(&table),
        Arc::new(NeverExecutes) as Arc<dyn AdmissionAwareToolExecutor>,
    )
    .with_manifest(FrozenManifest::new(&six))
    .build();
    let server = BrainToolServer::start(handler, McpServerConfig::local())
        .await
        .expect("baseline server");
    let mut tokens = ScopedTokenManager::new();
    let token = tokens.issue_chat(Duration::from_secs(3600));
    let hash = canonical_sha256(&serde_json::json!(token.as_str()));
    table
        .register(
            &hash,
            BrainSessionBinding::new(
                "baseline".to_string(),
                fx.brain.task_id.clone(),
                fx.brain.attempt_id.clone(),
                Arc::clone(&fx.scope),
            ),
        )
        .expect("register");
    let binding = table.lookup(&hash).expect("binding");
    let mut client = Client::connect(server.local_address).await;
    let tools = client.activate(&binding, token.as_str()).await;
    server.shutdown().await;
    tools
}

/// T11-03 + T11-04: with one finished `implement` child, a relay `tools/call` of
/// `sys_request_review` with the brain token reaches the existing router arm; the reviewer
/// is launched on the snapshot path; the receipt carries `snapshot_id` and `reviewer_vendor`
/// and equals the orchestrator-direct path for the same inputs; the call went through
/// `LedgerBoundToolExecutor` (authorization, `Executing` row, terminal row); brain policy
/// allows the tool, a worker policy does not, `DenyAllTools` denies it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_03_04_relay_call_reaches_the_router_arm_through_the_ledger() {
    let fx = fixture().await;
    let mut client = Client::connect(fx.mount.local_address()).await;
    client.activate(&fx.binding, &fx.token).await;
    let child_task_id = fx.spawned.lineage.task_id.as_str();
    let response = client
        .request(
            "tools/call",
            call(
                tool_names::REQUEST_REVIEW,
                serde_json::json!({ "child_task_id": child_task_id }),
            ),
            &fx.token,
        )
        .await;
    assert!(response.get("error").is_none(), "tools/call: {response}");
    assert_eq!(
        response["result"]["isError"],
        serde_json::Value::Bool(false),
        "the call must succeed: {}",
        text_of(&response)
    );
    let relayed: serde_json::Value = serde_json::from_str(&text_of(&response)).expect("receipt");
    assert!(
        relayed["snapshot_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        relayed["reviewer_vendor"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    // The existing arm ran: exactly one reviewer child, launched in the snapshot path.
    let reviewers = fx.orchestration.take_reviewers();
    assert_eq!(reviewers.len(), 1, "one reviewer launched");
    let reviewer = reviewers.into_iter().next().expect("reviewer");
    assert_eq!(
        relayed["reviewer_task_id"],
        reviewer.spawned.lineage.task_id.as_str()
    );
    assert_eq!(relayed["snapshot_path"], reviewer.spawned.workdir);
    assert!(
        reviewer.spawned.workdir.contains("reviews"),
        "snapshot path: {}",
        reviewer.spawned.workdir
    );
    assert_ne!(reviewer.spawned.workdir, fx.spawned.workdir);
    assert_eq!(relayed["reviewer_vendor"], ANTHROPIC);
    assert_eq!(relayed["implementer_vendor"], OPENAI);
    // T11-04: the governed chain ran under the brain's Task: one operation, terminal, and
    // no row left `Executing`.
    assert_eq!(review_rows(&fx, "all").await, 1, "one ledger row");
    assert_eq!(
        review_rows(&fx, "terminal").await,
        1,
        "the operation reached a terminal row"
    );
    assert_eq!(review_rows(&fx, "executing").await, 0);
    // Authorization: brain policy allows, a worker policy does not, DenyAllTools denies.
    let brain_policy = NamedPolicy::new(
        "run-brain",
        tool_names::ALL
            .iter()
            .copied()
            .filter(|name| *name != tool_names::OS_SHELL),
    );
    assert!(brain_policy.allows(tool_names::REQUEST_REVIEW));
    let worker_policy = NamedPolicy::new(
        "worker",
        [
            tool_names::SESSION_SEND,
            tool_names::SESSION_CREATE,
            tool_names::READ_INBOX,
            tool_names::SESSION_GET_INFO,
            tool_names::SESSION_GET_HISTORY,
        ],
    );
    assert!(!worker_policy.allows(tool_names::REQUEST_REVIEW));
    let denial = DenyAllTools
        .decide(&PermissionRequest {
            session_id: SessionId::new("s"),
            task_id: None,
            track: Track::Task,
            normalized_tool_name: tool_names::REQUEST_REVIEW.to_string(),
            raw_input: "{}".to_string(),
            workdir: ".".to_string(),
            mcp_server: None,
        })
        .await
        .expect("decision");
    assert!(
        matches!(denial, PermissionDecision::Deny { .. }),
        "DenyAllTools denies the review tool: {denial:?}"
    );
    // T11-03: equality with the orchestrator-direct path for the same inputs. Both paths
    // consume the commit they review (`AlreadyReviewed` guards a second snapshot), so the
    // direct path runs on a second composition built from the same declarations: one
    // finished `implement` child of a brain, reviewed through `SubTaskOrchestrator::execute`
    // under the brain scope, exactly as the T6 module drives it.
    let direct_fx = fixture().await;
    let direct = direct_review(
        &direct_fx,
        &direct_fx.scope,
        direct_fx.spawned.lineage.task_id.as_str(),
        "direct",
    )
    .await;
    assert!(direct.ok, "{}", direct.output_json);
    let direct: serde_json::Value = serde_json::from_str(&direct.output_json).expect("receipt");
    let direct_reviewer = direct_fx.orchestration.take_reviewers().remove(0);
    let direct_snapshot = direct_reviewer.snapshot.clone();
    // The same receipt fields with the same values; only the identities of the two runs
    // (child, snapshot, commit) differ.
    fn keys(receipt: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = receipt
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }
    assert_eq!(keys(&direct), keys(&relayed), "the same receipt fields");
    assert_eq!(keys(&direct).len(), 7);
    assert_eq!(direct["reviewer_vendor"], relayed["reviewer_vendor"]);
    assert_eq!(direct["implementer_vendor"], relayed["implementer_vendor"]);
    for (receipt, reviewer, snapshot) in [
        (&direct, &direct_reviewer, &direct_snapshot),
        (&relayed, &reviewer, &reviewer.snapshot),
    ] {
        assert_eq!(receipt["snapshot_id"], snapshot.snapshot_id.as_str());
        assert_eq!(receipt["commit_sha"], snapshot.commit_sha.as_str());
        assert_eq!(receipt["diff_digest"], snapshot.diff_digest.as_str());
        assert_eq!(
            receipt["reviewer_task_id"],
            reviewer.spawned.lineage.task_id.as_str()
        );
        assert_eq!(receipt["snapshot_path"], reviewer.spawned.workdir);
    }
    direct_fx.mount.end_attempt(&direct_fx.brain.attempt_id);
    fx.mount.end_attempt(&fx.brain.attempt_id);
}

/// T11-05: `tools/call` with `{"child_task_id": "...", "reviewer": "codex"}` is refused by
/// schema validation before the router: no snapshot, no child, no ledger row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_05_extra_field_is_refused_by_schema_before_the_router() {
    let fx = fixture().await;
    let mut client = Client::connect(fx.mount.local_address()).await;
    client.activate(&fx.binding, &fx.token).await;
    let child_task_id = fx.spawned.lineage.task_id.as_str();
    let before = snapshot_count(&fx).await;
    let children_before = child_task_count(&fx).await;
    let response = client
        .request(
            "tools/call",
            call(
                tool_names::REQUEST_REVIEW,
                serde_json::json!({ "child_task_id": child_task_id, "reviewer": "codex" }),
            ),
            &fx.token,
        )
        .await;
    assert_eq!(
        text_of(&response),
        "tool arguments do not match the schema",
        "{response}"
    );
    assert_eq!(
        response["result"]["isError"],
        serde_json::Value::Bool(true),
        "a refusal is an error result"
    );
    assert_eq!(snapshot_count(&fx).await, before, "nothing snapshotted");
    assert_eq!(
        child_task_count(&fx).await,
        children_before,
        "no child Task row was created"
    );
    assert!(
        fx.orchestration.take_reviewers().is_empty(),
        "no reviewer child"
    );
    assert_eq!(
        review_rows(&fx, "all").await,
        0,
        "the refusal never reached the governed executor"
    );
    // The refusal was about `reviewer`: the same call without the extra field succeeds.
    let response = client
        .request(
            "tools/call",
            call(
                tool_names::REQUEST_REVIEW,
                serde_json::json!({ "child_task_id": child_task_id }),
            ),
            &fx.token,
        )
        .await;
    assert_eq!(
        response["result"]["isError"],
        serde_json::Value::Bool(false),
        "the valid call succeeds: {}",
        text_of(&response)
    );
    assert_eq!(snapshot_count(&fx).await, before + 1);
    fx.mount.end_attempt(&fx.brain.attempt_id);
}

/// T11-06: a call for a non-descendant and for a non-implement child yields the same refusal
/// reasons as the direct path; nothing is snapshotted for either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t11_06_refusal_reasons_match_the_direct_path() {
    let fx = fixture().await;
    let mut client = Client::connect(fx.mount.local_address()).await;
    client.activate(&fx.binding, &fx.token).await;
    let implementer = fx.spawned.lineage.task_id.as_str();
    // A non-descendant: a second root of the same composition.
    let stranger = fx
        .orchestration
        .bind_root(
            "another root",
            &canonical_sha256(&serde_json::json!({})),
            None,
        )
        .await
        .expect("second root");
    let stranger_scope = brain_scope(&stranger);
    let before = snapshot_count(&fx).await;
    // The brain's implementer seen from the stranger root is a non-descendant too; that
    // direct call pins the reason text without touching the brain's relay.
    let direct = direct_review(&fx, &stranger_scope, implementer, "direct-stranger").await;
    assert!(!direct.ok, "{direct:?}");
    let stranger_expected: serde_json::Value =
        serde_json::from_str(&direct.output_json).expect("json");
    assert!(
        stranger_expected["error"]
            .as_str()
            .unwrap_or_default()
            .contains("is not a descendant of the caller"),
        "{stranger_expected}"
    );
    // The stranger's child, created under the stranger root without launching it, is a
    // non-descendant of the brain.
    let dispatched = with_tool_scope(
        Arc::clone(&stranger_scope),
        fx.orchestration
            .execute(&octog::contracts::ports::ToolCallRequest {
                call_id: "stranger-dispatch".to_string(),
                normalized_name: tool_names::SESSION_CREATE.to_string(),
                arguments_json:
                    r#"{"agent":"impl-worker","title":"stranger","message":"add one file"}"#
                        .to_string(),
            }),
    )
    .await
    .expect("stranger dispatch");
    assert!(dispatched.ok, "{}", dispatched.output_json);
    let stranger_child = fx
        .orchestration
        .pending_children(&stranger.task_id)
        .await
        .expect("children")
        .remove(0);
    let stranger_child = stranger_child.task_id.as_str().to_string();
    let direct = direct_review(&fx, &fx.scope, &stranger_child, "direct-nondesc").await;
    assert!(!direct.ok, "{direct:?}");
    let expected_non_descendant: serde_json::Value =
        serde_json::from_str(&direct.output_json).expect("json");
    let relayed = client
        .request(
            "tools/call",
            call(
                tool_names::REQUEST_REVIEW,
                serde_json::json!({ "child_task_id": stranger_child }),
            ),
            &fx.token,
        )
        .await;
    assert_eq!(
        relayed["result"]["isError"],
        serde_json::Value::Bool(true),
        "{}",
        text_of(&relayed)
    );
    let relayed_non_descendant: serde_json::Value =
        serde_json::from_str(&text_of(&relayed)).expect("json");
    assert_eq!(relayed_non_descendant, expected_non_descendant);
    assert!(
        relayed_non_descendant["error"]
            .as_str()
            .unwrap_or_default()
            .contains("is not a descendant of the caller"),
        "{relayed_non_descendant}"
    );
    assert_eq!(snapshot_count(&fx).await, before, "nothing snapshotted yet");
    // A non-implement child: the reviewer child of a valid relay review.
    let valid = client
        .request(
            "tools/call",
            call(
                tool_names::REQUEST_REVIEW,
                serde_json::json!({ "child_task_id": implementer }),
            ),
            &fx.token,
        )
        .await;
    assert_eq!(
        valid["result"]["isError"],
        serde_json::Value::Bool(false),
        "{}",
        text_of(&valid)
    );
    let reviewer = fx.orchestration.take_reviewers().remove(0);
    let non_implement = reviewer.spawned.lineage.task_id.as_str().to_string();
    let direct = direct_review(&fx, &fx.scope, &non_implement, "direct-nonimpl").await;
    assert!(!direct.ok, "{direct:?}");
    let expected_non_implement: serde_json::Value =
        serde_json::from_str(&direct.output_json).expect("json");
    assert!(
        expected_non_implement["error"]
            .as_str()
            .unwrap_or_default()
            .contains("is not an implement child"),
        "{expected_non_implement}"
    );
    let relayed = client
        .request(
            "tools/call",
            call(
                tool_names::REQUEST_REVIEW,
                serde_json::json!({ "child_task_id": non_implement }),
            ),
            &fx.token,
        )
        .await;
    assert_eq!(
        relayed["result"]["isError"],
        serde_json::Value::Bool(true),
        "{}",
        text_of(&relayed)
    );
    let relayed_non_implement: serde_json::Value =
        serde_json::from_str(&text_of(&relayed)).expect("json");
    assert_eq!(relayed_non_implement, expected_non_implement);
    assert_eq!(
        snapshot_count(&fx).await,
        before + 1,
        "only the valid review snapshotted"
    );
    fx.mount.end_attempt(&fx.brain.attempt_id);
}
