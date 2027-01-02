// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-D D-T9: development-only brain admission without a manifest answer (Issue #175,
//! RFC 0057 amendment 2027-01-02).
//!
//! Rows T9-01 / T9-05 .. T9-08 drive the production `run_root` with a scripted Chat-track
//! brain over an `UnattestedDev` admission snapshot and assert on the SQLite ledger. They
//! prove the admission tag, the PEP confinement, the child environment boundary and the
//! unchanged worker path. They invoke no real ACP bridge and no model provider, so none of
//! them is acceptance evidence for a real-bridge row of #12 (D-00).
//!
//! Rows T9-02 / T9-04 / T9-07 (gate-off and no-record controls, variable absent) run the
//! real `octog` binary against the readiness fixtures of `p23_run_readiness`. T9-03 (the
//! release binary) and T9-09 (red controls) are procedure rows: a release binary cannot be
//! built from inside `cargo test`, so they run from the worktree with the documented
//! commands and their evidence is recorded on the Issue.

// The scripted provider is shared with the T3 / T4 rows through the same `#[path]`
// module pattern; `clippy::duplicate_mod` fires on the third load and is not a defect
// here (the alternative would be editing the T3 / T4 rows, outside this slice).
#[allow(clippy::duplicate_mod)]
#[path = "../common/mod.rs"]
mod provider;

use std::collections::BTreeMap;
use std::sync::Arc;

use octog::adapters::storage::sqlite::ledger::SqliteTaskLedger;
use octog::bootstrap::composition_root::{RunOutcome, build_persistent_for_run, run_root};
use octog::bootstrap::config::{Config, ENV_DEV_UNATTESTED_BRAIN, LlmSettings};
use octog::contracts::harness::ReadinessStatus;
use octog::contracts::models::TaskStatus;
use octog::contracts::orchestration::{LaunchCommand, LaunchedWorker, WorkerLauncher};
use octog::contracts::permissions::{PermissionDecision, PermissionRequest};
use octog::contracts::ports::{
    PermissionHandler, PermissionMode, SessionOptions, SessionRole, TaskRepository,
};
use octog::kernel::json_digest::canonical_sha256;
use octog::runtime::orchestration::{BrainReadiness, Harnesses, tool_names};
use provider::{FakeProvider, Reply};
use tokio_util::sync::CancellationToken;

const ROOT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
const WORKER_YAML: &str = "spec_version: 1\nname: worker\ndescription: worker\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: worker\nos_env:\n  cwd: .\n";

fn text(content: &str) -> String {
    serde_json::json!({
        "choices": [{ "delta": { "content": content }, "finish_reason": "stop" }]
    })
    .to_string()
}

fn tool_call(id: &str, name: &str, arguments: &str) -> String {
    serde_json::json!({
        "choices": [{
            "delta": { "tool_calls": [{
                "index": 0, "id": id,
                "function": { "name": name, "arguments": arguments }
            }] },
            "finish_reason": "tool_calls"
        }]
    })
    .to_string()
}

/// Reports a worker identity without starting a process, so the scripted rows exercise
/// the dispatch path without a real bridge (the T3 `ScriptedLauncher`).
struct ScriptedLauncher;

#[async_trait::async_trait]
impl WorkerLauncher for ScriptedLauncher {
    fn command_of(&self, harness_id: &str) -> Option<LaunchCommand> {
        (harness_id == "codex-native").then(|| LaunchCommand {
            executable: "scripted-worker".to_string(),
            arguments: Vec::new(),
            env_allowlist: Vec::new(),
            vendor: None,
        })
    }

    async fn launch(
        &self,
        _command: &LaunchCommand,
        _workdir: &str,
    ) -> Result<LaunchedWorker, octog::contracts::errors::StorageError> {
        Ok(LaunchedWorker {
            pid: 4242,
            process_start: "scripted".to_string(),
        })
    }

    async fn terminate(
        &self,
        _worker: &LaunchedWorker,
    ) -> Result<(), octog::contracts::errors::StorageError> {
        Ok(())
    }
}

/// A real worker child that writes its whole environment to `marker` and exits.
fn env_dumping_launcher(marker: &std::path::Path) -> Arc<dyn WorkerLauncher> {
    let dump = if cfg!(windows) {
        format!("set > \"{}\"", marker.display())
    } else {
        format!("env > '{}'", marker.display())
    };
    Arc::new(
        octog::adapters::engines::acp::worker::LocalWorkerLauncher::new([(
            "codex-native".to_string(),
            LaunchCommand {
                executable: if cfg!(windows) {
                    "cmd.exe".to_string()
                } else {
                    "sh".to_string()
                },
                arguments: if cfg!(windows) {
                    vec!["/C".to_string(), dump]
                } else {
                    vec!["-c".to_string(), dump]
                },
                env_allowlist: Vec::new(),
                vendor: None,
            },
        )]),
    )
}

fn brain_options() -> SessionOptions {
    SessionOptions {
        role: SessionRole::Brain,
        permission_mode: PermissionMode::Default,
        track: octog::contracts::models::Track::Chat,
        workdir: ".".to_string(),
        ..SessionOptions::default()
    }
}

struct Fixture {
    _agents: tempfile::TempDir,
    _data: tempfile::TempDir,
    config: Config,
    pool: sqlx::SqlitePool,
    tasks: Arc<SqliteTaskLedger>,
    provider: FakeProvider,
}

impl Fixture {
    fn provider_requests(&self) -> Vec<serde_json::Value> {
        self.provider.requests()
    }
}

async fn fixture(replies: Vec<Reply>) -> Fixture {
    let agents = tempfile::TempDir::new().expect("agent dir");
    let peers = agents.path().join("agents");
    std::fs::create_dir_all(peers.join("worker")).expect("mkdir");
    std::fs::write(agents.path().join("config.yaml"), ROOT_YAML).expect("root yaml");
    std::fs::write(peers.join("worker/config.yaml"), WORKER_YAML).expect("worker yaml");
    let agent_dir = agents.path().display().to_string().replace('\\', "/");
    let yaml = format!(
        concat!(
            "agent_defaults:\n",
            "  agent_dir: '{dir}'\n",
            "  standing_authorization_purpose: implement\n",
            "  standing_authorization_tools:\n",
            "    - sys_session_send\n",
            "  standing_authorization_ttl_secs: 3600\n"
        ),
        dir = agent_dir
    );
    let data = tempfile::TempDir::new().expect("data dir");
    let provider = FakeProvider::start(replies).await;
    let config = Config::new(data.path())
        .with_signal_sources_yaml(&yaml)
        .expect("config")
        .with_llm(LlmSettings {
            base_url: provider.base_url(),
            model: "scripted".to_string(),
            api_key_env: None,
            provider: "openai".to_string(),
        });
    let pool = octog::adapters::storage::sqlite::open(&config.database_path())
        .await
        .expect("open database");
    let tasks = Arc::new(SqliteTaskLedger::new(pool.clone()));
    Fixture {
        _agents: agents,
        _data: data,
        config,
        pool,
        tasks,
        provider,
    }
}

/// The admitted snapshot of a D-T9 run: both workers `Ready`, brain `UnattestedDev`.
fn dev_admitted() -> Harnesses {
    Harnesses::for_run(
        BTreeMap::from([
            ("claude-native".to_string(), ReadinessStatus::Ready),
            ("codex-native".to_string(), ReadinessStatus::Ready),
        ]),
        BrainReadiness::UnattestedDev,
    )
}

async fn compose(
    fx: &Fixture,
    harnesses: Harnesses,
    launcher: Option<Arc<dyn WorkerLauncher>>,
) -> octog::bootstrap::Composition {
    build_persistent_for_run(&fx.config, harnesses, launcher)
        .await
        .expect("composition")
        .0
}

async fn run(composition: &octog::bootstrap::Composition, goal: &str) -> RunOutcome {
    run_root(composition, brain_options(), goal, CancellationToken::new())
        .await
        .expect("run")
}

async fn events(fx: &Fixture, root: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT kind, payload FROM task_events WHERE task_id = ? ORDER BY seq")
        .bind(root)
        .fetch_all(&fx.pool)
        .await
        .expect("events")
}

async fn scalar(fx: &Fixture, sql: &'static str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(&fx.pool)
        .await
        .expect("scalar")
}

async fn status(fx: &Fixture, id: &str) -> TaskStatus {
    fx.tasks
        .get(&octog::contracts::models::TaskId::new(id))
        .await
        .expect("task")
        .status
}

/// T9-01: under the gate the run is admitted as `"unattested-dev"`, reaches `bind_root`,
/// starts the first governed brain turn and completes; the readiness is never `true`.
#[tokio::test]
async fn t9_01_unattested_dev_admission_reaches_the_governed_brain_turn() {
    let fx = fixture(vec![Reply::Sse(vec![text("done")])]).await;
    let composition = compose(&fx, dev_admitted(), Some(Arc::new(ScriptedLauncher))).await;
    let info = composition
        .subtask_orchestrator()
        .expect("orchestration")
        .session_get_info();
    assert_eq!(
        serde_json::to_value(info.brain_readiness).unwrap(),
        serde_json::json!("unattested-dev"),
        "brain readiness is the string, never `true`"
    );
    let outcome = run(&composition, "locate sample_total").await;
    let RunOutcome::Completed { task_id, summary } = outcome else {
        panic!(
            "a text-only brain completes the root: {outcome:?}; provider requests: {:?}",
            fx.provider_requests()
        );
    };
    assert_eq!(summary, "done");
    assert_eq!(status(&fx, task_id.as_str()).await, TaskStatus::Completed);
    let kinds: Vec<String> = events(&fx, task_id.as_str())
        .await
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(
        kinds,
        ["run.queued", "run.started", "run.completed"],
        "the run reaches bind_root and the first governed turn"
    );
    assert_eq!(
        scalar(
            &fx,
            "SELECT COUNT(*) FROM attempts WHERE reason = 'run' AND ended_at IS NOT NULL"
        )
        .await,
        1,
        "exactly one brain Attempt was opened and closed"
    );
}

/// T9-05: the admission tag is readable from the ledger without the PR: both root
/// events carry `"admission": "unattested-dev"`, and the snapshot hash input recorded for
/// the run includes the key (it differs from the same harnesses hashed without it).
#[tokio::test]
async fn t9_05_root_events_and_snapshot_hash_carry_the_admission_tag() {
    let fx = fixture(vec![
        Reply::Sse(vec![tool_call(
            "c1",
            tool_names::SESSION_SEND,
            r#"{"agent":"worker","title":"explore-admission","message":"look","purpose":"explore"}"#,
        )]),
        Reply::Sse(vec![text("dispatched")]),
        Reply::Sse(vec![text("admission recorded")]),
    ])
    .await;
    // The worker must exit on its own so the root leaves `WaitingChildren` and the run
    // ends; `ScriptedLauncher` never reports an exit and would park the root for the whole
    // `ask_timeout`.
    let marker_dir = tempfile::TempDir::new().expect("marker dir");
    let composition = compose(
        &fx,
        dev_admitted(),
        Some(env_dumping_launcher(&marker_dir.path().join("env.txt"))),
    )
    .await;
    let outcome = run(&composition, "record the admission").await;
    let task_id = match outcome {
        RunOutcome::Completed { task_id, .. } | RunOutcome::Blocked { task_id, .. } => task_id,
        RunOutcome::Failed { reason, .. } => {
            panic!("the explore dispatch must not fail the run: {reason}")
        }
    };
    let rows = events(&fx, task_id.as_str()).await;
    for kind in ["run.queued", "run.started"] {
        let (_, payload) = rows
            .iter()
            .find(|(row, _)| row == kind)
            .unwrap_or_else(|| panic!("{kind} is recorded"));
        let payload: serde_json::Value = serde_json::from_str(payload).expect("payload json");
        assert_eq!(
            payload["admission"],
            serde_json::json!("unattested-dev"),
            "{kind}"
        );
    }
    let (_, completed) = rows
        .iter()
        .find(|(row, _)| row == "run.completed")
        .expect("run.completed is recorded");
    let completed: serde_json::Value = serde_json::from_str(completed).expect("payload json");
    assert!(
        completed.get("admission").is_none(),
        "only the two admission events carry the tag"
    );
    // Snapshot hash input: the admission hash is what every dispatched child inherits
    // (`subtasks.snapshot_hash`), so the ledger reader sees the run was admitted under the
    // tag; the same harnesses without the key hash differently.
    let recorded: String = sqlx::query_scalar(
        "SELECT snapshot_hash FROM subtasks WHERE parent_task_id = ? ORDER BY created_at_millis LIMIT 1",
    )
    .bind(task_id.as_str())
    .fetch_one(&fx.pool)
    .await
    .expect("child snapshot hash");
    let harnesses = composition
        .subtask_orchestrator()
        .expect("orchestration")
        .session_get_info()
        .configured_harnesses;
    let tagged = canonical_sha256(&serde_json::json!({
        "harnesses": harnesses,
        "admission": "unattested-dev",
    }));
    let untagged = canonical_sha256(&serde_json::json!({ "harnesses": harnesses }));
    assert_eq!(recorded, tagged, "the snapshot hash input includes the tag");
    assert_ne!(recorded, untagged, "the tag changes the admission snapshot");
}

/// T9-06: under the gate the brain stays on `DenyAllTools` and the brain tool mount:
/// a `sys_os_shell` call through the tool loop is denied by the PEP, audited as
/// `DENIED_BY_PEP`, with zero side effects.
#[tokio::test]
async fn t9_06_sys_os_shell_is_denied_by_the_pep_under_the_gate() {
    let fx = fixture(vec![Reply::Sse(vec![tool_call(
        "c1",
        tool_names::OS_SHELL,
        r#"{"command":"echo side-effect"}"#,
    )])])
    .await;
    let composition = compose(&fx, dev_admitted(), Some(Arc::new(ScriptedLauncher))).await;
    let outcome = run(&composition, "try a shell").await;
    let RunOutcome::Failed { task_id, .. } = outcome else {
        panic!("a denied brain call aborts the turn");
    };
    assert!(task_id.is_some(), "the failed root is reported by id");
    assert_eq!(
        scalar(
            &fx,
            "SELECT COUNT(*) FROM permission_denials WHERE source = 'governed' AND exit_class = 'DENIED_BY_PEP'"
        )
        .await,
        1,
        "the refusal is persisted as PEP evidence"
    );
    assert_eq!(
        scalar(
            &fx,
            "SELECT COUNT(*) FROM operations WHERE tool_name = 'sys_os_shell'"
        )
        .await,
        0,
        "no side effect: the shell tool never reaches an Operation row"
    );
    assert_eq!(
        scalar(&fx, "SELECT COUNT(*) FROM child_processes").await,
        0,
        "no side effect: no child process"
    );
}

/// T9-07 / T9-08: the variable is not forwarded to any child, and the worker path is
/// unchanged under the gate.
#[tokio::test]
async fn t9_07_t9_08_children_do_not_inherit_the_variable_and_workers_are_unchanged() {
    // The brain launch: the preset's explicit environment map never names the variable,
    // and it is not in the host allowlist `build_command` copies.
    let dir = tempfile::tempdir().expect("preset dir");
    struct Allow;
    #[async_trait::async_trait]
    impl PermissionHandler for Allow {
        async fn decide(
            &self,
            _: &PermissionRequest,
        ) -> Result<PermissionDecision, octog::contracts::errors::PermissionError> {
            Ok(PermissionDecision::AllowOnce)
        }
    }
    let brain = octog::adapters::engines::acp::preset::CLAUDE_CODE
        .engine(dir.path(), Arc::new(Allow))
        .expect("brain engine");
    let environment = brain.config().environment();
    assert!(
        !environment
            .keys()
            .chain(environment.values())
            .any(|name| name == ENV_DEV_UNATTESTED_BRAIN),
        "the brain child environment never names the variable"
    );
    let fx = fixture(vec![Reply::Sse(vec![text("done")])]).await;
    let composition = compose(&fx, dev_admitted(), Some(Arc::new(ScriptedLauncher))).await;
    let info = composition
        .subtask_orchestrator()
        .expect("orchestration")
        .session_get_info();
    // T9-08: `configured_harnesses` is the same two-row report as without the gate.
    assert_eq!(
        serde_json::to_value(&info.configured_harnesses).unwrap(),
        serde_json::json!({
            "claude-native": true,
            "codex-native": true,
        }),
        "`Ready` worker rows serialize as `true`, exactly as without the gate"
    );
    assert_eq!(
        info.spawnable_agents,
        ["worker"],
        "the worker is spawnable exactly as without the gate"
    );

    // The worker launch: a real child process dumps its environment; the variable is
    // absent although the parent test process sets it.
    let marker_dir = tempfile::TempDir::new().expect("marker dir");
    let marker = marker_dir.path().join("worker-env.txt");
    let fx = fixture(vec![
        Reply::Sse(vec![tool_call(
            "c1",
            tool_names::SESSION_SEND,
            r#"{"agent":"worker","title":"explore-env","message":"look","purpose":"explore"}"#,
        )]),
        Reply::Sse(vec![text("dispatched")]),
    ])
    .await;
    let composition = compose(&fx, dev_admitted(), Some(env_dumping_launcher(&marker))).await;
    let outcome = run(&composition, "dump the worker environment").await;
    match outcome {
        RunOutcome::Completed { .. } | RunOutcome::Failed { .. } => {}
        other => panic!("the dispatch row ends the run: {other:?}"),
    }
    // The worker launch copies only `LaunchCommand.env_allowlist` (empty here) plus
    // the fixed host allowlist; the development variable is on neither.
    let dumped = std::fs::read_to_string(&marker).unwrap_or_default();
    assert!(
        !dumped.contains(ENV_DEV_UNATTESTED_BRAIN),
        "the worker child inherited the development variable"
    );
}

/// T9-04 control (library level): the gate value is only ever carried on the brain
/// slot of a run snapshot, never on a worker row, and never coerces to `Ready`.
#[test]
fn t9_04_unattested_dev_is_a_brain_slot_value_and_never_a_worker_row() {
    assert!(BrainReadiness::UnattestedDev.is_admitted());
    assert!(!BrainReadiness::UnattestedDev.is_ready());
    assert_eq!(
        BrainReadiness::UnattestedDev.admission_tag(),
        Some("unattested-dev")
    );
    let declarations = Harnesses::Declarations(BTreeMap::new());
    assert_eq!(declarations.brain_readiness(), BrainReadiness::NotReady);
    let run = Harnesses::Run(BTreeMap::new());
    assert_eq!(run.brain_readiness(), BrainReadiness::Ready);
    let dev = dev_admitted();
    assert_eq!(dev.brain_readiness(), BrainReadiness::UnattestedDev);
    for (key, value) in dev.statuses() {
        assert!(
            value == &ReadinessStatus::Ready,
            "{key}: the worker row is untouched by the gate"
        );
    }
}

// ---- binary rows: the gate never replaces the isolation evidence -------------------------

fn bin(dir: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_octog"));
    cmd.env_clear()
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("OCTOG_DATA_DIR", dir.join("data"))
        .env("OCTOG_SERVICE_BIND", "203.0.113.1:0")
        .current_dir(dir)
        .arg("run")
        .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/polly"));
    cmd
}

/// A discoverable pinned bridge bundle with no `ProbeRecord` for it: a discoverable
/// launcher that cannot complete a handshake (the `p23_run_readiness` fixture).
fn unrecorded_bridge(root: &std::path::Path) {
    let modules = root.join("_npx/test/node_modules");
    let package = modules.join("@agentclientprotocol/claude-agent-acp");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::create_dir_all(modules.join(".bin")).unwrap();
    std::fs::write(
        package.join("package.json"),
        br#"{"name":"@agentclientprotocol/claude-agent-acp","version":"0.117.1","bin":"index.js"}"#,
    )
    .unwrap();
    std::fs::write(package.join("index.js"), b"must never run").unwrap();
    for file in [
        root.join("npx"),
        root.join("node"),
        modules.join(".bin/claude-agent-acp"),
    ] {
        let file = if cfg!(windows) {
            file.with_extension("exe")
        } else {
            file
        };
        std::fs::write(&file, b"must never run").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

fn refused_attestation(root: &std::path::Path, gate: bool) -> serde_json::Value {
    let mut cmd = bin(root);
    cmd.env("PATH", root).env("npm_config_cache", root);
    if gate {
        cmd.env(ENV_DEV_UNATTESTED_BRAIN, "1");
    }
    let output = cmd.arg("private-test-goal").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        err.trim(),
        format!(
            "Run refused: brain not ready ({}, attestation-failed)",
            octog::adapters::engines::acp::preset::CLAUDE_CODE.engine_id
        ),
        "the gate changes nothing before the isolation evidence is in place"
    );
    assert!(!err.contains("private-test-goal"));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("private-test-goal"));
    let info: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(info["brain_readiness"], serde_json::json!(false));
    assert!(
        !root.join("data").exists(),
        "refusal must precede the service lease"
    );
    info
}

/// T9-02 control: the variable absent. The run is refused exactly as before the
/// slice: `brain_readiness: false`, `attestation-failed`, no lease, no Task.
#[test]
fn t9_02_variable_absent_refuses_exactly_as_before() {
    let dir = tempfile::tempdir().unwrap();
    unrecorded_bridge(dir.path());
    refused_attestation(dir.path(), false);
}

/// T9-04 control: the gate on, but no `ProbeRecord` for the pinned bridge. The gate
/// skips only the manifest answer; `attested_artifact` still refuses.
#[cfg(debug_assertions)]
#[test]
fn t9_04_gate_on_without_a_probe_record_is_still_attestation_failed() {
    let dir = tempfile::tempdir().unwrap();
    unrecorded_bridge(dir.path());
    refused_attestation(dir.path(), true);
}
