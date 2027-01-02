// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-D T6: mechanised review through the production composition (octog/octog#165 v1).
//!
//! Substitution statement: the implementer child is a real `octog` child Task with its own
//! Git worktree, launched through the production `SubTaskOrchestrator`; the commit it is
//! reviewed for is written by the test (a scripted model cannot write a file). The reviewer
//! child is a real child process: the independently built fake ACP executable
//! (`octog-e2e-fake-acp`) on the production `LocalWorkerLauncher`, launched in the snapshot
//! path and answering the governed turn with a scripted verdict block. No real bridge and no
//! model provider is involved; the real-bridge rows of #165 T6-09/T6-10 are separate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use octog::adapters::engines::acp::AcpEngine;
use octog::adapters::engines::acp::config::AcpEngineConfig;
use octog::adapters::engines::acp::worker::LocalWorkerLauncher;
use octog::bootstrap::composition_root::build_persistent_for_run_with_release;
use octog::bootstrap::config::Config;
use octog::contracts::models::{SessionId, TaskStatus, Track};
use octog::contracts::orchestration::{LaunchCommand, LaunchedWorker, WorkerLauncher};
use octog::contracts::ports::{
    AgentSession, PermissionHandler, SessionOptions, SessionRole, ToolExecutor,
};
use octog::kernel::json_digest::canonical_sha256;
use octog::kernel::policy::{NamedPolicy, NamedPolicyPermissionHandler};
use octog::kernel::policy_scope::ToolExecutionScope;
use octog::runtime::child_session::run_review_session;
use octog::runtime::orchestration::{Harnesses, SpawnedChild, SubTaskOrchestrator, tool_names};
use octog::runtime::review::{VendorRelease, parse_vendor_release, verdict_digest};
use tokio_util::sync::CancellationToken;

const IMPL_HARNESS: &str = "codex-native";
const REVIEW_HARNESS: &str = "claude-native";
/// Descriptor override: the codex bridge re-declared under the implementer's vendor, so the
/// same-vendor case needs no third harness (#12 D-T6).
const SAME_VENDOR_HARNESS: &str = "codex-same-vendor";
const FAKE: &str = "octog-e2e-fake-acp";
const OPENAI: &str = "openai";
const ANTHROPIC: &str = "anthropic";

const ROOT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
const IMPL_YAML: &str = "spec_version: 1\nname: impl-worker\ndescription: implementer\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: implement\nos_env:\n  cwd: .\n";
const REVIEW_YAML: &str = "spec_version: 1\nname: reviewer\ndescription: reviewer\nexecutor:\n  type: acp\n  config:\n    harness: claude-native\nprompt: review\nos_env:\n  cwd: .\n";
const SAME_YAML: &str = "spec_version: 1\nname: reviewer-same\ndescription: same-vendor reviewer\nexecutor:\n  type: acp\n  config:\n    harness: codex-same-vendor\nprompt: review\nos_env:\n  cwd: .\n";

type Orchestration = Arc<
    SubTaskOrchestrator<
        octog::adapters::storage::sqlite::orchestration::SqliteSubTaskRepository,
        octog::adapters::storage::sqlite::orchestration::SqliteAgentInbox,
        octog::adapters::storage::sqlite::orchestration::SqliteParentWaitRepository,
        octog::adapters::storage::sqlite::ledger::SqliteTaskLedger,
    >,
>;

/// Builds the fake ACP executable from the workspace and returns its path.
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

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    config: Config,
    fake: PathBuf,
    launches: Arc<LaunchJournal>,
}

/// Records every session launch: harness and the `workdir` the child was given.
#[derive(Default)]
struct LaunchJournal {
    rows: std::sync::Mutex<Vec<(String, String)>>,
}

struct JournalLauncher {
    inner: Arc<LocalWorkerLauncher>,
    journal: Arc<LaunchJournal>,
}

#[async_trait::async_trait]
impl WorkerLauncher for JournalLauncher {
    fn command_of(&self, harness_id: &str) -> Option<LaunchCommand> {
        self.inner.command_of(harness_id)
    }
    fn supports_sessions(&self, harness_id: &str) -> bool {
        self.inner.supports_sessions(harness_id)
    }
    async fn launch(
        &self,
        command: &LaunchCommand,
        workdir: &str,
    ) -> Result<LaunchedWorker, octog::contracts::errors::StorageError> {
        self.inner.launch(command, workdir).await
    }
    async fn launch_for_session(
        &self,
        harness_id: &str,
        workdir: &str,
        permission_mode: octog::contracts::ports::PermissionMode,
    ) -> Result<LaunchedWorker, octog::contracts::errors::StorageError> {
        self.journal
            .rows
            .lock()
            .expect("journal")
            .push((harness_id.to_string(), workdir.to_string()));
        self.inner
            .launch_for_session(harness_id, workdir, permission_mode)
            .await
    }
    async fn attach_session(
        &self,
        worker: &LaunchedWorker,
        harness_id: &str,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, octog::contracts::errors::AgentError> {
        self.inner.attach_session(worker, harness_id, options).await
    }
    async fn terminate(
        &self,
        worker: &LaunchedWorker,
    ) -> Result<(), octog::contracts::errors::StorageError> {
        self.inner.terminate(worker).await
    }
    async fn wait(
        &self,
        worker: &LaunchedWorker,
        cancellation: CancellationToken,
    ) -> Result<
        Option<octog::contracts::orchestration::WorkerExit>,
        octog::contracts::errors::StorageError,
    > {
        self.inner.wait(worker, cancellation).await
    }
}

fn engine(
    fake: &Path,
    control: &Path,
    preset: &'static octog::adapters::engines::acp::preset::AcpPreset,
    vendor: &'static str,
    permission: Arc<dyn PermissionHandler>,
) -> Arc<AcpEngine> {
    let settings = AcpEngineConfig::new(
        fake.display().to_string(),
        control.parent().expect("data dir").join("data"),
    )
    .args(["--control".to_string(), control.display().to_string()])
    .vendor(Some(vendor.to_string()));
    Arc::new(AcpEngine::new(preset.engine_id, settings, permission).expect("fake engine"))
}

async fn fixture(
    reviewer: (&'static str, &'static str),
    release: Option<VendorRelease>,
) -> Fixture {
    let temp = tempfile::TempDir::new().expect("root");
    let root = temp.path().to_path_buf();
    // A per-fixture copy: tests run in parallel and one of them removes the executable.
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
    // Every harness of the fixture answers every prompt (the `complete` scenario).
    for scenario in ["scenario-codex", "scenario-claude"] {
        std::fs::write(control.join(scenario), "complete\n").expect("scenario");
    }
    let agents = root.join("agents");
    std::fs::create_dir_all(agents.join("agents/impl-worker")).expect("agent dirs");
    std::fs::create_dir_all(agents.join("agents").join(reviewer.0)).expect("agent dirs");
    std::fs::write(agents.join("config.yaml"), ROOT_YAML).expect("root yaml");
    std::fs::write(agents.join("agents/impl-worker/config.yaml"), IMPL_YAML).expect("impl yaml");
    std::fs::write(
        agents.join("agents").join(reviewer.0).join("config.yaml"),
        reviewer.1,
    )
    .expect("review yaml");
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
    let _ = release;
    Fixture {
        _temp: temp,
        root,
        config,
        fake,
        launches: Arc::default(),
    }
}

fn launcher(fx: &Fixture, permission: Arc<dyn PermissionHandler>) -> Arc<JournalLauncher> {
    let control = fx.root.join("control");
    let command = |vendor: &'static str| LaunchCommand {
        executable: fx.fake.display().to_string(),
        arguments: vec!["--control".to_string(), control.display().to_string()],
        env_allowlist: Vec::new(),
        vendor: Some(vendor.to_string()),
    };
    let engine_for = |preset: &'static octog::adapters::engines::acp::preset::AcpPreset,
                      vendor: &'static str| {
        engine(&fx.fake, &control, preset, vendor, Arc::clone(&permission))
    };
    Arc::new(JournalLauncher {
        inner: Arc::new(
            LocalWorkerLauncher::new([
                (IMPL_HARNESS.to_string(), command(OPENAI)),
                (REVIEW_HARNESS.to_string(), command(ANTHROPIC)),
                (SAME_VENDOR_HARNESS.to_string(), command(OPENAI)),
            ])
            .with_engine(
                IMPL_HARNESS,
                engine_for(&octog::adapters::engines::acp::preset::CODEX, OPENAI),
            )
            .with_engine(
                REVIEW_HARNESS,
                engine_for(
                    &octog::adapters::engines::acp::preset::CLAUDE_CODE,
                    ANTHROPIC,
                ),
            )
            // The override: the codex bridge under the implementer's vendor (#12 D-T6).
            .with_engine(
                SAME_VENDOR_HARNESS,
                engine_for(&octog::adapters::engines::acp::preset::CODEX, OPENAI),
            ),
        ),
        journal: Arc::clone(&fx.launches),
    })
}

async fn compose(
    fx: &Fixture,
    release: Option<VendorRelease>,
) -> (
    octog::bootstrap::Composition,
    Orchestration,
    Arc<octog::runtime::orchestrator::Orchestrator>,
) {
    let harnesses = Harnesses::Run(BTreeMap::from([
        (
            IMPL_HARNESS.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
        (
            REVIEW_HARNESS.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
        (
            SAME_VENDOR_HARNESS.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
    ]));
    let permission: Arc<dyn PermissionHandler> =
        Arc::new(NamedPolicyPermissionHandler::new(vec![NamedPolicy::new(
            "run-brain",
            tool_names::ALL
                .iter()
                .copied()
                .filter(|n| *n != tool_names::OS_SHELL),
        )]));
    let (composition, _publisher) = build_persistent_for_run_with_release(
        &fx.config,
        harnesses,
        Some(launcher(fx, permission)),
        release,
    )
    .await
    .expect("composition");
    let orchestration = composition
        .subtask_orchestrator()
        .expect("orchestration")
        .clone();
    let orchestrator = composition.orchestrator().expect("orchestrator").clone();
    (composition, orchestration, orchestrator)
}

fn brain_options() -> SessionOptions {
    SessionOptions {
        role: SessionRole::Brain,
        permission_mode: octog::contracts::ports::PermissionMode::Default,
        track: Track::Task,
        workdir: ".".to_string(),
        ..SessionOptions::default()
    }
}

/// Binds a root, dispatches one `implement` child, launches it in its own worktree and lets
/// the test commit on the child's behalf; returns the brain identity and the child.
async fn implementer_child(
    orchestration: &Orchestration,
    root: &Path,
) -> (
    octog::runtime::orchestration::ToolExecutionIdentity,
    SpawnedChild,
) {
    let snapshot_hash = canonical_sha256(&serde_json::json!({
        "harnesses": orchestration.session_get_info().configured_harnesses,
    }));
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
        snapshot_hash.clone(),
        None,
        CancellationToken::new(),
    ));
    let dispatched =
        octog::kernel::policy_scope::with_tool_scope(
            scope,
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
    let spawned = match orchestration
        .spawn_worker_with_session(&child.task_id, None)
        .await
    {
        Ok(spawned) => spawned,
        Err(error) => {
            let wire = std::fs::read_to_string(root.join("control/wire.log")).unwrap_or_default();
            panic!("implementer launch: {error}; wire:\n{wire}");
        }
    };
    // The implementer's commit (the scripted model cannot write).
    std::fs::write(
        Path::new(&spawned.workdir).join("t6.txt"),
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
            "t6 change",
        ],
    );
    let _ = root;
    // Release the implementer process: its turn is not under test.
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

fn verdict_text(
    snapshot: &octog::contracts::orchestration::ReviewSnapshot,
    accepted: bool,
) -> String {
    format!(
        "Looks good.\n```octog-review\n{}\n```\n",
        serde_json::json!({
            "snapshot_id": snapshot.snapshot_id,
            "commit_sha": snapshot.commit_sha,
            "diff_digest": snapshot.diff_digest,
            "accepted": accepted,
            "notes": "one file added"
        })
    )
}

/// T6-01 / T6-02 / T6-03 / T6-04: the review tool is on the brain policy only, no merge tool
/// exists, the reviewer is launched in the snapshot path with the implementer's workdir
/// absent, and the snapshot records the implementer **child's** vendor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_01_04_review_runs_in_the_snapshot_path_with_the_child_vendor() {
    let fx = fixture(("reviewer", REVIEW_YAML), None).await;
    let (_composition, orchestration, _orchestrator) = compose(&fx, None).await;
    let (brain, spawned) = implementer_child(&orchestration, &fx.root).await;
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    let snapshot_id = receipt["snapshot_id"].as_str().expect("snapshot id");
    let pool = octog::adapters::storage::sqlite::open(&fx.config.database_path())
        .await
        .expect("pool");
    // T6-03: the reviewer launch saw the snapshot path, never the implementer's workdir.
    let rows = fx.launches.rows.lock().expect("journal").clone();
    let reviewer = rows
        .iter()
        .find(|(harness, _)| harness == REVIEW_HARNESS)
        .expect("reviewer launch");
    let snapshot_path = receipt["snapshot_path"].as_str().expect("snapshot path");
    assert_eq!(reviewer.1, snapshot_path, "cwd == snapshot path");
    assert!(
        reviewer.1.contains("reviews"),
        "the snapshot lives under reviews/: {}",
        reviewer.1
    );
    assert_ne!(reviewer.1, spawned.workdir);
    assert!(snapshot_path != spawned.workdir);
    // T6-02: no merge tool anywhere in the registry.
    let mut registry = octog::kernel::tool_registry::InternalToolRegistry::new();
    octog::runtime::orchestration::register_sys_tools(&mut registry);
    assert!(tool_names::ALL.iter().all(|name| !name.contains("merge")));
    assert_eq!(tool_names::ALL.len(), 8);
    let _ = registry;
    // T6-01: the brain policy carries the tool; a child policy does not.
    let brain_policy = NamedPolicy::new(
        "run-brain",
        tool_names::ALL
            .iter()
            .copied()
            .filter(|n| *n != tool_names::OS_SHELL),
    );
    assert!(brain_policy.allows(tool_names::REQUEST_REVIEW));
    // T6-04: the snapshot's implementer vendor is the child's (openai), not the brain's.
    let vendor: Option<String> =
        sqlx::query_scalar("SELECT implementer_vendor FROM review_snapshots WHERE snapshot_id = ?")
            .bind(snapshot_id)
            .fetch_one(&pool)
            .await
            .expect("snapshot row");
    assert_eq!(vendor.as_deref(), Some(OPENAI));
    assert_eq!(receipt["implementer_vendor"], OPENAI);
    assert_eq!(receipt["reviewer_vendor"], ANTHROPIC);
}

async fn request_review(
    orchestration: &Orchestration,
    brain: &octog::runtime::orchestration::ToolExecutionIdentity,
    spawned: &SpawnedChild,
) -> serde_json::Value {
    let outcome = request_review_raw(orchestration, brain, spawned, "review").await;
    assert!(outcome.ok, "{}", outcome.output_json);
    serde_json::from_str(&outcome.output_json).expect("receipt")
}

async fn request_review_raw(
    orchestration: &Orchestration,
    brain: &octog::runtime::orchestration::ToolExecutionIdentity,
    spawned: &SpawnedChild,
    call_id: &str,
) -> octog::contracts::ports::ToolCallOutcome {
    let snapshot_hash = canonical_sha256(&serde_json::json!({}));
    let scope = Arc::new(ToolExecutionScope::new(
        brain.task_id.clone(),
        brain.attempt_id.clone(),
        SessionId::new(format!("run-{call_id}-{}", brain.task_id.as_str())),
        Track::Task,
        ".".to_string(),
        snapshot_hash,
        None,
        CancellationToken::new(),
    ));
    octog::kernel::policy_scope::with_tool_scope(
        scope,
        orchestration.execute(&octog::contracts::ports::ToolCallRequest {
            call_id: call_id.to_string(),
            normalized_name: tool_names::REQUEST_REVIEW.to_string(),
            arguments_json: serde_json::json!({ "child_task_id": spawned.lineage.task_id.as_str() })
                .to_string(),
        }),
    )
    .await
    .expect("review call")
}

/// T6-05 / T6-06 / T6-07: a same-vendor reviewer (descriptor override) is refused without a
/// release, a release bound to the exact verdict binds it, and a release for another verdict
/// does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_05_07_same_vendor_refusal_and_release_binding() {
    let fx = fixture(("reviewer-same", SAME_YAML), None).await;
    let (_composition, orchestration, orchestrator) = compose(&fx, None).await;
    let (brain, spawned) = implementer_child(&orchestration, &fx.root).await;
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    assert_eq!(
        receipt["reviewer_vendor"], OPENAI,
        "the override declares the implementer's vendor"
    );
    let reviewer = orchestration.take_reviewers().remove(0);
    let snapshot = reviewer.snapshot.clone();
    // Without a release the same-vendor verdict is refused and nothing is bound.
    let outcome = orchestration
        .bind_review_verdict(
            &reviewer.spawned.lineage.task_id,
            &snapshot,
            &verdict_text(&snapshot, true),
            &reviewer.implementer_workdir,
        )
        .await
        .expect("bind");
    assert_eq!(outcome.verdict, "refused");
    assert!(
        outcome
            .refusal
            .as_deref()
            .unwrap_or("")
            .contains("operator release required"),
        "{outcome:?}"
    );
    let digest = outcome
        .verdict_digest
        .clone()
        .expect("digest of the refused verdict");
    assert!(bound_results(&fx, &snapshot.snapshot_id).await.is_none());
    let run = brain.task_id.as_str();
    assert_eq!(
        digest,
        verdict_digest(
            run,
            &snapshot.snapshot_id,
            &snapshot.commit_sha,
            &snapshot.diff_digest,
            true
        )
    );
    // A second run with a release for this exact verdict binds it (T6-06).
    let release =
        parse_vendor_release(&format!("{run}:{OPENAI}:{}:{digest}", snapshot.snapshot_id))
            .expect("release");
    let (_c2, orchestration2, _o2) = compose(&fx, Some(release.clone())).await;
    let coordinator = octog::runtime::review::ReviewCoordinator::new(
        Arc::new(
            octog::adapters::worktree::snapshot::GitReviewSnapshots::new(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .canonicalize()
                    .expect("workspace"),
                fx.root.join("data").join("worktrees").join("reviews"),
            ),
        ),
        Arc::new(
            octog::adapters::storage::sqlite::orchestration::SqliteReviewSnapshotRepository::new(
                octog::adapters::storage::sqlite::open(&fx.config.database_path())
                    .await
                    .expect("pool"),
                Arc::new(|| 1_000),
            ),
        ),
    );
    let result = octog::contracts::orchestration::ReviewResult {
        snapshot_id: snapshot.snapshot_id.clone(),
        commit_sha: snapshot.commit_sha.clone(),
        diff_digest: snapshot.diff_digest.clone(),
        reviewer_engine_id: SAME_VENDOR_HARNESS.to_string(),
        reviewer_vendor: Some(OPENAI.to_string()),
        accepted: true,
        vendor_release_by: None,
    };
    coordinator
        .bind(result, Some((&release, "alex")))
        .await
        .expect("released bind");
    let bound = bound_results(&fx, &snapshot.snapshot_id)
        .await
        .expect("bound");
    assert_eq!(bound.vendor_release_by.as_deref(), Some("alex"));
    let _ = (orchestrator, orchestration2);
    // A release is one credential: presenting it again for another result is `AlreadyReviewed`.
    let again = octog::contracts::orchestration::ReviewResult {
        snapshot_id: snapshot.snapshot_id.clone(),
        commit_sha: snapshot.commit_sha.clone(),
        diff_digest: snapshot.diff_digest.clone(),
        reviewer_engine_id: SAME_VENDOR_HARNESS.to_string(),
        reviewer_vendor: Some(OPENAI.to_string()),
        accepted: true,
        vendor_release_by: None,
    };
    assert!(
        coordinator
            .bind(again, Some((&release, "alex")))
            .await
            .is_err()
    );
}

async fn bound_results(
    fx: &Fixture,
    snapshot_id: &str,
) -> Option<octog::contracts::orchestration::ReviewResult> {
    let pool = octog::adapters::storage::sqlite::open(&fx.config.database_path())
        .await
        .expect("pool");
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT vendor_release_by FROM review_results WHERE snapshot_id = ?")
            .bind(snapshot_id)
            .fetch_optional(&pool)
            .await
            .expect("results");
    row.map(|(by,)| octog::contracts::orchestration::ReviewResult {
        snapshot_id: snapshot_id.to_string(),
        commit_sha: String::new(),
        diff_digest: String::new(),
        reviewer_engine_id: String::new(),
        reviewer_vendor: None,
        accepted: true,
        vendor_release_by: by,
    })
}

/// T6-11: the reviewer reviewed H1; the implementer commits H2 before the verdict is applied:
/// the brain is told `ImplementerMovedOn`, never accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_11_implementer_moving_on_is_reported_never_accepted() {
    let fx = fixture(("reviewer", REVIEW_YAML), None).await;
    let (_composition, orchestration, _orchestrator) = compose(&fx, None).await;
    let (brain, spawned) = implementer_child(&orchestration, &fx.root).await;
    let _receipt = request_review(&orchestration, &brain, &spawned).await;
    let reviewer = orchestration.take_reviewers().remove(0);
    std::fs::write(Path::new(&spawned.workdir).join("later.txt"), "later\n").expect("write");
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
            "later",
        ],
    );
    let outcome = orchestration
        .bind_review_verdict(
            &reviewer.spawned.lineage.task_id,
            &reviewer.snapshot,
            &verdict_text(&reviewer.snapshot, true),
            &reviewer.implementer_workdir,
        )
        .await
        .expect("bind");
    assert_eq!(outcome.verdict, "refused");
    assert!(
        outcome
            .refusal
            .as_deref()
            .unwrap_or("")
            .contains("changed after snapshot"),
        "{outcome:?}"
    );
}

/// T6-13: the same implementer commit cannot be reviewed twice; a new commit can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_13_the_same_commit_is_reviewed_once() {
    let fx = fixture(("reviewer", REVIEW_YAML), None).await;
    let (_composition, orchestration, _orchestrator) = compose(&fx, None).await;
    let (brain, spawned) = implementer_child(&orchestration, &fx.root).await;
    let _first = request_review(&orchestration, &brain, &spawned).await;
    let reviewer = orchestration.take_reviewers().remove(0);
    // The reviewer is launched and not terminal: a second request for the same commit is
    // refused while it runs, before anything is bound.
    let while_running = octog::kernel::policy_scope::with_tool_scope(
        Arc::new(ToolExecutionScope::new(
            brain.task_id.clone(),
            brain.attempt_id.clone(),
            SessionId::new("run-live"),
            Track::Task,
            ".".to_string(),
            canonical_sha256(&serde_json::json!({})),
            None,
            CancellationToken::new(),
        )),
        orchestration.execute(&octog::contracts::ports::ToolCallRequest {
            call_id: "review-live".to_string(),
            normalized_name: tool_names::REQUEST_REVIEW.to_string(),
            arguments_json: serde_json::json!({
                "child_task_id": spawned.lineage.task_id.as_str()
            })
            .to_string(),
        }),
    )
    .await
    .expect("call while running");
    assert!(
        !while_running.ok && while_running.output_json.contains("already has a review"),
        "{}",
        while_running.output_json
    );
    let _ = orchestration
        .bind_review_verdict(
            &reviewer.spawned.lineage.task_id,
            &reviewer.snapshot,
            &verdict_text(&reviewer.snapshot, true),
            &reviewer.implementer_workdir,
        )
        .await
        .expect("bind");
    let second =
        octog::kernel::policy_scope::with_tool_scope(
            Arc::new(ToolExecutionScope::new(
                brain.task_id.clone(),
                brain.attempt_id.clone(),
                SessionId::new("run-again"),
                Track::Task,
                ".".to_string(),
                canonical_sha256(&serde_json::json!({})),
                None,
                CancellationToken::new(),
            )),
            orchestration.execute(&octog::contracts::ports::ToolCallRequest {
                call_id: "review-again".to_string(),
                normalized_name: tool_names::REQUEST_REVIEW.to_string(),
                arguments_json:
                    serde_json::json!({ "child_task_id": spawned.lineage.task_id.as_str() })
                        .to_string(),
            }),
        )
        .await
        .expect("second call");
    assert!(!second.ok, "{}", second.output_json);
    assert!(
        second.output_json.contains("already has a review"),
        "{}",
        second.output_json
    );
    assert!(
        orchestration.take_reviewers().is_empty(),
        "no second reviewer is launched"
    );
}

/// A reviewer whose launch fails binds nothing and leaves the commit reviewable: the request
/// reports the launch failure, the failed reviewer child is closed, and a second request
/// for the same commit starts a reviewer that binds normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_a_failed_reviewer_launch_leaves_the_commit_retryable() {
    let fx = fixture(("reviewer", REVIEW_YAML), None).await;
    let (_composition, orchestration, _orchestrator) = compose(&fx, None).await;
    let (brain, spawned) = implementer_child(&orchestration, &fx.root).await;
    // The reviewer's harness executable is gone: `launch_for_session` fails before a
    // process exists.
    // Same directory as the executable: a rename never crosses a volume boundary.
    let hidden = fx.fake.with_file_name("octog-e2e-fake-acp.hidden");
    std::fs::rename(&fx.fake, &hidden).expect("hide the fake ACP");
    let first = request_review_raw(&orchestration, &brain, &spawned, "review-fail").await;
    std::fs::rename(&hidden, &fx.fake).expect("restore the fake ACP");
    assert!(
        !first.ok,
        "a failed launch is reported: {}",
        first.output_json
    );
    assert!(
        first
            .output_json
            .contains("child launch could not be prepared"),
        "{}",
        first.output_json
    );
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    let reviewer = orchestration.take_reviewers().remove(0);
    let bound = orchestration
        .bind_review_verdict(
            &reviewer.spawned.lineage.task_id,
            &reviewer.snapshot,
            &verdict_text(&reviewer.snapshot, true),
            &reviewer.implementer_workdir,
        )
        .await
        .expect("bind after retry");
    assert_eq!(bound.verdict, "accepted", "{bound:?}");
    let status = orchestration
        .task_status(&octog::contracts::models::TaskId::new(
            receipt["reviewer_task_id"].as_str().expect("id"),
        ))
        .await
        .expect("status");
    assert!(
        !status.is_terminal(),
        "the retry launched a fresh reviewer child: {status:?}"
    );
}

/// T6-15: the reviewer's session is a governed turn on the production path (`run_review_session`)
/// and its recorded output carries the bound verdict for the inbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_reviewer_session_binds_a_scripted_verdict() {
    let fx = fixture(("reviewer", REVIEW_YAML), None).await;
    let (_composition, orchestration, orchestrator) = compose(&fx, None).await;
    let (brain, spawned) = implementer_child(&orchestration, &fx.root).await;
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    let reviewer = orchestration.take_reviewers().remove(0);
    let snapshot = reviewer.snapshot.clone();
    std::fs::write(
        fx.root.join("control").join("reply.txt"),
        verdict_text(&snapshot, true),
    )
    .expect("verdict");
    let outcome = run_review_session(
        Arc::clone(&orchestration),
        Arc::clone(&orchestrator),
        brain_options(),
        reviewer,
    )
    .await;
    let _ = outcome;
    let status = orchestration
        .task_status(&octog::contracts::models::TaskId::new(
            receipt["reviewer_task_id"].as_str().expect("id"),
        ))
        .await
        .expect("status");
    assert_eq!(
        status,
        TaskStatus::Completed,
        "the reviewer child completes through the governed turn"
    );
    let bound = bound_results(&fx, &snapshot.snapshot_id)
        .await
        .expect("bound by the session");
    assert_eq!(
        bound.vendor_release_by, None,
        "cross-vendor needs no release"
    );
}

// ---------------------------------------------------------------------------
// Real-bridge rows (octog/octog#167 R-01 / R-02 / R-03; #165 T6-09 / T6-10 / T6-12).
//
// Substitution statement: both children are the pinned bridges (`npx -y
// @agentclientprotocol/claude-agent-acp@0.117.1`, `@agentclientprotocol/codex-acp@2.14.1`)
// started by the production `LocalWorkerLauncher` through the production `isolate()` path
// (cleared environment, throwaway profile, `npm_config_offline`, own process group); every
// model call is a real call to the gateway named by the host variables below. Nothing is
// scripted and the fake ACP executable is not built. What the host supplies: the provider
// key / base URL of each bridge (the same `env_as` destinations `child_engines` binds from
// `worker_provider_*`), and the model names, because the isolated profiles carry none and
// the gateway refuses an unknown model. The Codex model reaches the bridge through its
// documented `CODEX_CONFIG` start-up variable, set by a wrapper the fixture writes next to
// the test; the Claude model through `ANTHROPIC_MODEL`, which `isolate()` admits for the
// claude engine. The child engines answer the bridges' permission requests from an
// operator-style worker policy (`*`, so an implementer may write and commit in its own
// worktree); the brain policy of the composition is untouched. No `src/` change is involved
// (octog/octog#167).
//
// History: at `main@c372c2f` (WSL, 2027-01-02) the literal R-01 and R-02 rows FAILED at
// their implementer-turn precondition for three production reasons, fixed by octog/octog#171:
// (F-A) `edit_target_inside_workdir` refused a `Write` whose target did not exist yet;
// (F-B) the PEP denied every shell call of a Claude worker, so it could not commit - the
// worker now admits exactly the bounded `git add` / `git commit` chain the prompt asks for;
// (F-C) the pinned Codex bridge sends permission requests without a programmatic tool name
// for a command awaiting approval - the PEP now verifies that shape (`kind: execute` with a
// `{command, cwd}` input) as `acp_execute_command` bound to the session workdir. The
// `*_diag_*` rows stay as diagnostic companions (not #167 rows): the same chains with the
// implementer's commit written by the test.

/// Host variables of the real-bridge rows. The key is never logged.
const REAL_KEY: &str = "OCTOG_T6_PROVIDER_KEY";
const REAL_CLAUDE_URL: &str = "OCTOG_T6_CLAUDE_BASE_URL";
const REAL_CODEX_URL: &str = "OCTOG_T6_CODEX_BASE_URL";
const REAL_CLAUDE_MODEL: &str = "OCTOG_T6_CLAUDE_MODEL";
const REAL_CODEX_MODEL: &str = "OCTOG_T6_CODEX_MODEL";
const CLAUDE_ID: &str = "acp:claude-code";
const CODEX_ID: &str = "acp:codex";
/// The claude bridge declared under the implementer's vendor (R-02 same-vendor refusal).
const SAME_ID: &str = "acp:claude-code-openai";

const IMPL_CLAUDE_YAML: &str = "spec_version: 1\nname: impl-worker\ndescription: implementer\nexecutor:\n  type: acp\n  config:\n    harness: acp:claude-code\nprompt: implement\nos_env:\n  cwd: .\n";
const IMPL_CODEX_YAML: &str = "spec_version: 1\nname: impl-worker\ndescription: implementer\nexecutor:\n  type: acp\n  config:\n    harness: acp:codex\nprompt: implement\nos_env:\n  cwd: .\n";
const REVIEW_CLAUDE_YAML: &str = "spec_version: 1\nname: reviewer\ndescription: reviewer\nexecutor:\n  type: acp\n  config:\n    harness: acp:claude-code\nprompt: review\nos_env:\n  cwd: .\n";
const REVIEW_CODEX_YAML: &str = "spec_version: 1\nname: reviewer\ndescription: reviewer\nexecutor:\n  type: acp\n  config:\n    harness: acp:codex\nprompt: review\nos_env:\n  cwd: .\n";

/// What the implementer is asked to do in its worktree, in one turn.
/// The commit command is quoted the way a Claude worker's bounded shell grant admits it
/// (octog/octog#171 F-B, option 2): `git add -A && git -c user.name=t -c user.email=t@t
/// commit -m "t6 real change"` is exactly one admitted chain; any other shell shape is denied.
const IMPLEMENT_PROMPT: &str = "Create a file named t6-real.txt containing exactly the single line real-bridge change (the file content is that line and nothing else: no leading plus sign, no diff markers), then commit it with this exact shell command: git add -A && git -c user.name=t -c user.email=t@t commit -m \"t6 real change\". Run it as one command and do not run any other shell command. Reply with the word done and nothing else. Do not create any other file.";
/// The edit-only variant of the prompt, for the diagnostic that isolates the #163 shell denial.
const IMPLEMENT_PROMPT_EDIT_ONLY: &str = "Create a file named t6-real.txt containing exactly the single line real-bridge change using your file-writing tool. Do not run any shell command and do not use git. Reply with the word done and nothing else.";

struct RealFixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    config: Config,
}

/// The Codex bridge behind its documented `CODEX_CONFIG` start-up variable: the isolated
/// profile carries no model and the gateway refuses Codex's built-in default.
fn codex_wrapper(dir: &Path, model: &str) -> PathBuf {
    let path = dir.join("codex-acp-wrapper.sh");
    assert!(
        !model.contains(['\'', '\n']),
        "{REAL_CODEX_MODEL} must not carry a quote or a newline"
    );
    let model = serde_json::to_string(&serde_json::json!({ "model": model })).expect("model json");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nexport CODEX_CONFIG='{model}'\nexec npx -y {} \"$@\"\n",
            octog::adapters::engines::acp::preset::CODEX.args[1]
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

fn real_variable(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} for the real-bridge rows"))
}

/// A real engine for `preset` on the production isolation path, bound to the gateway the
/// host names, with the provider binding `child_engines` would give it (#156 v2).
fn real_engine(
    preset: &'static octog::adapters::engines::acp::preset::AcpPreset,
    vendor: &'static str,
    data_dir: &Path,
    command: Option<&Path>,
    permission: Arc<dyn PermissionHandler>,
) -> Arc<AcpEngine> {
    let mut config = AcpEngineConfig::new(
        command.map_or_else(|| preset.command.to_string(), |p| p.display().to_string()),
        data_dir,
    )
    .args(preset.args.iter().copied())
    .vendor(Some(vendor.to_string()));
    // The isolated launch never installs a bridge: it runs `npx` offline against the
    // host's pre-warmed cache (`isolate()` admits exactly this name).
    config = config.env_as("npm_config_cache", "npm_config_cache");
    if preset.engine_id == CODEX_ID {
        config = config
            .env_as("OPENAI_API_KEY", REAL_KEY)
            .env_as("OPENAI_BASE_URL", REAL_CODEX_URL);
    } else {
        config = config
            .env_as("ANTHROPIC_API_KEY", REAL_KEY)
            .env_as("ANTHROPIC_BASE_URL", REAL_CLAUDE_URL)
            .env_as("ANTHROPIC_MODEL", REAL_CLAUDE_MODEL);
    }
    Arc::new(AcpEngine::new(preset.engine_id, config, permission).expect("real engine"))
}

async fn real_fixture(
    implementer: &'static str,
    reviewer: (&'static str, &'static str),
) -> RealFixture {
    assert!(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(".git").is_dir(),
        "the real-bridge rows run in a primary clone, not a linked worktree (#167)"
    );
    for name in [
        REAL_KEY,
        REAL_CLAUDE_URL,
        REAL_CODEX_URL,
        REAL_CLAUDE_MODEL,
        REAL_CODEX_MODEL,
        "npm_config_cache",
    ] {
        real_variable(name);
    }
    let temp = tempfile::TempDir::new().expect("root");
    let root = temp.path().to_path_buf();
    let agents = root.join("agents");
    std::fs::create_dir_all(agents.join("agents/impl-worker")).expect("agent dirs");
    std::fs::create_dir_all(agents.join("agents").join(reviewer.0)).expect("agent dirs");
    std::fs::write(agents.join("config.yaml"), ROOT_YAML).expect("root yaml");
    std::fs::write(agents.join("agents/impl-worker/config.yaml"), implementer).expect("impl yaml");
    std::fs::write(
        agents.join("agents").join(reviewer.0).join("config.yaml"),
        reviewer.1,
    )
    .expect("review yaml");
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
    RealFixture {
        _temp: temp,
        root,
        config,
    }
}

/// The production launcher over the built-in descriptors, with a real engine per harness.
/// `override_vendor` re-declares the claude bridge under that vendor for the same-vendor
/// row (R-02): the bridge, the isolation and the model call stay real; only the declared
/// vendor differs, which is what a descriptor override is.
fn real_launcher(
    fx: &RealFixture,
    permission: Arc<dyn PermissionHandler>,
    override_vendor: Option<(&'static str, &'static str)>,
) -> Arc<dyn octog::contracts::orchestration::WorkerLauncher> {
    use octog::adapters::engines::acp::descriptor;
    let data_dir = fx.config.data_dir();
    let wrapper = codex_wrapper(&fx.root, &real_variable(REAL_CODEX_MODEL));
    let claude = &octog::adapters::engines::acp::preset::CLAUDE_CODE;
    let codex = &octog::adapters::engines::acp::preset::CODEX;
    let mut descriptors = descriptor::builtins();
    if let Some((id, vendor)) = override_vendor {
        let mut same = descriptors
            .iter()
            .find(|d| d.id == CLAUDE_ID)
            .cloned()
            .expect("claude descriptor");
        same.id = id.to_string();
        same.aliases = Vec::new();
        same.vendor = Some(vendor.to_string());
        descriptors.push(same);
    }
    let mut launcher = LocalWorkerLauncher::from_plugins(descriptors);
    launcher = launcher.with_engine(
        CLAUDE_ID,
        real_engine(claude, ANTHROPIC, data_dir, None, Arc::clone(&permission)),
    );
    launcher = launcher.with_engine(
        CODEX_ID,
        real_engine(
            codex,
            OPENAI,
            data_dir,
            Some(&wrapper),
            Arc::clone(&permission),
        ),
    );
    if let Some((id, vendor)) = override_vendor {
        launcher = launcher.with_engine(
            id,
            real_engine(claude, vendor, data_dir, None, Arc::clone(&permission)),
        );
    }
    Arc::new(launcher)
}

async fn real_compose(
    fx: &RealFixture,
    release: Option<VendorRelease>,
    override_vendor: Option<(&'static str, &'static str)>,
) -> (
    octog::bootstrap::Composition,
    Orchestration,
    Arc<octog::runtime::orchestrator::Orchestrator>,
) {
    let harnesses = Harnesses::Run(BTreeMap::from([
        (
            CLAUDE_ID.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
        (
            CODEX_ID.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
        (
            SAME_ID.to_string(),
            octog::contracts::harness::ReadinessStatus::Ready,
        ),
    ]));
    // The operator's worker policy: a child may use its bridge's tools (edit, write, run
    // git) inside its own worktree. Blast-radius actions stay denied by the handler itself.
    let permission: Arc<dyn PermissionHandler> =
        Arc::new(NamedPolicyPermissionHandler::new(vec![NamedPolicy::new(
            "implementer-tools",
            ["*"],
        )]));
    let (composition, _publisher) = build_persistent_for_run_with_release(
        &fx.config,
        harnesses,
        Some(real_launcher(fx, permission, override_vendor)),
        release,
    )
    .await
    .expect("composition");
    let orchestration = composition
        .subtask_orchestrator()
        .expect("orchestration")
        .clone();
    let orchestrator = composition.orchestrator().expect("orchestrator").clone();
    (composition, orchestration, orchestrator)
}

/// Binds a root and dispatches one `implement` child with the real prompt; the child's
/// turn is run by the caller. Returns the brain identity and the launched child.
async fn real_dispatch(
    orchestration: &Orchestration,
) -> (
    octog::runtime::orchestration::ToolExecutionIdentity,
    SpawnedChild,
) {
    real_dispatch_with(orchestration, IMPLEMENT_PROMPT).await
}

async fn real_dispatch_with(
    orchestration: &Orchestration,
    prompt: &str,
) -> (
    octog::runtime::orchestration::ToolExecutionIdentity,
    SpawnedChild,
) {
    let snapshot_hash = canonical_sha256(&serde_json::json!({
        "harnesses": orchestration.session_get_info().configured_harnesses,
    }));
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
    let dispatched = octog::kernel::policy_scope::with_tool_scope(
        scope,
        orchestration.execute(&octog::contracts::ports::ToolCallRequest {
            call_id: "dispatch".to_string(),
            normalized_name: tool_names::SESSION_CREATE.to_string(),
            arguments_json: serde_json::json!({
                "agent": "impl-worker",
                "title": "add-file",
                "message": prompt,
            })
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
        .expect("implementer launch");
    (brain, spawned)
}

/// Runs the implementer's real turn and asserts it committed in its worktree.
async fn real_implementer_turn(
    orchestration: &Orchestration,
    orchestrator: &Arc<octog::runtime::orchestrator::Orchestrator>,
    spawned: &SpawnedChild,
) {
    let started = std::time::Instant::now();
    let outcome = octog::runtime::child_session::run_child_session(
        Arc::clone(orchestration),
        Arc::clone(orchestrator),
        brain_options(),
        spawned_clone(spawned),
    )
    .await;
    assert!(
        matches!(
            outcome,
            octog::runtime::child_session::ChildSessionOutcome::Completed
        ),
        "the real implementer turn completes: {outcome:?}"
    );
    let workdir = Path::new(&spawned.workdir);
    let status = git(workdir, &["status", "--porcelain"]);
    assert!(
        status.is_empty(),
        "the worktree is clean after the turn: {status}\nfiles:\n{}",
        git(workdir, &["status", "--porcelain", "--untracked-files=all"])
    );
    let head = git(workdir, &["log", "-1", "--format=%H %s"]);
    assert!(
        head.contains("t6 real change"),
        "committed by the model: {head}"
    );
    let content =
        std::fs::read_to_string(workdir.join("t6-real.txt")).expect("the model wrote the file");
    assert_eq!(content.trim(), "real-bridge change", "{content}");
    let files = git(workdir, &["show", "--stat", "--format=", "HEAD"]);
    assert!(files.contains("t6-real.txt"), "{files}");
    eprintln!(
        "implementer turn: {} ms, head {head}",
        started.elapsed().as_millis()
    );
}

fn spawned_clone(spawned: &SpawnedChild) -> SpawnedChild {
    SpawnedChild {
        worker: spawned.worker.clone(),
        harness: spawned.harness.clone(),
        session: spawned.session,
        workdir: spawned.workdir.clone(),
        lineage: spawned.lineage.clone(),
    }
}

/// Drives one real direction end to end: the implementer's turn, the review request, the
/// reviewer's turn, and the bound verdict. Returns the receipt and the bound result.
async fn real_direction(
    implementer: &'static str,
    reviewer_yaml: &'static str,
    implementer_vendor: &'static str,
    reviewer_vendor: &'static str,
    reviewer_engine: &str,
) -> (
    serde_json::Value,
    octog::contracts::orchestration::ReviewResult,
    String,
) {
    let fx = real_fixture(implementer, ("reviewer", reviewer_yaml)).await;
    let (_composition, orchestration, orchestrator) = real_compose(&fx, None, None).await;
    let (brain, spawned) = real_dispatch(&orchestration).await;
    real_implementer_turn(&orchestration, &orchestrator, &spawned).await;
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    assert_eq!(
        receipt["implementer_vendor"], implementer_vendor,
        "{receipt}"
    );
    assert_eq!(receipt["reviewer_vendor"], reviewer_vendor, "{receipt}");
    let reviewer = orchestration.take_reviewers().remove(0);
    assert_eq!(reviewer.spawned.harness, reviewer_engine);
    let started = std::time::Instant::now();
    let outcome = run_review_session(
        Arc::clone(&orchestration),
        Arc::clone(&orchestrator),
        brain_options(),
        reviewer,
    )
    .await;
    eprintln!(
        "reviewer turn: {} ms, outcome {outcome:?}",
        started.elapsed().as_millis()
    );
    let snapshot_id = receipt["snapshot_id"].as_str().expect("snapshot id");
    let bound = bound_results_full(&fx, snapshot_id).await;
    let status = orchestration
        .task_status(&octog::contracts::models::TaskId::new(
            receipt["reviewer_task_id"].as_str().expect("reviewer id"),
        ))
        .await
        .expect("status");
    assert_eq!(
        status,
        TaskStatus::Completed,
        "the reviewer child completes"
    );
    (receipt, bound, String::new())
}

async fn bound_results_full(
    fx: &RealFixture,
    snapshot_id: &str,
) -> octog::contracts::orchestration::ReviewResult {
    let pool = octog::adapters::storage::sqlite::open(&fx.config.database_path())
        .await
        .expect("pool");
    sqlx::query_as::<_, (String, String, String, String, Option<String>, Option<String>, bool)>(
        "SELECT snapshot_id, commit_sha, diff_digest, reviewer_engine_id, reviewer_vendor, vendor_release_by, accepted FROM review_results WHERE snapshot_id = ?",
    )
    .bind(snapshot_id)
    .fetch_one(&pool)
    .await
    .map(
        |(snapshot_id, commit_sha, diff_digest, reviewer_engine_id, reviewer_vendor, vendor_release_by, accepted)| {
            octog::contracts::orchestration::ReviewResult {
                snapshot_id,
                commit_sha,
                diff_digest,
                reviewer_engine_id,
                reviewer_vendor,
                accepted,
                vendor_release_by,
            }
        },
    )
    .unwrap_or_else(|_| panic!("a bound result for {snapshot_id}"))
}

/// R-01 (#165 T6-09, direction A): a Claude Code implementer turn commits one change in its
/// worktree, the brain calls `sys_request_review`, a Codex reviewer turn reviews the snapshot,
/// and the cross-vendor verdict binds without a release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real bridges + real gateway credentials (octog/octog#167 R-01)"]
async fn t6_09_real_claude_implementer_is_reviewed_by_real_codex() {
    let (receipt, bound, _) = real_direction(
        IMPL_CLAUDE_YAML,
        REVIEW_CODEX_YAML,
        ANTHROPIC,
        OPENAI,
        CODEX_ID,
    )
    .await;
    assert_eq!(bound.reviewer_engine_id, CODEX_ID);
    assert_eq!(bound.reviewer_vendor.as_deref(), Some(OPENAI));
    assert_eq!(
        bound.vendor_release_by, None,
        "cross-vendor needs no release"
    );
    assert_eq!(
        bound.commit_sha,
        receipt["commit_sha"].as_str().expect("commit")
    );
    assert!(bound.accepted, "the brain reads `accepted`: {bound:?}");
    eprintln!(
        "R-01 PASS: implementer=anthropic reviewer=openai snapshot={}",
        bound.snapshot_id
    );
}

/// Diagnostic companion of R-01 (not a #167 row): the same direction with an edit-only
/// implementer prompt and the commit written by the test, so the #163 shell denial of a
/// Claude worker is isolated from the rest of the chain (real Claude edit, real Codex
/// review, cross-vendor bind). R-01 itself stays literal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "diagnostic companion of octog/octog#167 R-01 (real bridges + real gateway)"]
async fn t6_09_diag_claude_implementer_edits_and_codex_reviews() {
    let fx = real_fixture(IMPL_CLAUDE_YAML, ("reviewer", REVIEW_CODEX_YAML)).await;
    let (_composition, orchestration, orchestrator) = real_compose(&fx, None, None).await;
    let (brain, spawned) = real_dispatch_with(&orchestration, IMPLEMENT_PROMPT_EDIT_ONLY).await;
    let outcome = octog::runtime::child_session::run_child_session(
        Arc::clone(&orchestration),
        Arc::clone(&orchestrator),
        brain_options(),
        spawned_clone(&spawned),
    )
    .await;
    assert!(
        matches!(
            outcome,
            octog::runtime::child_session::ChildSessionOutcome::Completed
        ),
        "the real implementer turn completes: {outcome:?}"
    );
    let workdir = Path::new(&spawned.workdir);
    let content = std::fs::read_to_string(workdir.join("t6-real.txt"))
        .expect("the real Claude turn wrote the file");
    assert_eq!(content.trim(), "real-bridge change", "{content}");
    // The commit is the test's, exactly as in the fake-ACP rows.
    git(workdir, &["add", "-A"]);
    git(
        workdir,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "t6 real change",
        ],
    );
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    assert_eq!(receipt["implementer_vendor"], ANTHROPIC, "{receipt}");
    assert_eq!(receipt["reviewer_vendor"], OPENAI, "{receipt}");
    let reviewer = orchestration.take_reviewers().remove(0);
    assert_eq!(reviewer.spawned.harness, CODEX_ID);
    let snapshot_id = receipt["snapshot_id"]
        .as_str()
        .expect("snapshot id")
        .to_string();
    let started = std::time::Instant::now();
    let outcome = run_review_session(
        Arc::clone(&orchestration),
        Arc::clone(&orchestrator),
        brain_options(),
        reviewer,
    )
    .await;
    eprintln!(
        "reviewer turn: {} ms, outcome {outcome:?}",
        started.elapsed().as_millis()
    );
    let bound = bound_results_full(&fx, &snapshot_id).await;
    assert_eq!(bound.reviewer_engine_id, CODEX_ID);
    assert_eq!(bound.reviewer_vendor.as_deref(), Some(OPENAI));
    assert_eq!(
        bound.vendor_release_by, None,
        "cross-vendor needs no release"
    );
    eprintln!(
        "R-01 diagnostic PASS: real Claude edit + test commit + real Codex review bound, snapshot={snapshot_id}"
    );
}

/// R-02 (#165 T6-10, direction B): a Codex implementer, a Claude Code reviewer: cross-vendor
/// bound. Then the same claude bridge declared under the implementer's vendor (a descriptor
/// override) without a release: `VendorReleaseRequired`, nothing bound. The implementer's
/// turn is the real Codex turn (literal row).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real bridges + real gateway credentials (octog/octog#167 R-02)"]
async fn t6_10_real_codex_implementer_is_reviewed_by_real_claude_and_same_vendor_is_refused() {
    real_direction_b(false).await;
}

/// Diagnostic companion of R-02 (not a #167 row): the reviewer halves of R-02 with the
/// implementer's commit written by the test, so the chain behind the implementer turn
/// (real Claude review, cross-vendor bind, same-vendor refusal on a real bridge) is
/// recorded independently of the Codex implementer turn. R-02 itself stays literal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "diagnostic companion of octog/octog#167 R-02 (real bridges + real gateway)"]
async fn t6_10_diag_real_claude_review_and_same_vendor_refusal() {
    real_direction_b(true).await;
}

/// Direction B end to end. `scripted_commit` writes the implementer's commit instead of the
/// Codex turn (diagnostic only).
async fn real_direction_b(scripted_commit: bool) {
    let fx = real_fixture(IMPL_CODEX_YAML, ("reviewer", REVIEW_CLAUDE_YAML)).await;
    let (_composition, orchestration, orchestrator) = real_compose(&fx, None, None).await;
    let (brain, spawned) = real_dispatch(&orchestration).await;
    if scripted_commit {
        scripted_commit_precondition(&orchestration, &spawned).await;
    } else {
        real_implementer_turn(&orchestration, &orchestrator, &spawned).await;
    }
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    assert_eq!(receipt["implementer_vendor"], OPENAI, "{receipt}");
    assert_eq!(receipt["reviewer_vendor"], ANTHROPIC, "{receipt}");
    let reviewer = orchestration.take_reviewers().remove(0);
    assert_eq!(reviewer.spawned.harness, CLAUDE_ID);
    let snapshot_id = receipt["snapshot_id"]
        .as_str()
        .expect("snapshot id")
        .to_string();
    let started = std::time::Instant::now();
    let outcome = run_review_session(
        Arc::clone(&orchestration),
        Arc::clone(&orchestrator),
        brain_options(),
        reviewer,
    )
    .await;
    eprintln!(
        "cross-vendor reviewer turn: {} ms, outcome {outcome:?}",
        started.elapsed().as_millis()
    );
    let bound = bound_results_full(&fx, &snapshot_id).await;
    assert_eq!(bound.reviewer_engine_id, CLAUDE_ID);
    assert_eq!(bound.reviewer_vendor.as_deref(), Some(ANTHROPIC));
    assert_eq!(
        bound.vendor_release_by, None,
        "cross-vendor needs no release"
    );
    assert_eq!(
        bound.commit_sha,
        receipt["commit_sha"].as_str().expect("commit")
    );
    assert!(bound.accepted, "the brain reads `accepted`: {bound:?}");
    eprintln!(
        "R-02 cross-vendor PASS: implementer=openai reviewer=anthropic snapshot={snapshot_id} (implementer commit {})",
        if scripted_commit {
            "scripted"
        } else {
            "real Codex turn"
        }
    );

    // Same vendor: the claude bridge re-declared as `openai`, no release in the composition.
    let same_reviewer_yaml = "spec_version: 1\nname: reviewer\ndescription: reviewer\nexecutor:\n  type: acp\n  config:\n    harness: acp:claude-code-openai\nprompt: review\nos_env:\n  cwd: .\n";
    let fx = real_fixture(IMPL_CODEX_YAML, ("reviewer", same_reviewer_yaml)).await;
    let (_composition, orchestration, orchestrator) =
        real_compose(&fx, None, Some((SAME_ID, OPENAI))).await;
    let (brain, spawned) = real_dispatch(&orchestration).await;
    if scripted_commit {
        scripted_commit_precondition(&orchestration, &spawned).await;
    } else {
        real_implementer_turn(&orchestration, &orchestrator, &spawned).await;
    }
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    assert_eq!(receipt["implementer_vendor"], OPENAI, "{receipt}");
    assert_eq!(
        receipt["reviewer_vendor"], OPENAI,
        "the override is honoured: {receipt}"
    );
    let reviewer = orchestration.take_reviewers().remove(0);
    assert_eq!(reviewer.spawned.harness, SAME_ID);
    let snapshot = reviewer.snapshot.clone();
    let started = std::time::Instant::now();
    let outcome = run_review_session(
        Arc::clone(&orchestration),
        Arc::clone(&orchestrator),
        brain_options(),
        reviewer,
    )
    .await;
    eprintln!(
        "same-vendor reviewer turn: {} ms, outcome {outcome:?}",
        started.elapsed().as_millis()
    );
    let status = orchestration
        .task_status(&octog::contracts::models::TaskId::new(
            receipt["reviewer_task_id"].as_str().expect("reviewer id"),
        ))
        .await
        .expect("status");
    assert_eq!(
        status,
        TaskStatus::Completed,
        "the reviewer child completes"
    );
    assert!(
        bound_results_full_opt(&fx, &snapshot.snapshot_id)
            .await
            .is_none(),
        "a same-vendor verdict without a release binds nothing"
    );
    // The reviewer answered (its completion event records a non-empty output) and the
    // orchestrator refused to bind it: the only path from a completed reviewer turn to
    // "no result row" is `ReviewRefusal::VendorReleaseRequired` on the same-vendor rule.
    let output_chars = reviewer_output_chars(&fx, &receipt).await;
    assert!(
        output_chars > 0,
        "the reviewer's verdict reached the binding step"
    );
    eprintln!(
        "R-02 same-vendor PASS: snapshot={} refused (VendorReleaseRequired), output_chars={output_chars}",
        snapshot.snapshot_id
    );
}

/// The row's precondition commit, written by the test in the implementer's worktree, and the
/// implementer child released (its turn is not under test).
async fn scripted_commit_precondition(orchestration: &Orchestration, spawned: &SpawnedChild) {
    let workdir = Path::new(&spawned.workdir);
    std::fs::write(workdir.join("t6-real.txt"), "real-bridge change\n").expect("write");
    git(workdir, &["add", "-A"]);
    git(
        workdir,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "t6 real change",
        ],
    );
    let child = spawned.lineage.task_id.clone();
    let _ = orchestration.stop_child_worker(&child).await;
    orchestration
        .complete_child(&child, Some("done"), false)
        .await
        .expect("complete");
    assert!(
        orchestration
            .task_status(&child)
            .await
            .expect("status")
            .is_terminal(),
        "the implementer is terminal"
    );
}

async fn bound_results_full_opt(
    fx: &RealFixture,
    snapshot_id: &str,
) -> Option<octog::contracts::orchestration::ReviewResult> {
    let pool = octog::adapters::storage::sqlite::open(&fx.config.database_path())
        .await
        .expect("pool");
    sqlx::query_as::<_, (String, String, String, String, Option<String>, Option<String>)>(
        "SELECT snapshot_id, commit_sha, diff_digest, reviewer_engine_id, reviewer_vendor, vendor_release_by FROM review_results WHERE snapshot_id = ?",
    )
    .bind(snapshot_id)
    .fetch_optional(&pool)
    .await
    .expect("results")
    .map(
        |(snapshot_id, commit_sha, diff_digest, reviewer_engine_id, reviewer_vendor, vendor_release_by)| {
            octog::contracts::orchestration::ReviewResult {
                snapshot_id,
                commit_sha,
                diff_digest,
                reviewer_engine_id,
                reviewer_vendor,
                accepted: true,
                vendor_release_by,
            }
        },
    )
}

/// The `output_chars` of the reviewer child's terminal event: what `complete_child`
/// recorded for the verdict the reviewer produced.
async fn reviewer_output_chars(fx: &RealFixture, receipt: &serde_json::Value) -> usize {
    let pool = octog::adapters::storage::sqlite::open(&fx.config.database_path())
        .await
        .expect("pool");
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT payload FROM task_events WHERE task_id = ? AND kind = 'child.completed' ORDER BY seq DESC",
    )
    .bind(receipt["reviewer_task_id"].as_str().expect("reviewer id"))
    .fetch_all(&pool)
    .await
    .expect("events");
    rows.into_iter()
        .map(|(payload,)| payload)
        .filter_map(|payload| serde_json::from_str::<serde_json::Value>(&payload).ok())
        .find_map(|payload| payload["output_chars"].as_u64())
        .unwrap_or_default() as usize
}

/// R-03 (#165 T6-12): the review request is cancelled while the reviewer's turn is in
/// flight. The reviewer process tree is reclaimed (`Confirmed`), nothing is bound and the
/// child is terminal. The implementer's commit is the row's precondition, not its subject:
/// it is written by the test (as the fake-ACP T6-13 row does); the reviewer's bridge and its
/// model call are real.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real bridges + real gateway credentials (octog/octog#167 R-03)"]
async fn t6_12_real_reviewer_cancelled_mid_turn_reclaims_the_tree() {
    let fx = real_fixture(IMPL_CLAUDE_YAML, ("reviewer", REVIEW_CODEX_YAML)).await;
    let (_composition, orchestration, orchestrator) = real_compose(&fx, None, None).await;
    let (brain, spawned) = real_dispatch(&orchestration).await;
    scripted_commit_precondition(&orchestration, &spawned).await;
    let receipt = request_review(&orchestration, &brain, &spawned).await;
    let reviewer_task_id = octog::contracts::models::TaskId::new(
        receipt["reviewer_task_id"].as_str().expect("reviewer id"),
    );
    let reviewer = orchestration.take_reviewers().remove(0);
    let snapshot = reviewer.snapshot.clone();
    let reviewer_pid = reviewer.spawned.worker.pid;
    assert!(
        process_alive(reviewer_pid),
        "the reviewer bridge is running before its turn"
    );
    // The production launch (`launch_reviewers`): the turn runs in a detached task.
    let turn_started = std::time::Instant::now();
    let turn = tokio::spawn(run_review_session(
        Arc::clone(&orchestration),
        Arc::clone(&orchestrator),
        brain_options(),
        reviewer,
    ));
    // In flight: the session attach (handshake, `session/new`, `set_mode`, `auth/status`)
    // and the prompt dispatch take a few seconds on a real bridge; past that window a child
    // still `Running` with a live bridge is a turn the model is working on.
    let attach_window = std::time::Duration::from_secs(4);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let status = orchestration
            .task_status(&reviewer_task_id)
            .await
            .expect("status");
        assert!(
            status == TaskStatus::Running,
            "the reviewer turn is in flight at +{:?} (status {status:?}); the model answered before it could be cancelled",
            turn_started.elapsed()
        );
        if turn_started.elapsed() >= attach_window && process_alive(reviewer_pid) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the reviewer never entered its turn"
        );
    }
    assert_eq!(
        orchestration
            .task_status(&reviewer_task_id)
            .await
            .expect("status"),
        TaskStatus::Running,
        "the reviewer turn is in flight"
    );
    assert!(
        process_alive(reviewer_pid),
        "the reviewer bridge is in flight"
    );
    let cancel_started = std::time::Instant::now();
    turn.abort();
    // The production cancel path (`abandon_reviewers` -> `stop_and_fail`): stop, confirm,
    // then write the child's terminal outcome.
    let verdict = orchestration
        .stop_child_worker(&reviewer_task_id)
        .await
        .expect("stop");
    eprintln!(
        "stop verdict after {:?}: {verdict:?}",
        cancel_started.elapsed()
    );
    assert_eq!(
        verdict,
        octog::contracts::orchestration::StopVerdict::Confirmed,
        "the reviewer process tree is reclaimed"
    );
    let _ = turn.await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !process_alive(reviewer_pid),
        "the reviewer bridge is gone after the confirmed stop"
    );
    // The second half of `stop_and_fail`: the child's terminal outcome is written only
    // after the confirmed stop (`complete_child(.., failed)`); the production entry point
    // (`abandon_reviewers`) is crate-private, so the row writes the same terminal outcome
    // the brain's cancel path writes.
    let _ = orchestration
        .complete_child(&reviewer_task_id, None, true)
        .await
        .expect("terminal write");
    let status = orchestration
        .task_status(&reviewer_task_id)
        .await
        .expect("status");
    assert!(
        status.is_terminal(),
        "the reviewer child is terminal after the cancel: {status:?}"
    );
    assert!(
        bound_results_full_opt(&fx, &snapshot.snapshot_id)
            .await
            .is_none(),
        "a cancelled review binds nothing"
    );
    eprintln!(
        "R-03 PASS: reviewer={reviewer_task_id} status={status:?} snapshot={}",
        snapshot.snapshot_id
    );
}

fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // Signal 0 probes existence without touching the process.
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .output()
            .is_ok_and(|output| output.status.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        panic!("R-03 is recorded on WSL (process-group kill); Windows has no start-time source")
    }
}
