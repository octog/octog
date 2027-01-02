// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-D T3: the `octog run` success path through the production composition (Issue #107).
//!
//! The brain is a scripted model-provider endpoint on the Chat track, which is the only
//! engine whose tool loop reaches the governed `sys_*` executor today. Every state change
//! is asserted on the SQLite ledger. These rows prove the state machine, reservation,
//! parking / wake and refusal behaviour; they do not prove that a real ACP bridge drives
//! the same tools (R-10 / R-11 are `#[ignore]` and remain BLOCKED, see the PR body).

#[path = "../common/mod.rs"]
mod provider;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use octog::adapters::storage::sqlite::ledger::SqliteTaskLedger;
use octog::bootstrap::composition_root::{RunOutcome, build_persistent_for_run, run_root};
use octog::bootstrap::config::{Config, LlmSettings};
use octog::contracts::errors::StorageError;
use octog::contracts::models::TaskStatus;
use octog::contracts::orchestration::{LaunchCommand, LaunchedWorker, WorkerLauncher};
use octog::contracts::ports::{PermissionMode, SessionOptions, SessionRole, TaskRepository};
use octog::runtime::orchestration::{Harnesses, tool_names};
use provider::{FakeProvider, Reply};
use tokio_util::sync::CancellationToken;

/// Stands in for the worker launcher: reports a worker identity without starting a process,
/// so the scripted rows exercise the launch path without a real bridge.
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

fn local_exiting_launcher(
    command: &'static str,
) -> Arc<octog::adapters::engines::acp::worker::LocalWorkerLauncher> {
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
                    vec!["/C".to_string(), command.to_string()]
                } else {
                    vec!["-c".to_string(), command.to_string()]
                },
                env_allowlist: Vec::new(),
                vendor: None,
            },
        )]),
    )
}

/// What one scripted worker does when asked to wait.
#[derive(Clone, Copy)]
enum ScriptedExit {
    /// Exits at once with a non-zero status.
    Fail,
    /// Stays alive until the launcher's release signal or cancellation.
    Hang,
}

/// Launches one scripted worker per entry, in launch order, and reports their exits itself,
/// so tests isolate the observer fan-out from real-process timing. Every `Hang` worker is
/// released together by [`Self::release_hanging`].
struct MixedExitLauncher {
    scripts: std::sync::Mutex<std::collections::VecDeque<ScriptedExit>>,
    /// The exit status every `Hang` worker reports once released, together with how many
    /// launched workers have been released so far (launch order): a `Hang` worker with
    /// launch index below that count reports the status, every later one keeps hanging.
    release: tokio::sync::watch::Sender<(usize, Option<bool>)>,
    /// How many `wait` calls currently poll a hanging worker: one observer per dispatched
    /// worker keeps this equal to the number of hanging workers, so a duplicate observer
    /// across a parent re-park would raise it.
    live_waits: std::sync::atomic::AtomicUsize,
    /// Total `wait` calls ever made, so a test can prove no observer is spawned twice.
    wait_calls: std::sync::atomic::AtomicUsize,
    /// Launch counter that gives every hanging worker its position in the release order.
    launched: std::sync::atomic::AtomicUsize,
    /// Weak handle used by the live-wait guard; set once in `new`. Weak so the guard
    /// does not keep the launcher (and its watch sender) alive past the test.
    shared: std::sync::OnceLock<std::sync::Weak<MixedExitLauncher>>,
}

/// Decrements `live_waits` however the `wait` future ends, so an observer dropped by the
/// runtime instead of returning is still released from the count.
struct LiveWaitGuard(std::sync::Arc<MixedExitLauncher>);

impl Drop for LiveWaitGuard {
    fn drop(&mut self) {
        self.0
            .live_waits
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl MixedExitLauncher {
    fn new(scripts: &[ScriptedExit]) -> Arc<Self> {
        let (release, _) = tokio::sync::watch::channel((0, None));
        let launcher = Arc::new(Self {
            scripts: std::sync::Mutex::new(scripts.iter().copied().collect()),
            release,
            live_waits: std::sync::atomic::AtomicUsize::new(0),
            wait_calls: std::sync::atomic::AtomicUsize::new(0),
            launched: std::sync::atomic::AtomicUsize::new(0),
            shared: std::sync::OnceLock::new(),
        });
        let _ = launcher.shared.set(Arc::downgrade(&launcher));
        launcher
    }

    /// Counts a new observer and hands back the guard that ends it. The guard holds a
    /// strong handle only while it lives, so the launcher is freed once no observer
    /// and no test variable reference it.
    fn track_wait(&self) -> LiveWaitGuard {
        self.wait_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.live_waits
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let shared = self
            .shared
            .get()
            .and_then(std::sync::Weak::upgrade)
            .expect("an observer runs while its launcher is alive");
        LiveWaitGuard(shared)
    }

    fn live_waits(&self) -> usize {
        self.live_waits.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn wait_calls(&self) -> usize {
        self.wait_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Releases every hanging worker with the given exit status.
    fn release_hanging(&self, success: bool) {
        self.release.send_replace((usize::MAX, Some(success)));
    }

    /// Releases the hanging workers launched before `count` with the given exit status;
    /// the others keep hanging until a later release.
    fn release_hanging_up_to(&self, count: usize, success: bool) {
        self.release.send_if_modified(|current| {
            if current.0 >= count {
                false
            } else {
                *current = (count, Some(success));
                true
            }
        });
    }
}

#[async_trait::async_trait]
impl WorkerLauncher for MixedExitLauncher {
    fn command_of(&self, _harness_id: &str) -> Option<LaunchCommand> {
        Some(LaunchCommand {
            executable: if cfg!(windows) {
                "ping.exe".to_string()
            } else {
                "sleep".to_string()
            },
            arguments: if cfg!(windows) {
                vec!["-n".to_string(), "31".to_string(), "127.0.0.1".to_string()]
            } else {
                vec!["30".to_string()]
            },
            env_allowlist: Vec::new(),
            vendor: None,
        })
    }

    async fn launch(
        &self,
        _command: &LaunchCommand,
        workdir: &str,
    ) -> Result<LaunchedWorker, octog::contracts::errors::StorageError> {
        let mut scripts = self.scripts.lock().expect("scripts");
        let launch_index = self
            .launched
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let script = scripts.pop_front().expect("one script per launched worker");
        drop(scripts);
        let _ = workdir;
        Ok(LaunchedWorker {
            pid: 1,
            process_start: match script {
                ScriptedExit::Fail => "fail".to_string(),
                ScriptedExit::Hang => format!("hang-{launch_index}"),
            },
        })
    }

    async fn terminate(
        &self,
        _worker: &LaunchedWorker,
    ) -> Result<(), octog::contracts::errors::StorageError> {
        Ok(())
    }

    async fn wait(
        &self,
        worker: &LaunchedWorker,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<
        Option<octog::contracts::orchestration::WorkerExit>,
        octog::contracts::errors::StorageError,
    > {
        match worker.process_start.as_str() {
            "fail" => Ok(Some(octog::contracts::orchestration::WorkerExit {
                success: false,
            })),
            hanging => {
                let launch_index: usize = hanging
                    .strip_prefix("hang-")
                    .and_then(|index| index.parse().ok())
                    .expect("a hanging worker carries its launch index");
                let _guard = self.track_wait();
                let result = {
                    let mut released = self.release.subscribe();
                    let released_for =
                        |released: &tokio::sync::watch::Receiver<(usize, Option<bool>)>| {
                            let (count, success) = *released.borrow();
                            (launch_index < count).then_some(success == Some(true))
                        };
                    // A release meant for an earlier worker also notifies this receiver; keep
                    // waiting until this worker itself is released or the parent cancels.
                    loop {
                        // Read the watch once per iteration: a release that lands between
                        // the guard and the branch would otherwise make the two disagree.
                        let released_now = released_for(&released);
                        if let Some(success) = released_now {
                            break Ok(Some(octog::contracts::orchestration::WorkerExit {
                                success,
                            }));
                        }
                        tokio::select! {
                            biased;
                            () = cancellation.cancelled() => break Ok(None),
                            changed = released.changed() => {
                                // A closed channel would be ready on every poll and
                                // starve the other branches: treat it as the end.
                                if changed.is_err() {
                                    break Ok(None);
                                }
                            }
                            () = tokio::time::sleep(Duration::from_millis(20)) => {}
                        }
                    }
                };
                drop(_guard);
                result
            }
        }
    }
}

const ROOT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
/// `ask_timeout: 8` for the deadline row: the persisted deadline is compared as a value,
/// so the test does not depend on the duration, but the failure's decision turn must
/// finish before the first deadline passes and a slow runner needs that headroom.
const ROOT_DEADLINE_ROW_TIMEOUT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nguardrails:\n  ask_timeout: 8\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
const ROOT_SHORT_TIMEOUT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nguardrails:\n  ask_timeout: 1\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
const WORKER_YAML: &str = "spec_version: 1\nname: worker\ndescription: worker\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: worker\nos_env:\n  cwd: .\n";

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

fn text(content: &str) -> String {
    serde_json::json!({
        "choices": [{ "delta": { "content": content }, "finish_reason": "stop" }]
    })
    .to_string()
}

struct Fixture {
    _agents: tempfile::TempDir,
    _data: tempfile::TempDir,
    config: Config,
    pool: sqlx::SqlitePool,
    tasks: Arc<SqliteTaskLedger>,
    provider: FakeProvider,
}

async fn fixture(replies: Vec<Reply>) -> Fixture {
    fixture_with_root(replies, ROOT_YAML).await
}

async fn fixture_with_root(replies: Vec<Reply>, root_yaml: &str) -> Fixture {
    let agents = tempfile::TempDir::new().expect("agent dir");
    let peers = agents.path().join("agents");
    std::fs::create_dir_all(peers.join("worker")).expect("mkdir");
    std::fs::write(agents.path().join("config.yaml"), root_yaml).expect("root yaml");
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

impl Fixture {
    /// Number of model requests served so far. One tool-loop step is one request, so a
    /// decision or summary turn adds exactly one request.
    fn served_requests(&self) -> usize {
        self.provider.requests().len()
    }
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

async fn compose(
    fx: &Fixture,
    admitted: bool,
) -> (
    octog::bootstrap::Composition,
    Arc<
        octog::runtime::orchestration::SubTaskOrchestrator<
            octog::adapters::storage::sqlite::orchestration::SqliteSubTaskRepository,
            octog::adapters::storage::sqlite::orchestration::SqliteAgentInbox,
            octog::adapters::storage::sqlite::orchestration::SqliteParentWaitRepository,
            SqliteTaskLedger,
        >,
    >,
) {
    let harnesses = Harnesses::Run(if admitted {
        std::collections::BTreeMap::from([
            (
                "claude-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
            (
                "codex-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
        ])
    } else {
        std::collections::BTreeMap::new()
    });
    let (composition, _publisher) =
        build_persistent_for_run(&fx.config, harnesses, Some(Arc::new(ScriptedLauncher)))
            .await
            .expect("composition");
    let orchestration = composition
        .subtask_orchestrator()
        .expect("orchestrator")
        .clone();
    (composition, orchestration)
}

async fn compose_exiting(fx: &Fixture, command: &'static str) -> octog::bootstrap::Composition {
    let harnesses =
        octog::runtime::orchestration::Harnesses::Run(std::collections::BTreeMap::from([
            (
                "claude-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
            (
                "codex-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
        ]));
    let (composition, _publisher) =
        build_persistent_for_run(&fx.config, harnesses, Some(local_exiting_launcher(command)))
            .await
            .expect("composition");
    composition
}

async fn status(fx: &Fixture, id: &str) -> TaskStatus {
    fx.tasks
        .get(&octog::contracts::models::TaskId::new(id))
        .await
        .expect("task")
        .status
}

async fn scalar(fx: &Fixture, sql: &'static str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(&fx.pool)
        .await
        .expect("scalar")
}

async fn scalar_of(fx: &Fixture, sql: &'static str, id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .bind(id)
        .fetch_one(&fx.pool)
        .await
        .expect("scalar")
}

async fn root_id(fx: &Fixture) -> Option<String> {
    sqlx::query_scalar(
        "SELECT id FROM tasks WHERE id LIKE 'run.%' ORDER BY updated_at DESC LIMIT 1",
    )
    .fetch_optional(&fx.pool)
    .await
    .expect("root task")
}

/// The children of the most recent root, in launch order.
async fn children_of(fx: &Fixture) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT task_id FROM subtasks WHERE parent_task_id = ?
         ORDER BY created_at_millis, title",
    )
    .bind(root_id(fx).await.expect("root task"))
    .fetch_all(&fx.pool)
    .await
    .expect("exiting child")
}

/// R-01: the root Task is bound through the orchestrator (`Created -> Queued -> Running`),
/// one Attempt is opened, and the goal is submitted exactly once.
#[tokio::test]
async fn r01_root_binding_opens_task_attempt_and_submits_the_goal_once() {
    let fx = fixture(vec![Reply::Sse(vec![text("done")])]).await;
    let (composition, _orchestration) = compose(&fx, true).await;
    let outcome = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    )
    .await
    .expect("run");
    let RunOutcome::Completed { task_id, summary } = outcome else {
        panic!("a text-only brain completes the root");
    };
    assert_eq!(summary, "done");
    assert_eq!(status(&fx, task_id.as_str()).await, TaskStatus::Completed);
    let events: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT kind FROM task_events WHERE task_id = ? ORDER BY rowid",
    )
    .bind(task_id.as_str())
    .fetch_all(&fx.pool)
    .await
    .expect("events");
    assert_eq!(
        events,
        ["run.queued", "run.started", "run.completed"],
        "only legal FSM edges, in order"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM attempts WHERE task_id = ? AND reason = 'run' AND ended_at IS NOT NULL",
            task_id.as_str()
        )
        .await,
        1,
        "exactly one Attempt, closed at completion"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM operations WHERE task_id = ? AND tool_name = 'sys_session_send'",
            task_id.as_str()
        )
        .await,
        0,
        "a text-only brain never dispatches"
    );
}

/// R-02 / R-04: a `purpose: explore` dispatch under an `implement` grant is narrowed to
/// read-only, reserves before launch, and the root parks in `WaitingChildren`.
#[tokio::test]
async fn r02_explore_dispatch_is_narrowed_and_parks_the_root() {
    let fx = fixture(vec![
        Reply::Sse(vec![tool_call(
            "c1",
            tool_names::SESSION_SEND,
            r#"{"agent":"worker","title":"explore-ci-flake","message":"look","purpose":"explore"}"#,
        )]),
        Reply::Sse(vec![text("dispatched")]),
        Reply::Sse(vec![text("sample_total is at src/lib.rs:7")]),
    ])
    .await;
    let (composition, orchestration) = compose(&fx, true).await;
    // Drive the run and the scripted child completion concurrently on one thread: the
    // composition is not `Sync`, so a multi-thread spawn is not available here.
    let completion = async {
        let root = wait_for_root(&fx).await;
        wait_status(&fx, &root, TaskStatus::WaitingChildren).await;
        let children: Vec<String> = sqlx::query_scalar::<_, String>(
            "SELECT task_id FROM subtasks WHERE parent_task_id = ?",
        )
        .bind(&root)
        .fetch_all(&fx.pool)
        .await
        .expect("children");
        assert_eq!(children.len(), 1, "one child per dispatch");
        let purpose: String = sqlx::query_scalar("SELECT purpose FROM subtasks WHERE task_id = ?")
            .bind(&children[0])
            .fetch_one(&fx.pool)
            .await
            .expect("purpose");
        assert_eq!(
            purpose, "explore",
            "the child runs under the requested purpose"
        );
        assert_eq!(
            status(&fx, &children[0]).await,
            TaskStatus::Running,
            "run_root launches every reserved child through spawn_worker before parking"
        );
        assert_eq!(
            scalar(
                &fx,
                "SELECT COUNT(*) FROM operations WHERE tool_name = 'sys_session_send' AND status = 'Succeeded'"
            )
            .await,
            1,
            "the dispatch itself is ledgered"
        );
        assert_eq!(
            scalar_of(
                &fx,
                "SELECT COUNT(*) FROM resource_locks WHERE owner_task_id = ?",
                &root
            )
            .await,
            0,
            "parking releases the root's locks"
        );
        // R-06: complete the child; the root wakes once and the summary turn runs.
        assert!(
            orchestration
                .complete_child(
                    &octog::contracts::models::TaskId::new(&children[0]),
                    Some("found"),
                    false,
                )
                .await
                .expect("complete"),
            "the child completion wakes the parked root"
        );
        root
    };
    let (outcome, root) = tokio::join!(
        run_root(
            &composition,
            brain_options(),
            "locate sample_total",
            CancellationToken::new()
        ),
        completion
    );
    let outcome = outcome.expect("run");
    let RunOutcome::Completed { summary, .. } = outcome else {
        panic!("the woken root completes");
    };
    assert_eq!(summary, "sample_total is at src/lib.rs:7");
    assert_eq!(status(&fx, &root).await, TaskStatus::Completed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM parent_wakes WHERE parent_task_id = ?",
            &root
        )
        .await,
        1,
        "one wake per parent Attempt"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM attempts WHERE task_id = ?",
            &root
        )
        .await,
        2,
        "the summary turn opens a second Attempt"
    );
}

async fn wait_for_root(fx: &Fixture) -> String {
    for _ in 0..200 {
        let row: Option<String> =
            sqlx::query_scalar("SELECT id FROM tasks WHERE id LIKE 'run.%' LIMIT 1")
                .fetch_optional(&fx.pool)
                .await
                .expect("root");
        if let Some(root) = row {
            return root;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no root task was bound");
}

async fn wait_status(fx: &Fixture, id: &str, expected: TaskStatus) {
    for _ in 0..500 {
        if status(fx, id).await == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("task {id} never reached {expected:?}");
}

/// R-06 / R-08: the run path enforces the persisted wait deadline without a separately
/// started watchdog. A child that never completes parks the root, then times it out to
/// `NeedsHumanCheck` and leaves it there for restart reconciliation.
#[tokio::test]
async fn r06_root_wait_deadline_times_out_without_a_watchdog() {
    let fx = fixture_with_root(
        vec![
            Reply::Sse(vec![tool_call(
                "c1",
                tool_names::SESSION_SEND,
                r#"{"agent":"worker","title":"explore-ci-flake","message":"look","purpose":"explore"}"#,
            )]),
            Reply::Sse(vec![text("dispatched")]),
        ],
        ROOT_SHORT_TIMEOUT_YAML,
    )
    .await;
    let (composition, _orchestration) = compose(&fx, true).await;
    let outcome = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    )
    .await
    .expect("run");
    let RunOutcome::Blocked { task_id, reason } = outcome else {
        panic!("an uncompleted child is reported as blocked");
    };
    assert_eq!(reason, "root wait timed out");
    assert_eq!(
        status(&fx, task_id.as_str()).await,
        TaskStatus::NeedsHumanCheck
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM parent_wakes WHERE parent_task_id = ?",
            task_id.as_str()
        )
        .await,
        1,
        "the timeout records one terminal wake for the parked attempt"
    );
}

/// Deadline boundary (#128): when the root's own wait deadline expires, the parked root
/// goes to `NeedsHumanCheck`, and a worker that is still live must still be reconciled
/// when it later exits instead of being orphaned by the cancelled observer.
#[tokio::test]
async fn r06b_timed_out_root_does_not_orphan_a_live_worker() {
    let fx = fixture_with_root(
        vec![
            Reply::Sse(vec![tool_call(
                "c1",
                tool_names::SESSION_SEND,
                r#"{"agent":"worker","title":"explore-ci-flake","message":"look","purpose":"explore"}"#,
            )]),
            Reply::Sse(vec![text("dispatched")]),
        ],
        ROOT_SHORT_TIMEOUT_YAML,
    )
    .await;
    let launcher = MixedExitLauncher::new(&[ScriptedExit::Hang]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        run_root(
            &composition,
            brain_options(),
            "locate sample_total",
            CancellationToken::new(),
        ),
    )
    .await
    .expect("the deadline ends the run")
    .expect("run");
    let RunOutcome::Blocked { task_id, reason } = outcome else {
        panic!("an uncompleted child is reported as blocked: {outcome:?}");
    };
    assert_eq!(reason, "root wait timed out");
    assert_eq!(
        status(&fx, task_id.as_str()).await,
        TaskStatus::NeedsHumanCheck
    );
    let child = children_of(&fx).await.remove(0);
    launcher.release_hanging(false);
    tokio::time::timeout(Duration::from_secs(3), async {
        while status(&fx, &child).await != TaskStatus::Failed {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the live worker is still reconciled after the root timed out");
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM operations o JOIN dispatches d ON d.operation_id = o.id
             WHERE d.child_task_id = ? AND o.status = 'Failed'",
            &child
        )
        .await,
        1,
        "the dispatch is fenced instead of being left Executing"
    );
}

/// R-02: a purpose denial is audited as governed PEP evidence before the refusal returns.
#[tokio::test]
async fn r02_purpose_denial_is_audited_as_denied_by_pep() {
    let fx = fixture(vec![Reply::Sse(vec![tool_call(
        "c1",
        tool_names::SESSION_SEND,
        r#"{"agent":"worker","title":"explore-ci-flake","message":"look","purpose":"unknown"}"#,
    )])])
    .await;
    let (composition, _orchestration) = compose(&fx, true).await;
    let outcome = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    )
    .await
    .expect("run");
    let RunOutcome::Failed { task_id, .. } = outcome else {
        panic!("a failed dispatch aborts the brain turn");
    };
    assert!(task_id.is_some(), "the failed root is reported by id");
    assert_eq!(
        scalar(&fx, "SELECT COUNT(*) FROM permission_denials WHERE source = 'governed' AND exit_class = 'DENIED_BY_PEP'").await,
        1,
        "the purpose refusal is persisted as PEP evidence"
    );
    assert_eq!(
        scalar(&fx, "SELECT COUNT(*) FROM operations WHERE tool_name = 'sys_session_send' AND status = 'Failed'").await,
        1,
        "the governed operation terminal row remains"
    );
}

/// F-03: a reserved-but-never-launched child is fenced to a terminal failure and its
/// parent receives the failed inbox entry, instead of being stranded by an unconfirmed
/// stop.
#[tokio::test]
async fn f03_launch_failure_fails_the_child_and_wakes_the_parent() {
    struct MissingLauncher;
    #[async_trait::async_trait]
    impl WorkerLauncher for MissingLauncher {
        fn command_of(&self, _harness_id: &str) -> Option<LaunchCommand> {
            Some(LaunchCommand {
                executable: "missing-reserved-worker".to_string(),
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
            Err(octog::contracts::errors::StorageError::Unavailable {
                reason: "reserved worker launch failed".to_string(),
            })
        }
        async fn terminate(
            &self,
            _worker: &LaunchedWorker,
        ) -> Result<(), octog::contracts::errors::StorageError> {
            Ok(())
        }
    }
    let root_yaml = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nguardrails:\n  ask_timeout: 1\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
    let fx = fixture_with_root(
        vec![
            Reply::Sse(vec![tool_call(
                "c1",
                tool_names::SESSION_SEND,
                r#"{"agent":"worker","title":"explore-ci-flake","message":"look","purpose":"explore"}"#,
            )]),
            Reply::Sse(vec![text("dispatched")]),
            Reply::Sse(vec![text("launch failed but summarized")]),
        ],
        root_yaml,
    )
    .await;
    let harnesses =
        octog::runtime::orchestration::Harnesses::Run(std::collections::BTreeMap::from([
            (
                "claude-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
            (
                "codex-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
        ]));
    let (composition, _publisher) =
        build_persistent_for_run(&fx.config, harnesses, Some(Arc::new(MissingLauncher)))
            .await
            .expect("composition");
    let outcome = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    )
    .await
    .expect("run");
    let RunOutcome::Completed { task_id, summary } = outcome else {
        panic!("the failed child wakes the root for its summary turn: {outcome:?}");
    };
    assert_eq!(summary, "launch failed but summarized");
    let root = task_id.as_str().to_string();
    let child: String = sqlx::query_scalar("SELECT task_id FROM subtasks WHERE parent_task_id = ?")
        .bind(task_id.as_str())
        .fetch_one(&fx.pool)
        .await
        .expect("child");
    assert_eq!(status(&fx, &child).await, TaskStatus::Failed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM operations o JOIN dispatches d ON d.operation_id = o.id
             WHERE d.child_task_id = ? AND o.status = 'Failed'",
            &child
        )
        .await,
        1,
        "the reserved dispatch is fenced to Failed"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'failed'",
            &root
        )
        .await,
        1,
        "the parent receives a failed inbox entry"
    );
}

/// F-04: a real local worker that exits is observed and converted into a fenced child
/// completion that wakes the parked root.
#[tokio::test]
async fn f04_real_worker_exit_completes_the_child_and_wakes_the_parent() {
    let fx = fixture(vec![
        Reply::Sse(vec![tool_call(
            "c1",
            tool_names::SESSION_SEND,
            r#"{"agent":"worker","title":"explore-ci-flake","message":"look","purpose":"explore"}"#,
        )]),
        Reply::Sse(vec![text("dispatched")]),
        Reply::Sse(vec![text("worker exited")]),
    ])
    .await;
    let composition = compose_exiting(&fx, if cfg!(windows) { "exit" } else { "exit 0" }).await;
    let outcome = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    )
    .await
    .expect("run");
    let RunOutcome::Completed { summary, task_id } = outcome else {
        panic!("the real worker exit wakes the root");
    };
    assert_eq!(summary, "worker exited");
    assert_eq!(status(&fx, task_id.as_str()).await, TaskStatus::Completed);
    let child: String = sqlx::query_scalar("SELECT task_id FROM subtasks WHERE parent_task_id = ?")
        .bind(task_id.as_str())
        .fetch_one(&fx.pool)
        .await
        .expect("child");
    assert_eq!(status(&fx, &child).await, TaskStatus::Completed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM operations o JOIN dispatches d ON d.operation_id = o.id
             WHERE d.child_task_id = ? AND o.status = 'Succeeded'",
            &child
        )
        .await,
        1,
        "the dispatch is fenced to Succeeded"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'completed'",
            task_id.as_str()
        )
        .await,
        1,
        "the parent receives a completed inbox entry"
    );
}

/// F-06: a real worker's non-zero exit is fenced to a failed child and failed inbox.
#[tokio::test]
async fn f06_nonzero_worker_exit_fails_the_child_and_wakes_the_parent() {
    let fx = fixture(vec![
        Reply::Sse(vec![tool_call(
            "c1",
            tool_names::SESSION_SEND,
            r#"{"agent":"worker","title":"explore-ci-flake","message":"look","purpose":"explore"}"#,
        )]),
        Reply::Sse(vec![text("dispatched")]),
        Reply::Sse(vec![text("worker failed")]),
    ])
    .await;
    let composition = compose_exiting(&fx, "exit 7").await;
    let outcome = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    )
    .await
    .expect("run");
    let RunOutcome::Completed { summary, task_id } = outcome else {
        panic!("the failed worker exit wakes the root: {outcome:?}");
    };
    assert_eq!(summary, "worker failed");
    assert_eq!(status(&fx, task_id.as_str()).await, TaskStatus::Completed);
    let child: String = sqlx::query_scalar("SELECT task_id FROM subtasks WHERE parent_task_id = ?")
        .bind(task_id.as_str())
        .fetch_one(&fx.pool)
        .await
        .expect("child");
    assert_eq!(status(&fx, &child).await, TaskStatus::Failed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM operations o JOIN dispatches d ON d.operation_id = o.id
             WHERE d.child_task_id = ? AND o.status = 'Failed'",
            &child
        )
        .await,
        1,
        "the dispatch is fenced to Failed"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'failed'",
            task_id.as_str()
        )
        .await,
        1,
        "the parent receives a failed inbox entry"
    );
}

/// What one two-child test asserts while `run_root` is concurrently polled.
#[derive(Debug)]
struct TwoChildState {
    root: String,
    children: Vec<String>,
    failed_inbox: i64,
    completed_inbox: i64,
    executing_dispatches: i64,
    root_status: TaskStatus,
}

async fn two_child_state(fx: &Fixture) -> Option<TwoChildState> {
    let root = root_id(fx).await?;
    let children = children_of(fx).await;
    if children.len() != 2 {
        return None;
    }
    Some(TwoChildState {
        root_status: status(fx, &root).await,
        failed_inbox: scalar_of(
            fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'failed'",
            &root,
        )
        .await,
        completed_inbox: scalar_of(
            fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'completed'",
            &root,
        )
        .await,
        executing_dispatches: scalar(
            fx,
            "SELECT COUNT(*) FROM operations o JOIN dispatches d ON d.operation_id = o.id
             WHERE o.status = 'Executing'",
        )
        .await,
        root,
        children,
    })
}

/// Fixture replies for a run that dispatches two children and then summarizes.
fn two_child_replies() -> Vec<Reply> {
    vec![
        Reply::RawSse(format!(
            "data: {}\n\ndata: [DONE]\n\n",
            serde_json::json!({
                "choices": [{
                    "delta": { "tool_calls": [
                        {"index":0,"id":"c1","function":{"name":tool_names::SESSION_SEND,"arguments":r#"{"agent":"worker","title":"a-first-worker","message":"look","purpose":"explore"}"#}},
                        {"index":1,"id":"c2","function":{"name":tool_names::SESSION_SEND,"arguments":r#"{"agent":"worker","title":"b-second-worker","message":"look","purpose":"explore"}"#}},
                    ]},
                    "finish_reason": "tool_calls"
                }]
            })
        )),
        Reply::Sse(vec![text("dispatched")]),
        Reply::Sse(vec![text("two children summarized")]),
    ]
}

/// A dispatch reply that sends `titles` to the worker, in order.
fn dispatch_replies(titles: &[&str]) -> Reply {
    let calls: Vec<_> = titles
        .iter()
        .enumerate()
        .map(|(index, title)| {
            serde_json::json!({
                "index": index,
                "id": format!("c{}", index + 1),
                "function": {
                    "name": tool_names::SESSION_SEND,
                    "arguments": format!(
                        r#"{{"agent":"worker","title":"{title}","message":"look","purpose":"explore"}}"#
                    )
                }
            })
        })
        .collect();
    Reply::RawSse(format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({
            "choices": [{
                "delta": { "tool_calls": calls },
                "finish_reason": "tool_calls"
            }]
        })
    ))
}

/// Inbox counts and the root status for a root with exactly `expected` children.
#[derive(Debug)]
struct ChildrenState {
    root: String,
    children: Vec<String>,
    failed_inbox: i64,
    completed_inbox: i64,
    root_status: TaskStatus,
}

async fn children_state(fx: &Fixture, expected: usize) -> Option<ChildrenState> {
    let root = root_id(fx).await?;
    let children = children_of(fx).await;
    if children.len() != expected {
        return None;
    }
    let failed_inbox = scalar_of(
        fx,
        "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'failed'",
        &root,
    )
    .await;
    let completed_inbox = scalar_of(
        fx,
        "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'completed'",
        &root,
    )
    .await;
    // Read last: the status a caller compares against the inbox counts is taken after
    // them, never before.
    let root_status = status(fx, &root).await;
    Some(ChildrenState {
        root_status,
        failed_inbox,
        completed_inbox,
        root,
        children,
    })
}

/// Fixture replies for a run that dispatches two children, is woken once by a failure
/// while a sibling is live, re-parks, and summarizes after the last child settles (#136).
fn fail_fast_replies() -> Vec<Reply> {
    let mut replies = two_child_replies();
    replies.insert(
        2,
        Reply::Sse(vec![text("sibling failed, waiting for the other")]),
    );
    replies
}

async fn compose_two_children(
    fx: &Fixture,
    launcher: Arc<MixedExitLauncher>,
) -> octog::bootstrap::Composition {
    let harnesses =
        octog::runtime::orchestration::Harnesses::Run(std::collections::BTreeMap::from([
            (
                "claude-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
            (
                "codex-native".to_string(),
                octog::contracts::harness::ReadinessStatus::Ready,
            ),
        ]));
    let (composition, _publisher) = build_persistent_for_run(&fx.config, harnesses, Some(launcher))
        .await
        .expect("composition");
    composition
}

/// #136 A-01 / F-07 / F-08: one hanging worker must not stop another exited worker from
/// being fenced; the failed child wakes the root at once, the brain turn runs while the
/// sibling is live, and the root re-parks with the first park's deadline.
#[tokio::test]
async fn f07_f08_failed_worker_wakes_the_root_which_reparks_with_a_running_sibling() {
    let fx = fixture(fail_fast_replies()).await;
    let launcher = MixedExitLauncher::new(&[ScriptedExit::Hang, ScriptedExit::Fail]);
    let composition = compose_two_children(&fx, launcher.clone()).await;
    let cancellation = CancellationToken::new();
    let mut run = std::pin::pin!(run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        cancellation.clone(),
    ));
    let first_deadline = async {
        loop {
            let deadline = match root_id(&fx).await {
                Some(root) => sqlx::query_scalar::<_, i64>(
                    "SELECT deadline_millis FROM parent_waits WHERE parent_task_id = ?",
                )
                .bind(&root)
                .fetch_optional(&fx.pool)
                .await
                .expect("deadline"),
                None => None,
            };
            if let Some(deadline) = deadline {
                break deadline;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let re_parked = async {
        loop {
            if let Some(state) = two_child_state(&fx).await
                && state.failed_inbox == 1
                && state.root_status == TaskStatus::WaitingChildren
                && scalar_of(
                    &fx,
                    "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
                    &state.root,
                )
                .await
                    == 2
            {
                break state;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let (first_deadline, state) = tokio::select! {
        outcome = &mut run => panic!("the run must stay parked while a worker hangs: {outcome:?}"),
        both = async { tokio::join!(first_deadline, re_parked) } => both,
        () = tokio::time::sleep(Duration::from_secs(3)) =>
            panic!("the failed worker did not wake the root while its sibling hangs"),
    };
    let failed = &state.children[1];
    assert_eq!(status(&fx, failed).await, TaskStatus::Failed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM operations o JOIN dispatches d ON d.operation_id = o.id
             WHERE d.child_task_id = ? AND o.status = 'Failed'",
            failed
        )
        .await,
        1,
        "the failed worker is fenced while its sibling hangs"
    );
    assert_eq!(
        state.executing_dispatches, 1,
        "the hanging sibling keeps its executing dispatch"
    );
    assert_eq!(state.completed_inbox, 0);
    let re_parked_deadline: i64 = scalar_of(
        &fx,
        "SELECT deadline_millis FROM parent_waits WHERE parent_task_id = ?",
        &state.root,
    )
    .await;
    assert_eq!(
        re_parked_deadline, first_deadline,
        "the re-park kept the first park's deadline"
    );
    let attempts: Vec<(String, Option<i64>)> = sqlx::query_as(
        "SELECT id, ended_at FROM attempts WHERE task_id = ? ORDER BY started_at, id",
    )
    .bind(&state.root)
    .fetch_all(&fx.pool)
    .await
    .expect("attempts");
    let parked_attempt: Option<String> =
        sqlx::query_scalar("SELECT parent_attempt_id FROM parent_waits WHERE parent_task_id = ?")
            .bind(&state.root)
            .fetch_optional(&fx.pool)
            .await
            .expect("parent wait");
    let open: Vec<&str> = attempts
        .iter()
        .filter(|(_, ended)| ended.is_none())
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(
        open,
        vec![parked_attempt.as_deref().expect("the root is re-parked")],
        "the re-park is attributed to the open attempt of the failure-woken turn; attempts: {attempts:?}"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM attempts WHERE task_id = ? AND ended_at IS NULL",
            &state.root
        )
        .await,
        1,
        "the first turn's attempt was closed when the resumed attempt opened"
    );
    cancellation.cancel();
    let outcome = tokio::time::timeout(Duration::from_secs(3), run).await;
    assert!(
        outcome.is_ok(),
        "run_root returns after cancellation: {outcome:?}"
    );
}

/// #136 A-15 / F-08: a completed child does not wake the root while its sibling is live;
/// once the last sibling settles, the root wakes once more, reads both results and completes.
#[tokio::test]
async fn f08_root_wakes_when_the_last_sibling_completes_after_a_failure() {
    let fx = fixture(fail_fast_replies()).await;
    let launcher = MixedExitLauncher::new(&[ScriptedExit::Hang, ScriptedExit::Fail]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let mut run = std::pin::pin!(run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    ));
    let re_parked = async {
        loop {
            if let Some(state) = two_child_state(&fx).await
                && status(&fx, &state.children[1]).await == TaskStatus::Failed
                && state.root_status == TaskStatus::WaitingChildren
                // The failure's wake must have run its decision turn (the third model
                // request) before the sibling is released; the status read alone can
                // still observe the first, not-yet-woken park under load.
                && fx.served_requests() == 3
                && scalar_of(
                    &fx,
                    "SELECT COUNT(*) FROM parent_wakes WHERE parent_task_id = ?",
                    &state.root,
                )
                .await
                    == 1
            {
                launcher.release_hanging(true);
                break state;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let state = tokio::select! {
        outcome = &mut run => panic!("the root must re-park before the sibling settles: {outcome:?}"),
        state = re_parked => state,
        () = tokio::time::sleep(Duration::from_secs(3)) =>
            panic!("the failed child did not wake the root once and re-park it"),
    };
    let outcome = tokio::time::timeout(Duration::from_secs(3), run)
        .await
        .expect("the released sibling completes and wakes the root again");
    let RunOutcome::Completed { summary, task_id } = outcome.expect("run") else {
        panic!("the root completes after every child is terminal");
    };
    assert_eq!(task_id.as_str(), state.root);
    assert_eq!(summary, "two children summarized");
    assert_eq!(status(&fx, &state.children[0]).await, TaskStatus::Completed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'completed'",
            &state.root
        )
        .await,
        1
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'failed'",
            &state.root
        )
        .await,
        1
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM parent_wakes WHERE parent_task_id = ?",
            &state.root,
        )
        .await,
        2,
        "one wake for the failure, one for the completed sibling"
    );
}

/// #136 A-02: the first failure wakes the root while its sibling is live; the brain turn
/// runs and the root re-parks; the second failure wakes it again and the same call
/// completes with both results and exactly one root Task.
#[tokio::test]
async fn f08_root_wakes_when_every_sibling_failed() {
    let fx = fixture(fail_fast_replies()).await;
    let launcher = MixedExitLauncher::new(&[ScriptedExit::Hang, ScriptedExit::Fail]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let mut run = std::pin::pin!(run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    ));
    let re_parked = async {
        loop {
            if let Some(state) = two_child_state(&fx).await
                && state.failed_inbox == 1
                && state.root_status == TaskStatus::WaitingChildren
                // The failure's wake must have run its decision turn (the third model
                // request) before the second failure is released; the status and wake
                // reads alone could still observe the first, not-yet-woken park.
                && fx.served_requests() == 3
                && scalar_of(
                    &fx,
                    "SELECT COUNT(*) FROM parent_wakes WHERE parent_task_id = ?",
                    &state.root,
                )
                .await
                    == 1
            {
                break state;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let state = tokio::select! {
        outcome = &mut run => panic!("the root must re-park before the second failure: {outcome:?}"),
        state = re_parked => state,
        () = tokio::time::sleep(Duration::from_secs(3)) =>
            panic!("the first failure did not wake the root and re-park it"),
    };
    assert_eq!(status(&fx, &state.children[1]).await, TaskStatus::Failed);
    launcher.release_hanging(false);
    let outcome = tokio::time::timeout(Duration::from_secs(3), run)
        .await
        .expect("the second failure wakes the re-parked root");
    let RunOutcome::Completed { summary, task_id } = outcome.expect("run") else {
        panic!("the root completes after every child is terminal");
    };
    assert_eq!(task_id.as_str(), state.root);
    assert_eq!(summary, "two children summarized");
    assert_eq!(status(&fx, &state.children[0]).await, TaskStatus::Failed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM parent_wakes WHERE parent_task_id = ?",
            &state.root,
        )
        .await,
        2,
        "one wake per parked Attempt: two wakes for two failures"
    );
    assert_eq!(
        scalar(
            &fx,
            "SELECT COUNT(*) FROM tasks WHERE id IN (SELECT parent_task_id FROM subtasks)",
        )
        .await,
        1,
        "exactly one root Task across the whole run"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'failed'",
            &state.root
        )
        .await,
        2,
        "both failures are recorded before the summary turn"
    );
}

/// Polls the ledger until `ready` holds while `run` is polled concurrently. A run
/// that finishes first, or a ready condition that never holds, fails the test.
async fn until_state(
    fx: &Fixture,
    mut run: std::pin::Pin<&mut (dyn Future<Output = Result<RunOutcome, StorageError>> + '_)>,
    ready: impl Fn(&TwoChildState) -> bool,
    what: &str,
) -> TwoChildState {
    let poll = async {
        loop {
            if let Some(state) = two_child_state(fx).await
                && ready(&state)
            {
                break state;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        outcome = &mut run => panic!(
            "{what}: run_root returned first: {outcome:?}; last state: {:?}; tasks: {:?}",
            two_child_state(fx).await,
            all_tasks(fx).await
        ),
        state = tokio::time::timeout(Duration::from_secs(5), poll) => match state {
            Ok(state) => state,
            Err(_) => {
                let last = two_child_state(fx).await;
                panic!("{what}; last state: {last:?}; tasks: {:?}", all_tasks(fx).await);
            }
        },
    }
}

async fn all_tasks(fx: &Fixture) -> Vec<(String, String)> {
    sqlx::query_as("SELECT id, status FROM tasks ORDER BY created_at")
        .fetch_all(&fx.pool)
        .await
        .expect("tasks")
}

/// The park / wake / inbox tables and the root's events, for a failing assertion on the
/// re-park race to carry the ledger it observed.
/// Diagnostic view of the ledger, built for panic messages: a failing read degrades to
/// `unavailable` instead of panicking, so it never masks the failure that called it.
async fn ledger_dump(fx: &Fixture) -> String {
    fn shown<T: std::fmt::Debug>(part: Result<T, sqlx::Error>) -> String {
        match part {
            Ok(value) => format!("{value:?}"),
            Err(error) => format!("unavailable: {error}"),
        }
    }
    let tasks = all_tasks(fx).await;
    let wakes = shown(
        sqlx::query_as::<_, (String, i64)>(
            "SELECT parent_attempt_id, woken_at_millis FROM parent_wakes ORDER BY woken_at_millis",
        )
        .fetch_all(&fx.pool)
        .await,
    );
    let waits = shown(
        sqlx::query_as::<_, (String, i64, Option<i64>)>(
            "SELECT parent_attempt_id, deadline_millis, woken_seq FROM parent_waits",
        )
        .fetch_all(&fx.pool)
        .await,
    );
    let inbox = shown(
        sqlx::query_as::<_, (String, String, i64, Option<i64>)>(
            "SELECT key, kind, seq, consumed_at_millis FROM agent_inbox ORDER BY seq",
        )
        .fetch_all(&fx.pool)
        .await,
    );
    let events = shown(
        sqlx::query_as::<_, (i64, String, i64)>(
            "SELECT seq, kind, created_at FROM task_events WHERE task_id LIKE 'run.%' ORDER BY seq",
        )
        .fetch_all(&fx.pool)
        .await,
    );
    format!("tasks {tasks:?}; wakes {wakes}; waits {waits}; inbox {inbox}; root events {events}")
}

/// Wall-clock epoch milliseconds, the base of the persisted wait deadlines.
fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_millis() as i64
}

async fn wake_count(fx: &Fixture, root: &str) -> i64 {
    scalar_of(
        fx,
        "SELECT COUNT(*) FROM parent_wakes WHERE parent_task_id = ?",
        root,
    )
    .await
}

/// Replies for a run whose resumed decision turn ends while a sibling is still live.
fn decision_replies(decision: &str) -> Vec<Reply> {
    let mut replies = two_child_replies();
    replies.insert(2, Reply::Sse(vec![text(decision)]));
    replies
}

/// The same script with the decision turn gated: its model request is recorded, but
/// the answer is written only once the returned sender is dropped or fired, so the
/// test can act while that turn is provably in flight.
fn gated_decision_replies(decision: &str) -> (Vec<Reply>, tokio::sync::oneshot::Sender<()>) {
    let (release, wait) = tokio::sync::oneshot::channel();
    let mut replies = two_child_replies();
    replies.insert(
        2,
        Reply::Gated {
            frames: vec![text(decision)],
            release: wait,
        },
    );
    (replies, release)
}

/// A-04 (#136): the re-park cycle, end to end. The failure's decision turn is gated at
/// the provider, so the root is provably `Running` with one wake when the gate opens;
/// the turn returns while the hanging sibling is still live and the root re-parks with
/// the first park's deadline. Only then is the sibling released: its exit reaches a
/// parked root, must wake it once more, and the same call completes on the summary
/// turn. A lost wake leaves the root parked until `ask_timeout`, past the test bound.
/// The exit-on-a-`Running`-root interleaving is A-04b.
#[tokio::test]
async fn a04_child_settling_during_the_decision_turn_is_not_lost_on_repark() {
    let (replies, open_gate) = gated_decision_replies("keep waiting for the sibling");
    let fx = fixture(replies).await;
    let launcher = MixedExitLauncher::new(&[ScriptedExit::Hang, ScriptedExit::Fail]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let run = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    );
    let mut run: std::pin::Pin<Box<dyn Future<Output = Result<RunOutcome, StorageError>>>> =
        Box::pin(run);
    // The failure woke the root and its decision turn is in flight: the third model
    // request (dispatch, tool result, decision) has reached the provider and is held.
    let state = until_state(
        &fx,
        run.as_mut(),
        |state| state.failed_inbox == 1 && fx.served_requests() == 3,
        "the failure wakes the root and the decision turn starts",
    )
    .await;
    assert_eq!(
        status(&fx, &state.root).await,
        TaskStatus::Running,
        "the gated decision turn keeps the root Running"
    );
    assert_eq!(wake_count(&fx, &state.root).await, 1);
    let parks_before: i64 = scalar_of(
        &fx,
        "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
        &state.root,
    )
    .await;
    assert_eq!(parks_before, 1, "only the first park so far");
    // Open the gate: the decision turn returns ("keep waiting") while the sibling is
    // still live, so the root re-parks. Wait for that park before releasing the
    // sibling, so the exit is delivered to a parked root and must wake it; a lost wake
    // leaves the root parked until `ask_timeout`, past the test bound.
    open_gate
        .send(())
        .expect("the gated request is still waiting");
    let reparked = tokio::select! {
        outcome = &mut run => panic!("run_root returned before the re-park: {outcome:?}; ledger {}", ledger_dump(&fx).await),
        reparked = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(state) = two_child_state(&fx).await {
                    let parks: i64 = scalar_of(
                        &fx,
                        "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
                        &state.root,
                    )
                    .await;
                    if parks == 2 {
                        break parks;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }) => match reparked {
            Ok(parks) => parks,
            Err(_) => panic!(
                "the root did not re-park after the decision turn; ledger {}",
                ledger_dump(&fx).await,
            ),
        },
    };
    assert_eq!(reparked, 2, "the decision turn re-parked the root");
    launcher.release_hanging(true);
    let outcome = tokio::time::timeout(Duration::from_secs(10), &mut run)
        .await
        .expect("the run ends: a lost wake would leave the root parked until ask_timeout")
        .expect("run");
    let RunOutcome::Completed { task_id, .. } = &outcome else {
        panic!(
            "the re-park must not lose the sibling's exit: {outcome:?}; ledger {}",
            ledger_dump(&fx).await,
        );
    };
    assert_eq!(task_id.as_str(), state.root);
    assert_eq!(status(&fx, task_id.as_str()).await, TaskStatus::Completed);
    assert_eq!(
        status(&fx, &state.children[0]).await,
        TaskStatus::Completed,
        "the released sibling completed"
    );
    assert_eq!(
        status(&fx, &state.children[1]).await,
        TaskStatus::Failed,
        "the first sibling failed"
    );
    let wakes = wake_count(&fx, task_id.as_str()).await;
    assert_eq!(
        wakes,
        2,
        "one wake for the failure and one for the exit; ledger {}",
        ledger_dump(&fx).await,
    );
    let parks: i64 = scalar_of(
        &fx,
        "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
        task_id.as_str(),
    )
    .await;
    assert_eq!(parks, 2, "first park and one re-park, no wake loop");
    let woken_after_repark: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM task_events e WHERE e.task_id = ?
         AND e.kind = 'parent_woken'
         AND e.seq > (SELECT MAX(seq) FROM task_events WHERE task_id = ? AND kind = 'parent_parked')",
    )
    .bind(task_id.as_str())
    .bind(task_id.as_str())
    .fetch_one(&fx.pool)
    .await
    .expect("wakes after the re-park");
    assert_eq!(
        woken_after_repark,
        1,
        "exactly one wake follows the re-park: the exit is delivered once, never lost and never duplicated; ledger {}",
        ledger_dump(&fx).await,
    );
    let per_attempt: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(c), 0) FROM (SELECT COUNT(*) c FROM parent_wakes
         WHERE parent_task_id = ? GROUP BY parent_attempt_id)",
    )
    .bind(task_id.as_str())
    .fetch_one(&fx.pool)
    .await
    .expect("wakes per attempt");
    assert_eq!(
        per_attempt, 1,
        "never more than one wake per parked Attempt"
    );
    assert_eq!(
        fx.served_requests(),
        4,
        "one decision turn and the summary turn"
    );
}

/// A-04b (#136 / #128): a `completed` exit that lands on a `Running` root is not lost.
/// Three children: the first fails and wakes the root; its decision turn is gated at
/// the provider, so the root is provably `Running` when the second child is released.
/// Its completion is awaited to the inbox while the root cannot be woken (a `Running`
/// root has no live wait). The third child keeps hanging, so when the gate opens the
/// decision turn returns with a live descendant and the root re-parks. Under the wake
/// rule (#128) a `completed` entry waits for the last descendant, so the re-park is
/// not woken for it; when the third child settles, that one wake leads to a summary
/// turn that must still see the second child's completion and complete the root with
/// every child terminal. A lost exit would leave the second child `Completed` but
/// never accounted for, or the root parked until `ask_timeout`.
#[tokio::test]
async fn a04b_completed_exit_on_a_running_root_survives_the_repark() {
    let (release, wait) = tokio::sync::oneshot::channel();
    let replies = vec![
        dispatch_replies(&[
            "a-fails-first",
            "b-exits-during-the-decision-turn",
            "c-keeps-hanging",
        ]),
        Reply::Sse(vec![text("dispatched")]),
        Reply::Gated {
            frames: vec![text("keep waiting for the third")],
            release: wait,
        },
        Reply::Sse(vec![text("all children settled")]),
    ];
    let fx = fixture(replies).await;
    let launcher =
        MixedExitLauncher::new(&[ScriptedExit::Fail, ScriptedExit::Hang, ScriptedExit::Hang]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let mut run: std::pin::Pin<Box<dyn Future<Output = Result<RunOutcome, StorageError>>>> =
        Box::pin(run_root(
            &composition,
            brain_options(),
            "locate sample_total",
            CancellationToken::new(),
        ));
    // The failure woke the root; its decision turn is held at the provider (third
    // request recorded), so the root is `Running` with one wake.
    let held = tokio::select! {
        outcome = run.as_mut() => panic!(
            "the held decision turn started: run_root returned first: {outcome:?}; ledger {}",
            ledger_dump(&fx).await
        ),
        state = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(state) = children_state(&fx, 3).await
                    && state.failed_inbox == 1
                    && fx.served_requests() == 3
                {
                    break state;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }) => state.expect("the failure wakes the root and the held decision turn starts"),
    };
    assert_eq!(
        held.root_status,
        TaskStatus::Running,
        "the gated decision turn keeps the root Running"
    );
    assert_eq!(wake_count(&fx, &held.root).await, 1);
    // Release the second child (launch index 1; index 0 is the failed one) while the
    // root is `Running`: the exit is recorded to the inbox and cannot wake the root
    // (no live wait).
    launcher.release_hanging_up_to(2, true);
    let settled = tokio::select! {
        outcome = run.as_mut() => panic!(
            "run_root returned while the decision turn is held: {outcome:?}; ledger {}",
            ledger_dump(&fx).await
        ),
        settled = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(state) = children_state(&fx, 3).await
                    && state.completed_inbox == 1
                    && status(&fx, &state.children[1]).await == TaskStatus::Completed
                {
                    break state;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }) => match settled {
            Ok(state) => state,
            Err(_) => panic!(
                "the released child's exit was not recorded while the root is Running; ledger {}",
                ledger_dump(&fx).await
            ),
        },
    };
    assert_eq!(
        settled.root_status,
        TaskStatus::Running,
        "the exit landed on a Running root"
    );
    assert_eq!(
        wake_count(&fx, &settled.root).await,
        1,
        "an exit on a Running root cannot have woken it; ledger {}",
        ledger_dump(&fx).await
    );
    assert_eq!(
        status(&fx, &settled.children[2]).await,
        TaskStatus::Running,
        "the third child is still live, so the root must re-park"
    );
    // Open the gate: the decision turn returns with the third child live, so the root
    // re-parks. A `completed` entry does not wake a parent with a live descendant
    // (#128), so the root stays parked with the second child's exit in the inbox.
    release
        .send(())
        .expect("the gated request is still waiting");
    let reparked = tokio::select! {
        outcome = &mut run => panic!("run_root returned before the re-park: {outcome:?}; ledger {}", ledger_dump(&fx).await),
        reparked = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(state) = children_state(&fx, 3).await {
                    let parks: i64 = scalar_of(
                        &fx,
                        "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
                        &state.root,
                    )
                    .await;
                    if parks == 2 && state.root_status == TaskStatus::WaitingChildren {
                        break state.root;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }) => match reparked {
            Ok(root) => root,
            Err(_) => panic!(
                "the root did not re-park after the decision turn; ledger {}",
                ledger_dump(&fx).await
            ),
        },
    };
    // The re-park is not woken for the completed entry: the root stays parked with
    // one wake until the third child settles. The run is polled throughout the
    // window, so the `reconcile_wake` that follows the re-park really runs and a
    // wrong wake shows as the run leaving the park, not as a sleeping test.
    tokio::select! {
        outcome = &mut run => panic!(
            "the re-park was woken for a completed entry with a live sibling: {outcome:?}; ledger {}",
            ledger_dump(&fx).await
        ),
        () = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    assert_eq!(
        status(&fx, &reparked).await,
        TaskStatus::WaitingChildren,
        "a completed entry with a live sibling does not wake the re-park"
    );
    assert_eq!(
        wake_count(&fx, &reparked).await,
        1,
        "no wake for the completed entry yet; ledger {}",
        ledger_dump(&fx).await
    );
    assert_eq!(
        fx.served_requests(),
        3,
        "no turn ran for the completed entry"
    );
    // The completed exit itself must survive the re-park: the inbox row is still
    // there, unread, and the wake watermark has not been pushed past it.
    let completed_exit: Option<(String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT child_task_id, seq, consumed_at_millis FROM agent_inbox
         WHERE parent_task_id = ? AND key = ?",
    )
    .bind(&reparked)
    .bind(format!("child-{}-completed", settled.children[1]))
    .fetch_optional(&fx.pool)
    .await
    .expect("the completed exit row read");
    let Some(completed_exit) = completed_exit else {
        panic!(
            "the completed exit was dropped by the re-park; ledger {}",
            ledger_dump(&fx).await
        );
    };
    assert_eq!(
        completed_exit.0, settled.children[1],
        "the row names the second child"
    );
    assert_eq!(completed_exit.2, None, "the exit is still unread");
    let wait_row: Option<Option<i64>> =
        sqlx::query_scalar("SELECT woken_seq FROM parent_waits WHERE parent_task_id = ?")
            .bind(&reparked)
            .fetch_optional(&fx.pool)
            .await
            .expect("the wait row read");
    let Some(watermark) = wait_row else {
        panic!(
            "the re-park dropped the parent_waits row; ledger {}",
            ledger_dump(&fx).await
        );
    };
    assert!(
        watermark.unwrap_or(-1) < completed_exit.1,
        "the watermark {watermark:?} has not been pushed past the completed exit seq {}; ledger {}",
        completed_exit.1,
        ledger_dump(&fx).await
    );
    // Release the third child: its exit wakes the parked root once and the summary
    // turn completes the root with every child terminal.
    launcher.release_hanging(true);
    let outcome = tokio::time::timeout(Duration::from_secs(10), &mut run)
        .await
        .expect("the run ends: a lost exit would leave the root parked until ask_timeout")
        .expect("run");
    let RunOutcome::Completed { task_id, .. } = &outcome else {
        panic!(
            "the run completes: {outcome:?}; ledger {}",
            ledger_dump(&fx).await
        );
    };
    assert_eq!(task_id.as_str(), reparked);
    assert_eq!(
        status(&fx, &settled.children[0]).await,
        TaskStatus::Failed,
        "the first child failed and woke the root"
    );
    assert_eq!(
        status(&fx, &settled.children[1]).await,
        TaskStatus::Completed,
        "the exit that landed on the Running root is kept"
    );
    assert_eq!(
        status(&fx, &settled.children[2]).await,
        TaskStatus::Completed,
        "the last child completed and woke the re-park"
    );
    let parks: i64 = scalar_of(
        &fx,
        "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
        task_id.as_str(),
    )
    .await;
    assert_eq!(parks, 2, "first park and one re-park, no wake loop");
    let wakes = wake_count(&fx, task_id.as_str()).await;
    assert_eq!(
        wakes,
        2,
        "one wake for the failure and one for the last child's exit; ledger {}",
        ledger_dump(&fx).await
    );
    let per_attempt: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(c), 0) FROM (SELECT COUNT(*) c FROM parent_wakes
         WHERE parent_task_id = ? GROUP BY parent_attempt_id)",
    )
    .bind(task_id.as_str())
    .fetch_one(&fx.pool)
    .await
    .expect("wakes per attempt");
    assert_eq!(
        per_attempt, 1,
        "never more than one wake per parked Attempt"
    );
    assert_eq!(
        fx.served_requests(),
        4,
        "one decision turn and one summary turn"
    );
}

/// A-09 (#136): a re-park keeps the original wait deadline; when it passes, the root is
/// `Blocked` (`NeedsHumanCheck`) with no extension. `ask_timeout: 8` leaves the failure's
/// decision turn room to finish before the first deadline on a slow runner. The deadline
/// persisted by the first park is read while the failure's decision turn is held, so
/// before any re-park, and must be the value that survives the re-park, independent of
/// how long the decision turn took. A deadline refreshed by the wake itself is not
/// this row's target: the wake does not write `parent_waits`.
#[tokio::test]
async fn a09_repark_keeps_the_original_wait_deadline() {
    let (replies, open_gate) = gated_decision_replies("keep waiting");
    let fx = fixture_with_root(replies, ROOT_DEADLINE_ROW_TIMEOUT_YAML).await;
    let launcher = MixedExitLauncher::new(&[ScriptedExit::Hang, ScriptedExit::Fail]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let mut run: std::pin::Pin<Box<dyn Future<Output = Result<RunOutcome, StorageError>>>> =
        Box::pin(run_root(
            &composition,
            brain_options(),
            "locate sample_total",
            CancellationToken::new(),
        ));
    // The decision turn is held at the provider (third request recorded, not answered),
    // so the re-park cannot have happened yet: the persisted deadline is the first
    // park's, whatever a wrong re-park would later write. The gate, not the clock,
    // is the guarantee; should the first deadline expire before the gate opens, the
    // run still ends `Blocked` and the deadline comparison below still holds.
    let held = tokio::select! {
        outcome = run.as_mut() => panic!(
            "the held decision turn started: run_root returned first: {outcome:?}; ledger {}",
            ledger_dump(&fx).await
        ),
        state = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(state) = two_child_state(&fx).await
                    && state.failed_inbox == 1
                    && fx.served_requests() == 3
                {
                    break state;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }) => state.expect("the failure wakes the root and the held decision turn starts"),
    };
    let wait_rows: i64 = scalar_of(
        &fx,
        "SELECT COUNT(*) FROM parent_waits WHERE parent_task_id = ?",
        &held.root,
    )
    .await;
    assert_eq!(wait_rows, 1, "one wait row per parent");
    let deadline_after_first_park: i64 = scalar_of(
        &fx,
        "SELECT deadline_millis FROM parent_waits WHERE parent_task_id = ?",
        &held.root,
    )
    .await;
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
            &held.root,
        )
        .await,
        1,
        "only the first park so far"
    );
    // The run bound follows the persisted deadline instead of a fixed wall-clock
    // budget: the deadline counts from the first park, which may be long past on a
    // loaded runner, so wait for the remaining time plus a fixed margin.
    let remaining_millis = u64::try_from(deadline_after_first_park - now_millis()).unwrap_or(0);
    open_gate
        .send(())
        .expect("the gated request is still waiting");
    let outcome = tokio::time::timeout(Duration::from_millis(remaining_millis + 5_000), run)
        .await
        .expect("the original deadline ends the run")
        .expect("run");
    let RunOutcome::Blocked { task_id, reason } = outcome else {
        panic!("the expired original deadline blocks the root: {outcome:?}");
    };
    assert_eq!(reason, "root wait timed out");
    assert_eq!(
        status(&fx, task_id.as_str()).await,
        TaskStatus::NeedsHumanCheck
    );
    // The decision turn ran and the root re-parked under a new Attempt.
    assert_eq!(fx.served_requests(), 3, "one decision turn ran");
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM attempts WHERE task_id = ?",
            task_id.as_str()
        )
        .await,
        2,
        "the binding Attempt and the decision turn's Attempt"
    );
    assert_eq!(
        wake_count(&fx, task_id.as_str()).await,
        2,
        "one wake for the failure plus the timeout's own terminal wake row"
    );
    // The persisted deadline after the re-park equals the first park's. The re-park
    // updates the same single row (asserted above, and re-checked here), so a refreshed
    // `now + ask_timeout` would show as a different value than the first park wrote.
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM parent_waits WHERE parent_task_id = ?",
            task_id.as_str()
        )
        .await,
        1,
        "still one wait row per parent after the re-park"
    );
    assert_eq!(
        deadline_after_first_park,
        scalar_of(
            &fx,
            "SELECT deadline_millis FROM parent_waits WHERE parent_task_id = ?",
            task_id.as_str(),
        )
        .await,
        "the re-park kept the first park's deadline"
    );
    // The deadline passed before the test bound, so the run ended on it, not on a
    // lost wake; and it was reached after the wake (the decision turn ran first).
    let woken_at: i64 = scalar_of(
        &fx,
        "SELECT MIN(woken_at_millis) FROM parent_wakes WHERE parent_task_id = ?",
        task_id.as_str(),
    )
    .await;
    assert!(
        woken_at < deadline_after_first_park,
        "the failure woke the root before the original deadline: woken {woken_at}, deadline {deadline_after_first_park}"
    );
}

/// A-10 (#136): three children fail in sequence while a fourth hangs. Each failure is
/// released only after the previous one has produced exactly one wake and one decision
/// turn and the root has re-parked, so the row drives three parked Attempts in turn:
/// never more than one wake per Attempt, one resumed turn per wake, no busy loop, one
/// root Task, and the same call completes after the hanging child's exit.
#[tokio::test]
async fn a10_sequential_failures_never_amplify_wakes() {
    let dispatch = |titles: [&str; 4]| {
        let calls: Vec<_> = titles
            .iter()
            .enumerate()
            .map(|(index, title)| {
                serde_json::json!({
                    "index": index,
                    "id": format!("c{}", index + 1),
                    "function": {
                        "name": tool_names::SESSION_SEND,
                        "arguments": format!(
                            r#"{{"agent":"worker","title":"{title}","message":"look","purpose":"explore"}}"#
                        )
                    }
                })
            })
            .collect();
        Reply::RawSse(format!(
            "data: {}\n\ndata: [DONE]\n\n",
            serde_json::json!({
                "choices": [{
                    "delta": { "tool_calls": calls },
                    "finish_reason": "tool_calls"
                }]
            })
        ))
    };
    // Exactly four resumed turns can run: three decision turns (one per released
    // failure) and the summary. A busy loop or an extra wake would exhaust the script
    // and fail the run with a provider error instead of passing.
    let fx = fixture(vec![
        dispatch([
            "a-fails-first",
            "b-fails-second",
            "c-fails-third",
            "d-hangs",
        ]),
        Reply::Sse(vec![text("dispatched")]),
        Reply::Sse(vec![text("turn 1")]),
        Reply::Sse(vec![text("turn 2")]),
        Reply::Sse(vec![text("turn 3")]),
        Reply::Sse(vec![text("turn 4")]),
    ])
    .await;
    let launcher = MixedExitLauncher::new(&[
        ScriptedExit::Hang,
        ScriptedExit::Hang,
        ScriptedExit::Hang,
        ScriptedExit::Hang,
    ]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let run = run_root(
        &composition,
        brain_options(),
        "locate sample_total",
        CancellationToken::new(),
    );
    let mut run: std::pin::Pin<Box<dyn Future<Output = Result<RunOutcome, StorageError>>>> =
        Box::pin(run);
    let root = tokio::select! {
        outcome = &mut run => panic!("run_root returned early: {outcome:?}"),
        root = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let parked: i64 = scalar(
                    &fx,
                    "SELECT COUNT(*) FROM tasks WHERE id LIKE 'run.%' AND status = 'waiting_children'",
                )
                .await;
                if parked == 1 && wake_count(&fx, &root_id(&fx).await.unwrap_or_default()).await == 0 {
                    break root_id(&fx).await.expect("root task");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }) => root.expect("the root parks with its four children running"),
    };
    assert_eq!(fx.served_requests(), 2, "no turn before the first wake");

    // Release the three failing children one at a time. Each one wakes the re-parked
    // root once, runs one decision turn and re-parks it under a new Attempt.
    for step in 1..=3usize {
        launcher.release_hanging_up_to(step, false);
        let settled = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let state = tokio::select! {
                    outcome = &mut run => panic!("run_root returned during step {step}: {outcome:?}"),
                    state = async {
                        let failed: i64 = scalar(
                            &fx,
                            "SELECT COUNT(*) FROM tasks WHERE id LIKE 'child.%' AND status = 'failed'",
                        )
                        .await;
                        let status = status(&fx, &root).await;
                        let wakes = wake_count(&fx, &root).await;
                        (failed, status, wakes)
                    } => state,
                };
                // Gate on the re-park itself (monotonic event count) plus the wake and
                // the turn of this step; the status read alone can still be the previous
                // step's park while the new exit is recorded.
                let parks: i64 = scalar_of(
                    &fx,
                    "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
                    &root,
                )
                .await;
                if state.0 == step as i64
                    && state.1 == TaskStatus::WaitingChildren
                    && state.2 == step as i64
                    && parks == step as i64 + 1
                    && fx.served_requests() == 2 + step
                {
                    break state;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let (failed, root_status, wakes) = match settled {
            Ok(value) => value,
            Err(_) => panic!(
                "step {step} did not settle; tasks: {:?}",
                all_tasks(&fx).await
            ),
        };
        assert_eq!(
            failed, step as i64,
            "exactly the released children have failed"
        );
        assert_eq!(
            root_status,
            TaskStatus::WaitingChildren,
            "the root re-parked"
        );
        assert_eq!(
            wakes, step as i64,
            "one wake per released failure (step {step})"
        );
        assert_eq!(
            fx.served_requests(),
            2 + step,
            "exactly one decision turn per wake (step {step})"
        );
        let children = children_of(&fx).await;
        let hanging = &children[3];
        assert_eq!(
            status(&fx, hanging).await,
            TaskStatus::Running,
            "the hanging child is still live at step {step}: only the failures were released"
        );
    }
    let attempts: i64 = scalar_of(
        &fx,
        "SELECT COUNT(*) FROM attempts WHERE task_id = ?",
        &root,
    )
    .await;
    assert_eq!(
        attempts, 4,
        "the binding Attempt plus one per decision turn"
    );
    let per_attempt: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(c), 0) FROM (SELECT COUNT(*) c FROM parent_wakes
         WHERE parent_task_id = ? GROUP BY parent_attempt_id)",
    )
    .bind(&root)
    .fetch_one(&fx.pool)
    .await
    .expect("wakes per attempt");
    assert_eq!(
        per_attempt, 1,
        "never more than one wake per parked Attempt"
    );

    // The hanging child's exit wakes the last parked Attempt; no descendant is live any
    // more, so the resumed turn is the summary and the same call completes the root.
    launcher.release_hanging(false);
    let outcome = tokio::time::timeout(Duration::from_secs(5), &mut run)
        .await
        .expect("the hanging child's exit wakes the root")
        .expect("run");
    let RunOutcome::Completed { summary, task_id } = outcome else {
        panic!("the same call completes the root: {outcome:?}");
    };
    assert_eq!(task_id.as_str(), root);
    assert_eq!(summary, "turn 4", "the fourth resumed turn is the summary");
    assert_eq!(fx.served_requests(), 6, "no turn without a wake");
    assert_eq!(
        wake_count(&fx, &root).await,
        4,
        "three failures and one exit"
    );
    assert_eq!(
        scalar(&fx, "SELECT COUNT(*) FROM tasks WHERE id LIKE 'run.%'").await,
        1,
        "exactly one root Task"
    );
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND kind = 'failed'",
            &root
        )
        .await,
        4,
        "every failure is recorded"
    );
}

/// A-14 (#136): exactly one exit observer per dispatched child exists across the wake /
/// re-park cycle, and the hanging child's completion is fenced and delivered once.
#[tokio::test]
async fn a14_observers_are_not_duplicated_across_a_repark() {
    let fx = fixture(decision_replies("keep waiting")).await;
    let launcher = MixedExitLauncher::new(&[ScriptedExit::Hang, ScriptedExit::Fail]);
    let composition = compose_two_children(&fx, Arc::clone(&launcher)).await;
    let mut run: std::pin::Pin<Box<dyn Future<Output = Result<RunOutcome, StorageError>>>> =
        Box::pin(run_root(
            &composition,
            brain_options(),
            "locate sample_total",
            CancellationToken::new(),
        ));
    // Gate on the re-park itself: the first park can already show `failed_inbox == 1`
    // while the root is `WaitingChildren` and not yet woken (the exit recorded before
    // the park is reconciled right after it), so the status alone is not the cycle.
    let parked = tokio::select! {
        outcome = &mut run => panic!("run_root returned before the re-park: {outcome:?}; ledger {}", ledger_dump(&fx).await),
        parked = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(state) = two_child_state(&fx).await {
                    let parks: i64 = scalar_of(
                        &fx,
                        "SELECT COUNT(*) FROM task_events WHERE task_id = ? AND kind = 'parent_parked'",
                        &state.root,
                    )
                    .await;
                    if parks == 2 && state.root_status == TaskStatus::WaitingChildren {
                        break state;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }) => match parked {
            Ok(state) => state,
            Err(_) => panic!(
                "the root did not re-park after the failure's decision turn; ledger {}",
                ledger_dump(&fx).await,
            ),
        },
    };
    assert_eq!(fx.served_requests(), 3, "the failure's decision turn ran");
    assert_eq!(wake_count(&fx, &parked.root).await, 1, "one wake so far");
    // The hanging worker's observer already polled before the re-park (it is what
    // observed the failure), so the counters cannot be awaited from zero. Sample them
    // over a window while the run keeps being polled, so the re-park's reconcile and
    // the parked wait really execute; a duplicate observer would raise `live_waits` to
    // 2 while both poll, or `wait_calls` past 1 even if they never overlap.
    tokio::select! {
        outcome = &mut run => panic!(
            "run_root returned during the sampling window: {outcome:?}; ledger {}",
            ledger_dump(&fx).await
        ),
        window = async {
            for _ in 0..30 {
                assert!(
                    launcher.live_waits() <= 1,
                    "a duplicate observer is polling: live {}",
                    launcher.live_waits()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } => window,
    }
    assert_eq!(
        launcher.live_waits(),
        1,
        "exactly one observer polls the hanging worker after the re-park"
    );
    assert_eq!(
        launcher.wait_calls(),
        1,
        "the hanging worker has exactly one observer; the worker that already exited never needed one"
    );
    launcher.release_hanging(false);
    let outcome = tokio::time::timeout(Duration::from_secs(5), &mut run)
        .await
        .expect("the released worker wakes the root");
    let outcome = outcome.expect("run");
    let RunOutcome::Completed { task_id, .. } = outcome else {
        panic!("the run completes: {outcome:?}");
    };
    assert_eq!(task_id.as_str(), parked.root);
    assert_eq!(launcher.live_waits(), 0);
    assert_eq!(
        launcher.wait_calls(),
        1,
        "no extra observer after the second wake"
    );
    let hanging = &parked.children[0];
    assert_eq!(status(&fx, hanging).await, TaskStatus::Failed);
    assert_eq!(
        scalar_of(
            &fx,
            "SELECT COUNT(*) FROM agent_inbox WHERE child_task_id = ?",
            hanging
        )
        .await,
        1,
        "the hanging child's exit is delivered exactly once"
    );
}

/// Brain-tool mount rows M-05a, M-07, M-11..M-17, M-19, M-22, M-24 (octog/octog#107 v1.2).
///
/// A scripted raw JSON-RPC client speaks newline-delimited MCP to the **real** loopback
/// `BrainToolHandler`. The client is deliberately a pipe: it sends exactly what a relay would
/// (token in `_meta`) and asserts on what comes back. The executor is a recording spy that
/// implements both `ToolExecutor` and `AdmissionAwareToolExecutor`, so M-11 can prove the
/// handler enters `execute_admitted` and never plain `execute`.
mod brain_mount {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use octog::adapters::mcp::sys_tools::BrainToolHandlerBuilder;
    use octog::adapters::mcp::{MCP_AUTH_META_KEY, McpServerConfig};
    use octog::contracts::errors::{PermissionError, StorageError, ToolError};
    use octog::contracts::models::{AttemptId, SessionId, TaskId, Track};
    use octog::contracts::permissions::{PermissionDecision, PermissionRequest};
    use octog::contracts::ports::{
        OperationOutcome, PermissionDenial, PermissionHandler, ToolCallOutcome, ToolCallRequest,
        ToolExecutor, ToolOperationFinish, ToolOperationLedger, ToolOperationStart,
    };
    use octog::kernel::json_digest::canonical_sha256;
    use octog::kernel::policy_scope::{
        AdmissionAwareToolExecutor, AdmittedToolCall, BrainBindingTable, BrainSessionBinding,
        MountState, ToolExecutionScope, Transition,
    };
    use octog::kernel::scoped_token::{ScopedTokenManager, ScopedTokenValue};
    use octog::kernel::tool_registry::brain_tools;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    /// Records every executor entry by method (M-11 (1)).
    #[derive(Default)]
    struct Spy {
        plain: AtomicUsize,
        admitted: AtomicUsize,
        upstream: Mutex<Vec<(String, String, String)>>,
        block: Option<tokio::sync::Barrier>,
    }

    #[async_trait]
    impl ToolExecutor for Spy {
        async fn execute(&self, request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
            self.plain.fetch_add(1, Ordering::SeqCst);
            Ok(ToolCallOutcome {
                ok: true,
                output_json: format!("plain:{}", request.normalized_name),
            })
        }
    }

    #[async_trait]
    impl AdmissionAwareToolExecutor for Spy {
        async fn execute_admitted(
            &self,
            admitted: AdmittedToolCall,
            request: &ToolCallRequest,
        ) -> Result<ToolCallOutcome, ToolError> {
            self.admitted.fetch_add(1, Ordering::SeqCst);
            let attempt = admitted.scope.attempt_id.as_str().to_owned();
            self.upstream.lock().unwrap().push((
                attempt,
                request.normalized_name.clone(),
                request.arguments_json.clone(),
            ));
            if let Some(barrier) = &self.block {
                // Hold the admission guard while blocked so `revoke()` must wait.
                barrier.wait().await;
            }
            drop(admitted);
            Ok(ToolCallOutcome {
                ok: true,
                output_json: format!("admitted:{}", request.normalized_name),
            })
        }
    }

    #[derive(Default)]
    struct AllowAll;

    #[async_trait]
    impl PermissionHandler for AllowAll {
        async fn decide(
            &self,
            _request: &PermissionRequest,
        ) -> Result<PermissionDecision, PermissionError> {
            Ok(PermissionDecision::AllowOnce)
        }
    }

    struct DenyAll;

    #[async_trait]
    impl PermissionHandler for DenyAll {
        async fn decide(
            &self,
            _request: &PermissionRequest,
        ) -> Result<PermissionDecision, PermissionError> {
            Ok(PermissionDecision::Deny {
                reason: "denied by test".to_string(),
            })
        }
    }

    /// In-memory ledger that records the write path (rows M-18/M-21/M-25).
    #[derive(Default)]
    struct MemoryLedger {
        denials: Mutex<Vec<PermissionDenial>>,
        starts: Mutex<Vec<ToolOperationStart>>,
        finishes: Mutex<Vec<(String, OperationOutcome)>>,
    }

    #[async_trait]
    impl ToolOperationLedger for MemoryLedger {
        async fn append_permission_denial(
            &self,
            row: PermissionDenial,
        ) -> Result<(), StorageError> {
            self.denials.lock().unwrap().push(row);
            Ok(())
        }

        async fn begin_tool_operation(
            &self,
            start: ToolOperationStart,
        ) -> Result<(), StorageError> {
            self.starts.lock().unwrap().push(start);
            Ok(())
        }

        async fn finish_tool_operation(
            &self,
            finish: ToolOperationFinish,
        ) -> Result<(), StorageError> {
            self.finishes
                .lock()
                .unwrap()
                .push((finish.operation_id.as_str().to_owned(), finish.outcome));
            Ok(())
        }
    }

    /// One mounted brain session with its token, binding and scope.
    struct Mounted {
        token: ScopedTokenValue,
        mount_id: String,
        scope: Arc<ToolExecutionScope>,
        binding: Arc<Mutex<BrainSessionBinding>>,
    }

    fn scope_for(task: &str) -> Arc<ToolExecutionScope> {
        Arc::new(ToolExecutionScope::new(
            TaskId::new(task),
            AttemptId::new(format!("{task}.a1")),
            SessionId::new("sid"),
            Track::Chat,
            ".".to_string(),
            String::new(),
            None,
            CancellationToken::new(),
        ))
    }

    /// Phase A: mint a token, register `token_hash -> binding` (Pending).
    fn mount(
        table: &Arc<BrainBindingTable>,
        tokens: &mut ScopedTokenManager,
        task: &str,
    ) -> Mounted {
        let token = tokens.issue_chat(Duration::from_secs(3600));
        let scope = scope_for(task);
        let mount_id = canonical_sha256(&serde_json::json!(task))[..16].to_owned();
        let binding = BrainSessionBinding::new(
            mount_id.clone(),
            TaskId::new(task),
            AttemptId::new(format!("{task}.a1")),
            Arc::clone(&scope),
        );
        let hash = canonical_sha256(&serde_json::json!(token.as_str()));
        table.register(&hash, binding).expect("register");
        let binding = table.lookup(&hash).expect("binding");
        Mounted {
            token,
            mount_id,
            scope,
            binding,
        }
    }

    /// Drives a binding through the legal path to `Active` without MCP traffic (for rows that
    /// only need an Active mount); the state-machine rows drive it through real traffic.
    fn activate(binding: &Arc<Mutex<BrainSessionBinding>>) {
        let mut guard = binding.lock().unwrap();
        assert_eq!(guard.observe_initialize(), Transition::Applied);
        assert_eq!(guard.observe_manifest_served(), Transition::Applied);
        assert_eq!(guard.bind_session("sid"), Transition::Applied);
    }

    /// The scripted MCP client: raw newline-delimited JSON-RPC over the loopback transport.
    struct Client {
        writer: tokio::net::tcp::OwnedWriteHalf,
        reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
        next_id: u64,
    }

    impl Client {
        async fn connect(address: std::net::SocketAddr) -> Self {
            let stream = TcpStream::connect(address).await.expect("connect");
            let (reader, writer) = stream.into_split();
            Self {
                writer,
                reader: BufReader::new(reader),
                next_id: 0,
            }
        }

        fn frame(
            &mut self,
            method: &str,
            params: serde_json::Value,
            token: Option<&str>,
        ) -> (u64, String) {
            self.next_id += 1;
            let mut params = params;
            // Request metadata travels in `params._meta` (the only place the pinned SDK
            // reads it from); it carries the token (added by the real relay) and the inline
            // lifecycle fields the SDK requires on requests sent before `initialize`.
            params["_meta"]["io.modelcontextprotocol/protocolVersion"] =
                serde_json::Value::String("2025-06-18".to_owned());
            params["_meta"]["io.modelcontextprotocol/clientCapabilities"] = serde_json::json!({});
            if let Some(token) = token {
                params["_meta"][MCP_AUTH_META_KEY] = serde_json::Value::String(token.to_owned());
            }
            (
                self.next_id,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": self.next_id,
                    "method": method,
                    "params": params,
                })
                .to_string(),
            )
        }

        async fn send(&mut self, frame: String) {
            let mut frame = frame;
            frame.push('\n');
            self.writer
                .write_all(frame.as_bytes())
                .await
                .expect("write");
            self.writer.flush().await.expect("flush");
        }

        async fn send_with_id(&mut self, frame: String, id: serde_json::Value) {
            let mut value: serde_json::Value = serde_json::from_str(&frame).unwrap();
            value["id"] = id;
            self.send(value.to_string()).await;
        }

        /// Sends a request and waits for the response whose `id` matches (skipping others).
        async fn request(
            &mut self,
            method: &str,
            params: serde_json::Value,
            token: Option<&str>,
        ) -> serde_json::Value {
            let (id, frame) = self.frame(method, params, token);
            self.send(frame).await;
            self.response(id).await
        }

        async fn response(&mut self, id: u64) -> serde_json::Value {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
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
    }

    struct Harness {
        server: octog::adapters::mcp::sys_tools::BrainToolServer,
        events: Arc<Mutex<Vec<(String, String)>>>,
    }

    async fn harness(
        table: Arc<BrainBindingTable>,
        spy: Arc<Spy>,
        live_task: &'static str,
    ) -> Harness {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observer_events = Arc::clone(&events);
        let handler = BrainToolHandlerBuilder::new(
            Arc::clone(&table),
            spy.clone() as Arc<dyn AdmissionAwareToolExecutor>,
        )
        .with_live_attempt(Arc::new(move |attempt: &AttemptId| {
            attempt.as_str() == format!("{live_task}.a1")
        }))
        .with_observer(Arc::new(move |mount, event| {
            observer_events
                .lock()
                .unwrap()
                .push((mount.to_owned(), event.to_owned()));
        }))
        .build();
        let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
            handler,
            McpServerConfig::local(),
        )
        .await
        .expect("bind");
        Harness { server, events }
    }

    fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "name": name, "arguments": arguments })
    }

    fn text_of(response: &serde_json::Value) -> String {
        response["result"]["content"][0]["text"]
            .as_str()
            .or_else(|| response["error"]["message"].as_str())
            .unwrap_or_default()
            .to_owned()
    }

    /// M-12 + M-24 + M-05a + M-11: the legal two-phase path through real traffic, the frozen
    /// manifest served, a conforming call admitted through `execute_admitted` only, unlisted
    /// or schema-violating calls refused before the executor, and duplicate readiness events
    /// idempotent (including `tools/list` after `Active`).
    #[tokio::test]
    async fn m05_m11_m12_m24_legal_path_manifest_and_idempotent_readiness() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        let spy = Arc::new(Spy::default());
        let harness = harness(Arc::clone(&table), spy.clone(), "run.t").await;
        let mut client = Client::connect(harness.server.local_address).await;
        let token = mounted.token.as_str();

        // M-12: Pending refuses tools/call.
        let refused = client
            .request(
                "tools/call",
                call("sys_session_get_info", serde_json::json!({})),
                Some(token),
            )
            .await;
        assert_eq!(text_of(&refused), "brain mount is not active");
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);

        let initialized = client
            .request(
                "initialize",
                serde_json::json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "scripted-relay", "version": "0"}
                }),
                Some(token),
            )
            .await;
        assert!(initialized.get("result").is_some(), "{initialized}");
        assert_eq!(
            mounted.binding.lock().unwrap().state(),
            MountState::TransportReady
        );
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        Some(token)
                    )
                    .await
            ),
            "brain mount is not active"
        );

        // tools/list answers the frozen manifest and records its digest.
        let listed = client
            .request("tools/list", serde_json::json!({}), Some(token))
            .await;
        let tools = listed["result"]["tools"].as_array().expect("tools");
        let names: Vec<_> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 7, "seven brain tools, never sys_os_shell");
        assert!(!names.contains(&"sys_os_shell"));
        assert_eq!(
            mounted.binding.lock().unwrap().state(),
            MountState::ManifestVerified
        );

        // M-24: duplicate initialize / tools/list before bind are idempotent, no regression.
        let again = client
            .request("tools/list", serde_json::json!({}), Some(token))
            .await;
        assert_eq!(again["result"]["tools"], listed["result"]["tools"]);
        assert_eq!(
            mounted.binding.lock().unwrap().state(),
            MountState::ManifestVerified
        );

        // Phase B: bind -> Active.
        assert_eq!(
            mounted.binding.lock().unwrap().bind_session("sid"),
            Transition::Applied
        );
        let refresh = client
            .request("tools/list", serde_json::json!({}), Some(token))
            .await;
        assert_eq!(refresh["result"]["tools"], listed["result"]["tools"]);
        assert_eq!(mounted.binding.lock().unwrap().state(), MountState::Active);

        // M-05a conforming -> admitted to the executor through execute_admitted (M-11 (1)).
        let allowed = client
            .request(
                "tools/call",
                call("sys_session_send", serde_json::json!({"agent": "worker", "title": "t", "message": "m", "purpose": "explore"})),
                Some(token),
            )
            .await;
        assert_eq!(text_of(&allowed), "admitted:sys_session_send");
        assert_eq!(
            spy.plain.load(Ordering::SeqCst),
            0,
            "plain execute is never entered"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 1);
        {
            let upstream = spy.upstream.lock().unwrap();
            assert_eq!(
                upstream[0].0, "run.t.a1",
                "ledger scope is the root Attempt's"
            );
        }
        assert_eq!(
            mounted.scope.in_flight_count(),
            0,
            "guard released after publish"
        );

        // M-05a unlisted tool and schema violation are refused before the executor.
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_os_shell", serde_json::json!({"command": "ls"})),
                        Some(token)
                    )
                    .await
            ),
            "tool is not in the brain tool manifest"
        );
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_send", serde_json::json!({"agent": "w"})),
                        Some(token)
                    )
                    .await
            ),
            "tool arguments do not match the schema"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 1);

        // M-19: duplicate tools/call with the same MCP request id is answered from the record.
        let (id, frame) = client.frame(
            "tools/call",
            call(
                "sys_session_send",
                serde_json::json!({"agent": "worker", "title": "t2", "message": "m"}),
            ),
            Some(token),
        );
        client.send(frame.clone()).await;
        let first = client.response(id).await;
        client.send_with_id(frame, serde_json::json!(id)).await;
        let duplicate = client.response(id).await;
        assert_eq!(text_of(&first), "admitted:sys_session_send");
        assert_eq!(duplicate, first);
        assert_eq!(
            spy.admitted.load(Ordering::SeqCst),
            2,
            "the duplicate is not re-executed"
        );

        harness.server.shutdown().await;
    }

    /// M-19 (concurrent): a duplicate `tools/call` with the same MCP request id that arrives
    /// while the first is still executing waits for its outcome; the tool runs exactly once.
    #[tokio::test]
    async fn m19_concurrent_duplicate_request_id_executes_once() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.a");
        activate(&mounted.binding);
        let spy = Arc::new(Spy {
            block: Some(tokio::sync::Barrier::new(2)),
            ..Spy::default()
        });
        let harness = harness(Arc::clone(&table), spy.clone(), "run.a").await;
        let mut first_client = Client::connect(harness.server.local_address).await;
        let mut second_client = Client::connect(harness.server.local_address).await;
        let token = mounted.token.as_str();

        let (first_id, frame) = first_client.frame(
            "tools/call",
            call(
                "sys_session_send",
                serde_json::json!({"agent": "worker", "title": "t2", "message": "m"}),
            ),
            Some(token),
        );
        first_client.send(frame.clone()).await;
        // Let the first call enter the executor (it blocks there on the barrier).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while spy.admitted.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the first call never reached the executor"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        second_client
            .send_with_id(frame, serde_json::json!(first_id))
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            spy.admitted.load(Ordering::SeqCst),
            1,
            "the concurrent duplicate does not enter the executor (first_id={first_id}, upstream={:?})",
            spy.upstream.lock().unwrap()
        );
        spy.block.as_ref().expect("barrier").wait().await;
        let first = first_client.response(first_id).await;
        let duplicate = second_client.response(first_id).await;
        assert_eq!(text_of(&first), "admitted:sys_session_send");
        assert_eq!(duplicate, first, "the duplicate gets the recorded outcome");
        assert_eq!(
            spy.admitted.load(Ordering::SeqCst),
            1,
            "still executed once"
        );

        harness.server.shutdown().await;
    }

    /// M-19 (disconnect): the client that sent a call disconnects while the tool is executing;
    /// the governed task still runs and records its outcome, so a retry with the same request
    /// id from a new connection is answered from the record and the tool runs exactly once.
    #[tokio::test]
    async fn m19c_client_disconnect_does_not_release_the_reservation() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.a");
        activate(&mounted.binding);
        let spy = Arc::new(Spy {
            block: Some(tokio::sync::Barrier::new(2)),
            ..Spy::default()
        });
        let harness = harness(Arc::clone(&table), spy.clone(), "run.a").await;
        let token = mounted.token.as_str().to_owned();
        let mut first_client = Client::connect(harness.server.local_address).await;
        let (first_id, frame) = first_client.frame(
            "tools/call",
            call(
                "sys_session_send",
                serde_json::json!({"agent": "worker", "title": "t2", "message": "m"}),
            ),
            Some(&token),
        );
        first_client.send(frame.clone()).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while spy.admitted.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the first call never reached the executor"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The caller goes away mid-call: its handler future is dropped by the server.
        drop(first_client);
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A retry of the same id arrives while the first call still runs: it waits.
        let mut retry_client = Client::connect(harness.server.local_address).await;
        retry_client
            .send_with_id(frame, serde_json::json!(first_id))
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            spy.admitted.load(Ordering::SeqCst),
            1,
            "the retry after the disconnect does not enter the executor"
        );

        spy.block.as_ref().expect("barrier").wait().await;
        let retry = retry_client.response(first_id).await;
        assert_eq!(
            text_of(&retry),
            "admitted:sys_session_send",
            "the retry is answered from the record the detached task wrote"
        );
        assert_eq!(
            spy.admitted.load(Ordering::SeqCst),
            1,
            "executed exactly once"
        );
        harness.server.shutdown().await;
    }

    /// M-19 (bounded records): a full record set refuses a new id instead of evicting a settled
    /// one; the settled id still replays from its record; teardown releases the token's records.
    #[tokio::test]
    async fn m19b_full_record_set_refuses_new_ids_and_keeps_settled_ones() {
        use octog::adapters::engines::acp::BrainMountHooks;
        use octog::adapters::mcp::sys_tools::BrainMount;
        use octog::kernel::policy_scope::with_tool_scope;
        let spy = Arc::new(Spy::default());
        let root = tempfile::TempDir::new().expect("root");
        let mount = BrainMount::start(
            Arc::new(Mutex::new(ScopedTokenManager::new())),
            spy.clone() as Arc<dyn AdmissionAwareToolExecutor>,
            root.path().join("brain-mounts"),
            std::path::PathBuf::from(env!("CARGO_BIN_EXE_octog")),
            None,
            Vec::new(),
        )
        .await
        .expect("mount")
        .with_outcome_capacity(1);
        let scope = scope_for("run.cap");
        mount.admit_attempt(&scope.attempt_id);
        let mounted = with_tool_scope(
            Arc::clone(&scope),
            mount.phase_a(&octog::contracts::ports::SessionOptions::default()),
        )
        .await
        .expect("phase a");
        let dir_index = mounted
            .mount
            .args
            .iter()
            .position(|arg| arg == "--bridge-dir")
            .expect("--bridge-dir");
        let bridge_dir = std::path::PathBuf::from(&mounted.mount.args[dir_index + 1]);
        let token: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(bridge_dir.join("bridge.json")).expect("bridge.json"),
        )
        .expect("json");
        let token = token["token"].as_str().expect("token").to_owned();
        let hash = canonical_sha256(&serde_json::json!(token.as_str()));
        let binding = mount.table.lookup(&hash).expect("binding");
        activate(&binding);
        mount
            .live_attempts
            .lock()
            .unwrap()
            .insert(scope.attempt_id.clone());
        let mut client = Client::connect(mount.local_address()).await;
        let call_args = serde_json::json!({"agent": "worker", "title": "t2", "message": "m"});

        let (id, frame) = client.frame(
            "tools/call",
            call("sys_session_send", call_args.clone()),
            Some(&token),
        );
        client.send(frame.clone()).await;
        let first = client.response(id).await;
        assert_eq!(text_of(&first), "admitted:sys_session_send");

        // A new id while the set is full: refused, never executed.
        let (id2, frame2) = client.frame(
            "tools/call",
            call("sys_session_send", call_args.clone()),
            Some(&token),
        );
        client.send(frame2).await;
        let refused = client.response(id2).await;
        assert_eq!(
            text_of(&refused),
            "brain mount outcome records are full",
            "a full set refuses the new id"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 1, "not executed");

        // The settled id is still answered from its record (not evicted by the full set).
        client.send_with_id(frame, serde_json::json!(id)).await;
        let replay = client.response(id).await;
        assert_eq!(replay, first, "the settled record survived");
        assert_eq!(
            spy.admitted.load(Ordering::SeqCst),
            1,
            "still executed once"
        );

        mount.teardown(&mounted).await;
        assert!(!bridge_dir.exists(), "teardown removed the bridge dir");
        let after = client
            .request(
                "tools/call",
                call("sys_session_send", call_args),
                Some(&token),
            )
            .await;
        assert_eq!(text_of(&after), "brain mount is not active");
        mount.shutdown().await;
    }

    /// M-19 (settled on every exit): a reserved id whose binding is no longer live is answered
    /// `ATTEMPT_ENDED` from its record on the retry, and never holds the set's capacity as a
    /// running reservation.
    #[cfg(feature = "test-seams")]
    #[tokio::test]
    async fn m19d_ended_attempt_call_settles_its_reservation() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.a");
        activate(&mounted.binding);
        let spy = Arc::new(Spy::default());
        let outcomes = Arc::new(octog::adapters::mcp::sys_tools::OutcomeRecords::with_capacity(1));
        let harness = {
            let handler = BrainToolHandlerBuilder::new(
                Arc::clone(&table),
                spy.clone() as Arc<dyn AdmissionAwareToolExecutor>,
            )
            .with_outcome_records(Arc::clone(&outcomes))
            .with_live_attempt(Arc::new(|_: &AttemptId| false))
            .build();
            let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
                handler,
                McpServerConfig::local(),
            )
            .await
            .expect("bind");
            Harness {
                server,
                events: Arc::new(Mutex::new(Vec::new())),
            }
        };
        let mut client = Client::connect(harness.server.local_address).await;
        let (id, frame) = client.frame(
            "tools/call",
            call("sys_session_get_info", serde_json::json!({})),
            Some(mounted.token.as_str()),
        );
        client.send(frame.clone()).await;
        let first = client.response(id).await;
        assert_eq!(text_of(&first), "brain mount attempt has ended");
        client.send_with_id(frame, serde_json::json!(id)).await;
        let retry = client.response(id).await;
        assert_eq!(
            text_of(&retry),
            "brain mount attempt has ended",
            "the retry is answered from the record, not from a full set"
        );
        assert_eq!(retry, first);
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        harness.server.shutdown().await;
    }

    /// M-19 (late settlement): teardown forgets a token while its call is still settling; the
    /// late settlement writes no record back and leaves no running entry behind, so the next
    /// token of the same set still has its capacity.
    #[cfg(feature = "test-seams")]
    #[tokio::test]
    async fn m19e_late_settlement_of_a_forgotten_token_writes_nothing_back() {
        use octog::adapters::mcp::sys_tools::{OutcomeRecords, ReserveVerdict};
        let outcomes = OutcomeRecords::with_capacity(1);
        let key = (
            canonical_sha256(&serde_json::json!("t1")),
            "req-1".to_owned(),
        );
        assert_eq!(
            outcomes.probe_reserve(&key).await,
            ReserveVerdict::Reserved,
            "a probe never reserves"
        );
        let mut waiter = outcomes.reserve_observed(&key).await.expect("reserved");
        outcomes.forget_token(&key.0).await;
        assert!(
            !outcomes.holds(&key).await,
            "teardown dropped the reservation"
        );
        assert_eq!(
            outcomes.probe_reserve(&key).await,
            ReserveVerdict::Refused,
            "a forgotten token is refused"
        );
        assert!(
            !outcomes
                .record_for_test(&key, octog::adapters::mcp::sys_tools::call_text("late"))
                .await,
            "the late settlement was not recorded"
        );
        assert!(
            !outcomes.holds(&key).await,
            "the late settlement wrote nothing back"
        );
        // Teardown dropped the reservation's sender: the waiting duplicate sees the channel
        // closed and the handler answers it `NOT_ACTIVE`, never the revoked token's outcome.
        assert!(
            waiter.changed().await.is_err(),
            "the waiter is released without the revoked token's outcome"
        );
        assert!(waiter.borrow().is_none());
        let next = (
            canonical_sha256(&serde_json::json!("t2")),
            "req-1".to_owned(),
        );
        assert_eq!(
            outcomes.probe_reserve(&next).await,
            ReserveVerdict::Reserved,
            "the forgotten token's reservation does not hold the set's capacity"
        );
    }

    /// M-07 + M-13: invalid, revoked and cross-session tokens are refused; nothing reaches the
    /// executor.
    #[tokio::test]
    async fn m07_m13_invalid_revoked_and_cross_session_tokens_are_refused() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let a = mount(&table, &mut tokens, "run.a");
        let b = mount(&table, &mut tokens, "run.b");
        activate(&a.binding);
        let spy = Arc::new(Spy::default());
        let harness = harness(Arc::clone(&table), spy.clone(), "run.a").await;
        let mut client = Client::connect(harness.server.local_address).await;

        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        None
                    )
                    .await
            ),
            "brain mount authentication failed"
        );
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        Some("octog_scoped_bogus")
                    )
                    .await
            ),
            "brain mount authentication failed"
        );
        // M-13: B's token resolves B's binding (Pending), never A's Active binding.
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        Some(b.token.as_str())
                    )
                    .await
            ),
            "brain mount is not active"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        // Revoked token: A is revoked in the manager; the handler still finds the binding by
        // hash, but the table-level state must be Revoked for it to refuse. The manager-level
        // revocation is enforced by the composition root (token revoke before dir delete); here
        // the binding-level refusal is asserted.
        a.binding.lock().unwrap().revoke();
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        Some(a.token.as_str())
                    )
                    .await
            ),
            "brain mount is not active"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        harness.server.shutdown().await;
    }

    /// M-16: once the Attempt is no longer live, an Active mount refuses and nothing enters the
    /// executor.
    #[tokio::test]
    async fn m16_attempt_ended_refuses_before_the_executor() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        activate(&mounted.binding);
        let spy = Arc::new(Spy::default());
        let harness = harness(Arc::clone(&table), spy.clone(), "run.other").await;
        let mut client = Client::connect(harness.server.local_address).await;
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        Some(mounted.token.as_str())
                    )
                    .await
            ),
            "brain mount attempt has ended"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        harness.server.shutdown().await;
    }

    /// M-22 (a)/(b)/(c): out-of-order traffic revokes; `Revoked` absorbs everything.
    #[tokio::test]
    async fn m22_out_of_order_traffic_revokes_and_revoked_absorbs() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        let spy = Arc::new(Spy::default());
        let harness = harness(Arc::clone(&table), spy.clone(), "run.t").await;
        let token = mounted.token.as_str();

        // (a) tools/list before initialize: illegal -> Revoked, scope cancelled.
        let mut client = Client::connect(harness.server.local_address).await;
        let refused = client
            .request("tools/list", serde_json::json!({}), Some(token))
            .await;
        assert!(refused.get("error").is_some(), "{refused}");
        assert_eq!(mounted.binding.lock().unwrap().state(), MountState::Revoked);
        assert!(
            mounted
                .binding
                .lock()
                .unwrap()
                .mount_cancellation
                .is_cancelled()
        );

        // (b) a late initialize and (c) a reconnect with the same token stay Revoked.
        let late = client.request("initialize", serde_json::json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "0"}}), Some(token)).await;
        assert_eq!(
            text_of(&late),
            "brain mount observed an out-of-order request"
        );
        let mut reconnect = Client::connect(harness.server.local_address).await;
        let again = reconnect
            .request("tools/list", serde_json::json!({}), Some(token))
            .await;
        assert!(again.get("error").is_some());
        assert_eq!(mounted.binding.lock().unwrap().state(), MountState::Revoked);
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        let revoked_event = {
            let events = harness.events.lock().unwrap();
            events.iter().any(|(mount, event)| {
                mount == &mounted.mount_id && event == "illegal-transition-revoked"
            })
        };
        assert!(revoked_event);
        harness.server.shutdown().await;
    }

    /// A duplicate revoke that arrives while the first is waiting for its admitted call must
    /// observe the same outcome. It must not fall into the gap between the binding leaving the
    /// active table and the tombstone/outcome being published.
    #[tokio::test]
    async fn m22d_duplicate_revoke_waits_for_the_first_outcome() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        activate(&mounted.binding);
        let token_hash = canonical_sha256(&serde_json::json!(mounted.token.as_str()));

        let in_flight = mounted.scope.enter_in_flight();

        let first = tokio::spawn({
            let table = Arc::clone(&table);
            let mount_id = mounted.mount_id.clone();
            async move { table.revoke(&mount_id).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !first.is_finished(),
            "(i) the first revoke waits for the admitted call"
        );
        let second = tokio::spawn({
            let table = Arc::clone(&table);
            let mount_id = mounted.mount_id.clone();
            async move { table.revoke(&mount_id).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !second.is_finished(),
            "(ii) the duplicate joins the first revoke instead of returning None"
        );
        assert_eq!(
            table
                .lookup(&token_hash)
                .expect("binding")
                .lock()
                .unwrap()
                .state(),
            MountState::Revoked,
            "(iii) cancellation has already closed admission"
        );
        drop(in_flight);
        let outcome = first.await.unwrap().expect("mount");
        let duplicate = second.await.unwrap().expect("mount");
        assert_eq!(duplicate.revoked, outcome.revoked, "same revocation ledger");
        assert!(
            !outcome.revoked.is_empty(),
            "the first call owns the outcome"
        );
        assert!(
            outcome.complete(),
            "the seam call settled without audit failure"
        );
        assert_eq!(table.revoked_len(), 1, "(iv) one tombstone is published");
    }

    /// M-17: the bridge dir is never an authorization input; only the registered token hash
    /// resolves a binding, and tampering with the dir changes nothing.
    #[tokio::test]
    async fn m17_bridge_dir_tampering_cannot_alter_the_registered_binding() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        activate(&mounted.binding);
        let spy = Arc::new(Spy::default());
        let harness = harness(Arc::clone(&table), spy.clone(), "run.t").await;
        let mut client = Client::connect(harness.server.local_address).await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("bridge.json"),
            serde_json::json!({"endpoint": "127.0.0.1:1", "token": "octog_scoped_tampered", "mount_id": "other", "session_id": "spoofed", "scope": "run.other.a9"}).to_string(),
        )
        .unwrap();
        // A token "read from the tampered dir" is unknown to the table.
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        Some("octog_scoped_tampered")
                    )
                    .await
            ),
            "brain mount authentication failed"
        );
        // The registered token still resolves the registered scope, regardless of the dir.
        let ok = client
            .request(
                "tools/call",
                call("sys_session_get_info", serde_json::json!({})),
                Some(mounted.token.as_str()),
            )
            .await;
        assert_eq!(text_of(&ok), "admitted:sys_session_get_info");
        {
            let upstream = spy.upstream.lock().unwrap();
            assert_eq!(upstream[0].0, "run.t.a1");
        }
        harness.server.shutdown().await;
    }

    /// M-02: the brain mount is a separate contract: direct mounts keep rejecting
    /// side-effecting servers and a Worker session cannot carry a brain mount.
    #[tokio::test]
    async fn m02_brain_mount_is_only_admitted_on_a_brain_session() {
        use octog::contracts::ports::{BrainToolMount, DirectMcpAccess, DirectMcpServer};
        let mut options = octog::contracts::ports::SessionOptions {
            role: octog::contracts::ports::SessionRole::Worker,
            ..octog::contracts::ports::SessionOptions::default()
        };
        options.brain_tools = Some(BrainToolMount {
            name: "octog".to_string(),
            command: "octog".to_string(),
            args: vec!["mcp".to_string(), "serve".to_string()],
        });
        assert!(
            options.validate().is_err(),
            "a worker cannot carry a brain mount"
        );
        options.role = octog::contracts::ports::SessionRole::Brain;
        options
            .validate()
            .expect("a brain session may carry the mount");
        options.brain_tools = Some(BrainToolMount {
            name: "bad name!".to_string(),
            command: "octog".to_string(),
            args: Vec::new(),
        });
        assert!(
            options.validate().is_err(),
            "the mount name must be an MCP identifier"
        );
        options.brain_tools = None;
        options.mcp_servers = vec![DirectMcpServer {
            name: "x".to_string(),
            command: "/bin/x".to_string(),
            args: Vec::new(),
            access: DirectMcpAccess::SideEffecting,
        }];
        assert!(
            options.validate_direct_mcp_mounts().is_err(),
            "DirectMcpServer contract is untouched"
        );
        let _ = brain_tools();
    }

    /// M-15: two brain sessions calling concurrently each enter only their own binding's scope.
    #[tokio::test]
    async fn m15_two_brain_sessions_do_not_cross_talk() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let a = mount(&table, &mut tokens, "run.a");
        let b = mount(&table, &mut tokens, "run.b");
        activate(&a.binding);
        activate(&b.binding);
        let spy = Arc::new(Spy::default());
        // Both attempts are live.
        let handler = BrainToolHandlerBuilder::new(
            Arc::clone(&table),
            spy.clone() as Arc<dyn AdmissionAwareToolExecutor>,
        )
        .build();
        let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
            handler,
            McpServerConfig::local(),
        )
        .await
        .expect("bind");
        let mut ca = Client::connect(server.local_address).await;
        let mut cb = Client::connect(server.local_address).await;
        let (ra, rb) = tokio::join!(
            ca.request(
                "tools/call",
                call("sys_session_get_info", serde_json::json!({})),
                Some(a.token.as_str())
            ),
            cb.request(
                "tools/call",
                call("sys_session_get_info", serde_json::json!({})),
                Some(b.token.as_str())
            ),
        );
        assert_eq!(text_of(&ra), "admitted:sys_session_get_info");
        assert_eq!(text_of(&rb), "admitted:sys_session_get_info");
        {
            let upstream = spy.upstream.lock().unwrap();
            let attempts: Vec<_> = upstream.iter().map(|entry| entry.0.as_str()).collect();
            assert!(attempts.contains(&"run.a.a1") && attempts.contains(&"run.b.a1"));
            assert_eq!(upstream.len(), 2);
        }
        server.shutdown().await;
    }

    /// M-14: the relay's first call (before `session/new` returned, i.e. before Phase B) is
    /// refused and never reaches the executor; M-12's Pending/TransportReady/ManifestVerified
    /// gates are covered by the legal-path row.
    #[tokio::test]
    async fn m14_calls_before_session_new_returns_are_refused() {
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        let spy = Arc::new(Spy::default());
        let harness = harness(Arc::clone(&table), spy.clone(), "run.t").await;
        let mut client = Client::connect(harness.server.local_address).await;
        for _ in 0..2 {
            let _ = client.request("initialize", serde_json::json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "0"}}), Some(mounted.token.as_str())).await;
            let _ = client
                .request(
                    "tools/list",
                    serde_json::json!({}),
                    Some(mounted.token.as_str()),
                )
                .await;
        }
        assert_eq!(
            mounted.binding.lock().unwrap().state(),
            MountState::ManifestVerified
        );
        assert_eq!(
            text_of(
                &client
                    .request(
                        "tools/call",
                        call("sys_session_get_info", serde_json::json!({})),
                        Some(mounted.token.as_str())
                    )
                    .await
            ),
            "brain mount is not active"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        harness.server.shutdown().await;
    }

    /// Shared lock for the process-wide hook rows (M-21 / M-25 never run concurrently).
    static SEAM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Real governed executor over the in-memory ledger (so ledger writes are observable).
    fn governed(
        permission: Arc<dyn PermissionHandler>,
        ledger: Arc<MemoryLedger>,
        upstream: Arc<dyn ToolExecutor>,
    ) -> Arc<octog::runtime::tool_ledger::LedgerBoundToolExecutor> {
        Arc::new(octog::runtime::tool_ledger::LedgerBoundToolExecutor::new(
            permission, ledger, upstream,
        ))
    }

    /// Upstream that blocks on a barrier before "starting its transaction" and records when it
    /// actually ran (M-21 (iii)/(iv): a spy that does **not** check cancellation).
    #[derive(Default)]
    struct BlockingUpstream {
        started: AtomicUsize,
        gate: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    }

    #[async_trait]
    impl ToolExecutor for BlockingUpstream {
        async fn execute(&self, _request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
            let gate = self.gate.lock().unwrap().clone();
            self.started.fetch_add(1, Ordering::SeqCst);
            if let Some(barrier) = gate {
                barrier.wait().await;
            }
            Ok(ToolCallOutcome {
                ok: true,
                output_json: "{}".to_string(),
            })
        }
    }

    /// One `tools/call` sent without waiting for its response; returns the frame id.
    async fn fire_call(client: &mut Client, token: &str, name: &str) -> u64 {
        let (id, frame) =
            client.frame("tools/call", call(name, serde_json::json!({})), Some(token));
        client.send(frame).await;
        id
    }

    // ---- Driver-level rows: the real `AcpEngine` runs the real `BrainMount` hooks against a
    // scripted Node bridge that spawns the relay exactly as a real bridge would. ----

    /// Scripted ACP bridge. `argv[1]` is the scenario, `argv[2]` the transcript log:
    /// `ok` (relay + initialize + tools/list), `relay-exits` (the relay command is replaced
    /// by one that exits at once), `no-init` (relay spawned, the bridge never speaks MCP),
    /// `no-list` (initialize only), `disconnect` (handshake, then the relay is killed).
    const BRIDGE: &str = r#"
const scenario = process.argv[1], log = process.argv[2];
const fs = require('node:fs');
const {spawn} = require('node:child_process');
const readline = require('node:readline');
const lines = readline.createInterface({input: process.stdin});
const send = value => console.log(JSON.stringify({jsonrpc:'2.0', ...value}));
const sessionId = 's-1';
let relay, relayId = 0, pending = new Map(), ready = false, promptSeen = false;
const note = text => fs.appendFileSync(log, text + '\n');
function startRelay(server) {
    const command = scenario === 'relay-exits' ? process.execPath : server.command;
    const args = scenario === 'relay-exits' ? ['-e', 'process.exit(3)'] : server.args;
    relay = spawn(command, args, {stdio: ['pipe', 'pipe', 'inherit']});
    const rl = readline.createInterface({input: relay.stdout});
    rl.on('line', line => {
        let value; try { value = JSON.parse(line); } catch { return; }
        if (value.id !== undefined && pending.has(value.id)) { pending.get(value.id)(value); pending.delete(value.id); }
    });
    relay.on('exit', code => note('relay-exit:' + code));
}
function rpc(method, params) {
    return new Promise(resolve => {
        const id = ++relayId; pending.set(id, resolve);
        relay.stdin.write(JSON.stringify({jsonrpc:'2.0', id, method, params}) + '\n');
        setTimeout(() => { if (pending.has(id)) { pending.delete(id); resolve({timeout:true}); } }, 5000);
    });
}
async function handshake() {
    if (scenario === 'relay-exits' || scenario === 'no-init') return;
    const init = await rpc('initialize', {protocolVersion:'2025-06-18', capabilities:{}, clientInfo:{name:'scripted-bridge', version:'0'}});
    note('init:' + (init.result ? 'ok' : 'fail'));
    if (scenario === 'no-list') return;
    const listed = await rpc('tools/list', {});
    note('list:' + (listed.result ? listed.result.tools.map(t => t.name).join(',') : 'fail'));
    ready = true;
    if (scenario === 'disconnect') { relay.kill(); note('relay-killed'); }
}
lines.on('line', async line => {
    const {id, method, params} = JSON.parse(line);
    switch (method) {
        case 'initialize': return send({id, result:{protocolVersion:1, agentCapabilities:{}}});
        case 'session/new': {
            // `mcpServers` is an array of stdio entries (`{name, command, args, env}`), the
            // shape the ACP SDK serializes; a real bridge spawns each entry's command.
            const servers = (params && params.mcpServers) || [];
            note('servers:' + servers.map(server => server.name).join(','));
            const server = servers[0];
            if (!server) { note('no-server'); return send({id, error:{code:-32602, message:'no mcpServers'}}); }
            if (scenario === 'new-timeout') { note('silent:new'); return; }
            startRelay(server);
            if (scenario !== 'relay-exits') { handshake(); }
            return send({id, result:{sessionId}});
        }
        case 'session/set_mode': return send({id, result:{}});
        case 'session/prompt': {
            promptSeen = true; note('prompt:' + (ready ? 'ready' : 'not-ready'));
            if (scenario !== 'ok' || !ready) return send({id, result:{stopReason:'end_turn'}});
            const call = await rpc('tools/call', {name:'sys_session_get_info', arguments:{}});
            const text = call.result && call.result.content && call.result.content[0] && call.result.content[0].text;
            note('call:' + (call.error ? 'error:' + call.error.message : text));
            const bad = await rpc('tools/call', {name:'sys_os_shell', arguments:{}});
            note('bad:' + (bad.result && bad.result.isError ? bad.result.content[0].text : JSON.stringify(bad.error || bad.result)));
            return send({id, result:{stopReason:'end_turn'}});
        }
        default: return send({id, result:{}});
    }
});
"#;

    /// Production `BrainMount` behind the driver, with a recorded lifecycle.
    struct DriverHarness {
        mount: Arc<octog::adapters::mcp::sys_tools::BrainMount>,
        events: Arc<Mutex<Vec<(String, String)>>>,
        root: tempfile::TempDir,
        log: std::path::PathBuf,
    }

    async fn driver_harness(spy: Arc<Spy>, manifest_wait: Duration) -> DriverHarness {
        let root = tempfile::TempDir::new().expect("root");
        let log = root.path().join("bridge.log");
        let events = Arc::new(Mutex::new(Vec::new()));
        let observer = Arc::clone(&events);
        let mount = octog::adapters::mcp::sys_tools::BrainMount::start(
            Arc::new(Mutex::new(ScopedTokenManager::new())),
            spy as Arc<dyn AdmissionAwareToolExecutor>,
            root.path().join("brain-mounts"),
            // The relay is the real `octog mcp serve` binary (Cargo sets this for the
            // package's own bin targets in integration tests); `current_exe` would be the
            // test runner.
            std::path::PathBuf::from(env!("CARGO_BIN_EXE_octog")),
            Some(Arc::new(move |mount, event| {
                observer
                    .lock()
                    .unwrap()
                    .push((mount.to_owned(), event.to_owned()));
            })),
            Vec::new(),
        )
        .await
        .expect("mount");
        DriverHarness {
            mount: Arc::new(mount.with_manifest_wait(manifest_wait)),
            events,
            root,
            log,
        }
    }

    fn bridge_states(harness: &DriverHarness) -> Vec<MountState> {
        harness
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(mount, _)| harness.mount.table.by_mount_id(mount))
            .map(|binding| binding.lock().unwrap().state())
            .collect()
    }

    fn has_event(harness: &DriverHarness, event: &str) -> bool {
        harness
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|(_, seen)| seen == event)
    }

    /// Creates the brain session through the real `AcpEngine` under a turn scope whose
    /// Attempt the mount admits. Returns the session id or the sanitized error text.
    async fn create_brain_session(
        harness: &DriverHarness,
        scenario: &str,
    ) -> Result<String, String> {
        connect_brain(harness, scenario)
            .await
            .map(|(_, session_id)| session_id)
    }

    /// Creates the brain session and keeps the `AgentSession` (happy-path rows prompt it).
    async fn connect_brain(
        harness: &DriverHarness,
        scenario: &str,
    ) -> Result<(Box<dyn octog::contracts::ports::AgentSession>, String), String> {
        use octog::adapters::engines::acp::{AcpEngine, config::AcpEngineConfig, preset};
        use octog::contracts::ports::{ExecutionEnginePort, SessionOptions, SessionRole};
        use octog::kernel::permission::DenyAllTools;
        let scope = Arc::new(ToolExecutionScope::new(
            TaskId::new("run.d"),
            AttemptId::new("run.d.a1"),
            SessionId::new(""),
            Track::Chat,
            ".".to_owned(),
            String::new(),
            None,
            CancellationToken::new(),
        ));
        harness.mount.admit_attempt(&scope.attempt_id);
        let log = harness.log.display().to_string();
        let engine = AcpEngine::new(
            preset::CLAUDE_CODE.engine_id,
            AcpEngineConfig::new("node", harness.root.path()).args(["-e", BRIDGE, scenario, &log]),
            Arc::new(DenyAllTools),
        )
        .expect("engine")
        .with_brain_mount(
            harness.mount.clone() as Arc<dyn octog::adapters::engines::acp::BrainMountHooks>
        );
        let options = SessionOptions {
            role: SessionRole::Brain,
            workdir: harness.root.path().display().to_string(),
            brain_tools: Some(octog::adapters::mcp::sys_tools::relay_mount(
                std::path::Path::new("unbound"),
                std::path::Path::new("/unbound"),
            )),
            ..SessionOptions::default()
        };
        octog::kernel::policy_scope::with_tool_scope(scope, async {
            engine
                .create_session(options)
                .await
                .map(|session| (session.session_id().to_owned(), session))
        })
        .await
        .map(|(id, session)| (session, id))
        .map_err(|error| error.to_string())
    }

    /// M-05a end to end through the real driver, the real `octog mcp serve` relay and the
    /// loopback handler: a listed tool with conforming arguments enters `execute_admitted`;
    /// the unlisted `sys_os_shell` is refused before the executor; closing the session tears
    /// the mount down (`Revoked`) and removes the bridge dir.
    #[tokio::test]
    async fn m05a_driver_relay_and_handler_admit_listed_calls_and_refuse_unlisted_ones() {
        let spy = Arc::new(Spy::default());
        let harness = driver_harness(Arc::clone(&spy), Duration::from_secs(10)).await;
        let (session, session_id) = connect_brain(&harness, "ok").await.expect("session");
        assert_ne!(session_id, "");
        assert!(
            bridge_states(&harness).contains(&MountState::Active),
            "Phase B activated the mount"
        );
        let bridge_dirs: Vec<_> = std::fs::read_dir(harness.root.path().join("brain-mounts"))
            .expect("bridge root")
            .map(|entry| entry.expect("entry").path())
            .collect();
        assert_eq!(bridge_dirs.len(), 1, "one bridge dir per mount");
        assert!(
            bridge_dirs[0].join("bridge.json").exists(),
            "the relay reads a written bridge dir"
        );
        let (events_tx, _events_rx) = tokio::sync::mpsc::channel(16);
        let output = session.prompt("inspect".to_owned(), events_tx).await;
        let transcript = std::fs::read_to_string(&harness.log).expect("bridge log");
        assert!(output.is_ok(), "{output:?}; transcript: {transcript}");
        let listed = transcript
            .lines()
            .find_map(|line| line.strip_prefix("list:"))
            .expect("tools/list answered");
        let mut listed: Vec<&str> = listed.split(',').collect();
        listed.sort();
        let mut frozen: Vec<&str> = brain_tools().iter().map(|tool| tool.name).collect();
        frozen.sort();
        assert_eq!(
            listed, frozen,
            "the relay served the frozen six-tool manifest"
        );
        assert!(!listed.contains(&"sys_os_shell"));
        assert!(
            transcript.contains("call:admitted:sys_session_get_info"),
            "the listed tool ran through the governed executor: {transcript}"
        );
        assert!(
            transcript.contains("bad:tool is not in the brain tool manifest"),
            "the unlisted tool is refused before the executor: {transcript}"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 1);
        assert_eq!(spy.plain.load(Ordering::SeqCst), 0, "never plain execute");
        session.close().await.expect("close");
        assert!(
            bridge_states(&harness)
                .iter()
                .all(|state| *state == MountState::Revoked),
            "close revokes the mount"
        );
        assert!(!bridge_dirs[0].exists(), "teardown removes the bridge dir");
        assert!(has_event(&harness, "mount-revoked"));
        harness.mount.shutdown().await;
    }

    /// M-06: the relay disconnects mid-session (killed by the bridge after the handshake).
    /// The binding stays bound to the dead connection; a later `tools/call` through a new
    /// connection with the same token is refused (`Revoked` is absorbing at teardown), and
    /// the session can still be closed.
    #[tokio::test]
    async fn m06_relay_disconnect_leaves_the_mount_closed() {
        let spy = Arc::new(Spy::default());
        let harness = driver_harness(Arc::clone(&spy), Duration::from_secs(10)).await;
        let (session, _) = connect_brain(&harness, "disconnect")
            .await
            .expect("session");
        assert!(
            bridge_states(&harness).contains(&MountState::Active),
            "the handshake completed before the disconnect"
        );
        let (events_tx, _events_rx) = tokio::sync::mpsc::channel(16);
        let output = session.prompt("inspect".to_owned(), events_tx).await;
        assert!(
            output.is_ok(),
            "the ACP session itself is unaffected: {output:?}"
        );
        let transcript = std::fs::read_to_string(&harness.log).expect("bridge log");
        assert!(transcript.contains("relay-killed"), "{transcript}");
        session.close().await.expect("close");
        assert!(
            bridge_states(&harness)
                .iter()
                .all(|state| *state == MountState::Revoked),
            "teardown revokes the mount"
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        harness.mount.shutdown().await;
    }

    /// Regression for the handshake-failure teardown: `session/new` times out after Phase A
    /// registered the mount. The session is refused and the mount is fully torn down
    /// (`Revoked`, bridge dir removed, token revoked): a session that is never handed out
    /// leaves nothing behind.
    #[tokio::test]
    async fn m23_session_new_timeout_tears_the_mount_down() {
        use octog::adapters::engines::acp::{AcpEngine, config::AcpEngineConfig, preset};
        use octog::contracts::ports::{ExecutionEnginePort, SessionOptions, SessionRole};
        use octog::kernel::permission::DenyAllTools;
        let spy = Arc::new(Spy::default());
        let harness = driver_harness(Arc::clone(&spy), Duration::from_secs(5)).await;
        let scope = Arc::new(ToolExecutionScope::new(
            TaskId::new("run.d"),
            AttemptId::new("run.d.a1"),
            SessionId::new(""),
            Track::Chat,
            ".".to_owned(),
            String::new(),
            None,
            CancellationToken::new(),
        ));
        harness.mount.admit_attempt(&scope.attempt_id);
        let log = harness.log.display().to_string();
        let engine = AcpEngine::new(
            preset::CLAUDE_CODE.engine_id,
            AcpEngineConfig::new("node", harness.root.path())
                .args(["-e", BRIDGE, "new-timeout", &log])
                .handshake_timeout(Duration::from_millis(600)),
            Arc::new(DenyAllTools),
        )
        .expect("engine")
        .with_brain_mount(
            harness.mount.clone() as Arc<dyn octog::adapters::engines::acp::BrainMountHooks>
        );
        let options = SessionOptions {
            role: SessionRole::Brain,
            workdir: harness.root.path().display().to_string(),
            brain_tools: Some(octog::adapters::mcp::sys_tools::relay_mount(
                std::path::Path::new("unbound"),
                std::path::Path::new("/unbound"),
            )),
            ..SessionOptions::default()
        };
        let started = std::time::Instant::now();
        let outcome = octog::kernel::policy_scope::with_tool_scope(scope, async {
            engine
                .create_session(options)
                .await
                .map(|session| session.session_id().to_owned())
        })
        .await;
        assert!(
            outcome.is_err(),
            "the handshake timeout refuses the session"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded by the handshake timeout"
        );
        assert_eq!(
            harness.mount.table.revoked_len(),
            1,
            "the revoked binding keeps its tombstone"
        );
        assert!(
            bridge_states(&harness)
                .iter()
                .all(|state| *state == MountState::Revoked),
            "the mount is revoked on a handshake timeout"
        );
        assert!(has_event(&harness, "mount-revoked"), "teardown ran");
        let left: Vec<_> = std::fs::read_dir(harness.root.path().join("brain-mounts"))
            .expect("bridge root")
            .map(|entry| entry.expect("entry").path())
            .collect();
        assert!(left.is_empty(), "no bridge dir is left behind: {left:?}");
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        harness.mount.shutdown().await;
    }

    /// M-23: `session/new` succeeds, the mount fails to initialise (relay exits), and the
    /// bridge-dir cleanup is made to fail (the dir is replaced by a file before teardown
    /// reaches it). The session handle is never handed out, no prompt is sent, the mount is
    /// `Revoked`, a later `tools/call` with the mount's token is refused, and a sanitized
    /// `mount-cleanup-failed` event carries the mount id. (Token revoke and ACP close are
    /// in-memory / bounded best-effort steps with no failure path in this composition; the
    /// dir delete is the one cleanup step that can fail and is the one exercised.)
    #[tokio::test]
    async fn m23_mount_init_failure_with_failing_cleanup_stays_fail_closed() {
        let spy = Arc::new(Spy::default());
        let harness = driver_harness(Arc::clone(&spy), Duration::from_secs(10)).await;
        // Replace the bridge dir with a file the moment the mount is revoked, before the
        // dir delete runs: the delete then fails and the failure must be recorded.
        let root = Arc::new(harness.root.path().to_path_buf());
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_sink = Arc::clone(&events);
        let sabotaged = Arc::new(Mutex::new(None::<String>));
        let observer_root = Arc::clone(&root);
        let observer_slot = Arc::clone(&sabotaged);
        let observer = Arc::new(move |mount: &str, event: &str| {
            events_sink
                .lock()
                .unwrap()
                .push((mount.to_owned(), event.to_owned()));
            if event != "mount-revoked" {
                return;
            }
            let dir = observer_root.join("brain-mounts").join(mount);
            let token = std::fs::read_to_string(dir.join("bridge.json"))
                .ok()
                .and_then(|json| serde_json::from_str::<serde_json::Value>(&json).ok())
                .and_then(|value| value["token"].as_str().map(str::to_owned));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::write(&dir, b"not a directory");
            *observer_slot.lock().unwrap() = token;
        });
        // `BrainMount` is built with the observer, so rebuild the harness with it.
        let mount = octog::adapters::mcp::sys_tools::BrainMount::start(
            Arc::new(Mutex::new(ScopedTokenManager::new())),
            spy.clone() as Arc<dyn AdmissionAwareToolExecutor>,
            (*root).clone().join("brain-mounts"),
            std::path::PathBuf::from(env!("CARGO_BIN_EXE_octog")),
            Some(observer),
            Vec::new(),
        )
        .await
        .expect("mount")
        .with_manifest_wait(Duration::from_secs(10));
        let harness = DriverHarness {
            mount: Arc::new(mount),
            events,
            root: harness.root,
            log: harness.log,
        };
        let outcome = create_brain_session(&harness, "relay-exits").await;
        assert!(outcome.is_err(), "no session handle is handed out");
        let transcript = std::fs::read_to_string(&harness.log).expect("bridge log");
        assert!(!transcript.contains("prompt:"), "no prompt is sent");
        assert!(
            bridge_states(&harness)
                .iter()
                .all(|state| *state == MountState::Revoked),
            "the mount is revoked"
        );
        assert!(has_event(&harness, "mount-revoked"));
        let cleanup: Vec<_> = harness
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, event)| event.starts_with("mount-cleanup-failed"))
            .cloned()
            .collect();
        assert_eq!(
            cleanup
                .iter()
                .map(|(_, event)| event.as_str())
                .collect::<Vec<_>>(),
            vec!["mount-cleanup-failed:bridge-dir-kept"],
            "the failed cleanup step is recorded"
        );
        let (mount_id, _) = cleanup[0].clone();
        assert!(!mount_id.is_empty(), "the event carries the mount id");
        // A later `tools/call` with the mount's own token is refused: the binding is Revoked.
        let token = sabotaged.lock().unwrap().clone().expect("token captured");
        let mut client = Client::connect(harness.mount.local_address()).await;
        let (id, frame) = client.frame(
            "tools/call",
            call("sys_session_get_info", serde_json::json!({})),
            Some(&token),
        );
        client.send(frame).await;
        let refused = client.response(id).await;
        assert_eq!(text_of(&refused), "brain mount is not active");
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
        harness.mount.shutdown().await;
    }

    /// M-03: the relay exits at once. `create_session` fails, no prompt is sent and the
    /// mount is revoked (teardown ran).
    #[tokio::test]
    async fn m03_relay_start_failure_fails_the_session_before_any_prompt() {
        let harness = driver_harness(Arc::new(Spy::default()), Duration::from_secs(5)).await;
        let outcome = create_brain_session(&harness, "relay-exits").await;
        eprintln!(
            "DBG outcome={outcome:?} transcript={:?} events={:?}",
            std::fs::read_to_string(&harness.log),
            harness.events.lock().unwrap()
        );
        assert!(outcome.is_err(), "a dead relay must fail session creation");
        assert_eq!(
            harness.mount.table.revoked_len(),
            1,
            "the revoked binding keeps its tombstone"
        );
        assert!(
            bridge_states(&harness)
                .iter()
                .all(|state| *state == MountState::Revoked),
            "the mount is revoked"
        );
        assert!(has_event(&harness, "mount-revoked"), "teardown ran");
        let transcript = std::fs::read_to_string(&harness.log).expect("bridge log");
        assert!(
            transcript.contains("servers:octog_brain_tools"),
            "the mount is serialized into session/new: {transcript}"
        );
        assert!(transcript.contains("relay-exit:3"), "{transcript}");
        assert!(!transcript.contains("prompt:"), "no prompt is sent");
        harness.mount.shutdown().await;
    }

    /// M-04 + M-20: the relay never sees `initialize` (M-04), or `initialize` but never
    /// `tools/list` (M-20). The mount never reaches `Active` within the budget and the
    /// session is refused before any prompt.
    #[tokio::test]
    async fn m04_m20_missing_initialize_or_manifest_refuses_the_session() {
        for (scenario, transcript_marker) in [("no-init", "servers:"), ("no-list", "init:ok")] {
            let harness =
                driver_harness(Arc::new(Spy::default()), Duration::from_millis(500)).await;
            let started = std::time::Instant::now();
            let outcome = create_brain_session(&harness, scenario).await;
            let waited = started.elapsed();
            assert!(outcome.is_err(), "{scenario}: the session must be refused");
            assert!(
                waited >= Duration::from_millis(500) && waited < Duration::from_secs(10),
                "{scenario}: bounded wait, took {waited:?}"
            );
            assert!(
                !bridge_states(&harness).contains(&MountState::Active),
                "{scenario}: the mount never became Active"
            );
            assert!(has_event(&harness, "mount-revoked"), "{scenario}: revoked");
            let transcript = std::fs::read_to_string(&harness.log).expect("bridge log");
            assert!(
                transcript.contains(transcript_marker),
                "{scenario}: {transcript}"
            );
            assert!(!transcript.contains("prompt:"), "{scenario}: no prompt");
            harness.mount.shutdown().await;
        }
    }

    /// A hook barrier: blocks the governed task at `point` until released (std channel, the
    /// hook runs on the blocking pool), and signals when the task has entered the hook.
    #[cfg(feature = "test-seams")]
    struct Seam {
        entered: Arc<tokio::sync::Notify>,
        release: Option<std::sync::mpsc::Sender<()>>,
        _registration: octog::runtime::tool_ledger::HookRegistration,
    }

    #[cfg(feature = "test-seams")]
    impl Seam {
        fn release(&mut self) {
            if let Some(release) = self.release.take() {
                let _ = release.send(());
            }
        }
    }

    #[cfg(feature = "test-seams")]
    fn seam(point: octog::runtime::tool_ledger::HookPoint) -> Seam {
        use octog::runtime::tool_ledger::register_hook;
        let entered = Arc::new(tokio::sync::Notify::new());
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
        let registration = register_hook(point, {
            let entered = Arc::clone(&entered);
            Arc::new(move || {
                entered.notify_one();
                let receiver = release_rx.lock().unwrap().take();
                if let Some(receiver) = receiver {
                    let _ = receiver.recv_timeout(Duration::from_secs(10));
                }
            })
        })
        .expect("hook slot free");
        Seam {
            entered,
            release: Some(release_tx),
            _registration: registration,
        }
    }

    /// M-25 matrix cells (handler path), each with Revoke forced at one injection point:
    /// (ii) allowing, after the `Executing` commit before the gate read guard -> `Cancelled`,
    /// no upstream; (iv) allowing, after the upstream returned before the terminal commit
    /// -> real `Succeeded` row, committed before `revoke()` returns; (ii-D) denying after
    /// `Deny` before the audit write -> no operation row, the audit row commits before
    /// `revoke()` returns; (ii-D) denying with a forced audit failure -> `audit_unsettled`,
    /// `revoke()` returns `RevokeIncomplete` without hanging, never `Ok`.
    #[cfg(feature = "test-seams")]
    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "the seam lock serializes the hook rows by design"
    )]
    async fn m25_revoke_interleaved_with_ledger_writes_matrix() {
        use octog::runtime::tool_ledger::HookPoint;
        let _guard = SEAM_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // (ii) allowing: after the Executing commit, before the gate read guard.
        {
            let table = Arc::new(BrainBindingTable::new());
            let mut tokens = ScopedTokenManager::new();
            let mounted = mount(&table, &mut tokens, "run.t");
            activate(&mounted.binding);
            let ledger = Arc::new(MemoryLedger::default());
            let upstream = Arc::new(BlockingUpstream::default());
            let executor = governed(
                Arc::new(AllowAll),
                ledger.clone(),
                upstream.clone() as Arc<dyn ToolExecutor>,
            );
            let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor).build();
            let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
                handler,
                McpServerConfig::local(),
            )
            .await
            .expect("bind");
            let mut client = Client::connect(server.local_address).await;
            let mut seam = seam(HookPoint::AfterExecutingCommit);
            let id = fire_call(&mut client, mounted.token.as_str(), "sys_session_get_info").await;
            tokio::time::timeout(Duration::from_secs(5), seam.entered.notified())
                .await
                .expect("(ii) the task reached the post-commit point");
            assert_eq!(
                ledger.starts.lock().unwrap().len(),
                1,
                "Executing row exists"
            );
            let revoke = tokio::spawn({
                let table = Arc::clone(&table);
                let mount_id = mounted.mount_id.clone();
                async move { table.revoke(&mount_id).await }
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!revoke.is_finished(), "(ii) revoke waits for the call");
            seam.release();
            let outcome = revoke.await.unwrap().expect("mount");
            assert!(outcome.complete());
            assert_eq!(
                upstream.started.load(Ordering::SeqCst),
                0,
                "(ii) no upstream"
            );
            let finishes = ledger.finishes.lock().unwrap();
            assert!(
                finishes
                    .iter()
                    .any(|(_, outcome)| *outcome == OperationOutcome::Cancelled),
                "(ii) Cancelled terminal row: {finishes:?}"
            );
            drop(finishes);
            let _ = client.response(id).await;
            server.shutdown().await;
        }

        // (iv) allowing: after the upstream returned, before the terminal commit.
        {
            let table = Arc::new(BrainBindingTable::new());
            let mut tokens = ScopedTokenManager::new();
            let mounted = mount(&table, &mut tokens, "run.t");
            activate(&mounted.binding);
            let ledger = Arc::new(MemoryLedger::default());
            let upstream = Arc::new(CountingUpstream::default());
            let executor = governed(
                Arc::new(AllowAll),
                ledger.clone(),
                upstream.clone() as Arc<dyn ToolExecutor>,
            );
            let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor).build();
            let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
                handler,
                McpServerConfig::local(),
            )
            .await
            .expect("bind");
            let mut client = Client::connect(server.local_address).await;
            let mut seam = seam(HookPoint::AfterUpstreamReturn);
            let id = fire_call(&mut client, mounted.token.as_str(), "sys_session_get_info").await;
            tokio::time::timeout(Duration::from_secs(5), seam.entered.notified())
                .await
                .expect("(iv) the task returned from the upstream");
            assert_eq!(
                upstream.calls.load(Ordering::SeqCst),
                1,
                "(iv) upstream ran"
            );
            let revoke = tokio::spawn({
                let table = Arc::clone(&table);
                let mount_id = mounted.mount_id.clone();
                async move { table.revoke(&mount_id).await }
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !revoke.is_finished(),
                "(iv) revoke waits for the terminal row"
            );
            seam.release();
            let outcome = revoke.await.unwrap().expect("mount");
            assert!(outcome.complete());
            let finishes = ledger.finishes.lock().unwrap();
            assert_eq!(finishes.len(), 1, "(iv) exactly one terminal row");
            assert!(
                finishes
                    .iter()
                    .any(|(_, outcome)| *outcome == OperationOutcome::Succeeded),
                "(iv) the real Succeeded row: {finishes:?}"
            );
            drop(finishes);
            let _ = client.response(id).await;
            server.shutdown().await;
        }

        // (ii-D) denying: after Deny, before the audit write; the audit row commits first.
        {
            let table = Arc::new(BrainBindingTable::new());
            let mut tokens = ScopedTokenManager::new();
            let mounted = mount(&table, &mut tokens, "run.t");
            activate(&mounted.binding);
            let ledger = Arc::new(MemoryLedger::default());
            let upstream = Arc::new(CountingUpstream::default());
            let executor = governed(
                Arc::new(DenyAll),
                ledger.clone(),
                upstream.clone() as Arc<dyn ToolExecutor>,
            );
            let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor).build();
            let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
                handler,
                McpServerConfig::local(),
            )
            .await
            .expect("bind");
            let mut client = Client::connect(server.local_address).await;
            let mut seam = seam(HookPoint::AfterDenyBeforeAudit);
            let id = fire_call(&mut client, mounted.token.as_str(), "sys_session_get_info").await;
            tokio::time::timeout(Duration::from_secs(5), seam.entered.notified())
                .await
                .expect("(ii-D) the task reached the pre-audit point");
            let revoke = tokio::spawn({
                let table = Arc::clone(&table);
                let mount_id = mounted.mount_id.clone();
                async move { table.revoke(&mount_id).await }
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !revoke.is_finished(),
                "(ii-D) revoke waits for the audit row"
            );
            seam.release();
            let outcome = revoke.await.unwrap().expect("mount");
            assert!(outcome.complete(), "(ii-D) the audit row settled");
            assert!(ledger.starts.lock().unwrap().is_empty(), "no operation row");
            assert_eq!(
                ledger.denials.lock().unwrap().len(),
                1,
                "audit row committed"
            );
            assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);
            let _ = client.response(id).await;
            server.shutdown().await;
        }

        // (ii-D) denying with a forced audit failure.
        {
            let table = Arc::new(BrainBindingTable::new());
            let mut tokens = ScopedTokenManager::new();
            let mounted = mount(&table, &mut tokens, "run.t");
            activate(&mounted.binding);
            let ledger = Arc::new(MemoryLedger::default());
            let upstream = Arc::new(CountingUpstream::default());
            let sink_calls = Arc::new(AtomicUsize::new(0));
            let executor: Arc<dyn AdmissionAwareToolExecutor> = {
                let sink_calls = Arc::clone(&sink_calls);
                let sink: octog::runtime::tool_ledger::AuditSink = Arc::new(move |_row| {
                    let calls = Arc::clone(&sink_calls);
                    Box::pin(async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Err(StorageError::Unavailable {
                            reason: "injected".to_string(),
                        })
                    })
                });
                Arc::new(
                    octog::runtime::tool_ledger::LedgerBoundToolExecutor::new_with_audit_sink(
                        Arc::new(DenyAll),
                        ledger.clone(),
                        upstream.clone() as Arc<dyn ToolExecutor>,
                        sink,
                    ),
                )
            };
            let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor).build();
            let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
                handler,
                McpServerConfig::local(),
            )
            .await
            .expect("bind");
            let mut client = Client::connect(server.local_address).await;
            let mut seam = seam(HookPoint::AfterDenyBeforeAudit);
            let id = fire_call(&mut client, mounted.token.as_str(), "sys_session_get_info").await;
            tokio::time::timeout(Duration::from_secs(5), seam.entered.notified())
                .await
                .expect("(ii-D failure) the task reached the pre-audit point");
            let revoke = tokio::spawn({
                let table = Arc::clone(&table);
                let mount_id = mounted.mount_id.clone();
                async move { table.revoke(&mount_id).await }
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !revoke.is_finished(),
                "(ii-D failure) revoke waits for the call to settle"
            );
            seam.release();
            let outcome = tokio::time::timeout(Duration::from_secs(5), revoke)
                .await
                .expect("(ii-D failure) revoke never hangs")
                .unwrap()
                .expect("mount");
            assert!(
                !outcome.complete(),
                "(ii-D failure) RevokeIncomplete, never Ok: {outcome:?}"
            );
            assert_eq!(sink_calls.load(Ordering::SeqCst), 1, "sink called once");
            assert!(ledger.denials.lock().unwrap().is_empty(), "real store zero");
            assert!(ledger.starts.lock().unwrap().is_empty(), "no operation row");
            assert_eq!(mounted.scope.in_flight_count(), 0, "the guard was released");
            let _ = client.response(id).await;
            server.shutdown().await;
        }
    }

    /// Upstream that returns at once and counts calls (M-25 (iv)/(ii-D)).
    #[cfg(feature = "test-seams")]
    #[derive(Default)]
    struct CountingUpstream {
        calls: AtomicUsize,
    }

    #[cfg(feature = "test-seams")]
    #[async_trait]
    impl ToolExecutor for CountingUpstream {
        async fn execute(&self, _request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ToolCallOutcome {
                ok: true,
                output_json: "{}".to_owned(),
            })
        }
    }

    /// Stands in for the model-provider engine: its turn runs one tool call through the
    /// plain `ToolExecutor::execute` (the model-provider path), exactly as the real engine
    /// does, and otherwise ends the turn. `hang` keeps the turn open until cancelled.
    struct ProviderLikeEngine {
        executor: Arc<dyn ToolExecutor>,
        hang: bool,
    }

    struct ProviderLikeSession {
        id: String,
        executor: Arc<dyn ToolExecutor>,
        hang: bool,
        /// Set by `cancel()`, as the real engine aborts its request stream.
        cancelled: CancellationToken,
    }

    #[async_trait]
    impl octog::contracts::ports::ExecutionEnginePort for ProviderLikeEngine {
        fn id(&self) -> &str {
            "llm:provider-like"
        }

        async fn create_session(
            &self,
            _options: octog::contracts::ports::SessionOptions,
        ) -> Result<
            Box<dyn octog::contracts::ports::AgentSession>,
            octog::contracts::errors::AgentError,
        > {
            Ok(Box::new(ProviderLikeSession {
                id: "provider-session".to_owned(),
                executor: Arc::clone(&self.executor),
                hang: self.hang,
                cancelled: CancellationToken::new(),
            }))
        }

        async fn health_check(&self) -> Result<(), octog::contracts::errors::AgentError> {
            Ok(())
        }
    }

    #[async_trait]
    impl octog::contracts::ports::AgentSession for ProviderLikeSession {
        fn session_id(&self) -> &str {
            &self.id
        }

        async fn prompt(
            &self,
            _input: String,
            _event_tx: tokio::sync::mpsc::Sender<octog::contracts::events::AgentEvent>,
        ) -> Result<String, octog::contracts::errors::AgentError> {
            let call = ToolCallRequest {
                call_id: "provider-call".to_owned(),
                normalized_name: "mcp__mock__read".to_owned(),
                arguments_json: "{}".to_owned(),
            };
            let outcome = self.executor.execute(&call).await;
            if self.hang {
                self.cancelled.cancelled().await;
                return Err(octog::contracts::errors::AgentError::Cancelled);
            }
            outcome
                .map(|outcome| outcome.output_json)
                .map_err(|_| octog::contracts::errors::AgentError::Cancelled)
        }

        async fn set_effort(
            &self,
            _tier: octog::contracts::models::EffortTier,
        ) -> Result<(), octog::contracts::errors::AgentError> {
            Ok(())
        }

        async fn cancel(&self) -> Result<(), octog::contracts::errors::AgentError> {
            self.cancelled.cancel();
            Ok(())
        }

        async fn close(&self) -> Result<(), octog::contracts::errors::AgentError> {
            Ok(())
        }
    }

    /// M-26: the model-provider brain path after the gate and guard-ownership changes. The
    /// call enters the upstream exactly once **through plain `execute`** (the spy asserts
    /// `execute_admitted` is called zero times); the ledger terminal row, the in-flight
    /// count and `wait_idle` are unchanged; a cancellation during the prompt still yields
    /// `Cancelled` with no deadlock against `run_turn`'s `select!`; `revoke()` is never
    /// invoked (no mount exists on this path).
    #[tokio::test]
    async fn m26_model_provider_path_is_unchanged() {
        use octog::contracts::models::{AttemptId, TaskId};
        use octog::runtime::orchestrator::EngineSessionFactory;
        use octog::runtime::orchestrator::{Orchestrator, TurnRequest};
        let spy = Arc::new(Spy::default());
        let engine: Arc<dyn octog::contracts::ports::ExecutionEnginePort> =
            Arc::new(ProviderLikeEngine {
                executor: spy.clone() as Arc<dyn ToolExecutor>,
                hang: false,
            });
        let orchestrator = Orchestrator::new(Arc::new(EngineSessionFactory::new(engine)));
        let request = TurnRequest::new(
            TaskId::new("run.p"),
            AttemptId::new("run.p.a1"),
            "read",
            octog::contracts::ports::SessionOptions {
                role: octog::contracts::ports::SessionRole::Brain,
                ..Default::default()
            },
        );
        let result = orchestrator.run_turn(request).await;
        assert_eq!(
            result.output.as_ref().expect("turn succeeds"),
            "plain:mcp__mock__read"
        );
        assert_eq!(spy.plain.load(Ordering::SeqCst), 1, "plain execute once");
        assert_eq!(
            spy.admitted.load(Ordering::SeqCst),
            0,
            "execute_admitted is never entered on this path"
        );
        // The engine owns its executor on this path; `run_turn` records no scope entries for
        // it, exactly as on the pre-gate baseline.
        assert!(result.tool_calls.is_empty());

        // Cancellation during the prompt: the turn ends `Cancelled` and `run_turn` returns
        // (no deadlock: the gate is only ever read on this path).
        let spy = Arc::new(Spy::default());
        let engine: Arc<dyn octog::contracts::ports::ExecutionEnginePort> =
            Arc::new(ProviderLikeEngine {
                executor: spy.clone() as Arc<dyn ToolExecutor>,
                hang: true,
            });
        let orchestrator = Orchestrator::new(Arc::new(EngineSessionFactory::new(engine)));
        let cancellation = CancellationToken::new();
        let request = TurnRequest::new(
            TaskId::new("run.p"),
            AttemptId::new("run.p.a2"),
            "read",
            octog::contracts::ports::SessionOptions {
                role: octog::contracts::ports::SessionRole::Brain,
                ..Default::default()
            },
        )
        .with_cancellation(cancellation.clone());
        let turn = tokio::spawn(async move { orchestrator.run_turn(request).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(spy.plain.load(Ordering::SeqCst), 1, "the call ran first");
        cancellation.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), turn)
            .await
            .expect("run_turn returns after cancellation")
            .unwrap();
        assert!(
            matches!(
                result.output,
                Err(octog::contracts::errors::AgentError::Cancelled)
            ),
            "{:?}",
            result.output
        );
        assert_eq!(spy.admitted.load(Ordering::SeqCst), 0);
    }

    /// M-21 (i): Revoke forced after admission (registered in flight, binding lock released) and
    /// before the executor is entered — the round-4 F-01 window. Revoke must not return while the
    /// call is pending; the call then sees cancellation at the gate check -> `Cancelled`, no
    /// upstream call.
    #[cfg_attr(not(feature = "test-seams"), ignore)]
    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "the seam lock serializes the hook rows by design"
    )]
    async fn m21_i_revoke_after_admission_waits_and_cancels_before_the_upstream() {
        let _guard = SEAM_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        activate(&mounted.binding);
        let ledger = Arc::new(MemoryLedger::default());
        let upstream = Arc::new(BlockingUpstream::default());
        let executor = governed(
            Arc::new(AllowAll),
            ledger.clone(),
            upstream.clone() as Arc<dyn ToolExecutor>,
        );
        let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor).build();
        // The after-admission hook blocks the handler between admission and the executor until
        // the test releases it. The hook runs on the blocking pool, so it waits on a std channel
        // receiver held behind a mutex (the closure must be `Send + Sync`).
        #[cfg(feature = "test-seams")]
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        #[cfg(feature = "test-seams")]
        let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
        // Signals once the hook is entered, i.e. admission has registered the call in flight.
        #[cfg(feature = "test-seams")]
        let entered = Arc::new(tokio::sync::Notify::new());
        #[cfg(feature = "test-seams")]
        let registration = handler
            .after_admission()
            .register({
                let entered = Arc::clone(&entered);
                Arc::new(move || {
                    entered.notify_one();
                    let receiver = release_rx.lock().unwrap().take();
                    if let Some(receiver) = receiver {
                        let _ = receiver.recv();
                    }
                })
            })
            .expect("slot free");
        let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
            handler.clone(),
            McpServerConfig::local(),
        )
        .await
        .expect("bind");
        let mut client = Client::connect(server.local_address).await;
        let id = fire_call(&mut client, mounted.token.as_str(), "sys_session_get_info").await;
        // The hook blocks after admission; revoke now runs and must wait for the call.
        #[cfg(feature = "test-seams")]
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("admission hook never entered");
        let revoke = tokio::spawn({
            let table = Arc::clone(&table);
            let mount_id = mounted.mount_id.clone();
            async move { table.revoke(&mount_id).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !revoke.is_finished(),
            "revoke must not return while the admitted call is pending"
        );
        #[cfg(feature = "test-seams")]
        {
            release_tx.send(()).expect("release the admitted call");
            drop(registration);
        }
        let outcome = revoke.await.unwrap().expect("mount");
        assert!(outcome.complete());
        assert_eq!(
            upstream.started.load(Ordering::SeqCst),
            0,
            "no upstream transaction"
        );
        let finishes = ledger.finishes.lock().unwrap();
        assert!(
            finishes
                .iter()
                .any(|(_, outcome)| *outcome == OperationOutcome::Cancelled)
        );
        drop(finishes);
        let _ = client.response(id).await;
        server.shutdown().await;
    }

    /// M-21 (iii): holding the read guard with the upstream blocked before it begins. Revoke
    /// blocks at the write guard; the transaction begins and commits **after** `cancel()` —
    /// outcome (b), real `Succeeded` row, committed before `revoke()` returns.
    #[cfg_attr(not(feature = "test-seams"), ignore)]
    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "the seam lock serializes the hook rows by design"
    )]
    async fn m21_iii_upstream_past_the_gate_commits_after_cancel_with_its_real_row() {
        let _guard = SEAM_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        activate(&mounted.binding);
        let ledger = Arc::new(MemoryLedger::default());
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let upstream = Arc::new(BlockingUpstream {
            started: AtomicUsize::new(0),
            gate: Mutex::new(Some(Arc::clone(&barrier))),
        });
        let executor = governed(
            Arc::new(AllowAll),
            ledger.clone(),
            upstream.clone() as Arc<dyn ToolExecutor>,
        );
        let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor).build();
        let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
            handler,
            McpServerConfig::local(),
        )
        .await
        .expect("bind");
        let mut client = Client::connect(server.local_address).await;
        let id = fire_call(&mut client, mounted.token.as_str(), "sys_session_get_info").await;
        // Wait until the upstream holds the read guard and is blocked.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while upstream.started.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "upstream never entered"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let revoke = tokio::spawn({
            let table = Arc::clone(&table);
            let mount_id = mounted.mount_id.clone();
            async move { table.revoke(&mount_id).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            mounted
                .binding
                .lock()
                .unwrap()
                .mount_cancellation
                .is_cancelled(),
            "cancel() completed while the upstream is blocked"
        );
        assert!(!revoke.is_finished(), "revoke blocks at the write guard");
        barrier.wait().await;
        let outcome = revoke.await.unwrap().expect("mount");
        assert!(outcome.complete());
        let finishes = ledger.finishes.lock().unwrap();
        assert!(
            finishes
                .iter()
                .any(|(_, outcome)| *outcome == OperationOutcome::Succeeded),
            "outcome (b): the real Succeeded row stands, never rewritten as Cancelled"
        );
        drop(finishes);
        let _ = client.response(id).await;
        server.shutdown().await;
    }

    /// M-18 (c): a refusal whose audit write is forced to fail publishes `audit_unsettled`,
    /// releases the guard, `revoke()` returns `Err(RevokeIncomplete)` without hanging, and the
    /// real store was never written.
    #[cfg_attr(not(feature = "test-seams"), ignore)]
    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "the seam lock serializes the hook rows by design"
    )]
    async fn m18_c_audit_write_failure_publishes_unsettled_and_revoke_is_incomplete() {
        let _guard = SEAM_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let table = Arc::new(BrainBindingTable::new());
        let mut tokens = ScopedTokenManager::new();
        let mounted = mount(&table, &mut tokens, "run.t");
        activate(&mounted.binding);
        let ledger = Arc::new(MemoryLedger::default());
        let upstream = Arc::new(BlockingUpstream::default());
        #[cfg(feature = "test-seams")]
        let sink_calls = Arc::new(AtomicUsize::new(0));
        #[cfg(feature = "test-seams")]
        let executor: Arc<dyn AdmissionAwareToolExecutor> = {
            let sink_calls = Arc::clone(&sink_calls);
            let sink: octog::runtime::tool_ledger::AuditSink = Arc::new(move |_row| {
                let calls = Arc::clone(&sink_calls);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(StorageError::Unavailable {
                        reason: "injected".to_string(),
                    })
                })
            });
            Arc::new(
                octog::runtime::tool_ledger::LedgerBoundToolExecutor::new_with_audit_sink(
                    Arc::new(DenyAll),
                    ledger.clone(),
                    upstream.clone() as Arc<dyn ToolExecutor>,
                    sink,
                ),
            )
        };
        #[cfg(not(feature = "test-seams"))]
        let executor: Arc<dyn AdmissionAwareToolExecutor> =
            governed(Arc::new(DenyAll), ledger.clone(), upstream.clone());
        let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor).build();
        let server = octog::adapters::mcp::sys_tools::BrainToolServer::start(
            handler,
            McpServerConfig::local(),
        )
        .await
        .expect("bind");
        let mut client = Client::connect(server.local_address).await;
        let id = fire_call(&mut client, mounted.token.as_str(), "sys_session_get_info").await;
        let response = client.response(id).await;
        assert_eq!(
            text_of(&response),
            octog::runtime::tool_ledger::AUDIT_UNAVAILABLE,
            "the refusal reports the audit failure, never a plain denial"
        );
        assert_eq!(
            mounted.scope.in_flight_count(),
            0,
            "guard released after publish"
        );
        {
            let denials = ledger.denials.lock().unwrap();
            assert!(denials.is_empty(), "the real store was never written");
            let starts = ledger.starts.lock().unwrap();
            assert!(starts.is_empty(), "no operation row");
        }
        let unsettled = mounted.scope.audit_unsettled();
        assert_eq!(unsettled.len(), 1, "exactly one audit_unsettled entry");
        assert_eq!(
            unsettled[0].reason,
            octog::runtime::tool_ledger::AUDIT_UNAVAILABLE
        );
        #[cfg(feature = "test-seams")]
        assert_eq!(
            sink_calls.load(Ordering::SeqCst),
            1,
            "the injected sink ran once"
        );
        let outcome = tokio::time::timeout(Duration::from_secs(5), table.revoke(&mounted.mount_id))
            .await
            .expect("revoke never hangs")
            .expect("mount");
        assert!(!outcome.complete(), "revoke is incomplete, never Ok");
        assert_eq!(outcome.unsettled.len(), 1);
        assert_eq!(outcome.unsettled[0].0, mounted.mount_id);
        assert_eq!(
            outcome.unsettled[0].1, unsettled[0],
            "the entry carries this call's hashes"
        );
        server.shutdown().await;
    }
}
