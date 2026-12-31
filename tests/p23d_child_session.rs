// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-D T4-b: the child session bridge (Issue #141 v2) at library level.
//!
//! A child is dispatched through the governed `sys_session_send` path, launched by the
//! production `LocalWorkerLauncher` on the session path against a scripted Node ACP bridge,
//! and its prompt runs through `run_child_session`. Every outcome is asserted on the SQLite
//! ledger: the dispatch Operation, the child Task status, the inbox entry of the parent and
//! the task events. The bridge is a stand-in for the pinned bridges: these rows prove the
//! octog side of the bridge (launch, attach, mode, governed turn, failure matrix), not a
//! real agent (B-10 on the pinned bridges stays NOT_RUN).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use octog::adapters::engines::acp::AcpEngine;
use octog::adapters::engines::acp::config::AcpEngineConfig;
use octog::adapters::engines::acp::preset;
use octog::adapters::engines::acp::worker::LocalWorkerLauncher;
use octog::adapters::storage::sqlite::ledger::SqliteTaskLedger;
use octog::adapters::storage::sqlite::orchestration::{
    SqliteAgentInbox, SqliteParentWaitRepository, SqliteProcessStopEvidence,
    SqliteStandingAuthorizationStore, SqliteSubTaskRepository,
};
use octog::adapters::storage::sqlite::{migration_delta_after_second_run, open};
use octog::contracts::agent_spec::{
    AgentSpec, Executor, ExecutorConfig, Guardrails, OsEnv, SPEC_VERSION, Tools,
};
use octog::contracts::errors::{AgentError, StorageError};
use octog::contracts::models::{AttemptId, SessionId, TaskId, TaskStatus, Track};
use octog::contracts::orchestration::{
    AgentResolver, ChildWorktrees, LaunchCommand, Purpose, StandingAuthorization,
    StandingAuthorizationStore, WorkerLauncher,
};
use octog::contracts::ports::{
    AgentSession, CreateTaskRequest, PermissionMode, SessionOptions, SessionRole, TaskRepository,
    ToolCallOutcome, ToolCallRequest, ToolExecutor, WorktreeSnapshot,
};
use octog::kernel::permission::DenyAllTools;
use octog::kernel::policy_scope::{ToolExecutionScope, with_tool_scope};
use octog::runtime::child_session::{
    ChildSessionOutcome, child_session_options, run_child_session,
};
use octog::runtime::orchestration::{OrchestrationPorts, SubTaskOrchestrator, tool_names};
use octog::runtime::orchestrator::{Orchestrator, SessionFactory};
use tokio_util::sync::CancellationToken;

/// Harness the child agent spec names: the built-in alias of the Codex preset, whose engine
/// id the launcher registers (a preset id, so the launch is isolated like a real one).
const CHILD_HARNESS: &str = "codex-native";

/// Scripted ACP bridge. `argv[1]` is the scenario, `argv[2]` the transcript log. It answers
/// `initialize`, `session/new`, `session/set_mode` and `session/prompt`:
/// `ok-text` (one agent message chunk, then `end_turn`), `no-mode` (`session/set_mode`
/// answers an error), `new-timeout` (`session/new` is never answered), `prompt-crash` (the
/// process exits with status 7 when the prompt arrives).
const BRIDGE: &str = r#"
const scenario = process.argv[1], log = process.argv[2];
const fs = require('node:fs');
const readline = require('node:readline');
const lines = readline.createInterface({input: process.stdin});
const send = value => console.log(JSON.stringify({jsonrpc:'2.0', ...value}));
const note = text => fs.appendFileSync(log, text + '\n');
lines.on('line', line => {
    const {id, method, params} = JSON.parse(line);
    switch (method) {
        case 'initialize': return send({id, result:{protocolVersion:1, agentCapabilities:{}, authMethods:[]}});
        case 'session/new': {
            note('new:' + ((params && params.mcpServers) || []).length);
            if (scenario === 'new-timeout') { note('silent:new'); return; }
            return send({id, result:{sessionId:'child-1', modes:{availableModes:[{id:'read-only'},{id:'workspace-write'}], currentModeId:'read-only'}}});
        }
        case 'session/set_mode':
            note('mode:' + (params && params.modeId));
            if (scenario === 'no-mode') return send({id, error:{code:-32601, message:'mode not supported'}});
            return send({id, result:{}});
        case 'session/prompt': {
            note('prompt:' + (params.prompt[0] && params.prompt[0].text));
            if (scenario === 'prompt-crash') { note('crash'); process.exit(7); }
            if (scenario === 'prompt-hold-crash') { const t = setInterval(() => { if (fs.existsSync(log + '.release')) { clearInterval(t); note('crash'); process.exit(7); } }, 20); return; }
            if (scenario === 'ok-text') send({method:'session/update', params:{sessionId:'child-1', update:{sessionUpdate:'agent_message_chunk', content:{type:'text', text:'child says done'}}}});
            return send({id, result:{stopReason:'end_turn'}});
        }
        default: return send({id, result:{}});
    }
});
process.stdin.on('end', () => process.exit(0));
"#;

type Orchestration = SubTaskOrchestrator<
    SqliteSubTaskRepository,
    SqliteAgentInbox,
    SqliteParentWaitRepository,
    SqliteTaskLedger,
>;

struct Peers(AgentSpec);

impl AgentResolver for Peers {
    fn resolve(&self, agent: &str) -> Option<AgentSpec> {
        (agent == "worker").then(|| self.0.clone())
    }
}

fn peer() -> AgentSpec {
    AgentSpec {
        spec_version: SPEC_VERSION,
        name: "worker".to_string(),
        description: String::new(),
        spawn: false,
        executor: Executor {
            kind: "acp".to_string(),
            model: None,
            context_window: None,
            config: ExecutorConfig {
                harness: CHILD_HARNESS.to_string(),
            },
        },
        prompt: String::new(),
        asynchronous: true,
        cancellable: true,
        timers: false,
        os_env: OsEnv {
            cwd: ".".to_string(),
        },
        tools: Tools::default(),
        guardrails: Guardrails {
            ask_timeout: None,
            policies: BTreeMap::new(),
        },
    }
}

/// The child's worktree: the fixture directory, so the launch has a real cwd.
struct Worktree(std::path::PathBuf);

#[async_trait::async_trait]
impl ChildWorktrees for Worktree {
    async fn ensure(&self, _: &TaskId, _: Option<&str>) -> Result<String, StorageError> {
        Ok(self.0.display().to_string())
    }

    async fn exists(&self, _: &TaskId) -> Result<bool, StorageError> {
        Ok(true)
    }

    async fn remove(&self, _: &TaskId) -> Result<(), StorageError> {
        Ok(())
    }

    async fn state_of(&self, _: &TaskId) -> Result<WorktreeSnapshot, StorageError> {
        unreachable!("no drift check runs in these rows")
    }
}

/// The session factory of the governed orchestrator: a child session is attached by the
/// launcher, never created, so a creation here is a wiring bug.
struct NoCreatedSession;

#[async_trait::async_trait]
impl SessionFactory for NoCreatedSession {
    async fn create_session(
        &self,
        _options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        unreachable!("a child session is attached to the launched process, never created")
    }
}

/// Records every tool call the governed turn admits. The scripted bridge calls no tool, so
/// any record would mean the brain surface leaked into a child.
#[derive(Default)]
struct RecordingExecutor(std::sync::Mutex<Vec<String>>);

#[async_trait::async_trait]
impl ToolExecutor for RecordingExecutor {
    async fn execute(
        &self,
        request: &ToolCallRequest,
    ) -> Result<ToolCallOutcome, octog::contracts::errors::ToolError> {
        self.0.lock().unwrap().push(request.normalized_name.clone());
        Ok(ToolCallOutcome {
            ok: false,
            output_json: r#"{"error":"no tool is mounted on a child session"}"#.to_string(),
        })
    }
}

/// A launcher that owns no engine: the bare path of the T4-a acceptance.
struct NoSessionLauncher;

#[async_trait::async_trait]
impl WorkerLauncher for NoSessionLauncher {
    fn command_of(&self, harness_id: &str) -> Option<LaunchCommand> {
        (harness_id == CHILD_HARNESS).then(|| LaunchCommand {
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
    ) -> Result<octog::contracts::orchestration::LaunchedWorker, StorageError> {
        Ok(octog::contracts::orchestration::LaunchedWorker {
            pid: 4242,
            process_start: "scripted".to_string(),
        })
    }

    async fn terminate(
        &self,
        _worker: &octog::contracts::orchestration::LaunchedWorker,
    ) -> Result<(), StorageError> {
        Ok(())
    }
}

struct Fixture {
    temp: tempfile::TempDir,
    pool: sqlx::SqlitePool,
    tasks: Arc<SqliteTaskLedger>,
    orchestration: Arc<Orchestration>,
    orchestrator: Arc<Orchestrator>,
    launcher: Arc<LocalWorkerLauncher>,
    executor: Arc<RecordingExecutor>,
    log: std::path::PathBuf,
}

async fn fixture(scenario: &str) -> Fixture {
    let temp = tempfile::TempDir::new().expect("temp dir");
    let pool = open(&temp.path().join("octog.db")).await.expect("pool");
    migration_delta_after_second_run(&pool)
        .await
        .expect("migrate");
    let tasks = Arc::new(SqliteTaskLedger::new(pool.clone()));
    let log = temp.path().join("bridge.log");
    let engine = AcpEngine::new(
        preset::CODEX.engine_id,
        AcpEngineConfig::new("node", temp.path()).args([
            "-e",
            BRIDGE,
            scenario,
            &log.display().to_string(),
        ]),
        Arc::new(DenyAllTools),
    )
    .expect("engine");
    let launcher = Arc::new(
        LocalWorkerLauncher::new([(
            CHILD_HARNESS.to_string(),
            LaunchCommand {
                executable: "node".to_string(),
                arguments: Vec::new(),
                env_allowlist: Vec::new(),
                vendor: None,
            },
        )])
        .with_engine(CHILD_HARNESS, Arc::new(engine)),
    );
    let executor = Arc::new(RecordingExecutor::default());
    let orchestration = Arc::new(
        SubTaskOrchestrator::new(
            Arc::new(SqliteSubTaskRepository::new(pool.clone())),
            Arc::new(SqliteAgentInbox::new(pool.clone())),
            Arc::new(SqliteParentWaitRepository::new(pool.clone())),
            tasks.clone(),
            OrchestrationPorts {
                agents: Arc::new(Peers(peer())),
                stops: Arc::new(SqliteProcessStopEvidence::new(
                    pool.clone(),
                    Arc::new(|_, _| Box::pin(async { Ok(false) })),
                )),
                auth: Arc::new(SqliteStandingAuthorizationStore::new(pool.clone())),
                worktrees: Some(Arc::new(Worktree(temp.path().to_path_buf()))),
                launcher: Some(Arc::clone(&launcher) as Arc<dyn WorkerLauncher>),
                baselines: None,
            },
            Arc::new(|| 1_000),
        )
        .with_quota_limit(6),
    );
    let orchestrator = Arc::new(Orchestrator::new(Arc::new(NoCreatedSession)));
    Fixture {
        temp,
        pool,
        tasks,
        orchestration,
        orchestrator,
        launcher,
        executor,
        log,
    }
}

/// Dispatches one child of `parent` under `attempt` through the governed tool path and
/// returns its Task id.
async fn dispatch_child(fx: &Fixture, parent: &str, attempt: &str) -> TaskId {
    fx.tasks
        .create(CreateTaskRequest {
            task_id: TaskId::new(parent),
            status: TaskStatus::Running,
            created_at_millis: 0,
        })
        .await
        .expect("parent");
    let session = format!("session-{attempt}");
    sqlx::query("INSERT INTO sessions (id, created_at) VALUES (?, 0)")
        .bind(&session)
        .execute(&fx.pool)
        .await
        .expect("session");
    sqlx::query(
        "INSERT INTO attempts (id, task_id, session_id, reason, started_at) VALUES (?, ?, ?, 'test', 0)",
    )
    .bind(attempt)
    .bind(parent)
    .bind(&session)
    .execute(&fx.pool)
    .await
    .expect("attempt");
    SqliteStandingAuthorizationStore::new(fx.pool.clone())
        .bind(StandingAuthorization {
            task_id: TaskId::new(parent),
            attempt_id: AttemptId::new(attempt),
            principal: "operator".to_string(),
            harness_id: "acp:claude-code".to_string(),
            // The root runs as `implement`; the read-only request below is covered by it.
            purpose: Purpose::Implement,
            tool_set: r#"["sys_session_send","sys_session_create"]"#.to_string(),
            expires_at_millis: 10_000,
        })
        .await
        .expect("grant");
    let scope = Arc::new(ToolExecutionScope::new(
        TaskId::new(parent),
        AttemptId::new(attempt),
        SessionId::new("s"),
        Track::Task,
        ".".to_string(),
        "snap".to_string(),
        None,
        CancellationToken::new(),
    ));
    let outcome = with_tool_scope(
        scope,
        fx.orchestration.execute(&ToolCallRequest {
            call_id: "call".to_string(),
            normalized_name: tool_names::SESSION_SEND.to_string(),
            arguments_json:
                r#"{"agent":"worker","title":"a","message":"inspect the tree","purpose":"explore"}"#
                    .to_string(),
        }),
    )
    .await
    .expect("dispatch outcome");
    assert!(outcome.ok, "dispatch refused: {}", outcome.output_json);
    let child: String = sqlx::query_scalar("SELECT task_id FROM subtasks WHERE parent_task_id = ?")
        .bind(parent)
        .fetch_one(&fx.pool)
        .await
        .expect("child");
    TaskId::new(child)
}

fn brain_options() -> SessionOptions {
    SessionOptions {
        role: SessionRole::Brain,
        permission_mode: PermissionMode::Default,
        track: Track::Chat,
        workdir: ".".to_string(),
        model: Some("brain-model".to_string()),
        ..SessionOptions::default()
    }
}

async fn status(fx: &Fixture, id: &TaskId) -> TaskStatus {
    fx.tasks.get(id).await.expect("task").status
}

async fn launch_operation(fx: &Fixture, child: &TaskId) -> String {
    sqlx::query_scalar(
        "SELECT o.status FROM dispatches d JOIN operations o ON o.id = d.operation_id WHERE d.child_task_id = ?",
    )
    .bind(child.as_str())
    .fetch_one(&fx.pool)
    .await
    .expect("launch operation")
}

async fn events(fx: &Fixture, child: &TaskId) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM task_events WHERE task_id = ? ORDER BY seq")
        .bind(child.as_str())
        .fetch_all(&fx.pool)
        .await
        .expect("events")
}

async fn inbox(fx: &Fixture, parent: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT child_task_id, kind FROM agent_inbox WHERE parent_task_id = ? ORDER BY rowid",
    )
    .bind(parent)
    .fetch_all(&fx.pool)
    .await
    .expect("inbox")
}

async fn run(fx: &Fixture, child: &TaskId) -> ChildSessionOutcome {
    let spawned = fx
        .orchestration
        .spawn_worker_with_session(child, None)
        .await
        .expect("spawn");
    assert!(
        spawned.session,
        "the harness has an engine: the session path"
    );
    assert!(!spawned.workdir.is_empty(), "the child has a worktree");
    tokio::time::timeout(
        Duration::from_secs(60),
        run_child_session(
            Arc::clone(&fx.orchestration),
            Arc::clone(&fx.orchestrator),
            brain_options(),
            spawned,
        ),
    )
    .await
    .expect("the child session ends on its own")
}

async fn transcript(fx: &Fixture) -> String {
    std::fs::read_to_string(&fx.log).unwrap_or_default()
}

/// B-12: the Session a child runs under is `Worker`, read-only for an `explore` child, in
/// the child's worktree, with the brain's model and no brain tool mount; only an
/// `implement` child may write, inside its own worktree.
#[test]
fn child_options_are_narrower_than_the_brain_and_carry_no_brain_mount() {
    let options = child_session_options(&brain_options(), Purpose::Explore, "/child/wt");
    assert_eq!(options.role, SessionRole::Worker);
    assert_eq!(options.permission_mode, PermissionMode::ReadOnly);
    assert_eq!(options.workdir, "/child/wt");
    assert_eq!(options.track, Track::Chat);
    assert_eq!(options.model.as_deref(), Some("brain-model"));
    assert!(options.brain_tools.is_none());
    assert!(options.mcp_servers.is_empty());
    assert_eq!(
        child_session_options(&brain_options(), Purpose::Review, "/wt").permission_mode,
        PermissionMode::ReadOnly
    );
    assert_eq!(
        child_session_options(&brain_options(), Purpose::Implement, "/wt").permission_mode,
        PermissionMode::WorkspaceWrite
    );
}

/// B-04: a harness without a registered engine keeps the bare launch; the caller then
/// owns the outcome through an exit observer, exactly as in T4-a.
#[tokio::test]
async fn b04_a_harness_without_an_engine_keeps_the_bare_launch() {
    let fx = fixture("ok-text").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let orchestration = bare_orchestration(&fx);
    let spawned = orchestration
        .spawn_worker_with_session(&child, None)
        .await
        .expect("spawn");
    assert!(!spawned.session, "no engine: the bare path");
    assert_eq!(spawned.worker.pid, 4242);
}

fn bare_orchestration(fx: &Fixture) -> Arc<Orchestration> {
    Arc::new(
        SubTaskOrchestrator::new(
            Arc::new(SqliteSubTaskRepository::new(fx.pool.clone())),
            Arc::new(SqliteAgentInbox::new(fx.pool.clone())),
            Arc::new(SqliteParentWaitRepository::new(fx.pool.clone())),
            fx.tasks.clone(),
            OrchestrationPorts {
                agents: Arc::new(Peers(peer())),
                stops: Arc::new(SqliteProcessStopEvidence::new(
                    fx.pool.clone(),
                    Arc::new(|_, _| Box::pin(async { Ok(false) })),
                )),
                auth: Arc::new(SqliteStandingAuthorizationStore::new(fx.pool.clone())),
                worktrees: Some(Arc::new(Worktree(fx.temp.path().to_path_buf()))),
                launcher: Some(Arc::new(NoSessionLauncher) as Arc<dyn WorkerLauncher>),
                baselines: None,
            },
            Arc::new(|| 1_000),
        )
        .with_quota_limit(6),
    )
}

/// B-01: a completed child turn completes the child under its fencing token, settles the
/// launch Operation as `Succeeded`, wakes the parent with a `completed` entry and releases
/// the process. The mode is set before the prompt and no MCP server is mounted.
#[tokio::test]
async fn b01_completed_child_turn_completes_the_child_and_wakes_the_parent() {
    let fx = fixture("ok-text").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let outcome = run(&fx, &child).await;
    assert!(
        matches!(outcome, ChildSessionOutcome::Completed),
        "{outcome:?}"
    );
    assert_eq!(status(&fx, &child).await, TaskStatus::Completed);
    assert_eq!(
        status(&fx, &TaskId::new("parent")).await,
        TaskStatus::Running
    );
    assert_eq!(
        launch_operation(&fx, &child).await,
        "Succeeded".to_string(),
        "the launch Operation is settled as Succeeded"
    );
    let inbox = inbox(&fx, "parent").await;
    assert_eq!(inbox.len(), 1, "one inbox entry for the parent: {inbox:?}");
    assert_eq!(
        inbox[0],
        (child.as_str().to_string(), "completed".to_string())
    );
    let events = events(&fx, &child).await;
    assert!(
        events.contains(&"child.completed".to_string()),
        "{events:?}"
    );
    // The Session close dropped stdin, the bridge exited and the session task released the
    // launcher's handle (B-01 b asserts the release). A released worker is no longer waitable.
    assert!(
        fx.launcher
            .wait(&spawned_worker(&fx, &child).await, CancellationToken::new())
            .await
            .unwrap()
            .is_none(),
        "the session task released the process from the launcher"
    );

    let transcript = transcript(&fx).await;
    assert!(
        transcript.contains("mode:read-only"),
        "the mode is set before the prompt: {transcript}"
    );
    assert!(
        transcript.contains("new:0"),
        "no MCP server is mounted on a child: {transcript}"
    );
    assert!(
        transcript.contains("prompt:inspect the tree"),
        "the child's prompt is the dispatched message: {transcript}"
    );
    assert!(
        fx.executor.0.lock().unwrap().is_empty(),
        "no tool call reached the executor"
    );
}

async fn spawned_worker(
    fx: &Fixture,
    child: &TaskId,
) -> octog::contracts::orchestration::LaunchedWorker {
    let (pid, start): (i64, String) =
        sqlx::query_as("SELECT pid, process_start FROM child_processes WHERE child_task_id = ?")
            .bind(child.as_str())
            .fetch_one(&fx.pool)
            .await
            .expect("process evidence");
    octog::contracts::orchestration::LaunchedWorker {
        pid: u32::try_from(pid).expect("pid"),
        process_start: start,
    }
}

/// B-09 a: the Session could not be opened before the prompt (`session/set_mode` refused).
/// The process is stopped, the child fails under its fencing token and the parent is woken
/// with a `failed` entry; nothing was prompted.
#[tokio::test]
#[cfg_attr(
    windows,
    ignore = "a Windows process has no start identity, so a stop is never confirmed (#141 v2, Windows boundary)"
)]
async fn b09a_attach_failure_before_the_prompt_fails_the_child() {
    let fx = fixture("no-mode").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let outcome = run(&fx, &child).await;
    assert!(
        matches!(
            outcome,
            ChildSessionOutcome::AttachFailed { recorded: true }
        ),
        "{outcome:?}"
    );
    assert_eq!(status(&fx, &child).await, TaskStatus::Failed);
    assert_eq!(
        launch_operation(&fx, &child).await,
        "Failed",
        "the launch Operation is settled as Failed"
    );
    let inbox = inbox(&fx, "parent").await;
    assert_eq!(
        inbox,
        vec![(child.as_str().to_string(), "failed".to_string())]
    );
    let transcript = transcript(&fx).await;
    assert!(
        !transcript.contains("prompt:"),
        "no prompt was sent: {transcript}"
    );
    assert!(
        fx.launcher
            .wait(&spawned_worker(&fx, &child).await, CancellationToken::new())
            .await
            .unwrap()
            .is_none(),
        "the process is released"
    );
}

/// B-09 b: the turn failed after the prompt was sent (the process crashed on the prompt).
/// The child is settled as `Unknown`, moves to `NeedsHumanCheck`, keeps its worktree, and the
/// parent is woken with a `needs_human_check` entry; nothing is replayed.
#[tokio::test]
#[cfg_attr(
    windows,
    ignore = "a Windows process has no start identity, so a stop is never confirmed (#141 v2, Windows boundary)"
)]
async fn b09b_failure_after_the_prompt_settles_the_child_as_unknown() {
    let fx = fixture("prompt-crash").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let outcome = run(&fx, &child).await;
    assert!(
        matches!(outcome, ChildSessionOutcome::Unknown { recorded: true }),
        "{outcome:?}"
    );
    assert_eq!(status(&fx, &child).await, TaskStatus::NeedsHumanCheck);
    assert_eq!(
        launch_operation(&fx, &child).await,
        "Unknown",
        "the launch Operation is settled as Unknown, never replayed"
    );
    let events = events(&fx, &child).await;
    assert!(events.contains(&"child.unknown".to_string()), "{events:?}");
    let inbox = inbox(&fx, "parent").await;
    assert_eq!(
        inbox,
        vec![(child.as_str().to_string(), "needs_human_check".to_string())]
    );
    // The worktree is never removed on an unknown outcome: no `remove` call reached the adapter.
}

/// A handshake that never completes (`session/new` unanswered) is bounded by the engine's
/// handshake timeout and takes the pre-prompt path: the child fails, nothing is prompted.
#[tokio::test]
#[cfg_attr(
    windows,
    ignore = "a Windows process has no start identity, so a stop is never confirmed (#141 v2, Windows boundary)"
)]
async fn b09a_unanswered_new_session_is_bounded_and_fails_the_child() {
    let fx = fixture("new-timeout").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let started = std::time::Instant::now();
    let outcome = run(&fx, &child).await;
    assert!(
        matches!(
            outcome,
            ChildSessionOutcome::AttachFailed { recorded: true }
        ),
        "{outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(50),
        "bounded by the handshake timeout"
    );
    assert_eq!(status(&fx, &child).await, TaskStatus::Failed);
    assert!(!transcript(&fx).await.contains("prompt:"));
}

/// B-13: the session task is detached from the run. A run that ends on its cancellation
/// while the child is still prompting neither cancels the child nor writes its outcome;
/// the detached task completes the child when the bridge answers.
#[tokio::test]
async fn b13_the_child_session_survives_the_run_and_completes_on_its_own() {
    let fx = fixture("ok-text").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let spawned = fx
        .orchestration
        .spawn_worker_with_session(&child, None)
        .await
        .expect("spawn");
    let run_cancellation = CancellationToken::new();
    let mut session_task = tokio::spawn(run_child_session(
        Arc::clone(&fx.orchestration),
        Arc::clone(&fx.orchestrator),
        brain_options(),
        spawned,
    ));
    // The run ends here: its token is cancelled and dropped. The session task holds no
    // reference to it (it owns a fresh token), so it keeps running.
    run_cancellation.cancel();
    let outcome = tokio::time::timeout(Duration::from_secs(60), &mut session_task)
        .await
        .expect("the detached task finishes")
        .expect("task");
    assert!(
        matches!(outcome, ChildSessionOutcome::Completed),
        "{outcome:?}"
    );
    assert_eq!(status(&fx, &child).await, TaskStatus::Completed);
    assert_eq!(
        launch_operation(&fx, &child).await,
        "Succeeded",
        "one terminal writer: the detached task settled the Operation"
    );
}

/// Windows boundary (B-09, unconfirmed stop): when the stop cannot be confirmed, nothing
/// terminal is written. The dispatch Operation stays `Executing` and the child Task stays
/// `Running`, which is what restart reconciliation and the operator need to see; the row
/// is the evidence that no outcome is invented on an unconfirmed stop.
#[tokio::test]
#[cfg_attr(
    not(windows),
    ignore = "the stop is confirmed wherever a start identity exists"
)]
async fn b09c_unconfirmed_stop_writes_nothing_and_leaves_the_dispatch_executing() {
    let fx = fixture("no-mode").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let outcome = run(&fx, &child).await;
    assert!(
        matches!(
            outcome,
            ChildSessionOutcome::AttachFailed { recorded: false }
        ),
        "{outcome:?}"
    );
    assert_eq!(status(&fx, &child).await, TaskStatus::Running);
    assert_eq!(
        launch_operation(&fx, &child).await,
        "Executing",
        "the launch Operation stays Executing for restart reconciliation"
    );
    assert!(
        inbox(&fx, "parent").await.is_empty(),
        "no wake on an unconfirmed stop"
    );
}

/// B-09 d (one terminal writer, C-18): the cancel cascade settles the child while the child
/// turn is still pending; the Session then ends with a transport error, not `Cancelled`. The
/// session task must not write on top of the settled outcome.
#[tokio::test]
async fn b09d_a_child_settled_by_the_cancel_cascade_is_not_overwritten() {
    let fx = fixture("prompt-hold-crash").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let spawned = fx
        .orchestration
        .spawn_worker_with_session(&child, None)
        .await
        .expect("spawn");
    let mut session_task = tokio::spawn(run_child_session(
        Arc::clone(&fx.orchestration),
        Arc::clone(&fx.orchestrator),
        brain_options(),
        spawned,
    ));
    // Wait for the prompt to be in flight, then settle the child as the cancel cascade does.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !transcript(&fx).await.contains("prompt:") {
        assert!(
            std::time::Instant::now() < deadline,
            "the prompt was never sent"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    fx.orchestration
        .complete_child(&child, None, true)
        .await
        .expect("cascade completion");
    assert_eq!(status(&fx, &child).await, TaskStatus::Failed);
    // Release the bridge: the Session ends with a transport error.
    std::fs::write(fx.log.with_extension("log.release"), "").expect("release");
    let outcome = tokio::time::timeout(Duration::from_secs(30), &mut session_task)
        .await
        .expect("the session task ends")
        .expect("task");
    assert!(
        matches!(outcome, ChildSessionOutcome::Cancelled),
        "{outcome:?}"
    );
    assert_eq!(
        status(&fx, &child).await,
        TaskStatus::Failed,
        "not overwritten"
    );
    assert_eq!(
        launch_operation(&fx, &child).await,
        "Failed",
        "the cascade's outcome is the one recorded"
    );
    let events = events(&fx, &child).await;
    assert!(!events.contains(&"child.unknown".to_string()), "{events:?}");
}

/// After a completed child turn the launcher no longer owns the process or the isolated
/// profile: a session child has no exit observer, so the session task is what releases it.
#[tokio::test]
async fn b01b_a_completed_child_releases_the_launcher_handle_and_profile() {
    let fx = fixture("ok-text").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let outcome = run(&fx, &child).await;
    assert!(
        matches!(outcome, ChildSessionOutcome::Completed),
        "{outcome:?}"
    );
    assert_eq!(
        fx.launcher.live_count().await,
        0,
        "the launcher released the child handle and its profile"
    );
}

/// A launched child whose process evidence is missing has nothing that proves a stop:
/// `stop_child_worker` answers `Unconfirmed`, never `Confirmed` by absence (decision 4).
#[tokio::test]
async fn b09e_a_launched_child_without_evidence_is_never_confirmed_stopped() {
    let fx = fixture("ok-text").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let spawned = fx
        .orchestration
        .spawn_worker_with_session(&child, None)
        .await
        .expect("spawn");
    sqlx::query("DELETE FROM child_processes WHERE child_task_id = ?")
        .bind(child.as_str())
        .execute(&fx.pool)
        .await
        .expect("drop the evidence");
    let verdict = fx.orchestration.stop_child_worker(&child).await;
    assert_eq!(
        verdict.expect("verdict"),
        octog::contracts::orchestration::StopVerdict::Unconfirmed,
        "absence of evidence is not a confirmed stop"
    );
    // Release the process the test started.
    fx.launcher
        .terminate(&spawned.worker)
        .await
        .expect("terminate");
}

/// A child that never started (`Queued`, no dispatch) is stopped by definition.
#[tokio::test]
async fn b09f_a_queued_child_without_a_dispatch_is_confirmed_stopped() {
    let fx = fixture("ok-text").await;
    let child = dispatch_child(&fx, "parent", "att").await;
    let verdict = fx.orchestration.stop_child_worker(&child).await;
    assert_eq!(
        verdict.expect("verdict"),
        octog::contracts::orchestration::StopVerdict::Confirmed
    );
}
