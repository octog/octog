// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! D-T12 (octog/octog#186) unit-level rows for the `implement` run path:
//! T12-01, T12-02, T12-04 and T12-09 (folded into the refusal assertions).
//!
//! `SubTaskOrchestrator::session_send` is driven directly (no relay, no loopback,
//! no worker) against the real SQLite orchestration repositories. `implement` is
//! admitted only by the operator grant (T12-01), refused with the purpose named
//! when the grant does not cover it (T12-02), and refused after admission when no
//! worktree allocator is wired (T12-04); every refusal leaves zero child rows,
//! zero quota charge and zero `Executing` rows.

use std::collections::BTreeMap;
use std::sync::Arc;

use octog::adapters::storage::sqlite::orchestration::{
    SqliteAgentInbox, SqliteParentWaitRepository, SqliteProcessStopEvidence,
    SqliteStandingAuthorizationStore, SqliteSubTaskRepository,
};
use octog::adapters::storage::sqlite::{migration_delta_after_second_run, open};
use octog::contracts::agent_spec::{
    AgentSpec, Executor, ExecutorConfig, Guardrails, OsEnv, SPEC_VERSION, Tools,
};
use octog::contracts::errors::StorageError;
use octog::contracts::models::{AttemptId, TaskId, TaskStatus, Track};
use octog::contracts::orchestration::StandingAuthorizationStore;
use octog::contracts::orchestration::{AgentResolver, ChildWorktrees, Purpose, SubTaskRepository};
use octog::contracts::ports::{CreateTaskRequest, TaskRepository, WorktreeSnapshot};
use octog::kernel::policy_scope::ToolExecutionScope;
use octog::kernel::policy_scope::with_tool_scope;
use octog::runtime::orchestration::{
    OperatorGrant, OrchestrationPorts, SendRefusal, SubTaskOrchestrator, ToolExecutionIdentity,
};
use tokio_util::sync::CancellationToken;

type SqliteTaskLedger = octog::adapters::storage::sqlite::ledger::SqliteTaskLedger;
type Orchestrator = SubTaskOrchestrator<
    SqliteSubTaskRepository,
    SqliteAgentInbox,
    SqliteParentWaitRepository,
    SqliteTaskLedger,
>;

fn grant(purpose: Purpose) -> OperatorGrant {
    OperatorGrant {
        principal: "operator".to_string(),
        harness_id: "acp:codex".to_string(),
        purpose,
        tool_set: r#"["sys_session_send","sys_session_create"]"#.to_string(),
        ttl_millis: 3_600_000,
    }
}

struct Peers(BTreeMap<String, AgentSpec>);

impl AgentResolver for Peers {
    fn resolve(&self, agent: &str) -> Option<AgentSpec> {
        self.0.get(agent).cloned()
    }
}

/// The peer declares `implement` in its bundle; the declaration must never widen the
/// grant (AGENTS.md invariant 9, T12-02 red control).
fn implement_peer() -> AgentSpec {
    AgentSpec {
        spec_version: SPEC_VERSION,
        name: "implementer".to_string(),
        description: String::new(),
        spawn: true,
        executor: Executor {
            kind: "acp".to_string(),
            model: None,
            context_window: None,
            config: ExecutorConfig {
                harness: "acp:codex".to_string(),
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

/// Minimal offline worktree allocator: `session_send` only needs one to be wired.
#[derive(Default)]
struct FakeWorktrees;

#[async_trait::async_trait]
impl ChildWorktrees for FakeWorktrees {
    async fn ensure(&self, child: &TaskId, _: Option<&str>) -> Result<String, StorageError> {
        Ok(format!("/worktrees/{}", child.as_str()))
    }

    async fn exists(&self, _: &TaskId) -> Result<bool, StorageError> {
        Ok(true)
    }

    async fn remove(&self, _: &TaskId) -> Result<(), StorageError> {
        Ok(())
    }

    async fn state_of(&self, child: &TaskId) -> Result<WorktreeSnapshot, StorageError> {
        Err(StorageError::NotFound {
            entity: "worktree".to_string(),
            id: child.as_str().to_string(),
        })
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    pool: sqlx::SqlitePool,
    orchestrator: Orchestrator,
}

async fn fixture(grant: Option<&OperatorGrant>, with_worktrees: bool) -> Fixture {
    let temp = tempfile::TempDir::new().expect("temp dir");
    let pool = open(&temp.path().join("octog.db")).await.expect("pool");
    migration_delta_after_second_run(&pool)
        .await
        .expect("migrate");
    let tasks = Arc::new(SqliteTaskLedger::new(pool.clone()));
    let mut orchestrator = SubTaskOrchestrator::new(
        Arc::new(SqliteSubTaskRepository::new(pool.clone())),
        Arc::new(SqliteAgentInbox::new(pool.clone())),
        Arc::new(SqliteParentWaitRepository::new(pool.clone())),
        tasks,
        OrchestrationPorts {
            agents: Arc::new(Peers(BTreeMap::from([(
                "implementer".to_string(),
                implement_peer(),
            )]))),
            stops: Arc::new(SqliteProcessStopEvidence::new(
                pool.clone(),
                Arc::new(|_, _| Box::pin(async { Ok(false) })),
            )),
            auth: Arc::new(SqliteStandingAuthorizationStore::new(pool.clone())),
            worktrees: with_worktrees.then(|| Arc::new(FakeWorktrees) as Arc<dyn ChildWorktrees>),
            launcher: None,
            baselines: None,
        },
        Arc::new(|| 1_000),
    );
    if let Some(grant) = grant {
        orchestrator = orchestrator.with_operator_grant(grant.clone());
    }
    Fixture {
        _temp: temp,
        pool,
        orchestrator,
    }
}

async fn seed_root(fx: &Fixture, id: &str, attempt: &str) {
    let session = format!("session-{attempt}");
    sqlx::query("INSERT INTO sessions (id, created_at) VALUES (?, 0)")
        .bind(&session)
        .execute(&fx.pool)
        .await
        .expect("session");
    let ledger = SqliteTaskLedger::new(fx.pool.clone());
    TaskRepository::create(
        &ledger,
        CreateTaskRequest {
            task_id: TaskId::new(id),
            status: TaskStatus::Running,
            created_at_millis: 0,
        },
    )
    .await
    .expect("root task");
    sqlx::query(
        "INSERT INTO attempts (id, task_id, session_id, reason, started_at)
         VALUES (?, ?, ?, 'test', 0)",
    )
    .bind(attempt)
    .bind(id)
    .bind(&session)
    .execute(&fx.pool)
    .await
    .expect("attempt");
}

fn parent(task: &str, attempt: &str) -> ToolExecutionIdentity {
    ToolExecutionIdentity {
        task_id: TaskId::new(task),
        attempt_id: AttemptId::new(attempt),
        root_task_id: TaskId::new(task),
        snapshot_hash: "snap".to_string(),
    }
}

fn implement_send(title: &str) -> octog::runtime::orchestration::SessionSendRequest {
    octog::runtime::orchestration::SessionSendRequest {
        agent: "implementer".to_string(),
        title: title.to_string(),
        message: "ship it".to_string(),
        purpose: Some("implement".to_string()),
    }
}

async fn scalar(fx: &Fixture, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&fx.pool).await.unwrap()
}

/// Every refusal must leave no child, no quota charge and no `Executing` row
/// (T12-04 / T12-09, AGENTS.md invariant 6).
async fn assert_no_side_effects(fx: &Fixture) {
    assert_eq!(scalar(fx, "SELECT COUNT(*) FROM subtasks").await, 0);
    assert_eq!(
        scalar(fx, "SELECT COALESCE(SUM(used), 0) FROM dispatch_quota").await,
        0
    );
    assert_eq!(
        scalar(
            fx,
            "SELECT COUNT(*) FROM operations WHERE status = 'Executing'"
        )
        .await,
        0
    );
}

fn scope(task: &str, attempt: &str) -> Arc<ToolExecutionScope> {
    Arc::new(ToolExecutionScope::new(
        TaskId::new(task),
        AttemptId::new(attempt),
        octog::contracts::models::SessionId::new("s"),
        Track::Task,
        ".".to_string(),
        "snap".to_string(),
        None,
        CancellationToken::new(),
    ))
}

/// T12-01: an `implement` grant admits an `implement` dispatch exactly like the
/// other purposes: child created, one quota unit charged.
#[tokio::test]
async fn t12_01_implement_is_admitted_under_an_implement_grant() {
    let fx = fixture(Some(&grant(Purpose::Implement)), true).await;
    seed_root(&fx, "root", "att").await;
    let result = fx
        .orchestrator
        .session_send(&parent("root", "att"), implement_send("feature"))
        .await
        .expect("implement is admitted under an implement grant");
    assert!(result.created);
    assert_eq!(result.quota_used, 1);
    let lineage = SqliteSubTaskRepository::new(fx.pool.clone())
        .lineage(&result.child_task_id)
        .await
        .unwrap()
        .expect("child lineage");
    assert_eq!(lineage.purpose, Purpose::Implement);
    assert_eq!(
        scalar(&fx, "SELECT COUNT(*) FROM subtasks").await,
        1,
        "exactly one child Task"
    );
}

/// T12-02: without the operator grant, a bundle that declares `implement` changes
/// nothing; the refusal names the purpose and leaves no side effect (T12-09).
#[tokio::test]
async fn t12_02_implement_without_grant_is_refused_even_if_the_bundle_declares_it() {
    let fx = fixture(None, true).await;
    seed_root(&fx, "root", "att").await;
    let refusal = fx
        .orchestrator
        .session_send(&parent("root", "att"), implement_send("feature"))
        .await
        .expect_err("no grant, no implement dispatch");
    assert!(
        matches!(refusal, SendRefusal::PurposeNotCovered { ref purpose } if purpose == "implement"),
        "the refusal must name `implement`, got {refusal:?}"
    );
    assert_no_side_effects(&fx).await;
    let auth = SqliteStandingAuthorizationStore::new(fx.pool.clone());
    assert_eq!(
        auth.get(&TaskId::new("root"), &AttemptId::new("att"))
            .await
            .unwrap(),
        None,
        "the bundle declaration never binds a grant"
    );
}

/// A read-only grant does not cover `implement` either: the refusal names the purpose.
#[tokio::test]
async fn t12_02b_implement_under_a_read_only_grant_is_refused_naming_the_purpose() {
    let fx = fixture(Some(&grant(Purpose::Explore)), true).await;
    seed_root(&fx, "root", "att").await;
    let refusal = fx
        .orchestrator
        .session_send(&parent("root", "att"), implement_send("feature"))
        .await
        .expect_err("a read-only grant never admits implement");
    assert!(
        matches!(refusal, SendRefusal::PurposeNotCovered { ref purpose } if purpose == "implement"),
        "got {refusal:?}"
    );
    assert_no_side_effects(&fx).await;
}

/// T12-04: the grant admits `implement`, but without a worktree allocator (`octog run`
/// without `--repo`) the dispatch is refused after admission and before any child,
/// quota charge or `Executing` row (T12-09).
#[tokio::test]
async fn t12_04_admitted_implement_without_worktree_allocator_is_refused() {
    let fx = fixture(Some(&grant(Purpose::Implement)), false).await;
    seed_root(&fx, "root", "att").await;
    let refusal = fx
        .orchestrator
        .session_send(&parent("root", "att"), implement_send("feature"))
        .await
        .expect_err("implement needs a worktree allocator");
    assert!(
        matches!(refusal, SendRefusal::ImplementWithoutWorktree),
        "got {refusal:?}"
    );
    assert!(
        refusal.to_string().contains("--repo"),
        "the refusal must tell the operator how to fix it: {refusal}"
    );
    assert_no_side_effects(&fx).await;
}

/// The same refusals through the tool path are PEP denials (denial ledger + `Denied`),
/// never a `Failed` operation, and leave no `Executing` row.
#[tokio::test]
async fn t12_09_refusals_through_the_tool_path_leave_no_executing_row() {
    let fx = fixture(Some(&grant(Purpose::Implement)), false).await;
    seed_root(&fx, "root", "att").await;
    let outcome = with_tool_scope(
        scope("root", "att"),
        octog::contracts::ports::ToolExecutor::execute(
            &fx.orchestrator,
            &octog::contracts::ports::ToolCallRequest {
                call_id: "call".to_string(),
                normalized_name: "sys_session_send".to_string(),
                arguments_json: serde_json::json!({
                    "agent": "implementer",
                    "title": "feature",
                    "message": "ship it",
                    "purpose": "implement",
                })
                .to_string(),
            },
        ),
    )
    .await;
    let error = outcome.expect_err("the tool path refuses the dispatch");
    assert!(
        matches!(
            error,
            octog::contracts::errors::ToolError::Denied { ref reason, .. } if reason.contains("--repo")
        ),
        "got {error:?}"
    );
    assert_no_side_effects(&fx).await;
    assert_eq!(
        scalar(&fx, "SELECT COUNT(*) FROM operations").await,
        0,
        "a denial is never recorded as an operation"
    );
}
