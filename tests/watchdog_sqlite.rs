// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! SQLite watchdog eligibility, page progress and atomic timeout writes.

use octog::adapters::storage::sqlite::{ledger::SqliteTaskLedger, open};
use octog::bootstrap::{Composition, Config, build_persistent};
use octog::contracts::models::{TaskId, TaskStatus};
use octog::contracts::ports::{
    CommittedTaskTransition, TaskRepository, TaskTransition, TaskTransitionOutcome,
    WatchdogRepository,
};
use octog::runtime::watchdog::{TaskTimeoutSink, TaskWatchdog};
use sqlx::SqlitePool;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

async fn fixture() -> (TempDir, Composition, SqlitePool) {
    let dir = TempDir::new().unwrap();
    let (composition, _publisher) = build_persistent(&Config::new(dir.path())).await.unwrap();
    let pool = open(&dir.path().join("octog.db")).await.unwrap();
    (dir, composition, pool)
}

async fn exec(pool: &SqlitePool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

async fn number(pool: &SqlitePool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn seed_page(pool: &SqlitePool) {
    exec(
        pool,
        "WITH RECURSIVE seq(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM seq WHERE i<128)
       INSERT INTO tasks(id,status,created_at,updated_at)
       SELECT printf('t%03d',i),'running',1,1 FROM seq",
    )
    .await;
}

async fn protect_rows(pool: &SqlitePool, blocked: i64) {
    exec(pool, "INSERT INTO sessions(id,created_at) VALUES ('s',1)").await;
    sqlx::query(
        "INSERT INTO attempts(id,task_id,session_id,reason,started_at)
         SELECT id,id,'s','initial',1 FROM tasks ORDER BY id LIMIT ?",
    )
    .bind(blocked)
    .execute(pool)
    .await
    .unwrap();
    exec(
        pool,
        "INSERT INTO operations(id,task_id,attempt_id,status,args_hash,tool_name,created_at)
         SELECT id,task_id,id,CASE WHEN id='t000' THEN 'Executing' ELSE 'Unknown' END,
                'args','tool',1 FROM attempts",
    )
    .await;
}

#[tokio::test]
async fn timeout_guards_are_distinct_from_stale_observations() {
    let (_dir, _composition, pool) = fixture().await;
    seed_page(&pool).await;
    protect_rows(&pool, 2).await;
    let ledger = SqliteTaskLedger::new(pool.clone());
    let transition = |id: &str| TaskTransition {
        task_id: TaskId::new(id),
        from: TaskStatus::Running,
        to: TaskStatus::Failed,
        event_kind: "task.timeout".into(),
        event_payload: "{}".into(),
        outbox_event_id: format!("task-timeout-{id}"),
        outbox_topic: "task.lifecycle".into(),
        timestamp_millis: 3,
    };
    use TaskTransitionOutcome::{BlockedByExecuting, BlockedByUnreviewedUnknown, Committed, Stale};
    for (id, observed, cutoff, expected) in [
        ("missing", 1, 2, Stale),
        ("t000", 2, 2, Stale),
        ("t000", 1, 0, Stale),
        ("t000", 1, 1, BlockedByExecuting),
        ("t001", 1, 1, BlockedByUnreviewedUnknown),
    ] {
        assert_eq!(
            ledger
                .try_timeout(transition(id), observed, cutoff)
                .await
                .unwrap(),
            expected,
            "task {id}, observation {observed}, cutoff {cutoff}"
        );
    }
    let mut invalid = transition("t002");
    invalid.to = TaskStatus::Completed;
    assert!(matches!(
        ledger.try_timeout(invalid, 1, 2).await,
        Err(octog::contracts::errors::StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(number(&pool, "SELECT COUNT(*) FROM task_events").await, 0);
    assert_eq!(number(&pool, "SELECT COUNT(*) FROM outbox").await, 0);
    assert_eq!(
        ledger.try_timeout(transition("t002"), 1, 1).await.unwrap(),
        Committed(CommittedTaskTransition { event_seq: 1 })
    );
    assert_eq!(
        ledger.try_timeout(transition("t002"), 3, 3).await.unwrap(),
        Stale
    );
}

#[tokio::test]
async fn protected_rows_do_not_block_later_pages_or_publish_events() {
    for blocked in [0_i64, 1, 128] {
        let (_dir, composition, pool) = fixture().await;
        seed_page(&pool).await;
        protect_rows(&pool, blocked).await;
        let watchdog = composition.watchdog().unwrap();
        let expired = watchdog.scan().await.unwrap();
        assert_eq!(expired.len() as i64, 129 - blocked);
        assert_eq!(expired.last().unwrap().task_id.as_str(), "t128");
        assert!(watchdog.scan().await.unwrap().is_empty());
        assert_eq!(
            number(&pool, "SELECT COUNT(*) FROM tasks WHERE status='running'").await,
            blocked
        );
        assert_eq!(
            number(
                &pool,
                "SELECT COUNT(*) FROM tasks JOIN attempts ON tasks.id=attempts.task_id
                 WHERE status='running'"
            )
            .await,
            blocked
        );
        assert_eq!(
            number(
                &pool,
                "SELECT COUNT(*) FROM task_events WHERE kind='task.timeout'"
            )
            .await,
            129 - blocked
        );
        assert_eq!(
            number(
                &pool,
                "SELECT COUNT(*) FROM outbox WHERE topic='task.lifecycle'"
            )
            .await,
            129 - blocked
        );
    }
}

#[tokio::test]
async fn timeout_outbox_conflict_is_not_a_skippable_row() {
    let (_dir, composition, pool) = fixture().await;
    seed_page(&pool).await;
    exec(
        &pool,
        "INSERT INTO outbox(event_id,topic,payload,created_at)
        VALUES ('task-timeout-t000','task.lifecycle','{}',1)",
    )
    .await;
    assert!(matches!(
        composition.watchdog().unwrap().scan().await,
        Err(octog::contracts::errors::StorageError::Conflict { .. })
    ));
    assert_eq!(
        number(&pool, "SELECT COUNT(*) FROM tasks WHERE status='running'").await,
        129
    );
    assert_eq!(number(&pool, "SELECT COUNT(*) FROM task_events").await, 0);
}

// Deterministically interleave committed state transitions after A times out and
// before the watchdog reaches B. Uses the public reader and SQLite write path.
struct RequeueAfterFirst(SqliteTaskLedger);
impl TaskTimeoutSink for RequeueAfterFirst {
    fn timed_out(&self, id: &str) {
        if id != "a" {
            return;
        }
        let ledger = self.0.clone();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    use TaskStatus::{Queued, Running, WaitingApproval};
                    for (from, to) in [
                        (Running, WaitingApproval),
                        (WaitingApproval, Queued),
                        (Queued, Running),
                    ] {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as u64;
                        ledger
                            .commit_transition(TaskTransition {
                                task_id: TaskId::new("b"),
                                from,
                                to,
                                event_kind: format!("test.{}", to.as_str()),
                                event_payload: "{}".into(),
                                outbox_event_id: format!("b-{}", to.as_str()),
                                outbox_topic: "task.lifecycle".into(),
                                timestamp_millis: now,
                            })
                            .await
                            .unwrap();
                    }
                    let fresh = ledger.get(&TaskId::new("b")).await.unwrap();
                    assert_eq!(fresh.status, Running);
                    assert!(fresh.updated_at_millis > 1);
                });
        })
        .join()
        .unwrap();
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_task_must_not_time_out_from_an_old_read() {
    let (_dir, _c, pool) = fixture().await;
    exec(
        &pool,
        "INSERT INTO tasks(id,status,created_at,updated_at)
        VALUES ('a','running',1,1),('b','running',1,1)",
    )
    .await;
    let ledger = SqliteTaskLedger::new(pool.clone());
    let watcher = TaskWatchdog::new(
        Arc::new(ledger.clone()),
        Duration::from_secs(5),
        Duration::from_secs(300),
    )
    .with_timeout_sink(Arc::new(RequeueAfterFirst(ledger.clone())));
    let expired = watcher.scan().await.unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].task_id.as_str(), "a");
    let b = ledger.get(&TaskId::new("b")).await.unwrap();
    assert_eq!(b.status, TaskStatus::Running);
    assert_eq!(
        number(
            &pool,
            "SELECT COUNT(*) FROM task_events WHERE task_id='b' AND kind='task.timeout'"
        )
        .await,
        0
    );
    assert_eq!(
        number(
            &pool,
            "SELECT COUNT(*) FROM outbox WHERE event_id='task-timeout-b'"
        )
        .await,
        0
    );
}
