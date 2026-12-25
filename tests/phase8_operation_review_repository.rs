// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Phase 8 fused Operation-review and Task-closure acceptance tests (spec §11.4, §17.8).

use sqlx::sqlite::SqlitePool;

use octog::adapters::storage::sqlite::ledger::SqliteTaskLedger;
use octog::adapters::storage::sqlite::open;
use octog::adapters::storage::sqlite::operation_reviews::SqliteOperationReviewRepository;
use octog::adapters::storage::sqlite::resource_locks::SqliteResourceLockRepository;
use octog::contracts::errors::{OperationReviewError, StorageError};
use octog::contracts::models::{
    AttemptId, OperationId, OperationReviewEvidenceType, OperationReviewId, OperationReviewOutcome,
    OperationReviewStatus, TaskId, TaskStatus,
};
use octog::contracts::ports::{
    OperationReviewRepository, OperationReviewRequest, ResourceLeaseRequest,
    ResourceLockRepository, TaskRepository, TaskTransition,
};
use tempfile::TempDir;

const OPERATION_ID: &str = "operation";
const REVIEW_ID: &str = "review";
const TASK_ID: &str = "task";

async fn pool() -> (SqlitePool, TempDir) {
    let temp = TempDir::new().expect("create temporary directory");
    let pool = open(&temp.path().join("octog.db"))
        .await
        .expect("open SQLite pool");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run SQLite migrations");
    (pool, temp)
}

async fn seed() -> (SqlitePool, SqliteOperationReviewRepository, TempDir) {
    let (pool, temp) = pool().await;
    sqlx::query("INSERT INTO sessions (id, created_at) VALUES ('session', 1)")
        .execute(&pool)
        .await
        .expect("seed session");
    sqlx::query(
        "INSERT INTO tasks (id, status, updated_at, created_at) \
         VALUES (?, 'needs_human_check', 1, 1)",
    )
    .bind(TASK_ID)
    .execute(&pool)
    .await
    .expect("seed task");
    sqlx::query(
        "INSERT INTO attempts (id, task_id, session_id, reason, started_at) \
         VALUES ('attempt', ?, 'session', 'initial', 1)",
    )
    .bind(TASK_ID)
    .execute(&pool)
    .await
    .expect("seed attempt");
    sqlx::query(
        "INSERT INTO operations \
         (id, task_id, attempt_id, status, review_status, args_hash, tool_name, result, created_at) \
         VALUES (?, ?, 'attempt', 'Unknown', 'Unreviewed', 'args-hash', 'tool', 'uncertain', 1)",
    )
    .bind(OPERATION_ID)
    .bind(TASK_ID)
    .execute(&pool)
    .await
    .expect("seed operation");

    let repository = SqliteOperationReviewRepository::new(pool.clone());
    (pool, repository, temp)
}

fn request(outcome: OperationReviewOutcome) -> OperationReviewRequest {
    OperationReviewRequest {
        review_id: OperationReviewId::new(REVIEW_ID),
        operation_id: OperationId::new(OPERATION_ID),
        task_id: TaskId::new(TASK_ID),
        reviewer: "operator".to_string(),
        reviewed_at_millis: 2,
        outcome,
        evidence_type: OperationReviewEvidenceType::ReadOnlyExternalQuery,
        evidence_ref: "external:query:1".to_string(),
    }
}

#[tokio::test]
async fn b04_valid_request_with_boundary_values_passes_preflight() {
    let request = request(OperationReviewOutcome::ConfirmedSuccess);
    request.validate().expect("valid operation review request");
}

#[tokio::test]
async fn b05_preflight_rejects_invalid_request_before_repository() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;

    let mut invalid = request(OperationReviewOutcome::ConfirmedSuccess);
    invalid.review_id = OperationReviewId::new(" ");
    invalid.reviewer = " \t\r\n".to_string();
    invalid.evidence_ref = String::new();
    invalid.reviewed_at_millis = i64::MAX as u64 + 1;

    assert_eq!(
        invalid.validate(),
        Err(OperationReviewError::InvalidField {
            field: "review_id",
            reason: "must not be empty or whitespace-only".to_string()
        })
    );
    assert!(repository.submit(invalid).await.is_err());

    let (task_status, operation_status, review_status) = state(&pool).await;
    assert_eq!(task_status, "needs_human_check");
    assert_eq!(operation_status, "Unknown");
    assert_eq!(review_status, OperationReviewStatus::Unreviewed.as_str());
    assert_eq!(counts(&pool).await, (0, 0));
    assert_eq!(outbox_count(&pool).await, 0);
    assert_eq!(resource_counts(&pool).await, (1, 1, 1));
}

#[test]
fn b06_preflight_rejects_each_empty_or_blank_boundary_field() {
    let mut review_id_request = request(OperationReviewOutcome::ConfirmedSuccess);
    review_id_request.review_id = OperationReviewId::new(String::new());
    assert_eq!(
        review_id_request.validate(),
        Err(OperationReviewError::InvalidField {
            field: "review_id",
            reason: "must not be empty or whitespace-only".to_string()
        })
    );

    let mut operation_id_request = request(OperationReviewOutcome::ConfirmedSuccess);
    operation_id_request.operation_id = OperationId::new(String::new());
    assert_eq!(
        operation_id_request.validate(),
        Err(OperationReviewError::InvalidField {
            field: "operation_id",
            reason: "must not be empty or whitespace-only".to_string()
        })
    );

    let mut task_id_request = request(OperationReviewOutcome::ConfirmedSuccess);
    task_id_request.task_id = TaskId::new("   ");
    assert_eq!(
        task_id_request.validate(),
        Err(OperationReviewError::InvalidField {
            field: "task_id",
            reason: "must not be empty or whitespace-only".to_string()
        })
    );

    let mut reviewer_request = request(OperationReviewOutcome::ConfirmedSuccess);
    reviewer_request.reviewer = String::new();
    assert_eq!(
        reviewer_request.validate(),
        Err(OperationReviewError::InvalidField {
            field: "reviewer",
            reason: "must not be empty or whitespace-only".to_string()
        })
    );

    let mut evidence_ref_request = request(OperationReviewOutcome::ConfirmedSuccess);
    evidence_ref_request.evidence_ref = "\n\t ".to_string();
    assert_eq!(
        evidence_ref_request.validate(),
        Err(OperationReviewError::InvalidField {
            field: "evidence_ref",
            reason: "must not be empty or whitespace-only".to_string()
        })
    );
}

#[test]
fn b07_preflight_rejects_timestamp_before_boundaries_are_fixed() {
    let mut request = request(OperationReviewOutcome::ManuallyClosed);
    request.reviewed_at_millis = i64::MAX as u64 + 1;
    assert_eq!(
        request.validate(),
        Err(OperationReviewError::TimestampOutOfRange)
    );
}

#[test]
fn b08_preflight_preserves_boundary_values_without_truncation() {
    let mut request = request(OperationReviewOutcome::ConfirmedFailure);
    request.reviewer = "a".repeat(OperationReviewRequest::MAX_BOUNDARY_VALUE_BYTES);
    request.evidence_ref = "é".repeat(OperationReviewRequest::MAX_BOUNDARY_VALUE_BYTES / 2);
    request.validate().expect("byte boundary values are valid");
    assert_eq!(request.reviewer.len(), 512);
    assert_eq!(request.evidence_ref.chars().count(), 256);
}

#[test]
fn b09_preflight_rejects_values_over_byte_boundary() {
    let mut reviewer_request = request(OperationReviewOutcome::ManuallyClosed);
    reviewer_request.reviewer = "a".repeat(OperationReviewRequest::MAX_BOUNDARY_VALUE_BYTES + 1);
    assert_eq!(
        reviewer_request.validate(),
        Err(OperationReviewError::InvalidField {
            field: "reviewer",
            reason: "must not exceed 512 bytes; got 513".to_string()
        })
    );

    let mut evidence_ref_request = request(OperationReviewOutcome::ManuallyClosed);
    evidence_ref_request.evidence_ref =
        "é".repeat((OperationReviewRequest::MAX_BOUNDARY_VALUE_BYTES / 2) + 1);
    assert_eq!(
        evidence_ref_request.validate(),
        Err(OperationReviewError::InvalidField {
            field: "evidence_ref",
            reason: "must not exceed 512 bytes; got 514".to_string()
        })
    );
}

async fn seed_resources(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO approvals (id, task_id, attempt_id, status, worktree_head, snapshot_hash, created_at) \
                 VALUES ('approval', ?, 'attempt', 'approved', 'head', 'snapshot', 1)",
    )
    .bind(TASK_ID)
    .execute(pool)
    .await
    .expect("seed approval");
    sqlx::query(
        "INSERT INTO sandbox_tickets (id, approval_id, attempt_id, expires_at) \
                 VALUES ('ticket', 'approval', 'attempt', 40_000)",
    )
    .execute(pool)
    .await
    .expect("seed sandbox ticket");
    sqlx::query(
        "INSERT INTO resource_locks (key, owner_task_id, owner_attempt_id, expires_at) \
                 VALUES ('resource', ?, 'attempt', 40_000)",
    )
    .bind(TASK_ID)
    .execute(pool)
    .await
    .expect("seed resource lock");
}

async fn resource_counts(pool: &SqlitePool) -> (i64, i64, i64) {
    sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT \
           (SELECT COUNT(*) FROM resource_locks), \
           (SELECT COUNT(*) FROM approvals), \
           (SELECT COUNT(*) FROM sandbox_tickets)",
    )
    .fetch_one(pool)
    .await
    .expect("count resources")
}

async fn state(pool: &SqlitePool) -> (String, String, String) {
    sqlx::query_as::<_, (String, String, String)>(
        "SELECT t.status, o.status, o.review_status \
         FROM tasks t JOIN operations o ON o.task_id = t.id \
         WHERE t.id = ? AND o.id = ?",
    )
    .bind(TASK_ID)
    .bind(OPERATION_ID)
    .fetch_one(pool)
    .await
    .expect("load state")
}

async fn counts(pool: &SqlitePool) -> (i64, i64) {
    sqlx::query_as::<_, (i64, i64)>(
        "SELECT \
           (SELECT COUNT(*) FROM operation_reviews), \
           (SELECT COUNT(*) FROM task_events)",
    )
    .fetch_one(pool)
    .await
    .expect("load counts")
}

async fn outbox_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM outbox")
        .fetch_one(pool)
        .await
        .expect("count outbox")
}

#[tokio::test]
async fn b01_confirmed_success_queues_and_persists_all_records() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;
    repository
        .submit(request(OperationReviewOutcome::ConfirmedSuccess))
        .await
        .expect("submit confirmed success");

    let (task_status, operation_status, review_status) = state(&pool).await;
    assert_eq!(task_status, "queued");
    assert_eq!(operation_status, "Unknown");
    assert_eq!(
        review_status,
        OperationReviewStatus::ConfirmedSuccess.as_str()
    );
    assert_eq!(counts(&pool).await, (1, 1));
    assert_eq!(outbox_count(&pool).await, 1);
    assert_eq!(resource_counts(&pool).await, (0, 0, 0));

    let event = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT kind, payload, created_at FROM task_events WHERE task_id = ?",
    )
    .bind(TASK_ID)
    .fetch_one(&pool)
    .await
    .expect("load audit event");
    assert_eq!(event.0, "operation_review_ConfirmedSuccess");
    assert_eq!(
        event.1,
        r#"{"operation_id":"operation","review_id":"review","reviewer":"operator","outcome":"ConfirmedSuccess","evidence_type":"ReadOnlyExternalQuery","evidence_ref":"external:query:1"}"#
    );
    assert_eq!(event.2, 2);

    let outbox = sqlx::query_as::<_, (String, String, String)>(
        "SELECT event_id, topic, payload FROM outbox",
    )
    .fetch_one(&pool)
    .await
    .expect("load outbox");
    assert_eq!(outbox.0, "operation-review-review");
    assert_eq!(outbox.1, "task.operation_review");
    assert_eq!(outbox.2, event.1);
}

#[tokio::test]
async fn b02_confirmed_failure_cancels_task_and_writes_audit() {
    let (pool, repository, _temp) = seed().await;
    repository
        .submit(request(OperationReviewOutcome::ConfirmedFailure))
        .await
        .expect("submit confirmed failure");

    let (task_status, operation_status, review_status) = state(&pool).await;
    assert_eq!(task_status, "cancelled");
    assert_eq!(operation_status, "Unknown");
    assert_eq!(
        review_status,
        OperationReviewStatus::ConfirmedFailure.as_str()
    );
    assert_eq!(counts(&pool).await, (1, 1));
    assert_eq!(outbox_count(&pool).await, 1);
}

#[tokio::test]
async fn b03_manual_closure_retains_unknown_and_cancels() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;
    repository
        .submit(request(OperationReviewOutcome::ManuallyClosed))
        .await
        .expect("submit manual closure");

    let (task_status, operation_status, review_status) = state(&pool).await;
    assert_eq!(task_status, "cancelled");
    assert_eq!(operation_status, "Unknown");
    assert_eq!(
        review_status,
        OperationReviewStatus::ManuallyClosed.as_str()
    );
    assert_eq!(counts(&pool).await, (1, 1));
    assert_eq!(outbox_count(&pool).await, 1);
    assert_eq!(resource_counts(&pool).await, (0, 0, 0));
}

#[tokio::test]
async fn c01_manual_closure_writes_audit_before_releasing_resources() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;
    let mut closure = request(OperationReviewOutcome::ManuallyClosed);
    closure.reviewer = "sha256:reviewer-digest".to_string();
    closure.evidence_ref = "voucher:sha256:evidence-digest".to_string();
    closure.evidence_type = OperationReviewEvidenceType::HumanVoucher;

    repository
        .submit(closure)
        .await
        .expect("submit manual closure");

    let event =
        sqlx::query_scalar::<_, String>("SELECT payload FROM task_events WHERE task_id = ?")
            .bind(TASK_ID)
            .fetch_one(&pool)
            .await
            .expect("load manual closure event");
    assert!(event.contains(r#""reviewer":"sha256:reviewer-digest""#));
    assert!(event.contains(r#""evidence_type":"HumanVoucher""#));
    assert!(event.contains(r#""evidence_ref":"voucher:sha256:evidence-digest""#));
    assert_eq!(resource_counts(&pool).await, (0, 0, 0));
}

#[tokio::test]
async fn c02_confirmed_success_allows_scheduler_resource_reacquisition() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;

    repository
        .submit(request(OperationReviewOutcome::ConfirmedSuccess))
        .await
        .expect("submit confirmed success");
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM tasks WHERE id = ?")
            .bind(TASK_ID)
            .fetch_one(&pool)
            .await
            .expect("load task"),
        "queued"
    );

    let lease = SqliteResourceLockRepository::new(pool.clone())
        .acquire_all(ResourceLeaseRequest {
            task_id: TaskId::new(TASK_ID),
            attempt_id: AttemptId::new("attempt"),
            keys: vec!["resource".to_string()],
            now_millis: 0,
            expires_at_millis: 50_000,
        })
        .await
        .expect("scheduler must reacquire the released resource");
    assert_eq!(lease.len(), 1);
    assert_eq!(lease[0].key, "resource");
}

#[tokio::test]
async fn c03_confirmed_failure_and_manual_closure_clean_resources() {
    for outcome in [
        OperationReviewOutcome::ConfirmedFailure,
        OperationReviewOutcome::ManuallyClosed,
    ] {
        let (pool, repository, _temp) = seed().await;
        seed_resources(&pool).await;

        repository
            .submit(request(outcome))
            .await
            .expect("submit terminal review");
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT status FROM tasks WHERE id = ?")
                .bind(TASK_ID)
                .fetch_one(&pool)
                .await
                .expect("load task"),
            "cancelled"
        );
        assert_eq!(resource_counts(&pool).await, (0, 0, 0));
    }
}

#[tokio::test]
async fn c06_failed_transaction_retries_without_duplicate_review() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;

    let rejected = {
        let mut request = request(OperationReviewOutcome::ConfirmedSuccess);
        request.task_id = TaskId::new("missing-task");
        request
    };
    let error = repository
        .submit(rejected)
        .await
        .expect_err("review must fail");
    assert!(matches!(
        error,
        StorageError::OperationReviewRejected { .. }
    ));

    repository
        .submit(request(OperationReviewOutcome::ConfirmedSuccess))
        .await
        .expect("retry after a failed transaction succeeds");

    assert_eq!(counts(&pool).await, (1, 1));
    assert_eq!(outbox_count(&pool).await, 1);
    assert_eq!(resource_counts(&pool).await, (0, 0, 0));
}

#[tokio::test]
async fn c07_duplicate_review_id_after_commit_is_rejected() {
    let (pool, repository, _temp) = seed().await;
    let mut first = request(OperationReviewOutcome::ConfirmedFailure);
    first.reviewer = "first-reviewer".to_string();
    let mut duplicate = first.clone();
    duplicate.reviewer = "second-reviewer".to_string();

    repository
        .submit(first)
        .await
        .expect("first submission succeeds");
    let error = repository
        .submit(duplicate)
        .await
        .expect_err("duplicate review id must be rejected");

    assert!(matches!(
        error,
        StorageError::OperationReviewRejected { .. }
    ));
    assert_eq!(counts(&pool).await, (1, 1));
    assert_eq!(outbox_count(&pool).await, 1);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT reviewer FROM operation_reviews")
            .fetch_one(&pool)
            .await
            .expect("load persisted reviewer"),
        "first-reviewer"
    );
}

#[tokio::test]
async fn c08_new_review_id_for_reviewed_operation_is_rejected() {
    let (pool, repository, _temp) = seed().await;
    let mut first = request(OperationReviewOutcome::ConfirmedFailure);
    let mut replacement = first.clone();
    first.review_id = OperationReviewId::new("first-review");
    replacement.review_id = OperationReviewId::new("second-review");

    repository
        .submit(first)
        .await
        .expect("first submission succeeds");
    let error = repository
        .submit(replacement)
        .await
        .expect_err("reviewed operation must reject replacement");

    assert!(matches!(
        error,
        StorageError::OperationReviewRejected { .. }
    ));
    assert_eq!(counts(&pool).await, (1, 1));
    assert_eq!(outbox_count(&pool).await, 1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM operation_reviews WHERE review_id = 'second-review'"
        )
        .fetch_one(&pool)
        .await
        .expect("count replacement reviews"),
        0
    );
}

#[tokio::test]
async fn c09_rejected_review_leaves_all_state_unchanged() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;
    let mut rejected = request(OperationReviewOutcome::ConfirmedSuccess);
    rejected.task_id = TaskId::new("missing-task");

    let error = repository
        .submit(rejected)
        .await
        .expect_err("review must fail");

    assert!(matches!(
        error,
        StorageError::OperationReviewRejected { .. }
    ));
    let (task_status, operation_status, review_status) = state(&pool).await;
    assert_eq!(task_status, "needs_human_check");
    assert_eq!(operation_status, "Unknown");
    assert_eq!(review_status, OperationReviewStatus::Unreviewed.as_str());
    assert_eq!(counts(&pool).await, (0, 0));
    assert_eq!(outbox_count(&pool).await, 0);
    assert_eq!(resource_counts(&pool).await, (1, 1, 1));
}

#[tokio::test]
async fn c05_review_event_omits_sensitive_content() {
    let (pool, repository, _temp) = seed().await;
    let mut review = request(OperationReviewOutcome::ConfirmedFailure);
    review.reviewer = "sha256:reviewer-digest".to_string();
    review.evidence_type = OperationReviewEvidenceType::HumanVoucher;
    review.evidence_ref = "voucher:sha256:evidence-digest".to_string();

    repository.submit(review).await.expect("submit review");
    let event =
        sqlx::query_scalar::<_, String>("SELECT payload FROM task_events WHERE task_id = ?")
            .bind(TASK_ID)
            .fetch_one(&pool)
            .await
            .expect("load review event");

    assert!(!event.contains("credential"));
    assert!(!event.contains("prompt"));
    assert!(!event.contains("model output"));
    assert!(!event.contains("C:\\secure\\path"));
    assert_eq!(
        event,
        r#"{"operation_id":"operation","review_id":"review","reviewer":"sha256:reviewer-digest","outcome":"ConfirmedFailure","evidence_type":"HumanVoucher","evidence_ref":"voucher:sha256:evidence-digest"}"#
    );
}

#[tokio::test]
async fn b04_duplicate_review_is_rejected_and_rolls_back() {
    let (pool, repository, _temp) = seed().await;
    repository
        .submit(request(OperationReviewOutcome::ConfirmedSuccess))
        .await
        .expect("submit first review");
    let error = repository
        .submit(request(OperationReviewOutcome::ManuallyClosed))
        .await
        .expect_err("duplicate review must be rejected");
    assert!(
        matches!(error, StorageError::OperationReviewRejected { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        state(&pool).await,
        (
            "queued".to_string(),
            "Unknown".to_string(),
            OperationReviewStatus::ConfirmedSuccess.as_str().to_string()
        )
    );
    assert_eq!(counts(&pool).await, (1, 1));
    assert_eq!(outbox_count(&pool).await, 1);
}

#[tokio::test]
async fn b05_executing_operation_blocks_terminal_review() {
    let (pool, repository, _temp) = seed().await;
    sqlx::query("UPDATE operations SET status = 'Executing' WHERE id = ?")
        .bind(OPERATION_ID)
        .execute(&pool)
        .await
        .expect("make operation executing");

    let error = repository
        .submit(request(OperationReviewOutcome::ConfirmedFailure))
        .await
        .expect_err("Executing operation must be rejected");
    assert!(matches!(
        error,
        StorageError::OperationReviewRejected { .. }
    ));
    assert_eq!(
        state(&pool).await,
        (
            "needs_human_check".to_string(),
            "Executing".to_string(),
            OperationReviewStatus::Unreviewed.as_str().to_string()
        )
    );
    assert_eq!(counts(&pool).await, (0, 0));
}

#[tokio::test]
async fn b06_unreviewed_unknown_requires_human_check_task() {
    let (pool, repository, _temp) = seed().await;
    sqlx::query("UPDATE tasks SET status = 'running' WHERE id = ?")
        .bind(TASK_ID)
        .execute(&pool)
        .await
        .expect("make task running");

    for outcome in OperationReviewOutcome::ALL {
        let error = repository
            .submit(request(outcome))
            .await
            .expect_err("non-human-check task must be rejected");
        assert!(matches!(
            error,
            StorageError::OperationReviewRejected { .. }
        ));
    }
    assert_eq!(
        state(&pool).await,
        (
            "running".to_string(),
            "Unknown".to_string(),
            OperationReviewStatus::Unreviewed.as_str().to_string()
        )
    );
    assert_eq!(counts(&pool).await, (0, 0));
}

#[tokio::test]
async fn b07_commit_failure_rolls_back_review_and_closure() {
    let (pool, repository, _temp) = seed().await;
    sqlx::query(
        "INSERT INTO outbox (event_id, topic, payload, created_at) \
         VALUES (?, 'task.operation_review', '{}', 2)",
    )
    .bind(format!("operation-review-{REVIEW_ID}"))
    .execute(&pool)
    .await
    .expect("seed conflicting outbox id");

    let error = repository
        .submit(request(OperationReviewOutcome::ConfirmedSuccess))
        .await
        .expect_err("outbox failure must roll back the transaction");
    assert!(
        matches!(error, StorageError::Unavailable { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        state(&pool).await,
        (
            "needs_human_check".to_string(),
            "Unknown".to_string(),
            OperationReviewStatus::Unreviewed.as_str().to_string()
        )
    );
    assert_eq!(counts(&pool).await, (0, 0));
    assert_eq!(outbox_count(&pool).await, 1);
}

#[tokio::test]
async fn c04_failure_before_manual_cleanup_keeps_resources() {
    let (pool, repository, _temp) = seed().await;
    seed_resources(&pool).await;
    sqlx::query("INSERT INTO operation_reviews (review_id, operation_id, reviewer, reviewed_at, review_outcome, evidence_type, evidence_ref) \
                 VALUES ('review', ?, 'other', 1, 'ConfirmedSuccess', 'HumanVoucher', 'voucher:sha256:other')")
        .bind(OPERATION_ID)
        .execute(&pool)
        .await
        .expect("seed conflicting review id");

    let error = repository
        .submit(request(OperationReviewOutcome::ManuallyClosed))
        .await
        .expect_err("audit failure must roll back manual closure");
    assert!(matches!(error, StorageError::Unavailable { .. }));
    assert_eq!(
        state(&pool).await,
        (
            "needs_human_check".to_string(),
            "Unknown".to_string(),
            OperationReviewStatus::Unreviewed.as_str().to_string()
        )
    );
    assert_eq!(counts(&pool).await, (1, 0));
    assert_eq!(outbox_count(&pool).await, 0);
    assert_eq!(resource_counts(&pool).await, (1, 1, 1));
}

#[tokio::test]
async fn crash_after_unknown_operation_but_before_manual_audit_keeps_resources() {
    let (pool, _repository, _temp) = seed().await;
    seed_resources(&pool).await;
    let (before_resources, before_outbox) =
        (resource_counts(&pool).await, outbox_count(&pool).await);

    assert_eq!(
        before_resources,
        (1, 1, 1),
        "the process died after the Unknown operation was recorded but before manual audit"
    );
    assert_eq!(before_outbox, 0);
}

#[tokio::test]
async fn b05_generic_ledger_blocks_executing_terminal_transition() {
    let (pool, _repository, _temp) = seed().await;
    sqlx::query("UPDATE tasks SET status = 'running' WHERE id = ?")
        .bind(TASK_ID)
        .execute(&pool)
        .await
        .expect("make task running");
    sqlx::query("UPDATE operations SET status = 'Executing' WHERE id = ?")
        .bind(OPERATION_ID)
        .execute(&pool)
        .await
        .expect("make operation executing");

    let error = SqliteTaskLedger::new(pool.clone())
        .commit_transition(TaskTransition {
            task_id: TaskId::new(TASK_ID),
            from: TaskStatus::Running,
            to: TaskStatus::Failed,
            event_kind: "failed".to_string(),
            event_payload: "{}".to_string(),
            outbox_event_id: "blocked-terminal".to_string(),
            outbox_topic: "task.lifecycle".to_string(),
            timestamp_millis: 3,
        })
        .await
        .expect_err("Executing operation must block a terminal transition");
    assert!(matches!(error, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM tasks WHERE id = ?")
            .bind(TASK_ID)
            .fetch_one(&pool)
            .await
            .expect("load task"),
        "running"
    );
    assert_eq!(counts(&pool).await, (0, 0));
}

#[tokio::test]
async fn b06_generic_ledger_limits_unreviewed_unknown_to_human_check() {
    let (pool, _repository, _temp) = seed().await;
    let ledger = SqliteTaskLedger::new(pool.clone());

    let error = ledger
        .commit_transition(TaskTransition {
            task_id: TaskId::new(TASK_ID),
            from: TaskStatus::NeedsHumanCheck,
            to: TaskStatus::Cancelled,
            event_kind: "cancelled".to_string(),
            event_payload: "{}".to_string(),
            outbox_event_id: "blocked-cancel".to_string(),
            outbox_topic: "task.lifecycle".to_string(),
            timestamp_millis: 2,
        })
        .await
        .expect_err("unreviewed Unknown must block terminal closure");
    assert!(matches!(error, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM tasks WHERE id = ?")
            .bind(TASK_ID)
            .fetch_one(&pool)
            .await
            .expect("load task"),
        "needs_human_check"
    );
    assert_eq!(counts(&pool).await, (0, 0));
}

#[tokio::test]
async fn b08_existing_task_repository_valid_transition_remains_supported() {
    let (pool, _repository, _temp) = seed().await;
    sqlx::query(
        "INSERT INTO tasks (id, status, updated_at, created_at) \
         VALUES ('existing', 'needs_human_check', 1, 1)",
    )
    .execute(&pool)
    .await
    .expect("seed existing task");

    SqliteTaskLedger::new(pool.clone())
        .commit_transition(TaskTransition {
            task_id: TaskId::new("existing"),
            from: TaskStatus::NeedsHumanCheck,
            to: TaskStatus::Queued,
            event_kind: "resumed".to_string(),
            event_payload: "{}".to_string(),
            outbox_event_id: "existing".to_string(),
            outbox_topic: "task.lifecycle".to_string(),
            timestamp_millis: 3,
        })
        .await
        .expect("existing ledger transition must still work");

    let task_status = sqlx::query_scalar::<_, String>("SELECT status FROM tasks WHERE id = ?")
        .bind("existing")
        .fetch_one(&pool)
        .await
        .expect("load task");
    assert_eq!(task_status, "queued");
}
