// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Upgrade coverage for databases that applied the released migrations before the domain rename.

use octog::adapters::storage::sqlite::{migration_delta_after_second_run, open};
use sha2::{Digest, Sha384};

const APPLIED_MIGRATIONS: [(i64, &str, &str); 13] = [
    (1, "initial", include_str!("../migrations/0001_initial.sql")),
    (
        2,
        "ledger bindings",
        include_str!("../migrations/0002_ledger_bindings.sql"),
    ),
    (
        3,
        "attempt ledger",
        include_str!("../migrations/0003_attempt_ledger.sql"),
    ),
    (
        4,
        "memory fts",
        include_str!("../migrations/0004_memory_fts.sql"),
    ),
    (
        5,
        "task created at",
        include_str!("../migrations/0005_task_created_at.sql"),
    ),
    (
        6,
        "operation reviews",
        include_str!("../migrations/0006_operation_reviews.sql"),
    ),
    (
        7,
        "retention orchestration",
        include_str!("../migrations/0007_retention_orchestration.sql"),
    ),
    (
        8,
        "retention audit cursor tokens",
        include_str!("../migrations/0008_retention_audit_cursor_tokens.sql"),
    ),
    (
        9,
        "sandbox ticket binding",
        include_str!("../migrations/0009_sandbox_ticket_binding.sql"),
    ),
    (
        10,
        "signal ingestion",
        include_str!("../migrations/0010_signal_ingestion.sql"),
    ),
    (
        11,
        "notice ledger",
        include_str!("../migrations/0011_notice_ledger.sql"),
    ),
    (
        12,
        "notice ledger audit",
        include_str!("../migrations/0012_notice_ledger_audit.sql"),
    ),
    (
        13,
        "evolution ledger",
        include_str!("../migrations/0013_evolution_ledger.sql"),
    ),
];

#[tokio::test]
async fn released_v13_database_upgrades_without_losing_rows_or_constraints() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let pool = open(&directory.path().join("octog.db"))
        .await
        .expect("open legacy database");
    sqlx::query(
        "CREATE TABLE _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN NOT NULL,
            checksum BLOB NOT NULL,
            execution_time BIGINT NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .expect("migration history table");
    for (version, description, source) in APPLIED_MIGRATIONS {
        sqlx::query(
            "INSERT INTO _sqlx_migrations
                (version, description, success, checksum, execution_time)
             VALUES (?, ?, TRUE, ?, 0)",
        )
        .bind(version)
        .bind(description)
        .bind(Sha384::digest(source.as_bytes()).to_vec())
        .execute(&pool)
        .await
        .expect("released migration history");
    }
    // The released v13 schema also contains the base tables that migration 15 alters.
    for legacy_schema in [
        include_str!("../migrations/0001_initial.sql"),
        include_str!("../migrations/0002_ledger_bindings.sql"),
        include_str!("../migrations/0003_attempt_ledger.sql"),
        include_str!("../migrations/0006_operation_reviews.sql"),
        include_str!("../migrations/0010_signal_ingestion.sql"),
        include_str!("../migrations/0011_notice_ledger.sql"),
        include_str!("../migrations/0013_evolution_ledger.sql"),
    ] {
        sqlx::raw_sql(legacy_schema)
            .execute(&pool)
            .await
            .expect("legacy schema");
    }
    sqlx::query(
        "INSERT INTO external_signals
            (source_id, key, content_digest, headline, observed_at_millis, token_class)
         VALUES ('feed', 'signal', zeroblob(32), 'legacy signal', 10, 'zero')",
    )
    .execute(&pool)
    .await
    .expect("legacy signal");
    sqlx::query(
        "INSERT INTO notice_topics
            (topic_id, source_id, urgency, salience, ignore_count, last_notice_at_millis,
             updated_at_millis)
         VALUES ('topic', 'feed', 'normal', 61, 2, NULL, 20);
         INSERT INTO notice_intents
            (intent_id, topic_id, urgency, dedupe_key, headline, state, reason,
             deliver_after_millis, created_at_millis, updated_at_millis)
         VALUES ('intent', 'topic', 'normal', 'dedupe', 'notice', 'inbox', 'threshold', NULL, 20, 20)",
    )
    .execute(&pool)
    .await
    .expect("legacy notice rows");
    sqlx::query(
        "INSERT INTO evolution_requests
            (request_id, tier, status, target_kind, target_payload, stable_commit,
             authorization_ref, created_at_millis, updated_at_millis)
         VALUES
            ('core', 'L3', 'Requested', 'patch', '{}', NULL, 'approval', 30, 30),
            ('skill', 'L1', 'Requested', 'skill', 'skill', NULL, 'approval', 30, 30),
            ('tool', 'L2', 'Requested', 'tool', 'tool', NULL, 'approval', 30, 30);
         INSERT INTO evolution_audit (id, request_id, event, payload, at_millis)
         VALUES (41, 'skill', 'Created', '{}', 30)",
    )
    .execute(&pool)
    .await
    .expect("legacy evolution rows");
    sqlx::query(
        "INSERT INTO resource_locks (key, owner_task_id, expires_at)
         VALUES ('shared', 'legacy-a', 999999), ('shared', 'legacy-b', 999999)",
    )
    .execute(&pool)
    .await
    .expect("ambiguous legacy lock owners");

    assert_eq!(
        migration_delta_after_second_run(&pool)
            .await
            .expect("upgrade released database"),
        0
    );

    let signal: (String, String, i64) =
        sqlx::query_as("SELECT headline, cost_class, length(content_digest) FROM external_signals")
            .fetch_one(&pool)
            .await
            .expect("upgraded signal");
    assert_eq!(
        signal,
        ("legacy signal".to_string(), "free".to_string(), 32)
    );
    let notice: (i64, i64, String) = sqlx::query_as(
        "SELECT priority_score, dismiss_count,
            (SELECT urgency FROM notice_intents WHERE topic_id = notice_topics.topic_id)
         FROM notice_topics",
    )
    .fetch_one(&pool)
    .await
    .expect("upgraded notice");
    assert_eq!(notice, (61, 2, "normal".to_string()));
    let tiers: Vec<(String, String)> =
        sqlx::query_as("SELECT request_id, tier FROM evolution_requests ORDER BY request_id")
            .fetch_all(&pool)
            .await
            .expect("upgraded tiers");
    assert_eq!(
        tiers,
        [
            ("core".to_string(), "Core".to_string()),
            ("skill".to_string(), "Skill".to_string()),
            ("tool".to_string(), "Tool".to_string()),
        ]
    );
    let audit: (i64, String) =
        sqlx::query_as("SELECT id, request_id FROM evolution_audit WHERE id = 41")
            .fetch_one(&pool)
            .await
            .expect("preserved audit row");
    assert_eq!(audit, (41, "skill".to_string()));
    let legacy_locks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM resource_locks")
        .fetch_one(&pool)
        .await
        .expect("legacy locks are invalidated");
    assert_eq!(legacy_locks, 0);
    sqlx::query(
        "INSERT INTO resource_locks (key, owner_task_id, owner_attempt_id, expires_at)
         VALUES ('shared', 'task', 'attempt-a', 999999)",
    )
    .execute(&pool)
    .await
    .expect("first Attempt owner");
    sqlx::query(
        "INSERT INTO resource_locks (key, owner_task_id, owner_attempt_id, expires_at)
         VALUES ('shared', 'task', 'attempt-b', 999999)",
    )
    .execute(&pool)
    .await
    .expect_err("one resource has only one owner row");
    let foreign_key_violations = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&pool)
        .await
        .expect("foreign key check");
    assert!(foreign_key_violations.is_empty());

    sqlx::query(
        "INSERT INTO evolution_audit (request_id, event, payload, at_millis)
         VALUES ('skill', 'PostUpgrade', '{}', 40)",
    )
    .execute(&pool)
    .await
    .expect("audit sequence survives the rebuild");
    let next_audit_id: i64 = sqlx::query_scalar("SELECT MAX(id) FROM evolution_audit")
        .fetch_one(&pool)
        .await
        .expect("next audit id");
    assert_eq!(next_audit_id, 42);
    let append_only_error = sqlx::query("UPDATE evolution_audit SET payload = '{}' WHERE id = 41")
        .execute(&pool)
        .await
        .expect_err("audit trigger survives the rebuild");
    assert!(append_only_error.to_string().contains("append-only"));
    sqlx::query(
        "INSERT INTO external_signals
            (source_id, key, content_digest, headline, observed_at_millis, cost_class)
         VALUES ('feed', 'invalid', zeroblob(32), 'invalid', 40, 'zero')",
    )
    .execute(&pool)
    .await
    .expect_err("legacy signal cost is rejected");
    sqlx::query(
        "INSERT INTO evolution_requests
            (request_id, tier, status, target_kind, target_payload, authorization_ref,
             created_at_millis, updated_at_millis)
         VALUES ('legacy', 'L1', 'Requested', 'skill', 'skill', 'approval', 40, 40)",
    )
    .execute(&pool)
    .await
    .expect_err("legacy tier is rejected");
}
