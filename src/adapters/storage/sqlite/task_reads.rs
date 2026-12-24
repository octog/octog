// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Read paths for the persistent service. The public ordered task list stays unchanged.

use super::ledger::{SqliteTaskLedger, map_row, task_record};
use crate::contracts::errors::StorageError;
use crate::contracts::models::TaskStatus;
use crate::contracts::monitoring::TaskStatusSummary;
use crate::contracts::ports::TaskRecord;

impl SqliteTaskLedger {
    /// Exercise all task columns without loading the history on each readiness request.
    pub(crate) async fn probe(&self) -> Result<(), StorageError> {
        sqlx::query_as::<_, (String, String, i64, i64)>(
            "SELECT id, status, created_at, updated_at FROM tasks LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_row)?
        .map(task_record)
        .transpose()?;
        Ok(())
    }

    /// Fetch at most one group per status plus one to detect unexpected states.
    pub(crate) async fn task_summary(&self) -> Result<TaskStatusSummary, StorageError> {
        let groups = sqlx::query_as::<_, (String, i64, i64, bool, Option<String>)>(include_str!(
            "task_summary.sql"
        ))
        .bind(TaskStatus::ALL.len() as i64 + 1)
        .fetch_all(&self.pool)
        .await
        .map_err(map_row)?;
        let mut summary = TaskStatusSummary::empty();
        for (status, count, latest, valid, id) in groups {
            let entry = summary
                .counts
                .iter_mut()
                .find(|entry| entry.status.as_str() == status)
                .filter(|_| valid)
                .ok_or_else(|| StorageError::Corrupt {
                    reason: "invalid task in monitoring summary".to_string(),
                })?;
            entry.count = count as u64;
            match entry.status {
                TaskStatus::Running => summary.current_task_id = id,
                TaskStatus::Failed => {
                    summary.recent_failed_task_id = id;
                    summary.recent_failed_at_millis = Some(latest as u64);
                }
                _ => {}
            }
        }
        Ok(summary)
    }

    /// Release the read connection before the watchdog starts any write transaction.
    pub(crate) async fn stale_page(
        &self,
        cutoff: u64,
        after: Option<&TaskRecord>,
        limit: usize,
    ) -> Result<Vec<TaskRecord>, StorageError> {
        let rows = sqlx::query_as::<_, (String, String, i64, i64)>(include_str!("stale_page.sql"))
            .bind(after.map_or(i64::MIN, |task| task.updated_at_millis as i64))
            .bind(after.map_or(i64::MIN, |task| task.created_at_millis as i64))
            .bind(after.map_or("", |task| task.task_id.as_str()))
            .bind(i64::try_from(cutoff).unwrap_or(i64::MAX))
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(map_row)?;
        rows.into_iter().map(task_record).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::storage::sqlite::{migration_delta_after_second_run, open};

    async fn fixture() -> (tempfile::TempDir, SqliteTaskLedger) {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("octog.db")).await.unwrap();
        assert_eq!(migration_delta_after_second_run(&pool).await.unwrap(), 0);
        (dir, SqliteTaskLedger::new(pool))
    }

    #[tokio::test]
    async fn task_summary_uses_covering_indexes_without_sorting_history() {
        let (_dir, ledger) = fixture().await;
        let plan = sqlx::query_as::<_, (i64, i64, i64, String)>(concat!(
            "EXPLAIN QUERY PLAN ",
            include_str!("task_summary.sql")
        ))
        .bind(10_i64)
        .fetch_all(&ledger.pool)
        .await
        .unwrap();
        for index in ["idx_tasks_status_time", "idx_tasks_running_creation"] {
            assert!(plan.iter().any(|row| row.3.contains(index)), "{plan:?}");
        }
        assert!(
            plan.iter().all(|row| !row.3.contains("TEMP B-TREE")),
            "{plan:?}"
        );
    }

    #[tokio::test]
    async fn range_query_is_indexed_inclusive_and_bounded() {
        let (_dir, ledger) = fixture().await;
        let plan = sqlx::query_as::<_, (i64, i64, i64, String)>(concat!(
            "EXPLAIN QUERY PLAN ",
            include_str!("stale_page.sql")
        ))
        .bind(0_i64)
        .bind(0_i64)
        .bind("")
        .bind(42_i64)
        .bind(1_i64)
        .fetch_all(&ledger.pool)
        .await
        .unwrap();
        assert!(
            plan.iter().any(|row| row.3.contains("SEARCH tasks")
                && row.3.contains("idx_tasks_status_time")
                && row.3.contains("updated_at")),
            "{plan:?}"
        );
        assert!(
            plan.iter().all(|row| !row.3.contains("TEMP B-TREE")),
            "{plan:?}"
        );
        sqlx::query(
            "INSERT INTO tasks(id, status, created_at, updated_at) VALUES
            ('a','running',1,42), ('b','running',1,42), ('c','running',1,43), ('d','queued',1,1)",
        )
        .execute(&ledger.pool)
        .await
        .unwrap();
        let first = ledger.stale_page(42, None, 1).await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].task_id.as_str(), "a");
        let next = ledger.stale_page(42, first.last(), 2).await.unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].task_id.as_str(), "b");
        assert!(ledger.stale_page(41, None, 1).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn aggregate_detects_corruption_outside_the_selected_ids() {
        let (_dir, ledger) = fixture().await;
        sqlx::query(
            "INSERT INTO tasks(id, status, updated_at) VALUES ('a','created',1),('b','created',1)",
        )
        .execute(&ledger.pool)
        .await
        .unwrap();
        for sql in [
            "UPDATE tasks SET status='invalid' WHERE id='b'",
            "UPDATE tasks SET status='created', created_at=-1 WHERE id='b'",
            "UPDATE tasks SET created_at=1, updated_at=-1 WHERE id='b'",
            "UPDATE tasks SET updated_at=1, id=printf('%0256d',1) WHERE id='b'",
        ] {
            sqlx::query(sql).execute(&ledger.pool).await.unwrap();
            assert!(matches!(
                ledger.task_summary().await,
                Err(StorageError::Corrupt { .. })
            ));
        }
    }
}
