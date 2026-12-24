// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! SQLite resource-lock adapter (spec section 9).

use async_trait::async_trait;
use sqlx::SqlitePool;

use crate::adapters::storage::sqlite::{begin_immediate, busy_as_conflict};
use crate::contracts::errors::{LockError, StorageError};
use crate::contracts::models::{TaskId, TaskStatus};
use crate::contracts::ports::{
    ResourceLease, ResourceLeaseRequest, ResourceLeaseStatus, ResourceLockRepository,
};

/// Acquires, renews and releases durable resource locks.
#[derive(Debug, Clone)]
pub struct SqliteResourceLockRepository {
    pool: SqlitePool,
}

impl SqliteResourceLockRepository {
    /// Creates an adapter over the supplied pool.
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

fn normalize(keys: &[String]) -> Result<Vec<String>, LockError> {
    if keys.iter().any(|key| key.trim() != key || key.is_empty()) {
        return Err(LockError::NotOwner {
            task_id: String::new(),
            key: "resource keys must be non-empty and already trimmed".to_string(),
        });
    }
    let mut sorted = keys.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() != keys.len() {
        return Err(LockError::NotOwner {
            task_id: String::new(),
            key: "duplicate resource keys".to_string(),
        });
    }
    Ok(sorted)
}

fn storage_to_lock(error: StorageError, key: String) -> LockError {
    match error {
        StorageError::Conflict { .. } => LockError::Conflict {
            key,
            owner: "another writer".to_string(),
        },
        other => panic!("unexpected storage failure: {other}"),
    }
}

fn map_row(error: sqlx::Error) -> StorageError {
    match error {
        sqlx::Error::RowNotFound => StorageError::NotFound {
            entity: "resource lease".to_string(),
            id: String::new(),
        },
        _ => crate::adapters::storage::sqlite::busy_as_conflict(error),
    }
}

#[async_trait]
impl ResourceLockRepository for SqliteResourceLockRepository {
    async fn acquire_all(
        &self,
        request: ResourceLeaseRequest,
    ) -> Result<Vec<ResourceLease>, LockError> {
        let keys = normalize(&request.keys)?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let keys_json = serde_json::to_string(&keys).expect("serialize resource keys");
        let task_id = request.task_id.as_str();
        // Reconstructing the clock from the requested expiry would let the
        // contender's TTL change how long the current owner holds its lease.
        if request.expires_at_millis <= request.now_millis {
            return Err(LockError::InvalidLeaseTime);
        }
        let expires =
            i64::try_from(request.expires_at_millis).map_err(|_| LockError::InvalidLeaseTime)?;
        let now = request.now_millis as i64;
        let mut tx = begin_immediate(&self.pool)
            .await
            .map_err(|error| storage_to_lock(error, keys[0].clone()))?;

        sqlx::query("DELETE FROM resource_locks WHERE expires_at <= ?")
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(keys[0].clone()))?;

        let conflicting = sqlx::query_as::<_, (String, String)>(
            "SELECT key, owner_task_id FROM resource_locks \
             WHERE expires_at > ? AND owner_task_id <> ? \
             AND key IN (SELECT value FROM json_each(?)) ORDER BY key LIMIT 1",
        )
        .bind(now)
        .bind(task_id)
        .bind(&keys_json)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| busy_as_conflict(error).into_lock(keys[0].clone()))?;

        if let Some((key, owner)) = conflicting {
            tx.rollback()
                .await
                .map_err(|error| busy_as_conflict(error).into_lock(key.clone()))?;
            return Err(LockError::Conflict { key, owner });
        }

        let first_key = keys[0].clone();
        for key in &keys {
            sqlx::query(
                "INSERT INTO resource_locks (key, owner_task_id, expires_at) \
                 VALUES (?, ?, ?) \
                 ON CONFLICT(key, owner_task_id) DO UPDATE SET expires_at = excluded.expires_at",
            )
            .bind(key)
            .bind(task_id)
            .bind(expires)
            .execute(&mut *tx)
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(key.clone()))?;
        }

        tx.commit()
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(first_key.clone()))?;
        Ok(keys
            .into_iter()
            .map(|key| ResourceLease {
                key,
                expires_at_millis: request.expires_at_millis,
            })
            .collect())
    }

    async fn renew_all(
        &self,
        task_id: &TaskId,
        expires_at_millis: u64,
    ) -> Result<Vec<ResourceLease>, LockError> {
        let mut tx = begin_immediate(&self.pool)
            .await
            .map_err(|error| storage_to_lock(error, task_id.to_string()))?;
        sqlx::query("UPDATE resource_locks SET expires_at = ? WHERE owner_task_id = ?")
            .bind(i64::try_from(expires_at_millis).map_err(|_| LockError::InvalidLeaseTime)?)
            .bind(task_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
        let keys = sqlx::query_scalar::<_, String>(
            "SELECT key FROM resource_locks WHERE owner_task_id = ? ORDER BY key",
        )
        .bind(task_id.as_str())
        .fetch_all(&mut *tx)
        .await
        .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
        tx.commit()
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
        if keys.is_empty() {
            return Err(LockError::NotOwner {
                task_id: task_id.to_string(),
                key: "all locks".to_string(),
            });
        }
        Ok(keys
            .into_iter()
            .map(|key| ResourceLease {
                key,
                expires_at_millis,
            })
            .collect())
    }

    async fn release_all(&self, task_id: &TaskId) -> Result<usize, LockError> {
        let mut tx = begin_immediate(&self.pool)
            .await
            .map_err(|error| storage_to_lock(error, task_id.to_string()))?;
        let released = sqlx::query("DELETE FROM resource_locks WHERE owner_task_id = ?")
            .bind(task_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?
            .rows_affected() as usize;
        tx.commit()
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
        Ok(released)
    }

    async fn release_all_if_status(
        &self,
        task_id: &TaskId,
        statuses: &[TaskStatus],
    ) -> Result<usize, LockError> {
        let mut tx = begin_immediate(&self.pool)
            .await
            .map_err(|error| storage_to_lock(error, task_id.to_string()))?;
        let stored = sqlx::query_scalar::<_, String>("SELECT status FROM tasks WHERE id = ?")
            .bind(task_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
        let Some(stored) = stored else {
            tx.rollback()
                .await
                .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
            return Ok(0);
        };
        // The status read and the delete share one BEGIN IMMEDIATE transaction: a requeue
        // that committed before this point is seen and keeps its leases; one that commits
        // later finds the leases already gone and acquires afresh.
        if !TaskStatus::parse(&stored).is_some_and(|status| statuses.contains(&status)) {
            tx.rollback()
                .await
                .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
            return Ok(0);
        }
        let released = sqlx::query("DELETE FROM resource_locks WHERE owner_task_id = ?")
            .bind(task_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?
            .rows_affected() as usize;
        tx.commit()
            .await
            .map_err(|error| busy_as_conflict(error).into_lock(task_id.to_string()))?;
        Ok(released)
    }

    async fn active_leases(&self) -> Result<Vec<ResourceLeaseStatus>, StorageError> {
        let rows = sqlx::query_as::<_, (String, String, i64)>(
            "SELECT key, owner_task_id, expires_at FROM resource_locks ORDER BY key, owner_task_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_row)?;
        Ok(rows
            .into_iter()
            .map(|(key, owner_task_id, expires_at)| ResourceLeaseStatus {
                key,
                owner_task_id,
                expires_at_millis: expires_at.max(0) as u64,
            })
            .collect())
    }
}

trait IntoLock {
    fn into_lock(self, key: String) -> LockError;
}

impl IntoLock for StorageError {
    fn into_lock(self, key: String) -> LockError {
        storage_to_lock(self, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::migrate;
    use tempfile::TempDir;

    async fn repository() -> (SqliteResourceLockRepository, TempDir) {
        let temp = TempDir::new().expect("temporary directory");
        let pool = crate::adapters::storage::sqlite::open(&temp.path().join("octog.db"))
            .await
            .expect("open SQLite");
        migrate!("./migrations")
            .run(&pool)
            .await
            .expect("run migrations");
        (SqliteResourceLockRepository::new(pool), temp)
    }

    fn request(task: &str, keys: &[&str], expires_at: u64) -> ResourceLeaseRequest {
        ResourceLeaseRequest {
            now_millis: 0,
            task_id: TaskId::new(task),
            keys: keys.iter().map(|key| (*key).to_string()).collect(),
            expires_at_millis: expires_at,
        }
    }

    #[tokio::test]
    async fn acquires_sorted_keys_atomically_and_is_idempotent() {
        let (repository, _temp) = repository().await;
        let leases = repository
            .acquire_all(request("task", &["b", "a"], 1_000))
            .await
            .expect("acquire locks");
        let keys = leases
            .iter()
            .map(|lease| lease.key.as_str())
            .collect::<Vec<_>>();
        assert_eq!(keys, ["a", "b"]);
        let leases = repository
            .acquire_all(request("task", &["a"], 2_000))
            .await
            .expect("reacquire own locks");
        assert_eq!(leases[0].expires_at_millis, 2_000);
    }

    #[tokio::test]
    async fn rejects_conflicting_and_invalid_requests() {
        let (repository, _temp) = repository().await;
        repository
            .acquire_all(request("owner", &["a"], 1_000))
            .await
            .expect("acquire lock");
        assert!(matches!(
            repository.acquire_all(request("other", &["a"], 1_001)).await,
            Err(LockError::Conflict { ref owner, .. }) if owner == "owner"
        ));
        assert!(
            repository
                .acquire_all(request("task", &["x", "x"], 1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn renews_and_releases_only_owned_locks() {
        let (repository, _temp) = repository().await;
        repository
            .acquire_all(request("task", &["a", "b"], 1_000))
            .await
            .expect("acquire locks");
        assert_eq!(
            repository
                .release_all(&TaskId::new("other"))
                .await
                .expect("release"),
            0
        );
        assert_eq!(
            repository
                .release_all(&TaskId::new("task"))
                .await
                .expect("release"),
            2
        );
        assert!(
            repository
                .renew_all(&TaskId::new("task"), 2_000)
                .await
                .is_err()
        );
    }
}
