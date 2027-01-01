// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Immutable review snapshots of a Task worktree (RFC 0006 §2.6 item 2, C-13).
//!
//! A snapshot is a **detached** worktree pinned to the implementer's `HEAD`, created outside
//! the implementer's worktree and never written to by octog. The reviewer works there; the
//! implementer may keep editing its own worktree, which cannot change what the snapshot holds.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::contracts::errors::StorageError;
use crate::contracts::models::TaskId;
use crate::contracts::orchestration::{ReviewSnapshot, ReviewSnapshots};

use super::git::{git_output, run_git};

/// Creates detached reviewer worktrees under a dedicated root.
#[derive(Debug, Clone)]
pub struct GitReviewSnapshots {
    /// Source repository every snapshot worktree is linked to.
    source: PathBuf,
    /// Directory the detached reviewer worktrees live in.
    root: PathBuf,
}

impl GitReviewSnapshots {
    /// Builds a snapshotter over `source` whose reviewer worktrees live under `root`.
    ///
    /// The implementer vendor is not a property of the snapshotter: every [`Self::snapshot`]
    /// names the vendor of the implementer child it snapshots (RFC D7), so two children on
    /// different harnesses never share one recorded vendor.
    pub fn new(source: impl Into<PathBuf>, root: impl Into<PathBuf>) -> Self {
        Self {
            source: source.into(),
            root: root.into(),
        }
    }
}

#[async_trait]
impl ReviewSnapshots for GitReviewSnapshots {
    async fn head_of(&self, workdir: &str) -> Result<String, StorageError> {
        Ok(git_output(Path::new(workdir), &["rev-parse", "HEAD"])?
            .trim()
            .to_string())
    }

    async fn snapshot(
        &self,
        task_id: &TaskId,
        workdir: &str,
        base: &str,
        implementer_vendor: Option<&str>,
    ) -> Result<ReviewSnapshot, StorageError> {
        let worktree = Path::new(workdir);
        let head = git_output(worktree, &["rev-parse", "HEAD"])?;
        let head = head.trim();
        let implementer_vendor = implementer_vendor
            .map(str::trim)
            .filter(|vendor| !vendor.is_empty())
            .map(str::to_string);
        let diff = git_output(worktree, &["diff", "--binary", base, head])?;
        let digest = Sha256::digest(diff.as_bytes());
        let diff_digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        // The path names the commit it pins: two snapshots of the same Task at different
        // commits never collide, and the same commit is idempotent.
        let snapshot_id = format!("review-{task_id}-{}", &head[..12]);
        // The directory name is bounded so the detached worktree stays below Windows'
        // path limit even inside a deep checkout: commit first, then a digest of the Task
        // id. Two snapshots never collide: the pair (commit, Task) is unique by construction.
        let task_digest = Sha256::digest(task_id.as_str().as_bytes());
        let task_digest: String = task_digest[..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let path = self.root.join(format!("{}-{task_digest}", &head[..12]));
        if !path.exists() {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|error| StorageError::Unavailable {
                    reason: error.to_string(),
                })?;
            }
            let path_text = path.to_string_lossy().to_string();
            // `--detach <path> <commit>`: the reviewer worktree has no branch, so nothing in
            // it can be committed onto a ref octog later treats as the implementer's work.
            run_git(
                &self.source,
                &["worktree", "add", "--detach", &path_text, head],
            )?;
        }
        Ok(ReviewSnapshot {
            snapshot_id,
            task_id: task_id.clone(),
            commit_sha: head.to_string(),
            diff_digest,
            base_commit: base.to_string(),
            worktree_path: path.to_string_lossy().to_string(),
            implementer_vendor,
        })
    }
}
