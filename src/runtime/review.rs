// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Review coordination over immutable snapshots (RFC 0006 §2.6 item 2, D7; C-13 / C-15).
//!
//! The coordinator never merges and never exposes a merge tool. It (1) takes a detached
//! snapshot of an implementer's worktree, (2) lets a reviewer work in that snapshot, (3)
//! binds the reviewer's result to `(snapshot_id, commit_sha, diff_digest, reviewer_engine_id,
//! vendor)` and refuses a result that does not match the snapshot, and (4) applies the
//! verdict only while the implementer's worktree still equals the snapshot. A reviewer on the
//! same model vendor as the implementer needs an explicit operator release (C-15), and that
//! release names the one result it releases (octog/octog#165 D4). An undeclared vendor on
//! either side is refused, never treated as a different vendor.

use std::sync::Arc;

use crate::contracts::models::TaskId;
use crate::contracts::orchestration::{
    ReviewRefusal, ReviewResult, ReviewSnapshot, ReviewSnapshotRepository, ReviewSnapshots,
};

/// Coordinates snapshots, results and the vendor rule.
pub struct ReviewCoordinator<S: ?Sized, R: ?Sized> {
    snapshots: Arc<S>,
    results: Arc<R>,
}

impl<S: ?Sized, R: ?Sized> ReviewCoordinator<S, R> {
    /// Builds a coordinator over the snapshot Port and the snapshot repository.
    pub fn new(snapshots: Arc<S>, results: Arc<R>) -> Self {
        Self { snapshots, results }
    }
}

/// The operator's release of one same-vendor review result (octog/octog#165 D4).
///
/// A run-level flag would release every warning of the run, so the credential names the exact
/// result it releases: the run, the vendor, the snapshot and the digest of the verdict. It is
/// consumed once; a second result, or the same result presented again, is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorRelease {
    /// Run the release was issued for.
    pub run_id: String,
    /// Vendor both sides run on.
    pub vendor: String,
    /// Snapshot the released result is about.
    pub snapshot_id: String,
    /// Digest of the released verdict, as [`verdict_digest`] computes it.
    pub verdict_digest: String,
}

/// SHA-256 over the canonical JSON of the fields that make one verdict unique.
#[must_use]
pub fn verdict_digest(
    run_id: &str,
    snapshot_id: &str,
    commit_sha: &str,
    diff_digest: &str,
    accepted: bool,
) -> String {
    crate::kernel::json_digest::canonical_sha256(&serde_json::json!({
        "run_id": run_id,
        "snapshot_id": snapshot_id,
        "commit_sha": commit_sha,
        "diff_digest": diff_digest,
        "accepted": accepted,
    }))
}

/// Parses `run:<vendor>:<snapshot_id>:<verdict_digest>` as written on the command line.
///
/// Every field must be non-empty and the digest must be 64 lowercase hex characters; anything
/// else is refused before a run starts, never silently ignored.
pub fn parse_vendor_release(raw: &str) -> Result<VendorRelease, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 4 {
        return Err("a vendor release is run:<vendor>:<snapshot_id>:<verdict_digest>".to_string());
    }
    let [run_id, vendor, snapshot_id, verdict_digest] = [parts[0], parts[1], parts[2], parts[3]];
    for (field, value) in [
        ("run", run_id),
        ("vendor", vendor),
        ("snapshot_id", snapshot_id),
        ("verdict_digest", verdict_digest),
    ] {
        if value.trim().is_empty() {
            return Err(format!("vendor release field `{field}` is empty"));
        }
    }
    if verdict_digest.len() != 64
        || !verdict_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("vendor release field `verdict_digest` is not a SHA-256 digest".to_string());
    }
    Ok(VendorRelease {
        run_id: run_id.to_string(),
        vendor: vendor.to_string(),
        snapshot_id: snapshot_id.to_string(),
        verdict_digest: verdict_digest.to_string(),
    })
}

/// Why a review could not be completed.
#[derive(Debug, thiserror::Error)]
pub enum ReviewError {
    /// Persistence failed.
    #[error(transparent)]
    Storage(#[from] crate::contracts::errors::StorageError),
    /// The result was refused by the review rules.
    #[error(transparent)]
    Refused(#[from] ReviewRefusal),
    /// The supplied operator release does not name this result.
    #[error("operator release does not match this review result")]
    ReleaseMismatch,
}

impl<S: ?Sized, R: ?Sized> ReviewCoordinator<S, R>
where
    S: ReviewSnapshots,
    R: ReviewSnapshotRepository,
{
    /// Takes a detached snapshot of `task_id`'s worktree and records it.
    pub async fn snapshot(
        &self,
        task_id: &TaskId,
        workdir: &str,
        base: &str,
        implementer_vendor: Option<&str>,
    ) -> Result<ReviewSnapshot, ReviewError> {
        let snapshot = self
            .snapshots
            .snapshot(task_id, workdir, base, implementer_vendor)
            .await
            .map_err(ReviewError::Storage)?;
        self.results
            .create(snapshot.clone())
            .await
            .map_err(ReviewError::Storage)?;
        Ok(snapshot)
    }

    /// Binds a reviewer's result to its snapshot after the identity and vendor checks.
    ///
    /// Enforcement order: the snapshot must exist, the result must describe exactly the
    /// snapshot's `(commit_sha, diff_digest)` — a result for an older or newer version is
    /// `StaleResult` and is never applied — and a reviewer on the implementer's model vendor
    /// needs `operator_release` to name the operator who released the warning. The binding is
    /// persisted only when every check passes, so an audit row never exists for a refused result.
    pub async fn bind(
        &self,
        result: ReviewResult,
        release: Option<(&VendorRelease, &str)>,
    ) -> Result<(), ReviewError> {
        let snapshot = self
            .results
            .get(&result.snapshot_id)
            .await
            .map_err(ReviewError::Storage)?
            .ok_or_else(|| ReviewRefusal::UnknownSnapshot(result.snapshot_id.clone()))?;
        if snapshot.commit_sha != result.commit_sha || snapshot.diff_digest != result.diff_digest {
            return Err(ReviewRefusal::StaleResult {
                snapshot_id: snapshot.snapshot_id,
            }
            .into());
        }
        // D7: cross-vendor review uses the model vendor, fail-closed. An undeclared vendor on
        // either side cannot be compared, so it is refused rather than passed as "different".
        let vendor = named_vendor(&snapshot.implementer_vendor, "implementer")?;
        let reviewer = named_vendor(&result.reviewer_vendor, "reviewer")?;
        let release_by = if vendor == reviewer {
            let (release, operator) = release.ok_or(ReviewRefusal::VendorReleaseRequired {
                vendor: reviewer.clone(),
            })?;
            // The credential names this exact result: a release issued for another snapshot
            // or another verdict releases nothing here.
            let expected = verdict_digest(
                &release.run_id,
                &result.snapshot_id,
                &result.commit_sha,
                &result.diff_digest,
                result.accepted,
            );
            if release.vendor != reviewer
                || release.snapshot_id != result.snapshot_id
                || release.verdict_digest != expected
            {
                return Err(ReviewError::ReleaseMismatch);
            }
            Some(operator.to_string())
        } else {
            None
        };
        let mut result = result;
        result.vendor_release_by = release_by;
        self.results
            .bind(result)
            .await
            .map_err(ReviewError::Refused)
    }

    /// The result bound to one snapshot, when there is one.
    pub async fn results_of(&self, snapshot_id: &str) -> Result<Option<ReviewResult>, ReviewError> {
        self.results
            .result_of(snapshot_id)
            .await
            .map_err(ReviewError::Storage)
    }

    /// Applies the bound verdict to `task_id`'s worktree.
    ///
    /// Enforcement point: the implementer's `HEAD` must still equal the snapshot's commit.
    /// Edits made after the snapshot mean the result is about a version that no longer exists
    /// as the current one, so the verdict is not applied (`ImplementerMovedOn`).
    pub async fn apply(&self, snapshot_id: &str, workdir: &str) -> Result<bool, ReviewError> {
        let snapshot = self
            .results
            .get(snapshot_id)
            .await
            .map_err(ReviewError::Storage)?
            .ok_or_else(|| ReviewRefusal::UnknownSnapshot(snapshot_id.to_string()))?;
        let Some(result) = self
            .results
            .result_of(snapshot_id)
            .await
            .map_err(ReviewError::Storage)?
        else {
            return Err(ReviewRefusal::UnknownSnapshot(snapshot_id.to_string()).into());
        };
        if result.snapshot_id != snapshot.snapshot_id
            || result.commit_sha != snapshot.commit_sha
            || result.diff_digest != snapshot.diff_digest
        {
            return Err(ReviewRefusal::StaleResult {
                snapshot_id: snapshot.snapshot_id,
            }
            .into());
        }
        let head = self
            .snapshots
            .head_of(workdir)
            .await
            .map_err(ReviewError::Storage)?;
        if head != snapshot.commit_sha {
            return Err(ReviewRefusal::ImplementerMovedOn(snapshot.snapshot_id).into());
        }
        Ok(result.accepted)
    }
}

/// The non-empty vendor of one side, or `VendorUnknown`.
fn named_vendor(vendor: &Option<String>, side: &str) -> Result<String, ReviewRefusal> {
    vendor
        .as_deref()
        .map(str::trim)
        .filter(|vendor| !vendor.is_empty())
        .map(str::to_string)
        .ok_or(ReviewRefusal::VendorUnknown {
            side: side.to_string(),
        })
}
