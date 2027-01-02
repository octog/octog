// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The child session bridge (octog/octog#141 v2): a child dispatched by a brain runs as a
//! governed turn on a Session attached to the process the `WorkerLauncher` owns.
//!
//! Policy only. The Session options come from the brain's own options (model, effort, system
//! prompt, skills) so a child never runs with a wider configuration than the brain that
//! dispatched it; the role is `Worker`, the mode follows the child's purpose, the workdir is
//! the child's worktree and the brain tool mount is never carried (decision 5).
//!
//! One terminal writer per child (decision 3): this task is the only writer of the child's
//! outcome. It is detached, so the run ending on a timeout or a cancellation does not cancel
//! it (B-13), and it follows the failure matrix of decision 4:
//!
//! - the Session could not be opened before the prompt: the process is stopped; a confirmed
//!   stop writes the fenced `complete_child(failed)`, an unconfirmed one leaves the Operation
//!   `Executing` for restart reconciliation;
//! - the turn was cancelled, or the child is no longer `Running` when this task gets to its
//!   outcome: nothing is written, the cancel path owns the outcome (C-18);
//! - the prompt was sent and the turn then failed: the process is stopped and, on a confirmed
//!   stop, [`SubTaskOrchestrator::complete_child_unknown`] settles the Operation as `Unknown`
//!   and moves the child to `NeedsHumanCheck`; nothing is replayed;
//! - the turn completed: the fenced `complete_child` with the child's output.
//!
//! Every path that leaves the turn (completed, failed or unknown) also releases the process
//! from the launcher: the launcher owns the `Child` and the isolated profile, and a session
//! child has no exit observer to do that on its behalf.

use std::sync::Arc;

use crate::contracts::errors::AgentError;
use crate::contracts::models::{TaskId, TaskStatus};
use crate::contracts::orchestration::{
    AgentInbox, ParentWaitRepository, Purpose, StopVerdict, SubTaskRepository,
};
use crate::contracts::ports::{SessionOptions, SessionRole, TaskRepository};
use crate::runtime::orchestration::{
    SpawnedChild, SpawnedReviewer, SubTaskOrchestrator, permission_mode_for,
};
use crate::runtime::orchestrator::{Orchestrator, TurnRequest};
use tokio_util::sync::CancellationToken;

/// The session options a child runs under, from the brain's options (decision 5).
pub fn child_session_options(
    brain: &SessionOptions,
    purpose: Purpose,
    workdir: &str,
) -> SessionOptions {
    SessionOptions {
        role: SessionRole::Worker,
        permission_mode: permission_mode_for(purpose),
        track: brain.track,
        workdir: workdir.to_string(),
        effort: brain.effort,
        model: brain.model.clone(),
        mcp_servers: Vec::new(),
        brain_tools: None,
        system_prompt: brain.system_prompt.clone(),
        skills: brain.skills.clone(),
    }
}

/// The outcome of one child session, for the caller's log line.
#[derive(Debug)]
pub enum ChildSessionOutcome {
    /// The turn completed and the child was completed with its output.
    Completed,
    /// The Session could not be opened; the child failed when its stop was confirmed.
    AttachFailed {
        /// Whether the child's terminal outcome was written.
        recorded: bool,
    },
    /// The turn was cancelled; the cancel path owns the outcome.
    Cancelled,
    /// The turn failed after the prompt; the child was settled as `Unknown` when its stop
    /// was confirmed.
    Unknown {
        /// Whether the `Unknown` outcome was written.
        recorded: bool,
    },
}

/// Runs the child session of a spawned child to its terminal outcome (detached by the caller).
///
/// Enforcement point: the Session is opened through the launcher, which hands over the pipes
/// of the process it owns exactly once; the prompt then runs under the same governed scope
/// as any other turn. The launcher is taken from the orchestrator and a missing one is an
/// attach failure, so no caller can substitute its own Session.
pub async fn run_child_session<S, I, W, T>(
    orchestration: Arc<SubTaskOrchestrator<S, I, W, T>>,
    orchestrator: Arc<Orchestrator>,
    brain: SessionOptions,
    spawned: SpawnedChild,
) -> ChildSessionOutcome
where
    S: SubTaskRepository,
    I: crate::contracts::orchestration::AgentInbox,
    W: crate::contracts::orchestration::ParentWaitRepository,
    T: TaskRepository,
{
    let SpawnedChild {
        worker,
        harness,
        session: _,
        workdir,
        lineage,
    } = spawned;
    let child_task_id = lineage.task_id.clone();
    let Some(launcher) = orchestration.launcher() else {
        return stop_and_fail(Arc::clone(&orchestration), &child_task_id).await;
    };
    // The Attempt was opened by the dispatch under the child's fencing token; a child
    // without one has no governed turn to run.
    let attempt_id = match orchestration.child_attempt(&child_task_id).await {
        Ok(Some(attempt_id)) => attempt_id,
        Ok(None) => {
            tracing::error!(child = %child_task_id, "child has no attempt for its session");
            return stop_and_fail(orchestration, &child_task_id).await;
        }
        Err(error) => {
            tracing::error!(child = %child_task_id, %error, "child session could not read the child attempt");
            return stop_and_fail(orchestration, &child_task_id).await;
        }
    };
    let options = child_session_options(&brain, lineage.purpose, &workdir);
    let session = match launcher
        .attach_session(&worker, &harness, options.clone())
        .await
    {
        Ok(session) => session,
        Err(error) => {
            tracing::warn!(child = %child_task_id, %error, "child session attach failed");
            return stop_and_fail(Arc::clone(&orchestration), &child_task_id).await;
        }
    };
    let result = orchestrator
        .run_attached_turn(
            session,
            TurnRequest {
                task_id: child_task_id.clone(),
                attempt_id,
                snapshot_hash: lineage.snapshot_hash,
                input: lineage.prompt,
                approval_id: None,
                options,
                cancellation: CancellationToken::new(),
            },
        )
        .await;
    match result.output {
        Ok(output) => {
            // The Session close already dropped stdin and the bridge exited; this is the
            // release of the launcher's handle and profile, not a kill of a live worker.
            let _ = orchestration.stop_child_worker(&child_task_id).await;
            if let Err(error) = orchestration
                .complete_child(&child_task_id, Some(&output), false)
                .await
            {
                tracing::error!(child = %child_task_id, %error, "child completion could not be recorded");
            }
            ChildSessionOutcome::Completed
        }
        // The cancel path owns the outcome (C-18): it already stopped the worker and wrote
        // the stop evidence and the completion. The local token is never cancelled here, so
        // this variant means the Session ended under an external stop and nothing may be
        // written.
        Err(AgentError::Cancelled) => ChildSessionOutcome::Cancelled,
        Err(error) => {
            tracing::warn!(child = %child_task_id, %error, "child turn failed after the prompt");
            // The cancel cascade (C-18) stops the worker first and writes the child's outcome
            // itself; the Session then ends with a transport error, not `Cancelled`. Once the
            // child left `Running` that outcome is written and nothing may be put on top of it.
            if !child_is_running(&orchestration, &child_task_id).await {
                return ChildSessionOutcome::Cancelled;
            }
            let recorded = stop_confirmed(&orchestration, &child_task_id).await;
            if !recorded {
                tracing::error!(
                    child = %child_task_id,
                    "child stop unconfirmed; the dispatch stays Executing for restart reconciliation"
                );
            } else if let Err(error) = orchestration
                .complete_child_unknown(&child_task_id, &error.to_string())
                .await
            {
                tracing::error!(child = %child_task_id, %error, "child unknown outcome could not be recorded");
            }
            ChildSessionOutcome::Unknown { recorded }
        }
    }
}

/// Runs the governed turn of a reviewer child and binds its verdict (octog/octog#165).
///
/// Same enforcement as [`run_child_session`]: the Session is opened on the process the
/// launcher owns and the prompt runs as a governed turn. The reviewer's final text is
/// only a candidate: the verdict block is parsed, checked against the snapshot identity and
/// bound from the reviewer's resolved harness vendor by the orchestrator; a refusal is the
/// child's recorded output so the brain reads it in the inbox and nothing is bound.
pub async fn run_review_session<S, I, W, T>(
    orchestration: Arc<SubTaskOrchestrator<S, I, W, T>>,
    orchestrator: Arc<Orchestrator>,
    brain: SessionOptions,
    reviewer: SpawnedReviewer,
) -> ChildSessionOutcome
where
    S: SubTaskRepository,
    I: crate::contracts::orchestration::AgentInbox,
    W: crate::contracts::orchestration::ParentWaitRepository,
    T: TaskRepository,
{
    let SpawnedReviewer {
        spawned,
        snapshot,
        implementer_workdir,
        reviewer_vendor: _,
    } = reviewer;
    let SpawnedChild {
        worker,
        harness,
        session: _,
        workdir,
        lineage,
    } = spawned;
    let reviewer_task_id = lineage.task_id.clone();
    let Some(launcher) = orchestration.launcher() else {
        return stop_and_fail(Arc::clone(&orchestration), &reviewer_task_id).await;
    };
    let attempt_id = match orchestration.child_attempt(&reviewer_task_id).await {
        Ok(Some(attempt_id)) => attempt_id,
        Ok(None) => {
            tracing::error!(child = %reviewer_task_id, "reviewer has no attempt for its session");
            return stop_and_fail(orchestration, &reviewer_task_id).await;
        }
        Err(error) => {
            tracing::error!(child = %reviewer_task_id, %error, "reviewer session could not read the child attempt");
            return stop_and_fail(orchestration, &reviewer_task_id).await;
        }
    };
    let options = child_session_options(&brain, lineage.purpose, &workdir);
    let session = match launcher
        .attach_session(&worker, &harness, options.clone())
        .await
    {
        Ok(session) => session,
        Err(error) => {
            tracing::warn!(child = %reviewer_task_id, %error, "reviewer session attach failed");
            return stop_and_fail(Arc::clone(&orchestration), &reviewer_task_id).await;
        }
    };
    let result = orchestrator
        .run_attached_turn(
            session,
            TurnRequest {
                task_id: reviewer_task_id.clone(),
                attempt_id,
                snapshot_hash: lineage.snapshot_hash,
                input: lineage.prompt,
                approval_id: None,
                options,
                cancellation: CancellationToken::new(),
            },
        )
        .await;
    match result.output {
        Ok(output) => {
            let _ = orchestration.stop_child_worker(&reviewer_task_id).await;
            let outcome = match orchestration
                .bind_review_verdict(&reviewer_task_id, &snapshot, &output, &implementer_workdir)
                .await
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    tracing::error!(child = %reviewer_task_id, %error, "review verdict could not be bound");
                    crate::runtime::orchestration::ReviewOutcome {
                        snapshot_id: snapshot.snapshot_id.clone(),
                        commit_sha: snapshot.commit_sha.clone(),
                        diff_digest: snapshot.diff_digest.clone(),
                        reviewer_task_id: reviewer_task_id.as_str().to_string(),
                        verdict: "refused".to_string(),
                        refusal: Some(format!("verdict binding failed: {error}")),
                        verdict_digest: None,
                    }
                }
            };
            let recorded = serde_json::to_string(&outcome).unwrap_or_default();
            if let Err(error) = orchestration
                .complete_child(&reviewer_task_id, Some(&recorded), false)
                .await
            {
                tracing::error!(child = %reviewer_task_id, %error, "reviewer completion could not be recorded");
            }
            ChildSessionOutcome::Completed
        }
        Err(AgentError::Cancelled) => ChildSessionOutcome::Cancelled,
        Err(error) => {
            tracing::warn!(child = %reviewer_task_id, %error, "reviewer turn failed after the prompt");
            if !child_is_running(&orchestration, &reviewer_task_id).await {
                return ChildSessionOutcome::Cancelled;
            }
            let recorded = stop_confirmed(&orchestration, &reviewer_task_id).await;
            if !recorded {
                tracing::error!(
                    child = %reviewer_task_id,
                    "reviewer stop unconfirmed; the dispatch stays Executing for restart reconciliation"
                );
            } else if let Err(error) = orchestration
                .complete_child_unknown(&reviewer_task_id, &error.to_string())
                .await
            {
                tracing::error!(child = %reviewer_task_id, %error, "reviewer unknown outcome could not be recorded");
            }
            ChildSessionOutcome::Unknown { recorded }
        }
    }
}

/// Whether the child Task is still `Running`, i.e. no other writer settled it.
async fn child_is_running<S, I, W, T>(
    orchestration: &SubTaskOrchestrator<S, I, W, T>,
    child_task_id: &TaskId,
) -> bool
where
    S: SubTaskRepository,
    I: AgentInbox,
    W: ParentWaitRepository,
    T: TaskRepository,
{
    matches!(
        orchestration.task_status(child_task_id).await,
        Ok(TaskStatus::Running)
    )
}

/// Stops the child and reports whether the stop was confirmed (decision 4).
async fn stop_confirmed<S, I, W, T>(
    orchestration: &SubTaskOrchestrator<S, I, W, T>,
    child_task_id: &TaskId,
) -> bool
where
    S: SubTaskRepository,
    I: crate::contracts::orchestration::AgentInbox,
    W: crate::contracts::orchestration::ParentWaitRepository,
    T: TaskRepository,
{
    matches!(
        orchestration.stop_child_worker(child_task_id).await,
        Ok(StopVerdict::Confirmed)
    )
}

/// Pre-prompt failure: stop the process and fail the child only on a confirmed stop.
pub(crate) async fn stop_and_fail<S, I, W, T>(
    orchestration: Arc<SubTaskOrchestrator<S, I, W, T>>,
    child_task_id: &TaskId,
) -> ChildSessionOutcome
where
    S: SubTaskRepository,
    I: AgentInbox,
    W: ParentWaitRepository,
    T: TaskRepository,
{
    let recorded = child_is_running(&orchestration, child_task_id).await
        && stop_confirmed(&orchestration, child_task_id).await
        && orchestration
            .complete_child(child_task_id, None, true)
            .await
            .map_err(|error| {
                tracing::error!(child = %child_task_id, %error, "child failure could not be recorded");
                error
            })
            .is_ok();
    ChildSessionOutcome::AttachFailed { recorded }
}
