// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Child-Task orchestrator (RFC 0006 §2.1–§2.2).
//!
//! The orchestrator implements [`ToolExecutor`] for the `sys_*` tools and is installed as the
//! **upstream** of the governed executor, so every call still passes the `PermissionHandler`
//! and gets its `operations(Executing)` row before it runs. It has no bypass path.
//!
//! Wake rules (C-05): a child failure or a child completion with every descendant terminal
//! wakes the parked parent; a partial completion and a child `NeedsHumanCheck` only deliver
//! to the inbox. A wake is coalesced by `(parent_task_id, parent_attempt_id)`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;

use crate::contracts::errors::{StorageError, ToolError};
use crate::contracts::harness::{ReadinessReason, ReadinessStatus};
use crate::contracts::models::{AttemptId, TaskId, TaskStatus};
use crate::contracts::orchestration::{
    AgentInbox, AgentResolver, AuthorizationDecision, ChildWorktrees, CreateChildOutcome,
    CreateChildRefusal, CreateChildRequest, DispatchRefusal, DispatchRequest, DriftVerdict,
    InboxDelivery, InboxKind, LaunchedWorker, ParentWait, ParentWaitRepository, ParkOutcome,
    ProcessEvidence, ProcessStopEvidence, Purpose, ReviewRefusal, ReviewResult, ReviewSnapshot,
    ReviewSnapshotRepository, ReviewSnapshots, StandingAuthorization, StandingAuthorizationStore,
    StopVerdict, SubTaskLineage, SubTaskRepository, WakeOutcome, WorkerLauncher, WorktreeBaseline,
    WorktreeBaselineRepository,
};
use crate::contracts::ports::{
    CancellationDispatch, DenialExit, DenialSource, PermissionDenial, StoredTaskEvent, TaskRecord,
    TaskRepository, TaskTransition, ToolCallOutcome, ToolCallRequest, ToolExecutor,
    ToolOperationLedger,
};
use crate::kernel::policy_scope::current_tool_scope;

/// Default `max_dispatches_per_turn` (RFC 0006 §2.6, Polly).
pub const DEFAULT_DISPATCH_QUOTA: u32 = 6;

/// Default parent wait deadline (RFC 0006 §2.4 `ask_timeout`), in milliseconds.
pub const DEFAULT_ASK_TIMEOUT_MILLIS: u64 = 10 * 60 * 1000;

/// How long a cancel waits for the stop evidence of one worker before reporting it unconfirmed.
///
/// A timeout is never evidence of a stop: it only bounds how long the caller waits.
const STOP_CONFIRMATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// Interval between two stop-evidence probes while a cancel waits.
const STOP_CONFIRMATION_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// Clock used for deadlines and timestamps.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A child started by [`SubTaskOrchestrator::spawn_worker_with_session`], with what its
/// session needs (octog/octog#141 v2, decision 2).
#[derive(Debug, Clone)]
pub struct SpawnedChild {
    /// Identity of the process the launcher owns; already recorded as fenced evidence.
    pub worker: LaunchedWorker,
    /// Harness the child runs as; the key of its engine on the launcher.
    pub harness: String,
    /// How the child was started: `true` when it was launched for a session (its prompt is
    /// then the session task's to run), `false` for a bare launch (its process exit is its
    /// outcome, through an exit observer).
    pub session: bool,
    /// The child's worktree, the working directory of its session.
    pub workdir: String,
    /// Lineage of the child: purpose (-> mode), prompt, snapshot and parent Attempt.
    pub lineage: SubTaskLineage,
}

/// The session mode a child runs under, from its purpose (RFC 0006 §2.3; #141 v2 decision 5).
///
/// A read-only purpose never widens: `review`, `explore` and `search` all run `read-only`;
/// only `implement` may write, and only inside the child's own worktree (`workspace-write`).
pub fn permission_mode_for(purpose: Purpose) -> crate::contracts::ports::PermissionMode {
    if purpose.is_read_only() {
        crate::contracts::ports::PermissionMode::ReadOnly
    } else {
        crate::contracts::ports::PermissionMode::WorkspaceWrite
    }
}

/// Child-Task orchestrator over the orchestration repositories.
pub struct SubTaskOrchestrator<S, I, W, T> {
    subtasks: Arc<S>,
    inbox: Arc<I>,
    waits: Arc<W>,
    tasks: Arc<T>,
    agents: Arc<dyn AgentResolver>,
    harnesses: Option<Harnesses>,
    declared_package_harnesses: BTreeMap<String, ReadinessStatus>,
    stops: Arc<dyn ProcessStopEvidence>,
    auth: Arc<dyn StandingAuthorizationStore>,
    /// Worktree allocation of child Tasks; `None` keeps every child without a worktree.
    worktrees: Option<Arc<dyn ChildWorktrees>>,
    /// Local worker launcher; `None` keeps every child `Queued` (no worker is ever started).
    launcher: Option<Arc<dyn WorkerLauncher>>,
    /// Worktree baselines for the Drift Check; `None` disables it (every check is `NoBaseline`).
    baselines: Option<Arc<dyn WorktreeBaselineRepository>>,
    /// The operator standing authorization declared under `agent_defaults` (RFC §2.3),
    /// bound to a Task/Attempt the first time that Attempt dispatches. `None` when the
    /// operator declared none: no dispatch is allowed (fail-closed).
    operator_grant: Option<OperatorGrant>,
    /// Optional ledger used to audit dispatch purpose refusals as PEP decisions. The
    /// `octog run` wiring installs the same `operations` ledger as the governed executor;
    /// library callers without it keep the orchestrator refusal behaviour unchanged.
    denial_ledger: Option<Arc<dyn ToolOperationLedger>>,
    clock: Clock,
    quota_limit: u32,
    ask_timeout_millis: u64,
    /// Mechanised review over immutable snapshots (octog/octog#165); `None` when no
    /// checkout is wired, so `sys_request_review` is refused and nothing is snapshotted.
    review: Option<ReviewPort>,
    /// Reviewers `sys_request_review` launched inside the brain's turn; the `octog run`
    /// driver takes them to run their governed turns (one terminal writer per child).
    pending_reviewers: std::sync::Mutex<Vec<SpawnedReviewer>>,
}

/// The review surface of one `octog run`: the snapshot and result ports plus the operator's
/// single release credential and the identity the run is recorded under.
pub struct ReviewPort {
    /// Creates detached snapshots.
    pub snapshots: Arc<dyn ReviewSnapshots>,
    /// Persists snapshots and bound results.
    pub results: Arc<dyn ReviewSnapshotRepository>,
    /// The operator's release of one same-vendor result, when one was supplied. Its `run_id`
    /// must equal the root Task id of the run, so a release never crosses runs.
    pub release: Option<crate::runtime::review::VendorRelease>,
    /// Who issued the release; recorded in `vendor_release_by`.
    pub operator: String,
}

impl std::fmt::Debug for ReviewPort {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReviewPort")
            .field("release", &self.release)
            .finish_non_exhaustive()
    }
}

impl<S, I, W, T> std::fmt::Debug for SubTaskOrchestrator<S, I, W, T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SubTaskOrchestrator")
            .field("quota_limit", &self.quota_limit)
            .field("ask_timeout_millis", &self.ask_timeout_millis)
            .finish()
    }
}

impl<S, I, W, T> SubTaskOrchestrator<S, I, W, T> {
    /// Builds an orchestrator with the RFC default quota and wait deadline.
    pub fn new(
        subtasks: Arc<S>,
        inbox: Arc<I>,
        waits: Arc<W>,
        tasks: Arc<T>,
        ports: OrchestrationPorts,
        clock: Clock,
    ) -> Self {
        let OrchestrationPorts {
            agents,
            stops,
            auth,
            worktrees,
            launcher,
            baselines,
        } = ports;
        Self {
            subtasks,
            inbox,
            waits,
            tasks,
            agents,
            stops,
            auth,
            harnesses: None,
            operator_grant: None,
            denial_ledger: None,
            worktrees,
            launcher,
            baselines,
            clock,
            quota_limit: DEFAULT_DISPATCH_QUOTA,
            ask_timeout_millis: DEFAULT_ASK_TIMEOUT_MILLIS,
            declared_package_harnesses: BTreeMap::new(),
            review: None,
            pending_reviewers: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Install the same admission snapshot for discovery, queueing and launch. Tests use
    /// this to inject a completed run snapshot; production declaration checks do not.
    #[cfg(test)]
    pub(crate) fn with_harnesses(mut self, harnesses: Harnesses) -> Self {
        self.harnesses = Some(harnesses);
        self
    }

    /// Installs the admission snapshot a completed `octog run` preflight produced.
    ///
    /// Only a run snapshot may admit a launch (`Harnesses::Run`); the declaration-only
    /// service never receives one. This is the production counterpart of the test-only
    /// `with_harnesses`.
    #[must_use]
    pub(crate) fn with_run_admission(mut self, harnesses: Harnesses) -> Self {
        self.harnesses = Some(harnesses);
        self
    }

    /// Reports declaration-time package checks without granting run admission.
    pub fn with_declared_package_harnesses(
        mut self,
        harnesses: BTreeMap<String, ReadinessStatus>,
    ) -> Self {
        self.declared_package_harnesses = harnesses;
        self
    }

    fn check_dispatch(&self, key: &str, launching: bool) -> Result<(), StorageError> {
        if let Some(harnesses) = &self.harnesses {
            harnesses.check(key, launching)?;
        }
        Ok(())
    }

    /// Binds the operator standing authorization every Attempt receives on its first dispatch.
    #[must_use]
    pub fn with_operator_grant(mut self, grant: OperatorGrant) -> Self {
        self.operator_grant = Some(grant);
        self
    }

    /// Audits dispatch purpose refusals through the governed permission-denial ledger.
    pub fn with_denial_ledger(mut self, ledger: Arc<dyn ToolOperationLedger>) -> Self {
        self.denial_ledger = Some(ledger);
        self
    }

    /// Uses an explicit dispatch quota per parent Attempt.
    pub fn with_quota_limit(mut self, quota_limit: u32) -> Self {
        self.quota_limit = quota_limit;
        self
    }

    /// Uses an explicit parent wait deadline.
    pub fn with_ask_timeout_millis(mut self, ask_timeout_millis: u64) -> Self {
        self.ask_timeout_millis = ask_timeout_millis;
        self
    }

    /// Installs the review surface (octog/octog#165). Without it every review request is
    /// refused and no snapshot is ever taken.
    #[must_use]
    pub fn with_review(mut self, review: ReviewPort) -> Self {
        self.review = Some(review);
        self
    }
}

/// Normalized `sys_*` tool names.
pub mod tool_names {
    /// `sys_request_review`.
    pub const REQUEST_REVIEW: &str = "sys_request_review";
    /// `sys_session_send`.
    pub const SESSION_SEND: &str = "sys_session_send";
    /// `sys_session_create`.
    pub const SESSION_CREATE: &str = "sys_session_create";
    /// `sys_read_inbox`.
    pub const READ_INBOX: &str = "sys_read_inbox";
    /// `sys_session_get_info`.
    pub const SESSION_GET_INFO: &str = "sys_session_get_info";
    /// `sys_session_get_history`.
    pub const SESSION_GET_HISTORY: &str = "sys_session_get_history";
    /// `sys_cancel_task`.
    pub const CANCEL_TASK: &str = "sys_cancel_task";
    /// `sys_os_shell`.
    pub const OS_SHELL: &str = "sys_os_shell";

    /// Every `sys_*` orchestration tool, ordered by name.
    pub const ALL: [&str; 8] = [
        CANCEL_TASK,
        OS_SHELL,
        READ_INBOX,
        REQUEST_REVIEW,
        SESSION_CREATE,
        SESSION_GET_HISTORY,
        SESSION_GET_INFO,
        SESSION_SEND,
    ];
}

/// Arguments of `sys_request_review` (octog/octog#165 D1).
///
/// The brain names the implementer child it wants reviewed; nothing else. The reviewer
/// identity, the snapshot and the verdict binding are decided by octog, never by the model.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    /// The `implement` child whose committed work is reviewed.
    pub child_task_id: String,
}

/// Why `sys_request_review` refused a request before any reviewer ran.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReviewRequestRefusal {
    /// The address is not a descendant of the caller.
    #[error("{task_id} is not a descendant of the caller")]
    NotADescendant {
        /// The address.
        task_id: String,
    },
    /// The child is not an `implement` child.
    #[error("{task_id} is not an implement child")]
    NotAnImplementer {
        /// The address.
        task_id: String,
    },
    /// The child has not reached a terminal status, so there is no committed work to freeze.
    #[error("{task_id} has not finished; nothing to review yet")]
    ChildNotFinished {
        /// The address.
        task_id: String,
    },
    /// No child worktree is allocated for the implementer (no checkout wired).
    #[error("no worktree is allocated for {task_id}")]
    NoWorktree {
        /// The address.
        task_id: String,
    },
    /// The child worktree has no commit yet.
    #[error("worktree of {task_id} has no commit")]
    NoCommit {
        /// The address.
        task_id: String,
    },
    /// No declared agent can review: every other agent has no declared vendor or no
    /// session-capable harness.
    #[error("no reviewer is available for an implementer on vendor `{implementer}`")]
    NoReviewer {
        /// The implementer child's vendor.
        implementer: String,
    },
    /// The snapshot could not be taken.
    #[error("review snapshot failed: {0}")]
    Snapshot(String),
    /// This implementer commit was already sent to review; a new review needs a new commit.
    #[error(
        "snapshot `{snapshot_id}` already has a review request; a new review needs a new commit"
    )]
    AlreadyReviewed {
        /// The snapshot the existing request is about.
        snapshot_id: String,
    },
    /// No review coordinator is wired (no checkout).
    #[error("review is not available in this run")]
    Unavailable,
    /// The reviewer slot could not be created (quota, parent state).
    #[error("reviewer could not be created: {0}")]
    Create(String),
    /// The reviewer could not be launched.
    #[error(transparent)]
    Launch(#[from] ToolRefusal),
    /// Persistence failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// Receipt of `sys_request_review`: the review has started; the verdict arrives through
/// the inbox when the reviewer child finishes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReviewReceipt {
    /// Snapshot the review is about.
    pub snapshot_id: String,
    /// Commit the snapshot pins.
    pub commit_sha: String,
    /// Digest of the diff under review.
    pub diff_digest: String,
    /// The reviewer child that ran.
    pub reviewer_task_id: String,
    /// Vendor recorded for the implementer child (D7).
    pub implementer_vendor: String,
    /// Vendor of the selected reviewer's harness.
    pub reviewer_vendor: String,
    /// The path the reviewer runs in; never the implementer's workdir.
    pub snapshot_path: String,
}

/// Result of one review as the inbox delivers it to the brain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReviewOutcome {
    /// Snapshot the review is about.
    pub snapshot_id: String,
    /// The reviewer child that produced this outcome.
    pub reviewer_task_id: String,
    /// Commit the snapshot pins.
    pub commit_sha: String,
    /// Digest of the diff under review.
    pub diff_digest: String,
    /// `accepted` / `rejected` when a verdict was bound; `refused` otherwise.
    pub verdict: String,
    /// The typed refusal when `verdict` is `refused`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    /// Digest of the bound verdict, so an operator can issue a release for this exact result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict_digest: Option<String>,
}

/// Arguments of `sys_session_create`.
///
/// Only an operator-admitted agent id may be started (RFC §1.5). A `config_path` custom
/// sub-agent has no field here, so it is rejected as an unknown field before this struct is
/// ever built.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCreateRequest {
    /// Declared agent to start.
    pub agent: String,
    /// Slot title, unique within the parent.
    pub title: String,
    /// Message handed to the child.
    pub message: String,
}

/// Result of `sys_session_create`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SessionCreateResult {
    /// Child Task id.
    pub child_task_id: TaskId,
    /// Dispatches used / limit of the parent Attempt.
    pub quota_used: u32,
    /// Limit of the parent Attempt.
    pub quota_limit: u32,
    /// Engine the child runs on.
    pub engine_id: String,
    /// The child is `Queued`; the scheduler starts the worker process.
    pub worker_start: &'static str,
}

/// Arguments of the task-addressed tools.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskAddress {
    /// Task to address; must be a descendant of the caller.
    pub task_id: String,
}

/// The existing service can queue declarations without starting a run. Only a run
/// snapshot may admit a launch, and a failed probe also prevents queueing for that run.
/// The readiness snapshot a `SubTaskOrchestrator` admits launches against.
///
/// A `Declarations` snapshot (the declaration-only service) never admits a launch. A `Run`
/// snapshot exists only after the `octog run` preflight probed the brain and the workers, and
/// is the only snapshot under which `spawn_worker` may start a child.
#[derive(Debug, Clone)]
pub enum Harnesses {
    /// Package declarations checked without a session handshake; no launch is admitted.
    Declarations(BTreeMap<String, ReadinessStatus>),
    /// Results of the preflight probes; only a `Ready` row admits a launch.
    Run(BTreeMap<String, ReadinessStatus>),
    /// Preflight probe rows paired with the brain's truthful readiness status (RFC 0057
    /// amendment 2027-01-02, RFC 0006 section 1.4).
    RunWithBrain {
        /// Worker readiness rows from preflight.
        rows: BTreeMap<String, ReadinessStatus>,
        /// Truthful brain readiness from preflight (`true` or `"unattested-dev"`).
        brain_readiness: BrainReadiness,
    },
}

impl Harnesses {
    /// Builds an admitted run snapshot carrying the brain's truthful readiness status.
    pub fn for_run(
        rows: BTreeMap<String, ReadinessStatus>,
        brain_readiness: BrainReadiness,
    ) -> Self {
        Self::RunWithBrain {
            rows,
            brain_readiness,
        }
    }

    /// Pairs a bare preflight `Run` snapshot with the brain's truthful readiness so the
    /// admitted run carries the status preflight observed (a bare `Run` reads as attested).
    /// Declaration snapshots are returned unchanged: they never admit a launch.
    pub fn with_brain_readiness(self, brain_readiness: BrainReadiness) -> Self {
        match self {
            Self::Run(rows) | Self::RunWithBrain { rows, .. } => {
                Self::for_run(rows, brain_readiness)
            }
            Self::Declarations(rows) => Self::Declarations(rows),
        }
    }

    /// The per-harness readiness rows of this snapshot.
    pub fn statuses(&self) -> &BTreeMap<String, ReadinessStatus> {
        match self {
            Self::Declarations(rows) | Self::Run(rows) | Self::RunWithBrain { rows, .. } => rows,
        }
    }

    /// Truthful brain readiness carried by this snapshot (never coerced to `Ready`).
    pub fn brain_readiness(&self) -> BrainReadiness {
        match self {
            Self::Declarations(_) => BrainReadiness::NotReady,
            Self::Run(_) => BrainReadiness::Ready,
            Self::RunWithBrain {
                brain_readiness, ..
            } => *brain_readiness,
        }
    }

    fn check(&self, key: &str, launching: bool) -> Result<(), StorageError> {
        if !launching && matches!(self, Self::Declarations(_)) {
            return Ok(());
        }
        match self.statuses().get(key) {
            Some(ReadinessStatus::Ready)
                if matches!(self, Self::Run(_) | Self::RunWithBrain { .. }) =>
            {
                Ok(())
            }
            status => {
                let reason = match status {
                    Some(ReadinessStatus::NotReady(reason)) => reason.as_str(),
                    None => ReadinessReason::BinaryMissing.as_str(),
                    Some(ReadinessStatus::Ready) => "no run admission",
                };
                Err(StorageError::PreconditionFailed {
                    reason: format!("harness unavailable: {reason}"),
                })
            }
        }
    }

    pub(crate) fn session_info(&self, resolver: &dyn AgentResolver) -> SessionInfo {
        let agents = resolver.list();
        let declaration_only = matches!(self, Self::Declarations(_));
        SessionInfo {
            // Only an admitted run snapshot may report brain readiness; worker status
            // alone (a declaration snapshot) never establishes confinement of the brain,
            // and an unattested dev admission stays `UnattestedDev` (never `Ready`).
            brain_readiness: if declaration_only {
                BrainReadiness::NotReady
            } else {
                self.brain_readiness()
            },
            spawnable_agents: agents
                .iter()
                .filter(|agent| self.check(&agent.executor.config.harness, false).is_ok())
                .map(|agent| agent.name.clone())
                .collect(),
            configured_harnesses: if declaration_only {
                BTreeMap::new()
            } else {
                self.statuses().clone()
            },
            declared_package_harnesses: if declaration_only {
                self.statuses().clone()
            } else {
                BTreeMap::new()
            },
            agent_harnesses: agents
                .into_iter()
                .map(|agent| AgentHarness {
                    harness: agent.executor.config.harness,
                    agent: agent.name,
                })
                .collect(),
            root_may_spawn: resolver.root_may_spawn(),
        }
    }
}

#[test]
fn run_dispatch_uses_worker_readiness_independently_of_the_brain() {
    let rows = BTreeMap::from([
        ("brain-candidate".into(), ReadinessStatus::Ready),
        (
            "worker".into(),
            ReadinessStatus::NotReady(ReadinessReason::ModeUnsupported),
        ),
    ]);
    let run = Harnesses::Run(rows.clone());
    for launching in [false, true] {
        assert!(run.check("brain-candidate", launching).is_ok());
        assert!(run.check("worker", launching).is_err());
        assert!(run.check("other", launching).is_err());
    }
    assert!(Harnesses::Declarations(rows).check("worker", true).is_err());
}

#[test]
fn brain_readiness_serializes_truthfully_and_never_coerces_unattested_dev() {
    assert_eq!(
        serde_json::to_value(BrainReadiness::Ready).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        serde_json::to_value(BrainReadiness::NotReady).unwrap(),
        serde_json::json!(false)
    );
    assert_eq!(
        serde_json::to_value(BrainReadiness::UnattestedDev).unwrap(),
        serde_json::json!("unattested-dev")
    );
    assert!(BrainReadiness::Ready.is_ready());
    assert!(BrainReadiness::Ready.is_admitted());
    assert!(!BrainReadiness::UnattestedDev.is_ready());
    assert!(BrainReadiness::UnattestedDev.is_admitted());
    assert_eq!(
        BrainReadiness::UnattestedDev.admission_tag(),
        Some("unattested-dev")
    );
    assert_eq!(BrainReadiness::Ready.admission_tag(), None);
    assert_eq!(BrainReadiness::NotReady.admission_tag(), None);
    assert!(!BrainReadiness::NotReady.is_ready());
    assert!(!BrainReadiness::NotReady.is_admitted());
}

#[test]
fn a_bare_run_snapshot_is_paired_with_the_preflight_brain_readiness() {
    let rows = BTreeMap::from([("worker".into(), ReadinessStatus::Ready)]);
    let bare = Harnesses::Run(rows.clone());
    assert_eq!(bare.brain_readiness(), BrainReadiness::Ready);
    let paired = bare
        .clone()
        .with_brain_readiness(BrainReadiness::UnattestedDev);
    assert_eq!(paired.brain_readiness(), BrainReadiness::UnattestedDev);
    assert_eq!(paired.statuses(), &rows, "the worker rows are kept");
    assert!(
        paired.check("worker", true).is_ok(),
        "the pairing keeps the launch admission"
    );
    assert_eq!(
        paired
            .with_brain_readiness(BrainReadiness::Ready)
            .brain_readiness(),
        BrainReadiness::Ready,
        "an attested pairing is restored"
    );
    let declarations = Harnesses::Declarations(rows.clone());
    assert_eq!(
        declarations
            .with_brain_readiness(BrainReadiness::UnattestedDev)
            .brain_readiness(),
        BrainReadiness::NotReady,
        "a declaration snapshot never reports a brain readiness"
    );
}

/// Brain readiness reported by preflight and `sys_session_get_info` (RFC 0006 section 1.4,
/// RFC 0057 amendment 2027-01-02).
///
/// Serializes as JSON `true`, `false`, or `"unattested-dev"`. `UnattestedDev` admits a
/// development run under `cfg(debug_assertions)` and `OCTOG_DEV_UNATTESTED_BRAIN=1`, is never
/// coerced to `true`, and is never acceptance evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrainReadiness {
    /// Brain completed full attestation against the live capability manifest.
    Ready,
    /// Brain did not pass preflight admission.
    NotReady,
    /// Brain admitted in a debug build without a bridge manifest answer.
    UnattestedDev,
}

impl BrainReadiness {
    /// True only when the brain passed full attestation.
    pub fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// True when the run was admitted (attested or unattested-dev).
    pub fn is_admitted(self) -> bool {
        matches!(self, Self::Ready | Self::UnattestedDev)
    }

    /// Ledger / snapshot admission tag when the brain was admitted without attestation.
    pub fn admission_tag(self) -> Option<&'static str> {
        match self {
            Self::UnattestedDev => Some("unattested-dev"),
            Self::Ready | Self::NotReady => None,
        }
    }
}

impl serde::Serialize for BrainReadiness {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Ready => serializer.serialize_bool(true),
            Self::NotReady => serializer.serialize_bool(false),
            Self::UnattestedDev => serializer.serialize_str("unattested-dev"),
        }
    }
}

/// Result of `sys_session_get_info`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SessionInfo {
    /// Truthful brain readiness (`true`, `false`, or `"unattested-dev"`).
    pub brain_readiness: BrainReadiness,
    /// Declared agents that may be spawned, ordered by name.
    pub spawnable_agents: Vec<String>,
    /// Compatibility key to true or an admission failure category.
    pub configured_harnesses: BTreeMap<String, ReadinessStatus>,
    /// Built-in ACP packages whose pinned cache and launcher have been checked without a
    /// session handshake. Authentication and admission require a real run probe.
    pub declared_package_harnesses: BTreeMap<String, ReadinessStatus>,
    /// Harness id of every declared agent (agent, harness), ordered by agent.
    pub agent_harnesses: Vec<AgentHarness>,
    /// Whether the caller's root agent declares `spawn: true`, i.e. may call
    /// `sys_session_create`.
    pub root_may_spawn: bool,
}

/// One `(agent, harness)` pair of the readiness report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AgentHarness {
    /// Agent name.
    pub agent: String,
    /// Harness the agent's executor resolves to.
    pub harness: String,
}

/// Arguments of `sys_os_shell`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsShellRequest {
    /// Command line to run through the platform shell.
    pub command: String,
}

/// Result of `sys_os_shell`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OsShellResult {
    /// Whether the command exited zero.
    pub ok: bool,
    /// Bounded tail of stdout.
    pub stdout: String,
    /// Bounded tail of stderr.
    pub stderr: String,
}

/// Result of `sys_cancel_task`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CancelTaskResult {
    /// Task that was addressed.
    pub task_id: TaskId,
    /// `cancelled`, `needs-human-check` or `already-terminal`.
    pub outcome: &'static str,
}

/// A typed child-creation refusal rendered as a storage precondition, so `session_create`
/// reports quota and state refusals without matching on message text.
fn create_refusal_as_precondition(
    refusal: &CreateChildRefusal,
) -> crate::contracts::errors::StorageError {
    crate::contracts::errors::StorageError::PreconditionFailed {
        reason: refusal.to_string(),
    }
}

/// Refusal of a `sys_*` call at the orchestration boundary (typed, never matched on text).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ToolRefusal {
    /// The addressed Task is not a descendant of the caller.
    #[error("task {task_id} is not a descendant of the caller")]
    NotADescendant {
        /// The addressed Task.
        task_id: String,
    },
    /// The caller runs under a read-only purpose and may not run a write-class command.
    #[error("purpose `{purpose}` is read-only and denies write-class shell commands")]
    ReadOnlyPurpose {
        /// The caller's purpose.
        purpose: String,
    },
    /// The agent is not declared in the directory, or does not allow spawning.
    #[error("agent `{agent}` is not a spawnable declared agent")]
    UnknownAgent {
        /// Agent name.
        agent: String,
    },
    /// The caller's root agent does not declare `spawn: true`, so `sys_session_create` is
    /// not registered for it (RFC §1.1). `sys_session_send` is not gated by this flag.
    #[error("sys_session_create is not registered: the root agent does not declare spawn: true")]
    SpawnNotRegistered,
    /// A previous Attempt of the child is still alive (RFC §2.2 two-plane rule).
    #[error("child {child_task_id} is busy: a previous Attempt is still alive")]
    Busy {
        /// Child Task that still has a live Attempt.
        child_task_id: TaskId,
    },
    /// Persistence failed.
    #[error(transparent)]
    Storage(#[from] crate::contracts::errors::StorageError),
}

/// Arguments of `sys_session_send`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionSendRequest {
    /// Agent (peer) the child runs as.
    pub agent: String,
    /// Slot title, unique within the parent.
    pub title: String,
    /// Message handed to the child.
    pub message: String,
    /// Purpose the dispatched child runs under (`explore`, `search`, `review`,
    /// `implement`). Absent inherits the caller's authorized purpose; an unknown
    /// value is refused before any reservation is made.
    #[serde(default)]
    pub purpose: Option<String>,
}

/// Result of `sys_session_send`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SessionSendResult {
    /// Child Task id.
    pub child_task_id: TaskId,
    /// Whether the slot was created or re-entered.
    pub created: bool,
    /// Dispatches used / limit of the parent Attempt.
    pub quota_used: u32,
    /// Limit of the parent Attempt.
    pub quota_limit: u32,
    /// Engine the child runs on.
    pub engine_id: String,
}

/// Why a `sys_session_send` was refused at the orchestration boundary.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SendRefusal {
    /// The agent is not declared in the directory, or does not allow spawning.
    #[error("agent `{agent}` is not a spawnable declared agent")]
    UnknownAgent {
        /// Agent name.
        agent: String,
    },
    /// The parent is not in a state that can dispatch.
    #[error("parent task is not Running")]
    ParentNotRunning,
    /// The parent Attempt is not `Running` under the dispatching identity.
    #[error(transparent)]
    Refused(#[from] CreateChildRefusal),
    /// The quota of the parent Attempt is exhausted.
    #[error("dispatch quota exhausted: {used}/{limit}")]
    QuotaExhausted {
        /// Dispatches used.
        used: u32,
        /// Limit.
        limit: u32,
    },
    /// The requested purpose is not one of the four admitted values.
    #[error("unknown dispatch purpose `{purpose}`")]
    InvalidPurpose {
        /// The rejected purpose string.
        purpose: String,
    },
    /// An `implement` dispatch was admitted by the operator grant but no worktree
    /// allocator is wired on this path (`octog run` without `--repo`); refused before
    /// any reservation so the child never starts with an empty `workdir` (D-T12, #186).
    #[error("implement dispatches need a worktree allocator; start octog with `run --repo <path>`")]
    ImplementWithoutWorktree,
    /// The operator grant does not cover the requested purpose (fail-closed).
    #[error("dispatch purpose `{purpose}` is not covered by the operator authorization")]
    PurposeNotCovered {
        /// The requested purpose.
        purpose: String,
    },
    /// Persistence failed.
    #[error(transparent)]
    Storage(#[from] crate::contracts::errors::StorageError),
}

enum CancelOrigin {
    Management(TaskTransition),
    Tool,
    Descendant,
}

/// Why an Attempt could not obtain a dispatch purpose authorization.
enum AuthorizedPurposeError {
    /// Authorization state could not be read, bound, or decided.
    Storage(crate::contracts::errors::StorageError),
    /// The bound standing authorization does not cover the requested purpose.
    PurposeNotCovered {
        /// The requested purpose.
        purpose: String,
    },
}

impl From<crate::contracts::errors::StorageError> for AuthorizedPurposeError {
    fn from(error: crate::contracts::errors::StorageError) -> Self {
        Self::Storage(error)
    }
}

#[async_trait]
impl<S, I, W, T> crate::runtime::task_manager::TaskCancellation for SubTaskOrchestrator<S, I, W, T>
where
    S: SubTaskRepository,
    I: AgentInbox,
    W: ParentWaitRepository,
    T: TaskRepository,
{
    async fn cancel_managed(&self, request: TaskTransition) -> Result<TaskRecord, StorageError> {
        let task_id = request.task_id.clone();
        // Reject a stale management request before any stop request or child write.
        if self.tasks.get(&task_id).await?.status != request.from {
            return Err(StorageError::Conflict {
                resource: format!("task {task_id} changed before cancellation"),
            });
        }
        self.cancel_tree(&task_id, CancelOrigin::Management(request))
            .await
    }
}

impl<S, I, W, T> SubTaskOrchestrator<S, I, W, T>
where
    S: SubTaskRepository,
    I: AgentInbox,
    W: ParentWaitRepository,
    T: TaskRepository,
{
    /// Builds task management over the same ledger and cancellation cascade as the tools.
    pub fn task_manager(self: &Arc<Self>) -> crate::runtime::task_manager::TaskManager
    where
        Self: 'static,
        T: 'static,
    {
        crate::runtime::task_manager::TaskManager::new(self.tasks.clone())
            .with_cancellation(self.clone())
    }

    // Preserve simple names when the last separator unambiguously identifies the
    // title. For all other slots hash the unmodified pair, including non-ASCII titles.
    // A digest ID has no dash, so it cannot alias a simple parent-title pair.
    async fn child_task_id(&self, parent: &TaskId, title: &str) -> Result<TaskId, StorageError> {
        if title.len() < TaskId::MAX_BYTES
            && parent.as_str().len() < TaskId::MAX_BYTES - title.len()
            && title
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            let id = TaskId::new(format!("{parent}-{title}"));
            if id.is_valid() {
                // Older versions normalized different titles into this key. A
                // pre-existing key is reserved. The atomic (parent, title) lookup
                // in create_child still wins for retries, regardless of this hint.
                match self.tasks.get(&id).await {
                    Err(StorageError::NotFound { .. }) => return Ok(id),
                    Err(error) => return Err(error),
                    Ok(_) => {}
                }
            }
        }
        let digest = crate::kernel::json_digest::canonical_sha256(&serde_json::json!([
            parent.as_str(),
            title
        ]));
        Ok(TaskId::new(format!("child.{digest}")))
    }

    /// Creates (or re-enters) the `(parent, title)` slot. Quota and creation commit together.
    pub async fn session_send(
        &self,
        parent: &ToolExecutionIdentity,
        request: SessionSendRequest,
    ) -> Result<SessionSendResult, SendRefusal> {
        // Every declared peer is addressable by `sys_session_send`; `spawn` is a root-only
        // flag about the caller's right to `sys_session_create`, not about the peer.
        let agent = self
            .agents
            .resolve(&request.agent)
            .ok_or(SendRefusal::UnknownAgent {
                agent: request.agent.clone(),
            })?;
        self.check_dispatch(&agent.executor.config.harness, false)?;
        let title = request.title.trim().to_string();
        if title.is_empty() {
            return Err(crate::contracts::errors::StorageError::PreconditionFailed {
                reason: "sys_session_send requires a non-empty title".to_string(),
            }
            .into());
        }
        // Purpose admission is the operator grant for every purpose including `implement`
        // (D-T12, #186); an unknown purpose is refused before the grant is touched, and
        // an explicitly requested `implement` additionally requires a worktree allocator
        // (an inherited purpose is unchanged: the caller's own authorization decides).
        // Every refusal leaves no quota charge, no child Task and no `Executing` row.
        let requested = match request.purpose.as_deref() {
            None => None,
            Some(raw) => match Purpose::parse(raw) {
                Some(purpose) => Some(purpose),
                None => {
                    return Err(SendRefusal::InvalidPurpose {
                        purpose: raw.to_string(),
                    });
                }
            },
        };
        let purpose = self
            .authorized_purpose(parent, &request.agent, tool_names::SESSION_SEND, requested)
            .await
            .map_err(|error| match error {
                AuthorizedPurposeError::Storage(error) => SendRefusal::Storage(error),
                AuthorizedPurposeError::PurposeNotCovered { purpose } => {
                    SendRefusal::PurposeNotCovered { purpose }
                }
            })?;
        if requested == Some(Purpose::Implement) && self.worktrees.is_none() {
            return Err(SendRefusal::ImplementWithoutWorktree);
        }
        let lineage = SubTaskLineage {
            task_id: self.child_task_id(&parent.task_id, &title).await?,
            parent_task_id: parent.task_id.clone(),
            parent_attempt_id: parent.attempt_id.clone(),
            root_task_id: parent.root_task_id.clone(),
            title,
            agent: agent.name.clone(),
            purpose,
            snapshot_hash: parent.snapshot_hash.clone(),
            prompt: request.message.clone(),
        };
        let outcome = self
            .subtasks
            .create_child(CreateChildRequest {
                lineage,
                quota_limit: self.quota_limit,
                timestamp_millis: (self.clock)(),
            })
            .await?;
        let used = self
            .subtasks
            .quota_used(&parent.task_id, &parent.attempt_id)
            .await?;
        let created = matches!(outcome, CreateChildOutcome::Created(_));
        let lineage = match outcome {
            CreateChildOutcome::Created(lineage) | CreateChildOutcome::Existing(lineage) => lineage,
        };
        Ok(SessionSendResult {
            child_task_id: lineage.task_id,
            created,
            quota_used: used,
            quota_limit: self.quota_limit,
            engine_id: agent.executor.config.harness,
        })
    }

    /// Starts a child from an operator-admitted agent id (RFC §1.5 `sys_session_create`).
    ///
    /// Shares the dispatch quota with [`Self::session_send`] (RFC D5). `config_path` custom
    /// sub-agents have no representation in [`SessionCreateRequest`] and are rejected as an
    /// unknown field. The child is created `Queued`; the scheduler starts its worker.
    pub async fn session_create(
        &self,
        parent: &ToolExecutionIdentity,
        request: SessionCreateRequest,
    ) -> Result<SessionCreateResult, ToolRefusal> {
        if !self.agents.root_may_spawn() {
            return Err(ToolRefusal::SpawnNotRegistered);
        }
        let agent = self
            .agents
            .resolve(&request.agent)
            .ok_or(ToolRefusal::UnknownAgent {
                agent: request.agent.clone(),
            })?;
        self.check_dispatch(&agent.executor.config.harness, false)?;
        let title = request.title.trim().to_string();
        if title.is_empty() {
            return Err(crate::contracts::errors::StorageError::PreconditionFailed {
                reason: "sys_session_create requires a non-empty title".to_string(),
            }
            .into());
        }
        let purpose = self
            .authorized_purpose(parent, &request.agent, tool_names::SESSION_CREATE, None)
            .await
            .map_err(|error| match error {
                AuthorizedPurposeError::Storage(error) => ToolRefusal::Storage(error),
                AuthorizedPurposeError::PurposeNotCovered { .. } => ToolRefusal::Storage(
                    crate::contracts::errors::StorageError::PreconditionFailed {
                        reason: "create dispatch purpose is not covered".to_string(),
                    },
                ),
            })?;
        let created = self
            .subtasks
            .create_child(CreateChildRequest {
                lineage: SubTaskLineage {
                    task_id: self.child_task_id(&parent.task_id, &title).await?,
                    parent_task_id: parent.task_id.clone(),
                    parent_attempt_id: parent.attempt_id.clone(),
                    root_task_id: parent.root_task_id.clone(),
                    title,
                    agent: agent.name.clone(),
                    purpose,
                    snapshot_hash: parent.snapshot_hash.clone(),
                    prompt: request.message.clone(),
                },
                quota_limit: self.quota_limit,
                timestamp_millis: (self.clock)(),
            })
            .await
            .map_err(|refusal| match refusal {
                CreateChildRefusal::Storage(error) => ToolRefusal::Storage(error),
                other => ToolRefusal::Storage(create_refusal_as_precondition(&other)),
            })?;
        let used = self
            .subtasks
            .quota_used(&parent.task_id, &parent.attempt_id)
            .await?;
        let child_task_id = match created {
            CreateChildOutcome::Created(lineage) | CreateChildOutcome::Existing(lineage) => {
                lineage.task_id
            }
        };
        Ok(SessionCreateResult {
            child_task_id,
            quota_used: used,
            quota_limit: self.quota_limit,
            engine_id: agent.executor.config.harness,
            worker_start: "queued",
        })
    }

    /// The readiness report (RFC §1.4 `sys_session_get_info`).
    pub fn session_get_info(&self) -> SessionInfo {
        let mut info = self
            .harnesses
            .as_ref()
            .unwrap_or(&Harnesses::Declarations(BTreeMap::new()))
            .session_info(self.agents.as_ref());
        info.declared_package_harnesses = self.declared_package_harnesses.clone();
        if self.harnesses.is_none() {
            // Preserve the declaration-only service's existing queueing semantics.
            // Discovery must not expose a package declaration as a ready worker.
            info.configured_harnesses = self
                .declared_package_harnesses
                .iter()
                .map(|(key, status)| {
                    let status = match status {
                        ReadinessStatus::Ready => {
                            ReadinessStatus::NotReady(ReadinessReason::NeedsAuth)
                        }
                        ReadinessStatus::NotReady(reason) => ReadinessStatus::NotReady(*reason),
                    };
                    (key.clone(), status)
                })
                .collect();
        }
        info
    }

    /// Reads the event history of one descendant Task (RFC §1.5 `sys_session_get_history`).
    ///
    /// Addressing is restricted to the caller's descendants: a Task outside the subtree is
    /// refused before any event is read.
    pub async fn session_get_history(
        &self,
        parent: &ToolExecutionIdentity,
        address: TaskAddress,
    ) -> Result<Vec<StoredTaskEvent>, ToolRefusal> {
        let task_id = TaskId::new(address.task_id.clone());
        self.require_descendant(parent, &task_id).await?;
        Ok(self.tasks.events(&task_id).await?)
    }

    /// Cancels one descendant Task and every non-terminal descendant of it (RFC §2.6 item 1,
    /// `sys_cancel_task`).
    ///
    /// Enforcement point: a worker's process tree is stopped first, and `Cancelled` is written
    /// only when the stop evidence of C-18 is `Confirmed`. A cancel request, its acknowledgement,
    /// a timeout or a "PID not found" alone never authorizes `Cancelled`. When a stop cannot be
    /// confirmed, that Task and the Task the operator cancelled both go to `NeedsHumanCheck`,
    /// their Operation rows stay `Executing` and **no worktree is deleted**. Terminal Tasks are
    /// left untouched (a sibling's completed work is never rewritten by a cancel).
    pub async fn cancel_task(
        &self,
        parent: &ToolExecutionIdentity,
        address: TaskAddress,
    ) -> Result<CancelTaskResult, ToolRefusal> {
        let task_id = TaskId::new(address.task_id.clone());
        self.require_descendant(parent, &task_id).await?;
        let task = self.tasks.get(&task_id).await?;
        if task.status.is_terminal() {
            return Ok(CancelTaskResult {
                task_id,
                outcome: "already-terminal",
            });
        }
        let result = self.cancel_tree(&task_id, CancelOrigin::Tool).await?;
        let outcome = match result.status {
            TaskStatus::Cancelled => "cancelled",
            TaskStatus::NeedsHumanCheck => "needs-human-check",
            _ => "already-terminal",
        };
        Ok(CancelTaskResult { task_id, outcome })
    }

    /// Stops the worker of `task_id` and of every non-terminal descendant, depth first.
    ///
    /// A Task whose worker cannot be confirmed stopped goes to `NeedsHumanCheck` and keeps its
    /// worktree; that failure propagates to the root of the cancel so the operator sees it.
    async fn cancel_tree(
        &self,
        task_id: &TaskId,
        origin: CancelOrigin,
    ) -> Result<TaskRecord, StorageError> {
        let mut confirmed_all = true;
        for child in self.subtasks.children(task_id).await? {
            let status = self.tasks.get(&child.task_id).await?.status;
            if !status.is_terminal() {
                let outcome =
                    Box::pin(self.cancel_tree(&child.task_id, CancelOrigin::Descendant)).await?;
                confirmed_all &= outcome.status.is_terminal();
            }
        }
        // A sibling failure may have woken the parent during another child's stop.
        // Complete the cancellation against the new state without restarting the cascade.
        let task = self.tasks.get(task_id).await?;
        if task.status.is_terminal() {
            return Ok(task);
        }
        let now = match &origin {
            CancelOrigin::Management(request) => request.timestamp_millis,
            _ => (self.clock)(),
        };
        // A `Queued` Task holds no resource lock and runs no worker: the FSM
        // only leaves it for `Running` or `Cancelled`. Its latest dispatch
        // row (and the evidence of the process that once served it) is
        // history, so there is nothing to stop and nothing to fence. Reading
        // that row as an active worker produced `Unconfirmed` and then a
        // `Queued -> NeedsHumanCheck` write the FSM rejects, which left a
        // resumed child impossible to cancel (#112 review).
        let (dispatch, worker) = if task.status == TaskStatus::Queued {
            (None, None)
        } else {
            let dispatch = self.subtasks.latest_dispatch(task_id).await?;
            let worker = if dispatch.is_some() {
                self.stops.evidence(task_id).await?
            } else {
                None
            };
            (dispatch, worker)
        };
        let verdict = match (&dispatch, &worker) {
            (None, _) => StopVerdict::Confirmed,
            (Some(active), Some(worker)) if worker.operation_id == active.operation_id => {
                if let Some(launcher) = &self.launcher {
                    let _ = launcher
                        .terminate(&LaunchedWorker {
                            pid: worker.pid,
                            process_start: worker.process_start.clone(),
                        })
                        .await;
                }
                self.await_stop_verdict(worker).await
            }
            // A crash between reservation and the evidence write does not prove a stop.
            _ => StopVerdict::Unconfirmed,
        };
        let wake_parent = !matches!(origin, CancelOrigin::Descendant);
        let transition = if verdict != StopVerdict::Confirmed || !confirmed_all {
            if task.status == TaskStatus::NeedsHumanCheck {
                return Ok(task);
            }
            let reason = if verdict != StopVerdict::Confirmed {
                "cancel requested but the worker stop is unconfirmed"
            } else {
                "a descendant's worker stop is unconfirmed"
            };
            let payload = serde_json::json!({
                "reason": reason,
                "verdict": format!("{verdict:?}"),
            })
            .to_string();
            // A resumed task can be suspended again from the same status, even
            // within one clock tick. Give each suspension its own outbox key.
            let revision = self
                .tasks
                .latest_event(task_id)
                .await?
                .map_or(task.updated_at_millis, |event| event.seq);
            TaskTransition {
                task_id: task_id.clone(),
                from: task.status,
                to: TaskStatus::NeedsHumanCheck,
                event_kind: "cancel_unconfirmed".to_string(),
                event_payload: payload,
                outbox_event_id: format!(
                    "cancel-unconfirmed-{task_id}-{}-{revision}",
                    task.status.as_str()
                ),
                outbox_topic: "task.orchestration".to_string(),
                timestamp_millis: now,
            }
        } else {
            match origin {
                CancelOrigin::Management(request) => TaskTransition {
                    from: task.status,
                    ..request
                },
                _ => TaskTransition {
                    task_id: task_id.clone(),
                    from: task.status,
                    to: TaskStatus::Cancelled,
                    event_kind: "cancel_confirmed".to_string(),
                    event_payload: serde_json::json!({ "stopped": "confirmed" }).to_string(),
                    outbox_event_id: format!("cancel-confirmed-{task_id}"),
                    outbox_topic: "task.orchestration".to_string(),
                    timestamp_millis: now,
                },
            }
        };
        let status = transition.to;
        // Both outcomes must still refer to the stop we requested. A stale
        // cancellation must neither suspend the new worker nor reclaim its files.
        let cancellation_dispatch = dispatch.as_ref().map(|dispatch| CancellationDispatch {
            operation_id: dispatch.operation_id.clone(),
            fencing_token: dispatch.fencing_token,
            worker,
        });
        self.tasks
            .commit_cancellation(transition, cancellation_dispatch)
            .await?;
        let outcome = TaskRecord {
            status,
            updated_at_millis: now,
            ..task
        };
        if status == TaskStatus::NeedsHumanCheck {
            return Ok(outcome);
        }
        // Only a confirmed stop authorizes reclaiming the worktree (RFC §2.6 item 1). A
        // worktree that cannot be removed (uncommitted changes) is kept, never forced: its
        // content may be exactly what a human needs to see.
        if dispatch.is_some()
            && let Some(worktrees) = &self.worktrees
            && let Err(error) = worktrees.remove(task_id).await
        {
            tracing::warn!(
                task_id = task_id.as_str(),
                %error,
                "a cancelled child keeps its worktree: the reclaim was refused"
            );
        }
        self.notify_parent(task_id, TaskStatus::Cancelled, wake_parent)
            .await?;
        Ok(outcome)
    }

    /// Drift Check (RFC 0006 §2.6 item 4, C-14): compares the child's worktree with its
    /// baseline and with the ledger.
    ///
    /// An uncommitted edit is unledgered by construction: octog exposes no commit tool, so a
    /// change still in the working tree was never made through a governed call. A new commit is
    /// ledgered only if the child ran at least one more governed tool than at baseline time;
    /// otherwise it appeared without a ledgered call and is unledgered too.
    pub async fn check_drift(
        &self,
        child_task_id: &TaskId,
    ) -> Result<DriftVerdict, crate::contracts::errors::StorageError> {
        let (Some(worktrees), Some(baselines)) = (&self.worktrees, &self.baselines) else {
            return Ok(DriftVerdict::NoBaseline);
        };
        let Some(baseline) = baselines.get(child_task_id).await? else {
            return Ok(DriftVerdict::NoBaseline);
        };
        let current = worktrees.state_of(child_task_id).await?;
        if !current.clean {
            return Ok(DriftVerdict::UnledgeredChanges {
                head: current.head,
                uncommitted: true,
            });
        }
        if current.head == baseline.head {
            return Ok(DriftVerdict::Unchanged);
        }
        if baselines.operation_count(child_task_id).await? > baseline.operation_count {
            Ok(DriftVerdict::Ledgered)
        } else {
            Ok(DriftVerdict::UnledgeredChanges {
                head: current.head,
                uncommitted: false,
            })
        }
    }

    /// Runs the Drift Check and blocks the flow on an unledgered change.
    ///
    /// Enforcement point: on [`DriftVerdict::UnledgeredChanges`] the child moves to
    /// `NeedsHumanCheck` with a `drift_detected` event and its worktree is kept as evidence;
    /// the flow does not continue (no reclaim, no review). Returns `true` when blocked.
    pub async fn enforce_drift(
        &self,
        child_task_id: &TaskId,
    ) -> Result<bool, crate::contracts::errors::StorageError> {
        let verdict = self.check_drift(child_task_id).await?;
        let DriftVerdict::UnledgeredChanges { head, uncommitted } = verdict else {
            return Ok(false);
        };
        let task = self.tasks.get(child_task_id).await?;
        if task.status.is_terminal() {
            return Ok(true);
        }
        self.tasks
            .commit_transition(TaskTransition {
                task_id: child_task_id.clone(),
                from: task.status,
                to: TaskStatus::NeedsHumanCheck,
                event_kind: "drift_detected".to_string(),
                event_payload: serde_json::json!({
                    "head": head,
                    "uncommitted": uncommitted,
                    "reason": "worktree changed without a ledgered tool call",
                })
                .to_string(),
                outbox_event_id: format!("drift-detected-{child_task_id}-{}", task.status.as_str()),
                outbox_topic: "task.orchestration".to_string(),
                timestamp_millis: (self.clock)(),
            })
            .await?;
        Ok(true)
    }

    /// Probe only the original snapshot. Reloading between polls could confirm
    /// a different process tree from the one checked at commit.
    async fn await_stop_verdict(&self, worker: &ProcessEvidence) -> StopVerdict {
        let deadline = tokio::time::Instant::now() + STOP_CONFIRMATION_BUDGET;
        loop {
            let verdict = self.stops.probe_snapshot(worker).await.verdict();
            if verdict == StopVerdict::Confirmed || tokio::time::Instant::now() >= deadline {
                return verdict;
            }
            tokio::time::sleep(STOP_CONFIRMATION_POLL).await;
        }
    }

    /// Starts the worker of a `Queued` child and returns its identity (RFC §2.2 dispatch).
    ///
    /// Order of record: `operations(Executing)` + dispatch mapping (one `BEGIN IMMEDIATE`) ->
    /// worktree allocation -> spawn -> fenced process evidence. A failure after the spawn
    /// leaves the Operation `Executing`, which restart reconciliation turns into `Unknown`
    /// without replay (C-07); the worker is never started twice for the same fencing token.
    pub async fn spawn_worker(
        &self,
        child_task_id: &TaskId,
        head: Option<&str>,
    ) -> Result<crate::contracts::orchestration::LaunchedWorker, ToolRefusal> {
        self.spawn_inner(child_task_id, SpawnSite::Owned(head), Some(false))
            .await
            .map(|spawned| spawned.worker)
    }

    /// Starts the worker of a `Queued` child **for a session** and returns what the child
    /// session needs (octog/octog#141 v2, decision 2).
    ///
    /// Same order of record as [`Self::spawn_worker`]; the only difference is the launch:
    /// the engine's isolated command with piped stdio through
    /// [`WorkerLauncher::launch_for_session`], so the caller can open the session on the
    /// process the launcher still owns. The path is decided from the launcher before anything
    /// is started (a harness without an engine keeps the bare launch) and reported by
    /// [`SpawnedChild::session`]: one call, one launch.
    pub async fn spawn_worker_with_session(
        &self,
        child_task_id: &TaskId,
        head: Option<&str>,
    ) -> Result<SpawnedChild, ToolRefusal> {
        self.spawn_inner(child_task_id, SpawnSite::Owned(head), None)
            .await
    }

    async fn spawn_inner(
        &self,
        child_task_id: &TaskId,
        site: SpawnSite<'_>,
        session: Option<bool>,
    ) -> Result<SpawnedChild, ToolRefusal> {
        // Legacy slots remain readable, but an invalid ID must not open an Attempt
        // or leave a dispatch Executing, even when no worktree adapter is wired.
        if !child_task_id.is_valid() {
            return Err(StorageError::Corrupt {
                reason: "invalid child task id".to_string(),
            }
            .into());
        }
        let Some(launcher) = &self.launcher else {
            return Err(ToolRefusal::Storage(
                crate::contracts::errors::StorageError::PreconditionFailed {
                    reason: "no worker launcher is configured".to_string(),
                },
            ));
        };
        let lineage =
            self.subtasks
                .lineage(child_task_id)
                .await?
                .ok_or(ToolRefusal::NotADescendant {
                    task_id: child_task_id.as_str().to_string(),
                })?;
        let agent = self
            .agents
            .resolve(&lineage.agent)
            .ok_or(ToolRefusal::UnknownAgent {
                agent: lineage.agent.clone(),
            })?;
        self.check_dispatch(&agent.executor.config.harness, true)?;
        let command = launcher.command_of(&agent.executor.config.harness).ok_or(
            ToolRefusal::UnknownAgent {
                agent: agent.executor.config.harness.clone(),
            },
        )?;
        let reservation = self
            .subtasks
            .reserve_dispatch(DispatchRequest {
                parent_task_id: lineage.parent_task_id.clone(),
                parent_attempt_id: lineage.parent_attempt_id.clone(),
                child_task_id: child_task_id.clone(),
                session_id: format!("child-{child_task_id}"),
                engine_id: agent.executor.config.harness.clone(),
                quota_limit: self.quota_limit,
                timestamp_millis: (self.clock)(),
            })
            .await
            .map_err(|refusal| match refusal {
                DispatchRefusal::Storage(error) => ToolRefusal::Storage(error),
                DispatchRefusal::Busy { child_task_id } => ToolRefusal::Busy {
                    child_task_id: TaskId::new(child_task_id.as_str().to_string()),
                },
                other => ToolRefusal::Storage(StorageError::PreconditionFailed {
                    reason: other.to_string(),
                }),
            })?;
        let dispatch = reservation.dispatch;
        let (workdir, owned) = match site {
            SpawnSite::Snapshot(path) => (path.to_string(), false),
            SpawnSite::Owned(head) => {
                let workdir = match &self.worktrees {
                    Some(worktrees) => worktrees.ensure(child_task_id, head).await?,
                    None => String::new(),
                };
                (workdir, true)
            }
        };
        // Drift Check baseline (C-14): taken after the worktree exists and before the worker
        // can touch it, so nothing the worker does is ever part of the baseline.
        if let (true, Some(worktrees), Some(baselines)) = (owned, &self.worktrees, &self.baselines)
        {
            let state = worktrees.state_of(child_task_id).await?;
            baselines
                .put(
                    WorktreeBaseline {
                        task_id: child_task_id.clone(),
                        head: state.head,
                        state_hash: state.state_hash,
                        operation_count: baselines.operation_count(child_task_id).await?,
                    },
                    (self.clock)(),
                )
                .await?;
        }
        let harness = agent.executor.config.harness.clone();
        let session = session.unwrap_or_else(|| launcher.supports_sessions(&harness));
        let permission_mode = permission_mode_for(lineage.purpose);
        let worker = if session {
            launcher
                .launch_for_session(&harness, &workdir, permission_mode)
                .await?
        } else {
            launcher.launch(&command, &workdir).await?
        };
        let committed = self
            .subtasks
            .record_worker_evidence(
                &dispatch.operation_id,
                dispatch.fencing_token,
                ProcessEvidence {
                    operation_id: dispatch.operation_id.clone(),
                    pid: worker.pid,
                    process_start: worker.process_start.clone(),
                    tree_snapshot: serde_json::json!([]).to_string(),
                    recorded_at_millis: (self.clock)(),
                },
            )
            .await;
        // No unevidenced orphan (v2 Forbidden): the process exists, so stop it before any
        // evidence failure surfaces. The caller still sees the error.
        let committed = match committed {
            Ok(committed) => committed,
            Err(error) => {
                let _ = launcher.terminate(&worker).await;
                return Err(error.into());
            }
        };
        if committed != crate::contracts::orchestration::FencedWrite::Committed {
            let _ = launcher.terminate(&worker).await;
            return Err(ToolRefusal::Storage(
                crate::contracts::errors::StorageError::PreconditionFailed {
                    reason: "worker evidence was rejected by the fencing token".to_string(),
                },
            ));
        }
        Ok(SpawnedChild {
            worker,
            harness,
            workdir,
            lineage,
            session,
        })
    }
}

/// Where a child's session runs (octog/octog#165 D3).
enum SpawnSite<'a> {
    /// The child's own worktree, created at `head` when missing.
    Owned(Option<&'a str>),
    /// A detached review snapshot the child must never leave; no worktree is allocated
    /// for the child and no Drift Check baseline is recorded (the snapshot is immutable
    /// and read-only, so there is nothing to compare against later).
    Snapshot(&'a str),
}

/// A reviewer child started by [`SubTaskOrchestrator::request_review`], with the snapshot
/// it reviews.
#[derive(Debug, Clone)]
pub struct SpawnedReviewer {
    /// The reviewer child, already launched in the snapshot path.
    pub spawned: SpawnedChild,
    /// The immutable snapshot the reviewer was given.
    pub snapshot: ReviewSnapshot,
    /// The implementer child's worktree, the place `apply` later checks for movement.
    pub implementer_workdir: String,
    /// Vendor the reviewer's harness declares (D7 side of the comparison).
    pub reviewer_vendor: String,
}

/// The fence language of the verdict block a reviewer must end its turn with.
pub const VERDICT_FENCE: &str = "octog-review";

/// How many reviewer children one snapshot may have under one parent (the first attempt
/// plus retries after a reviewer ended without a bound result).
const REVIEW_RETRY_LIMIT: u32 = 8;

/// The prompt a reviewer child receives: the snapshot identity it must echo, never a path
/// outside the snapshot (#165 T6-03).
fn review_prompt(snapshot: &ReviewSnapshot) -> String {
    format!(
        "Review the change in this detached snapshot (commit {commit}, base {base}). \
         Do not modify anything. End your reply with exactly one fenced `{fence}` block \
         containing JSON {{\"snapshot_id\":\"{snapshot}\",\"commit_sha\":\"{commit}\",\
         \"diff_digest\":\"{digest}\",\"accepted\":true|false,\"notes\":\"...\"}}. \
         Echo the three identity fields verbatim; a block that does not match is discarded.",
        fence = VERDICT_FENCE,
        snapshot = snapshot.snapshot_id,
        commit = snapshot.commit_sha,
        digest = snapshot.diff_digest,
        base = snapshot.base_commit,
    )
}

/// The parsed verdict block of a reviewer turn.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
struct VerdictBlock {
    snapshot_id: String,
    commit_sha: String,
    diff_digest: String,
    accepted: bool,
}

/// Parses the last fenced `octog-review` block of a reviewer's final text; `None` when there
/// is no such block or it does not carry the four required fields with the right types.
fn parse_verdict(output: &str) -> Option<VerdictBlock> {
    let open = format!("```{VERDICT_FENCE}");
    let mut found = None;
    let mut rest = output;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let end = after.find("```")?;
        found = serde_json::from_str::<VerdictBlock>(after[..end].trim()).ok();
        rest = &after[end + 3..];
    }
    found
}

impl<S, I, W, T> SubTaskOrchestrator<S, I, W, T>
where
    S: SubTaskRepository,
    I: AgentInbox,
    W: ParentWaitRepository,
    T: TaskRepository,
{
    /// Starts the mechanised review of one finished `implement` child (octog/octog#165).
    ///
    /// Enforcement, in order: the implementer is a descendant `implement` child in a terminal
    /// status; its worktree and its dispatch record exist (the record names the harness whose
    /// declared vendor is recorded on the snapshot, D7); a detached snapshot is taken at the
    /// implementer's `HEAD` against the commit its worktree started from; a reviewer agent is
    /// selected by rule (below); a `review`-purpose child is created through the same
    /// purpose admission as any dispatch and launched **in the snapshot path**, so no
    /// worktree of its own is ever allocated and the implementer's workdir never reaches it.
    /// Nothing is bound here: the verdict is bound by [`Self::bind_review_verdict`] from the
    /// reviewer's resolved identity, never from the model's text.
    ///
    /// Reviewer identity rule: the first declared agent, by name, that is not the
    /// implementer's agent and whose harness has both a declared vendor and a session path.
    /// A descriptor override that re-declares a harness under the implementer's vendor is
    /// therefore selectable, which is how the same-vendor case is produced without a third
    /// harness (#12 D-T6).
    pub async fn request_review(
        &self,
        parent: &ToolExecutionIdentity,
        request: ReviewRequest,
    ) -> Result<SpawnedReviewer, ReviewRequestRefusal> {
        let Some(review) = &self.review else {
            return Err(ReviewRequestRefusal::Unavailable);
        };
        let Some(launcher) = &self.launcher else {
            return Err(ReviewRequestRefusal::Unavailable);
        };
        let child_task_id = TaskId::new(request.child_task_id.clone());
        if !child_task_id.is_valid() {
            return Err(ReviewRequestRefusal::NotADescendant {
                task_id: request.child_task_id.clone(),
            });
        }
        self.require_descendant(parent, &child_task_id)
            .await
            .map_err(|_| ReviewRequestRefusal::NotADescendant {
                task_id: request.child_task_id.clone(),
            })?;
        let lineage = self
            .subtasks
            .lineage(&child_task_id)
            .await
            .map_err(ReviewRequestRefusal::Storage)?
            .ok_or(ReviewRequestRefusal::NotADescendant {
                task_id: request.child_task_id.clone(),
            })?;
        if lineage.purpose != Purpose::Implement {
            return Err(ReviewRequestRefusal::NotAnImplementer {
                task_id: request.child_task_id.clone(),
            });
        }
        let status = self
            .tasks
            .get(&child_task_id)
            .await
            .map_err(ReviewRequestRefusal::Storage)?
            .status;
        if !status.is_terminal() {
            return Err(ReviewRequestRefusal::ChildNotFinished {
                task_id: request.child_task_id.clone(),
            });
        }
        let Some(worktrees) = &self.worktrees else {
            return Err(ReviewRequestRefusal::NoWorktree {
                task_id: request.child_task_id.clone(),
            });
        };
        let implementer_workdir = worktrees
            .ensure(&child_task_id, None)
            .await
            .map_err(ReviewRequestRefusal::Storage)?;
        let dispatch = self
            .subtasks
            .latest_dispatch(&child_task_id)
            .await
            .map_err(ReviewRequestRefusal::Storage)?
            .ok_or(ReviewRequestRefusal::NoCommit {
                task_id: request.child_task_id.clone(),
            })?;
        let implementer_vendor = launcher
            .command_of(&dispatch.engine_id)
            .and_then(|command| command.vendor)
            .filter(|vendor| !vendor.trim().is_empty());
        let Some(implementer_vendor) = implementer_vendor else {
            return Err(ReviewRequestRefusal::NoReviewer {
                implementer: String::new(),
            });
        };
        // The base of the diff is the commit the child's worktree started from, recorded
        // before the worker could touch anything (C-14 baseline).
        let base = self
            .baselines
            .as_ref()
            .ok_or(ReviewRequestRefusal::NoCommit {
                task_id: request.child_task_id.clone(),
            })?
            .get(&child_task_id)
            .await
            .map_err(ReviewRequestRefusal::Storage)?
            .map(|baseline| baseline.head)
            .ok_or(ReviewRequestRefusal::NoCommit {
                task_id: request.child_task_id.clone(),
            })?;
        let snapshot = review
            .snapshots
            .snapshot(
                &child_task_id,
                &implementer_workdir,
                &base,
                Some(&implementer_vendor),
            )
            .await
            .map_err(|error| ReviewRequestRefusal::Snapshot(error.to_string()))?;
        if snapshot.commit_sha == base {
            return Err(ReviewRequestRefusal::NoCommit {
                task_id: request.child_task_id.clone(),
            });
        }
        // The snapshot id names the commit, so a bound result under it means this commit was
        // already reviewed; a pending request for it means a reviewer is already running. A
        // pending snapshot whose reviewer child is terminal (its launch or session failed
        // before anything was bound) is not a running review: the same commit may be sent
        // again, and the earlier child's own terminal record keeps the retry distinguishable.
        if review
            .results
            .result_of(&snapshot.snapshot_id)
            .await
            .map_err(ReviewRequestRefusal::Storage)?
            .is_some()
            || self
                .reviewer_running(&parent.task_id, &snapshot.snapshot_id)
                .await?
        {
            return Err(ReviewRequestRefusal::AlreadyReviewed {
                snapshot_id: snapshot.snapshot_id,
            });
        }
        let reviewer = self
            .agents
            .list()
            .into_iter()
            .filter(|agent| agent.name != lineage.agent)
            .find(|agent| {
                launcher
                    .command_of(&agent.executor.config.harness)
                    .and_then(|command| command.vendor)
                    .is_some_and(|vendor| !vendor.trim().is_empty())
                    && launcher.supports_sessions(&agent.executor.config.harness)
            })
            .ok_or(ReviewRequestRefusal::NoReviewer {
                implementer: implementer_vendor.clone(),
            })?;
        let purpose = self
            .authorized_purpose(
                parent,
                &reviewer.name,
                tool_names::REQUEST_REVIEW,
                Some(Purpose::Review),
            )
            .await
            .map_err(|error| match error {
                AuthorizedPurposeError::Storage(error) => ReviewRequestRefusal::Storage(error),
                AuthorizedPurposeError::PurposeNotCovered { .. } => {
                    ReviewRequestRefusal::Unavailable
                }
            })?;
        let (title, reviewer_child) = self
            .fresh_reviewer_slot(&parent.task_id, &snapshot.snapshot_id)
            .await
            .map_err(ReviewRequestRefusal::Storage)?;
        let outcome = self
            .subtasks
            .create_child(CreateChildRequest {
                lineage: SubTaskLineage {
                    task_id: reviewer_child.clone(),
                    parent_task_id: parent.task_id.clone(),
                    parent_attempt_id: parent.attempt_id.clone(),
                    root_task_id: parent.root_task_id.clone(),
                    title,
                    agent: reviewer.name.clone(),
                    purpose,
                    snapshot_hash: parent.snapshot_hash.clone(),
                    prompt: review_prompt(&snapshot),
                },
                quota_limit: self.quota_limit,
                timestamp_millis: (self.clock)(),
            })
            .await
            .map_err(|refusal| ReviewRequestRefusal::Create(refusal.to_string()))?;
        if let CreateChildOutcome::Existing(_) = outcome {
            return Err(ReviewRequestRefusal::AlreadyReviewed {
                snapshot_id: snapshot.snapshot_id.clone(),
            });
        }
        let spawned = match self
            .spawn_inner(
                &reviewer_child,
                SpawnSite::Snapshot(&snapshot.worktree_path),
                Some(true),
            )
            .await
        {
            Ok(spawned) => spawned,
            Err(refusal) => {
                // The never-started reviewer must not stay pending: its child is closed as
                // failed so a retry of the same commit is admitted.
                if let Err(error) = self.fail_child(&reviewer_child, &refusal.to_string()).await {
                    tracing::error!(child = %reviewer_child, %error, "failed reviewer could not be closed");
                }
                return Err(ReviewRequestRefusal::Launch(refusal));
            }
        };
        // The snapshot row is the pending marker of this review; when it cannot be written
        // the launched reviewer has nothing to bind to, so it is stopped and closed rather
        // than left running undriven (it would also block every retry of the commit).
        if let Err(error) = review.results.create(snapshot.clone()).await {
            let stopped = matches!(
                self.stop_child_worker(&reviewer_child).await,
                Ok(StopVerdict::Confirmed)
            );
            if !stopped {
                tracing::error!(child = %reviewer_child, "unrecorded reviewer stop unconfirmed; the dispatch stays Executing for restart reconciliation");
            } else if let Err(close_error) = self.complete_child(&reviewer_child, None, true).await
            {
                tracing::error!(child = %reviewer_child, %close_error, "unrecorded reviewer could not be closed");
            }
            return Err(ReviewRequestRefusal::Storage(error));
        }
        let reviewer_vendor = launcher
            .command_of(&spawned.harness)
            .and_then(|command| command.vendor)
            .unwrap_or_default();
        Ok(SpawnedReviewer {
            spawned,
            snapshot,
            implementer_workdir,
            reviewer_vendor,
        })
    }

    /// Whether the reviewer child of `snapshot_id` created by `parent` is still non-terminal.
    ///
    /// A retry of a commit whose earlier reviewer ended without a bound result is named
    /// `review-<snapshot_id>-2`, `-3`, ...; any such child still non-terminal means a
    /// reviewer is running. `false` when no reviewer child exists or all are terminal.
    async fn reviewer_running(
        &self,
        parent: &TaskId,
        snapshot_id: &str,
    ) -> Result<bool, StorageError> {
        for attempt in 1..=REVIEW_RETRY_LIMIT {
            let title = Self::reviewer_title(snapshot_id, attempt);
            let reviewer = self.child_task_id(parent, &title).await?;
            match self.tasks.get(&reviewer).await {
                Ok(task) if !task.status.is_terminal() => return Ok(true),
                Err(StorageError::NotFound { .. }) => break,
                Err(error) => return Err(error),
                Ok(_) => {}
            }
        }
        Ok(false)
    }

    /// The first reviewer title for `snapshot_id` under `parent` whose Task does not exist
    /// yet, and the id that title resolves to. `reviewer_title` names the attempt. An
    /// earlier attempt that is still non-terminal means a reviewer is running: the slot is
    /// `Conflict`, which closes the check-then-act window between `reviewer_running` and
    /// the child's creation for a concurrent request on the same parent.
    async fn fresh_reviewer_slot(
        &self,
        parent: &TaskId,
        snapshot_id: &str,
    ) -> Result<(String, TaskId), StorageError> {
        for attempt in 1..=REVIEW_RETRY_LIMIT {
            let title = Self::reviewer_title(snapshot_id, attempt);
            let reviewer = self.child_task_id(parent, &title).await?;
            match self.tasks.get(&reviewer).await {
                Err(StorageError::NotFound { .. }) => return Ok((title, reviewer)),
                Err(error) => return Err(error),
                Ok(task) if !task.status.is_terminal() => {
                    return Err(StorageError::Conflict {
                        resource: format!("a reviewer of {snapshot_id} is still running"),
                    });
                }
                Ok(_) => {}
            }
        }
        Err(StorageError::Conflict {
            resource: format!("review of {snapshot_id} was retried too often"),
        })
    }

    /// Hands a launched reviewer to the run driver, which runs its governed turn.
    pub fn park_reviewer(&self, reviewer: SpawnedReviewer) {
        // A poisoned lock still holds the queue; the reviewer is never dropped silently.
        self.pending_reviewers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(reviewer);
    }

    /// Takes every reviewer launched since the last call.
    pub fn take_reviewers(&self) -> Vec<SpawnedReviewer> {
        let mut pending = self
            .pending_reviewers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *pending)
    }

    /// The title of the `attempt`-th reviewer of `snapshot_id`: `review-<id>`, then `-2`, `-3`, ...
    fn reviewer_title(snapshot_id: &str, attempt: u32) -> String {
        if attempt == 1 {
            format!("review-{snapshot_id}")
        } else {
            format!("review-{snapshot_id}-{attempt}")
        }
    }

    /// Binds the reviewer's verdict to its snapshot and applies it (octog/octog#165 D3/D4).
    ///
    /// Enforcement, in order: the verdict block must parse and name exactly the snapshot's
    /// `(snapshot_id, commit_sha, diff_digest)`; the reviewer vendor is the **resolved**
    /// harness vendor of the reviewer child's dispatch, never a field of the text; the
    /// coordinator's bind enforces the vendor rule (same vendor needs the operator release,
    /// unknown vendor is refused, a second result is `AlreadyReviewed`); and `apply` runs
    /// **before** the caller is told the verdict, so an implementer that moved on is
    /// reported as `ImplementerMovedOn`, never as accepted.
    pub async fn bind_review_verdict(
        &self,
        reviewer_task_id: &TaskId,
        snapshot: &ReviewSnapshot,
        reviewer_output: &str,
        implementer_workdir: &str,
    ) -> Result<ReviewOutcome, StorageError> {
        let refused = |refusal: ReviewRefusal, digest: Option<String>| ReviewOutcome {
            snapshot_id: snapshot.snapshot_id.clone(),
            commit_sha: snapshot.commit_sha.clone(),
            diff_digest: snapshot.diff_digest.clone(),
            reviewer_task_id: reviewer_task_id.as_str().to_string(),
            verdict: "refused".to_string(),
            refusal: Some(refusal.to_string()),
            verdict_digest: digest,
        };
        let Some(review) = &self.review else {
            return Ok(refused(
                ReviewRefusal::UnknownSnapshot(snapshot.snapshot_id.clone()),
                None,
            ));
        };
        let Some(verdict) = parse_verdict(reviewer_output) else {
            return Ok(refused(
                ReviewRefusal::NoVerdict(snapshot.snapshot_id.clone()),
                None,
            ));
        };
        if verdict.snapshot_id != snapshot.snapshot_id
            || verdict.commit_sha != snapshot.commit_sha
            || verdict.diff_digest != snapshot.diff_digest
        {
            return Ok(refused(
                ReviewRefusal::StaleResult {
                    snapshot_id: snapshot.snapshot_id.clone(),
                },
                None,
            ));
        }
        let dispatch = self.subtasks.latest_dispatch(reviewer_task_id).await?;
        let Some(dispatch) = dispatch else {
            return Ok(refused(
                ReviewRefusal::UnknownSnapshot(snapshot.snapshot_id.clone()),
                None,
            ));
        };
        let reviewer_vendor = self
            .launcher
            .as_ref()
            .and_then(|launcher| launcher.command_of(&dispatch.engine_id))
            .and_then(|command| command.vendor)
            .filter(|vendor| !vendor.trim().is_empty())
            .map(|vendor| vendor.trim().to_string());
        let refused_vendor = reviewer_vendor.clone().unwrap_or_default();
        let result = ReviewResult {
            snapshot_id: snapshot.snapshot_id.clone(),
            commit_sha: snapshot.commit_sha.clone(),
            diff_digest: snapshot.diff_digest.clone(),
            reviewer_engine_id: dispatch.engine_id,
            reviewer_vendor,
            accepted: verdict.accepted,
            vendor_release_by: None,
        };
        let coordinator = crate::runtime::review::ReviewCoordinator::new(
            Arc::clone(&review.snapshots),
            Arc::clone(&review.results),
        );
        let run_id = self
            .subtasks
            .lineage(reviewer_task_id)
            .await?
            .map(|lineage| lineage.root_task_id.as_str().to_string())
            .unwrap_or_default();
        // The digest names the verdict the reviewer gave, whatever octog then decides about
        // it: a release issued for this digest releases exactly this result (D4).
        let digest = crate::runtime::review::verdict_digest(
            &run_id,
            &snapshot.snapshot_id,
            &snapshot.commit_sha,
            &snapshot.diff_digest,
            verdict.accepted,
        );
        let release = review
            .release
            .as_ref()
            .filter(|release| release.run_id == run_id)
            .map(|release| (release, review.operator.as_str()));
        if let Err(error) = coordinator.bind(result, release).await {
            return match error {
                crate::runtime::review::ReviewError::Storage(error) => Err(error),
                crate::runtime::review::ReviewError::Refused(refusal) => {
                    Ok(refused(refusal, Some(digest)))
                }
                crate::runtime::review::ReviewError::ReleaseMismatch => Ok(refused(
                    ReviewRefusal::VendorReleaseRequired {
                        vendor: refused_vendor.clone(),
                    },
                    Some(digest),
                )),
            };
        }
        let accepted = match coordinator
            .apply(&snapshot.snapshot_id, implementer_workdir)
            .await
        {
            Ok(accepted) => accepted,
            Err(crate::runtime::review::ReviewError::Storage(error)) => return Err(error),
            Err(crate::runtime::review::ReviewError::Refused(refusal)) => {
                return Ok(refused(refusal, Some(digest)));
            }
            Err(crate::runtime::review::ReviewError::ReleaseMismatch) => {
                return Ok(refused(
                    ReviewRefusal::VendorReleaseRequired {
                        vendor: refused_vendor.clone(),
                    },
                    Some(digest),
                ));
            }
        };
        Ok(ReviewOutcome {
            snapshot_id: snapshot.snapshot_id.clone(),
            commit_sha: snapshot.commit_sha.clone(),
            diff_digest: snapshot.diff_digest.clone(),
            reviewer_task_id: reviewer_task_id.as_str().to_string(),
            verdict: if accepted { "accepted" } else { "rejected" }.to_string(),
            refusal: None,
            verdict_digest: Some(digest),
        })
    }

    /// The launcher that owns every started child process, when one is configured.
    pub fn launcher(&self) -> Option<Arc<dyn WorkerLauncher>> {
        self.launcher.clone()
    }

    /// The current status of a Task, for the child session's one-writer check.
    pub async fn task_status(&self, task_id: &TaskId) -> Result<TaskStatus, StorageError> {
        Ok(self.tasks.get(task_id).await?.status)
    }

    /// The purpose a dispatched child runs under, decided against the standing
    /// authorization (RFC §2.3, C-11 / C-19 / C-23).
    ///
    /// The dispatch tool must be inside the caller's grant, and the child runs under the
    /// requested purpose when the grant covers it. A read-only or absent grant therefore
    /// refuses a dispatch that would run an `implement` child, naming the requested purpose
    /// (D-T12, #186), and a read-only child can never widen itself through a child of its
    /// own. Without a grant the caller's own lineage purpose is inherited, so the boundary
    /// stays closed for a Task that was never authorized to dispatch.
    async fn authorized_purpose(
        &self,
        parent: &ToolExecutionIdentity,
        agent: &str,
        tool: &str,
        requested: Option<Purpose>,
    ) -> Result<Purpose, AuthorizedPurposeError> {
        let caller = self
            .caller_purpose(parent)
            .await
            .map_err(AuthorizedPurposeError::Storage)?;
        let now = (self.clock)();
        // Issuance scope (RFC §2.3 item 1): the grant is bound to this Task/Attempt the
        // first time the Attempt dispatches, recording the issuance context. `bind` is
        // idempotent for an identical bundle and refuses any widening, so a second dispatch
        // in the same Attempt re-binds the same bundle and changes nothing.
        // Bound only once per Attempt: re-issuing with a fresh expiry would be a TTL
        // extension, which the store refuses (bundles only tighten).
        let unbound = self
            .auth
            .get(&parent.task_id, &parent.attempt_id)
            .await?
            .is_none();
        if unbound && let Some(grant) = &self.operator_grant {
            let bundle = StandingAuthorization {
                task_id: parent.task_id.clone(),
                attempt_id: parent.attempt_id.clone(),
                principal: grant.principal.clone(),
                harness_id: grant.harness_id.clone(),
                purpose: grant.purpose,
                tool_set: grant.tool_set.clone(),
                expires_at_millis: now.saturating_add(grant.ttl_millis),
            };
            self.auth.bind(bundle).await.map_err(|refusal| {
                AuthorizedPurposeError::Storage(
                    crate::contracts::errors::StorageError::PreconditionFailed {
                        reason: refusal.to_string(),
                    },
                )
            })?;
        }
        match self
            .auth
            .decide(&parent.task_id, &parent.attempt_id, caller, tool, true, now)
            .await
            .map_err(AuthorizedPurposeError::Storage)?
        {
            AuthorizationDecision::Allowed => {
                let _ = agent;
                match requested {
                    None => Ok(caller),
                    Some(purpose) => {
                        // Fail-closed narrowing: the requested purpose must be covered by the
                        // bound grant. With the flat purpose set, coverage means equality, or a
                        // read-only request under an `implement` grant (the widest category).
                        let covered = self
                            .auth
                            .get(&parent.task_id, &parent.attempt_id)
                            .await?
                            .map(|bundle| {
                                purpose == bundle.purpose
                                    || (bundle.purpose == Purpose::Implement
                                        && purpose.is_read_only())
                            })
                            .unwrap_or(false);
                        if covered {
                            Ok(purpose)
                        } else {
                            Err(AuthorizedPurposeError::PurposeNotCovered {
                                purpose: purpose.as_str().to_string(),
                            })
                        }
                    }
                }
            }
            AuthorizationDecision::Denied { .. } => match requested {
                // An explicit request names its purpose in the refusal; the bundle or agent
                // declaration never widens the grant (AGENTS.md invariant 9, D-T12 T12-02).
                Some(purpose) => Err(AuthorizedPurposeError::PurposeNotCovered {
                    purpose: purpose.as_str().to_string(),
                }),
                None => {
                    let _ = agent;
                    Err(AuthorizedPurposeError::Storage(
                        crate::contracts::errors::StorageError::PreconditionFailed {
                            reason: format!(
                                "{tool} denied: no standing authorization covers it for this Attempt"
                            ),
                        },
                    ))
                }
            },
        }
    }

    /// The purpose the calling Task runs under.
    ///
    /// A child Task carries its purpose in its lineage; a Task with no lineage is the root
    /// of the tree and runs as `implement`. This is the boundary C-19/C-23 enforce: a
    /// read-only child may not run a write-class tool, whatever it asks for.
    async fn caller_purpose(
        &self,
        parent: &ToolExecutionIdentity,
    ) -> Result<Purpose, crate::contracts::errors::StorageError> {
        Ok(self
            .subtasks
            .lineage(&parent.task_id)
            .await?
            .map_or(Purpose::Implement, |lineage| lineage.purpose))
    }

    /// Refuses an address that is not inside the caller's subtree.
    ///
    /// A Task is addressable when its lineage names the caller's root; the root itself is
    /// never cancellable or readable through the `sys_*` tools (RFC §1.2 D2: "the aggregate
    /// root is `root_task_id`").
    async fn require_descendant(
        &self,
        parent: &ToolExecutionIdentity,
        task_id: &TaskId,
    ) -> Result<(), ToolRefusal> {
        if task_id == &parent.task_id || task_id == &parent.root_task_id {
            return Err(ToolRefusal::NotADescendant {
                task_id: task_id.as_str().to_string(),
            });
        }
        let Some(lineage) = self.subtasks.lineage(task_id).await? else {
            return Err(ToolRefusal::NotADescendant {
                task_id: task_id.as_str().to_string(),
            });
        };
        if lineage.root_task_id != parent.root_task_id {
            return Err(ToolRefusal::NotADescendant {
                task_id: task_id.as_str().to_string(),
            });
        }
        Ok(())
    }

    /// Runs one command line through the platform shell (RFC §1.5 `sys_os_shell`, C-22).
    ///
    /// Enforcement, in order: the caller's purpose (a read-only child may not run a
    /// write-class command, denied with zero execution), then the process boundary
    /// (`env_clear` + host allowlist, own process group on Unix, whole-tree kill on cancel).
    /// The `PermissionHandler` and the `Executing` ledger row are applied by the governed
    /// executor upstream of this method; this method has no path around them.
    pub async fn os_shell(
        &self,
        parent: &ToolExecutionIdentity,
        request: OsShellRequest,
    ) -> Result<OsShellResult, ToolRefusal> {
        let write_class = shell_command_is_write_class(&request.command);
        let purpose = self.caller_purpose(parent).await?;
        if write_class && purpose.is_read_only() {
            return Err(ToolRefusal::ReadOnlyPurpose {
                purpose: purpose.as_str().to_string(),
            });
        }
        let output = run_shell(&request.command).await;
        Ok(output)
    }

    /// Parks the parent at the end of a brain turn that left non-terminal descendants.
    pub async fn park_parent(
        &self,
        parent: &ToolExecutionIdentity,
    ) -> Result<bool, crate::contracts::errors::StorageError> {
        let children = self.subtasks.children(&parent.task_id).await?;
        let pending = has_pending_children(&self.tasks, &children).await?;
        if !pending {
            return Ok(false);
        }
        let now = (self.clock)();
        self.waits
            .park(
                ParentWait {
                    parent_task_id: parent.task_id.clone(),
                    parent_attempt_id: parent.attempt_id.clone(),
                    deadline_millis: now.saturating_add(self.ask_timeout_millis),
                },
                now,
            )
            .await?;
        Ok(true)
    }

    /// Binds the root Task of one `octog run` and opens its first Attempt.
    ///
    /// Enforcement point: the root Task is created only through the Task repository (no
    /// direct storage write), every transition follows the FSM through `commit_transition`
    /// with its event and outbox row in the same transaction, and the Attempt opens in its
    /// own `BEGIN IMMEDIATE` transaction before any turn is driven. The returned identity
    /// is the durable context of every `sys_*` call the brain makes in this Attempt.
    ///
    /// `admission` is the `BrainReadiness::admission_tag` of the run: `Some` only for a
    /// development run admitted without a manifest answer (RFC 0057 amendment 2027-01-02),
    /// in which case both root events carry `"admission": "<tag>"` so a ledger reader can
    /// tell the run apart from an attested one without trusting any report.
    pub async fn bind_root(
        &self,
        goal: &str,
        snapshot_hash: &str,
        admission: Option<&str>,
    ) -> Result<ToolExecutionIdentity, crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        let digest = crate::kernel::json_digest::canonical_sha256(&serde_json::json!([
            goal,
            now.to_string()
        ]));
        let task_id = TaskId::new(format!("run.{digest}"));
        self.tasks
            .create(crate::contracts::ports::CreateTaskRequest {
                task_id: task_id.clone(),
                status: TaskStatus::Created,
                created_at_millis: now,
            })
            .await?;
        let transition = |from: TaskStatus, to: TaskStatus, kind: &str, outbox_id: String| {
            let mut event_payload = serde_json::json!({ "goal_chars": goal.len() });
            if let Some(tag) = admission {
                event_payload["admission"] = serde_json::Value::String(tag.to_string());
            }
            crate::contracts::ports::TaskTransition {
                task_id: task_id.clone(),
                from,
                to,
                event_kind: kind.to_string(),
                event_payload: event_payload.to_string(),
                outbox_event_id: outbox_id,
                outbox_topic: "task.orchestration".to_string(),
                timestamp_millis: (self.clock)(),
            }
        };
        self.tasks
            .commit_transition(transition(
                TaskStatus::Created,
                TaskStatus::Queued,
                "run.queued",
                format!("run-queued-{task_id}"),
            ))
            .await?;
        self.tasks
            .commit_transition(transition(
                TaskStatus::Queued,
                TaskStatus::Running,
                "run.started",
                format!("run-started-{task_id}"),
            ))
            .await?;
        let session_id = format!("run-{task_id}");
        let attempt_id = AttemptId::new(format!("attempt-run-{task_id}-{}", (self.clock)()));
        self.subtasks
            .open_attempt(&task_id, &attempt_id, &session_id, "run", (self.clock)())
            .await?;
        Ok(ToolExecutionIdentity {
            task_id: task_id.clone(),
            attempt_id,
            root_task_id: task_id,
            snapshot_hash: snapshot_hash.to_string(),
        })
    }

    /// Parks the run root in `WaitingChildren` once its turn ended after a dispatch
    /// handle (RFC §2.1). The deadline is the configured `ask_timeout`.
    pub async fn park_root(
        &self,
        root: &ToolExecutionIdentity,
    ) -> Result<ParkOutcome, crate::contracts::errors::StorageError> {
        self.park_root_with_deadline(root, (self.clock)().saturating_add(self.ask_timeout_millis))
            .await
    }

    /// Re-parks a root that was woken by a child failure and still has non-terminal
    /// descendants (RFC §2.1 boundary bullet). Enforcement point: the wait deadline is
    /// the one persisted by the previous park, never `now + ask_timeout`, so repeated
    /// failures cannot defer the `NeedsHumanCheck` valve (#136 A-09). The root must be
    /// `Running` and the attempt must be the one the caller opened for the resumed turn.
    pub async fn repark_root(
        &self,
        resumed: &ToolExecutionIdentity,
    ) -> Result<ParkOutcome, crate::contracts::errors::StorageError> {
        let deadline = match self.waits.wait(&resumed.task_id).await? {
            Some(wait) => wait.deadline_millis,
            None => (self.clock)().saturating_add(self.ask_timeout_millis),
        };
        self.park_root_with_deadline(resumed, deadline).await
    }

    async fn park_root_with_deadline(
        &self,
        root: &ToolExecutionIdentity,
        deadline_millis: u64,
    ) -> Result<ParkOutcome, crate::contracts::errors::StorageError> {
        self.waits
            .park(
                ParentWait {
                    parent_task_id: root.task_id.clone(),
                    parent_attempt_id: root.attempt_id.clone(),
                    deadline_millis,
                },
                (self.clock)(),
            )
            .await
    }

    /// Closes the park / child-completion race (RFC §2.1).
    ///
    /// Must be called right after [`Self::park_root`] returned `Parked`: a child that
    /// completed before the park delivered its entry to a `Running` parent and so never
    /// woke it. This re-checks, under one write lock, whether every child already reported
    /// and wakes the root in that case. Idempotent: a second call sees no live wait.
    pub async fn reconcile_wake(
        &self,
        root: &ToolExecutionIdentity,
    ) -> Result<WakeOutcome, crate::contracts::errors::StorageError> {
        self.waits.wake_settled(&root.task_id, (self.clock)()).await
    }

    /// Waits until a parked root leaves `WaitingChildren` (a child woke it, or it was
    /// cancelled / timed out). Enforces the persisted wait deadline itself, so a run does not
    /// require a separately started watchdog service. On deadline cancellation, the parked
    /// root is left in `WaitingChildren` for restart reconciliation. Returns the status
    /// observed.
    pub async fn await_wake(
        &self,
        root: &ToolExecutionIdentity,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<TaskStatus, crate::contracts::errors::StorageError> {
        let deadline = self
            .waits
            .wait(&root.task_id)
            .await?
            .map(|wait| wait.deadline_millis);
        loop {
            let status = self.tasks.get(&root.task_id).await?.status;
            if status != TaskStatus::WaitingChildren {
                return Ok(status);
            }
            if deadline.is_some_and(|deadline| (self.clock)() >= deadline) {
                let _ = self.waits.time_out(&root.task_id, (self.clock)()).await?;
                return Ok(self.tasks.get(&root.task_id).await?.status);
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Ok(TaskStatus::WaitingChildren),
                () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
    }

    /// Opens the next Attempt of a woken root and moves it back to `Running`.
    pub async fn rewake_root(
        &self,
        root_task_id: &TaskId,
        snapshot_hash: &str,
    ) -> Result<ToolExecutionIdentity, crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        self.tasks
            .commit_transition(crate::contracts::ports::TaskTransition {
                task_id: root_task_id.clone(),
                from: TaskStatus::Queued,
                to: TaskStatus::Running,
                event_kind: "run.resumed".to_string(),
                event_payload: serde_json::json!({}).to_string(),
                outbox_event_id: format!("run-resumed-{root_task_id}-{}", now),
                outbox_topic: "task.orchestration".to_string(),
                timestamp_millis: now,
            })
            .await?;
        self.open_root_attempt(root_task_id, snapshot_hash).await
    }

    /// Opens the next Attempt of a root that is already `Running` (no state transition).
    ///
    /// Used when a root ends its turn without parking, for example because every reserved
    /// child failed to launch and already reported back. The previous Attempt must have
    /// been ended by the caller, or the two-plane rule refuses the open.
    pub async fn open_root_attempt(
        &self,
        root_task_id: &TaskId,
        snapshot_hash: &str,
    ) -> Result<ToolExecutionIdentity, crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        // The previous turn is over: close its Attempt so the root never has two open ones.
        self.subtasks.end_attempt(root_task_id, now).await?;
        let session_id = format!("run-{root_task_id}");
        let attempt_id = AttemptId::new(format!("attempt-run-{root_task_id}-{now}"));
        self.subtasks
            .open_attempt(root_task_id, &attempt_id, &session_id, "wake", now)
            .await?;
        Ok(ToolExecutionIdentity {
            task_id: root_task_id.clone(),
            attempt_id,
            root_task_id: root_task_id.clone(),
            snapshot_hash: snapshot_hash.to_string(),
        })
    }

    /// Moves the root Task to `Completed` at the end of a successful run.
    pub async fn complete_root(
        &self,
        root_task_id: &TaskId,
        summary: &str,
    ) -> Result<(), crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        self.tasks
            .commit_transition(crate::contracts::ports::TaskTransition {
                task_id: root_task_id.clone(),
                from: TaskStatus::Running,
                to: TaskStatus::Completed,
                event_kind: "run.completed".to_string(),
                event_payload: serde_json::json!({ "summary_chars": summary.len() }).to_string(),
                outbox_event_id: format!("run-completed-{root_task_id}"),
                outbox_topic: "task.orchestration".to_string(),
                timestamp_millis: now,
            })
            .await?;
        self.subtasks.end_attempt(root_task_id, now).await?;
        Ok(())
    }

    /// Ends a child whose worker could not be launched: the reserved dispatch and Attempt
    /// are closed under the child's fencing token, the never-started child Task reaches a
    /// terminal failure state, and the parent is woken with a failed inbox entry. The launch
    /// refusal class is kept as the event payload.
    pub async fn fail_child(
        &self,
        child_task_id: &TaskId,
        refusal: &str,
    ) -> Result<(), crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        if let Some(dispatch) = self.subtasks.latest_dispatch(child_task_id).await? {
            let committed = self
                .subtasks
                .complete_dispatch(
                    &dispatch.operation_id,
                    dispatch.fencing_token,
                    crate::contracts::ports::OperationOutcome::Failed,
                    now,
                )
                .await?;
            if committed != crate::contracts::orchestration::FencedWrite::Committed {
                return Err(StorageError::Conflict {
                    resource: format!(
                        "dispatch {} of {child_task_id} was fenced out",
                        dispatch.operation_id.as_str()
                    ),
                });
            }
        }
        self.subtasks.end_attempt(child_task_id, now).await?;
        let task = self.tasks.get(child_task_id).await?;
        if !task.status.is_terminal() {
            self.tasks
                .commit_transition(crate::contracts::ports::TaskTransition {
                    task_id: child_task_id.clone(),
                    from: task.status,
                    to: TaskStatus::Failed,
                    event_kind: "child.launch.failed".to_string(),
                    event_payload: serde_json::json!({
                        "error_class": refusal.split(':').next().unwrap_or("launch"),
                    })
                    .to_string(),
                    outbox_event_id: format!("child-launch-failed-{child_task_id}-{now}"),
                    outbox_topic: "task.orchestration".to_string(),
                    timestamp_millis: now,
                })
                .await?;
        }
        self.notify_parent(child_task_id, TaskStatus::Failed, true)
            .await?;
        Ok(())
    }

    /// Moves the root Task to `Failed` and closes its Attempt when a brain turn ends in
    /// an error (a denied dispatch, a transport failure). The error class is recorded,
    /// never the model output, so the operator can see why the run stopped.
    pub async fn fail_root(
        &self,
        root_task_id: &TaskId,
        error_class: &str,
    ) -> Result<(), crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        let task = self.tasks.get(root_task_id).await?;
        if task.status == TaskStatus::Running {
            self.tasks
                .commit_transition(crate::contracts::ports::TaskTransition {
                    task_id: root_task_id.clone(),
                    from: TaskStatus::Running,
                    to: TaskStatus::Failed,
                    event_kind: "run.failed".to_string(),
                    event_payload: serde_json::json!({ "error_class": error_class }).to_string(),
                    outbox_event_id: format!("run-failed-{root_task_id}"),
                    outbox_topic: "task.orchestration".to_string(),
                    timestamp_millis: now,
                })
                .await?;
        }
        self.subtasks.end_attempt(root_task_id, now).await?;
        Ok(())
    }

    /// Parks the root Task in `NeedsHumanCheck` when a brain-tool mount was revoked with an
    /// unsettled denial audit (octog/octog#107 v1.2 §5.5 `RevokeIncomplete`): the operator
    /// must reconcile the refusal by hand before the root may continue. Only a `Running` root
    /// is parked; any other status is left exactly as it is.
    pub async fn park_root_for_audit(
        &self,
        root_task_id: &TaskId,
    ) -> Result<bool, crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        let task = self.tasks.get(root_task_id).await?;
        if task.status != TaskStatus::Running {
            return Ok(false);
        }
        self.tasks
            .commit_transition(crate::contracts::ports::TaskTransition {
                task_id: root_task_id.clone(),
                from: TaskStatus::Running,
                to: TaskStatus::NeedsHumanCheck,
                event_kind: "brain_mount_audit_unsettled".to_string(),
                event_payload: serde_json::json!({
                    "reason": "a denial audit write of the brain tool mount is unsettled"
                })
                .to_string(),
                outbox_event_id: format!("brain-mount-audit-unsettled-{root_task_id}-{now}"),
                outbox_topic: "task.orchestration".to_string(),
                timestamp_millis: now,
            })
            .await?;
        self.subtasks.end_attempt(root_task_id, now).await?;
        Ok(true)
    }

    /// The non-terminal children of one parent, with their lineage.
    pub async fn pending_children(
        &self,
        parent: &TaskId,
    ) -> Result<Vec<SubTaskLineage>, crate::contracts::errors::StorageError> {
        let children = self.subtasks.children(parent).await?;
        let mut pending = Vec::new();
        for child in children {
            if !self.tasks.get(&child.task_id).await?.status.is_terminal() {
                pending.push(child);
            }
        }
        Ok(pending)
    }

    /// The lineage of one child, when it exists.
    pub async fn lineage_of(
        &self,
        child: &TaskId,
    ) -> Result<Option<SubTaskLineage>, crate::contracts::errors::StorageError> {
        self.subtasks.lineage(child).await
    }

    /// Whether any descendant of `parent` is still non-terminal, at any depth. Mirrors the
    /// storage-side `has_pending_descendants` that gates the wake, so the run path decides
    /// a re-park on the same predicate the store uses to wake (RFC §2.1).
    pub async fn has_pending_descendants(
        &self,
        parent: &TaskId,
    ) -> Result<bool, crate::contracts::errors::StorageError> {
        let mut frontier = vec![parent.clone()];
        while let Some(node) = frontier.pop() {
            for child in self.subtasks.children(&node).await? {
                if !self.tasks.get(&child.task_id).await?.status.is_terminal() {
                    return Ok(true);
                }
                frontier.push(child.task_id);
            }
        }
        Ok(false)
    }

    /// The allocated worktree path of one child (`ensure` is idempotent, so this returns
    /// the recorded path without creating a second worktree).
    pub async fn worktree_of(
        &self,
        child: &TaskId,
    ) -> Result<Option<String>, crate::contracts::errors::StorageError> {
        let Some(worktrees) = &self.worktrees else {
            return Ok(None);
        };
        worktrees.ensure(child, None).await.map(Some)
    }

    /// Stops the worker of a child and reports whether the stop is confirmed (#141 v2,
    /// decision 4 / B-09).
    ///
    /// Enforcement point: the same path `cancel_tree` uses - `launcher.terminate` on the
    /// recorded identity, then the stop evidence is probed until confirmed or the budget
    /// runs out. A budget expiry is `Unconfirmed`, never a stop. Callers write a terminal or
    /// an `unknown` outcome only on `Confirmed`; on anything else they leave the Operation
    /// `Executing` for restart reconciliation.
    pub async fn stop_child_worker(
        &self,
        child_task_id: &TaskId,
    ) -> Result<StopVerdict, StorageError> {
        // Same rule as `cancel_tree`: only a child that never started (`Queued`, no dispatch)
        // is stopped by definition. A launched child without a dispatch row or without
        // process evidence has nothing that proves a stop, so the verdict is `Unconfirmed`.
        let status = self.tasks.get(child_task_id).await?.status;
        let dispatch = self.subtasks.latest_dispatch(child_task_id).await?;
        let Some(dispatch) = dispatch else {
            return Ok(if status == TaskStatus::Queued {
                StopVerdict::Confirmed
            } else {
                StopVerdict::Unconfirmed
            });
        };
        let Some(worker) = self.stops.evidence(child_task_id).await? else {
            return Ok(StopVerdict::Unconfirmed);
        };
        if worker.operation_id != dispatch.operation_id {
            return Ok(StopVerdict::Unconfirmed);
        }
        if let Some(launcher) = &self.launcher {
            let _ = launcher
                .terminate(&LaunchedWorker {
                    pid: worker.pid,
                    process_start: worker.process_start.clone(),
                })
                .await;
        }
        Ok(self.await_stop_verdict(&worker).await)
    }

    /// Waits for one launched worker to exit through its launcher, when supported.
    pub async fn wait_for_worker(
        &self,
        worker: &crate::contracts::orchestration::LaunchedWorker,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<
        Option<crate::contracts::orchestration::WorkerExit>,
        crate::contracts::errors::StorageError,
    > {
        match &self.launcher {
            Some(launcher) => launcher.wait(worker, cancellation).await,
            None => Ok(None),
        }
    }

    /// The Attempt a child's live dispatch opened (`attempt-<operation>`).
    pub async fn child_attempt(
        &self,
        child: &TaskId,
    ) -> Result<Option<crate::contracts::models::AttemptId>, crate::contracts::errors::StorageError>
    {
        Ok(self.subtasks.latest_dispatch(child).await?.map(|dispatch| {
            crate::contracts::models::AttemptId::new(format!(
                "attempt-{}",
                dispatch.operation_id.as_str()
            ))
        }))
    }

    /// Completes one dispatched child: ends the dispatch under its fencing token, moves
    /// the child Task to its terminal state and applies the wake rules (C-05).
    ///
    /// Enforcement point: the dispatch Operation must still be `Executing` under the
    /// recorded fencing token. A fenced-out completion (for example after restart
    /// reconciliation moved the Operation to `Unknown`) is reported as a typed
    /// [`StorageError::Conflict`], never as a silent success (#109 semantics).
    pub async fn complete_child(
        &self,
        child_task_id: &TaskId,
        output: Option<&str>,
        failed: bool,
    ) -> Result<bool, crate::contracts::errors::StorageError> {
        let now = (self.clock)();
        let dispatch = self.subtasks.latest_dispatch(child_task_id).await?;
        if let Some(dispatch) = &dispatch {
            let outcome = if failed {
                crate::contracts::ports::OperationOutcome::Failed
            } else {
                crate::contracts::ports::OperationOutcome::Succeeded
            };
            let committed = self
                .subtasks
                .complete_dispatch(&dispatch.operation_id, dispatch.fencing_token, outcome, now)
                .await?;
            if committed != crate::contracts::orchestration::FencedWrite::Committed {
                return Err(StorageError::Conflict {
                    resource: format!(
                        "dispatch {} of {child_task_id} was fenced out",
                        dispatch.operation_id.as_str()
                    ),
                });
            }
        }
        let task = self.tasks.get(child_task_id).await?;
        if !task.status.is_terminal() {
            let to = if failed {
                TaskStatus::Failed
            } else {
                TaskStatus::Completed
            };
            self.tasks
                .commit_transition(crate::contracts::ports::TaskTransition {
                    task_id: child_task_id.clone(),
                    from: task.status,
                    to,
                    event_kind: if failed {
                        "child.failed".to_string()
                    } else {
                        "child.completed".to_string()
                    },
                    event_payload: serde_json::json!({
                        "output_chars": output.map(str::len).unwrap_or(0),
                    })
                    .to_string(),
                    outbox_event_id: format!(
                        "child-{}-{child_task_id}-{}",
                        if failed { "failed" } else { "completed" },
                        now
                    ),
                    outbox_topic: "task.orchestration".to_string(),
                    timestamp_millis: now,
                })
                .await?;
        }
        let status = if failed {
            TaskStatus::Failed
        } else {
            TaskStatus::Completed
        };
        self.on_child_terminal(child_task_id, status).await
    }

    /// Records a child whose outcome is **unknown** after its prompt was sent (#141 v2,
    /// decision 4 / B-09 b).
    ///
    /// Enforcement point: the dispatch Operation is completed as `Unknown` under the recorded
    /// fencing token, so restart reconciliation finds it already settled and never replays it
    /// (invariant 6). The child Task moves to `NeedsHumanCheck` with a `child.unknown` event;
    /// its Attempt and worktree are kept as evidence, nothing is deleted, and the parent
    /// receives a `NeedsHumanCheck` inbox entry. A fenced-out write is a typed
    /// [`StorageError::Conflict`], never a silent success. Returns `true` when the parent was
    /// woken.
    pub async fn complete_child_unknown(
        &self,
        child_task_id: &TaskId,
        reason: &str,
    ) -> Result<bool, StorageError> {
        let now = (self.clock)();
        let dispatch = self.subtasks.latest_dispatch(child_task_id).await?;
        if let Some(dispatch) = &dispatch {
            let committed = self
                .subtasks
                .complete_dispatch(
                    &dispatch.operation_id,
                    dispatch.fencing_token,
                    crate::contracts::ports::OperationOutcome::Unknown,
                    now,
                )
                .await?;
            if committed != crate::contracts::orchestration::FencedWrite::Committed {
                return Err(StorageError::Conflict {
                    resource: format!(
                        "dispatch {} of {child_task_id} was fenced out",
                        dispatch.operation_id.as_str()
                    ),
                });
            }
        }
        let task = self.tasks.get(child_task_id).await?;
        if !task.status.is_terminal() && task.status != TaskStatus::NeedsHumanCheck {
            self.tasks
                .commit_transition(TaskTransition {
                    task_id: child_task_id.clone(),
                    from: task.status,
                    to: TaskStatus::NeedsHumanCheck,
                    event_kind: "child.unknown".to_string(),
                    event_payload: serde_json::json!({
                        "reason": reason,
                        "outcome": "unknown",
                    })
                    .to_string(),
                    outbox_event_id: format!(
                        "child-unknown-{child_task_id}-{}-{now}",
                        task.status.as_str()
                    ),
                    outbox_topic: "task.orchestration".to_string(),
                    timestamp_millis: now,
                })
                .await?;
        }
        self.notify_parent(child_task_id, TaskStatus::NeedsHumanCheck, true)
            .await
    }

    /// Records a child's terminal outcome and applies the wake rules (C-05).
    ///
    /// Returns `true` when the parent was woken.
    pub async fn on_child_terminal(
        &self,
        child_task_id: &TaskId,
        status: TaskStatus,
    ) -> Result<bool, crate::contracts::errors::StorageError> {
        self.notify_parent(child_task_id, status, true).await
    }

    async fn notify_parent(
        &self,
        child_task_id: &TaskId,
        status: TaskStatus,
        wake_parent: bool,
    ) -> Result<bool, StorageError> {
        let Some(lineage) = self.subtasks.lineage(child_task_id).await? else {
            return Ok(false);
        };
        let kind = match status {
            TaskStatus::Completed => InboxKind::Completed,
            TaskStatus::Failed => InboxKind::Failed,
            TaskStatus::Cancelled => InboxKind::Cancelled,
            TaskStatus::NeedsHumanCheck => InboxKind::NeedsHumanCheck,
            _ => return Ok(false),
        };
        // Lineage records the creating attempt. A sibling can already have woken that
        // attempt, so the store resolves the active wait at delivery time.
        let delivery = InboxDelivery {
            parent_task_id: lineage.parent_task_id,
            key: format!("child-{child_task_id}-{}", kind.as_str()),
            child_task_id: child_task_id.clone(),
            kind,
            timestamp_millis: (self.clock)(),
        };
        if wake_parent {
            self.inbox.deliver_and_wake(delivery).await
        } else {
            // Preserve the inbox record without requeueing a parent being cancelled.
            self.inbox.deliver(delivery).await?;
            Ok(false)
        }
    }

    /// Reads and consumes the parent's unread inbox entries.
    pub async fn read_inbox(
        &self,
        parent: &ToolExecutionIdentity,
    ) -> Result<Vec<InboxSummary>, crate::contracts::errors::StorageError> {
        let unread = self.inbox.unread(&parent.task_id).await?;
        if unread.is_empty() {
            return Ok(Vec::new());
        }
        let keys: Vec<String> = unread.iter().map(|entry| entry.key.clone()).collect();
        self.inbox
            .consume(&parent.task_id, &keys, (self.clock)())
            .await?;
        Ok(unread
            .into_iter()
            .map(|entry| InboxSummary {
                child_task_id: entry.child_task_id,
                kind: entry.kind,
            })
            .collect())
    }
}

/// One consumed inbox entry, as returned by `sys_read_inbox`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InboxSummary {
    /// Child the entry is about.
    pub child_task_id: TaskId,
    /// Entry kind.
    pub kind: InboxKind,
}

/// The three non-store ports the orchestrator reads: the agent directory, the process-stop
/// probe and the standing-authorization store.
pub struct OrchestrationPorts {
    /// Resolves declared agents.
    pub agents: Arc<dyn AgentResolver>,
    /// Decides whether a worker process tree is really gone (C-18).
    pub stops: Arc<dyn ProcessStopEvidence>,
    /// Binds and decides standing authorizations (RFC §2.3).
    pub auth: Arc<dyn StandingAuthorizationStore>,
    /// Allocates a worktree per child Task.
    pub worktrees: Option<Arc<dyn ChildWorktrees>>,
    /// Starts and stops the local worker process of a child Task.
    pub launcher: Option<Arc<dyn WorkerLauncher>>,
    /// Worktree baselines for the Drift Check (C-14).
    pub baselines: Option<Arc<dyn WorktreeBaselineRepository>>,
}

/// The operator standing authorization declared under `agent_defaults` (RFC §2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorGrant {
    /// Principal the grant is issued to (the operator).
    pub principal: String,
    /// Harness plugin id the grant is bound to.
    pub harness_id: String,
    /// Purpose category of the grant.
    pub purpose: Purpose,
    /// Exact tool set, as a canonical JSON array of normalized tool names.
    pub tool_set: String,
    /// Lifetime of the grant, in milliseconds.
    pub ttl_millis: u64,
}

/// The durable identity of the turn that issues a `sys_*` call.
#[derive(Debug, Clone)]
pub struct ToolExecutionIdentity {
    /// Parent Task.
    pub task_id: TaskId,
    /// Parent Attempt.
    pub attempt_id: AttemptId,
    /// Root Task of the tree.
    pub root_task_id: TaskId,
    /// Snapshot digest bound to the turn.
    pub snapshot_hash: String,
}

async fn has_pending_children<T: TaskRepository>(
    tasks: &Arc<T>,
    children: &[SubTaskLineage],
) -> Result<bool, crate::contracts::errors::StorageError> {
    for child in children {
        if !tasks.get(&child.task_id).await?.status.is_terminal() {
            return Ok(true);
        }
    }
    // Every child is terminal: nothing is pending.
    Ok(false)
}

/// Routes `sys_*` calls to the orchestrator and every other tool to the next executor.
///
/// Installed as the single upstream of the governed executor, so the production order stays
/// `PermissionHandler` -> `operations(Executing)` -> this router -> terminal write-back. Only
/// the seven registered names reach the orchestrator: any other `sys_` name is refused here
/// and never forwarded to the MCP proxy.
pub struct SystemToolRouter {
    orchestration: Arc<dyn ToolExecutor>,
    next: Arc<dyn ToolExecutor>,
}

impl SystemToolRouter {
    /// Routes `sys_*` to `orchestration` and everything else to `next`.
    pub fn new(orchestration: Arc<dyn ToolExecutor>, next: Arc<dyn ToolExecutor>) -> Self {
        Self {
            orchestration,
            next,
        }
    }
}

impl std::fmt::Debug for SystemToolRouter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SystemToolRouter")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ToolExecutor for SystemToolRouter {
    async fn execute(&self, request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
        if tool_names::ALL.contains(&request.normalized_name.as_str()) {
            return self.orchestration.execute(request).await;
        }
        if request.normalized_name.starts_with("sys_") {
            return Err(ToolError::Denied {
                tool: request.normalized_name.clone(),
                reason: "not a registered orchestration tool".to_string(),
            });
        }
        self.next.execute(request).await
    }
}
/// Registers the eight `sys_*` tools (RFC §1.5) in an internal tool registry.
///
/// Every tool is Task-Track-only: the Interactive Track is read-only and no `sys_*` tool
/// is a chat tool. The two read-only tools carry `SideEffect::None`; the rest may mutate
/// state and therefore require a named policy before they run.
pub fn register_sys_tools(registry: &mut crate::kernel::tool_registry::InternalToolRegistry) {
    use crate::contracts::permissions::PermissionLevel;
    use crate::kernel::tool_registry::{InternalToolSpec, SideEffect, TrackScope};

    let spec = |name: &'static str, description: &str, side_effect| InternalToolSpec {
        name: name.to_string(),
        description: description.to_string(),
        track_scope: TrackScope::TaskOnly,
        // Recorded but not auto-released: the named policy still decides every call.
        permission_level: PermissionLevel::AutoAllow,
        side_effect,
        required_scopes: BTreeSet::new(),
    };
    let read_only = SideEffect::None;
    let potential = SideEffect::Potential;
    for (name, description, side_effect) in [
        (
            tool_names::SESSION_SEND,
            "Send a message to a declared peer; creates the (parent, title) child slot.",
            potential,
        ),
        (
            tool_names::SESSION_CREATE,
            "Start a child from an operator-admitted agent id.",
            potential,
        ),
        (
            tool_names::REQUEST_REVIEW,
            "Send one finished implement child's committed work to a reviewer on a snapshot.",
            potential,
        ),
        (
            tool_names::READ_INBOX,
            "Read and consume the caller's unread orchestration inbox.",
            potential,
        ),
        (
            tool_names::SESSION_GET_INFO,
            "Readiness report: declared agents and the harness each resolves to.",
            read_only,
        ),
        (
            tool_names::SESSION_GET_HISTORY,
            "Event history of one descendant Task.",
            read_only,
        ),
        (
            tool_names::CANCEL_TASK,
            "Cancel one descendant Task after its worker stop is confirmed.",
            potential,
        ),
        (
            tool_names::OS_SHELL,
            "Run one shell command under the governed tool boundary.",
            potential,
        ),
    ] {
        registry
            .register(spec(name, description, side_effect))
            .expect("sys_* tool names are static and unique");
    }
}

/// Parses the JSON arguments of one `sys_*` tool.
fn parse_arguments<A: serde::de::DeserializeOwned>(tool: &str, raw: &str) -> Result<A, ToolError> {
    serde_json::from_str::<A>(raw).map_err(|error| ToolError::InvalidArguments {
        tool: tool.to_string(),
        reason: error.to_string(),
    })
}

/// Upper bound on the stdout / stderr text returned by `sys_os_shell`.
///
/// Shell output is unbounded and comes from an untrusted command; 8 KiB each keeps a useful
/// tail without letting one call exhaust memory.
const SHELL_OUTPUT_CAP: usize = 8 * 1024;

/// Host variables a shell child keeps after `env_clear()` (AGENTS.md invariant 8).
const HOST_ENV_ALLOWLIST: &[&str] = &["PATH", "LANG", "LC_ALL", "TERM"];

/// Windows-only host variables a shell child keeps after `env_clear()`.
#[cfg(windows)]
const WINDOWS_ENV_ALLOWLIST: &[&str] = &[
    "SYSTEMROOT",
    "COMSPEC",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
];

/// Read-only commands `sys_os_shell` can prove safe, by leading program name.
///
/// Everything else is write-class. The list is deliberately small: a command is read-only
/// only when octog can prove it, never when it looks harmless. Chaining operators (`&&`,
/// `;`, `|`, `>`), substitutions and line breaks make a line write-class regardless of the
/// leading program.
const READ_ONLY_PROGRAMS: &[&str] = &["ls", "cat", "head", "tail", "grep", "rg", "pwd", "echo"];

/// Whether a shell command line is write-class (C-22 / C-23).
///
/// Conservative by construction: an empty line, a line with a chaining or redirection
/// operator, or a leading program outside [`READ_ONLY_PROGRAMS`] is write-class.
#[must_use]
pub fn shell_command_is_write_class(command: &str) -> bool {
    let line = command.trim();
    if line.is_empty() {
        return true;
    }
    if ["&&", "||", ";", "|", ">", "<", "`", "$("]
        .iter()
        .any(|operator| line.contains(operator))
        || line.chars().any(char::is_control)
    {
        return true;
    }
    let program = line
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let program = program.strip_suffix(".exe").unwrap_or(&program);
    !READ_ONLY_PROGRAMS.contains(&program)
}

/// Runs one command line through the platform shell with the child-process boundary.
///
/// The child leads its own process group on Unix so the whole tree can be signalled; on
/// Windows `taskkill /T /F` reclaims the tree. The output of each stream is capped.
async fn run_shell(command: &str) -> OsShellResult {
    let mut shell = if cfg!(windows) {
        let mut shell = tokio::process::Command::new("cmd.exe");
        // `/S /C` with the command as one argument: cmd strips the outer quotes of a
        // single quoted argument itself, so the command line is passed through unescaped.
        shell.args(["/D", "/S", "/C", command]);
        shell
    } else {
        let mut shell = tokio::process::Command::new("sh");
        shell.args(["-c", command]);
        #[cfg(unix)]
        shell.process_group(0);
        shell
    };
    shell.env_clear();
    for key in HOST_ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            shell.env(key, value);
        }
    }
    #[cfg(windows)]
    for key in WINDOWS_ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            shell.env(key, value);
        }
    }
    shell
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    match shell.output().await {
        Ok(output) => OsShellResult {
            ok: output.status.success(),
            stdout: cap_output(&output.stdout),
            stderr: cap_output(&output.stderr),
        },
        // A command that could not be spawned did not run: reported as a non-zero result
        // with the spawn error, never as success and never as a tool fault.
        Err(error) => OsShellResult {
            ok: false,
            stdout: String::new(),
            stderr: error.to_string(),
        },
    }
}

/// Keeps the last [`SHELL_OUTPUT_CAP`] bytes of a stream.
fn cap_output(bytes: &[u8]) -> String {
    let start = bytes.len().saturating_sub(SHELL_OUTPUT_CAP);
    String::from_utf8_lossy(&bytes[start..]).to_string()
}

#[async_trait]
impl<S, I, W, T> ToolExecutor for SubTaskOrchestrator<S, I, W, T>
where
    S: SubTaskRepository + 'static,
    I: AgentInbox + 'static,
    W: ParentWaitRepository + 'static,
    T: TaskRepository + 'static,
{
    async fn execute(&self, request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
        let tool = request.normalized_name.clone();
        let Some(scope) = current_tool_scope() else {
            return Err(ToolError::LedgerBindingUnavailable { tool });
        };
        let purpose_denial =
            async |orchestrator: &Self, request: &ToolCallRequest, refusal: SendRefusal| {
                if let Some(ledger) = &orchestrator.denial_ledger {
                    let row = PermissionDenial {
                        source: DenialSource::Governed,
                        scope_hash: crate::runtime::tool_ledger::canonical_scope_hash(&scope),
                        session_hash: crate::runtime::tool_ledger::canonical_session_hash(&scope),
                        call_hash: Some(crate::kernel::json_digest::canonical_sha256(
                            &serde_json::json!(request.call_id),
                        )),
                        tool_hash: crate::kernel::json_digest::canonical_sha256(
                            &serde_json::json!(request.normalized_name),
                        ),
                        input_hash: crate::runtime::tool_ledger::canonical_input_hash(
                            &request.arguments_json,
                        ),
                        exit: DenialExit::DeniedByPep,
                        timestamp_millis: (orchestrator.clock)(),
                    };
                    if ledger.append_permission_denial(row).await.is_err() {
                        return Err(ToolError::Failed {
                            tool: request.normalized_name.clone(),
                            reason: "permission audit unavailable".to_string(),
                        });
                    }
                }
                Err(ToolError::Denied {
                    tool: request.normalized_name.clone(),
                    reason: refusal.to_string(),
                })
            };
        let identity = ToolExecutionIdentity {
            task_id: scope.task_id.clone(),
            attempt_id: scope.attempt_id.clone(),
            root_task_id: scope.task_id.clone(),
            snapshot_hash: scope.snapshot_hash.clone(),
        };
        let deny = |reason: String| {
            Ok(ToolCallOutcome {
                ok: false,
                output_json: serde_json::json!({ "error": reason }).to_string(),
            })
        };

        let refusal = |refusal: ToolRefusal| match refusal {
            ToolRefusal::Storage(error) => Err(ToolError::Failed {
                tool: tool.clone(),
                reason: error.to_string(),
            }),
            other => deny(other.to_string()),
        };
        match tool.as_str() {
            tool_names::REQUEST_REVIEW => {
                let parsed: ReviewRequest =
                    parse_arguments(tool.as_str(), &request.arguments_json)?;
                match self.request_review(&identity, parsed).await {
                    Ok(spawned_reviewer) => {
                        let SpawnedReviewer {
                            spawned,
                            snapshot,
                            implementer_workdir: _,
                            reviewer_vendor,
                        } = &spawned_reviewer;
                        let receipt = ReviewReceipt {
                            snapshot_id: snapshot.snapshot_id.clone(),
                            commit_sha: snapshot.commit_sha.clone(),
                            diff_digest: snapshot.diff_digest.clone(),
                            reviewer_task_id: spawned.lineage.task_id.as_str().to_string(),
                            implementer_vendor: snapshot
                                .implementer_vendor
                                .clone()
                                .unwrap_or_default(),
                            reviewer_vendor: reviewer_vendor.clone(),
                            snapshot_path: spawned.workdir.clone(),
                        };
                        self.park_reviewer(spawned_reviewer);
                        Ok(ToolCallOutcome {
                            ok: true,
                            output_json: serde_json::to_string(&receipt).unwrap_or_default(),
                        })
                    }
                    Err(ReviewRequestRefusal::Storage(error)) => Err(ToolError::Failed {
                        tool,
                        reason: error.to_string(),
                    }),
                    Err(refusal) => deny(refusal.to_string()),
                }
            }
            tool_names::SESSION_SEND => {
                let parsed: SessionSendRequest =
                    parse_arguments(tool.as_str(), &request.arguments_json)?;
                match self.session_send(&identity, parsed).await {
                    Ok(result) => Ok(ToolCallOutcome {
                        ok: true,
                        output_json: serde_json::to_string(&result).unwrap_or_default(),
                    }),
                    Err(
                        refusal @ (SendRefusal::InvalidPurpose { .. }
                        | SendRefusal::ImplementWithoutWorktree
                        | SendRefusal::PurposeNotCovered { .. }),
                    ) => purpose_denial(self, request, refusal).await,
                    Err(SendRefusal::Storage(error))
                    | Err(SendRefusal::Refused(CreateChildRefusal::Storage(error))) => {
                        Err(ToolError::Failed {
                            tool,
                            reason: error.to_string(),
                        })
                    }
                    Err(refusal) => deny(refusal.to_string()),
                }
            }
            tool_names::SESSION_CREATE => {
                let parsed: SessionCreateRequest =
                    parse_arguments(tool.as_str(), &request.arguments_json)?;
                match self.session_create(&identity, parsed).await {
                    Ok(result) => Ok(ToolCallOutcome {
                        ok: true,
                        output_json: serde_json::to_string(&result).unwrap_or_default(),
                    }),
                    Err(error) => refusal(error),
                }
            }
            tool_names::SESSION_GET_INFO => {
                let info = self.session_get_info();
                Ok(ToolCallOutcome {
                    ok: true,
                    output_json: serde_json::to_string(&info).unwrap_or_default(),
                })
            }
            tool_names::SESSION_GET_HISTORY => {
                let parsed: TaskAddress = parse_arguments(tool.as_str(), &request.arguments_json)?;
                match self.session_get_history(&identity, parsed).await {
                    Ok(events) => Ok(ToolCallOutcome {
                        ok: true,
                        output_json: serde_json::to_string(&events).unwrap_or_default(),
                    }),
                    Err(error) => refusal(error),
                }
            }
            tool_names::CANCEL_TASK => {
                let parsed: TaskAddress = parse_arguments(tool.as_str(), &request.arguments_json)?;
                match self.cancel_task(&identity, parsed).await {
                    Ok(result) => Ok(ToolCallOutcome {
                        ok: true,
                        output_json: serde_json::to_string(&result).unwrap_or_default(),
                    }),
                    Err(error) => refusal(error),
                }
            }
            tool_names::OS_SHELL => {
                let parsed: OsShellRequest =
                    parse_arguments(tool.as_str(), &request.arguments_json)?;
                match self.os_shell(&identity, parsed).await {
                    Ok(result) => Ok(ToolCallOutcome {
                        ok: result.ok,
                        output_json: serde_json::to_string(&result).unwrap_or_default(),
                    }),
                    Err(error) => refusal(error),
                }
            }
            tool_names::READ_INBOX => match self.read_inbox(&identity).await {
                Ok(entries) => Ok(ToolCallOutcome {
                    ok: true,
                    output_json: serde_json::to_string(&entries).unwrap_or_default(),
                }),
                Err(error) => Err(ToolError::Failed {
                    tool,
                    reason: error.to_string(),
                }),
            },
            _ => Err(ToolError::Denied {
                tool,
                reason: "not an orchestration tool".to_string(),
            }),
        }
    }
}
