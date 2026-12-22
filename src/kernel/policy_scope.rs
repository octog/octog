// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Per-turn tool execution scope.
//!
//! `ToolExecutor::execute` keeps its request-only signature: the Task/Attempt/Session binding a
//! ledger write needs is established by the runtime around the turn that drives the Engine, and is
//! read by the governed executor from this task-local scope. A call made outside a scope fails
//! closed with [`crate::contracts::errors::ToolError::LedgerBindingUnavailable`].

use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::contracts::models::{ApprovalId, AttemptId, SessionId, TaskId, Track};

/// One tool call observed while a turn scope is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallRecord {
    /// Provider-supplied call id.
    pub call_id: String,
    /// Normalized tool name.
    pub normalized_name: String,
    /// Whether the call produced a successful tool outcome.
    pub ok: bool,
    /// Operation row written for the call, when the call reached the ledger.
    pub operation_id: Option<String>,
    /// Failure text, when the call failed or was denied.
    pub error: Option<String>,
    /// Tool output JSON, when the upstream returned one.
    pub output_json: Option<String>,
}

/// Durable identity and cancellation token of one governed turn.
#[derive(Debug)]
pub struct ToolExecutionScope {
    /// Owning Task.
    pub task_id: TaskId,
    /// Attempt that owns the calls.
    pub attempt_id: AttemptId,
    /// Session that issues the calls.
    pub session_id: SessionId,
    /// Track the Session belongs to.
    pub track: Track,
    /// Working directory the calls run in.
    pub workdir: String,
    /// Snapshot digest bound to the turn.
    pub snapshot_hash: String,
    /// Optional approval authorizing the turn.
    pub approval_id: Option<ApprovalId>,
    /// Cancellation token shared by the turn and its in-flight tool calls.
    pub cancellation: CancellationToken,
    records: Mutex<Vec<ToolCallRecord>>,
    in_flight: AtomicUsize,
    idle: Notify,
}

impl ToolExecutionScope {
    /// Creates a scope for one governed turn.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        task_id: TaskId,
        attempt_id: AttemptId,
        session_id: SessionId,
        track: Track,
        workdir: String,
        snapshot_hash: String,
        approval_id: Option<ApprovalId>,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            task_id,
            attempt_id,
            session_id,
            track,
            workdir,
            snapshot_hash,
            approval_id,
            cancellation,
            records: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            idle: Notify::new(),
        }
    }

    /// Records one observed tool call outcome.
    pub fn record(&self, record: ToolCallRecord) {
        if let Ok(mut records) = self.records.lock() {
            records.push(record);
        }
    }

    /// Snapshot of the recorded tool calls, in call order.
    pub fn records(&self) -> Vec<ToolCallRecord> {
        self.records
            .lock()
            .map(|records| records.clone())
            .unwrap_or_default()
    }

    /// Whether the turn was cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Registers one governed tool call as in flight in this scope.
    ///
    /// The returned guard keeps the scope non-idle until it is dropped. A turn that is cancelled
    /// waits for every in-flight call to settle before releasing turn resources, so a confirmed
    /// cancellation is written as `Cancelled` and an unconfirmed one leaves the row `Executing`.
    pub fn enter_in_flight(self: &std::sync::Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlightGuard {
            scope: std::sync::Arc::clone(self),
        }
    }

    /// Waits until every in-flight governed tool call has settled.
    pub async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.in_flight.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// Keeps a [`ToolExecutionScope`] non-idle until dropped.
pub struct InFlightGuard {
    scope: std::sync::Arc<ToolExecutionScope>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.scope.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.scope.idle.notify_one();
        }
    }
}

tokio::task_local! {
    static CURRENT_TOOL_SCOPE: std::sync::Arc<ToolExecutionScope>;
}

/// Runs `future` with `scope` as the active tool execution scope.
pub async fn with_tool_scope<F, T>(scope: std::sync::Arc<ToolExecutionScope>, future: F) -> T
where
    F: Future<Output = T>,
{
    CURRENT_TOOL_SCOPE.scope(scope, future).await
}

/// Returns the active tool execution scope, when one is established.
pub fn current_tool_scope() -> Option<std::sync::Arc<ToolExecutionScope>> {
    CURRENT_TOOL_SCOPE.try_with(std::sync::Arc::clone).ok()
}
