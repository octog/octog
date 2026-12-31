// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Internal execution entry for governed agent turns (RFC 0006 §3.4 P23-A).
//!
//! [`Orchestrator::run_turn`] creates one Engine Session, establishes the durable
//! [`ToolExecutionScope`] for the turn, drives the Session prompt, and returns the per-call tool
//! outcomes. [`Application`] bundles the Orchestrator with the Interactive and Background track
//! assembly so the composition root has one internal entry instead of scattering the governed
//! executor across callers.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::contracts::errors::AgentError;
use crate::contracts::models::{ApprovalId, AttemptId, SessionId, TaskId};
use crate::contracts::ports::{AgentSession, ExecutionEnginePort, SessionOptions};
use crate::kernel::policy_scope::{ToolCallRecord, ToolExecutionScope, with_tool_scope};
use crate::runtime::background_track::BackgroundTrack;
use crate::runtime::interactive_track::InteractiveTrack;

/// Creates Engine Sessions for governed turns.
///
/// `runtime` cannot name the concrete routing adapter, so it receives this narrow seam and the
/// composition root adapts the Engine router to it.
#[async_trait]
pub trait SessionFactory: Send + Sync {
    /// Creates one Session with the supplied options.
    async fn create_session(
        &self,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError>;
}

/// Adapts one Engine to [`SessionFactory`].
pub struct EngineSessionFactory {
    engine: Arc<dyn ExecutionEnginePort>,
}

impl EngineSessionFactory {
    /// Wraps one Engine.
    pub fn new(engine: Arc<dyn ExecutionEnginePort>) -> Self {
        Self { engine }
    }
}

impl std::fmt::Debug for EngineSessionFactory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EngineSessionFactory")
            .field("engine", &self.engine.id())
            .finish()
    }
}

#[async_trait]
impl SessionFactory for EngineSessionFactory {
    async fn create_session(
        &self,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        self.engine.create_session(options).await
    }
}

/// One governed turn request.
#[derive(Debug, Clone)]
pub struct TurnRequest {
    /// Durable Task that owns the turn.
    pub task_id: TaskId,
    /// Attempt that owns the turn.
    pub attempt_id: AttemptId,
    /// Snapshot digest bound to the turn.
    pub snapshot_hash: String,
    /// Optional approval authorizing the turn.
    pub approval_id: Option<ApprovalId>,
    /// Prompt input passed to the Session.
    pub input: String,
    /// Session options; direct MCP mounts are validated before Session creation.
    pub options: SessionOptions,
    /// Cancellation token shared by the turn and its in-flight tool calls.
    pub cancellation: CancellationToken,
}

impl TurnRequest {
    /// Creates a turn request with an uncancelled token and empty snapshot/approval context.
    pub fn new(
        task_id: TaskId,
        attempt_id: AttemptId,
        input: impl Into<String>,
        options: SessionOptions,
    ) -> Self {
        Self {
            task_id,
            attempt_id,
            snapshot_hash: String::new(),
            approval_id: None,
            input: input.into(),
            options,
            cancellation: CancellationToken::new(),
        }
    }

    /// Binds the snapshot digest.
    pub fn with_snapshot_hash(mut self, snapshot_hash: impl Into<String>) -> Self {
        self.snapshot_hash = snapshot_hash.into();
        self
    }

    /// Binds an approval identifier.
    pub fn with_approval_id(mut self, approval_id: ApprovalId) -> Self {
        self.approval_id = Some(approval_id);
        self
    }

    /// Uses an explicit cancellation token.
    pub fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }
}

/// Outcome of one governed turn, including the per-call tool records.
#[derive(Debug)]
pub struct TurnResult {
    /// Final Engine output, or the error that ended the turn.
    pub output: Result<String, AgentError>,
    /// Tool calls observed during the turn, in invocation order.
    pub tool_calls: Vec<ToolCallRecord>,
}

/// Drives governed agent turns over a Session factory.
pub struct Orchestrator {
    sessions: Arc<dyn SessionFactory>,
}

impl std::fmt::Debug for Orchestrator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Orchestrator")
            .finish_non_exhaustive()
    }
}

impl Orchestrator {
    /// Creates an orchestrator over the supplied Session factory.
    pub fn new(sessions: Arc<dyn SessionFactory>) -> Self {
        Self { sessions }
    }

    /// Runs one turn under a durable tool-execution scope.
    ///
    /// Direct side-effecting MCP mounts are rejected before any Session is created. Cancellation
    /// stops the Engine turn, then waits for every in-flight governed tool call to settle before
    /// returning, so the ledger holds either the confirmed `Cancelled` row or leaves the row
    /// `Executing` for restart reconciliation.
    pub async fn run_turn(&self, request: TurnRequest) -> TurnResult {
        if let Err(error) = request.options.validate_direct_mcp_mounts() {
            return TurnResult {
                output: Err(AgentError::Permission(error)),
                tool_calls: Vec::new(),
            };
        }
        if request.cancellation.is_cancelled() {
            return TurnResult {
                output: Err(AgentError::Cancelled),
                tool_calls: Vec::new(),
            };
        }

        // The turn scope exists before the Session: the brain-tool mount (octog/octog#107
        // v1.2) registers its binding under the very scope the governed calls later run in,
        // and the mount's Phase A runs inside `create_session`. The ACP `session_id` is bound
        // to the scope by Phase B, before the mount can admit a call.
        let cancellation = request.cancellation.clone();
        let scope = Arc::new(ToolExecutionScope::new(
            request.task_id.clone(),
            request.attempt_id.clone(),
            SessionId::new(""),
            request.options.track,
            request.options.workdir.clone(),
            request.snapshot_hash.clone(),
            request.approval_id.clone(),
            cancellation.clone(),
        ));
        let session = match with_tool_scope(Arc::clone(&scope), async {
            self.sessions.create_session(request.options.clone()).await
        })
        .await
        {
            Ok(session) => session,
            Err(error) => {
                return TurnResult {
                    output: Err(error),
                    tool_calls: Vec::new(),
                };
            }
        };
        Self::drive(scope, session, request).await
    }

    /// Runs one governed turn on a Session the caller already opened (octog/octog#141 v2,
    /// decision 3).
    ///
    /// For a child Task whose session attached to the process the `WorkerLauncher` owns. The
    /// same durable scope, the same governed prompt and the same close at the end as
    /// [`Self::run_turn`]; only the Session creation is the caller's. `request.options` must
    /// carry no direct MCP mount (validated here) and no `brain_tools` (a child is never a
    /// brain; the mount Phase A would have run inside `create_session`, which did not happen).
    pub async fn run_attached_turn(
        &self,
        session: Box<dyn AgentSession>,
        request: TurnRequest,
    ) -> TurnResult {
        if let Err(error) = request.options.validate_direct_mcp_mounts() {
            return TurnResult {
                output: Err(AgentError::Permission(error)),
                tool_calls: Vec::new(),
            };
        }
        if request.options.brain_tools.is_some() {
            return TurnResult {
                output: Err(AgentError::Permission(
                    crate::contracts::errors::PermissionError::Denied {
                        tool: "attach_session".to_string(),
                        reason: "a child session cannot carry a brain tool mount".to_string(),
                    },
                )),
                tool_calls: Vec::new(),
            };
        }
        if request.cancellation.is_cancelled() {
            let _ = session.close().await;
            return TurnResult {
                output: Err(AgentError::Cancelled),
                tool_calls: Vec::new(),
            };
        }
        let cancellation = request.cancellation.clone();
        let scope = Arc::new(ToolExecutionScope::new(
            request.task_id.clone(),
            request.attempt_id.clone(),
            SessionId::new(""),
            request.options.track,
            request.options.workdir.clone(),
            request.snapshot_hash.clone(),
            request.approval_id.clone(),
            cancellation.clone(),
        ));
        Self::drive(scope, session, request).await
    }

    /// Drives the prompt of an open Session under `scope` and closes it (shared by
    /// [`Self::run_turn`] and [`Self::run_attached_turn`]).
    async fn drive(
        scope: Arc<ToolExecutionScope>,
        session: Box<dyn AgentSession>,
        request: TurnRequest,
    ) -> TurnResult {
        let cancellation = request.cancellation.clone();
        if request.cancellation.is_cancelled() {
            let _ = session.close().await;
            return TurnResult {
                output: Err(AgentError::Cancelled),
                tool_calls: Vec::new(),
            };
        }
        // Engines without a brain-tool mount never run Phase B; the scope carries the real
        // Session id before the prompt (and therefore before any governed call).
        scope.bind_session_id(session.session_id());

        let (event_tx, mut event_rx) = mpsc::channel(64);
        let drain = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let prompt = with_tool_scope(Arc::clone(&scope), session.prompt(request.input, event_tx));
        tokio::pin!(prompt);
        // Poll the prompt before checking cancellation so the Session has registered its active
        // turn before `session.cancel()` is called. If the token was cancelled during
        // `create_session`, the pre-check above already returned without starting the prompt.
        let output = tokio::select! {
            biased;
            result = &mut prompt => result,
            () = cancellation.cancelled() => {
                let _ = session.cancel().await;
                let _ = (&mut prompt).await;
                Err(AgentError::Cancelled)
            }
        };
        // Wait for any governed call whose future the Engine dropped to finish its durable
        // terminal write (or leave the row Executing for unconfirmed cancellation).
        scope.wait_idle().await;
        let _ = session.close().await;
        drain.abort();
        let tool_calls = scope.records();
        TurnResult { output, tool_calls }
    }
}

/// Internal application entry bundling the Orchestrator with the assembled tracks.
pub struct Application {
    orchestrator: Arc<Orchestrator>,
    interactive_track: Arc<InteractiveTrack>,
    background_track: BackgroundTrack,
}

impl std::fmt::Debug for Application {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Application")
            .finish_non_exhaustive()
    }
}

impl Application {
    /// Assembles the application entry over the wired orchestrator and tracks.
    pub fn new(
        orchestrator: Arc<Orchestrator>,
        interactive_track: Arc<InteractiveTrack>,
        background_track: BackgroundTrack,
    ) -> Self {
        Self {
            orchestrator,
            interactive_track,
            background_track,
        }
    }

    /// Governed turn entry.
    pub fn orchestrator(&self) -> &Arc<Orchestrator> {
        &self.orchestrator
    }

    /// Interactive Track wired with the governed tool executor.
    pub fn interactive_track(&self) -> &Arc<InteractiveTrack> {
        &self.interactive_track
    }

    /// Background Track wired with the governed tool executor.
    pub fn background_track(&self) -> &BackgroundTrack {
        &self.background_track
    }

    /// Runs one governed turn through the Orchestrator.
    pub async fn run_turn(&self, request: TurnRequest) -> TurnResult {
        self.orchestrator.run_turn(request).await
    }
}
