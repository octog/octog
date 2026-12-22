// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Chat Session pool with one active prompt per Session.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::contracts::errors::AgentError;
use crate::contracts::events::AgentEvent;
use crate::contracts::models::{EffortTier, SessionId, Track};
use crate::contracts::ports::{AgentSession, ExecutionEnginePort, SessionOptions};

/// A running Chat prompt and its observable output.
pub struct ChatPrompt {
    /// Events streamed by the Engine.
    pub events: mpsc::Receiver<AgentEvent>,
    result: oneshot::Receiver<Result<String, AgentError>>,
    cancellation: CancellationToken,
}

impl ChatPrompt {
    /// Waits for the final prompt result.
    pub async fn result(self) -> Result<String, AgentError> {
        self.result
            .await
            .map_err(|_| AgentError::EngineUnavailable {
                reason: "chat prompt task stopped without a result".to_string(),
            })?
    }

    /// Requests cancellation of the prompt.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    /// Waits for completion or caller cancellation.
    pub async fn wait(&mut self) -> Result<String, AgentError> {
        tokio::select! {
            biased;
            _ = self.cancellation.cancelled() => Err(AgentError::Cancelled),
            result = &mut self.result => {
                result.map_err(|_| AgentError::EngineUnavailable {
                    reason: "chat prompt task stopped without a result".to_string(),
                })?
            }
        }
    }
}

struct SessionEntry {
    session: Arc<dyn AgentSession>,
    active: bool,
}

type SessionMap = HashMap<SessionId, SessionEntry>;

/// Releases the one-turn flag when the prompt task leaves scope, including panic unwind.
struct ActiveTurnGuard {
    sessions: Arc<Mutex<SessionMap>>,
    session_id: SessionId,
}

impl Drop for ActiveTurnGuard {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.sessions.lock()
            && let Some(entry) = sessions.get_mut(&self.session_id)
        {
            entry.active = false;
        }
    }
}

/// Creates and reuses Chat Sessions while preserving their identities.
#[derive(Clone)]
pub struct ChatSessionPool {
    engine: Arc<dyn ExecutionEnginePort>,
    workdir: String,
    effort: EffortTier,
    model: Option<String>,
    sessions: Arc<Mutex<SessionMap>>,
    creation_gate: Arc<AsyncMutex<()>>,
}

impl ChatSessionPool {
    /// Creates a pool backed by one Engine.
    pub fn new(engine: Arc<dyn ExecutionEnginePort>, workdir: String) -> Self {
        Self {
            engine,
            workdir,
            effort: EffortTier::Low,
            model: None,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            creation_gate: Arc::new(AsyncMutex::new(())),
        }
    }

    /// Sets the initial effort and optional model for new Sessions.
    pub fn with_defaults(mut self, effort: EffortTier, model: Option<String>) -> Self {
        self.effort = effort;
        self.model = model;
        self
    }

    /// Starts one prompt, refusing a second active prompt on the same Session.
    ///
    /// Cancellation is returned by [`ChatPrompt::wait`] and is forwarded to
    /// [`AgentSession::cancel`] once. The Session remains active until the Engine turn returns;
    /// the flag is released even when that turn panics and before the result becomes observable.
    pub async fn prompt(
        &self,
        session_id: SessionId,
        input: String,
    ) -> Result<ChatPrompt, AgentError> {
        let session = self.get_or_create(session_id.clone()).await?;

        {
            let mut sessions = self
                .sessions
                .lock()
                .expect("chat session state is not poisoned");
            let entry = sessions
                .get_mut(&session_id)
                .ok_or_else(|| AgentError::SessionClosed {
                    session_id: session_id.as_str().to_string(),
                })?;
            if entry.active {
                return Err(AgentError::SessionBusy {
                    session_id: session_id.as_str().to_string(),
                });
            }
            entry.active = true;
        }
        let guard = ActiveTurnGuard {
            sessions: Arc::clone(&self.sessions),
            session_id: session_id.clone(),
        };

        let (event_tx, event_rx) = mpsc::channel(64);
        let (result_tx, result_rx) = oneshot::channel();
        let cancellation = CancellationToken::new();
        let prompt_session = Arc::clone(&session);
        let task_cancellation = cancellation.clone();
        tokio::spawn(async move {
            let mut turn = prompt_session.prompt(input, event_tx);
            let outcome = tokio::select! {
                biased;
                _ = task_cancellation.cancelled() => {
                    let _ = prompt_session.cancel().await;
                    turn.await
                }
                outcome = &mut turn => outcome,
            };
            drop(guard);
            let _ = result_tx.send(outcome);
        });

        Ok(ChatPrompt {
            events: event_rx,
            result: result_rx,
            cancellation,
        })
    }

    async fn get_or_create(
        &self,
        session_id: SessionId,
    ) -> Result<Arc<dyn AgentSession>, AgentError> {
        {
            let sessions = self
                .sessions
                .lock()
                .expect("chat session state is not poisoned");
            if let Some(entry) = sessions.get(&session_id) {
                return Ok(Arc::clone(&entry.session));
            }
        }

        let _gate = self.creation_gate.lock().await;
        {
            let sessions = self
                .sessions
                .lock()
                .expect("chat session state is not poisoned");
            if let Some(entry) = sessions.get(&session_id) {
                return Ok(Arc::clone(&entry.session));
            }
        }

        let session = self
            .engine
            .create_session(SessionOptions {
                track: Track::Chat,
                workdir: self.workdir.clone(),
                effort: self.effort,
                model: self.model.clone(),
                ..SessionOptions::default()
            })
            .await?;
        let session = Arc::from(session);
        let mut sessions = self
            .sessions
            .lock()
            .expect("chat session state is not poisoned");
        sessions.insert(
            session_id,
            SessionEntry {
                session: Arc::clone(&session),
                active: false,
            },
        );
        Ok(session)
    }
}
