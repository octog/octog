// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Track-based Engine selection at Session creation (spec §2.2, RFC 0012 §3).
//!
//! # Why the router returns the Engine's own Session
//!
//! [`EngineSelector::create_session`] hands back the `Box<dyn AgentSession>` produced by the
//! selected Engine instead of wrapping it. A wrapper would keep a handle to the registry, and
//! anything holding a registry could create another Session and move the conversation over —
//! "silently switch the Engine of an existing Session" would then be a single method call away.
//! Without the wrapper that move is not expressible, which is the only enforcement that survives
//! future edits (spec §2.2 forbids silent switching).

use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::contracts::errors::AgentError;
use crate::contracts::errors::EngineError;
use crate::contracts::events::DomainEvent;
use crate::contracts::models::{EngineBinding, SessionId, Track};
use crate::contracts::ports::{AgentSession, SessionOptions};
use crate::kernel::routing::{EngineRouting, FallbackPolicy};

use super::registry::EngineCatalog;

/// A Session plus the binding that produced it.
///
/// The binding is a value, not a handle: reading it cannot change which Engine the Session uses.
pub struct RoutedSession {
    /// The Session created by the selected Engine.
    pub session: Box<dyn AgentSession>,
    /// Engine the Session is bound to.
    pub binding: EngineBinding,
}

impl RoutedSession {
    /// Engine id the Session is bound to.
    pub fn engine_id(&self) -> &str {
        &self.binding.engine_id
    }
}

/// Shows the binding only: the Session itself is an opaque handle whose `Debug` would be adapter
/// specific and is not part of the Port.
impl std::fmt::Debug for RoutedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutedSession")
            .field("binding", &self.binding)
            .finish()
    }
}

/// Selects an Engine per Track and creates Sessions through it.
#[derive(Debug)]
pub struct EngineSelector {
    registry: Arc<EngineCatalog>,
    routing: EngineRouting,
    fallback: FallbackPolicy,
    /// Domain-event sink. Phase 1 has no event bus yet, so the sink is optional; Phase 3 replaces
    /// it with the real bus without changing this interface.
    events: Option<mpsc::Sender<DomainEvent>>,
}

impl EngineSelector {
    /// Builds a router over `registry` with the given policy and no event sink.
    pub fn new(
        registry: Arc<EngineCatalog>,
        routing: EngineRouting,
        fallback: FallbackPolicy,
    ) -> Self {
        Self {
            registry,
            routing,
            fallback,
            events: None,
        }
    }

    /// Attaches the domain-event sink used to report fallback.
    pub fn with_event_sink(mut self, events: mpsc::Sender<DomainEvent>) -> Self {
        self.events = Some(events);
        self
    }

    /// Creates a Session on the Track's Engine.
    ///
    /// The preferred Engine is used unless it is missing or unhealthy **and** the Track allows a
    /// fallback. A fallback failure never hides the original failure: the caller sees the reason
    /// the configured Engine was unusable, not a secondary error about the substitute.
    pub async fn create_session(
        &self,
        options: SessionOptions,
    ) -> Result<RoutedSession, AgentError> {
        // RFC 0006 §2.5: side-effecting or unproven MCP servers must never be mounted directly
        // into an Engine Session. Rejecting at the routing boundary covers every caller.
        options
            .validate_direct_mcp_mounts()
            .map_err(AgentError::Permission)?;
        let track = options.track;
        let requested = self.routing.for_track(track).to_string();

        let primary = match self.try_create(&requested, &options).await {
            Ok(session) => {
                return Ok(RoutedSession {
                    session,
                    binding: EngineBinding {
                        engine_id: requested.clone(),
                        requested_engine_id: requested,
                        fallback_reason: None,
                    },
                });
            }
            Err(error) => error,
        };

        if !Self::fallback_eligible(&primary) {
            debug!(
                track = track.as_str(),
                requested = %requested,
                reason = %primary,
                "not a fallback-eligible failure; returning the original error"
            );
            return Err(primary);
        }

        let Some(substitute) = self.fallback.target(track).map(str::to_string) else {
            debug!(
                track = track.as_str(),
                requested = %requested,
                reason = %primary,
                "no fallback configured for this track"
            );
            return Err(primary);
        };

        match self.try_create(&substitute, &options).await {
            Ok(session) => {
                let reason = primary.to_string();
                let session_id = SessionId::new(session.session_id());
                warn!(
                    track = track.as_str(),
                    requested = %requested,
                    used = %substitute,
                    reason = %reason,
                    "engine fallback used at session creation"
                );
                self.report_fallback(session_id, track, &requested, &substitute, reason)
                    .await;
                Ok(RoutedSession {
                    session,
                    binding: EngineBinding {
                        engine_id: substitute,
                        requested_engine_id: requested,
                        fallback_reason: Some(primary.to_string()),
                    },
                })
            }
            Err(fallback_error) => {
                debug!(
                    track = track.as_str(),
                    requested = %requested,
                    used = %substitute,
                    reason = %fallback_error,
                    "fallback engine failed too; reporting the original failure"
                );
                Err(primary)
            }
        }
    }

    /// Resolves `id`, checks it, and creates one Session.
    ///
    /// Only "the engine cannot be reached" — not registered, unhealthy, or failed to start —
    /// is a fallback trigger. `create_session` errors (cancelled, timed out, refused by
    /// permission, protocol violation) are reported to the caller so a cancelled or denied
    /// request is not silently re-run on a substitute engine.
    async fn try_create(
        &self,
        id: &str,
        options: &SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        let engine = self.registry.get(id)?;
        engine.health_check().await?;
        let session = engine.create_session(options.clone()).await?;
        Ok(session)
    }

    /// Whether `error` from `try_create` may trigger the fallback engine.
    fn fallback_eligible(error: &AgentError) -> bool {
        matches!(
            error,
            AgentError::EngineUnavailable { .. }
                | AgentError::Engine(EngineError::Unhealthy { .. })
                | AgentError::Engine(EngineError::StartupFailed { .. })
        )
    }

    /// Publishes the fallback as a domain event.
    ///
    /// A closed or full sink never fails Session creation: the routing decision is already
    /// observable through the returned binding and the warning above, and refusing a usable
    /// Session because a listener is gone would be worse than a missing event.
    async fn report_fallback(
        &self,
        session_id: SessionId,
        track: Track,
        requested: &str,
        used: &str,
        reason: String,
    ) {
        let Some(events) = &self.events else {
            return;
        };
        let event = DomainEvent::EngineFallback {
            session_id,
            track,
            requested: requested.to_string(),
            used: used.to_string(),
            reason,
        };
        if let Err(error) = events.try_send(event) {
            debug!(
                track = track.as_str(),
                requested = %requested,
                used = %used,
                error = %error,
                "engine fallback event was dropped"
            );
        }
    }
}
