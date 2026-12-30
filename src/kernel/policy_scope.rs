// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Per-turn tool execution scope.
//!
//! `ToolExecutor::execute` keeps its request-only signature: the Task/Attempt/Session binding a
//! ledger write needs is established by the runtime around the turn that drives the Engine, and is
//! read by the governed executor from this task-local scope. A call made outside a scope fails
//! closed with [`crate::contracts::errors::ToolError::LedgerBindingUnavailable`].
//!
//! The scope also carries the two objects the brain-tool mount (octog/octog#107 v1.2) needs to
//! order `revoke()` against an admitted call: the **upstream gate** (an async reader-writer lock
//! a governed call holds across its upstream invocation) and the **audit publication state** (the
//! sanitized `audit_unsettled` entries a refusal whose audit write failed leaves behind). The
//! model-provider brain path only ever reads the gate and never publishes.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use tokio::sync::{Notify, RwLock};
use tokio_util::sync::CancellationToken;

use crate::contracts::errors::ToolError;
use crate::contracts::models::{ApprovalId, AttemptId, SessionId, TaskId, Track};
use crate::contracts::ports::{ToolCallOutcome, ToolCallRequest};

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
    /// Session that issues the calls. The ACP `session_id` exists only after `session/new`
    /// returned, i.e. after the brain-tool mount's Phase A ran under this scope, so the value
    /// is bound in Phase B through [`Self::bind_session_id`] before any call is admitted.
    session_id: Mutex<SessionId>,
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
    /// Serializes "a governed call may enter its upstream" against `revoke()`: a call holds the
    /// read side across its cancellation check and upstream invocation; `revoke()` takes the
    /// write side only to wait for every such call to return.
    upstream_gate: RwLock<()>,
    /// Refusals whose `permission_denials` audit write failed: published by the governed task
    /// before it releases its in-flight guard, read by `revoke()` after `wait_idle()`.
    audit_unsettled: Mutex<Vec<AuditUnsettled>>,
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
            session_id: Mutex::new(session_id),
            track,
            workdir,
            snapshot_hash,
            approval_id,
            cancellation,
            records: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            idle: Notify::new(),
            upstream_gate: RwLock::new(()),
            audit_unsettled: Mutex::new(Vec::new()),
        }
    }

    /// The bound Session id.
    pub fn session_id(&self) -> SessionId {
        self.session_id
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
    }

    /// Binds the ACP `session_id` the bridge returned. Idempotent: once bound the identity
    /// is fixed and later calls are ignored.
    pub fn bind_session_id(&self, session_id: &str) {
        if let Ok(mut guard) = self.session_id.lock()
            && guard.as_str().is_empty()
        {
            *guard = SessionId::new(session_id);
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

    /// Number of governed calls currently registered as in flight.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Acquires the upstream gate for one governed call.
    ///
    /// Enforcement point: the caller checks [`Self::is_cancelled`] **while holding** the returned
    /// guard and keeps it across the upstream invocation. A `revoke()` that completed its
    /// `cancel()` before the guard was acquired is therefore always observed by this call; a
    /// `revoke()` that starts after the guard was acquired waits (in [`Self::revoke_barrier`])
    /// until the call has returned from its upstream.
    pub async fn enter_upstream(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.upstream_gate.read().await
    }

    /// Blocks until no governed call holds the upstream gate, i.e. until every call that passed
    /// its gate check has returned from its upstream.
    ///
    /// Must be called after the binding state closed admission and after `cancellation.cancel()`
    /// completed; it never wraps a database write and is held only momentarily.
    pub async fn revoke_barrier(&self) {
        drop(self.upstream_gate.write().await);
    }

    /// Records a refusal whose durable audit write failed.
    ///
    /// Process-local only: the entry is what `revoke()` uses to return `RevokeIncomplete` so the
    /// root is parked for human check. It is never presented as a durable record.
    pub fn publish_audit_unsettled(&self, entry: AuditUnsettled) {
        if let Ok(mut entries) = self.audit_unsettled.lock() {
            entries.push(entry);
        }
    }

    /// Snapshot of the published-but-unsettled audit failures.
    pub fn audit_unsettled(&self) -> Vec<AuditUnsettled> {
        self.audit_unsettled
            .lock()
            .map(|entries| entries.clone())
            .unwrap_or_default()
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
/// Sanitized record of a refusal whose `permission_denials` write failed.
///
/// Every field is a canonical-JSON SHA-256 digest or a fixed category string; no arguments,
/// prompts, paths or free text are carried. It is process-local and exists so that `revoke()`
/// can report `RevokeIncomplete` instead of `Ok`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditUnsettled {
    /// Scope hash of the refusing Task/Attempt pair.
    pub scope_hash: String,
    /// Session hash of the refusing session.
    pub session_hash: String,
    /// Call hash, when the request carried a call id.
    pub call_hash: Option<String>,
    /// Tool hash.
    pub tool_hash: String,
    /// Fixed reason category (`permission audit unavailable`).
    pub reason: &'static str,
}

/// One admitted brain tool call.
///
/// Constructed only by the brain-tool handler **inside the binding-table lock**, after the
/// binding was found `Active` and the call was registered in flight on the binding's scope. The
/// guard spans the call's whole life: admission, the governed task, and the durable outcome.
pub struct AdmittedToolCall {
    /// The root Attempt's registered scope; never supplied by the caller.
    pub scope: Arc<ToolExecutionScope>,
    /// The binding's mount-scoped cancellation token; consumed by the governed executor
    /// so a revoke is observed before the upstream call starts.
    pub mount_cancellation: CancellationToken,
    /// Admission-registered in-flight guard, moved into the governed task by the executor.
    pub in_flight: InFlightGuard,
}

impl std::fmt::Debug for AdmittedToolCall {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedToolCall")
            .field("attempt_id", &self.scope.attempt_id)
            .finish_non_exhaustive()
    }
}

/// Executor entry for calls that were admitted (and registered in flight) by the brain-tool
/// mount.
///
/// Kept apart from `ToolExecutor::execute` so that the two brain paths cannot be mixed: this
/// path consumes the admission-registered guard and never registers a second time, while the
/// model-provider path keeps the plain `execute()` with its internal registration.
#[async_trait]
pub trait AdmissionAwareToolExecutor: Send + Sync {
    /// Runs one admitted call. The implementation moves `admitted.in_flight` into the governed
    /// task and returns its receiver; the handler future holds no guard afterwards.
    async fn execute_admitted(
        &self,
        admitted: AdmittedToolCall,
        request: &ToolCallRequest,
    ) -> Result<ToolCallOutcome, ToolError>;
}

/// Lifecycle of one brain-tool mount (octog/octog#107 v1.2 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountState {
    /// Mount created, token registered, bridge dir written.
    Pending,
    /// The handler observed the relay's MCP `initialize`.
    TransportReady,
    /// The handler answered `tools/list` from the frozen manifest and recorded its digest.
    ManifestVerified,
    /// `session/new` returned, `session_id` bound; the only state that admits `tools/call`.
    Active,
    /// Terminal, absorbing: no event changes it and every request is refused.
    Revoked,
}

impl MountState {
    /// Stable log/event label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::TransportReady => "transport-ready",
            Self::ManifestVerified => "manifest-verified",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// Outcome of a mount transition attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// The event was applied.
    Applied,
    /// The event's milestone was already reached; nothing changed.
    Duplicate,
    /// The event cannot legally apply; the binding was revoked.
    Illegal,
}

/// One brain session's mount binding.
pub struct BrainSessionBinding {
    /// Random 128-bit mount identifier (hex).
    pub mount_id: String,
    /// Root Task the mount serves.
    pub root_task_id: TaskId,
    /// Root Attempt whose scope is registered; the mount dies with it.
    pub attempt_id: AttemptId,
    /// ACP `session_id`, bound in Phase B.
    pub session_id: Option<String>,
    /// The root Attempt's scope; the only scope a brain call may run under.
    pub scope: Arc<ToolExecutionScope>,
    /// Mount-scoped cancellation derived from the root Attempt's scope. `revoke()` cancels
    /// this token instead of the shared run token, so teardown stops brain calls without
    /// cancelling the whole `octog run`.
    pub mount_cancellation: CancellationToken,
    state: MountState,
    initialize_observed: bool,
    manifest_served: bool,
    session_bound: bool,
}

impl BrainSessionBinding {
    /// Registers a binding in `Pending` with no `session_id` yet.
    pub fn new(
        mount_id: String,
        root_task_id: TaskId,
        attempt_id: AttemptId,
        scope: Arc<ToolExecutionScope>,
    ) -> Self {
        let mount_cancellation = scope.cancellation.child_token();
        Self {
            mount_id,
            root_task_id,
            attempt_id,
            session_id: None,
            scope,
            mount_cancellation,
            state: MountState::Pending,
            initialize_observed: false,
            manifest_served: false,
            session_bound: false,
        }
    }

    /// Current mount state.
    pub fn state(&self) -> MountState {
        self.state
    }

    /// Attempts to advance to `TransportReady` on an observed relay `initialize`.
    ///
    /// Idempotent per milestone: a duplicate `initialize` on a live binding answers `Duplicate`
    /// and changes nothing. On a `Revoked` binding it is absorbed (`Duplicate`), never
    /// re-activated.
    pub fn observe_initialize(&mut self) -> Transition {
        match self.state {
            MountState::Revoked => Transition::Duplicate,
            _ if self.initialize_observed => Transition::Duplicate,
            MountState::Pending => {
                self.initialize_observed = true;
                self.state = MountState::TransportReady;
                Transition::Applied
            }
            _ => Transition::Illegal,
        }
    }

    /// Attempts to advance to `ManifestVerified` after `tools/list` was answered from the frozen
    /// manifest.
    ///
    /// `initialize_observed` is required: a `tools/list` that arrives before `initialize` is an
    /// illegal transition. A repeat after the milestone (including in `Active`) is a legitimate
    /// client refresh and never a regression.
    pub fn observe_manifest_served(&mut self) -> Transition {
        match self.state {
            MountState::Revoked => Transition::Duplicate,
            _ if self.manifest_served => Transition::Duplicate,
            _ if !self.initialize_observed => Transition::Illegal,
            MountState::TransportReady => {
                self.manifest_served = true;
                self.state = MountState::ManifestVerified;
                Transition::Applied
            }
            _ => Transition::Illegal,
        }
    }

    /// Attempts Phase B: binds `session_id` and advances to `Active`.
    ///
    /// Requires `ManifestVerified`. Re-binding the same id is a no-op; a different id, or a
    /// bind before the manifest was served, is illegal. A late bind on a `Revoked` binding is
    /// absorbed.
    pub fn bind_session(&mut self, session_id: &str) -> Transition {
        match self.state {
            MountState::Revoked => Transition::Duplicate,
            _ if self.session_bound => {
                if self.session_id.as_deref() == Some(session_id) {
                    Transition::Duplicate
                } else {
                    Transition::Illegal
                }
            }
            MountState::ManifestVerified => {
                self.session_id = Some(session_id.to_owned());
                self.scope.bind_session_id(session_id);
                self.session_bound = true;
                self.state = MountState::Active;
                Transition::Applied
            }
            _ => Transition::Illegal,
        }
    }

    /// Whether `session/new` was sent for this mount (Phase B ran, whatever its outcome).
    pub fn session_requested(&self) -> bool {
        self.session_bound
    }

    /// Terminal transition from any state; idempotent.
    pub fn revoke(&mut self) {
        self.state = MountState::Revoked;
    }

    /// Whether the mount currently admits `tools/call`.
    pub fn admits_calls(&self) -> bool {
        self.state == MountState::Active
    }
}

impl std::fmt::Debug for BrainSessionBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrainSessionBinding")
            .field("mount_id", &self.mount_id)
            .field("root_task_id", &self.root_task_id.as_str())
            .field("attempt_id", &self.attempt_id.as_str())
            .field("session_id", &self.session_id)
            .field("state", &self.state)
            .finish()
    }
}

/// Why a brain `tools/call` was refused before it reached the governed executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// No binding is registered for the presented token hash.
    UnknownToken,
    /// The binding is not `Active`.
    NotActive,
    /// The binding's Attempt is no longer the live root Attempt.
    AttemptEnded,
}

impl AdmissionRefusal {
    /// Fixed, sanitized category returned to the MCP client.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownToken => "mount binding is unknown",
            Self::NotActive => "mount is not active",
            Self::AttemptEnded => "mount attempt has ended",
        }
    }
}

/// Admission decision under the binding-table lock.
pub enum Admission {
    /// The call may proceed to the governed executor.
    Admitted(AdmittedToolCall),
    /// Refused before the executor; nothing was registered.
    Refused(AdmissionRefusal),
}

/// Outcome of [`BrainBindingTable::revoke`].
#[derive(Debug, Default, Clone)]
pub struct RevokeOutcome {
    /// `mount_id`s whose bindings were revoked by this call (empty when already revoked).
    pub revoked: Vec<String>,
    /// Sanitized `audit_unsettled` entries published by calls of the revoked scopes.
    pub unsettled: Vec<(String, AuditUnsettled)>,
}

impl RevokeOutcome {
    /// Whether every revoked call settled; `false` means the root must be parked.
    pub fn complete(&self) -> bool {
        self.unsettled.is_empty()
    }
}

/// Lightweight tombstone capacity for revoked token hashes; only the hash is retained, never a
/// complete binding or its scope.
const REVOKED_BINDING_CAP: usize = 4096;

/// Stored signal used to hand a completed revoke outcome to duplicate callers.
type RevokeSignal = tokio::sync::watch::Sender<Option<RevokeOutcome>>;

/// Receiver half of the completed revoke outcome handoff.
type RevokeReceiver = tokio::sync::watch::Receiver<Option<RevokeOutcome>>;

impl BrainBindingTable {
    /// Synchronously publishes the tombstone and final outcome after `wait_idle`; the binding is
    /// unreachable in `bindings` by then. Concurrent duplicates find either the binding and join
    /// its wait, or the published outcome — never a window where both are absent.
    fn publish_revocation(&self, token_hash: &str, outcome: &RevokeOutcome) {
        let mut bindings = self
            .bindings
            .lock()
            .expect("binding table lock is not poisoned");
        let mut revoked = self
            .revoked
            .lock()
            .expect("revoked tombstone lock is not poisoned");
        let mut revoked_outcomes = self
            .revoked_outcomes
            .lock()
            .expect("revoked outcome lock is not poisoned");
        bindings.remove(token_hash);
        if revoked.len() >= REVOKED_BINDING_CAP
            && let Some(oldest) = revoked.iter().next().cloned()
        {
            revoked.remove(&oldest);
        }
        revoked.insert(token_hash.to_owned());
        match revoked_outcomes.get_mut(token_hash) {
            Some(existing) => {
                existing.revoked.extend(outcome.revoked.iter().cloned());
                existing.unsettled.extend(outcome.unsettled.iter().cloned());
            }
            None => {
                if revoked_outcomes.len() >= REVOKED_BINDING_CAP
                    && let Some(oldest) = revoked_outcomes.keys().next().cloned()
                {
                    revoked_outcomes.remove(&oldest);
                }
                revoked_outcomes.insert(token_hash.to_owned(), outcome.clone());
            }
        }
    }
}

/// Process-wide binding table keyed by token hash.
///
/// One synchronous lock guards every read of `state`, every transition and the Revoke
/// linearization: `revoke()` sets `Revoked` and cancels the scope **under the lock**, so the set
/// of calls that may still register is closed when the lock is released. The plaintext token is
/// never a key; only its SHA-256. A revoked binding's key is never re-registered.
pub struct BrainBindingTable {
    bindings: Mutex<std::collections::HashMap<String, Arc<Mutex<BrainSessionBinding>>>>,
    revoked: Mutex<std::collections::HashSet<String>>,
    revoked_outcomes: Mutex<std::collections::HashMap<String, RevokeOutcome>>,
    pending_revokes:
        Mutex<std::collections::HashMap<String, tokio::sync::watch::Sender<Option<RevokeOutcome>>>>,
}

impl Default for BrainBindingTable {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for BrainBindingTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrainBindingTable")
            .field(
                "bindings",
                &self.bindings.lock().map(|b| b.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl BrainBindingTable {
    /// Creates an empty table.
    pub fn new() -> Self {
        Self {
            bindings: Mutex::new(std::collections::HashMap::new()),
            revoked: Mutex::new(std::collections::HashSet::new()),
            revoked_outcomes: Mutex::new(std::collections::HashMap::new()),
            pending_revokes: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Claims the single revoke completion for one token. A duplicate waits for the owner to
    /// publish its outcome, so it never observes the active/tombstone handoff window.
    fn claim_revoke(&self, token_hash: &str) -> (Option<RevokeSignal>, Option<RevokeReceiver>) {
        let mut pending = self
            .pending_revokes
            .lock()
            .expect("pending revoke lock is not poisoned");
        match pending.entry(token_hash.to_owned()) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                (None, Some(entry.get().subscribe()))
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                let (sender, _) = tokio::sync::watch::channel(None);
                entry.insert(sender.clone());
                (Some(sender), None)
            }
        }
    }

    /// Publishes the outcome and removes the completion claim.
    fn finish_revoke(&self, token_hash: &str, sender: &RevokeSignal, outcome: &RevokeOutcome) {
        let _ = sender.send(Some(outcome.clone()));
        self.pending_revokes
            .lock()
            .expect("pending revoke lock is not poisoned")
            .remove(token_hash);
    }

    /// Registers a binding under `token_hash`. A key that already exists (even revoked) is
    /// refused: a new session must mint a new identity.
    pub fn register(
        &self,
        token_hash: &str,
        binding: BrainSessionBinding,
    ) -> Result<(), BrainSessionBinding> {
        let mut bindings = self
            .bindings
            .lock()
            .expect("binding table lock is not poisoned");
        if bindings.contains_key(token_hash)
            || self
                .revoked
                .lock()
                .expect("revoked tombstone lock is not poisoned")
                .contains(token_hash)
        {
            return Err(binding);
        }
        bindings.insert(token_hash.to_owned(), Arc::new(Mutex::new(binding)));
        Ok(())
    }

    /// Looks up a binding by token hash for an inspection (no transition).
    pub fn lookup(&self, token_hash: &str) -> Option<Arc<Mutex<BrainSessionBinding>>> {
        self.bindings
            .lock()
            .expect("binding table lock is not poisoned")
            .get(token_hash)
            .cloned()
            .or_else(|| {
                self.revoked
                    .lock()
                    .expect("revoked tombstone lock is not poisoned")
                    .contains(token_hash)
                    .then(|| {
                        let mut binding = BrainSessionBinding::new(
                            "revoked".to_owned(),
                            TaskId::new("revoked"),
                            AttemptId::new("revoked.a"),
                            Arc::new(ToolExecutionScope::new(
                                TaskId::new("revoked"),
                                AttemptId::new("revoked.a"),
                                SessionId::new("revoked"),
                                Track::Chat,
                                "revoked".to_owned(),
                                "revoked".to_owned(),
                                None,
                                CancellationToken::new(),
                            )),
                        );
                        binding.revoke();
                        Arc::new(Mutex::new(binding))
                    })
            })
    }

    /// Finds the binding of one mount id.
    pub fn by_mount_id(&self, mount_id: &str) -> Option<Arc<Mutex<BrainSessionBinding>>> {
        self.bindings
            .lock()
            .expect("binding table lock is not poisoned")
            .values()
            .find(|binding| {
                binding
                    .lock()
                    .is_ok_and(|binding| binding.mount_id == mount_id)
            })
            .cloned()
    }

    /// Admits one `tools/call` as one indivisible step under the table lock.
    ///
    /// Enforcement point: the binding must be `Active`, its `attempt_id` must equal the live
    /// root Attempt, and the call is registered in flight on the binding's scope **before the
    /// lock is released**. Nothing the caller supplies (args, meta, a claimed scope or attempt)
    /// is read.
    pub fn admit(&self, token_hash: &str, live_attempt: &AttemptId) -> Admission {
        // The table lock is taken first and held across the in-flight registration so that a
        // concurrent `revoke()` (which also takes the table lock) sees a closed in-flight set.
        let bindings = self
            .bindings
            .lock()
            .expect("binding table lock is not poisoned");
        let Some(binding) = bindings.get(token_hash) else {
            return Admission::Refused(AdmissionRefusal::UnknownToken);
        };
        let guard = binding.lock().expect("binding lock is not poisoned");
        if guard.state == MountState::Revoked {
            return Admission::Refused(AdmissionRefusal::NotActive);
        }
        if !guard.admits_calls() {
            return Admission::Refused(AdmissionRefusal::NotActive);
        }
        if guard.attempt_id != *live_attempt {
            return Admission::Refused(AdmissionRefusal::AttemptEnded);
        }
        let scope = Arc::clone(&guard.scope);
        let mount_cancellation = guard.mount_cancellation.clone();
        let in_flight = scope.enter_in_flight();
        drop(guard);
        drop(bindings);
        Admission::Admitted(AdmittedToolCall {
            scope,
            in_flight,
            mount_cancellation,
        })
    }

    /// Revokes the binding of one mount: state, then `cancel()` (the linearization point), then
    /// the gate barrier and `wait_idle`, then the audit snapshot.
    ///
    /// Returns the outcome with every `audit_unsettled` entry published by the scope. The caller
    /// parks the root when `complete()` is `false`. Idempotent: a second call finds the binding
    /// already `Revoked`, still runs the barrier and the wait (an in-flight call admitted before
    /// the first revoke may still be running), and returns the same unsettled entries.
    pub async fn revoke(&self, mount_id: &str) -> Option<RevokeOutcome> {
        let found = {
            let bindings = self
                .bindings
                .lock()
                .expect("binding table lock is not poisoned");
            bindings
                .iter()
                .find(|(_, handle)| {
                    handle
                        .lock()
                        .is_ok_and(|binding| binding.mount_id == mount_id)
                })
                .map(|(hash, handle)| (hash.clone(), Arc::clone(handle)))
        };
        let Some((token_hash, binding)) = found else {
            let cached = self
                .revoked_outcomes
                .lock()
                .expect("revoked outcome lock is not poisoned")
                .values()
                .find(|outcome| outcome.revoked.iter().any(|revoked| revoked == mount_id))
                .cloned();
            return cached;
        };
        let (sender, receiver) = self.claim_revoke(&token_hash);
        if let Some(mut receiver) = receiver {
            loop {
                if let Some(outcome) = receiver.borrow_and_update().clone() {
                    return Some(outcome);
                }
                receiver
                    .changed()
                    .await
                    .expect("revoke owner outlives its duplicates");
            }
        }
        let (scope, mount_cancellation, newly_revoked) = {
            // Step 1 and 2 under one table lock: close registration, then cancel.
            let bindings = self
                .bindings
                .lock()
                .expect("binding table lock is not poisoned");
            let mut guard = binding.lock().expect("binding lock is not poisoned");
            let was_revoked = guard.state == MountState::Revoked;
            guard.revoke();
            let scope = Arc::clone(&guard.scope);
            let mount_cancellation = guard.mount_cancellation.clone();
            drop(guard);
            drop(bindings);
            mount_cancellation.cancel();
            (scope, mount_cancellation, !was_revoked)
        };
        scope.revoke_barrier().await;
        scope.wait_idle().await;
        let unsettled: Vec<(String, AuditUnsettled)> = scope
            .audit_unsettled()
            .into_iter()
            .map(|entry| (mount_id.to_owned(), entry))
            .collect();
        let outcome = RevokeOutcome {
            revoked: newly_revoked
                .then(|| mount_id.to_owned())
                .into_iter()
                .collect(),
            unsettled: unsettled.clone(),
        };
        self.publish_revocation(&token_hash, &outcome);
        self.finish_revoke(&token_hash, sender.as_ref().unwrap(), &outcome);
        let _ = mount_cancellation;
        Some(outcome)
    }

    /// Number of registered bindings, including revoked ones.
    pub fn len(&self) -> usize {
        self.bindings
            .lock()
            .map(|bindings| bindings.len())
            .unwrap_or(0)
    }

    /// Number of revoked-token tombstones.
    pub fn revoked_len(&self) -> usize {
        self.revoked
            .lock()
            .map(|revoked| revoked.len())
            .unwrap_or(0)
    }

    /// Whether the table holds no binding.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Keeps a weak handle to a registered binding so handlers can transition it without owning the
/// table.
pub type BindingHandle = Weak<Mutex<BrainSessionBinding>>;

/// Fixed reason category of a refusal whose durable audit write failed.
pub const AUDIT_UNAVAILABLE: &str = "permission audit unavailable";

/// Test seam (`test-seams` feature) of the admission path: a single-slot hook the brain tool
/// handler runs after admission and before the governed executor is entered. Compiled out of
/// production builds; it never changes production order.
#[cfg(feature = "test-seams")]
pub mod test_seam {
    use std::sync::{Arc, Mutex};

    /// Hook closure a test installs; it may block to act as a barrier.
    pub type Hook = Arc<dyn Fn() + Send + Sync>;

    /// A handler-side hook slot, with the executor hooks' RAII registration rule.
    #[derive(Default)]
    pub struct HookSlot(Mutex<Option<Hook>>);

    impl HookSlot {
        /// Installs `hook` until the returned guard is dropped; fails when occupied.
        pub fn register(&self, hook: Hook) -> Result<HookSlotRegistration<'_>, HookSlotOccupied> {
            let mut guard = self.0.lock().expect("hook slot lock is not poisoned");
            if guard.is_some() {
                return Err(HookSlotOccupied);
            }
            *guard = Some(hook);
            drop(guard);
            Ok(HookSlotRegistration { slot: self })
        }

        /// Runs the installed hook, if any, on the blocking pool.
        pub async fn run(&self) {
            let hook = self.0.lock().ok().and_then(|guard| guard.clone());
            if let Some(hook) = hook {
                tokio::task::spawn_blocking(move || hook()).await.ok();
            }
        }
    }

    /// The slot already holds a hook.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HookSlotOccupied;

    /// Clears its slot on drop.
    pub struct HookSlotRegistration<'a> {
        pub(crate) slot: &'a HookSlot,
    }

    impl Drop for HookSlotRegistration<'_> {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.slot.0.lock() {
                *guard = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Arc<ToolExecutionScope> {
        Arc::new(ToolExecutionScope::new(
            TaskId::new("run.t"),
            AttemptId::new("run.t.a1"),
            SessionId::new("s"),
            Track::Chat,
            ".".to_string(),
            String::new(),
            None,
            CancellationToken::new(),
        ))
    }

    fn new_binding() -> BrainSessionBinding {
        BrainSessionBinding::new(
            "m1".to_string(),
            TaskId::new("run.t"),
            AttemptId::new("run.t.a1"),
            scope(),
        )
    }

    #[test]
    fn legal_path_reaches_active_and_admits() {
        let mut binding = new_binding();
        assert_eq!(binding.state(), MountState::Pending);
        assert_eq!(binding.observe_initialize(), Transition::Applied);
        assert_eq!(binding.state(), MountState::TransportReady);
        assert_eq!(binding.observe_manifest_served(), Transition::Applied);
        assert_eq!(binding.state(), MountState::ManifestVerified);
        assert_eq!(binding.bind_session("sid"), Transition::Applied);
        assert_eq!(binding.state(), MountState::Active);
        assert!(binding.admits_calls());
    }

    #[test]
    fn illegal_transitions_revoke_and_revoked_absorbs() {
        let mut binding = new_binding();
        // tools/list before initialize
        assert_eq!(binding.observe_manifest_served(), Transition::Illegal);
        binding.revoke();
        assert_eq!(binding.state(), MountState::Revoked);
        assert_eq!(binding.observe_initialize(), Transition::Duplicate);
        assert_eq!(binding.observe_manifest_served(), Transition::Duplicate);
        assert_eq!(binding.bind_session("sid"), Transition::Duplicate);
        assert_eq!(binding.state(), MountState::Revoked);

        let mut early = new_binding();
        assert_eq!(early.bind_session("sid"), Transition::Illegal);

        let mut other = new_binding();
        assert_eq!(other.observe_initialize(), Transition::Applied);
        assert_eq!(other.observe_manifest_served(), Transition::Applied);
        assert_eq!(other.bind_session("sid"), Transition::Applied);
        assert_eq!(other.bind_session("other"), Transition::Illegal);
        assert_eq!(other.bind_session("sid"), Transition::Duplicate);
    }

    #[test]
    fn duplicate_milestones_never_regress_a_later_state() {
        let mut binding = new_binding();
        assert_eq!(binding.observe_initialize(), Transition::Applied);
        assert_eq!(binding.observe_manifest_served(), Transition::Applied);
        assert_eq!(binding.bind_session("sid"), Transition::Applied);
        assert_eq!(binding.observe_manifest_served(), Transition::Duplicate);
        assert_eq!(binding.observe_initialize(), Transition::Duplicate);
        assert_eq!(binding.state(), MountState::Active);
    }

    #[tokio::test]
    async fn table_admits_only_active_and_closes_registration_on_revoke() {
        let table = BrainBindingTable::new();
        let mut binding = new_binding();
        binding.observe_initialize();
        binding.observe_manifest_served();
        binding.bind_session("sid");
        table.register("h", binding).expect("register");
        let attempt = AttemptId::new("run.t.a1");
        let Admission::Admitted(call) = table.admit("h", &attempt) else {
            panic!("active binding admits");
        };
        assert_eq!(call.scope.in_flight_count(), 1);
        drop(call);
        assert_eq!(
            table
                .lookup("h")
                .unwrap()
                .lock()
                .unwrap()
                .scope
                .in_flight_count(),
            0
        );
        assert!(matches!(
            table.admit("missing", &attempt),
            Admission::Refused(AdmissionRefusal::UnknownToken)
        ));
        assert!(matches!(
            table.admit("h", &AttemptId::new("run.t.a2")),
            Admission::Refused(AdmissionRefusal::AttemptEnded)
        ));
        let outcome = table.revoke("m1").await.unwrap();
        assert!(outcome.complete());
        assert!(matches!(
            table.admit("h", &attempt),
            Admission::Refused(AdmissionRefusal::UnknownToken)
        ));
        assert!(table.register("h", new_binding()).is_err());
    }

    #[tokio::test]
    async fn revoke_waits_for_an_admitted_call_to_publish() {
        let table = BrainBindingTable::new();
        let mut binding = new_binding();
        binding.observe_initialize();
        binding.observe_manifest_served();
        binding.bind_session("sid");
        table.register("h", binding).expect("register");
        let mount_cancellation = table
            .lookup("h")
            .unwrap()
            .lock()
            .unwrap()
            .mount_cancellation
            .clone();
        let Admission::Admitted(call) = table.admit("h", &AttemptId::new("run.t.a1")) else {
            panic!("admit");
        };
        let holder = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(call);
        });
        let revoke = tokio::spawn(async move { table.revoke("m1").await });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(mount_cancellation.is_cancelled());
        assert!(
            !revoke.is_finished(),
            "revoke must not return while a registered call is pending"
        );
        holder.await.unwrap();
        assert!(revoke.await.unwrap().unwrap().complete());
    }

    #[tokio::test]
    async fn gate_blocks_revoke_until_the_upstream_returns() {
        let scope = scope();
        let guard = scope.enter_upstream().await;
        let barrier = tokio::spawn({
            let scope = scope.clone();
            async move { scope.revoke_barrier().await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(!barrier.is_finished());
        drop(guard);
        barrier.await.unwrap();
    }

    #[test]
    fn audit_unsettled_is_published_then_snapshotted() {
        let scope = scope();
        assert!(scope.audit_unsettled().is_empty());
        scope.publish_audit_unsettled(AuditUnsettled {
            scope_hash: "s".to_string(),
            session_hash: "x".to_string(),
            call_hash: None,
            tool_hash: "t".to_string(),
            reason: "permission audit unavailable",
        });
        assert_eq!(scope.audit_unsettled().len(), 1);
    }
}
