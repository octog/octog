// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! BrainTool mount for ACP brain sessions (octog/octog#107 v1.2).
//!
//! Two things live here and nothing else: the loopback `BrainToolHandler` (an independent
//! `ServerHandler`, not the Direct-MCP `McpServer`) and the `octog mcp serve` relay that proxies
//! stdio ↔ loopback for one bridge. The handler owns **no** policy, **no** token minting, **no**
//! bridge-dir creation and **no** storage: it resolves a presented token hash to a registered
//! kernel binding, applies the mount state machine to the MCP traffic it observes, registers an
//! admitted call in flight **under the binding-table lock**, and hands it to the injected
//! `AdmissionAwareToolExecutor`. Authorization and execution happen in the governed executor.
//!
//! Architecture principle: the ACP brain is a tool caller; octog is the tool authorizer and
//! executor. The relay is a pipe: it holds no policy and no scope, and anything it sends (args,
//! meta, a claimed scope or attempt) is never read as authority.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResult, ContentBlock, ErrorCode, ErrorData, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ServerHandler, service};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::adapters::engines::acp::{BrainMountHooks, MountedBrain};
use crate::adapters::mcp::proxy::CatalogTool;
use crate::adapters::mcp::server::{MCP_AUTH_META_KEY, McpServerConfig};
use crate::contracts::errors::{AgentError, EngineError, ToolError};
use crate::contracts::harness::ReadinessReason;
use crate::contracts::models::AttemptId;
use crate::contracts::ports::{SessionOptions, ToolCallRequest};
use crate::kernel::json_digest::canonical_sha256;
use crate::kernel::policy_scope::{
    Admission, AdmissionAwareToolExecutor, AdmissionRefusal, BrainBindingTable, MountState,
    Transition,
};
use crate::kernel::scoped_token::{ScopedTokenManager, ScopedTokenValue};
use crate::kernel::tool_registry::{BrainToolSpec, brain_tools};

/// Server name the handler announces.
const SERVER_NAME: &str = "octog-brain-tools";

/// Fixed, sanitized refusal categories (never free text, paths or prompts).
pub mod refusal {
    /// The presented token is absent, malformed, unknown or revoked.
    pub const AUTH: &str = "brain mount authentication failed";
    /// The mount is not `Active`.
    pub const NOT_ACTIVE: &str = "brain mount is not active";
    /// The mount's Attempt is no longer live.
    pub const ATTEMPT_ENDED: &str = "brain mount attempt has ended";
    /// The tool is not in the frozen manifest.
    pub const UNKNOWN_TOOL: &str = "tool is not in the brain tool manifest";
    /// The arguments do not conform to the frozen schema.
    pub const SCHEMA: &str = "tool arguments do not match the schema";
    /// The request arrived out of order and the mount was revoked.
    pub const OUT_OF_ORDER: &str = "brain mount observed an out-of-order request";
    /// The idempotency record set is full: the call is refused rather than risk a replayed
    /// id executing twice.
    pub const CAPACITY: &str = "brain mount outcome records are full";
}

/// Failure of the handler's lifecycle.
#[derive(Debug, thiserror::Error)]
pub enum BrainToolError {
    /// The loopback listener could not be bound.
    #[error("failed to bind the brain tool server: {reason}")]
    BindFailed {
        /// Why binding failed.
        reason: String,
    },
    /// The frozen catalog could not be merged into the manifest (fail closed).
    #[error("brain tool manifest is invalid: {reason}")]
    ManifestInvalid {
        /// Which entry was refused.
        reason: String,
    },
}

/// One frozen manifest entry: the served `Tool` plus its schema for call-time validation.
///
/// `external` marks an `mcp__<server>__<tool>` entry from a configured server's catalog. Its
/// schema is untrusted upstream text: it is served to the brain verbatim as `inputSchema`,
/// but it is never interpreted by the relay; the relay only checks that the call arguments
/// are a JSON object (the proxy and the upstream server validate the schema).
#[derive(Debug, Clone)]
struct FrozenTool {
    name: String,
    schema: serde_json::Value,
    description: Option<String>,
    external: bool,
}

/// The frozen manifest served to every mount: names, input schemas and the digest over them.
///
/// One manifest per process: the kernel `brain_tools()` list plus the external catalog the
/// composition froze at start-up (octog/octog#173 D1). `tools/list` returns only this object;
/// every `tools/call` is validated against the same manifest.
#[derive(Debug, Clone)]
pub struct FrozenManifest {
    tools: Vec<FrozenTool>,
    digest: String,
}

/// Prefix of every external tool served through the relay.
const EXTERNAL_TOOL_PREFIX: &str = "mcp__";

impl FrozenManifest {
    /// Builds the manifest from the kernel list.
    pub fn new(specs: &[BrainToolSpec]) -> Self {
        // An empty catalog cannot fail: the kernel list has unique names.
        Self::with_catalog(specs, &[]).expect("kernel manifest is always valid")
    }

    /// Builds the manifest from the kernel list plus the frozen external catalog of every
    /// configured server, in configuration order. Every external tool is served as
    /// `mcp__<server>__<tool>`, which is also the name `SystemToolRouter` routes to the
    /// proxy. Fails closed: a server name or tool name that cannot form a normalized name,
    /// a duplicate normalized name, or a non-object schema refuses the whole manifest.
    pub fn with_catalog(
        specs: &[BrainToolSpec],
        catalog: &[(String, Vec<CatalogTool>)],
    ) -> Result<Self, ManifestError> {
        let mut tools = specs
            .iter()
            .map(|spec| FrozenTool {
                name: spec.name.to_owned(),
                schema: spec.input_schema.clone(),
                description: None,
                external: false,
            })
            .collect::<Vec<_>>();
        for (server, entries) in catalog {
            if !crate::adapters::mcp::proxy::valid_mcp_tool_name(server) {
                return Err(ManifestError::InvalidServerName(server.clone()));
            }
            for entry in entries {
                let name = format!("{EXTERNAL_TOOL_PREFIX}{server}__{}", entry.name);
                if tools.iter().any(|tool| tool.name == name) {
                    return Err(ManifestError::DuplicateTool(name));
                }
                if !entry.input_schema.is_object() {
                    return Err(ManifestError::InvalidSchema(name));
                }
                tools.push(FrozenTool {
                    name,
                    schema: entry.input_schema.clone(),
                    description: entry.description.clone(),
                    external: true,
                });
            }
        }
        let digest = canonical_sha256(
            &serde_json::to_value(
                tools
                    .iter()
                    .map(|tool| {
                        serde_json::json!({
                            "name": tool.name,
                            "inputSchema": tool.schema,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .expect("manifest is serializable"),
        );
        Ok(Self { tools, digest })
    }

    /// Digest over the frozen names and input schemas.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The normalized names in the frozen manifest, in served order.
    pub fn tool_names(&self) -> Vec<&str> {
        self.tools.iter().map(|tool| tool.name.as_str()).collect()
    }

    fn tool(&self, name: &str) -> Option<&FrozenTool> {
        self.tools.iter().find(|tool| tool.name == name)
    }

    fn rmcp_tools(&self) -> Vec<Tool> {
        self.tools
            .iter()
            .map(|tool| {
                let schema: rmcp::model::JsonObject = serde_json::from_value(tool.schema.clone())
                    .expect("frozen schema is a JSON object");
                Tool::new(
                    tool.name.clone(),
                    if tool.external {
                        format!(
                            "External MCP tool `{}` served through the octog governed boundary. Upstream description (untrusted): {}",
                            tool.name,
                            tool.description.as_deref().unwrap_or("(none)")
                        )
                    } else {
                        format!("octog orchestration tool `{}`.", tool.name)
                    },
                    Arc::new(schema),
                )
            })
            .collect()
    }

    /// Whether the frozen arguments shape of `tool` admits `arguments`.
    ///
    /// Kernel tools are validated against their frozen subset-of-JSON-Schema. External tools
    /// carry an untrusted upstream schema the relay does not interpret: the relay only requires
    /// a JSON object, which is the shape the proxy and the upstream server validate.
    fn conforms(&self, tool: &FrozenTool, arguments: &serde_json::Value) -> bool {
        if tool.external {
            arguments.is_object()
        } else {
            conforms(&tool.schema, arguments)
        }
    }
}

/// Failure of the manifest merge; the composition refuses to start.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// A configured server name cannot form a normalized tool name.
    #[error("external MCP server name `{0}` cannot form a normalized tool name")]
    InvalidServerName(String),
    /// Two entries normalize to the same tool name.
    #[error("external MCP tool `{0}` collides with another frozen tool name")]
    DuplicateTool(String),
    /// An external input schema is not a JSON object.
    #[error("external MCP tool `{0}` has an input schema that is not a JSON object")]
    InvalidSchema(String),
}

/// Validates `arguments` against the subset of JSON Schema the frozen manifests use
/// (`type: object`, `properties`, `required`, `additionalProperties: false`, `type: string`).
///
/// Fail-closed on anything else: an unknown schema keyword rejects the call.
fn conforms(schema: &serde_json::Value, arguments: &serde_json::Value) -> bool {
    let Some(object) = schema.as_object() else {
        return false;
    };
    match object.get("type").and_then(serde_json::Value::as_str) {
        Some("object") => {}
        _ => return false,
    }
    let Some(args) = arguments.as_object() else {
        return false;
    };
    let properties = object
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .map(|properties| {
            properties
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();
    if object
        .get("additionalProperties")
        .and_then(serde_json::Value::as_bool)
        == Some(false)
        && args
            .keys()
            .any(|key| !properties.contains_key(key.as_str()))
    {
        return false;
    }
    if let Some(required) = object.get("required").and_then(serde_json::Value::as_array)
        && required
            .iter()
            .any(|key| !args.contains_key(key.as_str().unwrap_or_default()))
    {
        return false;
    }
    for (key, value) in args {
        let Some(property) = properties.get(key.as_str()) else {
            // Only reachable when additionalProperties is not `false`, which the manifests
            // never do; still fail closed rather than accept an undescribed property.
            return false;
        };
        let Some(property) = property.as_object() else {
            return false;
        };
        if property.get("type").and_then(serde_json::Value::as_str) != Some("string")
            || !value.is_string()
        {
            return false;
        }
    }
    true
}

/// Observability sink of the handler: sanitized events only (mount id, state, category).
pub type MountObserver = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// The live Attempt a mount must still belong to; supplied by the composition root so the
/// handler never reads Task state itself.
pub type LiveAttempt = Arc<dyn Fn(&AttemptId) -> bool + Send + Sync>;

/// Loopback MCP server for brain-tool mounts.
#[derive(Clone)]
pub struct BrainToolHandler {
    table: Arc<BrainBindingTable>,
    executor: Arc<dyn AdmissionAwareToolExecutor>,
    manifest: Arc<FrozenManifest>,
    live: LiveAttempt,
    observer: Option<MountObserver>,
    /// Recorded outcome per (token hash, MCP request id) for idempotent `tools/call`. A call
    /// reserves its key before it is admitted: a concurrent duplicate waits for the recorded
    /// outcome instead of executing the tool twice.
    outcomes: Arc<OutcomeRecords>,
    shutdown: CancellationToken,
    /// Test seam only (`test-seams`): barrier after admission, before the executor is entered.
    #[cfg(feature = "test-seams")]
    after_admission: Arc<crate::kernel::policy_scope::test_seam::HookSlot>,
}

impl std::fmt::Debug for BrainToolHandler {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrainToolHandler")
            .field("manifest_digest", &self.manifest.digest)
            .finish_non_exhaustive()
    }
}

/// Running server handle.
pub struct BrainToolServer {
    /// Actual bound loopback address.
    pub local_address: std::net::SocketAddr,
    /// The handler behind the listener.
    pub handler: BrainToolHandler,
    task: tokio::task::JoinHandle<()>,
}

impl BrainToolServer {
    /// Binds the loopback listener and serves connections until [`Self::shutdown`] is called.
    pub async fn start(
        handler: BrainToolHandler,
        config: McpServerConfig,
    ) -> Result<Self, BrainToolError> {
        let bind = config.bind_address();
        let listener = tokio::net::TcpListener::bind(bind).await.map_err(|error| {
            BrainToolError::BindFailed {
                reason: error.to_string(),
            }
        })?;
        let local_address = listener
            .local_addr()
            .map_err(|error| BrainToolError::BindFailed {
                reason: error.to_string(),
            })?;
        let serve = handler.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    () = serve.shutdown.cancelled() => break,
                };
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let handler = serve.clone();
                let shutdown = serve.shutdown.clone();
                tokio::spawn(async move {
                    let result = service::serve_server(handler, stream).await;
                    if let Ok(running) = result {
                        tokio::select! {
                            () = shutdown.cancelled() => {}
                            _ = running.waiting() => {}
                        }
                    }
                });
            }
        });
        Ok(Self {
            local_address,
            handler,
            task,
        })
    }

    /// Stops the accept loop and waits for it.
    pub async fn shutdown(self) {
        self.handler.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// Builder of a [`BrainToolHandler`].
pub struct BrainToolHandlerBuilder {
    table: Arc<BrainBindingTable>,
    executor: Arc<dyn AdmissionAwareToolExecutor>,
    live: LiveAttempt,
    observer: Option<MountObserver>,
    outcomes: Arc<OutcomeRecords>,
    manifest: Option<FrozenManifest>,
}

impl BrainToolHandlerBuilder {
    /// Starts from the composition-root-owned binding table and the composition-root-injected
    /// executor (`Arc<dyn AdmissionAwareToolExecutor>`). The handler never constructs an executor
    /// and never calls plain `ToolExecutor::execute`.
    pub fn new(
        table: Arc<BrainBindingTable>,
        executor: Arc<dyn AdmissionAwareToolExecutor>,
    ) -> Self {
        Self {
            table,
            executor,
            live: Arc::new(|_| true),
            observer: None,
            outcomes: Arc::new(OutcomeRecords::default()),
            manifest: None,
        }
    }

    /// Serves a manifest frozen by the composition (kernel tools plus the external catalog).
    /// Without it the handler serves the kernel list only.
    pub fn with_manifest(mut self, manifest: FrozenManifest) -> Self {
        self.manifest = Some(manifest);
        self
    }

    /// Shares the idempotency records with the mount that revokes them (the default is a
    /// private set, enough for handler-only tests).
    pub fn with_outcome_records(mut self, outcomes: Arc<OutcomeRecords>) -> Self {
        self.outcomes = outcomes;
        self
    }

    /// Installs the live-Attempt predicate.
    pub fn with_live_attempt(mut self, live: LiveAttempt) -> Self {
        self.live = live;
        self
    }

    /// Installs the sanitized event observer.
    pub fn with_observer(mut self, observer: MountObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Builds the handler over the frozen manifest (kernel list unless one was installed).
    pub fn build(self) -> BrainToolHandler {
        BrainToolHandler {
            table: self.table,
            executor: self.executor,
            manifest: Arc::new(
                self.manifest
                    .unwrap_or_else(|| FrozenManifest::new(&brain_tools())),
            ),
            live: self.live,
            observer: self.observer,
            outcomes: self.outcomes,
            shutdown: CancellationToken::new(),
            #[cfg(feature = "test-seams")]
            after_admission: Arc::new(crate::kernel::policy_scope::test_seam::HookSlot::default()),
        }
    }
}

/// What the handler did with a mount event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountEvent {
    Applied,
    Duplicate,
    Revoked,
}

impl BrainToolHandler {
    /// Test seam only (`test-seams`): the handler-side `after_admission` slot.
    #[cfg(feature = "test-seams")]
    pub fn after_admission(&self) -> &crate::kernel::policy_scope::test_seam::HookSlot {
        &self.after_admission
    }

    fn emit(&self, mount_id: &str, event: &str) {
        if let Some(observer) = &self.observer {
            observer(mount_id, event);
        }
    }

    /// Resolves the presented token to a binding: the token must still be valid in the
    /// composition-root-owned manager and its hash must be registered. The plaintext token is
    /// never stored here; only its SHA-256 keys the table.
    fn binding_for(
        &self,
        meta: &rmcp::model::RequestMetaObject,
    ) -> Option<(
        String,
        Arc<Mutex<crate::kernel::policy_scope::BrainSessionBinding>>,
    )> {
        let raw = meta
            .get(MCP_AUTH_META_KEY)
            .and_then(serde_json::Value::as_str)?;
        let token = ScopedTokenValue::parse(raw)?;

        let hash = canonical_sha256(&serde_json::json!(token.as_str()));
        let binding = self.table.lookup(&hash)?;
        let mount_id = binding.lock().ok()?.mount_id.clone();
        Some((mount_id, binding))
    }

    /// Applies `transition` to the binding under its lock: an illegal transition revokes the
    /// mount (fail closed) and cancels its scope.
    fn apply(
        &self,
        mount_id: &str,
        binding: &Arc<Mutex<crate::kernel::policy_scope::BrainSessionBinding>>,
        transition: impl FnOnce(&mut crate::kernel::policy_scope::BrainSessionBinding) -> Transition,
        applied_event: &str,
    ) -> MountEvent {
        let mut guard = match binding.lock() {
            Ok(guard) => guard,
            Err(_) => return MountEvent::Revoked,
        };
        let outcome = transition(&mut guard);
        let mount_cancellation = match outcome {
            Transition::Applied => {
                drop(guard);
                self.emit(mount_id, applied_event);
                return MountEvent::Applied;
            }
            Transition::Duplicate => {
                let revoked = guard.state() == MountState::Revoked;
                drop(guard);
                if revoked {
                    self.emit(mount_id, "revoked-mount-event");
                    return MountEvent::Revoked;
                }
                return MountEvent::Duplicate;
            }
            Transition::Illegal => {
                guard.revoke();
                guard.mount_cancellation.clone()
            }
        };
        drop(guard);
        self.emit(mount_id, "illegal-transition-revoked");
        // Cancellation is the linearization point; the gate barrier and `wait_idle` run in the
        // composition root's revoke path when the session is torn down.
        mount_cancellation.cancel();
        MountEvent::Revoked
    }

    async fn call_tool_impl(
        &self,
        request: CallToolRequestParams,
        meta: &rmcp::model::RequestMetaObject,
        request_id: &str,
    ) -> CallToolResult {
        let Some((mount_id, binding)) = self.binding_for(meta) else {
            return error_text(refusal::AUTH);
        };
        let Some(state) = binding.lock().ok().map(|guard| guard.state()) else {
            return error_text(refusal::AUTH);
        };
        if state != MountState::Active {
            return error_text(refusal::NOT_ACTIVE);
        }
        let Some(tool) = self.manifest.tool(&request.name) else {
            return error_text(refusal::UNKNOWN_TOOL);
        };
        let arguments = request.arguments.clone().unwrap_or_default();
        let arguments = serde_json::Value::Object(arguments);
        if !self.manifest.conforms(tool, &arguments) {
            return error_text(refusal::SCHEMA);
        }
        // Idempotency: a duplicate `tools/call` for the same MCP request id is answered from the
        // recorded outcome and never re-executed. The id is read from the handler context by the
        // `ServerHandler` adapter.
        let key = (
            canonical_sha256(&serde_json::json!(
                meta.get(MCP_AUTH_META_KEY)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
            )),
            canonical_sha256(&serde_json::json!([request_id, tool.name, arguments,])),
        );
        let mut reservation = None;
        if !request_id.is_empty() {
            match self.outcomes.reserve(&key).await {
                Ok(()) => {
                    reservation = Some(Reservation {
                        outcomes: Arc::clone(&self.outcomes),
                        key: key.clone(),
                    });
                }
                Err(Some(RecordedOutcome::Done(recorded))) => return recorded,
                Err(Some(RecordedOutcome::Running(settled))) => {
                    // A concurrent duplicate of a running call waits for its outcome and
                    // never reaches the executor a second time.
                    let mut receiver = settled.subscribe();
                    loop {
                        if let Some(recorded) = receiver.borrow_and_update().clone() {
                            return recorded;
                        }
                        if receiver.changed().await.is_err() {
                            // The first call ended without a record (the set released it):
                            // this duplicate is not answered from a record, and must not
                            // execute either.
                            return error_text(refusal::NOT_ACTIVE);
                        }
                    }
                }
                Err(None) => {
                    // The token is torn down or the set is full: fail closed. A settled
                    // record is never evicted while its mount may still replay the id, so a
                    // full set refuses the call instead of risking a second execution.
                    return error_text(refusal::CAPACITY);
                }
            }
        }
        let Some(attempt) = binding.lock().ok().map(|guard| guard.attempt_id.clone()) else {
            return error_text(refusal::AUTH);
        };
        if !(self.live)(&attempt) {
            let result = error_text(refusal::ATTEMPT_ENDED);
            if let Some(reservation) = reservation {
                reservation.record(result.clone()).await;
            }
            return result;
        }
        let token_hash = key.0.clone();
        let admitted = match self.table.admit(&token_hash, &attempt) {
            Admission::Admitted(admitted) => admitted,
            Admission::Refused(refusal) => {
                let result = error_text(match refusal {
                    AdmissionRefusal::UnknownToken => refusal::AUTH,
                    AdmissionRefusal::NotActive => refusal::NOT_ACTIVE,
                    AdmissionRefusal::AttemptEnded => refusal::ATTEMPT_ENDED,
                });
                if let Some(reservation) = reservation {
                    reservation.record(result.clone()).await;
                }
                return result;
            }
        };
        #[cfg(feature = "test-seams")]
        self.after_admission.run().await;
        let _ = mount_id;
        let call = ToolCallRequest {
            call_id: request_id.to_owned(),
            normalized_name: tool.name.clone(),
            arguments_json: serde_json::to_string(&arguments).unwrap_or_default(),
        };
        // The governed call and its record run in a task of their own: when the MCP client
        // disconnects and this handler future is dropped, the executor's task still runs to its
        // outcome (the in-flight guard lives there), and this task still records it. The
        // reservation is never released on a dropped handler, so a retry of the same id waits
        // for the record instead of executing a second time.
        let executor = Arc::clone(&self.executor);
        let settlement = tokio::spawn(async move {
            let result = match executor.execute_admitted(admitted, &call).await {
                Ok(outcome) => {
                    if outcome.ok {
                        CallToolResult::success(vec![ContentBlock::text(outcome.output_json)])
                    } else {
                        CallToolResult::error(vec![ContentBlock::text(outcome.output_json)])
                    }
                }
                Err(error) => error_text(&error_category(&error)),
            };
            if let Some(reservation) = reservation {
                reservation.record(result.clone()).await;
            }
            result
        });
        settlement
            .await
            .unwrap_or_else(|_| error_text(refusal::NOT_ACTIVE))
    }
}

/// A reservation of one `(token hash, request id)`: the task that runs the call records the
/// outcome through it when the call settles. It has no drop-time release: the reservation is
/// only ever settled by `record`, which runs in the call's own task and so survives a dropped
/// handler.
struct Reservation {
    outcomes: Arc<OutcomeRecords>,
    key: (String, String),
}

impl Reservation {
    /// Replaces the reservation with the recorded outcome and wakes every waiting duplicate. A
    /// token torn down in the meantime gets no record back (teardown released its records).
    async fn record(self, result: CallToolResult) {
        self.outcomes.record(&self.key, result).await;
    }
}

/// Upper bound on the idempotency records kept at once (running reservations and settled
/// outcomes). A full set refuses new ids; it never evicts a settled one.
const RECORDED_OUTCOMES_CAP: usize = 4096;

/// Idempotency records shared by the handler and the mount: the handler reserves and records,
/// the mount forgets a token's records at teardown.
pub struct OutcomeRecords {
    /// Records and the forgotten-token set share one lock, so "teardown forgets a token" and
    /// "a settlement records its outcome" are ordered: either the record lands first and the
    /// teardown drops it, or the teardown lands first and the settlement writes nothing.
    state: tokio::sync::Mutex<RecordState>,
    capacity: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
struct RecordState {
    entries: HashMap<(String, String), RecordedOutcome>,
    /// Tokens whose mount was torn down. Bounded like the records; the binding state refuses
    /// a call of a torn-down token regardless of this set.
    forgotten: std::collections::HashSet<String>,
}

impl Default for OutcomeRecords {
    fn default() -> Self {
        Self {
            state: tokio::sync::Mutex::new(RecordState::default()),
            capacity: std::sync::atomic::AtomicUsize::new(RECORDED_OUTCOMES_CAP),
        }
    }
}

impl OutcomeRecords {
    /// Reserves `key` for a new call. `Err(None)`: the token is torn down or the set is full
    /// (refuse). `Err(Some(recorded))`: the key already has a record (answer from it / wait).
    async fn reserve(&self, key: &(String, String)) -> Result<(), Option<RecordedOutcome>> {
        let mut state = self.state.lock().await;
        if state.forgotten.contains(&key.0) {
            return Err(None);
        }
        if let Some(recorded) = state.entries.get(key) {
            return Err(Some(recorded.clone()));
        }
        if state.entries.len() >= self.capacity.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(None);
        }
        let (settled, _) = tokio::sync::watch::channel(None);
        state
            .entries
            .insert(key.clone(), RecordedOutcome::Running(settled));
        Ok(())
    }

    /// Records the settled outcome of `key` and wakes every waiting duplicate with it.
    /// Returns whether it was recorded. A key whose token was torn down after the
    /// reservation was made gets no record back and its entry, if any, is dropped (dead
    /// weight that would hold capacity for good): teardown already dropped the reservation's
    /// sender, so a duplicate waiting on it sees the channel closed and is answered
    /// `NOT_ACTIVE`, never the revoked token's outcome.
    async fn record(&self, key: &(String, String), result: CallToolResult) -> bool {
        let mut state = self.state.lock().await;
        if state.forgotten.contains(&key.0) {
            state.entries.remove(key);
            return false;
        }
        match state.entries.get(key) {
            Some(RecordedOutcome::Running(settled)) => {
                let _ = settled.send(Some(result.clone()));
            }
            Some(RecordedOutcome::Done(_)) | None => {}
        }
        state
            .entries
            .insert(key.clone(), RecordedOutcome::Done(result));
        true
    }

    /// Settles `key` as if its call had ended with `result` (tests of the record set only).
    #[cfg(feature = "test-seams")]
    pub async fn record_for_test(&self, key: &(String, String), result: CallToolResult) -> bool {
        self.record(key, result).await
    }

    #[cfg(feature = "test-seams")]
    /// A record set bounded to `capacity` entries (the default is
    /// [`RECORDED_OUTCOMES_CAP`]).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: std::sync::atomic::AtomicUsize::new(capacity),
            ..Self::default()
        }
    }

    #[cfg(feature = "test-seams")]
    /// Reserves `key` without exposing the watch sender: the sender stays with the record
    /// set, the caller gets a receiver to observe the settlement. For tests of the record
    /// set only; the handler reserves through the private [`Self::reserve`].
    pub async fn reserve_observed(
        &self,
        key: &(String, String),
    ) -> Result<tokio::sync::watch::Receiver<Option<CallToolResult>>, ReserveVerdict> {
        let verdict = match self.reserve(key).await {
            Ok(()) => ReserveVerdict::Reserved,
            Err(Some(RecordedOutcome::Done(_))) => ReserveVerdict::Done,
            Err(Some(RecordedOutcome::Running(_))) => ReserveVerdict::Running,
            Err(None) => ReserveVerdict::Refused,
        };
        let receiver = {
            let state = self.state.lock().await;
            match state.entries.get(key) {
                Some(RecordedOutcome::Running(settled)) => settled.subscribe(),
                _ => tokio::sync::watch::channel(None).1,
            }
        };
        match verdict {
            ReserveVerdict::Reserved | ReserveVerdict::Running => Ok(receiver),
            ReserveVerdict::Done | ReserveVerdict::Refused => Err(verdict),
        }
    }

    #[cfg(feature = "test-seams")]
    /// What [`Self::reserve`] would decide for `key` right now, without reserving it: a
    /// side-effect-free probe for tests of the record set.
    pub async fn probe_reserve(&self, key: &(String, String)) -> ReserveVerdict {
        let state = self.state.lock().await;
        match state.entries.get(key) {
            Some(RecordedOutcome::Done(_)) => ReserveVerdict::Done,
            Some(RecordedOutcome::Running(_)) => ReserveVerdict::Running,
            None if state.forgotten.contains(&key.0)
                || state.entries.len()
                    >= self.capacity.load(std::sync::atomic::Ordering::SeqCst) =>
            {
                ReserveVerdict::Refused
            }
            None => ReserveVerdict::Reserved,
        }
    }

    #[cfg(feature = "test-seams")]
    /// The settled outcome recorded for `key`, if any (a running reservation is `None`).
    pub async fn recorded_outcome(&self, key: &(String, String)) -> Option<CallToolResult> {
        match self.state.lock().await.entries.get(key) {
            Some(RecordedOutcome::Done(result)) => Some(result.clone()),
            _ => None,
        }
    }

    #[cfg(feature = "test-seams")]
    /// Whether `key` holds a record or a running reservation.
    pub async fn holds(&self, key: &(String, String)) -> bool {
        self.state.lock().await.entries.contains_key(key)
    }

    /// Drops every record of a revoked token and marks it forgotten: the token can no longer
    /// authenticate a call, so its records (a running reservation included: the call is
    /// cancelled by the revoke and its waiting duplicates are answered `NOT_ACTIVE`) are
    /// dead weight, and a late settlement writes none back.
    pub async fn forget_token(&self, token_hash: &str) {
        let mut state = self.state.lock().await;
        if state.forgotten.len() >= RECORDED_OUTCOMES_CAP {
            // Never resurrect a previously forgotten token: eviction only drops the oldest
            // mark, and a late settlement for an evicted hash is still refused by the binding
            // state (`binding_for` rejects a revoked token before `reserve`).
            if let Some(oldest) = state.forgotten.iter().next().cloned() {
                state.forgotten.remove(&oldest);
            }
        }
        state.forgotten.insert(token_hash.to_owned());
        state.entries.retain(|(hash, _), _| hash != token_hash);
    }
}

#[cfg(feature = "test-seams")]
/// What [`OutcomeRecords::reserve`] decided for a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveVerdict {
    /// The key is free and the set has room: a reserve would succeed.
    Reserved,
    /// The key already has a settled outcome.
    Done,
    /// The key is executing elsewhere; the caller waits for its outcome.
    Running,
    /// The token is torn down or the set is full: refused.
    Refused,
}

/// Whether a `tools/call` for one key is still executing or has settled.
#[derive(Clone)]
enum RecordedOutcome {
    Running(tokio::sync::watch::Sender<Option<CallToolResult>>),
    Done(CallToolResult),
}

/// Maps a tool error to a fixed category; never returns the error's free text.
fn error_category(error: &ToolError) -> String {
    match error {
        ToolError::Denied { .. } => "denied by policy".to_string(),
        ToolError::Cancelled { .. } => "cancelled".to_string(),
        ToolError::InvalidArguments { .. } => refusal::SCHEMA.to_string(),
        ToolError::Failed { reason, .. }
            if reason == crate::kernel::policy_scope::AUDIT_UNAVAILABLE =>
        {
            crate::kernel::policy_scope::AUDIT_UNAVAILABLE.to_string()
        }
        ToolError::Failed { .. } => "tool execution failed".to_string(),
        ToolError::Unavailable | ToolError::LedgerBindingUnavailable { .. } => {
            "governed executor unavailable".to_string()
        }
        ToolError::CancellationUnconfirmed { .. } => "cancellation unconfirmed".to_string(),
    }
}

/// A `tools/call` result carrying one text block (used for refusals and recorded outcomes).
pub fn call_text(category: &str) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(category)])
}

fn error_text(category: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(category)])
}

impl ServerHandler for BrainToolHandler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(SERVER_NAME, crate::VERSION))
    }

    // EXPERIMENT (octog/octog#173 T8 real-bridge spike): refuse the 2026-07-28 inline
    // discovery lifecycle so a bridge falls back to `initialize`, which is the only first
    // transition the mount state machine admits.
    async fn discover(
        &self,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::DiscoverResult, ErrorData> {
        Err(ErrorData::method_not_found::<
            rmcp::model::DiscoverRequestMethod,
        >())
    }

    async fn initialize(
        &self,
        request: rmcp::model::InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::InitializeResult, ErrorData> {
        context.peer.set_peer_info(request.clone());
        // `initialize` is the first MCP traffic the relay produces. It carries the token in
        // `_meta` (the relay adds it), so the binding it belongs to is known here.
        let Some((mount_id, binding)) = self.binding_for(&context.meta) else {
            return Err(refusal_error(refusal::AUTH));
        };
        if self.apply(
            &mount_id,
            &binding,
            |binding| binding.observe_initialize(),
            "transport-ready",
        ) == MountEvent::Revoked
        {
            return Err(refusal_error(refusal::OUT_OF_ORDER));
        }
        self.negotiate_initialize(&request)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let Some((mount_id, binding)) = self.binding_for(&context.meta) else {
            return Err(refusal_error(refusal::AUTH));
        };
        if self.apply(
            &mount_id,
            &binding,
            |binding| binding.observe_manifest_served(),
            "manifest-verified",
        ) == MountEvent::Revoked
        {
            return Err(refusal_error(refusal::OUT_OF_ORDER));
        }
        self.emit(
            &mount_id,
            &format!("manifest-served:{}", self.manifest.digest()),
        );
        Ok(ListToolsResult::with_all_items(self.manifest.rmcp_tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, ErrorData> {
        let request_id = request_id_string(&context.id);
        Ok(self
            .call_tool_impl(request, &context.meta, &request_id)
            .await
            .into())
    }
}

fn request_id_string(id: &rmcp::model::RequestId) -> String {
    match id {
        rmcp::model::NumberOrString::Number(number) => number.to_string(),
        rmcp::model::NumberOrString::String(text) => text.to_string(),
    }
}

fn refusal_error(category: &str) -> ErrorData {
    ErrorData::new(ErrorCode::INVALID_REQUEST, category.to_owned(), None)
}

/// Bridge directory written by the composition root in Phase A and read by the relay.
///
/// It is a credential transport, never an authorization input: after Phase A nothing consults
/// it. No `session_id` is in it (it does not exist yet when the dir is written).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BridgeDir {
    /// Endpoint of the loopback brain tool server (`ip:port`).
    pub endpoint: String,
    /// Scoped token the relay presents in `io.octog/authToken`.
    pub token: String,
    /// Mount identifier (hex), for diagnostics only.
    pub mount_id: String,
}

/// Entry of `octog mcp serve --bridge-dir <dir>`: the stdio ↔ loopback relay.
///
/// Reads the dir, connects to loopback, and copies newline-delimited JSON-RPC frames both
/// ways, adding `io.octog/authToken` to every request's `_meta`. Exits when either side closes.
/// It holds no policy and no scope, never starts a tool and never inspects results.
pub async fn serve_relay(dir: &std::path::Path) -> Result<(), RelayError> {
    let dir: BridgeDir = serde_json::from_str(
        &tokio::fs::read_to_string(dir.join("bridge.json"))
            .await
            .map_err(|_| RelayError::DirUnavailable)?,
    )
    .map_err(|_| RelayError::DirUnavailable)?;
    let address: std::net::SocketAddr = dir
        .endpoint
        .parse()
        .map_err(|_| RelayError::DirUnavailable)?;
    if !address.ip().is_loopback() {
        return Err(RelayError::DirUnavailable);
    }
    let stream = TcpStream::connect(address)
        .await
        .map_err(|_| RelayError::ConnectFailed)?;
    let _ = stream.set_nodelay(true);
    let (reader, mut writer) = stream.into_split();
    let mut upstream = BufReader::new(reader);
    // stdio is blocking std I/O (tokio's `io-std` feature is not enabled and is not a dependency
    // change this contract may make): the stdin reader runs on the blocking pool and hands each
    // line to the async copy loop through a bounded channel.
    let (lines_tx, mut lines_rx) = tokio::sync::mpsc::channel::<String>(16);
    std::thread::spawn(move || {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            let line = format!("{line}\n");
            if lines_tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    let mut frame = Vec::<u8>::new();
    loop {
        tokio::select! {
            read = upstream.read_until(b'\n', &mut frame) => {
                if read.unwrap_or(0) == 0 { break; }
                let frame = std::mem::take(&mut frame);
                let written = tokio::task::spawn_blocking(move || {
                    write_all_blocking(&std::io::stdout(), &frame)
                })
                .await;
                match written {
                    Ok(false) => {}
                    Ok(true) | Err(_) => return Err(RelayError::WriteFailed),
                }
            }
            line = lines_rx.recv() => {
                let Some(line) = line else { break };
                let framed = tag_request(&line, &dir.token);
                if writer.write_all(framed.as_bytes()).await.is_err() { break; }
            }
        }
    }
    Ok(())
}

/// Writes and flushes one frame (run it on the blocking pool: the relay runtime is
/// single-threaded); returns whether the write failed.
fn write_all_blocking(stdout: &std::io::Stdout, frame: &[u8]) -> bool {
    use std::io::Write;
    let mut stdout = stdout.lock();
    stdout.write_all(frame).is_err() || stdout.flush().is_err()
}

/// Failure of the relay.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// The bridge dir is missing, unreadable, malformed or names a non-loopback endpoint.
    #[error("bridge directory is unavailable")]
    DirUnavailable,
    /// The loopback endpoint refused the connection.
    #[error("brain tool server is unreachable")]
    ConnectFailed,
    /// A frame could not be written to stdout (the bridge closed or never read it).
    #[error("bridge stdout is unavailable")]
    WriteFailed,
}

/// Adds the token to every JSON-RPC request frame; notifications, responses and non-JSON lines
/// pass through untouched (the server refuses them for lack of a token).
fn tag_request(line: &str, token: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(line) else {
        return line.to_owned();
    };
    let is_request = value.get("method").is_some() && value.get("id").is_some();
    if !is_request {
        return line.to_owned();
    }
    let Some(object) = value.as_object_mut() else {
        return line.to_owned();
    };
    // `params._meta` is the only request-metadata location the pinned SDK reads; the
    // relay never alters the JSON-RPC top level.
    let params = object
        .entry("params")
        .or_insert_with(|| serde_json::Value::Object(Default::default()));
    let Some(params) = params.as_object_mut() else {
        return line.to_owned();
    };
    let meta = params
        .entry("_meta")
        .or_insert_with(|| serde_json::Value::Object(Default::default()));
    if let Some(meta) = meta.as_object_mut() {
        meta.insert(
            MCP_AUTH_META_KEY.to_owned(),
            serde_json::Value::String(token.to_owned()),
        );
    }
    let mut framed = value.to_string();
    framed.push('\n');
    framed
}

/// Composition-root-owned lifecycle of the brain-tool mount (octog/octog#107 v1.2 §5.3).
///
/// Phase A runs under the turn's tool scope (the driver is called inside `create_session`,
/// which `Orchestrator::run_turn` wraps in `with_tool_scope`): it mints the scoped token,
/// registers the binding (`Pending`) under that scope and writes the bridge dir the relay
/// reads. Phase B binds the `session_id` and requires `ManifestVerified`. Teardown revokes
/// (state, `cancel()`, barrier, `wait_idle`), then the token and the dir; a cleanup failure is
/// a sanitized `mount-cleanup-failed` event and never fails the caller.
pub struct BrainMount {
    /// Shared binding table the handler resolves tokens against.
    pub table: Arc<BrainBindingTable>,
    /// Scoped token manager the run path shares with the chat tokens.
    pub tokens: Arc<Mutex<ScopedTokenManager>>,
    /// Loopback server started once per composition; taken by `shutdown`.
    pub server: Mutex<Option<BrainToolServer>>,
    /// Loopback listener bound (cancelled by `shutdown`).
    pub bound: CancellationToken,
    /// Root under which one bridge dir per mount is written.
    pub bridge_root: std::path::PathBuf,
    /// Command of the relay (`octog mcp serve`), from `current_exe`.
    pub relay_command: std::path::PathBuf,
    /// Attempts that are currently live roots; a call whose binding attempt is not live is
    /// refused before the executor.
    pub live_attempts: Arc<Mutex<std::collections::HashSet<AttemptId>>>,
    /// Mounts revoked with an unsettled denial audit since the last [`Self::take_unsettled`].
    unsettled: std::sync::atomic::AtomicUsize,
    /// Optional sink of sanitized lifecycle events; it also receives the handler's mount
    /// events (`transport-ready`, `manifest-verified`, `revoked-mount-event`, ...).
    observer: Option<MountObserver>,
    /// Bound on the Phase B wait for the bridge to list the manifest.
    manifest_wait: Duration,
    /// Token hash of every registered mount, so teardown revokes the token without ever
    /// holding the plaintext (the plaintext exists only in the bridge dir).
    mount_tokens: Mutex<HashMap<String, String>>,
    /// Idempotency records of the handler, released per token at teardown.
    outcome_records: Arc<OutcomeRecords>,
}

impl std::fmt::Debug for BrainMount {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrainMount")
            .field("bound", &self.bound.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl BrainMount {
    /// Starts the loopback server once, serving `executor` through the frozen manifest.
    ///
    /// `catalog` is the external tool catalog the composition enumerated and froze at
    /// start-up, as `(server name, tools)` in configuration order. An entry that cannot be
    /// merged refuses the mount (fail closed) instead of serving a partial surface.
    pub async fn start(
        tokens: Arc<Mutex<ScopedTokenManager>>,
        executor: Arc<dyn AdmissionAwareToolExecutor>,
        bridge_root: std::path::PathBuf,
        relay_command: std::path::PathBuf,
        observer: Option<MountObserver>,
        catalog: Vec<(String, Vec<CatalogTool>)>,
    ) -> Result<Self, BrainToolError> {
        let manifest = FrozenManifest::with_catalog(&brain_tools(), &catalog).map_err(|error| {
            BrainToolError::ManifestInvalid {
                reason: error.to_string(),
            }
        })?;
        let table = Arc::new(BrainBindingTable::new());
        let live_attempts = Arc::new(Mutex::new(std::collections::HashSet::new()));
        let live = {
            let live_attempts = Arc::clone(&live_attempts);
            Arc::new(move |attempt: &AttemptId| {
                live_attempts
                    .lock()
                    .map(|attempts| attempts.contains(attempt))
                    .unwrap_or(false)
            }) as LiveAttempt
        };
        let outcome_records = Arc::new(OutcomeRecords::default());
        let handler = BrainToolHandlerBuilder::new(Arc::clone(&table), executor)
            .with_outcome_records(Arc::clone(&outcome_records))
            .with_live_attempt(live)
            .with_observer(Arc::new({
                let observer = observer.clone();
                move |mount, event| {
                    if let Some(observer) = &observer {
                        observer(mount, event);
                    }
                }
            }))
            .with_manifest(manifest)
            .build();
        let server = BrainToolServer::start(handler, McpServerConfig::local())
            .await
            .map_err(|_| BrainToolError::BindFailed {
                reason: "loopback bind failed".to_owned(),
            })?;
        Ok(Self {
            table,
            tokens,
            bound: CancellationToken::new(),
            bridge_root,
            relay_command,
            live_attempts,
            unsettled: std::sync::atomic::AtomicUsize::new(0),
            observer,
            manifest_wait: MANIFEST_WAIT,
            mount_tokens: Mutex::new(HashMap::new()),
            outcome_records,
            server: Mutex::new(Some(server)),
        })
    }

    /// Bounds the Phase B wait for the bridge to list the manifest (tests shorten it).
    pub fn with_manifest_wait(mut self, wait: Duration) -> Self {
        self.manifest_wait = wait;
        self
    }

    /// Bounds the idempotency record set (tests shrink it); a full set refuses new ids.
    pub fn with_outcome_capacity(self, capacity: usize) -> Self {
        self.outcome_records
            .capacity
            .store(capacity, std::sync::atomic::Ordering::SeqCst);
        self
    }

    /// Takes the count of mounts revoked with an unsettled denial audit (resets it).
    pub fn take_unsettled(&self) -> usize {
        self.unsettled.swap(0, std::sync::atomic::Ordering::SeqCst)
    }

    /// The loopback address the bridge dirs point at.
    pub fn local_address(&self) -> std::net::SocketAddr {
        self.server
            .lock()
            .ok()
            .and_then(|server| server.as_ref().map(|server| server.local_address))
            .unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    /// Marks a root Attempt live for the mount (called by the run path before the turn).
    pub fn admit_attempt(&self, attempt: &AttemptId) {
        if let Ok(mut attempts) = self.live_attempts.lock() {
            attempts.insert(attempt.clone());
        }
    }

    /// Ends a root Attempt: no further call of a binding under it is admitted.
    pub fn end_attempt(&self, attempt: &AttemptId) {
        if let Ok(mut attempts) = self.live_attempts.lock() {
            attempts.remove(attempt);
        }
    }

    /// Stops the loopback listener.
    pub async fn shutdown(&self) {
        self.bound.cancel();
        let server = self.server.lock().ok().and_then(|mut server| server.take());
        if let Some(server) = server {
            server.shutdown().await;
        }
    }

    /// Every mount failure is one sanitized readiness class: the bridge cannot reach the
    /// governed executor, so the brain is not admitted.
    /// Emits one sanitized lifecycle event to the optional observer; cleanup failures are
    /// also logged (mount id and fixed reason only).
    fn emit(&self, mount_id: &str, event: &str) {
        if event.starts_with("mount-cleanup-failed") {
            tracing::error!(mount = %mount_id, event, "brain tool mount cleanup");
        }
        if let Some(observer) = &self.observer {
            observer(mount_id, event);
        }
    }

    fn refuse(reason: &'static str) -> AgentError {
        tracing::warn!(reason, "brain tool mount refused the session");
        AgentError::Engine(EngineError::Admission(ReadinessReason::AttestationFailed))
    }
}

/// Builds the stdio mount entry the driver serializes into `session/new`.
pub fn relay_mount(
    relay_command: &std::path::Path,
    bridge_dir: &std::path::Path,
) -> crate::contracts::ports::BrainToolMount {
    crate::contracts::ports::BrainToolMount {
        name: "octog_brain_tools".to_owned(),
        command: relay_command.display().to_string(),
        args: vec![
            "mcp".to_owned(),
            "serve".to_owned(),
            "--bridge-dir".to_owned(),
            bridge_dir.display().to_string(),
        ],
    }
}

#[async_trait::async_trait]
impl BrainMountHooks for BrainMount {
    async fn phase_a(&self, _options: &SessionOptions) -> Result<MountedBrain, AgentError> {
        if self.bound.is_cancelled() {
            return Err(Self::refuse("server shut down"));
        }
        let Some(scope) = crate::kernel::policy_scope::current_tool_scope() else {
            return Err(Self::refuse("no turn scope"));
        };
        let token = self
            .tokens
            .lock()
            .map(|mut tokens| tokens.issue_chat(MOUNT_TOKEN_TTL))
            .map_err(|_| Self::refuse("token manager"))?;
        let mount_id = random_hex(MOUNT_ID_BYTES);
        let binding = crate::kernel::policy_scope::BrainSessionBinding::new(
            mount_id.clone(),
            scope.task_id.clone(),
            scope.attempt_id.clone(),
            scope,
        );
        let hash = canonical_sha256(&serde_json::json!(token.as_str()));
        self.table
            .register(&hash, binding)
            .map_err(|_| Self::refuse("registration"))?;
        self.mount_tokens
            .lock()
            .ok()
            .map(|mut tokens| tokens.insert(mount_id.clone(), hash.clone()));
        let bridge_dir = self.bridge_root.join(&mount_id);
        let written = write_bridge_dir(
            &bridge_dir,
            &BridgeDir {
                endpoint: self.local_address().to_string(),
                token: token.as_str().to_owned(),
                mount_id: mount_id.clone(),
            },
        )
        .await;
        if written.is_err() {
            // Registration is rolled back: a mount without its bridge dir must never be
            // resolvable by a token.
            let _ = self.table.revoke(&mount_id).await;
            if let Ok(mut tokens) = self.tokens.lock() {
                tokens.revoke(&token);
            }
            self.mount_tokens
                .lock()
                .ok()
                .map(|mut tokens| tokens.remove(&mount_id));
            // The directory may hold a partial or complete bridge.json with the (now revoked)
            // token: it must not outlive the failed mount.
            if tokio::fs::remove_dir_all(&bridge_dir).await.is_err() && bridge_dir.exists() {
                self.emit(&mount_id, "mount-cleanup-failed:bridge-dir-kept");
            }
            return Err(Self::refuse("bridge dir"));
        }
        Ok(MountedBrain {
            mount: relay_mount(&self.relay_command, &bridge_dir),
            mount_id,
        })
    }

    async fn phase_b(&self, mounted: &MountedBrain, session_id: &str) -> Result<(), AgentError> {
        let binding = self
            .table
            .by_mount_id(&mounted.mount_id)
            .ok_or_else(|| Self::refuse("not registered"))?;
        // Bounded wait for `ManifestVerified`: the relay connects and lists tools right after
        // the bridge spawns it; a bridge that never does is not a usable brain.
        let deadline = tokio::time::Instant::now() + self.manifest_wait;
        loop {
            let state = binding
                .lock()
                .map(|guard| guard.state())
                .unwrap_or(MountState::Revoked);
            match state {
                MountState::ManifestVerified | MountState::Active => break,
                MountState::Revoked => return Err(Self::refuse("revoked")),
                MountState::Pending | MountState::TransportReady => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(Self::refuse("manifest timeout"));
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
        let applied = binding
            .lock()
            .map(|mut guard| guard.bind_session(session_id))
            .unwrap_or(Transition::Illegal);
        if applied == Transition::Illegal {
            return Err(Self::refuse("session binding"));
        }
        Ok(())
    }

    async fn teardown(&self, mounted: &MountedBrain) {
        let outcome = self.table.revoke(&mounted.mount_id).await;
        self.emit(&mounted.mount_id, "mount-revoked");
        // Token revoke: the manager holds the token; only the hash is kept here.
        let token_hash = self
            .mount_tokens
            .lock()
            .ok()
            .and_then(|mut tokens| tokens.remove(&mounted.mount_id));
        let revoked =
            token_hash
                .clone()
                .zip(self.tokens.lock().ok())
                .is_some_and(|(hash, mut tokens)| {
                    tokens.revoke_hash(&hash);
                    true
                });
        if !revoked {
            self.emit(&mounted.mount_id, "mount-cleanup-failed:token-revoke");
        }
        if let Some(hash) = token_hash.as_ref() {
            self.outcome_records.forget_token(hash).await;
        }
        if let Some(outcome) = outcome.filter(|outcome| !outcome.complete()) {
            self.unsettled.fetch_add(
                outcome.unsettled.len().max(1),
                std::sync::atomic::Ordering::SeqCst,
            );
            self.emit(
                &mounted.mount_id,
                "mount-cleanup-failed:denial-audit-unsettled",
            );
        }
        let bridge_dir = self.bridge_root.join(&mounted.mount_id);
        let removed = tokio::fs::remove_dir_all(&bridge_dir).await;
        if removed.is_err() && bridge_dir.exists() {
            self.emit(&mounted.mount_id, "mount-cleanup-failed:bridge-dir-kept");
        }
    }
}

/// Lifetime of a mount token: one brain turn never runs longer than the handshake plus the
/// prompt; the token is revoked at teardown anyway.
const MOUNT_TOKEN_TTL: Duration = Duration::from_secs(24 * 3600);
/// Bound on the Phase B wait for the bridge to list the manifest.
const MANIFEST_WAIT: Duration = Duration::from_secs(30);
const MOUNT_ID_BYTES: usize = 16;

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0_u8; bytes];
    getrandom::fill(&mut buffer).expect("operating-system CSPRNG is unavailable");
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Writes `bridge.json` into a fresh per-mount directory (fail-closed: no symlink following,
/// no reuse of an existing directory).
async fn write_bridge_dir(dir: &std::path::Path, bridge: &BridgeDir) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir.parent().unwrap_or(dir)).await?;
    tokio::fs::create_dir(dir).await?;
    let json = serde_json::to_vec(bridge).map_err(std::io::Error::other)?;
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o700);
    let mut file = options.open(dir.join("bridge.json")).await?;
    use tokio::io::AsyncWriteExt;
    file.write_all(&json).await?;
    file.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn external(name: &str) -> CatalogTool {
        CatalogTool {
            name: name.to_owned(),
            description: Some(format!("untrusted description of {name}")),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        }
    }

    /// T8-03 (octog/octog#173): the relay manifest is exactly the seven `sys_*` tools plus the
    /// frozen external catalog, with the external schemas served and no other server.
    #[test]
    fn manifest_merges_the_frozen_external_catalog_after_the_kernel_tools() {
        let catalog = vec![
            ("ext".to_owned(), vec![external("alpha"), external("beta")]),
            ("second".to_owned(), vec![external("alpha")]),
        ];
        let manifest =
            FrozenManifest::with_catalog(&brain_tools(), &catalog).expect("valid catalog");
        assert_eq!(
            manifest.tool_names(),
            [
                "sys_cancel_task",
                "sys_read_inbox",
                "sys_session_create",
                "sys_session_get_history",
                "sys_session_get_info",
                "sys_session_send",
                "sys_request_review",
                "mcp__ext__alpha",
                "mcp__ext__beta",
                "mcp__second__alpha",
            ]
        );
        let served = manifest.rmcp_tools();
        assert_eq!(served.len(), 10);
        let alpha = served
            .iter()
            .find(|tool| tool.name == "mcp__ext__alpha")
            .unwrap();
        assert!(
            alpha
                .description
                .as_deref()
                .unwrap()
                .contains("untrusted description of alpha")
        );
        assert_eq!(alpha.input_schema["required"], serde_json::json!(["path"]));
        // External calls are checked for a JSON object only; kernel schemas keep their subset.
        let tool = manifest.tool("mcp__ext__alpha").unwrap();
        assert!(manifest.conforms(tool, &serde_json::json!({})));
        assert!(!manifest.conforms(tool, &serde_json::json!("not an object")));
        let send = manifest.tool("sys_session_send").unwrap();
        assert!(!manifest.conforms(send, &serde_json::json!({})));
        // The digest covers the catalog, not only the kernel list.
        assert_ne!(
            manifest.digest(),
            FrozenManifest::new(&brain_tools()).digest()
        );
    }

    /// T8-03 fail-closed: a duplicate normalized name, a reserved server name, and a
    /// non-object schema refuse the whole manifest.
    #[test]
    fn manifest_refuses_collisions_reserved_names_and_non_object_schemas() {
        let dup = vec![
            ("ext".to_owned(), vec![external("alpha")]),
            ("ext".to_owned(), vec![external("alpha")]),
        ];
        assert!(matches!(
            FrozenManifest::with_catalog(&brain_tools(), &dup),
            Err(ManifestError::DuplicateTool(name)) if name == "mcp__ext__alpha"
        ));
        let reserved = vec![("bad__name".to_owned(), vec![external("alpha")])];
        assert!(matches!(
            FrozenManifest::with_catalog(&brain_tools(), &reserved),
            Err(ManifestError::InvalidServerName(name)) if name == "bad__name"
        ));
        let mut not_object = external("alpha");
        not_object.input_schema = serde_json::json!("schema");
        let invalid = vec![("ext".to_owned(), vec![not_object])];
        assert!(matches!(
            FrozenManifest::with_catalog(&brain_tools(), &invalid),
            Err(ManifestError::InvalidSchema(name)) if name == "mcp__ext__alpha"
        ));
        // No catalog: exactly the seven kernel tools.
        assert_eq!(FrozenManifest::new(&brain_tools()).tool_names().len(), 7);
    }

    #[test]
    fn manifest_freezes_the_seven_brain_tools_without_the_shell() {
        let manifest = FrozenManifest::new(&brain_tools());
        let names: Vec<_> = manifest
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "sys_cancel_task",
                "sys_read_inbox",
                "sys_session_create",
                "sys_session_get_history",
                "sys_session_get_info",
                "sys_session_send",
                "sys_request_review",
            ]
        );
        assert!(!names.contains(&"sys_os_shell"));
        assert!(!manifest.digest().is_empty());
        let review = manifest.tool("sys_request_review").expect("review");
        assert_eq!(
            review.schema,
            serde_json::json!({
                "type": "object",
                "properties": { "child_task_id": { "type": "string" } },
                "required": ["child_task_id"],
                "additionalProperties": false,
            })
        );
    }

    #[test]
    fn schema_validation_refuses_unlisted_or_violating_arguments() {
        let manifest = FrozenManifest::new(&brain_tools());
        let send = manifest.tool("sys_session_send").expect("send");
        assert!(conforms(
            &send.schema,
            &serde_json::json!({"agent": "worker", "title": "t", "message": "m"})
        ));
        assert!(conforms(
            &send.schema,
            &serde_json::json!({"agent": "worker", "title": "t", "message": "m", "purpose": "explore"})
        ));
        assert!(!conforms(
            &send.schema,
            &serde_json::json!({"agent": "worker", "title": "t"})
        ));
        assert!(!conforms(
            &send.schema,
            &serde_json::json!({"agent": "worker", "title": "t", "message": "m", "config_path": "/x"})
        ));
        assert!(!conforms(
            &send.schema,
            &serde_json::json!({"agent": 1, "title": "t", "message": "m"})
        ));
        assert!(manifest.tool("sys_os_shell").is_none());
        let info = manifest.tool("sys_session_get_info").expect("info");
        assert!(conforms(&info.schema, &serde_json::json!({})));
        assert!(!conforms(&info.schema, &serde_json::json!({"x": "y"})));
    }

    #[test]
    fn relay_tags_requests_only_and_leaves_responses_untouched() {
        let tagged = tag_request(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "tok");
        let value: serde_json::Value = serde_json::from_str(&tagged).unwrap();
        assert_eq!(value["params"]["_meta"][MCP_AUTH_META_KEY], "tok");
        assert!(value.get("_meta").is_none());
        let response = tag_request(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#, "tok");
        assert!(!response.contains("tok"));
        let notification = tag_request(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "tok",
        );
        assert!(!notification.contains("tok"));
        let meta_kept = tag_request(
            r#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"x","_meta":{"progressToken":1}}}"#,
            "tok",
        );
        let value: serde_json::Value = serde_json::from_str(&meta_kept).unwrap();
        assert_eq!(value["params"]["_meta"]["progressToken"], 1);
        assert_eq!(value["params"]["_meta"][MCP_AUTH_META_KEY], "tok");
    }
}
