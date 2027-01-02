// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! MCP stdio proxy used as the upstream of the ledger-bound tool executor.
//!
//! The proxy is the only place that starts an MCP server process and sends `tools/call` to it.
//! It speaks the official RMCP client over a child process whose environment is cleared and
//! rebuilt from an explicit allowlist. Cancellation turns into a `notifications/cancelled`
//! request; the abort is reported as confirmed only when the server terminates the request
//! (a response or transport close observed within the confirmation window). Otherwise the proxy
//! returns [`ToolError::CancellationUnconfirmed`] so the ledger-bound executor leaves the
//! operation `Executing` for restart reconciliation.

use std::collections::BTreeMap;
use std::future::Future;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CancelledNotificationParam, ClientConfig,
    ClientRequest, JsonRpcMessage, ServerResult,
};
use rmcp::serve_client;
use rmcp::service::{
    PeerRequestOptions, RoleClient, RunningService, RxJsonRpcMessage, TxJsonRpcMessage,
};
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::contracts::errors::ToolError;
use crate::contracts::ports::{ToolCallOutcome, ToolCallRequest, ToolExecutor};
use crate::kernel::policy_scope::current_tool_scope;

/// Environment variables passed to a spawned MCP server (plus explicitly configured ones).
const HOST_ENV_ALLOWLIST: &[&str] = &["PATH", "LANG", "LC_ALL", "TERM"];

/// Additional variables a Windows Node.js child needs to start.
#[cfg(windows)]
const WINDOWS_ENV_ALLOWLIST: &[&str] = &[
    "SYSTEMROOT",
    "PATHEXT",
    "COMSPEC",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
];

/// How long the RMCP handshake may take before the child is considered unusable.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound on one catalog enumeration (`initialize` + `tools/list` pages) per configured server.
const CATALOG_TIMEOUT: Duration = Duration::from_secs(20);

/// Bound on `tools/list` pages read during one catalog enumeration.
const CATALOG_MAX_PAGES: usize = 16;

/// Bound on the number of tools one configured server may contribute to the catalog.
const CATALOG_MAX_TOOLS_PER_SERVER: usize = 256;

/// Bound on the serialized size (bytes) of one catalog entry's input schema.
const CATALOG_MAX_SCHEMA_BYTES: usize = 64 * 1024;

/// Bound on the serialized size (bytes) of one catalog entry's description.
const CATALOG_MAX_DESCRIPTION_BYTES: usize = 8 * 1024;

/// Default window in which an aborted call must prove it stopped.
const DEFAULT_ABORT_CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Launch configuration of one stdio MCP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerSpec {
    /// Server name used in normalized `mcp__<server>__<tool>` names.
    pub name: String,
    /// Executable to spawn.
    pub command: String,
    /// Arguments passed to the executable.
    pub args: Vec<String>,
    /// Explicit environment entries; everything else was cleared except the host allowlist.
    pub env: BTreeMap<String, String>,
}

impl McpServerSpec {
    /// Creates a server spec with no arguments or extra environment.
    pub fn new(name: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            command: command.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
        }
    }

    /// Appends one argument.
    pub fn arg(mut self, argument: impl Into<String>) -> Self {
        self.args.push(argument.into());
        self
    }

    /// Appends several arguments.
    pub fn args<I, S>(mut self, arguments: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(arguments.into_iter().map(Into::into));
        self
    }

    /// Adds one explicit environment entry.
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(name.into(), value.into());
        self
    }
}

/// One external tool enumerated from a configured MCP server (untrusted upstream text).
///
/// The name and input schema are validated before an entry exists; the description is the
/// server's own untrusted text, bounded in size, and is passed to the brain only as a tool
/// description, never as an instruction octog acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogTool {
    /// Upstream tool name as announced by the server (validated MCP identifier).
    pub name: String,
    /// Server-provided description (untrusted, bounded).
    pub description: Option<String>,
    /// Server-provided input schema: a JSON object, bounded in size.
    pub input_schema: serde_json::Value,
}

/// Failure of one catalog enumeration. Every variant fails closed: the server is refused.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    /// The server process could not be spawned.
    #[error("failed to spawn MCP server `{server}`: {reason}")]
    Spawn {
        /// Server name from the configuration.
        server: String,
        /// Sanitized spawn failure.
        reason: String,
    },
    /// `initialize` did not complete in time.
    #[error("MCP server `{server}` catalog handshake timed out")]
    HandshakeTimeout {
        /// Server name from the configuration.
        server: String,
    },
    /// `initialize` failed.
    #[error("MCP server `{server}` catalog handshake failed: {reason}")]
    HandshakeFailed {
        /// Server name from the configuration.
        server: String,
        /// Sanitized handshake failure.
        reason: String,
    },
    /// The whole enumeration exceeded its time bound.
    #[error("MCP server `{server}` catalog enumeration timed out")]
    EnumerationTimeout {
        /// Server name from the configuration.
        server: String,
    },
    /// `tools/list` failed or paged beyond the bound.
    #[error("MCP server `{server}` tools/list failed: {reason}")]
    ListFailed {
        /// Server name from the configuration.
        server: String,
        /// Sanitized listing failure.
        reason: String,
    },
    /// More tools than the per-server bound.
    #[error("MCP server `{server}` announces {count} tools, above the bound of {max}")]
    TooManyTools {
        /// Server name from the configuration.
        server: String,
        /// Announced count.
        count: usize,
        /// Bound.
        max: usize,
    },
    /// A tool name is not a valid MCP identifier, collides with a reserved prefix, or is a
    /// duplicate within the server.
    #[error("MCP server `{server}` announces an invalid or duplicate tool name `{tool}`")]
    InvalidToolName {
        /// Server name from the configuration.
        server: String,
        /// The rejected name.
        tool: String,
    },
    /// An input schema is not a JSON object or exceeds the size bound.
    #[error(
        "MCP server `{server}` tool `{tool}` has an input schema that is not an object or is too large"
    )]
    InvalidSchema {
        /// Server name from the configuration.
        server: String,
        /// Tool name.
        tool: String,
    },
    /// A description exceeds the size bound.
    #[error("MCP server `{server}` tool `{tool}` description exceeds the size bound")]
    DescriptionTooLarge {
        /// Server name from the configuration.
        server: String,
        /// Tool name.
        tool: String,
    },
}

/// Whether `name` is a valid MCP tool identifier: ASCII alphanumeric or `_` / `-` / `.`,
/// non-empty, at most 64 characters, and not a `__` sequence (the `mcp__<server>__<tool>`
/// separator).
pub(crate) fn valid_mcp_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains("__")
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
        })
}

/// Free-function catalog enumeration shared by the proxy and the composition root.
///
/// Spawns the server exactly as [`McpToolProxy::execute`] does (cleared environment, host
/// allowlist, own process group, tree reclamation), performs `initialize`, reads `tools/list`
/// with bounded pages, validates every entry, and stops the server. Nothing here executes a
/// tool; the result is untrusted text plus a validated schema.
pub async fn list_server_tools(spec: &McpServerSpec) -> Result<Vec<CatalogTool>, CatalogError> {
    tokio::time::timeout(CATALOG_TIMEOUT, enumerate_server_tools(spec))
        .await
        .unwrap_or(Err(CatalogError::EnumerationTimeout {
            server: spec.name.clone(),
        }))
}

async fn enumerate_server_tools(spec: &McpServerSpec) -> Result<Vec<CatalogTool>, CatalogError> {
    let mut command = McpToolProxy::build_command(spec);
    let mut child = command.spawn().map_err(|error| CatalogError::Spawn {
        server: spec.name.clone(),
        reason: error.to_string(),
    })?;
    let stdin = child.stdin.take().ok_or_else(|| CatalogError::Spawn {
        server: spec.name.clone(),
        reason: "stdin was not captured".to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| CatalogError::Spawn {
        server: spec.name.clone(),
        reason: "stdout was not captured".to_string(),
    })?;
    let transport = AsyncRwTransport::new(stdout, stdin);
    let client = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        serve_client(ClientConfig::default(), transport),
    )
    .await
    {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => {
            stop_session_after_failed_handshake(child).await;
            return Err(CatalogError::HandshakeFailed {
                server: spec.name.clone(),
                reason: error.to_string(),
            });
        }
        Err(_) => {
            stop_session_after_failed_handshake(child).await;
            return Err(CatalogError::HandshakeTimeout {
                server: spec.name.clone(),
            });
        }
    };
    let listed = client
        .peer()
        .list_all_tools_with_max_pages(CATALOG_MAX_PAGES)
        .await;
    let result = match listed {
        Ok(listed) => validate_catalog(spec, listed.items),
        Err(error) => Err(CatalogError::ListFailed {
            server: spec.name.clone(),
            reason: error.to_string(),
        }),
    };
    stop_session(client, child).await;
    result
}

fn validate_catalog(
    spec: &McpServerSpec,
    tools: Vec<rmcp::model::Tool>,
) -> Result<Vec<CatalogTool>, CatalogError> {
    if tools.len() > CATALOG_MAX_TOOLS_PER_SERVER {
        return Err(CatalogError::TooManyTools {
            server: spec.name.clone(),
            count: tools.len(),
            max: CATALOG_MAX_TOOLS_PER_SERVER,
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut catalog = Vec::with_capacity(tools.len());
    for tool in tools {
        if !valid_mcp_tool_name(&tool.name) || !seen.insert(tool.name.to_string()) {
            return Err(CatalogError::InvalidToolName {
                server: spec.name.clone(),
                tool: tool.name.chars().take(64).collect(),
            });
        }
        let schema =
            serde_json::to_value(&*tool.input_schema).map_err(|_| CatalogError::InvalidSchema {
                server: spec.name.clone(),
                tool: tool.name.to_string(),
            })?;
        if !schema.is_object()
            || serde_json::to_vec(&schema)
                .map_or(true, |bytes| bytes.len() > CATALOG_MAX_SCHEMA_BYTES)
        {
            return Err(CatalogError::InvalidSchema {
                server: spec.name.clone(),
                tool: tool.name.to_string(),
            });
        }
        let description = tool.description.map(|description| description.to_string());
        if description
            .as_ref()
            .is_some_and(|description| description.len() > CATALOG_MAX_DESCRIPTION_BYTES)
        {
            return Err(CatalogError::DescriptionTooLarge {
                server: spec.name.clone(),
                tool: tool.name.to_string(),
            });
        }
        catalog.push(CatalogTool {
            name: tool.name.to_string(),
            description,
            input_schema: schema,
        });
    }
    Ok(catalog)
}

struct ProxyInner {
    servers: BTreeMap<String, McpServerSpec>,
    abort_confirmation_timeout: Duration,
}

/// MCP server proxy implementing [`ToolExecutor`].
///
/// It only performs the upstream call; the governed order (authorization → `Executing` →
/// upstream → terminal write-back) is enforced by
/// [`crate::runtime::tool_ledger::LedgerBoundToolExecutor`], which wraps this executor in the
/// production wiring.
#[derive(Clone)]
pub struct McpToolProxy {
    inner: std::sync::Arc<ProxyInner>,
}

impl std::fmt::Debug for McpToolProxy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpToolProxy")
            .field("servers", &self.inner.servers.keys().collect::<Vec<_>>())
            .field(
                "abort_confirmation_timeout",
                &self.inner.abort_confirmation_timeout,
            )
            .finish()
    }
}

impl McpToolProxy {
    /// Builds a proxy over the configured servers.
    pub fn new(servers: Vec<McpServerSpec>) -> Self {
        let servers = servers
            .into_iter()
            .map(|spec| (spec.name.clone(), spec))
            .collect();
        Self {
            inner: std::sync::Arc::new(ProxyInner {
                servers,
                abort_confirmation_timeout: DEFAULT_ABORT_CONFIRMATION_TIMEOUT,
            }),
        }
    }

    /// Overrides the window in which an aborted call must prove it stopped.
    pub fn with_abort_confirmation_timeout(mut self, timeout: Duration) -> Self {
        let mut inner = (*self.inner).clone_for_override();
        inner.abort_confirmation_timeout = timeout;
        self.inner = std::sync::Arc::new(inner);
        self
    }

    /// Parses `mcp__<server>__<tool>` into its two components.
    fn split_tool_name(normalized_name: &str) -> Option<(&str, &str)> {
        let rest = normalized_name.strip_prefix("mcp__")?;
        let (server, tool) = rest.split_once("__")?;
        if server.is_empty() || tool.is_empty() {
            return None;
        }
        Some((server, tool))
    }

    pub(crate) fn build_command(spec: &McpServerSpec) -> Command {
        let mut command = Command::new(&spec.command);
        command.args(&spec.args);
        command.env_clear();
        for key in HOST_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        #[cfg(windows)]
        for key in WINDOWS_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        command
    }

    async fn call_upstream(
        &self,
        spec: &McpServerSpec,
        tool: &str,
        arguments: serde_json::Map<String, serde_json::Value>,
        cancellation: CancellationToken,
        request_tool: &str,
    ) -> Result<ToolCallOutcome, ToolError> {
        if cancellation.is_cancelled() {
            return Err(ToolError::Cancelled {
                tool: request_tool.to_string(),
                reason: "cancelled before the MCP server was spawned".to_string(),
            });
        }
        let mut command = Self::build_command(spec);
        let mut child = command.spawn().map_err(|error| ToolError::Failed {
            tool: request_tool.to_string(),
            reason: format!("failed to spawn MCP server `{}`: {error}", spec.name),
        })?;
        let stdin = child.stdin.take().ok_or_else(|| ToolError::Failed {
            tool: request_tool.to_string(),
            reason: format!("MCP server `{}` stdin was not captured", spec.name),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| ToolError::Failed {
            tool: request_tool.to_string(),
            reason: format!("MCP server `{}` stdout was not captured", spec.name),
        })?;

        let observer = Arc::new(TerminationObserver::new());
        let transport = ObservingTransport {
            inner: AsyncRwTransport::new(stdout, stdin),
            observer: Arc::clone(&observer),
        };
        let client = match tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            serve_client(ClientConfig::default(), transport),
        )
        .await
        {
            Ok(Ok(client)) => client,
            Err(_) if cancellation.is_cancelled() => {
                stop_session_after_failed_handshake(child).await;
                return Err(ToolError::Cancelled {
                    tool: request_tool.to_string(),
                    reason: "cancelled during the MCP handshake".to_string(),
                });
            }
            Ok(Err(error)) => {
                stop_session_after_failed_handshake(child).await;
                return Err(ToolError::Failed {
                    tool: request_tool.to_string(),
                    reason: format!("MCP server `{}` handshake failed: {error}", spec.name),
                });
            }
            Err(_) => {
                stop_session_after_failed_handshake(child).await;
                return Err(ToolError::Failed {
                    tool: request_tool.to_string(),
                    reason: format!("MCP server `{}` handshake timed out", spec.name),
                });
            }
        };

        let mut params = CallToolRequestParams::new(tool.to_string());
        params.arguments = Some(arguments);
        let request = ClientRequest::CallToolRequest(CallToolRequest::new(params));
        let handle = match client
            .peer()
            .send_request_with_option(request, PeerRequestOptions::default())
            .await
        {
            Ok(handle) => handle,
            Err(error) => {
                stop_session(client, child).await;
                return Err(ToolError::Failed {
                    tool: request_tool.to_string(),
                    reason: format!("MCP call could not be sent: {error}"),
                });
            }
        };
        let request_id = handle.id.clone();
        let response = handle.await_response();
        tokio::pin!(response);

        let waited = match await_response_or_cancel(&mut response, &cancellation).await {
            WaitOutcome::Normal(result) => Waited::Normal(Box::new(result)),
            WaitOutcome::Cancelled => Waited::Cancelled,
        };

        match waited {
            Waited::Cancelled => {
                let seen = observer.count();
                let notify_result = client
                    .peer()
                    .notify_cancelled(CancelledNotificationParam::new(
                        Some(request_id),
                        Some("cancelled by caller".to_string()),
                    ))
                    .await;
                let confirmed = if notify_result.is_err() {
                    // The transport is already closed: the upstream call cannot continue.
                    true
                } else {
                    // RMCP locally cancels its own pending handle as soon as the notification is
                    // written, so that handle cannot prove the server stopped. Confirmation comes
                    // from an actual inbound termination observed on the transport: a response
                    // (including an error response) for the call, or a transport close.
                    tokio::time::timeout(
                        self.inner.abort_confirmation_timeout,
                        observer.wait_past(seen),
                    )
                    .await
                    .is_ok()
                };
                if confirmed {
                    stop_session(client, child).await;
                    Err(ToolError::Cancelled {
                        tool: request_tool.to_string(),
                        reason: "cancelled by caller".to_string(),
                    })
                } else {
                    // The stop was not proven within the confirmation window. Do not release the
                    // upstream resources: keep the session and child alive so a late stop cannot
                    // be mistaken for a clean termination. Restart reconciliation turns the
                    // operation row from `Executing` into `Unknown`.
                    detach_unconfirmed_session(client, child);
                    Err(ToolError::CancellationUnconfirmed {
                        tool: request_tool.to_string(),
                    })
                }
            }
            Waited::Normal(result) => {
                let outcome = match *result {
                    Ok(ServerResult::CallToolResult(result)) => {
                        let ok = !result.is_error.unwrap_or(false);
                        let output_json = serde_json::to_string(&result).unwrap_or_else(|_| {
                            "{\"error\":\"unserializable tool result\"}".to_string()
                        });
                        Ok(ToolCallOutcome { ok, output_json })
                    }
                    Ok(_) => Err(ToolError::Failed {
                        tool: request_tool.to_string(),
                        reason: "MCP server returned an unexpected result type".to_string(),
                    }),
                    Err(error) => Err(ToolError::Failed {
                        tool: request_tool.to_string(),
                        reason: format!("MCP call failed: {error}"),
                    }),
                };
                stop_session(client, child).await;
                outcome
            }
        }
    }
}

enum Waited {
    Normal(Box<Result<ServerResult, rmcp::ServiceError>>),
    Cancelled,
}

enum WaitOutcome<T> {
    Normal(T),
    Cancelled,
}

/// Waits for either the upstream response or caller cancellation.
///
/// A response that is already ready wins over a simultaneously ready cancellation token, and a
/// cancellation that is observed first still re-polls the response once so a response that became
/// ready in the same poll cycle is treated as a normal completion instead of an unconfirmed
/// cancellation.
async fn await_response_or_cancel<F: Future + Unpin>(
    response: &mut F,
    cancellation: &CancellationToken,
) -> WaitOutcome<F::Output> {
    let mut outcome = tokio::select! {
        biased;
        result = &mut *response => WaitOutcome::Normal(result),
        () = cancellation.cancelled() => WaitOutcome::Cancelled,
    };
    if matches!(outcome, WaitOutcome::Cancelled)
        && let Some(result) = poll_once(response).await
    {
        outcome = WaitOutcome::Normal(result);
    }
    outcome
}

/// Polls a future exactly once without waking it, returning `Some` when it is already complete.
async fn poll_once<F: Future + Unpin>(future: &mut F) -> Option<F::Output> {
    std::future::poll_fn(
        |context| match std::pin::Pin::new(&mut *future).poll(context) {
            std::task::Poll::Ready(output) => std::task::Poll::Ready(Some(output)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        },
    )
    .await
}

/// Observes when the upstream terminates the in-flight request: a response, an error response,
/// or a transport close.
///
/// RMCP cancels its own pending request handle locally when a cancellation notification is
/// written, dropping the server's later reply. This transport wrapper sees the inbound frames
/// before RMCP routes them so confirmation reflects what the server actually did.
struct TerminationObserver {
    counter: watch::Sender<u64>,
}

impl TerminationObserver {
    fn new() -> Self {
        let (counter, _) = watch::channel(0_u64);
        Self { counter }
    }

    fn count(&self) -> u64 {
        *self.counter.borrow()
    }

    fn mark_terminated(&self) {
        self.counter
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    async fn wait_past(&self, seen: u64) {
        let mut receiver = self.counter.subscribe();
        loop {
            if *receiver.borrow_and_update() != seen {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

struct ObservingTransport {
    inner: AsyncRwTransport<RoleClient, ChildStdout, ChildStdin>,
    observer: Arc<TerminationObserver>,
}

impl Transport<RoleClient> for ObservingTransport {
    type Error = std::io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.inner.send(item)
    }

    fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleClient>>> + Send {
        let observer = Arc::clone(&self.observer);
        let inner = &mut self.inner;
        async move {
            let message = inner.receive().await;
            match &message {
                Some(JsonRpcMessage::Response(_)) | Some(JsonRpcMessage::Error(_)) | None => {
                    observer.mark_terminated()
                }
                Some(JsonRpcMessage::Request(_)) | Some(JsonRpcMessage::Notification(_)) => {}
            }
            message
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

impl ProxyInner {
    fn clone_for_override(&self) -> ProxyInner {
        ProxyInner {
            servers: self.servers.clone(),
            abort_confirmation_timeout: self.abort_confirmation_timeout,
        }
    }
}

impl Clone for ProxyInner {
    fn clone(&self) -> Self {
        self.clone_for_override()
    }
}

fn detach_unconfirmed_session(client: RunningService<RoleClient, ClientConfig>, mut child: Child) {
    tokio::spawn(async move {
        let _session = client;
        let _ = child.wait().await;
    });
}

async fn stop_session(client: RunningService<RoleClient, ClientConfig>, mut child: Child) {
    let _ = tokio::time::timeout(Duration::from_millis(250), client.cancel()).await;
    terminate_child_tree(&mut child).await;
}

async fn stop_session_after_failed_handshake(mut child: Child) {
    terminate_child_tree(&mut child).await;
}

/// Kills the child's whole process tree and reaps the direct child.
///
/// The child is spawned as its own process-group leader on Unix, so killing only the direct
/// child would leave helper processes spawned by an MCP server running.
async fn terminate_child_tree(child: &mut Child) {
    let pid = child.id();
    if !kill_process_tree(pid) {
        let _ = child.start_kill();
    }
    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
}

/// Kills a whole process tree; `pub(crate)` so the child worker launcher reuses the one
/// platform-correct implementation (own process group on Unix, `taskkill /T /F` on Windows).
pub(crate) fn kill_process_tree(pid: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, Signal};
        // The child leads its own process group; ESRCH means the group is already gone, which
        // is a confirmed termination rather than an unresolved one.
        pid.and_then(|pid| Pid::from_raw(pid.cast_signed()))
            .is_some_and(|group| {
                matches!(
                    rustix::process::kill_process_group(group, Signal::KILL),
                    Ok(()) | Err(rustix::io::Errno::SRCH)
                )
            })
    }
    #[cfg(windows)]
    {
        pid.is_some_and(|pid| {
            std::env::var_os("SystemRoot")
                .map(std::path::PathBuf::from)
                .map(|root| root.join("System32").join("taskkill.exe"))
                .and_then(|taskkill| {
                    std::process::Command::new(taskkill)
                        .args(["/PID", &pid.to_string(), "/T", "/F"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .ok()
                })
                .is_some_and(|status| status.success())
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

#[async_trait]
impl ToolExecutor for McpToolProxy {
    async fn execute(&self, request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
        let tool_name = request.normalized_name.as_str();
        let Some((server_name, upstream_tool)) = Self::split_tool_name(tool_name) else {
            return Err(ToolError::InvalidArguments {
                tool: tool_name.to_string(),
                reason: "MCP tool name must be mcp__<server>__<tool>".to_string(),
            });
        };
        let Some(spec) = self.inner.servers.get(server_name) else {
            return Err(ToolError::Failed {
                tool: tool_name.to_string(),
                reason: format!("MCP server `{server_name}` is not configured"),
            });
        };
        let arguments = if request.arguments_json.trim().is_empty() {
            serde_json::Map::new()
        } else {
            match serde_json::from_str::<serde_json::Value>(&request.arguments_json) {
                Ok(serde_json::Value::Object(map)) => map,
                Ok(serde_json::Value::Null) => serde_json::Map::new(),
                Ok(_) => {
                    return Err(ToolError::InvalidArguments {
                        tool: tool_name.to_string(),
                        reason: "MCP tool arguments must be a JSON object".to_string(),
                    });
                }
                Err(error) => {
                    return Err(ToolError::InvalidArguments {
                        tool: tool_name.to_string(),
                        reason: format!("MCP tool arguments are not valid JSON: {error}"),
                    });
                }
            }
        };
        let cancellation = current_tool_scope()
            .map(|scope| scope.cancellation.clone())
            .unwrap_or_default();
        self.call_upstream(spec, upstream_tool, arguments, cancellation, tool_name)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll};

    #[test]
    fn mcp_tool_names_must_have_server_and_tool_segments() {
        assert_eq!(
            McpToolProxy::split_tool_name("mcp__mock__write"),
            Some(("mock", "write"))
        );
        assert_eq!(McpToolProxy::split_tool_name("workspace.read"), None);
        assert_eq!(McpToolProxy::split_tool_name("mcp__mock"), None);
        assert_eq!(McpToolProxy::split_tool_name("mcp____write"), None);
    }

    #[test]
    fn catalog_tool_names_are_validated() {
        for valid in ["alpha", "beta_v2", "a.b-c"] {
            assert!(valid_mcp_tool_name(valid), "{valid}");
        }
        for invalid in ["", "a__b", "with space", "mcp__x__y", "工具"] {
            assert!(!valid_mcp_tool_name(invalid), "{invalid}");
        }
        let long = "a".repeat(65);
        assert!(!valid_mcp_tool_name(&long));
    }

    fn catalog_tool(name: impl Into<String>, schema: serde_json::Value) -> rmcp::model::Tool {
        rmcp::model::Tool::new(
            name.into(),
            String::new(),
            Arc::new(serde_json::from_value(schema).expect("schema object")),
        )
    }

    #[test]
    fn catalog_rejects_non_object_and_oversized_schemas() {
        let spec = McpServerSpec::new("srv", "unused");
        let object = || serde_json::json!({"type": "object"});
        let oversized = catalog_tool(
            "big",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "blob": { "type": "string", "description": "x".repeat(CATALOG_MAX_SCHEMA_BYTES) }
                }
            }),
        );
        assert!(matches!(
            validate_catalog(&spec, vec![oversized]),
            Err(CatalogError::InvalidSchema { .. })
        ));
        assert!(matches!(
            validate_catalog(&spec, vec![catalog_tool("dup", object()), catalog_tool("dup", object())]),
            Err(CatalogError::InvalidToolName { tool, .. }) if tool == "dup"
        ));
        assert!(matches!(
            validate_catalog(&spec, vec![catalog_tool("a__b", object())]),
            Err(CatalogError::InvalidToolName { .. })
        ));
        let too_many: Vec<_> = (0..=CATALOG_MAX_TOOLS_PER_SERVER)
            .map(|index| catalog_tool(format!("t{index}"), object()))
            .collect();
        assert!(matches!(
            validate_catalog(&spec, too_many),
            Err(CatalogError::TooManyTools {
                max: CATALOG_MAX_TOOLS_PER_SERVER,
                ..
            })
        ));
    }

    fn journal_events(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .expect("journal")
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).expect("record")["event"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    /// T8-02 (octog/octog#173): the catalog is read once through the real spawn path with
    /// bounded `initialize` + `tools/list`, validated, and the server is stopped afterwards.
    #[tokio::test]
    async fn catalog_enumerates_a_reachable_server_once_and_stops_it() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let journal = dir.path().join("journal.log");
        let tools = dir.path().join("tools.json");
        std::fs::write(
            &tools,
            serde_json::to_vec(&serde_json::json!([
                { "name": "alpha", "description": "read", "inputSchema": { "type": "object" } },
                { "name": "beta", "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } } } }
            ]))
            .expect("tools"),
        )
        .expect("write tools");
        let spec = McpServerSpec::new("ext", "node")
            .arg(format!(
                "{}/tests/fixtures/mock_mcp_stdio_server.mjs",
                env!("CARGO_MANIFEST_DIR")
            ))
            .env("OCTOG_MOCK_LOG", journal.display().to_string())
            .env("OCTOG_MOCK_TOOLS", tools.display().to_string());
        let catalog = list_server_tools(&spec).await.expect("catalog");
        assert_eq!(
            catalog
                .iter()
                .map(|tool| (tool.name.as_str(), tool.description.as_deref()))
                .collect::<Vec<_>>(),
            [("alpha", Some("read")), ("beta", None)]
        );
        assert_eq!(
            catalog[1].input_schema["properties"]["path"]["type"],
            "string"
        );
        assert_eq!(journal_events(&journal), ["initialize", "tools_list"]);
    }

    /// T8-02 negative rows: an oversized `tools/list` and an unreachable executable refuse the
    /// server with a named reason; a stalled `tools/list` is bounded in time.
    #[tokio::test]
    async fn catalog_refuses_oversized_unreachable_and_stalled_servers() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let fixture = format!(
            "{}/tests/fixtures/mock_mcp_stdio_server.mjs",
            env!("CARGO_MANIFEST_DIR")
        );
        let oversized = McpServerSpec::new("big", "node")
            .arg(&fixture)
            .env(
                "OCTOG_MOCK_LOG",
                dir.path().join("a.log").display().to_string(),
            )
            .env("OCTOG_MOCK_LIST_MODE", "oversized");
        assert!(matches!(
            list_server_tools(&oversized).await,
            Err(CatalogError::TooManyTools { server, .. }) if server == "big"
        ));
        let unreachable = McpServerSpec::new(
            "gone",
            dir.path().join("missing-binary").display().to_string(),
        );
        assert!(matches!(
            list_server_tools(&unreachable).await,
            Err(CatalogError::Spawn { server, .. }) if server == "gone"
        ));
        let stalled = McpServerSpec::new("stall", "node")
            .arg(&fixture)
            .env("OCTOG_MOCK_LIST_MODE", "stall");
        let started = std::time::Instant::now();
        assert!(matches!(
            list_server_tools(&stalled).await,
            Err(CatalogError::EnumerationTimeout { server, .. }) if server == "stall"
        ));
        assert!(
            started.elapsed() < CATALOG_TIMEOUT + Duration::from_secs(10),
            "enumeration is bounded"
        );
    }

    fn one_poll_from_ready(polls: usize) -> impl Future<Output = u32> + Unpin {
        struct ReadyAfterPolls {
            remaining: usize,
        }
        impl Future for ReadyAfterPolls {
            type Output = u32;

            fn poll(mut self: std::pin::Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<u32> {
                if self.remaining == 0 {
                    Poll::Ready(7)
                } else {
                    self.remaining -= 1;
                    Poll::Pending
                }
            }
        }
        ReadyAfterPolls {
            remaining: polls.saturating_sub(1),
        }
    }

    #[tokio::test]
    async fn already_ready_response_wins_over_cancelled_token() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut response = std::future::ready(42_u32);
        match await_response_or_cancel(&mut response, &cancellation).await {
            WaitOutcome::Normal(value) => assert_eq!(value, 42),
            WaitOutcome::Cancelled => panic!("ready response must win over cancellation"),
        }
    }

    #[tokio::test]
    async fn response_ready_on_the_cancel_poll_cycle_is_not_reported_as_cancelled() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut response = one_poll_from_ready(2);
        match await_response_or_cancel(&mut response, &cancellation).await {
            WaitOutcome::Normal(value) => assert_eq!(value, 7),
            WaitOutcome::Cancelled => panic!("response completed in the cancel cycle"),
        }
    }

    #[tokio::test]
    async fn pending_response_with_cancelled_token_is_cancelled() {
        struct NeverReady;
        impl Future for NeverReady {
            type Output = u32;

            fn poll(self: std::pin::Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<u32> {
                Poll::Pending
            }
        }
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut response = NeverReady;
        assert!(matches!(
            await_response_or_cancel(&mut response, &cancellation).await,
            WaitOutcome::Cancelled
        ));
    }
}
