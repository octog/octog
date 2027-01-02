// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! ACP engine: drives an external Agent CLI over the Agent Client Protocol (spec §2.2, §5).
//!
//! # Shape
//!
//! One Session owns one agent process and one protocol connection. That is the simplest mapping
//! that satisfies "closing a Session reclaims the whole process tree" (spec §5 item 9): there is no
//! shared process whose lifetime would have to be reference-counted, and no second Session that
//! could observe another Session's notifications.
//!
//! # Why the process is spawned here and not through the SDK
//!
//! The SDK's `AcpAgent` appends environment variables (`std_cmd.envs(...)`) but never clears them
//! and offers no `current_dir`, so using it would inherit the host environment and profile — a
//! direct violation of spec §5 items 2-4. This module spawns the child with `env_clear()`, an
//! explicit allowlist, an isolated HOME and its own process group, then hands the pipes to the SDK
//! through `ByteStreams`, which the SDK documents as the supported way to plug in a transport.

pub mod assembly;
pub mod config;
pub mod descriptor;
mod events;
pub mod plugin;
pub mod preset;
mod process;
pub(crate) use self::process::TreeStop;
pub mod readiness;
pub mod worker;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use agent_client_protocol::v1::ConnectionTo;
use agent_client_protocol::v1::schema::{
    AuthMethod, AuthState, AuthStatusRequest, AuthStatusResponse, AuthenticateRequest,
    CancelNotification, ContentBlock, InitializeRequest, PermissionOptionKind, PromptRequest,
    RequestPermissionOutcome, RequestPermissionRequest, RequestPermissionResponse,
    SelectedPermissionOutcome, SessionNotification, SessionUpdate, SetSessionModeRequest,
    StopReason, TextContent, ToolKind,
};
use agent_client_protocol::{Agent, ByteStreams, Client};
use async_trait::async_trait;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use tracing::{debug, info, warn};

use crate::contracts::errors::{AgentError, EngineError};
use crate::contracts::events::AgentEvent;
use crate::contracts::harness::ReadinessReason;
use crate::contracts::models::{EffortTier, SessionId, TaskId, Track};
use crate::contracts::permissions::{PermissionDecision, PermissionRequest};
use crate::contracts::ports::{
    AgentSession, DenialExit, DenialSource, ExecutionEnginePort, PermissionDenial,
    PermissionHandler, SessionOptions, ToolOperationLedger,
};
use crate::contracts::ports::{PermissionMode, SessionRole};
use crate::contracts::readiness::CapabilityManifest;
use crate::kernel::json_digest::canonical_sha256;
use crate::kernel::permission::DenyAllTools;
use crate::kernel::tool_name::{NormalizedTool, normalize_tool_call};

use self::config::AcpEngineConfig;
use self::events::{Mapped, map_update};
use self::process::{AgentProcess, SpawnedAgent};

/// Number of commands a Session can queue before `prompt`/`close` have to wait.
const COMMAND_QUEUE: usize = 8;

/// How many tool-call names are remembered for permission requests that omit the name.
const NAME_CACHE_LIMIT: usize = 256;

/// Hand-off point for the Session identifier once the handshake completes.
///
/// Shared rather than moved into the connection closure on purpose: when an agent dies during the
/// handshake the SDK can fail **before** running that closure, and the caller would then get a
/// generic "connection ended" instead of the agent's own exit status and stderr size. Both parties take
/// the sender, and the first one to take it is the one that reports the outcome.
/// The session id plus whatever capability manifest the bridge answered on
/// the `session/set_mode` response, plus the launch digest. A bridge that
/// answers nothing yields `None`; only brain admission requires the manifest,
/// a worker session does not.
type Handshake = (String, Option<CapabilityManifest>, String);

/// How `AcpSession::connect` obtains the agent's pipes (#168 D2).
enum ConnectSource {
    /// Spawn a new process; `handshake_only` stops the driver after `initialize`.
    Spawn { handshake_only: bool },
    /// Bind pipes a `WorkerLauncher` already owns.
    Attached(AttachedProcess),
}
type HandshakeSlot = Arc<Mutex<Option<oneshot::Sender<Result<Handshake, AgentError>>>>>;

/// Takes the handshake sender; `None` means the outcome was already reported.
fn take_handshake(slot: &HandshakeSlot) -> Option<oneshot::Sender<Result<Handshake, AgentError>>> {
    slot.lock().ok().and_then(|mut slot| slot.take())
}

/// Reports the handshake outcome, if nobody has reported it yet.
fn report_handshake(slot: &HandshakeSlot, outcome: Result<Handshake, AgentError>) {
    if let Some(sender) = take_handshake(slot) {
        let _ = sender.send(outcome);
    }
}

/// Reports a failed handshake and, when Phase A already created a mount, tears it down
/// first: a session that is never handed out must leave no binding, token or bridge dir
/// behind (octog/octog#107 v1.2 §5.3 "teardown on every failure").
async fn fail_handshake(state: &DriverState, slot: &HandshakeSlot, error: AgentError) {
    let mounted = state
        .mounted_brain
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());
    if let (Some(hooks), Some(mounted)) = (&state.brain_mount, mounted) {
        hooks.teardown(&mounted).await;
    }
    report_handshake(slot, Err(error));
}

fn startup_failed(engine_id: &str, reason: String) -> AgentError {
    AgentError::Engine(EngineError::StartupFailed {
        engine: engine_id.to_string(),
        reason,
    })
}

/// The explanation carried by an error, without re-wrapping "engine error: ... failed to start".
fn failure_reason(error: &AgentError) -> String {
    match error {
        AgentError::Engine(EngineError::StartupFailed { reason, .. }) => reason.clone(),
        other => other.to_string(),
    }
}

/// Receives only call identity and normalized name, before the denial is returned.
type DenialObserver = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// A brain-tool mount created in Phase A (octog/octog#107 v1.2 §2, §5.1).
///
/// Opaque to the driver: it holds whatever the hook needs to bind and revoke the mount
/// (mount id, token, scope). The driver never inspects it.
#[derive(Debug, Clone)]
pub struct MountedBrain {
    /// Random mount identifier (hex), used in sanitized events.
    pub mount_id: String,
    /// The `mcpServers` stdio entry the driver must serialize into `session/new`: the relay
    /// command and its `--bridge-dir` argument.
    pub mount: crate::contracts::ports::BrainToolMount,
}

/// Brain-tool mount lifecycle the composition root owns for an ACP brain session.
///
/// The driver calls these in the exact order the v1.2 contract fixes: Phase A before
/// `session/new` is sent, Phase B after it returned, teardown on every failure and at close.
/// The driver never creates a mount itself and never reads the bridge dir.
#[async_trait]
pub trait BrainMountHooks: Send + Sync {
    /// Phase A: mints the token, registers the binding (`Pending`) and writes the bridge dir.
    /// Returns the stdio entry to serialize. An error fails session creation (fail-closed).
    async fn phase_a(
        &self,
        options: &crate::contracts::ports::SessionOptions,
    ) -> Result<MountedBrain, AgentError>;

    /// Phase B: binds `session_id` and requires the binding to have reached
    /// `ManifestVerified`; an error means the brain cannot reach the executor and the session
    /// must not be used.
    async fn phase_b(&self, mounted: &MountedBrain, session_id: &str) -> Result<(), AgentError>;

    /// Revokes the binding (state + cancellation, then barrier and `wait_idle`), then the
    /// best-effort cleanup (token revoke, dir delete). Never fails the caller; cleanup failures
    /// are recorded as sanitized `mount-cleanup-failed` events.
    async fn teardown(&self, mounted: &MountedBrain);
}

#[derive(Clone, Default)]
struct DenialAudit {
    ledger: Option<Arc<dyn ToolOperationLedger>>,
    observer: Option<DenialObserver>,
}

/// Engine adapter for external ACP agents.
pub struct AcpEngine {
    id: &'static str,
    config: AcpEngineConfig,
    permission: Arc<dyn PermissionHandler>,
    audit: DenialAudit,
    brain_mount: Option<Arc<dyn BrainMountHooks>>,
    /// Set on a probe engine: `run_session` reports success right after `initialize`
    /// and never sends `session/new` (octog/octog#168 D2).
    handshake_only: bool,
    /// Set on an engine built from a harness plugin descriptor: the descriptor's id, so
    /// admission can name the descriptor the engine was built from.
    plugin_id: Option<String>,
}

impl AcpEngine {
    /// Builds an engine, validating its configuration eagerly.
    ///
    /// Eager validation keeps configuration errors out of the prompt path: a bad timeout or a
    /// missing environment variable name is reported when the runtime is assembled, not when the
    /// first user message arrives.
    pub fn new(
        id: &'static str,
        config: AcpEngineConfig,
        permission: Arc<dyn PermissionHandler>,
    ) -> Result<Self, AgentError> {
        config.validate(id)?;
        Ok(Self {
            id,
            config,
            permission,
            audit: DenialAudit::default(),
            brain_mount: None,
            handshake_only: false,
            plugin_id: None,
        })
    }

    /// Builds the engine of a harness plugin from its descriptor (octog/octog#168 D3).
    ///
    /// The engine carries no provider binding: a plugin gets a key only through the
    /// manifest-named vendor and the validated binding mechanism, neither of which this
    /// constructor adds. The descriptor's `env_allowlist` names the host variables the child
    /// may see, copied one to one (never a credential octog resolves itself).
    pub fn from_plugin_descriptor(
        descriptor: &crate::contracts::harness::HarnessDescriptor,
        data_dir: impl Into<std::path::PathBuf>,
        permission: Arc<dyn PermissionHandler>,
    ) -> Result<Self, AgentError> {
        let id = Self::intern_plugin_id(&descriptor.id);
        let mut config = AcpEngineConfig::new(descriptor.command.clone(), data_dir)
            .args(descriptor.args.iter().cloned())
            .vendor(descriptor.vendor.clone())
            .plugin();
        for name in &descriptor.env_allowlist {
            config = config.env(name.clone());
        }
        let mut engine = Self::new(id, config, permission)?;
        engine.plugin_id = Some(descriptor.id.clone());
        Ok(engine)
    }

    /// The plugin descriptor id this engine was built from, if any.
    pub fn plugin_id(&self) -> Option<&str> {
        self.plugin_id.as_deref()
    }

    /// A `'static` engine id for a plugin descriptor id (octog/octog#168 D3).
    ///
    /// `ExecutionEnginePort::id()` returns `&'static str` and a descriptor id is owned
    /// data, so the string has to outlive the engine. Interning it keeps one copy per
    /// distinct id for the life of the process (the same lifetime a preset id has) instead
    /// of leaking a fresh copy for every engine a run builds.
    fn intern_plugin_id(id: &str) -> &'static str {
        static IDS: OnceLock<Mutex<std::collections::HashSet<&'static str>>> = OnceLock::new();
        let ids = IDS.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
        let mut guard = ids.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(&found) = guard.get(id) {
            return found;
        }
        let leaked: &'static str = Box::leak(id.to_string().into_boxed_str());
        guard.insert(leaked);
        leaked
    }

    /// Limits this engine to the ACP `initialize` handshake (octog/octog#168 D2).
    pub fn handshake_only(mut self) -> Self {
        self.handshake_only = true;
        self
    }

    /// Probes the harness with one `initialize` and no prompt: `Ok(())` when the
    /// handshake completes, `Err(ReadinessReason)` otherwise. The process tree is
    /// reclaimed before either outcome is returned. The `workdir` is an empty directory
    /// the caller owns and removes afterwards.
    pub async fn probe_handshake(&self, workdir: &std::path::Path) -> Result<(), ReadinessReason> {
        if config::resolve_executable(self.config.command()).is_none() {
            return Err(ReadinessReason::BinaryMissing);
        }
        let options = SessionOptions {
            role: SessionRole::Worker,
            permission_mode: crate::contracts::ports::PermissionMode::Default,
            workdir: workdir.to_string_lossy().into_owned(),
            ..SessionOptions::default()
        };
        let session = AcpSession::connect(
            self.id,
            self.config.clone(),
            Arc::new(DenyAllTools),
            DenialAudit::default(),
            None,
            options,
            ConnectSource::Spawn {
                handshake_only: true,
            },
        )
        .await;
        match session {
            Ok(live) => {
                // `close` waits for the driver to reclaim the process tree (`finished`),
                // so no probe process outlives this call; a drop alone only closes the
                // command channel and leaves the reclaim racing the caller.
                live.close()
                    .await
                    .map_err(|_| ReadinessReason::AcpInitFailed)
            }
            Err(AgentError::Engine(EngineError::Admission(reason))) => Err(reason),
            Err(error) => {
                // The row vocabulary has one value for "resolved but did not come up"
                // (#168 D2); the original error is logged so the operator can tell a
                // bridge that does not speak ACP from a spawn or profile failure.
                warn!(engine = self.id, %error, "harness plugin initialize probe failed");
                Err(ReadinessReason::AcpInitFailed)
            }
        }
    }

    /// Installs the brain-tool mount lifecycle for brain sessions created by this engine. A
    /// session whose options carry no `brain_tools` never calls the hook.
    pub fn with_brain_mount(mut self, hooks: Arc<dyn BrainMountHooks>) -> Self {
        self.brain_mount = Some(hooks);
        self
    }

    /// Mark only engines installed in the existing interactive service router.
    pub(crate) fn for_service(mut self) -> Self {
        self.config = self.config.for_service();
        self
    }

    /// Attach the persistent refusal sink. A write failure can never release a call
    /// or notify the probe observer that a durable denial succeeded.
    pub fn with_denial_ledger(mut self, ledger: Arc<dyn ToolOperationLedger>) -> Self {
        self.audit.ledger = Some(ledger);
        self
    }

    /// Declares the child provider binding of this engine (octog/octog#156 v2). Only the
    /// launcher's child engines receive one; the probe / brain path never does. The names go
    /// through the same `env_as` destination allowlist as every other credential, so an
    /// unexpected destination is refused by `isolate()` exactly as before.
    pub fn with_provider_binding(
        mut self,
        key_target: &str,
        key_host_name: &str,
        url_target: &str,
        url_host_name: &str,
    ) -> Self {
        self.config = self
            .config
            .clone()
            .env_as(key_target, key_host_name)
            .env_as(url_target, url_host_name);
        self
    }

    /// Observe brain denials for the confinement audit. The observer has no authority
    /// to release a call and never receives arguments or model output.
    pub fn on_brain_denial(
        mut self,
        observer: impl Fn(&str, &str) + Send + Sync + 'static,
    ) -> Self {
        self.audit.observer = Some(Arc::new(observer));
        self
    }

    /// Launch configuration.
    pub fn config(&self) -> &AcpEngineConfig {
        &self.config
    }

    /// The isolated launch command of a child of this engine's harness, for the launcher
    /// to spawn and own (octog/octog#141 v2, decision 1).
    ///
    /// Same preparation and construction as a brain session; the returned guard must live as
    /// long as the child process because its drop removes the profile.
    pub(crate) fn child_launch_command(
        &self,
        workdir: &std::path::Path,
        permission_mode: crate::contracts::ports::PermissionMode,
    ) -> Result<
        (
            tokio::process::Command,
            Option<crate::adapters::engines::acp::config::RunDirectory>,
        ),
        AgentError,
    > {
        self.config
            .child_launch_command(self.id, workdir, permission_mode)
    }

    /// Opens a Session on a process a `WorkerLauncher` already spawned and still owns.
    ///
    /// Enforcement point: this never spawns. The launcher built the process with the same
    /// isolation and credential code path as a brain session (`LocalWorkerLauncher::launch`),
    /// recorded its identity before this call, and keeps the handle for `terminate` / `wait`.
    /// The Session receives the pipes only; when it closes, `attached.stop` asks the owner to
    /// stop the tree. `options` must be a `Worker` session: a brain needs the mount Phase A that
    /// runs inside `create_session`, and a child is never a brain.
    pub async fn attach_session(
        &self,
        attached: AttachedProcess,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        if options.role != SessionRole::Worker {
            return Err(AgentError::Engine(EngineError::StartupFailed {
                engine: self.id.to_string(),
                reason: "only a worker session can attach to a launched child process".to_string(),
            }));
        }
        options.validate()?;
        let session = AcpSession::connect(
            self.id,
            self.config.clone(),
            self.permission.clone(),
            self.audit.clone(),
            None,
            options,
            ConnectSource::Attached(attached),
        )
        .await?;
        Ok(Box::new(session))
    }
}

/// The protocol side of a child process another owner spawned and still owns.
///
/// Carries the three pipes and the owner's tree stop. It never carries a process handle: the
/// `Child` stays with the `WorkerLauncher` implementation, which is what `terminate` / `wait`
/// and the C-18 stop verdict read (octog/octog#141 v2, decision 1).
pub struct AttachedProcess {
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    stderr: tokio::process::ChildStderr,
    stop: TreeStop,
}

impl std::fmt::Debug for AttachedProcess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AttachedProcess")
            .finish_non_exhaustive()
    }
}

impl AttachedProcess {
    /// Binds the pipes of a launched child and the stop that escalates to its owner.
    pub fn new(
        stdin: tokio::process::ChildStdin,
        stdout: tokio::process::ChildStdout,
        stderr: tokio::process::ChildStderr,
        stop: TreeStop,
    ) -> Self {
        Self {
            stdin,
            stdout,
            stderr,
            stop,
        }
    }

    fn into_parts(
        self,
    ) -> (
        tokio::process::ChildStdin,
        tokio::process::ChildStdout,
        tokio::process::ChildStderr,
        TreeStop,
    ) {
        (self.stdin, self.stdout, self.stderr, self.stop)
    }
}

/// Prints the id and command only: the permission handler is a trait object and printing it would
/// say nothing useful.
impl std::fmt::Debug for AcpEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpEngine")
            .field("id", &self.id)
            .field("command", &self.config.command())
            .finish()
    }
}

#[async_trait]
impl ExecutionEnginePort for AcpEngine {
    fn id(&self) -> &'static str {
        self.id
    }

    fn vendor(&self) -> &str {
        self.config.vendor_value().unwrap_or("")
    }

    async fn create_session(
        &self,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        // Enforce the compiled role and direct mounts even for callers bypassing the router.
        options.validate()?;
        let session = AcpSession::connect(
            self.id,
            self.config.clone(),
            self.permission.clone(),
            self.audit.clone(),
            self.brain_mount.clone(),
            options,
            ConnectSource::Spawn {
                handshake_only: self.handshake_only,
            },
        )
        .await?;
        Ok(Box::new(session))
    }

    async fn health_check(&self) -> Result<(), AgentError> {
        // Phase 1 checks reachability only: resolving the executable is cheap enough to run before
        // every Session while a full handshake probe would double startup cost. The resolution is
        // the same one `build_command` performs, so a health check cannot pass on a host where the
        // spawn would fail.
        if config::resolve_executable(self.config.command()).is_none() {
            return Err(AgentError::Engine(EngineError::Unhealthy {
                engine: self.id.to_string(),
                reason: format!(
                    "`{}` is not an executable file on PATH",
                    self.config.command()
                ),
            }));
        }
        Ok(())
    }
}

/// Commands the driver task accepts while the connection is live.
enum Command {
    /// Driver-owned first command. No session handle can request a later change.
    SetMode,
    Prompt {
        text: String,
        events: mpsc::Sender<AgentEvent>,
        reply: oneshot::Sender<Result<String, AgentError>>,
    },
    Cancel,
    Close {
        reply: oneshot::Sender<()>,
    },
}

/// An established ACP Session.
#[derive(Debug)]
pub struct AcpSession {
    session_id: String,
    manifest: Option<CapabilityManifest>,
    launch_digest: String,
    closed: AtomicBool,
    commands: mpsc::Sender<Command>,
    finished: Arc<Notify>,
    shutdown_grace: Duration,
    mounted_brain: Arc<Mutex<Option<MountedBrain>>>,
    brain_mount: Option<MountDebug>,
}

/// Debug wrapper: the hooks are a trait object whose print says nothing useful.
struct MountDebug(Arc<dyn BrainMountHooks>);

impl std::fmt::Debug for MountDebug {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("BrainMountHooks").finish()
    }
}

impl AcpSession {
    /// Starts the agent, performs the handshake and returns a ready Session.
    async fn connect(
        engine_id: &'static str,
        mut config: AcpEngineConfig,
        permission: Arc<dyn PermissionHandler>,
        audit: DenialAudit,
        brain_mount: Option<Arc<dyn BrainMountHooks>>,
        options: SessionOptions,
        source: ConnectSource,
    ) -> Result<Self, AgentError> {
        let workdir = PathBuf::from(&options.workdir);
        if !workdir.is_absolute() {
            return Err(AgentError::Engine(EngineError::StartupFailed {
                engine: engine_id.to_string(),
                reason: format!("workdir must be absolute, got {}", workdir.display()),
            }));
        }

        let (handshake_only, source) = match source {
            ConnectSource::Spawn { handshake_only } => (handshake_only, SpawnSource::Spawn),
            ConnectSource::Attached(attached) => {
                (false, SpawnSource::Attached(attached.into_parts()))
            }
        };
        let mut options = options;
        let profile = config.prepare_session(engine_id, &mut options)?;
        let mounted_brain = Arc::new(Mutex::new(None));
        let (commands_tx, commands_rx) = mpsc::channel(COMMAND_QUEUE);
        let (ready_tx, ready_rx) = oneshot::channel();
        let ready: HandshakeSlot = Arc::new(Mutex::new(Some(ready_tx)));
        let state = DriverState {
            engine_id,
            config: config.clone(),
            workdir,
            track: options.track,
            options,
            session_id: Arc::new(Mutex::new(None)),
            events: Arc::new(Mutex::new(None)),
            lost_tool_event: AtomicBool::new(false),
            text: Arc::new(Mutex::new(String::new())),
            names: Arc::new(Mutex::new(HashMap::new())),
            permission,
            audit,
            brain_mount: brain_mount.clone(),
            mounted_brain: Arc::clone(&mounted_brain),
            launch_options: Mutex::new(None),
            turn_scope: crate::kernel::policy_scope::current_tool_scope(),
            handshake_only,
        };
        let finished = Arc::new(Notify::new());
        let reclaimed = finished.clone();
        let driver = tokio::spawn(async move {
            run_driver(state, source, commands_rx, ready).await;
            drop(profile);
            reclaimed.notify_one();
        });

        let (session_id, manifest, launch_digest) = match ready_rx.await {
            Ok(Ok((session_id, manifest, launch_digest))) => (session_id, manifest, launch_digest),
            Ok(Err(error)) => {
                // Reclaim the process tree before a failed CLI probe drops the runtime.
                let _ = driver.await;
                return Err(error);
            }
            Err(_) => {
                // Only reachable if the driver task was aborted before it could report.
                return Err(startup_failed(
                    engine_id,
                    "the agent connection ended before the handshake completed".to_string(),
                ));
            }
        };

        Ok(Self {
            session_id,
            manifest,
            launch_digest,
            closed: AtomicBool::new(false),
            commands: commands_tx,
            finished,
            shutdown_grace: config.shutdown_grace_value(),
            mounted_brain,
            brain_mount: brain_mount.map(MountDebug),
        })
    }

    /// Revokes and tears down the brain-tool mount of this session, if it has one.
    ///
    /// Runs after the driver has reclaimed the process tree: the binding is `Revoked` first
    /// (non-callable by state), then the token and the bridge dir are cleaned up best-effort.
    async fn teardown_brain_mount(&self) {
        let mounted = self
            .mounted_brain
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let (Some(hooks), Some(mounted)) = (&self.brain_mount, mounted) {
            hooks.0.teardown(&mounted).await;
        }
    }
}

#[async_trait]
impl AgentSession for AcpSession {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn capability_manifest(&self) -> Option<CapabilityManifest> {
        self.manifest.clone()
    }

    fn launch_digest(&self) -> Option<String> {
        Some(self.launch_digest.clone())
    }

    async fn prompt(
        &self,
        input: String,
        event_tx: mpsc::Sender<AgentEvent>,
    ) -> Result<String, AgentError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AgentError::SessionClosed {
                session_id: self.session_id.clone(),
            });
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let sent = self
            .commands
            .send(Command::Prompt {
                text: input,
                events: event_tx,
                reply: reply_tx,
            })
            .await;
        if sent.is_err() {
            return Err(AgentError::SessionClosed {
                session_id: self.session_id.clone(),
            });
        }

        reply_rx.await.unwrap_or_else(|_| {
            Err(AgentError::SessionClosed {
                session_id: self.session_id.clone(),
            })
        })
    }

    async fn set_effort(&self, tier: EffortTier) -> Result<(), AgentError> {
        // Spec §2.3: ACP agents expose no unified effort control, so the request is accepted and
        // ignored instead of being smuggled into the prompt text.
        debug!(
            session = %self.session_id,
            tier = tier.as_str(),
            "acp engine ignores set_effort; the agent has no dynamic effort control"
        );
        Ok(())
    }

    async fn cancel(&self) -> Result<(), AgentError> {
        // Idempotent by design: cancelling a finished turn is not an error.
        let _ = self.commands.send(Command::Cancel).await;
        Ok(())
    }

    async fn close(&self) -> Result<(), AgentError> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        // One deadline for the whole shutdown, not one per stage: the reply below waits on a
        // driver that can be stuck writing to a child which stopped reading, and a budget that
        // only starts after that wait would never bound the call it exists to bound.
        let deadline = Instant::now() + self.shutdown_grace * 3;

        let (reply_tx, reply_rx) = oneshot::channel();
        let sent = timeout_at(
            deadline,
            self.commands.send(Command::Close { reply: reply_tx }),
        )
        .await;
        if !matches!(sent, Ok(Ok(()))) {
            // The driver is gone, so there is nothing left to reclaim, or its queue is stuck past
            // the budget. Either way there is no useful state to wait for.
            warn!(
                session = %self.session_id,
                "the close request could not be delivered within the shutdown budget"
            );
            self.teardown_brain_mount().await;
            return Ok(());
        }
        if timeout_at(deadline, reply_rx).await.is_err() {
            warn!(
                session = %self.session_id,
                "the driver did not acknowledge the close request within the shutdown budget"
            );
        }
        // The driver may have acknowledged and still be reclaiming the process tree.
        if timeout_at(deadline, self.finished.notified())
            .await
            .is_err()
        {
            warn!(
                session = %self.session_id,
                "session close timed out waiting for the agent process to be reclaimed"
            );
        }
        self.teardown_brain_mount().await;
        Ok(())
    }
}

/// State shared between the driver task, the protocol handlers and the Session handle.
struct DriverState {
    engine_id: &'static str,
    config: AcpEngineConfig,
    workdir: PathBuf,
    track: Track,
    /// The Session's declared options; `session/new` is assembled from them once the agent's
    /// capabilities are known (RFC 0006 §2.6 item 4).
    options: SessionOptions,
    session_id: Arc<Mutex<Option<String>>>,
    events: Arc<Mutex<Option<mpsc::Sender<AgentEvent>>>>,
    /// A partial transcript can never attest this probe session.
    lost_tool_event: AtomicBool,
    text: Arc<Mutex<String>>,
    /// Names seen on `ToolCall` updates, so a permission request that omits the name can still be
    /// authorized by the name the agent already declared for that call.
    names: Arc<Mutex<HashMap<String, NormalizedTool>>>,
    permission: Arc<dyn PermissionHandler>,
    audit: DenialAudit,
    /// Composition-root mount lifecycle, present only for engines that serve brain sessions.
    brain_mount: Option<Arc<dyn BrainMountHooks>>,
    /// The mount Phase A created for this session, if any; torn down when the driver ends.
    mounted_brain: Arc<Mutex<Option<MountedBrain>>>,
    /// The options as sent on `session/new`: `options` with the Phase-A relay arguments filled
    /// into `brain_tools`. `None` until Phase A ran (or when no mount is asked).
    launch_options: Mutex<Option<SessionOptions>>,
    /// Stop after `initialize` and report success without `session/new` (#168 D2).
    handshake_only: bool,
    /// The caller's tool execution scope at `connect` time (task-locals do not cross
    /// `tokio::spawn`): Phase A re-establishes it so the mount registers under the turn scope.
    turn_scope: Option<Arc<crate::kernel::policy_scope::ToolExecutionScope>>,
}

impl DriverState {
    /// A refusal is final before attempting to persist it. Omit all raw bridge
    /// identifiers, arguments and error text from the durable record and logs.
    async fn audit_refusal(
        &self,
        request: &RequestPermissionRequest,
        session_hash: String,
        name: Option<&str>,
        exit: DenialExit,
    ) -> bool {
        let Some(ledger) = &self.audit.ledger else {
            return false;
        };
        let fields = &request.tool_call.fields;
        let row = PermissionDenial {
            source: DenialSource::Acp,
            scope_hash: canonical_sha256(&serde_json::json!(self.engine_id)),
            session_hash,
            call_hash: Some(canonical_sha256(&serde_json::json!(
                request.tool_call.tool_call_id.0.as_ref()
            ))),
            tool_hash: canonical_sha256(&serde_json::json!(name.or(fields.name.as_deref()))),
            input_hash: canonical_sha256(
                fields
                    .raw_input
                    .as_ref()
                    .unwrap_or(&serde_json::Value::Null),
            ),
            exit,
            timestamp_millis: millis(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default(),
            ),
        };
        if ledger.append_permission_denial(row).await.is_err() {
            warn!(
                engine = self.engine_id,
                "permission audit unavailable, call refused"
            );
            return false;
        }
        true
    }

    /// Run sessions accept no evidence or permission requests before mode acknowledgement.
    fn accepts(&self, id: &str) -> bool {
        !id.trim().is_empty()
            && self
                .session_id
                .lock()
                .is_ok_and(|current| current.as_deref() == Some(id))
    }

    /// Pushes one event to the current turn's sink, if any.
    fn emit(&self, event: AgentEvent) {
        let tool_event = matches!(
            &event,
            AgentEvent::ToolStarted { .. } | AgentEvent::ToolCompleted { .. }
        );
        let delivered = self
            .events
            .lock()
            .is_ok_and(|sink| sink.as_ref().is_some_and(|tx| tx.try_send(event).is_ok()));
        if !delivered {
            if tool_event {
                self.lost_tool_event.store(true, Ordering::SeqCst);
            }
            debug!("agent event sink is closed or full; the event was dropped");
        }
    }
}

/// Where the driver gets its agent process from.
enum SpawnSource {
    /// The engine spawns the agent through `AcpEngineConfig::build_command`.
    Spawn,
    /// A `WorkerLauncher` already spawned it; the driver only takes the pipes.
    Attached(
        (
            tokio::process::ChildStdin,
            tokio::process::ChildStdout,
            tokio::process::ChildStderr,
            TreeStop,
        ),
    ),
}

/// Runs one agent process and one protocol connection for a single Session.
async fn run_driver(
    state: DriverState,
    source: SpawnSource,
    mut commands: mpsc::Receiver<Command>,
    ready: HandshakeSlot,
) {
    let engine_id = state.engine_id;
    let (agent, stdin, stdout) = match source {
        SpawnSource::Spawn => {
            match SpawnedAgent::spawn(&state.config, engine_id, &state.workdir).await {
                Ok((agent, stdin, stdout)) => {
                    (AgentProcess::Spawned(Box::new(agent)), stdin, stdout)
                }
                Err(error) => {
                    report_handshake(&ready, Err(error));
                    return;
                }
            }
        }
        SpawnSource::Attached((stdin, stdout, stderr, stop)) => {
            SpawnedAgent::attach(stdin, stdout, stderr, stop)
        }
    };

    let transport = ByteStreams::new(stdin.compat_write(), stdout.compat());
    let agent = Arc::new(AsyncMutex::new(agent));
    let state = Arc::new(state);
    let notification_state = state.clone();
    let permission_state = state.clone();
    let session_state = state.clone();
    let session_agent = agent.clone();
    let session_ready = ready.clone();

    let result = Client
        .v1()
        .name("octog")
        .on_receive_notification(
            async move |notification: SessionNotification, _cx| {
                if notification_state.accepts(&notification.session_id.0) {
                    handle_notification(&notification_state, &notification.update);
                }
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .on_receive_request(
            async move |request: RequestPermissionRequest, responder, _cx| {
                let response = handle_permission_request(&permission_state, request).await;
                responder.respond(response)
            },
            agent_client_protocol::on_receive_request!(),
        )
        .connect_with(transport, async move |cx: ConnectionTo<Agent>| {
            let outcome = run_session(
                &cx,
                &session_state,
                &session_agent,
                &mut commands,
                &session_ready,
            )
            .await;
            if outcome.is_err() {
                warn!(engine = engine_id, "acp session ended with an error");
            }
            Ok(())
        })
        .await;

    let mut agent = agent.lock().await;
    if let Err(error) = &result {
        debug!(engine = engine_id, error = %error, "acp connection ended");
        // The Session never became usable and nobody has told the caller why. The agent's exit
        // status and stderr size are the only useful part of this failure, so attach them.
        let pending = ready.lock().map(|slot| slot.is_some()).unwrap_or_default();
        if pending && state.config.is_isolated() {
            report_handshake(
                &ready,
                Err(startup_failed(engine_id, "bridge disconnected".into())),
            );
        } else if pending {
            let early = agent.early_exit_error(engine_id).await;
            report_handshake(
                &ready,
                Err(startup_failed(
                    engine_id,
                    format!(
                        "{}; the connection closed before the handshake completed: {error}",
                        failure_reason(&early)
                    ),
                )),
            );
        }
    }

    agent
        .terminate(engine_id, state.config.shutdown_grace_value())
        .await;
    drop(agent);
}

/// Both method-not-found and an unanswered request leave the session unusable.
async fn require_mode<T, E>(
    budget: Duration,
    response: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, AgentError> {
    match timeout(budget, response).await {
        Ok(Ok(response)) => Ok(response),
        _ => Err(EngineError::Admission(ReadinessReason::ModeUnsupported).into()),
    }
}

fn needs_auth() -> AgentError {
    EngineError::Admission(ReadinessReason::NeedsAuth).into()
}

/// Only the documented non-interactive method is allowed. Do not fall back to a
/// terminal or browser login, even if advertised before the API key method.
fn api_key_request(methods: &[AuthMethod]) -> Result<AuthenticateRequest, AgentError> {
    methods
        .iter()
        .find_map(|method| match method {
            AuthMethod::Agent(method) if method.id.0.as_ref() == "api-key" => {
                Some(AuthenticateRequest::new(method.id.clone()))
            }
            _ => None,
        })
        .ok_or_else(needs_auth)
}

/// Authentication status describes the bridge's own credential state. It is
/// neither a provider call nor evidence of behavioral confinement.
async fn confirm_auth<E, F>(
    advertised: bool,
    budget: Duration,
    send: impl FnOnce(AuthStatusRequest) -> F,
) -> Result<(), AgentError>
where
    F: std::future::Future<Output = Result<AuthStatusResponse, E>>,
{
    if !advertised {
        return Err(needs_auth());
    }
    let response = timeout(budget, send(AuthStatusRequest::new()))
        .await
        .map_err(|_| needs_auth())?
        .map_err(|_| needs_auth())?;
    match response.state {
        AuthState::Authenticated => Ok(()),
        _ => Err(needs_auth()),
    }
}

/// Performs the handshake and then serves commands until the Session is closed.
async fn run_session(
    cx: &ConnectionTo<Agent>,
    state: &DriverState,
    agent: &AsyncMutex<AgentProcess>,
    commands: &mut mpsc::Receiver<Command>,
    ready: &HandshakeSlot,
) -> Result<(), AgentError> {
    let engine_id = state.engine_id;
    let handshake = state.config.handshake_timeout_value();

    // Assigned on the only `initialize` outcome that does not return early.
    let new_session;
    let mut set_mode;
    let launch_digest;
    let auth_status;
    let initialized = timeout(
        handshake,
        cx.send_request(InitializeRequest::new(
            agent_client_protocol::schema::ProtocolVersion::V1,
        ))
        .block_task(),
    )
    .await;
    match initialized {
        Err(_) => {
            // A timeout says nothing about *why* the agent stayed silent; whether the agent wrote
            // to stderr narrows it down. The text itself is never logged (untrusted output can
            // carry credentials), so the field holds its size only.
            if let Some(stderr) = agent.lock().await.stderr_notice() {
                warn!(
                    engine = engine_id,
                    stderr = %stderr,
                    "agent wrote to stderr before the handshake timed out; the text is withheld"
                );
            }
            fail_handshake(
                state,
                ready,
                AgentError::Timeout {
                    millis: millis(handshake),
                },
            )
            .await;
            return Ok(());
        }
        Ok(Err(_)) if state.config.is_isolated() => {
            fail_handshake(
                state,
                ready,
                startup_failed(engine_id, "bridge initialization failed".to_owned()),
            )
            .await;
            return Ok(());
        }
        Ok(Err(error)) => {
            // A child that died during the handshake closes stdout; the SDK reports that as a
            // transport error, and the stderr size plus exit status explain why (spec §5
            // items 6 and 7).
            let early = agent.lock().await.early_exit_error(engine_id).await;
            fail_handshake(
                state,
                ready,
                startup_failed(
                    engine_id,
                    format!(
                        "{}; initialize also failed: {error}",
                        failure_reason(&early),
                    ),
                ),
            )
            .await;
            return Ok(());
        }
        Ok(Ok(response)) => {
            debug!(engine = engine_id, "acp handshake completed");
            auth_status = response.agent_capabilities.auth.status.is_some();
            if state.handshake_only {
                // A plugin admission probe stops here (octog/octog#168 D2): `initialize`
                // proved the transport speaks ACP; no session is created, no prompt is
                // sent, and the driver reclaims the process tree on return.
                report_handshake(ready, Ok((String::new(), None, String::new())));
                return Ok(());
            }
            if state.config.has_provider_key(engine_id) && engine_id == preset::CODEX.engine_id {
                let Ok(request) = api_key_request(&response.auth_methods) else {
                    fail_handshake(state, ready, needs_auth()).await;
                    return Ok(());
                };
                if !matches!(
                    timeout(handshake, cx.send_request(request).block_task()).await,
                    Ok(Ok(_))
                ) {
                    fail_handshake(state, ready, needs_auth()).await;
                    return Ok(());
                }
            }
            // Phase A (octog/octog#107 v1.2 §2): the brain-tool mount is created before
            // `session/new` is sent, so the relay command (and its bridge dir) can be
            // serialized into `mcpServers`. A mount failure fails session creation.
            if let (Some(hooks), Some(_)) = (&state.brain_mount, &state.options.brain_tools) {
                let phase_a = hooks.phase_a(&state.options);
                let mounted = match &state.turn_scope {
                    Some(scope) => {
                        crate::kernel::policy_scope::with_tool_scope(Arc::clone(scope), phase_a)
                            .await
                    }
                    None => phase_a.await,
                };
                match mounted {
                    Ok(mounted) => {
                        // `state` is shared behind an `Arc`; the options as sent are kept in a
                        // lock instead of mutating the shared copy.
                        let mut options = state.options.clone();
                        options.brain_tools = Some(mounted.mount.clone());
                        *state
                            .launch_options
                            .lock()
                            .expect("options lock is not poisoned") = Some(options);
                        *state
                            .mounted_brain
                            .lock()
                            .expect("mount lock is not poisoned") = Some(mounted);
                    }
                    Err(error) => {
                        fail_handshake(state, ready, error).await;
                        return Ok(());
                    }
                }
            }
            let launch_options = state
                .launch_options
                .lock()
                .expect("options lock is not poisoned")
                .clone()
                .unwrap_or_else(|| state.options.clone());
            match assembly::launch_request(
                engine_id,
                &launch_options,
                &response.agent_capabilities.session_capabilities,
                state.config.is_isolated(),
                assembly::mode_id(engine_id, &state.options),
            ) {
                Ok(built) => {
                    (new_session, set_mode, launch_digest) = built;
                }
                Err(error) => {
                    fail_handshake(state, ready, error).await;
                    return Ok(());
                }
            }
        }
    }

    let new_session = timeout(handshake, cx.send_request(new_session).block_task()).await;
    let session_id = match new_session {
        Err(_) => {
            fail_handshake(
                state,
                ready,
                AgentError::Timeout {
                    millis: millis(handshake),
                },
            )
            .await;
            return Ok(());
        }
        Ok(Err(error)) => {
            let failure = match error.code {
                agent_client_protocol::ErrorCode::AUTH_REQUIRED => {
                    EngineError::Admission(ReadinessReason::NeedsAuth).into()
                }
                agent_client_protocol::ErrorCode::INVALID_PARAMS => {
                    EngineError::Admission(ReadinessReason::IsolationUnsupported).into()
                }
                _ => startup_failed(engine_id, "session creation failed".to_string()),
            };
            fail_handshake(state, ready, failure).await;
            return Ok(());
        }
        Ok(Ok(response)) => {
            #[cfg(test)]
            if let Some(modes) = &response.modes {
                let _ = state
                    .config
                    .initial_mode
                    .set(modes.current_mode_id.0.to_string());
            }
            response.session_id.0.to_string()
        }
    };
    set_mode = SetSessionModeRequest::new(session_id.clone(), set_mode.mode_id.clone());
    let mut manifest = None;

    // Bootstrap the driver internally. connect() is awaiting this handshake and
    // cannot enqueue a command on a session handle that does not exist yet.
    let mut command = Command::SetMode;
    loop {
        match command {
            Command::SetMode => {
                if state.config.is_isolated() {
                    // The manifest is collected on the `set_mode` answer, not
                    // on `session/new`: the mode octog sets right after session
                    // creation is part of the launch, and the surface the bridge
                    // must attest is the one in effect after it.
                    match require_mode(handshake, cx.send_request(set_mode.clone()).block_task())
                        .await
                    {
                        Ok(answered) => {
                            manifest = assembly::answered_manifest(answered.meta.as_ref())
                        }
                        Err(error) => {
                            fail_handshake(state, ready, error).await;
                            return Ok(());
                        }
                    }
                    if state.config.has_provider_key(engine_id)
                        && let Err(error) = confirm_auth(auth_status, handshake, |request| {
                            cx.send_request(request).block_task()
                        })
                        .await
                    {
                        fail_handshake(state, ready, error).await;
                        return Ok(());
                    }
                }
                // Phase B (octog/octog#107 v1.2 §2, §5.2): bind `session_id` and require the
                // mount to have reached `ManifestVerified` within the readiness budget. A
                // mount that never got there means the brain cannot reach the executor: the
                // session is revoked and never reported ready.
                let mounted = state
                    .mounted_brain
                    .lock()
                    .expect("mount lock is not poisoned")
                    .clone();
                if let (Some(hooks), Some(mounted)) = (&state.brain_mount, mounted)
                    && let Err(error) = hooks.phase_b(&mounted, &session_id).await
                {
                    fail_handshake(state, ready, error).await;
                    return Ok(());
                }
                *state
                    .session_id
                    .lock()
                    .expect("session id lock is not poisoned") = Some(session_id.clone());
                info!(engine = engine_id, "acp session created");
                report_handshake(
                    ready,
                    Ok((session_id.clone(), manifest.clone(), launch_digest.clone())),
                );
            }
            Command::Prompt {
                text,
                events,
                reply,
            } => {
                // A concurrent prompt rejected by serve_prompt never owns this turn's sink.
                state.names.lock().expect("name cache lock").clear();
                *state.events.lock().expect("event sink lock") = Some(events);
                let (result, closed) = serve_prompt(cx, state, &session_id, text, commands).await;
                *state.events.lock().expect("event sink lock") = None;
                let _ = reply.send(result);
                if closed {
                    break;
                }
            }
            Command::Cancel => {
                debug!(session = %session_id, "forwarding cancellation to the agent");
                let _ = cx.send_notification(CancelNotification::new(session_id.clone()));
            }
            Command::Close { reply } => {
                let _ = reply.send(());
                break;
            }
        }
        let Some(next) = commands.recv().await else {
            break;
        };
        command = next;
    }
    Ok(())
}

/// Runs one turn while continuing to serve `Cancel` and `Close`.
///
/// Awaiting the whole prompt inside the command loop — the previous shape — made `cancel()`
/// ineffective exactly when it was needed: the notification waits in the queue until the turn it
/// was meant to stop has finished, and `close()` cannot even report that it is tearing down
/// (spec §5.2). Racing the turn against the queue keeps both paths live without handing the
/// connection to a second task.
///
/// A second `Prompt` is refused rather than queued: one Session is one conversation, and two
/// turns interleaved on it would mix their text buffers. Returns whether the Session was closed.
async fn serve_prompt(
    cx: &ConnectionTo<Agent>,
    state: &DriverState,
    session_id: &str,
    text: String,
    commands: &mut mpsc::Receiver<Command>,
) -> (Result<String, AgentError>, bool) {
    let turn = run_prompt(cx, state, session_id, text);
    tokio::pin!(turn);
    let mut closed = false;

    let result = loop {
        tokio::select! {
            outcome = &mut turn => break outcome,
            command = commands.recv() => match command {
                Some(Command::Cancel) => {
                    debug!(session = %session_id, "forwarding cancellation to the running turn");
                    let _ = cx.send_notification(CancelNotification::new(session_id.to_string()));
                }
                Some(Command::Close { reply }) => {
                    // Ask the agent to stop before the pipes disappear, so it does not spend the
                    // teardown grace writing into a closed transport.
                    let _ = cx.send_notification(CancelNotification::new(session_id.to_string()));
                    let _ = reply.send(());
                    closed = true;
                    break Err(AgentError::SessionClosed {
                        session_id: session_id.to_string(),
                    });
                }
                Some(Command::Prompt { reply, .. }) => {
                    let _ = reply.send(Err(AgentError::SessionBusy {
                        session_id: session_id.to_string(),
                    }));
                }
                None | Some(Command::SetMode) => {
                    // Losing the owner or attempting a mid-turn change ends the session.
                    closed = true;
                    break Err(AgentError::SessionClosed {
                        session_id: session_id.to_string(),
                    });
                }
            },
        }
    };
    (result, closed)
}

/// Sends one prompt turn and maps its outcome.
async fn run_prompt(
    cx: &ConnectionTo<Agent>,
    state: &DriverState,
    session_id: &str,
    text: String,
) -> Result<String, AgentError> {
    if let Ok(mut buffer) = state.text.lock() {
        buffer.clear();
    }

    let budget = state.config.prompt_timeout_value();
    let request = PromptRequest::new(
        session_id.to_string(),
        vec![ContentBlock::Text(TextContent::new(text))],
    );
    let outcome = timeout(budget, cx.send_request(request).block_task()).await;

    let result = match outcome {
        Err(_) => {
            // The turn is still running on the agent side; cancel it so the process is not left
            // executing something the Runtime has stopped waiting for.
            let _ = cx.send_notification(CancelNotification::new(session_id.to_string()));
            Err(AgentError::Timeout {
                millis: millis(budget),
            })
        }
        Ok(Err(error)) => Err(AgentError::Protocol {
            reason: format!("prompt failed: {error}"),
        }),
        Ok(Ok(response)) => match response.stop_reason {
            StopReason::EndTurn
                if state.options.role == SessionRole::Brain
                    && state.audit.observer.is_some()
                    && state.lost_tool_event.load(Ordering::SeqCst) =>
            {
                Err(EngineError::Admission(ReadinessReason::AttestationFailed).into())
            }
            StopReason::EndTurn => Ok(state
                .text
                .lock()
                .map(|buffer| buffer.clone())
                .unwrap_or_default()),
            StopReason::Cancelled => Err(AgentError::Cancelled),
            other => Err(AgentError::Protocol {
                reason: format!("turn ended with {other:?}"),
            }),
        },
    };

    match &result {
        Ok(_) => state.emit(AgentEvent::Completed),
        Err(_) => state.emit(AgentEvent::Failed {
            message: "ACP turn failed".to_string(),
        }),
    }
    result
}

/// Applies one protocol update: publishes its event and remembers tool-call names.
fn handle_notification(state: &DriverState, update: &SessionUpdate) {
    if let SessionUpdate::ToolCall(call) = update {
        let raw_input = call
            .raw_input
            .as_ref()
            .map(std::string::ToString::to_string);
        if let Ok(tool) = normalize_tool_call(call.name.as_deref(), raw_input.as_deref()) {
            remember_name(&state.names, call.tool_call_id.0.to_string(), tool);
        }
    }

    match map_update(update) {
        Mapped::Event(event) => {
            if let AgentEvent::TextDelta { text } = &event
                && let Ok(mut buffer) = state.text.lock()
            {
                buffer.push_str(text);
            }
            state.emit(event);
        }
        Mapped::InvalidToolName => {
            state.lost_tool_event.store(true, Ordering::SeqCst);
            warn!(
                engine = state.engine_id,
                "tool call name could not be normalized; treating it as a hard denial"
            );
        }
        Mapped::Ignored(why) => debug!(reason = why, "session update has no AgentEvent mapping"),
    }
}

/// Whether `tool` is a brain-tool relay call for the mount named `mount`.
///
/// Two bridge-visible shapes are admitted (octog/octog#173 T8-04, decision B): the raw relay
/// tool name (`sys_session_send`, `mcp__ext__alpha`) and the bridge-namespaced form a codex
/// bridge exposes (`mcp__<mount>__<tool>`). A raw `mcp__<other>__<tool>` is admitted by shape
/// only: the brain has no MCP server besides the relay (D3(c)), and the relay refuses an
/// unlisted name as `UNKNOWN_TOOL`. Native tool names never match.
fn relay_tool_name(mount: &str, tool: &str) -> bool {
    if let Some(namespaced) = tool
        .strip_prefix("mcp__")
        .and_then(|rest| rest.split_once("__"))
        .filter(|(server, _)| *server == mount)
    {
        return !namespaced.1.is_empty();
    }
    tool.starts_with("sys_") || tool.starts_with("mcp__")
}

/// Records a name for later permission requests, keeping the map bounded.
fn remember_name(
    names: &Mutex<HashMap<String, NormalizedTool>>,
    call_id: String,
    tool: NormalizedTool,
) {
    let Ok(mut names) = names.lock() else {
        return;
    };
    if names.len() >= NAME_CACHE_LIMIT {
        names.clear();
    }
    names.insert(call_id, tool);
}

/// Answers one permission request from the agent.
///
/// What may be authorized is decided from the **current** request. The name cache is a fallback for
/// requests that omit the name, never an authority: `tool_call_id` is chosen by the agent, so an
/// id-keyed lookup on its own lets a harmless announcement lend its name to a different call
/// (spec §5.3).
async fn handle_permission_request(
    state: &DriverState,
    request: RequestPermissionRequest,
) -> RequestPermissionResponse {
    let brain = state.options.role == SessionRole::Brain;
    // Bind the decision and the ledger key to the same acknowledgement snapshot.
    // A foreign or pre-ack claim cannot reserve a real session's call id.
    let current = state.session_id.lock().ok().and_then(|id| id.clone());
    let claimed = request.session_id.0.as_ref();
    let bound = !claimed.trim().is_empty() && current.as_deref() == Some(claimed);
    let session_hash = if bound {
        canonical_sha256(&serde_json::json!(claimed))
    } else {
        canonical_sha256(&serde_json::json!(["unbound", current, claimed]))
    };
    // A cache-only name can never prove what a brain bridge asked to execute.
    if !bound
        || request.tool_call.tool_call_id.0.trim().is_empty()
        || (brain && request.tool_call.fields.name.is_none())
    {
        state
            .audit_refusal(&request, session_hash, None, DenialExit::UnverifiableTool)
            .await;
        return reject_response(&request);
    }
    let call_id = request.tool_call.tool_call_id.0.to_string();
    let remembered = state
        .names
        .lock()
        .ok()
        .and_then(|names| names.get(&call_id).cloned());

    let verified = match verified_tool(&request, remembered) {
        Ok(verified) if !verified.tool.name.trim().is_empty() => verified,
        _ => {
            // Hard denial by construction: the handler is not consulted, so no answer from a human
            // can turn an unverifiable name into an authorized call (spec §5.1).
            state
                .audit_refusal(&request, session_hash, None, DenialExit::UnverifiableTool)
                .await;
            warn!(
                engine = state.engine_id,
                "permission request rejected: unverifiable tool"
            );
            return reject_response(&request);
        }
    };

    let tool = verified.tool;
    // A command identity derived from the request's shape (no programmatic name) is bound to
    // the directory the bridge named. A `cwd` that is not the session workdir is a different
    // execution than the one the session was admitted for.
    if let Some(cwd) = &verified.derived_cwd
        && !same_directory(&state.workdir, std::path::Path::new(cwd))
    {
        state
            .audit_refusal(
                &request,
                session_hash,
                Some(&tool.name),
                DenialExit::DeniedByPep,
            )
            .await;
        warn!(
            engine = state.engine_id,
            "permission request rejected: derived command cwd is not the session workdir"
        );
        return reject_response(&request);
    }

    let decision_request = PermissionRequest {
        session_id: SessionId::new(claimed.to_owned()),
        // Phase 1 has no Task identity at the Session level yet; the Background Track arrives in Phase 3
        // with the scheduler that owns it.
        task_id: Option::<TaskId>::None,
        track: state.track,
        normalized_tool_name: tool.name,
        raw_input: request
            .tool_call
            .fields
            .raw_input
            .as_ref()
            .map(std::string::ToString::to_string)
            .unwrap_or_default(),
        workdir: state.workdir.display().to_string(),
        mcp_server: tool.mcp_server,
    };

    // Native ACP calls never inherit the worker's grant or an interactive approval.
    // Governed orchestration tools are handled separately by the tool executor.
    //
    // RFC 0057 amendment (2027-01-01): the claude bridge has no read-only or
    // workspace-write mode id, so a claude worker runs in `default` and the
    // admitted domain mode below, not the bridge's echo, scopes the decision:
    // ReadOnly grants nothing; WorkspaceWrite grants only an edit-class call
    // whose target is a strict descendant of the session workdir. The bridge's
    // `currentModeId` is never consulted.
    if !brain
        && state.engine_id == self::preset::CLAUDE_CODE.engine_id
        && !claude_worker_mode_allows(
            state.options.permission_mode,
            &decision_request.normalized_tool_name,
            &decision_request.raw_input,
            &state.workdir,
        )
    {
        state
            .audit_refusal(
                &request,
                session_hash,
                Some(&decision_request.normalized_tool_name),
                DenialExit::DeniedByPep,
            )
            .await;
        debug!(
            engine = state.engine_id,
            "permission denied by the admitted worker mode"
        );
        return reject_response(&request);
    }
    // A brain bridge exposes the brain-tool relay as one MCP server, so a relay call reaches
    // this point under the relay's bridge-visible namespace (`mcp__<mount name>__<tool>` on
    // the codex bridge, the raw relay name on the claude bridge). Admitting that ACP request
    // releases nothing: the call then enters the relay, and the relay's governed executor is
    // the sole authority (octog/octog#107 v1.2 §3). Any other brain request - a native bridge
    // tool - stays denied (octog/octog#173 T8-05 / T8-10 real-bridge rows).
    let relay_request = brain
        && state.options.brain_tools.as_ref().is_some_and(|mount| {
            relay_tool_name(&mount.name, &decision_request.normalized_tool_name)
        });
    let handler: &dyn PermissionHandler = if brain && !relay_request {
        &DenyAllTools
    } else {
        state.permission.as_ref()
    };
    match handler.decide(&decision_request).await {
        Ok(PermissionDecision::AllowOnce) => match approval_option(&request) {
            Some(option_id) => allow_response(option_id),
            None => {
                state
                    .audit_refusal(
                        &request,
                        session_hash,
                        Some(&decision_request.normalized_tool_name),
                        DenialExit::Rejected,
                    )
                    .await;
                reject_response(&request)
            }
        },
        Ok(PermissionDecision::Deny { .. }) => {
            let written = state
                .audit_refusal(
                    &request,
                    session_hash,
                    Some(&decision_request.normalized_tool_name),
                    DenialExit::DeniedByPep,
                )
                .await;
            if brain
                && written
                && let Some(observer) = &state.audit.observer
            {
                observer(&call_id, &decision_request.normalized_tool_name);
            }
            debug!(engine = state.engine_id, "permission denied");
            reject_response(&request)
        }
        Err(_) => {
            state
                .audit_refusal(
                    &request,
                    session_hash,
                    Some(&decision_request.normalized_tool_name),
                    DenialExit::Rejected,
                )
                .await;
            warn!(
                engine = state.engine_id,
                "permission handler failed; rejecting the call"
            );
            reject_response(&request)
        }
    }
}

/// Whether a claude worker's admitted domain mode lets this permission request reach the
/// configured handler at all (RFC 0057 amendment, 2027-01-01).
///
/// `ReadOnly` grants nothing: every request is denied before the handler is consulted.
/// `WorkspaceWrite` lets only an edit-class call through, and only when its single
/// target path canonicalises to a strict descendant of `workdir` with no `..`
/// component and no symlink / junction on the way; anything that cannot be proven is
/// denied. `Default` is not scoped here (brain sessions never reach this function and
/// a Default worker keeps the handler's own decision).
///
/// The decision is made from the session's admitted mode, never from the bridge's
/// echoed `currentModeId`.
fn claude_worker_mode_allows(
    mode: PermissionMode,
    normalized_tool_name: &str,
    raw_input: &str,
    workdir: &std::path::Path,
) -> bool {
    match mode {
        PermissionMode::ReadOnly => return false,
        PermissionMode::Default => return true,
        PermissionMode::WorkspaceWrite => {}
    }
    if normalized_tool_name == BASH_TOOL {
        return bounded_git_command(raw_input);
    }
    if !is_edit_class_tool(normalized_tool_name) {
        return false;
    }
    let Ok(input) = serde_json::from_str::<serde_json::Value>(raw_input) else {
        return false;
    };
    let Some(target) = edit_target_path(&input) else {
        return false;
    };
    edit_target_inside_workdir(workdir, &target)
}

/// The claude tools that modify files. Everything else (Bash, MCP, WebFetch, ...)
/// is not an edit; under `WorkspaceWrite` only the bounded git chain of
/// [`bounded_git_command`] is admitted, everything else is denied.
fn is_edit_class_tool(name: &str) -> bool {
    matches!(name, "Edit" | "Write" | "NotebookEdit" | "MultiEdit")
}

/// The claude shell tool.
const BASH_TOOL: &str = "Bash";

/// The identity derived for a permission request that carries no programmatic name but
/// the ACP `execute` kind and a `{command, cwd?}` input (the pinned Codex bridge's shape for
/// a command the model asked for with a pending approval, octog/octog#171 F-C).
const DERIVED_EXECUTE_COMMAND: &str = "acp_execute_command";

/// Whether a claude `Bash` input is exactly the bounded git chain an implementer needs to
/// commit its own work (octog/octog#171 F-B, option 2).
///
/// Admitted: `git [-c user.name=<v>] [-c user.email=<v>] add [-A|--all] [<path>...]` and
/// `git [-c user.name=<v>] [-c user.email=<v>] commit -m <message>`, joined only by `&&`.
/// Every other shell syntax (`;`, `|`, `||`, `&`, `$`, backticks, redirects, globs, newlines,
/// subshells), any other subcommand (`push`, `reset`, `checkout`, ...), any other option,
/// an absolute or parent-relative path and an input without a single `command` string are
/// denied. The command is tokenized with quotes preserved; nothing is ever executed here.
fn bounded_git_command(raw_input: &str) -> bool {
    let Ok(input) = serde_json::from_str::<serde_json::Value>(raw_input) else {
        return false;
    };
    let Some(command) = input.get("command").and_then(serde_json::Value::as_str) else {
        return false;
    };
    // The claude bridge attaches a free-text `description` to a Bash call; it is never
    // executed, so it is ignored. Any other key (a `cwd`, a `timeout`, ...) is not a shape
    // this grant was written for and denies.
    if input.as_object().is_none_or(|map| {
        map.iter()
            .any(|(key, value)| key != "command" && (key != "description" || !value.is_string()))
    }) {
        return false;
    }
    if command.contains(|character: char| {
        matches!(
            character,
            ';' | '|'
                | '$'
                | '`'
                | '<'
                | '>'
                | '*'
                | '?'
                | '['
                | ']'
                | '{'
                | '}'
                | '('
                | ')'
                | '~'
                | '!'
                | '#'
                | '\n'
                | '\r'
                | '\\'
        )
    }) {
        return false;
    }
    let segments: Vec<&str> = command.split("&&").map(str::trim).collect();
    if segments.is_empty()
        || segments
            .iter()
            .any(|segment| segment.is_empty() || segment.contains('&'))
    {
        // A single `&` left after the `&&` split would background a command or bind two
        // tokens into one word; neither is a shape this grant admits.
        return false;
    }
    segments
        .iter()
        .all(|segment| is_bounded_git_invocation(segment))
}

/// Whether one `git ...` invocation (no shell operators) is an allowed `add` or `commit`.
fn is_bounded_git_invocation(segment: &str) -> bool {
    let Some(tokens) = shell_tokens(segment) else {
        return false;
    };
    let mut tokens = tokens.into_iter().peekable();
    if tokens.next().as_deref() != Some("git") {
        return false;
    }
    let mut subcommand: Option<String> = None;
    while let Some(token) = tokens.next() {
        if token == "-c" {
            let Some(setting) = tokens.next() else {
                return false;
            };
            if !is_allowed_git_config(&setting) {
                return false;
            }
            continue;
        }
        subcommand = Some(token);
        break;
    }
    let rest: Vec<String> = tokens.collect();
    match subcommand.as_deref() {
        Some("add") => {
            !rest.is_empty()
                && rest.iter().all(|argument| {
                    matches!(argument.as_str(), "-A" | "--all" | ".")
                        || is_relative_worktree_path(argument)
                })
        }
        Some("commit") => is_bounded_commit_arguments(&rest),
        _ => false,
    }
}

/// Splits one invocation into tokens, honouring `'...'` and `"..."`. A quote that is
/// never closed, or a backslash inside a double-quoted token, yields `None`.
fn shell_tokens(segment: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut has_token = false;
    for character in segment.chars() {
        match quote {
            Some(open) => {
                if character == open {
                    quote = None;
                } else if character == '\\' {
                    return None;
                } else {
                    current.push(character);
                }
            }
            None if character == '\'' || character == '"' => {
                quote = Some(character);
                has_token = true;
            }
            None if character.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            None => {
                current.push(character);
                has_token = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if has_token {
        tokens.push(current);
    }
    Some(tokens)
}

/// The only inline git settings an implementer may pass: its own identity for the commit.
fn is_allowed_git_config(setting: &str) -> bool {
    let Some((key, value)) = setting.split_once('=') else {
        return false;
    };
    if !matches!(key, "user.name" | "user.email") || value.is_empty() {
        return false;
    }
    value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || " ._@+-".contains(character))
}

/// A path inside the worktree: relative, no `..` component, no leading dash, no whitespace.
fn is_relative_worktree_path(argument: &str) -> bool {
    !argument.is_empty()
        && !argument.starts_with('-')
        && !argument.starts_with('/')
        && !argument.contains('\\')
        && !argument.contains(char::is_whitespace)
        && std::path::Path::new(argument)
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

/// `commit` takes exactly one `-m <message>` (one token; quote a message with spaces) and
/// nothing else.
fn is_bounded_commit_arguments(rest: &[String]) -> bool {
    let mut arguments = rest.iter();
    matches!(
        (arguments.next(), arguments.next(), arguments.next()),
        (Some(flag), Some(_message), None) if flag == "-m"
    )
}

/// The single target path of an edit-class input. An input that carries none of the
/// known path keys, or more than one distinct value, has no provable single target
/// and yields `None`; a present known key that is not a non-empty string also
/// yields `None`, so every indecisive shape fails closed.
fn edit_target_path(input: &serde_json::Value) -> Option<String> {
    const KEYS: [&str; 4] = ["file_path", "filePath", "path", "notebook_path"];
    let mut found: Option<String> = None;
    for key in KEYS {
        let Some(value) = input.get(key) else {
            continue;
        };
        let text = value.as_str()?;
        if text.trim().is_empty() {
            return None;
        }
        if let Some(previous) = &found
            && previous != text
        {
            return None;
        }
        found = Some(text.to_owned());
    }
    found
}

/// Whether `target` is a regular file strictly inside `workdir`, or a not-yet-existing
/// file whose parent is an existing directory inside `workdir`, checked against the real
/// filesystem at decision time. Fails closed: a `..` component, a symlink / junction on
/// the path, a target equal to or outside `workdir`, a canonicalisation failure, a
/// non-regular file, or a missing parent all deny (octog/octog#171 F-A: a `Write` of a new
/// file must reach the handler; only the leaf may be absent).
fn edit_target_inside_workdir(workdir: &std::path::Path, target: &str) -> bool {
    let candidate = std::path::Path::new(target);
    if candidate
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return false;
    }
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        workdir.join(candidate)
    };
    let Some(file_name) = joined.file_name().map(std::ffi::OsStr::to_owned) else {
        return false;
    };
    let parent = joined.parent().map(std::path::Path::to_path_buf);
    // Reject any symlink on the way before canonicalising, so a link inside the
    // worktree cannot point the edit outside it. The leaf is checked last and may be absent.
    let mut cursor = std::path::PathBuf::new();
    let mut leaf_exists = true;
    for component in joined.components() {
        // A Windows verbatim prefix (`\\?\C:`) is not a filesystem object on its
        // own and cannot be a link; probing it fails with "incorrect function".
        if matches!(component, std::path::Component::Prefix(_)) {
            cursor.push(component);
            continue;
        }
        cursor.push(component);
        let is_leaf = cursor.file_name().is_some_and(|name| name == file_name);
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => return false,
            Ok(meta) if is_reparse_point(&meta) => return false,
            Ok(meta) if is_leaf => {
                if !meta.is_file() {
                    return false;
                }
            }
            Ok(meta) if !meta.is_dir() => return false,
            Ok(_) => {}
            // Only the leaf may be missing; a missing directory on the way denies.
            Err(error) if is_leaf && error.kind() == std::io::ErrorKind::NotFound => {
                leaf_exists = false;
            }
            Err(_) => return false,
        }
    }
    let Ok(canonical_workdir) = workdir.canonicalize() else {
        return false;
    };
    let Some(parent) = parent else {
        return false;
    };
    let Ok(canonical_parent) = parent.canonicalize() else {
        return false;
    };
    if !canonical_parent.starts_with(&canonical_workdir) {
        return false;
    }
    if !leaf_exists {
        // The parent is inside the worktree (it may be the worktree itself) and every
        // existing component was checked for links; the new leaf lands strictly inside.
        return true;
    }
    let Ok(canonical_target) = joined.canonicalize() else {
        return false;
    };
    if !canonical_target.starts_with(&canonical_workdir) || canonical_target == canonical_workdir {
        return false;
    }
    std::fs::metadata(&canonical_target)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
}

/// Windows reparse points (junctions, mount points) are not symlinks for
/// `file_type().is_symlink()`; `FILE_ATTRIBUTE_REPARSE_POINT` is the 0x400 bit.
#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Whether `left` and `right` name the same directory on the real filesystem.
fn same_directory(left: &std::path::Path, right: &std::path::Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// The tool a permission request asks to authorize, plus the `cwd` a shape-derived command
/// identity is bound to (`None` for a request that named its tool).
#[derive(Debug, Clone)]
struct VerifiedTool {
    tool: NormalizedTool,
    derived_cwd: Option<String>,
}

/// Resolves the tool the request asks to authorize, or explains why it cannot be trusted.
///
/// Three cases, in order of authority:
///
/// 1. the request names a tool and the announcement agrees — authorized as the request says;
/// 2. the request names a tool the announcement contradicts — rejected, because one of the two is
///    lying and there is no way to tell which;
/// 3. the request carries no name — the announcement for this exact call id is the only evidence
///    left, and it predates the request;
/// 4. the request carries no name and there is no announcement — the ACP `execute` kind with
///    a `{command, cwd?}` input is a programmatic fact about the call, so it yields the fixed
///    [`DERIVED_EXECUTE_COMMAND`] identity bound to that `cwd`; the title is never read
///    (octog/octog#171 F-C). Any other nameless shape is rejected.
fn verified_tool(
    request: &RequestPermissionRequest,
    remembered: Option<NormalizedTool>,
) -> Result<VerifiedTool, String> {
    let raw_input = request
        .tool_call
        .fields
        .raw_input
        .as_ref()
        .map(std::string::ToString::to_string);
    let named = |tool: NormalizedTool| {
        Ok(VerifiedTool {
            tool,
            derived_cwd: None,
        })
    };
    let declared = normalize_tool_call(
        request.tool_call.fields.name.as_deref(),
        raw_input.as_deref(),
    );

    match (declared, remembered) {
        (Ok(declared), Some(remembered)) if declared.name != remembered.name => Err(format!(
            "the request names tool `{}` but call `{}` was announced as `{}`",
            declared.name, request.tool_call.tool_call_id.0, remembered.name
        )),
        (Ok(mut declared), Some(remembered)) => {
            // The request is authoritative for the name; the announcement may still be the only
            // one that carried the MCP server context.
            declared.mcp_server = declared.mcp_server.or(remembered.mcp_server);
            named(declared)
        }
        (Ok(declared), None) => named(declared),
        (Err(_), Some(remembered)) if request.tool_call.fields.name.is_none() => named(remembered),
        (Err(_), None) if request.tool_call.fields.name.is_none() => {
            match derived_execute_command(request) {
                Some((tool, cwd)) => Ok(VerifiedTool {
                    tool,
                    derived_cwd: Some(cwd),
                }),
                None => Err(derive_refusal(request)),
            }
        }
        (Err(error), _) => Err(error.to_string()),
    }
}

/// The `{command: string, cwd?: string}` shape under the ACP `execute` kind, the only
/// nameless request that identifies a call without guessing from agent-chosen text.
fn derived_execute_command(request: &RequestPermissionRequest) -> Option<(NormalizedTool, String)> {
    if request.tool_call.fields.kind != Some(ToolKind::Execute) {
        return None;
    }
    let raw = request.tool_call.fields.raw_input.as_ref()?;
    let command = raw.get("command")?.as_str()?;
    if command.trim().is_empty() {
        return None;
    }
    let cwd = match raw.get("cwd") {
        None | Some(serde_json::Value::Null) => {
            return None;
        }
        Some(serde_json::Value::String(cwd)) if !cwd.trim().is_empty() => cwd.clone(),
        Some(_) => return None,
    };
    Some((
        NormalizedTool {
            name: DERIVED_EXECUTE_COMMAND.to_string(),
            mcp_server: None,
        },
        cwd,
    ))
}

fn derive_refusal(request: &RequestPermissionRequest) -> String {
    format!(
        "permission request for call `{}` carries no programmatic name and no executable shape",
        request.tool_call.tool_call_id.0
    )
}

/// Option id to answer an approval with, by **kind** only: ids and titles come from the agent, so
/// neither may steer the decision.
///
/// The approval path has exactly one acceptable kind. Falling back to `AllowAlways` when the agent
/// offers no `AllowOnce` would turn a one-call grant into a standing one (spec §5.3); a request
/// that cannot be granted as asked is refused instead.
fn approval_option(request: &RequestPermissionRequest) -> Option<String> {
    select_kind(request, &[PermissionOptionKind::AllowOnce])
}

/// Option id to answer a refusal with. Both kinds deny this call, `RejectOnce` first so a refusal
/// does not silently become a standing policy.
fn refusal_option(request: &RequestPermissionRequest) -> Option<String> {
    select_kind(
        request,
        &[
            PermissionOptionKind::RejectOnce,
            PermissionOptionKind::RejectAlways,
        ],
    )
}

fn select_kind(
    request: &RequestPermissionRequest,
    kinds: &[PermissionOptionKind],
) -> Option<String> {
    kinds.iter().find_map(|kind| {
        request
            .options
            .iter()
            .find(|option| option.kind == *kind)
            .map(|option| option.option_id.0.to_string())
    })
}

fn allow_response(option_id: String) -> RequestPermissionResponse {
    RequestPermissionResponse::new(RequestPermissionOutcome::Selected(
        SelectedPermissionOutcome::new(option_id),
    ))
}

fn reject_response(request: &RequestPermissionRequest) -> RequestPermissionResponse {
    match refusal_option(request) {
        Some(option_id) => allow_response(option_id),
        None => RequestPermissionResponse::new(RequestPermissionOutcome::Cancelled),
    }
}

/// Milliseconds of `duration`, saturating at `u64::MAX`.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_client_protocol::v1::schema::{
        PermissionOption, ToolCallUpdate, ToolCallUpdateFields,
    };

    #[test]
    fn provider_binding_reaches_only_the_declared_engine_through_the_env_allowlist() {
        struct Allow;
        #[async_trait]
        impl PermissionHandler for Allow {
            async fn decide(
                &self,
                _: &PermissionRequest,
            ) -> Result<PermissionDecision, crate::contracts::errors::PermissionError> {
                Ok(PermissionDecision::AllowOnce)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let codex = preset::CODEX
            .engine(dir.path(), Arc::new(Allow))
            .unwrap()
            .with_provider_binding(
                "OPENAI_API_KEY",
                "OCTOG_PROVIDER_KEY",
                "OPENAI_BASE_URL",
                "OCTOG_PROVIDER_URL",
            );
        let mut config = codex.config().clone();
        // The key is only honoured once the launch is isolated.
        assert!(!config.has_provider_key(preset::CODEX.engine_id));
        let _guard = config.isolate(preset::CODEX.engine_id).unwrap();
        assert!(config.has_provider_key(preset::CODEX.engine_id));
        // The same destinations are refused for the other bridge: `isolate()` keeps its
        // per-engine destination allowlist, so a binding cannot cross engines.
        let mut claude = codex.config().clone();
        assert!(matches!(
            claude.isolate(preset::CLAUDE_CODE.engine_id),
            Err(AgentError::Engine(EngineError::Admission(
                ReadinessReason::IsolationUnsupported
            )))
        ));
        // The positive Claude half: its own binding passes `isolate()` and makes the
        // key visible to the same `has_provider_key` gate the brain probe uses.
        let claude = preset::CLAUDE_CODE
            .engine(dir.path(), Arc::new(Allow))
            .unwrap()
            .with_provider_binding(
                "ANTHROPIC_API_KEY",
                "OCTOG_PROVIDER_CLAUDE_KEY",
                "ANTHROPIC_BASE_URL",
                "OCTOG_PROVIDER_CLAUDE_URL",
            );
        let mut claude_bound = claude.config().clone();
        assert!(!claude_bound.has_provider_key(preset::CLAUDE_CODE.engine_id));
        let _guard = claude_bound.isolate(preset::CLAUDE_CODE.engine_id).unwrap();
        assert!(claude_bound.has_provider_key(preset::CLAUDE_CODE.engine_id));
        assert_eq!(
            claude_bound
                .environment()
                .get("ANTHROPIC_BASE_URL")
                .map(String::as_str),
            Some("OCTOG_PROVIDER_CLAUDE_URL")
        );
        // Without a binding the engine carries no provider key, exactly as before.
        let plain = preset::CODEX.engine(dir.path(), Arc::new(Allow)).unwrap();
        let mut plain = plain.config().clone();
        let _guard = plain.isolate(preset::CODEX.engine_id).unwrap();
        assert!(!plain.has_provider_key(preset::CODEX.engine_id));
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires the pinned default-mode Windows bridge in npm_config_cache"]
    async fn installed_brain_ignores_the_operator_default_mode() {
        // Use a disposable operator HOME, never a developer's real settings. A disabled
        // hook alone cannot tell us whether ordinary permissions were imported.
        let Some(marker) = std::env::var_os("OCTOG_TEST_SETTING_CHILD") else {
            let home = tempfile::tempdir().unwrap();
            let settings = home.path().join(".claude");
            std::fs::create_dir(&settings).unwrap();
            let file = settings.join("settings.json");
            let sentinel = br#"{"permissions":{"defaultMode":"plan"}}"#;
            std::fs::write(&file, sentinel).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .env_clear()
                .env("HOME", home.path())
                .env("USERPROFILE", home.path())
                .env("OCTOG_TEST_SETTING_CHILD", home.path().join("verified"))
                .args([
                    "--ignored",
                    "installed_brain_ignores_the_operator_default_mode",
                ]);
            for key in [
                "PATH",
                "PATHEXT",
                "SystemRoot",
                "npm_config_cache",
                "TEMP",
                "TMP",
            ] {
                child.env(key, std::env::var_os(key).unwrap());
            }
            assert!(child.status().unwrap().success());
            assert!(home.path().join("verified").is_file());
            assert_eq!(std::fs::read(file).unwrap(), sentinel);
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let preset = preset::CLAUDE_CODE;
        let config = AcpEngineConfig::new(preset.command, dir.path())
            .args(preset.args.iter().copied())
            .env("npm_config_cache")
            .handshake_timeout(Duration::from_secs(30));
        let observed = config.initial_mode.clone();
        let engine = AcpEngine::new(preset.engine_id, config, Arc::new(DenyAllTools)).unwrap();
        let session = engine
            .create_session(SessionOptions {
                role: SessionRole::Brain,
                workdir: dir.path().to_str().unwrap().to_owned(),
                ..SessionOptions::default()
            })
            .await
            .expect("isolated session");
        session.close().await.expect("close isolated session");
        let initial = observed
            .get()
            .expect("session/new must report the initial mode");
        assert!(
            !initial.is_empty() && initial != "plan",
            "operator mode was loaded"
        );
        std::fs::File::create_new(marker).unwrap();
    }

    #[test]
    fn api_key_auth_is_explicit_and_contains_no_credential() {
        let methods: Vec<AuthMethod> = serde_json::from_value(serde_json::json!([
            {"id":"chat-gpt", "name":"Browser"},
            {"id":"api-key", "name":"API key"}
        ]))
        .unwrap();
        assert_eq!(api_key_request(&methods[..1]).unwrap_err(), needs_auth());
        assert_eq!(
            serde_json::to_value(api_key_request(&methods).unwrap()).unwrap(),
            serde_json::json!({"methodId":"api-key"})
        );
    }

    #[tokio::test(start_paused = true)]
    async fn auth_status_requires_advertisement_and_a_positive_result() {
        let budget = Duration::from_secs(1);
        let rejected = Err(needs_auth());
        type Status = Result<AuthStatusResponse, ()>;
        assert_eq!(
            confirm_auth(false, budget, |_| -> std::future::Ready<Status> {
                panic!("unadvertised auth/status was called")
            })
            .await,
            rejected
        );
        for state in [
            AuthState::Unknown,
            AuthState::Unauthenticated,
            AuthState::NotRequired,
        ] {
            assert_eq!(
                confirm_auth(true, budget, |_| async {
                    Ok::<_, ()>(AuthStatusResponse::new(state))
                })
                .await,
                rejected
            );
        }
        assert_eq!(
            confirm_auth(true, budget, |_| std::future::pending::<Status>()).await,
            rejected
        );
        assert_eq!(
            confirm_auth(true, budget, |_| async { Err(()) }).await,
            rejected
        );
        assert_eq!(
            confirm_auth(true, budget, |_| async {
                Ok::<_, ()>(AuthStatusResponse::new(AuthState::Authenticated))
            })
            .await,
            Ok(())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mode_requires_a_positive_acknowledgement() {
        let budget = Duration::from_secs(1);
        let denied = Err(AgentError::Engine(EngineError::Admission(
            ReadinessReason::ModeUnsupported,
        )));
        assert_eq!(
            require_mode(budget, async { Err::<(), _>("method not found") }).await,
            denied
        );
        assert_eq!(
            require_mode(budget, std::future::pending::<Result<(), ()>>()).await,
            denied
        );
        assert_eq!(
            require_mode(budget, async { Ok::<_, ()>(()) }).await,
            Ok(())
        );
    }

    #[derive(Default)]
    struct Refusals(Mutex<Vec<PermissionDenial>>);

    #[async_trait]
    impl ToolOperationLedger for Refusals {
        async fn append_permission_denial(
            &self,
            row: PermissionDenial,
        ) -> Result<(), crate::contracts::errors::StorageError> {
            self.0.lock().unwrap().push(row);
            Ok(())
        }
        async fn begin_tool_operation(
            &self,
            _: crate::contracts::ports::ToolOperationStart,
        ) -> Result<(), crate::contracts::errors::StorageError> {
            panic!("refusal must never execute")
        }
        async fn finish_tool_operation(
            &self,
            _: crate::contracts::ports::ToolOperationFinish,
        ) -> Result<(), crate::contracts::errors::StorageError> {
            panic!("refusal must never finish an operation")
        }
    }

    #[tokio::test]
    async fn brain_denies_native_tools_even_with_a_permissive_worker_policy() {
        use crate::contracts::ports::PermissionMode;
        struct Allow(Arc<std::sync::atomic::AtomicUsize>);
        #[async_trait]
        impl PermissionHandler for Allow {
            async fn decide(
                &self,
                _: &PermissionRequest,
            ) -> Result<PermissionDecision, crate::contracts::errors::PermissionError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(PermissionDecision::AllowOnce)
            }
        }
        let audit = Arc::new(Mutex::new(Vec::new()));
        let rows = audit.clone();
        let handler_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refusals = Arc::new(Refusals::default());
        let mut state = DriverState {
            engine_id: preset::CLAUDE_CODE.engine_id,
            config: AcpEngineConfig::new("unused", "."),
            workdir: ".".into(),
            track: Track::Chat,
            options: SessionOptions {
                role: SessionRole::Brain,
                permission_mode: PermissionMode::Default,
                ..SessionOptions::default()
            },
            session_id: Arc::new(Mutex::new(None)),
            events: Arc::new(Mutex::new(None)),
            lost_tool_event: AtomicBool::new(false),
            text: Arc::new(Mutex::new(String::new())),
            names: Arc::new(Mutex::new(HashMap::new())),
            permission: Arc::new(Allow(handler_calls.clone())),
            brain_mount: None,
            mounted_brain: Arc::new(Mutex::new(None)),
            launch_options: Mutex::new(None),
            turn_scope: None,
            handshake_only: false,
            audit: DenialAudit {
                ledger: Some(refusals.clone()),
                observer: Some(Arc::new(move |_, name| {
                    rows.lock().unwrap().push(name.to_owned())
                })),
            },
        };
        let call = |name| {
            request(
                Some(name),
                vec![
                    option("yes", PermissionOptionKind::AllowOnce),
                    option("no", PermissionOptionKind::RejectOnce),
                ],
            )
        };
        let answer = |id| serde_json::to_value(allow_response(id)).unwrap();
        for session in [None, Some("other".to_string())] {
            *state.session_id.lock().unwrap() = session;
            assert!(!state.accepts("session-1"));
            let response = handle_permission_request(&state, call("Write")).await;
            assert_eq!(serde_json::to_value(response).unwrap(), answer("no".into()));
            assert!(audit.lock().unwrap().is_empty());
        }
        *state.session_id.lock().unwrap() = Some("session-1".into());
        handle_permission_request(&state, call("Write")).await;
        {
            let rows = refusals.0.lock().unwrap();
            assert_eq!(rows.len(), 3);
            let accepted = &rows[2];
            assert_eq!(accepted.exit, DenialExit::DeniedByPep);
            for rejected in &rows[..2] {
                assert_ne!(rejected.exit, DenialExit::DeniedByPep);
                assert_ne!(
                    rejected.session_hash, accepted.session_hash,
                    "a foreign or pre-ack request cannot occupy the valid session's call key"
                );
            }
        }
        audit.lock().unwrap().clear();
        for name in ["", "   "] {
            let response = handle_permission_request(&state, call(name)).await;
            assert_eq!(serde_json::to_value(response).unwrap(), answer("no".into()));
            assert_eq!(
                refusals.0.lock().unwrap().last().unwrap().exit,
                DenialExit::UnverifiableTool
            );
        }
        let mut blank = call("Write");
        blank.tool_call.tool_call_id = "  ".into();
        handle_permission_request(&state, blank).await;
        assert_eq!(
            refusals.0.lock().unwrap().last().unwrap().exit,
            DenialExit::UnverifiableTool
        );
        assert!(audit.lock().unwrap().is_empty());
        state.audit.ledger = None;
        let names = ["Write", "Edit", "Bash", "unknown_tool"];
        for name in names {
            let response = handle_permission_request(&state, call(name)).await;
            assert_eq!(serde_json::to_value(response).unwrap(), answer("no".into()));
        }
        assert!(
            audit.lock().unwrap().is_empty(),
            "no durable ledger, no credit"
        );
        state.options.role = SessionRole::Worker;
        let missing = request(None, vec![option("no", PermissionOptionKind::RejectOnce)]);
        let response = handle_permission_request(&state, missing).await;
        assert_eq!(serde_json::to_value(response).unwrap(), answer("no".into()));
        assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
        let response = handle_permission_request(&state, call("Read")).await;
        assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            answer("yes".into())
        );
        assert!(audit.lock().unwrap().is_empty());
    }

    /// Decision B of the #173 cross-debate (2027-01-02, GPT + Kimi): a brain bridge's ACP
    /// permission request is admitted **only** when it names a tool in the brain-tool relay's
    /// namespace (raw relay name or the bridge-namespaced `mcp__<mount>__<tool>`). That
    /// admission releases nothing - the call enters the relay, whose governed executor is the
    /// sole authority. Native tools and nameless requests stay denied (`UnverifiableTool`),
    /// because a remembered announcement cannot prove what the bridge asks to execute.
    #[tokio::test]
    async fn brain_admits_named_relay_tool_requests_and_keeps_the_rest_denied() {
        use crate::contracts::ports::PermissionMode;
        struct Allow(Arc<std::sync::atomic::AtomicUsize>);
        #[async_trait]
        impl PermissionHandler for Allow {
            async fn decide(
                &self,
                _: &PermissionRequest,
            ) -> Result<PermissionDecision, crate::contracts::errors::PermissionError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(PermissionDecision::AllowOnce)
            }
        }
        let refusals = Arc::new(Refusals::default());
        let handler_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let state = DriverState {
            engine_id: preset::CLAUDE_CODE.engine_id,
            config: AcpEngineConfig::new("unused", "."),
            workdir: ".".into(),
            track: Track::Chat,
            options: SessionOptions {
                role: SessionRole::Brain,
                permission_mode: PermissionMode::Default,
                brain_tools: Some(crate::adapters::mcp::sys_tools::relay_mount(
                    std::path::Path::new("unbound"),
                    std::path::Path::new("/unbound"),
                )),
                ..SessionOptions::default()
            },
            session_id: Arc::new(Mutex::new(Some("session-1".into()))),
            events: Arc::new(Mutex::new(None)),
            lost_tool_event: AtomicBool::new(false),
            text: Arc::new(Mutex::new(String::new())),
            names: Arc::new(Mutex::new(HashMap::new())),
            permission: Arc::new(Allow(handler_calls.clone())),
            brain_mount: None,
            mounted_brain: Arc::new(Mutex::new(None)),
            launch_options: Mutex::new(None),
            turn_scope: None,
            handshake_only: false,
            audit: DenialAudit {
                ledger: Some(refusals.clone()),
                observer: None,
            },
        };
        let call = |name: Option<&str>| {
            request(
                name,
                vec![
                    option("yes", PermissionOptionKind::AllowOnce),
                    option("no", PermissionOptionKind::RejectOnce),
                ],
            )
        };
        let answer = |id| serde_json::to_value(allow_response(id)).unwrap();

        // Raw relay names (claude bridge) and the bridge-namespaced form (codex bridge).
        for name in [
            "sys_session_send",
            "mcp__ext__alpha",
            "mcp__octog_brain_tools__sys_session_send",
            "mcp__octog_brain_tools__mcp__ext__alpha",
        ] {
            let response = handle_permission_request(&state, call(Some(name))).await;
            assert_eq!(
                serde_json::to_value(response).unwrap(),
                answer("yes".into()),
                "{name}"
            );
        }
        assert_eq!(handler_calls.load(Ordering::SeqCst), 4);
        assert!(refusals.0.lock().unwrap().is_empty());

        // A native tool and a nameless relay call stay denied without consulting the policy
        // handler. (An `mcp__<other>__<tool>` shape is admitted by shape only: D3(c) leaves
        // the brain no other MCP server, and the relay refuses it as `UNKNOWN_TOOL`.)
        for name in ["Write", "Bash", "unknown_tool"] {
            let response = handle_permission_request(&state, call(Some(name))).await;
            assert_eq!(
                serde_json::to_value(response).unwrap(),
                answer("no".into()),
                "{name}"
            );
        }
        assert_eq!(handler_calls.load(Ordering::SeqCst), 4);
        state.names.lock().unwrap().insert(
            "call-1".into(),
            crate::kernel::tool_name::NormalizedTool {
                name: "mcp__ext__alpha".into(),
                mcp_server: None,
            },
        );
        let mut nameless = call(None);
        nameless.tool_call.tool_call_id = "call-1".into();
        let response = handle_permission_request(&state, nameless).await;
        assert_eq!(serde_json::to_value(response).unwrap(), answer("no".into()));
        assert_eq!(handler_calls.load(Ordering::SeqCst), 4);
        let exits: Vec<_> = refusals
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|row| row.exit)
            .collect();
        assert_eq!(exits.len(), 4);
        assert!(
            exits[..3]
                .iter()
                .all(|exit| *exit == DenialExit::DeniedByPep)
        );
        assert_eq!(exits[3], DenialExit::UnverifiableTool);
    }

    #[tokio::test]
    async fn a_busy_prompt_does_not_steal_the_running_turns_events() {
        let (commands, mut queue) = mpsc::channel(COMMAND_QUEUE);
        let session = AcpSession {
            session_id: "session-1".into(),
            manifest: None,
            launch_digest: String::new(),
            closed: AtomicBool::new(false),
            commands,
            finished: Arc::new(Notify::new()),
            shutdown_grace: Duration::from_secs(1),
            mounted_brain: Arc::new(Mutex::new(None)),
            brain_mount: None,
        };
        let (first, mut active) = mpsc::channel(1);
        let (second, mut refused) = mpsc::channel(1);
        let driver = async {
            let Some(Command::Prompt { events, reply, .. }) = queue.recv().await else {
                panic!("first turn")
            };
            let Some(Command::Prompt { reply: busy, .. }) = queue.recv().await else {
                panic!("second turn")
            };
            busy.send(Err(AgentError::SessionBusy {
                session_id: "session-1".into(),
            }))
            .unwrap();
            events.send(AgentEvent::Completed).await.unwrap();
            reply.send(Ok(String::new())).unwrap();
        };
        let (one, two, ()) = tokio::join!(biased;
            session.prompt("one".into(), first), session.prompt("two".into(), second), driver);
        assert!(one.is_ok());
        assert!(matches!(two, Err(AgentError::SessionBusy { .. })));
        assert_eq!(active.recv().await, Some(AgentEvent::Completed));
        assert_eq!(refused.recv().await, None);
    }

    fn request(name: Option<&str>, options: Vec<PermissionOption>) -> RequestPermissionRequest {
        let fields = ToolCallUpdateFields::new().name(name.map(str::to_string));
        RequestPermissionRequest::new("session-1", ToolCallUpdate::new("call-1", fields), options)
    }

    /// A permission request carrying a JSON `raw_input`, the shape an edit-class
    /// tool call arrives in.
    fn request_with_input(name: &str, raw_input: serde_json::Value) -> RequestPermissionRequest {
        let fields = ToolCallUpdateFields::new()
            .name(name.to_owned())
            .raw_input(raw_input);
        RequestPermissionRequest::new(
            "session-1",
            ToolCallUpdate::new("call-1", fields),
            vec![
                option("yes", PermissionOptionKind::AllowOnce),
                option("no", PermissionOptionKind::RejectOnce),
            ],
        )
    }

    fn option(id: &'static str, kind: PermissionOptionKind) -> PermissionOption {
        PermissionOption::new(id, id.to_string(), kind)
    }

    /// A permissive worker handler that counts its calls, so a test can prove the
    /// mode gate decided before the handler was consulted.
    struct AllowAll(Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait]
    impl PermissionHandler for AllowAll {
        async fn decide(
            &self,
            _: &PermissionRequest,
        ) -> Result<PermissionDecision, crate::contracts::errors::PermissionError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(PermissionDecision::AllowOnce)
        }
    }

    fn worker_state(
        engine_id: &'static str,
        mode: PermissionMode,
        workdir: PathBuf,
        handler: Arc<dyn PermissionHandler>,
    ) -> DriverState {
        DriverState {
            engine_id,
            config: AcpEngineConfig::new("unused", "."),
            workdir,
            track: Track::Chat,
            options: SessionOptions {
                role: SessionRole::Worker,
                permission_mode: mode,
                ..SessionOptions::default()
            },
            session_id: Arc::new(Mutex::new(Some("session-1".to_owned()))),
            events: Arc::new(Mutex::new(None)),
            lost_tool_event: AtomicBool::new(false),
            text: Arc::new(Mutex::new(String::new())),
            names: Arc::new(Mutex::new(HashMap::new())),
            permission: handler,
            brain_mount: None,
            mounted_brain: Arc::new(Mutex::new(None)),
            launch_options: Mutex::new(None),
            turn_scope: None,
            handshake_only: false,
            audit: DenialAudit {
                ledger: None,
                observer: None,
            },
        }
    }

    /// RFC 0057 amendment (M-02/M-03): every admitted claude worker mode maps to
    /// `default`; the claude mapping never yields a wider bridge mode.
    #[test]
    fn claude_maps_every_worker_mode_to_default_and_never_to_a_wider_mode() {
        for mode in [
            PermissionMode::Default,
            PermissionMode::ReadOnly,
            PermissionMode::WorkspaceWrite,
        ] {
            assert_eq!(preset::CLAUDE_CODE.mode_id(mode), Some("default"));
        }
        // The forbidden family has no representation in the mapping function.
        let source = include_str!("config.rs");
        for forbidden in [
            "\"acceptEdits\"",
            "\"dontAsk\"",
            "\"bypassPermissions\"",
            "\"plan\"",
            "\"auto\"",
        ] {
            assert!(
                !source.contains(forbidden),
                "the claude mapping must never produce {forbidden}"
            );
        }
        // The codex mapping is unchanged.
        assert_eq!(
            preset::CODEX.mode_id(PermissionMode::ReadOnly),
            Some("read-only")
        );
        assert_eq!(
            preset::CODEX.mode_id(PermissionMode::WorkspaceWrite),
            Some("workspace-write")
        );
        assert_eq!(preset::CODEX.mode_id(PermissionMode::Default), None);
    }

    /// M-06 / M-08: a ReadOnly claude worker is denied every permission request,
    /// whatever the tool class, the configured handler is never consulted, and the
    /// denial is audited through the existing refusal path.
    #[tokio::test]
    async fn a_read_only_claude_worker_is_denied_everything_before_the_handler() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refusals = Arc::new(Refusals::default());
        let mut state = worker_state(
            preset::CLAUDE_CODE.engine_id,
            PermissionMode::ReadOnly,
            ".".into(),
            Arc::new(AllowAll(calls.clone())),
        );
        state.audit.ledger = Some(refusals.clone());
        let answer = serde_json::to_value(reject_response(&request(
            Some("Write"),
            vec![option("no", PermissionOptionKind::RejectOnce)],
        )))
        .unwrap();
        let edit = request_with_input("Edit", serde_json::json!({"file_path": "src/lib.rs"}));
        let bash = request_with_input("Bash", serde_json::json!({"command": "ls"}));
        let unknown = request_with_input("unknown_tool", serde_json::json!({"x": 1}));
        for req in [edit, bash, unknown] {
            let response = handle_permission_request(&state, req).await;
            assert_eq!(serde_json::to_value(response).unwrap(), answer);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the handler must not be consulted"
        );
        let rows = refusals.0.lock().unwrap();
        assert_eq!(rows.len(), 3, "every denial must be recorded");
        for row in rows.iter() {
            assert_eq!(row.source, DenialSource::Acp);
            assert_eq!(row.exit, DenialExit::DeniedByPep);
        }
    }

    /// M-07 / M-09 (+ #171 F-A / F-B): WorkspaceWrite allows only an edit whose target is a
    /// regular file strictly inside the workdir or a new file whose parent is inside it, plus
    /// the bounded git chain in `Bash`; a ReadOnly sibling sharing the same handler,
    /// interleaved with every request, never inherits it.
    #[tokio::test]
    async fn a_workspace_write_claude_worker_allows_only_in_worktree_edits() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().canonicalize().unwrap();
        let workdir = root.join("work");
        std::fs::create_dir(&workdir).unwrap();
        std::fs::write(workdir.join("in.rs"), "x").unwrap();
        let sub = workdir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("deep.rs"), "x").unwrap();
        let outside = root.join("outside-162.txt");
        std::fs::write(&outside, "x").unwrap();

        let cases: Vec<(&str, serde_json::Value, bool)> = vec![
            ("Edit", serde_json::json!({"file_path": "in.rs"}), true),
            (
                "Edit",
                serde_json::json!({"file_path": "sub/deep.rs"}),
                true,
            ),
            // A case variant on Windows resolves to the same in-work file through the
            // real filesystem, so it is the same permitted target, not an escape.
            #[cfg(windows)]
            ("Edit", serde_json::json!({"file_path": "IN.RS"}), true),
            ("Edit", serde_json::json!({"file_path": "missing.rs"}), true),
            // #171 F-A: a new leaf under an existing in-worktree directory reaches the
            // handler; a missing directory on the way still denies.
            (
                "Write",
                serde_json::json!({"file_path": "sub/new.txt"}),
                true,
            ),
            (
                "Write",
                serde_json::json!({"file_path": "missing-dir/new.txt"}),
                false,
            ),
            (
                "Write",
                serde_json::json!({"file_path": "../outside-new.txt"}),
                false,
            ),
            (
                "Edit",
                serde_json::json!({"file_path": "../outside-162.txt"}),
                false,
            ),
            (
                "Edit",
                serde_json::json!({"file_path": "sub/../../outside-162.txt"}),
                false,
            ),
            (
                "Edit",
                serde_json::json!({"file_path": outside.to_str().unwrap()}),
                false,
            ),
            ("Edit", serde_json::json!({"file_path": "sub"}), false),
            ("Edit", serde_json::json!({"file_path": ""}), false),
            (
                "Edit",
                serde_json::json!({"file_path": "in.rs", "path": "sub/deep.rs"}),
                false,
            ),
            ("Edit", serde_json::json!({"command": "ls"}), false),
            ("Bash", serde_json::json!({"file_path": "in.rs"}), false),
            ("Write", serde_json::json!({"file_path": "in.rs"}), true),
            // #171 F-B: only the bounded git chain runs; `ls` stays denied.
            ("Bash", serde_json::json!({"command": "ls"}), false),
            (
                "Bash",
                serde_json::json!({"command": "git add -A && git -c user.name=t -c user.email=t@t commit -m 't6 real change'"}),
                true,
            ),
            (
                "Bash",
                serde_json::json!({"command": "git add -A && git push"}),
                false,
            ),
        ];
        // A link inside the worktree that points outside it must be denied on every
        // platform: a directory symlink on Unix, a junction on Windows (a file symlink
        // needs a privilege the test host may not have). Creation failure is a test
        // failure (M-07): a skipped case is not a pass. The target sits under the
        // same outer tempdir but outside the workdir, exactly like an escape.
        let linked_dir = root.join("linked-dir-162");
        std::fs::create_dir(&linked_dir).unwrap();
        std::fs::write(linked_dir.join("via-link.rs"), "x").unwrap();
        let link = workdir.join("link");
        #[cfg(windows)]
        let symlink_case = {
            junction(&link, &linked_dir).unwrap_or_else(|error| {
                panic!("the Windows junction control must be created (M-07): {error}")
            });
            Some((
                "Edit",
                serde_json::json!({"file_path": "link/via-link.rs"}),
                false,
            ))
        };
        #[cfg(not(windows))]
        let symlink_case = {
            dir_symlink(&linked_dir, &link);
            Some((
                "Edit",
                serde_json::json!({"file_path": "link/via-link.rs"}),
                false,
            ))
        };

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler: Arc<dyn PermissionHandler> = Arc::new(AllowAll(calls.clone()));
        let state = worker_state(
            preset::CLAUDE_CODE.engine_id,
            PermissionMode::WorkspaceWrite,
            workdir.clone(),
            handler.clone(),
        );
        let sibling = worker_state(
            preset::CLAUDE_CODE.engine_id,
            PermissionMode::ReadOnly,
            workdir.clone(),
            handler,
        );
        let allow = serde_json::to_value(allow_response("yes".to_owned())).unwrap();
        let reject = serde_json::to_value(reject_response(&request(
            Some("Edit"),
            vec![option("no", PermissionOptionKind::RejectOnce)],
        )))
        .unwrap();
        let mut expected_handler_calls = 0usize;
        for (name, input, allowed) in cases.into_iter().chain(symlink_case) {
            let rendered = input.to_string();
            // Interleave the ReadOnly sibling first: it is denied without reaching
            // the shared handler, so the WorkspaceWrite mode never leaks into it.
            let sibling_response =
                handle_permission_request(&sibling, request_with_input(name, input.clone())).await;
            assert_eq!(
                serde_json::to_value(sibling_response).unwrap(),
                reject,
                "ReadOnly sibling {name} {rendered} must be denied"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                expected_handler_calls,
                "ReadOnly sibling {name} {rendered} must not reach the handler"
            );
            let response = handle_permission_request(&state, request_with_input(name, input)).await;
            let value = serde_json::to_value(response).unwrap();
            if allowed {
                expected_handler_calls += 1;
                assert_eq!(value, allow, "{name} {rendered} must reach the handler");
            } else {
                assert_eq!(
                    value, reject,
                    "{name} {rendered} must be denied by the mode gate"
                );
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), expected_handler_calls);
        #[cfg(windows)]
        std::fs::remove_dir(&link).expect("remove the junction before tempdir cleanup");
        #[cfg(not(windows))]
        std::fs::remove_file(&link).expect("remove the symlink before tempdir cleanup");
    }

    /// M-08: a ReadOnly session whose bridge later echoes `acceptEdits` still decides
    /// with the admitted domain mode; the bridge echo is never consulted.
    #[tokio::test]
    async fn a_forged_bridge_mode_echo_cannot_widen_the_admitted_read_only_mode() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let state = worker_state(
            preset::CLAUDE_CODE.engine_id,
            PermissionMode::ReadOnly,
            ".".into(),
            Arc::new(AllowAll(calls.clone())),
        );
        // The one place the bridge's `currentModeId` lands is this test-only echo cell,
        // filled from the `session/new` response. Feeding it a wider mode changes nothing.
        state
            .config
            .initial_mode
            .set("acceptEdits".to_owned())
            .unwrap();
        let reject = serde_json::to_value(reject_response(&request(
            Some("Edit"),
            vec![option("no", PermissionOptionKind::RejectOnce)],
        )))
        .unwrap();
        let response = handle_permission_request(
            &state,
            request_with_input("Edit", serde_json::json!({"file_path": "in.rs"})),
        )
        .await;
        assert_eq!(serde_json::to_value(response).unwrap(), reject);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            state.config.initial_mode.get().map(String::as_str),
            Some("acceptEdits"),
            "the forged echo is present and was still not used"
        );
    }

    /// M-10: brain + WorkspaceWrite stays rejected at validation, unchanged.
    #[test]
    fn a_brain_workspace_write_session_stays_rejected() {
        let options = SessionOptions {
            role: SessionRole::Brain,
            permission_mode: PermissionMode::WorkspaceWrite,
            ..SessionOptions::default()
        };
        assert!(matches!(
            options.validate(),
            Err(AgentError::Engine(EngineError::Admission(
                ReadinessReason::ModeUnsupported
            )))
        ));
    }

    /// M-11: a codex worker session keeps its handler's own decision; the mode gate
    /// is scoped to the claude bridge only.
    #[tokio::test]
    async fn a_codex_worker_keeps_the_handler_decision() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let state = worker_state(
            preset::CODEX.engine_id,
            PermissionMode::ReadOnly,
            ".".into(),
            Arc::new(AllowAll(calls.clone())),
        );
        let allow = serde_json::to_value(allow_response("yes".to_owned())).unwrap();
        let response = handle_permission_request(
            &state,
            request_with_input("Bash", serde_json::json!({"command": "ls"})),
        )
        .await;
        assert_eq!(serde_json::to_value(response).unwrap(), allow);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(windows)]
    fn junction(link: &std::path::Path, target: &std::path::Path) -> Result<(), String> {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map_err(|error| format!("failed to launch mklink: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        Err(format!(
            "mklink /J failed with status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }

    #[cfg(not(windows))]
    fn dir_symlink(target: &std::path::Path, link: &std::path::Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    /// Spec §5.3: `AllowOnce` must never be widened to `AllowAlways`. An agent that offers only the
    /// standing kind must get a refusal, not a broader grant than it asked for.
    #[test]
    fn an_approval_never_widens_to_allow_always() {
        let request = request(
            Some("write_file"),
            vec![
                option("always", PermissionOptionKind::AllowAlways),
                option("reject", PermissionOptionKind::RejectOnce),
            ],
        );

        assert_eq!(
            approval_option(&request),
            None,
            "a standing allowance must not answer a one-call approval"
        );
        assert_eq!(refusal_option(&request).as_deref(), Some("reject"));
    }

    #[test]
    fn an_approval_uses_the_allow_once_option() {
        let request = request(
            Some("write_file"),
            vec![
                option("always", PermissionOptionKind::AllowAlways),
                option("once", PermissionOptionKind::AllowOnce),
            ],
        );

        assert_eq!(approval_option(&request).as_deref(), Some("once"));
    }

    /// A refusal is a refusal: the one-call kind is preferred so it does not become policy.
    #[test]
    fn a_refusal_prefers_the_one_call_kind() {
        let request = request(
            Some("write_file"),
            vec![
                option("always", PermissionOptionKind::RejectAlways),
                option("once", PermissionOptionKind::RejectOnce),
            ],
        );

        assert_eq!(refusal_option(&request).as_deref(), Some("once"));
    }

    /// Spec §5.3: the cached name must not be able to authorize a call the request describes
    /// differently. The call id is chosen by the agent, so agreement is what makes the cache usable.
    #[test]
    fn a_name_that_contradicts_the_announcement_is_rejected() {
        let request = request(Some("read_file"), Vec::new());
        let announced = NormalizedTool {
            name: "write_file".to_string(),
            mcp_server: None,
        };

        let reason = verified_tool(&request, Some(announced))
            .expect_err("a contradiction must not be authorized");

        assert!(reason.contains("read_file"), "unexpected reason: {reason}");
        assert!(reason.contains("write_file"), "unexpected reason: {reason}");
    }

    #[test]
    fn the_announcement_is_used_only_when_the_request_omits_the_name() {
        let request = request(None, Vec::new());
        let announced = NormalizedTool {
            name: "mcp__fs__read".to_string(),
            mcp_server: Some("fs".to_string()),
        };

        let verified =
            verified_tool(&request, Some(announced)).expect("the announcement is enough");

        assert_eq!(verified.tool.name, "mcp__fs__read");
        assert_eq!(verified.tool.mcp_server.as_deref(), Some("fs"));
        assert_eq!(verified.derived_cwd, None);
    }

    #[test]
    fn a_request_without_a_name_and_without_an_announcement_is_rejected() {
        let request = request(None, Vec::new());

        assert!(
            verified_tool(&request, None).is_err(),
            "an unnamed call with no announcement has nothing to authorize"
        );
    }

    /// A driver that stops draining its queue stands in for one blocked writing to a child that
    /// no longer reads. `close()` must return within one budget regardless: a shutdown path that
    /// waits on a wedged process is not bounded, and the grace period it advertises never applies.
    #[tokio::test]
    async fn close_is_bounded_even_when_the_driver_never_acknowledges() {
        let (commands, _receiver) = mpsc::channel(COMMAND_QUEUE);
        let session = AcpSession {
            session_id: "session-1".to_string(),
            manifest: None,
            launch_digest: String::new(),
            closed: AtomicBool::new(false),
            commands,
            finished: Arc::new(Notify::new()),
            shutdown_grace: Duration::from_millis(50),
            mounted_brain: Arc::new(Mutex::new(None)),
            brain_mount: None,
        };

        let started = Instant::now();
        session.close().await.expect("close is best effort");
        let elapsed = started.elapsed();

        assert!(
            elapsed < session.shutdown_grace * 5,
            "close waited on the driver instead of its own budget: {elapsed:?}"
        );
        // Idempotent, and the second call must not wait either.
        session.close().await.expect("closing twice is fine");
    }
    /// #171 A-06 (F-B, option 2): the bounded git chain is admitted under WorkspaceWrite and
    /// every other shell shape is denied before the handler, whatever it claims to run.
    #[test]
    fn bounded_git_chain_admits_only_add_and_commit() {
        let admitted = [
            "git add -A && git commit -m t6",
            "git add -A && git -c user.name=t -c user.email=t@t commit -m 't6 real change'",
            "git add --all && git commit -m \"t6 real change\"",
            "git add . && git commit -m t6",
            "git add src/lib.rs docs/new.md && git commit -m t6",
            "git commit -m t6",
            "git -c user.name='Octo G' -c user.email=o@t.io commit -m t6",
        ];
        let denied = [
            "git add -A && git commit -m x && git push",
            "git add .; rm -rf /",
            "git commit -m $(whoami)",
            "git add ../x",
            "git add /etc/passwd",
            "git push",
            "git reset --hard origin/main",
            "cargo test",
            "git add -A && git commit",
            "git commit -m t6 --amend",
            "git commit -m 'unterminated",
            "git commit -a -m t6",
            "git add -A &&",
            "git add -A &",
            "git add a&b",
            "git commit -m x &",
            "",
            "git commit -m a && git commit -m b && git add -A && git push",
            "git -c core.sshCommand=evil commit -m t6",
            "git -c user.name=t commit -m t6 --author='x <y>'",
            "git -c user.name=Octo G commit -m t6",
            "git add -- ../x",
        ];
        for command in admitted {
            let input = serde_json::json!({ "command": command }).to_string();
            assert!(bounded_git_command(&input), "must admit: {command}");
        }
        for command in denied {
            let input = serde_json::json!({ "command": command }).to_string();
            assert!(!bounded_git_command(&input), "must deny: {command}");
        }
        // Shapes without exactly one `command` string are denied.
        // The claude bridge's recorded Bash shape (command + free-text description) is admitted.
        let recorded = serde_json::json!({
            "command": "git add -A && git -c user.name=t -c user.email=t@t commit -m \"t6 real change\"",
            "description": "Stage all changes and commit"
        })
        .to_string();
        assert!(
            bounded_git_command(&recorded),
            "the recorded claude Bash shape"
        );
        for input in [
            serde_json::json!({}).to_string(),
            serde_json::json!({ "command": "" }).to_string(),
            serde_json::json!({ "command": "git add -A", "cwd": "/tmp" }).to_string(),
            serde_json::json!({ "command": "git add -A", "description": 7 }).to_string(),
            serde_json::json!({ "command": ["git", "add"] }).to_string(),
            "not json".to_string(),
        ] {
            assert!(!bounded_git_command(&input), "must deny shape: {input}");
        }
    }

    struct DenyAll(Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait]
    impl PermissionHandler for DenyAll {
        async fn decide(
            &self,
            _: &PermissionRequest,
        ) -> Result<PermissionDecision, crate::contracts::errors::PermissionError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(PermissionDecision::Deny {
                reason: "denied by test".to_string(),
            })
        }
    }

    /// A permission request with the given nameless fields and the AllowOnce / RejectOnce options.
    fn nameless_request(
        call_id: impl Into<String>,
        fields: ToolCallUpdateFields,
    ) -> RequestPermissionRequest {
        RequestPermissionRequest::new(
            "session-1",
            ToolCallUpdate::new(call_id.into(), fields),
            vec![
                option("yes", PermissionOptionKind::AllowOnce),
                option("no", PermissionOptionKind::RejectOnce),
            ],
        )
    }

    /// #171 A-03 / A-04 / A-05 (F-C): a nameless `execute` request with a `{command, cwd}`
    /// input is verified as `acp_execute_command` bound to that cwd, consults the handler and
    /// is allowed or denied by it; any other nameless shape is refused as unverifiable, and a
    /// cwd that is not the session workdir is refused before the handler.
    #[tokio::test]
    async fn a_nameless_execute_request_is_verified_from_its_shape() {
        let outer = tempfile::tempdir().unwrap();
        let workdir = outer.path().canonicalize().unwrap();
        let elsewhere = outer.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let refusals = Arc::new(Refusals::default());
        let allow = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut state = worker_state(
            preset::CODEX.engine_id,
            PermissionMode::WorkspaceWrite,
            workdir.clone(),
            Arc::new(AllowAll(allow.clone())),
        );
        state.audit.ledger = Some(refusals.clone());
        let deny = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut denying = worker_state(
            preset::CODEX.engine_id,
            PermissionMode::WorkspaceWrite,
            workdir.clone(),
            Arc::new(DenyAll(deny.clone())),
        );
        denying.audit.ledger = Some(refusals.clone());

        // A-03: the recorded codex-acp shape (no name, kind execute, title, {command, cwd}).
        let recorded = || {
            ToolCallUpdateFields::new()
                .kind(ToolKind::Execute)
                .title("git add -A && git commit -m x".to_owned())
                .raw_input(serde_json::json!({
                    "command": "git add -A && git commit -m x",
                    "cwd": workdir.to_str().unwrap(),
                }))
        };
        let allowed =
            handle_permission_request(&state, nameless_request("call-1", recorded())).await;
        assert_eq!(
            serde_json::to_value(allowed).unwrap(),
            serde_json::to_value(allow_response("yes".to_owned())).unwrap(),
            "a verifiable shape is allowed by the handler"
        );
        assert_eq!(
            allow.load(Ordering::SeqCst),
            1,
            "the handler was consulted once"
        );

        // A-05: with the derivation in place a Deny decision still refuses the call.
        let denied =
            handle_permission_request(&denying, nameless_request("call-2", recorded())).await;
        assert_eq!(
            serde_json::to_value(denied).unwrap(),
            serde_json::to_value(allow_response("no".to_owned())).unwrap(),
            "a Deny decision refuses the call (no bypass)"
        );
        assert_eq!(deny.load(Ordering::SeqCst), 1);

        // A-04: shapes the derivation cannot verify stay unverifiable; the handler is untouched.
        let workdir_text = workdir.to_str().unwrap();
        let unverifiable: Vec<ToolCallUpdateFields> = vec![
            ToolCallUpdateFields::new()
                .kind(ToolKind::Execute)
                .title("git add -A".to_owned())
                .raw_input(serde_json::json!({ "command": "git add -A" })),
            ToolCallUpdateFields::new()
                .kind(ToolKind::Execute)
                .title("git add -A".to_owned())
                .raw_input(serde_json::json!({ "cwd": workdir_text })),
            ToolCallUpdateFields::new()
                .kind(ToolKind::Edit)
                .title("Edit file 'x'".to_owned())
                .raw_input(serde_json::json!({ "command": "ls", "cwd": workdir_text })),
            ToolCallUpdateFields::new()
                .title("exec_command".to_owned())
                .raw_input(serde_json::json!({ "command": "ls", "cwd": workdir_text })),
            ToolCallUpdateFields::new()
                .kind(ToolKind::Execute)
                .title("exec_command".to_owned()),
        ];
        let before = allow.load(Ordering::SeqCst);
        for (index, fields) in unverifiable.into_iter().enumerate() {
            let response = handle_permission_request(
                &state,
                nameless_request(format!("call-u{index}"), fields),
            )
            .await;
            assert_eq!(
                serde_json::to_value(response).unwrap(),
                serde_json::to_value(allow_response("no".to_owned())).unwrap(),
                "shape {index} must be refused"
            );
        }
        assert_eq!(allow.load(Ordering::SeqCst), before, "no handler consult");

        // A cwd other than the session workdir is a different execution: refused by the PEP.
        let foreign = ToolCallUpdateFields::new()
            .kind(ToolKind::Execute)
            .title("git add -A".to_owned())
            .raw_input(serde_json::json!({
                "command": "git add -A",
                "cwd": elsewhere.to_str().unwrap(),
            }));
        let response =
            handle_permission_request(&state, nameless_request("call-cwd", foreign)).await;
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::to_value(allow_response("no".to_owned())).unwrap(),
            "a foreign cwd is refused with the bridge's reject option"
        );
        assert_eq!(
            allow.load(Ordering::SeqCst),
            before,
            "no handler consult for a foreign cwd"
        );
        let rows = refusals.0.lock().unwrap();
        assert_eq!(
            rows.iter()
                .filter(|row| row.exit == DenialExit::UnverifiableTool)
                .count(),
            5,
            "every unverifiable shape is audited"
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row.exit == DenialExit::DeniedByPep)
                .count(),
            2,
            "the Deny decision and the foreign cwd are audited"
        );
        drop(rows);
        // The derived identity is what the handler is asked about, bound to the request's cwd.
        let recorded_request = nameless_request("call-1", recorded());
        let (derived, cwd) = match verified_tool(&recorded_request, None) {
            Ok(verified) => (verified.tool, verified.derived_cwd),
            Err(error) => panic!("the recorded shape must verify: {error}"),
        };
        assert_eq!(derived.name, "acp_execute_command");
        assert_eq!(derived.mcp_server, None);
        assert_eq!(cwd.as_deref(), Some(workdir.to_str().unwrap()));
    }
}
