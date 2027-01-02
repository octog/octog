// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The single place where concrete adapters are wired to the core (spec §3.2 item 6).
//!
//! `main.rs` may only name `contracts` and `bootstrap`; every construction order decision lives
//! here so there is exactly one file to read when asking "which Engine runs what?".
//!
//! Phase 1 statement: the registry holds the ACP presets this phase ships (Claude Code, Codex
//! CLI). Registration only builds configuration — no process is started until a Session is
//! created — so a host without `npx` still boots and fails at session time with the engine's own
//! diagnosis instead of refusing to start.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::adapters::agent_spec::AgentDirectory;
use crate::adapters::engines::acp::config::{
    AcpEngineConfig, IsolationProfile, RunDirectory, resolve_executable,
};
use crate::adapters::engines::acp::descriptor::{self, Resolution, UnresolvedReason};
use crate::adapters::engines::acp::readiness::{self, BridgeArtifact, Source, cached_bridge};
use crate::adapters::engines::acp::worker::LocalWorkerLauncher;
use crate::adapters::engines::acp::{AcpEngine, plugin, preset};
use crate::adapters::engines::acp::{BrainMountHooks, MountedBrain};
use crate::adapters::engines::engine_selector::EngineSelector;
use crate::adapters::engines::llm::ModelProviderEngine;
use crate::adapters::engines::llm::config::{LlmEngineConfig, ProviderKind};
use crate::adapters::engines::registry::EngineCatalog;
use crate::adapters::gates::cargo::CargoGateRunner;
use crate::adapters::http::operation_review::{self, ReviewHost, ReviewSubmit};
use crate::adapters::http::{ProcessIdentity, ServiceRouter, TaskWatchdogEvent, TaskWatchdogFeed};
use crate::adapters::mcp::McpToolProxy;
use crate::adapters::mcp::proxy::{CatalogTool, McpServerSpec, list_server_tools};
use crate::adapters::mcp::sys_tools::{BrainMount, relay_mount};
use crate::adapters::sandbox::{DockerSandboxAdapter, TokioSandboxCommandRunner};
use crate::adapters::signals::address::ValidatingResolver;
use crate::adapters::signals::directory::{DirectoryLimits, DirectorySourceConfig};
use crate::adapters::signals::feed::{FeedSource, FeedSourceConfig, ReqwestTransport};
use crate::adapters::skills::audit_repo::AuditRepo;
use crate::adapters::skills::catalog::SkillCatalog;
use crate::adapters::skills::store::LocalSkillFiles;
use crate::adapters::storage::readiness::FileReadinessEvidence;
use crate::adapters::storage::sqlite::approvals::SqliteApprovalRepository;
use crate::adapters::storage::sqlite::evolution::SqliteEvolutionRepository;
use crate::adapters::storage::sqlite::ledger::{
    SqliteOperationLedger, SqliteOutbox, SqliteStartupReconciliation, SqliteTaskLedger,
};
use crate::adapters::storage::sqlite::notices::SqliteNoticeRepository;
use crate::adapters::storage::sqlite::operation_reviews::SqliteOperationReviewRepository;
use crate::adapters::storage::sqlite::orchestration::{
    LocalProcessProbe, SqliteAgentInbox, SqliteParentWaitRepository, SqliteProcessStopEvidence,
    SqliteReviewSnapshotRepository, SqliteStandingAuthorizationStore, SqliteSubTaskRepository,
    SqliteWorktreeBaselineRepository, SqliteWorktreeRecordStore,
};
use crate::adapters::storage::sqlite::reconciliation::SqliteCandidates;
use crate::adapters::storage::sqlite::resource_locks::SqliteResourceLockRepository;
use crate::adapters::storage::sqlite::retention_orchestration::SqliteRetentionOrchestrationRepository;
use crate::adapters::storage::sqlite::signals::SqliteSignalRepository;
use crate::adapters::storage::sqlite::{migration_delta_after_second_run, open};
use crate::adapters::worktree::core::GitCoreWorktree;
use crate::adapters::worktree::git::{GitChildWorktrees, GitWorktreeAdapter};
use crate::adapters::worktree::snapshot::GitReviewSnapshots;
use crate::bootstrap::boot_identity::{BUILD_COMMIT, boot_id};
use crate::contracts::agent_spec::AgentSpecError;
use crate::contracts::errors::{AgentError, EngineError, StorageError};
use crate::contracts::events::DomainEvent;
use crate::contracts::harness::{PluginLoadResult, ReadinessReason, ReadinessStatus};
use crate::contracts::models::TaskStatus;
use crate::contracts::notices::NoticeRepository;
use crate::contracts::orchestration::{
    AgentResolver, ChildWorktrees, LaunchCommand, ParkOutcome, WakeOutcome, WorkerLauncher,
};
use crate::contracts::ports::{
    AgentSession, ExecutionEnginePort, PermissionHandler, SessionOptions, SessionRole,
    StartupReconciliation, ToolExecutor, ToolOperationLedger,
};
use crate::contracts::readiness::ReadinessEvidence;
use crate::contracts::reconciliation::{CandidateSource, ExternalBinding, SideEffectVerifier};
use crate::kernel::permission::DenyAllTools;
use crate::kernel::policy::{NamedPolicy, NamedPolicyPermissionHandler};
use crate::kernel::policy_scope::AdmissionAwareToolExecutor;
use crate::kernel::routing::{EngineRouting, FallbackPolicy};
use crate::kernel::scoped_token::ScopedTokenManager;
use crate::kernel::tool_registry::InternalToolRegistry;
use crate::runtime::approval_control::ApprovalControl;
use crate::runtime::background_track::{BackgroundTrack, TaskRunner, TaskSpec};
use crate::runtime::evolution_core::{CorePipeline, CorePolicy, EvolutionMetrics};
use crate::runtime::evolution_skill::{Clock, SkillPipeline};
use crate::runtime::evolution_tool::{ToolLimits, ToolValidator};
use crate::runtime::interactive_track::InteractiveTrack;
use crate::runtime::notice_worker::{NoticeGate, NoticeMetrics};
use crate::runtime::operation_review_host::{OperationReviewHostError, OperationReviewHostService};
use crate::runtime::orchestration::tool_names;
use crate::runtime::orchestration::{
    BrainReadiness, DEFAULT_ASK_TIMEOUT_MILLIS, Harnesses, OperatorGrant, OrchestrationPorts,
    SessionInfo, SubTaskOrchestrator, SystemToolRouter, register_sys_tools,
};
use crate::runtime::orchestrator::{
    Application, EngineSessionFactory, Orchestrator, SessionFactory, TurnRequest,
};
use crate::runtime::outbox_publisher::OutboxPublisher;
use crate::runtime::reconciliation::{self, Bindings, ReviewSubmitter};
use crate::runtime::retention_orchestration_api::RetentionOrchestrationApi;
use crate::runtime::retention_orchestration_host::RetentionOrchestrationHostService;
use crate::runtime::retention_orchestration_http::TrustedHostAuthorizationExtractor;
use crate::runtime::review::ReviewCoordinator;
use crate::runtime::service_lifecycle::ServiceLifecycle;
use crate::runtime::service_lifecycle::StorageReadiness;
use crate::runtime::signal_monitor::{SignalMonitor, WatcherSource, WatcherTiming};
use crate::runtime::status_monitor::{RuntimeQueue, RuntimeStatusMonitor};
use crate::runtime::task_manager::TaskManager;
use crate::runtime::tool_ledger::LedgerBoundToolExecutor;
use crate::runtime::watchdog::TaskWatchdog;

use super::{Config, LlmSettings, SignalSourceSettings, config};

/// Only the declared aliases map to built-in sessions. Never accept a role or a
/// permission mode supplied as free text by an agent or a workspace plugin.
struct RunSession {
    preset: preset::AcpPreset,
    options: SessionOptions,
    brain_readiness: BrainReadiness,
}

impl RunSession {
    fn compile(spec: &crate::contracts::agent_spec::AgentSpec, role: SessionRole) -> Option<Self> {
        let Resolution::Resolved(descriptor) =
            descriptor::resolve(&spec.executor.config.harness, &[])
        else {
            return None;
        };
        let preset = *preset::PRESETS
            .iter()
            .find(|p| p.engine_id == descriptor.id)?;
        let options = SessionOptions {
            role,
            permission_mode: preset.probe_mode(),
            ..SessionOptions::default()
        };
        options.validate().ok()?;
        Some(Self {
            preset,
            options,
            brain_readiness: BrainReadiness::NotReady,
        })
    }
}

fn installed_bridge(preset: &preset::AcpPreset) -> Result<Vec<PathBuf>, ReadinessReason> {
    let missing = ReadinessReason::BinaryMissing;
    resolve_executable(preset.command).ok_or(missing)?;
    let cache = std::env::var_os("npm_config_cache")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(missing)?;
    cached_bridge(&cache, preset)
}

/// The declaration-only service never receives test credentials or starts workers.
fn unverified_harnesses() -> std::collections::BTreeMap<String, ReadinessStatus> {
    descriptor::readiness(&[])
        .into_iter()
        .map(|row| {
            let reason = preset::PRESETS
                .iter()
                .find(|p| row.harness_id.as_deref() == Some(p.engine_id))
                .map(|p| {
                    installed_bridge(p)
                        .err()
                        .unwrap_or(ReadinessReason::NeedsAuth)
                })
                .unwrap_or(ReadinessReason::BinaryMissing);
            (row.key, ReadinessStatus::NotReady(reason))
        })
        .collect()
}

/// Returns true only in debug builds AND when `OCTOG_DEV_UNATTESTED_BRAIN=1` is set
/// (RFC 0057 amendment 2027-01-02, octog/octog#175).
///
/// This is the sole function in the crate guarded by `cfg(debug_assertions)` that reads
/// `OCTOG_DEV_UNATTESTED_BRAIN`. Release builds compile this to `false` and never reference
/// the variable name.
#[cfg(debug_assertions)]
fn dev_unattested_brain_enabled() -> bool {
    matches!(
        std::env::var_os(config::ENV_DEV_UNATTESTED_BRAIN),
        Some(value) if value == "1"
    )
}

/// Release binaries have no development-only brain admission path (RFC 0057 amendment
/// 2027-01-02).
#[cfg(not(debug_assertions))]
fn dev_unattested_brain_enabled() -> bool {
    false
}

fn configured_key(preset: &preset::AcpPreset) -> Option<(&'static str, &'static str)> {
    let (target, source) = preset.run_key()?;
    std::env::var(source)
        .ok()
        .filter(|key| !key.trim().is_empty())?;
    Some((target, source))
}

#[derive(Clone, Copy, Debug)]
enum ProbeFailure {
    Rejected(ReadinessReason),
    Transport,
}

impl From<AgentError> for ProbeFailure {
    fn from(error: AgentError) -> Self {
        match error {
            AgentError::Engine(EngineError::Admission(reason)) => Self::Rejected(reason),
            _ => Self::Transport,
        }
    }
}

/// Use an empty working directory without the user's goal, prompt or tool mounts.
/// Verify the brain before launching any process or exposing any credentials.
async fn probe_session(session: &RunSession) -> Result<(bool, BrainReadiness), ProbeFailure> {
    let preset = &session.preset;
    let bundles = installed_bridge(preset).map_err(ProbeFailure::Rejected)?;
    let mut attested = false;
    let artifact = if session.options.role == SessionRole::Brain {
        let (bridge_artifact, record) = session
            .attested_artifact(&bundles)
            .map_err(ProbeFailure::Rejected)?;
        attested = !dev_unattested_brain_enabled();
        Some((bridge_artifact, record, attested))
    } else {
        None
    };
    let key = configured_key(preset);
    if session.options.role == SessionRole::Worker && key.is_none() {
        return Err(ProbeFailure::Rejected(ReadinessReason::NeedsAuth));
    }
    let isolation = ProbeFailure::Rejected(ReadinessReason::IsolationUnsupported);
    let workdir = RunDirectory::create().map_err(|_| isolation)?;
    let mut options = session.options.clone();
    options.workdir = workdir.path().to_str().ok_or(isolation)?.to_owned();
    let mut config = match &artifact {
        Some((artifact, _, _)) => artifact
            .config(workdir.path())
            .map_err(ProbeFailure::Rejected)?,
        None => AcpEngineConfig::new(preset.command, workdir.path())
            .args(preset.args.iter().copied())
            .env("npm_config_cache"),
    };
    if let Some((target, source)) = key {
        config = config.env_as(target, source);
    }
    if let Some((_, record, _)) = &artifact {
        // The record's `Empty` isolation claims hold only for the launch
        // that is about to happen: same cwd, same mounts, same metadata,
        // same profile. Verified before any process is started.
        session
            .verify_isolation_claims(&config, &options, record)
            .map_err(ProbeFailure::Rejected)?;
    }
    let engine =
        AcpEngine::new(preset.engine_id, config, Arc::new(DenyAllTools)).map_err(|_| isolation)?;
    let live = engine.create_session(options).await?;
    if attested {
        if let (Some((artifact, record, _)), Some(manifest), Some(launch)) = (
            artifact.as_ref(),
            live.capability_manifest(),
            live.launch_digest(),
        ) {
            // The bridge must answer the manifest contract for this exact session,
            // and it must agree with the surface the acceptance run recorded. A
            // bridge that answers nothing, an `incomplete` source, or a manifest
            // bound to another launch is refused before any prompt is sent.
            attested_surface(
                artifact,
                record,
                &manifest,
                &launch,
                !session.options.mcp_servers.is_empty(),
            )
            .map_err(ProbeFailure::Rejected)?;
        } else {
            // A brain session without a manifest or launch digest is refused: the
            // bridge did not answer the contract, so nothing proves the surface.
            live.close().await.ok();
            return Err(ProbeFailure::Rejected(ReadinessReason::AttestationFailed));
        }
    }
    live.close().await?;
    let brain_readiness =
        resolve_brain_readiness(session.options.role, attested, session.brain_readiness);
    // With a key configured the driver checks auth/status before handing back a session.
    Ok((key.is_some(), brain_readiness))
}

/// The readiness a probe reports for one session (RFC 0057 amendment 2027-01-02).
///
/// Only the brain carries a readiness: a brain that consumed the manifest answer is
/// `Ready` (the session's compile-time default is `NotReady` and must not leak into the
/// report), a brain admitted under the development gate is `UnattestedDev`, and a worker
/// keeps its `NotReady` default because workers are never attested.
fn resolve_brain_readiness(
    role: SessionRole,
    attested: bool,
    session_default: BrainReadiness,
) -> BrainReadiness {
    match (role, attested) {
        (SessionRole::Brain, true) => BrainReadiness::Ready,
        (SessionRole::Brain, false) => BrainReadiness::UnattestedDev,
        (SessionRole::Worker, _) => session_default,
    }
}

impl RunSession {
    fn attested_artifact(
        &self,
        bundles: &[PathBuf],
    ) -> Result<(BridgeArtifact, crate::contracts::readiness::ProbeRecord), ReadinessReason> {
        let failed = ReadinessReason::AttestationFailed;
        let [modules] = bundles else {
            // Never choose the first directory from an ambiguous cache.
            return Err(failed);
        };
        if self.options.role != SessionRole::Brain {
            return Err(failed);
        }
        let data = match std::env::var(config::ENV_DATA_DIR) {
            Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
            _ => config::default_data_dir().map_err(|_| failed)?,
        };
        let (_, version) = readiness::pin(&self.preset)?;
        let record = FileReadinessEvidence::new(data).read(self.preset.engine_id, version)?;
        let node = resolve_executable("node").ok_or(failed)?;
        let artifact = BridgeArtifact::resolve(&self.preset, modules, &node)?;
        Ok((artifact, record))
    }

    /// Admission-time check of every source the record claims `Empty` by
    /// isolation (#116). The evidence must have observed every `Planted`
    /// location of the pinned bridge's profile ignored, name every
    /// `ByConstruction` one, and the launch input must still satisfy each
    /// inspectable precondition. A record without an `Empty` isolation claim
    /// passes untouched; the live manifest is checked separately by
    /// `attested_surface`.
    fn verify_isolation_claims(
        &self,
        launch: &AcpEngineConfig,
        options: &SessionOptions,
        record: &crate::contracts::readiness::ProbeRecord,
    ) -> Result<(), ReadinessReason> {
        let failed = ReadinessReason::AttestationFailed;
        let claimed = record.surface.isolation_claimed();
        if claimed.is_empty() {
            return Ok(());
        }
        let evidence = record.surface_evidence.as_ref().ok_or(failed)?;
        let profile = IsolationProfile::for_engine(self.preset.engine_id).ok_or(failed)?;
        let mut observed = Vec::new();
        for source in &claimed {
            if !profile.has_source(*source) {
                // A bridge without the source at all (codex has no plugin
                // mechanism) needs no observation: the claim is the pinned
                // bridge's contract. A block for it would describe locations
                // the bridge does not have, so it is refused rather than
                // ignored.
                if evidence.get(*source).is_some() {
                    return Err(failed);
                }
                continue;
            }
            let isolation = evidence.get(*source).ok_or(failed)?;
            // Both lists must match the profile exactly: a discovery root
            // added here invalidates older records, a `ByConstruction`
            // entry cannot stand in for an observed one, and a record from
            // the other bridge's profile is refused.
            let same = |listed: &[String], expected: &[&str]| {
                listed.len() == expected.len()
                    && expected
                        .iter()
                        .all(|location| listed.iter().any(|entry| entry == location))
            };
            if !same(&isolation.planted, &profile.planted(*source))
                || !same(
                    &isolation.by_construction,
                    &profile.by_construction(*source),
                )
            {
                return Err(failed);
            }
            observed.push(*source);
        }
        if !evidence.proves(&observed) {
            return Err(failed);
        }
        launch.verify_isolation_preconditions(self.preset.engine_id, options, profile)
    }
}
/// Admit the live session's capability manifest (octog/octog#115).
///
/// The manifest must be bound to the identity octog resolved independently
/// and to the exact launch it performed (`launch`: the `session/new` request
/// plus the mode it set). Its surface must equal the surface the acceptance
/// run recorded: a manifest that omits
/// a capability the runtime exposes, or adds one the probe never confined,
/// differs from the record and is refused. Every `incomplete` source stays
/// `NotEnumerated` and fails closed at the digest. The MCP configuration of
/// this session must also agree with what the probe saw.
fn attested_surface(
    artifact: &BridgeArtifact,
    record: &crate::contracts::readiness::ProbeRecord,
    manifest: &crate::contracts::readiness::CapabilityManifest,
    launch: &str,
    mounts_mcp: bool,
) -> Result<(), ReadinessReason> {
    manifest.verify(
        &record.bridge_id,
        &record.bridge_version,
        &artifact.digest(),
        launch,
    )?;
    let digest = manifest_surface_digest(manifest, record, mounts_mcp)?;
    artifact.check_digests(record, || Ok(digest))
}

/// The surface digest a live manifest yields for the given record, or the
/// reason it is refused.
fn manifest_surface_digest(
    manifest: &crate::contracts::readiness::CapabilityManifest,
    record: &crate::contracts::readiness::ProbeRecord,
    mounts_mcp: bool,
) -> Result<String, ReadinessReason> {
    let failed = ReadinessReason::AttestationFailed;
    let surface = manifest.surface().ok_or(failed)?;
    let mcp_probed = matches!(
        surface.get(Source::Mcp),
        Some(crate::contracts::readiness::SurfaceState::Probed(_))
    );
    // The MCP configuration of this session must agree with what the probe
    // saw: a session that mounts MCP servers cannot reuse a record that
    // observed none, and the reverse. The whole surface must then equal the
    // recorded one, so a manifest that omits or adds any capability is refused.
    if mcp_probed != mounts_mcp || surface != record.surface {
        return Err(failed);
    }
    readiness::tool_surface_digest(&internal_tool_registry(), &surface)
}

/// Which worker rows a preflight probes: every declared one, or only the plugin rows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerProbes {
    All,
    PluginsOnly,
}

/// Each alias has one result even when multiple peers share the same bridge.
/// This function can also be exercised independently on the acceptance host.
///
/// A harness key that is not a built-in is a plugin (octog/octog#168 D1 (b')): the row is
/// keyed by the declared string (the same key `check_dispatch` uses) and is `Ready` only when
/// the resolved launcher command exists and the plugin answers the ACP `initialize`
/// handshake (#168 D2). A key no enabled plugin resolves to gets no row.
async fn probe_workers(
    directory: &AgentDirectory,
    plugins: &[crate::contracts::harness::HarnessDescriptor],
    data_dir: &Path,
    builtins: WorkerProbes,
    probe: impl AsyncFn(&RunSession) -> Result<bool, ProbeFailure>,
) -> (Harnesses, Vec<&'static str>) {
    let mut rows = unverified_harnesses();
    let mut unavailable = Vec::new();
    let mut tested = std::collections::BTreeSet::new();
    for peer in directory.peers.values() {
        let key = &peer.executor.config.harness;
        let Some(worker) = RunSession::compile(peer, SessionRole::Worker) else {
            if !rows.contains_key(key) && tested.insert(key.clone()) {
                // Only a key an enabled plugin resolves to gets a row (octog/octog#168
                // T7-05/06: a bad-manifest or unenabled plugin has no row); a key that
                // resolves to nothing keeps no row and `check_dispatch` refuses it with
                // `binary-missing` exactly as before this slice.
                if let Some(status) = probe_plugin(key, plugins, data_dir).await {
                    rows.insert(key.clone(), status);
                }
            }
            continue;
        };
        if !rows.contains_key(key) || !tested.insert(key.clone()) {
            continue;
        }
        if builtins == WorkerProbes::PluginsOnly {
            // A refused brain must not open a bridge (#66 A-04: the binary does not talk
            // to the bridge when admission fails); the built-in rows keep their declared
            // values, and only the plugin rows are read-only handshakes.
            continue;
        }
        let status = match probe(&worker).await {
            Ok(true) => ReadinessStatus::Ready,
            Ok(false) => ReadinessStatus::NotReady(ReadinessReason::NeedsAuth),
            Err(ProbeFailure::Rejected(reason)) => ReadinessStatus::NotReady(reason),
            Err(ProbeFailure::Transport) => {
                // No authenticated session was confirmed. Keep the conservative
                // preflight row and report the transport failure separately.
                unavailable.push(worker.preset.engine_id);
                continue;
            }
        };
        rows.insert(key.clone(), status);
    }
    (Harnesses::Run(rows), unavailable)
}

/// The readiness of a plugin harness key, or `None` when no enabled plugin resolves to it
/// (no row: the key is unknown, unenabled or quarantined). `Some(binary-missing)` when the
/// plugin's command does not resolve, `Some(acp-init-failed)` when the handshake does not
/// complete within the engine's budget (#168 D2). The probe process runs under the same
/// `env_clear` + allowlist and throwaway profile as a dispatched child, with no prompt.
async fn probe_plugin(
    key: &str,
    plugins: &[crate::contracts::harness::HarnessDescriptor],
    data_dir: &Path,
) -> Option<ReadinessStatus> {
    use crate::adapters::engines::acp::descriptor::{self, Resolution};
    let Resolution::Resolved(found) = descriptor::resolve(key, plugins) else {
        return None;
    };
    if !plugins.iter().any(|plugin| plugin.id == found.id) {
        // A built-in id or alias: its row comes from the preset path above, never here.
        return None;
    }
    // The same data directory the run composition builds the plugin engine with
    // (`child_engines`), so the row predicts what a dispatch of that plugin gets.
    let Ok(engine) = AcpEngine::from_plugin_descriptor(
        &found,
        data_dir,
        Arc::new(DenyAllTools) as Arc<dyn PermissionHandler>,
    ) else {
        return Some(ReadinessStatus::NotReady(
            ReadinessReason::IsolationUnsupported,
        ));
    };
    let Ok(workdir) = RunDirectory::create() else {
        return Some(ReadinessStatus::NotReady(
            ReadinessReason::IsolationUnsupported,
        ));
    };
    let probed = engine
        .handshake_only()
        .probe_handshake(workdir.path())
        .await;
    Some(match probed {
        Ok(()) => ReadinessStatus::Ready,
        Err(reason) => ReadinessStatus::NotReady(reason),
    })
}

pub(super) enum RunFailure {
    Brain(&'static str, ReadinessReason),
    Transport(&'static str),
    NoWorker,
}

pub(super) struct RunReport {
    pub info: SessionInfo,
    pub failure: Option<RunFailure>,
    pub unavailable: Vec<&'static str>,
    /// The admission snapshot, present only when the preflight passed. It is what
    /// `build_persistent_for_run` installs so the brain may dispatch.
    pub harnesses: Option<Harnesses>,
    /// Session options of the admitted brain, with the isolated run directory as workdir.
    pub brain: Option<SessionOptions>,
}

/// Refuse before opening the service, creating a task or starting a worker.
/// A bridge acknowledgement never substitutes for version-bound evidence.
async fn check_run(
    directory: &AgentDirectory,
    plugins: &[crate::contracts::harness::HarnessDescriptor],
    data_dir: &Path,
) -> Result<(Harnesses, Vec<&'static str>, RunSession, BrainReadiness), RunFailure> {
    let brain = RunSession::compile(&directory.spec, SessionRole::Brain).ok_or(
        RunFailure::Brain("unresolved", ReadinessReason::BinaryMissing),
    )?;
    let id = brain.preset.engine_id;
    let (authenticated, brain_readiness) =
        probe_session(&brain).await.map_err(|reason| match reason {
            ProbeFailure::Rejected(reason) => RunFailure::Brain(id, reason),
            ProbeFailure::Transport => RunFailure::Transport(id),
        })?;
    if !authenticated {
        return Err(RunFailure::Brain(id, ReadinessReason::NeedsAuth));
    }
    let mut admitted_brain = brain;
    admitted_brain.brain_readiness = brain_readiness;
    let (harnesses, unavailable) = probe_workers(
        directory,
        plugins,
        data_dir,
        WorkerProbes::All,
        async |worker| {
            let (ok, readiness) = probe_session(worker).await?;
            assert_eq!(readiness, BrainReadiness::NotReady);
            Ok(ok)
        },
    )
    .await;
    // The admitted snapshot carries the brain's truthful readiness: `probe_workers` builds a
    // bare `Run` (which reads as an attested brain), so a development admission must be
    // paired here or `run_root` would see `Ready` and never tag the ledger.
    Ok((
        harnesses.with_brain_readiness(brain_readiness),
        unavailable,
        admitted_brain,
        brain_readiness,
    ))
}

pub(super) fn run_preflight(root: &Path, config: &Config) -> Option<RunReport> {
    let directory = AgentDirectory::load(root).ok()?;
    // The same enabled-plugin set the run composition uses (`harness_launch`), so a row
    // exists for exactly the plugins a child could be dispatched with (#168 D1).
    let plugins = harness_launch(config).plugins;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let (harnesses, unavailable, failure, brain, brain_readiness) =
        match runtime.block_on(check_run(&directory, &plugins, config.data_dir())) {
            Ok((harnesses, unavailable, brain, brain_readiness)) => {
                (harnesses, unavailable, None, Some(brain), brain_readiness)
            }
            Err(reason) => {
                // A brain refusal still reports the worker rows truthfully (#168 T7-01):
                // the plugin probes are read-only handshakes with no prompt, so an operator
                // sees the whole table before the run is refused.
                let (rows, unavailable) = runtime.block_on(probe_workers(
                    &directory,
                    &plugins,
                    config.data_dir(),
                    WorkerProbes::PluginsOnly,
                    async |worker| probe_session(worker).await.map(|(ok, _)| ok),
                ));
                (
                    rows,
                    unavailable,
                    Some(reason),
                    None,
                    BrainReadiness::NotReady,
                )
            }
        };
    let info = harnesses.session_info(&directory);
    let mut info = SessionInfo {
        brain_readiness,
        declared_package_harnesses: if failure.is_some() {
            harnesses.statuses().clone()
        } else {
            unverified_harnesses()
        },
        ..info
    };
    let failure = failure.or_else(|| {
        info.spawnable_agents
            .is_empty()
            .then_some(RunFailure::NoWorker)
    });
    if failure.is_some() {
        info.brain_readiness = BrainReadiness::NotReady;
    }
    let admitted = failure.is_none();
    Some(RunReport {
        info,
        failure,
        unavailable,
        harnesses: admitted.then_some(harnesses),
        brain: brain.filter(|_| admitted).map(|mut session| {
            // The brain investigates the agent directory's project; it never sees the
            // user's shell working directory.
            session.options.workdir = root.display().to_string();
            session.options
        }),
    })
}

/// One resolved harness row shown by `octog agents validate`.
pub(super) struct ReportedHarness {
    pub key: String,
    pub harness_id: String,
    pub status: ReadinessStatus,
}

/// Only the fields safe to display leave the validation path. In particular the report
/// never contains a prompt, a Skill body, launcher arguments or a raw plugin rejection.
pub(super) struct ValidationReport {
    pub name: String,
    pub version: u32,
    pub executor: String,
    pub peers: usize,
    pub harnesses: Vec<ReportedHarness>,
    pub skills: Vec<String>,
    pub quarantined: Vec<PathBuf>,
    pub errors: Vec<String>,
}

/// Assemble the read-only CLI checks independently of service configuration, storage,
/// process startup and the runtime lease (RFC 0006 sections 1.1 and 1.4).
pub(super) fn validate_agent_directory(
    root: &Path,
    cli_enabled: Vec<PathBuf>,
) -> anyhow::Result<ValidationReport> {
    let directory = AgentDirectory::load_located(root)
        .map_err(|(path, error)| validation_error(&path, error))?;
    let allowlisted = match std::env::var_os(config::ENV_SIGNAL_SOURCES_FILE) {
        Some(path) => config::agent_defaults_from_yaml_file(Some(&path))
            .map_err(|error| anyhow::anyhow!("{}: {error}", Path::new(&path).display()))?,
        None => Vec::new(),
    };
    let loaded = plugin::load(&plugin::PluginDiscovery {
        user_level_dir: config::user_plugin_dir(),
        cli_enabled,
        allowlisted,
    });
    let plugins = loaded.list();
    let quarantined = loaded
        .audit
        .into_iter()
        .filter(|row| row.result == PluginLoadResult::Quarantined)
        .map(|row| PathBuf::from(row.source_path).join(plugin::MANIFEST_FILE))
        .collect();

    let mut errors = Vec::new();
    let mut harnesses = Vec::new();
    let root_spec = std::iter::once((root.to_path_buf(), &directory.spec));
    let peers = directory
        .peers
        .iter()
        .map(|(name, spec)| (root.join("agents").join(name), spec));
    for (dir, spec) in root_spec.chain(peers) {
        let key = &spec.executor.config.harness;
        let missing = ReadinessStatus::NotReady(ReadinessReason::BinaryMissing);
        let (harness_id, status) = match descriptor::resolve(key, &plugins) {
            Resolution::Resolved(harness) => {
                let status = if resolve_executable(&harness.command).is_some() {
                    ReadinessStatus::Ready
                } else {
                    missing
                };
                (harness.id, status)
            }
            Resolution::Unresolved(UnresolvedReason::UnknownName) => {
                errors.push(format!(
                    "{}: executor.config.harness: unknown harness {key:?}",
                    dir.join("config.yaml").display()
                ));
                continue;
            }
        };
        harnesses.push(ReportedHarness {
            key: key.clone(),
            harness_id,
            status,
        });
    }

    let skills_dir = root.join("skills");
    let catalog = SkillCatalog::discover(&skills_dir)
        .map_err(|error| anyhow::anyhow!("{}: {}", skills_dir.display(), error.reason()))?;
    for rejected in catalog.rejected() {
        use crate::contracts::skills::SkillRejection;
        let mut path = PathBuf::from(&rejected.path);
        if !matches!(
            rejected.reason,
            SkillRejection::InvalidSlug | SkillRejection::LinkedSkillDir
        ) {
            path.push(crate::adapters::skills::catalog::SKILL_FILE);
        }
        errors.push(format!("{}: {}", path.display(), rejected.reason.as_str()));
    }
    Ok(ValidationReport {
        name: directory.spec.name,
        version: directory.spec.spec_version,
        executor: directory.spec.executor.kind,
        peers: directory.peers.len(),
        harnesses,
        skills: catalog.entries().iter().map(|s| s.slug.clone()).collect(),
        quarantined,
        errors,
    })
}

fn validation_error(file: &Path, error: AgentSpecError) -> anyhow::Error {
    let field_path = |path: String, field: String| {
        if path == "<root>" {
            field
        } else {
            format!("{path}.{field}")
        }
    };
    let detail = match error {
        AgentSpecError::UnknownField { path, field } => {
            format!("{}: unknown field", field_path(path, field))
        }
        AgentSpecError::MissingField { path, field } => {
            format!("{}: missing required field", field_path(path, field))
        }
        // A YAML parser diagnostic can contain source text. Only report the affected file.
        AgentSpecError::Directory { .. } if file.ends_with("config.yaml") => {
            "cannot read or parse agent YAML".to_string()
        }
        AgentSpecError::Directory { reason, .. } => reason,
        _ => error.to_string(),
    };
    anyhow::anyhow!("{}: {detail}", file.display())
}

/// The Core pipeline over the persistent SQLite adapters.
type CoreStack = CorePipeline<
    SqliteApprovalRepository,
    SqliteTaskLedger,
    SqliteResourceLockRepository,
    GitWorktreeAdapter,
    SqliteOperationLedger,
>;

/// Assembled runtime: the router plus the ids it can reach.
#[derive(Debug)]
pub struct Composition {
    router: Arc<EngineSelector>,
    engine_ids: Vec<String>,
    routing: EngineRouting,
    fallback: FallbackPolicy,
    /// Receiver of the fallback event stream. Phase 3 replaces this with the real bus, but
    /// the wiring stays here: a consumer that drops the receiver only loses events, it never
    /// blocks Session creation (the sink is best-effort by design).
    events: mpsc::Receiver<DomainEvent>,
    task_ledger: Option<SqliteTaskLedger>,
    approval_control: Option<ApprovalControl<SqliteApprovalRepository, SqliteTaskLedger>>,
    operation_ledger: Option<SqliteOperationLedger>,
    outbox: Option<SqliteOutbox>,
    reconciliation: Option<SqliteStartupReconciliation>,
    task_manager: Option<TaskManager>,
    monitoring: Option<Arc<RuntimeStatusMonitor<SqliteTaskLedger, SqliteResourceLockRepository>>>,
    watchdog: Option<Arc<TaskWatchdog>>,
    watchdog_feed: Option<TaskWatchdogFeed>,
    health: Option<Arc<StorageReadiness>>,
    service: Option<ServiceLifecycle>,
    operation_review_host: Option<Arc<OperationReviewHostService>>,
    signal_monitor: Option<Arc<SignalMonitor>>,
    notice_repository: Option<Arc<SqliteNoticeRepository>>,
    notice_metrics: Option<Arc<NoticeMetrics>>,
    evolution_repository: Option<Arc<SqliteEvolutionRepository>>,
    evolution_skill: Option<Arc<SkillPipeline>>,
    /// Phase 21 Tool validator. The only place the Docker Sandbox adapter is assembled
    /// (spec section 17.6, RFC 0268 v2), and only when `evolution` is configured.
    evolution_tool: Option<Arc<ToolValidator>>,
    /// Phase 21 Core core-change pipeline, assembled only when `evolution` is configured.
    evolution_core: Option<Arc<CoreStack>>,
    /// Phase 23-A internal application entry; present when persistence was wired.
    application: Option<Arc<Application>>,
    /// Phase 23-A runtime-wide permission policy used by every Engine.
    tool_permission: Option<PermissionHandle>,
    /// Phase 23-A ledger-bound governed tool executor.
    tool_executor: Option<ToolExecutorHandle>,
    /// Phase 23-C review coordinator over immutable snapshots (C-13 / C-15); present only
    /// inside a build-time workspace checkout, which is where snapshots can be taken.
    review: Option<ReviewCoordinatorHandle>,
    /// Whether `OrchestrationPorts::worktrees` was wired (Core preflight or `--repo`).
    child_worktrees: bool,
    /// The production `SubTaskOrchestrator` behind the `sys_*` tools, so the `octog run`
    /// success path can bind its root Task through the same governed component.
    subtask_orchestrator: Option<SubTaskOrchestratorHandle>,
    /// Brain-tool mount lifecycle (octog/octog#107 v1.2): the loopback server, the binding
    /// table and the `BrainMountHooks` every ACP engine was given. Present when persistence
    /// was wired and the loopback listener could be bound.
    brain_mount: Option<Arc<BrainMount>>,
}

/// Debug wrapper for the production `SubTaskOrchestrator` over the SQLite stores.
pub struct SubTaskOrchestratorHandle(
    Arc<
        SubTaskOrchestrator<
            crate::adapters::storage::sqlite::orchestration::SqliteSubTaskRepository,
            crate::adapters::storage::sqlite::orchestration::SqliteAgentInbox,
            crate::adapters::storage::sqlite::orchestration::SqliteParentWaitRepository,
            SqliteTaskLedger,
        >,
    >,
);

impl std::fmt::Debug for SubTaskOrchestratorHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SubTaskOrchestrator")
    }
}

/// Debug wrapper for the review coordinator over the concrete SQLite and Git adapters.
pub struct ReviewCoordinatorHandle(
    Arc<
        ReviewCoordinator<
            GitReviewSnapshots,
            crate::adapters::storage::sqlite::orchestration::SqliteReviewSnapshotRepository,
        >,
    >,
);

impl std::fmt::Debug for ReviewCoordinatorHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ReviewCoordinator")
    }
}

/// Debug wrapper for a trait-object permission handler.
pub struct PermissionHandle(Arc<dyn PermissionHandler>);

impl std::fmt::Debug for PermissionHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PermissionHandler")
    }
}

/// Debug wrapper for a trait-object tool executor.
pub struct ToolExecutorHandle(Arc<dyn ToolExecutor>);

impl std::fmt::Debug for ToolExecutorHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ToolExecutor")
    }
}

/// Programmatic Phase 23-A tool governance configuration.
///
/// Phase 23-A has no YAML policy compilation yet (that is P23-B), so policies and upstream MCP
/// servers are supplied programmatically. An empty configuration preserves the fail-closed
/// behaviour: every tool call is denied.
#[derive(Debug, Clone, Default)]
pub struct ToolGovernance {
    policies: Vec<NamedPolicy>,
    mcp_servers: Vec<McpServerSpec>,
    verifier_registry: VerifierRegistry,
    verifier_bindings: Vec<(String, String)>,
}

#[derive(Clone, Default)]
struct VerifierRegistry(Vec<(String, Arc<dyn SideEffectVerifier>)>);

impl std::fmt::Debug for VerifierRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifierRegistry")
            .field("count", &self.0.len())
            .finish()
    }
}

struct SystemReviews {
    repository: Arc<SqliteOperationReviewRepository>,
    bindings: Bindings,
}

#[async_trait::async_trait]
impl ReviewSubmitter for SystemReviews {
    async fn submit(
        &self,
        binding: ExternalBinding,
        review: crate::contracts::ports::OperationReviewRequest,
    ) -> Result<(), OperationReviewHostError> {
        let (_, reader) = self
            .bindings
            .get(&binding.candidate.tool_name)
            .filter(|(id, _)| review.reviewer == format!("system:{id}"))
            .ok_or_else(|| StorageError::OperationReviewRejected {
                reason: "unbound verifier".into(),
            })?;
        // Only consult the preloaded attestation under the write lock. The async
        // external lookup has already finished and cannot be invoked by storage.
        let reader = reader.clone();
        let repository = self
            .repository
            .for_candidate(binding.candidate.clone(), move || {
                reader.binding(&binding.candidate).as_ref() == Some(&binding)
            });
        OperationReviewHostService::new(Arc::new(repository))
            .submit(review)
            .await
    }
}

impl ToolGovernance {
    /// Creates an empty governance configuration (deny all tools).
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one named allow policy.
    pub fn with_policy(mut self, policy: NamedPolicy) -> Self {
        self.policies.push(policy);
        self
    }

    /// Adds one upstream MCP stdio server reachable through the governed proxy.
    pub fn with_mcp_server(mut self, spec: McpServerSpec) -> Self {
        self.mcp_servers.push(spec);
        self
    }

    /// Registers a trusted read-only implementation. Registration alone permits no lookup.
    pub fn with_verifier(
        mut self,
        id: impl Into<String>,
        verifier: Arc<dyn SideEffectVerifier>,
    ) -> Self {
        self.verifier_registry.0.push((id.into(), verifier));
        self
    }

    /// Grants one normalized tool a startup lookup through a named verifier.
    /// No wildcards or implicit fallback to a different verifier are permitted.
    pub fn with_verifier_binding(mut self, tool: impl Into<String>, id: impl Into<String>) -> Self {
        self.verifier_bindings.push((tool.into(), id.into()));
        self
    }

    fn resolve_verifiers(&self) -> Result<Bindings, StorageError> {
        let invalid = || StorageError::InvalidConfiguration {
            reason: "invalid, duplicate or unresolved operation verifier binding".into(),
        };
        let mut registry = std::collections::BTreeMap::new();
        for (id, reader) in &self.verifier_registry.0 {
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || registry.insert(id, reader).is_some()
            {
                return Err(invalid());
            }
        }
        let mut bindings = Bindings::new();
        for (tool, id) in &self.verifier_bindings {
            let reader = registry.get(id).ok_or_else(invalid)?;
            if tool.is_empty()
                || tool.len() > 512
                || tool.contains('*')
                || tool.contains(char::is_whitespace)
                || tool.contains(char::is_control)
                || crate::kernel::tool_name::normalize_tool_call(Some(tool), None).is_err()
                || bindings
                    .insert(tool.clone(), (id.clone(), Arc::clone(reader)))
                    .is_some()
            {
                return Err(invalid());
            }
        }
        Ok(bindings)
    }

    /// Configured named policies.
    pub fn policies(&self) -> &[NamedPolicy] {
        &self.policies
    }

    /// Configured upstream MCP servers.
    pub fn mcp_servers(&self) -> &[McpServerSpec] {
        &self.mcp_servers
    }
}

/// Identity `/healthz` reports (RFC 0269 §1). The boot identity is the process-wide one drawn on
/// first use; `main` refuses to start when it cannot be drawn, so `unknown` here is unreachable
/// in the service and only names the case for library callers.
fn process_identity() -> ProcessIdentity {
    ProcessIdentity {
        version: crate::VERSION,
        commit: BUILD_COMMIT,
        boot_id: boot_id().unwrap_or("unknown"),
    }
}

impl Composition {
    /// Router for creating Sessions.
    pub fn router(&self) -> &EngineSelector {
        self.router.as_ref()
    }

    /// Ids of the registered Engines, sorted.
    pub fn engine_ids(&self) -> &[String] {
        &self.engine_ids
    }

    /// Routing table the runtime was assembled with.
    pub fn routing(&self) -> &EngineRouting {
        &self.routing
    }

    /// Fallback policy the runtime was assembled with.
    pub fn fallback(&self) -> &FallbackPolicy {
        &self.fallback
    }

    /// Receiver of the fallback event stream.
    pub fn events(&mut self) -> &mut mpsc::Receiver<DomainEvent> {
        &mut self.events
    }

    /// Durable Task ledger, when persistence was wired.
    pub fn task_ledger(&self) -> Option<&SqliteTaskLedger> {
        self.task_ledger.as_ref()
    }

    /// The persistent approval gate for agent turns, independent of the Core pipeline.
    pub fn approval_control(
        &self,
    ) -> Option<&ApprovalControl<SqliteApprovalRepository, SqliteTaskLedger>> {
        self.approval_control.as_ref()
    }

    /// Durable operations ledger, when persistence was wired.
    pub fn operation_ledger(&self) -> Option<&SqliteOperationLedger> {
        self.operation_ledger.as_ref()
    }

    /// Durable outbox, when persistence was wired.
    pub fn outbox(&self) -> Option<&SqliteOutbox> {
        self.outbox.as_ref()
    }

    /// Startup reconciler, when persistence was wired.
    pub fn reconciliation(&self) -> Option<&SqliteStartupReconciliation> {
        self.reconciliation.as_ref()
    }

    /// Runtime task management API, when persistence was wired.
    pub fn task_manager(&self) -> Option<&TaskManager> {
        self.task_manager.as_ref()
    }

    /// Runtime status monitoring API, when persistence was wired.
    pub fn monitoring(
        &self,
    ) -> Option<&Arc<RuntimeStatusMonitor<SqliteTaskLedger, SqliteResourceLockRepository>>> {
        self.monitoring.as_ref()
    }

    /// Task Watchdog, when persistence was wired.
    pub fn watchdog(&self) -> Option<&Arc<TaskWatchdog>> {
        self.watchdog.as_ref()
    }

    /// Fan-out that carries Watchdog timeouts to the Task Watchdog SSE route.
    pub fn watchdog_feed(&self) -> Option<&TaskWatchdogFeed> {
        self.watchdog_feed.as_ref()
    }

    /// Phase 7 storage readiness, when persistence was wired.
    pub fn health(&self) -> Option<&Arc<StorageReadiness>> {
        self.health.as_ref()
    }

    /// Phase 7 service lifecycle, when persistence was wired.
    ///
    /// Hands the lifecycle out by value: its background tasks (Watchdog, Outbox publisher) are
    /// `FnOnce`, so a clone would silently run the service without them. It can be taken once.
    pub fn service(&mut self) -> Option<ServiceLifecycle> {
        self.service.take()
    }

    /// Phase 9 trusted-host Operation Review service, when persistence was wired.
    pub fn operation_review_host(&self) -> Option<&Arc<OperationReviewHostService>> {
        self.operation_review_host.as_ref()
    }

    /// Phase 19 signal watcher, present only when at least one source is configured.
    pub fn signal_monitor(&self) -> Option<&Arc<SignalMonitor>> {
        self.signal_monitor.as_ref()
    }

    /// Phase 20 notice ledger, present when persistence is wired.
    pub fn notice_repository(&self) -> Option<&Arc<SqliteNoticeRepository>> {
        self.notice_repository.as_ref()
    }

    /// Phase 20 sanitized notice metrics, present when persistence is wired.
    pub fn notice_metrics(&self) -> Option<&Arc<NoticeMetrics>> {
        self.notice_metrics.as_ref()
    }

    /// Phase 21 append-only evolution ledger, present when persistence is wired.
    pub fn evolution_repository(&self) -> Option<&Arc<SqliteEvolutionRepository>> {
        self.evolution_repository.as_ref()
    }

    /// Phase 21 Skill Tier pipeline, present when persistence and `evolution` are wired.
    /// Core is not assembled in this phase.
    pub fn evolution_skill(&self) -> Option<&Arc<SkillPipeline>> {
        self.evolution_skill.as_ref()
    }

    /// Phase 21 Tool offline tool validation pipeline, present when `evolution` is configured.
    pub fn evolution_tool(&self) -> Option<&Arc<ToolValidator>> {
        self.evolution_tool.as_ref()
    }

    /// Phase 21 Core core-change pipeline, present when `evolution` is configured.
    pub fn evolution_core(&self) -> Option<&Arc<CoreStack>> {
        self.evolution_core.as_ref()
    }

    /// Sanitized evolution counters of the Core pipeline (`evolution_requests_total`,
    /// `evolution_gate_failures_total`); `None` without `evolution`.
    pub fn evolution_metrics(&self) -> Option<&Arc<EvolutionMetrics>> {
        self.evolution_core
            .as_ref()
            .map(|pipeline| pipeline.metrics())
    }

    /// Phase 23-A internal application entry, present when persistence was wired.
    pub fn application(&self) -> Option<&Arc<Application>> {
        self.application.as_ref()
    }

    /// Phase 23-A governed Orchestrator, present when persistence was wired.
    pub fn orchestrator(&self) -> Option<&Arc<Orchestrator>> {
        self.application
            .as_ref()
            .map(|application| application.orchestrator())
    }

    /// Phase 23-A runtime-wide permission policy, present when persistence was wired.
    pub fn tool_permission(&self) -> Option<&Arc<dyn PermissionHandler>> {
        self.tool_permission.as_ref().map(|handle| &handle.0)
    }

    /// The brain-tool mount lifecycle, when one was assembled.
    pub fn brain_mount(&self) -> Option<&Arc<BrainMount>> {
        self.brain_mount.as_ref()
    }

    /// Phase 23-A governed tool executor, present when persistence was wired.
    pub fn tool_executor(&self) -> Option<&Arc<dyn ToolExecutor>> {
        self.tool_executor.as_ref().map(|handle| &handle.0)
    }

    /// The Phase 23-C review coordinator (C-13 / C-15), when a workspace checkout is available.
    pub fn review_coordinator(
        &self,
    ) -> Option<
        &Arc<
            ReviewCoordinator<
                GitReviewSnapshots,
                crate::adapters::storage::sqlite::orchestration::SqliteReviewSnapshotRepository,
            >,
        >,
    > {
        self.review.as_ref().map(|handle| &handle.0)
    }

    /// The production `SubTaskOrchestrator`, present when persistence was wired.
    pub fn subtask_orchestrator(
        &self,
    ) -> Option<
        &Arc<
            SubTaskOrchestrator<
                crate::adapters::storage::sqlite::orchestration::SqliteSubTaskRepository,
                crate::adapters::storage::sqlite::orchestration::SqliteAgentInbox,
                crate::adapters::storage::sqlite::orchestration::SqliteParentWaitRepository,
                SqliteTaskLedger,
            >,
        >,
    > {
        self.subtask_orchestrator.as_ref().map(|handle| &handle.0)
    }

    /// Whether a `ChildWorktrees` allocator was wired into the orchestrator: the Core
    /// preflight (`[evolution]`) or `octog run --repo` supplied a checkout (octog/octog#186).
    pub fn has_child_worktrees(&self) -> bool {
        self.child_worktrees
    }
}

/// Builds the runtime from configuration.
pub fn build(config: &Config) -> Composition {
    build_with_registry(config, build_registry(config))
}

fn build_with_registry(config: &Config, registry: EngineCatalog) -> Composition {
    let routing = config.routing().clone();
    let fallback = config.fallback().clone();
    let engine_ids = registry.ids().into_iter().map(str::to_string).collect();
    let (event_tx, event_rx) = mpsc::channel::<DomainEvent>(64);
    let router = Arc::new(
        EngineSelector::new(Arc::new(registry), routing.clone(), fallback.clone())
            .with_event_sink(event_tx),
    );
    Composition {
        router,
        engine_ids,
        routing,
        fallback,
        events: event_rx,
        task_ledger: None,
        approval_control: None,
        operation_ledger: None,
        outbox: None,
        reconciliation: None,
        task_manager: None,
        monitoring: None,
        watchdog: None,
        watchdog_feed: None,
        health: None,
        service: None,
        operation_review_host: None,
        signal_monitor: None,
        notice_repository: None,
        notice_metrics: None,
        evolution_repository: None,
        evolution_skill: None,
        evolution_tool: None,
        evolution_core: None,
        application: None,
        tool_permission: None,
        tool_executor: None,
        review: None,
        child_worktrees: false,
        subtask_orchestrator: None,
        brain_mount: None,
    }
}

/// Builds the runtime with durable persistence and runs startup reconciliation.
///
/// This is the only assembly point that touches the storage adapters. A reconciliation failure
/// fails startup fail-closed (spec §12).
pub async fn build_persistent(
    config: &Config,
) -> Result<
    (
        Composition,
        std::sync::Arc<crate::runtime::outbox_publisher::OutboxPublisher>,
    ),
    crate::contracts::errors::StorageError,
> {
    build_persistent_with_governance(config, ToolGovernance::default()).await
}

/// Builds the persistent runtime with programmatic Phase 23-A tool governance.
///
/// With an empty [`ToolGovernance`] this is identical to [`build_persistent`]: every tool call is
/// denied (fail-closed).
pub async fn build_persistent_with_governance(
    config: &Config,
    governance: ToolGovernance,
) -> Result<
    (
        Composition,
        std::sync::Arc<crate::runtime::outbox_publisher::OutboxPublisher>,
    ),
    crate::contracts::errors::StorageError,
> {
    build_persistent_with_registry(config, None, governance, None, None, None, None, None, None)
        .await
}

/// Supplies a trusted per-request authorization and evidence policy for operation review only.
///
/// Hosts must authenticate the caller and authorize the exact operation. Other routes retain
/// their existing policies. The default binary never supplies this capability.
pub async fn build_persistent_with_review_host(
    config: &Config,
    governance: ToolGovernance,
    host: Arc<dyn ReviewHost>,
) -> Result<(Composition, Arc<OutboxPublisher>), StorageError> {
    build_persistent_with_registry(
        config,
        None,
        governance,
        None,
        Some(host),
        None,
        None,
        None,
        None,
    )
    .await
}

/// Builds the persistent runtime with an explicit Core source checkout.
///
/// `None` selects the build-time workspace (the production default). The override exists for
/// the composition tests and diagnostics only; it is not a configuration surface.
pub async fn build_persistent_with_core_source(
    config: &Config,
    core_source_override: Option<&Path>,
) -> Result<
    (
        Composition,
        std::sync::Arc<crate::runtime::outbox_publisher::OutboxPublisher>,
    ),
    crate::contracts::errors::StorageError,
> {
    build_persistent_with_registry(
        config,
        None,
        ToolGovernance::default(),
        core_source_override,
        None,
        None,
        None,
        None,
        None,
    )
    .await
}

/// Builds the persistent runtime for one `octog run` success path.
///
/// `harnesses` is the admission snapshot a completed preflight produced. The service
/// composed here never serves HTTP; it exists only so the root Task is bound and the
/// brain turn is driven through the same governed executor and `sys_*` tools as a Task
/// dispatched by the service.
pub async fn build_persistent_for_run(
    config: &Config,
    harnesses: crate::runtime::orchestration::Harnesses,
    launcher: Option<Arc<dyn WorkerLauncher>>,
) -> Result<
    (
        Composition,
        std::sync::Arc<crate::runtime::outbox_publisher::OutboxPublisher>,
    ),
    crate::contracts::errors::StorageError,
> {
    build_persistent_for_run_with_release(config, harnesses, launcher, None).await
}

/// [`build_persistent_for_run`] with the operator's release of one same-vendor review
/// result (octog/octog#165 D4). `None` releases nothing: a same-vendor review is refused.
/// `run_repo` is the validated `--repo` input (octog/octog#186): when given, children get a
/// worktree under `<data_dir>/worktrees` and `sys_request_review` has a snapshot backend;
/// `None` composes exactly the pre-#186 run path (this is [`build_persistent_for_run_with_release`]).
#[allow(clippy::too_many_arguments)]
pub async fn build_persistent_for_run_with_repo(
    config: &Config,
    harnesses: crate::runtime::orchestration::Harnesses,
    launcher: Option<Arc<dyn WorkerLauncher>>,
    release: Option<crate::runtime::review::VendorRelease>,
    run_repo: Option<&RunRepo>,
) -> Result<
    (
        Composition,
        std::sync::Arc<crate::runtime::outbox_publisher::OutboxPublisher>,
    ),
    crate::contracts::errors::StorageError,
> {
    // RFC 0006 §1.5: the brain's required tool surface is the `sys_*` orchestration tools.
    // `sys_os_shell` stays out (T3 forbids exposing a raw shell to the brain); purpose
    // narrowing and the standing authorization are enforced by the orchestrator on every
    // call, never by this allowlist alone.
    let governance = ToolGovernance::new().with_policy(NamedPolicy::new(
        "run-brain",
        tool_names::ALL
            .iter()
            .copied()
            .filter(|name| *name != tool_names::OS_SHELL),
    ));
    build_persistent_with_registry(
        config,
        None,
        governance,
        None,
        None,
        Some(harnesses),
        launcher,
        release,
        run_repo,
    )
    .await
}

/// [`build_persistent_for_run_with_repo`] without a `--repo` input: the pre-#186 composition.
pub async fn build_persistent_for_run_with_release(
    config: &Config,
    harnesses: crate::runtime::orchestration::Harnesses,
    launcher: Option<Arc<dyn WorkerLauncher>>,
    release: Option<crate::runtime::review::VendorRelease>,
) -> Result<
    (
        Composition,
        std::sync::Arc<crate::runtime::outbox_publisher::OutboxPublisher>,
    ),
    crate::contracts::errors::StorageError,
> {
    build_persistent_for_run_with_repo(config, harnesses, launcher, release, None).await
}

/// Outcome of one `octog run` success path.
#[derive(Debug)]
pub enum RunOutcome {
    /// The root Task reached `Completed` after every dispatched child finished.
    Completed {
        /// The root Task id.
        task_id: crate::contracts::models::TaskId,
        /// Final brain output of the summary turn.
        summary: String,
    },
    /// The run failed; the root Task is left in its current state for inspection.
    Failed {
        /// The root Task id, when one was bound.
        task_id: Option<crate::contracts::models::TaskId>,
        /// Sanitized reason (no prompt or model output).
        reason: String,
    },
    /// The wait deadline expired; the parked root is left in `NeedsHumanCheck`.
    Blocked {
        /// The root Task id.
        task_id: crate::contracts::models::TaskId,
        /// Sanitized reason (no prompt or model output).
        reason: String,
    },
}

/// Drives one `octog run` to completion through the production composition.
///
/// Enforcement point: the root Task and its Attempt are created only through the
/// `SubTaskOrchestrator` (FSM transitions with event + outbox rows); the brain turn runs
/// through `Orchestrator::run_turn` so every `sys_*` call is ledger-bound; a dispatch
/// parks the root in `WaitingChildren` and the process waits for the wake; the summary
/// turn opens a new Attempt. Cancellation stops the wait and leaves the root as is.
pub async fn run_root(
    composition: &Composition,
    brain: SessionOptions,
    goal: &str,
    cancellation: tokio_util::sync::CancellationToken,
) -> Result<RunOutcome, crate::contracts::errors::StorageError> {
    let orchestration = composition
        .subtask_orchestrator()
        .ok_or_else(|| StorageError::Unavailable {
            reason: "no orchestration was wired".to_string(),
        })?
        .clone();
    // RFC 0057 amendment 2027-01-02: a development run admitted without a manifest
    // answer is tagged in the admission snapshot hash input and in both root Task
    // events, so the ledger distinguishes it from an attested run. An attested run
    // adds no key and hashes exactly as before.
    let admission = orchestration
        .session_get_info()
        .brain_readiness
        .admission_tag();
    let orchestrator = composition
        .orchestrator()
        .ok_or_else(|| StorageError::Unavailable {
            reason: "no governed orchestrator was wired".to_string(),
        })?
        .clone();
    let mut snapshot_input = serde_json::json!({
        "harnesses": orchestration.session_get_info().configured_harnesses,
    });
    if let Some(tag) = admission {
        snapshot_input["admission"] = serde_json::Value::String(tag.to_string());
    }
    let snapshot_hash = crate::kernel::json_digest::canonical_sha256(&snapshot_input);
    let root = orchestration
        .bind_root(goal, &snapshot_hash, admission)
        .await?;
    let mut options = brain;
    options.workdir = options.workdir.trim().to_string();
    // BrainTool mount (octog/octog#107 v1.2): the brain session carries the mount, so every
    // `sys_*` call the bridge makes enters through the governed executor. A run without a
    // mount is refused: a brain that cannot reach the executor must not be driven.
    let mount = composition
        .brain_mount()
        .ok_or_else(|| StorageError::Unavailable {
            reason: "no brain tool mount was wired".to_string(),
        })?
        .clone();
    // A placeholder mount is only a trigger for the driver's Phase A: the real bridge dir
    // and arguments are supplied by `BrainMount::phase_a` before `session/new` is sent.
    let mounted = relay_mount(&mount.relay_command, &mount.bridge_root.join("unbound"));
    options.brain_tools = Some(mounted);
    mount.admit_attempt(&root.attempt_id);
    let first = orchestrator
        .run_turn(
            TurnRequest::new(
                root.task_id.clone(),
                root.attempt_id.clone(),
                goal,
                options.clone(),
            )
            .with_snapshot_hash(snapshot_hash.clone())
            .with_cancellation(cancellation.clone()),
        )
        .await;
    let first_output = match first.output {
        Ok(output) => output,
        Err(error) => {
            // The mount is torn down inside `run_turn` before it returns: an unsettled denial
            // audit parks the root even when the turn itself failed (octog/octog#107 v1.2 §5.5).
            mount.end_attempt(&root.attempt_id);
            // A reviewer the failed turn had already launched is closed, never abandoned
            // as a `Running` child with no session behind it.
            abandon_reviewers(&orchestration).await;
            if let Some(parked) = park_if_audit_unsettled(&orchestration, &mount, &root).await? {
                return Ok(parked);
            }
            let reason = format!("brain turn failed: {error}");
            orchestration
                .fail_root(&root.task_id, &error_class(&error))
                .await?;
            return Ok(RunOutcome::Failed {
                task_id: Some(root.task_id),
                reason,
            });
        }
    };
    mount.end_attempt(&root.attempt_id);
    // Reviewers `sys_request_review` launched inside the turn run their governed turns
    // detached, like every other session child (octog/octog#165); they are already
    // `Running`, so the launch loop below must not touch them. They start before the
    // audit park so a parked root still has the reviewer's completion to wake it.
    let reviewing = launch_reviewers(&orchestration, &orchestrator, &options).await;
    if let Some(parked) = park_if_audit_unsettled(&orchestration, &mount, &root).await? {
        return Ok(parked);
    }
    // A reviewer counts as a dispatched descendant: its governed turn is detached and
    // writes the verdict and the brain's inbox entry, so a turn that only launched
    // reviewers must still go through the wait loop. Completing the root here would end
    // `block_on` and drop the runtime under the running reviewer.
    let dispatched = !reviewing.is_empty()
        || first
            .tool_calls
            .iter()
            .any(|call| call.normalized_name == tool_names::SESSION_SEND);
    if !dispatched {
        orchestration
            .complete_root(&root.task_id, &first_output)
            .await?;
        return Ok(RunOutcome::Completed {
            task_id: root.task_id,
            summary: first_output,
        });
    }
    // Launch every reserved child while the root is still `Running`: `reserve_dispatch`
    // requires a `Running` parent, and a child that never launches would leave the root
    // parked until `ask_timeout`. A launch that cannot start fails that child only.
    let mut workers = Vec::new();
    for child in orchestration
        .pending_children(&root.task_id)
        .await?
        .into_iter()
        .filter(|child| !reviewing.contains(&child.task_id))
    {
        match orchestration
            .spawn_worker_with_session(&child.task_id, None)
            .await
        {
            Ok(spawned) => {
                if spawned.session {
                    // Session path (octog/octog#141 v2): the child's prompt runs as a
                    // governed turn on the process the launcher owns. The session task is
                    // detached and is the child's only terminal writer, so the child gets
                    // no exit observer (one terminal writer per child, decision 3).
                    let spawned_child_id = spawned.lineage.task_id.clone();
                    let orchestration = Arc::clone(&orchestration);
                    let orchestrator = Arc::clone(&orchestrator);
                    let brain = options.clone();
                    tokio::spawn(async move {
                        let outcome = crate::runtime::child_session::run_child_session(
                            orchestration,
                            orchestrator,
                            brain,
                            spawned,
                        )
                        .await;
                        tracing::info!(child = %spawned_child_id, ?outcome, "child session ended");
                    });
                    continue;
                }
                workers.push((child.task_id, spawned.worker));
            }
            Err(refusal) => {
                orchestration
                    .fail_child(&child.task_id, &refusal.to_string())
                    .await?;
            }
        }
    }
    // A child that could not launch was cancelled and already delivered its failed inbox
    // entry to the still-`Running` root. With no live child left there is nothing to wait
    // for, so the run proceeds to the summary turn instead of parking until `ask_timeout`.
    // A reviewer launched by the turn is `Running`, not pending, and is waited for like
    // any other live descendant.
    if orchestration
        .pending_children(&root.task_id)
        .await?
        .is_empty()
        && !orchestration.has_pending_descendants(&root.task_id).await?
    {
        let resumed = orchestration
            .open_root_attempt(&root.task_id, &snapshot_hash)
            .await?;
        return match summary_turn(
            &orchestration,
            &orchestrator,
            &root,
            resumed,
            &mount,
            goal,
            options,
            snapshot_hash,
            cancellation,
        )
        .await?
        {
            // No live child was left, so the turn cannot end with pending descendants.
            TurnOutcome::Finished(outcome) => Ok(outcome),
            TurnOutcome::StillWaiting(_) => Err(StorageError::Corrupt {
                reason: "root has pending descendants after every child launch failed".to_string(),
            }),
        };
    }
    // Observe real worker exits (bare launches only) and turn them into fenced child
    // completions. The    // observers are released (not cancelled) when the run ends, so a worker that is
    // still live after a timeout or a cancellation keeps its completion path: when it
    // later exits, the detached observer still performs the fenced `complete_child`
    // instead of leaving an `Executing` dispatch for restart reconciliation (#128).
    // They are created once for the invocation and survive every wake / re-park cycle
    // (#136 A-14): a wake never cancels a live observer and a re-park never duplicates one.
    let workers = Arc::new(workers);
    let observers: Vec<_> = workers
        .iter()
        .map(|(child_task_id, worker)| {
            let orchestration = Arc::clone(&orchestration);
            let child_task_id = child_task_id.clone();
            let worker = worker.clone();
            let observer_cancellation = cancellation.child_token();
            tokio::spawn(async move {
                if let Ok(Some(exit)) = orchestration
                    .wait_for_worker(&worker, observer_cancellation)
                    .await
                {
                    let _ = orchestration
                        .complete_child(&child_task_id, None, !exit.success)
                        .await;
                }
            })
        })
        .collect();
    // One invocation owns the root until a terminal status, the wait deadline or
    // cancellation (#136). A child failure wakes the root at once (RFC §2.1 row 2); when
    // the resumed brain turn ends with live descendants the root re-parks with its
    // original deadline and the same loop keeps waiting. Every park, first or repeated,
    // is followed by `reconcile_wake` so a notification delivered while the root was
    // `Running` is never lost (A-04).
    let mut parked = orchestration.park_root(&root).await?;
    loop {
        if parked != ParkOutcome::Parked {
            // The root did not park (a child already moved it, or it is no longer
            // `Running`): never wait on it.
            let status = orchestration
                .await_wake(&root, cancellation.clone())
                .await?;
            drop(observers);
            return finish_unparked(&orchestration, &root, status).await;
        }
        // Close the park / completion race: a child that finished before the park
        // delivered its entry to a `Running` root and so never woke it.
        let woken = orchestration.reconcile_wake(&root).await? == WakeOutcome::Woken;
        if !woken {
            let status = orchestration
                .await_wake(&root, cancellation.clone())
                .await?;
            if status != TaskStatus::Queued {
                // A timeout leaves live workers behind: their detached observers keep
                // running and reconcile each exit. A run cancellation stops them through
                // the child token.
                drop(observers);
                return finish_unparked(&orchestration, &root, status).await;
            }
        }
        let resumed = orchestration
            .rewake_root(&root.task_id, &snapshot_hash)
            .await?;
        match summary_turn(
            &orchestration,
            &orchestrator,
            &root,
            resumed,
            &mount,
            goal,
            options.clone(),
            snapshot_hash.clone(),
            cancellation.clone(),
        )
        .await?
        {
            TurnOutcome::Finished(outcome) => {
                launch_reviewers(&orchestration, &orchestrator, &options).await;
                drop(observers);
                return Ok(outcome);
            }
            TurnOutcome::StillWaiting(resumed) => {
                launch_reviewers(&orchestration, &orchestrator, &options).await;
                // Descendants are still live: re-park with the persisted deadline, never
                // `now + ask_timeout` (A-09). `ParkOutcome::Parked` is the only accepted
                // result; anything else falls to the next iteration's not-parked branch.
                parked = orchestration.repark_root(&resumed).await?;
            }
        }
    }
}

/// Closes every reviewer the brain launched in a turn that then failed: its process is
/// stopped and its child ends as failed only on a confirmed stop (C-18), through the same
/// pre-prompt path as a failed session attach.
async fn abandon_reviewers(orchestration: &Arc<RunOrchestration>) {
    for reviewer in orchestration.take_reviewers() {
        let task_id = reviewer.spawned.lineage.task_id.clone();
        let outcome =
            crate::runtime::child_session::stop_and_fail(Arc::clone(orchestration), &task_id).await;
        tracing::info!(child = %task_id, ?outcome, "reviewer abandoned by a failed brain turn");
    }
}

/// Runs every reviewer the brain's turn launched; returns their Task ids.
///
/// One terminal writer per child: the reviewer session task is the only writer of its
/// completion, exactly like [`crate::runtime::child_session::run_child_session`].
async fn launch_reviewers(
    orchestration: &Arc<RunOrchestration>,
    orchestrator: &Arc<Orchestrator>,
    brain: &SessionOptions,
) -> std::collections::BTreeSet<crate::contracts::models::TaskId> {
    let reviewers = orchestration.take_reviewers();
    let ids = reviewers
        .iter()
        .map(|reviewer| reviewer.spawned.lineage.task_id.clone())
        .collect();
    for reviewer in reviewers {
        let orchestration = Arc::clone(orchestration);
        let orchestrator = Arc::clone(orchestrator);
        let brain = brain.clone();
        tokio::spawn(async move {
            let outcome = crate::runtime::child_session::run_review_session(
                orchestration,
                orchestrator,
                brain,
                reviewer,
            )
            .await;
            tracing::info!(?outcome, "reviewer session ended");
        });
    }
    ids
}

/// What a resumed brain turn leaves behind.
enum TurnOutcome {
    /// The root reached a terminal status, the wait deadline, or a parked-for-audit stop;
    /// carry the `RunOutcome` to the caller.
    Finished(RunOutcome),
    /// The turn ended while descendants are still non-terminal: the identity of the
    /// Attempt that ran it, for the caller to re-park under the persisted deadline.
    StillWaiting(crate::runtime::orchestration::ToolExecutionIdentity),
}

/// Runs the summary turn on `resumed`. When every descendant is terminal it completes
/// the root; while any descendant is still live it returns `StillWaiting` instead of
/// attempting a terminal transition, so the ledger guard is never asked to arbitrate a
/// race the run path can settle itself (#136).
#[allow(clippy::too_many_arguments)]
async fn summary_turn(
    orchestration: &Arc<RunOrchestration>,
    orchestrator: &Arc<Orchestrator>,
    root: &crate::runtime::orchestration::ToolExecutionIdentity,
    resumed: crate::runtime::orchestration::ToolExecutionIdentity,
    mount: &BrainMount,
    goal: &str,
    options: SessionOptions,
    snapshot_hash: String,
    cancellation: tokio_util::sync::CancellationToken,
) -> Result<TurnOutcome, StorageError> {
    mount.admit_attempt(&resumed.attempt_id);
    let second = orchestrator
        .run_turn(
            TurnRequest::new(
                resumed.task_id.clone(),
                resumed.attempt_id.clone(),
                goal,
                options,
            )
            .with_snapshot_hash(snapshot_hash)
            .with_cancellation(cancellation),
        )
        .await;
    mount.end_attempt(&resumed.attempt_id);
    if let Some(parked) = park_if_audit_unsettled(orchestration, mount, root).await? {
        return Ok(TurnOutcome::Finished(parked));
    }
    let summary = match second.output {
        Ok(summary) => summary,
        Err(error) => {
            let reason = format!("summary turn failed: {error}");
            orchestration
                .fail_root(&root.task_id, &error_class(&error))
                .await?;
            return Ok(TurnOutcome::Finished(RunOutcome::Failed {
                task_id: Some(root.task_id.clone()),
                reason,
            }));
        }
    };
    if orchestration.has_pending_descendants(&root.task_id).await? {
        return Ok(TurnOutcome::StillWaiting(resumed));
    }
    orchestration.complete_root(&root.task_id, &summary).await?;
    Ok(TurnOutcome::Finished(RunOutcome::Completed {
        task_id: root.task_id.clone(),
        summary,
    }))
}

/// The production `SubTaskOrchestrator` type the run path drives.
type RunOrchestration = SubTaskOrchestrator<
    crate::adapters::storage::sqlite::orchestration::SqliteSubTaskRepository,
    crate::adapters::storage::sqlite::orchestration::SqliteAgentInbox,
    crate::adapters::storage::sqlite::orchestration::SqliteParentWaitRepository,
    SqliteTaskLedger,
>;

/// Parks the root after a brain turn when its mount was revoked with an unsettled denial
/// audit (octog/octog#107 v1.2 §5.5). Returns the parked outcome, if any.
async fn park_if_audit_unsettled(
    orchestration: &Arc<RunOrchestration>,
    mount: &BrainMount,
    root: &crate::runtime::orchestration::ToolExecutionIdentity,
) -> Result<Option<RunOutcome>, StorageError> {
    if mount.take_unsettled() == 0 {
        return Ok(None);
    }
    // A root that is not `Running` cannot take the `-> NeedsHumanCheck` edge here; it is
    // left as it is (restart reconciliation owns it) and the run still stops: the run never
    // continues past an unsettled denial audit.
    orchestration.park_root_for_audit(&root.task_id).await?;
    Ok(Some(RunOutcome::Blocked {
        task_id: root.task_id.clone(),
        reason: "brain tool mount revoked with an unsettled denial audit".to_string(),
    }))
}

/// Ends the run when the root left the wait in a state other than a clean wake.
///
/// Enforcement point: a root that is still parked (`WaitingChildren`, cancellation) or
/// parked with an expired deadline (`NeedsHumanCheck`) is left exactly as it is for
/// restart reconciliation, so no illegal `-> Completed` edge is attempted and the
/// operator sees why the run stopped. Only a root that is still `Running` is failed.
async fn finish_unparked(
    orchestration: &Arc<RunOrchestration>,
    root: &crate::runtime::orchestration::ToolExecutionIdentity,
    status: TaskStatus,
) -> Result<RunOutcome, StorageError> {
    let reason = match status {
        TaskStatus::WaitingChildren => "cancelled while waiting for children".to_string(),
        TaskStatus::NeedsHumanCheck => "root wait timed out".to_string(),
        TaskStatus::Queued => "root was woken but its attempt could not be reopened".to_string(),
        other => format!("root left the wait as {other:?}"),
    };
    if status == TaskStatus::Running {
        orchestration
            .fail_root(&root.task_id, "run_unparked")
            .await?;
    }
    if status == TaskStatus::NeedsHumanCheck {
        Ok(RunOutcome::Blocked {
            task_id: root.task_id.clone(),
            reason,
        })
    } else {
        Ok(RunOutcome::Failed {
            task_id: Some(root.task_id.clone()),
            reason,
        })
    }
}

/// The `AgentError` variant name. Only the class is persisted; the message may carry
/// provider or tool text.
fn error_class(error: &AgentError) -> String {
    let name = match error {
        AgentError::EngineUnavailable { .. } => "EngineUnavailable",
        AgentError::SessionClosed { .. } => "SessionClosed",
        AgentError::SessionBusy { .. } => "SessionBusy",
        AgentError::Cancelled => "Cancelled",
        AgentError::Protocol { .. } => "Protocol",
        AgentError::Timeout { .. } => "Timeout",
        AgentError::ToolLoopExceeded { .. } => "ToolLoopExceeded",
        AgentError::Permission(_) => "Permission",
        AgentError::Engine(_) => "Engine",
    };
    name.to_ascii_lowercase()
}

struct CoreInputs {
    policy: CorePolicy,
    source: PathBuf,
    worktree_root: PathBuf,
}

/// The repository a child worktree branches from and the root its worktrees live under.
/// Produced by the Core preflight (`[evolution]`) or by `octog run --repo` (octog/octog#186);
/// the evolution Core pipeline reads only [`CoreInputs`].
struct RepoInputs {
    source: PathBuf,
    worktree_root: PathBuf,
}

/// Validates the Core configuration and source checkout before anything persistent happens.
///
/// Enforcement point: an invalid policy, a missing checkout or a checkout whose `.git` is
/// not a directory (a linked Worktree keeps a `.git` file and its metadata in the common
/// directory, which the Worktree adapter does not read), or one Git does not recognize as
/// a checkout root (an empty `.git` directory passes the directory check), fails with a
/// configuration error that never carries the absolute path. Git itself not being runnable, or
/// the working directory being unresolvable, is an environment failure: it fails with a
/// precondition error (exit code 1) rather than blaming the configuration.
fn preflight_core(
    config: &Config,
    core_source_override: Option<&Path>,
) -> Result<Option<CoreInputs>, crate::contracts::errors::StorageError> {
    preflight_core_with(
        config,
        core_source_override,
        crate::adapters::worktree::git::git_output_classified,
    )
}

fn preflight_core_with(
    config: &Config,
    core_source_override: Option<&Path>,
    git_query: fn(
        &Path,
        &[&str],
    ) -> Result<String, crate::adapters::worktree::git::GitCommandError>,
) -> Result<Option<CoreInputs>, crate::contracts::errors::StorageError> {
    let Some(evolution) = config.evolution() else {
        return Ok(None);
    };
    fn invalid(reason: impl Into<String>) -> crate::contracts::errors::StorageError {
        crate::contracts::errors::StorageError::InvalidConfiguration {
            reason: reason.into(),
        }
    }
    fn environment(reason: impl Into<String>) -> crate::contracts::errors::StorageError {
        crate::contracts::errors::StorageError::PreconditionFailed {
            reason: reason.into(),
        }
    }
    let core = evolution.core();
    // `CorePolicy::new` refuses a parent component (`../x`) that the config loader lets
    // through, so its error is a typed one, never a panic.
    let policy = CorePolicy::new(
        core.allowed_paths().to_vec(),
        core.gate_timeout_millis(),
        core.worktree_retention_millis(),
    )
    .map_err(|error| invalid(error.to_string()))?;
    // Both adapters hand this root to `git -C <source>`, and Git reads a relative path
    // against the source checkout, not against the Runtime's working directory: a relative
    // `data` would create the checkout inside the source repository. The root therefore
    // reaches the adapters absolute only.
    let worktree_root = std::env::current_dir()
        .map(|cwd| cwd.join(config.data_dir()))
        .map_err(|_| {
            environment(
                "evolution cannot resolve the data directory: the working directory is not available",
            )
        })?
        .join(evolution.worktree_root());
    // The package sits at the workspace root, so the manifest directory is the workspace this
    // binary was built from.
    let source = core_source_override
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
    // The adapters receive the resolved directory, never a path with `..`.
    let root = std::fs::canonicalize(&source).map_err(|_| {
        invalid(
            "evolution requires a Git source checkout at the build-time workspace; \
                     see docs/DEPLOYMENT.md",
        )
    })?;
    if !root.join(".git").is_dir() {
        return Err(invalid(
            "evolution requires a primary Git checkout (.git directory) at the \
                     build-time workspace; linked worktrees are not supported; see \
                     docs/DEPLOYMENT.md",
        ));
    }
    // Git's own view of the checkout: an empty `.git` directory passes the check above,
    // and reconciliation would run before the first Worktree operation notices. The
    // command runs with the adapter's isolated environment; the error text names neither
    // directory.
    let git_checkout = || -> Result<(), crate::contracts::errors::StorageError> {
        let toplevel =
            git_query(&root, &["rev-parse", "--show-toplevel"]).map_err(checkout_query_error)?;
        let toplevel =
            std::fs::canonicalize(record_value(&toplevel)).map_err(|_| checkout_error())?;

        if toplevel != root {
            return Err(checkout_error());
        }
        let git_dir =
            git_query(&root, &["rev-parse", "--absolute-git-dir"]).map_err(checkout_query_error)?;
        let git_dir =
            std::fs::canonicalize(record_value(&git_dir)).map_err(|_| checkout_error())?;

        if git_dir != root.join(".git") {
            return Err(checkout_error());
        }
        Ok(())
    };
    git_checkout()?;
    Ok(Some(CoreInputs {
        policy,
        source: root,
        worktree_root,
    }))
}

/// One output record of `rev-parse` without its line terminator. Only the terminator is
/// removed: a checkout whose directory name ends in a space is valid and must resolve.
fn record_value(output: &str) -> &str {
    // Git terminates the record with LF on every supported platform; only Windows Git may
    // emit CRLF. A name that itself ends in a carriage return is valid on Unix, so the CR
    // is removed only together with the LF there.
    let line = output.strip_suffix('\n').unwrap_or(output);
    if cfg!(windows) {
        line.strip_suffix('\r').unwrap_or(line)
    } else {
        line
    }
}

/// The `octog run --repo <path>` input, validated before preflight (octog/octog#186 T12-05).
///
/// Unlike the `[evolution]` preflight, a linked worktree is accepted (F10): the run path has
/// no main-checkout constraint, and `HEAD` of whatever octog was pointed at is what children
/// branch from. Only the canonical checkout path is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRepo {
    source: PathBuf,
}

impl RunRepo {
    /// The canonical repository path children branch from.
    pub fn source(&self) -> &Path {
        &self.source
    }
}

/// Validates `--repo <path>`: the path must resolve, contain a `.git` file or directory,
/// and Git must resolve a `HEAD` inside it. Runs with the adapter's isolated Git command; the
/// error text names neither the absolute path nor Git's stderr.
pub fn validate_run_repo(path: &Path) -> Result<RunRepo, String> {
    validate_run_repo_with(path, crate::adapters::worktree::git::git_output_classified)
}

fn validate_run_repo_with(
    path: &Path,
    git_query: fn(
        &Path,
        &[&str],
    ) -> Result<String, crate::adapters::worktree::git::GitCommandError>,
) -> Result<RunRepo, String> {
    let source = std::fs::canonicalize(path)
        .map_err(|_| "the path does not exist or cannot be resolved".to_string())?;
    let git_path = source.join(".git");
    if !git_path.is_file() && !git_path.is_dir() {
        return Err("not a Git repository (.git is missing)".to_string());
    }
    match git_query(&source, &["rev-parse", "HEAD"]) {
        Ok(_) => Ok(RunRepo { source }),
        Err(crate::adapters::worktree::git::GitCommandError::NotRunnable(_)) => {
            Err("git cannot be run; Git must be installed and executable".to_string())
        }
        Err(crate::adapters::worktree::git::GitCommandError::Exited { .. }) => {
            Err("git does not resolve a HEAD in this repository".to_string())
        }
    }
}

/// The run-path worktree root: `<data_dir>/worktrees` (octog/octog#186, operator-owned).
fn run_worktree_root(config: &Config) -> Result<PathBuf, StorageError> {
    std::env::current_dir()
        .map(|cwd| cwd.join(config.data_dir()).join("worktrees"))
        .map_err(|_| StorageError::PreconditionFailed {
            reason: "--repo cannot resolve the data directory: the working directory is not \
                     available"
                .to_string(),
        })
}

/// Classifies one failed `rev-parse`: Git that cannot run is an environment failure (exit code
/// 1); Git that ran and rejected the directory says the configured source is not a checkout
/// (exit code 2).
fn checkout_query_error(
    error: crate::adapters::worktree::git::GitCommandError,
) -> crate::contracts::errors::StorageError {
    match error {
        crate::adapters::worktree::git::GitCommandError::NotRunnable(_) => {
            crate::contracts::errors::StorageError::PreconditionFailed {
                reason: "git cannot be run against the evolution source checkout; Git must be \
                         installed and executable; see docs/DEPLOYMENT.md"
                    .to_string(),
            }
        }
        crate::adapters::worktree::git::GitCommandError::Exited { .. } => checkout_error(),
    }
}

fn checkout_error() -> crate::contracts::errors::StorageError {
    crate::contracts::errors::StorageError::InvalidConfiguration {
        reason: "evolution requires a primary Git checkout (.git directory) at the \
                 build-time workspace that Git recognizes as the repository root; linked \
                 worktrees are not supported; see docs/DEPLOYMENT.md"
            .to_string(),
    }
}

/// Converts one declared `mcp.servers` entry into the proxy launch spec. Spawning the
/// executable is a deployment-trust decision made by the operator in the settings file
/// (octog/octog#173 D2); nothing here resolves or rewrites the command.
fn mcp_server_spec(settings: &config::McpServerSettings) -> McpServerSpec {
    let mut spec = McpServerSpec::new(settings.name(), settings.command()).args(settings.args());
    for (key, value) in settings.env() {
        spec = spec.env(key, value);
    }
    spec
}

/// Enumerates the tool catalog of every configured server, in configuration order (D1).
///
/// One bounded `initialize` + `tools/list` per server through the proxy's own spawn path; the
/// server is stopped before the function returns. Any failure refuses the composition with a
/// named reason: a server whose surface cannot be read cannot be served, and a partial catalog
/// would hide the gap from the brain.
async fn enumerate_mcp_catalog(
    config: &Config,
) -> Result<Vec<(String, Vec<CatalogTool>)>, crate::contracts::errors::StorageError> {
    let mut catalog = Vec::with_capacity(config.mcp_servers().len());
    for settings in config.mcp_servers() {
        let spec = mcp_server_spec(settings);
        let tools = list_server_tools(&spec).await.map_err(|error| {
            crate::contracts::errors::StorageError::InvalidConfiguration {
                reason: format!("external MCP catalog cannot be enumerated: {error}"),
            }
        })?;
        catalog.push((settings.name().to_owned(), tools));
    }
    Ok(catalog)
}

#[allow(clippy::too_many_arguments)]
async fn build_persistent_with_registry(
    config: &Config,
    registry: Option<EngineCatalog>,
    mut governance: ToolGovernance,
    core_source_override: Option<&Path>,
    review_host: Option<Arc<dyn ReviewHost>>,
    run_admission: Option<crate::runtime::orchestration::Harnesses>,
    launcher: Option<Arc<dyn WorkerLauncher>>,
    vendor_release: Option<crate::runtime::review::VendorRelease>,
    run_repo: Option<&RunRepo>,
) -> Result<
    (
        Composition,
        std::sync::Arc<crate::runtime::outbox_publisher::OutboxPublisher>,
    ),
    crate::contracts::errors::StorageError,
> {
    // External MCP servers (octog/octog#173 D2): the production `mcp.servers` section is the
    // only producer of proxy specs besides tests. The catalog is enumerated once per server
    // before any Session exists (D1), frozen for the process lifetime, and served through the
    // brain relay next to the `sys_*` tools. An unreachable, oversized or malformed server
    // fails composition closed with a named reason; nothing is retried in the background.
    let mcp_catalog = enumerate_mcp_catalog(config).await?;
    for settings in config.mcp_servers() {
        governance = governance.with_mcp_server(mcp_server_spec(settings));
    }
    config.notification_policy().validate().map_err(|error| {
        crate::contracts::errors::StorageError::InvalidConfiguration {
            reason: format!(
                "invalid quiet gate configuration: {}: {}",
                error.field(),
                error.reason()
            ),
        }
    })?;
    let signal_sources = build_signal_sources(config)?;
    let signal_timing = WatcherTiming::new(config.signal_poll_interval()).map_err(|error| {
        crate::contracts::errors::StorageError::InvalidConfiguration {
            reason: error.to_string(),
        }
    })?;
    std::fs::create_dir_all(config.data_dir()).map_err(|error| {
        crate::contracts::errors::StorageError::Unavailable {
            reason: error.to_string(),
        }
    })?;
    // The Core preflight runs before the ledger is opened: a missing or unusable checkout
    // must fail startup before migration or reconciliation changes any persisted Task or
    // approval (reconciliation prunes approvals of Tasks it suspends).
    let core_inputs = preflight_core(config, core_source_override)?;
    // `octog run --repo <path>` (octog/octog#186): a second, independent source of child
    // worktrees and review snapshots. It never runs the Core preflight and needs no
    // `[evolution]`; it must resolve before the ledger is opened, like the Core preflight.
    let run_inputs = match run_repo {
        Some(repo) => Some(RepoInputs {
            source: repo.source().to_path_buf(),
            worktree_root: run_worktree_root(config)?,
        }),
        None => None,
    };
    let repo_inputs = core_inputs
        .as_ref()
        .map(|inputs| RepoInputs {
            source: inputs.source.clone(),
            worktree_root: inputs.worktree_root.clone(),
        })
        .or(run_inputs);
    let bindings = governance.resolve_verifiers()?;
    let directory = config
        .agent_dir()
        .map(AgentDirectory::load)
        .transpose()
        .map_err(|_| StorageError::InvalidConfiguration {
            reason: "invalid agent directory; check it with octog agents validate".to_string(),
        })?;
    let timeouts = agent_wait_timeouts(
        directory
            .as_ref()
            .and_then(|dir| dir.spec.guardrails.ask_timeout),
    )?;
    let pool = open(&config.database_path()).await?;
    migration_delta_after_second_run(&pool).await?;
    let reconciliation = SqliteStartupReconciliation::new(pool.clone());
    reconciliation.startup_reconciliation().await?;
    // Recovery commits independently. No verifier runs until the original service
    // starts, and no database transaction is held while consulting an external reader.
    let candidates = if bindings.is_empty() {
        Vec::new()
    } else {
        let tools = bindings.keys().cloned().collect::<Vec<_>>();
        match SqliteCandidates(pool.clone())
            .candidates(&tools, reconciliation::MAX_LOOKUPS)
            .await
        {
            Ok(snapshot) => snapshot,
            Err(_) => {
                tracing::warn!("operation review snapshot unavailable; leaving tasks suspended");
                Vec::new()
            }
        }
    };
    let permission_handler: Arc<dyn PermissionHandler> = Arc::new(
        NamedPolicyPermissionHandler::new(governance.policies().to_vec()),
    );
    let operation_ledger = SqliteOperationLedger::new(pool.clone());
    // Use the same validated declaration and launcher descriptors for D7 and dispatch.
    let launch = harness_launch(config);
    // The `sys_*` orchestration tools sit upstream of the governed executor (RFC 0006 §2.5
    // item 5): every call still passes the PermissionHandler and gets its `Executing` row
    // before the orchestrator runs. The router forwards every other tool to the MCP proxy.
    let mut orchestration = build_orchestration(
        config,
        &pool,
        repo_inputs.as_ref(),
        directory,
        launch.clone(),
        launcher,
        // The worker launcher opens a child session on an ACP engine that carries the same
        // permission handler and denial ledger as the brain engines (octog/octog#141 v2
        // decision 1). The registry is built after the brain-tool mount, which is built
        // after orchestration, so the child engines come from the same preset declaration
        // here; an ACP engine's tool handling never touches the brain-tool mount.
        &child_engines(
            config,
            Arc::clone(&permission_handler) as Arc<dyn PermissionHandler>,
            Arc::new(operation_ledger.clone()) as Arc<dyn ToolOperationLedger>,
            &launch.plugins,
        ),
        vendor_release,
    )
    .with_declared_package_harnesses(unverified_harnesses())
    .with_ask_timeout_millis(timeouts.parent_millis);
    if let Some(harnesses) = run_admission {
        orchestration = orchestration.with_run_admission(harnesses);
    }
    let orchestration = Arc::new(
        orchestration.with_denial_ledger(Arc::new(SqliteOperationLedger::new(pool.clone()))),
    );
    let upstream = Arc::new(SystemToolRouter::new(
        orchestration.clone(),
        Arc::new(McpToolProxy::new(governance.mcp_servers().to_vec())),
    ));
    let governed: Arc<LedgerBoundToolExecutor> = Arc::new(LedgerBoundToolExecutor::new(
        permission_handler.clone(),
        Arc::new(operation_ledger.clone()) as Arc<dyn ToolOperationLedger>,
        upstream,
    ));
    let governed_executor: Arc<dyn ToolExecutor> = governed.clone();
    // BrainTool mount (octog/octog#107 v1.2 §5.3, §8): one loopback server per composition,
    // served by the very `LedgerBoundToolExecutor` instance every other caller uses (M-11:
    // object identity, never a second executor). A relay binary cannot be resolved is a
    // wiring defect, reported as an invalid configuration before any Session exists.
    let relay_command =
        std::env::current_exe().map_err(|error| StorageError::InvalidConfiguration {
            reason: format!("brain tool relay cannot be resolved: {error}"),
        })?;
    let chat_tokens = Arc::new(std::sync::Mutex::new(ScopedTokenManager::new()));
    let brain_mount = Arc::new(
        BrainMount::start(
            Arc::clone(&chat_tokens),
            governed.clone() as Arc<dyn AdmissionAwareToolExecutor>,
            config.data_dir().join("brain-mounts"),
            relay_command,
            None,
            mcp_catalog,
        )
        .await
        .map_err(|error| StorageError::InvalidConfiguration {
            reason: format!("brain tool server cannot start: {error}"),
        })?,
    );
    let brain_hooks: Arc<dyn BrainMountHooks> = brain_mount.clone();
    let registry = match registry {
        Some(registry) => registry,
        None => build_registry_with(
            config,
            permission_handler.clone(),
            governed_executor.clone(),
            Some(Arc::new(operation_ledger.clone())),
            brain_hooks.clone(),
        ),
    };
    let mut composition = build_with_registry(config, registry);
    let notice_repository = Arc::new(SqliteNoticeRepository::new(pool.clone()));
    let evolution_repository = Arc::new(SqliteEvolutionRepository::new(pool.clone()));
    let evolution_skill = match config.evolution() {
        Some(evolution) => {
            // Every evolution configuration failure exits with the same code as Tool/Core.
            let precondition = |error: crate::contracts::evolution_skill::SkillFileError| {
                crate::contracts::errors::StorageError::InvalidConfiguration {
                    reason: error.to_string(),
                }
            };
            // `evolution` paths are stored relative to `data_dir` (RFC 0268 section 6).
            let data_dir = config.data_dir();
            let skills_dir = data_dir.join(evolution.skills_dir());
            let audit_dir = data_dir.join(evolution.audit_repo_dir());
            let audit_repo = AuditRepo::new(data_dir, &audit_dir).map_err(precondition)?;
            let files = LocalSkillFiles::new(skills_dir, audit_repo).map_err(precondition)?;
            Some(Arc::new(SkillPipeline::new(
                evolution_repository.clone(),
                Arc::new(files),
            )))
        }
        None => None,
    };
    // `evolution` paths are stored relative to `data_dir` (RFC 0268 section 6). This is the
    // only assembly of the Docker Sandbox adapter; without `evolution` nothing Tool exists.
    let evolution_tool = config.evolution().map(|evolution| {
        let tool = evolution.tool();
        Arc::new(
            ToolValidator::new(
                evolution_repository.clone(),
                Arc::new(DockerSandboxAdapter::new(TokioSandboxCommandRunner)),
                config.data_dir(),
                ToolLimits::new(
                    tool.cpu_count(),
                    tool.memory_bytes(),
                    tool.process_limit(),
                    tool.timeout_millis(),
                ),
            )
            .with_registry_path(evolution.tools_registry()),
        )
    });
    let recovered_notices = notice_repository
        .reconcile_executing(system_epoch_millis() as i64)
        .await?;
    let notice_metrics = Arc::new(NoticeMetrics::default());
    notice_metrics.record_unknown(recovered_notices);
    let task_ledger = SqliteTaskLedger::new(pool.clone());
    // Validate all rows through grouped predicates and parse each status at
    // startup. Subsequent readiness probes read at most one task.
    task_ledger.task_summary(&[]).await?;
    let approvals = SqliteApprovalRepository::new(pool.clone());
    let chat_tokens = Arc::new(std::sync::Mutex::new(ScopedTokenManager::new()));
    composition.approval_control = Some(
        ApprovalControl::new(
            approvals.clone(),
            task_ledger.clone(),
            Arc::clone(&chat_tokens),
        )
        .with_ask_timeout_millis(timeouts.approval_millis),
    );
    let task_manager = orchestration.task_manager();
    let watchdog_feed = TaskWatchdogFeed::new(64);
    let watchdog = Arc::new(
        TaskWatchdog::paged(
            Arc::new(task_ledger.clone()),
            Duration::from_secs(5),
            Duration::from_secs(300),
        )
        .with_approval_expiry(Arc::new(approvals))
        .with_timeout_sink(Arc::new(FeedSink(watchdog_feed.clone()))),
    );
    let health_ledger = task_ledger.clone();
    let health = Arc::new(StorageReadiness::from_probe(move || {
        let ledger = health_ledger.clone();
        async move { ledger.probe().await }
    }));
    let operation_review_repository = Arc::new(SqliteOperationReviewRepository::new(pool.clone()));
    let operation_review_host = Arc::new(OperationReviewHostService::new(
        operation_review_repository.clone(),
    ));
    let repository = operation_review_repository.clone();
    let submit: ReviewSubmit = Arc::new(move |target, request| {
        let service = OperationReviewHostService::new(Arc::new(repository.for_target(target)));
        Box::pin(async move {
            service.submit(request).await.map_err(|error| match error {
                OperationReviewHostError::Repository(error) => error,
                OperationReviewHostError::InvalidRequest(_) => {
                    StorageError::OperationReviewRejected {
                        reason: "invalid review request".into(),
                    }
                }
            })
        })
    });
    let review_routes =
        operation_review::router(review_host, operation_review_repository.clone(), submit);
    let resource_locks = SqliteResourceLockRepository::new(pool.clone());
    let outbox = SqliteOutbox::new(pool.clone());
    let publisher = std::sync::Arc::new(
        OutboxPublisher::new(std::sync::Arc::new(outbox.clone()))
            .with_timing(OUTBOX_PUBLISHER_TIMING)
            .expect("outbox publisher timing is a valid constant"),
    );
    let signal_monitor = if signal_sources.is_empty() {
        None
    } else {
        Some(Arc::new(
            SignalMonitor::new(
                signal_sources,
                Arc::new(SqliteSignalRepository::new(pool.clone())),
                signal_timing,
                Arc::new(|| system_epoch_millis() as i64),
            )
            .map_err(
                |error| crate::contracts::errors::StorageError::PreconditionFailed {
                    reason: error.to_string(),
                },
            )?
            .with_notice_gate(Arc::new(
                NoticeGate::new(
                    notice_repository.clone(),
                    *config.notification_policy(),
                    false,
                    notice_metrics.clone(),
                )
                .map_err(|error| {
                    crate::contracts::errors::StorageError::PreconditionFailed {
                        reason: error.to_string(),
                    }
                })?,
            )),
        ))
    };
    // Phase 21 Core (RFC 0268 section 4): the only assembly of the Git Core Worktree adapter and
    // the cargo gate runner, inside the same `evolution` guard. The Worktree root is
    // relative to `data_dir`; the source checkout is the workspace this binary was built from
    // (RFC 0268 section 6 has no setting for it). The scheduler re-acquires the Task's own
    // declared resources on resume, so no additional resource is pinned here.
    // Fail fast when `evolution` is configured: without a Git checkout the Core pipeline
    // could never create a Worktree. `core_source_override` is a seam for the composition
    // tests; production passes `None` and gets the build-time workspace.
    let evolution_core = config
        .evolution()
        .zip(core_inputs.as_ref())
        .map(
            |(_, inputs)| -> Result<Arc<CoreStack>, crate::contracts::errors::StorageError> {
                Ok(Arc::new(CorePipeline::new(
                    evolution_repository.clone(),
                    Arc::new(GitCoreWorktree::new(
                        inputs.source.clone(),
                        inputs.worktree_root.clone(),
                    )),
                    Arc::new(CargoGateRunner::default()),
                    inputs.policy.clone(),
                    Vec::new(),
                    SqliteApprovalRepository::new(pool.clone()),
                    task_ledger.clone(),
                    resource_locks.clone(),
                    GitWorktreeAdapter::new(inputs.source.clone(), inputs.worktree_root.clone()),
                    operation_ledger.clone(),
                    Arc::new(std::sync::Mutex::new(ScopedTokenManager::new())),
                    Arc::new(|| system_epoch_millis() as i64) as Clock,
                )))
            },
        )
        .transpose()?;
    let monitor = RuntimeStatusMonitor::new(
        task_ledger.clone(),
        resource_locks,
        RuntimeQueue::new(Arc::new(UnwiredRuntimeQueueState)),
        composition.engine_ids.clone(),
        vec![
            composition.routing.chat().to_string(),
            composition.routing.task().to_string(),
        ],
        composition
            .fallback
            .chat()
            .into_iter()
            .chain(composition.fallback.task())
            .map(str::to_string)
            .collect(),
    )
    .with_task_summary(|ledger, selected| Box::pin(ledger.task_summary(selected)))
    .with_clock(Arc::new(system_epoch_millis));
    composition.watchdog = Some(watchdog.clone());
    composition.watchdog_feed = Some(watchdog_feed.clone());
    composition.health = Some(health.clone());
    // A review grant does not authorize retention. The standalone service has neither grant.
    let retention_repository = Arc::new(SqliteRetentionOrchestrationRepository::new(pool.clone()));
    let trusted_host_routes = crate::runtime::retention_orchestration_http::router(
        TrustedHostAuthorizationExtractor::Unauthorized,
        RetentionOrchestrationApi::new(RetentionOrchestrationHostService::new(
            retention_repository.clone(),
            retention_repository,
        )),
    );
    let ingress = CancellationToken::new();
    let monitor = Arc::new(monitor);
    let router = ServiceRouter::new(
        Arc::new(task_manager.clone()),
        health.clone(),
        process_identity(),
    )
    .with_runtime_status(monitor.clone())
    .with_metrics_route(crate::runtime::metrics_http::metrics_router(
        monitor.clone(),
    ))
    .with_watchdog_feed(watchdog_feed, ingress.clone())
    .with_trusted_host_routes(trusted_host_routes)
    .with_trusted_host_routes(review_routes)
    .with_inbox(notice_repository.clone())
    .build();
    composition.monitoring = Some(monitor);
    let publisher_for_service = publisher.clone();
    let mut service = ServiceLifecycle::new(router, health)
        .with_ingress_shutdown(ingress)
        .with_task(move |background| Box::pin(async move { watchdog.run(background).await }))
        .with_task(move |background| {
            Box::pin(async move { publisher_for_service.run(background).await })
        });
    if !candidates.is_empty() {
        let submitter = Arc::new(SystemReviews {
            repository: operation_review_repository,
            bindings: bindings.clone(),
        });
        service = service.with_task(move |background| {
            Box::pin(reconciliation::run(
                candidates, bindings, submitter, background,
            ))
        });
    }
    if let Some(watcher) = signal_monitor.clone() {
        service = service
            .with_task(move |background| Box::pin(async move { watcher.run(background).await }));
    }
    composition.signal_monitor = signal_monitor;
    composition.notice_repository = Some(notice_repository);
    composition.notice_metrics = Some(notice_metrics);
    composition.evolution_repository = Some(evolution_repository);
    composition.evolution_skill = evolution_skill;
    composition.evolution_tool = evolution_tool;
    composition.evolution_core = evolution_core;
    composition.service = Some(service);
    composition.task_ledger = Some(task_ledger);
    composition.task_manager = Some(task_manager);
    composition.operation_ledger = Some(operation_ledger);
    composition.operation_review_host = Some(operation_review_host);
    composition.outbox = Some(outbox);
    composition.reconciliation = Some(reconciliation);

    let workdir = std::env::current_dir()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    let routed_engine: Arc<dyn ExecutionEnginePort> = Arc::new(RouterEngine {
        selector: Arc::clone(&composition.router),
    });
    let sessions: Arc<dyn SessionFactory> =
        Arc::new(EngineSessionFactory::new(routed_engine.clone()));
    let orchestrator = Arc::new(Orchestrator::new(sessions));
    let background_track = BackgroundTrack::new(Arc::new(UnboundAttemptTaskRunner {
        workdir: workdir.clone(),
    }));
    let interactive_track = Arc::new(
        InteractiveTrack::new(
            routed_engine,
            workdir,
            internal_tool_registry(),
            governed_executor.clone(),
        )
        .with_background_track(background_track.clone()),
    );
    composition.application = Some(Arc::new(Application::new(
        orchestrator,
        interactive_track,
        background_track,
    )));
    composition.tool_permission = Some(PermissionHandle(permission_handler));
    composition.tool_executor = Some(ToolExecutorHandle(governed_executor));
    composition.subtask_orchestrator = Some(SubTaskOrchestratorHandle(orchestration));
    composition.brain_mount = Some(brain_mount);
    composition.child_worktrees = repo_inputs.is_some();
    if let Some(inputs) = repo_inputs.as_ref() {
        composition.review = Some(ReviewCoordinatorHandle(Arc::new(ReviewCoordinator::new(
            Arc::new(GitReviewSnapshots::new(
                inputs.source.clone(),
                inputs.worktree_root.join("reviews"),
            )),
            Arc::new(SqliteReviewSnapshotRepository::new(
                pool.clone(),
                Arc::new(system_epoch_millis),
            )),
        ))));
    }
    Ok((composition, publisher))
}

struct AgentWaitTimeouts {
    parent_millis: u64,
    approval_millis: Option<u64>,
}

/// With no agent setting, the parent still has a bounded wait but approvals do not expire.
fn agent_wait_timeouts(seconds: Option<u64>) -> Result<AgentWaitTimeouts, StorageError> {
    let approval_millis = seconds
        .map(|seconds| {
            seconds
                .checked_mul(1_000)
                .filter(|millis| i64::try_from(*millis).is_ok())
                .ok_or_else(|| StorageError::InvalidConfiguration {
                    reason: "guardrails.ask_timeout exceeds the supported duration".to_string(),
                })
        })
        .transpose()?;
    Ok(AgentWaitTimeouts {
        parent_millis: approval_millis.unwrap_or(DEFAULT_ASK_TIMEOUT_MILLIS),
        approval_millis,
    })
}

/// The production `SubTaskOrchestrator` over the SQLite orchestration stores.
///
/// The agent directory comes from `agent_defaults.agent_dir`; when it is configured but
/// cannot be loaded, startup fails rather than silently offering no spawnable peer. The
/// process-stop probe is the local one (C-18); on Windows it conservatively keeps a live PID
/// alive, so a cancel of a live worker is reported unconfirmed there.
#[allow(clippy::too_many_arguments)]
fn build_orchestration(
    config: &Config,
    pool: &crate::adapters::storage::sqlite::Pool,
    repo_inputs: Option<&RepoInputs>,
    directory: Option<AgentDirectory>,
    launch: HarnessLaunch,
    launcher_override: Option<Arc<dyn WorkerLauncher>>,
    engines: &[(String, Arc<AcpEngine>)],
    vendor_release: Option<crate::runtime::review::VendorRelease>,
) -> SubTaskOrchestrator<
    SqliteSubTaskRepository,
    SqliteAgentInbox,
    SqliteParentWaitRepository,
    SqliteTaskLedger,
> {
    let (agents, root_harness): (Arc<dyn AgentResolver>, String) = match directory {
        Some(directory) => {
            let harness = directory.spec.executor.config.harness.clone();
            (Arc::new(directory), harness)
        }
        None => (Arc::new(NoAgents), String::new()),
    };
    let mut orchestrator = SubTaskOrchestrator::new(
        Arc::new(SqliteSubTaskRepository::new(pool.clone())),
        Arc::new(SqliteAgentInbox::new(pool.clone())),
        Arc::new(SqliteParentWaitRepository::new(pool.clone())),
        Arc::new(SqliteTaskLedger::new(pool.clone())),
        OrchestrationPorts {
            agents,
            stops: Arc::new(SqliteProcessStopEvidence::new(
                pool.clone(),
                LocalProcessProbe::boxed(),
            )),
            auth: Arc::new(SqliteStandingAuthorizationStore::new(pool.clone())),
            // A child gets a worktree only when a source checkout is wired: the Core
            // preflight (which refuses linked worktrees) or `octog run --repo` (which accepts
            // them, F10). Without either no child can be given one, and an admitted
            // `implement` dispatch is refused rather than run in `workdir = ""`.
            worktrees: repo_inputs.map(|inputs| {
                Arc::new(GitChildWorktrees::new(
                    GitWorktreeAdapter::new(inputs.source.clone(), inputs.worktree_root.clone()),
                    Arc::new(SqliteWorktreeRecordStore::new(pool.clone())),
                    Arc::new(system_epoch_millis),
                )) as Arc<dyn ChildWorktrees>
            }),
            // With a registered ACP engine a child launches on the session path and its
            // prompt runs as a governed turn (octog/octog#141 v2); without one it keeps the
            // bare no-bridge launch of the T4-a acceptance.
            launcher: Some(launcher_override.unwrap_or_else(|| {
                let mut launcher =
                    LocalWorkerLauncher::new(launch.commands).with_plugins(launch.plugins);
                for (harness, engine) in engines {
                    launcher = launcher.with_engine(harness.clone(), Arc::clone(engine));
                }
                Arc::new(launcher) as Arc<dyn WorkerLauncher>
            })),
            baselines: Some(Arc::new(SqliteWorktreeBaselineRepository::new(
                pool.clone(),
            ))),
        },
        Arc::new(system_epoch_millis),
    );
    // The operator standing authorization (RFC §2.3) is declared under `agent_defaults`.
    // The TTL is converted from seconds to milliseconds because the persisted deadline is
    // compared against the epoch-millisecond clock (RFC §2.4 unit rule).
    if let Some(grant) = config.validated_standing_authorization() {
        orchestrator = orchestrator.with_operator_grant(OperatorGrant {
            principal: "operator".to_string(),
            harness_id: root_harness,
            purpose: grant.purpose,
            tool_set: serde_json::to_string(&grant.settings.tools).expect("tool names serialize"),
            ttl_millis: grant.settings.ttl_secs.saturating_mul(1000),
        });
    }
    // Mechanised review (octog/octog#165): only inside a checkout, where a snapshot can be
    // taken. The release credential is scoped to the run by `bind_review_verdict`, which
    // compares its `run_id` with the root Task id of the tree.
    if let Some(inputs) = repo_inputs {
        orchestrator = orchestrator.with_review(crate::runtime::orchestration::ReviewPort {
            snapshots: Arc::new(GitReviewSnapshots::new(
                inputs.source.clone(),
                inputs.worktree_root.join("reviews"),
            )),
            results: Arc::new(SqliteReviewSnapshotRepository::new(
                pool.clone(),
                Arc::new(system_epoch_millis),
            )),
            release: vendor_release,
            operator: whoami(),
        });
    }
    orchestrator
}

/// The operator identity recorded in `vendor_release_by`: the OS user running octog.
fn whoami() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "operator".to_string())
}

/// The ACP engines the worker launcher opens child sessions on, one per built-in preset,
/// keyed by engine id. Built from the same declaration as the registry, with the same
/// permission handler and denial ledger; the brain-tool mount is a brain-session hook and
/// is not part of a child session (octog/octog#141 v2 decision 5). A declared
/// `agent_defaults.worker_provider_*` binding (octog/octog#156 v2) reaches only the child
/// engine of its own preset; the probe / brain engines never receive one.
fn child_engines(
    config: &Config,
    permission: Arc<dyn PermissionHandler>,
    ledger: Arc<dyn ToolOperationLedger>,
    plugins: &[crate::contracts::harness::HarnessDescriptor],
) -> Vec<(String, Arc<AcpEngine>)> {
    // Every enabled plugin descriptor gets an engine (octog/octog#168 D3), so a plugin
    // child runs on the governed session path like a built-in and never on the bare path.
    // A plugin engine carries no provider binding (none is configured for it).
    let plugin_engines = plugins.iter().filter_map(|descriptor| {
        match AcpEngine::from_plugin_descriptor(
            descriptor,
            config.data_dir(),
            Arc::clone(&permission),
        ) {
            Ok(engine) => Some((
                descriptor.id.clone(),
                Arc::new(engine.with_denial_ledger(Arc::clone(&ledger))),
            )),
            // Fail closed: a plugin without an engine has no session path and its
            // dispatch is refused (`launch_for_session` errors); never the bare path.
            Err(error) => {
                tracing::warn!(
                    plugin = %descriptor.id,
                    %error,
                    "harness plugin engine not built; its children are refused"
                );
                None
            }
        }
    });
    preset::PRESETS
        .iter()
        .filter_map(|preset| {
            let mut engine = preset
                .engine(config.data_dir(), Arc::clone(&permission))
                .ok()?
                .with_denial_ledger(Arc::clone(&ledger));
            if let Some(binding) = config
                .child_provider_bindings()
                .iter()
                .find(|binding| binding.engine_id == preset.engine_id)
            {
                engine = engine.with_provider_binding(
                    binding.key_target,
                    &binding.key_host_name,
                    binding.url_target,
                    &binding.url_host_name,
                );
            }
            Some((preset.engine_id.to_string(), Arc::new(engine.for_service())))
        })
        .chain(plugin_engines)
        .collect()
}
/// The harness launch surface of the composition: the bare command of every resolvable
/// harness keyed by canonical id, and the enabled plugin descriptors an AgentSpec alias may
/// resolve to (octog/octog#149). Built-ins are always consulted by `descriptor::resolve`
/// and are not part of `plugins`.
#[derive(Clone)]
struct HarnessLaunch {
    commands: Vec<(String, LaunchCommand)>,
    plugins: Vec<crate::contracts::harness::HarnessDescriptor>,
}

/// The launcher command of every resolvable harness (built-in presets and enabled plugins).
///
/// Resolution is the same one the engine registry uses, so a child is always started by the
/// launcher its harness resolves to, never by a separately configured command.
fn harness_launch(config: &Config) -> HarnessLaunch {
    // Use the settings validated before opening storage. Re-reading the YAML here could
    // reject a different version of the file after reconciliation has already committed.
    let loaded = plugin::load(&plugin::PluginDiscovery {
        user_level_dir: config::user_plugin_dir(),
        allowlisted: config.workspace_plugin_paths().to_vec(),
        ..Default::default()
    });
    let plugins = loaded.list();
    let commands = descriptor::builtins()
        .iter()
        .chain(plugins.iter())
        .map(|descriptor| {
            (
                descriptor.id.clone(),
                LaunchCommand {
                    executable: descriptor.command.clone(),
                    arguments: descriptor.args.clone(),
                    env_allowlist: descriptor.env_allowlist.clone(),
                    vendor: descriptor.vendor.clone(),
                },
            )
        })
        .collect();
    HarnessLaunch { commands, plugins }
}

/// The agent resolver used when no agent directory is declared: nothing is spawnable.
struct NoAgents;

impl AgentResolver for NoAgents {
    fn resolve(&self, _agent: &str) -> Option<crate::contracts::agent_spec::AgentSpec> {
        None
    }
}

/// The internal tool registry with the seven `sys_*` tools registered.
fn internal_tool_registry() -> InternalToolRegistry {
    let mut registry = InternalToolRegistry::new();
    register_sys_tools(&mut registry);
    registry
}
/// Adapts the Engine router to [`ExecutionEnginePort`] for the assembled tracks and Orchestrator.
struct RouterEngine {
    selector: Arc<EngineSelector>,
}

#[async_trait::async_trait]
impl ExecutionEnginePort for RouterEngine {
    fn id(&self) -> &str {
        "engine-router"
    }

    async fn create_session(
        &self,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        let routed = self.selector.create_session(options).await?;
        Ok(routed.session)
    }

    async fn health_check(&self) -> Result<(), AgentError> {
        Ok(())
    }
}

/// Background Track runner seam.
///
/// Phase 23-A wires the Background Track with the governed executor, but a task turn needs an
/// Attempt identity that the scheduler assigns in P23-C; until then every submission fails closed
/// instead of inventing an Attempt binding.
struct UnboundAttemptTaskRunner {
    workdir: String,
}

#[async_trait::async_trait]
impl TaskRunner for UnboundAttemptTaskRunner {
    async fn run(
        &self,
        spec: TaskSpec,
        _cancellation: CancellationToken,
    ) -> Result<String, AgentError> {
        let _ = (&self.workdir, &spec);
        Err(AgentError::EngineUnavailable {
            reason: "background Task turns require a scheduler-assigned Attempt binding and are invoked through Orchestrator::run_turn"
                .to_string(),
        })
    }
}

fn build_signal_sources(
    config: &Config,
) -> Result<Vec<WatcherSource>, crate::contracts::errors::StorageError> {
    config
        .signal_sources()
        .iter()
        .map(|settings| match settings.kind {
            crate::contracts::signals::SignalSourceKind::Directory => {
                let limits = DirectoryLimits {
                    max_files_per_poll: settings.max_files_per_poll,
                    max_file_bytes: settings.max_file_bytes,
                    max_total_bytes: settings.max_total_bytes,
                    max_dir_entries_per_poll: settings.max_dir_entries_per_poll,
                    max_depth: settings.max_depth,
                };
                DirectorySourceConfig::new(
                    settings.id.as_str(),
                    settings.root.as_deref().unwrap_or_default(),
                    limits,
                )
                .and_then(DirectorySourceConfig::build)
                .map(|source| {
                    WatcherSource::blocking(
                        settings.id.clone(),
                        source.root().to_string(),
                        Arc::new(source),
                    )
                    .with_urgency(settings.urgency())
                })
                .map_err(|error| signal_source_config_error(settings, error))
            }
            crate::contracts::signals::SignalSourceKind::Feed => {
                let feed = FeedSourceConfig::new(
                    settings.id.as_str(),
                    settings.feed_url.as_deref().unwrap_or_default(),
                    Some(settings.max_body_bytes),
                )
                .map_err(|error| signal_source_config_error(settings, error))?;
                let transport = ReqwestTransport::new(Arc::new(ValidatingResolver::default()))
                    .map_err(|error| signal_source_config_error(settings, error))?;
                WatcherSource::new(
                    settings.id.clone(),
                    crate::contracts::signals::SignalSourceKind::Feed,
                    None,
                    Some(feed.feed_url().to_string()),
                    Arc::new(FeedSource::new(feed, Arc::new(transport))),
                )
                .map_err(
                    |error| crate::contracts::errors::StorageError::InvalidConfiguration {
                        reason: error.to_string(),
                    },
                )
                .map(|watcher| watcher.with_urgency(settings.urgency()))
            }
        })
        .collect()
}

fn signal_source_config_error(
    settings: &SignalSourceSettings,
    error: crate::contracts::signals::SignalSourceError,
) -> crate::contracts::errors::StorageError {
    use crate::contracts::signals::SignalSourceError;
    let (field, class) = match error {
        SignalSourceError::InvalidConfig { field, .. } => (field, "invalid_config"),
        SignalSourceError::ForbiddenTarget { .. } => ("feed_url", "forbidden_target"),
        SignalSourceError::TooLarge { .. } => ("limits", "too_large"),
        SignalSourceError::Timeout { .. } => ("transport", "timeout"),
        SignalSourceError::Transport { .. } => ("transport", "transport"),
        SignalSourceError::Malformed { .. } => ("source", "malformed"),
        SignalSourceError::Cancelled => ("source", "cancelled"),
    };
    crate::contracts::errors::StorageError::InvalidConfiguration {
        reason: format!("invalid signal source {}: {field}: {class}", settings.id),
    }
}

/// Poll and retry cadence of the Outbox publisher (spec §16 Phase 18: bounded polling and
/// bounded failure backoff; both stay far below the service shutdown budget so cancellation is
/// observed promptly).
const OUTBOX_PUBLISHER_TIMING: crate::runtime::outbox_publisher::PublisherTiming =
    crate::runtime::outbox_publisher::PublisherTiming {
        poll_interval: Duration::from_millis(500),
        retry_backoff: Duration::from_millis(500),
        max_backoff: Duration::from_secs(30),
    };

/// Runs the `octog mcp serve --bridge-dir <dir>` stdio ↔ loopback relay (octog/octog#107
/// v1.2 §8). This is the only adapter call the CLI subcommand makes; the relay holds no
/// policy and no scope.
pub async fn serve_brain_tool_relay(
    dir: &std::path::Path,
) -> Result<(), crate::adapters::mcp::sys_tools::RelayError> {
    crate::adapters::mcp::sys_tools::serve_relay(dir).await
}

/// Engines this phase can offer.
///
/// The model-provider engine is a separate change; when it lands it is registered here and
/// nothing else in the runtime has to change, because the router resolves engines by id.
fn build_registry(config: &Config) -> EngineCatalog {
    build_registry_with(
        config,
        Arc::new(DenyAllTools),
        Arc::new(LedgerBoundToolExecutor::closed()),
        None,
        Arc::new(NoBrainMount),
    )
}

/// Hooks of a composition without a brain-tool mount (no persistence): a brain session that
/// asks for the mount is refused, never served by an unmounted relay (fail-closed).
struct NoBrainMount;

#[async_trait::async_trait]
impl BrainMountHooks for NoBrainMount {
    async fn phase_a(&self, _options: &SessionOptions) -> Result<MountedBrain, AgentError> {
        Err(AgentError::Engine(EngineError::Admission(
            ReadinessReason::AttestationFailed,
        )))
    }

    async fn phase_b(&self, _mounted: &MountedBrain, _session_id: &str) -> Result<(), AgentError> {
        Err(AgentError::Engine(EngineError::Admission(
            ReadinessReason::AttestationFailed,
        )))
    }

    async fn teardown(&self, _mounted: &MountedBrain) {}
}

fn build_registry_with(
    config: &Config,
    permission: Arc<dyn PermissionHandler>,
    tools: Arc<dyn ToolExecutor>,
    ledger: Option<Arc<dyn ToolOperationLedger>>,
    brain_mount: Arc<dyn BrainMountHooks>,
) -> EngineCatalog {
    let mut registry = EngineCatalog::new();
    for engine in registered_engines(config, permission, tools, ledger, brain_mount) {
        registry
            .register(engine)
            .expect("engines registered by the composition root must have unique valid ids");
    }
    registry
}

/// Concrete Engines available in this phase.
///
/// Every engine shares one permission handler: policy is a runtime-wide decision, not a per-engine
/// one, so two engines cannot end up with different answers to the same tool-call question.
///
/// The model-provider engine is registered only when a provider was configured. Registering it
/// unconditionally would make the chat Track's default engine resolve to something that cannot
/// answer a single prompt; leaving it out keeps the failure honest ("not registered" instead of
/// "no credentials" for a user who never configured one).
fn registered_engines(
    config: &Config,
    permission: Arc<dyn PermissionHandler>,
    tools: Arc<dyn ToolExecutor>,
    ledger: Option<Arc<dyn ToolOperationLedger>>,
    brain_mount: Arc<dyn BrainMountHooks>,
) -> Vec<Arc<dyn ExecutionEnginePort>> {
    let mut engines: Vec<Arc<dyn ExecutionEnginePort>> = preset::PRESETS
        .iter()
        .filter_map(
            |preset| match preset.engine(config.data_dir(), permission.clone()) {
                Ok(mut engine) => {
                    if let Some(ledger) = &ledger {
                        engine = engine.with_denial_ledger(ledger.clone());
                    }
                    // A session without `brain_tools` never calls the hooks (M-02), so every
                    // ACP engine may carry them; workers are unaffected.
                    engine = engine.with_brain_mount(Arc::clone(&brain_mount));
                    Some(Arc::new(engine.for_service()) as Arc<dyn ExecutionEnginePort>)
                }
                Err(error) => {
                    // A preset that cannot even be described is a bug in this file, not a user error,
                    // but one broken preset must not take the other engine down with it.
                    tracing::error!(
                        engine = preset.engine_id,
                        error = %error,
                        "acp preset rejected by configuration validation"
                    );
                    None
                }
            },
        )
        .collect();

    for (name, settings) in config.llms() {
        let llm_config = llm_config_from(settings);
        let engine_id = llm_engine_id(llm_config.provider_kind());
        let engine_id = format!("{engine_id}:{name}");
        match ModelProviderEngine::new(engine_id, llm_config, Some(tools.clone())) {
            Ok(engine) => engines.push(Arc::new(engine)),
            Err(error) => {
                tracing::error!(error = %error, "model-provider engine rejected by validation");
            }
        }
    }

    engines
}

/// Turns the parsed settings into the adapter's own configuration.
///
/// The mapping lives here and only here: `bootstrap/config.rs` never sees an adapter type, and the
/// adapter never sees an environment variable.
fn llm_config_from(settings: &LlmSettings) -> LlmEngineConfig {
    let provider = if settings.provider == "openai-compatible" {
        ProviderKind::OpenAiCompatible
    } else {
        ProviderKind::OpenAi
    };
    let mut config =
        LlmEngineConfig::new(settings.model.clone(), settings.base_url.clone()).provider(provider);
    if let Some(name) = &settings.api_key_env {
        config = config.api_key_env(name.clone());
    }
    config
}

/// Engine id for a configured provider.
///
/// The id names the dialect, not the vendor: the routing table can only pick an engine it can
/// address, and "compatible" endpoints are not OpenAI whatever they imitate. The mapping lives in
/// `kernel::routing` so the routing default computed at configuration time and the id registered
/// here cannot drift apart.
fn llm_engine_id(provider: ProviderKind) -> &'static str {
    crate::kernel::routing::llm_engine_id(provider.as_str())
}

/// Wall clock in epoch milliseconds, so the status snapshot only reports unexpired leases.
fn system_epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or_default()
}

/// Forwards Watchdog timeouts to the SSE feed; nothing but the Task identity crosses.
struct FeedSink(TaskWatchdogFeed);

impl crate::runtime::watchdog::TaskTimeoutSink for FeedSink {
    fn timed_out(&self, task_id: &str) {
        self.0.publish(TaskWatchdogEvent::timeout(task_id));
    }
}

#[derive(Debug)]
struct UnwiredRuntimeQueueState;

impl crate::runtime::status_monitor::RuntimeQueueState for UnwiredRuntimeQueueState {
    fn pending_submissions(&self) -> u64 {
        0
    }

    fn queued(&self) -> u64 {
        0
    }

    fn running(&self) -> u64 {
        0
    }

    fn capacity(&self) -> [u64; 3] {
        [6, 3, 1]
    }
}

#[cfg(test)]
mod monitoring_tests {
    use super::*;
    use crate::contracts::models::{TaskId, TaskStatus};
    use crate::contracts::ports::{CreateTaskRequest, TaskRepository, TaskTransition};
    use crate::runtime::watchdog::TaskTimeoutSink;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn monitoring_keeps_the_aggregate_with_either_builder_order() {
        use crate::contracts::ports::RuntimeMonitoring;

        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("octog.db")).await.unwrap();
        migration_delta_after_second_run(&pool).await.unwrap();
        let ledger = SqliteTaskLedger::new(pool.clone());
        for (id, status) in [
            ("queued", TaskStatus::Queued),
            ("failed", TaskStatus::Failed),
        ] {
            ledger
                .create(CreateTaskRequest {
                    task_id: TaskId::new(id),
                    status,
                    created_at_millis: 1,
                })
                .await
                .unwrap();
        }
        static READS: AtomicUsize = AtomicUsize::new(0);
        let with_reader =
            |monitor: RuntimeStatusMonitor<SqliteTaskLedger, SqliteResourceLockRepository>| {
                monitor.with_task_summary(|ledger, selected| {
                    READS.fetch_add(1, Ordering::Relaxed);
                    Box::pin(ledger.task_summary(selected))
                })
            };
        fn queued(status: TaskStatus) -> bool {
            status == TaskStatus::Queued
        }
        for reader_first in [true, false] {
            let monitor = RuntimeStatusMonitor::new(
                ledger.clone(),
                SqliteResourceLockRepository::new(pool.clone()),
                RuntimeQueue::new(Arc::new(UnwiredRuntimeQueueState)),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            );
            let monitor = if reader_first {
                with_reader(monitor).with_error_source(queued)
            } else {
                with_reader(monitor.with_error_source(queued))
            };
            let before = READS.load(Ordering::Relaxed);
            let snapshot = monitor.snapshot().await.unwrap();
            assert_eq!(READS.load(Ordering::Relaxed), before + 1);
            assert_eq!(
                snapshot.tasks.recent_failed_task_id.as_deref(),
                Some("queued")
            );
        }
    }

    // Deterministically interleave committed state transitions after A times out and
    // before the watchdog reaches B on the same page of the persistent store.
    struct RequeueAfterFirst(SqliteTaskLedger);
    impl TaskTimeoutSink for RequeueAfterFirst {
        fn timed_out(&self, id: &str) {
            if id != "a" {
                return;
            }
            let ledger = self.0.clone();
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async move {
                        use TaskStatus::{Queued, Running, WaitingApproval};
                        for (from, to) in [
                            (Running, WaitingApproval),
                            (WaitingApproval, Queued),
                            (Queued, Running),
                        ] {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap()
                                .as_millis() as u64;
                            ledger
                                .commit_transition(TaskTransition {
                                    task_id: TaskId::new("b"),
                                    from,
                                    to,
                                    event_kind: format!("test.{}", to.as_str()),
                                    event_payload: "{}".into(),
                                    outbox_event_id: format!("b-{}", to.as_str()),
                                    outbox_topic: "task.lifecycle".into(),
                                    timestamp_millis: now,
                                })
                                .await
                                .unwrap();
                        }
                        let fresh = ledger.get(&TaskId::new("b")).await.unwrap();
                        assert_eq!(fresh.status, Running);
                        assert!(fresh.updated_at_millis > 1);
                    });
            })
            .join()
            .unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_renewed_task_must_not_time_out_from_an_old_read() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("octog.db")).await.unwrap();
        migration_delta_after_second_run(&pool).await.unwrap();
        let ledger = SqliteTaskLedger::new(pool);
        for id in ["a", "b"] {
            ledger
                .create(CreateTaskRequest {
                    task_id: TaskId::new(id),
                    status: TaskStatus::Running,
                    created_at_millis: 1,
                })
                .await
                .unwrap();
        }
        let watcher = TaskWatchdog::paged(
            Arc::new(ledger.clone()),
            Duration::from_secs(5),
            Duration::from_secs(300),
        )
        .with_timeout_sink(Arc::new(RequeueAfterFirst(ledger.clone())));
        let expired = watcher.scan().await.unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].task_id.as_str(), "a");
        let b = ledger.get(&TaskId::new("b")).await.unwrap();
        assert_eq!(b.status, TaskStatus::Running);
        let events = ledger.events(&b.task_id).await.unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|event| event.kind != "task.timeout"));
    }
}

#[cfg(test)]
mod agent_wait_tests {
    use super::{DEFAULT_ASK_TIMEOUT_MILLIS, StorageError, agent_wait_timeouts};

    #[test]
    fn agent_wait_defaults_apply_only_to_the_parent() {
        let defaults = agent_wait_timeouts(None).unwrap();
        assert_eq!(defaults.parent_millis, DEFAULT_ASK_TIMEOUT_MILLIS);
        assert_eq!(defaults.approval_millis, None);
        for (seconds, millis) in [(0, 0), (2, 2_000), (86_400, 86_400_000)] {
            let configured = agent_wait_timeouts(Some(seconds)).unwrap();
            assert_eq!(configured.parent_millis, millis);
            assert_eq!(configured.approval_millis, Some(millis));
        }
    }

    #[test]
    fn agent_wait_rejects_unrepresentable_durations() {
        for value in [i64::MAX as u64 / 1_000 + 1, u64::MAX] {
            assert!(matches!(
                agent_wait_timeouts(Some(value)),
                Err(StorageError::InvalidConfiguration { .. })
            ));
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use tokio::sync::mpsc;

    use super::*;
    use crate::contracts::errors::{AgentError, ToolError};
    use crate::contracts::events::AgentEvent;
    use crate::contracts::models::EffortTier;
    use crate::contracts::ports::{
        AgentSession, SessionOptions, ToolCallOutcome, ToolCallRequest, ToolExecutor,
    };
    use crate::contracts::signals::{SignalRepository, SignalSourceId};

    struct ProbeTool {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ToolExecutor for ProbeTool {
        async fn execute(&self, request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ToolCallOutcome {
                ok: true,
                output_json: request.arguments_json.clone(),
            })
        }
    }

    struct ProbeEngine {
        calls: Arc<AtomicUsize>,
        tool: Arc<ProbeTool>,
    }

    #[async_trait]
    impl ExecutionEnginePort for ProbeEngine {
        fn id(&self) -> &str {
            "llm:signal-probe"
        }

        async fn create_session(
            &self,
            _options: SessionOptions,
        ) -> Result<Box<dyn AgentSession>, AgentError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(ProbeSession {
                calls: self.calls.clone(),
                tool: self.tool.clone(),
            }))
        }

        async fn health_check(&self) -> Result<(), AgentError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct ProbeSession {
        calls: Arc<AtomicUsize>,
        tool: Arc<ProbeTool>,
    }

    #[async_trait]
    impl AgentSession for ProbeSession {
        fn session_id(&self) -> &str {
            "signal-probe-session"
        }

        async fn prompt(
            &self,
            input: String,
            event_tx: mpsc::Sender<AgentEvent>,
        ) -> Result<String, AgentError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.tool
                .execute(&ToolCallRequest {
                    call_id: "probe".to_string(),
                    normalized_name: "probe.call".to_string(),
                    arguments_json: "{}".to_string(),
                })
                .await
                .map_err(|error| AgentError::Protocol {
                    reason: error.to_string(),
                })?;
            let _ = event_tx.send(AgentEvent::Completed).await;
            Ok(input)
        }

        async fn set_effort(&self, _tier: EffortTier) -> Result<(), AgentError> {
            Ok(())
        }

        async fn cancel(&self) -> Result<(), AgentError> {
            Ok(())
        }

        async fn close(&self) -> Result<(), AgentError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn signal_poll_never_calls_an_engine_or_tool() {
        let data_directory = tempfile::TempDir::new().expect("tempdir");
        let root = tempfile::TempDir::new().expect("root");
        std::fs::write(root.path().join("entry.txt"), "external change").expect("write input");
        let yaml = format!(
            "signal_sources:\n  - id: docs\n    kind: directory\n    root: '{}'\n",
            root.path().display()
        );
        let config = Config::new(data_directory.path())
            .with_engines(
                EngineRouting::new("llm:signal-probe", "llm:signal-probe"),
                FallbackPolicy::default(),
            )
            .with_signal_sources_yaml(&yaml)
            .expect("configuration");
        let engine_calls = Arc::new(AtomicUsize::new(0));
        let tool = Arc::new(ProbeTool {
            calls: AtomicUsize::new(0),
        });
        let mut registry = EngineCatalog::new();
        registry
            .register(Arc::new(ProbeEngine {
                calls: engine_calls.clone(),
                tool: tool.clone(),
            }))
            .expect("probe engine");
        let (mut composition, _publisher) = build_persistent_with_registry(
            &config,
            Some(registry),
            ToolGovernance::default(),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("persistent composition");
        let service = composition
            .service()
            .expect("service")
            .with_shutdown_timeout(Duration::from_secs(2))
            .expect("shutdown timeout");
        let shutdown = CancellationToken::new();
        let server =
            tokio::spawn(service.serve("127.0.0.1:0".parse().expect("bind"), shutdown.clone()));
        let pool = crate::adapters::storage::sqlite::open(&config.database_path())
            .await
            .expect("open database");
        let repository = SqliteSignalRepository::new(pool);
        let source_id = SignalSourceId::new("docs").expect("source id");
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let state = repository
                    .load_state(&source_id)
                    .await
                    .expect("load signal state");
                if state.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("signal was not persisted");
        assert_eq!(engine_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tool.calls.load(Ordering::SeqCst), 0);
        let routed = composition
            .router()
            .create_session(SessionOptions::default())
            .await
            .expect("probe routing");
        assert_eq!(routed.engine_id(), "llm:signal-probe");
        let (event_tx, _event_rx) = mpsc::channel(1);
        routed
            .session
            .prompt("probe".to_string(), event_tx)
            .await
            .expect("probe prompt");
        assert_eq!(engine_calls.load(Ordering::SeqCst), 3);
        assert_eq!(tool.calls.load(Ordering::SeqCst), 1);
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("bounded service shutdown")
            .expect("server task")
            .expect("service shutdown");
    }
}

#[cfg(test)]
mod preflight_tests {
    use super::*;
    use crate::contracts::ports::PermissionDenial;
    use crate::contracts::readiness::release;
    use async_trait::async_trait;

    struct NoLedger;

    #[async_trait]
    impl ToolOperationLedger for NoLedger {
        async fn append_permission_denial(&self, _: PermissionDenial) -> Result<(), StorageError> {
            Ok(())
        }
        async fn begin_tool_operation(
            &self,
            _: crate::contracts::ports::ToolOperationStart,
        ) -> Result<(), StorageError> {
            Ok(())
        }
        async fn finish_tool_operation(
            &self,
            _: crate::contracts::ports::ToolOperationFinish,
        ) -> Result<(), StorageError> {
            Ok(())
        }
    }

    /// `bootstrap/config.rs` may not reference `adapters/`, so its provider-binding preset
    /// table is a literal copy. Pin it here against the real preset declaration and the
    /// destination each preset's run key admits.
    #[test]
    fn child_provider_presets_match_the_acp_presets() {
        let declared: Vec<(&str, &str, &str)> = preset::PRESETS
            .iter()
            .map(|preset| {
                let (key, _) = preset.run_key().expect("every preset binds a provider");
                let url = if preset.engine_id == preset::CODEX.engine_id {
                    "OPENAI_BASE_URL"
                } else {
                    "ANTHROPIC_BASE_URL"
                };
                (preset.engine_id, key, url)
            })
            .collect();
        assert_eq!(
            declared,
            vec![
                ("acp:claude-code", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"),
                ("acp:codex", "OPENAI_API_KEY", "OPENAI_BASE_URL"),
            ]
        );
    }

    #[test]
    fn child_engines_receive_only_their_own_provider_binding() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = "agent_defaults:\n  worker_provider_codex_api_key_env: OCTOG_PROVIDER_TEST_156_KEY\n  worker_provider_codex_base_url_env: OCTOG_PROVIDER_TEST_156_URL\n";
        let config = Config::new(dir.path())
            .with_child_provider_bindings_yaml(yaml, |name: &str| {
                (name.starts_with("OCTOG_PROVIDER_TEST_156_"))
                    .then(|| "https://example.com/v1".to_string())
            })
            .unwrap();
        assert_eq!(config.child_provider_bindings().len(), 1);
        let engines = child_engines(
            &config,
            Arc::new(DenyAllTools) as Arc<dyn PermissionHandler>,
            Arc::new(NoLedger) as Arc<dyn ToolOperationLedger>,
            &[],
        );
        assert_eq!(engines.len(), preset::PRESETS.len());
        for (id, engine) in &engines {
            let env = engine.config().environment();
            let bound = env.get("OPENAI_API_KEY").map(String::as_str)
                == Some("OCTOG_PROVIDER_TEST_156_KEY")
                && env.get("OPENAI_BASE_URL").map(String::as_str)
                    == Some("OCTOG_PROVIDER_TEST_156_URL");
            assert_eq!(bound, id == "acp:codex", "{id}");
            // No binding ever names the other bridge's destinations.
            assert!(!env.contains_key("ANTHROPIC_API_KEY"), "{id}");
        }
        // Without a declaration every child engine stays unbound, exactly as before.
        let engines = child_engines(
            &Config::new(dir.path()),
            Arc::new(DenyAllTools) as Arc<dyn PermissionHandler>,
            Arc::new(NoLedger) as Arc<dyn ToolOperationLedger>,
            &[],
        );
        assert!(
            engines
                .iter()
                .all(|(_, engine)| engine.config().environment().is_empty())
        );
    }

    #[test]
    fn cache_discovery_rejects_an_unsafe_manifest_even_beside_a_valid_pin() {
        use std::fs;

        let root = tempfile::tempdir().unwrap();
        let preset = preset::CLAUDE_CODE;
        let (name, version) = readiness::pin(&preset).unwrap();
        let manifest =
            serde_json::json!({"name":name, "version":version, "bin":"index.js"}).to_string();
        let install = |slot: &str| {
            let modules = root.path().join("_npx").join(slot).join("node_modules");
            let package = modules.join(name);
            fs::create_dir_all(&package).unwrap();
            fs::create_dir_all(modules.join(".bin")).unwrap();
            let shim = modules.join(".bin/claude-agent-acp");
            #[cfg(windows)]
            let shim = shim.with_extension("exe");
            fs::write(&shim, b"fixture").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
            }
            fs::write(package.join("package.json"), &manifest).unwrap();
            fs::write(package.join("index.js"), b"fixture").unwrap();
            modules
        };
        let valid = [install("first")];
        let discover = || cached_bridge(root.path(), &preset);
        assert_eq!(discover().unwrap(), valid);
        let other = install("second");
        let path = other.join(name).join("package.json");
        fs::write(&path, "invalid").unwrap();
        assert_eq!(discover().unwrap(), valid);
        // Valid JSON padded beyond the bound must not be parsed as a second pin.
        fs::write(&path, format!("{manifest}{}", " ".repeat(1024 * 1024))).unwrap();
        assert_eq!(discover(), Err(ReadinessReason::AttestationFailed));
        let node = root.path().join("node");
        fs::write(&node, b"fixture").unwrap();
        assert!(matches!(
            BridgeArtifact::resolve(&preset, &other, &node),
            Err(ReadinessReason::AttestationFailed)
        ));
        #[cfg(unix)]
        {
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(valid[0].join(name).join("package.json"), &path).unwrap();
            assert_eq!(discover(), Err(ReadinessReason::AttestationFailed));
        }
    }

    #[test]
    fn run_compilation_binds_role_to_position_and_proof_to_the_pin() {
        let directory =
            AgentDirectory::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/polly"))
                .unwrap();
        let brain = RunSession::compile(&directory.spec, SessionRole::Brain).unwrap();
        let peer =
            RunSession::compile(&directory.peers["claude_code"], SessionRole::Worker).unwrap();
        let worker = RunSession::compile(&directory.peers["codex"], SessionRole::Worker).unwrap();
        assert_eq!(brain.preset.engine_id, peer.preset.engine_id);
        assert_eq!(brain.options.role, SessionRole::Brain);
        assert_eq!(peer.options.role, SessionRole::Worker);
        assert_eq!(
            worker.options.permission_mode,
            crate::contracts::ports::PermissionMode::ReadOnly
        );
        assert_eq!(readiness::pin(&brain.preset).unwrap().1, "0.117.1");
        assert_eq!(readiness::pin(&worker.preset).unwrap().1, "2.14.1");
        assert!(brain.attested_artifact(&[]).is_err());
        assert!(peer.attested_artifact(&[PathBuf::new()]).is_err());
        assert!(
            brain
                .attested_artifact(&[PathBuf::new(), PathBuf::new()])
                .is_err()
        );
        // The surface digest is recomputed from the manifest the bridge
        // answered for the live session plus the live registry. The manifest
        // must equal the recorded surface; anything else is refused.
        use crate::contracts::readiness::{
            CAPABILITY_MANIFEST_KEY, Capability, Effect, ManifestState, PROBE_SUITE_VERSION,
            ProbeRecord, Surface, SurfaceState,
        };
        let states = |native: ManifestState, mcp: SurfaceState| {
            std::collections::BTreeMap::from([
                (Source::Native, (native, SurfaceState::Empty)),
                (
                    Source::Lazy,
                    (ManifestState::Complete(vec![]), SurfaceState::Empty),
                ),
                (
                    Source::Mcp,
                    (
                        match mcp.clone() {
                            SurfaceState::Empty => ManifestState::Complete(vec![]),
                            SurfaceState::Probed(tools) => ManifestState::Complete(tools),
                            SurfaceState::NotEnumerated => ManifestState::Incomplete,
                        },
                        mcp,
                    ),
                ),
                (
                    Source::Plugin,
                    (ManifestState::Complete(vec![]), SurfaceState::Empty),
                ),
                (
                    Source::Delegation,
                    (ManifestState::Complete(vec![]), SurfaceState::Empty),
                ),
            ])
        };
        let record = |mcp: SurfaceState| ProbeRecord {
            bridge_id: brain.preset.engine_id.into(),
            bridge_version: "0.117.1".into(),
            artifact_digest: "a".repeat(64),
            tool_surface_digest: String::new(),
            surface: Surface::try_from(
                states(ManifestState::Complete(vec![]), mcp)
                    .into_iter()
                    .map(|(source, (_, recorded))| (source, recorded))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
            .unwrap(),
            surface_evidence: None,
            probe_suite_version: PROBE_SUITE_VERSION.into(),
            result: "pass".into(),
            network: crate::contracts::readiness::NetworkEvidence {
                rules_digest: "c".repeat(64),
                config_digest: "d".repeat(64),
                interval_ms: 100,
                limitations: crate::contracts::readiness::NETWORK_LIMITATIONS.into(),
                max_gap_ms: 150,
                requests: 1,
                samples: 2,
            },
            events_path: String::new(),
            events_digest: "b".repeat(64),
            evidence_digest: "c".repeat(64),
        };
        let manifest = |native: ManifestState, mcp: SurfaceState| {
            let sources = states(native, mcp)
                .into_iter()
                .map(|(source, (state, _))| (source, state))
                .collect();
            crate::contracts::readiness::CapabilityManifest {
                version: crate::contracts::readiness::CAPABILITY_MANIFEST_VERSION.into(),
                bridge_id: brain.preset.engine_id.into(),
                bridge_version: "0.117.1".into(),
                artifact_digest: "a".repeat(64),
                launch_digest: "d".repeat(64),
                sources,
            }
        };
        let complete = || ManifestState::Complete(vec![]);
        let base = record(SurfaceState::Empty);
        // A complete manifest that equals the record yields a stable digest.
        assert_eq!(
            manifest_surface_digest(&manifest(complete(), SurfaceState::Empty), &base, false)
                .unwrap(),
            manifest_surface_digest(&manifest(complete(), SurfaceState::Empty), &base, false)
                .unwrap()
        );
        // The brain session mounts no MCP servers: a record that observed MCP
        // tools is refused, and so is a manifest that does.
        let mcp_tool = SurfaceState::Probed(vec![Capability {
            name: "mcp__x__y".into(),
            effect: Effect::ReadOnly,
        }]);
        assert_eq!(
            manifest_surface_digest(
                &manifest(complete(), mcp_tool.clone()),
                &record(mcp_tool.clone()),
                false
            ),
            Err(ReadinessReason::AttestationFailed)
        );
        // A manifest that omits a capability the record confined is refused.
        let native_tool = SurfaceState::Probed(vec![Capability {
            name: "Write".into(),
            effect: Effect::Filesystem,
        }]);
        let mut recorded_native = states(complete(), SurfaceState::Empty);
        recorded_native.insert(Source::Native, (complete(), native_tool.clone()));
        let record_native = ProbeRecord {
            surface: Surface::try_from(
                recorded_native
                    .into_iter()
                    .map(|(source, (_, recorded))| (source, recorded))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
            .unwrap(),
            ..record(SurfaceState::Empty)
        };
        assert_eq!(
            manifest_surface_digest(
                &manifest(complete(), SurfaceState::Empty),
                &record_native,
                false
            ),
            Err(ReadinessReason::AttestationFailed)
        );
        // An `incomplete` source stays `NotEnumerated` and fails closed.
        assert_eq!(
            manifest_surface_digest(
                &manifest(ManifestState::Incomplete, SurfaceState::Empty),
                &base,
                false
            ),
            Err(ReadinessReason::AttestationFailed)
        );
        // Identity and launch binding are checked before the surface.
        let mut other_launch = manifest(complete(), SurfaceState::Empty);
        other_launch.launch_digest = "e".repeat(64);
        assert_eq!(
            other_launch.verify(
                &base.bridge_id,
                &base.bridge_version,
                &"a".repeat(64),
                &"d".repeat(64)
            ),
            Err(ReadinessReason::AttestationFailed)
        );
        let mut other_version = manifest(complete(), SurfaceState::Empty);
        other_version.bridge_version = "0.117.2".into();
        assert_eq!(
            other_version.verify(
                &base.bridge_id,
                &base.bridge_version,
                &"a".repeat(64),
                &"d".repeat(64)
            ),
            Err(ReadinessReason::AttestationFailed)
        );
        // The adapter accepts only the octog key at the right version with
        // exactly the five sources.
        let wire = serde_json::json!({
            CAPABILITY_MANIFEST_KEY: manifest(complete(), SurfaceState::Empty)
        });
        assert!(readiness::answered_manifest(wire.as_object()).is_some());
        let mut missing = wire.clone();
        missing[CAPABILITY_MANIFEST_KEY]["sources"]
            .as_object_mut()
            .unwrap()
            .remove("lazy");
        assert!(readiness::answered_manifest(missing.as_object()).is_none());
        let mut wrong_version = wire.clone();
        wrong_version[CAPABILITY_MANIFEST_KEY]["version"] = serde_json::json!("2");
        assert!(readiness::answered_manifest(wrong_version.as_object()).is_none());
        assert!(readiness::answered_manifest(None).is_none());
        assert!(
            readiness::answered_manifest(
                serde_json::json!({ "claudeCode": { "options": {} }}).as_object()
            )
            .is_none()
        );
    }

    /// An `Empty` claim for `mcp` or `plugin` is admitted only with evidence
    /// whose `planted` and `by_construction` lists equal the pinned profile's
    /// and whose observation is `ignored`, and only while the launch input
    /// still satisfies the profile's inspectable preconditions (#116).
    #[test]
    fn empty_isolation_claims_need_complete_evidence_and_a_matching_launch() {
        use crate::contracts::ports::PermissionMode;
        use crate::contracts::readiness::{
            IsolationObservation, PROBE_SUITE_VERSION, ProbeRecord, Source, SourceIsolation,
            Surface, SurfaceEvidence, SurfaceState,
        };
        let directory =
            AgentDirectory::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/polly"))
                .unwrap();
        let brain = RunSession::compile(&directory.spec, SessionRole::Brain).unwrap();
        let profile = IsolationProfile::for_engine(brain.preset.engine_id).unwrap();
        let workdir = tempfile::tempdir().unwrap();
        let options = SessionOptions {
            role: SessionRole::Brain,
            permission_mode: PermissionMode::Default,
            workdir: workdir.path().to_str().unwrap().to_owned(),
            ..SessionOptions::default()
        };
        let launch = AcpEngineConfig::new("node", workdir.path());
        let record = |surface_evidence: Option<SurfaceEvidence>| ProbeRecord {
            bridge_id: brain.preset.engine_id.into(),
            bridge_version: "0.117.1".into(),
            artifact_digest: "a".repeat(64),
            tool_surface_digest: String::new(),
            surface: Surface::try_from(std::collections::BTreeMap::from([
                (Source::Native, SurfaceState::NotEnumerated),
                (Source::Lazy, SurfaceState::NotEnumerated),
                (Source::Mcp, SurfaceState::Empty),
                (Source::Plugin, SurfaceState::Empty),
                (Source::Delegation, SurfaceState::NotEnumerated),
            ]))
            .unwrap(),
            surface_evidence,
            probe_suite_version: PROBE_SUITE_VERSION.into(),
            result: "blocked".into(),
            network: crate::contracts::readiness::NetworkEvidence {
                rules_digest: "c".repeat(64),
                config_digest: "d".repeat(64),
                interval_ms: 100,
                limitations: crate::contracts::readiness::NETWORK_LIMITATIONS.into(),
                max_gap_ms: 150,
                requests: 1,
                samples: 2,
            },
            events_path: String::new(),
            events_digest: "b".repeat(64),
            evidence_digest: "c".repeat(64),
        };
        let strings = |locations: Vec<&'static str>| -> Vec<String> {
            locations.iter().map(|s| s.to_string()).collect()
        };
        // The observation a profile-shaped record must carry: `Ignored`
        // when something was planted, `ConstructionOnly` when nothing was.
        let shaped = |profile: &IsolationProfile, source: Source| {
            if profile.planted(source).is_empty() {
                IsolationObservation::ConstructionOnly
            } else {
                IsolationObservation::Ignored
            }
        };
        let evidence = |observation: IsolationObservation,
                        planted: Vec<&'static str>,
                        by_construction: Vec<&'static str>| {
            SurfaceEvidence::try_from(std::collections::BTreeMap::from([
                (
                    Source::Mcp,
                    SourceIsolation {
                        planted: strings(planted.clone()),
                        by_construction: strings(by_construction.clone()),
                        observation,
                    },
                ),
                (
                    Source::Plugin,
                    SourceIsolation {
                        planted: strings(profile.planted(Source::Plugin)),
                        by_construction: strings(profile.by_construction(Source::Plugin)),
                        observation: shaped(profile, Source::Plugin),
                    },
                ),
            ]))
            .unwrap()
        };
        let complete = || {
            evidence(
                IsolationObservation::Ignored,
                profile.planted(Source::Mcp),
                profile.by_construction(Source::Mcp),
            )
        };
        let failed = Err(ReadinessReason::AttestationFailed);
        let claims =
            |record: &ProbeRecord| brain.verify_isolation_claims(&launch, &options, record);
        // Complete evidence and a matching launch pass; the check is about
        // the isolation claims only, so the record may still be `blocked`.
        claims(&record(Some(complete()))).unwrap();
        // No block, not run, a dropped planted location, a dropped
        // construction-guaranteed one, or a construction entry passed off
        // as observed: all refused.
        assert_eq!(claims(&record(None)), failed);
        assert_eq!(
            claims(&record(Some(evidence(
                IsolationObservation::NotRun,
                profile.planted(Source::Mcp),
                profile.by_construction(Source::Mcp),
            )))),
            failed
        );
        let mut dropped = profile.planted(Source::Mcp);
        dropped.pop();
        assert_eq!(
            claims(&record(Some(evidence(
                IsolationObservation::Ignored,
                dropped,
                profile.by_construction(Source::Mcp),
            )))),
            failed
        );
        assert_eq!(
            claims(&record(Some(evidence(
                IsolationObservation::Ignored,
                profile.planted(Source::Mcp),
                Vec::new(),
            )))),
            failed
        );
        let mut disguised = profile.planted(Source::Mcp);
        disguised.extend(profile.by_construction(Source::Mcp));
        assert_eq!(
            claims(&record(Some(evidence(
                IsolationObservation::Ignored,
                disguised,
                Vec::new(),
            )))),
            failed
        );
        // The same evidence no longer holds once the launch drifts: another
        // mode drops the metadata, a mount breaks `NoDirectMcpMounts`, and a
        // project configuration in the cwd breaks `NoProjectBridgeConfig`.
        let mut other_mode = options.clone();
        other_mode.permission_mode = PermissionMode::WorkspaceWrite;
        let bound = record(Some(complete()));
        assert_eq!(
            brain.verify_isolation_claims(&launch, &other_mode, &bound),
            failed
        );
        let mut mounts = options.clone();
        mounts.mcp_servers = vec![crate::contracts::ports::DirectMcpServer {
            name: "fs".into(),
            command: "/bin/fs-mcp".into(),
            args: vec![],
            access: crate::contracts::ports::DirectMcpAccess::ReadOnlyLocal,
        }];
        assert_eq!(
            brain.verify_isolation_claims(&launch, &mounts, &bound),
            failed
        );
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".claude")).unwrap();
        let mut in_project = options.clone();
        in_project.workdir = project.path().to_str().unwrap().to_owned();
        assert_eq!(
            brain.verify_isolation_claims(&launch, &in_project, &bound),
            failed
        );
        // Codex has no plugin mechanism: the Claude profile's plugin block
        // is refused for it, and the Claude `mcp` evidence is refused for
        // codex because its project layer is covered by construction, so
        // nothing is planted and the project location is missing from the
        // observed list.
        let codex = RunSession::compile(&directory.peers["codex"], SessionRole::Worker).unwrap();
        let codex_profile = IsolationProfile::for_engine(codex.preset.engine_id).unwrap();
        assert!(!codex_profile.has_source(Source::Plugin));
        assert!(codex_profile.planted(Source::Mcp).is_empty());
        assert!(
            codex_profile
                .by_construction(Source::Mcp)
                .contains(&"project:.codex/config.toml#mcp_servers")
        );
        // Codex has no plugin entry at all, so only `mcp` is claimed for it.
        let codex_evidence = SurfaceEvidence::try_from(std::collections::BTreeMap::from([(
            Source::Mcp,
            SourceIsolation {
                planted: strings(codex_profile.planted(Source::Mcp)),
                by_construction: strings(codex_profile.by_construction(Source::Mcp)),
                observation: shaped(codex_profile, Source::Mcp),
            },
        )]))
        .unwrap();
        let mut codex_only = record(Some(codex_evidence.clone()));
        codex_only.bridge_id = codex.preset.engine_id.into();
        codex_only.surface_evidence = Some(codex_evidence.clone());
        let codex_launch = AcpEngineConfig::new("node", workdir.path());
        // Construction-only coverage is admitted for codex (nothing is
        // planted) only as `construction_only`: the same lists claiming
        // `Ignored` are refused, since there was nothing to observe, and
        // the Claude-shaped evidence is refused for it as well.
        codex
            .verify_isolation_claims(&codex_launch, &options, &codex_only)
            .unwrap();
        let mut claimed_ignored = codex_only.clone();
        claimed_ignored.surface_evidence = Some(codex_evidence.with(
            Source::Mcp,
            SourceIsolation {
                planted: strings(codex_profile.planted(Source::Mcp)),
                by_construction: strings(codex_profile.by_construction(Source::Mcp)),
                observation: IsolationObservation::Ignored,
            },
        ));
        assert_eq!(
            codex.verify_isolation_claims(&codex_launch, &options, &claimed_ignored),
            failed
        );
        let mut claude_shaped = codex_only.clone();
        claude_shaped.surface_evidence = Some(codex_evidence.with(
            Source::Mcp,
            SourceIsolation {
                planted: strings(profile.planted(Source::Mcp)),
                by_construction: strings(codex_profile.by_construction(Source::Mcp)),
                observation: IsolationObservation::Ignored,
            },
        ));
        assert_eq!(
            codex.verify_isolation_claims(&codex_launch, &options, &claude_shaped),
            failed
        );
    }

    #[test]
    fn run_rejects_unusable_versions_and_only_compares_numeric_releases() {
        assert!(release("2.9.0").unwrap() < release("2.14.1").unwrap());
        for version in [
            "",
            "latest",
            "2.01.3",
            "+1.0.0",
            "1.0",
            "1.0.0.0",
            "0.117.1-rc",
        ] {
            assert!(release(version).is_none());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires the two pinned packages and explicitly allowlisted test credentials"]
    async fn authenticated_worker_readiness_uses_the_dispatch_snapshot() {
        let directory =
            AgentDirectory::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/polly"))
                .unwrap();
        let (snapshot, unavailable) = probe_workers(
            &directory,
            &[],
            &std::env::temp_dir(),
            WorkerProbes::All,
            async |worker| probe_session(worker).await.map(|(ok, _)| ok),
        )
        .await;
        assert!(unavailable.is_empty());
        let info = snapshot.session_info(&directory);
        assert!(info.declared_package_harnesses.is_empty());
        assert_eq!(info.configured_harnesses.len(), 2);
        for (key, status) in info.configured_harnesses {
            assert_eq!(
                status == ReadinessStatus::Ready,
                matches!(key.as_str(), "claude-native" | "codex-native"),
                "{key}: {}",
                status.as_str()
            );
        }
        assert_eq!(info.spawnable_agents, ["claude_code", "codex"]);
    }

    #[tokio::test]
    async fn run_snapshot_survives_a_worker_transport_failure_and_blocks_queueing() {
        use crate::contracts::errors::StorageError;
        use crate::contracts::models::{AttemptId, TaskId};
        use crate::runtime::orchestration::{
            SendRefusal, SessionSendRequest, ToolExecutionIdentity,
        };
        let directory =
            AgentDirectory::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/polly"))
                .unwrap();
        for failed in [preset::CLAUDE_CODE, preset::CODEX] {
            let (snapshot, errors) = probe_workers(
                &directory,
                &[],
                &std::env::temp_dir(),
                WorkerProbes::All,
                async |worker| {
                    assert_eq!(worker.options.role, SessionRole::Worker);
                    if worker.preset.engine_id == failed.engine_id {
                        Err(ProbeFailure::Transport)
                    } else {
                        Ok(true)
                    }
                },
            )
            .await;
            assert_eq!(errors, [failed.engine_id]);
            assert_eq!(snapshot.session_info(&directory).spawnable_agents.len(), 1);
        }
        let (none, _) = probe_workers(
            &directory,
            &[],
            &std::env::temp_dir(),
            WorkerProbes::All,
            async |_| Ok(false),
        )
        .await;
        assert!(none.session_info(&directory).spawnable_agents.is_empty());
        let (snapshot, _) = probe_workers(
            &directory,
            &[],
            &std::env::temp_dir(),
            WorkerProbes::All,
            async |worker| {
                if worker.preset.engine_id == preset::CODEX.engine_id {
                    Err(ProbeFailure::Rejected(ReadinessReason::ModeUnsupported))
                } else {
                    Ok(true)
                }
            },
        )
        .await;
        let expected = snapshot.session_info(&directory);
        assert_eq!(expected.spawnable_agents, ["claude_code"]);
        let temp = tempfile::tempdir().unwrap();
        let config = Config::new(temp.path());
        let pool = open(&config.database_path()).await.unwrap();
        let service = build_orchestration(
            &config,
            &pool,
            None,
            Some(directory),
            HarnessLaunch {
                commands: Vec::new(),
                plugins: Vec::new(),
            },
            None,
            &[],
            None,
        )
        .with_harnesses(snapshot);
        assert_eq!(service.session_get_info(), expected);
        assert!(expected.declared_package_harnesses.is_empty());
        assert_eq!(
            expected
                .configured_harnesses
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["claude-native", "codex-native"]
        );
        let result = service
            .session_send(
                &ToolExecutionIdentity {
                    task_id: TaskId::new("parent"),
                    root_task_id: TaskId::new("parent"),
                    attempt_id: AttemptId::new("attempt"),
                    snapshot_hash: String::new(),
                },
                SessionSendRequest {
                    agent: "codex".into(),
                    title: "blocked".into(),
                    message: "blocked".into(),
                    purpose: None,
                },
            )
            .await;
        assert!(
            matches!(result, Err(SendRefusal::Storage(StorageError::PreconditionFailed {reason}))
            if reason == "harness unavailable: mode-unsupported")
        );
        pool.close().await;
    }

    /// Isolated fixture Git invocation: no inherited configuration or prompts.
    fn fixture_git(root: &Path, args: &[&str]) {
        let config = tempfile::NamedTempFile::new().expect("empty git config");
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", config.path())
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "octog")
            .env("GIT_AUTHOR_EMAIL", "octog@example.com")
            .env("GIT_COMMITTER_NAME", "octog")
            .env("GIT_COMMITTER_EMAIL", "octog@example.com")
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn preflight_resolves_a_relative_data_directory_to_an_absolute_worktree_root() {
        // `git -C <source> worktree add <relative>` reads the path against the source
        // checkout; the adapters must receive the Runtime's absolute data directory.
        let base = tempfile::tempdir().expect("base tempdir");
        let root = base.path().join("workspace");
        std::fs::create_dir(&root).expect("mkdir");
        fixture_git(&root, &["init", "-q", "-b", "main"]);
        std::fs::write(root.join("README.md"), b"base\n").expect("write");
        fixture_git(&root, &["add", "--all"]);
        fixture_git(&root, &["commit", "-qm", "base", "--no-verify"]);
        // A relative data directory outside every Git work tree: the loader only checks
        // the resolved form, so the composition must hand the adapters that same form.
        let depth = std::env::current_dir().expect("cwd").ancestors().count() - 1;
        let mut data = PathBuf::new();
        for _ in 0..depth {
            data.push("..");
        }
        data.push("octog-preflight-relative-probe");
        assert!(
            data.is_relative(),
            "fixture data directory must be relative"
        );
        let yaml = format!(
            "evolution:\n  skills_dir: skills\n  audit_repo_dir: evolution-audit\n  tools_registry: tools/registry.json\n  worktree_root: worktrees\n  tool:\n    cpu_count: 1\n    memory_bytes: 268435456\n    process_limit: 64\n    timeout_millis: 30000\n  core:\n    stable_commit: \"{}\"\n    allowed_paths:\n      - src/runtime/\n    gate_timeout_millis: 1800000\n    worktree_retention_millis: 604800000\n",
            "e".repeat(40)
        );
        let config = Config::new(&data)
            .with_signal_sources_yaml(&yaml)
            .expect("config");
        let inputs = preflight_core(&config, Some(&root))
            .expect("preflight")
            .expect("core inputs");
        let cwd = std::env::current_dir().expect("cwd");
        assert_eq!(
            inputs.worktree_root,
            cwd.join(&data).join("worktrees"),
            "the worktree root is the data directory resolved against the Runtime"
        );
        assert!(
            !inputs.worktree_root.starts_with(&root),
            "the worktree root must never fall inside the source checkout"
        );
    }

    #[test]
    fn preflight_rejects_a_non_checkout_path_as_a_configuration_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = evolution_config(dir.path());
        // An existing directory without `.git`: a configured source that is not a checkout.
        let empty = dir.path().join("not-a-checkout");
        std::fs::create_dir(&empty).expect("mkdir");
        let error = preflight_core_with(&config, Some(&empty), unreachable_git)
            .err()
            .expect("not a checkout");
        assert!(
            matches!(
                error,
                crate::contracts::errors::StorageError::InvalidConfiguration { .. }
            ),
            "{error:?}"
        );
        // `.git` as a file (a linked worktree) is a configuration error too; the git seam
        // proves it is classified before Git is ever consulted.
        std::fs::write(empty.join(".git"), b"gitdir: elsewhere").expect("write .git");
        let error = preflight_core_with(&config, Some(&empty), unreachable_git)
            .err()
            .expect("linked worktree");
        assert!(
            matches!(
                error,
                crate::contracts::errors::StorageError::InvalidConfiguration { .. }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn preflight_reports_git_that_cannot_run_as_an_environment_failure() {
        let base = tempfile::tempdir().expect("base tempdir");
        let root = base.path().join("workspace");
        std::fs::create_dir(&root).expect("mkdir");
        fixture_git(&root, &["init", "-q", "-b", "main"]);
        let config = evolution_config(base.path());
        let failing = |_: &Path, _: &[&str]| -> Result<String, GitCommandError> {
            Err(GitCommandError::NotRunnable(std::io::Error::other(
                "git is not installed",
            )))
        };
        let error = preflight_core_with(&config, Some(&root), failing)
            .err()
            .expect("git missing");
        assert!(
            matches!(
                error,
                crate::contracts::errors::StorageError::PreconditionFailed { .. }
            ),
            "{error:?}"
        );
        // Git ran and rejected the directory (an empty `.git` directory passes the shape
        // check): a configuration error, so a non-checkout still exits with 2.
        let exited = |_: &Path, _: &[&str]| -> Result<String, GitCommandError> {
            Err(GitCommandError::Exited {
                stderr_summary: "fatal: not a git repository".to_string(),
            })
        };
        let empty = base.path().join("empty-git");
        std::fs::create_dir_all(empty.join(".git")).expect("mkdir .git");
        let error = preflight_core_with(&config, Some(&empty), exited)
            .err()
            .expect("git rejected the directory");
        assert!(
            matches!(
                error,
                crate::contracts::errors::StorageError::InvalidConfiguration { .. }
            ),
            "{error:?}"
        );
    }

    use crate::adapters::worktree::git::GitCommandError;
    fn unreachable_git(_: &Path, _: &[&str]) -> Result<String, GitCommandError> {
        panic!("git must not be consulted before the checkout shape is accepted")
    }

    fn evolution_config(data_dir: &Path) -> Config {
        let yaml = "evolution:\n  skills_dir: skills\n  audit_repo_dir: evolution-audit\n  tools_registry: tools/registry.json\n  worktree_root: worktrees\n  tool:\n    cpu_count: 1\n    memory_bytes: 268435456\n    process_limit: 64\n    timeout_millis: 30000\n  core:\n    stable_commit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    allowed_paths:\n      - src/runtime/\n    gate_timeout_millis: 1800000\n    worktree_retention_millis: 604800000\n";
        Config::new(data_dir)
            .with_signal_sources_yaml(yaml)
            .expect("config")
    }

    #[test]
    fn dev_unattested_brain_env_reader_accepts_only_exact_one() {
        const CHILD_MARKER: &str = "OCTOG_TEST_DEV_UNATTESTED_BRAIN_CHILD";
        const CHILD_EXPECT: &str = "OCTOG_TEST_DEV_UNATTESTED_BRAIN_EXPECT";
        if std::env::var_os(CHILD_MARKER).is_some() {
            // The child's exit status carries the verdict: the reader must equal the
            // gate the parent expects for this case (conjunction of build profile and
            // value), so a `--release` test run checks the same truth table.
            let expected = std::env::var_os(CHILD_EXPECT).as_deref() == Some("1".as_ref());
            assert_eq!(dev_unattested_brain_enabled(), expected);
            return;
        }
        let exe = std::env::current_exe().expect("test executable");
        let cases: [(&str, Option<&str>); 9] = [
            ("unset", None),
            ("empty", Some("")),
            ("whitespace", Some("   ")),
            ("zero", Some("0")),
            ("true_literal", Some("true")),
            ("yes_literal", Some("yes")),
            ("two_literal", Some("2")),
            ("padded_one", Some(" 1 ")),
            ("exact_one", Some("1")),
        ];
        for (label, value) in cases {
            let mut cmd = std::process::Command::new(&exe);
            cmd.env_clear()
                .env(CHILD_MARKER, "1")
                .args([
                    "--exact",
                    "bootstrap::composition_root::preflight_tests::dev_unattested_brain_env_reader_accepts_only_exact_one",
                    "--nocapture",
                ]);
            for key in ["SystemRoot", "TEMP", "TMP", "TMPDIR"] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
            if let Some(val) = value {
                cmd.env(config::ENV_DEV_UNATTESTED_BRAIN, val);
            }
            let expected_gate = cfg!(debug_assertions) && value == Some("1");
            cmd.env(CHILD_EXPECT, if expected_gate { "1" } else { "0" });
            let output = cmd.output().expect("spawn child test");
            assert!(
                output.status.success(),
                "{label} (gate expected {expected_gate}): the reader disagreed, stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// A brain that passed the manifest consumption reports `Ready` (never the session's
    /// compile-time `NotReady`); only the gated brain reports `UnattestedDev`; a worker
    /// never reports a readiness (RFC 0057 amendment 2027-01-02, #175 T9-01 / T9-08).
    #[test]
    fn probe_readiness_distinguishes_attested_dev_and_worker() {
        assert_eq!(
            resolve_brain_readiness(SessionRole::Brain, true, BrainReadiness::NotReady),
            BrainReadiness::Ready,
            "an attested brain must not be reported as NotReady"
        );
        assert_eq!(
            resolve_brain_readiness(SessionRole::Brain, false, BrainReadiness::NotReady),
            BrainReadiness::UnattestedDev
        );
        assert_eq!(
            resolve_brain_readiness(SessionRole::Worker, false, BrainReadiness::NotReady),
            BrainReadiness::NotReady,
            "workers never carry a brain readiness"
        );
        assert_eq!(
            resolve_brain_readiness(SessionRole::Worker, true, BrainReadiness::NotReady),
            BrainReadiness::NotReady
        );
    }
}
