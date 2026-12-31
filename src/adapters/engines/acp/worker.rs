// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Local worker launcher of child Tasks (RFC 0006 §2.2, C-18).
//!
//! The launcher is the **only spawner and the only process owner** of a child's bridge
//! (octog/octog#141 v2, decision 1): it keeps the `Child` in its live map so `terminate` /
//! `wait` and the C-18 stop verdict always reach the handle whose tree must be reclaimed. A
//! child session attaches to the launched process through [`LocalWorkerLauncher::attach_session`]
//! and receives the pipes only.
//!
//! Two ways a child is launched, one of them the production path:
//!
//! - with an `AcpEngine` registered for the harness, the command comes from the engine's own
//!   isolation and credential code path (`AcpEngineConfig::child_launch_command`), so the child
//!   gets byte-for-byte the environment a brain session of the same engine gets, and its stdio
//!   is piped for the session;
//! - without one, the bare command of AGENTS.md invariant 8 (`env_clear()` + an explicit
//!   allowlist, stdio null), the no-bridge path the quota and restart rows of #139 use.
//!
//! The process identity returned to the runtime is whatever the platform can prove (Linux: the
//! `/proc` start time; elsewhere an empty identity, which keeps the worker's stop
//! **unconfirmed** rather than guessing).

use std::sync::Arc;

use async_trait::async_trait;

use crate::adapters::engines::acp::config::resolve_executable;
use crate::adapters::engines::acp::{AcpEngine, AttachedProcess, TreeStop};
use crate::adapters::mcp::proxy::kill_process_tree;
use crate::adapters::storage::sqlite::orchestration::process_start;
use crate::contracts::errors::{AgentError, StorageError};
use crate::contracts::orchestration::{LaunchCommand, LaunchedWorker, WorkerExit, WorkerLauncher};
use crate::contracts::ports::{AgentSession, SessionOptions};

/// Host variables a worker keeps after `env_clear()` (AGENTS.md invariant 8).
const HOST_ENV_ALLOWLIST: &[&str] = &["PATH", "LANG", "LC_ALL", "TERM"];

/// Windows-only host variables a worker keeps after `env_clear()`.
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

/// The protocol pipes of a launched child, taken by the first attached session.
type Pipes = (
    tokio::process::ChildStdin,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
);

/// Everything the launcher owns for one live child.
struct LiveChild {
    process_start: String,
    child: tokio::process::Child,
    pipes: Option<Pipes>,
    /// The isolated profile of a session-capable child; removed on drop.
    _profile: Option<crate::adapters::engines::acp::config::RunDirectory>,
}

type LiveChildren = Arc<tokio::sync::Mutex<std::collections::HashMap<u32, LiveChild>>>;

/// Launches harness commands as isolated local processes.
pub struct LocalWorkerLauncher {
    commands: Arc<std::collections::BTreeMap<String, LaunchCommand>>,
    engines: Arc<std::collections::BTreeMap<String, Arc<AcpEngine>>>,
    live: LiveChildren,
}

impl LocalWorkerLauncher {
    /// Builds a launcher over the resolved commands of every enabled harness.
    pub fn new(commands: impl IntoIterator<Item = (String, LaunchCommand)>) -> Self {
        Self {
            commands: Arc::new(commands.into_iter().collect()),
            engines: Arc::new(std::collections::BTreeMap::new()),
            live: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Builds a launcher over the descriptors of every enabled harness plugin.
    pub fn from_plugins(
        descriptors: impl IntoIterator<Item = crate::contracts::harness::HarnessDescriptor>,
    ) -> Self {
        Self::new(descriptors.into_iter().map(|descriptor| {
            (
                descriptor.id.clone(),
                LaunchCommand {
                    executable: descriptor.command.clone(),
                    arguments: descriptor.args.clone(),
                    env_allowlist: descriptor.env_allowlist.clone(),
                    vendor: descriptor.vendor.clone(),
                },
            )
        }))
    }

    /// Registers the engine whose isolation and credentials a child of `harness` is launched
    /// with, and whose `attach_session` opens the child's session.
    ///
    /// With an engine registered the launch is the session path (piped stdio, isolated profile,
    /// provider key); without one it is the bare no-bridge path.
    pub fn with_engine(mut self, harness: impl Into<String>, engine: Arc<AcpEngine>) -> Self {
        Arc::make_mut(&mut self.engines).insert(harness.into(), engine);
        self
    }

    /// The engine a child of `harness` attaches its session to, when one is registered.
    pub fn engine_of(&self, harness: &str) -> Option<Arc<AcpEngine>> {
        self.engines.get(harness).cloned()
    }

    /// Number of child processes this launcher still owns (handle and profile).
    pub async fn live_count(&self) -> usize {
        self.live.lock().await.len()
    }

    /// Opens the child's session on the process the launcher owns.
    ///
    /// Enforcement point: the pipes are taken once. A second attach, or an attach to a worker
    /// the launcher does not own, is refused before any protocol traffic. The session never
    /// receives the `Child`; its stop hook escalates to the launcher's tree stop.
    async fn attach_locked(
        &self,
        worker: &LaunchedWorker,
        harness: &str,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        let engine = self.engines.get(harness).ok_or_else(|| {
            AgentError::Engine(crate::contracts::errors::EngineError::StartupFailed {
                engine: harness.to_string(),
                reason: "no engine is registered for this child's harness".to_string(),
            })
        })?;
        let pipes = {
            let mut live = self.live.lock().await;
            let Some(child) = live.get_mut(&worker.pid) else {
                return Err(AgentError::Engine(
                    crate::contracts::errors::EngineError::StartupFailed {
                        engine: harness.to_string(),
                        reason: "the child process is not owned by this launcher".to_string(),
                    },
                ));
            };
            if child.process_start != worker.process_start {
                return Err(AgentError::Engine(
                    crate::contracts::errors::EngineError::StartupFailed {
                        engine: harness.to_string(),
                        reason: "the child process identity does not match the launched worker"
                            .to_string(),
                    },
                ));
            }
            child.pipes.take().ok_or_else(|| {
                AgentError::Engine(crate::contracts::errors::EngineError::StartupFailed {
                    engine: harness.to_string(),
                    reason:
                        "the child process was launched without a session, or is already attached"
                            .to_string(),
                })
            })?
        };
        let pid = worker.pid;
        let stop: TreeStop = Box::new(move || {
            kill_process_tree(Some(pid));
        });
        let (stdin, stdout, stderr) = pipes;
        engine
            .attach_session(AttachedProcess::new(stdin, stdout, stderr, stop), options)
            .await
    }
}

impl std::fmt::Debug for LocalWorkerLauncher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalWorkerLauncher")
            .field("harnesses", &self.commands.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[async_trait]
impl WorkerLauncher for LocalWorkerLauncher {
    fn command_of(&self, harness_id: &str) -> Option<LaunchCommand> {
        self.commands.get(harness_id).cloned()
    }

    fn supports_sessions(&self, harness_id: &str) -> bool {
        self.engines.contains_key(harness_id)
    }

    async fn launch_for_session(
        &self,
        harness_id: &str,
        workdir: &str,
        permission_mode: crate::contracts::ports::PermissionMode,
    ) -> Result<LaunchedWorker, StorageError> {
        let engine =
            self.engines
                .get(harness_id)
                .ok_or_else(|| StorageError::PreconditionFailed {
                    reason: format!("no engine is registered for harness `{harness_id}`"),
                })?;
        let (mut command, profile) = engine
            .child_launch_command(std::path::Path::new(workdir), permission_mode)
            .map_err(|error| StorageError::Unavailable {
                reason: format!("child launch could not be prepared: {error}"),
            })?;
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command.kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command.spawn().map_err(|error| StorageError::Unavailable {
            reason: format!("worker spawn failed: {error}"),
        })?;
        let pid = child.id().ok_or_else(|| StorageError::Unavailable {
            reason: "worker exited before its pid was known".to_string(),
        })?;
        // Recorded before anything else can reap it (C-18).
        let process_start = process_start(pid).unwrap_or_default();
        let pipes = (
            child
                .stdin
                .take()
                .ok_or_else(|| StorageError::Unavailable {
                    reason: "worker stdin was not captured".to_string(),
                })?,
            child
                .stdout
                .take()
                .ok_or_else(|| StorageError::Unavailable {
                    reason: "worker stdout was not captured".to_string(),
                })?,
            child
                .stderr
                .take()
                .ok_or_else(|| StorageError::Unavailable {
                    reason: "worker stderr was not captured".to_string(),
                })?,
        );
        self.live.lock().await.insert(
            pid,
            LiveChild {
                process_start: process_start.clone(),
                child,
                pipes: Some(pipes),
                _profile: profile,
            },
        );
        Ok(LaunchedWorker { pid, process_start })
    }

    async fn attach_session(
        &self,
        worker: &LaunchedWorker,
        harness_id: &str,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        self.attach_locked(worker, harness_id, options).await
    }

    async fn launch(
        &self,
        command: &LaunchCommand,
        workdir: &str,
    ) -> Result<LaunchedWorker, StorageError> {
        let executable = resolve_executable(&command.executable).ok_or_else(|| {
            StorageError::PreconditionFailed {
                reason: format!(
                    "harness launcher `{}` is not an executable file on PATH",
                    command.executable
                ),
            }
        })?;
        let mut process = tokio::process::Command::new(executable);
        process.args(&command.arguments);
        process.env_clear();
        if !workdir.trim().is_empty() {
            process.current_dir(workdir);
        }
        process.kill_on_drop(true);
        process.stdin(std::process::Stdio::null());
        process.stdout(std::process::Stdio::null());
        process.stderr(std::process::Stdio::null());
        for key in HOST_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                process.env(key, value);
            }
        }
        #[cfg(windows)]
        for key in WINDOWS_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                process.env(key, value);
            }
        }
        for name in &command.env_allowlist {
            if let Some(value) = std::env::var_os(name) {
                process.env(name, value);
            }
        }
        #[cfg(unix)]
        process.process_group(0);

        let child = process.spawn().map_err(|error| StorageError::Unavailable {
            reason: format!("worker spawn failed: {error}"),
        })?;
        let pid = child.id().ok_or_else(|| StorageError::Unavailable {
            reason: "worker exited before its pid was known".to_string(),
        })?;
        // Recorded before anything else can reap it: an unreadable start time leaves the
        // identity empty, and an empty identity never confirms a stop (C-18).
        let process_start = process_start(pid).unwrap_or_default();
        self.live.lock().await.insert(
            pid,
            LiveChild {
                process_start: process_start.clone(),
                child,
                pipes: None,
                _profile: None,
            },
        );
        Ok(LaunchedWorker { pid, process_start })
    }

    async fn terminate(&self, worker: &LaunchedWorker) -> Result<(), StorageError> {
        // Persisted evidence can outlive this service. Only signal a matching live handle
        // owned by this launcher. The caller still has to confirm the whole tree stopped.
        let mut child = {
            let mut live = self.live.lock().await;
            let Some(child) = live.get_mut(&worker.pid) else {
                return Ok(());
            };
            if child.process_start != worker.process_start {
                return Ok(());
            }
            live.remove(&worker.pid).expect("matched live worker").child
        };
        if matches!(child.try_wait(), Ok(None)) {
            kill_process_tree(Some(worker.pid));
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), child.wait()).await;
        }
        Ok(())
    }

    async fn wait(
        &self,
        worker: &LaunchedWorker,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<Option<WorkerExit>, StorageError> {
        loop {
            {
                let mut live = self.live.lock().await;
                let Some(child) = live.get_mut(&worker.pid) else {
                    return Ok(None);
                };
                if child.process_start != worker.process_start {
                    return Ok(None);
                }
                match child.child.try_wait() {
                    Ok(Some(status)) => {
                        live.remove(&worker.pid);
                        return Ok(Some(WorkerExit {
                            success: status.success(),
                        }));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return Err(StorageError::Unavailable {
                            reason: format!("worker exit could not be observed: {error}"),
                        });
                    }
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                _ = cancellation.cancelled() => return Ok(None),
            }
        }
    }
}
