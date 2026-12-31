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
//! Commands and engines are keyed by canonical harness id only. A name that reaches the
//! launcher as written in an AgentSpec (`executor.config.harness`) is first resolved with the
//! same `descriptor::resolve` that validation and readiness use (octog/octog#149), so
//! `codex-native` and `acp:codex` reach the same entry. Each table (commands, engines) is
//! consulted under the name as given first and under the resolved canonical id only when that
//! table has no such key, so a caller that registers a key directly keeps answering to it.
//!
//! The process identity returned to the runtime is whatever the platform can prove (Linux: the
//! `/proc` start time; elsewhere an empty identity, which keeps the worker's stop
//! **unconfirmed** rather than guessing).

use std::sync::Arc;

use async_trait::async_trait;

use crate::adapters::engines::acp::config::resolve_executable;
use crate::adapters::engines::acp::descriptor::{self, Resolution};
use crate::adapters::engines::acp::{AcpEngine, AttachedProcess, TreeStop};
use crate::adapters::mcp::proxy::kill_process_tree;
use crate::adapters::storage::sqlite::orchestration::process_start;
use crate::contracts::errors::{AgentError, StorageError};
use crate::contracts::harness::HarnessDescriptor;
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
    /// The plugin descriptors an alias may resolve to; built-ins are always consulted.
    plugins: Arc<Vec<HarnessDescriptor>>,
    live: LiveChildren,
}

impl LocalWorkerLauncher {
    /// Builds a launcher over the resolved commands of every enabled harness.
    pub fn new(commands: impl IntoIterator<Item = (String, LaunchCommand)>) -> Self {
        Self {
            commands: Arc::new(commands.into_iter().collect()),
            engines: Arc::new(std::collections::BTreeMap::new()),
            plugins: Arc::new(Vec::new()),
            live: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Builds a launcher over the descriptors of every enabled harness, with those descriptors
    /// also used to resolve the aliases an AgentSpec may name the harness by.
    pub fn from_plugins(
        descriptors: impl IntoIterator<Item = crate::contracts::harness::HarnessDescriptor>,
    ) -> Self {
        let descriptors: Vec<HarnessDescriptor> = descriptors.into_iter().collect();
        let commands = descriptors.iter().map(command_of_descriptor);
        Self::new(commands).with_plugins(descriptors)
    }

    /// Lets an AgentSpec name a harness by an alias of one of these enabled plugin descriptors.
    ///
    /// The descriptors are consulted only for names that are not already a key; an id that
    /// is registered directly always wins.
    #[must_use]
    pub fn with_plugins(mut self, plugins: impl IntoIterator<Item = HarnessDescriptor>) -> Self {
        self.plugins = Arc::new(plugins.into_iter().collect());
        self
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
        self.engine_keyed(harness).cloned()
    }

    /// The engine registered for `harness` under its own name, or else under the canonical
    /// id its alias resolves to.
    ///
    /// Each table is consulted on its own: a key registered directly always wins for that
    /// table, and the alias fallback is decided per table, never by the other table's keys.
    fn engine_keyed(&self, harness: &str) -> Option<&Arc<AcpEngine>> {
        if let Some(engine) = self.engines.get(harness) {
            return Some(engine);
        }
        let Resolution::Resolved(found) = descriptor::resolve(harness, &self.plugins) else {
            return None;
        };
        self.engines.get(&found.id)
    }

    /// The command registered for `harness` under its own name, or else under the canonical
    /// id its alias resolves to (same per-table rule as [`Self::engine_keyed`]).
    fn command_keyed(&self, harness: &str) -> Option<&LaunchCommand> {
        if let Some(command) = self.commands.get(harness) {
            return Some(command);
        }
        let Resolution::Resolved(found) = descriptor::resolve(harness, &self.plugins) else {
            return None;
        };
        self.commands.get(&found.id)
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
        let engine = self.engine_keyed(harness).cloned().ok_or_else(|| {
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

/// The bare launcher command of a harness descriptor, keyed by its canonical id.
fn command_of_descriptor(descriptor: &HarnessDescriptor) -> (String, LaunchCommand) {
    (
        descriptor.id.clone(),
        LaunchCommand {
            executable: descriptor.command.clone(),
            arguments: descriptor.args.clone(),
            env_allowlist: descriptor.env_allowlist.clone(),
            vendor: descriptor.vendor.clone(),
        },
    )
}

#[async_trait]
impl WorkerLauncher for LocalWorkerLauncher {
    fn command_of(&self, harness_id: &str) -> Option<LaunchCommand> {
        self.command_keyed(harness_id).cloned()
    }

    fn supports_sessions(&self, harness_id: &str) -> bool {
        self.engine_keyed(harness_id).is_some()
    }

    async fn launch_for_session(
        &self,
        harness_id: &str,
        workdir: &str,
        permission_mode: crate::contracts::ports::PermissionMode,
    ) -> Result<LaunchedWorker, StorageError> {
        let engine = self.engine_keyed(harness_id).cloned().ok_or_else(|| {
            StorageError::PreconditionFailed {
                reason: format!("no engine is registered for harness `{harness_id}`"),
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::engines::acp::config::AcpEngineConfig;
    use crate::adapters::engines::acp::preset::CODEX;
    use crate::contracts::harness::{HarnessCapabilities, HarnessTransport};
    use crate::kernel::permission::DenyAllTools;

    fn command(executable: &str) -> LaunchCommand {
        LaunchCommand {
            executable: executable.to_string(),
            arguments: Vec::new(),
            env_allowlist: Vec::new(),
            vendor: Some("test-vendor".to_string()),
        }
    }

    fn plugin(id: &str, aliases: &[&str]) -> HarnessDescriptor {
        HarnessDescriptor {
            id: id.to_string(),
            aliases: aliases.iter().map(|alias| (*alias).to_string()).collect(),
            transport: HarnessTransport::AcpStdio,
            command: "plugin-launcher".to_string(),
            args: Vec::new(),
            env_allowlist: Vec::new(),
            capabilities: HarnessCapabilities {
                system_prompt: None,
                mcp_injection: false,
            },
            vendor: None,
        }
    }

    /// A launcher built the way the composition root builds one: commands keyed by canonical
    /// id, plugins given for alias resolution (octog/octog#149).
    fn production_like() -> LocalWorkerLauncher {
        LocalWorkerLauncher::from_plugins(descriptor::builtins())
    }

    #[test]
    fn built_in_aliases_reach_the_canonical_command() {
        let launcher = production_like();
        for (alias, canonical) in [
            ("codex-native", CODEX.engine_id),
            ("claude-native", "acp:claude-code"),
            ("claude-sdk", "acp:claude-code"),
        ] {
            let by_alias = launcher
                .command_of(alias)
                .unwrap_or_else(|| panic!("{alias} resolved to no command"));
            let by_id = launcher
                .command_of(canonical)
                .unwrap_or_else(|| panic!("{canonical} resolved to no command"));
            assert_eq!(by_alias.executable, by_id.executable, "{alias}");
            assert_eq!(by_alias.arguments, by_id.arguments, "{alias}");
            assert_eq!(by_alias.vendor, by_id.vendor, "{alias}");
        }
    }

    #[test]
    fn canonical_ids_and_unknown_names_are_unchanged() {
        let launcher = production_like();
        assert!(launcher.command_of(CODEX.engine_id).is_some());
        assert!(launcher.command_of("no-such-harness").is_none());
        assert!(launcher.command_of("").is_none());
        assert!(!launcher.supports_sessions("no-such-harness"));
    }

    #[test]
    fn plugin_aliases_resolve_and_builtins_win_over_a_plugin_alias() {
        let mut descriptors = descriptor::builtins();
        descriptors.push(plugin("acp:y", &["codex-native"]));
        descriptors.push(plugin("acp:z", &["zeta"]));
        let launcher = LocalWorkerLauncher::from_plugins(descriptors);
        let builtin = launcher.command_of("acp:codex").expect("built-in");
        let collision = launcher.command_of("codex-native").expect("collision");
        assert_eq!(collision.executable, builtin.executable);
        assert_ne!(collision.executable, "plugin-launcher");
        let zeta = launcher.command_of("zeta").expect("plugin alias");
        assert_eq!(zeta.executable, "plugin-launcher");
        assert!(launcher.command_of("acp:y").is_some());
    }

    #[test]
    fn an_exact_registered_key_wins_over_alias_resolution() {
        // A launcher whose caller registered the alias itself keeps answering to it directly.
        let launcher = LocalWorkerLauncher::new([("codex-native".to_string(), command("direct"))]);
        assert_eq!(
            launcher
                .command_of("codex-native")
                .expect("direct")
                .executable,
            "direct"
        );
        assert!(launcher.command_of("acp:codex").is_none());
    }

    #[test]
    fn engine_lookups_resolve_the_alias_too() {
        let temp = tempfile::tempdir().expect("temp dir");
        let engine = AcpEngine::new(
            CODEX.engine_id,
            AcpEngineConfig::new("node", temp.path()),
            Arc::new(DenyAllTools),
        )
        .expect("engine");
        let engine = Arc::new(engine);
        let launcher = production_like().with_engine(CODEX.engine_id, Arc::clone(&engine));
        assert!(launcher.supports_sessions("codex-native"));
        assert!(launcher.supports_sessions(CODEX.engine_id));
        assert!(!launcher.supports_sessions("claude-native"));
        assert!(launcher.engine_of("codex-native").is_some());
        assert!(launcher.engine_of("no-such-harness").is_none());
    }

    #[test]
    fn mixed_key_forms_resolve_per_table() {
        let temp = tempfile::tempdir().expect("temp dir");
        let engine = Arc::new(
            AcpEngine::new(
                CODEX.engine_id,
                AcpEngineConfig::new("node", temp.path()),
                Arc::new(DenyAllTools),
            )
            .expect("engine"),
        );
        // Commands keyed by canonical id, engine registered under the alias: the command
        // must still be found through alias resolution, and the engine under its own key.
        let launcher = production_like().with_engine("codex-native", Arc::clone(&engine));
        assert!(launcher.command_of("codex-native").is_some());
        assert!(launcher.supports_sessions("codex-native"));
        assert!(launcher.engine_of("codex-native").is_some());

        // Commands keyed by the alias, engine registered under the canonical id: the session
        // must still be found through alias resolution instead of silently falling back to
        // the bare launch path.
        let launcher = LocalWorkerLauncher::new([("codex-native".to_string(), command("direct"))])
            .with_plugins(descriptor::builtins())
            .with_engine(CODEX.engine_id, engine);
        assert_eq!(
            launcher
                .command_of("codex-native")
                .expect("direct")
                .executable,
            "direct"
        );
        assert!(launcher.supports_sessions("codex-native"));
        assert!(launcher.engine_of("codex-native").is_some());
    }
}
