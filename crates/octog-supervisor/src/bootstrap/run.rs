// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The executor of `run` and `anchor` (RFC 0269 §2, §5, §7): it gathers observations through
//! the Ports, feeds them to the decision core and executes what it decides. Every decision
//! comes from [`SupervisorState::next`]; this file adds no policy of its own except the exit
//! code table, which is documented in `docs/DEPLOYMENT.md`.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::contracts::{
    AnchorStore, Child, Clock, GitCheckout, Prober, ProcessRunner, SpawnRequest, WorktreeStatus,
};
use crate::contracts::{ConfigError, HealthReport, StableAnchor};
use crate::domain::decision::{
    self, BootIdentity, Budget, ChildStats, Decision, Diagnostics, ExitClass, HealthOutcome,
    Observation, ObservedIdentity, ProbeBudget, ProbeStats, RollbackEligibility, RollbackFacts,
    RollbackTrace, StopReason, SupervisorConfig, SupervisorState, UNKNOWN_COMMIT,
};

/// The run ended `Healthy`.
pub const EXIT_HEALTHY: u8 = 0;
/// The Supervisor's own configuration is invalid.
pub const EXIT_CONFIG_ERROR: u8 = 2;
/// `Cancelled`: the operator interrupted the run.
pub const EXIT_CANCELLED: u8 = 10;
/// `PortOccupied`: exit code 4 from the child, or a foreign process on the port before spawn.
pub const EXIT_PORT_OCCUPIED: u8 = 11;
/// `LeaseConflict`: exit code 3 from the child.
pub const EXIT_LEASE_CONFLICT: u8 = 12;
/// `ConfigError`: exit code 2 from the child.
pub const EXIT_CHILD_CONFIG_ERROR: u8 = 13;
/// `SpawnFailure`: the child could not be started.
pub const EXIT_SPAWN_FAILURE: u8 = 14;
/// `Exited(_)`: the child ended with any other code.
pub const EXIT_CHILD_EXITED: u8 = 15;
/// `RedirectRejected`: the probe received a `3xx`.
pub const EXIT_REDIRECT_REJECTED: u8 = 16;
/// `UnhealthyTimeout`: no healthy answer before the deadline.
pub const EXIT_UNHEALTHY_TIMEOUT: u8 = 17;
/// `NotEligible`: E0–E6 refused the rollback; the diagnostics carry the rule.
pub const EXIT_NOT_ELIGIBLE: u8 = 20;
/// `RollbackFailed`: the pre-reset re-check or the reset failed.
pub const EXIT_ROLLBACK_FAILED: u8 = 21;
/// `RebuildFailed`: the one rebuild failed or timed out.
pub const EXIT_REBUILD_FAILED: u8 = 22;
/// `UnhealthyAfterRollback`: the restarted child is not healthy; no further decision.
pub const EXIT_UNHEALTHY_AFTER_ROLLBACK: u8 = 23;
/// `UnprovableExpectedIdentity`: `HEAD` could not be read as a commit id.
pub const EXIT_UNPROVABLE_EXPECTED_IDENTITY: u8 = 24;
/// `ProtocolViolation`: an observation did not fit the phase.
pub const EXIT_PROTOCOL_VIOLATION: u8 = 25;
/// `anchor`: the running service did not report a valid identity.
pub const EXIT_ANCHOR_SERVICE_UNHEALTHY: u8 = 30;
/// `anchor`: `HEAD` already is the stable commit, there is no candidate.
pub const EXIT_ANCHOR_HEAD_IS_STABLE: u8 = 31;
/// `anchor`: `HEAD^` is not the commit the service reports.
pub const EXIT_ANCHOR_PARENT_MISMATCH: u8 = 32;
/// `anchor`: a Git command failed.
pub const EXIT_ANCHOR_GIT_FAILURE: u8 = 33;
/// `anchor`: the anchor file could not be written.
pub const EXIT_ANCHOR_WRITE_FAILED: u8 = 34;

/// Bound for every process-tree termination.
pub const KILL_BOUND: Duration = Duration::from_secs(15);

/// Name of the variable through which the Supervisor learns the data directory; the same
/// variable is forwarded to the child, so both agree on `<data_dir>/supervisor/stable.json`.
pub const DATA_DIR_ENV: &str = "OCTOG_DATA_DIR";
/// Name of the variable the rebuild receives with the rollback target (RFC 0269 §7 step 3).
pub const COMMIT_ENV: &str = "OCTOG_COMMIT";

/// Reads the Supervisor's own environment; injected so tests never mutate a process-wide value.
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Result of a `run`: the final state, its sanitized diagnostics and the exit code.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    /// Decision state at the end.
    pub state: SupervisorState,
    /// Sanitized diagnostics line (RFC 0269 §9).
    pub diagnostics: Diagnostics,
    /// Exit code per the table in `docs/DEPLOYMENT.md`.
    pub exit_code: u8,
}

/// Result of `anchor`.
#[derive(Debug, Clone)]
pub struct AnchorOutcome {
    /// Sanitized diagnostics line.
    pub diagnostics: Diagnostics,
    /// Exit code per the table in `docs/DEPLOYMENT.md`.
    pub exit_code: u8,
}

/// Why the rollback could not proceed after the decision (E4/E5 re-check or the reset).
type RollbackStep = Result<(), StopReason>;

/// Exit code of a `Stop` reason.
pub fn exit_code(reason: &StopReason) -> u8 {
    match reason {
        StopReason::Cancelled => EXIT_CANCELLED,
        // After a rollback the stop is reported as such (DEPLOYMENT: exit 23 with the class in
        // `reason`), never under the first-start code of the same class.
        StopReason::UnhealthyAfterRollback(_) => EXIT_UNHEALTHY_AFTER_ROLLBACK,
        StopReason::Verdict(class) => match class {
            ExitClass::PortOccupied => EXIT_PORT_OCCUPIED,
            ExitClass::LeaseConflict => EXIT_LEASE_CONFLICT,
            ExitClass::ConfigError => EXIT_CHILD_CONFIG_ERROR,
            ExitClass::SpawnFailure => EXIT_SPAWN_FAILURE,
            ExitClass::Exited(_) => EXIT_CHILD_EXITED,
            ExitClass::RedirectRejected => EXIT_REDIRECT_REJECTED,
            ExitClass::UnhealthyTimeout => EXIT_UNHEALTHY_TIMEOUT,
            ExitClass::UnhealthyBootMismatch | ExitClass::Healthy | ExitClass::Cancelled => {
                EXIT_UNHEALTHY_AFTER_ROLLBACK
            }
        },
        StopReason::NotEligible(_) => EXIT_NOT_ELIGIBLE,
        StopReason::RollbackFailed(_) => EXIT_ROLLBACK_FAILED,
        StopReason::RebuildFailed => EXIT_REBUILD_FAILED,
        StopReason::UnprovableExpectedIdentity => EXIT_UNPROVABLE_EXPECTED_IDENTITY,
        StopReason::ProtocolViolation => EXIT_PROTOCOL_VIOLATION,
    }
}

/// Key names a `ConfigError` names; values never appear (RFC 0269 §9).
pub fn config_error_keys(error: &ConfigError) -> Vec<String> {
    let key = match error {
        ConfigError::UnknownKey { key } | ConfigError::MissingKey { key } => key.clone(),
        ConfigError::Invalid { key, .. } | ConfigError::NamedKeyNotListed { key, .. } => {
            key.clone()
        }
        ConfigError::ForbiddenEnvName { .. } => "child_env".to_owned(),
    };
    vec![key]
}

/// Diagnostics of a configuration failure before or during a run.
pub fn config_error_diagnostics(keys: Vec<String>) -> Diagnostics {
    decision::sanitize(Diagnostics {
        verdict: ExitClass::ConfigError.name().to_owned(),
        rollback: RollbackTrace::None,
        reason: ExitClass::ConfigError.name().to_owned(),
        probe: ProbeStats::default(),
        expected: None,
        observed: None,
        child: ChildStats::default(),
        counters: Budget::default(),
        config_error_keys: keys,
    })
}

/// The data directory from the Supervisor's environment; it must be an absolute path.
pub fn data_dir(env: EnvLookup<'_>) -> Result<PathBuf, ConfigError> {
    match env(DATA_DIR_ENV).map(|value| value.trim().to_owned()) {
        None => Err(ConfigError::MissingKey {
            key: DATA_DIR_ENV.to_owned(),
        }),
        Some(value) if value.is_empty() => Err(ConfigError::MissingKey {
            key: DATA_DIR_ENV.to_owned(),
        }),
        Some(value) if !Path::new(&value).is_absolute() => Err(ConfigError::Invalid {
            key: DATA_DIR_ENV.to_owned(),
            reason: "must be an absolute path",
        }),
        Some(value) => Ok(PathBuf::from(value)),
    }
}

/// Startup check shared by `run` and `anchor` (RFC 0269 §4b, E5): the checkout exists, lies
/// under the managed root after canonicalization, and is the repository Git finds.
pub fn preflight(config: &SupervisorConfig, git: &impl GitCheckout) -> Result<(), ConfigError> {
    let invalid = |key: &'static str, reason: &'static str| ConfigError::Invalid {
        key: key.to_owned(),
        reason,
    };
    let root = std::fs::canonicalize(&config.managed_root)
        .map_err(|_| invalid("managed_root", "must be an existing directory"))?;
    let checkout = std::fs::canonicalize(&config.checkout)
        .map_err(|_| invalid("checkout", "must be an existing directory"))?;
    if !is_under(&root, &checkout) {
        return Err(invalid("checkout", "must lie inside managed_root"));
    }
    let toplevel = git
        .toplevel()
        .map_err(|_| invalid("checkout", "must be a Git checkout"))?;
    let toplevel = std::fs::canonicalize(&toplevel)
        .map_err(|_| invalid("checkout", "must be a Git checkout"))?;
    if toplevel != checkout {
        return Err(invalid(
            "checkout",
            "must be the repository root Git reports",
        ));
    }
    Ok(())
}

/// Name of the variable through which octog reads its listen address.
pub const SERVICE_BIND_ENV: &str = "OCTOG_SERVICE_BIND";

/// RFC 0269 §4b: `bind` must equal the `service.bind` the child is configured with. The child
/// reads `OCTOG_SERVICE_BIND` when it is forwarded; a different value would be probed on one
/// port while the child listens on another. Checked before anything is spawned.
pub fn check_child_bind(config: &SupervisorConfig, env: EnvLookup<'_>) -> Result<(), ConfigError> {
    let forwarded = config.child_env.iter().any(|name| name == SERVICE_BIND_ENV);
    if forwarded && env(SERVICE_BIND_ENV).is_some_and(|value| !same_socket(&value, &config.bind)) {
        return Err(ConfigError::Invalid {
            key: "bind".to_owned(),
            reason: "must be the same socket as the OCTOG_SERVICE_BIND forwarded to the child",
        });
    }
    Ok(())
}

/// octog parses the forwarded value as a `SocketAddr` after trimming, so `[::1]:8080` and
/// `[0:0:0:0:0:0:0:1]:8080` name the same socket. Values that do not parse are compared as
/// written: a malformed forward never passes the check by accident.
fn same_socket(forwarded: &str, configured: &str) -> bool {
    let forwarded = forwarded.trim();
    match (
        forwarded.parse::<std::net::SocketAddr>(),
        configured.trim().parse::<std::net::SocketAddr>(),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => forwarded == configured.trim(),
    }
}

/// Component-wise prefix test on canonical paths.
fn is_under(root: &Path, path: &Path) -> bool {
    let root: Vec<Component<'_>> = root.components().collect();
    let path: Vec<Component<'_>> = path.components().collect();
    path.len() > root.len() && path[..root.len()] == root[..]
}

/// The child's complete environment: the configured names with the Supervisor's values, plus
/// the expected boot identity (RFC 0269 §1, §4b).
pub fn child_environment(
    config: &SupervisorConfig,
    env: EnvLookup<'_>,
    boot_id: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    let names = config.resolve_child_env(|name| env(name))?;
    let mut pairs: Vec<(String, String)> = names
        .into_iter()
        .filter_map(|name| env(&name).map(|value| (name, value)))
        .collect();
    pairs.push((decision::BOOT_ID_ENV.to_owned(), boot_id.to_owned()));
    Ok(pairs)
}

/// Variables the rebuild receives besides `PATH`, `CARGO_HOME`, `RUSTUP_HOME` and
/// `OCTOG_COMMIT` (RFC 0269 §7 step 3): the platform set of AGENTS.md invariant 8.
#[cfg(windows)]
pub const REBUILD_PLATFORM_ENV: &[&str] = &[
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "SystemRoot",
];
/// Variables the rebuild receives besides `PATH`, `CARGO_HOME`, `RUSTUP_HOME` and
/// `OCTOG_COMMIT` (RFC 0269 §7 step 3).
#[cfg(unix)]
pub const REBUILD_PLATFORM_ENV: &[&str] = &["HOME"];

/// The rebuild's environment: toolchain variables only, never an LLM key or any `OCTOG_*`
/// value other than `OCTOG_COMMIT`.
pub fn rebuild_environment(env: EnvLookup<'_>, commit: &str) -> Vec<(String, String)> {
    let mut names = vec!["PATH", "CARGO_HOME", "RUSTUP_HOME"];
    names.extend_from_slice(REBUILD_PLATFORM_ENV);
    let mut pairs: Vec<(String, String)> = names
        .into_iter()
        .filter_map(|name| env(name).map(|value| (name.to_owned(), value)))
        .collect();
    pairs.push((COMMIT_ENV.to_owned(), commit.to_owned()));
    pairs
}

/// A fresh 128-bit boot identity in lowercase hex.
pub fn generate_boot_id() -> String {
    let mut bytes = [0u8; 16];
    // `getrandom::fill` only fails when the operating system provides no entropy source; the
    // process cannot run safely then and panics instead of reusing an identity.
    getrandom::fill(&mut bytes).expect("the operating system provides entropy");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Runs one bounded supervision (RFC 0269 §7). `env` reads the Supervisor's own environment.
#[allow(clippy::too_many_arguments)]
pub async fn run<R, P, G, A, C>(
    config: &SupervisorConfig,
    env: EnvLookup<'_>,
    runner: &R,
    prober: &P,
    git: &G,
    anchor: &A,
    clock: &C,
    cancel: &CancellationToken,
) -> RunOutcome
where
    R: ProcessRunner,
    P: Prober,
    G: GitCheckout,
    A: AnchorStore,
    C: Clock,
{
    let started = clock.now_millis();
    let head = git
        .head()
        .ok()
        .filter(|value| decision::is_commit_id(value))
        .unwrap_or_else(|| UNKNOWN_COMMIT.to_owned());
    let mut state = SupervisorState::new(BootIdentity::new(head, generate_boot_id()));
    let url = format!("http://{}/healthz", config.bind);
    let request_timeout = Duration::from_millis(config.probe.request_timeout_millis);
    let mut session = ProbeSession::new(started, config.probe);
    let mut child: Option<Box<dyn Child>> = None;
    let mut child_stats = ChildStats::default();
    let mut child_started = started;
    let mut child_spawned = false;
    let mut decision = Decision::Probe;

    if state.is_stopped() {
        decision = Decision::Stop(
            state
                .stop_reason()
                .cloned()
                .unwrap_or(StopReason::ProtocolViolation),
        );
    } else if let Ok(report) = prober.health(url.clone(), request_timeout).await
        && port_is_foreign(&report, &state.expected().boot_id)
    {
        // Pre-spawn precheck: a process already answering with another boot identity owns the port.
        decision = state.next(Observation::PortPrecheckOccupied);
    }

    while !matches!(decision, Decision::Healthy | Decision::Stop(_)) {
        // Cancellation is checked before every step, not only inside `observe`: a rollback
        // step that begins after Ctrl+C would reset or rebuild a checkout the operator wanted
        // left alone, and a restart would be spawned after the operator gave up.
        if cancel.is_cancelled() {
            decision = state.next(Observation::Cancelled);
            continue;
        }
        decision = match decision {
            Decision::Probe if child.is_none() => match spawn_child(config, env, runner, &state) {
                Ok(spawned) => {
                    child = Some(spawned);
                    child_spawned = true;
                    child_started = clock.now_millis();
                    session = ProbeSession::new(child_started, config.probe);
                    Decision::Probe
                }
                Err(observation) => state.next(observation),
            },
            Decision::Probe => {
                let observation = observe(
                    child.as_mut().expect("the child was spawned"),
                    prober,
                    clock,
                    &mut session,
                    &url,
                    request_timeout,
                    cancel,
                )
                .await;
                if let Observation::ChildExited(code) = &observation {
                    child_stats.exit_code = Some(*code);
                }
                state.next(observation)
            }
            Decision::CheckRollback { observed } => state.next(Observation::RollbackFacts(
                gather_facts(config, git, anchor, &state, &observed),
            )),
            Decision::Rollback { commit } => {
                // §7 step 1: the tree must be gone before anything touches the checkout.
                let stopped = match child.as_mut() {
                    None => Ok(()),
                    Some(running) => running.kill_tree(KILL_BOUND).await,
                };
                if cancel.is_cancelled() && stopped.is_err() {
                    state.next(Observation::Cancelled)
                } else {
                    match stopped {
                        Ok(()) => state.next(Observation::RollbackCompleted(execute_reset(
                            config, git, &commit,
                        ))),
                        Err(error) => {
                            tracing::error!(
                                pid = child.as_ref().map(|running| running.id()),
                                error = ?error,
                                "the child tree was not terminated; the rollback is refused"
                            );
                            state.next(Observation::RollbackCompleted(Err(
                                StopReason::RollbackFailed(RollbackEligibility::ChildNotStopped),
                            )))
                        }
                    }
                }
            }
            Decision::RebuildOnce => {
                child = None;
                let restart_boot_id = generate_boot_id();
                match rebuild(config, env, runner, clock, cancel, &state).await {
                    RebuildOutcome::Completed(result) => {
                        state.next(Observation::RebuildCompleted {
                            result,
                            restart_boot_id,
                        })
                    }
                    RebuildOutcome::Cancelled => state.next(Observation::Cancelled),
                }
            }
            Decision::RestartOnce => Decision::Probe,
            other => other,
        };
    }

    if child_spawned {
        // Measured before the handle is detached or killed, so a healthy start reports its
        // real startup time.
        child_stats.ran_millis = clock.now_millis().saturating_sub(child_started);
    }
    let exit_code = match &decision {
        Decision::Healthy => {
            if let Some(healthy) = child.take() {
                healthy.detach();
            }
            EXIT_HEALTHY
        }
        Decision::Stop(reason) => {
            if let Some(running) = child.as_mut()
                && let Err(error) = running.kill_tree(KILL_BOUND).await
            {
                tracing::error!(
                    pid = running.id(),
                    error = ?error,
                    "the child tree outlived the kill bound; it may still be running"
                );
            }
            exit_code(reason)
        }
        _ => unreachable!("the loop only leaves on Healthy or Stop"),
    };
    let diagnostics = decision::sanitize(state.diagnostics(session.stats(), child_stats));
    RunOutcome {
        state,
        diagnostics,
        exit_code,
    }
}

/// `true` when something answered the port with a boot identity other than ours (RFC 0269 §4).
fn port_is_foreign(report: &HealthReport, expected_boot_id: &str) -> bool {
    report
        .body
        .as_ref()
        .is_none_or(|body| body.boot_id != expected_boot_id)
}

#[allow(clippy::result_large_err)]
fn spawn_child<R: ProcessRunner>(
    config: &SupervisorConfig,
    env: EnvLookup<'_>,
    runner: &R,
    state: &SupervisorState,
) -> Result<Box<dyn Child>, Observation> {
    let pairs = child_environment(config, env, &state.expected().boot_id)
        .map_err(|error| Observation::ConfigInvalid(config_error_keys(&error)))?;
    let mut words = config.child_command.iter().cloned();
    let request = SpawnRequest {
        program: words.next().unwrap_or_default(),
        args: words.collect(),
        env: pairs,
        current_dir: None,
    };
    runner.spawn(&request).map_err(|_| Observation::SpawnFailed)
}

/// Probe timing of one child start: when the next request may go out and how many were sent.
struct ProbeSession {
    started: u64,
    budget: ProbeBudget,
    requests: u32,
    next_at: Option<u64>,
    last_request_at: u64,
}

impl ProbeSession {
    fn new(started: u64, budget: ProbeBudget) -> Self {
        Self {
            started,
            budget,
            requests: 0,
            next_at: None,
            last_request_at: started,
        }
    }

    fn stats(&self) -> ProbeStats {
        ProbeStats {
            requests: self.requests,
            duration_millis: self.last_request_at.saturating_sub(self.started),
        }
    }
}

/// Waits for the next observation: a probe answer, the child's exit, the deadline or the
/// cancellation. A request in flight is bounded by `request_timeout`; an exit or a
/// cancellation preempts it.
async fn observe<P: Prober, C: Clock>(
    child: &mut Box<dyn Child>,
    prober: &P,
    clock: &C,
    session: &mut ProbeSession,
    url: &str,
    request_timeout: Duration,
    cancel: &CancellationToken,
) -> Observation {
    let waiting = child.wait();
    tokio::pin!(waiting);
    // Every wait below is bounded by the remaining total budget: an interval longer than the
    // deadline must not keep the child running past the deadline, and an answer that arrives
    // after it is not accepted.
    let deadline_at = session
        .started
        .saturating_add(session.budget.deadline_millis);
    let delay = session
        .next_at
        .map_or(0, |at| at.saturating_sub(clock.now_millis()));
    let until_deadline = deadline_at.saturating_sub(clock.now_millis());
    let sleep = clock.sleep(delay.min(until_deadline));
    tokio::pin!(sleep);
    tokio::select! {
        _ = cancel.cancelled() => return Observation::Cancelled,
        status = &mut waiting => return Observation::ChildExited(status.unwrap_or(1)),
        _ = &mut sleep => {}
    }
    let now = clock.now_millis();
    if !session
        .budget
        .request_allowed(session.requests, now.saturating_sub(session.started))
    {
        return Observation::DeadlineElapsed;
    }
    session.requests += 1;
    session.last_request_at = now;
    session.next_at = Some(now.saturating_add(session.budget.interval_millis));
    let request_bound = request_timeout.min(Duration::from_millis(deadline_at.saturating_sub(now)));
    let request = prober.health(url.to_owned(), request_bound);
    tokio::select! {
        _ = cancel.cancelled() => Observation::Cancelled,
        status = &mut waiting => Observation::ChildExited(status.unwrap_or(1)),
        report = request => {
            if clock.now_millis() >= deadline_at {
                return Observation::DeadlineElapsed;
            }
            let outcome = match report {
                Ok(report) => HealthOutcome::Responded(report),
                Err(_) => HealthOutcome::Unreachable,
            };
            Observation::Probed(outcome)
        }
    }
}

/// Collects the E0–E5 facts after a boot mismatch. Every unreadable fact is fail-closed: an
/// unknown `HEAD` or parent is `GitFailure`, an unreadable status is a dirty worktree.
fn gather_facts<G: GitCheckout, A: AnchorStore>(
    config: &SupervisorConfig,
    git: &G,
    anchor: &A,
    state: &SupervisorState,
    observed: &BootIdentity,
) -> RollbackFacts {
    let head = git
        .head()
        .ok()
        .filter(|value| decision::is_commit_id(value))
        .unwrap_or_else(|| UNKNOWN_COMMIT.to_owned());
    let first_parent = if decision::is_commit_id(&head) {
        git.first_parent()
            .ok()
            .flatten()
            .filter(|value| decision::is_commit_id(value))
    } else {
        None
    };
    let WorktreeStatus { clean, ignored_ok } = git.status().unwrap_or(WorktreeStatus {
        clean: false,
        ignored_ok: false,
    });
    RollbackFacts {
        expected_commit: state.expected().commit.clone(),
        observed_commit: observed.commit.clone(),
        anchor: match anchor.read() {
            Ok(None) => Err(RollbackEligibility::AnchorMissing),
            Ok(Some(text)) => decision::parse_anchor(&text),
            Err(_) => Err(RollbackEligibility::AnchorMalformed),
        },
        head,
        first_parent,
        clean,
        ignored_ok,
        inside_managed_root: inside_managed_root(config),
        repo_root_ok: repository_root_is_checkout(config, git),
    }
}

/// E5 on canonical paths; `false` whenever a path cannot be resolved.
fn inside_managed_root(config: &SupervisorConfig) -> bool {
    matches!(
        (std::fs::canonicalize(&config.managed_root), std::fs::canonicalize(&config.checkout)),
        (Ok(root), Ok(checkout)) if is_under(&root, &checkout)
    )
}

/// E5: Git's top level is the configured checkout.
fn repository_root_is_checkout(config: &SupervisorConfig, git: &impl GitCheckout) -> bool {
    let Ok(toplevel) = git.toplevel() else {
        return false;
    };
    matches!(
        (std::fs::canonicalize(&toplevel), std::fs::canonicalize(&config.checkout)),
        (Ok(toplevel), Ok(checkout)) if toplevel == checkout
    )
}

/// RFC 0269 §7 step 2: after the child is gone, re-check E4 and E5 immediately, then reset.
fn execute_reset<G: GitCheckout>(config: &SupervisorConfig, git: &G, commit: &str) -> RollbackStep {
    let status = git
        .status()
        .map_err(|_| StopReason::RollbackFailed(RollbackEligibility::GitFailure))?;
    if !status.clean {
        return Err(StopReason::RollbackFailed(
            RollbackEligibility::WorktreeDirty,
        ));
    }
    if !status.ignored_ok {
        return Err(StopReason::RollbackFailed(
            RollbackEligibility::IgnoredFilesPresent,
        ));
    }
    if !inside_managed_root(config) {
        return Err(StopReason::RollbackFailed(
            RollbackEligibility::OutsideManagedRoot,
        ));
    }
    if !repository_root_is_checkout(config, git) {
        return Err(StopReason::RollbackFailed(
            RollbackEligibility::RepositoryRootOutsideManagedRoot,
        ));
    }
    git.reset_hard(commit)
        .map_err(|_| StopReason::RollbackFailed(RollbackEligibility::GitFailure))
}

/// How the one rebuild ended.
enum RebuildOutcome {
    /// The rebuild process ended (or timed out); the inner result is its success.
    Completed(Result<(), ()>),
    /// The operator cancelled while it ran; its tree was killed.
    Cancelled,
}

/// RFC 0269 §7 step 3: exactly one rebuild inside the checkout with `OCTOG_COMMIT`. The wait
/// is cancellable: Ctrl-C terminates the build tree instead of waiting for the timeout.
async fn rebuild<R: ProcessRunner, C: Clock>(
    config: &SupervisorConfig,
    env: EnvLookup<'_>,
    runner: &R,
    clock: &C,
    cancel: &CancellationToken,
    state: &SupervisorState,
) -> RebuildOutcome {
    let mut words = config.rebuild_command.iter().cloned();
    let Some(program) = words.next() else {
        return RebuildOutcome::Completed(Err(()));
    };
    let request = SpawnRequest {
        program,
        args: words.collect(),
        env: rebuild_environment(env, &state.expected().commit),
        current_dir: Some(config.checkout.clone()),
    };
    let mut process = match runner.spawn(&request) {
        Ok(process) => process,
        Err(_) => return RebuildOutcome::Completed(Err(())),
    };
    let timeout = clock.sleep(config.rebuild_timeout_millis);
    tokio::pin!(timeout);
    let code = tokio::select! {
        status = process.wait() => Some(status.unwrap_or(1)),
        _ = &mut timeout => None,
        _ = cancel.cancelled() => {
            if let Err(error) = process.kill_tree(KILL_BOUND).await {
                tracing::error!(
                    pid = process.id(),
                    error = ?error,
                    "the rebuild tree outlived the kill bound after cancellation"
                );
            }
            return RebuildOutcome::Cancelled;
        }
    };
    match code {
        Some(0) => RebuildOutcome::Completed(Ok(())),
        Some(_) => RebuildOutcome::Completed(Err(())),
        None => {
            if let Err(error) = process.kill_tree(KILL_BOUND).await {
                tracing::error!(
                    pid = process.id(),
                    error = ?error,
                    "the rebuild tree outlived the kill bound after the timeout"
                );
            }
            RebuildOutcome::Completed(Err(()))
        }
    }
}

/// Why `anchor` refused to write; each is an exit code and a diagnostics reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorRefusal {
    /// The service did not answer `200` with a valid identity and a 40-hex commit.
    ServiceUnhealthy,
    /// `HEAD` already is the commit the service reports: no candidate to roll back to.
    HeadIsStable,
    /// `HEAD^` is not the commit the service reports, or `HEAD` has no parent.
    ParentMismatch,
    /// A Git command failed.
    GitFailure,
    /// The anchor file could not be written.
    WriteFailed,
}

impl AnchorRefusal {
    /// Exit code of the refusal.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::ServiceUnhealthy => EXIT_ANCHOR_SERVICE_UNHEALTHY,
            Self::HeadIsStable => EXIT_ANCHOR_HEAD_IS_STABLE,
            Self::ParentMismatch => EXIT_ANCHOR_PARENT_MISMATCH,
            Self::GitFailure => EXIT_ANCHOR_GIT_FAILURE,
            Self::WriteFailed => EXIT_ANCHOR_WRITE_FAILED,
        }
    }

    /// Reason code of the refusal.
    pub fn name(self) -> &'static str {
        match self {
            Self::ServiceUnhealthy => "ServiceUnhealthy",
            Self::HeadIsStable => "HeadIsStable",
            Self::ParentMismatch => "FirstParentMismatch",
            Self::GitFailure => "GitFailure",
            Self::WriteFailed => "WriteFailed",
        }
    }
}

/// RFC 0269 §5: weak health probe, `HEAD`, `HEAD^`, then the atomic write. The weak health
/// definition needs no expected boot identity: `200`, valid JSON, 40-hex `commit`, 32-hex
/// `boot_id`.
pub async fn anchor<P, G, A, C>(
    config: &SupervisorConfig,
    prober: &P,
    git: &G,
    store: &A,
    clock: &C,
) -> Result<AnchorOutcome, ConfigError>
where
    P: Prober,
    G: GitCheckout,
    A: AnchorStore,
    C: Clock,
{
    preflight(config, git)?;
    let started = clock.now_millis();
    let report = prober
        .health(
            format!("http://{}/healthz", config.bind),
            Duration::from_millis(config.probe.request_timeout_millis),
        )
        .await;
    let observed = report.as_ref().ok().map(HealthReport::observed);
    let stable = match &report {
        Ok(HealthReport {
            http_status: 200,
            body: Some(body),
        }) if decision::is_commit_id(&body.commit) && decision::is_boot_id(&body.boot_id) => {
            Some(body.commit.clone())
        }
        _ => None,
    };
    let refusal = match stable {
        None => Some(AnchorRefusal::ServiceUnhealthy),
        Some(stable) => {
            let Ok(head) = git.head() else {
                return Ok(anchor_outcome(
                    Some(AnchorRefusal::GitFailure),
                    observed,
                    started,
                    clock,
                ));
            };
            let head = head.trim().to_owned();
            if head == stable {
                Some(AnchorRefusal::HeadIsStable)
            } else {
                match git.first_parent() {
                    Err(_) => Some(AnchorRefusal::GitFailure),
                    // Step 3: `C^ == S`.
                    Ok(parent) if parent.as_deref() == Some(stable.as_str()) => {
                        let record = StableAnchor {
                            commit: stable,
                            first_parent: head,
                            recorded_at_millis: clock.now_millis(),
                        };
                        store
                            .write(&record)
                            .err()
                            .map(|_| AnchorRefusal::WriteFailed)
                    }
                    Ok(_) => Some(AnchorRefusal::ParentMismatch),
                }
            }
        }
    };
    Ok(anchor_outcome(refusal, observed, started, clock))
}

fn anchor_outcome<C: Clock>(
    refusal: Option<AnchorRefusal>,
    observed: Option<ObservedIdentity>,
    started: u64,
    clock: &C,
) -> AnchorOutcome {
    AnchorOutcome {
        exit_code: refusal.map_or(EXIT_HEALTHY, AnchorRefusal::exit_code),
        diagnostics: decision::sanitize(Diagnostics {
            verdict: if refusal.is_some() {
                "AnchorRefused"
            } else {
                "AnchorWritten"
            }
            .to_owned(),
            rollback: RollbackTrace::None,
            reason: refusal.map_or("none", AnchorRefusal::name).to_owned(),
            probe: ProbeStats {
                requests: 1,
                duration_millis: clock.now_millis().saturating_sub(started),
            },
            expected: None,
            observed,
            child: ChildStats::default(),
            counters: Budget::default(),
            config_error_keys: Vec::new(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{SERVICE_BIND_ENV, check_child_bind, same_socket};
    use crate::contracts::ConfigError;
    use crate::domain::decision::SupervisorConfig;

    #[test]
    fn equivalent_socket_spellings_name_the_same_socket() {
        assert!(same_socket("[::1]:8080", "[0:0:0:0:0:0:0:1]:8080"));
        assert!(same_socket(" 127.0.0.1:8080 ", "127.0.0.1:8080"));
        assert!(!same_socket("[::1]:8080", "[::1]:8081"));
        assert!(!same_socket("127.0.0.1:8080", "0.0.0.0:8080"));
    }

    #[test]
    fn an_unparsable_forward_is_compared_as_written_and_never_passes_by_accident() {
        assert!(same_socket("not a socket", "not a socket"));
        assert!(!same_socket("not a socket", "127.0.0.1:8080"));
    }

    #[test]
    fn check_child_bind_accepts_the_expanded_ipv6_spelling() {
        let root = std::env::temp_dir();
        let checkout = root.join("octog-bind-check-checkout");
        let pairs = [
            (
                "managed_root".to_owned(),
                root.to_string_lossy().into_owned(),
            ),
            (
                "checkout".to_owned(),
                checkout.to_string_lossy().into_owned(),
            ),
            ("child_command".to_owned(), "/bin/true".to_owned()),
            ("bind".to_owned(), "[::1]:8080".to_owned()),
            ("child_env".to_owned(), SERVICE_BIND_ENV.to_owned()),
        ];
        let config = SupervisorConfig::from_pairs(&pairs).expect("config");
        let expanded = "[0:0:0:0:0:0:0:1]:8080".to_owned();
        let lookup = |name: &str| (name == SERVICE_BIND_ENV).then(|| expanded.clone());
        assert!(check_child_bind(&config, &lookup).is_ok());
        let other = "[::1]:8081".to_owned();
        let lookup = |name: &str| (name == SERVICE_BIND_ENV).then(|| other.clone());
        assert!(matches!(
            check_child_bind(&config, &lookup),
            Err(ConfigError::Invalid { key, .. }) if key == "bind"
        ));
    }
}
