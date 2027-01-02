// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Cases on the `octog run` path of the real binary: admission of the brain against the
//! fake ACP executable, one completed turn, abnormal child exit, a hanging bridge, a binary
//! killed during a turn, restart after that crash, and the reclaim of the agent process tree.
//!
//! The admission inputs of the fake bridge are staged by [`crate::e2e::admission`]; two
//! cases show that the binary enforces that admission when an input is missing, so the
//! staged fixtures are what the gate checks, not a bypass of it. The brain session also
//! carries octog's brain tool mount (octog/octog#107 v1.2): the binary admits the brain only
//! once the bridge started the relay it serialized into `session/new` and the MCP handshake
//! with it reached `tools/list`, so the fake bridge performs that handshake like a real one.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::e2e::admission::{Admission, Scenarios};
use crate::e2e::cases::{assert_clean, assert_no_panic, check, truncate};
use crate::e2e::fixtures;
use crate::e2e::sandbox::{CaseRoot, Launched, free_port, pid_alive};
use crate::e2e::{Case, Context, E2eError};

/// The goal of every run; the fake brain answers `done` to it.
const GOAL: &str = "say done";
/// The handshake budget of the ACP driver; a bridge that never answers fails after it.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(10);
/// The deadline of the timeout case when no `--timeout` was given.
const TIMEOUT_CASE_DEFAULT: Duration = Duration::from_secs(3);
/// The fake bridge never answers a prompt in this scenario; it still exits on stdin EOF.
const HANG_PROMPT: &str = "hang-prompt";
/// The fake bridge exits before the handshake.
const EXIT_ON_START: &str = "exit-on-start";

/// Registers the `octog run` cases.
pub fn register(cases: &mut Vec<Case>) {
    cases.extend([
        Case {
            id: "run-turn-complete",
            matrix: "A-01",
            claim: "the binary admits the fake brain, completes one turn and exits 0",
            run: complete_turn_with_provider_controls,
        },
        Case {
            id: "run-turn-hold-pipes",
            matrix: "A-09",
            claim: "an agent that holds its pipes through a grandchild is reclaimed as a whole tree",
            run: |context| complete_turn(context, Scenarios::both(Scenarios::HOLD_PIPES)),
        },
        Case {
            id: "run-brain-exits-on-start",
            matrix: "A-04",
            claim: "a brain bridge that exits before the handshake refuses the run",
            run: |context| refused(context, Scenarios { claude: EXIT_ON_START.into(), codex: Scenarios::COMPLETE.into() }, "bridge session unavailable"),
        },
        Case {
            id: "run-worker-exits-on-start",
            matrix: "A-04",
            claim: "a worker bridge that exits before the handshake is reported unavailable and refuses the run",
            run: |context| refused(context, Scenarios { claude: Scenarios::COMPLETE.into(), codex: EXIT_ON_START.into() }, "no selectable worker"),
        },
        Case {
            id: "run-brain-hangs",
            matrix: "A-09",
            claim: "a bridge that never answers fails after the handshake budget",
            run: |context| refused(context, Scenarios::both(Scenarios::HANG), "bridge session unavailable"),
        },
        Case {
            id: "run-turn-killed",
            matrix: "A-04",
            claim: "a binary killed during a turn leaves no process and no home data",
            run: killed_during_turn,
        },
        Case {
            id: "run-restart-after-crash",
            matrix: "A-04",
            claim: "a run on the data directory of a crashed run completes",
            run: restart_after_crash,
        },
        Case {
            id: "run-turn-timeout",
            matrix: "A-09",
            claim: "the deadline of the runner ends a hanging turn without a residual process",
            run: timeout,
        },
        Case {
            id: "run-admission-binary-missing",
            matrix: "A-04",
            claim: "without the launcher on PATH the binary refuses the brain before any session",
            run: |context| admission_enforced(context, Missing::Launcher),
        },
        Case {
            id: "run-admission-record-missing",
            matrix: "A-04",
            claim: "without a readiness record the binary refuses the brain before any session",
            run: |context| admission_enforced(context, Missing::Record),
        },
    ]);
}

/// One staged run: the admission, the root, the agent directory, the settings file and the
/// environment variables the case adds for the binary.
///
/// The field order matters: `admission` is dropped before `root`, because its reclaim reads
/// the pid ledger below the root, and the root is a temporary directory that is removed on
/// drop. A later field must never be one the reclaim needs.
struct Staged {
    admission: Admission,
    root: CaseRoot,
    agents: std::path::PathBuf,
    settings: std::path::PathBuf,
    /// Variables applied after the admission variables, so a case can override any of them.
    extra: Vec<(String, String)>,
}

/// The result of one successful run, including the non-vacuity counts of its admission.
struct CompletedTurn {
    evidence: Vec<String>,
    launcher_attempts: usize,
    fake_acp_pids: Vec<u32>,
}

fn stage(context: &Context, scenarios: &Scenarios) -> Result<Staged, E2eError> {
    let root = CaseRoot::new("run")?;
    let agents = fixtures::agent_dir(&root)?;
    let settings = root.path().join("settings.yaml");
    fixtures::settings_for_run(&settings, &agents)?;
    let admission = Admission::stage(&root, &context.executables.fake_acp, scenarios)?;
    Ok(Staged {
        root,
        agents,
        settings,
        admission,
        extra: Vec::new(),
    })
}

/// One invalid child-provider binding the default case refuses before starting a process.
#[derive(Clone, Copy)]
enum ProviderBindingControl {
    KeyWithoutUrl,
    HostVariableUnset,
    SourceOutsideNamespace,
    HardenedUrlViolation,
}

impl ProviderBindingControl {
    /// Every negative control, in the order the default case runs them.
    const ALL: [Self; 4] = [
        Self::KeyWithoutUrl,
        Self::HostVariableUnset,
        Self::SourceOutsideNamespace,
        Self::HardenedUrlViolation,
    ];

    /// The control's evidence label.
    const fn label(self) -> &'static str {
        match self {
            Self::KeyWithoutUrl => "key without URL",
            Self::HostVariableUnset => "declared host variable unset",
            Self::SourceOutsideNamespace => "source name outside OCTOG_PROVIDER_*",
            Self::HardenedUrlViolation => "hardened URL violation",
        }
    }

    /// The settings fields this control declares below `agent_defaults`.
    const fn binding(self) -> (&'static str, &'static str) {
        match self {
            Self::KeyWithoutUrl => ("OCTOG_PROVIDER_CODEX_KEY", ""),
            Self::HostVariableUnset | Self::HardenedUrlViolation => {
                ("OCTOG_PROVIDER_CODEX_KEY", "OCTOG_PROVIDER_CODEX_URL")
            }
            Self::SourceOutsideNamespace => ("HOST_PROVIDER_CODEX_KEY", "OCTOG_PROVIDER_CODEX_URL"),
        }
    }

    /// The environment this control adds; values never reach evidence or the launcher ledger.
    fn extra_env(self) -> Vec<(String, String)> {
        match self {
            Self::HardenedUrlViolation => vec![
                (
                    "OCTOG_PROVIDER_CODEX_KEY".to_string(),
                    "synthetic-provider-key".to_string(),
                ),
                (
                    "OCTOG_PROVIDER_CODEX_URL".to_string(),
                    "https://provider.invalid/v1 path".to_string(),
                ),
            ],
            Self::KeyWithoutUrl | Self::HostVariableUnset | Self::SourceOutsideNamespace => {
                Vec::new()
            }
        }
    }

    /// The field and static validation category the binary must report.
    const fn expected(self) -> (&'static str, &'static str) {
        match self {
            Self::KeyWithoutUrl => (
                "worker_provider_codex_api_key_env",
                "must be declared together with its paired provider_env field",
            ),
            Self::HostVariableUnset => (
                "worker_provider_codex_api_key_env",
                "references a host variable that is unset, empty or carries a control character",
            ),
            Self::SourceOutsideNamespace => (
                "worker_provider_codex_api_key_env",
                "must name an OCTOG_PROVIDER_* host variable",
            ),
            Self::HardenedUrlViolation => (
                "worker_provider_codex_base_url_env",
                "must not carry control characters, quotes, backslashes or spaces",
            ),
        }
    }
}

/// Starts `octog run <agents> <goal>` for the staged case.
fn start_run(context: &Context, staged: &Staged) -> Result<Launched, E2eError> {
    let port = free_port()?;
    let mut env = staged.root.environment(Some(&staged.settings), &[]);
    for (name, value) in &staged.admission.env {
        env.insert(name.clone(), value.clone());
    }
    env.insert(
        "OCTOG_SERVICE_BIND".to_string(),
        format!("127.0.0.1:{port}"),
    );
    for (name, value) in &staged.extra {
        env.insert(name.clone(), value.clone());
    }
    Launched::start(
        &context.executables.octog,
        &["run", &staged.agents.display().to_string(), GOAL],
        &env,
        staged.root.path(),
    )
}

/// What the input of a refusal removes.
enum Missing {
    Launcher,
    Record,
}

/// The output of a refused run, bounded by `limit`: the run must end on its own.
fn refuse(
    context: &Context,
    staged: &Staged,
    limit: Duration,
) -> Result<crate::e2e::sandbox::Captured, E2eError> {
    let mut process = start_run(context, staged)?;
    if process.wait_timeout(limit).is_none() {
        return Err(E2eError::new(
            "timeout",
            "the refused run did not end within its budget",
            &format!("{}s", limit.as_secs()),
        ));
    }
    process.finish()
}

/// A-01 / A-09: the run completes one turn and the binary exits 0.
fn complete_turn(context: &Context, scenarios: Scenarios) -> Result<Vec<String>, E2eError> {
    complete_turn_run(context, scenarios).map(|completed| completed.evidence)
}

/// Runs the successful turn and retains the launcher and fake-process counts for the default
/// case's positive control.
fn complete_turn_run(context: &Context, scenarios: Scenarios) -> Result<CompletedTurn, E2eError> {
    let staged = stage(context, &scenarios)?;
    let started = Instant::now();
    let mut process = start_run(context, &staged)?;
    if process.wait_timeout(context.options.timeout).is_none() {
        return Err(E2eError::new(
            "timeout",
            "the run did not end within the deadline",
            &format!("{}s", context.options.timeout.as_secs()),
        ));
    }
    let captured = process.finish()?;
    assert_no_panic(&captured.stderr)?;
    check(
        captured.status.code() == Some(0),
        "the run did not exit with code 0",
        &format!(
            "{}; stderr: {}",
            captured.outcome(),
            truncate(&captured.stderr)
        ),
    )?;
    check(
        captured.stdout.contains(r#""status":"completed""#),
        "stdout did not report a completed root task",
        &truncate(&captured.stdout),
    )?;
    check(
        captured.stdout.lines().last() == Some("done"),
        "the brain's final output was not the fake bridge's answer",
        &truncate(&captured.stdout),
    )?;
    let wire = staged.admission.wire_log();
    for method in [
        "initialize",
        "session/new",
        "session/set_mode",
        "session/prompt",
    ] {
        check(
            wire.contains(&format!("\"method\":\"{method}\"")),
            &format!("the bridge never received `{method}`"),
            &truncate(&wire),
        )?;
    }
    // The turn ran, so the binary admitted the mount; the transcript proves the bridge did
    // its part of the contract instead of the binary waiving it.
    let relay = staged.admission.relay_log();
    check(
        relay.contains("notifications/initialized sent"),
        "the bridge did not send notifications/initialized to the brain tool mount",
        &truncate(&relay),
    )?;
    check(
        relay.contains("tools/list answered [sys_"),
        "the bridge did not complete the MCP handshake with the brain tool mount",
        &truncate(&relay),
    )?;
    let profiles = count_entries(&staged.root.tmp)?;
    check(
        profiles == 0,
        "an isolated agent profile was left behind",
        &format!("{profiles} entries below the temporary directory"),
    )?;
    let mut evidence = vec![
        format!(
            "exit 0 in {:.1}s; stdout: {}",
            started.elapsed().as_secs_f64(),
            truncate(&captured.stdout)
        ),
        format!(
            "bridge requests observed: initialize, session/new, session/set_mode, session/prompt ({} lines)",
            wire.lines().count()
        ),
        "no isolated agent profile below the temporary directory".to_string(),
        format!(
            "brain tool mount: the bridge started the relay octog serialized and the MCP handshake reached tools/list ({})",
            truncate(&relay)
        ),
    ];
    if scenarios.claude == Scenarios::HOLD_PIPES {
        evidence.push(format!(
            "{} fake-bridge process(es) recorded, including the pipe-holding grandchild",
            staged.admission.pids().len()
        ));
    }
    let launcher_attempts = staged.admission.launcher_attempt_count()?;
    let fake_acp_pids = staged.admission.pids();
    evidence.extend(assert_clean(&staged.root, &fake_acp_pids)?);
    Ok(CompletedTurn {
        evidence,
        launcher_attempts,
        fake_acp_pids,
    })
}

/// A-01: four fresh-root provider-binding refusals followed by the existing successful run.
///
/// The negative controls belong only to `run-turn-complete`: `run-turn-hold-pipes` keeps using
/// [`complete_turn`] and therefore keeps its existing scope.
fn complete_turn_with_provider_controls(context: &Context) -> Result<Vec<String>, E2eError> {
    let mut evidence = Vec::new();
    for control in ProviderBindingControl::ALL {
        evidence.extend(invalid_provider_binding(context, control)?);
    }
    let positive = complete_turn_run(context, Scenarios::both(Scenarios::COMPLETE))?;
    check(
        positive.launcher_attempts > 0,
        "the successful run recorded no launcher attempt",
        "the positive control never reached preflight",
    )?;
    check(
        !positive.fake_acp_pids.is_empty(),
        "the successful run recorded no fake ACP pid",
        "the positive control never started the fake bridge",
    )?;
    evidence.push(format!(
        "positive control: {} launcher attempt(s) and {} fake ACP pid(s) recorded",
        positive.launcher_attempts,
        positive.fake_acp_pids.len()
    ));
    evidence.extend(positive.evidence);
    Ok(evidence)
}

/// Runs one invalid child-provider binding in a fresh root and proves it starts no process.
fn invalid_provider_binding(
    context: &Context,
    control: ProviderBindingControl,
) -> Result<Vec<String>, E2eError> {
    let mut staged = stage(context, &Scenarios::both(Scenarios::COMPLETE))?;
    let (key, url) = control.binding();
    let mut settings = format!(
        "agent_defaults:\n  agent_dir: '{}'\n  worker_provider_codex_api_key_env: {key}\n",
        staged.agents.display().to_string().replace('\'', "''")
    );
    if !url.is_empty() {
        settings.push_str(&format!("  worker_provider_codex_base_url_env: {url}\n"));
    }
    fixtures::write(&staged.settings, &settings)?;
    staged.extra = control.extra_env();

    let captured = refuse(context, &staged, context.options.timeout)?;
    check(
        !captured.stderr.contains("panicked at"),
        "the binary panicked",
        "the invalid provider binding produced a panic marker",
    )?;
    let launcher_attempts = staged.admission.launcher_attempt_count()?;
    let fake_acp_pids = staged.admission.pids();
    let fake_acp_pid_count = fake_acp_pids.len();
    check(
        launcher_attempts == 0 && fake_acp_pids.is_empty(),
        "the invalid provider binding started a launcher or fake ACP process",
        &format!(
            "{launcher_attempts} launcher attempt(s), {fake_acp_pid_count} fake ACP pid(s) recorded"
        ),
    )?;
    let (field, reason) = control.expected();
    let expected = format!(
        "Run refused: configuration error: invalid agent defaults configuration: {field}: {reason}"
    );
    check(
        captured.status.code() == Some(2),
        "the invalid provider binding did not exit with code 2",
        &format!(
            "{}; stderr: {} byte(s)",
            captured.outcome(),
            captured.stderr.len()
        ),
    )?;
    check(
        captured.stdout.is_empty(),
        "the invalid provider binding wrote stdout",
        &format!("{} byte(s)", captured.stdout.len()),
    )?;
    check(
        captured.stderr.trim() == expected,
        "stderr did not carry only the expected sanitized field and category",
        &format!("stderr: {} byte(s)", captured.stderr.len()),
    )?;
    let wire = staged.admission.wire_log();
    let relay = staged.admission.relay_log();
    check(
        wire.is_empty() && relay.is_empty(),
        "the invalid provider binding reached the fake bridge or its relay",
        &format!(
            "wire: {} byte(s); relay: {} byte(s)",
            wire.len(),
            relay.len()
        ),
    )?;
    let profiles = count_entries(&staged.root.tmp)?;
    check(
        profiles == 0,
        "the invalid provider binding left an isolated agent profile",
        &format!("{profiles} entries below the temporary directory"),
    )?;
    check(
        !staged.root.data.join("octog.db").exists(),
        "the invalid provider binding created the ledger database",
        "octog.db exists below the data directory",
    )?;
    Ok(vec![format!(
        "{}: exit 2; stdout empty; stderr: {expected}; launcher attempts {launcher_attempts}; fake ACP pids {fake_acp_pid_count}; wire and relay logs absent or empty; no isolated profile or ledger database",
        control.label()
    )])
}

/// A-04 / A-09: a run the binary refuses before any turn.
fn refused(
    context: &Context,
    scenarios: Scenarios,
    expected: &str,
) -> Result<Vec<String>, E2eError> {
    let staged = stage(context, &scenarios)?;
    let started = Instant::now();
    let captured = refuse(context, &staged, context.options.timeout)?;
    assert_no_panic(&captured.stderr)?;
    check(
        captured.status.code() == Some(1),
        "the refused run did not exit with code 1",
        &format!(
            "{}; stderr: {}",
            captured.outcome(),
            truncate(&captured.stderr)
        ),
    )?;
    check(
        captured.stderr.contains(expected),
        "stderr did not name the refusal",
        &format!(
            "expected `{expected}`; stderr: {}",
            truncate(&captured.stderr)
        ),
    )?;
    check(
        !captured.stdout.contains("completed"),
        "a refused run still reported a completed task",
        &truncate(&captured.stdout),
    )?;
    if scenarios.claude == Scenarios::HANG {
        check(
            started.elapsed() >= HANDSHAKE_BUDGET,
            "the hanging bridge failed before the handshake budget",
            &format!("{:.1}s", started.elapsed().as_secs_f64()),
        )?;
    }
    let mut evidence = vec![
        format!(
            "exit 1 in {:.1}s; stderr: {}",
            started.elapsed().as_secs_f64(),
            truncate(&captured.stderr)
        ),
        format!("stdout: {}", truncate(&captured.stdout)),
    ];
    evidence.extend(assert_clean(&staged.root, &staged.admission.pids())?);
    Ok(evidence)
}

/// A-04 / A-09: the binary is killed while the brain turn is running.
fn killed_during_turn(context: &Context) -> Result<Vec<String>, E2eError> {
    let staged = stage(context, &Scenarios::both(HANG_PROMPT))?;
    let process = start_run(context, &staged)?;
    killed_mid_turn(context, staged, process)
}

/// Kills `process` once the bridge received the prompt, then asserts the invariants.
fn killed_mid_turn(
    context: &Context,
    staged: Staged,
    mut process: Launched,
) -> Result<Vec<String>, E2eError> {
    wait_for_prompt(context, &staged, &mut process)?;
    let pid = process.pid;
    process.signal("KILL")?;
    let captured = process.finish()?;
    check(
        captured.signal() == Some(9),
        "the killed binary did not end by SIGKILL",
        &captured.outcome(),
    )?;
    check(
        !pid_alive(pid),
        "the killed binary is still alive",
        &format!("pid {pid}"),
    )?;
    check(
        !captured.stdout.contains("completed"),
        "the killed run reported a completed task",
        &truncate(&captured.stdout),
    )?;
    let mut evidence = vec![
        format!(
            "killed after the bridge received session/prompt: {}",
            captured.outcome()
        ),
        format!(
            "{} fake-bridge pid(s) recorded",
            staged.admission.pids().len()
        ),
        "the bridge processes ended with the binary (stdin EOF)".to_string(),
    ];
    evidence.extend(assert_clean(&staged.root, &staged.admission.pids())?);
    Ok(evidence)
}

/// A-04: a run on the data directory of a crashed run.
fn restart_after_crash(context: &Context) -> Result<Vec<String>, E2eError> {
    let crashed = stage(context, &Scenarios::both(HANG_PROMPT))?;
    let process = start_run(context, &crashed)?;
    let mut process = process;
    wait_for_prompt(context, &crashed, &mut process)?;
    process.signal("KILL")?;
    let captured = process.finish()?;
    check(
        captured.signal() == Some(9),
        "the crashed run did not end by SIGKILL",
        &captured.outcome(),
    )?;
    for pid in &crate::e2e::sandbox::residual_pids(&crashed.admission.pids()) {
        crate::e2e::sandbox::kill_pid(*pid);
    }
    let database = crashed.root.data.join("octog.db");
    check(
        database.is_file(),
        "the crashed run left no database",
        "octog.db is missing",
    )?;
    // The same data directory, the same agent directory: the second run must complete.
    let restarted = Staged {
        admission: Admission::stage(
            &crashed.root,
            &context.executables.fake_acp,
            &Scenarios::both(Scenarios::COMPLETE),
        )?,
        ..crashed
    };
    let mut process = start_run(context, &restarted)?;
    if process.wait_timeout(context.options.timeout).is_none() {
        return Err(E2eError::new(
            "timeout",
            "the restarted run did not end within the deadline",
            &format!("{}s", context.options.timeout.as_secs()),
        ));
    }
    let captured = process.finish()?;
    check(
        captured.status.success() && captured.stdout.contains(r#""status":"completed""#),
        "the run after the crash did not complete",
        &format!(
            "{}; stdout: {} stderr: {}",
            captured.outcome(),
            truncate(&captured.stdout),
            truncate(&captured.stderr)
        ),
    )?;
    let mut evidence = vec![
        format!("crashed run: {}; database kept", "signal 9"),
        format!(
            "restarted run: exit 0; stdout: {}",
            truncate(&captured.stdout)
        ),
    ];
    evidence.extend(assert_clean(&restarted.root, &restarted.admission.pids())?);
    Ok(evidence)
}

/// A-09 / A-06: the runner deadline ends a hanging turn. The case uses the explicit
/// `--timeout` when one was given, so the option is observable, and three seconds otherwise.
fn timeout(context: &Context) -> Result<Vec<String>, E2eError> {
    let deadline = context
        .options
        .explicit_timeout
        .unwrap_or(TIMEOUT_CASE_DEFAULT);
    let staged = stage(context, &Scenarios::both(HANG_PROMPT))?;
    let started = Instant::now();
    let mut process = start_run(context, &staged)?;
    wait_for_prompt(context, &staged, &mut process)?;
    check(
        process.wait_timeout(deadline).is_none(),
        "the hanging turn ended before the deadline",
        "the binary exited although the bridge never answered the prompt",
    )?;
    process.signal("KILL")?;
    let captured = process.finish()?;
    check(
        started.elapsed() >= deadline,
        "the deadline did not bound the run",
        &format!(
            "{:.1}s elapsed for a {deadline:?}",
            started.elapsed().as_secs_f64()
        ),
    )?;
    let mut evidence = vec![
        format!(
            "deadline {:?}; the binary was killed after {:.1}s: {}",
            deadline,
            started.elapsed().as_secs_f64(),
            captured.outcome()
        ),
        format!(
            "{} fake-bridge pid(s) recorded",
            staged.admission.pids().len()
        ),
    ];
    evidence.extend(assert_clean(&staged.root, &staged.admission.pids())?);
    Ok(evidence)
}

/// A-04: the binary enforces its brain admission when one input is missing.
fn admission_enforced(context: &Context, missing: Missing) -> Result<Vec<String>, E2eError> {
    let mut staged = stage(context, &Scenarios::both(Scenarios::COMPLETE))?;
    let expected = match missing {
        Missing::Launcher => {
            // `PATH` holds the case's `bin` directory and nothing else, so the launcher is
            // missing wherever the host installed npm: a host `npx` below `/usr/bin` or `/bin`
            // would otherwise resolve and turn the refusal into a different one. The remaining
            // shim needs no `PATH`: its interpreter is the absolute `/bin/sh`.
            std::fs::remove_file(staged.root.path().join("bin/npx"))
                .map_err(|error| E2eError::new("fixture", "launcher", &error.to_string()))?;
            staged.extra = vec![(
                "PATH".to_string(),
                staged.root.path().join("bin").display().to_string(),
            )];
            "binary-missing"
        }
        Missing::Record => {
            let record = staged.root.data.join("readiness");
            std::fs::remove_dir_all(&record).map_err(|error| {
                E2eError::new("fixture", "readiness record", &error.to_string())
            })?;
            "attestation-failed"
        }
    };
    let captured = refuse(context, &staged, context.options.timeout)?;
    assert_no_panic(&captured.stderr)?;
    check(
        captured.status.code() == Some(1),
        "the refused run did not exit with code 1",
        &format!("{}; stderr: {}", captured.outcome(), captured.stderr.trim()),
    )?;
    check(
        captured
            .stderr
            .contains("Run refused: brain not ready (acp:claude-code")
            && captured.stderr.contains(expected),
        "stderr did not name the admission refusal",
        &truncate(&captured.stderr),
    )?;
    let wire = staged.admission.wire_log();
    check(
        wire.is_empty(),
        "the binary talked to the bridge although the admission failed",
        &truncate(&wire),
    )?;
    let mut evidence = vec![
        format!("exit 1; stderr: {}", truncate(&captured.stderr)),
        format!(
            "the fake bridge received {} request(s)",
            wire.lines().count()
        ),
    ];
    if matches!(missing, Missing::Launcher) {
        evidence.push(format!(
            "PATH held the case's bin directory only, with the launcher shim removed: {}",
            truncate(&staged.root.path().join("bin").display().to_string())
        ));
    }
    evidence.extend(assert_clean(&staged.root, &staged.admission.pids())?);
    Ok(evidence)
}

/// Waits until the fake bridge received `session/prompt`, or the binary ends first.
fn wait_for_prompt(
    context: &Context,
    staged: &Staged,
    process: &mut Launched,
) -> Result<(), E2eError> {
    let started = Instant::now();
    loop {
        if process.try_exit().is_some() {
            let (_, stderr) = process.captured();
            return Err(E2eError::new(
                "turn",
                "the binary ended before the brain turn started",
                &truncate(&stderr),
            ));
        }
        if staged
            .admission
            .wire_log()
            .contains("\"method\":\"session/prompt\"")
        {
            return Ok(());
        }
        if started.elapsed() >= context.options.timeout.min(HANDSHAKE_BUDGET * 2) {
            return Err(E2eError::new(
                "turn",
                "the brain turn did not start within the budget",
                &truncate(&staged.admission.wire_log()),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Number of entries below `dir`.
fn count_entries(dir: &Path) -> Result<usize, E2eError> {
    std::fs::read_dir(dir)
        .map(|entries| entries.count())
        .map_err(|error| E2eError::new("tmp", "temporary directory", &error.to_string()))
}
