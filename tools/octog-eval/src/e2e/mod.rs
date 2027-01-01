// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The real-binary end-to-end target (Issue #66).
//!
//! The target starts the real built `octog` binary against an isolated temporary root, drives
//! its own entry points (the no-argument service and `octog run`), and asserts the lifecycle
//! stages of the acceptance matrix A-01..A-12 on observable output: exit status, process
//! output, the loopback health boundary, the files below the root and the processes left
//! behind. The ACP backend is an independently built fake executable; no real bridge, model
//! provider or MCP server is involved.
//!
//! The target is a separate binary (`octog-e2e`), never a `cargo test` target, so the offline
//! `cargo test --locked --workspace` gate is unchanged: that gate only compiles it.

pub mod admission;
pub mod build;
pub mod cases;
pub mod fixtures;
pub mod identity_rebuild;
pub mod isolation_check;
pub mod red;
pub mod sandbox;

use std::path::PathBuf;
use std::time::Duration;

/// The substitution statement of the target: what stands in for a real harness.
///
/// The contract requires the substitution to be stated in the report itself, so every
/// subcommand prints these lines at the head of its summary and every case evidence repeats
/// them. A reader must not be able to see a `PASS` without seeing what was substituted.
pub const SUBSTITUTION_STATEMENT: [&str; 4] = [
    "the binary under test is the real octog built from this workspace",
    "the ACP backend is the independently built fake executable octog-e2e-fake-acp, which starts the brain tool relay octog mounts on session/new and speaks MCP with that relay only; no real bridge, model provider or external MCP server is involved",
    "the admission evidence of the run path (npm cache packages, readiness record, API keys) is staged by the runner as fixtures",
    "a passing result therefore proves the lifecycle against the fake executable, not the behaviour of a real harness",
];

/// The substitution statement as evidence lines.
pub fn substitution_statement() -> Vec<String> {
    SUBSTITUTION_STATEMENT
        .iter()
        .map(|line| format!("substitution statement: {line}"))
        .collect()
}

/// A failure of the target itself (fixture, build, launch), as opposed to a failing assertion.
#[derive(Debug, Clone)]
pub struct E2eError {
    /// Stage that failed.
    pub code: String,
    /// What went wrong.
    pub message: String,
    /// Diagnostic detail; never contains a credential.
    pub detail: String,
}

impl E2eError {
    /// Creates an error.
    pub fn new(code: &str, message: &str, detail: &str) -> Self {
        Self {
            code: code.to_string(),
            message: message.to_string(),
            detail: detail.to_string(),
        }
    }
}

impl std::fmt::Display for E2eError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} ({})", self.code, self.message, self.detail)
    }
}

impl std::error::Error for E2eError {}

/// Options of one invocation.
#[derive(Debug, Clone)]
pub struct Options {
    /// Workspace whose `Cargo.toml` declares the build; the binaries are built from here.
    pub workspace: PathBuf,
    /// Run only the case with this id, or every case when `None`.
    pub case: Option<String>,
    /// Upper bound for one run of the binary; a binary still running then is killed and its
    /// case fails with a timeout. Defaults to two minutes.
    pub timeout: Duration,
    /// The deadline given explicitly through `--timeout`, or `None` for the default. The
    /// timeout case uses it, so the option reaches the behaviour it controls.
    pub explicit_timeout: Option<Duration>,
    /// A build directory of its own for a disposable copy, or `None` to inherit the
    /// invoking session's `CARGO_TARGET_DIR`.
    pub target_dir: Option<std::path::PathBuf>,
}

/// The result of one case.
#[derive(Debug, Clone)]
pub struct CaseResult {
    /// Case id.
    pub id: String,
    /// Matrix row the case covers (A-01..A-12).
    pub matrix: &'static str,
    /// What the case proves.
    pub claim: &'static str,
    /// `PASS` or `FAIL`.
    pub status: Status,
    /// Evidence lines: observed exit statuses, output, file and process checks.
    pub evidence: Vec<String>,
    /// The error of a `FAIL`.
    pub error: Option<E2eError>,
}

/// Verification result vocabulary of the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Every assertion held.
    Pass,
    /// An assertion or a fixture failed.
    Fail,
}

impl Status {
    /// The contract's spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
        }
    }
}

/// What one case may use.
pub struct Context {
    /// The built executables.
    pub executables: build::Executables,
    /// The invocation options.
    pub options: Options,
}

/// One case of the matrix.
pub struct Case {
    /// Case id, as `--case <id>` names it.
    pub id: &'static str,
    /// Matrix row.
    pub matrix: &'static str,
    /// What the case proves.
    pub claim: &'static str,
    /// The case body; the returned lines are the evidence.
    pub run: fn(&Context) -> Result<Vec<String>, E2eError>,
}

/// Every case, in run order.
pub fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    cases::service::register(&mut cases);
    cases::run_path::register(&mut cases);
    cases::child_provider::register(&mut cases);
    cases
}

/// Runs the selected cases and returns their results.
pub fn run(options: Options) -> Vec<CaseResult> {
    let executables = match build::Executables::build(&options.workspace) {
        Ok(executables) => executables,
        Err(error) => {
            return vec![CaseResult {
                id: "build".to_string(),
                matrix: "A-08",
                claim: "the real binary and the fake ACP executable build from the workspace",
                status: Status::Fail,
                evidence: substitution_statement(),
                error: Some(error),
            }];
        }
    };
    let context = Context {
        executables,
        options,
    };
    cases()
        .into_iter()
        .filter(|case| {
            context
                .options
                .case
                .as_deref()
                .is_none_or(|selected| selected == case.id)
        })
        .map(|case| run_case(&context, case))
        .collect()
}

/// Runs one case inside its own temporary root and records its result.
fn run_case(context: &Context, case: Case) -> CaseResult {
    let started = std::time::Instant::now();
    match (case.run)(context) {
        Ok(body) => {
            let mut evidence = substitution_statement();
            evidence.push(format!(
                "case {} completed in {:.1}s",
                case.id,
                started.elapsed().as_secs_f64()
            ));
            evidence.extend(body);
            CaseResult {
                id: case.id.to_string(),
                matrix: case.matrix,
                claim: case.claim,
                status: Status::Pass,
                evidence,
                error: None,
            }
        }
        Err(error) => CaseResult {
            id: case.id.to_string(),
            matrix: case.matrix,
            claim: case.claim,
            status: Status::Fail,
            evidence: substitution_statement(),
            error: Some(error),
        },
    }
}
