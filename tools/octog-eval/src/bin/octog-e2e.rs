// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Real-binary end-to-end target of the evaluation tool (Issue #66).
//!
//! Usage:
//!
//! ```text
//! octog-e2e run [--workspace <dir>] [--case <id>] [--timeout <secs>]
//! octog-e2e isolation-check [--workspace <dir>]
//! octog-e2e identity-rebuild [--workspace <dir>]
//! octog-e2e red --mutant <reclaim-tree|lease-drop> [--workspace <dir>] [--timeout <secs>]
//! ```
//!
//! Exit codes: `0` every selected case passed; `1` a case failed, a fixture could not be
//! staged or the build failed; `2` argument error. The target never enters the offline
//! `cargo test --locked --workspace` gate; it is its own command.
//!
//! `identity-rebuild` is not an acceptance-matrix case: it builds the binary three times into
//! a target directory of its own, twice with different values of `OCTOG_COMMIT` (the second
//! binary must report the second commit) and once unchanged (the build must stay fresh)
//! (RFC 0269 §1), which pins the toolchain's dep-info tracking after the root `build.rs` was
//! removed.
//!
//! The ACP backend is an independently built fake executable. The run path stages the
//! admission inputs of that fake bridge inside each temporary root (see
//! `src/e2e/admission.rs`); the fake starts the brain tool relay octog mounts on
//! `session/new` and speaks MCP with that relay only, and no real bridge, model provider or
//! external MCP server is involved. Every
//! subcommand prints this substitution statement at the head of its summary, and `run`
//! repeats it in the evidence of every case.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use octog_eval::e2e::{
    self, Status, build::discover_workspace, identity_rebuild, isolation_check, red,
};

const USAGE: &str = "usage: \
octog-e2e run [--workspace <dir>] [--case <id>] [--timeout <secs>]\n\
       octog-e2e isolation-check [--workspace <dir>]\n\
       octog-e2e identity-rebuild [--workspace <dir>]\n\
       octog-e2e red --mutant <reclaim-tree|lease-drop> [--workspace <dir>] [--timeout <secs>]\n";

/// The default deadline of one run of the binary.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let Some((command, rest)) = args.split_first() else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };
    match command.as_str() {
        "-h" | "--help" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        "run" => run(rest),
        "isolation-check" => isolation(rest),
        "identity-rebuild" => identity_rebuild(rest),
        "red" => red_baseline(rest),
        other => {
            eprintln!("unknown command `{other}`\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Prints the substitution statement at the head of a summary: the report must state by
/// itself what stands in for a real harness.
fn print_substitution_statement() {
    for line in e2e::substitution_statement() {
        println!("{line}");
    }
}

/// Options shared by the subcommands.
struct Shared {
    workspace: PathBuf,
    timeout: Duration,
    explicit_timeout: Option<Duration>,
    case: Option<String>,
    mutant: Option<String>,
}

fn parse(args: &[String]) -> Result<Shared, ExitCode> {
    let mut shared = Shared {
        workspace: discover_workspace(
            &std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        ),
        timeout: DEFAULT_TIMEOUT,
        explicit_timeout: None,
        case: None,
        mutant: None,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let value = |iter: &mut std::slice::Iter<'_, String>| -> Result<String, ExitCode> {
            iter.next().cloned().ok_or_else(|| {
                eprintln!("{arg} requires a value\n{USAGE}");
                ExitCode::from(2)
            })
        };
        match arg.as_str() {
            "--workspace" => shared.workspace = PathBuf::from(value(&mut iter)?),
            "--case" => shared.case = Some(value(&mut iter)?),
            "--timeout" => {
                let raw = value(&mut iter)?;
                let Ok(secs) = raw.parse::<u64>() else {
                    eprintln!("--timeout must be a whole number of seconds, got `{raw}`\n{USAGE}");
                    return Err(ExitCode::from(2));
                };
                if secs == 0 {
                    eprintln!("--timeout must be greater than zero\n{USAGE}");
                    return Err(ExitCode::from(2));
                }
                shared.timeout = Duration::from_secs(secs);
                shared.explicit_timeout = Some(Duration::from_secs(secs));
            }
            "--mutant" => shared.mutant = Some(value(&mut iter)?),
            other => {
                eprintln!("unknown option `{other}`\n{USAGE}");
                return Err(ExitCode::from(2));
            }
        }
    }
    Ok(shared)
}

fn run(args: &[String]) -> ExitCode {
    let Ok(shared) = parse(args) else {
        return ExitCode::from(2);
    };
    let options = e2e::Options {
        workspace: shared.workspace.clone(),
        case: shared.case.clone(),
        timeout: shared.timeout,
        explicit_timeout: shared.explicit_timeout,
        target_dir: None,
    };
    if let Some(case) = &options.case
        && !e2e::cases().iter().any(|known| known.id == case)
    {
        eprintln!("unknown case `{case}`; known cases:");
        for known in e2e::cases() {
            eprintln!("  {}", known.id);
        }
        return ExitCode::from(2);
    }
    println!(
        "octog-e2e: building octog and octog-e2e-fake-acp from {}",
        options.workspace.display()
    );
    let results = e2e::run(options);
    let known = e2e::cases();
    let total = results.len();
    let failed = results
        .iter()
        .filter(|result| result.status == Status::Fail)
        .count();
    println!();
    print_substitution_statement();
    println!();
    for (index, result) in results.iter().enumerate() {
        println!(
            "[{}/{total}] {} ({}) {}",
            index + 1,
            result.id,
            result.matrix,
            result.status.as_str()
        );
        if let Some(claim) = known.iter().find(|case| case.id == result.id) {
            println!("    claim: {claim}", claim = claim.claim);
        }
        for line in &result.evidence {
            println!("    {line}");
        }
        if let Some(error) = &result.error {
            println!("    error: {error}");
        }
    }
    println!();
    println!(
        "summary: {total} case(s), {} PASS, {failed} FAIL",
        total - failed
    );
    for row in ["A-01", "A-02", "A-03", "A-04", "A-09", "A-11"] {
        let covered: Vec<&str> = results
            .iter()
            .filter(|result| result.matrix == row)
            .map(|result| result.id.as_str())
            .collect();
        if covered.is_empty() {
            continue;
        }
        let status = if results
            .iter()
            .any(|result| result.matrix == row && result.status == Status::Fail)
        {
            "FAIL"
        } else {
            "PASS"
        };
        println!("matrix {row}: {status} ({})", covered.join(", "));
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn isolation(args: &[String]) -> ExitCode {
    let Ok(shared) = parse(args) else {
        return ExitCode::from(2);
    };
    println!(
        "octog-e2e isolation-check: scanning a copy of the target below tests/ in {}",
        shared.workspace.display()
    );
    match isolation_check::run(
        &shared.workspace,
        &isolation_check::crate_dir(&shared.workspace),
    ) {
        Ok(report) => {
            print_substitution_statement();
            for line in &report.evidence {
                println!("    {line}");
            }
            if report.passed {
                println!("isolation-check: PASS");
                ExitCode::SUCCESS
            } else {
                println!("isolation-check: FAIL");
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            println!("isolation-check: FAIL ({error})");
            ExitCode::FAILURE
        }
    }
}

fn identity_rebuild(args: &[String]) -> ExitCode {
    let Ok(shared) = parse(args) else {
        return ExitCode::from(2);
    };
    if shared.case.is_some() || shared.mutant.is_some() || shared.explicit_timeout.is_some() {
        eprintln!("identity-rebuild takes no --case, --mutant or --timeout\n{USAGE}");
        return ExitCode::from(2);
    }
    println!(
        "octog-e2e identity-rebuild: building octog three times (two OCTOG_COMMIT values, then one unchanged) from {}",
        shared.workspace.display()
    );
    let target = match tempfile::TempDir::new() {
        Ok(dir) => dir,
        Err(error) => {
            println!("identity-rebuild: FAIL (no temporary target directory: {error})");
            return ExitCode::FAILURE;
        }
    };
    let report = identity_rebuild::run(&shared.workspace, target.path());
    print_substitution_statement();
    for line in &report.evidence {
        println!("    {line}");
    }
    if report.passed {
        println!("identity-rebuild: PASS");
        ExitCode::SUCCESS
    } else {
        println!("identity-rebuild: FAIL");
        ExitCode::FAILURE
    }
}

fn red_baseline(args: &[String]) -> ExitCode {
    let Ok(shared) = parse(args) else {
        return ExitCode::from(2);
    };
    let Some(id) = shared.mutant.as_deref() else {
        eprintln!("red requires --mutant <reclaim-tree|lease-drop>\n{USAGE}");
        return ExitCode::from(2);
    };
    let Some(mutant) = red::Mutant::from_id(id) else {
        eprintln!("unknown mutant `{id}`; known: reclaim-tree, lease-drop\n{USAGE}");
        return ExitCode::from(2);
    };
    let options = e2e::Options {
        workspace: shared.workspace,
        case: None,
        timeout: shared.timeout,
        explicit_timeout: shared.explicit_timeout,
        target_dir: None,
    };
    println!("octog-e2e red: mutant {id}");
    match red::run(&options, mutant) {
        Ok(report) => {
            print_substitution_statement();
            for line in &report.evidence {
                println!("    {line}");
            }
            if report.passed {
                println!("red {id}: PASS (the mutation was detected, the restore passed)");
                ExitCode::SUCCESS
            } else {
                println!(
                    "red {id}: FAIL (the mutation was not detected as a behavioural failure, or the restore did not pass)"
                );
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            println!("red {id}: FAIL ({error})");
            ExitCode::FAILURE
        }
    }
}
