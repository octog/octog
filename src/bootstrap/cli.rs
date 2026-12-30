// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Command-line handling for agent validation and run admission (RFC 0006).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use super::Config;
use super::composition_root::{
    RunFailure, RunOutcome, RunReport, ValidationReport, build_persistent_for_run, run_preflight,
    run_root, validate_agent_directory,
};

const USAGE: &str = "Usage: octog agents validate <dir> [--enable-workspace-plugin <path>]...\n       octog run <dir> <goal>\n       octog mcp serve --bridge-dir <dir>";
const EXIT_USAGE: u8 = 2;

struct Validate {
    root: PathBuf,
    plugins: Vec<PathBuf>,
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Validate> {
    if args.next()? != "agents" || args.next()? != "validate" {
        return None;
    }
    let mut root = None;
    let mut plugins = Vec::new();
    let is_path = |arg: &OsString| !arg.is_empty() && !arg.as_encoded_bytes().starts_with(b"-");
    while let Some(arg) = args.next() {
        if arg == "--enable-workspace-plugin" {
            plugins.push(PathBuf::from(args.next().filter(is_path)?));
        } else if root.is_none() && is_path(&arg) {
            root = Some(PathBuf::from(arg));
        } else {
            return None;
        }
    }
    Some(Validate {
        root: root?,
        plugins,
    })
}

/// Handle a non-empty argument list (excluding the executable name).
/// Bad syntax exits with 2, validation failures with 1, and valid declarations with 0.
pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == "mcp") {
        args.next();
        return serve_relay(args);
    }
    if args.peek().is_some_and(|arg| arg == "run") {
        args.next();
        let (Some(root), Some(goal), None) = (args.next(), args.next(), args.next()) else {
            eprintln!("{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        };
        if root.is_empty()
            || root.as_encoded_bytes().starts_with(b"-")
            || goal.to_str().is_none_or(|text| text.trim().is_empty())
        {
            eprintln!("{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
        // Never pass a user goal into an unverified session.
        let root = PathBuf::from(root);
        if let Some(report) = run_preflight(&root) {
            println!(
                "{}",
                serde_json::json!({
                    "brain_readiness": report.info.brain_readiness,
                    "configured_harnesses": report.info.configured_harnesses,
                    "declared_package_harnesses": report.info.declared_package_harnesses
                })
            );
            for bridge in &report.unavailable {
                eprintln!("Worker session unavailable ({bridge})");
            }
            match report.failure {
                Some(RunFailure::Brain(bridge, reason)) => eprintln!(
                    "Run refused: brain not ready ({bridge}, {})",
                    reason.as_str()
                ),
                Some(RunFailure::Transport(bridge)) => {
                    eprintln!("Run refused: bridge session unavailable ({bridge})")
                }
                Some(RunFailure::NoWorker) => eprintln!("Run refused: no selectable worker"),
                None => {
                    let goal = goal.to_str().unwrap_or_default().trim().to_string();
                    return run_admitted(&root, &goal, report);
                }
            }
        } else {
            eprintln!("Run refused: cannot initialize the agent directory");
        }
        return ExitCode::FAILURE;
    }
    let Some(options) = parse(args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    match validate_agent_directory(&options.root, options.plugins) {
        Ok(report) => print_report(report),
        Err(error) => {
            eprintln!("Validation failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `octog mcp serve --bridge-dir <dir>`: dispatch only (octog/octog#107 v1.2 §8). The stdio
/// ↔ loopback relay lives in the MCP adapter; nothing about MCP, authorization or tool
/// execution is decided here. The relay is spawned by an ACP bridge with `env_clear()`, so it
/// reads no configuration: the bridge dir is its only input.
fn serve_relay(mut args: std::iter::Peekable<impl Iterator<Item = OsString>>) -> ExitCode {
    let (Some(sub), Some(flag), Some(dir), None) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    if sub != "serve" || flag != "--bridge-dir" || dir.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("relay failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(super::composition_root::serve_brain_tool_relay(
        std::path::Path::new(&dir),
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("relay failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Drives one admitted run: compose the persistent runtime with the preflight snapshot,
/// bind the root Task and run the brain turn (RFC 0006 §2.8 T3).
///
/// Enforcement point: this path runs only after `run_preflight` returned no failure, so the
/// brain and at least one worker were probed; the admission snapshot is handed to the
/// composed `SubTaskOrchestrator` so a dispatch is refused if a bridge is no longer ready.
fn run_admitted(root: &std::path::Path, goal: &str, report: RunReport) -> ExitCode {
    let (Some(harnesses), Some(brain)) = (report.harnesses, report.brain) else {
        eprintln!("Run refused: governed brain turn unavailable");
        return ExitCode::FAILURE;
    };
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Run refused: configuration error: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    if config
        .agent_dir()
        .is_none_or(|agent_dir| !same_directory(agent_dir, root))
    {
        eprintln!("Run refused: agent_defaults.agent_dir must name the run directory");
        return ExitCode::from(EXIT_USAGE);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Run failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async move {
        let (composition, _publisher) = build_persistent_for_run(&config, harnesses, None).await?;
        let cancellation = tokio_util::sync::CancellationToken::new();
        run_root(&composition, brain, goal, cancellation).await
    });
    match result {
        Ok(RunOutcome::Completed { task_id, summary }) => {
            println!(
                "{}",
                serde_json::json!({ "task_id": task_id.as_str(), "status": "completed" })
            );
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Ok(RunOutcome::Failed { task_id, reason }) => {
            let task = task_id.map_or_else(|| "no task".to_string(), |id| id.as_str().to_string());
            eprintln!("Run failed ({task}): {reason}");
            ExitCode::FAILURE
        }
        Ok(RunOutcome::Blocked { task_id, reason }) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "task_id": task_id.as_str(),
                    "status": "needs-human-check",
                    "reason": reason
                })
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("Run failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn same_directory(a: &std::path::Path, b: &std::path::Path) -> bool {
    let canonical =
        |path: &std::path::Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canonical(a) == canonical(b)
}

fn print_report(report: ValidationReport) -> ExitCode {
    for manifest in report.quarantined {
        eprintln!("Warning: quarantined plugin at {}", manifest.display());
    }
    if !report.errors.is_empty() {
        for error in report.errors {
            eprintln!("Validation failed: {error}");
        }
        return ExitCode::FAILURE;
    }

    println!(
        "Agent: {} (spec version {}, executor {})",
        report.name, report.version, report.executor
    );
    println!("Peers: {}", report.peers);
    // No process is started. A successful lookup says nothing about authentication.
    println!("Harnesses (launcher lookup only):");
    for harness in report.harnesses {
        println!(
            "  {} -> {} ({})",
            harness.key,
            harness.harness_id,
            harness.status.as_str()
        );
    }
    for slug in &report.skills {
        println!("Skill: {slug}");
    }
    let yaml = 1 + report.peers;
    let skills = report.skills.len();
    let unit = |n| if n == 1 { "file" } else { "files" };
    println!(
        "Validation passed: {yaml} YAML {}, {skills} SKILL.md {}.",
        unit(yaml),
        unit(skills)
    );
    ExitCode::SUCCESS
}
