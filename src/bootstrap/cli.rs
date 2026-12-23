// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Command-line handling for read-only agent validation (RFC 0006, P23-B B-01).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use super::composition_root::{ValidationReport, validate_agent_directory};

const USAGE: &str = "Usage: octog agents validate <dir> [--enable-workspace-plugin <path>]...";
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
        if let Some(id) = harness.harness_id {
            println!("  {} -> {} ({})", harness.key, id, harness.status.as_str());
        } else {
            println!("  {} (no-upstream-bridge)", harness.key);
        }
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
