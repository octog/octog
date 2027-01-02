// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Command-line handling for agent validation and run admission (RFC 0006).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use super::composition_root::{
    RunFailure, RunOutcome, RunRepo, RunReport, ValidationReport,
    build_persistent_for_run_with_repo, run_preflight, run_root, validate_agent_directory,
    validate_run_repo,
};
use super::{Config, ConfigError};

const USAGE: &str = "Usage: octog agents validate <dir> [--enable-workspace-plugin <path>]...\n       octog run <dir> <goal> [--repo <path>] [--release-vendor-review run:<vendor>:<snapshot_id>:<verdict_digest>]\n       octog mcp serve --bridge-dir <dir>";
const EXIT_USAGE: u8 = 2;

/// The optional trailing flags of `octog run`: `--repo <path>` (octog/octog#186) and
/// `--release-vendor-review <credential>`. Each may appear at most once, in either order,
/// after `<dir> <goal>`; anything else is a usage error.
#[derive(Debug, Default)]
struct RunFlags {
    repo: Option<PathBuf>,
    release: Option<crate::runtime::review::VendorRelease>,
}

fn parse_run_flags(mut args: impl Iterator<Item = OsString>) -> Result<RunFlags, String> {
    let mut flags = RunFlags::default();
    let mut repo_seen = false;
    let mut release_seen = false;
    while let Some(flag) = args.next() {
        let missing = match flag.to_str() {
            Some("--repo") => {
                if repo_seen {
                    return Err("--repo given twice".to_string());
                }
                repo_seen = true;
                let path = args
                    .next()
                    .filter(|value| {
                        !value.is_empty() && !value.as_encoded_bytes().starts_with(b"-")
                    })
                    .ok_or_else(|| "--repo requires a path".to_string())?;
                flags.repo = Some(PathBuf::from(path));
                continue;
            }
            Some("--release-vendor-review") => {
                if release_seen {
                    return Err("--release-vendor-review given twice".to_string());
                }
                release_seen = true;
                "missing credential"
            }
            _ => return Err("unknown trailing argument".to_string()),
        };
        let raw = args
            .next()
            .and_then(|value| value.into_string().ok())
            .ok_or_else(|| missing.to_string())?;
        flags.release = Some(crate::runtime::review::parse_vendor_release(&raw)?);
    }
    Ok(flags)
}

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
    run_with(args, Config::from_env, run_preflight, run_admitted)
}

/// Runs the command with the configuration loader and run preflight injected, so the ordering
/// contract is testable without starting a bridge process.
fn run_with<L, P, A>(
    args: impl Iterator<Item = OsString>,
    load_config: L,
    preflight: P,
    admit: A,
) -> ExitCode
where
    L: FnOnce() -> Result<Config, ConfigError>,
    P: FnOnce(&std::path::Path, &Config) -> Option<RunReport>,
    A: FnOnce(
        &std::path::Path,
        &str,
        RunReport,
        Config,
        Option<crate::runtime::review::VendorRelease>,
        Option<&RunRepo>,
    ) -> ExitCode,
{
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == "mcp") {
        args.next();
        return serve_relay(args);
    }
    if args.peek().is_some_and(|arg| arg == "run") {
        args.next();
        let (Some(root), Some(goal), Ok(flags)) = (args.next(), args.next(), parse_run_flags(args))
        else {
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
        // `--repo` is validated before configuration and preflight: an unusable repository is
        // refused before any bridge process starts and before any Task is bound (#186 T12-05).
        let repo = match flags.repo.as_deref().map(validate_run_repo) {
            Some(Ok(repo)) => Some(repo),
            Some(Err(reason)) => {
                eprintln!("Run refused: --repo: {reason}");
                return ExitCode::from(EXIT_USAGE);
            }
            None => None,
        };
        let release = flags.release;
        // Never pass a user goal into an unverified session.
        let root = PathBuf::from(root);
        // Configuration is loaded exactly once and before preflight: preflight starts the brain
        // and worker bridge probes, so a configuration error must be refused before any process.
        let config = match load_config() {
            Ok(config) => config,
            Err(error) => {
                eprintln!("Run refused: configuration error: {error}");
                return ExitCode::from(EXIT_USAGE);
            }
        };
        if let Some(report) = preflight(&root, &config) {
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
                    return admit(&root, &goal, report, config, release, repo.as_ref());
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
/// Configuration was loaded and validated before preflight; the run-root equality check stays
/// here so its existing post-preflight precedence is unchanged.
fn run_admitted(
    root: &std::path::Path,
    goal: &str,
    report: RunReport,
    config: Config,
    release: Option<crate::runtime::review::VendorRelease>,
    repo: Option<&RunRepo>,
) -> ExitCode {
    let (Some(harnesses), Some(brain)) = (report.harnesses, report.brain) else {
        eprintln!("Run refused: governed brain turn unavailable");
        return ExitCode::FAILURE;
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
        let (composition, _publisher) =
            build_persistent_for_run_with_repo(&config, harnesses, None, release, repo).await?;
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

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::*;
    use crate::contracts::ports::SessionOptions;
    use crate::runtime::orchestration::{BrainReadiness, Harnesses, SessionInfo};

    fn run_args() -> impl Iterator<Item = OsString> {
        ["run", "agents", "goal"].map(OsString::from).into_iter()
    }

    #[test]
    fn a_release_credential_may_appear_only_once() {
        let digest = "a".repeat(64);
        let credential = format!("run:openai:review-x:{digest}");
        let ok = ["--release-vendor-review", credential.as_str()]
            .into_iter()
            .map(OsString::from);
        assert!(parse_run_flags(ok).expect("parses").release.is_some());

        let trailing = [
            "--release-vendor-review",
            credential.as_str(),
            "--release-vendor-review",
            credential.as_str(),
        ]
        .into_iter()
        .map(OsString::from);
        assert_eq!(
            parse_run_flags(trailing).expect_err("a second flag is refused"),
            "--release-vendor-review given twice"
        );
    }

    #[test]
    fn repo_flag_is_parsed_after_the_goal_in_either_order() {
        // T12-05: `--repo <path>` is a trailing flag exactly like the release credential.
        let flags = parse_run_flags(["--repo", "/tmp/repo"].map(OsString::from).into_iter())
            .expect("parses");
        assert_eq!(
            flags.repo.as_deref(),
            Some(std::path::Path::new("/tmp/repo"))
        );
        assert!(flags.release.is_none());

        let digest = "a".repeat(64);
        let credential = format!("run:openai:review-x:{digest}");
        let both = [
            "--repo",
            "/tmp/repo",
            "--release-vendor-review",
            &credential,
        ]
        .map(OsString::from)
        .into_iter();
        let flags = parse_run_flags(both).expect("both flags parse in this order");
        assert!(flags.repo.is_some() && flags.release.is_some());

        // `--repo` before the goal is a usage error: `<dir> <goal>` are positional.
        let code = run_with(
            ["run", "--repo", "/tmp/repo", "goal"]
                .map(OsString::from)
                .into_iter(),
            || panic!("configuration must not load on a usage error"),
            |_, _| panic!("preflight must not run on a usage error"),
            |_, _, _, _, _, _| panic!("admission must not run on a usage error"),
        );
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
    }

    #[test]
    fn repo_flag_without_a_value_or_unknown_flags_are_usage_errors() {
        assert_eq!(
            parse_run_flags(["--repo"].map(OsString::from).into_iter()).expect_err("missing value"),
            "--repo requires a path"
        );
        assert_eq!(
            parse_run_flags(
                ["--repo", "--release-vendor-review"]
                    .map(OsString::from)
                    .into_iter()
            )
            .expect_err("a flag is not a path"),
            "--repo requires a path"
        );
        assert_eq!(
            parse_run_flags(["--unknown"].map(OsString::from).into_iter())
                .expect_err("unknown flag"),
            "unknown trailing argument"
        );
        assert_eq!(
            parse_run_flags(
                ["--repo", "a", "--repo", "b"]
                    .map(OsString::from)
                    .into_iter()
            )
            .expect_err("twice"),
            "--repo given twice"
        );
    }

    #[test]
    fn an_unusable_repo_is_refused_before_configuration_and_preflight() {
        let dir = tempfile::tempdir().expect("tempdir");
        let loads = Cell::new(0);
        let code = run_with(
            [
                "run",
                "agents",
                "goal",
                "--repo",
                dir.path().to_str().unwrap(),
            ]
            .map(OsString::from)
            .into_iter(),
            || {
                loads.set(loads.get() + 1);
                Ok(Config::new("unused"))
            },
            |_, _| panic!("preflight must not run for an unusable --repo"),
            |_, _, _, _, _, _| panic!("admission must not run"),
        );
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert_eq!(
            loads.get(),
            0,
            "configuration loads after --repo validation"
        );
    }

    #[test]
    fn configuration_errors_are_refused_before_preflight() {
        let errors = [
            ConfigError::InvalidAgentDefaults {
                field: "worker_provider_codex_api_key_env",
                reason: "must be declared together with its paired provider_env field",
            },
            ConfigError::InvalidAgentDefaults {
                field: "worker_provider_codex_api_key_env",
                reason: "must name an OCTOG_PROVIDER_* host variable",
            },
            ConfigError::InvalidAgentDefaults {
                field: "worker_provider_codex_base_url_env",
                reason: "must not carry userinfo",
            },
        ];

        for error in errors {
            let preflight_calls = Cell::new(0);
            let code = run_with(
                run_args(),
                || Err(error),
                |_, _| {
                    preflight_calls.set(preflight_calls.get() + 1);
                    None
                },
                |_, _, _, _, _, _| ExitCode::FAILURE,
            );

            assert_eq!(code, ExitCode::from(EXIT_USAGE));
            assert_eq!(preflight_calls.get(), 0);
        }
    }

    #[test]
    fn configuration_is_loaded_once_before_preflight() {
        let order = RefCell::new(Vec::new());
        let loads = Cell::new(0);
        let preflight_calls = Cell::new(0);

        let code = run_with(
            run_args(),
            || {
                loads.set(loads.get() + 1);
                order.borrow_mut().push("load");
                Ok(Config::new("unused"))
            },
            |_, _| {
                preflight_calls.set(preflight_calls.get() + 1);
                order.borrow_mut().push("preflight");
                None
            },
            |_, _, _, _, _, _| ExitCode::FAILURE,
        );

        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(loads.get(), 1);
        assert_eq!(preflight_calls.get(), 1);
        assert_eq!(*order.borrow(), ["load", "preflight"]);
    }

    #[test]
    fn agent_directory_mismatch_stays_after_admitted_preflight() {
        let order = RefCell::new(Vec::new());
        let loads = Cell::new(0);
        let preflight_calls = Cell::new(0);
        let admit_calls = Cell::new(0);

        let code = run_with(
            run_args(),
            || {
                loads.set(loads.get() + 1);
                order.borrow_mut().push("load");
                Config::new("unused")
                    .with_signal_sources_yaml("agent_defaults:\n  agent_dir: another-directory\n")
            },
            |_, _| {
                preflight_calls.set(preflight_calls.get() + 1);
                order.borrow_mut().push("preflight");
                Some(RunReport {
                    info: SessionInfo {
                        brain_readiness: BrainReadiness::Ready,
                        spawnable_agents: Vec::new(),
                        configured_harnesses: BTreeMap::new(),
                        declared_package_harnesses: BTreeMap::new(),
                        agent_harnesses: Vec::new(),
                        root_may_spawn: false,
                    },
                    failure: None,
                    unavailable: Vec::new(),
                    harnesses: Some(Harnesses::for_run(BTreeMap::new(), BrainReadiness::Ready)),
                    brain: Some(SessionOptions::default()),
                })
            },
            |root, goal, report, config, release, repo| {
                admit_calls.set(admit_calls.get() + 1);
                order.borrow_mut().push("admit");
                run_admitted(root, goal, report, config, release, repo)
            },
        );

        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert_eq!(loads.get(), 1);
        assert_eq!(preflight_calls.get(), 1);
        assert_eq!(admit_calls.get(), 1);
        assert_eq!(*order.borrow(), ["load", "preflight", "admit"]);
    }
}
