// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Build-identity rebuild probe (RFC 0269 §1).
//!
//! `BUILD_COMMIT` is read through `option_env!("OCTOG_COMMIT")`, and the Supervisor relies on
//! a rebuild inside the managed checkout embedding the anchor commit. That holds only while
//! the toolchain records the read in dep-info (`env-dep:`) and Cargo rebuilds the crate when
//! the variable changes; the root `build.rs` that forced this with `rerun-if-env-changed` was
//! removed on 2026-12-31. This probe pins the behaviour so a toolchain upgrade that drops it
//! fails here instead of letting a rebuilt binary keep the previous commit.
//!
//! The probe builds `octog` twice into one target directory of its own, first with one commit
//! and then with another, and reads `commit` from `/healthz` after each build. The second
//! binary must report the second commit; a stale cache would report the first one. A third
//! build with an unchanged variable must not recompile the crate, so the probe cannot pass by
//! rebuilding unconditionally.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::e2e::E2eError;
use crate::e2e::cases::truncate;
use crate::e2e::sandbox::{CaseRoot, Launched, free_port, wait_healthy};

/// The first commit the probe builds with; 40 lowercase hex characters.
const FIRST_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The second commit the probe builds with; 40 lowercase hex characters.
const SECOND_COMMIT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// How long the probe waits for a built binary to answer `/healthz`.
const START_LIMIT: Duration = Duration::from_secs(120);

/// The result of the probe.
#[derive(Debug, Clone)]
pub struct Report {
    /// Whether every assertion held.
    pub passed: bool,
    /// Evidence lines: the reported commit after each build and the freshness of the third.
    pub evidence: Vec<String>,
}

/// Runs the probe against `workspace`.
///
/// `target` is a build directory of its own, so the probe never shares a cache with the
/// invoking session and never leaves a binary with a probe commit in it.
pub fn run(workspace: &Path, target: &Path) -> Report {
    match probe(workspace, target) {
        Ok(evidence) => Report {
            passed: true,
            evidence,
        },
        Err((error, evidence)) => Report {
            passed: false,
            evidence: evidence.into_iter().chain([error.to_string()]).collect(),
        },
    }
}

fn probe(workspace: &Path, target: &Path) -> Result<Vec<String>, (E2eError, Vec<String>)> {
    let mut evidence = Vec::new();
    let fail = |error: E2eError, evidence: Vec<String>| Err((error, evidence));

    let (first, first_fresh) =
        build(workspace, target, FIRST_COMMIT).map_err(|error| (error, evidence.clone()))?;
    let first_commit = reported_commit(&first).map_err(|error| (error, evidence.clone()))?;
    evidence.push(format!(
        "build 1 with OCTOG_COMMIT={FIRST_COMMIT}: /healthz commit={first_commit}, crate fresh={first_fresh}"
    ));
    if first_commit != FIRST_COMMIT {
        return fail(
            E2eError::new(
                "identity",
                "the first build did not embed OCTOG_COMMIT",
                &format!("/healthz reported `{first_commit}`"),
            ),
            evidence,
        );
    }

    let (second, second_fresh) =
        build(workspace, target, SECOND_COMMIT).map_err(|error| (error, evidence.clone()))?;
    let second_commit = reported_commit(&second).map_err(|error| (error, evidence.clone()))?;
    evidence.push(format!(
        "build 2 with OCTOG_COMMIT={SECOND_COMMIT}: /healthz commit={second_commit}, crate fresh={second_fresh}"
    ));
    // Checked before the commit comparison: a fresh binary here is the direct evidence that the
    // toolchain did not record the changed variable, and it necessarily still embeds the first
    // commit, so the comparison below would only restate that from the wrong angle.
    if second_fresh {
        return fail(
            E2eError::new(
                "identity",
                "a changed OCTOG_COMMIT was reported fresh by cargo",
                &format!(
                    "cargo reused the first build although the variable changed; the toolchain \
                     does not track OCTOG_COMMIT through dep-info (cargo {}). Restore a build.rs \
                     with cargo:rerun-if-env-changed=OCTOG_COMMIT (RFC 0269 §1)",
                    cargo_version(),
                ),
            ),
            evidence,
        );
    }
    if second_commit != SECOND_COMMIT {
        return fail(
            E2eError::new(
                "identity",
                "a changed OCTOG_COMMIT did not rebuild the crate: the binary kept the previous commit",
                &format!(
                    "/healthz reported `{second_commit}` after building with `{SECOND_COMMIT}`; \
                 restore a build.rs with cargo:rerun-if-env-changed=OCTOG_COMMIT (RFC 0269 §1)"
                ),
            ),
            evidence,
        );
    }

    let (_, fresh) =
        build(workspace, target, SECOND_COMMIT).map_err(|error| (error, evidence.clone()))?;
    evidence.push(format!(
        "build 3 with OCTOG_COMMIT={SECOND_COMMIT} unchanged: crate fresh={fresh}"
    ));
    if !fresh {
        return fail(
            E2eError::new(
                "identity",
                "an unchanged OCTOG_COMMIT recompiled the crate",
                &format!(
                    "cargo recompiled the crate on an unchanged build; the probe cannot pass by \
                 rebuilding unconditionally. target dir: {}; cargo {}",
                    target.display(),
                    cargo_version(),
                ),
            ),
            evidence,
        );
    }
    Ok(evidence)
}

/// The cargo version that ran the builds, for the evidence of a freshness failure.
fn cargo_version() -> String {
    Command::new("cargo")
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Builds `octog` with `commit` and returns the executable and cargo's `fresh` flag for the
/// `octog` binary: `true` when the previous build was reused, `false` when it recompiled.
fn build(workspace: &Path, target: &Path, commit: &str) -> Result<(PathBuf, bool), E2eError> {
    let output = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "-p",
            "octog",
            "--bin",
            "octog",
            "--message-format=json",
        ])
        .current_dir(workspace)
        .env("CARGO_TARGET_DIR", target)
        .env("OCTOG_COMMIT", commit)
        .output()
        .map_err(|error| {
            E2eError::new(
                "build",
                "cargo could not be started",
                &format!("OCTOG_COMMIT={commit}: {error}"),
            )
        })?;
    if !output.status.success() {
        return Err(E2eError::new(
            "build",
            "cargo build failed",
            &format!(
                "OCTOG_COMMIT={commit}: {}",
                truncate(&String::from_utf8_lossy(&output.stderr))
            ),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let artifact = octog_artifact(&stdout)?;
    Ok((artifact.executable, artifact.fresh))
}

/// The `octog` binary artifact of one build, as cargo reported it.
struct Artifact {
    /// The built executable.
    executable: PathBuf,
    /// Cargo's `fresh` flag: `true` when the previous build was reused.
    fresh: bool,
}

/// The `octog` binary artifact of one JSON build output.
fn octog_artifact(stdout: &str) -> Result<Artifact, E2eError> {
    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let target = &value["target"];
        if value["reason"].as_str() == Some("compiler-artifact")
            && target["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
            && target["name"].as_str() == Some("octog")
            && let Some(executable) = value["executable"].as_str()
        {
            return Ok(Artifact {
                executable: PathBuf::from(executable),
                fresh: value["fresh"].as_bool().unwrap_or(false),
            });
        }
    }
    Err(E2eError::new(
        "build",
        "cargo reported no executable",
        "no bin artifact with an `executable` field for `octog` in the JSON build output",
    ))
}

/// Starts the binary once and returns the `commit` of its `/healthz` answer.
fn reported_commit(executable: &Path) -> Result<String, E2eError> {
    let root = CaseRoot::new("identity-rebuild")?;
    let port = free_port()?;
    let mut env = root.environment(None, &[]);
    env.insert(
        "OCTOG_SERVICE_BIND".to_string(),
        format!("127.0.0.1:{port}"),
    );
    // RFC 0269 A3: on Windows the brain tool server's loopback listener needs Winsock, which
    // does not initialise without `SystemRoot` in the environment.
    if cfg!(windows)
        && let Some(system_root) = std::env::var_os("SystemRoot")
    {
        env.insert(
            "SystemRoot".to_string(),
            system_root.to_string_lossy().into_owned(),
        );
    }
    let mut process = Launched::start(executable, &[], &env, root.path())?;
    let health = wait_healthy(port, &mut process, START_LIMIT).ok_or_else(|| {
        let (_, stderr) = process.captured();
        let exit = process
            .try_exit()
            .map(|status| format!("exit {status}"))
            .unwrap_or_else(|| "still running after the limit".to_string());
        E2eError::new(
            "health",
            "the built binary did not answer /healthz",
            &format!("{exit}; stderr: {}", truncate(&stderr)),
        )
    })?;
    let _ = process.finish();
    let value: serde_json::Value = serde_json::from_str(&health).map_err(|error| {
        E2eError::new(
            "health",
            "/healthz did not answer JSON",
            &format!("{error}: {}", truncate(&health)),
        )
    })?;
    value["commit"].as_str().map(str::to_string).ok_or_else(|| {
        E2eError::new(
            "health",
            "/healthz did not report a string commit field",
            &truncate(&health),
        )
    })
}
