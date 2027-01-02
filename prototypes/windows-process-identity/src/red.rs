// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Red baseline (matrix row A-07). Each mutant copies the prototype into a disposable
//! directory, changes one statement, builds the copy and runs one scenario. The scenario's
//! assertions are unchanged; the run must fail on the named assertion. The unmodified
//! binary must then pass the same scenario. The copy is deleted when the guard drops.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::report::Evidence;

struct Mutant {
    name: &'static str,
    file: &'static str,
    find: &'static str,
    replace: &'static str,
    scenario: &'static str,
    assertion: &'static str,
}

const MUTANTS: &[Mutant] = &[
    Mutant {
        name: "pid-only-identity",
        file: "src/identity.rs",
        find: "        let same = now == expected;\n",
        replace: "        let same = true;\n",
        scenario: "a07-pid-reuse",
        assertion: "identity.creation-time-not-proven-on-pid-reuse",
    },
    Mutant {
        name: "assume-stopped",
        file: "src/stop.rs",
        find: "        if alive.is_empty() {\n",
        replace: "        if true {\n",
        scenario: "a04-breakaway-allowed",
        assertion: "stop.unknown-when-descendant-escaped",
    },
];

struct CopyGuard(PathBuf);

impl Drop for CopyGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs one scenario of a binary. The environment is inherited: the driver resolves its
/// scenario directory from `TEMP`, which a cleared environment would not provide. The
/// roles the driver starts still receive a cleared environment of their own.
fn run_binary(binary: &Path, scenario: &str, cwd: &Path) -> (Option<i32>, String) {
    let output = Command::new(binary)
        .args(["run", "--scenario", scenario])
        .current_dir(cwd)
        .output();
    match output {
        Ok(output) => (
            output.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        ),
        Err(error) => (None, format!("spawn failed: {error}")),
    }
}

fn system_root() -> Option<std::ffi::OsString> {
    std::env::var_os("SystemRoot")
}

/// Returns the process exit code: 0 when both the injected run fails on the named
/// assertion and the restored run passes.
pub fn run(args: &[String]) -> i32 {
    let Some(name) = args
        .iter()
        .position(|arg| arg == "--mutant")
        .and_then(|i| args.get(i + 1))
    else {
        eprintln!("usage: red --mutant <pid-only-identity|assume-stopped>");
        return 2;
    };
    let evidence_path = args
        .iter()
        .position(|arg| arg == "--evidence")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let Some(mutant) = MUTANTS.iter().find(|mutant| mutant.name == name) else {
        eprintln!("unknown mutant: {name}");
        return 2;
    };

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let copy_dir =
        std::env::temp_dir().join(format!("octog-poc-red-{}-{unique}", std::process::id()));
    let guard = CopyGuard(copy_dir.clone());
    let mut ev = Evidence::open(evidence_path.as_deref());
    crate::report::write_environment(&mut ev);

    let source_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut copied = 0;
    for entry in [
        "Cargo.toml",
        "Cargo.lock",
        "src/main.rs",
        "src/win.rs",
        "src/identity.rs",
        "src/observation.rs",
        "src/stop.rs",
        "src/roles.rs",
        "src/harness.rs",
        "src/report.rs",
        "src/run.rs",
        "src/red.rs",
    ] {
        let from = source_dir.join(entry);
        let to = copy_dir.join(entry);
        if let Some(parent) = to.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match std::fs::copy(&from, &to) {
            Ok(_) => copied += 1,
            Err(error) => {
                eprintln!(
                    "RED mutant={} copy failed for {entry}: {error}",
                    mutant.name
                );
                return 1;
            }
        }
    }

    let mutated_path = copy_dir.join(mutant.file);
    let source = std::fs::read_to_string(&mutated_path).unwrap_or_default();
    let sites = source.matches(mutant.find).count();
    if sites != 1 {
        eprintln!(
            "RED mutant={} mutant site found {sites} times in {}",
            mutant.name, mutant.file
        );
        return 1;
    }
    let mutated = source.replacen(mutant.find, mutant.replace, 1);
    if std::fs::write(&mutated_path, mutated).is_err() {
        eprintln!(
            "RED mutant={} could not write the mutated copy",
            mutant.name
        );
        return 1;
    }
    ev.note("A-07", mutant.name, "copy", &copy_dir.display().to_string());
    ev.note("A-07", mutant.name, "files-copied", &copied.to_string());

    let build = Command::new("cargo")
        .args(["build", "--locked", "--quiet"])
        .current_dir(&copy_dir)
        .env("SystemRoot", system_root().unwrap_or_default())
        .output();
    let build_ok = matches!(&build, Ok(output) if output.status.success());
    if !build_ok {
        let text = match &build {
            Ok(output) => format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) => error.to_string(),
        };
        eprintln!(
            "RED mutant={} build of the copy failed:\n{text}",
            mutant.name
        );
        return 1;
    }

    let binary = copy_dir
        .join("target")
        .join("debug")
        .join("windows-process-identity.exe");
    let (code, output) = run_binary(&binary, mutant.scenario, &copy_dir);
    let expected_fail = format!(
        "ASSERT FAIL scenario={} {}",
        mutant.scenario, mutant.assertion
    );
    let failed_on_assertion = code == Some(1) && output.contains(&expected_fail);
    ev.note(
        "A-07",
        mutant.name,
        "injected-exit",
        &code.map_or("none".to_string(), |c| c.to_string()),
    );
    for line in output.lines().filter(|line| line.starts_with("ASSERT")) {
        ev.note("A-07", mutant.name, "injected", line);
    }
    ev.assert(
        mutant.name,
        "red.injected-run-fails-on-assertion",
        failed_on_assertion,
        &expected_fail,
    );

    let (code, output) = run_binary(&crate::current_exe(), mutant.scenario, &copy_dir);
    let expected_pass = format!(
        "ASSERT PASS scenario={} {}",
        mutant.scenario, mutant.assertion
    );
    let passed = code == Some(0) && output.contains(&expected_pass);
    ev.note(
        "A-07",
        mutant.name,
        "restored-exit",
        &code.map_or("none".to_string(), |c| c.to_string()),
    );
    for line in output.lines().filter(|line| line.starts_with("ASSERT")) {
        ev.note("A-07", mutant.name, "restored", line);
    }
    ev.assert(
        mutant.name,
        "red.restored-run-passes",
        passed,
        &expected_pass,
    );

    drop(guard);
    let removed = !copy_dir.exists();
    ev.assert(
        mutant.name,
        "red.copy-deleted",
        removed,
        &copy_dir.display().to_string(),
    );
    ev.finish();
    std::thread::sleep(Duration::from_millis(50));
    if ev.failed == 0 { 0 } else { 1 }
}
