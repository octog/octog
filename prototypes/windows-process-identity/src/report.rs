// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Evidence collection. Every result line names its matrix row, scenario and clause, and
//! every assertion prints its own PASS or FAIL so that a reader never infers an outcome
//! from an exit code alone. Lines are written as they are recorded: if the driver dies
//! mid-run, the evidence file still shows every scenario it got through.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[derive(Debug, Default)]
pub struct Evidence {
    pub passed: usize,
    pub failed: usize,
    file: Option<std::fs::File>,
}

impl Evidence {
    /// Opens the evidence file for writing when `path` is given.
    pub fn open(path: Option<&Path>) -> Self {
        let file = path.and_then(|path| match std::fs::File::create(path) {
            Ok(file) => Some(file),
            Err(error) => {
                eprintln!("could not create evidence file {}: {error}", path.display());
                None
            }
        });
        Self {
            passed: 0,
            failed: 0,
            file,
        }
    }

    fn push(&mut self, line: String) {
        println!("{line}");
        if let Some(file) = self.file.as_mut() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }

    pub fn header(&mut self, key: &str, value: &str) {
        self.push(format!("ENV {key}={value}"));
    }

    pub fn result(&mut self, row: &str, scenario: &str, clause: &str, outcome: &str, reason: &str) {
        let reason = if reason.is_empty() {
            String::new()
        } else {
            format!(" reason={reason}")
        };
        self.push(format!(
            "RESULT row={row} scenario={scenario} clause={clause} outcome={outcome}{reason}"
        ));
    }

    pub fn note(&mut self, row: &str, scenario: &str, key: &str, value: &str) {
        self.push(format!("NOTE row={row} scenario={scenario} {key}={value}"));
    }

    pub fn assert(&mut self, scenario: &str, name: &str, holds: bool, observed: &str) {
        if holds {
            self.passed += 1;
            self.push(format!("ASSERT PASS scenario={scenario} {name}"));
        } else {
            self.failed += 1;
            self.push(format!(
                "ASSERT FAIL scenario={scenario} {name} observed={observed}"
            ));
        }
    }

    pub fn summary(&self) -> String {
        format!("SUMMARY passed={} failed={}", self.passed, self.failed)
    }

    /// Writes the summary line.
    pub fn finish(&mut self) {
        let summary = self.summary();
        self.push(summary);
    }
}

const UNAVAILABLE: &str = "unavailable";

/// Writes the environment lines that every evidence file must carry: the runner
/// variables, whether the run is on CI, the operating system version, the PowerShell
/// version and the SHA-256 of the prototype binary under test.
///
/// CI is decided by `GITHUB_ACTIONS`: `true` only when the variable is set to `true`.
/// The system facts come from one Windows PowerShell invocation; `BINARY_SHA256` is
/// computed by `Get-FileHash` over the running executable (`std::env::current_exe()`),
/// passed to PowerShell through the `OCTOG_PROTOTYPE_EXE` variable. In `red` evidence
/// that is the unmodified binary, which is the binary the restored run tests; the
/// mutant copy is not hashed. A fact that cannot be read is written as `unavailable`,
/// never omitted, so that a reader can tell "not collected" from "not applicable".
/// Collection adds no assertion and changes no exit code.
pub fn write_environment(ev: &mut Evidence) {
    for key in ["RUNNER_OS", "RUNNER_NAME", "OS"] {
        if let Ok(value) = std::env::var(key) {
            ev.header(key, &value);
        }
    }
    let on_ci = std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true");
    ev.header("CI", if on_ci { "true" } else { "false" });
    ev.header("CI_DETECTED_BY", "GITHUB_ACTIONS");
    let facts = SystemFacts::collect(&crate::current_exe());
    ev.header("OS_PRODUCT", &facts.os_product);
    ev.header("OS_VERSION", &facts.os_version);
    ev.header("OS_BUILD", &facts.os_build);
    ev.header("POWERSHELL_VERSION", &facts.powershell_version);
    ev.header("BINARY_SHA256", &facts.binary_sha256);
}

#[derive(Debug, Default)]
struct SystemFacts {
    os_product: String,
    os_version: String,
    os_build: String,
    powershell_version: String,
    binary_sha256: String,
}

impl SystemFacts {
    /// Asks Windows PowerShell for the facts. PowerShell is started by its absolute
    /// path under `SystemRoot`, with a cleared environment plus `SystemRoot` and the
    /// binary path, like the other system commands the prototype starts. It is ended
    /// through its own `Child` handle when it does not finish within the limit; no PID
    /// is reopened for that.
    fn collect(exe: &Path) -> Self {
        let mut facts = Self {
            os_product: UNAVAILABLE.into(),
            os_version: UNAVAILABLE.into(),
            os_build: UNAVAILABLE.into(),
            powershell_version: UNAVAILABLE.into(),
            binary_sha256: UNAVAILABLE.into(),
        };
        let Some(powershell) = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32"))
            .map(|dir| {
                dir.join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe")
            })
        else {
            eprintln!("ENV: SystemRoot is not set; system facts not collected");
            return facts;
        };
        // One line: the script travels as a single `-Command` argument.
        let script = concat!(
            "$ErrorActionPreference = 'Stop'; ",
            "try { $os = Get-CimInstance Win32_OperatingSystem; ",
            "'OS_PRODUCT=' + $os.Caption; 'OS_VERSION=' + $os.Version; 'OS_BUILD=' + $os.BuildNumber } ",
            "catch { 'OS_PRODUCT=unavailable'; 'OS_VERSION=unavailable'; 'OS_BUILD=unavailable' }; ",
            "try { 'POWERSHELL_VERSION=' + $PSVersionTable.PSVersion.ToString() } ",
            "catch { 'POWERSHELL_VERSION=unavailable' }; ",
            "try { 'BINARY_SHA256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $env:OCTOG_PROTOTYPE_EXE).Hash.ToLower() } ",
            "catch { 'BINARY_SHA256=unavailable' }"
        );
        let started = Command::new(&powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .env_clear()
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").unwrap_or_default(),
            )
            .env("OCTOG_PROTOTYPE_EXE", exe)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match started {
            Ok(child) => child,
            Err(error) => {
                eprintln!("ENV: could not start PowerShell: {error}");
                return facts;
            }
        };
        if !wait_bounded(&mut child, Duration::from_secs(60)) {
            eprintln!("ENV: PowerShell did not finish within 60 s; ended");
            return facts;
        }
        let mut stdout = String::new();
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_string(&mut stdout);
        }
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        let status = child.wait();
        let code = status.as_ref().ok().and_then(|status| status.code());
        if code != Some(0) {
            let first = stderr
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("");
            eprintln!(
                "ENV: PowerShell exited with code {code:?}{}{first}",
                if first.is_empty() { "" } else { ": " }
            );
        }
        for line in stdout.lines() {
            let Some((key, value)) = line.trim().split_once('=') else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let slot = match key {
                "OS_PRODUCT" => &mut facts.os_product,
                "OS_VERSION" => &mut facts.os_version,
                "OS_BUILD" => &mut facts.os_build,
                "POWERSHELL_VERSION" => &mut facts.powershell_version,
                "BINARY_SHA256" => &mut facts.binary_sha256,
                _ => continue,
            };
            *slot = value.to_string();
        }
        facts
    }
}

/// Waits for a child the caller holds and returns whether it exited within `limit`.
/// On expiry the child is terminated through its handle and `false` is returned.
fn wait_bounded(child: &mut Child, limit: Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(error) => {
                eprintln!("ENV: could not query PowerShell: {error}");
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
