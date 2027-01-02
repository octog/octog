// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Proof of concept for octog/octog#67: Windows process identity against PID reuse
//! (sub-clause one) and process tree stop confirmation (sub-clause two).
//!
//! The binary is the supervisor, and it runs the worker, child, grandchild, deep-tree node,
//! job holder and crashing subject roles as subprocesses of itself. It records what the
//! candidate mechanisms do in each scenario; it does not decide what production should do.

#[cfg(windows)]
mod harness;
#[cfg(windows)]
mod identity;
#[cfg(any(windows, test))]
mod observation;
#[cfg(windows)]
mod red;
#[cfg(windows)]
mod report;
#[cfg(windows)]
mod roles;
#[cfg(windows)]
mod run;
#[cfg(windows)]
mod stop;
#[cfg(windows)]
mod win;

fn main() {
    #[cfg(not(windows))]
    {
        eprintln!("NOT_RUN: this prototype calls Win32 APIs and runs only on Windows.");
    }
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        std::process::exit(dispatch(&args));
    }
}

#[cfg(windows)]
fn dispatch(args: &[String]) -> i32 {
    let Some(command) = args.first() else {
        eprintln!(
            "usage: windows-process-identity <run|red|worker|child|grandchild|node|job-holder|crash-subject|resume> [args]"
        );
        return 2;
    };
    let rest = &args[1..];
    match command.as_str() {
        "run" => run::run(rest),
        "red" => red::run(rest),
        "resume" => roles::resume(
            std::path::Path::new(rest.first().map_or("--", String::as_str)),
            rest,
        ),
        role @ ("worker" | "child" | "node") => {
            let Some(dir) = rest.first() else {
                return 2;
            };
            let dir = std::path::Path::new(dir);
            let exe = std::env::current_exe()
                .unwrap_or_else(|_| std::path::PathBuf::from("windows-process-identity.exe"));
            match role {
                "worker" => roles::worker(dir, &exe, rest),
                "child" => roles::child(dir, &exe, rest),
                _ => roles::node(dir, &exe, rest),
            }
        }
        "grandchild" => roles::grandchild(
            std::path::Path::new(rest.first().map_or("--", String::as_str)),
            rest,
        ),
        "job-holder" => roles::job_holder(
            std::path::Path::new(rest.first().map_or("--", String::as_str)),
            rest,
        ),
        "crash-subject" => {
            let Some(dir) = rest.first() else {
                return 2;
            };
            let dir = std::path::Path::new(dir);
            let exe = std::env::current_exe()
                .unwrap_or_else(|_| std::path::PathBuf::from("windows-process-identity.exe"));
            roles::crash_subject(dir, &exe, rest)
        }
        other => {
            eprintln!("unknown command: {other}");
            2
        }
    }
}

#[cfg(windows)]
pub fn current_exe() -> std::path::PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|_| std::path::PathBuf::from("windows-process-identity.exe"))
}
