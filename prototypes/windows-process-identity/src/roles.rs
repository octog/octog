// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The roles the prototype binary runs as subprocesses: worker, child, grandchild, a node
//! of a deep tree, a job handle holder and a crashing supervisor subject.
//!
//! Every role exits by itself after a finite lifetime, so a supervisor that dies never
//! leaves a role behind. Roles communicate through small files in one scenario directory
//! because the scenario driver and the roles share no other state.

use std::collections::HashMap;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::win::{self, CREATE_BREAKAWAY_FROM_JOB, OwnedHandle};

pub const DEFAULT_LIFETIME_MS: u64 = 60_000;

pub fn event_name(nonce: &str) -> String {
    format!("Local\\octog-poc-{nonce}")
}

pub fn job_name(nonce: &str) -> String {
    format!("Local\\octog-poc-job-{nonce}")
}

pub fn opt<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == key)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

pub fn has(args: &[String], key: &str) -> bool {
    args.iter().any(|arg| arg == key)
}

pub fn number(args: &[String], key: &str, default: u64) -> u64 {
    opt(args, key)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Spawns this binary with a cleared environment. Only the arguments carry scenario data.
pub fn spawn_self(exe: &Path, args: &[&str]) -> std::io::Result<Child> {
    Command::new(exe)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
}

pub fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, content);
}

pub fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

pub fn kv(path: &Path) -> HashMap<String, String> {
    read(path)
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

pub fn wait_for(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    path.exists()
}

/// Waits until `stop.<tag>.flag` appears or the lifetime ends, whichever comes first.
pub fn park(dir: &Path, tag: &str, lifetime_ms: u64) {
    let stop = dir.join(format!("stop.{tag}.flag"));
    let deadline = Instant::now() + Duration::from_millis(lifetime_ms.min(DEFAULT_LIFETIME_MS));
    while Instant::now() < deadline {
        if stop.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn own_pid() -> u32 {
    std::process::id()
}

fn own_creation() -> u64 {
    win::creation_time(win::current_process()).unwrap_or(0)
}

pub fn worker(dir: &Path, exe: &Path, args: &[String]) -> i32 {
    let nonce = opt(args, "--nonce").unwrap_or("").to_string();
    let hold_event = has(args, "--hold-event");
    let child_lifetime = number(args, "--child-lifetime-ms", DEFAULT_LIFETIME_MS);
    let grandchild_lifetime = number(args, "--grandchild-lifetime-ms", DEFAULT_LIFETIME_MS);
    let _event = if nonce.is_empty() {
        None
    } else {
        Some(win::create_event(&event_name(&nonce)))
    };

    if has(args, "--wait-for-assign")
        && !wait_for(&dir.join("assigned.flag"), Duration::from_secs(30))
    {
        eprintln!("worker: assign flag never appeared");
        return 2;
    }

    let (child_pid, spawn_error) = if has(args, "--no-child") {
        (0, 0)
    } else {
        let mut command = Command::new(exe);
        command
            .args(["child"])
            .arg(dir)
            .arg("--child-lifetime-ms")
            .arg(child_lifetime.to_string())
            .arg("--grandchild-lifetime-ms")
            .arg(grandchild_lifetime.to_string())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if hold_event {
            command.args(["--hold-event", "--nonce", &nonce]);
        }
        if has(args, "--child-breakaway") {
            // The standard library only sets a process creation flag; the prototype adds
            // no unsafe code here.
            command.creation_flags(CREATE_BREAKAWAY_FROM_JOB);
        }
        match command.spawn() {
            Ok(child) => {
                let pid = child.id();
                // Dropping a Child never kills the process. The value stays alive so that
                // the role owns the handle until it exits.
                let _child = child;
                (pid, 0)
            }
            Err(error) => (0, error.raw_os_error().unwrap_or(-1) as u32),
        }
    };

    let mut grandchild_pid = 0;
    if child_pid != 0 {
        wait_for(&dir.join("child.pid"), Duration::from_secs(30));
        grandchild_pid = kv(&dir.join("grandchild.pid"))
            .get("grandchild")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
    }
    let child_from_file = kv(&dir.join("child.pid"))
        .get("child")
        .and_then(|v| v.parse().ok());
    write(
        &dir.join("worker.ready"),
        &format!(
            "worker={}\nchild={}\ngrandchild={}\nchild_spawn_error={}\ncreation={}\nevent={}\n",
            own_pid(),
            child_from_file.unwrap_or(child_pid),
            grandchild_pid,
            spawn_error,
            own_creation(),
            if nonce.is_empty() {
                String::new()
            } else {
                event_name(&nonce)
            }
        ),
    );
    let lifetime = number(args, "--exit-after-ms", DEFAULT_LIFETIME_MS);
    park(dir, "worker", lifetime);
    0
}

pub fn child(dir: &Path, exe: &Path, args: &[String]) -> i32 {
    let nonce = opt(args, "--nonce").unwrap_or("").to_string();
    let _held = if has(args, "--hold-event") && !nonce.is_empty() {
        win::open_event(&event_name(&nonce)).ok()
    } else {
        None
    };
    let lifetime = number(args, "--child-lifetime-ms", DEFAULT_LIFETIME_MS);
    let grandchild_lifetime = number(args, "--grandchild-lifetime-ms", DEFAULT_LIFETIME_MS);
    let _grandchild = spawn_self(
        exe,
        &[
            "grandchild",
            dir.to_str().unwrap_or("--"),
            "--lifetime-ms",
            &grandchild_lifetime.to_string(),
        ],
    );
    wait_for(&dir.join("grandchild.pid"), Duration::from_secs(30));
    write(&dir.join("child.pid"), &format!("child={}\n", own_pid()));
    park(dir, "child", lifetime);
    0
}

pub fn grandchild(dir: &Path, args: &[String]) -> i32 {
    write(
        &dir.join("grandchild.pid"),
        &format!("grandchild={}\n", own_pid()),
    );
    park(
        dir,
        "grandchild",
        number(args, "--lifetime-ms", DEFAULT_LIFETIME_MS),
    );
    0
}

/// One node of a tree with `depth` levels below it and `branch` children per level.
pub fn node(dir: &Path, exe: &Path, args: &[String]) -> i32 {
    let depth = number(args, "--depth", 0);
    let branch = number(args, "--branch", 0);
    write(
        &dir.join("pids").join(format!("{}.pid", own_pid())),
        "node\n",
    );
    if has(args, "--wait-for-assign")
        && !wait_for(&dir.join("assigned.flag"), Duration::from_secs(30))
    {
        return 2;
    }
    let mut children: Vec<Child> = Vec::new();
    if depth > 0 {
        for _ in 0..branch {
            if let Ok(child) = spawn_self(
                exe,
                &[
                    "node",
                    dir.to_str().unwrap_or("--"),
                    "--depth",
                    &(depth - 1).to_string(),
                    "--branch",
                    &branch.to_string(),
                ],
            ) {
                children.push(child);
            }
        }
    }
    park(dir, "node", DEFAULT_LIFETIME_MS);
    let _children = children;
    0
}

/// Opens a named job and holds the handle so that the job outlives its creator.
pub fn job_holder(dir: &Path, args: &[String]) -> i32 {
    let nonce = opt(args, "--nonce").unwrap_or("").to_string();
    // The holder waits a bounded time for the job to appear; the budget is recorded.
    let wait_ms = number(args, "--wait-ms", 10_000);
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    let job = loop {
        if let Ok(job) = win::open_job(
            &job_name(&nonce),
            win::JOB_OBJECT_QUERY | win::JOB_OBJECT_TERMINATE,
        ) {
            break Some(job);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    write(
        &dir.join("holder.ready"),
        &format!("opened={}\nwaited-ms={wait_ms}\n", job.is_some() as u8),
    );
    let stop = dir.join("holder.stop");
    let deadline = Instant::now() + Duration::from_secs(DEFAULT_LIFETIME_MS);
    while Instant::now() < deadline && !stop.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let _job = job;
    0
}

/// A supervisor that assigns a worker to a KILL_ON_JOB_CLOSE job and then exits without
/// any cleanup, which closes its handles the way a crash does.
pub fn crash_subject(dir: &Path, exe: &Path, args: &[String]) -> i32 {
    let nonce = opt(args, "--nonce").unwrap_or("").to_string();
    let Ok(worker) = spawn_self(
        exe,
        &[
            "worker",
            dir.to_str().unwrap_or("--"),
            "--nonce",
            &nonce,
            "--wait-for-assign",
        ],
    ) else {
        return 2;
    };
    let job: Option<OwnedHandle> = win::create_job(Some(&job_name(&nonce)))
        .ok()
        .filter(|job| win::set_limit_flags(job, win::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).is_ok())
        .filter(|job| win::assign_to_job(job, worker.as_raw_handle()).is_ok());
    write(
        &dir.join("assigned.flag"),
        &format!("assigned={}\n", job.is_some() as u8),
    );
    if job.is_none() {
        eprintln!("crash-subject: job setup failed");
        return 3;
    }
    wait_for(&dir.join("worker.ready"), Duration::from_secs(30));
    let ready = kv(&dir.join("worker.ready"));
    write(
        &dir.join("subject.ready"),
        &format!(
            "worker={}\nchild={}\ngrandchild={}\ncreation={}\nevent={}\n",
            ready.get("worker").map_or("", String::as_str),
            ready.get("child").map_or("", String::as_str),
            ready.get("grandchild").map_or("", String::as_str),
            ready.get("creation").map_or("", String::as_str),
            ready.get("event").map_or("", String::as_str),
        ),
    );
    wait_for(&dir.join("crash.now"), Duration::from_secs(30));
    std::process::exit(9)
}

/// A supervisor process that starts with only a record file, as after a restart.
pub fn resume(dir: &Path, args: &[String]) -> i32 {
    let record: HashMap<String, String> = kv(&dir.join("record.txt"));
    let identity = crate::identity::IdentityRecord {
        pid: record.get("pid").and_then(|v| v.parse().ok()).unwrap_or(0),
        creation: record.get("creation").and_then(|v| v.parse().ok()),
        event: record.get("event").filter(|v| !v.is_empty()).cloned(),
    };
    let by_handle = crate::identity::IdentityOutcome::Unknown(
        crate::identity::IdentityReason::NoRecord("handle"),
    );
    let by_creation = crate::identity::check_creation_time(&identity);
    let witness = crate::identity::check_named_object(&identity);
    println!(
        "RESUME source=handle outcome={} reason={}",
        by_handle.label(),
        by_handle.reason()
    );
    println!(
        "RESUME source=creation outcome={} reason={}",
        by_creation.label(),
        by_creation.reason()
    );
    println!("RESUME witness={}", witness.label());
    println!(
        "RESUME state={}",
        crate::identity::process_state(identity.pid).label()
    );

    if let Some(name) = opt(args, "--open-job") {
        match win::open_job(name, win::JOB_OBJECT_QUERY | win::JOB_OBJECT_TERMINATE) {
            Ok(job) => {
                let pids = win::job_pids(&job).unwrap_or_default();
                let terminated = win::terminate_job(&job, 1);
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut alive: Vec<u32> = pids.clone();
                while !alive.is_empty() && Instant::now() < deadline {
                    alive.retain(|pid| crate::identity::process_state(*pid).is_running());
                    if !alive.is_empty() {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                println!(
                    "RESUME job=open pids={} terminate={} survivors={}",
                    pids.len(),
                    terminated
                        .as_ref()
                        .map_or_else(|code| format!("err({code})"), |_| "ok".to_string()),
                    alive.len()
                );
            }
            Err(code) => println!("RESUME job=err({code})"),
        }
    }
    0
}
