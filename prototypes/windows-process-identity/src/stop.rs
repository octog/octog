// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Sub-clause two: process tree stop confirmation.
//!
//! A stop is proven only when the enumeration is complete and every process in it has been
//! confirmed to have exited. Any survivor, failed call or missing enumeration gives `Unknown`
//! with a distinct reason. The emergency reclaim at the end of this file can free processes
//! but never upgrades a result.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::identity::process_state;
use crate::observation::descendants;
use crate::win::{self, Handle, OwnedHandle, PROCESS_TERMINATE, SYNCHRONIZE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    Job,
    Enumerate,
    Taskkill,
    /// Issues no termination at all. It exists only to exercise the grace period and
    /// cancellation; it is not a candidate mechanism.
    RequestOnly,
}

impl Mechanism {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Job => "job",
            Self::Enumerate => "enumerate",
            Self::Taskkill => "taskkill",
            Self::RequestOnly => "request-only",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStage {
    Create,
    Assign,
}

impl fmt::Display for JobStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create => f.write_str("create"),
            Self::Assign => f.write_str("assign"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopReason {
    JobCreationFailed(u32),
    JobAssignFailed(u32),
    JobTerminateFailed(u32),
    RootExitedBeforeEnumeration,
    TerminateFailed { pid: u32, code: u32 },
    TaskkillFailed(i32),
    Breakaway { pid: u32 },
    EnumerationIncomplete { pid: u32 },
    EnumerationFailed(u32),
    GraceExpired { alive: Vec<u32> },
    Cancelled,
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JobCreationFailed(code) => write!(f, "job-creation-failed({code})"),
            Self::JobAssignFailed(code) => write!(f, "job-assign-failed({code})"),
            Self::JobTerminateFailed(code) => write!(f, "job-terminate-failed({code})"),
            Self::RootExitedBeforeEnumeration => f.write_str("root-exited-before-enumeration"),
            Self::TerminateFailed { pid, code } => write!(f, "terminate-failed(pid={pid},{code})"),
            Self::TaskkillFailed(code) => write!(f, "taskkill-failed({code})"),
            Self::Breakaway { pid } => write!(f, "breakaway(pid={pid})"),
            Self::EnumerationIncomplete { pid } => write!(f, "enumeration-incomplete(pid={pid})"),
            Self::EnumerationFailed(code) => write!(f, "enumeration-failed({code})"),
            Self::GraceExpired { alive } => write!(f, "grace-expired(alive={alive:?})"),
            Self::Cancelled => f.write_str("cancelled"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    Proven { confirmed: usize },
    Unknown(StopReason),
}

impl StopOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Proven { .. } => "proven",
            Self::Unknown(_) => "unknown",
        }
    }

    pub fn reason(&self) -> String {
        match self {
            Self::Proven { .. } => String::new(),
            Self::Unknown(reason) => reason.to_string(),
        }
    }
}

/// Milliseconds since the stop request. Scenarios substitute a fixed clock to place an
/// observation exactly on the grace boundary.
pub trait Clock: fmt::Debug {
    fn elapsed_ms(&self) -> u128;
}

#[derive(Debug)]
pub struct RealClock(Instant);

impl RealClock {
    pub fn start() -> Self {
        Self(Instant::now())
    }
}

impl Clock for RealClock {
    fn elapsed_ms(&self) -> u128 {
        self.0.elapsed().as_millis()
    }
}

/// Always reports the same elapsed time.
#[derive(Debug)]
pub struct FixedClock(pub u128);

impl Clock for FixedClock {
    fn elapsed_ms(&self) -> u128 {
        self.0
    }
}

pub struct StopInput<'a> {
    pub mechanism: Mechanism,
    pub root_pid: u32,
    pub job: Option<Result<&'a OwnedHandle, (JobStage, u32)>>,
    /// Every PID the scenario knows the tree contains, from the ready files.
    pub expected: &'a BTreeSet<u32>,
    /// Creation times captured before the stop, used to recognise a reused PID.
    pub creation: &'a BTreeMap<u32, u64>,
    /// Creation times of every process the prototype started and recorded. Only these
    /// processes are ever terminated, and only while the creation time still matches.
    pub owned: &'a BTreeMap<u32, u64>,
    pub grace: Option<Duration>,
    pub clock: &'a dyn Clock,
    pub cancelled: &'a dyn Fn() -> bool,
    /// Absolute path of `taskkill.exe`, when the scenario provides it.
    pub taskkill: Option<&'a Path>,
    pub system_root: Option<&'a std::ffi::OsStr>,
    /// Access rights used to open processes for termination. Scenarios that need a kill
    /// failure pass rights without `PROCESS_TERMINATE`.
    pub kill_access: u32,
}

#[derive(Debug, Default)]
pub struct StopDetail {
    pub enumerated: BTreeSet<u32>,
    /// Raw walk size, including any branches excluded from stop confirmation.
    pub touched: usize,
    pub job_list: Vec<u32>,
    pub root_exited_before_enumeration: bool,
    pub root_state_before_enumeration: String,
    pub elapsed_ms: u128,
    /// Diagnostic lines, one per process the parent-chain walk found that is not in the
    /// job list. They record what the process is; they change no decision.
    pub outside_job: Vec<String>,
    /// Diagnostic lines for processes the parent-chain walk attributed to the tree but
    /// which the prototype did not start and record. They are never terminated.
    pub not_owned: Vec<String>,
    /// Diagnostic lines for every PID the parent-chain walk touched under the `taskkill`
    /// mechanism, which ends processes by walking the parent chain itself and cannot be
    /// limited to recorded processes. Each line records the image name, the creation
    /// time, whether the process was created before the root and whether the prototype
    /// started and recorded it. They change no decision.
    pub walked: Vec<String>,
}

fn creation_time(pid: u32) -> Option<u64> {
    let process = win::open_process(pid, win::PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    win::creation_time(process.raw()).ok()
}

/// Processes of `candidates` that are still the same processes as before the stop and run.
pub fn survivors(candidates: &BTreeSet<u32>, creation: &BTreeMap<u32, u64>) -> BTreeSet<u32> {
    candidates
        .iter()
        .copied()
        .filter(|&pid| {
            if !process_state(pid).is_running() {
                return false;
            }
            // Only a successful read of a different time proves PID reuse.
            creation
                .get(&pid)
                .is_none_or(|before| creation_time(pid).is_none_or(|now| now == *before))
        })
        .collect()
}

/// Issues the stop and confirms it under the grace period.
pub fn stop_tree(input: &StopInput<'_>) -> (StopOutcome, StopDetail) {
    let mut detail = StopDetail::default();
    let root_before = process_state(input.root_pid);
    detail.root_state_before_enumeration = root_before.label();
    detail.root_exited_before_enumeration = !root_before.is_running();

    let job_list = match &input.job {
        Some(Ok(job)) => win::job_pids(job).unwrap_or_default(),
        _ => Vec::new(),
    };
    detail.job_list = job_list.clone();
    let table = match win::process_table() {
        Ok(table) => table,
        // A job has an independent enumeration. Other mechanisms need the snapshot.
        Err(_) if input.mechanism == Mechanism::Job => Vec::new(),
        Err(code) => {
            detail.elapsed_ms = input.clock.elapsed_ms();
            return (
                StopOutcome::Unknown(StopReason::EnumerationFailed(code)),
                detail,
            );
        }
    };
    let root_creation = input
        .owned
        .get(&input.root_pid)
        .or_else(|| input.creation.get(&input.root_pid))
        .copied();
    let walk = descendants(
        input.root_pid,
        root_creation,
        table.iter().map(|p| (p.pid, p.parent_pid)),
        creation_time,
    );
    detail.touched = walk.touched.len();
    detail.enumerated = walk.members;

    // Keep the raw walk for diagnostics, including branches pruned from confirmation.
    if matches!(input.job, Some(Ok(_))) || input.mechanism == Mechanism::Taskkill {
        let mut observations = walk.touched;
        for &pid in input.expected {
            observations
                .entry(pid)
                .or_insert_with(|| creation_time(pid));
        }
        for (pid, created) in observations {
            if input.mechanism == Mechanism::Job && job_list.contains(&pid) {
                continue;
            }
            let image = table
                .iter()
                .find(|p| p.pid == pid)
                .map_or("?", |p| &p.image);
            let before_root = created.zip(root_creation).map(|(time, start)| time < start);
            let info = format!(
                "pid={pid} image={image} creation={created:?} root-creation={root_creation:?} created-before-root={before_root:?}"
            );
            let state = process_state(pid).label();
            if input.mechanism == Mechanism::Taskkill {
                detail.walked.push(format!(
                    "{info} recorded={} state={state}",
                    input.owned.contains_key(&pid),
                ));
            } else {
                detail.outside_job.push(format!("{info} state={state}"));
            }
        }
    } else if input.mechanism == Mechanism::Enumerate {
        for (pid, created) in walk.touched {
            if !detail.enumerated.contains(&pid) {
                let recorded = input.owned.contains_key(&pid);
                detail.not_owned.push(format!(
                    "pid={pid} not-owned(pre-root-branch) creation={created:?} root-creation={root_creation:?} recorded={recorded}"
                ));
            }
        }
    }

    let mut issue = || -> Result<(), StopReason> {
        match input.mechanism {
            Mechanism::Job => match input.job {
                Some(Ok(job)) => win::terminate_job(job, 1).map_err(StopReason::JobTerminateFailed),
                Some(Err((JobStage::Create, code))) => Err(StopReason::JobCreationFailed(code)),
                Some(Err((JobStage::Assign, code))) => Err(StopReason::JobAssignFailed(code)),
                None => Err(StopReason::JobCreationFailed(0)),
            },
            Mechanism::Enumerate => {
                // The walk only decides which processes count as the tree. A process is
                // terminated only when the prototype started and recorded it and its
                // creation time still matches; anything else is recorded and left alone.
                for &pid in &detail.enumerated {
                    if pid == std::process::id() {
                        continue;
                    }
                    let process = match open_owned(pid, input.kill_access, input.owned) {
                        Ok(process) => process,
                        Err(why) => {
                            detail.not_owned.push(format!("pid={pid} {why}"));
                            continue;
                        }
                    };
                    if let Err(code) = win::terminate(process.raw(), 1) {
                        return Err(StopReason::TerminateFailed { pid, code });
                    }
                }
                Ok(())
            }
            Mechanism::Taskkill => {
                let status = Command::new(input.taskkill.unwrap_or(Path::new("taskkill.exe")))
                    .args(["/PID", &input.root_pid.to_string(), "/T", "/F"])
                    .env_clear()
                    .env("SystemRoot", input.system_root.unwrap_or_default())
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                match status {
                    Ok(status) if status.success() => Ok(()),
                    Ok(status) => Err(StopReason::TaskkillFailed(status.code().unwrap_or(-1))),
                    Err(error) => Err(StopReason::TaskkillFailed(
                        error.raw_os_error().unwrap_or(-1),
                    )),
                }
            }
            Mechanism::RequestOnly => Ok(()),
        }
    };
    let issued = issue();

    let mut universe = detail.enumerated.clone();
    universe.extend(input.expected.iter().copied());
    universe.extend(job_list.iter().copied());
    universe.insert(input.root_pid);

    let complete = |pid: u32| match input.mechanism {
        Mechanism::Job => job_list.contains(&pid) || !process_state(pid).is_running(),
        _ => detail.enumerated.contains(&pid) || !process_state(pid).is_running(),
    };
    let mut polls = 0u32;
    let outcome = loop {
        let alive = survivors(&universe, input.creation);
        if alive.is_empty() {
            break if detail.root_exited_before_enumeration {
                StopOutcome::Unknown(StopReason::RootExitedBeforeEnumeration)
            } else if let Err(reason) = issued {
                StopOutcome::Unknown(reason)
            } else {
                StopOutcome::Proven {
                    confirmed: universe.len(),
                }
            };
        }
        if (input.cancelled)() {
            break StopOutcome::Unknown(StopReason::Cancelled);
        }
        let expired = match input.grace {
            Some(grace) => input.clock.elapsed_ms() >= grace.as_millis(),
            // An unset or zero grace allows exactly one observation after the stop request.
            None => polls >= 1,
        };
        if expired {
            let escaped = alive.iter().copied().find(|&pid| !complete(pid));
            break StopOutcome::Unknown(match issued {
                Err(reason) => reason,
                Ok(()) => match input.mechanism {
                    Mechanism::Job => escaped.map_or(
                        StopReason::GraceExpired {
                            alive: alive.iter().copied().collect(),
                        },
                        |pid| StopReason::Breakaway { pid },
                    ),
                    _ => escaped.map_or(
                        StopReason::GraceExpired {
                            alive: alive.iter().copied().collect(),
                        },
                        |pid| StopReason::EnumerationIncomplete { pid },
                    ),
                },
            });
        }
        polls += 1;
        std::thread::sleep(Duration::from_millis(10));
    };
    detail.elapsed_ms = input.clock.elapsed_ms();
    (outcome, detail)
}

/// Kills what the scenario recorded, through handles opened first so that a reused PID is
/// never terminated. Returns the processes that still run afterwards.
/// Why a process from a walk was not terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotOwned {
    /// The prototype never started and recorded this PID.
    Unrecorded,
    /// The number now belongs to a different process.
    Reused,
    /// The process could not be opened or its creation time could not be read.
    Unverifiable(u32),
}

impl fmt::Display for NotOwned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecorded => f.write_str("not-owned(unrecorded)"),
            Self::Reused => f.write_str("not-owned(pid-reused)"),
            Self::Unverifiable(code) => write!(f, "not-owned(unverifiable,{code})"),
        }
    }
}

/// Opens `pid` with `access` only if the prototype recorded it and the process still has
/// the recorded creation time. The check and any later termination use the same handle.
pub fn open_owned(
    pid: u32,
    access: u32,
    owned: &BTreeMap<u32, u64>,
) -> Result<OwnedHandle, NotOwned> {
    let recorded = owned.get(&pid).ok_or(NotOwned::Unrecorded)?;
    let process = win::open_process(
        pid,
        access | win::PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
    )
    .map_err(NotOwned::Unverifiable)?;
    let creation = win::creation_time(process.raw()).map_err(NotOwned::Unverifiable)?;
    if creation != *recorded {
        return Err(NotOwned::Reused);
    }
    Ok(process)
}

/// Emergency reclaim of the recorded processes in `candidates`. It terminates only what
/// the prototype started and recorded and what still has the recorded creation time, and
/// it never upgrades a stop result. Returns the recorded processes that still run and
/// one line per process that was skipped.
pub fn reclaim(
    candidates: &BTreeSet<u32>,
    owned: &BTreeMap<u32, u64>,
) -> (BTreeSet<u32>, Vec<String>) {
    let me = std::process::id();
    let mut handles = Vec::new();
    let mut skipped = Vec::new();
    for pid in candidates {
        if *pid == me || !owned.contains_key(pid) {
            continue;
        }
        match open_owned(*pid, PROCESS_TERMINATE, owned) {
            Ok(process) => {
                let _ = win::terminate(process.raw(), 1);
                handles.push((*pid, process));
            }
            Err(why) => skipped.push(format!("pid={pid} {why}")),
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut alive: BTreeSet<u32> = handles.iter().map(|(pid, _)| *pid).collect();
    while !alive.is_empty() && Instant::now() < deadline {
        alive.retain(|pid| {
            handles
                .iter()
                .find(|(candidate, _)| candidate == pid)
                .is_some_and(|(_, process)| !win::is_signaled(process.raw(), 0).unwrap_or(true))
        });
        if !alive.is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    (alive, skipped)
}

/// Closes a handle borrowed from a `std::process::Child` so that a scenario can continue
/// with the PID alone. The caller must forget the child afterwards.
pub fn close_child_handle(handle: Handle) -> bool {
    win::close_raw(handle)
}
