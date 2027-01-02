// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Scenario driver: starts the roles, builds the identity record, issues stops and
//! collects the evidence lines. Every PID it acts on was recorded from a ready file, and
//! the drop guard only terminates those recorded PIDs, through handles opened first.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::process::Child;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::identity::{self, IdentityOutcome, IdentityRecord, Witness};
use crate::report::Evidence;
use crate::roles;
use crate::stop::{self, Clock, JobStage, Mechanism, StopDetail, StopOutcome};
use crate::win;
use crate::win::OwnedHandle;

pub struct Harness {
    pub dir: PathBuf,
    pub exe: PathBuf,
    pub nonce: String,
    pub system_root: Option<OsString>,
    /// Creation time of every process the prototype started and recorded.
    recorded: BTreeMap<u32, u64>,
}

#[derive(Default)]
pub struct TreeOptions {
    pub child: bool,
    pub child_lifetime_ms: Option<u64>,
    pub grandchild_lifetime_ms: Option<u64>,
    pub child_breakaway: bool,
    pub hold_event: bool,
    pub wait_for_assign: bool,
    pub exit_after_ms: Option<u64>,
}

pub struct Tree {
    /// `None` once a scenario closed the handle to show the PID-only state.
    pub worker: Option<Child>,
    pub pid: u32,
    pub child_pid: u32,
    pub grandchild_pid: u32,
    pub child_spawn_error: Option<u32>,
    pub event: Option<String>,
    pub expected: BTreeSet<u32>,
}

/// A job the supervisor created for a tree, or the stage and error code at which that failed.
pub type JobResult = Result<OwnedHandle, (JobStage, u32)>;

impl Harness {
    pub fn new(tag: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("octog-poc-{tag}-{}-{unique}", std::process::id()));
        let _ = std::fs::create_dir_all(dir.join("pids"));
        Self {
            dir,
            exe: std::env::current_exe()
                .unwrap_or_else(|_| PathBuf::from("windows-process-identity.exe")),
            nonce: format!("{tag}-{unique}"),
            system_root: std::env::var_os("SystemRoot"),
            recorded: BTreeMap::new(),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn job_name(&self) -> String {
        roles::job_name(&self.nonce)
    }

    pub fn taskkill_path(&self) -> PathBuf {
        self.system_root
            .as_ref()
            .map(|root| PathBuf::from(root).join("System32").join("taskkill.exe"))
            .unwrap_or_else(|| PathBuf::from("taskkill.exe"))
    }

    pub fn spawn(&self, args: &[&str]) -> std::io::Result<Child> {
        roles::spawn_self(&self.exe, args)
    }

    pub fn wait_for(&self, name: &str, timeout: Duration) -> bool {
        roles::wait_for(&self.path(name), timeout)
    }

    pub fn write(&self, name: &str, content: &str) {
        roles::write(&self.path(name), content);
    }

    pub fn kv(&self, name: &str) -> HashMap<String, String> {
        roles::kv(&self.path(name))
    }

    /// Records a PID the prototype started, with the creation time read at that moment.
    /// A PID whose creation time cannot be read is not recorded and is never terminated.
    pub fn track(&mut self, pid: u32) {
        if pid == 0 {
            return;
        }
        if let Ok(process) = win::open_process(pid, win::PROCESS_QUERY_LIMITED_INFORMATION)
            && let Ok(creation) = win::creation_time(process.raw())
        {
            self.recorded.insert(pid, creation);
        }
    }

    /// Starts a worker tree without waiting for it. Call `wait_tree_ready` afterwards; a
    /// tree started with `wait_for_assign` first needs `assigned.flag` from the supervisor.
    /// Removes the per-tree files of an earlier tree so that a new tree is never
    // observed through the ready files or stop flags of the one before it.
    pub fn reset_tree_files(&self) {
        for name in ["worker.ready", "child.pid", "grandchild.pid"] {
            let _ = std::fs::remove_file(self.path(name));
        }
        for tag in ["worker", "child", "grandchild", "node"] {
            let _ = std::fs::remove_file(self.path(&format!("stop.{tag}.flag")));
        }
        if let Ok(entries) = std::fs::read_dir(self.path("pids")) {
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    pub fn spawn_tree(&mut self, options: &TreeOptions) -> Result<Tree, String> {
        self.reset_tree_files();
        let dir = self.dir.to_str().unwrap_or_default().to_string();
        let lifetime = |value: Option<u64>| {
            value.map_or(roles::DEFAULT_LIFETIME_MS.to_string(), |v| v.to_string())
        };
        let mut args: Vec<String> =
            vec!["worker".into(), dir, "--nonce".into(), self.nonce.clone()];
        if !options.child {
            args.push("--no-child".into());
        } else {
            args.extend([
                "--child-lifetime-ms".into(),
                lifetime(options.child_lifetime_ms),
            ]);
            args.extend([
                "--grandchild-lifetime-ms".into(),
                lifetime(options.grandchild_lifetime_ms),
            ]);
            if options.child_breakaway {
                args.push("--child-breakaway".into());
            }
            if options.hold_event {
                args.push("--hold-event".into());
            }
        }
        if options.wait_for_assign {
            args.push("--wait-for-assign".into());
        }
        if let Some(exit_after) = options.exit_after_ms {
            args.extend(["--exit-after-ms".into(), exit_after.to_string()]);
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let worker = self
            .spawn(&refs)
            .map_err(|error| format!("spawn worker: {error}"))?;
        let pid = worker.id() as u32;
        self.track(pid);
        Ok(Tree {
            worker: Some(worker),
            pid,
            child_pid: 0,
            grandchild_pid: 0,
            child_spawn_error: None,
            event: None,
            expected: BTreeSet::from([pid]),
        })
    }

    /// Waits until the worker reports every PID in its tree and records them.
    pub fn wait_tree_ready(&mut self, tree: &mut Tree) -> Result<(), String> {
        if !self.wait_for("worker.ready", Duration::from_secs(45)) {
            return Err("worker never became ready".into());
        }
        let ready = self.kv("worker.ready");
        let number = |key: &str| ready.get(key).and_then(|v| v.parse().ok()).unwrap_or(0);
        tree.child_pid = number("child");
        tree.grandchild_pid = number("grandchild");
        tree.child_spawn_error =
            (number("child_spawn_error") != 0).then_some(number("child_spawn_error"));
        tree.event = ready.get("event").filter(|v| !v.is_empty()).cloned();
        self.track(tree.child_pid);
        self.track(tree.grandchild_pid);
        tree.expected = BTreeSet::from_iter(
            [tree.pid, tree.child_pid, tree.grandchild_pid]
                .into_iter()
                .filter(|&p| p != 0),
        );
        Ok(())
    }

    /// Starts a worker tree, assigns it to a job when the mechanism needs one, and waits
    /// until the worker reports every PID.
    pub fn start_tree(
        &mut self,
        options: &TreeOptions,
        job_flags: Option<u32>,
    ) -> Result<(Tree, Option<JobResult>), String> {
        let mut tree = self.spawn_tree(options)?;
        let job = if let Some(flags) = job_flags {
            let result = self.job_for(&tree, flags);
            self.write("assigned.flag", "assigned\n");
            Some(result)
        } else {
            if options.wait_for_assign {
                self.write("assigned.flag", "assigned\n");
            }
            None
        };
        self.wait_tree_ready(&mut tree)?;
        Ok((tree, job))
    }

    /// Closes the supervisor's process handle and forgets it, leaving only the PID.
    pub fn drop_handle(&mut self, tree: &mut Tree) -> bool {
        tree.worker.take().is_some_and(|worker| {
            let closed = stop::close_child_handle(worker.as_raw_handle());
            std::mem::forget(worker);
            closed
        })
    }

    /// The identity record a launching supervisor would persist.
    pub fn record_of(&self, tree: &Tree) -> IdentityRecord {
        IdentityRecord {
            pid: tree.pid,
            creation: tree
                .worker
                .as_ref()
                .and_then(|w| win::creation_time(w.as_raw_handle()).ok()),
            event: tree.event.clone(),
        }
    }

    /// Creation times of the given PIDs, captured before a stop.
    pub fn creation_map(&self, pids: &BTreeSet<u32>) -> BTreeMap<u32, u64> {
        pids.iter()
            .copied()
            .filter_map(|pid| {
                let process =
                    win::open_process(pid, win::PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
                Some((pid, win::creation_time(process.raw()).ok()?))
            })
            .collect()
    }

    /// Creates a job with `flags` and assigns `process` to it.
    pub fn create_job(&self, flags: u32, name: Option<&str>, process: win::Handle) -> JobResult {
        let job = win::create_job(name).map_err(|code| (JobStage::Create, code))?;
        win::set_limit_flags(&job, flags).map_err(|code| (JobStage::Create, code))?;
        win::assign_to_job(&job, process).map_err(|code| (JobStage::Assign, code))?;
        Ok(job)
    }

    pub fn job_for(&self, tree: &Tree, flags: u32) -> JobResult {
        self.create_job(
            flags,
            None,
            tree.worker
                .as_ref()
                .map_or(std::ptr::null_mut(), |w| w.as_raw_handle()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stop(
        &self,
        root_pid: u32,
        expected: &BTreeSet<u32>,
        mechanism: Mechanism,
        job: Option<Result<&OwnedHandle, (JobStage, u32)>>,
        grace: Option<Duration>,
        clock: &dyn Clock,
        cancelled: &dyn Fn() -> bool,
        kill_access: u32,
    ) -> (StopOutcome, StopDetail) {
        let creation = self.creation_map(expected);
        stop::stop_tree(&stop::StopInput {
            mechanism,
            root_pid,
            job,
            expected,
            creation: &creation,
            owned: &self.recorded,
            grace,
            clock,
            cancelled,
            taskkill: Some(self.taskkill_path().as_path()),
            system_root: self.system_root.as_deref(),
            kill_access,
        })
    }

    /// Emergency reclaim of the recorded processes of a tree. See `stop::reclaim`.
    pub fn reclaim(&self, expected: &BTreeSet<u32>) -> (BTreeSet<u32>, Vec<String>) {
        stop::reclaim(expected, &self.recorded)
    }

    pub fn identity(&self, tree: &Tree) -> (IdentityOutcome, IdentityOutcome, Witness) {
        let record = self.record_of(tree);
        let by_handle = tree.worker.as_ref().map_or(
            IdentityOutcome::Unknown(identity::IdentityReason::NoRecord("handle")),
            |worker| identity::check_handle(worker.as_raw_handle(), &record),
        );
        (
            by_handle,
            identity::check_creation_time(&record),
            identity::check_named_object(&record),
        )
    }

    /// The recorded PIDs that still run.
    pub fn survivors(&self, expected: &BTreeSet<u32>) -> Vec<u32> {
        expected
            .iter()
            .copied()
            .filter(|pid| identity::process_state(*pid).is_running())
            .collect()
    }

    /// Records identity for the three sources and asserts that each one holds.
    pub fn assert_identity_proven(
        &self,
        tree: &Tree,
        ev: &mut Evidence,
        scenario: &str,
        row: &str,
    ) {
        let (by_handle, by_creation, witness) = self.identity(tree);
        ev.result(
            row,
            scenario,
            "identity",
            &format!("handle={}", by_handle.label()),
            &by_handle.reason(),
        );
        ev.result(
            row,
            scenario,
            "identity",
            &format!("creation-time={}", by_creation.label()),
            &by_creation.reason(),
        );
        ev.result(
            row,
            scenario,
            "identity",
            &format!("named-object={}", witness.label()),
            "",
        );
        ev.assert(
            scenario,
            "identity.handle-proven",
            by_handle == IdentityOutcome::Proven,
            by_handle.label(),
        );
        ev.assert(
            scenario,
            "identity.creation-time-proven",
            by_creation == IdentityOutcome::Proven,
            by_creation.label(),
        );
        ev.assert(
            scenario,
            "identity.named-object-held",
            witness == Witness::Held,
            &witness.label(),
        );
    }

    /// Waits until every recorded PID has exited or the timeout passes.
    pub fn wait_until_gone(&self, expected: &BTreeSet<u32>, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if self.survivors(expected).is_empty() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.survivors(expected).is_empty()
    }

    /// Waits until one recorded PID has exited.
    pub fn wait_until_exited(&self, pid: u32, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if !identity::process_state(pid).is_running() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Stops the roles cooperatively and then terminates whatever is left, by recorded PID.
    pub fn finish_tree(&mut self, tree: Tree) {
        for tag in ["worker", "child", "grandchild", "node"] {
            self.write(&format!("stop.{tag}.flag"), "stop\n");
        }
        self.wait_until_gone(&tree.expected, Duration::from_secs(5));
        for pid in &tree.expected {
            if identity::process_state(*pid).is_running() {
                let _ = stop::open_owned(*pid, win::PROCESS_TERMINATE, &self.recorded)
                    .map(|process| win::terminate(process.raw(), 1));
            }
        }
        if let Some(mut worker) = tree.worker {
            let _ = worker.wait();
        }
    }

    /// PIDs written by the nodes of a deep tree, once `count` nodes have reported.
    pub fn deep_tree_pids(&mut self, count: usize, timeout: Duration) -> BTreeSet<u32> {
        let deadline = std::time::Instant::now() + timeout;
        let dir = self.path("pids");
        let mut pids = BTreeSet::new();
        while std::time::Instant::now() < deadline {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    if let Some(pid) = entry
                        .file_name()
                        .to_str()
                        .and_then(|n| n.strip_suffix(".pid"))
                        .and_then(|n| n.parse().ok())
                    {
                        pids.insert(pid);
                    }
                }
            }
            if pids.len() >= count {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for pid in &pids {
            self.track(*pid);
        }
        pids
    }

    pub fn wait_role(&mut self, child: &mut Child, timeout: Duration) -> Option<i32> {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait().ok().flatten() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // Only processes the prototype started and recorded are touched, and only while
        // the creation time read through the handle still equals the recorded one.
        for tag in ["worker", "child", "grandchild", "node"] {
            self.write(&format!("stop.{tag}.flag"), "stop\n");
        }
        for pid in self.recorded.keys() {
            if identity::process_state(*pid).is_running() {
                let _ = stop::open_owned(*pid, win::PROCESS_TERMINATE, &self.recorded)
                    .map(|process| win::terminate(process.raw(), 1));
            }
        }
        std::thread::sleep(Duration::from_millis(100));
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Runs a `resume` supervisor in a new process and returns its parsed output.
pub fn resume_in_new_process(
    h: &Harness,
    open_job: bool,
) -> Result<Vec<Vec<(String, String)>>, String> {
    let dir = h.dir.to_str().unwrap_or_default().to_string();
    let job_name = h.job_name();
    let mut args = vec!["resume", dir.as_str()];
    if open_job {
        args.extend(["--open-job", job_name.as_str()]);
    }
    let output = std::process::Command::new(&h.exe)
        .args(&args)
        .env_clear()
        .output()
        .map_err(|error| format!("spawn resume: {error}"))?;
    Ok(parse_lines(&String::from_utf8_lossy(&output.stdout)))
}

/// Field lookup in the parsed output of a role.
pub fn field<'a>(lines: &'a [Vec<(String, String)>], source: &str, key: &str) -> Option<&'a str> {
    lines
        .iter()
        .find(|line| line.iter().any(|(k, v)| k == "source" && v == source))?
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// The first value stored under `key` on any line of a role's output.
pub fn value<'a>(lines: &'a [Vec<(String, String)>], key: &str) -> Option<&'a str> {
    lines
        .iter()
        .flatten()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Parses the `RESUME key=value` lines of a role's standard output.
fn parse_lines(output: &str) -> Vec<Vec<(String, String)>> {
    output
        .lines()
        .filter(|line| line.starts_with("RESUME"))
        .map(|line| {
            line.split_whitespace()
                .filter_map(|field| field.split_once('='))
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect()
        })
        .collect()
}
