// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-D T5: external crash after dispatch `Executing`, before worker evidence.
//!
//! The outer test process drives a separate crash-host process through direct production
//! dispatch, not a brain/model turn. A test-only launcher decorator delegates the real launch, records
//! its identity in an external append-only journal, and holds before returning to the production
//! orchestrator. The driver can therefore prove the exact crash window without a product hook.
//! A launched bridge is not a child turn: attach, prompt and child-provider traffic are all
//! unreachable behind the barrier.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::Arc;
use std::time::{Duration, Instant};

use octog::adapters::engines::acp::AcpEngine;
use octog::adapters::engines::acp::config::AcpEngineConfig;
use octog::adapters::engines::acp::descriptor;
use octog::adapters::engines::acp::preset;
use octog::adapters::engines::acp::worker::LocalWorkerLauncher;
use octog::bootstrap::composition_root::build_persistent_for_run;
use octog::bootstrap::config::Config;
use octog::contracts::errors::{AgentError, StorageError};
use octog::contracts::models::{SessionId, Track};
use octog::contracts::orchestration::{LaunchCommand, LaunchedWorker, WorkerExit, WorkerLauncher};
use octog::contracts::ports::{
    AgentSession, PermissionHandler, PermissionMode, SessionOptions, ToolCallRequest, ToolExecutor,
};
use octog::kernel::permission::DenyAllTools;
use octog::kernel::policy_scope::{ToolExecutionScope, with_tool_scope};
use octog::runtime::orchestration::Harnesses;
use octog::runtime::orchestration::tool_names;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tokio_util::sync::CancellationToken;

const ROOT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nguardrails:\n  ask_timeout: 30\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
const WORKER_YAML: &str = "spec_version: 1\nname: worker\ndescription: worker\nexecutor:\n  type: acp\n  config:\n    harness: {harness}\nprompt: worker\nos_env:\n  cwd: .\n";
const ROLE: &str = "OCTOG_TEST_T5_ROLE";
const ROOT: &str = "OCTOG_TEST_T5_ROOT";
const HARNESS: &str = "OCTOG_TEST_T5_HARNESS";
const HELPER_HARNESS: &str = "test:t5-helper";
const WAIT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct LaunchRecord {
    harness: String,
    pid: u32,
    process_start: String,
}

/// Delegates every launcher operation. The only added behaviour is after a real launch and
/// before returning to `spawn_inner`, which makes `record_worker_evidence` unreachable.
struct BarrierLauncher {
    inner: Arc<LocalWorkerLauncher>,
    journal: PathBuf,
    hold: bool,
}

impl BarrierLauncher {
    async fn record(&self, harness: &str, worker: &LaunchedWorker) -> Result<(), StorageError> {
        let record = LaunchRecord {
            harness: harness.to_string(),
            pid: worker.pid,
            process_start: worker.process_start.clone(),
        };
        let mut line =
            serde_json::to_string(&record).map_err(|error| StorageError::Unavailable {
                reason: format!("launch journal serialization failed: {error}"),
            })?;
        line.push('\n');
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.journal)
            .map_err(|error| StorageError::Unavailable {
                reason: format!("launch journal open failed: {error}"),
            })?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|error| StorageError::Unavailable {
                reason: format!("launch journal write failed: {error}"),
            })?;
        if self.hold {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl WorkerLauncher for BarrierLauncher {
    fn command_of(&self, harness_id: &str) -> Option<LaunchCommand> {
        self.inner.command_of(harness_id)
    }

    fn supports_sessions(&self, harness_id: &str) -> bool {
        self.inner.supports_sessions(harness_id)
    }

    async fn launch(
        &self,
        command: &LaunchCommand,
        workdir: &str,
    ) -> Result<LaunchedWorker, StorageError> {
        let worker = self.inner.launch(command, workdir).await?;
        self.record(&command.executable, &worker).await?;
        Ok(worker)
    }

    async fn launch_for_session(
        &self,
        harness_id: &str,
        workdir: &str,
        permission_mode: PermissionMode,
    ) -> Result<LaunchedWorker, StorageError> {
        let worker = self
            .inner
            .launch_for_session(harness_id, workdir, permission_mode)
            .await?;
        self.record(harness_id, &worker).await?;
        Ok(worker)
    }

    async fn attach_session(
        &self,
        worker: &LaunchedWorker,
        harness_id: &str,
        options: SessionOptions,
    ) -> Result<Box<dyn AgentSession>, AgentError> {
        self.inner.attach_session(worker, harness_id, options).await
    }

    async fn terminate(&self, worker: &LaunchedWorker) -> Result<(), StorageError> {
        self.inner.terminate(worker).await
    }

    async fn wait(
        &self,
        worker: &LaunchedWorker,
        cancellation: CancellationToken,
    ) -> Result<Option<WorkerExit>, StorageError> {
        self.inner.wait(worker, cancellation).await
    }
}

fn write_agents(root: &Path, harness: &str) {
    let agents = root.join("agents");
    std::fs::create_dir_all(agents.join("agents/worker")).expect("agent directories");
    std::fs::write(agents.join("config.yaml"), ROOT_YAML).expect("root agent");
    std::fs::write(
        agents.join("agents/worker/config.yaml"),
        WORKER_YAML.replace("{harness}", harness),
    )
    .expect("worker agent");
}

fn config(root: &Path) -> Config {
    let agent_dir = root.join("agents").display().to_string().replace('\\', "/");
    let stable_commit = String::from_utf8(
        git(
            Path::new(env!("CARGO_MANIFEST_DIR")),
            &["rev-parse", "HEAD"],
        )
        .stdout,
    )
    .expect("source HEAD utf8");
    let yaml = format!(
        concat!(
            "agent_defaults:\n",
            "  agent_dir: '{dir}'\n",
            "  standing_authorization_purpose: implement\n",
            "  standing_authorization_tools:\n",
            "    - sys_session_send\n",
            "  standing_authorization_ttl_secs: 3600\n",
            "evolution:\n",
            "  skills_dir: skills\n",
            "  audit_repo_dir: evolution-audit\n",
            "  tools_registry: tools/registry.json\n",
            "  worktree_root: worktrees\n",
            "  core:\n",
            "    stable_commit: '{commit}'\n",
            "    allowed_paths:\n",
            "      - src/runtime/\n",
            "    gate_timeout_millis: 1800000\n",
            "    worktree_retention_millis: 604800000\n"
        ),
        dir = agent_dir,
        commit = stable_commit.trim()
    );
    Config::new(root.join("data"))
        .with_signal_sources_yaml(&yaml)
        .expect("config")
}

fn real_launcher(root: &Path, harness: &str) -> Arc<LocalWorkerLauncher> {
    let permission: Arc<dyn PermissionHandler> = Arc::new(DenyAllTools);
    if harness == HELPER_HARNESS {
        let current = std::env::current_exe().expect("test executable");
        let executable = current.display().to_string().replace("\\\\?\\", "");
        let engine = AcpEngine::new(
            preset::CODEX.engine_id,
            AcpEngineConfig::new(&executable, root.join("data")).args([
                "--exact".to_string(),
                "p23_t5_crash_recovery::worker_helper".to_string(),
                "--ignored".to_string(),
                "--nocapture".to_string(),
            ]),
            permission,
        )
        .expect("helper engine");
        return Arc::new(
            LocalWorkerLauncher::new([(
                HELPER_HARNESS.to_string(),
                LaunchCommand {
                    executable,
                    arguments: Vec::new(),
                    env_allowlist: Vec::new(),
                    vendor: None,
                },
            )])
            .with_engine(HELPER_HARNESS, Arc::new(engine)),
        );
    }
    let selected = preset::PRESETS
        .iter()
        .find(|candidate| candidate.engine_id == harness)
        .expect("pinned harness");
    use octog::adapters::engines::acp::config::resolve_executable;
    use octog::adapters::engines::acp::readiness::{BridgeArtifact, cached_bridge};
    let cache = PathBuf::from(std::env::var_os("npm_config_cache").expect("set npm_config_cache"));
    let node = resolve_executable("node").expect("node on PATH");
    let bundles = cached_bridge(&cache, selected).expect("pre-warmed cache");
    let [modules] = bundles.as_slice() else {
        panic!("expected one pinned bundle")
    };
    let artifact = BridgeArtifact::resolve(selected, modules, &node).expect("pinned bridge");
    let settings = artifact
        .config(&root.join("data"))
        .expect("bridge config")
        .vendor(Some(selected.vendor.to_string()));
    let engine = AcpEngine::new(selected.engine_id, settings, permission).expect("pinned engine");
    Arc::new(
        LocalWorkerLauncher::from_plugins(descriptor::builtins())
            .with_engine(harness, Arc::new(engine)),
    )
}

fn launcher(root: &Path, harness: &str, hold: bool) -> Arc<BarrierLauncher> {
    Arc::new(BarrierLauncher {
        inner: real_launcher(root, harness),
        journal: root.join("launches.jsonl"),
        hold,
    })
}

fn readiness(harness: &str) -> Harnesses {
    Harnesses::Run(BTreeMap::from([(
        harness.to_string(),
        octog::contracts::harness::ReadinessStatus::Ready,
    )]))
}

async fn read_only_pool(root: &Path) -> SqlitePool {
    let deadline = Instant::now() + WAIT;
    while !root.join("data/octog.db").exists() {
        assert!(Instant::now() < deadline, "database creation timed out");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let options = SqliteConnectOptions::new()
        .filename(root.join("data/octog.db"))
        .read_only(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("read-only database")
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct DispatchSnapshot {
    operation_id: String,
    parent_task_id: String,
    parent_attempt_id: String,
    child_task_id: String,
    child_attempt_id: String,
    fencing_token: i64,
    operation_status: String,
    review_status: String,
    parent_status: String,
    child_status: String,
    child_attempt_ended_at: Option<i64>,
    process_rows: i64,
    notice_rows: i64,
    operation_rows: i64,
    dispatch_rows: i64,
    attempt_rows: i64,
    task_rows: i64,
}

async fn dispatch_snapshot(pool: &SqlitePool) -> Result<DispatchSnapshot, sqlx::Error> {
    let row: (
        String,
        String,
        String,
        String,
        i64,
        String,
        String,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT d.operation_id, d.parent_task_id, d.parent_attempt_id, d.child_task_id,
                d.fencing_token, o.status, o.review_status, parent.status, child.status
         FROM dispatches d
         JOIN operations o ON o.id = d.operation_id
         JOIN tasks parent ON parent.id = d.parent_task_id
         JOIN tasks child ON child.id = d.child_task_id
         ORDER BY d.seq DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await?;
    let child_attempt_id = format!("attempt-{}", row.0);
    let child_attempt_ended_at = sqlx::query_scalar("SELECT ended_at FROM attempts WHERE id = ?")
        .bind(&child_attempt_id)
        .fetch_one(pool)
        .await?;
    let process_rows = sqlx::query_scalar("SELECT COUNT(*) FROM child_processes")
        .fetch_one(pool)
        .await?;
    let notice_rows = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agent_inbox WHERE parent_task_id = ? AND child_task_id = ? AND kind = 'notice'",
    )
    .bind(&row.1)
    .bind(&row.3)
    .fetch_one(pool)
    .await?;
    let operation_rows = sqlx::query_scalar("SELECT COUNT(*) FROM operations")
        .fetch_one(pool)
        .await?;
    let dispatch_rows = sqlx::query_scalar("SELECT COUNT(*) FROM dispatches")
        .fetch_one(pool)
        .await?;
    let attempt_rows = sqlx::query_scalar("SELECT COUNT(*) FROM attempts")
        .fetch_one(pool)
        .await?;
    let task_rows = sqlx::query_scalar("SELECT COUNT(*) FROM tasks")
        .fetch_one(pool)
        .await?;
    Ok(DispatchSnapshot {
        operation_id: row.0,
        parent_task_id: row.1,
        parent_attempt_id: row.2,
        child_task_id: row.3,
        child_attempt_id,
        fencing_token: row.4,
        operation_status: row.5,
        review_status: row.6,
        parent_status: row.7,
        child_status: row.8,
        child_attempt_ended_at,
        process_rows,
        notice_rows,
        operation_rows,
        dispatch_rows,
        attempt_rows,
        task_rows,
    })
}

fn launches(root: &Path) -> Vec<LaunchRecord> {
    std::fs::read_to_string(root.join("launches.jsonl"))
        .expect("launch journal")
        .lines()
        .map(|line| serde_json::from_str(line).expect("launch record"))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessInfo {
    pid: u32,
    parent: u32,
    group: u32,
    identity: String,
}

#[cfg(windows)]
fn processes() -> BTreeMap<u32, ProcessInfo> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CreationDate | ConvertTo-Json -Compress",
        ])
        .output()
        .expect("process inventory");
    assert!(output.status.success(), "process inventory failed");
    let text = String::from_utf8(output.stdout).expect("process inventory utf8");
    let values: Vec<serde_json::Value> = if text.trim_start().starts_with('[') {
        serde_json::from_str(&text).expect("process inventory json")
    } else {
        vec![serde_json::from_str(&text).expect("process inventory json")]
    };
    values
        .into_iter()
        .filter_map(|value| {
            let pid = value.get("ProcessId")?.as_u64()? as u32;
            let parent = value.get("ParentProcessId")?.as_u64()? as u32;
            let identity = value.get("CreationDate")?.as_str()?.to_owned();
            Some((
                pid,
                ProcessInfo {
                    pid,
                    parent,
                    group: pid,
                    identity,
                },
            ))
        })
        .collect()
}

#[cfg(unix)]
fn processes() -> BTreeMap<u32, ProcessInfo> {
    let mut result = BTreeMap::new();
    for entry in std::fs::read_dir("/proc").expect("proc inventory") {
        let entry = entry.expect("proc entry");
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(end) = stat.rfind(") ") else {
            continue;
        };
        let fields: Vec<&str> = stat[end + 2..].split_whitespace().collect();
        if fields.len() < 20 || fields[0] == "Z" {
            continue;
        }
        let parent = fields[1].parse().expect("parent pid");
        let group = fields[2].parse().expect("process group");
        let identity = fields[19].to_string();
        result.insert(
            pid,
            ProcessInfo {
                pid,
                parent,
                group,
                identity,
            },
        );
    }
    result
}

fn descendants(inventory: &BTreeMap<u32, ProcessInfo>, root: u32) -> BTreeSet<u32> {
    let mut result = BTreeSet::from([root]);
    loop {
        let before = result.len();
        for process in inventory.values() {
            if result.contains(&process.parent) {
                result.insert(process.pid);
            }
        }
        if result.len() == before {
            return result;
        }
    }
}

fn target_processes(host: u32, bridge: u32) -> BTreeMap<u32, ProcessInfo> {
    let inventory = processes();
    let ids: BTreeSet<u32> = descendants(&inventory, host)
        .into_iter()
        .chain(descendants(&inventory, bridge))
        .collect();
    ids.into_iter()
        .map(|pid| {
            let process = inventory.get(&pid).expect("target process").clone();
            assert!(!process.identity.is_empty(), "process identity missing");
            (pid, process)
        })
        .collect()
}

fn surviving(target: &BTreeMap<u32, ProcessInfo>) -> Vec<u32> {
    let current = processes();
    target
        .values()
        .filter(|expected| {
            current
                .get(&expected.pid)
                .is_some_and(|actual| actual.identity == expected.identity)
        })
        .map(|process| process.pid)
        .collect()
}

async fn wait_gone(target: &BTreeMap<u32, ProcessInfo>) -> Result<(), Vec<u32>> {
    let deadline = Instant::now() + WAIT;
    loop {
        let alive = surviving(target);
        if alive.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(alive);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(windows)]
fn kill_tree(host: u32) {
    let output = Command::new("taskkill.exe")
        .args(["/PID", &host.to_string(), "/T", "/F"])
        .output()
        .expect("taskkill");
    assert!(output.status.success(), "taskkill failed: {output:?}");
}

#[cfg(unix)]
fn kill_tree(leader: u32) {
    use rustix::process::{Pid, Signal, kill_process_group};
    let group = Pid::from_raw(leader as i32).expect("valid group leader");
    kill_process_group(group, Signal::KILL).expect("kill owned group");
}

struct HostGuard {
    child: Child,
    root: PathBuf,
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        let host = self.child.id();
        if matches!(self.child.try_wait(), Ok(None)) {
            #[cfg(windows)]
            let _ = Command::new("taskkill.exe")
                .args(["/PID", &host.to_string(), "/T", "/F"])
                .output();
            #[cfg(unix)]
            {
                use rustix::process::{Pid, Signal, kill_process_group};
                for process in processes()
                    .values()
                    .filter(|item| item.parent == host && item.pid == item.group)
                {
                    if let Some(group) = Pid::from_raw(process.pid as i32) {
                        let _ = kill_process_group(group, Signal::KILL);
                    }
                }
                if let Some(group) = Pid::from_raw(host as i32) {
                    let _ = kill_process_group(group, Signal::KILL);
                }
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let source = Path::new(env!("CARGO_MANIFEST_DIR"));
        if let Ok(entries) = std::fs::read_dir(self.root.join("data/worktrees")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.join(".git").is_file() {
                    continue;
                }
                let branch = format!("octog/child/{}", entry.file_name().to_string_lossy());
                let removed = Command::new("git")
                    .current_dir(source)
                    .args(["worktree", "remove"])
                    .arg(&path)
                    .output();
                if removed.is_ok_and(|out| out.status.success()) {
                    let _ = Command::new("git")
                        .current_dir(source)
                        .args(["branch", "-d", &branch])
                        .output();
                }
            }
        }
    }
}

fn git(worktree: &Path, args: &[&str]) -> Output {
    let output = Command::new("git")
        .arg("-C")
        .arg(worktree)
        .args(args)
        .output()
        .expect("git snapshot");
    assert!(output.status.success(), "git snapshot failed: {output:?}");
    output
}

fn digest_tree(worktree: &Path) -> String {
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn visit(path: &Path, base: &Path, entries: &mut Vec<String>) {
        let metadata = std::fs::symlink_metadata(path).expect("worktree metadata");
        let relative = path
            .strip_prefix(base)
            .expect("worktree relative path")
            .to_string_lossy()
            .replace('\\', "/");
        if metadata.is_dir() {
            let mut children: Vec<PathBuf> = std::fs::read_dir(path)
                .expect("worktree directory")
                .map(|entry| entry.expect("worktree entry").path())
                .collect();
            children.sort();
            for child in children {
                visit(&child, base, entries);
            }
            return;
        }
        let kind = if metadata.file_type().is_symlink() {
            "symlink"
        } else {
            "file"
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            metadata.permissions().mode().to_string()
        };
        #[cfg(windows)]
        let mode = metadata.permissions().readonly().to_string();
        let content = if metadata.file_type().is_symlink() {
            std::fs::read_link(path)
                .expect("symlink target")
                .to_string_lossy()
                .as_bytes()
                .to_vec()
        } else {
            std::fs::read(path).expect("worktree content")
        };
        entries.push(format!(
            "{relative}\0{kind}\0{mode}\0{}",
            hex(&Sha256::digest(&content))
        ));
    }

    let mut entries = Vec::new();
    visit(worktree, worktree, &mut entries);
    hex(&Sha256::digest(entries.join("\n").as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorktreeSnapshot {
    head: String,
    status: String,
    digest: String,
}

fn worktree_snapshot(worktree: &Path) -> WorktreeSnapshot {
    WorktreeSnapshot {
        head: String::from_utf8(git(worktree, &["rev-parse", "HEAD"]).stdout).expect("head utf8"),
        status: String::from_utf8(
            git(
                worktree,
                &["status", "--porcelain=v2", "--untracked-files=all"],
            )
            .stdout,
        )
        .expect("status utf8"),
        digest: digest_tree(worktree),
    }
}

async fn wait_barrier(pool: &SqlitePool, root: &Path, host: &mut Child) -> DispatchSnapshot {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(error) = std::fs::read_to_string(root.join("crash-host-error.txt")) {
            panic!("crash host did not reach the barrier: {error}");
        }
        assert!(
            host.try_wait().expect("host status").is_none(),
            "host exited before launch"
        );
        match dispatch_snapshot(pool).await {
            Ok(snapshot)
                if snapshot.operation_status == "Executing"
                    && snapshot.process_rows == 0
                    && std::fs::read(root.join("launches.jsonl"))
                        .is_ok_and(|data| data.ends_with(b"\n")) =>
            {
                return snapshot;
            }
            Ok(_) => {}
            Err(sqlx::Error::RowNotFound) => {}
            Err(error) if error.to_string().contains("no such table") => {}
            Err(error) => panic!("barrier database read failed: {error}"),
        }
        if Instant::now() >= deadline {
            let status = host.try_wait().expect("crash-host status");
            let error = std::fs::read_to_string(root.join("crash-host-error.txt"))
                .unwrap_or_else(|_| "no crash-host error record".to_string());
            let tasks: Vec<(String, String)> =
                sqlx::query_as("SELECT id, status FROM tasks ORDER BY id")
                    .fetch_all(pool)
                    .await
                    .unwrap_or_default();
            let operations: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT id, tool_name, status FROM operations ORDER BY created_at, rowid",
            )
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            panic!(
                "crash barrier timed out: host={status:?}; error={error}; tasks={tasks:?}; operations={operations:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn recover(root: &Path, harness: &str) {
    let (composition, _publisher) = build_persistent_for_run(
        &config(root),
        readiness(harness),
        Some(launcher(root, harness, false)),
    )
    .await
    .expect("production restart");
    drop(composition);
}

async fn scenario(harness: &str) {
    let temp = tempfile::TempDir::new().expect("scenario directory");
    let root = temp.path().to_path_buf();
    write_agents(&root, harness);
    let journal = root.join("launches.jsonl");
    std::fs::write(&journal, "").expect("empty launch journal");
    let mut host = Command::new(std::env::current_exe().expect("test executable"));
    host.args([
        "--exact",
        "p23_t5_crash_recovery::crash_host",
        "--ignored",
        "--nocapture",
    ])
    .env(ROLE, "crash-host")
    .env(ROOT, &root)
    .env(HARNESS, harness)
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::inherit());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        host.process_group(0);
    }
    let mut host = HostGuard {
        child: host.spawn().expect("crash host"),
        root: root.clone(),
    };
    let pool = read_only_pool(&root).await;
    let before = wait_barrier(&pool, &root, &mut host.child).await;
    assert_eq!(before.operation_rows, 1);
    assert_eq!(before.dispatch_rows, 1);
    assert_eq!(before.attempt_rows, 2);
    assert_eq!(before.task_rows, 2);
    assert_eq!(before.notice_rows, 0);
    assert_eq!(before.child_attempt_ended_at, None);
    let records = launches(&root);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].harness, harness);
    let bridge = records[0].pid;
    assert_eq!(before.child_status, "running");
    assert_eq!(before.fencing_token, 1);
    let (worktree, baseline): (String,String) =
        sqlx::query_as("SELECT w.path, b.head FROM child_worktrees w JOIN worktree_baselines b ON b.task_id=w.child_task_id WHERE w.child_task_id = ?")
            .bind(&before.child_task_id)
            .fetch_one(&pool)
            .await
            .expect("child worktree");
    let worktree = PathBuf::from(worktree);
    let worktree_before = worktree_snapshot(&worktree);
    assert_eq!(worktree_before.head.trim(), baseline);
    pool.close().await;

    let target = target_processes(host.child.id(), bridge);
    assert_eq!(target[&bridge].parent, host.child.id());
    eprintln!("{harness} before={before:?} tree={target:?} worktree={worktree_before:?}");
    #[cfg(unix)]
    {
        assert_eq!(target[&host.child.id()].group, host.child.id());
        assert_eq!(target[&bridge].group, bridge);
        kill_tree(bridge);
    }
    kill_tree(host.child.id());
    let host_status = host.child.wait().expect("crash-host wait");
    assert!(!host_status.success());
    wait_gone(&target).await.expect("whole process tree gone");
    let worktree_after_kill = worktree_snapshot(&worktree);
    assert_eq!(worktree_after_kill, worktree_before);

    recover(&root, harness).await;
    let pool = read_only_pool(&root).await;
    let recovered = dispatch_snapshot(&pool).await.expect("recovered dispatch");
    assert_eq!(recovered.operation_id, before.operation_id);
    assert_eq!(recovered.parent_task_id, before.parent_task_id);
    assert_eq!(recovered.parent_attempt_id, before.parent_attempt_id);
    assert_eq!(recovered.child_task_id, before.child_task_id);
    assert_eq!(recovered.child_attempt_id, before.child_attempt_id);
    assert_eq!(recovered.fencing_token, before.fencing_token);
    assert_eq!(recovered.operation_status, "Unknown");
    assert_eq!(recovered.review_status, "Unreviewed");
    assert_eq!(recovered.parent_status, "needs_human_check");
    assert_eq!(recovered.child_status, "needs_human_check");
    assert_eq!(recovered.child_attempt_ended_at, None);
    assert_eq!(recovered.process_rows, 0);
    assert_eq!(recovered.notice_rows, 1);
    assert_eq!(recovered.operation_rows, before.operation_rows);
    assert_eq!(recovered.dispatch_rows, before.dispatch_rows);
    assert_eq!(recovered.attempt_rows, before.attempt_rows);
    assert_eq!(recovered.task_rows, before.task_rows);
    assert_eq!(launches(&root), records);
    let worktree_recovered = worktree_snapshot(&worktree);
    assert_eq!(worktree_recovered, worktree_before);
    pool.close().await;

    recover(&root, harness).await;
    let pool = read_only_pool(&root).await;
    let repeated = dispatch_snapshot(&pool).await.expect("repeated recovery");
    assert_eq!(repeated, recovered);
    eprintln!("{harness} repeated={repeated:?}");
    assert_eq!(launches(&root), records);
    assert_eq!(worktree_snapshot(&worktree), worktree_before);
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_process_crash_recovery() {
    scenario(HELPER_HARNESS).await;
}

#[ignore = "requires the pinned Claude ACP bridge in the npm cache"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claude_bridge_crash_recovery_on_windows() {
    scenario(preset::CLAUDE_CODE.engine_id).await;
}

#[ignore = "requires the pinned Codex ACP bridge in the npm cache"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codex_bridge_crash_recovery_on_windows() {
    scenario(preset::CODEX.engine_id).await;
}

#[ignore = "crash-host role started only by the outer acceptance driver"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_host() {
    if std::env::var_os(ROLE).is_none() {
        return;
    }
    let root = PathBuf::from(std::env::var_os(ROOT).expect("crash-host root"));
    let harness = std::env::var(HARNESS).expect("crash-host harness");
    let (composition, _publisher) = build_persistent_for_run(
        &config(&root),
        readiness(&harness),
        Some(launcher(&root, &harness, true)),
    )
    .await
    .expect("crash-host composition");
    let orchestration = composition
        .subtask_orchestrator()
        .expect("crash-host orchestration")
        .clone();
    let snapshot_hash = octog::kernel::json_digest::canonical_sha256(&json!({
        "harnesses": orchestration.session_get_info().configured_harnesses,
    }));
    let identity = orchestration
        .bind_root(
            "dispatch one child and crash before worker evidence",
            &snapshot_hash,
            None,
        )
        .await
        .expect("crash-host root");
    let scope = Arc::new(ToolExecutionScope::new(
        identity.task_id.clone(),
        identity.attempt_id.clone(),
        SessionId::new(format!("run-{}", identity.task_id.as_str())),
        Track::Task,
        ".".to_string(),
        snapshot_hash,
        None,
        CancellationToken::new(),
    ));
    let result = with_tool_scope(
        scope,
        orchestration.execute(&ToolCallRequest {
            call_id: "dispatch-once".to_string(),
            normalized_name: tool_names::SESSION_SEND.to_string(),
            arguments_json:
                r#"{"agent":"worker","title":"crash-once","message":"unreachable","purpose":"explore"}"#
                    .to_string(),
        }),
    )
    .await;
    let message = match result {
        Err(error) => Some(format!(
            "crash-host direct dispatch failed before the barrier: {error}\n"
        )),
        Ok(outcome) if !outcome.ok => Some(format!(
            "crash-host direct dispatch was refused before the barrier: {}\n",
            outcome.output_json
        )),
        Ok(_) => None,
    };
    if let Some(message) = message {
        std::fs::write(root.join("crash-host-error.txt"), &message).expect("crash-host error");
        eprint!("{message}");
        return;
    }
    let pending = orchestration
        .pending_children(&identity.task_id)
        .await
        .expect("pending child");
    for child in pending {
        let result = orchestration
            .spawn_worker_with_session(&child.task_id, None)
            .await;
        if let Err(error) = result {
            let message = format!("crash-host worker launch failed before the barrier: {error}\n");
            std::fs::write(root.join("crash-host-error.txt"), &message).expect("crash-host error");
            eprint!("{message}");
            return;
        }
    }
    let message = "crash-host returned before the launcher barrier\n";
    std::fs::write(root.join("crash-host-error.txt"), message).expect("crash-host error");
}

#[ignore = "worker-helper role started only by the helper launcher"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_helper() {
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).expect("worker pipe");
}
