// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-D T4-a: dispatch quota over real bridge processes (Issue #139 v1.3, Q-05).
//!
//! The brain is a scripted model-provider endpoint on the Chat track (the only engine whose
//! tool loop reaches the governed `sys_*` executor, as in T3); every child is started by the
//! production `LocalWorkerLauncher` as the real pinned ACP bridge process. The run path
//! launches the bare bridge and records fenced evidence; nothing prompts it, so this file
//! proves reservation, quota and process launch only. A launched process is not a child that
//! ran a turn (contract boundary).
//!
//! Platform: the brain turn reaches its provider in-process, so these rows need a host where
//! an in-process loopback connect works (Linux / WSL). On the Windows acceptance host that
//! connect times out and the rows are BLOCKED there (#139 v1.3).

// `p23_t3_dispatch.rs` is also compiled on its own by `tests/p23d_run.rs`, so it keeps a
// private copy of the shared provider fixture; this file loads that same file a second time.
#[allow(clippy::duplicate_mod)]
#[path = "../common/mod.rs"]
mod provider;

use std::sync::Arc;
use std::time::Duration;

use octog::adapters::engines::acp::worker::LocalWorkerLauncher;
use octog::bootstrap::composition_root::{RunOutcome, build_persistent_for_run, run_root};
use octog::bootstrap::config::{Config, LlmSettings};
use octog::contracts::orchestration::LaunchCommand;
use octog::contracts::ports::SessionOptions;
use octog::runtime::orchestration::Harnesses;
use octog::runtime::orchestration::tool_names;
use provider::{FakeProvider, Reply};
use sqlx::SqlitePool;
use tokio_util::sync::CancellationToken;

/// Harness id of the brain. It is not launched here: the brain is the scripted Chat engine.
const ROOT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nguardrails:\n  ask_timeout: 6\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";

const WORKER_YAML: &str = "spec_version: 1\nname: worker\ndescription: worker\nexecutor:\n  type: acp\n  config:\n    harness: {harness}\nprompt: worker\nos_env:\n  cwd: .\n";

/// Number of dispatches the brain asks for: the contracted default quota plus one.
const REQUESTED_DISPATCHES: usize = 7;

const DEFAULT_QUOTA: i64 = 6;

struct Fixture {
    _agents: tempfile::TempDir,
    _data: tempfile::TempDir,
    config: Config,
    pool: SqlitePool,
    provider: FakeProvider,
}

async fn fixture(harness: &str) -> Fixture {
    let agents = tempfile::TempDir::new().expect("agent dir");
    let peers = agents.path().join("agents");
    std::fs::create_dir_all(peers.join("worker")).expect("mkdir");
    std::fs::write(agents.path().join("config.yaml"), ROOT_YAML).expect("root yaml");
    std::fs::write(
        peers.join("worker/config.yaml"),
        WORKER_YAML.replace("{harness}", harness),
    )
    .expect("worker yaml");
    let agent_dir = agents.path().display().to_string().replace('\\', "/");
    let yaml = format!(
        concat!(
            "agent_defaults:\n",
            "  agent_dir: '{dir}'\n",
            "  standing_authorization_purpose: implement\n",
            "  standing_authorization_tools:\n",
            "    - sys_session_send\n",
            "  standing_authorization_ttl_secs: 3600\n"
        ),
        dir = agent_dir
    );
    let data = tempfile::TempDir::new().expect("data dir");
    let provider = FakeProvider::start(replies()).await;
    let config = Config::new(data.path())
        .with_signal_sources_yaml(&yaml)
        .expect("config")
        .with_llm(LlmSettings {
            base_url: provider.base_url(),
            model: "scripted".to_string(),
            api_key_env: None,
            provider: "openai".to_string(),
        });
    let pool = octog::adapters::storage::sqlite::open(&config.database_path())
        .await
        .expect("open database");
    Fixture {
        _agents: agents,
        _data: data,
        config,
        pool,
        provider,
    }
}

/// The brain asks for seven dispatches in one tool-call reply, then answers the tool results.
fn replies() -> Vec<Reply> {
    let calls: Vec<_> = (1..=REQUESTED_DISPATCHES)
        .map(|index| {
            serde_json::json!({
                "index": index - 1,
                "id": format!("c{index}"),
                "function": {
                    "name": tool_names::SESSION_SEND,
                    "arguments": format!(
                        r#"{{"agent":"worker","title":"slot-{index}","message":"look","purpose":"explore"}}"#
                    )
                }
            })
        })
        .collect();
    let first = serde_json::json!({
        "choices": [{
            "delta": { "tool_calls": calls },
            "finish_reason": "tool_calls"
        }]
    })
    .to_string();
    let done = serde_json::json!({
        "choices": [{ "delta": { "content": "dispatched" }, "finish_reason": "stop" }]
    })
    .to_string();
    let summary = serde_json::json!({
        "choices": [{ "delta": { "content": "summary" }, "finish_reason": "stop" }]
    })
    .to_string();
    vec![
        Reply::Sse(vec![first]),
        Reply::Sse(vec![done]),
        Reply::Sse(vec![summary]),
    ]
}

/// The production launcher over the real pinned bridge of `harness`, with the same
/// environment allowlist the ACP engine gives a bridge it starts.
fn bridge_launcher(harness: &str, package: &str) -> Arc<LocalWorkerLauncher> {
    Arc::new(LocalWorkerLauncher::new([(
        harness.to_string(),
        LaunchCommand {
            executable: "npx".to_string(),
            arguments: vec!["-y".to_string(), package.to_string()],
            env_allowlist: vec!["npm_config_cache".to_string()],
            vendor: None,
        },
    )]))
}

fn brain_options() -> SessionOptions {
    SessionOptions {
        role: octog::contracts::ports::SessionRole::Brain,
        permission_mode: octog::contracts::ports::PermissionMode::Default,
        track: octog::contracts::models::Track::Chat,
        workdir: ".".to_string(),
        ..SessionOptions::default()
    }
}

async fn ledger(pool: &SqlitePool, root: &str) -> String {
    let tasks: Vec<(String, String)> =
        sqlx::query_as("SELECT id, status FROM tasks WHERE id = ? ORDER BY created_at, id")
            .bind(root)
            .fetch_all(pool)
            .await
            .expect("tasks");
    let sends: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT status, result FROM operations WHERE tool_name = 'sys_session_send' AND task_id = ? ORDER BY created_at, rowid",
    )
    .bind(root)
    .fetch_all(pool)
    .await
    .expect("sends");
    let dispatches: Vec<(String, String)> = sqlx::query_as(
        "SELECT d.child_task_id, o.status FROM dispatches d JOIN operations o ON o.id = d.operation_id ORDER BY d.seq",
    )
    .fetch_all(pool)
    .await
    .expect("dispatches");
    let quota: Vec<(String, i64)> = sqlx::query_as(
        "SELECT parent_attempt_id, used FROM dispatch_quota WHERE parent_task_id = ?",
    )
    .bind(root)
    .fetch_all(pool)
    .await
    .expect("quota");
    let processes: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT child_task_id, pid, process_start FROM child_processes ORDER BY child_task_id",
    )
    .fetch_all(pool)
    .await
    .expect("processes");
    format!(
        "tasks {tasks:?}; sends {sends:?}; dispatches {dispatches:?}; quota {quota:?}; processes {processes:?}"
    )
}

async fn run(harness: &str, package: &str) -> (Fixture, RunOutcome) {
    let fx = fixture(harness).await;
    let harnesses = Harnesses::Run(std::collections::BTreeMap::from([(
        harness.to_string(),
        octog::contracts::harness::ReadinessStatus::Ready,
    )]));
    let (composition, _publisher) = build_persistent_for_run(
        &fx.config,
        harnesses,
        Some(bridge_launcher(harness, package)
            as Arc<dyn octog::contracts::orchestration::WorkerLauncher>),
    )
    .await
    .expect("composition");
    let outcome = tokio::time::timeout(
        Duration::from_secs(90),
        run_root(
            &composition,
            brain_options(),
            "exercise the dispatch quota",
            CancellationToken::new(),
        ),
    )
    .await
    .expect("the run ends on its own")
    .expect("run");
    (fx, outcome)
}

macro_rules! q05_row {
    ($name:ident, $harness:literal, $package:literal) => {
        #[tokio::test]
        #[ignore = "requires npx and the pinned bridge pre-warmed in npm_config_cache"]
        async fn $name() {
            if std::env::var_os("npm_config_cache").is_none() {
                panic!("set npm_config_cache to a cache holding the pinned bridge");
            }
            let (fx, outcome) = run($harness, $package).await;
            let root: String = sqlx::query_scalar("SELECT id FROM tasks WHERE id LIKE 'run.%'")
                .fetch_one(&fx.pool)
                .await
                .expect("root task");

            // Exactly six children were admitted; the seventh never became a Task.
            let children: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM subtasks WHERE parent_task_id = ?")
                .bind(&root)
                .fetch_one(&fx.pool)
                .await
                .expect("children");
            assert_eq!(
                children, DEFAULT_QUOTA,
                "six admitted children, no seventh: {}",
                ledger(&fx.pool, &root).await
            );

            // The quota of one parent Attempt is exhausted and was not lowered.
            let quota: Vec<(String, i64)> = sqlx::query_as(
                "SELECT parent_attempt_id, used FROM dispatch_quota WHERE parent_task_id = ?",
            )
            .bind(&root)
            .fetch_all(&fx.pool)
            .await
            .expect("quota");
            assert_eq!(quota.len(), 1, "one quota row: {quota:?}");
            assert_eq!(quota[0].1, DEFAULT_QUOTA, "quota_used is the default 6");
            let foreign_children: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM subtasks WHERE parent_task_id = ? AND parent_attempt_id != ?",
            )
            .bind(&root)
            .bind(&quota[0].0)
            .fetch_one(&fx.pool)
            .await
            .expect("foreign children");
            assert_eq!(foreign_children, 0, "every dispatch came from one parent Attempt");

            // The first seven rows are the brain's governed tool calls: six Succeeded, one
            // Failed carrying the typed refusal. Later rows with the same tool_name are the
            // `spawn_worker` dispatch records of the admitted children, not brain calls.
            let sends: Vec<(String, Option<String>)> = sqlx::query_as(
                "SELECT status, result FROM operations WHERE tool_name = 'sys_session_send' AND task_id = ? ORDER BY created_at, rowid",
            )
            .bind(&root)
            .fetch_all(&fx.pool)
            .await
            .expect("sends");
            assert!(sends.len() >= REQUESTED_DISPATCHES, "all seven calls reached the governed executor: {sends:?}");
            let calls = &sends[..REQUESTED_DISPATCHES];
            let succeeded = calls.iter().filter(|(status, _)| status == "Succeeded").count();
            let refused: Vec<_> = calls.iter().filter(|(status, _)| status == "Failed").collect();
            assert_eq!(succeeded, DEFAULT_QUOTA as usize, "six admitted dispatches: {calls:?}");
            assert_eq!(refused.len(), 1, "exactly one refusal: {sends:?}");
            let result = refused[0].1.as_deref().unwrap_or_default();
            let parsed: serde_json::Value = serde_json::from_str(&result).expect("tool result is JSON");
            assert_eq!(
                parsed["error"],
                "dispatch quota exhausted: 6/6 used",
                "the typed CreateChildRefusal::QuotaExhausted text, nothing else: {result}"
            );

            // Every admitted child was started through `spawn_worker`: six dispatch rows, each
            // bound to a Succeeded operation (written after the process identity), and none
            // for the refused seventh child.
            let launches: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM dispatches d JOIN operations o ON o.id = d.operation_id
                 WHERE d.parent_task_id = ? AND o.status = 'Succeeded' AND o.result IS NULL",
            )
            .bind(&root)
            .fetch_one(&fx.pool)
            .await
            .expect("launches");
            assert_eq!(launches, DEFAULT_QUOTA, "one recorded launch per admitted child");

            // Six dispatch rows, none for the seventh, and each one is bound to exactly one
            // process identity of the same child and operation: the chain
            // dispatch -> operation -> child_processes must hold row by row, not only in count.
            let processes: Vec<(String, i64, String)> = sqlx::query_as(
                "SELECT d.child_task_id, cp.pid, cp.process_start
                 FROM dispatches d
                 JOIN child_processes cp ON cp.operation_id = d.operation_id
                 WHERE d.parent_task_id = ? AND cp.child_task_id = d.child_task_id
                 ORDER BY d.seq",
            )
            .bind(&root)
            .fetch_all(&fx.pool)
            .await
            .expect("processes");
            let dispatches: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dispatches WHERE parent_task_id = ?")
                .bind(&root)
                .fetch_one(&fx.pool)
                .await
                .expect("dispatches");
            assert_eq!(dispatches, DEFAULT_QUOTA, "six dispatch rows, none for the seventh");
            assert_eq!(processes.len() as i64, DEFAULT_QUOTA, "six processes: {processes:?}");
            let linked_children: std::collections::BTreeSet<&str> =
                processes.iter().map(|(child, _, _)| child.as_str()).collect();
            assert_eq!(
                linked_children.len(),
                DEFAULT_QUOTA as usize,
                "every dispatch is bound to the process identity of its own child: {processes:?}"
            );
            let distinct: std::collections::BTreeSet<i64> = processes.iter().map(|(_, pid, _)| *pid).collect();
            assert_eq!(distinct.len(), DEFAULT_QUOTA as usize, "six distinct processes");
            #[cfg(target_os = "linux")]
            for (_, pid, start) in &processes {
                assert!(!start.is_empty(), "pid {pid} carries its /proc start time");
            }
            // The refusal reached the model as the tool result of the seventh call only: the
            // tool message with `tool_call_id = c7` carries it, and the six admitted results
            // are the tool messages of `c1`..`c6`.
            let requests = fx.provider.requests();
            assert!(requests.len() >= 2, "the brain ran a turn after the tool results");
            let tool_messages: Vec<(String, String)> = requests[1]["messages"]
                .as_array()
                .expect("messages")
                .iter()
                .filter(|message| message["role"] == "tool")
                .map(|message| {
                    (
                        message["tool_call_id"].as_str().unwrap_or_default().to_string(),
                        message["content"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect();
            assert_eq!(
                tool_messages.len(),
                REQUESTED_DISPATCHES,
                "one tool result per call: {tool_messages:?}"
            );
            let ids: std::collections::BTreeSet<&str> = tool_messages.iter().map(|(id, _)| id.as_str()).collect();
            let expected: std::collections::BTreeSet<String> =
                (1..=REQUESTED_DISPATCHES).map(|index| format!("c{index}")).collect();
            let expected: std::collections::BTreeSet<&str> = expected.iter().map(String::as_str).collect();
            assert_eq!(ids, expected, "one result for each of c1..c7, none repeated: {tool_messages:?}");
            // The six admitted results name the six children that were actually dispatched,
            // one each: the brain was told about every child it created and nothing else.
            let mut admitted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for (id, content) in &tool_messages {
                if id == "c7" {
                    assert_eq!(
                        content,
                        r#"{"error":"dispatch quota exhausted: 6/6 used"}"#,
                        "the seventh result is the typed refusal"
                    );
                } else {
                    let result: serde_json::Value = serde_json::from_str(content).expect("JSON result");
                    let child = result["child_task_id"].as_str().unwrap_or_default().to_string();
                    assert!(!child.is_empty(), "the admitted result of {id} names its child: {content}");
                    admitted.insert(child);
                }
            }
            let dispatched: std::collections::BTreeSet<String> =
                linked_children.iter().map(|child| child.to_string()).collect();
            assert_eq!(
                admitted, dispatched,
                "the admitted results name exactly the six dispatched children, one each"
            );
            let RunOutcome::Completed { summary, .. } = outcome else {
                panic!("the brain finished its turn: {}", ledger(&fx.pool, &root).await);
            };
            assert_eq!(summary, "summary", "the brain produced its final answer");
        }
    };
}

q05_row!(
    q05_codex_seventh_dispatch_is_refused_by_the_quota,
    "codex-native",
    "@agentclientprotocol/codex-acp@2.14.1"
);
q05_row!(
    q05_claude_seventh_dispatch_is_refused_by_the_quota,
    "claude-native",
    "@agentclientprotocol/claude-agent-acp@0.117.1"
);
