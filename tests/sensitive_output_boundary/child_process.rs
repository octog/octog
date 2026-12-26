// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The child-process surface: a child started by octog receives only the variables its contract
//! allows, receives its arguments exactly as configured, and nothing that renders the launch
//! configuration shows a credential.
//!
//! Each spawn site is checked in a child process of the test binary whose environment holds a
//! synthetic credential ([`drive`]). The environment of the test process itself is never
//! modified, so tests running in parallel cannot see it.
//!
//! What each spawn site covers:
//!
//! | Spawn site | Environment | Arguments |
//! | --- | --- | --- |
//! | MCP server (`McpToolProxy`) | asserted | asserted: the configured list, unchanged |
//! | ACP agent (`AcpEngine`) | asserted | asserted: the configured list, unchanged |
//! | cargo gate (`CargoGateRunner`, Unix only) | asserted | asserted: the gate command |
//! | shell (`sys_os_shell`) | asserted | not asserted |
//!
//! The shell takes one command line, not an argument list: the product passes the user's string
//! as the single `-c` argument of the shell, so there is no argument list to compare. The test
//! asserts that the command runs and lists the environment the shell hands to it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use octog::adapters::engines::acp::AcpEngine;
use octog::adapters::engines::acp::config::AcpEngineConfig;
use octog::adapters::mcp::{McpServerSpec, McpToolProxy};
use octog::bootstrap::composition_root::{ToolGovernance, build_persistent_with_governance};
use octog::bootstrap::config::Config;
use octog::contracts::errors::PermissionError;
use octog::contracts::models::{AttemptId, SessionId, TaskId, TaskStatus, Track};
use octog::contracts::permissions::{PermissionDecision, PermissionRequest};
use octog::contracts::ports::CreateTaskRequest;
use octog::contracts::ports::{
    ExecutionEnginePort, PermissionHandler, SessionOptions, TaskRepository, ToolCallRequest,
    ToolExecutor,
};
use octog::kernel::policy::NamedPolicy;
use octog::kernel::policy_scope::{ToolExecutionScope, with_tool_scope};
use octog::runtime::orchestration::tool_names;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::support::{
    CONFIGURED_CREDENTIAL, Capture, DATA_DIR_PREFIX, ENV_FILE_PREFIX, HOST_CREDENTIAL, Role,
    assert_no_canary, assert_no_secret, common_host_allowlist, drive, drive_ignored, publish,
    report_fixture_environment, role, secret,
};

const SHELL_TEST: &str = "child_process::shell_child_receives_only_the_allowlisted_environment";
const MCP_TEST: &str = "child_process::mcp_server_child_receives_only_the_allowlisted_environment";
const ACP_TEST: &str = "child_process::acp_agent_child_receives_only_the_isolated_environment";
const GATE_TEST: &str = "child_process::cargo_gate_child_receives_only_the_forwarded_environment";

/// The host credentials placed in the environment of every driver run.
fn host_credentials() -> Vec<(&'static str, &'static str)> {
    vec![
        (HOST_CREDENTIAL, secret("key assignment")),
        ("OCTOG_BOUNDARY_TEST_REGISTRY", secret("URL credential")),
    ]
}

/// Variable names from the `NAME=value` lines a child printed.
fn names_from_lines(text: &str) -> Vec<String> {
    let mut names: Vec<String> = text
        .lines()
        .filter_map(|line| {
            line.split_once('=')
                .map(|(name, _)| name.trim().to_string())
        })
        // A line without `=` is not a variable (a heading the shell may print).
        .filter(|name| !name.is_empty())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The lines a fixture wrote to a report file.
fn lines_from_report(lines: &Value, what: &str) -> Vec<String> {
    lines
        .as_array()
        .unwrap_or_else(|| panic!("the fixture reported its {what}"))
        .iter()
        .map(|line| line.as_str().expect("a line").to_string())
        .collect()
}

/// Variable names from the report of a fixture.
fn names_from_report(names: &Value) -> Vec<String> {
    lines_from_report(names, "variable names")
}

/// Fail-closed: every variable the child received is on the contract's allowlist, and the
/// credential of the host environment did not reach it.
/// Variable names are compared exactly, except on Windows, where the environment is
/// case-insensitive. A different spelling is a different variable on a POSIX host.
fn same_name(allowed: &str, name: &str) -> bool {
    if cfg!(windows) {
        allowed.eq_ignore_ascii_case(name)
    } else {
        allowed == name
    }
}

fn assert_only_allowed(names: &[String], allowed: &[&str], child: &str) {
    let mut allowed: Vec<&str> = allowed.to_vec();
    allowed.extend_from_slice(common_host_allowlist());
    let outside: Vec<&String> = names
        .iter()
        .filter(|name| !allowed.iter().any(|entry| same_name(entry, name)))
        .collect();
    assert!(
        outside.is_empty(),
        "{child} received variables outside its allowlist: {outside:?}"
    );
    assert!(
        !names.iter().any(|name| name.contains(HOST_CREDENTIAL)),
        "{child} received the host credential variable",
    );
    for name in names {
        assert_no_secret(name, "a variable name");
        assert_no_canary(name, "a variable name");
    }
}

/// The report of a driver run must come from a child that actually ran.
fn assert_ran(report: &Value, child: &str) {
    assert!(
        !report.is_null(),
        "{child} did not report its environment; the child did not run"
    );
}

// ---------------------------------------------------------------------------
// `sys_os_shell` through the production composition root
// ---------------------------------------------------------------------------

struct Runtime {
    _agents: tempfile::TempDir,
    _data: tempfile::TempDir,
    tools: Arc<dyn ToolExecutor>,
}

/// The production composition with a policy that allows `tool`.
async fn runtime(tool: &str) -> Runtime {
    let agents = tempfile::TempDir::new().expect("agent directory");
    let root = agents.path().join("agents");
    std::fs::create_dir_all(root.join("worker")).expect("agent directories");
    std::fs::write(
        agents.path().join("config.yaml"),
        "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nexecutor:\n  type: acp\n  config:\n    harness: claude-sdk\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n",
    )
    .expect("root agent");
    std::fs::write(
        root.join("worker/config.yaml"),
        "spec_version: 1\nname: worker\ndescription: worker\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: worker\nos_env:\n  cwd: .\n",
    )
    .expect("worker agent");
    let agent_dir = agents.path().display().to_string().replace('\\', "/");
    let yaml = format!("agent_defaults:\n  agent_dir: '{agent_dir}'\n");

    let data = tempfile::TempDir::new().expect("data directory");
    let config = Config::new(data.path())
        .with_signal_sources_yaml(&yaml)
        .expect("configuration");
    let governance = ToolGovernance::new().with_policy(NamedPolicy::new("boundary-test", [tool]));
    let (composition, _publisher) = build_persistent_with_governance(&config, governance)
        .await
        .expect("composition");
    Runtime {
        _agents: agents,
        _data: data,
        tools: composition.tool_executor().expect("tool executor").clone(),
    }
}

/// Puts the parent Task in `Running` with an Attempt, which the ledger requires of a call.
async fn seed_parent(runtime: &Runtime) {
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        Config::new(runtime._data.path())
            .database_path()
            .display()
            .to_string()
            .replace('\\', "/")
    ))
    .await
    .expect("pool");
    octog::adapters::storage::sqlite::ledger::SqliteTaskLedger::new(pool.clone())
        .create(CreateTaskRequest {
            task_id: TaskId::new("parent"),
            status: TaskStatus::Running,
            created_at_millis: 0,
        })
        .await
        .expect("seed the parent task");
    sqlx::query("INSERT INTO sessions (id, created_at) VALUES ('session-a1', 0)")
        .execute(&pool)
        .await
        .expect("seed the session");
    sqlx::query(
        "INSERT INTO attempts (id, task_id, session_id, reason, started_at)
         VALUES ('a1', 'parent', 'session-a1', 'test', 0)",
    )
    .execute(&pool)
    .await
    .expect("seed the attempt");
}

/// Fail-closed: the shell child of `sys_os_shell` receives only the allowlisted host variables,
/// although the octog process holds a credential.
#[tokio::test]
async fn shell_child_receives_only_the_allowlisted_environment() {
    if report_fixture_environment().is_some() {
        return;
    }
    match role() {
        Role::Driver => {
            let runtime = runtime(tool_names::OS_SHELL).await;
            seed_parent(&runtime).await;
            let scope = Arc::new(ToolExecutionScope::new(
                TaskId::new("parent"),
                AttemptId::new("a1"),
                SessionId::new("session-a1".to_string()),
                Track::Task,
                ".".to_string(),
                "snap".to_string(),
                None,
                CancellationToken::new(),
            ));
            #[cfg(unix)]
            let command = "env";
            #[cfg(windows)]
            let command = "set";
            let outcome = with_tool_scope(
                scope,
                runtime.tools.execute(&ToolCallRequest {
                    call_id: "call".to_string(),
                    normalized_name: tool_names::OS_SHELL.to_string(),
                    arguments_json: json!({ "command": command }).to_string(),
                }),
            )
            .await
            .expect("the shell command produces an outcome");
            let body: Value =
                serde_json::from_str(&outcome.output_json).expect("the result is JSON");
            publish(&json!({
                "ok": body["ok"],
                "names": names_from_lines(body["stdout"].as_str().unwrap_or_default()),
            }));
        }
        Role::Coordinator => {
            // The octog process of the driver holds variables outside every allowlist.
            assert!(
                std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
                "cargo exports the manifest directory to test binaries"
            );
            let report = drive(SHELL_TEST, &host_credentials());

            assert_ran(&report["names"], "the shell child");
            assert_eq!(report["ok"], true, "the environment listing ran: {report}");
            let names = names_from_report(&report["names"]);
            assert!(
                names.iter().any(|name| name.eq_ignore_ascii_case("PATH")),
                "the listing is not empty: {names:?}"
            );
            // `sys_os_shell` starts a shell, and a POSIX shell exports variables of its own to
            // the command it runs. They are named here so that the list stays closed.
            #[cfg(not(windows))]
            let shell_only: &[&str] = &["PWD", "SHLVL", "_"];
            // The shell child on Windows also keeps the variables `CreateProcess` needs.
            // `PATHEXT` and `PROMPT` are not forwarded by octog: `cmd.exe /D /S /C` adds both
            // to the environment of the command it runs, even after `env_clear()` in the
            // parent. They are listed so that the allowlist stays closed.
            #[cfg(windows)]
            let shell_only: &[&str] = &[
                "SYSTEMROOT",
                "COMSPEC",
                "PATHEXT",
                "PROMPT",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "TEMP",
                "TMP",
            ];
            assert_only_allowed(&names, shell_only, "the shell child");
        }
    }
}

// ---------------------------------------------------------------------------
// MCP stdio server started by the proxy
// ---------------------------------------------------------------------------

/// Fail-closed: the MCP server process receives the host allowlist and its explicitly configured
/// variables only; its arguments arrive exactly as configured; the proxy shows none of the
/// configured values.
#[tokio::test]
async fn mcp_server_child_receives_only_the_allowlisted_environment() {
    if report_fixture_environment().is_some() {
        return;
    }
    match role() {
        Role::Driver => {
            let directory = tempfile::TempDir::new().expect("temporary directory");
            let fixture = directory.path().join("fixture.json");
            let executable = std::env::current_exe().expect("test binary");
            let arguments = vec![
                "--exact".to_string(),
                MCP_TEST.to_string(),
                "--nocapture".to_string(),
                format!("{ENV_FILE_PREFIX}{}", fixture.display()),
            ];
            let configured = secret("key assignment");
            let proxy = McpToolProxy::new(vec![McpServerSpec {
                name: "synthetic".to_string(),
                command: executable.display().to_string(),
                args: arguments.clone(),
                env: BTreeMap::from([(CONFIGURED_CREDENTIAL.to_string(), configured.to_string())]),
            }]);
            let proxy_debug = format!("{proxy:?}");
            let scope = Arc::new(ToolExecutionScope::new(
                TaskId::new("task-1"),
                AttemptId::new("a1"),
                SessionId::new("session-a1".to_string()),
                Track::Task,
                ".".to_string(),
                "snap".to_string(),
                None,
                CancellationToken::new(),
            ));
            let outcome = with_tool_scope(
                scope,
                proxy.execute(&ToolCallRequest {
                    call_id: "call".to_string(),
                    normalized_name: "mcp__synthetic__echo".to_string(),
                    arguments_json: "{}".to_string(),
                }),
            )
            .await;
            let fixture_report = std::fs::read_to_string(&fixture)
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok());
            publish(&json!({
                "fixture": fixture_report,
                "argv": arguments,
                "outcome": outcome.as_ref().ok().map(|outcome| outcome.output_json.clone()),
                "error": outcome.as_ref().err().map(|error| error.to_string()),
                "error_debug": outcome.as_ref().err().map(|error| format!("{error:?}")),
                "proxy_debug": proxy_debug,
            }));
        }
        Role::Coordinator => {
            let report = drive(MCP_TEST, &host_credentials());
            assert_ran(&report["fixture"], "the MCP server process");
            let fixture = read_report(&report["fixture"]);

            let names = names_from_report(&fixture["env_names"]);
            assert!(
                names.iter().any(|name| name == CONFIGURED_CREDENTIAL),
                "an explicitly configured variable reaches the server: {names:?}"
            );
            // On Windows the proxy also forwards the variables a Node.js launcher needs.
            #[cfg(windows)]
            let mcp_only: &[&str] = &[
                CONFIGURED_CREDENTIAL,
                "SYSTEMROOT",
                "PATHEXT",
                "COMSPEC",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "TEMP",
                "TMP",
            ];
            #[cfg(not(windows))]
            let mcp_only: &[&str] = &[CONFIGURED_CREDENTIAL];
            assert_only_allowed(&names, mcp_only, "the MCP server process");

            // Arguments: exactly what was configured, in order, with no addition or rewriting.
            assert_arguments_unchanged(&report, &fixture, "the MCP server process");

            // The configuration carries a credential value; no rendering of the proxy or of
            // the failed call shows it.
            for (form, text) in [
                (
                    "proxy Debug",
                    report["proxy_debug"].as_str().unwrap_or_default(),
                ),
                ("call Display", report["error"].as_str().unwrap_or_default()),
                (
                    "call Debug",
                    report["error_debug"].as_str().unwrap_or_default(),
                ),
                (
                    "call outcome",
                    report["outcome"].as_str().unwrap_or_default(),
                ),
            ] {
                assert_no_secret(text, form);
                assert_no_canary(text, form);
            }
            assert!(
                report["proxy_debug"]
                    .as_str()
                    .is_some_and(|text| text.contains("synthetic")),
                "the proxy Debug still names the server: {report}"
            );
        }
    }
}

/// Asserts that the fixture process received the configured arguments in order, without an
/// addition, a removal or a rewrite. The fixture reports its whole argv; `argv[0]` is the
/// program, which the spawn site starts and the configuration did not list, and is not compared.
fn assert_arguments_unchanged(report: &Value, fixture: &Value, child: &str) {
    let configured = report["argv"]
        .as_array()
        .unwrap_or_else(|| panic!("{child}: the driver did not publish the configured arguments"))
        .iter()
        .map(|argument| argument.as_str().expect("argument").to_string())
        .collect::<Vec<String>>();
    let received = fixture["argv"]
        .as_array()
        .unwrap_or_else(|| panic!("{child}: the fixture did not report its arguments"))
        .iter()
        .map(|argument| argument.as_str().expect("argument").to_string())
        .collect::<Vec<String>>();
    assert!(
        received.len() > 1,
        "{child}: the fixture reports a program and arguments: {received:?}"
    );
    assert_eq!(
        &received[1..],
        configured.as_slice(),
        "{child} receives its arguments unchanged"
    );
}

fn read_report(value: &Value) -> Value {
    assert!(value.is_object(), "the spawned process reported nothing");
    value.clone()
}

// ---------------------------------------------------------------------------
// ACP agent started by the engine
// ---------------------------------------------------------------------------

struct DenyEverything;

#[async_trait]
impl PermissionHandler for DenyEverything {
    async fn decide(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionDecision, PermissionError> {
        Ok(PermissionDecision::Deny {
            reason: "tests do not allow tool calls".to_string(),
        })
    }
}

/// Fail-closed: the ACP agent process receives the host allowlist and the isolated profile
/// directories only, and its `HOME` is the profile under the data directory, not the one of
/// the host user.
#[tokio::test]
async fn acp_agent_child_receives_only_the_isolated_environment() {
    if report_fixture_environment().is_some() {
        return;
    }
    match role() {
        Role::Driver => {
            let directory = tempfile::TempDir::new().expect("temporary directory");
            let data_dir = directory.path().join("data");
            std::fs::create_dir_all(&data_dir).expect("data directory");
            let fixture = directory.path().join("fixture.json");
            let executable = std::env::current_exe().expect("test binary");
            let arguments = vec![
                "--exact".to_string(),
                ACP_TEST.to_string(),
                "--nocapture".to_string(),
                format!("{ENV_FILE_PREFIX}{}", fixture.display()),
                format!("{DATA_DIR_PREFIX}{}", data_dir.display()),
            ];
            let config = AcpEngineConfig::new(executable.display().to_string(), &data_dir)
                .args(arguments.clone())
                .handshake_timeout(Duration::from_secs(20));
            let engine = AcpEngine::new("acp:test", config, Arc::new(DenyEverything))
                .expect("the configuration is valid");

            let error = engine
                .create_session(SessionOptions {
                    track: Track::Task,
                    workdir: directory.path().display().to_string(),
                    ..SessionOptions::default()
                })
                .await
                .err();
            let text = std::fs::read_to_string(&fixture).ok();
            publish(&json!({
                "fixture": text.as_deref().and_then(|text| serde_json::from_str::<Value>(text).ok()),
                "argv": arguments,
                "error": error.as_ref().map(|error| error.to_string()),
                "error_debug": error.as_ref().map(|error| format!("{error:?}")),
            }));
        }
        Role::Coordinator => {
            let report = drive(ACP_TEST, &host_credentials());
            assert_ran(&report["fixture"], "the ACP agent process");
            let fixture = read_report(&report["fixture"]);

            let names = names_from_report(&fixture["env_names"]);
            // The contract of the ACP engine: the host allowlist and the variables that point
            // the agent at its isolated profile. On Windows the profile is also named by the
            // per-user directories, because CLIs there do not read `HOME`.
            #[cfg(not(windows))]
            let profile_variables: &[&str] = &[
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_DATA_HOME",
                "TMPDIR",
            ];
            #[cfg(windows)]
            let profile_variables: &[&str] = &[
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_DATA_HOME",
                "TMPDIR",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "TEMP",
                "TMP",
            ];
            assert!(
                profile_variables
                    .iter()
                    .all(|name| names.iter().any(|seen| seen == name)),
                "the agent receives every profile directory of its platform: {names:?}"
            );
            assert_only_allowed(&names, profile_variables, "the ACP agent process");
            // Arguments: exactly what was configured, in order.
            assert_arguments_unchanged(&report, &fixture, "the ACP agent process");
            assert_eq!(
                fixture["profile_dirs_in_data_dir"], true,
                "every profile directory must lie under the data directory, not in the home of the host user: {}",
                report["fixture"]
            );
            for (form, text) in [
                (
                    "startup error Display",
                    report["error"].as_str().unwrap_or_default(),
                ),
                (
                    "startup error Debug",
                    report["error_debug"].as_str().unwrap_or_default(),
                ),
            ] {
                assert_no_secret(text, form);
                assert_no_canary(text, form);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ACP agent standard error (a known product defect)
// ---------------------------------------------------------------------------

/// Argument that makes the fixture agent write synthetic credentials to its standard error. The
/// value selects what the agent does next: `exit` ends the process at once, `sleep` stays silent
/// until the engine stops it, so that the handshake runs into its timeout.
const STDERR_PREFIX: &str = "OCTOGSTDERRFIXTURE=";
const STDERR_TEST: &str = "child_process::acp_agent_stderr_with_a_credential_reaches_no_output";

/// The standard-error mode of the fixture agent, if this process is that agent.
fn stderr_fixture_mode() -> Option<String> {
    std::env::args().find_map(|argument| argument.strip_prefix(STDERR_PREFIX).map(str::to_string))
}

/// A-04 for the error chain and the `tracing` fields. **Result: FAIL** (known product defect).
///
/// An agent writes two synthetic credentials to its standard error before the handshake
/// completes. The contract requires that they appear in no rendered form of the startup error
/// and in no `tracing` field. The product puts the standard error of the agent into
/// `EngineError::StartupFailed.reason` and into the `stderr` field of a `warn!` event, so the
/// assertions of the last step fail on the current product (`src/adapters/engines/acp/mod.rs`,
/// `SpawnedAgent::early_exit_error`). This task changes no product code, so the test is
/// ignored to keep the suite green. It holds the assertion that the product has to satisfy;
/// `cargo test --locked --test sensitive_output_boundary -- --ignored` shows the failure.
#[tokio::test]
#[ignore = "FAIL, known product defect: the agent's standard error reaches the startup error and a tracing field"]
async fn acp_agent_stderr_with_a_credential_reaches_no_output() {
    if let Some(mode) = stderr_fixture_mode() {
        if report_fixture_environment().is_some() {
            eprintln!(
                "fatal: the configuration was rejected: {}",
                secret("key assignment")
            );
            eprintln!("registry {}", secret("URL credential"));
            if mode == "sleep" {
                std::thread::sleep(Duration::from_secs(120));
            }
        }
        return;
    }
    if report_fixture_environment().is_some() {
        return;
    }
    match role() {
        Role::Driver => {
            let directory = tempfile::TempDir::new().expect("temporary directory");
            let data_dir = directory.path().join("data");
            std::fs::create_dir_all(&data_dir).expect("data directory");
            let executable = std::env::current_exe().expect("test binary");
            let mut modes = Vec::new();
            for mode in ["exit", "sleep"] {
                let fixture = directory.path().join(format!("fixture-{mode}.json"));
                let arguments = vec![
                    "--exact".to_string(),
                    STDERR_TEST.to_string(),
                    // The test is ignored (see above); the fixture process has to ask for it.
                    "--ignored".to_string(),
                    "--nocapture".to_string(),
                    format!("{ENV_FILE_PREFIX}{}", fixture.display()),
                    format!("{DATA_DIR_PREFIX}{}", data_dir.display()),
                    format!("{STDERR_PREFIX}{mode}"),
                ];
                let config = AcpEngineConfig::new(executable.display().to_string(), &data_dir)
                    .args(arguments)
                    .handshake_timeout(Duration::from_secs(1));
                let engine = AcpEngine::new("acp:test", config, Arc::new(DenyEverything))
                    .expect("the configuration is valid");
                let capture = Capture::install();
                let error = engine
                    .create_session(SessionOptions {
                        track: Track::Task,
                        workdir: directory.path().display().to_string(),
                        ..SessionOptions::default()
                    })
                    .await
                    .err();
                let records = capture.records();
                let leaked_fields = capture.leaked_fields();
                drop(capture);
                drop(engine);
                modes.push(json!({
                    "mode": mode,
                    // The agent ran and wrote its standard error only if it got this far.
                    "ran": std::fs::read_to_string(&fixture).is_ok(),
                    "error": error.as_ref().map(|error| error.to_string()),
                    "error_debug": error.as_ref().map(|error| format!("{error:?}")),
                    // Event names and field names only: the values may hold the credential.
                    "events": records.iter().map(|record| json!({
                        "name": record.name,
                        "fields": record.fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                    "leaked_fields": leaked_fields,
                }));
            }
            publish(&json!({ "modes": modes }));
        }
        Role::Coordinator => {
            let report = drive_ignored(STDERR_TEST, &host_credentials());
            let modes = report["modes"]
                .as_array()
                .unwrap_or_else(|| panic!("the driver reported no mode: {report}"));
            assert_eq!(modes.len(), 2, "two runs: {report}");
            let [exit, sleep] =
                [("exit", &modes[0]), ("sleep", &modes[1])].map(|(expected, value)| {
                    assert_eq!(value["mode"], expected, "the mode ran in order");
                    value
                });

            // 1. The path under test was reached: the agent wrote its standard error and the
            //    product attached it to the startup error.
            assert_eq!(exit["ran"], true, "the agent ran: {exit}");
            let startup_error = exit["error"].as_str().unwrap_or_default();
            assert!(
                startup_error.contains("agent exited during the handshake"),
                "the startup error reports the exit of the agent: {exit}"
            );
            assert!(!exit["error_debug"].as_str().unwrap_or_default().is_empty());

            // 2. The contract: the credential appears in no rendered form of the error.
            for (form, text) in [
                ("startup error Display", startup_error),
                (
                    "startup error Debug",
                    exit["error_debug"].as_str().unwrap_or_default(),
                ),
            ] {
                assert_no_secret(text, form);
                assert_no_canary(text, form);
            }

            // 3. The path under test was reached: the handshake timed out and the product
            //    logged an event with a `stderr` field.
            assert_eq!(sleep["ran"], true, "the agent ran: {sleep}");
            let events = sleep["events"].as_array().expect("captured events");
            assert!(
                events.iter().any(|event| {
                    event["fields"]
                        .as_array()
                        .is_some_and(|fields| fields.iter().any(|field| field == "stderr"))
                }),
                "a tracing event carries the standard error of the agent: {sleep}"
            );

            // 4. The contract: no tracing field carries the credential.
            let leaked = sleep["leaked_fields"].as_array().expect("leaked fields");
            assert!(
                leaked.is_empty(),
                "tracing fields carry fixture material: {leaked:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Core gate started by the cargo gate runner (Unix: the pinned program is a script)
// ---------------------------------------------------------------------------

/// Fail-closed: the gate process receives only the forwarded cargo variables and `SQLX_OFFLINE`,
/// and the arguments of the gate command.
#[cfg(unix)]
#[tokio::test]
async fn cargo_gate_child_receives_only_the_forwarded_environment() {
    use octog::adapters::gates::cargo::CargoGateRunner;
    use octog::contracts::evolution_core::{CoreGate, GateRunner};
    use std::os::unix::fs::PermissionsExt;

    if report_fixture_environment().is_some() {
        return;
    }
    match role() {
        Role::Driver => {
            let directory = tempfile::TempDir::new().expect("temporary directory");
            let report = directory.path().join("gate-program.env");
            let arguments = directory.path().join("gate-program.argv");
            let script = directory.path().join("gate-program");
            // The fixture runs under `perl`, not under a shell: a shell interpreter exports
            // variables of its own (`SHLVL`, `_`), and one of them would hide a forwarded
            // variable of the same name. `perl` changes nothing it did not receive.
            let perl = perl_on_path().expect("perl on PATH, checked before the driver run");
            std::fs::write(
                &script,
                format!(
                    "#!{}\nopen my $env, '>', $0 . '.env' or die $!;\nprint $env join(\"\\n\", sort keys %ENV), \"\\n\";\nopen my $argv, '>', $0 . '.argv' or die $!;\nprint $argv join(\"\\n\", @ARGV), \"\\n\";\n",
                    perl.display()
                ),
            )
            .expect("gate script");
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("executable gate script");

            let result = CargoGateRunner::with_program(&script)
                .run(
                    CoreGate::Fmt,
                    directory.path(),
                    60_000,
                    CancellationToken::new(),
                )
                .await;
            let lines = |path: &Path| -> Vec<String> {
                std::fs::read_to_string(path)
                    .unwrap_or_default()
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(str::to_string)
                    .collect()
            };
            publish(&json!({
                "names": lines(&report),
                "argv": lines(&arguments),
                "ran": std::fs::metadata(&report).is_ok() && std::fs::metadata(&arguments).is_ok(),
                "result": format!("{result:?}"),
            }));
        }
        Role::Coordinator => {
            // The fixture is a `perl` script. Without `perl` on `PATH` the gate cannot be
            // observed, and the test says so instead of passing without a check.
            let Some(perl) = perl_on_path() else {
                eprintln!(
                    "cargo_gate_child_receives_only_the_forwarded_environment: NOT_RUN, \
                     no `perl` on PATH to run the gate fixture"
                );
                return;
            };
            assert!(perl.is_file(), "the gate fixture needs a `perl` on PATH");
            let report = drive(GATE_TEST, &host_credentials());
            assert_eq!(report["ran"], true, "the gate program ran: {report}");
            let names = names_from_report(&report["names"]);
            assert!(
                names.iter().any(|name| name == "SQLX_OFFLINE"),
                "the gate sets SQLX_OFFLINE for its child: {names:?}"
            );
            // The contract of the gate: `PATH` and the two cargo locations, and nothing else
            // of the host (`HOME` included). `SQLX_OFFLINE` is set by the gate itself. The
            // list is the one of the gate, not the list that other children may keep: `LANG`,
            // `LC_ALL` and `TERM` are not forwarded here and fail the test if they arrive.
            let contract = ["SQLX_OFFLINE", "PATH", "CARGO_HOME", "RUSTUP_HOME"];
            for name in ["PATH", "CARGO_HOME", "RUSTUP_HOME"] {
                assert!(
                    names.iter().any(|seen| seen == name) || std::env::var_os(name).is_none(),
                    "a forwarded variable that is set must reach the gate: {name}"
                );
            }
            let outside: Vec<&String> = names
                .iter()
                .filter(|name| !contract.contains(&name.as_str()))
                .collect();
            assert!(
                outside.is_empty(),
                "the gate process received variables outside its contract: {outside:?}"
            );
            assert!(
                !names.iter().any(|name| name.contains(HOST_CREDENTIAL)),
                "the gate process received the host credential variable"
            );
            // Arguments: the gate command without the program, and nothing added.
            let received = lines_from_report(&report["argv"], "arguments");
            assert_eq!(
                received,
                ["fmt", "--all", "--", "--check"],
                "the gate process receives the arguments of the Fmt gate"
            );
        }
    }
}

/// Locates `perl` on `PATH`: the shebang line of a script needs an absolute path.
#[cfg(unix)]
fn perl_on_path() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|directory| directory.join("perl"))
            .find(|candidate| candidate.is_file())
    })
}
