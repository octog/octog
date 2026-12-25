// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The child-process surface: a child started by octog receives only the variables its contract
//! allows, receives its arguments exactly as configured, and nothing that renders the launch
//! configuration shows a credential.
//!
//! Each spawn site is checked in a child process of the test binary whose environment holds a
//! synthetic credential ([`drive`]). The environment of the test process itself is never
//! modified, so tests running in parallel cannot see it.

use std::collections::BTreeMap;
use std::path::Path;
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
    CONFIGURED_CREDENTIAL, DATA_DIR_PREFIX, ENV_FILE_PREFIX, HOST_CREDENTIAL, Role,
    assert_no_canary, assert_no_secret, common_host_allowlist, drive, publish,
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

fn names_from_report(names: &Value) -> Vec<String> {
    names
        .as_array()
        .expect("the fixture reported its variable names")
        .iter()
        .map(|name| name.as_str().expect("a name").to_string())
        .collect()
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
            #[cfg(windows)]
            let shell_only: &[&str] = &[
                "SYSTEMROOT",
                "COMSPEC",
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
            let expected: Vec<String> = report["argv"]
                .as_array()
                .expect("configured arguments")
                .iter()
                .map(|argument| argument.as_str().expect("argument").to_string())
                .collect();
            let received: Vec<String> = fixture["argv"]
                .as_array()
                .expect("received arguments")
                .iter()
                .map(|argument| argument.as_str().expect("argument").to_string())
                .collect();
            assert_eq!(
                &received[1..],
                expected.as_slice(),
                "the server process receives its arguments unchanged"
            );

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
                .args(arguments)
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
// Core gate started by the cargo gate runner (Unix: the pinned program is a script)
// ---------------------------------------------------------------------------

/// Fail-closed: the gate process receives only the forwarded cargo variables and `SQLX_OFFLINE`.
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
            let report = directory.path().join("gate.env");
            let script = directory.path().join("gate-program");
            // The fixture runs under `perl`, not under a shell: a shell interpreter exports
            // variables of its own (`SHLVL`, `_`), and one of them would hide a forwarded
            // variable of the same name. `perl` changes nothing it did not receive.
            assert!(
                Path::new("/usr/bin/perl").is_file(),
                "the gate fixture needs /usr/bin/perl"
            );
            std::fs::write(
                &script,
                format!(
                    "#!/usr/bin/perl\nopen my $out, '>', '{}' or die $!;\nprint $out join(\"\\n\", sort keys %ENV), \"\\n\";\n",
                    report.display()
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
            let text = std::fs::read_to_string(&report).unwrap_or_default();
            let names: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_string)
                .collect();
            publish(&json!({
                "names": names,
                "ran": std::fs::metadata(&report).is_ok(),
                "result": format!("{result:?}"),
            }));
        }
        Role::Coordinator => {
            let report = drive(GATE_TEST, &host_credentials());
            assert_eq!(report["ran"], true, "the gate program ran: {report}");
            let names = names_from_report(&report["names"]);
            assert!(
                names.iter().any(|name| name == "SQLX_OFFLINE"),
                "the gate sets SQLX_OFFLINE for its child: {names:?}"
            );
            // The contract of the gate: `PATH` and the two cargo locations, and nothing else
            // of the host (`HOME` included). `SQLX_OFFLINE` is set by the gate itself.
            let forwarded = ["PATH", "CARGO_HOME", "RUSTUP_HOME"];
            for name in forwarded {
                assert!(
                    names.iter().any(|seen| seen == name) || std::env::var_os(name).is_none(),
                    "a forwarded variable that is set must reach the gate: {name}"
                );
            }
            assert_only_allowed(
                &names,
                &["SQLX_OFFLINE", "PATH", "CARGO_HOME", "RUSTUP_HOME"],
                "the gate process",
            );
        }
    }
}
