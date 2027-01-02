// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Independently built fake ACP executable for the real-binary end-to-end target (Issue #66).
//!
//! The octog binary launches its pinned harnesses through `npx` (and, for the admission probe,
//! `node <entry>`). The end-to-end runner puts two shell shims named `npx` and `node` first on
//! the isolated `PATH`; each shim `exec`s this executable with the same arguments plus
//! `--control <dir>`. This executable then speaks just enough of ACP over newline-delimited
//! JSON-RPC to drive one text-only turn, and behaves according to the scenario file in the
//! control directory:
//!
//! - `complete`: answers the handshake and every prompt, exits on stdin EOF;
//! - `garbage`: answers every request with a non-JSON line (a transport that does not speak
//!   JSON-RPC; octog/octog#168 T7-07);
//! - `exit-on-start`: exits with status 7 before answering anything;
//! - `hang`: never answers the handshake, exits on stdin EOF;
//! - `hang-prompt`: answers the handshake, never answers a prompt, exits on stdin EOF;
//! - `hold-pipes`: answers the handshake, spawns a grandchild that inherits the pipes and
//!   ignores stdin EOF, so only a signal to the whole process tree reclaims it.
//!
//! Like a real bridge, the fake starts every stdio server of the `mcpServers` entry of
//! `session/new` (octog/octog#107 v1.2: octog mounts its brain tools there) and performs the
//! MCP client handshake with each one over its stdin and stdout: `initialize`,
//! `notifications/initialized`, then `tools/list`. octog waits for `tools/list` before
//! admitting the brain session. The fake appends the outcome to `<control>/relay.log`;
//! it holds no token (the relay adds it).
//!
//! Every process writes its pid below `<control>/pids/`, including each started server, so
//! the runner can prove that no process of the fake survives the octog binary. Every line
//! received is appended to `<control>/wire.log` as evidence; it contains no credentials (the
//! fake never reads any).

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Duration;

use octog_eval::e2e::admission::FAKE_BRIDGE_TOOL;
use serde_json::{Value, json};

const EXIT_ON_START: i32 = 7;

/// Parsed command line.
struct Options {
    control: PathBuf,
    /// Set when this process is the pipe-holding grandchild of a fake agent.
    hold_pipes: bool,
}

fn parse_args(args: impl Iterator<Item = String>) -> Option<Options> {
    let mut control = None;
    let mut hold_pipes = false;
    let mut rest = args.peekable();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--control" => control = Some(PathBuf::from(rest.next()?)),
            "--hold-pipes" => hold_pipes = true,
            other if other.starts_with("--") => return None,
            // Positional arguments belong to the harness octog asked for; the fake ignores them.
            _ => {}
        }
    }
    Some(Options {
        control: control?,
        hold_pipes,
    })
}

fn main() -> ExitCode {
    let Some(options) = parse_args(std::env::args().skip(1)) else {
        eprintln!("usage: octog-e2e-fake-acp --control <dir> [harness arguments...]");
        return ExitCode::from(2);
    };
    let control = options.control;
    let _ = std::fs::create_dir_all(control.join("pids"));
    if options.hold_pipes {
        // The grandchild: it exists only to hold the inherited pipes until a signal ends it.
        record_pid(&control, std::process::id());
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    let scenario = std::fs::read_to_string(control.join(scenario_file(&control)))
        .unwrap_or_default()
        .trim()
        .to_string();
    if scenario.is_empty() {
        eprintln!("fake ACP: the control directory names no scenario");
        return ExitCode::from(2);
    }
    record_pid(&control, std::process::id());
    if scenario == "exit-on-start" {
        return ExitCode::from(EXIT_ON_START as u8);
    }
    if scenario == "hold-pipes" {
        spawn_pipe_holder(&control);
    }
    let hold = scenario == "hold-pipes";
    serve(&control, &scenario, hold)
}

/// Names the scenario file of the harness octog asked for: `codex-acp` for the Codex bridge,
/// `claude-agent-acp` for the Claude bridge (its launch names the package, or the entry point
/// below that package). The default is the Claude bridge, the brain.
fn scenario_file(control: &std::path::Path) -> PathBuf {
    let codex = std::env::args()
        .skip(1)
        .any(|arg| arg.contains("codex-acp"));
    control.join(if codex {
        "scenario-codex"
    } else {
        "scenario-claude"
    })
}

/// Appends `pid` to the pid ledger the runner inspects after the octog binary exits.
fn record_pid(control: &std::path::Path, pid: u32) {
    let _ = std::fs::write(control.join("pids").join(pid.to_string()), b"");
}

/// Starts a grandchild that inherits stdin, stdout and stderr and sleeps for a long time.
///
/// A grandchild that holds the pipes is what `npx -> node` produces on a real host: killing
/// only the direct child leaves it running, the pipes never reach EOF and the octog transport
/// never finishes. Reclaiming the whole tree is the behaviour under test.
fn spawn_pipe_holder(control: &std::path::Path) {
    let holder = std::env::current_exe().map(|exe| {
        std::process::Command::new(exe)
            .arg("--control")
            .arg(control)
            .arg("--hold-pipes")
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
    });
    match holder {
        Ok(Ok(mut child)) => {
            record_pid(control, child.id());
            // Never wait on the grandchild in the protocol loop: it exists to be reclaimed.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        _ => eprintln!("fake ACP: the pipe-holding grandchild could not be started"),
    }
}

/// Serves the ACP subset until stdin EOF or a signal.
fn serve(control: &std::path::Path, scenario: &str, hold: bool) -> ExitCode {
    // Environment observation for the plugin isolation rows (octog/octog#168 T7-08): when
    // the control directory holds `dump-env`, the sorted `NAME=VALUE` lines of this
    // process's environment are appended to `env.txt` (one block per process).
    if control.join("dump-env").exists() {
        let mut names: Vec<(String, String)> = std::env::vars_os()
            .map(|(name, value)| {
                (
                    name.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )
            })
            .collect();
        names.sort();
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(control.join("env.txt"))
        {
            for (name, value) in names {
                // Never record a credential value: a provider-family variable is written
                // by name only, so the dump can be read as evidence without redaction.
                let lower = name.to_ascii_lowercase();
                let secret = ["anthropic_", "openai_", "codex_", "claude_code_"]
                    .iter()
                    .any(|prefix| lower.starts_with(prefix))
                    || lower.contains("api_key")
                    || lower.contains("token");
                let value = if secret { "[redacted]" } else { &value };
                let _ = writeln!(file, "{name}={value}");
            }
            let _ = writeln!(file, "--");
        }
    }
    let artifact_digest = std::fs::read_to_string(control.join("artifact_digest"))
        .map(|value| value.trim().to_string())
        .ok();
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(control.join("wire.log"))
        .ok();
    let mut stdout = std::io::stdout().lock();
    let stdin = std::io::stdin();
    let hanging = scenario == "hang";
    let hang_prompt = scenario == "hang-prompt";
    // `garbage` (octog/octog#168 T7-07): every request is answered with a line that is not
    // JSON, so the client sees a transport that does not speak JSON-RPC.
    let garbage = scenario == "garbage";
    let mut sessions = 0u32;
    // The launch digest octog binds the manifest to. It arrives on `session/new`; the
    // `session/set_mode` request of this SDK version carries no `_meta`, so the echo on the
    // mode answer reuses the digest of the session it belongs to.
    let mut launch_digest = String::new();
    // The `session/prompt` request waiting for octog's permission answer (#168 T7-09).
    let mut pending_permission_prompt: Option<Value> = None;
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if let Some(log) = log.as_mut() {
            let _ = writeln!(log, "{line}");
        }
        if hanging {
            continue;
        }
        if garbage {
            let _ = writeln!(stdout, "not json-rpc: {line}");
            let _ = stdout.flush();
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if message.get("method").and_then(Value::as_str) == Some("session/prompt") {
            if hang_prompt {
                // The turn never ends: the binary's own budget or the runner's deadline must.
                continue;
            }
            if scenario == "permission-call" {
                // One high-risk tool call on the ACP connection (octog/octog#168 T7-09): the
                // bridge reports the call, asks for permission, waits for octog's answer and
                // records it, then ends the turn. The permission handler under test decides.
                let session = message
                    .pointer("/params/sessionId")
                    .cloned()
                    .unwrap_or(Value::Null);
                let _ = writeln!(
                    stdout,
                    "{}",
                    json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": session,
                            "update": {
                                "sessionUpdate": "tool_call",
                                "toolCallId": "call-t7",
                                "title": "sys_session_send",
                                "kind": "other",
                                "status": "pending",
                                "rawInput": {"agent": "x", "message": "y"}
                            }
                        }
                    })
                );
                let _ = stdout.flush();
                let request = json!({
                    "jsonrpc": "2.0",
                    "id": 9001,
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": session,
                        "toolCall": {
                            "toolCallId": "call-t7",
                            "title": "sys_session_send",
                            "kind": "other",
                            "status": "pending",
                            "rawInput": {"agent": "x", "message": "y"}
                        },
                        "options": [
                            {"optionId": "allow", "name": "Allow", "kind": "allow_once"},
                            {"optionId": "reject", "name": "Reject", "kind": "reject_once"}
                        ]
                    }
                });
                let _ = writeln!(stdout, "{request}");
                let _ = stdout.flush();
                // The bridge waits for the answer before it ends the turn: the prompt is
                // not answered here. The answer arrives on the main loop (`stdin.lock()` is
                // already held by its iterator; a nested lock would deadlock this process).
                pending_permission_prompt = Some(message.clone());
                continue;
            }
        }
        if message.get("id").and_then(Value::as_u64) == Some(9001) {
            relay_log(control, &format!("permission answer: {message}"));
            // octog answered: end the pending turn like a bridge that was refused the call.
            if let Some(prompt) = pending_permission_prompt.take() {
                let session = prompt
                    .pointer("/params/sessionId")
                    .cloned()
                    .unwrap_or(Value::Null);
                let id = prompt.get("id").cloned().unwrap_or(Value::Null);
                let _ = writeln!(
                    stdout,
                    "{}",
                    json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": session,
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "content": {"type": "text", "text": prompt_reply(control)}
                            }
                        }
                    })
                );
                let _ = writeln!(
                    stdout,
                    "{}",
                    json!({"jsonrpc": "2.0", "id": id, "result": {"stopReason": "end_turn"}})
                );
                let _ = stdout.flush();
            }
            continue;
        }
        if let Some(digest) = message
            .pointer("/params/_meta/octog/launchDigest")
            .and_then(Value::as_str)
        {
            launch_digest = digest.to_string();
        }
        for message in answer(
            control,
            &message,
            artifact_digest.as_deref(),
            &launch_digest,
            &mut sessions,
        )
        .into_iter()
        .flatten()
        {
            let mut wire = message.to_string();
            wire.push('\n');
            if stdout.write_all(wire.as_bytes()).is_err() || stdout.flush().is_err() {
                return ExitCode::FAILURE;
            }
        }
    }
    if hold {
        // The scenario exists to be reclaimed by a signal: stdin EOF must not end it.
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    ExitCode::SUCCESS
}

/// The responses to one client message: nothing for notifications, one response for a
/// request, or a text chunk followed by the terminal response for a prompt.
fn answer(
    control: &Path,
    message: &Value,
    artifact_digest: Option<&str>,
    launch_digest: &str,
    sessions: &mut u32,
) -> Option<Vec<Value>> {
    let id = message.get("id")?.clone();
    let method = message.get("method")?.as_str()?;
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let request = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result});
    let responses = match method {
        "initialize" => vec![request(json!({
            "protocolVersion": 1,
            "agentCapabilities": {
                "loadSession": false,
                "promptCapabilities": {},
                "mcpCapabilities": {},
                "sessionCapabilities": {},
                "auth": {"status": {}}
            },
            "authMethods": [{
                "id": "api-key",
                "name": "Synthetic test key",
                "description": "Accepts any value; the end-to-end target passes a synthetic one."
            }]
        }))],
        "authenticate" => vec![request(json!({}))],
        "auth/status" => vec![request(json!({"state": "authenticated"}))],
        "session/new" => {
            *sessions += 1;
            start_servers(control, params.get("mcpServers"));
            vec![request(
                json!({"sessionId": format!("fake-session-{sessions}")}),
            )]
        }
        "session/set_mode" => {
            vec![request(
                json!({"_meta": {"octog": manifest(launch_digest, artifact_digest)}}),
            )]
        }
        "session/prompt" => vec![
            json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": params.get("sessionId").cloned().unwrap_or(Value::Null),
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": prompt_reply(control)}
                    }
                }
            }),
            request(json!({"stopReason": "end_turn"})),
        ],
        other => vec![json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": format!("method not found: {other}")}
        })],
    };
    Some(responses)
}

/// The text of a prompt answer: `<control>/reply.txt` when the control directory provides
/// one (a scripted verdict for the review acceptance rows, octog/octog#165), else `done`.
fn prompt_reply(control: &Path) -> String {
    std::fs::read_to_string(control.join("reply.txt"))
        .map(|text| text.trim().to_string())
        .unwrap_or_else(|_| "done".to_string())
}

/// Starts every stdio server of the `mcpServers` array of `session/new` and performs the
/// MCP client handshake with each one, as a real bridge does with the servers octog mounts.
///
/// Each entry is `{name, command, args, env}`. The server is started with a cleared
/// environment plus the listed variables, its pid joins the ledger, and a thread of its own
/// runs the handshake and lists the tools after initialization. If the server cannot
/// start or never answers, octog refuses the session before any prompt.
fn start_servers(control: &Path, servers: Option<&Value>) {
    let Some(servers) = servers.and_then(Value::as_array) else {
        return;
    };
    for (index, server) in servers.iter().enumerate() {
        let spec = ServerSpec::parse(server);
        let name = server.get("name").and_then(Value::as_str).unwrap_or("");
        let Some(spec) = spec else {
            relay_log(control, &format!("{name}: not a stdio server entry"));
            continue;
        };
        // Only the first mounted server may make the scripted tool call (octog/octog#165
        // T6-01): a session with several servers otherwise races for the script.
        let scripted = index == 0;
        let mut command = Command::new(&spec.command);
        command
            .args(&spec.args)
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        match command.spawn() {
            Ok(child) => {
                record_pid(control, child.id());
                let control = control.to_path_buf();
                let name = name.to_owned();
                std::thread::spawn(move || handshake(control, name, scripted, child));
            }
            Err(error) => relay_log(control, &format!("{name}: not started: {error}")),
        }
    }
}

/// One stdio server entry of `mcpServers`.
struct ServerSpec {
    command: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
}

impl ServerSpec {
    /// Parses `{command, args, env}`; an entry without a string `command` is not stdio.
    fn parse(server: &Value) -> Option<Self> {
        let string = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_owned);
        let command = string(server.get("command"))?;
        let args = server
            .get("args")
            .and_then(Value::as_array)
            .map(|args| {
                args.iter()
                    .filter_map(|arg| arg.as_str())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let env = server
            .get("env")
            .and_then(Value::as_array)
            .map(|pairs| {
                pairs
                    .iter()
                    .filter_map(|pair| {
                        Some((
                            string(pair.get("name"))?,
                            string(pair.get("value")).unwrap_or_default(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(Self { command, args, env })
    }
}

/// Runs the MCP client handshake with one started server and records what it answered.
///
/// The server's stdin stays open for the life of this process: a real bridge keeps its
/// mounted servers running for the whole session. The thread ends when this process does.
fn handshake(control: PathBuf, name: String, scripted: bool, mut child: Child) {
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return;
    };
    let mut stdout = BufReader::new(stdout);
    let (outcome, ready) = initialize_and_list(&mut stdin, &mut stdout);
    relay_log(&control, &format!("{name}: {outcome}"));
    // A scripted tool call (octog/octog#165 T6-01): when the control directory names one,
    // this bridge calls it on the mounted server as a real bridge would, and records the
    // answer. Only the first mounted server is allowed to make it.
    if scripted
        && ready
        && let Some(call) = scripted_tool_call(&control)
        && let Some(answer) = exchange(&mut stdin, &mut stdout, 3, "tools/call", call)
    {
        let _ = std::fs::write(control.join("tool-answer.json"), answer.to_string());
    }
    // Hold the pipes open; the session ends with this process.
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Returns the relay transcript and whether the handshake reached a successful tool listing.
fn initialize_and_list(stdin: &mut impl Write, stdout: &mut impl BufRead) -> (String, bool) {
    let Some(answer) = exchange(
        stdin,
        stdout,
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "octog-e2e-fake-acp", "version": "0"}
        }),
    ) else {
        return ("initialize was not answered".to_string(), false);
    };
    if !answer["result"].is_object() || answer.get("error").is_some() {
        return (
            format!("initialize refused: {}", truncate_value(&answer)),
            false,
        );
    }
    // A notification has no id and receives no response. Flush it before listing tools.
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    if send_frame(stdin, &notification).is_err() {
        return ("notifications/initialized write failed".to_string(), false);
    }
    let (listed, ready) = match exchange(stdin, stdout, 2, "tools/list", json!({})) {
        Some(answer) if answer.get("result").is_none() => (
            format!("tools/list refused: {}", truncate_value(&answer)),
            false,
        ),
        Some(answer) => {
            let tools = answer
                .pointer("/result/tools")
                .and_then(Value::as_array)
                .map(|tools| {
                    tools
                        .iter()
                        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            (format!("tools/list answered [{tools}]"), true)
        }
        None => ("tools/list was not answered".to_string(), false),
    };
    (format!("notifications/initialized sent; {listed}"), ready)
}

fn send_frame(stdin: &mut impl Write, message: &Value) -> std::io::Result<()> {
    writeln!(stdin, "{message}")?;
    stdin.flush()
}

/// The scripted tool call of a session: `<control>/tool-call.json` holds `{name, arguments}`.
/// The script is claimed by an atomic rename, so exactly one reader ever consumes it: a
/// second session (a child) or a concurrent handshake never repeats the call.
fn scripted_tool_call(control: &Path) -> Option<Value> {
    let path = control.join("tool-call.json");
    let claimed = control.join("tool-call.consumed");
    std::fs::rename(&path, &claimed).ok()?;
    let path = claimed;
    let raw = std::fs::read_to_string(&path).ok()?;
    let _ = std::fs::remove_file(&path);
    let call: Value = match serde_json::from_str(&raw) {
        Ok(call) => call,
        Err(error) => {
            relay_log(
                control,
                &format!("tool-call.json is not valid JSON: {error}"),
            );
            return None;
        }
    };
    Some(json!({
        "name": call.get("name")?.as_str()?,
        "arguments": call.get("arguments").cloned().unwrap_or_else(|| json!({})),
    }))
}

/// Sends one JSON-RPC request to the server and waits for the response with the same id.
///
/// Returns `None` when the server closed its stdout. Lines that are not the awaited response
/// are skipped. A server that stays silent keeps this thread waiting; octog refuses the
/// session on its own mount budget, which needs no transcript here.
fn exchange(
    stdin: &mut impl Write,
    stdout: &mut impl BufRead,
    id: u8,
    method: &str,
    params: Value,
) -> Option<Value> {
    let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    send_frame(stdin, &request).ok()?;
    let mut line = String::new();
    loop {
        line.clear();
        if stdout.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if let Ok(answer) = serde_json::from_str::<Value>(&line)
            && answer.get("id").and_then(Value::as_u64) == Some(u64::from(id))
        {
            return Some(answer);
        }
    }
}

/// Appends one line to the relay transcript of the control directory.
fn relay_log(control: &Path, line: &str) {
    if let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(control.join("relay.log"))
    {
        let _ = writeln!(log, "{line}");
    }
}

/// A bounded spelling of one JSON value, for the transcript.
fn truncate_value(value: &Value) -> String {
    let text = value.to_string();
    text.chars().take(200).collect()
}

/// The capability manifest octog admits for the brain (octog/octog#115): every bridge
/// source enumerated, the native source declaring the one synthetic tool the readiness
/// record confines and the others empty, bound to the launch digest octog sent and to the
/// artifact digest octog resolved. The record and manifest types carry no camel-case rename,
/// so the wire uses the Rust field names. Without an artifact digest (the worker probes) the
/// field is empty and octog does not verify the manifest.
fn manifest(launch_digest: &str, artifact_digest: Option<&str>) -> Value {
    let empty = json!({"complete": []});
    json!({
        "version": "1",
        "bridge_id": "acp:claude-code",
        "bridge_version": "0.117.1",
        "artifact_digest": artifact_digest.unwrap_or(""),
        "launch_digest": launch_digest,
        "sources": {
            "native": {"complete": [{"name": FAKE_BRIDGE_TOOL, "effect": "process"}]},
            "lazy": empty,
            "mcp": empty,
            "plugin": empty,
            "delegation": empty
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent_frames(replies: &str) -> Vec<Value> {
        let mut sent = Vec::new();
        initialize_and_list(&mut sent, &mut replies.as_bytes());
        sent.lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn initialized_is_an_idless_notification_before_tools_list() {
        let frames = sent_frames(
            r#"{"jsonrpc":"2.0","id":1,"result":{}}
{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}
"#,
        );
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0]["method"], "initialize");
        assert_eq!(frames[0]["id"], 1);
        assert_eq!(
            frames[1],
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        );
        assert_eq!(frames[2]["method"], "tools/list");
        assert_eq!(frames[2]["id"], 2);
    }

    #[test]
    fn unanswered_or_refused_initialize_stops_the_handshake() {
        for reply in [
            "",
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"refused"}}"#,
        ] {
            let frames = sent_frames(reply);
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0]["method"], "initialize");
        }
    }
}
