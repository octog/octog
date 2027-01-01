// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The opt-in child provider binding case of octog/octog#156 (E-01 / E-02 / E-06 / E-10).
//!
//! The case is registered only when `OCTOG_E2E_REAL_CODEX` is set, so the default `octog-e2e
//! run` never includes it and never touches a real bridge. It runs `octog run` twice, each in
//! its own [`CaseRoot`], with a scripted brain ([`BRAIN_SCRIPT`], the fixture of this case)
//! that dispatches exactly one child on the REAL pinned `codex-acp` bridge, and a model
//! endpoint that is a loopback shim the operator started:
//!
//! - **ARM A (declared)**: the settings declare the four `agent_defaults.worker_provider_*`
//!   keys; the child must be launched through the isolation path with the key and the base
//!   URL (the URL in the isolated `CODEX_HOME/config.toml`, never in the child environment),
//!   attach, reach the shim and complete its turn.
//! - **ARM B (undeclared)**: the same settings without the binding; the child is launched
//!   with no key and no URL, the shim receives nothing and the ledger records `child.failed`.
//!
//! Required environment (every value is a path or a loopback URL; no credential):
//!
//! | Variable | Meaning |
//! | --- | --- |
//! | `OCTOG_E2E_REAL_CODEX` | opt-in gate; any value |
//! | `npm_config_cache` | the REAL pre-warmed npm cache holding exactly one `codex-acp` bundle |
//! | `OCTOG_E2E_REAL_NPX` | the real `npx` executable |
//! | `OCTOG_E2E_NODE_DIR` | directory holding the real `node` |
//! | `OCTOG_E2E_SHIM_URL` | base URL of the loopback shim, e.g. `http://127.0.0.1:PORT/v1` |
//! | `OCTOG_E2E_SHIM_LOG` | the shim's jsonl request log |
//! | `OCTOG_E2E_FAKE_BRAIN` | unused; the scripted brain is the fixture of this module |
//! | `OCTOG_E2E_CANARY` | optional token the shim was started with; when set, the brain embeds it in the child prompt and the case asserts the shim saw it |
//!
//! The case copies the real `_npx` bundle and `_cacache` of the real cache into the staged
//! cache of each root (`cp -a --reflink=auto`), because `npx` addresses its cache by content
//! hash and refuses a symlink. Each execution also creates a linked Git worktree and a branch
//! in the build-time checkout (the `CoreInputs` worktree source); the case runs `git worktree
//! prune` there after each arm and records the fact. Run it against a disposable checkout.
//!
//! E-07 (red evidence) is not automated: it is produced by running this case against a build
//! of the base SHA, where ARM A must fail on the attach step. Linux only: the launcher router
//! is a `sh` script and the copy uses `cp`.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::e2e::admission::{Admission, Scenarios};
use crate::e2e::cases::{assert_clean, assert_no_panic, check, truncate};
use crate::e2e::fixtures;
use crate::e2e::sandbox::{CaseRoot, Launched, free_port};
use crate::e2e::{Case, Context, E2eError};

/// The case id.
pub const CASE_ID: &str = "child-provider-binding";
/// The opt-in gate: the case is registered only when this variable is set.
pub const GATE: &str = "OCTOG_E2E_REAL_CODEX";
/// The scripted brain, started by the launcher router through the real Node runtime.
const BRAIN_SCRIPT: &str = include_str!("../fixtures/brain_dispatch.mjs");
/// The goal of the run; the scripted brain ignores it and dispatches one child.
const GOAL: &str = "dispatch one child";
/// Host variable names the settings of ARM A declare (`OCTOG_PROVIDER_*` namespace, #156 E-13).
const KEY_HOST: &str = "OCTOG_PROVIDER_E2E_KEY";
const URL_HOST: &str = "OCTOG_PROVIDER_E2E_URL";
/// The bridge the worker runs on, as the launcher receives it.
const CODEX_PACKAGE: &str = "@agentclientprotocol/codex-acp";

/// Registers the case when the opt-in gate is set.
pub fn register(cases: &mut Vec<Case>) {
    if std::env::var_os(GATE).is_none() {
        return;
    }
    cases.push(Case {
        id: CASE_ID,
        matrix: "#156 E-01/E-02/E-06/E-07/E-10",
        claim: "a declared child provider binding reaches the production child engine through the isolation path, the pinned Codex bridge attaches and completes one turn against a loopback shim; undeclared, the child is launched with no key and no URL and the attach is refused",
        run,
    });
}

/// The body of the case.
fn run(context: &Context) -> Result<Vec<String>, E2eError> {
    let inputs = Inputs::from_env()?;
    let nonce = nonce();
    let mut evidence = vec![format!(
        "substitution statement (child-provider-binding): bridge=pinned codex-acp model=scripted loopback shim brain=scripted fake ACP; no PASS (real)"
    )];
    evidence.push(format!(
        "gate {GATE} set; real cache holds exactly one {CODEX_PACKAGE} bundle; Linux-only launcher router"
    ));
    let declared = arm(context, &inputs, &nonce, Arm::Declared)?;
    evidence.extend(declared);
    let undeclared = arm(context, &inputs, &nonce, Arm::Undeclared)?;
    evidence.extend(undeclared);
    Ok(evidence)
}

/// The inputs the operator provides; read once, never printed as values.
struct Inputs {
    real_cache: PathBuf,
    real_npx: PathBuf,
    node_dir: PathBuf,
    shim_url: String,
    shim_log: PathBuf,
    canary: Option<String>,
}

impl Inputs {
    fn from_env() -> Result<Self, E2eError> {
        if !cfg!(unix) {
            return Err(E2eError::new(
                "platform",
                "the child provider binding case runs on Linux only",
                "the launcher router is a sh script and the cache copy uses cp",
            ));
        }
        let missing = |name: &str| {
            E2eError::new(
                "environment",
                &format!("`{name}` is required by --case {CASE_ID}"),
                "set the OCTOG_E2E_* variables the module doc of child_provider.rs lists",
            )
        };
        let path = |name: &str| -> Result<PathBuf, E2eError> {
            std::env::var_os(name)
                .map(PathBuf::from)
                .ok_or_else(|| missing(name))
        };
        let text = |name: &str| -> Result<String, E2eError> {
            std::env::var(name)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| missing(name))
        };
        let inputs = Self {
            real_cache: path("npm_config_cache")?,
            real_npx: path("OCTOG_E2E_REAL_NPX")?,
            node_dir: path("OCTOG_E2E_NODE_DIR")?,
            shim_url: text("OCTOG_E2E_SHIM_URL")?,
            shim_log: path("OCTOG_E2E_SHIM_LOG")?,
            canary: std::env::var("OCTOG_E2E_CANARY")
                .ok()
                .filter(|v| !v.is_empty()),
        };
        check(
            inputs.real_cache.is_dir(),
            "`npm_config_cache` is not a directory",
            &inputs.real_cache.display().to_string(),
        )?;
        check(
            inputs.real_npx.is_file(),
            "`OCTOG_E2E_REAL_NPX` is not a file",
            &inputs.real_npx.display().to_string(),
        )?;
        check(
            inputs.node_dir.join("node").is_file(),
            "`OCTOG_E2E_NODE_DIR` holds no `node`",
            &inputs.node_dir.display().to_string(),
        )?;
        check(
            inputs.shim_url.starts_with("http://127.0.0.1:")
                || inputs.shim_url.starts_with("http://localhost:"),
            "`OCTOG_E2E_SHIM_URL` is not a loopback http URL",
            "the shim must listen on 127.0.0.1 or localhost",
        )?;
        check(
            which("sqlite3"),
            "the `sqlite3` command is not on PATH",
            "the case reads the ledger through the platform sqlite3",
        )?;
        let bundles = real_bundles(&inputs.real_cache)?;
        check(
            bundles == 1,
            "the real cache must hold exactly one codex-acp bundle",
            &format!("found {bundles}"),
        )?;
        Ok(inputs)
    }
}

/// Which arm of the case.
#[derive(Debug, Clone, Copy)]
enum Arm {
    /// The settings declare the binding and the environment holds the two host variables.
    Declared,
    /// No binding, no host variables.
    Undeclared,
}

impl Arm {
    fn label(self) -> &'static str {
        match self {
            Arm::Declared => "ARM A (declared)",
            Arm::Undeclared => "ARM B (undeclared)",
        }
    }

    fn case_root_id(self) -> &'static str {
        match self {
            Arm::Declared => "child-provider-a",
            Arm::Undeclared => "child-provider-b",
        }
    }
}

/// One staged execution. Field order: `admission` drops before `root` (see run_path.rs).
struct Staged {
    admission: Admission,
    root: CaseRoot,
    agents: PathBuf,
    settings: PathBuf,
    staged_cache: PathBuf,
    control: PathBuf,
}

/// Runs one arm and returns its evidence lines.
fn arm(context: &Context, inputs: &Inputs, nonce: &str, arm: Arm) -> Result<Vec<String>, E2eError> {
    let staged = stage(context, inputs, arm)?;
    let shim_before = line_count(&inputs.shim_log);
    let mut env = staged.root.environment(Some(&staged.settings), &[]);
    for (name, value) in &staged.admission.env {
        env.insert(name.clone(), value.clone());
    }
    env.insert(
        "OCTOG_SERVICE_BIND".to_string(),
        format!("127.0.0.1:{}", free_port()?),
    );
    if matches!(arm, Arm::Declared) {
        env.insert(KEY_HOST.to_string(), nonce.to_string());
        env.insert(URL_HOST.to_string(), inputs.shim_url.clone());
    }
    let started = Instant::now();
    let mut process = Launched::start(
        &context.executables.octog,
        &["run", &staged.agents.display().to_string(), GOAL],
        &env,
        staged.root.path(),
    )?;
    if process.wait_timeout(context.options.timeout).is_none() {
        return Err(E2eError::new(
            "timeout",
            &format!("{} did not end within the deadline", arm.label()),
            &format!("{}s", context.options.timeout.as_secs()),
        ));
    }
    let captured = process.finish()?;
    assert_no_panic(&captured.stderr)?;
    let exit_line = format!(
        "{}: {} in {:.1}s; stdout: {}",
        arm.label(),
        captured.outcome(),
        started.elapsed().as_secs_f64(),
        truncate(&captured.stdout)
    );

    let route = std::fs::read_to_string(staged.control.join("real-route.log")).unwrap_or_default();
    let launches: Vec<Launch> = parse_route_log(&route, &staged.control)?;
    let brain = std::fs::read_to_string(staged.control.join("brain.log")).unwrap_or_default();
    let relay = staged.admission.relay_log();
    let wire = staged.admission.wire_log();
    let bridge_stderr =
        std::fs::read_to_string(staged.control.join("real-bridge.stderr.log")).unwrap_or_default();
    // A binary that refuses the settings (the base SHA rejects the unknown
    // `worker_provider_*` keys under `deny_unknown_fields`) never creates the database.
    // Report that refusal instead of an opaque sqlite error, so the red run (E-07)
    // names the step that actually failed.
    let database = staged.root.data.join("octog.db");
    if !database.exists() {
        return Err(E2eError::new(
            "ledger",
            &format!(
                "{} ended without creating the ledger database (no child was dispatched)",
                arm.label()
            ),
            &truncate(&format!("{} | {}", captured.outcome(), captured.stderr)),
        ));
    }
    let ledger = Ledger::read(&database)?;
    let shim_after = line_count(&inputs.shim_log);
    let shim_records = read_jsonl_tail(&inputs.shim_log, shim_before)?;

    let mut evidence = vec![exit_line];
    evidence.push(format!(
        "{}: scripted brain's first dispatch answer: {}",
        arm.label(),
        truncate(brain.lines().next().unwrap_or("no brain.log"))
    ));
    evidence.push(format!(
        "{}: {} Codex launch(es) through the router: {}",
        arm.label(),
        launches.len(),
        launches
            .iter()
            .map(Launch::summary)
            .collect::<Vec<_>>()
            .join(" | ")
    ));
    let child = child_launch(&launches, staged.root.path())?;
    let probe = launches
        .iter()
        .find(|launch| launch.codex_home != child.codex_home)
        .ok_or_else(|| E2eError::new("route", "no probe launch was routed", &truncate(&route)))?;
    // The brain probe path is unchanged (#156 E-05): configured_key reaches it, no URL.
    check(
        probe.key_set && !probe.url_set,
        &format!(
            "{}: the probe launch differs from the unchanged brain path",
            arm.label()
        ),
        &probe.summary(),
    )?;
    evidence.push(format!(
        "{}: probe launch key_set=yes url_set=no (brain path unchanged)",
        arm.label()
    ));
    // E-06: the child has exactly the brain's isolated allowlist, names only. Declared, the
    // two sets are equal (both carry `OPENAI_API_KEY`); undeclared, the child has the probe's
    // names minus the key, and never a name the probe does not have.
    let added: Vec<&str> = child
        .env_names
        .iter()
        .filter(|name| !probe.env_names.contains(name))
        .map(String::as_str)
        .collect();
    let removed: Vec<&str> = probe
        .env_names
        .iter()
        .filter(|name| !child.env_names.contains(name))
        .map(String::as_str)
        .collect();
    let child_has_key = child.env_names.iter().any(|name| name == "OPENAI_API_KEY");
    let expected_removed: Vec<&str> = if matches!(arm, Arm::Declared) {
        Vec::new()
    } else {
        vec!["OPENAI_API_KEY"]
    };
    check(
        added.is_empty() && removed == expected_removed && child_has_key == child.key_set,
        &format!(
            "{}: the child allowlist differs from the expected one",
            arm.label()
        ),
        &format!(
            "added {added:?} removed {removed:?}; route log: {}",
            truncate(&route)
        ),
    )?;
    check(
        child.env_names.iter().any(|name| name == "CODEX_HOME")
            && child.env_names.iter().any(|name| name == "HOME"),
        &format!("{}: the child launch is not isolated", arm.label()),
        &format!("{}; route log: {}", child.summary(), truncate(&route)),
    )?;
    evidence.push(format!(
        "{}: child env names = probe env names {} ({} names); CODEX_HOME is octog-owned: {}",
        arm.label(),
        if removed.is_empty() {
            "exactly".to_string()
        } else {
            format!("minus {removed:?}")
        },
        child.env_names.len(),
        child.codex_home.display()
    ));
    // The isolated `config.toml` is removed with the profile on session close, so the
    // router kept a copy below the control directory when it launched the child.
    let config_toml = child.config_copy.clone();
    let config = std::fs::read_to_string(&config_toml).map_err(|error| {
        E2eError::new(
            "config",
            "the copy of the isolated config.toml the router kept is missing",
            &error.to_string(),
        )
    })?;

    match arm {
        Arm::Declared => {
            check(
                captured.status.success() && captured.stdout.contains(r#""status":"completed""#),
                "ARM A: the run did not complete",
                &format!(
                    "{}; stderr: {}",
                    captured.outcome(),
                    truncate(&captured.stderr)
                ),
            )?;
            check(
                dispatch_created(&brain, "codex-native"),
                "ARM A: the brain did not create a child on the Codex bridge",
                &truncate(&brain),
            )?;
            check(
                child.key_set && !child.url_set,
                "ARM A: the child launch must carry the key and never the URL",
                &child.summary(),
            )?;
            check(
                child.npm_cache == staged.staged_cache,
                "ARM A: the child did not resolve the bridge from the staged cache",
                &child.summary(),
            )?;
            evidence.push(
                "ARM A: child launch openai_key_set=yes openai_base_url_set=no (E-01, E-06)"
                    .to_string(),
            );
            check(
                config.contains(&format!("base_url = \"{}\"", inputs.shim_url))
                    && config.contains("model_provider = \"octog\"")
                    && config.contains("[model_providers.octog]"),
                "ARM A: the isolated config.toml does not carry the shim base_url",
                // Static diagnosis only: the config carries the resolved URL, which
                // must not reach an error (RFC 0006 amendment, redaction).
                &format!(
                    "model_provider={} providers_table={} base_url_line={}",
                    config.contains("model_provider = \"octog\""),
                    config.contains("[model_providers.octog]"),
                    config.lines().any(|line| line.starts_with("base_url = ")),
                ),
            )?;
            evidence.push(
                "ARM A: the isolated CODEX_HOME/config.toml (copy kept by the router at launch) carries model_provider = \"octog\" and base_url = <shim url> (E-01, E-06); no PASS (real)"
                    .to_string(),
            );
            // E-01 on the shim: the bridge's identity and the nonce it carried.
            let responses: Vec<&Value> = shim_records
                .iter()
                .filter(|record| {
                    record["method"] == "POST"
                        && record["path"]
                            .as_str()
                            .is_some_and(|p| p.ends_with("/responses"))
                })
                .collect();
            check(
                !responses.is_empty(),
                "ARM A: the shim received no /responses request",
                &format!("{} new record(s)", shim_records.len()),
            )?;
            for record in &responses {
                check(
                    record["authorization_present"] == Value::Bool(true),
                    "ARM A: a shim request carried no Authorization header",
                    &record.to_string(),
                )?;
                check(
                    record["user_agent"]
                        .as_str()
                        .is_some_and(|agent| agent.contains("codex-acp")),
                    "ARM A: a shim request did not come from codex-acp",
                    &record.to_string(),
                )?;
                if inputs.canary.is_some() {
                    check(
                        record["canary_present"] == Value::Bool(true),
                        "ARM A: the dispatched prompt's canary did not reach the shim",
                        &record.to_string(),
                    )?;
                }
            }
            let models_seen: Vec<String> = responses
                .iter()
                .filter_map(|record| record["model"].as_str().map(str::to_string))
                .collect();
            evidence.push(format!(
                "ARM A: shim received {} /responses request(s) for the child turn: authorization_present=true, user_agent names codex-acp, canary_present={} (E-01)",
                responses.len(),
                if inputs.canary.is_some() { "true" } else { "not asserted (OCTOG_E2E_CANARY unset)" }
            ));
            // E-10: the request count is an observed fact, not a contract.
            evidence.push(format!(
                "ARM A: observed model calls per child turn = {} (models: {}); recorded as a fact, not asserted (E-10)",
                responses.len(),
                models_seen.join(", ")
            ));
            // E-01 ledger: a child_processes row followed by completion, no child.failed.
            check(
                ledger.child_processes >= 1,
                "ARM A: no child_processes row was written",
                &ledger.summary(),
            )?;
            check(
                !ledger.child_events.iter().any(|e| e.kind == "child.failed"),
                "ARM A: the ledger holds a child.failed event",
                &ledger.summary(),
            )?;
            let completed = ledger
                .child_events
                .iter()
                .find(|e| e.kind == "child.completed")
                .ok_or_else(|| {
                    E2eError::new(
                        "ledger",
                        "ARM A: no child.completed event was written",
                        &ledger.summary(),
                    )
                })?;
            check(
                ledger.child_recorded_at <= completed.created_at,
                "ARM A: the child_processes row was written after the turn completed",
                &ledger.summary(),
            )?;
            evidence.push(format!(
                "ARM A: ledger: child_processes row recorded at {} then child.completed at {}; child events: {} (E-01)",
                ledger.child_recorded_at,
                completed.created_at,
                ledger.child_events
                    .iter()
                    .map(|e| e.kind.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        Arm::Undeclared => {
            check(
                !child.key_set && !child.url_set,
                "ARM B: the undeclared child launch carried a key or a URL",
                &child.summary(),
            )?;
            evidence.push(
                "ARM B: child launch openai_key_set=no openai_base_url_set=no (E-02)".to_string(),
            );
            check(
                shim_after == shim_before,
                "ARM B: the shim received a request although no binding was declared",
                &format!("{} new record(s)", shim_after - shim_before),
            )?;
            evidence.push(format!(
                "ARM B: shim received 0 request(s) (log held {shim_before} line(s) before and after) (E-02)"
            ));
            check(
                !config.contains("base_url"),
                "ARM B: the isolated config.toml carries a base_url",
                &format!("base_url_line_present={}", config.contains("base_url")),
            )?;
            let failed = ledger
                .child_events
                .iter()
                .find(|e| e.kind == "child.failed")
                .ok_or_else(|| {
                    E2eError::new(
                        "ledger",
                        "ARM B: no child.failed event was written",
                        &ledger.summary(),
                    )
                })?;
            check(
                failed.payload.contains(r#""output_chars":0"#),
                "ARM B: child.failed did not record output_chars: 0",
                &failed.payload,
            )?;
            check(
                !ledger
                    .child_events
                    .iter()
                    .any(|e| e.kind == "child.completed"),
                "ARM B: the ledger holds a child.completed event",
                &ledger.summary(),
            )?;
            evidence.push(format!(
                "ARM B: ledger: child.failed with payload {} after a confirmed stop; child events: {} (E-02)",
                failed.payload,
                ledger.child_events
                    .iter()
                    .map(|e| e.kind.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            // The child's own wire is the real bridge's and is not observable here (the
            // wire log is the scripted brain's). Recorded, not asserted.
            evidence.push(
                "ARM B: `authenticate` on the child wire: not observable (the child bridge is the real codex-acp; its wire is not logged)".to_string(),
            );
        }
    }
    // E-15 (e2e artefacts): the nonce and the shim URL appear in no artefact except the
    // isolated config.toml of ARM A. The real bridge stderr, the brain, relay and wire logs,
    // the route log, the shim log and every file below the root (ledger included) are read.
    let mut leaks = Vec::new();
    let mut scan = |label: &str, text: &str| {
        for (what, needle) in [("nonce", nonce), ("shim url", inputs.shim_url.as_str())] {
            if text.contains(needle) {
                leaks.push(format!("{label} holds the {what}"));
            }
        }
    };
    scan("octog stdout", &captured.stdout);
    scan("octog stderr", &captured.stderr);
    scan("route log", &route);
    scan("brain log", &brain);
    scan("relay log", &relay);
    scan("wire log", &wire);
    scan("real bridge stderr", &bridge_stderr);
    let shim_text = std::fs::read_to_string(&inputs.shim_log).unwrap_or_default();
    scan("shim log", &shim_text);
    for path in files_below(
        staged.root.path(),
        &[
            staged.staged_cache.clone(),
            staged.root.data.join("worktrees"),
        ],
    ) {
        if path == config_toml {
            // The kept copy of the isolated config.toml: the one artefact allowed to hold
            // the resolved URL (E-15 exempts the isolated config.toml).
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        scan(
            &path
                .strip_prefix(staged.root.path())
                .unwrap_or(&path)
                .display()
                .to_string(),
            &text,
        );
    }
    check(
        leaks.is_empty(),
        &format!(
            "{}: a credential or the resolved URL leaked into an artefact",
            arm.label()
        ),
        &leaks.join("; "),
    )?;
    evidence.push(format!(
        "{}: nonce and shim url absent from stdout, stderr, route/brain/relay/wire logs, bridge stderr, shim log and every file below the root except the isolated config.toml (E-15, e2e artefacts)",
        arm.label()
    ));
    evidence.push(format!(
        "{}: real bridge process tree not enumerated by the runner (recorded pid(s) are the scripted brain's); no PASS (real)",
        arm.label()
    ));
    evidence.extend(assert_clean(&staged.root, &staged.admission.pids())?);
    prune_worktrees(context)?;
    evidence.push(format!(
        "{}: git worktree prune run on the build-time checkout (each child execution links a worktree and a branch there)",
        arm.label()
    ));
    Ok(evidence)
}

/// Stages one root: agent dir, settings (with or without the binding), the admission of the
/// scripted brain, the launcher router and the real Codex bundle.
fn stage(context: &Context, inputs: &Inputs, arm: Arm) -> Result<Staged, E2eError> {
    let root = CaseRoot::new(arm.case_root_id())?;
    let agents = fixtures::agent_dir(&root)?;
    let settings = root.path().join("settings.yaml");
    let stable_commit = git_head(context)?;
    let mut text = format!(
        "agent_defaults:\n  agent_dir: '{}'\n  standing_authorization_purpose: implement\n  standing_authorization_tools: [sys_session_send]\n  standing_authorization_ttl_secs: 3600\n",
        agents.display().to_string().replace('\'', "''")
    );
    if matches!(arm, Arm::Declared) {
        text.push_str(&format!(
            "  worker_provider_codex_api_key_env: {KEY_HOST}\n  worker_provider_codex_base_url_env: {URL_HOST}\n"
        ));
    }
    text.push_str(&format!(
        "evolution:\n  skills_dir: skills\n  audit_repo_dir: audit\n  tools_registry: tools.json\n  worktree_root: worktrees\n  core:\n    stable_commit: {stable_commit}\n    allowed_paths: [src]\n    gate_timeout_millis: 600000\n    worktree_retention_millis: 86400000\n"
    ));
    fixtures::write(&settings, &text)?;
    let admission = Admission::stage(
        &root,
        &context.executables.fake_acp,
        &Scenarios::both(Scenarios::COMPLETE),
    )?;
    let control = admission.control.clone();
    let case = root.path().to_path_buf();
    let staged_cache = case.join("npm-cache");
    // The launcher router: claude-agent-acp -> the scripted brain on the real Node (the
    // brain is fake); codex-acp -> the real npx on the real Node, from the staged cache.
    // It records booleans and names only, never a value.
    std::fs::write(
        control.join("canary"),
        inputs.canary.as_deref().unwrap_or(""),
    )
    .map_err(|error| E2eError::new("fixture", "canary file", &error.to_string()))?;
    let router = case.join("bin/npx");
    let text = format!(
        "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in *claude-agent-acp*) exec '{node}' '{brain}' --control '{ctl}' \"$@\";; esac; done\nPATH=\"{nodedir}:$PATH\"; export PATH; cp \"$CODEX_HOME/config.toml\" '{ctl}/codex-config.'$$'.toml'; echo \"ROUTE pid=$$ npm_cache=$npm_config_cache codex_home=$CODEX_HOME key_set=$([ -n \"$OPENAI_API_KEY\" ] && echo yes || echo no) url_set=$([ -n \"$OPENAI_BASE_URL\" ] && echo yes || echo no) env_names=$(env | cut -d= -f1 | sort | tr '\\n' ',' )\" >> '{ctl}/real-route.log'\nexec '{real}' \"$@\" 2>> '{ctl}/real-bridge.stderr.log'\n",
        node = inputs.node_dir.join("node").display(),
        brain = brain_script(&control)?.display(),
        ctl = control.display(),
        nodedir = inputs.node_dir.display(),
        real = inputs.real_npx.display(),
    );
    std::fs::write(&router, text)
        .map_err(|error| E2eError::new("fixture", "launcher router", &error.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&router, std::fs::Permissions::from_mode(0o755)).map_err(
            |error| E2eError::new("fixture", "launcher router mode", &error.to_string()),
        )?;
    }
    // The real bundle: a private copy of the real cache's codex-acp entry and its _cacache.
    let mut copied = 0;
    for entry in std::fs::read_dir(inputs.real_cache.join("_npx"))
        .map_err(|error| E2eError::new("fixture", "real cache", &error.to_string()))?
    {
        let entry = entry
            .map_err(|error| E2eError::new("fixture", "real cache", &error.to_string()))?
            .path();
        if entry
            .join("node_modules")
            .join(CODEX_PACKAGE)
            .join("package.json")
            .exists()
        {
            copy_all(
                &entry,
                &staged_cache.join("_npx").join(entry.file_name().unwrap()),
            )?;
            copied += 1;
        }
    }
    check(
        copied == 1,
        "expected exactly one real codex-acp bundle in the real cache",
        &format!("copied {copied}"),
    )?;
    copy_all(
        &inputs.real_cache.join("_cacache"),
        &staged_cache.join("_cacache"),
    )?;
    Ok(Staged {
        admission,
        root,
        agents,
        settings,
        staged_cache,
        control,
    })
}

/// Writes the scripted brain below `control` and returns its path.
fn brain_script(control: &Path) -> Result<PathBuf, E2eError> {
    let path = control.join("brain_dispatch.mjs");
    std::fs::write(&path, BRAIN_SCRIPT)
        .map_err(|error| E2eError::new("fixture", "scripted brain", &error.to_string()))?;
    Ok(path)
}

/// One Codex launch recorded by the router.
#[derive(Debug, Clone)]
struct Launch {
    npm_cache: PathBuf,
    codex_home: PathBuf,
    /// The copy of the isolated `config.toml` the router kept at launch.
    config_copy: PathBuf,
    key_set: bool,
    url_set: bool,
    env_names: Vec<String>,
}

impl Launch {
    fn summary(&self) -> String {
        format!(
            "key_set={} url_set={} env_names={}",
            if self.key_set { "yes" } else { "no" },
            if self.url_set { "yes" } else { "no" },
            self.env_names.len()
        )
    }
}

/// Parses the router log: one `ROUTE ...` line per launch.
fn parse_route_log(text: &str, control: &Path) -> Result<Vec<Launch>, E2eError> {
    let mut launches = Vec::new();
    for line in text.lines().filter(|line| line.starts_with("ROUTE pid=")) {
        let field = |key: &str| -> Option<String> {
            line.split(' ')
                .find_map(|token| token.strip_prefix(&format!("{key}=")))
                .map(str::to_string)
        };
        let yes = |key: &str| field(key).as_deref() == Some("yes");
        let names = field("env_names")
            .unwrap_or_default()
            .split(',')
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        let pid = field("pid").unwrap_or_default();
        launches.push(Launch {
            npm_cache: PathBuf::from(field("npm_cache").unwrap_or_default()),
            codex_home: PathBuf::from(field("codex_home").unwrap_or_default()),
            config_copy: control.join(format!("codex-config.{pid}.toml")),
            key_set: yes("key_set"),
            url_set: yes("url_set"),
            env_names: names,
        });
    }
    Ok(launches)
}

/// The child launch: the one whose isolated `CODEX_HOME` sits below the run profile. The
/// probe and the child are both Codex launches of the same run; the child is the last one.
fn child_launch<'a>(launches: &'a [Launch], root: &Path) -> Result<&'a Launch, E2eError> {
    let child = launches
        .iter()
        .rev()
        .find(|launch| launch.codex_home.starts_with(root.join("tmp")))
        .ok_or_else(|| {
            E2eError::new(
                "route",
                "no Codex launch below the case root was routed",
                &format!("{} launch(es)", launches.len()),
            )
        })?;
    Ok(child)
}

/// The ledger rows the case reads, through the platform `sqlite3` (the tool crate has no
/// SQLite driver and may not add one).
struct Ledger {
    child_events: Vec<LedgerEvent>,
    child_processes: u64,
    child_recorded_at: i64,
}

struct LedgerEvent {
    kind: String,
    payload: String,
    created_at: i64,
}

impl Ledger {
    fn read(database: &Path) -> Result<Self, E2eError> {
        let query = |sql: &str| -> Result<String, E2eError> {
            let output = std::process::Command::new("sqlite3")
                .args(["-readonly", "-noheader", "-list"])
                .arg(database)
                .arg(sql)
                .output()
                .map_err(|error| {
                    E2eError::new("ledger", "sqlite3 could not be run", &error.to_string())
                })?;
            if !output.status.success() {
                return Err(E2eError::new(
                    "ledger",
                    "sqlite3 refused the query",
                    &String::from_utf8_lossy(&output.stderr),
                ));
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        };
        let events = query(
            "SELECT kind, replace(payload, char(10), ' '), created_at FROM task_events WHERE task_id LIKE 'child.%' ORDER BY task_id, seq;",
        )?;
        let child_events = events
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                let mut parts = line.splitn(3, '|');
                LedgerEvent {
                    kind: parts.next().unwrap_or_default().to_string(),
                    payload: parts.next().unwrap_or_default().to_string(),
                    created_at: parts.next().unwrap_or_default().parse().unwrap_or(i64::MAX),
                }
            })
            .collect();
        let processes =
            query("SELECT COUNT(*), COALESCE(MIN(recorded_at_millis), 0) FROM child_processes;")?;
        let mut parts = processes.trim().split('|');
        let child_processes = parts.next().unwrap_or("0").parse().unwrap_or(0);
        let child_recorded_at = parts.next().unwrap_or("0").parse().unwrap_or(i64::MAX);
        Ok(Self {
            child_events,
            child_processes,
            child_recorded_at,
        })
    }

    fn summary(&self) -> String {
        format!(
            "{} child_processes row(s); child events: {}",
            self.child_processes,
            self.child_events
                .iter()
                .map(|e| e.kind.as_str())
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}

/// Whether the scripted brain's log records a dispatch that created a child on `engine`:
/// every `sys_session_send_result` line holds the relay answer as text, which in turn is the
/// JSON octog returned (`child_task_id`, `created`, `engine_id`).
fn dispatch_created(brain_log: &str, engine: &str) -> bool {
    brain_log.lines().any(|line| {
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        if entry["event"] != "sys_session_send_result" || entry["ok"] != Value::Bool(true) {
            return false;
        }
        entry["content_preview"].as_array().is_some_and(|previews| {
            previews.iter().any(|preview| {
                preview
                    .as_str()
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
                    .is_some_and(|answer| {
                        answer["created"] == Value::Bool(true) && answer["engine_id"] == engine
                    })
            })
        })
    })
}

/// The `HEAD` commit of the build-time checkout, for the `[evolution]` core inputs.
fn git_head(context: &Context) -> Result<String, E2eError> {
    let output = std::process::Command::new("git")
        .args([
            "-C",
            &context.options.workspace.display().to_string(),
            "rev-parse",
            "HEAD",
        ])
        .output()
        .map_err(|error| E2eError::new("git", "git could not be run", &error.to_string()))?;
    if !output.status.success() {
        return Err(E2eError::new(
            "git",
            "the build-time checkout has no HEAD",
            &String::from_utf8_lossy(&output.stderr),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Drops the worktree records whose directories the case roots took with them.
fn prune_worktrees(context: &Context) -> Result<(), E2eError> {
    let status = std::process::Command::new("git")
        .args([
            "-C",
            &context.options.workspace.display().to_string(),
            "worktree",
            "prune",
        ])
        .output()
        .map_err(|error| E2eError::new("git", "git could not be run", &error.to_string()))?;
    check(
        status.status.success(),
        "git worktree prune failed on the build-time checkout",
        &String::from_utf8_lossy(&status.stderr),
    )
}

/// Copies a directory tree with the platform `cp` (`-a --reflink=auto`), like the spike.
fn copy_all(from: &Path, to: &Path) -> Result<(), E2eError> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| E2eError::new("fixture", "cache copy", &error.to_string()))?;
    }
    let status = std::process::Command::new("cp")
        .args(["-a", "--reflink=auto"])
        .arg(from)
        .arg(to)
        .output()
        .map_err(|error| E2eError::new("fixture", "cp could not be run", &error.to_string()))?;
    check(
        status.status.success(),
        "copying the real cache into the staged cache failed",
        &String::from_utf8_lossy(&status.stderr),
    )
}

/// Number of `_npx` entries of the real cache that hold the Codex bundle.
fn real_bundles(cache: &Path) -> Result<usize, E2eError> {
    let entries = std::fs::read_dir(cache.join("_npx"))
        .map_err(|error| E2eError::new("fixture", "real cache", &error.to_string()))?;
    let mut count = 0;
    for entry in entries {
        let path = entry
            .map_err(|error| E2eError::new("fixture", "real cache", &error.to_string()))?
            .path();
        if path
            .join("node_modules")
            .join(CODEX_PACKAGE)
            .join("package.json")
            .exists()
        {
            count += 1;
        }
    }
    Ok(count)
}

/// Whether `program` resolves on the runner's `PATH`.
fn which(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

/// A per-run 64-hex nonce: the only credential the case ever handles.
fn nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(b"octog-e2e child-provider-binding");
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Lines of a jsonl file written after `from`.
fn read_jsonl_tail(path: &Path, from: usize) -> Result<Vec<Value>, E2eError> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .skip(from)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).map_err(|error| {
                E2eError::new(
                    "shim",
                    "the shim log is not jsonl",
                    &format!("{error}: {}", truncate(line)),
                )
            })
        })
        .collect()
}

/// Line count of a text file that may not exist yet.
fn line_count(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

/// Every regular file below `root`, outside `excluded` directories.
fn files_below(root: &Path, excluded: &[PathBuf]) -> Vec<PathBuf> {
    fn walk(dir: &Path, excluded: &[PathBuf], out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if excluded.iter().any(|excluded| path.starts_with(excluded)) {
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => walk(&path, excluded, out),
                Ok(kind) if kind.is_file() => out.push(path),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(root, excluded, &mut out);
    out
}
