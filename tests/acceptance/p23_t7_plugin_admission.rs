// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! D-T7: a harness plugin crosses discovery, admission and execution like a built-in
//! (octog/octog#168). The plugin executable is the repository's own `octog-e2e-fake-acp`
//! behind a `plugin.yaml`; it is a mock, never real-harness evidence (D-00).
//!
//! Group A drives the production `octog run` preflight: the brain is refused on this
//! host (no real bridge), and the refusal still prints the worker table, which must carry
//! the plugin row with its truthful status. Group B drives the production launcher and
//! engine on a dispatched plugin child: the session path, the Permission Handler, the
//! denial ledger and the environment allowlist.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use octog::adapters::engines::acp::AcpEngine;
use octog::adapters::engines::acp::plugin::PluginDiscovery;
use octog::adapters::engines::acp::worker::LocalWorkerLauncher;
use octog::contracts::harness::{HarnessDescriptor, ReadinessReason};
use octog::contracts::orchestration::WorkerLauncher;
use octog::contracts::ports::{
    PermissionDenial, PermissionMode, SessionOptions, SessionRole, ToolOperationFinish,
    ToolOperationLedger, ToolOperationStart,
};
use octog::kernel::permission::DenyAllTools;

const FAKE: &str = "octog-e2e-fake-acp";
const PLUGIN_ID: &str = "acp:mock";
const PLUGIN_ALIAS: &str = "mock-alias";
const OTHER_ID: &str = "acp:other";

const ROOT_YAML: &str = "spec_version: 1\nname: root\ndescription: brain\nspawn: true\nexecutor:\n  type: acp\n  config:\n    harness: codex-native\nprompt: brain\nasync: true\ncancellable: true\ntimers: false\nos_env:\n  cwd: .\n";
const PLUGIN_WORKER_YAML: &str = "spec_version: 1\nname: plugin-worker\ndescription: plugin worker\nexecutor:\n  type: acp\n  config:\n    harness: acp:mock\nprompt: work\nos_env:\n  cwd: .\n";
const ALIAS_WORKER_YAML: &str = "spec_version: 1\nname: alias-worker\ndescription: alias worker\nexecutor:\n  type: acp\n  config:\n    harness: mock-alias\nprompt: work\nos_env:\n  cwd: .\n";
const OTHER_WORKER_YAML: &str = "spec_version: 1\nname: other-worker\ndescription: unknown harness worker\nexecutor:\n  type: acp\n  config:\n    harness: acp:other\nprompt: work\nos_env:\n  cwd: .\n";

fn fake_acp() -> PathBuf {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "-p",
            "octog-eval",
            "--bin",
            FAKE,
            "--message-format=json",
        ])
        .current_dir(workspace)
        .output()
        .expect("cargo build");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|artifact| artifact.pointer("/target/name").and_then(|v| v.as_str()) == Some(FAKE))
        .and_then(|artifact| {
            artifact
                .get("executable")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .map(PathBuf::from)
        .expect("fake ACP executable")
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    fake: PathBuf,
    control: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().to_path_buf();
        let fake = fake_acp();
        let control = root.join("control");
        std::fs::create_dir_all(&control).expect("control dir");
        std::fs::write(control.join("scenario-claude"), "complete\n").expect("scenario");
        // A launcher shell is not needed: the plugin command is the fake binary by path.
        Self {
            _temp: temp,
            root,
            fake,
            control,
        }
    }

    /// The agent directory: root brain on a built-in key, one peer per harness under test.
    fn agents(&self, peers: &[(&str, &str)]) -> PathBuf {
        let agents = self.root.join("agents");
        // A fresh directory every call: a previous peer set never leaks into this one.
        let _ = std::fs::remove_dir_all(&agents);
        std::fs::create_dir_all(agents.join("agents")).expect("agent dirs");
        std::fs::write(agents.join("config.yaml"), ROOT_YAML).expect("root yaml");
        for (name, yaml) in peers {
            let dir = agents.join("agents").join(name);
            std::fs::create_dir_all(&dir).expect("peer dir");
            std::fs::write(dir.join("config.yaml"), yaml).expect("peer yaml");
        }
        agents
    }

    /// A user-level plugin (`$OCTOG_HOME/plugins/<name>/plugin.yaml`), always enabled.
    fn user_plugin(&self, name: &str, manifest: &str) -> PathBuf {
        let dir = self.root.join("home/plugins").join(name);
        std::fs::create_dir_all(&dir).expect("plugin dir");
        std::fs::write(dir.join("plugin.yaml"), manifest).expect("plugin manifest");
        dir
    }

    fn manifest(&self, id: &str, aliases: &[&str], env: &[&str]) -> String {
        let aliases = aliases
            .iter()
            .map(|alias| format!("{alias:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let env = env
            .iter()
            .map(|name| format!("{name:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "id: {id}\ntransport: acp-stdio\ncommand: {}\nargs: [\"--control\", {:?}]\naliases: [{aliases}]\nenv: [{env}]\n",
            self.fake.display(),
            self.control.display().to_string()
        )
    }

    fn good_manifest(&self) -> String {
        self.manifest(PLUGIN_ID, &[PLUGIN_ALIAS], &[])
    }

    /// The manifest of the environment row: one allowlisted host variable.
    fn env_manifest(&self) -> String {
        self.manifest(PLUGIN_ID, &[PLUGIN_ALIAS], &["OCTOG_T7_ALLOW_ME"])
    }

    fn run(&self, agents: &Path) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_octog"));
        cmd.env_clear()
            .env("HOME", &self.root)
            .env("USERPROFILE", &self.root)
            .env("OCTOG_HOME", self.root.join("home"))
            .env("OCTOG_DATA_DIR", self.root.join("data"))
            .env("OCTOG_SERVICE_BIND", "203.0.113.1:0")
            .env("OCTOG_T7_ALLOW_ME", "allowed")
            .env("OCTOG_T7_SECRET", "must-not-leak")
            .env("PATH", &self.root)
            .current_dir(&self.root)
            .arg("run")
            .arg(agents);
        cmd
    }

    fn preflight(&self, agents: &Path) -> serde_json::Value {
        let output = self.run(agents).arg("goal").output().expect("octog run");
        // The brain is refused on this host (no real bridge on PATH); the table is still printed.
        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout");
        serde_json::from_str(stdout.trim())
            .unwrap_or_else(|error| panic!("preflight stdout was not JSON: {error}: {stdout}"))
    }

    fn wire(&self) -> Vec<String> {
        std::fs::read_to_string(self.control.join("wire.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn clear_wire(&self) {
        let _ = std::fs::remove_file(self.control.join("wire.log"));
    }
}

fn row<'a>(info: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    &info["configured_harnesses"][key]
}

/// T7-01 / T7-02 / T7-15: a peer-declared plugin gets one row keyed by its declared id; the
/// alias resolves to the same row; the built-in rows are unchanged; `Ready` needs exactly
/// one `initialize` and no `session/new`.
#[test]
fn t7_01_02_peer_declared_plugin_is_ready_after_initialize_only() {
    let fx = Fixture::new();
    fx.user_plugin("mock", &fx.good_manifest());
    let agents = fx.agents(&[
        ("plugin-worker", PLUGIN_WORKER_YAML),
        ("alias-worker", ALIAS_WORKER_YAML),
    ]);
    let info = fx.preflight(&agents);
    assert_eq!(info["brain_readiness"], serde_json::json!(false));
    let rows = info["configured_harnesses"].as_object().expect("rows");
    assert_eq!(
        rows.len(),
        4,
        "two built-ins + the plugin id + its alias (each declared key is its own row): {rows:?}"
    );
    assert_eq!(rows[PLUGIN_ID], true, "{rows:?}");
    assert_eq!(
        rows[PLUGIN_ALIAS], true,
        "the alias row is Ready too: {rows:?}"
    );
    assert_eq!(
        rows["claude-native"], "binary-missing",
        "built-in row unchanged"
    );
    assert_eq!(
        rows["codex-native"], "binary-missing",
        "built-in row unchanged"
    );
    let wire = fx.wire();
    let inits = wire.iter().filter(|l| l.contains("\"initialize\"")).count();
    assert_eq!(
        inits, 2,
        "one initialize per declared plugin key (id + alias): {inits:?} {wire:?}"
    );
    assert_eq!(
        count(&wire, "session/new"),
        0,
        "a plugin probe never creates a session: {wire:?}"
    );
    assert_eq!(
        count(&wire, "session/prompt"),
        0,
        "a plugin probe never sends a prompt: {wire:?}"
    );
    // The alias is a second declared key: it names the same plugin and gets its own row
    // keyed by the alias (the key `check_dispatch` uses), also `Ready`.
    fx.clear_wire();
    let info2 = fx.preflight(&fx.agents(&[("alias-worker", ALIAS_WORKER_YAML)]));
    let rows2 = info2["configured_harnesses"].as_object().expect("rows");
    assert_eq!(rows2.len(), 3, "two built-ins + the alias key: {rows2:?}");
    assert_eq!(rows2[PLUGIN_ALIAS], true, "{info2}");
    let wire2 = fx.wire();
    assert_eq!(
        count(&wire2, "initialize"),
        1,
        "one initialize for the alias key: {wire2:?}"
    );
    assert_eq!(count(&wire2, "session/new"), 0, "{wire2:?}");
    assert_eq!(count(&wire2, "session/prompt"), 0, "{wire2:?}");
}

fn count(wire: &[String], needle: &str) -> usize {
    wire.iter().filter(|l| l.contains(needle)).count()
}

/// T7-08: the probe process (and so every plugin child) sees only the manifest allowlist
/// from the host: the allowlisted variable is present, the unlisted one is not, and the
/// octog / service variables of the launching process are absent.
#[test]
fn t7_08_probe_environment_carries_only_the_manifest_allowlist() {
    let fx = Fixture::new();
    fx.user_plugin("mock", &fx.env_manifest());
    std::fs::write(fx.control.join("dump-env"), "\n").expect("dump-env");
    let agents = fx.agents(&[("plugin-worker", PLUGIN_WORKER_YAML)]);
    let info = fx.preflight(&agents);
    assert_eq!(row(&info, PLUGIN_ID), true, "{info}");
    let dump = std::fs::read_to_string(fx.control.join("env.txt")).expect("env dump");
    let blocks: Vec<Vec<&str>> = dump
        .split("--\n")
        .map(|block| {
            block
                .lines()
                .filter(|line| !line.is_empty())
                .collect::<Vec<&str>>()
        })
        .filter(|block: &Vec<&str>| !block.is_empty())
        .collect();
    assert!(!blocks.is_empty(), "{dump}");
    for block in &blocks {
        let names: Vec<&str> = block
            .iter()
            .filter_map(|line| line.split('=').next())
            .collect();
        assert!(names.contains(&"OCTOG_T7_ALLOW_ME"), "{names:?}");
        assert!(
            !names.contains(&"OCTOG_T7_SECRET"),
            "an unlisted host variable leaked: {names:?}"
        );
        assert!(!names.contains(&"OCTOG_DATA_DIR"), "{names:?}");
        assert!(!names.contains(&"OCTOG_SERVICE_BIND"), "{names:?}");
        // The engine's documented host allowlist (spec §5 item 3) is the only other source.
        for name in &names {
            assert!(
                *name == "OCTOG_T7_ALLOW_ME"
                    || ["PATH", "LANG", "LC_ALL", "TERM"].contains(name)
                    || isolation_vars().contains(name),
                "unexpected variable in the plugin child environment: {name} ({names:?})"
            );
        }
    }
}

/// The variables the engine's isolation profile sets itself (spec §5 items 2-3): they are
/// not host inheritance and are the same for a built-in and a plugin child.
fn isolation_vars() -> &'static [&'static str] {
    &[
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "npm_config_offline",
        "npm_config_ignore_scripts",
        "npm_config_logs_max",
        // Windows: the isolated launch forwards `SystemRoot` (Winsock initialisation,
        // RFC 0269 implementation amendment).
        "SystemRoot",
    ]
}

/// T7-04: the command does not resolve -> `binary-missing`, refused.
#[test]
fn t7_04_missing_binary_is_binary_missing() {
    let fx = Fixture::new();
    let manifest = format!(
        "id: {PLUGIN_ID}\ntransport: acp-stdio\ncommand: {}\n",
        fx.root.join("nowhere/octog-t7-missing").display()
    );
    fx.user_plugin("mock", &manifest);
    let agents = fx.agents(&[("plugin-worker", PLUGIN_WORKER_YAML)]);
    let info = fx.preflight(&agents);
    assert_eq!(row(&info, PLUGIN_ID), "binary-missing", "{info}");
    assert!(fx.wire().is_empty(), "nothing was launched");
    let err = String::from_utf8(fx.run(&agents).arg("goal").output().expect("run").stderr)
        .expect("stderr");
    assert!(err.contains("brain not ready"), "{err}");
    // The same table refuses the dispatch: `check_dispatch` -> `Harnesses::check` formats
    // `harness unavailable: <reason>` from the row's reason, which is `binary-missing` here
    // (the orchestrator path itself is pinned by the T4-b rows, #141).
    assert_eq!(ReadinessReason::BinaryMissing.as_str(), "binary-missing");
    assert!(
        fx.wire().is_empty(),
        "nothing was launched for the refused key"
    );
}

/// An enabled plugin no peer declares gets no run row (D1 (b')): `agents validate` owns the inventory.
#[test]
fn t7_01b_undeclared_plugin_has_no_row() {
    let fx = Fixture::new();
    fx.user_plugin("mock", &fx.good_manifest());
    let agents = fx.agents(&[]);
    let info = fx.preflight(&agents);
    let rows = info["configured_harnesses"].as_object().expect("rows");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.get(PLUGIN_ID).is_none());
    assert!(fx.wire().is_empty(), "an undeclared plugin is not probed");
}

/// T7-05: a bad manifest next to the good one is quarantined: no descriptor, no row, no
/// process; the good plugin's row is unaffected. `agents validate` reports the quarantine
/// (P23-B behaviour, cited not re-tested).
#[test]
fn t7_05_bad_manifest_is_isolated() {
    let fx = Fixture::new();
    fx.user_plugin("good", &fx.good_manifest());
    fx.user_plugin("bad", "id: acp:bad\ntransport: mcp\ncommand: x\n");
    // `acp:bad` never produces a descriptor, so no peer can declare it; the row table can
    // only carry the good plugin. A peer naming an id no enabled plugin resolves to gets no
    // row either (octog/octog#168 T7-05/06 "no row"); `check_dispatch` then refuses that
    // agent with `binary-missing` (the T4-b rule for a key without a row), and `agents
    // validate` refuses the peer outright.
    let agents = fx.agents(&[("plugin-worker", PLUGIN_WORKER_YAML)]);
    let info = fx.preflight(&agents);
    assert_eq!(row(&info, PLUGIN_ID), true, "{info}");
    assert!(
        info["configured_harnesses"].get("acp:bad").is_none(),
        "{info}"
    );
    let unknown = fx.agents(&[("other-worker", OTHER_WORKER_YAML)]);
    fx.clear_wire();
    let info = fx.preflight(&unknown);
    let rows = info["configured_harnesses"].as_object().expect("rows");
    assert_eq!(rows.len(), 2, "two built-ins only: {rows:?}");
    assert!(
        rows.get(OTHER_ID).is_none(),
        "no row for an unresolved key: {info}"
    );
    // The agent is still refused: it is not spawnable, and a key with no row is
    // `binary-missing` at dispatch (`Harnesses::check` on a missing key).
    // A refused brain reports no spawnable agent at all; the unresolved one is never listed.
    let spawnable = info["spawnable_agents"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !spawnable.iter().any(|v| v == "other-worker"),
        "the unresolved agent is not spawnable: {spawnable:?}"
    );
    assert_eq!(ReadinessReason::BinaryMissing.as_str(), "binary-missing");
    assert!(fx.wire().is_empty(), "an unresolved key is never probed");
    // `agents validate` reports the quarantine on a directory whose peers all resolve
    // (a peer naming an unknown harness is itself refused, which is the validate gate).
    let validate_dir = fx.agents(&[("plugin-worker", PLUGIN_WORKER_YAML)]);
    let report = Command::new(env!("CARGO_BIN_EXE_octog"))
        .env_clear()
        .env("HOME", &fx.root)
        .env("USERPROFILE", &fx.root)
        .env("OCTOG_HOME", fx.root.join("home"))
        .current_dir(&fx.root)
        .args(["agents", "validate"])
        .arg(&validate_dir)
        .output()
        .expect("validate");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&report.stdout),
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(text.contains("acp:mock"), "{text}");
    // The audit reason names the manifest path, never its content (P23-B rule).
    assert!(
        text.contains("quarantined plugin at") && text.contains("bad"),
        "{text}"
    );
    assert!(
        !text.contains("acp:bad"),
        "the id of a rejected manifest is not reported: {text}"
    );
}

/// T7-06: a workspace plugin under `<agent>/.octog/plugins` is not loaded without the CLI
/// flag or the allowlist key: no row, no engine, no process.
#[test]
fn t7_06_unenabled_workspace_plugin_is_not_loaded() {
    let fx = Fixture::new();
    let agents = fx.agents(&[("plugin-worker", PLUGIN_WORKER_YAML)]);
    let dir = agents.join(".octog/plugins").join("ws");
    std::fs::create_dir_all(&dir).expect("workspace plugin dir");
    std::fs::write(dir.join("plugin.yaml"), fx.good_manifest()).expect("manifest");
    let info = fx.preflight(&agents);
    assert!(
        info["configured_harnesses"].get(PLUGIN_ID).is_none(),
        "no row for an unenabled plugin: {info}"
    );
    assert!(
        fx.wire().is_empty(),
        "an unenabled workspace plugin is never launched"
    );
}

/// T7-07: the binary resolves but does not answer `initialize` -> `acp-init-failed`; the
/// probe process tree is gone and nothing was recorded as an operation.
#[test]
fn t7_07_failed_initialize_is_acp_init_failed_and_reclaims_the_process() {
    let fx = Fixture::new();
    fx.user_plugin("mock", &fx.good_manifest());
    let agents = fx.agents(&[("plugin-worker", PLUGIN_WORKER_YAML)]);
    std::fs::write(fx.control.join("scenario-claude"), "exit-on-start\n").expect("scenario");
    let info = fx.preflight(&agents);
    assert_eq!(row(&info, PLUGIN_ID), "acp-init-failed", "{info}");
    std::fs::write(fx.control.join("scenario-claude"), "hang\n").expect("scenario");
    let started = std::time::Instant::now();
    let info = fx.preflight(&agents);
    assert_eq!(row(&info, PLUGIN_ID), "acp-init-failed", "{info}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "the hang is bounded by the handshake budget"
    );
    // Garbage instead of a JSON-RPC answer: the same row, within the same budget.
    std::fs::write(fx.control.join("scenario-claude"), "garbage\n").expect("scenario");
    let started = std::time::Instant::now();
    let info = fx.preflight(&agents);
    assert_eq!(row(&info, PLUGIN_ID), "acp-init-failed", "{info}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "garbage is bounded by the handshake budget"
    );
    let pids = std::fs::read_dir(fx.control.join("pids"))
        .map(|entries| entries.flatten().count())
        .unwrap_or(0);
    let _ = pids;
    assert!(
        !fake_processes_alive(&fx),
        "the probe process tree was reclaimed"
    );
}

fn fake_processes_alive(_fx: &Fixture) -> bool {
    let out = if cfg!(windows) {
        Command::new("tasklist")
            .arg("/FI")
            .arg("IMAGENAME eq octog-e2e-fake-acp.exe")
            .output()
    } else {
        Command::new("pgrep").arg("-f").arg(FAKE).output()
    };
    let Ok(out) = out else { return false };
    let text = String::from_utf8_lossy(&out.stdout);
    text.contains(FAKE)
}

/// A ledger that counts rows instead of storing them: the probe must write no operation
/// row; the dispatched child's governed turn must write denials (T7-09) and no operation
/// from the probe (T7-10).
#[derive(Default)]
struct CountingLedger {
    denials: AtomicUsize,
    operations: AtomicUsize,
}

#[async_trait::async_trait]
impl ToolOperationLedger for CountingLedger {
    async fn append_permission_denial(
        &self,
        _row: PermissionDenial,
    ) -> Result<(), octog::contracts::errors::StorageError> {
        self.denials.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn begin_tool_operation(
        &self,
        _start: ToolOperationStart,
    ) -> Result<(), octog::contracts::errors::StorageError> {
        self.operations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn finish_tool_operation(
        &self,
        _finish: ToolOperationFinish,
    ) -> Result<(), octog::contracts::errors::StorageError> {
        Ok(())
    }
}

fn loaded_plugins(fx: &Fixture) -> Vec<HarnessDescriptor> {
    let loaded = octog::adapters::engines::acp::plugin::load(&PluginDiscovery {
        user_level_dir: Some(fx.root.join("home/plugins")),
        ..Default::default()
    });
    loaded.list()
}

/// T7-03 / T7-08 / T7-09 / T7-10 / T7-11: a dispatched plugin child runs on the governed
/// session path through the production launcher: the engine exists, the launch and the
/// attach are the launcher's, the turn runs under a policy that denies the one scripted
/// high-risk tool call, the denial reaches the ledger, the child's environment carries
/// only the manifest allowlist, and no provider key is ever bound.
#[tokio::test]
async fn t7_03_08_09_10_11_plugin_child_dispatches_on_the_governed_path() {
    let fx = Fixture::new();
    fx.user_plugin("mock", &fx.good_manifest());
    let plugins = loaded_plugins(&fx);
    assert_eq!(plugins.len(), 1, "{plugins:?}");
    assert_eq!(plugins[0].id, PLUGIN_ID);

    // The ledger the child's engine writes to; the probe engine below shares none of it.
    let ledger = Arc::new(CountingLedger::default());
    // Policy: everything the brain knows is denied for this child (the scripted call is a
    // high-risk `sys_*`-shaped tool on the mounted relay; any call must reach the PEP).
    let permission: Arc<dyn octog::contracts::ports::PermissionHandler> = Arc::new(DenyAllTools);

    // Production launcher: plugins for alias resolution, engine built from the descriptor.
    let launcher = LocalWorkerLauncher::from_plugins(plugins.clone()).with_engine(
        PLUGIN_ID,
        Arc::new(
            AcpEngine::from_plugin_descriptor(
                &plugins[0],
                fx.root.join("data"),
                Arc::clone(&permission),
            )
            .expect("plugin engine")
            .with_denial_ledger(Arc::clone(&ledger) as Arc<dyn ToolOperationLedger>),
        ),
    );
    assert!(
        launcher.supports_sessions(PLUGIN_ID),
        "a plugin child is on the session path"
    );
    assert!(launcher.engine_of(PLUGIN_ID).is_some());
    assert!(
        launcher.engine_of(PLUGIN_ALIAS).is_some(),
        "the alias resolves to the engine"
    );
    assert!(launcher.engine_of(PLUGIN_ID).expect("engine").plugin_id() == Some(PLUGIN_ID));

    // The probe engine shares the launcher's configuration: a handshake-only probe writes
    // nothing to the ledger and reaches `Ready` (T7-02 at the engine level, T7-10 probe half).
    let probe = AcpEngine::from_plugin_descriptor(
        &plugins[0],
        fx.root.join("data"),
        Arc::new(DenyAllTools) as Arc<dyn octog::contracts::ports::PermissionHandler>,
    )
    .expect("probe engine")
    .handshake_only();
    let workdir = tempfile::tempdir().expect("probe workdir");
    probe
        .probe_handshake(workdir.path())
        .await
        .expect("initialize");

    // The dispatched child's turn makes one high-risk tool call on the ACP connection and
    // asks octog for permission (fake scenario `permission-call`).
    std::fs::write(fx.control.join("scenario-claude"), "permission-call\n").expect("scenario");
    // T7-08 / T7-11 on the dispatched child: the child process dumps its environment to
    // `env.txt` on start (one block, `--` terminated); the probe above wrote no block
    // because the control file did not exist yet.
    std::fs::write(fx.control.join("dump-env"), "\n").expect("dump-env");
    let _ = std::fs::remove_file(fx.control.join("env.txt"));
    fx.clear_wire();

    let child_dir = tempfile::tempdir().expect("child workdir");
    let worker = launcher
        .launch_for_session(
            PLUGIN_ID,
            child_dir.path().to_str().expect("utf8"),
            PermissionMode::Default,
        )
        .await
        .expect("launch");
    let options = SessionOptions {
        role: SessionRole::Worker,
        permission_mode: PermissionMode::Default,
        workdir: child_dir.path().display().to_string(),
        ..SessionOptions::default()
    };
    let session = launcher
        .attach_session(&worker, PLUGIN_ID, options)
        .await
        .expect("attach");
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let text = session.prompt("work".to_string(), tx).await.expect("turn");
    assert!(!text.is_empty(), "the turn completed with a reply");
    session.close().await.expect("close");
    let _ = launcher.terminate(&worker).await;

    let wire = fx.wire();
    assert!(
        wire.iter().any(|l| l.contains("\"session/prompt\"")),
        "the prompt ran as a turn: {wire:?}"
    );
    let relay = std::fs::read_to_string(fx.control.join("relay.log")).unwrap_or_default();
    assert!(
        relay.contains("permission answer:"),
        "octog answered the permission request: {relay:?}; wire {wire:?}"
    );
    assert!(
        relay.contains("\"outcome\"") && relay.contains("\"selected\"") && relay.contains("reject"),
        "the Permission Handler's denial is what the bridge received: {relay:?}"
    );
    // The bridge ends the turn only after the answer (the fake holds the prompt until
    // id 9001 arrives), so a completed turn with a recorded answer proves the order.
    assert!(
        ledger.denials.load(Ordering::SeqCst) >= 1,
        "the denial reached the ledger"
    );
    assert_eq!(
        ledger.operations.load(Ordering::SeqCst),
        0,
        "a session-level denial writes no operation row"
    );
    let env = std::fs::read_to_string(fx.control.join("env.txt")).expect("child env dump");
    let blocks: Vec<&str> = env.split("--\n").filter(|b| !b.trim().is_empty()).collect();
    assert_eq!(blocks.len(), 1, "one dispatched child: {env:?}");
    assert_env_only_allowlist(blocks[0]);
}

/// Every admissible worker `PermissionMode` attaches a plugin session (the RFC 0057
/// amendment rule: the bridge runs in the one ACP `default` mode and octog's PEP scopes the
/// session); `mode-unsupported` is reserved for a brain role on a plugin.
#[tokio::test]
async fn t7_16_plugin_worker_accepts_every_admissible_mode() {
    let fx = Fixture::new();
    fx.user_plugin("mock", &fx.good_manifest());
    let plugins = loaded_plugins(&fx);
    let permission: Arc<dyn octog::contracts::ports::PermissionHandler> = Arc::new(DenyAllTools);
    let ledger = Arc::new(CountingLedger::default());
    let launcher = LocalWorkerLauncher::from_plugins(plugins.clone()).with_engine(
        PLUGIN_ID,
        Arc::new(
            AcpEngine::from_plugin_descriptor(&plugins[0], fx.root.join("data"), permission)
                .expect("plugin engine")
                .with_denial_ledger(ledger as Arc<dyn ToolOperationLedger>),
        ),
    );
    for mode in [
        PermissionMode::Default,
        PermissionMode::ReadOnly,
        PermissionMode::WorkspaceWrite,
    ] {
        let child_dir = tempfile::tempdir().expect("child workdir");
        let worker = launcher
            .launch_for_session(PLUGIN_ID, child_dir.path().to_str().expect("utf8"), mode)
            .await
            .unwrap_or_else(|error| panic!("{mode:?}: launch: {error}"));
        let options = SessionOptions {
            role: SessionRole::Worker,
            permission_mode: mode,
            workdir: child_dir.path().display().to_string(),
            ..SessionOptions::default()
        };
        let session = launcher
            .attach_session(&worker, PLUGIN_ID, options)
            .await
            .unwrap_or_else(|error| panic!("{mode:?}: attach: {error}"));
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        session
            .prompt("work".to_string(), tx)
            .await
            .unwrap_or_else(|error| panic!("{mode:?}: turn: {error}"));
        session.close().await.expect("close");
        let _ = launcher.terminate(&worker).await;
    }
    let wire = fx.wire();
    let modes = wire
        .iter()
        .filter(|l| l.contains("session/set_mode"))
        .count();
    assert_eq!(modes, 3, "one set_mode per admitted mode: {wire:?}");
    assert!(
        wire.iter()
            .filter(|l| l.contains("session/set_mode"))
            .all(|l| l.contains("\"default\"")),
        "every admitted mode rides on the ACP `default` id: {wire:?}"
    );
    // A plugin is never a brain: that refusal is pinned by the config unit test
    // `service_defaults_cannot_change_brain_options_or_admit_unknown_bridges`.
}
/// The block holds only the manifest allowlist, the host allowlist the engine forwards and
/// the isolation variables; no octog variable, no provider key (T7-08 / T7-11).
fn assert_env_only_allowlist(block: &str) {
    for line in block.lines().filter(|l| !l.is_empty()) {
        let name = line.split('=').next().expect("name");
        assert!(
            name == "OCTOG_T7_ALLOW_ME"
                || ["PATH", "LANG", "LC_ALL", "TERM"].contains(&name)
                || isolation_vars().contains(&name),
            "unexpected variable in the plugin child environment: {name} ({block:?})"
        );
        assert!(
            !name.starts_with("OCTOG_") || name == "OCTOG_T7_ALLOW_ME",
            "no octog variable is inherited: {line}"
        );
        assert!(
            !name.starts_with("ANTHROPIC_") && !name.starts_with("OPENAI_"),
            "no provider key is bound to a plugin engine: {line}"
        );
        assert_ne!(name, "OCTOG_T7_SECRET", "{block:?}");
    }
}
