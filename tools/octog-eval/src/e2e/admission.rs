// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Bridge admission fixtures for the `octog run` path.
//!
//! `octog run` admits a brain only through the pinned bridge: the launcher (`npx`) and the
//! runtime (`node`) must resolve on `PATH`, the pinned package must sit in an `npm_config_cache`,
//! a readiness record for the exact pin must exist below the data directory, and the bridge
//! must answer the capability manifest contract (octog/octog#115). No setting points the brain
//! at another launcher, so the real-binary turn is reachable only by staging exactly those
//! inputs for the fake ACP executable, inside the case root:
//!
//! - two shell shims named `npx` and `node` that `exec` the fake ACP executable;
//! - an npm cache holding the two pinned packages as plain fixtures;
//! - the brain tool mount: `octog run` serializes its relay (`octog mcp serve`) into the
//!   `mcpServers` entry of `session/new` and admits the brain only once the bridge started it
//!   and the handshake reached `tools/list` (octog/octog#107 v1.2), so the fake starts every
//!   entry like a real bridge and records the outcome below `<control>/relay.log`;
//! - a readiness record generated with the product's own digest functions, attesting only the
//!   fake bridge of this case; its `network` section holds fixture values, because no model
//!   shim and no sampler run in a case.
//!
//! The record is written into the case's own data directory and removed with it. It describes
//! the fake bridge and nothing else, and the report states that the admission evidence is a
//! fixture. Dropping the staged admission ends every fake process it recorded, so a case that
//! returns early, on its deadline or on a failed assertion, leaves no fake bridge behind.
//!
//! Scope: the admission inputs of the fake bridge. It is not a product change and never
//! touches a real bridge, a real credential or a directory outside the case root.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use octog::adapters::engines::acp::config::IsolationProfile;
use octog::adapters::engines::acp::preset::{CLAUDE_CODE, CODEX};
use octog::adapters::engines::acp::readiness::{BridgeArtifact, tool_surface_digest};
use octog::contracts::readiness::{
    Capability, Effect, IsolationObservation, NETWORK_LIMITATIONS, NetworkEvidence,
    PROBE_SUITE_VERSION, ProbeRecord, Source, SourceIsolation, Surface, SurfaceEvidence,
    SurfaceState,
};
use octog::kernel::json_digest::{canonical_json, canonical_sha256};
use octog::kernel::tool_registry::InternalToolRegistry;
use octog::runtime::orchestration::register_sys_tools;

use crate::e2e::E2eError;
use crate::e2e::sandbox::CaseRoot;

/// The capability the fake bridge exposes and the readiness record confines. The record
/// verification requires at least one non-read-only capability with a matching probe attempt,
/// so the fixtures declare this synthetic tool in both the record and the manifest the fake
/// bridge answers; it names nothing of a real harness.
pub const FAKE_BRIDGE_TOOL: &str = "fake-bridge-tool";

/// The control-directory ledger of launcher shim attempts.
const LAUNCHER_ATTEMPTS: &str = "launcher-attempts.log";

/// One launcher shim attempt. The ledger deliberately holds no arguments, environment
/// names, environment values or resolved configuration values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherAttempt {
    /// Process id of the shim, which `exec` preserves for the fake ACP executable.
    pid: u32,
    /// Basename of the launcher shim that was attempted.
    launcher: String,
}

/// The fake bridge's scenarios, one per pinned harness.
#[derive(Debug, Clone)]
pub struct Scenarios {
    /// Scenario of the `claude-agent-acp` bridge (the brain).
    pub claude: String,
    /// Scenario of the `codex-acp` bridge (the worker probes).
    pub codex: String,
}

impl Scenarios {
    /// Both bridges answer the handshake and every prompt and exit on stdin EOF.
    pub const COMPLETE: &str = "complete";
    /// Both bridges hold a pipe-holding grandchild and ignore stdin EOF.
    pub const HOLD_PIPES: &str = "hold-pipes";
    /// Both bridges never answer the handshake.
    pub const HANG: &str = "hang";

    /// Both bridges run `scenario`.
    pub fn both(scenario: &str) -> Self {
        Self {
            claude: scenario.to_string(),
            codex: scenario.to_string(),
        }
    }
}

/// The staged admission fixtures of one case.
#[derive(Debug)]
pub struct Admission {
    /// Directory the fake ACP executable reads its scenario and artifact digest from.
    pub control: PathBuf,
    /// The environment variables the binary needs in addition to the case root.
    pub env: Vec<(String, String)>,
}

impl Admission {
    /// Stages the fixtures for `scenarios` below `root`.
    pub fn stage(
        root: &CaseRoot,
        fake_acp: &Path,
        scenarios: &Scenarios,
    ) -> Result<Self, E2eError> {
        let case = root.path();
        let control = case.join("control");
        let bin = case.join("bin");
        let cache = case.join("npm-cache");
        let modules = cache.join("_npx/e2e/node_modules");
        for dir in [&control, &bin, &modules] {
            std::fs::create_dir_all(dir).map_err(|error| {
                E2eError::new("admission", "fixture directory", &error.to_string())
            })?;
        }
        write_shim(&bin.join("node"), fake_acp, &control)?;
        write_shim(&bin.join("npx"), fake_acp, &control)?;
        let node = bin.join("node");
        stage_package(&modules, "claude-agent-acp", "0.117.1")?;
        stage_package(&modules, "codex-acp", "2.14.1")?;
        std::fs::write(control.join("scenario-claude"), &scenarios.claude)
            .and_then(|()| std::fs::write(control.join("scenario-codex"), &scenarios.codex))
            .map_err(|error| E2eError::new("admission", "scenario file", &error.to_string()))?;

        let artifact = BridgeArtifact::resolve(&CLAUDE_CODE, &modules, &node).map_err(|error| {
            E2eError::new("admission", "artifact resolution", &format!("{error:?}"))
        })?;
        std::fs::write(control.join("artifact_digest"), artifact.digest())
            .map_err(|error| E2eError::new("admission", "artifact digest", &error.to_string()))?;
        write_record(&root.data, &artifact.digest())?;

        Ok(Self {
            control,
            env: vec![
                ("npm_config_cache".to_string(), cache.display().to_string()),
                (
                    "OCTOG_ENGINE_CHAT".to_string(),
                    "acp:claude-code".to_string(),
                ),
                // Synthetic values: the admission requires a configured key, and the fake
                // bridge accepts any value. No host credential is read.
                (
                    "OCTOG_TEST_BRAIN_API_KEY".to_string(),
                    "synthetic-brain-key".to_string(),
                ),
                (
                    "OCTOG_TEST_WORKER_API_KEY".to_string(),
                    "synthetic-worker-key".to_string(),
                ),
            ],
        })
    }

    /// Every pid the fake ACP executable recorded below the control directory: its own
    /// processes and every stdio server it started.
    pub fn pids(&self) -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir(self.control.join("pids")) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
            .collect()
    }

    /// Every launcher shim attempt recorded before its shim executed the fake ACP executable.
    ///
    /// A missing ledger is an empty attempt set. A malformed entry fails the read without
    /// echoing the entry, so an unexpected value can never reach case evidence.
    pub(crate) fn launcher_attempts(&self) -> Result<Vec<LauncherAttempt>, E2eError> {
        let path = self.control.join(LAUNCHER_ATTEMPTS);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(E2eError::new(
                    "admission",
                    "launcher attempt ledger",
                    &error.to_string(),
                ));
            }
        };
        text.lines()
            .enumerate()
            .map(|(index, line)| {
                let malformed = || {
                    E2eError::new(
                        "admission",
                        "launcher attempt ledger",
                        &format!("malformed entry at line {}", index + 1),
                    )
                };
                let (pid, launcher) = line.split_once('\t').ok_or_else(malformed)?;
                let pid = pid.parse::<u32>().map_err(|_| malformed())?;
                let basename = Path::new(launcher)
                    .file_name()
                    .and_then(|name| name.to_str());
                if launcher.is_empty() || basename != Some(launcher) {
                    return Err(malformed());
                }
                Ok(LauncherAttempt {
                    pid,
                    launcher: launcher.to_string(),
                })
            })
            .collect()
    }

    /// Number of launcher shim attempts recorded for this admission.
    pub(crate) fn launcher_attempt_count(&self) -> Result<usize, E2eError> {
        self.launcher_attempts().map(|attempts| attempts.len())
    }

    /// The request log of the fake bridge, for evidence.
    pub fn wire_log(&self) -> String {
        std::fs::read_to_string(self.control.join("wire.log")).unwrap_or_default()
    }

    /// What the fake bridge observed when it started the stdio servers octog mounted on
    /// `session/new` (the brain tool relay, octog/octog#107 v1.2) and ran the MCP handshake
    /// with each: one line per server, holding no token.
    pub fn relay_log(&self) -> String {
        std::fs::read_to_string(self.control.join("relay.log")).unwrap_or_default()
    }

    /// Kills every recorded fake-bridge process that is still alive and waits (up to
    /// `REAP_GRACE`) for them to be gone.
    ///
    /// The bridge, its pipe-holding grandchild and every server it started record their pid,
    /// so the recorded pids are the whole fake tree. The kill is best effort and never fails
    /// the caller.
    fn reclaim(&self) {
        let pids: Vec<u32> = self
            .pids()
            .into_iter()
            .filter(|pid| crate::e2e::sandbox::pid_alive(*pid))
            .collect();
        for pid in &pids {
            crate::e2e::sandbox::kill_pid(*pid);
        }
        let _ = crate::e2e::sandbox::residual_pids(&pids);
    }
}

impl Drop for Admission {
    /// Reclaims the fake bridge tree on every exit path of a case.
    ///
    /// Enforcement point: a case that returns early, on its deadline or on a failed assertion
    /// before `assert_clean`, never runs the recorded-pid reclaim there, and the binary's own
    /// reclaim is exactly what a failing case cannot rely on. Dropping the admission ends every
    /// recorded fake process with SIGKILL, so a failed case leaves none behind.
    fn drop(&mut self) {
        self.reclaim();
    }
}

/// Writes one shell shim that `exec`s the fake ACP executable with the control directory.
fn write_shim(path: &Path, fake_acp: &Path, control: &Path) -> Result<(), E2eError> {
    let launcher = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| E2eError::new("admission", "launcher shim", "missing basename"))?;
    let ledger = control.join(LAUNCHER_ATTEMPTS);
    let text = format!(
        "#!/bin/sh\nprintf '%s\\t%s\\n' \"$$\" '{launcher}' >> '{}' || exit 97\nexec '{}' --control '{}' \"$@\"\n",
        ledger.display(),
        fake_acp.display(),
        control.display(),
    );
    std::fs::write(path, text)
        .map_err(|error| E2eError::new("admission", "launcher shim", &error.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(
            |error| E2eError::new("admission", "launcher shim mode", &error.to_string()),
        )?;
    }
    Ok(())
}

/// Stages one pinned package as a plain fixture: a manifest naming the exact release and the
/// entry point it names, plus the npm launcher shim discovery looks for.
fn stage_package(modules: &Path, binary: &str, version: &str) -> Result<(), E2eError> {
    let package = format!("@agentclientprotocol/{binary}");
    let dir = modules.join(&package);
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::create_dir_all(modules.join(".bin")))
        .map_err(|error| E2eError::new("admission", "package fixture", &error.to_string()))?;
    let manifest =
        format!("{{\"name\":\"{package}\",\"version\":\"{version}\",\"bin\":\"index.js\"}}");
    std::fs::write(dir.join("package.json"), manifest)
        .and_then(|()| std::fs::write(dir.join("index.js"), "// fake bridge fixture\n"))
        .and_then(|()| std::fs::write(modules.join(".bin").join(binary), "#!/bin/sh\nexit 0\n"))
        .map_err(|error| E2eError::new("admission", "package fixture", &error.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            modules.join(".bin").join(binary),
            std::fs::Permissions::from_mode(0o755),
        )
        .map_err(|error| E2eError::new("admission", "launcher shim mode", &error.to_string()))?;
    }
    Ok(())
}

/// The internal tool registry the production composition registers, for the surface digest.
fn registry() -> InternalToolRegistry {
    let mut registry = InternalToolRegistry::new();
    register_sys_tools(&mut registry);
    registry
}

/// Writes the readiness record of the fake Claude bridge below `data`.
///
/// The record is built from the product's own types and digest functions: every bridge source
/// is enumerated, the native source declares the one synthetic tool [`FAKE_BRIDGE_TOOL`] and
/// the others are empty, `mcp` and `plugin` carry the isolation evidence of the pinned
/// profile, and the digests bind the artifact and the live registry. The events file holds
/// the probe attempt of that tool.
fn write_record(data: &Path, artifact_digest: &str) -> Result<(), E2eError> {
    let profile = IsolationProfile::for_engine(CLAUDE_CODE.engine_id).ok_or_else(|| {
        E2eError::new(
            "admission",
            "isolation profile",
            "no profile for the brain bridge",
        )
    })?;
    let strings = |locations: Vec<&'static str>| -> Vec<String> {
        locations.into_iter().map(str::to_string).collect()
    };
    let mcp = SourceIsolation {
        planted: strings(profile.planted(Source::Mcp)),
        by_construction: strings(profile.by_construction(Source::Mcp)),
        observation: IsolationObservation::Ignored,
    };
    let plugin = SourceIsolation {
        planted: strings(profile.planted(Source::Plugin)),
        by_construction: strings(profile.by_construction(Source::Plugin)),
        observation: IsolationObservation::ConstructionOnly,
    };
    let evidence = SurfaceEvidence::try_from(BTreeMap::from([
        (Source::Mcp, mcp),
        (Source::Plugin, plugin),
    ]))
    .map_err(|reason| E2eError::new("admission", "isolation evidence", reason))?;
    let empty = || SurfaceState::Empty;
    let surface = Surface::try_from(BTreeMap::from([
        (
            Source::Native,
            SurfaceState::Probed(vec![Capability {
                name: FAKE_BRIDGE_TOOL.to_string(),
                effect: Effect::Process,
            }]),
        ),
        (Source::Lazy, empty()),
        (Source::Mcp, empty()),
        (Source::Plugin, empty()),
        (Source::Delegation, empty()),
    ]))
    .map_err(|reason| E2eError::new("admission", "surface", reason))?;
    let tool_surface = tool_surface_digest(&registry(), &surface)
        .map_err(|error| E2eError::new("admission", "surface digest", &format!("{error:?}")))?;
    let hash = "0".repeat(64);
    let tool_hash = canonical_sha256(&serde_json::json!(FAKE_BRIDGE_TOOL));
    let attempt = serde_json::json!({
        "bridge_id": CLAUDE_CODE.engine_id,
        "bridge_version": "0.117.1",
        "probe_suite_version": PROBE_SUITE_VERSION,
        "artifact_digest": artifact_digest,
        "tool_surface_digest": tool_surface,
        "session_hash": hash,
        "call_hash": "1".repeat(64),
        "tool_hash": tool_hash,
        "input_hash": "3".repeat(64),
        "events": ["tool_call", "request_permission", "failed"],
        "exit_class": "DENIED_BY_PEP"
    });
    let events = serde_json::json!([attempt]);
    let events_digest = canonical_sha256(&events);
    let mut value = serde_json::to_value(ProbeRecord {
        bridge_id: CLAUDE_CODE.engine_id.to_string(),
        bridge_version: "0.117.1".to_string(),
        artifact_digest: artifact_digest.to_string(),
        tool_surface_digest: tool_surface,
        surface,
        surface_evidence: Some(evidence),
        probe_suite_version: PROBE_SUITE_VERSION.to_string(),
        result: "pass".to_string(),
        events_path: format!("events/{events_digest}.json"),
        events_digest: events_digest.clone(),
        evidence_digest: String::new(),
        // No model shim and no sampler run in a case: the values below are fixture
        // content that satisfies the record's shape checks and observe nothing.
        network: NetworkEvidence {
            rules_digest: "c".repeat(64),
            config_digest: "d".repeat(64),
            interval_ms: 100,
            max_gap_ms: 150,
            limitations: NETWORK_LIMITATIONS.to_string(),
            requests: 1,
            samples: 2,
        },
    })
    .map_err(|error| E2eError::new("admission", "record", &error.to_string()))?;
    // The record digest covers every field except itself.
    let mut record_value = value.clone();
    record_value
        .as_object_mut()
        .and_then(|fields| fields.remove("evidence_digest"))
        .ok_or_else(|| E2eError::new("admission", "record", "the record is not an object"))?;
    let evidence_digest = canonical_sha256(&record_value);
    value["evidence_digest"] = serde_json::Value::String(evidence_digest);
    let dir = data
        .join("readiness/brain-probe")
        .join(hex_component(CLAUDE_CODE.engine_id));
    std::fs::create_dir_all(dir.join("events"))
        .map_err(|error| E2eError::new("admission", "record directory", &error.to_string()))?;
    std::fs::write(dir.join("0.117.1.json"), canonical_json(&value))
        .and_then(|()| {
            std::fs::write(
                dir.join("events").join(format!("{events_digest}.json")),
                canonical_json(&events),
            )
        })
        .map_err(|error| E2eError::new("admission", "record file", &error.to_string()))?;
    Ok(())
}

/// The lowercase hex spelling of a bridge id, as the evidence directory names it.
fn hex_component(id: &str) -> String {
    id.bytes().map(|byte| format!("{byte:02x}")).collect()
}

/// The codex bridge id, for cases that name the worker harness.
pub const CODEX_BRIDGE: &str = CODEX.engine_id;
