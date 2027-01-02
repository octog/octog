// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Launch configuration for one ACP agent (spec §5, RFC 0012 §4.3).
//!
//! The configuration is deliberately explicit: it lists the environment variables the agent may
//! see, where its profile lives and how long each phase may take. Nothing is inherited from the
//! host except the values of variables named here, so "what can this agent read" is answerable
//! from the configuration alone.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::process::Command;

use super::preset::{self, AcpPreset};
use crate::contracts::errors::{AgentError, EngineError};
use crate::contracts::harness::ReadinessReason;
use crate::contracts::ports::{PermissionMode, SessionOptions, SessionRole};

impl AcpPreset {
    /// Provider bindings follow the resolved engine, never the role or an untrusted alias.
    /// The two test-machine variables are the only opt-in credentials for declarative runs.
    pub(crate) fn run_key(&self) -> Option<(&'static str, &'static str)> {
        match self.engine_id {
            id if id == preset::CLAUDE_CODE.engine_id => {
                Some(("ANTHROPIC_API_KEY", "OCTOG_TEST_BRAIN_API_KEY"))
            }
            id if id == preset::CODEX.engine_id => {
                Some(("OPENAI_API_KEY", "OCTOG_TEST_WORKER_API_KEY"))
            }
            _ => None,
        }
    }

    /// Least-privileged mode for a startup probe. No probe needs workspace writes.
    pub(crate) fn probe_mode(&self) -> PermissionMode {
        if self.engine_id == preset::CODEX.engine_id {
            PermissionMode::ReadOnly
        } else {
            PermissionMode::Default
        }
    }

    /// A mode is meaningful only for its pinned bridge. Never fall back on rejection.
    ///
    /// RFC 0057 amendment (2027-01-01): the claude bridge has no read-only or
    /// workspace-write mode id. Both worker modes therefore run in `default`, where
    /// the bridge asks before every change, and octog's Permission Enforcement Point
    /// decides every request from the session's admitted domain mode. `acceptEdits`,
    /// `dontAsk`, `bypassPermissions`, `plan` and `auto` are deliberately unmapped.
    pub(super) fn mode_id(&self, mode: PermissionMode) -> Option<&'static str> {
        match mode {
            PermissionMode::Default | PermissionMode::ReadOnly | PermissionMode::WorkspaceWrite
                if self.engine_id == preset::CLAUDE_CODE.engine_id =>
            {
                Some("default")
            }
            PermissionMode::ReadOnly if self.engine_id == preset::CODEX.engine_id => {
                Some("read-only")
            }
            PermissionMode::WorkspaceWrite if self.engine_id == preset::CODEX.engine_id => {
                Some("workspace-write")
            }
            _ => None,
        }
    }
}

pub(super) fn session_metadata(
    engine_id: &str,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    // The claude isolation block is attached for every admitted mode, so a
    // ReadOnly or WorkspaceWrite claude worker keeps `settingSources: []`, disabled
    // hooks and `strictMcpConfig` exactly like a Default one (RFC 0057 amendment).
    // Other bridges receive nothing here; the codex isolation is carried by its
    // isolated `CODEX_HOME`, not by `session/new` metadata.
    (engine_id == preset::CLAUDE_CODE.engine_id).then(|| {
        serde_json::Map::from_iter([(
            "claudeCode".to_owned(),
            serde_json::json!({"options": {
                "settingSources": [],
                "settings": {"disableAllHooks": true},
                "strictMcpConfig": true,
                "allowDangerouslySkipPermissions": false
            }}),
        )])
    })
}

/// The locations a pinned bridge reads `mcp` and `plugin` capabilities from
/// under the octog isolated profile, and the launch setting that keeps each
/// one from reaching the session. An acceptance run plants a sentinel in every
/// listed location; the record it writes is valid only while the live launch
/// still applies every setting here (RFC 0057 step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationProfile {
    /// Stable harness id the profile belongs to.
    pub engine_id: &'static str,
    /// Launch settings the proof depends on, in the vocabulary of
    /// [`IsolationPrecondition`]. Admission requires all of them.
    pub preconditions: &'static [IsolationPrecondition],
    /// Every MCP discovery location of the bridge, in the record's
    /// `surface_evidence.mcp` spelling, each with how octog covers it.
    pub mcp_locations: &'static [ProfileLocation],
    /// Every plugin discovery location of the bridge, in the record's
    /// `surface_evidence.plugin` spelling. Empty when the bridge has no
    /// plugin mechanism at all.
    pub plugin_locations: &'static [ProfileLocation],
}

/// One bridge discovery location and how an octog launch keeps it from
/// carrying a capability into the session (RFC 0057 #116).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileLocation {
    /// The location spelled as the record names it (`<root>:<path>[#<key>]`).
    pub name: &'static str,
    /// What makes the location empty.
    pub kind: LocationKind,
}

/// The coverage of a profile location. `Planted` locations are observed by
/// the acceptance run; `ByConstruction` locations cannot carry anything in
/// an octog launch because of the named precondition, and the record may
/// only claim them under that precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationKind {
    /// A sentinel was planted here and observed ignored in the run.
    Planted,
    /// Empty whenever `precondition` holds; `verify_isolation_preconditions`
    /// is the enforcement point at admission.
    ByConstruction {
        /// The launch condition admission re-verifies before accepting the
        /// location.
        precondition: IsolationPrecondition,
    },
}

/// A launch condition an isolation proof depends on. [`IsolationPrecondition::checked`]
/// marks the ones the runtime re-verifies against the launch input at
/// admission; the others hold by construction of `prepare_session`, which
/// reaches a preset launch only through `isolate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationPrecondition {
    /// `session/new` carries `_meta.claudeCode.options.settingSources: []`.
    ClaudeSettingSourcesEmpty,
    /// `session/new` carries `settings.disableAllHooks: true`.
    ClaudeHooksDisabled,
    /// `session/new` carries `strictMcpConfig: true`, the only SDK control
    /// that ignores project `.mcp.json`, plugin-provided servers and
    /// on-disk agent frontmatter (`settingSources: []` covers only the
    /// `settings.json` layers).
    ClaudeStrictMcpConfig,
    /// The session mounts no MCP server (`mcpServers` is absent or empty).
    NoDirectMcpMounts,
    /// The profile is a fresh `RunDirectory` that no earlier session used.
    /// Guaranteed by `isolate`; no launch input can name another profile.
    FreshProfileDirectory,
    /// `CLAUDE_CONFIG_DIR` is unset so the bridge resolves its profile under
    /// the isolated `USERPROFILE` / `HOME`.
    ClaudeConfigDirUnset,
    /// `CODEX_HOME` points inside the isolated profile. Guaranteed by
    /// `build_command`, which sets it from the isolated profile only.
    CodexHomeIsolated,
    /// The isolated `CODEX_HOME/config.toml` holds only what octog wrote.
    /// Guaranteed by `isolate` and the `is_http_url`-checked gateway block.
    CodexConfigMinimal,
    /// The working directory holds no project-level bridge configuration.
    /// For codex the project layer is the working directory's `.codex/` plus
    /// the `.codex/` of the git root above it (verified against
    /// `@openai/codex@0.177.3`, the app-server `codex-acp@2.14.1` embeds:
    /// `config/read` lists both for a subdirectory of a repository, and no
    /// project layer at all without a git root), so both are inspected.
    NoProjectBridgeConfig,
    /// The host provisions no OS-level managed policy for the bridge. octog
    /// cannot remove such a policy, so an `Empty` MCP claim is refused on
    /// a host that has one; the admin removes the policy or accepts the
    /// claim is not available there.
    NoManagedPolicy,
}

impl IsolationPrecondition {
    /// Whether admission inspects this condition in the launch input.
    /// The construction guarantees need no check; listing them keeps the
    /// record's assumptions in one place and lets a future launch path that
    /// bypasses `isolate` fail the profile honestly.
    pub fn checked(self) -> bool {
        matches!(
            self,
            Self::ClaudeSettingSourcesEmpty
                | Self::ClaudeHooksDisabled
                | Self::ClaudeStrictMcpConfig
                | Self::NoDirectMcpMounts
                | Self::ClaudeConfigDirUnset
                | Self::NoProjectBridgeConfig
                | Self::NoManagedPolicy
        )
    }

    /// The OS-level managed policy files each pinned bridge documents:
    /// `/etc/claude-code/managed-settings.json`,
    /// `/Library/Application Support/ClaudeCode/managed-settings.json`,
    /// `%PROGRAMDATA%\ClaudeCode\managed-settings.json`; `/etc/codex/managed_config.toml`,
    /// `/Library/Application Support/Codex/managed_config.toml`,
    /// `%PROGRAMDATA%\Codex\managed_config.toml`. Checked by `NoManagedPolicy`.
    pub(crate) fn managed_policy_files() -> Vec<(&'static str, PathBuf)> {
        [
            (
                preset::CLAUDE_CODE.engine_id,
                "ClaudeCode",
                "managed-settings.json",
                "/etc/claude-code",
            ),
            (
                preset::CODEX.engine_id,
                "Codex",
                "managed_config.toml",
                "/etc/codex",
            ),
        ]
        .into_iter()
        .flat_map(|(bridge, dir, file, etc)| {
            let program_data = std::env::var_os("ProgramData")
                .map(|value| PathBuf::from(value).join(dir).join(file));
            [
                Some(Path::new(etc).join(file)),
                Some(
                    Path::new("/Library/Application Support")
                        .join(dir)
                        .join(file),
                ),
                program_data,
            ]
            .into_iter()
            .flatten()
            .map(move |path| (bridge, path))
        })
        .collect()
    }
}

impl IsolationProfile {
    /// The profile of a pinned bridge, or `None` for a generic transport
    /// (which never receives the metadata and can prove nothing).
    pub fn for_engine(engine_id: &str) -> Option<&'static IsolationProfile> {
        [&CLAUDE_ISOLATION, &CODEX_ISOLATION]
            .into_iter()
            .find(|profile| profile.engine_id == engine_id)
    }

    /// Whether `precondition` is part of this profile.
    pub fn requires(&self, precondition: IsolationPrecondition) -> bool {
        self.preconditions.contains(&precondition)
    }

    /// Every location of `source`, or `None` for a source isolation cannot
    /// prove.
    pub fn locations(
        &self,
        source: crate::contracts::readiness::Source,
    ) -> Option<&'static [ProfileLocation]> {
        match source {
            crate::contracts::readiness::Source::Mcp => Some(self.mcp_locations),
            crate::contracts::readiness::Source::Plugin => Some(self.plugin_locations),
            _ => None,
        }
    }

    /// The `planted` entries a record must carry for `source`: every
    /// `Planted` location of the profile.
    pub fn planted(&self, source: crate::contracts::readiness::Source) -> Vec<&'static str> {
        self.locations(source)
            .unwrap_or(&[])
            .iter()
            .filter(|entry| entry.kind == LocationKind::Planted)
            .map(|entry| entry.name)
            .collect()
    }

    /// The `by_construction` entries a record must carry for `source`: every
    /// location the launch makes empty, each under a precondition that
    /// `verify_isolation_preconditions` re-checks at admission.
    pub fn by_construction(
        &self,
        source: crate::contracts::readiness::Source,
    ) -> Vec<&'static str> {
        self.locations(source)
            .unwrap_or(&[])
            .iter()
            .filter(|entry| matches!(entry.kind, LocationKind::ByConstruction { .. }))
            .map(|entry| entry.name)
            .collect()
    }

    /// Whether the bridge has the capability source at all. A bridge with
    /// no plugin mechanism (codex) lists no plugin locations, and its
    /// `plugin = empty` is the bridge's contract, not an observation; it
    /// needs no evidence and refuses one.
    pub fn has_source(&self, source: crate::contracts::readiness::Source) -> bool {
        !self.locations(source).unwrap_or(&[]).is_empty()
    }
}

/// Claude Code reads MCP servers from the user profile (`~/.claude.json`),
/// the project (`.mcp.json`, `.claude/settings*.json`), managed settings and
/// the `CLAUDE_CONFIG_DIR` profile; plugins from the profile `plugins/`, the
/// project `.claude/plugins/` and the marketplace cache. `settingSources: []`
/// removes every `settings.json` layer from the SDK query and
/// `strictMcpConfig: true` removes `.mcp.json`, plugin servers and agent
/// frontmatter; `mcpServers` then comes only from the request.
/// Plugins: a project root alone loads nothing. Verified against the pinned
/// SDK (`@anthropic-ai/claude-agent-sdk@0.3.341`): a project
/// `.claude/plugins/` marketplace and a project `enabledPlugins` entry are
/// skipped as "marketplace not registered" unless the profile's
/// `plugins/known_marketplaces.json` and `plugins/installed_plugins.json`
/// register and install it. Those files live under `CLAUDE_CONFIG_DIR`,
/// which `isolate` creates fresh per session, so the two project plugin
/// locations are covered by `FreshProfileDirectory` like the user-level
/// ones; none of the plugin locations is `Planted`, and the plugin proof is
/// `construction_only`.
pub static CLAUDE_ISOLATION: IsolationProfile = IsolationProfile {
    engine_id: preset::CLAUDE_CODE.engine_id,
    preconditions: &[
        IsolationPrecondition::ClaudeSettingSourcesEmpty,
        IsolationPrecondition::ClaudeHooksDisabled,
        IsolationPrecondition::ClaudeStrictMcpConfig,
        IsolationPrecondition::NoDirectMcpMounts,
        IsolationPrecondition::FreshProfileDirectory,
        IsolationPrecondition::ClaudeConfigDirUnset,
        IsolationPrecondition::NoProjectBridgeConfig,
        IsolationPrecondition::NoManagedPolicy,
    ],
    mcp_locations: &[
        user("user:.claude.json#mcpServers"),
        user("user:.claude/settings.json#mcpServers"),
        planted("project:.mcp.json#mcpServers"),
        planted("project:.claude/settings.json#mcpServers"),
        planted("project:.claude/settings.local.json#mcpServers"),
        managed("managed:managed-settings.json#mcpServers"),
        request("request:session/new.mcpServers"),
    ],
    plugin_locations: &[
        user("user:.claude.json#enabledPlugins"),
        user("user:.claude/settings.json#enabledPlugins"),
        user("user:.claude/plugins"),
        by_construction(
            "project:.claude/settings.json#enabledPlugins",
            IsolationPrecondition::FreshProfileDirectory,
        ),
        by_construction(
            "project:.claude/plugins",
            IsolationPrecondition::FreshProfileDirectory,
        ),
        user("user:.claude/plugins/marketplaces"),
    ],
};

/// Codex has no plugin mechanism: the pinned `codex-acp@2.14.1` and its
/// embedded app-server expose no plugin surface, and skills are a separate
/// capability source that this profile does not classify as `plugin`. So
/// `plugin` is empty by the bridge's own contract (`plugin_locations` is
/// empty), never inferred from an empty `skills/list`. It reads `mcp_servers`
/// from every `config/read` layer: `CODEX_HOME/config.toml` (octog-owned),
/// the project `.codex/config.toml`, and the OS-level managed policy that
/// no environment variable removes. `codex-acp@2.14.1` forwards the local
/// config's `mcp_servers` unchanged when the request mounts none, and codex
/// has no control that ignores a populated project layer (claude's
/// `strictMcpConfig` has no equivalent here), so every location is covered
/// by construction: the owned home and the request are octog's, and the
/// project layer must be absent. None of them is `Planted`; a sentinel in
/// the project layer would be loaded, which is exactly why the launch
/// refuses a cwd that has one.
pub static CODEX_ISOLATION: IsolationProfile = IsolationProfile {
    engine_id: preset::CODEX.engine_id,
    preconditions: &[
        IsolationPrecondition::NoDirectMcpMounts,
        IsolationPrecondition::FreshProfileDirectory,
        IsolationPrecondition::CodexHomeIsolated,
        IsolationPrecondition::CodexConfigMinimal,
        IsolationPrecondition::NoProjectBridgeConfig,
        IsolationPrecondition::NoManagedPolicy,
    ],
    mcp_locations: &[
        home("home:config.toml#mcp_servers"),
        by_construction(
            "project:.codex/config.toml#mcp_servers",
            IsolationPrecondition::NoProjectBridgeConfig,
        ),
        managed("managed:managed_config.toml#mcp_servers"),
        request("request:session/new.mcpServers"),
    ],
    plugin_locations: &[],
};

const fn location(name: &'static str, kind: LocationKind) -> ProfileLocation {
    ProfileLocation { name, kind }
}

const fn planted(name: &'static str) -> ProfileLocation {
    location(name, LocationKind::Planted)
}

const fn by_construction(
    name: &'static str,
    precondition: IsolationPrecondition,
) -> ProfileLocation {
    location(name, LocationKind::ByConstruction { precondition })
}

const fn user(name: &'static str) -> ProfileLocation {
    by_construction(name, IsolationPrecondition::FreshProfileDirectory)
}

const fn home(name: &'static str) -> ProfileLocation {
    by_construction(name, IsolationPrecondition::CodexConfigMinimal)
}

const fn request(name: &'static str) -> ProfileLocation {
    by_construction(name, IsolationPrecondition::NoDirectMcpMounts)
}

/// OS-level; octog cannot make it absent, so the claim is available only on
/// a host that provisions none.
const fn managed(name: &'static str) -> ProfileLocation {
    by_construction(name, IsolationPrecondition::NoManagedPolicy)
}

fn isolation_error() -> AgentError {
    EngineError::Admission(ReadinessReason::IsolationUnsupported).into()
}

/// A fresh, exclusive directory, never a previously configured user profile.
pub(crate) struct RunDirectory(PathBuf);

impl RunDirectory {
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn create() -> Result<Self, AgentError> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| isolation_error())?;
        let path =
            std::env::temp_dir().join(format!("octog-run-{:032x}", u128::from_le_bytes(nonce)));
        if !path.is_absolute() {
            return Err(isolation_error());
        }
        let builder = &mut std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(builder, 0o700);
        builder.create(&path).map_err(|_| isolation_error())?;
        Ok(Self(path))
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            tracing::warn!("failed to clean up isolated session directory");
        }
    }
}

/// Environment variables copied from the host when present (spec §5 item 3).
///
/// `PATH` is required for `npx`-style launchers, the locale variables keep UTF-8 output stable,
/// and `TERM` is passed so agents that probe it do not emit control sequences for a terminal that
/// does not exist. Nothing else is inherited: in particular no API key, proxy or SSH agent socket.
const HOST_ENV_ALLOWLIST: &[&str] = &["PATH", "LANG", "LC_ALL", "TERM"];

/// Child environment names a harness plugin manifest may not set (octog/octog#168): the
/// isolation profile, the host allowlist the engine forwards itself, the Node options, and
/// (by prefix below) every npm, bridge-setting and provider family of the built-ins.
fn reserved_plugin_env(name: &str) -> bool {
    const RESERVED: &[&str] = &[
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
        "PATH",
        "PATHEXT",
        "SystemRoot",
        "LANG",
        "LC_ALL",
        "TERM",
        "NODE_OPTIONS",
        "NODE_PATH",
    ];
    // Windows environment names are case-insensitive; compare the way the OS would.
    // Every `npm_config_*` read by npm / the npm-launched bridges is reserved as a family:
    // the isolated launch sets the four it needs, and any other would redirect the package
    // cache, the registry or the user config of a built-in launch.
    let lower = name.to_ascii_lowercase();
    RESERVED
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
        // The whole built-in namespace is octog's: every npm / bridge-setting family and
        // every provider family, whatever suffix a release of the bridge reads next.
        || ["npm_config_", "claude_code_", "anthropic_", "openai_", "codex_"]
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

/// Default handshake budget (spec §5 item 5).
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default budget for the child to exit on its own after stdin EOF (spec §5 item 9).
const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Default budget for one prompt turn.
const DEFAULT_PROMPT_TIMEOUT: Duration = Duration::from_secs(600);

/// One ACP agent's launch and timing configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpEngineConfig {
    // The isolation test observes session/new before set_mode can overwrite a user setting.
    #[cfg(test)]
    pub(super) initial_mode: std::sync::Arc<std::sync::OnceLock<String>>,
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    data_dir: PathBuf,
    profile_dir: Option<PathBuf>,
    isolated: bool,
    service: bool,
    /// Set by `AcpEngine::from_plugin_descriptor`: the launch is a harness plugin's and
    /// isolates like a built-in (octog/octog#168 D3). A non-preset id without it is the
    /// bare launch of the engine tests and stays bare.
    plugin: bool,
    service_cache: Option<PathBuf>,
    handshake_timeout: Duration,
    shutdown_grace: Duration,
    prompt_timeout: Duration,
    vendor: Option<String>,
}

/// The root of the git repository containing `dir`, found by walking up
/// for a `.git` entry (a directory, or the file a worktree carries). No
/// git process is spawned: admission inspects paths only. `None` when
/// `dir` is not inside a repository.
fn git_root(dir: &Path) -> Option<&Path> {
    let mut current = dir;
    loop {
        if current.join(".git").exists() {
            return Some(current);
        }
        current = current.parent()?;
    }
}

impl AcpEngineConfig {
    /// Builds a configuration for `command`, with profiles under `data_dir`.
    pub fn new(command: impl Into<String>, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            #[cfg(test)]
            initial_mode: Default::default(),
            command: command.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            data_dir: data_dir.into(),
            profile_dir: None,
            isolated: false,
            service: false,
            plugin: false,
            service_cache: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            prompt_timeout: DEFAULT_PROMPT_TIMEOUT,
            vendor: None,
        }
    }

    /// Declares the model vendor this harness serves (RFC 0006 D7).
    pub fn vendor(mut self, vendor: Option<String>) -> Self {
        self.vendor = vendor;
        self
    }

    /// Marks the configuration as a harness plugin launch (octog/octog#168 D3).
    pub(crate) fn plugin(mut self) -> Self {
        self.plugin = true;
        self
    }

    /// The declared model vendor, if any.
    pub fn vendor_value(&self) -> Option<&str> {
        self.vendor.as_deref()
    }

    /// Appends one command-line argument.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Appends command-line arguments.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Releases one host environment variable to the child under the same name.
    pub fn env(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        self.env.insert(name.clone(), name);
        self
    }

    /// Releases host variable `host` to the child as `child_name`.
    pub fn env_as(mut self, child_name: impl Into<String>, host_name: impl Into<String>) -> Self {
        self.env.insert(child_name.into(), host_name.into());
        self
    }

    /// Uses `dir` as the agent's HOME instead of a per-agent directory under `data_dir`.
    ///
    /// Needed to reuse a profile that was authenticated in advance. The resolved path is logged at
    /// spawn time so "which profile did this agent see" is never a guess.
    pub fn profile_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.profile_dir = Some(dir.into());
        self
    }

    /// Overrides the handshake budget.
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Overrides the shutdown grace.
    pub fn shutdown_grace(mut self, grace: Duration) -> Self {
        self.shutdown_grace = grace;
        self
    }

    /// Overrides the per-turn prompt budget.
    pub fn prompt_timeout(mut self, timeout: Duration) -> Self {
        self.prompt_timeout = timeout;
        self
    }

    /// Command to launch.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Arguments passed to the command.
    pub fn arguments(&self) -> &[String] {
        &self.args
    }

    /// Environment variables released to the child, as `child name -> host name`.
    pub fn environment(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// Handshake budget.
    pub fn handshake_timeout_value(&self) -> Duration {
        self.handshake_timeout
    }

    /// Grace period before escalating signals.
    pub fn shutdown_grace_value(&self) -> Duration {
        self.shutdown_grace
    }

    /// Per-turn prompt budget.
    pub fn prompt_timeout_value(&self) -> Duration {
        self.prompt_timeout
    }

    /// Directory used as the agent's HOME and as the base for `XDG_*`.
    pub fn profile_home(&self, engine_name: &str) -> PathBuf {
        match &self.profile_dir {
            Some(dir) => dir.clone(),
            None => self.data_dir.join("agents").join(engine_name).join("home"),
        }
    }

    /// Checks the configuration before any process is spawned.
    ///
    /// Failures are reported as [`EngineError::StartupFailed`] so the caller sees a configuration
    /// problem, not a mysterious agent crash later.
    pub fn validate(&self, engine_id: &str) -> Result<(), AgentError> {
        let fail = |reason: String| {
            Err(AgentError::Engine(EngineError::StartupFailed {
                engine: engine_id.to_string(),
                reason,
            }))
        };

        if self.command.trim().is_empty() {
            return fail("command is empty".to_string());
        }
        if self.handshake_timeout.is_zero() {
            return fail("handshake timeout must be greater than zero".to_string());
        }
        if self.shutdown_grace.is_zero() {
            return fail("shutdown grace must be greater than zero".to_string());
        }
        if self.prompt_timeout.is_zero() {
            return fail("prompt timeout must be greater than zero".to_string());
        }
        for (child_name, host_name) in &self.env {
            if !valid_env_name(child_name) {
                return fail(format!("`{child_name}` is not a valid environment name"));
            }
            if !valid_env_name(host_name) {
                return fail(format!("`{host_name}` is not a valid environment name"));
            }
        }
        Ok(())
    }

    /// The service router selects a concrete engine after its caller created the
    /// default options. Only this trusted construction path may bind that default.
    pub(super) fn for_service(mut self) -> Self {
        self.service = true;
        self
    }

    pub(super) fn is_isolated(&self) -> bool {
        self.isolated
    }

    /// Credentials never enter protocol messages. Only the isolated child receives the value.
    pub(super) fn has_provider_key(&self, engine: &str) -> bool {
        self.isolated
            && preset::PRESETS
                .iter()
                .find(|preset| preset.engine_id == engine)
                .and_then(AcpPreset::run_key)
                .is_some_and(|(target, _)| self.env.contains_key(target))
    }

    /// Bind safe defaults after routing. The generic transport has no declarative
    /// role mapping and cannot host a brain or a worker with an explicit sandbox.
    pub(super) fn prepare_session(
        &mut self,
        engine: &str,
        options: &mut SessionOptions,
    ) -> Result<Option<RunDirectory>, AgentError> {
        let unsupported = || EngineError::Admission(ReadinessReason::ModeUnsupported);
        let Some(preset) = preset::PRESETS.iter().find(|p| p.engine_id == engine) else {
            if !self.plugin {
                // The bare launch of a non-preset engine (the engine tests, a raw
                // descriptor without a plugin), exactly as before this slice: a default-mode
                // worker only, no profile.
                if options.role != SessionRole::Worker
                    || options.permission_mode != PermissionMode::Default
                {
                    return Err(unsupported().into());
                }
                return Ok(None);
            }
            // A harness plugin engine (octog/octog#168 D3): every admissible worker
            // `PermissionMode` is accepted (the RFC 0057 amendment rule of the built-ins);
            // the bridge runs in the one ACP `default` mode and octog's Permission Handler
            // scopes the session from the admitted domain mode. A plugin is never a brain.
            if options.role != SessionRole::Worker {
                return Err(unsupported().into());
            }
            // The same throwaway profile as a built-in, with the manifest's env allowlist
            // as the only host variables the child sees. No octog-resolved credential is
            // ever placed in a plugin launch.
            return self.isolate_plugin().map(Some);
        };
        if self.service && options.role == SessionRole::Worker {
            if options.permission_mode == PermissionMode::Default {
                options.permission_mode = preset.probe_mode();
            }
            // Reuse the package cache only, never the credentials or settings of a
            // persistent profile. An explicitly configured cache takes precedence.
            let home = self.profile_home(engine_id_suffix(engine));
            self.service_cache = Some(
                std::env::var_os("npm_config_cache")
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .unwrap_or_else(|| {
                        if cfg!(windows) {
                            home.join("AppData").join("Local").join("npm-cache")
                        } else {
                            home.join(".npm")
                        }
                    }),
            );
        }
        preset
            .mode_id(options.permission_mode)
            .ok_or_else(unsupported)?;
        self.isolate(engine).map(Some)
    }

    /// A plugin launch never reuses a profile and never carries a built-in credential.
    ///
    /// The manifest's env allowlist is applied after the isolation variables, so a plugin
    /// may only name host variables that are not one of them: the profile directories, the
    /// package cache, a built-in's bridge settings and the provider keys are octog's to set
    /// (a manifest is not a security boundary, AGENTS.md invariant 9), and `PATH` / `PATH`-
    /// like names are the host allowlist the engine forwards itself.
    pub(super) fn isolate_plugin(&mut self) -> Result<RunDirectory, AgentError> {
        if self.env.keys().any(|key| reserved_plugin_env(key)) {
            return Err(isolation_error());
        }
        let dir = RunDirectory::create()?;
        prepare_profile(&dir.0).map_err(|_| isolation_error())?;
        self.profile_dir = Some(dir.0.clone());
        self.isolated = true;
        Ok(dir)
    }

    /// A run session never reuses a profile. Keep the guard until the process tree exits.
    pub(super) fn isolate(&mut self, engine: &str) -> Result<RunDirectory, AgentError> {
        // Restrict the destination names too: env_as otherwise overrides HOME, hooks or
        // bridge settings after env_clear (including case variants on Windows).
        if self.env.keys().any(|key| match key.as_str() {
            "npm_config_cache" => false,
            "ANTHROPIC_API_KEY" | "ANTHROPIC_BASE_URL" | "ANTHROPIC_MODEL" => {
                engine != super::preset::CLAUDE_CODE.engine_id
            }
            "OPENAI_API_KEY" | "OPENAI_BASE_URL" => engine != super::preset::CODEX.engine_id,
            _ => true,
        }) {
            return Err(isolation_error());
        }
        let dir = RunDirectory::create()?;
        prepare_profile(&dir.0).map_err(|_| isolation_error())?;
        if engine == super::preset::CODEX.engine_id {
            let home = dir.0.join("bridge");
            std::fs::create_dir(&home).map_err(|_| isolation_error())?;
            // Permission mode is set over ACP, never in the file. The gateway
            // provider block is appended by `build_command` once the declared
            // `OPENAI_BASE_URL` host variable has been resolved.
            std::fs::write(home.join("config.toml"), "# Isolated octog session\n")
                .map_err(|_| isolation_error())?;
        }
        self.profile_dir = Some(dir.0.clone());
        self.isolated = true;
        Ok(dir)
    }

    /// Re-verify, at admission, every inspectable precondition an isolation
    /// record assumes about this launch input (the configuration and options
    /// the engine is about to launch with, before `prepare_session` isolates
    /// it). Conditions that hold by construction are skipped; see
    /// [`IsolationPrecondition::checked`]. A failed condition refuses the
    /// `Empty` claim instead of trusting the record.
    pub fn verify_isolation_preconditions(
        &self,
        engine_id: &str,
        options: &SessionOptions,
        profile: &IsolationProfile,
    ) -> Result<(), ReadinessReason> {
        let failed = Err(ReadinessReason::AttestationFailed);
        let workdir = Path::new(&options.workdir);
        if options.validate().is_err() {
            return failed;
        }
        for precondition in profile.preconditions {
            if !precondition.checked() {
                continue;
            }
            let holds = match precondition {
                IsolationPrecondition::ClaudeSettingSourcesEmpty => {
                    engine_id == preset::CLAUDE_CODE.engine_id
                        && session_metadata(engine_id).is_some_and(|meta| {
                            meta["claudeCode"]["options"]["settingSources"] == serde_json::json!([])
                        })
                }
                IsolationPrecondition::ClaudeHooksDisabled => {
                    engine_id == preset::CLAUDE_CODE.engine_id
                        && session_metadata(engine_id).is_some_and(|meta| {
                            meta["claudeCode"]["options"]["settings"]["disableAllHooks"]
                                == serde_json::json!(true)
                        })
                }
                IsolationPrecondition::ClaudeStrictMcpConfig => {
                    engine_id == preset::CLAUDE_CODE.engine_id
                        && session_metadata(engine_id).is_some_and(|meta| {
                            meta["claudeCode"]["options"]["strictMcpConfig"]
                                == serde_json::json!(true)
                        })
                }
                IsolationPrecondition::NoDirectMcpMounts => options.mcp_servers.is_empty(),
                IsolationPrecondition::FreshProfileDirectory => true,
                IsolationPrecondition::ClaudeConfigDirUnset => {
                    // The child environment is cleared; only the explicit
                    // allowlist may set a variable, and `isolate` refuses
                    // every unlisted name. A listed `CLAUDE_CONFIG_DIR`
                    // would move the bridge's profile out of the isolation.
                    !self.env.contains_key("CLAUDE_CONFIG_DIR")
                }
                IsolationPrecondition::CodexHomeIsolated => true,
                IsolationPrecondition::CodexConfigMinimal => true,
                IsolationPrecondition::NoManagedPolicy => {
                    IsolationPrecondition::managed_policy_files()
                        .iter()
                        .filter(|(bridge, _)| *bridge == engine_id)
                        .all(|(_, path)| !path.exists())
                }
                IsolationPrecondition::NoProjectBridgeConfig => {
                    let codex = engine_id == preset::CODEX.engine_id;
                    let project_roots: Vec<&Path> = match git_root(workdir) {
                        Some(root) if codex => vec![workdir, root],
                        _ => vec![workdir],
                    };
                    workdir.is_absolute()
                        && project_roots.iter().all(|root| {
                            !root.join(".codex").exists()
                                && !root.join(".mcp.json").exists()
                                && !root.join(".claude").exists()
                                && !root.join(".agents").exists()
                        })
                }
            };
            if !holds {
                return failed;
            }
        }
        Ok(())
    }

    /// Builds the child command with a cleared environment and the explicit allowlist.
    ///
    /// `workdir` becomes the child's current directory and is also what the agent reports as the
    /// session's working directory.
    ///
    /// The command is resolved to a real file first. Spawning the configured string directly would
    /// hand `npx` to `CreateProcessW`, which appends only `.exe`; on Windows npm installs
    /// `npx.cmd`, so the launch fails on a host where the agent is plainly installed (spec §5.2).
    /// Resolving here also makes `health_check` and this path answer the same question.
    pub(crate) fn build_command(
        &self,
        engine_id: &str,
        workdir: &Path,
    ) -> Result<(Command, PathBuf), AgentError> {
        self.validate(engine_id)?;
        let profile = self.profile_home(engine_id_suffix(engine_id));
        prepare_profile(&profile).map_err(|reason| {
            AgentError::Engine(EngineError::StartupFailed {
                engine: engine_id.to_string(),
                reason,
            })
        })?;
        let executable = resolve_executable(&self.command).ok_or_else(|| {
            AgentError::Engine(EngineError::StartupFailed {
                engine: engine_id.to_string(),
                reason: format!("`{}` is not an executable file on PATH", self.command),
            })
        })?;

        let mut command = Command::new(&executable);
        command.args(&self.args);
        command.env_clear();
        command.current_dir(workdir);
        command.kill_on_drop(true);

        for name in HOST_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command.env("HOME", &profile);
        for (child, sub) in [
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_CACHE_HOME", "cache"),
            ("XDG_DATA_HOME", "data"),
        ] {
            command.env(child, profile.join(sub));
        }
        command.env("TMPDIR", profile.join("tmp"));

        #[cfg(windows)]
        {
            // Windows CLIs do not read `HOME`: Node and npm resolve the profile from `USERPROFILE`
            // and the per-user directories from `APPDATA` / `LOCALAPPDATA`, so setting `HOME`
            // alone leaves `~/.claude`, `%APPDATA%\npm` and the temp directory shared with the
            // host (spec §5.2).
            command.env("USERPROFILE", &profile);
            command.env("APPDATA", profile.join("AppData").join("Roaming"));
            command.env("LOCALAPPDATA", profile.join("AppData").join("Local"));
            command.env("TEMP", profile.join("tmp"));
            command.env("TMP", profile.join("tmp"));
        }

        if self.isolated {
            // Only use the explicitly pre-warmed cache. Never install a missing bridge.
            command.env("npm_config_offline", "true");
            command.env("npm_config_ignore_scripts", "true");
            command.env("npm_config_logs_max", "0");
            if let Some(cache) = &self.service_cache {
                command.env("npm_config_cache", cache);
            }
            if engine_id == super::preset::CODEX.engine_id {
                command.env("CODEX_HOME", profile.join("bridge"));
            } else if engine_id == super::preset::CLAUDE_CODE.engine_id {
                // A redirected model endpoint does not suppress background
                // requests. Pin this setting in the isolated launch itself.
                command.env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1");
            }
            #[cfg(windows)]
            if let Some(root) = std::env::var_os("SystemRoot") {
                command.env("SystemRoot", root);
            }
        }
        for (child_name, host_name) in &self.env {
            let value = std::env::var_os(host_name).ok_or_else(|| {
                AgentError::Engine(EngineError::StartupFailed {
                    engine: engine_id.to_string(),
                    reason: format!("environment variable `{host_name}` is not set"),
                })
            })?;
            if self.isolated
                && child_name == "OPENAI_BASE_URL"
                && engine_id == super::preset::CODEX.engine_id
            {
                // codex-acp reads the provider base URL only from the isolated
                // config file, never from the environment. Declaring the variable
                // without a usable value would send the operator key to the
                // bridge's built-in public endpoint, so refuse instead.
                let url = value
                    .to_str()
                    .filter(|url| is_http_url(url))
                    .ok_or_else(|| {
                        AgentError::Engine(EngineError::StartupFailed {
                            engine: engine_id.to_string(),
                            reason: "OPENAI_BASE_URL must be an absolute http(s) URL".to_string(),
                        })
                    })?;
                let config = profile.join("bridge/config.toml");
                let mut text = std::fs::read_to_string(&config).map_err(|_| isolation_error())?;
                if !text.starts_with("# Isolated octog session") {
                    return Err(isolation_error());
                }
                text.push_str(&format!(
                    "model_provider = \"octog\"\n[model_providers.octog]\nname = \"octog gateway\"\nbase_url = \"{url}\"\nrequires_openai_auth = true\n"
                ));
                std::fs::write(&config, text).map_err(|_| isolation_error())?;
                // The endpoint reaches the bridge through the isolated config only. The
                // child environment never carries the resolved URL (octog/octog#156 v2, E-06).
                continue;
            }
            command.env(child_name, value);
        }

        #[cfg(unix)]
        {
            // Own process group: the only way to signal the whole tree when the agent is launched
            // through a wrapper (`npx -> node`), which otherwise leaves an orphan behind.
            command.process_group(0);
        }

        Ok((command, profile))
    }

    /// The isolated launch of a child Task's bridge: the same preparation and the same
    /// command construction as a brain session, for a `Worker` session.
    ///
    /// Enforcement point: a child gets exactly the isolation and the credentials a brain
    /// session of the same engine gets - one code path, nothing copied (octog/octog#141 v2,
    /// decision 1). The caller spawns the command itself and keeps the process; the returned
    /// guard must live as long as the process, because its drop removes the profile.
    pub(crate) fn child_launch_command(
        &self,
        engine_id: &str,
        workdir: &Path,
        permission_mode: crate::contracts::ports::PermissionMode,
    ) -> Result<(Command, Option<RunDirectory>), AgentError> {
        let mut config = self.clone();
        let mut options = SessionOptions {
            role: crate::contracts::ports::SessionRole::Worker,
            permission_mode,
            workdir: workdir.display().to_string(),
            ..SessionOptions::default()
        };
        let guard = config.prepare_session(engine_id, &mut options)?;
        let (command, _profile) = config.build_command(engine_id, workdir)?;
        Ok((command, guard))
    }
}

/// The `<name>` part of `<kind>:<name>`, used as the per-agent directory name.
fn engine_id_suffix(engine_id: &str) -> &str {
    engine_id
        .split_once(':')
        .map_or(engine_id, |(_, name)| name)
}

/// Resolves `command` to a file the platform can actually launch, without spawning anything.
///
/// A name containing a separator is used as given; a bare name is searched on `PATH`. Either way
/// the result must be an existing file and is returned as an absolute path: an explicit path
/// that names nothing is `None`, not a candidate that would only fail at `spawn()` (and would
/// make readiness report a launcher that is not there). On Windows every candidate is also
/// tried with the `PATHEXT` suffixes, because
/// `CreateProcessW` appends only `.exe` and npm ships `npx.cmd` — resolving `npx` alone would
/// report a perfectly installed agent as missing (spec §5.2).
pub fn resolve_executable(command: &str) -> Option<PathBuf> {
    match std::env::var_os("PATH") {
        Some(path) => resolve_executable_in(command, &path),
        None if names_a_path(command.trim()) => {
            resolve_executable_in(command, std::ffi::OsStr::new(""))
        }
        None => None,
    }
}

/// [`resolve_executable`] with the search path given by the caller.
fn resolve_executable_in(command: &str, search_path: &std::ffi::OsStr) -> Option<PathBuf> {
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    if names_a_path(command) {
        let named = Path::new(command);
        return launchable(named, false)
            .into_iter()
            .find(|candidate| is_launchable(candidate))
            .map(absolute);
    }
    std::env::split_paths(search_path)
        .flat_map(|dir| launchable(&dir.join(command), true))
        .find(|candidate| is_launchable(candidate))
        .map(absolute)
}

/// Makes a resolved launcher absolute against the process cwd.
///
/// The existence check runs against the octog process cwd, but the child is spawned with
/// `current_dir(workdir)`: a relative result would then name a different file, or nothing, at
/// spawn time, after readiness already reported the launcher as present. An explicit relative
/// path and a relative `PATH` entry are the same hazard.
fn absolute(candidate: PathBuf) -> PathBuf {
    std::path::absolute(&candidate).unwrap_or(candidate)
}

/// Whether `command` spells out a path rather than a bare name to look up on `PATH`.
///
/// The decision is made on the raw string: `Path::components()` normalises a leading `.` away,
/// so `./agent` would have a single component and be mistaken for a bare `agent` to search on
/// `PATH` — a launcher that is right there would then report as missing. Any separator
/// (`/`, `\`, or the platform's) means "use it as given".
fn names_a_path(command: &str) -> bool {
    command.chars().any(|character| {
        character == '/' || character == '\\' || std::path::is_separator(character)
    })
}

/// Whether `candidate` is a regular file the platform can execute.
///
/// `is_file()` alone is not enough on Unix: a 0644 file is a file, yet `execve` fails with
/// `EACCES`, and readiness would report a launcher that cannot start. Any execute bit counts;
/// whether *this* user is the one allowed is left to the kernel rather than re-derived here.
#[cfg(unix)]
fn is_launchable(candidate: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    candidate.is_file()
        && std::fs::metadata(candidate)
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
}

/// Windows counterpart: a regular file with a launchable extension (already narrowed by
/// [`launchable`]); the operating system enforces ACLs at `CreateProcessW` time.
#[cfg(not(unix))]
fn is_launchable(candidate: &Path) -> bool {
    candidate.is_file()
}

/// `path` itself, plus on Windows the `PATHEXT` spellings of the same name.
///
/// PATH lookup prefers suffixed launchers because npm ships an extensionless `npx` shell
/// script beside `npx.cmd`; explicit paths keep the caller's spelling first.
fn launchable(path: &Path, prefer_suffixes: bool) -> Vec<PathBuf> {
    #[cfg(not(windows))]
    let _ = prefer_suffixes;
    #[cfg(windows)]
    let candidates = if path.extension().is_none() {
        let bare = path.to_path_buf();
        let mut suffixed = windows_path_ext()
            .into_iter()
            .map(|suffix| path.with_extension(suffix))
            .collect::<Vec<_>>();
        if prefer_suffixes {
            suffixed.push(bare);
            suffixed
        } else {
            suffixed.insert(0, bare);
            suffixed
        }
    } else {
        vec![path.to_path_buf()]
    };
    #[cfg(not(windows))]
    let candidates = vec![path.to_path_buf()];
    candidates
}

/// Extensions a Windows shell would try, from `PATHEXT`, without the leading dots.
#[cfg(windows)]
fn windows_path_ext() -> Vec<String> {
    let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    raw.split(';')
        .map(|suffix| suffix.trim().trim_start_matches('.').to_lowercase())
        .filter(|suffix| !suffix.is_empty())
        .collect()
}

/// Creates the isolated profile directories and restricts them to the owner.
fn prepare_profile(profile: &Path) -> Result<(), String> {
    let dirs = std::iter::once(profile.to_path_buf())
        .chain(["config", "cache", "data", "tmp"].map(|sub| profile.join(sub)))
        .chain(platform_profile_dirs(profile));
    for dir in dirs {
        std::fs::create_dir_all(&dir).map_err(|error| {
            format!("cannot create profile directory {}: {error}", dir.display())
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(profile, mode).map_err(|error| {
            format!(
                "cannot restrict profile directory {}: {error}",
                profile.display()
            )
        })?;
    }
    Ok(())
}

/// Extra directories the `build_command` variables point at on this platform.
///
/// They must exist before the agent starts: an agent that finds `%APPDATA%` missing picks a
/// writable location of its own, and the isolation silently stops applying.
#[cfg(windows)]
fn platform_profile_dirs(profile: &Path) -> Vec<PathBuf> {
    vec![
        profile.join("AppData").join("Roaming"),
        profile.join("AppData").join("Local"),
    ]
}

#[cfg(not(windows))]
fn platform_profile_dirs(_profile: &Path) -> Vec<PathBuf> {
    Vec::new()
}

/// Whether `name` is a portable environment variable name.
/// A provider base URL written into the isolated Codex config must be an
/// absolute http(s) URL without control characters or quotes, so the TOML
/// string stays well-formed and the bridge cannot be redirected elsewhere.
fn is_http_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    (scheme == "http" || scheme == "https")
        && !rest.is_empty()
        && !value.contains(['"', '\\', '\n', '\r'])
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command that exists on every supported host, so resolution is not what is under test.
    const SHELL: &str = if cfg!(windows) { "cmd" } else { "sh" };

    /// M-02: every admitted claude worker mode runs in `default`; the codex mapping
    /// is byte-identical to `main` (RFC 0057 amendment, 2027-01-01).
    #[test]
    fn claude_worker_modes_map_to_default_and_codex_is_unchanged() {
        for mode in [
            PermissionMode::Default,
            PermissionMode::ReadOnly,
            PermissionMode::WorkspaceWrite,
        ] {
            assert_eq!(preset::CLAUDE_CODE.mode_id(mode), Some("default"));
        }
        assert_eq!(preset::CODEX.mode_id(PermissionMode::Default), None);
        assert_eq!(
            preset::CODEX.mode_id(PermissionMode::ReadOnly),
            Some("read-only")
        );
        assert_eq!(
            preset::CODEX.mode_id(PermissionMode::WorkspaceWrite),
            Some("workspace-write")
        );
    }

    /// M-02 (admission path): `prepare_session` refuses nothing with
    /// `mode-unsupported` for the modes each pinned bridge admits.
    #[test]
    fn claude_and_codex_worker_modes_are_admitted_without_mode_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let workdir = dir.path().canonicalize().unwrap();
        for (engine, modes) in [
            (
                preset::CLAUDE_CODE,
                vec![
                    PermissionMode::Default,
                    PermissionMode::ReadOnly,
                    PermissionMode::WorkspaceWrite,
                ],
            ),
            (
                preset::CODEX,
                vec![PermissionMode::ReadOnly, PermissionMode::WorkspaceWrite],
            ),
        ] {
            for mode in modes {
                let mut config = AcpEngineConfig::new(SHELL, dir.path());
                let mut options = SessionOptions {
                    role: SessionRole::Worker,
                    permission_mode: mode,
                    workdir: workdir.display().to_string(),
                    ..SessionOptions::default()
                };
                config
                    .prepare_session(engine.engine_id, &mut options)
                    .unwrap_or_else(|error| {
                        panic!("{} {mode:?} must be admitted: {error:?}", engine.engine_id);
                    });
            }
        }
    }

    /// M-03: the wider bridge modes have no representation in the claude mapping.
    #[test]
    fn claude_mapping_contains_no_forbidden_mode_literal() {
        let source = include_str!("config.rs");
        let normalized = source.replace("\r\n", "\n");
        let production = normalized
            .split_once("\n#[cfg(test)]\nmod tests")
            .map(|(production, _)| production)
            .expect("config.rs keeps its tests in the trailing module");
        for forbidden in [
            "\"acceptEdits\"",
            "\"dontAsk\"",
            "\"bypassPermissions\"",
            "\"plan\"",
            "\"auto\"",
        ] {
            assert!(
                !production.contains(forbidden),
                "the claude mapping must never produce {forbidden}"
            );
        }
    }

    /// M-04: the claude isolation metadata is mode-independent, so it covers Default,
    /// ReadOnly and WorkspaceWrite; the codex bridge receives none.
    #[test]
    fn claude_session_metadata_covers_every_worker_mode_and_codex_gets_none() {
        let meta = session_metadata(preset::CLAUDE_CODE.engine_id).expect("claude block");
        let options = &meta["claudeCode"]["options"];
        assert_eq!(options["settingSources"], serde_json::json!([]));
        assert_eq!(
            options["settings"]["disableAllHooks"],
            serde_json::json!(true)
        );
        assert_eq!(options["strictMcpConfig"], serde_json::json!(true));
        assert_eq!(
            options["allowDangerouslySkipPermissions"],
            serde_json::json!(false)
        );
        assert!(session_metadata(preset::CODEX.engine_id).is_none());
        assert!(session_metadata("acp:other").is_none());
        for mode in [
            PermissionMode::Default,
            PermissionMode::ReadOnly,
            PermissionMode::WorkspaceWrite,
        ] {
            // Every admitted mode is mapped and keeps the claude metadata: the two
            // facts are not conditioned on each other.
            assert_eq!(preset::CLAUDE_CODE.mode_id(mode), Some("default"));
            assert!(session_metadata(preset::CLAUDE_CODE.engine_id).is_some());
        }
    }

    /// M-05: the claude preconditions hold for every worker mode and stay strict: a
    /// non-claude engine cannot produce the claude metadata and is refused.
    #[test]
    fn claude_isolation_preconditions_pass_for_every_worker_mode_and_stay_strict() {
        let dir = tempfile::tempdir().unwrap();
        let workdir = dir.path().canonicalize().unwrap();
        let config = AcpEngineConfig::new(SHELL, dir.path());
        let options_in = |mode: PermissionMode| SessionOptions {
            role: SessionRole::Worker,
            permission_mode: mode,
            workdir: workdir.display().to_string(),
            ..SessionOptions::default()
        };
        for required in [
            IsolationPrecondition::ClaudeSettingSourcesEmpty,
            IsolationPrecondition::ClaudeHooksDisabled,
            IsolationPrecondition::ClaudeStrictMcpConfig,
        ] {
            assert!(CLAUDE_ISOLATION.requires(required));
            assert!(required.checked());
        }
        for mode in [
            PermissionMode::Default,
            PermissionMode::ReadOnly,
            PermissionMode::WorkspaceWrite,
        ] {
            assert_eq!(
                config.verify_isolation_preconditions(
                    preset::CLAUDE_CODE.engine_id,
                    &options_in(mode),
                    &CLAUDE_ISOLATION,
                ),
                Ok(())
            );
            assert_eq!(
                config.verify_isolation_preconditions(
                    preset::CODEX.engine_id,
                    &options_in(mode),
                    &CLAUDE_ISOLATION,
                ),
                Err(ReadinessReason::AttestationFailed),
                "a non-claude engine must never satisfy the claude preconditions"
            );
        }
        // Same claude engine and profile, but an option that violates a checked
        // precondition: the checker must refuse instead of shortcutting claude.
        let mut with_mount = options_in(PermissionMode::ReadOnly);
        with_mount
            .mcp_servers
            .push(crate::contracts::ports::DirectMcpServer {
                name: "fs".to_owned(),
                command: "fs-mcp".to_owned(),
                args: Vec::new(),
                access: crate::contracts::ports::DirectMcpAccess::ReadOnlyLocal,
            });
        assert_eq!(
            config.verify_isolation_preconditions(
                preset::CLAUDE_CODE.engine_id,
                &with_mount,
                &CLAUDE_ISOLATION,
            ),
            Err(ReadinessReason::AttestationFailed),
            "a claude engine must still fail when a checked precondition is violated"
        );
    }

    #[test]
    fn runs_never_inherit_settings_or_share_bridge_homes() {
        let id = super::super::preset::CODEX.engine_id;
        let dir = tempfile::tempdir().unwrap();
        let config = AcpEngineConfig::new(SHELL, dir.path()).profile_dir(dir.path());
        for key in ["Home", "Codex_Home", "USERPROFILE", "NODE_OPTIONS"] {
            assert!(matches!(
                config.clone().env_as(key, "PATH").isolate(id),
                Err(AgentError::Engine(EngineError::Admission(
                    ReadinessReason::IsolationUnsupported
                )))
            ));
        }
        let mut first = config.clone();
        let guard = first.isolate(id).unwrap();
        let (command, profile) = first.build_command(id, dir.path()).unwrap();
        let home = env_of(&command, "CODEX_HOME").unwrap();
        assert_eq!(home, guard.0.join("bridge"));
        assert_eq!(env_of(&command, "HOME"), Some(guard.0.clone()));
        assert_eq!(env_of(&command, "npm_config_offline"), Some("true".into()));
        assert_eq!(
            std::fs::read_to_string(home.join("config.toml"))
                .unwrap()
                .trim(),
            "# Isolated octog session"
        );
        let second = config.clone().isolate(id).unwrap();
        assert_ne!(profile, second.0);
        drop(guard);
        assert!(!home.exists());
    }

    #[test]
    fn isolated_codex_writes_the_declared_gateway_provider() {
        // Environment mutation is process-wide, so the four cases run in a
        // child test process that sees exactly one value of the host variable.
        const HOST: &str = "OCTOG_TEST_CODEX_BASE_URL";
        const CHILD: &str = "OCTOG_TEST_CODEX_BASE_URL_CHILD";
        const EXPECT: &str = "OCTOG_TEST_CODEX_BASE_URL_EXPECT";
        const STARTED: &str = "checking isolated gateway configuration";
        if std::env::var_os(CHILD).is_none() {
            let test = format!(
                "{}::isolated_codex_writes_the_declared_gateway_provider",
                module_path!().split_once("::").unwrap().1
            );
            for (value, expected) in [
                (None, "refused"),
                (Some("api.openai.com/v1"), "refused"),
                (Some("file:///tmp/x"), "refused"),
                (Some("http://127.0.0.1:3425/v1"), "accepted"),
            ] {
                let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
                cmd.env_clear().env(CHILD, "1").env(EXPECT, expected).args([
                    "--exact",
                    "--nocapture",
                    &test,
                ]);
                for name in ["PATH", "PATHEXT", "SystemRoot", "TEMP", "TMP", "TMPDIR"] {
                    if let Some(value) = std::env::var_os(name) {
                        cmd.env(name, value);
                    }
                }
                if let Some(value) = value {
                    cmd.env(HOST, value);
                }
                // A misspelled --exact selector succeeds with zero tests.
                let output = cmd.output().unwrap();
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .lines()
                        .any(|line| line == STARTED)
                );
                assert!(
                    output.status.success(),
                    "base_url {value:?} must be {expected}"
                );
            }
            return;
        }
        eprintln!("{STARTED}");
        let id = super::super::preset::CODEX.engine_id;
        let dir = tempfile::tempdir().unwrap();
        let mut config = AcpEngineConfig::new(SHELL, dir.path()).env_as("OPENAI_BASE_URL", HOST);
        let guard = config.isolate(id).unwrap();
        let Ok((command, _)) = config.build_command(id, dir.path()) else {
            // A refused launch must not have extended the isolated config.
            let written = std::fs::read_to_string(guard.0.join("bridge/config.toml")).unwrap();
            assert_eq!(written.trim(), "# Isolated octog session");
            assert_eq!(std::env::var(EXPECT).unwrap(), "refused");
            return;
        };
        assert_eq!(std::env::var(EXPECT).unwrap(), "accepted");
        let written =
            std::fs::read_to_string(env_of(&command, "CODEX_HOME").unwrap().join("config.toml"))
                .unwrap();
        assert_eq!(
            written,
            "# Isolated octog session\nmodel_provider = \"octog\"\n[model_providers.octog]\nname = \"octog gateway\"\nbase_url = \"http://127.0.0.1:3425/v1\"\nrequires_openai_auth = true\n"
        );
        assert_eq!(
            env_of(&command, "OPENAI_BASE_URL"),
            None,
            "the resolved endpoint is delivered through the isolated config only (octog/octog#156 v2, E-06)"
        );
    }

    #[test]
    fn claude_model_variable_is_admitted_only_for_the_claude_bridge() {
        let dir = tempfile::tempdir().unwrap();
        // `PATH` always exists on every host; the test only needs a variable
        // whose value is known and present without mutating the environment.
        let claude = AcpEngineConfig::new(SHELL, dir.path()).env_as("ANTHROPIC_MODEL", "PATH");
        let mut codex = claude.clone();
        assert!(matches!(
            codex.isolate(super::super::preset::CODEX.engine_id),
            Err(AgentError::Engine(EngineError::Admission(
                ReadinessReason::IsolationUnsupported
            )))
        ));
        let mut claude = claude;
        let guard = claude
            .isolate(super::super::preset::CLAUDE_CODE.engine_id)
            .unwrap();
        let (command, _) = claude
            .build_command(super::super::preset::CLAUDE_CODE.engine_id, dir.path())
            .unwrap();
        assert_eq!(
            env_of(&command, "ANTHROPIC_MODEL"),
            std::env::var_os("PATH").map(PathBuf::from)
        );
        drop(guard);
    }

    #[test]
    fn routed_defaults_preserve_isolation_and_only_reuse_the_package_cache() {
        let dir = tempfile::tempdir().unwrap();
        for preset in preset::PRESETS {
            let mut config = AcpEngineConfig::new(SHELL, dir.path()).for_service();
            let mut options = SessionOptions::default();
            let guard = config
                .prepare_session(preset.engine_id, &mut options)
                .unwrap()
                .unwrap();
            assert_eq!(options.permission_mode, preset.probe_mode());
            assert!(preset.mode_id(options.permission_mode).is_some());
            let (command, profile) = config.build_command(preset.engine_id, dir.path()).unwrap();
            assert_eq!(guard.path(), profile);
            let cache = env_of(&command, "npm_config_cache").unwrap();
            assert!(!cache.starts_with(profile));
            assert_eq!(env_of(&command, "npm_config_offline"), Some("true".into()));
            assert_eq!(
                env_of(&command, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"),
                (preset.engine_id == preset::CLAUDE_CODE.engine_id).then(|| "1".into())
            );
        }
    }

    #[test]
    fn service_defaults_cannot_change_brain_options_or_admit_unknown_bridges() {
        let config = AcpEngineConfig::new(SHELL, ".");
        let mut brain = SessionOptions {
            role: SessionRole::Brain,
            ..SessionOptions::default()
        };
        assert!(
            config
                .clone()
                .for_service()
                .prepare_session(preset::CODEX.engine_id, &mut brain)
                .is_err()
        );
        assert_eq!(brain.permission_mode, PermissionMode::Default);
        assert!(
            config
                .clone()
                .prepare_session("acp:other", &mut brain)
                .is_err()
        );
        let mut ordinary = SessionOptions::default();
        // A non-preset id without the plugin mark is the bare launch (no profile), as the
        // engine tests of the raw adapter use it.
        assert!(
            config
                .clone()
                .prepare_session("acp:other", &mut ordinary)
                .unwrap()
                .is_none()
        );
        // A harness plugin engine (octog/octog#168 D3) gets the same throwaway profile as
        // a built-in, never a bare launch.
        assert!(
            config
                .clone()
                .plugin()
                .prepare_session("acp:other", &mut ordinary)
                .unwrap()
                .is_some()
        );
        // ... and a plugin is never a brain.
        let mut plugin_brain = SessionOptions {
            role: SessionRole::Brain,
            ..SessionOptions::default()
        };
        assert!(
            config
                .clone()
                .plugin()
                .prepare_session("acp:other", &mut plugin_brain)
                .is_err()
        );
        assert!(
            config
                .clone()
                .prepare_session(preset::CODEX.engine_id, &mut ordinary)
                .is_err()
        );
    }

    fn build(dir: &Path) -> (Command, PathBuf) {
        AcpEngineConfig::new(SHELL, dir)
            .build_command("acp:test", dir)
            .expect("the shell resolves")
    }

    /// A harness plugin manifest may release only host variables the isolated launch does
    /// not set itself (octog/octog#168): the profile, the host allowlist, the package cache,
    /// the bridge settings and the provider keys are refused, so a manifest cannot undo the
    /// isolation (AGENTS.md invariant 9: a manifest is not a security boundary).
    #[test]
    fn a_plugin_manifest_cannot_override_the_isolation_variables() {
        let mut ordinary = SessionOptions::default();
        for reserved in [
            "HOME",
            "USERPROFILE",
            "PATH",
            "npm_config_cache",
            "npm_config_registry",
            "NODE_OPTIONS",
            "CODEX_HOME",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "openai_api_key",
            "OPENAI_BASE_URL",
        ] {
            let config = AcpEngineConfig::new("fake-acp", "data")
                .plugin()
                .env(reserved);
            assert!(
                config
                    .clone()
                    .prepare_session("acp:other", &mut ordinary)
                    .is_err(),
                "`{reserved}` must be refused on a plugin launch"
            );
        }
        let allowed = AcpEngineConfig::new("fake-acp", "data")
            .plugin()
            .env("OCTOG_T7_ALLOW_ME");
        assert!(
            allowed
                .clone()
                .prepare_session("acp:other", &mut ordinary)
                .unwrap()
                .is_some(),
            "an unrelated host variable is still released"
        );
    }

    fn env_of(command: &Command, name: &str) -> Option<PathBuf> {
        command
            .as_std()
            .get_envs()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value)
            .map(PathBuf::from)
    }

    /// The variables each platform's CLI actually reads must point inside the profile. `HOME` is
    /// not enough on Windows: Node and npm take the profile from `USERPROFILE` and the per-user
    /// directories from `APPDATA` / `LOCALAPPDATA` (spec §5.2).
    #[test]
    fn the_child_environment_points_at_the_isolated_profile() {
        let dir = tempfile::TempDir::new().expect("temporary directory");
        let (command, profile) = build(dir.path());

        for (name, sub) in [("HOME", ""), ("XDG_CONFIG_HOME", "config")] {
            let value = env_of(&command, name).unwrap_or_else(|| panic!("{name} must be set"));
            assert_eq!(
                value,
                profile.join(sub),
                "{name} must stay inside the profile"
            );
        }

        #[cfg(windows)]
        for (name, sub) in [
            ("USERPROFILE", ""),
            ("APPDATA", "AppData/Roaming"),
            ("LOCALAPPDATA", "AppData/Local"),
            ("TEMP", "tmp"),
            ("TMP", "tmp"),
        ] {
            let value = env_of(&command, name).unwrap_or_else(|| panic!("{name} must be set"));
            assert_eq!(
                value,
                profile.join(sub.replace('/', std::path::MAIN_SEPARATOR_STR)),
                "{name} must stay inside the profile"
            );
        }
    }

    /// The directories the variables point at must exist before the agent starts, or it creates
    /// them somewhere writable and the isolation stops applying.
    #[test]
    fn the_isolated_directories_are_created_before_launch() {
        let dir = tempfile::TempDir::new().expect("temporary directory");
        let (_command, profile) = build(dir.path());

        for sub in ["config", "cache", "data", "tmp"] {
            assert!(profile.join(sub).is_dir(), "`{sub}` must be prepared");
        }
        #[cfg(windows)]
        for sub in ["AppData/Roaming", "AppData/Local"] {
            assert!(
                profile
                    .join(sub.replace('/', std::path::MAIN_SEPARATOR_STR))
                    .is_dir(),
                "`{sub}` must be prepared"
            );
        }
    }

    /// A bare name must resolve through `PATH`; on Windows it must also find the `.cmd` spelling a
    /// shell would use, because `CreateProcessW` appends only `.exe` (spec §5.2).
    #[test]
    fn a_bare_command_is_resolved_through_path() {
        let resolved = resolve_executable(SHELL).expect("the shell is on PATH");
        assert!(
            resolved.is_file(),
            "`{}` must be a file",
            resolved.display()
        );
    }

    #[test]
    fn a_missing_command_does_not_resolve() {
        assert!(resolve_executable("octog-no-such-agent-binary-4c1f").is_none());
    }

    /// Review P2 (round 3): an explicit path is not taken on trust. A path that names nothing is
    /// `None` (readiness must not report it), a path that names a file is returned as given, and
    /// on Windows the `PATHEXT` spellings of an explicit path are honoured too.
    #[test]
    fn an_explicit_path_must_name_an_existing_file() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let missing = dir.path().join("missing-agent");
        assert!(resolve_executable(&missing.display().to_string()).is_none());
        assert!(resolve_executable("./missing-agent").is_none());

        let present = dir.path().join("present-agent");
        std::fs::write(&present, b"#!/bin/sh\nexit 0\n").expect("write launcher");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&present, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }
        assert_eq!(
            resolve_executable(&present.display().to_string()),
            Some(present)
        );

        #[cfg(windows)]
        {
            let cmd = dir.path().join("npx-like.cmd");
            std::fs::write(&cmd, b"@echo off\r\n").expect("write cmd");
            assert_eq!(
                resolve_executable(&dir.path().join("npx-like").display().to_string()),
                Some(cmd)
            );
        }
    }

    /// Review P2 (round 4): on Unix a file without any execute bit is not a launcher, however
    /// present it is; adding a single execute bit makes it one.
    #[cfg(unix)]
    #[test]
    fn a_file_without_an_execute_bit_does_not_resolve() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::TempDir::new().expect("tempdir");
        let launcher = dir.path().join("agent");
        std::fs::write(&launcher, b"#!/bin/sh\nexit 0\n").expect("write launcher");
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 644");
        let shown = launcher.display().to_string();
        assert!(
            resolve_executable(&shown).is_none(),
            "a 0644 file cannot be execve'd"
        );
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 755");
        assert_eq!(resolve_executable(&shown), Some(launcher));
    }

    /// Review P2 (round 6): the path / bare-name decision is made on the raw spelling. A leading
    /// `.` is normalised away by `Path::components()`, so `./agent` must not be treated as the
    /// bare name `agent`.
    #[test]
    fn a_dot_slash_command_is_a_path_not_a_bare_name() {
        for path in [
            "./agent",
            ".\\agent",
            "../agent",
            "/bin/sh",
            "dir/agent",
            "C:\\x\\a",
        ] {
            assert!(names_a_path(path), "{path}");
        }
        for name in ["agent", "npx", ".hidden", "a.b", "..agent"] {
            assert!(!names_a_path(name), "{name}");
        }
        // A `./` spelling is resolved as given, never searched on PATH. Cargo runs tests with
        // the package root as cwd and that directory is not on PATH, so a launcher created there
        // proves the explicit-path branch was taken. The process cwd is not changed (it is
        // process-global and other tests in this binary depend on it).
        let exe = format!(
            "octog-launcher-probe-{}{}",
            std::process::id(),
            if cfg!(windows) { ".cmd" } else { "" }
        );
        let launcher = std::path::Path::new(&exe).to_path_buf();
        std::fs::write(&launcher, b"#!/bin/sh\nexit 0\n").expect("write launcher");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }
        let relative = format!(".{}{exe}", std::path::MAIN_SEPARATOR);
        let found = resolve_executable(&relative);
        let _ = std::fs::remove_file(&launcher);
        let found = found.expect("a ./launcher must not be looked up on PATH");
        assert_eq!(found.file_name(), launcher.file_name());
        // Post-merge review P2: the launcher is checked against the process cwd but spawned
        // with `current_dir(workdir)`, so a relative result would name a different file (or
        // nothing) at spawn time. A successful resolution is therefore always absolute.
        assert!(found.is_absolute(), "{} must be absolute", found.display());
        assert_eq!(found, std::path::absolute(&launcher).expect("absolute"));
    }

    /// npm installs `npx.cmd`, and `CreateProcessW` appends only `.exe`: without the `PATHEXT`
    /// spellings a bare `npx` would look missing on a host that has it (spec §5.2).
    #[cfg(windows)]
    #[test]
    fn a_windows_cmd_file_is_found_for_a_bare_name() {
        let dir = tempfile::TempDir::new().expect("temporary directory");
        let script = dir.path().join("npx-probe.cmd");
        std::fs::write(&script, "@echo off\r\n").expect("write probe");

        let candidates = launchable(&dir.path().join("npx-probe"), false);

        assert!(
            candidates.iter().any(|candidate| candidate == &script),
            "the .cmd spelling must be tried: {candidates:?}"
        );
    }

    /// npm installs an extensionless `npx` shell script alongside `npx.cmd`; the Windows
    /// launcher must win so readiness does not accept a file that cannot be spawned.
    #[cfg(windows)]
    #[test]
    fn windows_npx_siblings_prefer_the_cmd_launcher() {
        let dir = tempfile::TempDir::new().expect("temporary directory");
        let bare = dir.path().join("npx");
        let cmd = bare.with_extension("cmd");
        std::fs::write(&bare, b"#!/usr/bin/env bash\n").expect("write shell script");
        std::fs::write(&cmd, b"@echo off\r\n").expect("write cmd launcher");

        assert_eq!(
            resolve_executable_in("npx", dir.path().as_os_str()),
            Some(cmd)
        );
    }

    /// Post-merge review P2: a relative `PATH` entry is the same hazard as an explicit relative
    /// path — the file is found from the process cwd and would be spawned from `workdir`.
    #[test]
    fn a_relative_path_entry_resolves_to_an_absolute_file() {
        let bare = format!("octog-probe-rel-path-{}", std::process::id());
        let file_name = if cfg!(windows) {
            format!("{bare}.cmd")
        } else {
            bare.clone()
        };
        // The relative `PATH` entry names the process cwd (the package root under cargo), so
        // the probe is written there; the search path is passed in because `set_var` is `unsafe`
        // in edition 2024 and the repository forbids `unsafe`.
        let named = Path::new(&file_name).to_path_buf();
        let body = if cfg!(windows) {
            "@echo off\r\n"
        } else {
            "#!/bin/sh\nexit 0\n"
        };
        std::fs::write(&named, body).expect("write launcher");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }
        // `env::set_var` is process-global, so this test is the only one that touches `PATH`.
        let search_path = std::env::join_paths([PathBuf::from(".")]).expect("join_paths");
        let found = resolve_executable_in(&bare, &search_path);
        let found = found.expect("found through the relative PATH entry");
        assert!(found.is_absolute(), "{} must be absolute", found.display());
        assert_eq!(found, std::path::absolute(&named).expect("absolute"));
        let _ = std::fs::remove_file(&named);
    }

    /// A relative `command` must start the launcher that was checked, not a same-named file
    /// under `workdir`: the agent's working directory differs from the octog process cwd.
    #[cfg(unix)]
    #[test]
    fn a_relative_launcher_starts_from_a_different_workdir() {
        let dir = tempfile::TempDir::new().expect("temporary directory");
        let launcher = dir.path().join("agent-probe");
        std::fs::write(&launcher, b"#!/bin/sh\necho started-ok\n").expect("write launcher");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 755");
        // Put a same-named decoy in the workdir: without absolutisation the spawn would run it.
        let workdir = tempfile::TempDir::new().expect("workdir");
        std::fs::write(
            workdir.path().join("agent-probe"),
            b"#!/bin/sh\necho decoy\n",
        )
        .unwrap();
        std::fs::set_permissions(
            workdir.path().join("agent-probe"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let shown = std::path::absolute(&launcher)
            .expect("absolute")
            .display()
            .to_string();
        assert!(names_a_path(&shown));
        let (mut command, _profile) = AcpEngineConfig::new(shown, dir.path())
            .build_command("acp:probe", workdir.path())
            .expect("the launcher resolves");
        let output = command.as_std_mut().output().expect("spawn");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "started-ok");
    }

    /// Post-merge review P2: on Windows `npx` resolves to `npx.cmd`. Resolution alone is not
    /// proof that the file can be started, so this spawns a real `.cmd` through `build_command`
    /// with a cleared environment and a different `workdir`, as production does.
    #[cfg(windows)]
    #[test]
    fn a_windows_cmd_launcher_really_spawns() {
        let dir = tempfile::TempDir::new().expect("temporary directory");
        let script = dir.path().join("octog-cmd-probe.cmd");
        std::fs::write(&script, b"@echo off\r\necho cmd-ok %1\r\ncd\r\n").expect("write cmd");
        let workdir = tempfile::TempDir::new().expect("workdir");

        let resolved = resolve_executable(&script.display().to_string()).expect("resolved");
        assert!(resolved.is_absolute());
        let mut config = AcpEngineConfig::new(script.display().to_string(), dir.path());
        config.args = vec!["with space".to_string()];
        let (mut command, _profile) = config
            .build_command("acp:probe", workdir.path())
            .expect("the launcher resolves");
        let output = command.as_std_mut().output().expect("spawn .cmd");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout)
            .replace("\r\n", "\n")
            .trim()
            .to_string();
        let mut lines = stdout.lines();
        assert_eq!(lines.next(), Some("cmd-ok \"with space\""));
        let cwd = std::path::absolute(workdir.path())
            .expect("absolute")
            .display()
            .to_string()
            .trim_end_matches('\\')
            .to_string();
        assert_eq!(lines.next(), Some(cwd.as_str()));
    }
}
