// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! P23-B B-01/B-13: exercise the actual binary with isolated settings and no installed agents.

use std::fs;
use std::path::Path;
use std::process::Command;

use octog::bootstrap::{DataDirLease, LEASE_FILE_NAME};
use tempfile::TempDir;

fn octog(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_octog"));
    cmd.current_dir(dir)
        .env_clear()
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("OCTOG_HOME", dir.join("user"))
        .env("OCTOG_DATA_DIR", dir.join("data"))
        // Any accidental service startup fails immediately instead of waiting for shutdown.
        .env("OCTOG_SERVICE_BIND", "not-a-socket");
    cmd
}

fn validate(dir: &Path) -> Command {
    let mut cmd = octog(dir);
    cmd.args(["agents", "validate", "project"]);
    cmd
}

fn run(cmd: &mut Command, expected: i32) -> (String, String) {
    let output = cmd.output().expect("run octog");
    let stdout = String::from_utf8(output.stdout).expect("stdout");
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert_eq!(output.status.code(), Some(expected), "{stdout}\n{stderr}");
    (stdout, stderr)
}

fn write(dir: &Path, file: &str, contents: &str) {
    let path = dir.join(file);
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, contents).expect("write");
}

const ROOT: &str = "spec_version: 1
name: brain
description: test
executor:
  type: omnigent
  config:
    harness: claude-sdk
prompt: PRIVATE_PROMPT
os_env:
  cwd: .
spawn: false
async: false
cancellable: false
timers: false
";

#[test]
fn b01_polly_counts_accepted_declarations_without_starting_the_service() {
    let tmp = TempDir::new().unwrap();
    let polly = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/polly");
    let (out, err) = run(octog(tmp.path()).args(["agents", "validate"]).arg(polly), 0);
    assert!(err.is_empty(), "{err}");
    for expected in [
        "polly",
        "claude-sdk -> acp:claude-code",
        "codex-native -> acp:codex",
        "binary-missing",
        "no-upstream-bridge",
        "cross-review",
        "fanout",
        "investigate",
        "8 YAML files, 3 SKILL.md files",
    ] {
        assert!(out.contains(expected), "{expected} missing from {out}");
    }
    assert!(!tmp.path().join("data").exists());
}

#[test]
fn single_agent_without_skills_validates_while_runtime_holds_lease() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write(dir, "project/config.yaml", ROOT);
    let data = dir.join("data");
    let _lease = DataDirLease::acquire(&data, "running").unwrap();
    let (out, err) = run(validate(dir).env_remove("OCTOG_SERVICE_BIND"), 0);
    assert!(out.contains("1 YAML file, 0 SKILL.md files"), "{out}");
    assert!(!out.contains("PRIVATE_PROMPT") && err.is_empty());
    assert!(data.join(LEASE_FILE_NAME).exists());
    assert_eq!(fs::read_dir(data).unwrap().count(), 1);
}

#[test]
fn usage_errors_do_not_start_the_service_and_no_arguments_still_use_service_config() {
    let tmp = TempDir::new().unwrap();
    let (_, err) = run(&mut octog(tmp.path()), 2);
    assert!(err.contains("OCTOG_SERVICE_BIND"), "{err}");
    for args in [
        vec!["agents"],
        vec!["agents", "validate"],
        vec!["agents", "run", "project"],
        vec!["agents", "validate", "project", "extra"],
        vec!["agents", "validate", "project", "--unknown"],
        vec!["agents", "validate", "project", "--enable-workspace-plugin"],
        vec![
            "agents",
            "validate",
            "project",
            "--enable-workspace-plugin",
            "--unknown",
        ],
    ] {
        let (_, err) = run(octog(tmp.path()).args(args), 2);
        assert!(err.contains("octog agents validate"), "{err}");
    }
}

#[test]
fn reports_root_and_peer_files_with_precise_field_paths() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let (_, err) = run(&mut validate(dir), 1);
    assert!(err.contains("config.yaml"), "{err}");
    write(
        dir,
        "project/config.yaml",
        &format!("{ROOT}tools:\n  agents: [worker]\n"),
    );
    let (_, err) = run(&mut validate(dir), 1);
    assert!(
        err.contains("tools.agents") && err.contains("worker"),
        "{err}"
    );
    for (change, expected) in [
        ("claude-sdk\n    yolo: true", "executor.config.yolo"),
        ("unknown-worker", "executor.config.harness"),
        ("[", "YAML"),
    ] {
        let peer = format!(
            "spec_version: 1\nname: worker\ndescription: test\n\
             executor:\n  type: omnigent\n  config:\n    harness: {change}\n\
             prompt: PRIVATE_PROMPT\nos_env:\n  cwd: .\n"
        );
        write(dir, "project/agents/worker/config.yaml", &peer);
        let (out, err) = run(&mut validate(dir), 1);
        assert!(
            err.replace('\\', "/").contains("agents/worker/config.yaml"),
            "{err}"
        );
        assert!(err.contains(expected), "{err}");
        assert!(!err.contains("PRIVATE_PROMPT") && !out.contains("Validation passed"));
    }
}

#[test]
fn invalid_agent_directory_and_plugin_settings_are_not_treated_as_empty() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write(dir, "project/config.yaml", ROOT);
    write(
        dir,
        "settings.toml",
        "[agent_defaults]\nworkspace_plugin_paths = 'PRIVATE_PATH'\n",
    );
    let (_, err) = run(
        validate(dir).env("OCTOG_SIGNAL_SOURCES_FILE", "settings.toml"),
        1,
    );
    assert!(
        err.contains("settings.toml") && err.contains("workspace_plugin_paths"),
        "{err}"
    );
    assert!(!err.contains("PRIVATE_PATH"));

    write(dir, "project/agents", "not a directory");
    let (_, err) = run(&mut validate(dir), 1);
    assert!(err.replace('\\', "/").contains("project/agents"), "{err}");
}

#[test]
fn reports_every_rejected_skill_without_echoing_its_contents() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write(dir, "project/config.yaml", ROOT);
    write(
        dir,
        "project/skills/a/SKILL.md",
        "---\nname: a\ndescription: d\nfiles:\n  - ../PRIVATE_FILE\n---\n",
    );
    write(dir, "project/skills/b/SKILL.md", "PRIVATE_BODY");
    let (out, err) = run(&mut validate(dir), 1);
    let paths = err.replace('\\', "/");
    assert!(
        paths.contains("skills/a/SKILL.md") && paths.contains("skills/b/SKILL.md"),
        "{err}"
    );
    assert!(
        err.contains("relative path") && err.contains("front matter"),
        "{err}"
    );
    assert!(!err.contains("PRIVATE") && !out.contains("Validation passed"));
}

#[test]
fn user_plugins_are_discovered_and_workspace_plugins_require_explicit_enablement() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write(
        dir,
        "project/config.yaml",
        &ROOT.replace("claude-sdk", "custom"),
    );
    let plugin = "id: acp:worker\ntransport: acp-stdio\ncommand: unavailable\naliases: [custom]\n";
    let path = "project/.octog/plugins/worker";
    write(dir, &format!("{path}/plugin.yaml"), plugin);
    let (_, err) = run(&mut validate(dir), 1);
    assert!(
        err.contains("executor.config.harness") && !err.contains("plugin.yaml"),
        "{err}"
    );

    write(
        dir,
        "settings.toml",
        &format!("[agent_defaults]\nworkspace_plugin_paths = ['{path}']\n"),
    );
    let (out, _) = run(
        validate(dir).env("OCTOG_SIGNAL_SOURCES_FILE", "settings.toml"),
        0,
    );
    assert!(out.contains("custom -> acp:worker"), "{out}");

    write(
        dir,
        "user/plugins/default/plugin.yaml",
        &plugin.replace("acp:worker", "acp:user"),
    );
    let (out, _) = run(&mut validate(dir), 0);
    assert!(out.contains("custom -> acp:user"), "{out}");

    write(
        dir,
        "project/.octog/plugins/bad/plugin.yaml",
        "id: PRIVATE_MANIFEST\nunknown: PRIVATE_VALUE\n",
    );
    let (out, err) = run(
        validate(dir).args([
            "--enable-workspace-plugin",
            path,
            "--enable-workspace-plugin",
            "project/.octog/plugins/bad",
        ]),
        0,
    );
    assert!(out.contains("custom -> acp:worker"), "{out}");
    assert!(err.replace('\\', "/").contains("bad/plugin.yaml"), "{err}");
    assert!(!err.contains("PRIVATE") && !out.contains("PRIVATE"));
}

#[test]
fn default_plugin_home_is_independent_of_the_project() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    write(
        dir,
        "project/config.yaml",
        &ROOT.replace("claude-sdk", "acp:local"),
    );
    write(
        dir,
        ".octog/plugins/local/plugin.yaml",
        "id: acp:local\ntransport: acp-stdio\ncommand: missing\n",
    );
    let (out, _) = run(validate(dir).env_remove("OCTOG_HOME"), 0);
    assert!(out.contains("acp:local"), "{out}");
}
