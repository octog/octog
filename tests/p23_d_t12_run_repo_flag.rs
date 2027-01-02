// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! D-T12 `octog run --repo <path>` (octog/octog#186 T12-05 / T12-06): CLI parsing, the
//! bootstrap validation (a non-Git directory is refused, a fresh repository and a linked
//! worktree are accepted — F10), and the run-path composition (child worktrees and the
//! review coordinator exist exactly when `--repo` was given).

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode};

use octog::bootstrap::{build_persistent_for_run_with_repo, validate_run_repo};
use octog::runtime::orchestration::{BrainReadiness, Harnesses};
use tempfile::TempDir;

fn git(root: &Path, args: &[&str]) {
    let config = tempfile::NamedTempFile::new().expect("empty git config");
    let status = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", config.path())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "octog")
        .env("GIT_AUTHOR_EMAIL", "octog@example.com")
        .env("GIT_COMMITTER_NAME", "octog")
        .env("GIT_COMMITTER_EMAIL", "octog@example.com")
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed");
}

/// A fresh repository with one commit on `main`.
fn repository() -> TempDir {
    let dir = TempDir::new().expect("repo tempdir");
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main"]);
    std::fs::write(root.join("README.md"), b"base\n").expect("write");
    git(root, &["add", "--all"]);
    git(root, &["commit", "-qm", "base", "--no-verify"]);
    dir
}

fn run(args: &[&str]) -> ExitCode {
    octog::bootstrap::cli::run(args.iter().map(OsString::from))
}

fn admitted() -> Harnesses {
    Harnesses::for_run(std::collections::BTreeMap::new(), BrainReadiness::Ready)
}

#[test]
fn a_linked_worktree_is_a_valid_repo() {
    let base = repository();
    let linked = TempDir::new().expect("linked tempdir");
    let linked_path = linked.path().join("linked");
    git(
        base.path(),
        &[
            "worktree",
            "add",
            "-q",
            linked_path.to_str().unwrap(),
            "-b",
            "topic",
        ],
    );
    // A linked worktree keeps a `.git` FILE; the run path must accept it (F10).
    assert!(linked_path.join(".git").is_file());
    let repo = validate_run_repo(&linked_path).expect("linked worktree accepted");
    assert_eq!(repo.source(), std::fs::canonicalize(&linked_path).unwrap());
}

#[test]
fn a_fresh_repository_and_a_non_git_directory_are_told_apart() {
    let repo = repository();
    assert_eq!(
        validate_run_repo(repo.path())
            .expect("git repo accepted")
            .source(),
        std::fs::canonicalize(repo.path()).unwrap()
    );

    let plain = TempDir::new().expect("plain tempdir");
    std::fs::write(plain.path().join(".git"), b"").expect("empty .git file");
    let reason = validate_run_repo(plain.path()).expect_err(".git without a HEAD refused");
    assert!(reason.contains("HEAD"), "{reason}");

    let empty = TempDir::new().expect("empty tempdir");
    let reason = validate_run_repo(empty.path()).expect_err("non-git dir refused");
    assert!(reason.contains(".git"), "{reason}");
}

#[test]
fn the_cli_refuses_an_unusable_repo_before_preflight() {
    let plain = TempDir::new().expect("plain tempdir");
    // No agent directory and no configuration exist: a `--repo` refusal must come first
    // (exit 2, `Run refused: --repo:`), before any bridge probe or Task binding.
    let code = run(&[
        "run",
        "agents",
        "goal",
        "--repo",
        plain.path().to_str().unwrap(),
    ]);
    assert_eq!(code, ExitCode::from(2));
}

#[tokio::test]
async fn child_worktrees_and_the_review_coordinator_follow_the_repo_flag() {
    let data = TempDir::new().expect("data tempdir");
    let config = octog::bootstrap::Config::new(data.path());

    let without = build_persistent_for_run_with_repo(&config, admitted(), None, None, None)
        .await
        .expect("composition without --repo")
        .0;
    assert!(!without.has_child_worktrees());
    assert!(without.review_coordinator().is_none());
    // T12-10: `--repo` must not change the approval wiring that exists today.
    let approval_wired_without_repo = without.approval_control().is_some();

    let repo = repository();
    let validated = validate_run_repo(repo.path()).expect("repo");
    let with =
        build_persistent_for_run_with_repo(&config, admitted(), None, None, Some(&validated))
            .await
            .expect("composition with --repo")
            .0;
    assert!(with.has_child_worktrees());
    assert!(with.review_coordinator().is_some());
    assert_eq!(
        with.approval_control().is_some(),
        approval_wired_without_repo,
        "T12-10: --repo adds no approval path"
    );
}
