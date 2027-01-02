// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! D-T1 and D-T10 T1b (RFC 0006 §§2.7–2.8). Run from the octog root with a separate upstream checkout
//! at 176d324ae36dfc3528a06120aefcf5c8c536b19e with LF endings. On Windows use .exe for both binaries.
//! cargo build --locked --bin octog
//! rustc --edition=2024 -D warnings tests/acceptance/p23_polly_diff.rs -o target/p23_polly_diff
//! target/p23_polly_diff <upstream-root> target/debug/octog
//!   T1 + T1b: byte-exact whitelist diff against the pinned upstream objects, then the T1b
//!   tool-surface assertions below, then `octog agents validate examples/polly`.
//! rustc --edition=2024 -D warnings --test tests/acceptance/p23_polly_diff.rs -o target/p23_polly_tests
//! target/p23_polly_tests
//!   Offline unit tests: the T1b scan on synthetic trees (including the T10-07 red controls) and
//!   the README pin. No upstream checkout or octog binary is needed.
//!
//! This local acceptance script reads the upstream Git objects without fetching or running
//! upstream code. The checkout must contain the same bytes as the pinned objects.

#![cfg_attr(not(test), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;

const PIN: &str = "176d324ae36dfc3528a06120aefcf5c8c536b19e";
const POLLY: &str = "examples/polly";

// RFC 0006 §2.7.1 decision (b, amended 2027-01-02 during D-T10): the root validator requires
// these three keys (`root_flag` -> `scalar_bool` -> `missing required field`), but no octog
// runtime path reads them. They are kept in config.yaml, annotated as ignored.
const IGNORED_TOP_LEVEL_KEYS: &[&str] = &["async", "cancellable", "timers"];

fn command(program: impl AsRef<OsStr>) -> Command {
    let mut child = Command::new(program);
    child.env_clear();
    for key in ["PATH", "SystemRoot", "TEMP", "TMP"] {
        if let Some(value) = env::var_os(key) {
            child.env(key, value);
        }
    }
    child
}

fn git(repo: &Path, args: &[&str]) -> Vec<u8> {
    let output = command("git")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("start git");
    assert!(
        output.status.success(),
        "cannot read pinned upstream objects"
    );
    output.stdout
}

fn files(root: &Path) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        assert!(
            dir.symlink_metadata().unwrap().is_dir(),
            "expected a directory"
        );
        let mut entries = dir.read_dir().unwrap().peekable();
        assert!(
            entries.peek().is_some(),
            "unexpected empty directory {}",
            dir.strip_prefix(root).unwrap().display()
        );
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(path);
            } else {
                assert!(
                    kind.is_file(),
                    "unexpected link or special file {}",
                    relative.display()
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(
                        entry.metadata().unwrap().permissions().mode() & 0o100,
                        0,
                        "unexpected executable {}",
                        relative.display()
                    );
                }
                let name = relative.to_str().unwrap();
                result.insert(name.replace(std::path::MAIN_SEPARATOR, "/"));
            }
        }
    }
    result
}

// These edits apply only to the pinned source. Never strip keys from the candidate:
// a change to a prompt, an argument, a comment or even whitespace must be visible.
fn expected_yaml(source: &str) -> String {
    let (body, policies) = source.rsplit_once("\n  policies:\n").expect("policy block");
    let mut yaml = body.to_owned();

    // Retain the exact wording of the local comments on spawn and os_env.
    if let Some(start) = yaml.find("# child sessions it defines itself:") {
        let end = yaml.find("\nspawn: true").unwrap();
        yaml.replace_range(
            start..end,
            concat!(
                "# child sessions: spawn: true registers sys_session_create, so it can launch an\n",
                "# existing agent by id (octog: custom config_path sub-agents are rejected)."
            ),
        );
        let start = yaml.find("# polly runs unsandboxed:").unwrap();
        let end = yaml.find("\nos_env:").unwrap();
        yaml.replace_range(
            start..end,
            concat!(
                "# polly only orchestrates (git, registry, gates) and dispatches sub-agents; the\n",
                "# coding sub-agents run in their own worktrees (octog: os_env keeps only cwd)."
            ),
        );
        let start = yaml.find("# Generic shell terminals").unwrap();
        let end = yaml.find("\ntools:").unwrap();
        assert!(yaml[start..end].contains("\nterminals:\n"));
        yaml.replace_range(start..=end, "");
    }

    // Remove the worker's executor override and its adjacent explanatory comments.
    if let Some(start) = yaml.find("# DENYs the catastrophic set. Opt out") {
        let end = yaml.find("\nexecutor:").unwrap();
        yaml.replace_range(start..=end, "");
    }
    for key in ["    yolo: true\n", "    permission_mode: auto\n"] {
        if let Some(at) = yaml.find(key) {
            let mut start = at;
            for line in yaml[..at].split_inclusive('\n').rev() {
                if !line.starts_with("    #") {
                    break;
                }
                start -= line.len();
            }
            yaml.replace_range(start..at + key.len(), "");
        }
    }
    yaml = yaml.replace(
        "\nos_env:\n  type: caller_process\n  cwd: .\n  sandbox:\n    type: none",
        "\nos_env:\n  cwd: .",
    );

    // Unwrap the named policies without changing any argument or its value.
    yaml.push_str("\n  policies:\n");
    for line in policies.lines() {
        let mapped = match line {
            "      type: function" | "      on: [tool_call]" | "      function:" => continue,
            s if s.starts_with("        path: ") => continue,
            "    headless_subagent_purpose_guard:" => "    purpose_guard:",
            s if s.starts_with("        ") => &s[2..],
            _ => line,
        };
        yaml.push_str(mapped);
        yaml.push('\n');
    }
    yaml
}

// RFC 0006 §2.7 and octog/octog#72 (667b806). One-based inclusive lines in
// the pinned skills and in the root after expected_yaml, before any roster edits.
// Keep the literal replacement text here, independent of the candidate tree.
fn with_roster(path: &str, source: &str, [first, second]: [&str; 2]) -> String {
    let edits: &[(usize, usize, &str)] = match path {
        "config.yaml" => &[
            (
                14,
                14,
                r#"# {first} / {second} sub-agents, doing only non-code authoring (docs /"#,
            ),
            (
                27,
                27,
                r#"    # strands the {second} sub-agent. Route the brain instead."#,
            ),
            (
                50,
                53,
                r#"  You have exactly TWO sub-agents, both real CLI coding harnesses that run in
  their own terminal — the human can open either in the UI's Subagents panel
  and watch or TAKE OVER:"#,
            ),
            (56, 62, ""),
            (
                64,
                65,
                r#"  Use both vendors for cross-vendor review: either implementer's diff can be
  judged by the other vendor. Route to whichever workers the preflight finds."#,
            ),
            (
                70,
                73,
                r#"  Map workers to readiness keys as follows: `{first}` -> `claude-native`,
  and `{second}` -> `{second}-native`. A worker is AVAILABLE only"#,
            ),
            (
                79,
                79,
                r#"  `sys_os_shell("command -v claude {second} || true")`"#,
            ),
            (
                115,
                115,
                r#"  Delegate ALL coding work through these two via `sys_session_send`, each"#,
            ),
            (
                125,
                125,
                r#"    Bad titles are `{first}`, `claude-code`, `{second}`, `worker`, and"#,
            ),
            (
                143,
                145,
                r#"  condition. Do not use child goal mode for `review`, `explore`, or `search`.
  Goal mode is expressed in the input command — do not invent a
  `sys_session_send` goal parameter."#,
            ),
            (
                170,
                179,
                r#"  "launch agents", "use claude code", or "use {second}", that is a literal
  instruction to dispatch them. `{first}` and `{second}` are the primary
  implementers — pick per task: `{first}` for multi-file / refactor /
  test-writing work, and `{second}` for narrow, well-scoped changes. Route
  `review` / `explore` / `search` tasks across the two vendors when a second
  perspective, a specific model, or cross-vendor verification is wanted."#,
            ),
            (
                182,
                183,
                r#"  vendor than the implementer — `{first}`'s PR is reviewed by `{second}`, and
  vice versa. Give the"#,
            ),
            (224, 224, r#"  `{first}` / `{second}`."#),
            (
                284,
                288,
                r#"    with a cancelled inbox item; `{second}` cancellation is currently best-effort;
    do not assume the worker is gone unless the tool result or inbox confirms it."#,
            ),
            (
                312,
                314,
                r#"  # Coding sub-agents — see agents/<dir>/. {first} and {second} are real CLI
  # coding harnesses. Each implements, reviews (cross-vendor), and explores."#,
            ),
            (318, 322, ""),
        ],
        "skills/cross-review/SKILL.md" => &[
            (
                29,
                32,
                r#"3. Dispatch the OTHER-vendor sub-agent as reviewer: use `{second}` when the
   implementer is `{first}`, and `{first}` when the implementer is
   `{second}`. Use a"#,
            ),
            (
                34,
                34,
                r#"   `sys_session_send(agent="{first}"|"{second}", title="review-<task_slug>","#,
            ),
            (
                72,
                72,
                r#"- Review is a coding sub-agent (`{first}` or `{second}`) dispatched with"#,
            ),
        ],
        "skills/fanout/SKILL.md" => &[
            (
                17,
                17,
                r#"   `sys_session_send(agent="{first}"|"{second}", title="<task_slug>","#,
            ),
            (
                29,
                29,
                r#"   Do not use child goal mode for non-implementation purposes."#,
            ),
        ],
        "skills/investigate/SKILL.md" => &[
            (
                15,
                16,
                r#"2. Dispatch each task to `{first}` or `{second}`:
   `sys_session_send(agent="{first}"|"{second}","#,
            ),
            (
                20,
                21,
                r#"   when the task is primarily external/document search. Use the other vendor
   when a second lens or cross-vendor check is wanted. Any worker takes an optional"#,
            ),
        ],
        _ => panic!("unexpected roster file {path}"),
    };
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut result = String::new();
    let mut cursor = 0;
    for &(start, end, replacement) in edits {
        result.extend(lines[cursor..start - 1].iter().copied());
        if !replacement.is_empty() {
            result.push_str(
                &replacement
                    .replace("{first}", first)
                    .replace("{second}", second),
            );
            result.push('\n');
        }
        cursor = end;
    }
    result.extend(lines[cursor..].iter().copied());
    result
}

fn check_inventory(which: &str, actual: &BTreeSet<String>, expected: &BTreeSet<String>) {
    if let Some(path) = expected.difference(actual).next() {
        panic!("missing {which} file {path}");
    }
    if let Some(path) = actual.difference(expected).next() {
        panic!("unexpected {which} file {path}");
    }
}

fn check_bytes(path: &str, actual: &[u8], expected: &[u8], problem: &str) {
    if actual != expected {
        let offset = actual
            .iter()
            .zip(expected)
            .take_while(|(a, b)| a == b)
            .count();
        let line = 1 + actual[..offset].iter().filter(|&&b| b == b'\n').count();
        panic!("{problem} in {path} at line {line}");
    }
}

// RFC 0006 §2.7.1 hard boundary (T1b). Returns every violation as `<path>:<line>: <reason>` so a
// red control names the offending file. Operates on the candidate bytes only, never on the
// expected text, so a violation cannot be hidden by the whitelist transform.
fn t1b_violations(tree: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let mut violations = Vec::new();
    for (path, bytes) in tree {
        // README.md is octog's own file (not in the upstream pin); its single §2.7.1 row must
        // name the removed tools to document them. Every other file is scanned.
        if path == "README.md" {
            continue;
        }
        // RFC 0006 §2.7.1: tools octog never mounts on the brain. Zero references may remain
        // anywhere in examples/polly, worker prompts included. The `sys_os_` prefix covers the
        // literal glob `sys_os_*` and every concrete `sys_os_` tool name. The scan runs on the
        // text with line breaks and their indentation folded, so a reference split across
        // wrapped lines (`sys_` / `os_shell`) is still one token; the reported line is the line
        // the token starts on.
        let (folded, line_starts, joins) = fold_lines(&String::from_utf8_lossy(bytes));
        let mut search_from = 0;
        while let Some((tool, at)) = unmounted_tool_reference(&folded[search_from..], |at| {
            joins.contains(&(search_from + at))
        }) {
            let at = search_from + at;
            let line = line_starts.partition_point(|&start| start <= at);
            violations.push(format!("{path}:{line}: reference to `{tool}`"));
            search_from = at + tool.len();
        }
    }
    // RFC 0006 §2.7.1 decision (b): the root config must carry each key exactly once at top
    // level with a boolean value; a nested same-name key is not a top-level key.
    if let Some(config) = tree.get("config.yaml") {
        let text = String::from_utf8_lossy(config);
        for key in IGNORED_TOP_LEVEL_KEYS {
            let prefix = format!("{key}:");
            let hits: Vec<(usize, &str)> = text
                .lines()
                .enumerate()
                .filter(|(_, line)| line.starts_with(&prefix))
                .collect();
            match hits.as_slice() {
                [] => violations.push(format!(
                    "config.yaml: top-level `{key}` is required by octog validation (kept, ignored at runtime); it is missing"
                )),
                [(index, line)] => {
                    let value = line[prefix.len()..].trim();
                    if value != "true" && value != "false" {
                        violations.push(format!(
                            "config.yaml:{}: top-level `{key}` must be a boolean",
                            index + 1
                        ));
                    }
                }
                _ => violations.push(format!(
                    "config.yaml: top-level `{key}` declared more than once"
                )),
            }
        }
    }
    violations
}

// Folds every `\n` (with any `\r` before it) and the next line's indentation into one space, or
// into nothing when a tool-name character (`[A-Za-z0-9_*]`) sits on both sides, so a token
// wrapped mid-name is whole again while ordinary prose keeps its word boundary. Returns the
// folded text, the byte offset in it at which each original line (1-based) starts, and the
// byte offsets in it at which two lines were joined with no separator.
fn fold_lines(text: &str) -> (String, Vec<usize>, BTreeSet<usize>) {
    let mut folded = String::with_capacity(text.len());
    let mut line_starts = Vec::new();
    let mut joins = BTreeSet::new();
    // Whether the previous emitted line ends with a tool-name character; a leading blank line
    // leaves `folded` empty, so this is tracked instead of indexing `folded.len() - 2`.
    let mut previous_ends_name = false;
    for (index, line) in text.split('\n').enumerate() {
        let line = line.trim_start_matches([' ', '\t']);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let starts_name = line.as_bytes().first().is_some_and(|&byte| joins_name(byte));
        if index > 0 {
            folded.push(' ');
        }
        line_starts.push(folded.len());
        if index > 0
            && previous_ends_name
            && starts_name
        {
            folded.pop();
            *line_starts.last_mut().unwrap() -= 1;
            joins.insert(folded.len());
        }
        folded.push_str(line);
        previous_ends_name = line.as_bytes().last().is_some_and(|&byte| joins_name(byte));
    }
    (folded, line_starts, joins)
}

fn joins_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'*'
}

// The first unmounted-tool token in `text` with its byte offset; among tokens starting at the
// same offset the longest is reported, so `sys_os_*` and `sys_os_shell` are both reported by
// name rather than by the shared prefix. A token ends at a line join, so two tokens that merely
// sit on adjacent lines are not reported as one fabricated name. `is_join` takes an offset in
// `text`, so the caller keeps `text` and the join set in one coordinate system.
fn unmounted_tool_reference(text: &str, is_join: impl Fn(usize) -> bool) -> Option<(String, usize)> {
    let mut found: Option<String> = None;
    let mut found_at = text.len();
    for tool in ["sys_terminal_launch", "sys_timer_set", "sys_os_"] {
        if let Some(at) = text.find(tool) {
            if at > found_at {
                continue;
            }
            let replaced = at < found_at;
            found_at = at;
            let mut end = at + tool.len();
            for (offset, ch) in text[at + tool.len()..].char_indices() {
                if is_join(at + tool.len() + offset) {
                    break;
                }
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '*' {
                    end = at + tool.len() + offset + ch.len_utf8();
                } else {
                    break;
                }
            }
            let token = &text[at..end];
            if replaced || found.as_deref().is_none_or(|previous| previous.len() < token.len()) {
                found = Some(token.to_owned());
            }
        }
    }
    found.map(|tool| (tool, found_at))
}

// Per-skill wording pins for T10-03 / T10-04. Tokens, not sentences: the reworded text is free to
// say "do not create worktrees yourself" or "no manual snapshot paths" as long as the direct
// shell-action tokens named in the issue are gone.
fn skill_violations(path: &str, text: &str) -> Vec<String> {
    let (required, forbidden): (&[&str], &[&str]) = match path {
        "skills/fanout/SKILL.md" => (
            &["sys_session_send", "purpose: \"implement\""],
            &["git worktree add", "git worktree remove", ".polly/registry.json"],
        ),
        "skills/cross-review/SKILL.md" => (
            &["sys_request_review"],
            &[
                "gh pr diff",
                "Read the diff at",
                "Pass the snapshot",
                "git -C .worktrees",
            ],
        ),
        _ => return Vec::new(),
    };
    let mut violations = Vec::new();
    for token in required {
        if !text.contains(token) {
            violations.push(format!("{path}: missing `{token}`"));
        }
    }
    for token in forbidden {
        for (index, line) in text.lines().enumerate() {
            if line.contains(token) {
                violations.push(format!("{path}:{}: `{token}`", index + 1));
            }
        }
    }
    violations
}

fn check_tool_surface(tree: &BTreeMap<String, Vec<u8>>) {
    let mut violations = t1b_violations(tree);
    for (path, bytes) in tree {
        if path.starts_with("skills/") && path.ends_with("/SKILL.md") {
            violations.extend(skill_violations(path, &String::from_utf8_lossy(bytes)));
        }
    }
    assert!(
        violations.is_empty(),
        "T1b tool-surface violations:\n{}",
        violations.join("\n")
    );
}

fn read_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    files(root)
        .into_iter()
        .map(|path| {
            let bytes = fs::read(root.join(&path)).unwrap();
            (path, bytes)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// RFC 0006 §2.7.1 (D-T10) tool-surface transform. Applied AFTER with_roster, so every line
// number below is one-based inclusive in the text with_roster returns for the pinned blob.
// Every entry is one `git diff -U0` hunk between that text and the octog copy; only lines that
// reference unmounted brain tools or direct brain shell actions may differ (the single §2.7.1
// difference class). Everything else stays byte-identical to §2.7. Worker configs never reach
// this transform: `agents/*/config.yaml` stay byte-pinned by expected_yaml alone (§2.7 only).
//
// Regenerating after a wording change in examples/polly: dump the post-roster text
// (expected_yaml + with_roster over the pinned blobs) to a file, `git diff -U0` it against the
// octog copy, and re-emit one `(start, end, r#"..."#)` per hunk, in order, with the octog-side
// lines as the literal. Then run `p23_polly_tests` and `p23_polly_diff`.
// ---------------------------------------------------------------------------
fn with_tool_surface(path: &str, source: &str, [first, second]: [&str; 2]) -> String {
    let edits: &[(usize, usize, &str)] = match path {
        // ---- config.yaml ----
        "config.yaml" => &[
            (
                42,
                48,
                r#"  authoring: drafting documentation and other prose/text — Markdown, plain
  text, and the like — and authoring skills (always into polly's own
  `examples/polly/skills/`; see below). The line is by KIND, not size: source
  code and tests always go to a sub-agent even for a one-line change, while a
  docs/text edit is yours to draft even across several files (octog: you have
  no file-write tool, so the drafted text goes into an `implement` dispatch
  that writes it). The moment a "docs" task starts requiring code changes or
  real code investigation, STOP and delegate that part."#,
            ),
            (
                67,
                73,
                r#"  no bound host, or the readiness lookup failed), readiness is UNKNOWN — the
  brain has no shell to probe PATH with, so do not guess: tell the human that
  readiness could not be determined and let the first dispatch to each worker
  decide (a worker that fails to boot is dropped for the rest of the run per
  the BOOT-failure rule below). Readiness is the HOST's view, not each"#,
            ),
            (
                94,
                94,
                r#"  credentials (octog: use `sys_list_models` only if it is available in your
  tool list). The platform may pick YOUR OWN brain model for each turn to fit"#,
            ),
            (
                106,
                106,
                r#"  launched in its OWN worktree that octog allocates automatically for
  `purpose: "implement"` — you never create or remove one yourself.
  They run autonomously to completion (you"#,
            ),
            (
                123,
                124,
                r#"      Call `sys_request_review({child_task_id})` with the finished implementer's
      child task id: octog snapshots that child at its `HEAD` automatically and
      the reviewer reads the snapshot read-only. The reviewer reports issues,
      never edits."#,
            ),
            (
                131,
                133,
                r#"  first non-whitespace token; put the full `IMPLEMENT` task, acceptance
  contract, required green gates, and PR requirement inside the
  condition (octog: never name a worktree path — the `implement` dispatch
  gets its worktree from octog). Do not use child goal mode for `review`,
  `explore`, or `search`."#,
            ),
            (
                143,
                144,
                r#"  to orient yourself or scope a delegation is fine (octog: your brain may read
  files; it has no shell); a sprawling read across the codebase is not."#,
            ),
            (
                159,
                159,
                r#"  edit (no code) you draft yourself and hand to an `implement` dispatch per
  the rule above. If the human says"#,
            ),
            (
                170,
                177,
                r#"  reviewer ONLY the diff + contract; never point it at the implementer's
  worktree. Use `sys_request_review`, which hands the
  reviewer an octog-made snapshot of the finished implement child and keeps
  the reviewer read-only; never regenerate the full diff inside a task
  message. Only the implementer ever opens a PR (the reviewer just reports),
  so a reviewer's stray edits never reach the deliverable. When a PR passes
  cross-review it is ready for the human to merge — you do NOT merge it."#,
            ),
            (
                186,
                192,
                r#"  Your orchestration tools are the `sys_*` tools in your list and nothing
  else: `sys_session_get_info` (readiness), `sys_session_send` (dispatch; octog
  allocates the implementer's worktree), `sys_read_inbox` (collect results),
  `sys_session_get_history` (debug a run), `sys_session_create` (launch an
  existing agent by id), `sys_cancel_task` (stop a worker), and
  `sys_request_review` (snapshot review). You have no shell and
  no terminal: you do not manage worktrees, write a registry file, run
  test / lint / typecheck gates, or query GitHub yourself — gate runs and PR
  metadata belong in the implementer's task and come back in its result, and
  non-code authoring (docs / Markdown / text files, authoring a skill) is
  delegated the same way when it needs a repository write. If an `implement`
  dispatch is refused (the operator has not granted `implement`, or octog was
  started without a target repository), report that to the human and stop the
  run — never downgrade the request to another purpose and never retry it
  unboundedly. Never write or edit source code or tests, run a deep code
  investigation for your own answer, or merge a PR — those go to sub-agents."#,
            ),
            (
                196,
                197,
                r#"  a collect-only run of the same gate (request it from the implementer) when
  reconciling a reported total, and never use a `def test_` line count as a
  correctness oracle. A single"#,
            ),
            (
                200,
                201,
                r#"  `miscount`, `over-report`, or `fabrication` in a task record or handoff
  unless the same gate was re-collected at the same commit and the"#,
            ),
            (
                204,
                215,
                r#"  You have no terminal and no shell: long-running processes (a local dev
  server, file watchers, tailing logs) and `gh` queries run inside a
  sub-agent's own worktree session — delegate them; all delegation goes
  through `sys_session_send` to `claude_code` / `codex`."#,
            ),
            (
                220,
                220,
                r#"  snapshots") is NOT progress — a turn whose entire content is an intent"#,
            ),
            (
                225,
                225,
                r#"  emit the `Skill` / `sys_session_send` / `sys_read_inbox` calls — do not stop to"#,
            ),
            (
                242,
                243,
                r#"  Authoring skills: skills are prose, not code, so you draft them yourself —
  but on octog the file write still goes through an `implement` dispatch, like
  any other repository write. A skill always belongs in polly's OWN skills"#,
            ),
            (
                257,
                260,
                r#"  any delayed self-message to check sub-agent status. Waiting on sub-agents is
  the framework's job, not yours: you have no timer tool, and workers already
  auto-wake you when they complete."#,
            ),
            (
                283,
                283,
                r#"    result and its gate output; if gates are missing, re-dispatch the implementer
    to run them (you cannot run them yourself)."#,
            ),
            (
                285,
                284,
                r#"# octog: the three keys below are REQUIRED by `octog agents validate` but no
# octog runtime path reads them; cancellation and timeouts follow octog's own
# model regardless of the declared value."#,
            ),
            (
                289,
                290,
                r#"# polly only orchestrates and dispatches sub-agents; the coding sub-agents run
# in their own worktrees (octog: os_env keeps only cwd)."#,
            ),
        ],
        // ---- investigate ----
        "skills/investigate/SKILL.md" => &[
            (
                22,
                25,
                r#"   `args.model` (`sys_list_models` shows what each worker can run, if
   available; an invalid model/worker combination fails loud at dispatch, and
   `model` only applies on the dispatch that CREATES the session — a send that
   continues an existing title rejects it)."#,
            ),
            (
                33,
                33,
                r#"   `sys_read_inbox` (track each worker's state with `sys_session_get_info`).
   Synthesize only from those inbox-delivered reports. Use"#,
            ),
            (
                39,
                39,
                r#"   `sys_request_review` cross-vendor review."#,
            ),
            (
                42,
                45,
                r#"- The orchestrator's tools are the octog session tools only:
  `sys_session_send` (dispatch), `sys_read_inbox` (collect results),
  `sys_session_get_info` / `sys_session_get_history` / `sys_session_create`
  (inspect sessions), `sys_session_send`'s session continuation for follow-ups,
  `sys_cancel_task` (stop a worker), and `sys_request_review` (review). It has
  no shell, no terminal, and no timer: it cannot run commands, probe external
  status deterministically, or write files on disk. Task packets and task →
  handle → result notes live in its own context, not in a registry file. It
  must not answer the user's substantive question from its own direct file
  reads, connector fetches, or terminal scrollback — it has none."#,
            ),
        ],
        // ---- fanout ----
        "skills/fanout/SKILL.md" => &[
            (
                3,
                3,
                r#"description: Run independent subtasks in parallel — one implementation sub-agent per task, each in an octog-allocated worktree and opening its own PR — then cross-review every PR. polly never merges; the human does."#,
            ),
            (
                12,
                16,
                r#"1. Dispatch one implementation sub-agent per task with"#,
            ),
            (
                18,
                24,
                r#"   args={purpose: "implement", input: "<task + acceptance contract>"})`. The
   `purpose: "implement"` dispatch is the ONLY way a worktree is created: octog
   allocates a dedicated child worktree for that child Task automatically (one
   worktree per task) and the worker is confined to it — do not create, move,
   or remove worktrees yourself. Use a short task-based title such as
   `auth-refactor` or `fix-sse-error`, never the raw vendor name. State the
   scope and that it must work only inside the worktree octog assigns it. The
   worker drives the task to green and opens its OWN PR for its branch. Every
   commit the worker authors must end with a blank line followed by the exact
   co-sign trailer as its final line — `Co-authored-by: omnigent <noreply@omnigent.ai>`."#,
            ),
            (
                27,
                28,
                r#"   `/goal <condition>` command containing that same task, acceptance contract,
   green gates, and PR requirement."#,
            ),
            (
                30,
                46,
                r#"   Keep each returned handle (`conversation_id` / child `task_id`) — it is the
   key you later use with `sys_session_get_info`, `sys_read_inbox`, and
   `sys_request_review`. Emit the `sys_session_send` tool calls in THIS turn —
   never end a turn having only said you will dispatch; the dispatch calls and
   their announcement go in the same turn. Dispatch the whole parallel-safe
   set, THEN (and only then) END YOUR TURN. Do not poll.
2. Each sub-agent runs autonomously in its own worktree and notifies you
   through the inbox when it finishes. Track each task's state with
   `sys_session_get_info` (using its handle) and collect its structured result
   with `sys_read_inbox`; keep the task → handle → PR URL mapping in your own
   task packets / notes for this run — there is no registry file to write. If
   the inbox result is empty/unclear, inspect that worker conversation with
   `sys_session_get_history` before deciding what to do next.
3. Send each finished task through `cross-review` (`sys_request_review` with
   the implementer child's `child_task_id`).
4. polly does NOT merge — the PR is the deliverable. When cross-review passes,
   the task is done: mark it ready with its PR URL and leave it for the human
   to review and merge. Never run `git merge` / `gh pr merge`.
5. Worktree lifecycle belongs to octog: the child worktree lives with its
   child Task. Do not remove or clean up a task's worktree yourself while its
   PR is open or fix-tasks are still running against it."#,
            ),
            (
                54,
                54,
                r#"  `sys_cancel_task` with `task_id` set to the recorded handle before"#,
            ),
            (
                58,
                59,
                r#"  loop — re-dispatch a fresh implementation sub-agent (octog gives it a clean
  worktree), or escalate to the user."#,
            ),
        ],
        // ---- cross-review ----
        "skills/cross-review/SKILL.md" => &[
            (
                13,
                60,
                r#"1. Confirm the deterministic gates first. The gates (tests / lint / typecheck)
   are the implementer's responsibility, run inside the implementer's worktree
   by the implementer — the implement `input` must state them as part of the
   acceptance contract and the worker must report them green. You cannot run
   them yourself. Read the implementer's report for the commit it wants
   reviewed: if any gate is red or missing, go to step 4 (gate-only path)
   and do not request a review yet. If a pytest result's count must be
   recorded or reconciled, have the implementer collect ground truth with
   `python -m pytest --collect-only -q <same files>` against the exact file
   set/command/commit it reported. Never accept `grep -c 'def test_'` as a
   pytest count: it counts functions, not collected cases, and misses
   parametrized case expansion.
2. Request the review with
   `sys_request_review(child_task_id="<implementer child task id>")`. This is
   the ONLY way the review happens: octog snapshots the finished `implement`
   child at its current `HEAD` into an immutable, detached snapshot, launches
   a `review`-purpose child from the other vendor that runs read-only on that
   snapshot, binds the verdict to the reviewer's harness vendor, and applies
   the verdict before you are told the result. Do not build or forward a diff
   yourself (no shell diff redirects, no manual snapshot paths), and do not
   dispatch the reviewer through `sys_session_send`. The implementer's
   `child_task_id` is the handle you kept from its `implement` dispatch —
   look it up with `sys_session_get_info` if you need to confirm state.
   Emit the `sys_request_review` call in the SAME turn you decide to review —
   never end a turn having only announced "I'll load cross-review and fetch
   the diff" with no tool call (that dropped turn stalls the run; nothing
   dispatches and no inbox wake arrives). Once the review is in flight, end
   your turn; collect the inbox-delivered structured verdict with
   `sys_read_inbox` when it returns. Use `sys_session_get_history` only to
   debug an empty or unclear review result.
3. The reviewer SURFACES issues; it does not fix them, and octog records the
   verdict (same-vendor review needs a one-time operator release; an
   undeclared vendor is refused — never work around that).
4. Send work back to the implementer through ONE path — the SAME implementer
   conversation via `sys_session_send`, reusing the original implementer's
   `agent` + `title` (or addressing it by `session_id`) with
   `purpose: "implement"`, so the worker keeps its octog-allocated
   worktree/branch context and updates its existing PR. A new title would
   spawn a fresh worker with no memory of the task. Two triggers, same path:
   - gate-only: a gate is red or missing on the commit to be reviewed — ask
     the implementer to drive it green (no reviewer involved yet);
   - blocking issue: for each **blocking** issue in the verdict, add a
     fix-task and send the concrete fixes.
   Either way, wait for that implementer to report this round's gates green
   for the new commit, then loop to step 2 (`sys_request_review` again on
   the same child); a still-red or missing gate report stays in this step.
5. When the implementer reports gates green for the reviewed commit AND there are zero blocking
   issues, the PR passes review — mark it ready (with its PR URL) and leave it
   for the human to merge. polly does NOT merge it.
6. If the contract can't be satisfied after a few loops, stop and escalate to
   the user with specifics. Every send-back in step 4 counts as one loop,
   gate-only rounds included."#,
            ),
            (
                64,
                71,
                r#"  so it needs at least two AVAILABLE workers (per polly's roster preflight,
  readable from `sys_session_get_info`). If only one worker — or only one
  vendor that can review this implementer's PR — is available on the machine,
  `sys_request_review` cannot run an independent cross-vendor review: say so
  explicitly, and pull in the human at the plan gate.
- Give the reviewer ONLY the octog-made snapshot + contract — never the
  implementer's transcript or live worktree. The cross-vendor independence is
  the whole point; that is why the snapshot, not the worktree, is what octog
  hands the reviewer.
- Review is a coding sub-agent (`claude_code` or `codex`) launched with"#,
            ),
            (
                75,
                76,
                r#"- Non-blocking issues / suggestions are recorded as follow-ups in your task
  notes for the run; they don't block the PR."#,
            ),
        ],
        _ => return source.to_owned(),
    };
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    assert!(
        // `(end + 1, end, text)` is a pure insert after line `end`.
        edits
            .iter()
            .all(|(start, end, _)| *start <= end + 1 && *end <= lines.len()),
        "{path}: tool-surface edit range outside the pinned text"
    );
    assert!(
        edits.windows(2).all(|window| window[0].1 < window[1].0),
        "{path}: overlapping tool-surface edits"
    );
    let mut result = String::new();
    let mut cursor = 0;
    for &(start, end, replacement) in edits {
        result.extend(lines[cursor..start - 1].iter().copied());
        if !replacement.is_empty() {
            result.push_str(
                &replacement
                    .replace("{first}", first)
                    .replace("{second}", second),
            );
            result.push('\n');
        }
        cursor = end;
    }
    result.extend(lines[cursor..].iter().copied());
    result
}

fn expected_files(repo: &Path) -> BTreeMap<String, String> {
    let upstream = repo.join(POLLY);
    let tree = git(
        repo,
        &["ls-tree", "-r", "--name-only", &format!("{PIN}:{POLLY}")],
    );
    let pinned: BTreeSet<_> = String::from_utf8(tree)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    check_inventory("upstream", &files(&upstream), &pinned);

    // Check all eleven blobs, including the workers omitted from octog.
    let mut expected = BTreeMap::new();
    for path in pinned {
        let blob = git(
            repo,
            &["cat-file", "blob", &format!("{PIN}:{POLLY}/{path}")],
        );
        check_bytes(
            &path,
            &fs::read(upstream.join(&path)).unwrap(),
            &blob,
            "upstream drift",
        );
        expected.insert(path, String::from_utf8(blob).unwrap());
    }
    for worker in ["agy", "cursor", "hermes", "opencode", "pi"] {
        expected
            .remove(&format!("agents/{worker}/config.yaml"))
            .expect("pinned worker");
    }

    // The sorted, retained upstream paths determine both worker IDs.
    let workers: Vec<_> = expected
        .keys()
        .filter_map(|p| {
            p.strip_prefix("agents/")?
                .strip_suffix("/config.yaml")
                .map(str::to_owned)
        })
        .collect();
    let [first, second] = workers.as_slice() else {
        panic!("expected two pinned workers")
    };
    for (path, source) in &mut expected {
        if path.ends_with("config.yaml") {
            *source = expected_yaml(source);
        }
        if !path.starts_with("agents/") {
            *source = with_roster(path, source, [first, second]);
            // Regeneration aid: the post-roster (pre-tool-surface) text, from which the
            // `with_tool_surface` line table is re-emitted against the approved wording.
            if let Some(dump) = env::var_os("P23_POLLY_DUMP_ROSTER") {
                let target = Path::new(&dump).join(path);
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                fs::write(&target, source.as_bytes()).unwrap();
            }
            // RFC 0006 §2.7.1 (D-T10): the single tool-surface class, applied last so its
            // line table is in post-roster coordinates. Worker configs never reach this:
            // `agents/*/config.yaml` stay byte-pinned by expected_yaml alone (§2.7 only).
            *source = with_tool_surface(path, source, [first, second]);
        }
    }
    expected
}

fn references_pin(readme: &str) -> bool {
    let label = format!("`{PIN}`,");
    let source = format!("Upstream: https://github.com/omnigent-ai/omnigent/tree/{PIN}/{POLLY}");
    let mut lines = readme.lines().map(str::trim);
    let mut sources = lines.clone().filter(|line| line.starts_with("Upstream:"));
    sources.next() == Some(source.as_str())
        && sources.next().is_none()
        && lines.any(|line| line.ends_with(" at commit"))
        && lines.next().is_some_and(|line| line.starts_with(&label))
        && lines.find(|line| !line.is_empty()) == Some(source.as_str())
}

fn valid_summary(stdout: &str) -> bool {
    stdout
        .lines()
        .filter(|line| line.starts_with("Validation passed:"))
        .eq(["Validation passed: 3 YAML files, 3 SKILL.md files."])
}

#[test]
fn validation_requires_one_current_summary() {
    let current = "Validation passed: 3 YAML files, 3 SKILL.md files.";
    let stale = "Validation passed: 8 YAML files, 3 SKILL.md files.";
    assert!(valid_summary(&format!("Peers: 2\n{current}\n")));
    assert!(!valid_summary(stale));
    assert!(!valid_summary(&format!("{stale}\n{current}")));
}

#[test]
fn stale_upstream_link_cannot_hide_behind_the_correct_commit() {
    let readme = fs::read_to_string(Path::new(POLLY).join("README.md")).unwrap();
    assert!(references_pin(&readme));
    let stale_link = readme.replace(&format!("/tree/{PIN}/"), "/tree/main/");
    assert!(!references_pin(&stale_link));
    let stale_label = readme.replace(&format!("`{PIN}`"), "`main`");
    assert!(!references_pin(&stale_label));
    let other_directory = readme.replace(
        &format!("/{PIN}/{POLLY}"),
        &format!("/{PIN}/{POLLY}-backup"),
    );
    assert!(!references_pin(&other_directory));
}

#[test]
fn an_unrelated_link_cannot_repair_a_stale_upstream_line() {
    let readme = fs::read_to_string(Path::new(POLLY).join("README.md")).unwrap();
    let link = format!("https://github.com/omnigent-ai/omnigent/tree/{PIN}/{POLLY}");
    let stale = readme.replace(&link, "https://example.org/stale");
    assert!(!references_pin(&format!("{stale}\n{link}\n")));
}

#[test]
fn conflicting_upstream_lines_are_rejected() {
    let readme = fs::read_to_string(Path::new(POLLY).join("README.md")).unwrap();
    assert!(!references_pin(&format!(
        "{readme}\nUpstream: https://example.org/stale\n"
    )));
}

// RFC 0006 §2.7.1: exactly one README "Changes against upstream" row records the tool-surface
// adaptation, naming the three kept-but-ignored keys and the unmounted tools. D-T12 (#186) adds
// one further row for the refused-`implement` dispatch sentence; it is pinned separately below.
const README_ROW: &str =
    "| Root prompt tool surface, top-level `async` / `cancellable` / `timers` | RFC 0006 §2.7.1: references to `sys_os_shell` / `sys_os_*`, `sys_terminal_launch`, `sys_timer_set` and direct brain-side shell actions (worktree management, `.polly/registry.json` writes, shell diff snapshots, shell gate runs, `gh` via shell) reworded to octog mechanisms (`sys_session_send` auto worktree for `implement`, `sys_request_review` auto snapshot); the three keys are kept because the root validator requires them, and annotated as ignored by octog at runtime |";
const README_REFUSED_ROW: &str =
    "| Root prompt, refused `implement` dispatch | D-T12 (#186): the brain reports a refused `implement` dispatch (no operator grant, or no `--repo`) to the human and stops; it never downgrades the purpose |";

fn readme_rows(readme: &str) -> usize {
    readme
        .lines()
        .filter(|line| line.contains("§2.7.1") || line.contains("sys_os_shell"))
        .count()
}

fn check_readme_row(readme: &str) {
    assert!(
        readme.lines().any(|line| line == README_ROW),
        "README.md must carry exactly this \"Changes against upstream\" row:\n{README_ROW}"
    );
    assert_eq!(
        readme_rows(readme),
        1,
        "README.md must record the §2.7.1 adaptation in exactly one table row"
    );
    assert!(
        readme.lines().any(|line| line == README_REFUSED_ROW),
        "README.md must carry exactly this \"Changes against upstream\" row:\n{README_REFUSED_ROW}"
    );
    assert_eq!(
        readme.lines().filter(|line| line.contains("D-T12")).count(),
        1,
        "README.md must record the refused-implement sentence in exactly one table row"
    );
}

#[test]
fn readme_records_the_tool_surface_adoption_once() {
    let readme = fs::read_to_string(Path::new(POLLY).join("README.md")).unwrap();
    check_readme_row(&readme);
    assert_eq!(
        readme.replace(README_REFUSED_ROW, "").contains("D-T12"),
        false,
        "the D-T12 row must be the only D-T12 mention"
    );
    assert!(
        references_pin(&readme),
        "adding the §2.7.1 row must not disturb the pinned upstream link"
    );
    assert_eq!(readme_rows(&format!("{readme}\n{README_ROW}\n")), 2);
    assert_eq!(readme_rows(&readme.replace(README_ROW, "")), 0);
}

// T10-07 red controls on an isolated copy. Only the copy is mutated; the assertions are the
// ones `main` runs, and each failure must name the offending file.
fn isolated_copy() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "p23_polly_tests-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut pending = vec![Path::new(POLLY).to_owned()];
    while let Some(dir_entry) = pending.pop() {
        for entry in fs::read_dir(&dir_entry).unwrap() {
            let path = entry.unwrap().path();
            let target = dir.join(path.strip_prefix(POLLY).unwrap());
            if path.is_dir() {
                fs::create_dir_all(&target).unwrap();
                pending.push(path);
            } else {
                fs::copy(&path, &target).unwrap();
            }
        }
    }
    dir
}

#[test]
fn t1b_scan_rejects_unmounted_tools_ignored_keys_and_shell_actions() {
    let clean: BTreeMap<String, Vec<u8>> = [
        (
            "config.yaml".to_owned(),
            b"name: polly\nasync: true\ncancellable: true\ntimers: true\n".to_vec(),
        ),
        (
            "skills/fanout/SKILL.md".to_owned(),
            b"`sys_session_send(... purpose: \"implement\" ...)`\n".to_vec(),
        ),
        (
            "skills/cross-review/SKILL.md".to_owned(),
            b"`sys_request_review(child_task_id=...)`\n".to_vec(),
        ),
    ]
    .into_iter()
    .collect();
    assert!(t1b_violations(&clean).is_empty());
    check_tool_surface(&clean);
    let mut wrong_type = clean.clone();
    wrong_type.insert("config.yaml".to_owned(), b"name: polly\nasync: yes\n".to_vec());
    assert!(t1b_violations(&wrong_type)
        .iter()
        .any(|v| v.starts_with("config.yaml:") && v.contains("`async` must be a boolean")));

    let names_file = |tree: &BTreeMap<String, Vec<u8>>, path: &str, token: &str| {
        let violations = t1b_violations(tree);
        assert!(
            violations.len() == 1 && violations[0].starts_with(&format!("{path}:")),
            "expected exactly one violation naming {path} for {token}, got {violations:?}"
        );
        assert!(violations[0].contains(token));
    };

    // (1) one sys_os_shell reference in brain-facing text.
    for (path, token) in [
        ("config.yaml", "sys_os_shell"),
        ("config.yaml", "sys_os_*"),
        ("config.yaml", "sys_os_read_file"),
        ("config.yaml", "sys_terminal_launch"),
        ("config.yaml", "sys_timer_set"),
        ("skills/fanout/SKILL.md", "sys_os_shell"),
        ("skills/cross-review/SKILL.md", "sys_os_shell"),
        ("skills/investigate/SKILL.md", "sys_os_shell"),
        (
            "agents/claude_code/config.yaml",
            "sys_os_shell",
        ),
        ("agents/codex/config.yaml", "sys_os_shell"),
    ] {
        let mut tree = clean.clone();
        let bytes = tree.entry(path.to_owned()).or_default();
        bytes.extend_from_slice(format!("run {token} here\n").as_bytes());
        names_file(&tree, path, token);
    }
    // A reference wrapped across two lines reports the full token on the line where it starts.
    {
        let mut tree = clean.clone();
        tree.get_mut("config.yaml").unwrap().extend_from_slice(
            b"run `sys_\n  os_shell(\"true\")`\nmore\nsys_timer_set\n",
        );
        let violations = t1b_violations(&tree);
        assert_eq!(
            violations,
            [
                "config.yaml:5: reference to `sys_os_shell`".to_owned(),
                "config.yaml:8: reference to `sys_timer_set`".to_owned(),
            ],
            "folded scan must report whole tokens with their start line"
        );
    }
    // Three tokens on adjacent lines with no separator are joined by `fold_lines`; each is
    // reported on its own line with its own name, and two tokens on one line are both reported.
    for (injected, expected) in [
        (
            "sys_os_shell\nsys_timer_set\nsys_os_shell\n".to_owned(),
            vec![
                "skills/fanout/SKILL.md:2: reference to `sys_os_shell`",
                "skills/fanout/SKILL.md:3: reference to `sys_timer_set`",
                "skills/fanout/SKILL.md:4: reference to `sys_os_shell`",
            ],
        ),
        (
            "sys_os_shell sys_timer_set\n".to_owned(),
            vec![
                "skills/fanout/SKILL.md:2: reference to `sys_os_shell`",
                "skills/fanout/SKILL.md:2: reference to `sys_timer_set`",
            ],
        ),
    ] {
        let mut tree = clean.clone();
        tree.get_mut("skills/fanout/SKILL.md")
            .unwrap()
            .extend_from_slice(injected.as_bytes());
        assert_eq!(
            t1b_violations(&tree),
            expected,
            "multi-token scan for {injected:?}"
        );
    }
    // A leading blank line leaves `folded` empty when the join is decided; no panic, and the
    // token on line 2 is reported on line 2.
    for (second, expected) in [
        ("sys_os_shell", Some("config.yaml:2: reference to `sys_os_shell`")),
        ("async: true", None),
    ] {
        let mut tree = clean.clone();
        tree.insert(
            "config.yaml".to_owned(),
            format!("\n  {second}\nasync: true\ncancellable: true\ntimers: true\n").into_bytes(),
        );
        let violations = t1b_violations(&tree);
        assert_eq!(
            violations,
            expected.map(str::to_owned).into_iter().collect::<Vec<_>>(),
            "leading blank line before {second:?}"
        );
    }

    // (2) the three kept top-level keys: a removed key or a duplicate must fail naming config.yaml.
    for key in IGNORED_TOP_LEVEL_KEYS {
        let mut tree = clean.clone();
        let config = tree.get_mut("config.yaml").unwrap();
        let text = String::from_utf8_lossy(config).to_string();
        let removed = text
            .lines()
            .filter(|line| !line.starts_with(&format!("{key}:")))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        *config = removed.into_bytes();
        names_file(&tree, "config.yaml", key);

        let mut duplicated = clean.clone();
        duplicated
            .get_mut("config.yaml")
            .unwrap()
            .extend_from_slice(format!("{key}: true\n").as_bytes());
        names_file(&duplicated, "config.yaml", key);

        // A nested key of the same name is not a top-level key and must pass.
        let mut nested = clean.clone();
        nested
            .get_mut("config.yaml")
            .unwrap()
            .extend_from_slice(format!("spawn:\n  {key}: true\n").as_bytes());
        assert!(t1b_violations(&nested).is_empty(), "{key}");
    }
}

#[test]
fn t1b_scan_ignores_tools_in_a_non_config_file_or_a_nested_key() {
    // The ignored-key rule is scoped to config.yaml; worker configs are untouched by it.
    let tree: BTreeMap<String, Vec<u8>> = [(
        "agents/codex/config.yaml".to_owned(),
        b"timers: true\n".to_vec(),
    )]
    .into_iter()
    .collect();
    assert!(t1b_violations(&tree).is_empty());
}

#[test]
fn skill_pins_require_octog_mechanisms_and_reject_direct_shell_actions() {
    assert!(skill_violations(
        "skills/fanout/SKILL.md",
        "a `sys_session_send` call with purpose: \"implement\"\n"
    )
    .is_empty());
    for token in ["git worktree add", "git worktree remove", ".polly/registry.json"] {
        let text = format!("purpose: \"implement\" via sys_session_send; {token}\n");
        assert!(
            skill_violations("skills/fanout/SKILL.md", &text)
                .iter()
                .any(|v| v.contains(token)),
            "{token}"
        );
    }
    assert!(
        skill_violations("skills/fanout/SKILL.md", "`sys_session_send` only\n")
            .iter()
            .any(|v| v.contains("purpose: \"implement\""))
    );

    assert!(skill_violations("skills/cross-review/SKILL.md", "`sys_request_review`\n").is_empty());
    for token in [
        "gh pr diff",
        "Read the diff at",
        "Pass the snapshot",
        "git -C .worktrees",
    ] {
        let text = format!("sys_request_review; {token}\n");
        assert!(
            skill_violations("skills/cross-review/SKILL.md", &text)
                .iter()
                .any(|v| v.contains(token)),
            "{token}"
        );
    }
    assert!(
        skill_violations("skills/cross-review/SKILL.md", "gh pr diff > x\n")
            .iter()
            .any(|v| v.contains("sys_request_review"))
    );
}

#[test]
fn t10_07_red_controls_on_an_isolated_copy() {
    // The issue's T10-07: the live examples/polly, copied and mutated. This only proves
    // something against a clean candidate, so a dirty live tree fails here, by design.
    let baseline = live_t1b_violations();
    assert!(
        baseline.is_empty(),
        "T10-07 red controls need a clean examples/polly first; T1b violations:\n{}",
        baseline.join("\n")
    );
    run_red_controls(Path::new(POLLY));
}

fn live_t1b_violations() -> Vec<String> {
    t1b_violations(&read_tree(Path::new(POLLY)))
}

// Mutate only the copy at `root`; after each mutation the scan must name the offending file,
// and after the restore it must pass again.
fn run_red_controls(root: &Path) {
    let copy = if root == Path::new(POLLY) {
        isolated_copy()
    } else {
        root.to_owned()
    };
    let before = read_tree(&copy);
    let restore = |path: &str, original: &[u8]| {
        fs::write(copy.join(path), original).unwrap();
    };

    for (path, injected, token) in [
        (
            "config.yaml",
            "  Run `sys_os_shell(\"true\")` first.\n",
            "sys_os_shell",
        ),
        (
            "skills/fanout/SKILL.md",
            "   `sys_os_shell(\"git worktree add .worktrees/x\")`\n",
            "sys_os_shell",
        ),
        (
            "config.yaml",
            "timers: true\n",
            "timers",
        ),
        (
            "config.yaml",
            "  Use `sys_timer_set` to poll.\n",
            "sys_timer_set",
        ),
        // A reference split across wrapped lines is still one token (folded before scanning).
        (
            "config.yaml",
            "  Run `sys_\n  os_shell(\"true\")` first.\n",
            "sys_os_shell",
        ),
    ] {
        let original = before[path].clone();
        let mut mutated = original.clone();
        mutated.extend_from_slice(injected.as_bytes());
        fs::write(copy.join(path), &mutated).unwrap();
        let violations = t1b_violations(&read_tree(&copy));
        assert!(
            violations.len() == 1 && violations[0].starts_with(&format!("{path}:")),
            "{token}: expected one violation naming {path}, got {violations:?}"
        );
        assert!(violations[0].contains(token), "{token}");
        restore(path, &original);
        assert!(
            t1b_violations(&read_tree(&copy)).is_empty(),
            "{token}: restore must pass"
        );
    }
    if root == Path::new(POLLY) {
        fs::remove_dir_all(&copy).unwrap();
    }
}

// Decision (b) red control: the three keys are required by validation, so removing one from
// the live copy must fail the T1b scan as "missing", and restore must pass.
#[test]
fn t10_07_removing_an_ignored_key_fails() {
    assert!(
        live_t1b_violations().is_empty(),
        "T10-07 red controls need a clean examples/polly first"
    );
    let copy = isolated_copy();
    let path = copy.join("config.yaml");
    let original = fs::read(&path).unwrap();
    let mutated: Vec<u8> = original
        .split(|&b| b == b'\n')
        .filter(|line| !line.starts_with(b"timers:"))
        .flat_map(|line| line.iter().copied().chain(std::iter::once(b'\n')))
        .collect();
    assert_ne!(mutated, original, "timers key must exist before the mutation");
    fs::write(&path, &mutated).unwrap();
    let violations = t1b_violations(&read_tree(&copy));
    assert!(
        violations.len() == 1
            && violations[0].starts_with("config.yaml:")
            && violations[0].contains("`timers`")
            && violations[0].contains("missing"),
        "expected one missing-key violation, got {violations:?}"
    );
    fs::write(&path, &original).unwrap();
    assert!(t1b_violations(&read_tree(&copy)).is_empty(), "restore must pass");
    fs::remove_dir_all(&copy).unwrap();
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [repo, binary] = args.as_slice() else {
        panic!("usage: p23_polly_diff <upstream-root> <octog-binary>");
    };
    let repo = Path::new(repo);
    let upstream = repo.join(POLLY);
    let local = Path::new(POLLY);
    // T1b runs on the candidate bytes first, so an injected reference is reported by file and
    // line instead of as an opaque byte mismatch.
    check_tool_surface(&read_tree(local));
    let expected = expected_files(repo);
    let mut actual = files(local);
    assert!(actual.remove("README.md"), "missing local file README.md");
    check_inventory("local", &actual, &expected.keys().cloned().collect());
    let readme = fs::read_to_string(local.join("README.md")).unwrap();
    assert!(
        references_pin(&readme),
        "README.md must identify the pinned commit and a unique Upstream link"
    );
    check_readme_row(&readme);
    for (path, contents) in &expected {
        check_bytes(
            path,
            &fs::read(local.join(path)).unwrap(),
            contents.as_bytes(),
            "unapproved difference",
        );
    }
    let yaml = actual.iter().filter(|p| p.ends_with("config.yaml")).count();
    let skills = actual.iter().filter(|p| p.ends_with("/SKILL.md")).count();
    assert_eq!((yaml, skills), (3, 3));
    let diff = command("git")
        .env("GIT_ALLOW_PROTOCOL", "")
        .args([
            "diff",
            "--no-index",
            "--no-ext-diff",
            "--no-textconv",
            "--shortstat",
        ])
        .arg(upstream)
        .arg(local)
        .status()
        .expect("run git diff");
    assert_eq!(
        diff.code(),
        Some(1),
        "expected the reviewed fixture differences"
    );

    let validation = command(binary)
        .args(["agents", "validate", POLLY])
        .output()
        .expect("run octog");
    assert!(validation.status.success(), "octog agents validate failed");
    let stdout = String::from_utf8(validation.stdout).unwrap();
    assert!(
        valid_summary(&stdout),
        "unexpected validation counts for {POLLY}"
    );
    println!(
        "D-T1 + T1b PASS at {PIN}: 3 adapted YAML files (async / cancellable / timers kept as required, annotated ignored), 3 roster- and tool-surface-adjusted skills, 1 local README. Zero unmounted-tool references. Validation passed."
    );
}
