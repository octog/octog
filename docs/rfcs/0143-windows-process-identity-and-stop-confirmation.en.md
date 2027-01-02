---
title: "RFC 0143 draft: Windows process identity and process tree stop confirmation"
description: "A prototype outside the product measures, separately, process identity after a supervisor restart and stop confirmation of a whole process tree on Windows. It records only what the candidate mechanisms do in each scenario."
---

English | [简体中文](0143-windows-process-identity-and-stop-confirmation.md)

- Proposal Name: `windows_process_identity`
- Start Date: 2026-12-31
- RFC PR: [octog/octog#143](https://github.com/octog/octog/pull/143)
- Tracking Issue: [octog/octog#67](https://github.com/octog/octog/issues/67)

# Summary and motivation

octog has no place on Windows that can confirm a live worker has stopped: AGENTS.md records that "a Windows confirmed stop of a live worker has no process start-time source". The product reclaims a process tree with `taskkill /PID <pid> /T /F`, which walks the tree by parent relationship; spec §5.2 already notes that the tree becomes unreachable when the root exits first. A second problem hides on the same path: after a supervisor restart the record holds only a numeric PID, and Windows reuses PIDs. Separating the two problems is what makes it possible to judge what each mechanism proves.

This draft proposes no production change. It defines two independently acceptable sub-clauses, gives the judgment rule for each, and uses a prototype outside the product to record what the candidate mechanisms actually do, scenario by scenario. The #67 contract excludes the following explicitly: no change to `taskkill` semantics, no introduction of `process-wrap`, `windows` or `windows-sys`, no revision of invariant 8, no change to the phase value or the dependency allowlist. What the prototype records cannot prove that any candidate is fit for production, and cannot prove that invariant 8 should change.

# The two sub-clauses

**Sub-clause one, process identity (against PID reuse).** After a supervisor restart, is the PID in the record still the process that was started? The judgment rule:

- proven: at launch, the PID and an identity source that is not the PID are recorded; after the restart the identity source is read again and compares equal.
- unknown: the process cannot be opened, the identity source cannot be read, or there is no record to compare with.
- The prototype also records a third observable state, mismatch: the PID still opens, but the identity source differs from the record, so the number now belongs to another process. The contract defines only the labels proven and unknown; mismatch is a state the prototype observed, and which label it maps to is left to a human decision (see "Unresolved questions").

**Sub-clause two, process tree stop confirmation.** Have the worker and every one of its descendants exited? The judgment rule:

- proven: the enumeration is complete and every process in it is confirmed to have exited.
- unknown: a breakaway occurred, the root exited before the enumeration, job creation or association failed, termination failed, or processes are still alive when the grace period ends. The prototype keeps a separate reason for each and does not merge them.

The two sub-clauses are independent. Sub-clause one answers "which process does the record name"; sub-clause two answers "have these processes all exited". A Job Object answers only the second question (see below).

# Candidate mechanisms

Identity sources for sub-clause one, each measured on its own:

| Identity source | Recorded at launch | Read after the restart | Notes |
| --- | --- | --- | --- |
| Process creation time | Creation time from `GetProcessTimes` | `OpenProcess(pid)`, read again, compare | Needs no handle held by the supervisor; relies on the PID not having been reused between the two reads. After a reuse the read returns the other process's creation time and the comparison is a mismatch |
| A named object the worker created | Object name | `OpenEventW` | Proves only that some process still holds the object; it cannot bind the PID to a process. The object disappears when the worker exits unless another process duplicated the handle |
| A process handle held by the supervisor | The handle itself | None (no handle exists after a restart) | While the supervisor lives, the handle always names the same process object and is the only source that does not depend on the PID. After a restart there is no handle and the result is unknown(no-record) |

Stop mechanisms for sub-clause two, each measured on its own:

| Mechanism | Action | Enumeration source | Known boundary |
| --- | --- | --- | --- |
| Job Object with `KILL_ON_JOB_CLOSE` | `TerminateJobObject`, or closing the last handle | `QueryInformationJobObject(JobObjectBasicProcessIdList)` | A child that successfully uses `CREATE_BREAKAWAY_FROM_JOB` escapes the job. `KILL_ON_JOB_CLOSE` triggers only when the last job handle closes. Another holder can keep the job alive after its creator crashes (A-09) |
| Enumerate by parent relationship, terminate one by one | Walk one process snapshot, prune branches predating the root, then terminate recorded processes through identity-checked handles | Process-table snapshot | Later spawns are absent. Unreadable creation times can leave unrelated processes in the walk |
| The existing `taskkill /T /F` | Starts `taskkill.exe /PID <pid> /T /F` | Walked by `taskkill` itself | When the root has already exited, `taskkill` cannot find the PID and does not touch orphaned descendants |

The prototype also has a `request-only` control that issues no termination at all. It exists to trigger grace expiry and cancellation deterministically. It is not a candidate mechanism.

# What a Job Object solves and what it does not

A Job Object supports sub-clause two. Its member list still identifies the remaining members after the worker exits, independently of parent PIDs. With `KILL_ON_JOB_CLOSE` set, Windows terminates all members when the [last job handle closes](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects#managing-job-objects).

A-09 tests both cases. When the supervisor crashed with the only handle, the tree stopped and the restarted supervisor could not reopen the job. When a second process kept a handle open, the named job survived. The restarted supervisor checked the worker’s creation time to establish identity (sub-clause one), then reopened and terminated the job. The prototype leaves the choice of a second holder open.

Typical drift example: from "a Job Object proves the whole tree stopped" to "it also solves identity after a restart". The prototype keeps the two on separate RESULT lines.

# Mapping to Phase 23 crash reconciliation

[RFC 0006 §2.4](0006-phase23-declarative-agent-orchestration.en.md) states that when a worker has crashed and its process is still alive or its stop cannot be confirmed, the locks, tickets, worktree and dispatch records are kept, the operation stays `Unknown`, and nothing is redispatched; the completion condition for cancelling a parent Task is that the old worker's process tree is confirmed stopped.

The two sub-clauses map onto that rule directly. The default is to add no state:

| Sub-clause one | Sub-clause two | Existing handling |
| --- | --- | --- |
| proven | proven | The old Attempt is terminal and the tree is confirmed stopped; the existing redispatch path after human confirmation may be used |
| proven | unknown | The process is still the original one but the tree is not confirmed stopped: keep locks, tickets, worktree and dispatch records; the operation stays `Unknown` |
| unknown | proven | The record no longer names a process (it exited, its PID was reused, or there is no comparable record). If sub-clause two proved that every process in the tree exited, that stop fact holds; the identity itself stays unknown and is not upgraded to proven |
| unknown | unknown | Keep everything; the operation stays `Unknown` |

The prototype has no authority to release locks, tickets, worktrees or dispatch records, and it changes no state machine. The table maps two results onto existing rules and adds no state, event or configuration.

# The prototype

The prototype lives in `prototypes/windows-process-identity/`. It is written in Rust, has no dependencies, and carries its own `Cargo.toml` with an empty `[workspace]` table. It is not placed in a product crate or under the root `tests/` directory: test targets under `tests/` belong to the root product package octog, while the prototype has to call Win32 APIs that the product does not expose (`CreateJobObjectW`, `AssignProcessToJobObject`, `QueryInformationJobObject`, `CreateToolhelp32Snapshot`, `GetProcessTimes`), which is only possible through hand-written `unsafe extern "system"` declarations. The product crates declare `#![forbid(unsafe_code)]`, and invariant 8 says "this repository forbids unsafe". Keeping the prototype outside the product and the workspace leaves the mainline, the dependency allowlist, the phase value and the root `Cargo.lock` untouched. The prototype does not add `windows-sys` or any other crate. Invariant 8 reads "this repository forbids unsafe", which conflicts with the contract's reading that covers product crates; the owner's follow-up decision on octog/octog#67 (comment 8248475018) authorizes minimal, hand-written Win32 `unsafe` declarations inside this dev-only directory, while product crates, `#![forbid(unsafe_code)]`, invariant 8 and the dependency allowlist stay unchanged.

The prototype runs `worker`, `child`, `grandchild`, deep-tree `node`, `job-holder`, `crash-subject` and `resume` as subcommands of the same binary. Roles receive a cleared environment and communicate through files in a scenario directory. The harness records process identities for the worker tree and deep-tree nodes. The crash helpers exit on their own. A-07 stops its decoy through the existing `Child` handle. The cleanup paths are described under Observations.

Every scenario prints three kinds of lines: `RESULT` (matrix row, scenario, clause, outcome, reason), `NOTE` (a measured value) and `ASSERT` (PASS or FAIL, one per assertion). Before the first scenario, `ENV` lines record what produced the evidence: the runner variables (`RUNNER_OS`, `RUNNER_NAME`, `OS`), `CI` (`true` only when `GITHUB_ACTIONS` is `true`), the operating system product name, version and build number (`OS_PRODUCT`, `OS_VERSION`, `OS_BUILD`), the `POWERSHELL_VERSION` and the `BINARY_SHA256` of the prototype binary that ran, computed with `Get-FileHash` over the running executable. These facts come from one Windows PowerShell call; a fact that cannot be read is written as `unavailable` and never omitted. Results use only PASS / FAIL / BLOCKED / NOT_RUN.

The red baseline (A-07) is `red --mutant`: it copies the prototype into a disposable directory, changes one statement, builds the copy and runs one scenario, requiring the named assertion to fail; it then runs the unmodified binary on the same scenario and requires a pass; finally it deletes the copy. The assertions are unchanged and the failure comes from behaviour, not from compilation or import errors. The two mutants are `pid-only-identity` (the identity comparison is always equal) and `assume-stopped` (the stop is declared without observing liveness).

**How `a07-pid-reuse` constructs PID reuse.** The scenario does not wait for Windows to hand a freed PID number to a new process: that cannot be requested from user mode and the wait has no upper bound. It builds the state that follows such a reuse in four steps. (1) The supervisor starts the worker tree and records the worker's PID and creation time. (2) The worker is told to exit, and the supervisor waits until the worker's handle is signaled; the supervisor keeps that handle open, so the worker's process object and its PID number still exist. (3) The supervisor starts a decoy, a `grandchild` role with a lifetime of twenty seconds, and reads the decoy's PID from the scenario directory. (4) It makes a copy of the record in which the PID is the decoy's, while the creation time and the event name are still the worker's. The identity sources then judge that record: the creation-time comparison opens a handle on the record's PID, which is the decoy, reads a creation time that differs from the recorded one and returns `mismatch`; the PID-only judgment finds a live process under that number and returns `proven`; the worker's named event no longer exists. The `resume` role then reads the rewritten record from disk in a new process and reports `mismatch` again.

The scenario simulates PID reuse by editing the record. Windows did not reassign the original worker's PID to the decoy. The decoy runs outside the worker tree. It shows that each identity source gives the expected answer for the state "the PID in the record now names a different process that was created later", and that the red baseline fails when the creation-time comparison is removed. It does not show how often Windows reuses a PID number, how long a freed number stays unused, or how a mechanism behaves when the reused number was given to a process with an earlier creation time than the recorded one. No step of the scenario depends on which number the decoy receives; the assertion `identity.decoy-is-not-the-recorded-process` checks only that the decoy's PID is set and differs from the worker's.

The prototype cannot prove: that any candidate mechanism is fit for production; that invariant 8, the dependency allowlist or the phase value should change; behaviour on a Windows version it has not run on.

# Scenarios and the acceptance matrix

Use `cargo run --locked --quiet -- run` for all scenarios or `run --scenario <name>` to select scenarios.

To check the four A-04 failure reasons in a fresh process, run
`cargo run --locked --quiet -- run --scenario a04-reasons-distinct --evidence evidence-a04.txt`.
The selector includes `a04-breakaway-allowed`, `a04-job-create-failed`,
`a04-job-assign-failed` and `a04-kill-failed` before the aggregate check.
The scenario table runs each probe once, even if explicitly requested as well.
The full suite already runs those probes in order. Its assertion count is unchanged.

| Matrix row | Scenario | Clause | Observable assertions |
| --- | --- | --- | --- |
| A-01 | `a01-tree-stop`: the worker creates a child, the child a grandchild; the tree is stopped with the job, the enumeration and `taskkill` in turn | one, two | `identity.handle-proven`, `identity.creation-time-proven`, `identity.named-object-held`; `stop.proven`, `stop.confirmed-three`, `stop.no-survivor` |
| A-02 | `a02-child-exits-first` (three mechanisms); `a02-exited-handle-open` (job, enumeration); `a02-grace-boundary-exited`, `a02-grace-boundary-alive`, `a02-grace-before-boundary-real`, `a02-grace-past-boundary-real` | one, two | `child.exited-before-stop`, `worker.exited-with-handle-open`, `identity.handle-proven`, `stop.not-proven`; boundary: `stop.defined-at-boundary`, `stop.grace-expired-at-boundary`, `stop.proven-before-boundary`, `stop.grace-expired-past-boundary`; `stop.claim-matches-survivors` in every scenario |
| A-03 | `a03-no-child`, `a03-no-handle`, `a03-grace-unset`, `a03-grace-zero` | one, two | `tree.has-no-child`, `handle.closed`, `identity.handle-has-no-record`, `identity.creation-time-proven-without-handle`, `stop.defined`, `stop.reclaim-leaves-nothing` |
| A-04 | `a04-breakaway-denied`, `a04-breakaway-allowed`, `a04-job-create-failed`, `a04-job-assign-failed`, `a04-kill-failed`, `a04-reasons-distinct` | two | `breakaway.denied-by-job`, `breakaway.escaped-job`, `stop.unknown-when-descendant-escaped`, `job.failed`, `stop.failure-reports-tree-as-running`, `stop.terminate-failed`, `errors.four-distinct`; `stop.reclaim-leaves-nothing` in every scenario |
| A-05 | Repository-side checks | — | `git status --porcelain=v2` and the architecture gate |
| A-07 | `a07-pid-reuse`, plus `red --mutant pid-only-identity` and `red --mutant assume-stopped` | one, two | `identity.creation-time-not-proven-on-pid-reuse`, `identity.resumed-not-proven-on-pid-reuse`; red: `red.injected-run-fails-on-assertion`, `red.restored-run-passes`, `red.copy-deleted` |
| A-09 | `a09-restart-identity`, `a09-crash-no-holder`, `a09-crash-with-holder`, `a09-handle-close`, `a09-cancel-during-stop`, `a09-grace-expiry` | one, two | `identity.resumed-creation-time-proven`, `identity.resumed-handle-has-no-record`, `subject.crashed`, `stop.kill-on-job-close-fires-on-crash`, `stop.resumed-cannot-open-job`, `worker.alive-while-holder-keeps-job-open`, `stop.resumed-controls-original-job`, `stop.kill-on-job-close-fires-on-close`, `stop.cancelled-without-claim`, `stop.grace-expired` |
| A-10 | `a10-deep-tree`: depth 3 with 3 branches per level, 40 processes, three mechanisms | two | `tree.has-40-processes`, `stop.proven`, `stop.within-upper-bound` (30 seconds) |

The grace boundary convention: within one observation, liveness is evaluated before the deadline. When the deadline falls exactly on that observation, a tree that has fully exited is proven and a tree with a live process is unknown(grace-expired). `a02-grace-boundary-exited` uses a clock fixed on the boundary; its outcome depends on whether the process has already exited when `TerminateJobObject` returns, and the prototype records which one it observed.

# Measured results

## After the creation-time filter

### Standalone A-04 and portable tests

The [Windows job on `3b2fe61`](https://github.com/octog/octog/actions/runs/53284873634/job/165015835621)
passed all three unit tests and 126/126 full-suite assertions. In a fresh process
`a04-reasons-distinct` passed 19/19, including `errors.four-recorded` and
`errors.four-distinct`. Those 19 checks are separate from the full suite. Both red
controls passed 3/3. See the [PR verification record](https://github.com/octog/octog/pull/143#how-was-this-change-tested)
for the final head, the individual Windows jobs and the A-01 to A-12 matrix.

### Earlier Windows measurements on `bea61c7`

Before the standalone check and CI unit test step, five full runs on `bea61c7`
([1](https://github.com/octog/octog/actions/runs/53242606836/job/164881160269),
[2](https://github.com/octog/octog/actions/runs/53242606836/job/164887519244),
[3](https://github.com/octog/octog/actions/runs/53242606836/job/164888794555),
[4](https://github.com/octog/octog/actions/runs/53242606836/job/164890207882),
[5](https://github.com/octog/octog/actions/runs/53242606836/job/164891701178))
each passed 126/126 and both controls (3/3 each). The second run’s A-10 `taskkill`
walk retained 40 of 41 PIDs. The prototype excluded PID 6040 (`vctip.exe`), which
predated the root. This observation cannot establish what the external command did
to that PID. These and the earlier results below are historical.

### A-02 diagnostic labels

The [Windows job on `9e9083a`](https://github.com/octog/octog/actions/runs/53241159585/job/164876527742)
passed 126/126 assertions and both red controls (3/3 each). The `a02-child-exits-first`
scenarios now use A-02 for `outside-job`, `not-owned` and `walked` notes. The job emitted
one `outside-job` and three `walked` notes for these scenarios, all labelled A-02.
No `not-owned` note occurred in these scenarios. A-10 retained all 40 PIDs in each walk.
Job, enumeration and `taskkill` took 25, 20 and 488 ms respectively.

### Before the label and wording corrections

The following runs are historical. On `e8ac2e8`, Windows attempts
[1](https://github.com/octog/octog/actions/runs/53141866356/job/164561274056),
[2](https://github.com/octog/octog/actions/runs/53141866356/job/164564863846) and
[3](https://github.com/octog/octog/actions/runs/53141866356/job/164565935128)
each passed 126/126 assertions and both red controls (3/3 each). Each run mislabelled
one `outside-job` and three `walked` notes for A-02 as A-01. All three A-10 mechanisms
touched and retained 40 PIDs in each run. None encountered a stale branch.

Two extra checks in the local plan were **BLOCKED** at `e8ac2e8`. A-02 had three
attempts on that head, short of five. A-04 recorded the prototype’s survivor list
and cleanup, without raw `Get-Process` or `tasklist` output. Neither extra check is
required by [octog/octog#67 v1](https://github.com/octog/octog/issues/67). The A-04
extra check remains **BLOCKED** because the workflow still omits the system listing.

The [Windows run on `f6c262e`](https://github.com/octog/octog/actions/runs/53140796069/job/164557873048)
on Windows Server 2025 (build 26100) passed 126/126 assertions. Both A-07 red controls
passed 3/3, including the checks for removal of the disposable copies. A-10 confirmed
40 processes in 15 ms with the Job, 17 ms with enumeration and 399 ms with `taskkill`.
All three walks touched 40 PIDs and retained 40. The run observed no stale branch.
A-04 still reported the escaping child as `unknown(breakaway)`.

Three portable tests (`cargo test --locked` in the prototype directory) passed on macOS.
They cover an older branch with a younger child, missing and equal timestamps, and
`OpenProcess` errors. The deterministic test `reused_parent_pid_keeps_the_old_branch_only_in_diagnostics`
exercises the exclusion. Through `bea61c7`, Windows CI linted the test targets without running
them. The job now runs `cargo test --locked` in the prototype directory. The filter affects
only the prototype’s stop confirmation. It cannot limit the independent `taskkill /T /F`
command or establish production safety.

## Windows runs before the creation-time filter

The documentation commit [`9bbf495`](https://github.com/octog/octog/actions/runs/52947881675/job/163929913213)
passed 126/126 and both red controls (3/3 each). Commit `124854d` added the raw `walked`
diagnostics. Its Windows attempts [1](https://github.com/octog/octog/actions/runs/52949905411/job/163936707336),
[2](https://github.com/octog/octog/actions/runs/52949905411/job/163941964970) and
[4](https://github.com/octog/octog/actions/runs/52949905411/job/163978755748) passed 126/126
and both controls. [Attempt 3](https://github.com/octog/octog/actions/runs/52949905411/job/163943974489)
passed 124/126. A-10 enumeration waited 30,000 ms for four unrecorded PIDs (5956, 6688,
7268, 7380). Both stop assertions failed and the red step did not run. That log did not
record their creation times, so it cannot establish that all four predated the root.

### Earlier measurements on `af12df3` and `64eb37a`

Environment: GitHub-hosted Windows runner (`windows-latest`), toolchain 1.95.0, the PR's `windows-process-identity` job. The results come from five runs of the frozen prototype code: head `af12df3`, and the documentation-only commit `64eb37a` on top of it, which changes no prototype code. Three of the five runs passed every assertion and two did not. All five are listed here and none is left out.

| Run | Head | Job log | Assertions | Red baselines | `a10-deep-tree`, three mechanisms |
| --- | --- | --- | --- | --- | --- |
| 1 | `af12df3` | [first run](https://github.com/octog/octog/actions/runs/52943127335/job/163914028110) | 126 of 126 | both passed, 3 of 3 each | job, enumeration and `taskkill` proven |
| 2 | `af12df3`, re-run of the same job | [second run](https://github.com/octog/octog/actions/runs/52943127335/job/163917926412) | 126 of 126 | both passed, 3 of 3 each | job, enumeration and `taskkill` proven |
| 3 | `af12df3`, re-run of the same job | [third run](https://github.com/octog/octog/actions/runs/52943127335/job/163919489281) | 126 of 126 | both passed, 3 of 3 each | job, enumeration and `taskkill` proven |
| 4 | `64eb37a` | [fourth run on the frozen code](https://github.com/octog/octog/actions/runs/52945826186/job/163923043478) | 124 of 126 | not executed (`run` step exited non-zero) | job and enumeration proven; `taskkill` unknown(grace-expired) after 30 s |
| 5 | `64eb37a`, re-run of the same job | [fifth run on the frozen code](https://github.com/octog/octog/actions/runs/52945826186/job/163927336056) | 124 of 126 | not executed (`run` step exited non-zero) | enumeration and `taskkill` proven; job unknown(breakaway) after 30 s |

Runs 1 to 3 agree on the outcome of all 66 `RESULT` lines; their evidence files differ only in the PIDs inside the reason fields, the timings and the temporary directory names. Runs 4 and 5 differ from them in one scenario each, and in a different mechanism. In run 4, `a10-deep-tree-taskkill` is unknown(grace-expired(alive=[6644])) after 30 s: the parent-chain walk touched 41 pids instead of 40, and the process that stayed alive is not one of the 40 recorded processes; the `taskkill` path records no image name or creation time for it. In run 5, `a10-deep-tree-job` is unknown(breakaway(pid=6260)) after 30 s: the walk touched 41 pids, and the `outside-job` line names `vctip.exe`, a process of the runner image that was created before the root of the tree. Both are the boundary described under "Observations", a parent-chain walk from a root whose PID number was used before; it is reached by chance, and run 4 is the first time it was reached through the `taskkill` path. The A-10 row is therefore not stable: it passed in 3 of 5 runs, and which scenario fails depends on which PID numbers the runner used before. Every row other than A-10 has the same outcome in all five runs. One reason label also varies between runs without changing the outcome: `a02-exited-handle-open-enumerate` is `unknown(terminate-failed)` in runs 1, 3, 4 and 5 and `unknown(root-exited-before-enumeration)` in run 2.

Each evidence file starts with `ENV` lines that bind it to its run. The five runs record the same `CI=true`, `OS_PRODUCT=Microsoft Windows Server 2025 Datacenter`, `OS_VERSION=10.0.26100`, `OS_BUILD=26100` and `POWERSHELL_VERSION=5.1.26100.34029`. `BINARY_SHA256` is `12dec6e5dac1a49448e1694c93d70834412320c685bdf8d0baf921332109d9f4` in run 1, `5251883be2474750cef4fd8630e8551fc53d3379230c14282657d11a620bbdf8` in run 2, `3baead94c3776522d8528ee661dc816e71c6b27031e25c73b1f53b58d4fbfc61` in run 3, `2a1660e25a4799337c083972f7a52e2675a9f240b2e211c7efff072d6d8cd9a4` in run 4 and `cc4044b8ee989cbd49b285b43c0bf67768987bf68d94aca8b54813d8c926d2ff` in run 5. Each run builds its own binary on a fresh runner, so the hash identifies the binary of that run and is not expected to repeat. The timings in the table below are those of run 1; runs 2 and 3 give the same outcomes, and their timings differ by less than 100 ms, with one exception that follows from the varying label: `a02-exited-handle-open-enumerate` takes about 3 s when the result is unknown(terminate-failed) and 13 ms when it is unknown(root-exited-before-enumeration).

Earlier runs are history, not results of the frozen code. The fourth run (head `14fa269`, [job log](https://github.com/octog/octog/actions/runs/52934636357/job/163885624505), 124 of 126, both failures in `a10-deep-tree-job`) and the fifth run (head `ebece1c`, [job log](https://github.com/octog/octog/actions/runs/52936093395/job/163890512829), 126 of 126) were measured before the safety fix `7014d76`, which changed `run.rs` and `stop.rs` so that the prototype terminates only processes it started and recorded (see "Observations"). The fourth run records the first observed parent walk reaching processes outside the tree. The run on `7014d76` ([job log](https://github.com/octog/octog/actions/runs/52939656809/job/163902391733), 126 of 126, both red baselines passed) was the first on the fixed code; `af12df3` adds only the `ENV` lines to that code and leaves every judgment rule and assertion unchanged. Because the first three runs on that code passed and the next two did not, the five are reported together above and the three passing runs are not presented as the result on their own. The first three runs are not used as results: the driver ended early in the first, and the second and third were affected by prototype harness defects and were measured again after the harness was fixed.

| Matrix row | Status | Cases, commands and assertions | Evidence location |
| --- | --- | --- | --- |
| A-01 | PASS | `run --scenario a01-tree-stop`: with the job, the enumeration and `taskkill`, `identity.handle-proven`, `identity.creation-time-proven`, `identity.named-object-held`, `stop.proven`, `stop.confirmed-three` and `stop.no-survivor` all pass, in all three runs. Stop time 15 ms, 13 ms and 264 ms in the first run | First run, job log `RESULT row=A-01`, `ASSERT PASS scenario=a01-*` |
| A-02 | PASS | `a02-child-exits-first`: proven with the job (14 ms, the job list contains the orphaned grandchild); unknown(enumeration-incomplete) with the enumeration and with `taskkill`, after which the emergency reclaim ends the orphan. `a02-exited-handle-open`: the handle and the creation time read by PID both prove the original process, state exited(0); the stop is unknown(root-exited-before-enumeration) or unknown(terminate-failed). Grace boundary: `a02-grace-boundary-exited` is observed as unknown(grace-expired), `a02-grace-boundary-alive` as unknown(grace-expired), `a02-grace-before-boundary-real` as proven (301 ms) and `a02-grace-past-boundary-real` as unknown(grace-expired) (503 ms). The contract asks for a defined result in each case: all four boundary scenarios give one, in all three runs | First run, job log `RESULT row=A-02`, `ASSERT PASS scenario=a02-*` |
| A-03 | PASS | `a03-no-child`: proven. `a03-no-handle`: the handle source is unknown(no-record), the creation time by PID is proven, the stop is proven. `a03-grace-unset`: proven. `a03-grace-zero`: unknown(grace-expired). No panic in any case; nothing left after the emergency reclaim | First run, job log `RESULT row=A-03`, `ASSERT PASS scenario=a03-*` |
| A-04 | PASS | A breakaway attempt is denied by a job without `BREAKAWAY_OK` (child creation fails with error 5); with the flag the child escapes and the result is unknown(breakaway). Job creation failure is job-creation-failed(3), association failure is job-assign-failed(6), termination failure is terminate-failed(error 5): four distinct reasons. After each failure the tree is reported as still running and the emergency reclaim leaves nothing | `RESULT row=A-04`, `ASSERT PASS scenario=a04-reasons-distinct errors.four-distinct` |
| A-05 | PASS | After the delivery commits `git status --porcelain=v2` shows only a pre-existing untracked file; the CI `architecture` job passes; no change under `src/**`, `crates/**`, `tools/archcheck/**`, the root manifest and lockfile, or the spec | CI `architecture` job; repository-side evidence in the PR body |
| A-06 | N/A | No configuration is added | — |
| A-07 | PASS | The scenario `a07-pid-reuse`: the creation-time comparison is a mismatch, the PID-only judgment is proven, and the resumed supervisor reads a mismatch, in all three runs. The red baselines executed in all three runs: with `red --mutant pid-only-identity` the copy fails `identity.creation-time-not-proven-on-pid-reuse` and `identity.resumed-not-proven-on-pid-reuse`, the unmodified binary passes and the copy is deleted; with `red --mutant assume-stopped` the copy fails `stop.unknown-when-descendant-escaped` (and, as a consequence, `stop.claim-matches-survivors`), the unmodified binary passes and the copy is deleted | First run, job log `RESULT row=A-07`; step `Run the red baselines of the prototype` in each run |
| A-08 | PASS | No change to product manifests, the root `Cargo.lock`, the toolchain or the workspace; `cargo metadata` lists only `octog`, `octog-supervisor`, `octog-archcheck` and `octog-eval` | Repository-side evidence in the PR body |
| A-09 | PASS | After a restart: creation time proven, named object held, handle source unknown(no-record); after the worker exits, state exited(0). Supervisor crash without a second holder: `KILL_ON_JOB_CLOSE` fires, the whole tree ends, and the restarted supervisor cannot reopen the job (err(2)). With a second holder (10 s wait for the job, which it opened): the tree is still alive 500 ms after the crash, the restarted supervisor recognises the original worker by creation time, opens the job by name and terminates its 3 processes, leaving nothing. Handle close: `KILL_ON_JOB_CLOSE` fires. Cancellation during stop: unknown(cancelled) in 2 ms with no stop claim. Grace expiry: unknown(grace-expired) at 1000 ms | `RESULT row=A-09`, `NOTE row=A-09 ... holder-wait-ms`, `ASSERT PASS scenario=a09-*` |
| A-10 | PASS (runs 1 to 3); FAIL (runs 4 and 5, one scenario each); FAIL (historical fourth run, before the safety fix) | Depth 3 with 3 branches per level, 40 processes. Runs 1 to 3: job proven in 18 ms, 16 ms and 16 ms; enumeration proven in 15 ms, 14 ms and 17 ms; `taskkill` proven in 295 ms, 340 ms and 392 ms; each mechanism touches 40 pids; all assertions pass. Run 4: job proven in 21 ms and enumeration in 16 ms with 40 pids; `taskkill` unknown(grace-expired(alive=[6644])) after 30 s with 41 pids touched. Run 5: enumeration proven in 18 ms and `taskkill` in 480 ms with 40 pids; job unknown(breakaway(pid=6260)) after 30 s with 41 pids touched, the process outside the job being `vctip.exe`, created before the root. In runs 4 and 5 `stop.proven` and `stop.within-upper-bound` fail for the scenario named; see "Observations" | Job logs of the five runs, `RESULT row=A-10`, `NOTE row=A-10 scenario=a10-deep-tree-* stop-ms=...` and `... outside-job=...` |
| A-11 | N/A | There is no write path | — |
| A-12 | N/A | No authorization surface is touched | — |
| Non-Windows platforms | N/A | The prototype calls Win32 APIs only; on macOS and Linux the binary prints `NOT_RUN` and exits | — |

## Observations

**A parent-chain walk mistakes processes outside the tree for descendants.** In `a10-deep-tree-job` the closure over parent PIDs for a 40-process tree returned 169 processes. The diagnostic record (image name, creation time and state of every process outside the job list, plus the root's creation time) shows that all 129 [A-10 processes recorded outside the job](https://github.com/octog/octog/actions/runs/52934636357/job/163885624505) are not prototype processes; their image names include `svchost.exe`, `csrss.exe`, `cargo.exe`, `pwsh.exe`, `Runner.Worker.exe` and the driver itself, and all were created before the root of this tree. The root's PID happened to equal the PID of a process that had exited long before, and a child that process left behind still records that number as its parent PID. From that one process the closure pulled in its real descendants as well. The job list itself is not affected: in the [second historical run](https://github.com/octog/octog/actions/runs/52931172364/job/163874100932) the same measurement confirmed 40 processes in 17 ms. That version recorded unknown(breakaway), because from the job's point of view a process whose parent chain reaches the root but which is not in the job cannot be told apart from a real breakaway.

In the historical fifth run the same measurement touched 40 pids and confirmed the stop within 30 ms, and in runs 1 to 3 on the frozen code within 18 ms, 16 ms and 16 ms, so the boundary is hit only when the root of the tree happens to reuse a PID that was used before, not on every run.

**The same boundary appeared in two of the five runs on the frozen code, once through `taskkill`.** Run 5 repeats the historical fourth run on the fixed code: the job mechanism's walk touched 41 pids and the process outside the job is `vctip.exe`, created before the root; the result is unknown(breakaway) under the existing rules. Run 4 is new: the `taskkill` mechanism's walk touched 41 pids, and after `taskkill /T /F` one process that is not among the 40 recorded processes was still alive when the grace period ended, so the prototype's confirmation returned unknown(grace-expired). The evidence does not say which process that was: the `taskkill` path records no image name or creation time for the processes its walk touches, and what `taskkill /T /F` itself ended in that run is not recorded. The earlier statement that this RFC did not measure `taskkill` in that situation therefore holds only for the command's own behaviour; the behaviour of the prototype's confirmation after `taskkill` is now measured and is `unknown`. Run 4 has no direct evidence because the `taskkill` path of that binary records nothing about the processes its walk touches. The prototype therefore now writes one `walked` NOTE line per PID the walk touches, before `taskkill` is started: the image name, the creation time, whether the process was created before the root of the tree (`created-before-root`) and whether the prototype started and recorded it (`recorded`). This is diagnostic output only; it changes no judgment rule and no assertion.

A parent PID alone cannot establish membership in the current tree. These observations describe the prototype’s confirmation after `taskkill /T`. They do not establish which processes the command itself terminated.

**Which processes count towards stop confirmation.** Since `f6c262e`, the prototype reads creation times with `GetProcessTimes` during the parent walk. A process created strictly before the recorded root cannot belong to this incarnation of the tree. Its whole branch stays in the raw walk for diagnostics, including children born after the root. Equal or unreadable times alone exclude nothing. The filtered walk feeds all three mechanisms. The root, expected PIDs and Job members still enter confirmation independently, so a real breakaway or missing descendant can still block proof.

A-10 reports the raw count in `handles-or-pids-touched` and the filtered count in `enumerated`. The `outside-job`, `not-owned` and `walked` lines retain evidence of excluded branches. The filter cannot constrain the separate walk performed by `taskkill /T /F`. A-10 still requires a proven stop in under 30 seconds for each mechanism.

**When a process cannot be opened.** For a nonzero worker PID with fixed access flags, the prototype treats `OpenProcess` error 87 (`ERROR_INVALID_PARAMETER`) as `Gone`. PID zero is special. It and all other open failures, including error 5 (`ERROR_ACCESS_DENIED`), give `Unopenable` and count as potentially alive. An unreadable creation time cannot prove that a PID has changed hands. These rules apply to stop confirmation. The identity check still returns `unknown` when it cannot open the process.

The Win32 references for [OpenProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess) and [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes) were checked on 2027-01-01. The missing-PID interpretation of error 87 is specific to this probe. The A-09 crash case without a second holder observed `gone(87)` after the tree stopped.

**`TerminateJobObject` returns before the processes have necessarily exited.** In `a02-grace-boundary-exited` the worker was still alive at the first observation on the boundary, and the result is unknown(grace-expired). The contract asks for a defined result in that scenario, and the observed result is defined; whether a separate confirmation observation is needed is left for a later decision.

**Which processes can be terminated.** Before `7014d76`, the historical fourth run on a disposable hosted runner attempted to terminate processes outside the tree because enumeration and emergency reclaim trusted the parent walk. The fix kept the judgment rules and assertions intact.

Enumeration and emergency reclaim can terminate a recorded worker, child, grandchild
or deep-tree node. Each path checks the creation time against the harness record and
uses the same open handle for termination. A missing record, a failed check or a
different creation time prevents that termination. A parent PID alone is insufficient.

The harness does not track the PIDs of `crash-subject` or `job-holder`. They exit on
`crash.now` and `holder.stop` respectively, or when their own waits expire. The holder
currently waits up to 60,000 seconds for `holder.stop` because `job_holder` passes
`DEFAULT_LIFETIME_MS` to `Duration::from_secs`.

A-07 calls `track` for the decoy but leaves it out of the worker tree’s reclaim set.
It calls `kill` and `wait` on the existing `Child` handle. As a fallback, `Harness::drop`
checks the creation time of any surviving recorded process, including a tracked decoy,
before attempting termination.

Job termination acts on job members. The external `taskkill /T /F` command walks the
parent chain independently. The prototype cannot restrict that command to recorded
processes. Run it only on a disposable machine.

# The Windows job

The `windows-process-identity` job in `.github/workflows/ci.yml` runs on `windows-latest` for pull requests. It checks out the repository, fails if the prototype is missing, and installs Rust 1.95.0 with rustfmt and Clippy. The prototype has no dependencies, so this job skips Cargo caching. Other jobs are unchanged.

In `prototypes/windows-process-identity/` the job runs `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked`. The root workspace excludes this crate. The job then runs the full suite, the standalone A-04 check and both red controls. It prints and uploads the four evidence files as `windows-process-identity-evidence`. The unit test results appear in the job log.

`.github/workflows/AGENTS.md` says that CI automates only commands recorded in AGENTS.md, and the v1 contract forbade changing AGENTS.md. In the same follow-up decision the owner authorized one registration in the "Acceptance commands" section of the root `AGENTS.md` that names the prototype's commands and the `windows-process-identity` job, the same way #66 registered `real-binary-e2e`. Apart from that registration AGENTS.md is unchanged, and `.github/workflows/AGENTS.md` needs no synchronized edit.

The environment is a GitHub-hosted Windows runner (Windows Server), not Windows 11. The contract's Environment field names Windows 11 and PowerShell; no row of evidence in this draft depends on Windows 11, and the prototype does not call Win32 through PowerShell scripts. PowerShell is used for one thing only: reading the operating system version, its own version and the hash of the prototype binary for the `ENV` lines. If a scenario later needs Windows 11, that row must say so.

# Drawbacks

- The prototype contains `unsafe`, which conflicts with the wording "this repository forbids unsafe". The owner authorized it outside the product crates, but the text of invariant 8 is unchanged, so a reader needs the registration in AGENTS.md to see this one exception.
- One Windows CI job is added; every PR builds and runs the prototype and uses runner time.
- The results hold only on the Windows version that ran them. The hosted runner's version follows GitHub's updates, so runs at different times may land on different Windows Server versions.
- The red baseline shows that the prototype's own assertions can be broken, not anything about product code.

# Rationale and alternatives

- **Placing the prototype under the root `tests/` directory**: those targets belong to the root product package octog, which would bring `unsafe` and Win32 declarations into the product package and require a change to the root manifest. Not adopted.
- **Adding a crate such as `windows-sys`**: it would save the hand-written declarations, but any new dependency requires a synchronized change to the phase value, the allowlist and the spec, which the contract excludes. The prototype has no dependencies.
- **Job Object as an identity source.** Reopening a named job after a restart depends on another holder. The job handle alone cannot establish that a stored PID still names the original worker. The prototype uses the job for sub-clause two.
- **Source injection rather than a runtime switch**: `red` changes one statement instead of flipping a runtime flag, so the copy differs from the real code in exactly one place and the assertions face the changed behaviour itself.
- **The cost of not doing this**: stop confirmation on Windows keeps a single path, `taskkill`; orphaned descendants stay unreachable when the root dies first, and identity keeps no comparable record.

# Prior art

- Spec §5.2 already records the trade-off between Job Objects and `taskkill`, and states that `taskkill` cannot cover the case where the root exits first.
- The Unix prototype in RFC 0127 confirms stops through a process group and treats "a successfully sent signal does not prove a stop" as an acceptance premise; this draft keeps that principle and only changes the object of confirmation to Windows processes and jobs.
- The crash recovery semantics in RFC 0006 §2.4 are the basis for mapping the two sub-clauses.

# Unresolved questions

- Whether `unsafe` in the prototype is allowed, and how to handle the conflict between the CI rule and "do not change AGENTS.md": both were answered by the owner's follow-up decision on octog/octog#67 (comment 8248475018); see "The prototype" and "The Windows job".
- **How mismatch maps.** It is definite evidence that the record is stale, not that nothing can be decided. Whether to fold it into unknown or to keep it separate needs to be decided together with the Phase 23 reconciliation semantics.
- **Whether to open a follow-up change that revises invariant 8 and the dependency allowlist.** This draft does not answer it.
- **A job can be reopened after a supervisor restart when a second holder exists.** Whether that is an acceptable deployment shape is not answered here.

# Future possibilities

- Now that the `unsafe` prototype outside the product crates is authorized to live in the repository, stop confirmation on Windows can get its own RFC based on the measured results of this draft; whether to pursue it is the maintainer's call.
- If a Job Object enters production, the job's naming, ownership and handling after a restart must be defined together with its link to Phase 23 crash reconciliation.
- If an identity source from sub-clause one is used in production, the record format needs to carry the creation time and the comparison must be enforced after every supervisor restart.
