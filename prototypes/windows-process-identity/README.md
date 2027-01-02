# Windows process identity prototype (octog/octog#67)

A proof of concept for two questions about a Windows worker whose supervisor restarts:

1. **Process identity.** Is the PID in a stored record still the process that was started?
2. **Process tree stop confirmation.** Have the worker and every one of its descendants exited?

The prototype records what candidate mechanisms do in the scenarios of the #67 acceptance
matrix. It does not decide what the product should do, and nothing here is production code.
The design text, the sub-clause definitions and the results table are in
`docs/rfcs/0143-windows-process-identity-and-stop-confirmation.en.md`.

## Why this directory

The prototype calls Win32 APIs (`CreateJobObjectW`, `AssignProcessToJobObject`,
`QueryInformationJobObject`, `CreateToolhelp32Snapshot`, `GetProcessTimes`) through
hand-written `unsafe extern "system"` declarations in `src/win.rs`. The product forbids
`unsafe` (AGENTS.md invariant 8) and `#![forbid(unsafe_code)]`. The owner authorized
these declarations for this dev-only directory (octog/octog#67, comment 8248475018).
Keeping the prototype out of the product crates, the root workspace and the architecture
gate scope means the mainline, the dependency allowlist, the phase value and `Cargo.lock`
stay unchanged. The commands below are registered in AGENTS.md "Acceptance commands".

- `Cargo.toml` declares an empty `[workspace]` table, so cargo treats this directory as its
  own root and the root manifest does not list it.
- There are no dependencies. The prototype does not add `windows-sys` or any other crate.
- `target/` and the `evidence-*.txt` files written by `run` and `red` are ignored.

## Commands

Run from this directory on Windows. The repository's `rust-toolchain.toml` pins the
toolchain because rustup walks up from the working directory.

```
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo run --locked --quiet -- run [--scenario <name>]... [--evidence <file>]
cargo run --locked --quiet -- red --mutant pid-only-identity [--evidence <file>]
cargo run --locked --quiet -- red --mutant assume-stopped [--evidence <file>]
```

The unit tests also run on macOS and Linux. The Win32 commands print `NOT_RUN` there.

`run` executes every scenario, or the named ones, and prints one `RESULT`, `NOTE`, `ASSERT`
or `ENV` line per observation, followed by `SUMMARY passed=<n> failed=<n>`. The exit code
is `0` only when every assertion passed. `red` copies the prototype into a disposable
directory, changes one statement, builds the copy, and requires the named assertion to fail
in the copy and to pass in the unmodified binary. The copy is deleted afterwards.

To check the four A-04 failure reasons in a fresh process, run
`cargo run --locked --quiet -- run --scenario a04-reasons-distinct --evidence evidence-a04.txt`.
The selector includes `a04-breakaway-allowed`, `a04-job-create-failed`,
`a04-job-assign-failed` and `a04-kill-failed` before the aggregate check.
The scenario table runs each probe once, even if explicitly requested as well.
The full suite already runs those probes in order. Its assertion count is unchanged.

The `ENV` lines come first in every evidence file and say what produced it: `RUNNER_OS`,
`RUNNER_NAME` and `OS` when they are set; `CI`, which is `true` only when `GITHUB_ACTIONS`
is `true` (`CI_DETECTED_BY` names that variable); `OS_PRODUCT`, `OS_VERSION` and `OS_BUILD`;
`POWERSHELL_VERSION`; and `BINARY_SHA256`, the SHA-256 of the prototype binary that ran.
The binary is `std::env::current_exe()`, so `run` and the restored run of `red` hash the
unmodified binary and the mutant copy is not hashed. The last five values come from one
Windows PowerShell call, started by its absolute path under `SystemRoot` with a cleared
environment; PowerShell receives the binary path in `OCTOG_PROTOTYPE_EXE` and hashes it with
`Get-FileHash`. A value that cannot be read is written as `unavailable`, and collecting these
lines adds no assertion and changes no exit code.

## Roles

The binary runs every role itself through subcommands: `worker`, `child`, `grandchild`,
`node` (a node of a deep tree), `job-holder` (keeps a second handle on a named job),
`crash-subject` (a supervisor that exits without cleanup) and `resume` (a supervisor that
starts from a record file). Roles receive a cleared environment and communicate through
files in one scenario directory under the temp directory.

## Safety rule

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

The `taskkill` scenarios add a `walked` NOTE for each PID in the raw walk. The prototype
collects the observations before starting `taskkill`. Each line records the
image name, the creation time, whether the process was created before the root of the tree
(`created-before-root`), and whether the prototype started and recorded it (`recorded`). It
is diagnostic output only: it changes no decision and no assertion.

## Stop confirmation after PID reuse

The prototype reads creation times during the parent walk. If a process predates the
recorded root, its entire branch stays in diagnostics only, even if a child was born later.
Equal or unavailable times alone exclude nothing. The root, expected PIDs and Job members
are checked independently. A-10 still requires each mechanism to prove a stop in less than
30 seconds. Compare `handles-or-pids-touched` (raw walk) with `enumerated` (filtered walk)
and inspect `outside-job`, `not-owned` or `walked` for excluded branches. The filter applies
to the prototype's confirmation. It cannot restrict the separate `taskkill /T /F` command.

With fixed access flags, only `OpenProcess` error 87 on a nonzero worker PID maps to
`Gone`. All other open failures, including access denied (5), map to `Unopenable` and count
as potentially alive. PID zero is special. Failure to read a creation time cannot prove
PID reuse.

Run `cargo test --locked` here on any host to check the filter and open-error rules with
deterministic inputs. Real process lifecycle measurements require Windows.

## How `a07-pid-reuse` constructs PID reuse

The scenario does not wait for Windows to hand a freed PID number to a new process; that
cannot be requested from user mode and the wait has no upper bound. It builds the state that
follows such a reuse in four steps:

1. The supervisor starts the worker tree and records the worker's PID and creation time.
2. The worker is told to exit and the supervisor waits until the worker's handle is
   signaled. The supervisor keeps that handle open, so the worker's process object and its
   PID number still exist.
3. The supervisor starts a decoy, a `grandchild` role with a lifetime of twenty seconds, and
   reads the decoy's PID from the scenario directory.
4. It copies the record and replaces the PID with the decoy's; the creation time and the
   event name are still the worker's.

The identity sources then judge that record. The creation-time comparison opens a handle on
the record's PID (the decoy), reads a creation time that differs from the recorded one and
returns `mismatch`. The PID-only judgment finds a live process under that number and returns
`proven`. The worker's named event no longer exists. The `resume` role then reads the
rewritten record from disk in a new process and reports `mismatch` again.

The scenario simulates PID reuse by editing the record. Windows did not reassign the original
worker's PID to the decoy. The decoy runs outside the worker tree. It shows that each
identity source gives the expected answer for the state "the PID in the record now names a
different process that was created later", and that the red baseline fails when the
creation-time comparison is removed. It does not show how often Windows reuses a PID number,
how long a freed number stays unused, or how a mechanism behaves when the reused number was
given to a process with an earlier creation time than the recorded one. No step depends on
which number the decoy receives; `identity.decoy-is-not-the-recorded-process` checks only
that the decoy's PID is set and differs from the worker's.

## What this prototype cannot show

A green run shows the recorded behaviour on the machine that ran it. It does not show
that any mechanism is safe for production, and it does not justify a change to invariant 8,
the dependency allowlist or the phase value.

## Results after the creation-time filter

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

The measured results are recorded in the RFC. On the frozen prototype code (head `af12df3`
and the documentation-only commit `64eb37a`) the `windows process identity prototype` job
ran five times: [1](https://github.com/octog/octog/actions/runs/52943127335/job/163914028110),
[2](https://github.com/octog/octog/actions/runs/52943127335/job/163917926412) and
[3](https://github.com/octog/octog/actions/runs/52943127335/job/163919489281) passed with
126 of 126 assertions and both red baselines at 3 of 3; [4](https://github.com/octog/octog/actions/runs/52945826186/job/163923043478)
and [5](https://github.com/octog/octog/actions/runs/52945826186/job/163927336056) passed
124 of 126. Runs 1 to 3 agree on every `RESULT` line and differ only in the PIDs inside
reason fields, the timings and the temporary directory names. In runs 4 and 5 one scenario
of `a10-deep-tree` fails each, through a different mechanism: in run 4 the `taskkill`
mechanism's parent-chain walk touches 41 pids and one process outside the 40 recorded ones
is still alive when the grace period ends; in run 5 the job mechanism's walk touches 41
pids and the process outside the job is `vctip.exe`, created before the root. The red
baselines do not execute in a run whose `run` step exits non-zero. On that code, A-10 depended
on which PID numbers the runner had used before the run. One
reason label also varies without changing the outcome (`a02-exited-handle-open-enumerate`).
Each evidence file starts with the `ENV` lines described above, so a reader can tell which
operating system, PowerShell version and binary produced it.

The parent-chain boundary above was first recorded in a run before the safety fix
`7014d76` (head `14fa269`,
[job log](https://github.com/octog/octog/actions/runs/52934636357/job/163885624505)), which
is kept as a historical record. Two limitations of the prototype follow from it:

- A parent-chain walk from a root whose PID was used before by another process pulls in
  processes outside the tree (`a10-deep-tree-job`: 169 pids for a 40-process tree). The
  `outside-job` diagnostic lines record their image names and creation times. The stop
  result was `unknown(breakaway)` before the creation-time filter.
- Earlier runs let the emergency reclaim and the enumeration mechanism terminate every
  PID the walk found. They now terminate recorded processes only (creation time checked);
  the `taskkill /T /F` mechanism cannot be limited in the same way, see "Safety rule".
