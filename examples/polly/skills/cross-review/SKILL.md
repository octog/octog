---
name: cross-review
description: Verify an implementer's diff with an INDEPENDENT, different-vendor sub-agent (diff plus contract only); turn blocking issues into fix-tasks and loop until clean.
---

# cross-review — independent verification

The implementer never signs off on its own work — a different model does, and
review is a sub-agent that returns a structured report, not a transcript
anyone needs to read through.

## Procedure
1. Confirm the deterministic gates first. The gates (tests / lint / typecheck)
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
   gate-only rounds included.

## Notes
- Cross-review requires a reviewer from a DIFFERENT vendor than the implementer,
  so it needs at least two AVAILABLE workers (per polly's roster preflight,
  readable from `sys_session_get_info`). If only one worker — or only one
  vendor that can review this implementer's PR — is available on the machine,
  `sys_request_review` cannot run an independent cross-vendor review: say so
  explicitly, and pull in the human at the plan gate.
- Give the reviewer ONLY the octog-made snapshot + contract — never the
  implementer's transcript or live worktree. The cross-vendor independence is
  the whole point; that is why the snapshot, not the worktree, is what octog
  hands the reviewer.
- Review is a coding sub-agent (`claude_code` or `codex`) launched with
  `purpose: "review"` — a DIFFERENT vendor from the one that built the diff. It
  reports issues and never edits; only the implementer opens a PR, so a stray
  reviewer edit never reaches the deliverable.
- Non-blocking issues / suggestions are recorded as follow-ups in your task
  notes for the run; they don't block the PR.
