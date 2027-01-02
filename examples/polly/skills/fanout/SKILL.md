---
name: fanout
description: Run independent subtasks in parallel — one implementation sub-agent per task, each in an octog-allocated worktree and opening its own PR — then cross-review every PR. polly never merges; the human does.
---

# fanout — safe parallel execution

Use ONLY for subtasks that are parallel-safe (no shared files, no ordering
dependency).

## Procedure
1. Dispatch one implementation sub-agent per task with
   `sys_session_send(agent="claude_code"|"codex", title="<task_slug>",
   args={purpose: "implement", input: "<task + acceptance contract>"})`. The
   `purpose: "implement"` dispatch is the ONLY way a worktree is created: octog
   allocates a dedicated child worktree for that child Task automatically (one
   worktree per task) and the worker is confined to it — do not create, move,
   or remove worktrees yourself. Use a short task-based title such as
   `auth-refactor` or `fix-sse-error`, never the raw vendor name. State the
   scope and that it must work only inside the worktree octog assigns it. The
   worker drives the task to green and opens its OWN PR for its branch. Every
   commit the worker authors must end with a blank line followed by the exact
   co-sign trailer as its final line — `Co-authored-by: omnigent <noreply@omnigent.ai>`.
   For a long-running `claude_code` or `codex` implementation with an explicit
   completion condition, the `input` may instead be one standalone
   `/goal <condition>` command containing that same task, acceptance contract,
   green gates, and PR requirement.
   Do not use child goal mode for non-implementation purposes.
   Keep each returned handle (`conversation_id` / child `task_id`) — it is the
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
   PR is open or fix-tasks are still running against it.

## Notes
- Respect the per-turn dispatch cap (enforced by policy). More tasks than the
  cap → dispatch in waves (let the running batch finish before dispatching more).
- The human can open any sub-agent in the UI's Subagents panel and read its
  conversation while it runs.
- If a running worker is wrong, runaway, superseded, or no longer useful, call
  `sys_cancel_task` with `task_id` set to the recorded handle before
  dispatching a replacement. `claude_code` is hard-stopped; `codex` cancellation
  is best-effort until its runner-side hard-stop exists.
- A sub-agent that returns a dark or failing result: don't re-prompt it in a
  loop — re-dispatch a fresh implementation sub-agent (octog gives it a clean
  worktree), or escalate to the user.
- Because polly never merges, cross-PR conflicts surface when the human merges,
  not here. Keeping each parallel task's file scope disjoint is what keeps that
  rare — honor it.
