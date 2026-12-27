---
title: "RFC 0000: Read-only reconciliation of uncertain side effects after startup"
description: "Define per-tool declarations, evidence requirements, startup limits and when to reuse the review transaction."
---

English | [简体中文](0000-read-only-operation-reconciliation.md)

- Proposal Name: `read_only_operation_reconciliation`
- Start Date: 2026-12-27
- RFC PR: [octog/octog#0000](https://github.com/octog/octog/pull/0000)
- Tracking Issue: [octog/octog#90](https://github.com/octog/octog/issues/90)

# RFC 0000: Read-only reconciliation of uncertain side effects after startup

## Summary

This proposal adds one bounded pass of read-only checks after startup for
[octog/octog#88](https://github.com/octog/octog/issues/88). The system may submit a review
only when external evidence proves the outcome. All other cases stay with the operator.
The first implementation would use scripted adapters only. Implementation requires the
merged implementation PR for [octog/octog#89](https://github.com/octog/octog/issues/89),
approval and merge of this RFC, and an approved tracking issue with matching acceptance
criteria. This document describes a proposal awaiting review.

## Motivation and example

A process might exit after a publish request arrives but before it records the result.
Startup reconciliation first moves `Executing` to `Unknown` and suspends the Task in
`NeedsHumanCheck`. If the tool sent a durable external correlation key with the request,
a verifier can look it up in the original account. A unique final receipt proving publication
can establish success. An empty search page cannot establish that publication never happened.
The verifier must never invoke the publishing tool again.

## Reference-level explanation

### 1. Declarations and candidates

- A trusted host declares one verifier ID per normalized tool name in `ToolGovernance`.
  Only `composition_root.rs` resolves bindings against a trusted registry. Reject duplicate,
  ambiguous or unresolved declarations at assembly. The default registry is empty.
  No new YAML fields, global switch, HTTP endpoint, dependency, migration or business ledger.
- Add a read-only candidate Port and `SideEffectVerifier` in `contracts/`. The former returns
  candidates for the specified bindings and limit. The latter accepts one lookup and returns
  structured evidence or a classified error. Signatures use only domain types and primitives.
  `adapters/storage/` owns the SQLite projection. `runtime/` decides whether evidence suffices.
  The verifier receives no interface for writes, tool execution, workspace access or review submission.
- After the existing startup transaction commits and before serving requests, select at most
  32 candidates in ascending `(created_at, id)` order, including unresolved records from earlier
  boots. A candidate must be the Task's only unresolved operation, in `Unknown + Unreviewed`,
  and the sole reason for suspension. Other definitive outcomes such as `Succeeded` are allowed.
  Exclude any other `Executing`, `Unknown` or pending operation, prior reviews that prevent
  safe requeue, other suspension causes, subtask orchestration anomalies and the separate
  `notice_operations` ledger. Excluded and excess cases remain with operators. Failure of
  the original startup reconciliation still prevents startup.
- Bind each lookup to the original account, target, tool and external key sent with the
  original request. Correlate it with `operation_id`, `task_id`, `attempt_id` and `args_hash`.
  Local IDs, an argument digest or an `idempotency_key` with no proof of transmission cannot
  establish this binding alone. Skip queries without a trusted binding or declaration.
  General tool calls may lack keys today. Never infer keys from arguments or invent them for
  old records. Scripted fixtures supply the original binding explicitly.

### 2. One pass and the evidence decision

Register a one-shot task through `ServiceLifecycle::with_task`. Allow at most 32 lookups per
boot, 4 concurrent lookups and one lookup per `operation_id`. Use a monotonic clock.
The earlier deadline wins between 2 seconds per lookup and 10 seconds for the pass.
Deduplicate and charge the budget before dispatch. Forbid retries, redirects and follow-up
page requests. Hold no database transaction across a lookup. On deadline or service
cancellation, stop dispatch, cancel and drain outstanding queries and discard late results.
Start no new submission after the deadline. An existing transaction must commit or roll back atomically.

Validate authorization scope, original request binding, response structure, query health,
complete coverage and finality independently. The adapter checks external IDs and provenance.
The runtime applies the rules below. An external claim alone carries no authority.

| Evidence | Review outcome | Task after commit |
| --- | --- | --- |
| A single final success receipt tied precisely to the original operation | `ConfirmedSuccess` | `Queued` for Scheduler revalidation |
| An authoritative, exact lookup explicitly proves the key never took effect, covers the entire operation window, passes the visibility delay and rules out processing, expiry, deletion and late effects | `ConfirmedFailure` | `Cancelled` |
| Anything else | No submission | Remain in `NeedsHumanCheck` for human review |

Timeouts, 401/403, 5xx, CAPTCHA, malformed responses, empty lists, truncation, selector
failures, ambiguous matches and unverified IDs fall in the third row. A bare 404, zero matches
or error text cannot establish absence. Emit one sanitized diagnostic per failed or inconclusive
lookup with only the operation ID, verifier ID and verdict category. The diagnostic creates no
review row and carries no durability guarantee. Never log credentials, correlation keys,
raw evidence or external responses.

### 3. Review transaction and recovery

The trusted host assigns a reserved sanitized system identity to the verifier. External
responses cannot choose it. Generate a unique review ID, an epoch-millisecond timestamp
and an unguessable controlled evidence reference. Fix the type to `ReadOnlyExternalQuery`.
Use `OperationReviewHostService::submit` to validate and delegate once to
`OperationReviewRepository::submit`. Preserve the single `BEGIN IMMEDIATE` transaction
for the review record, `review_status`, Task transition, audit, Outbox and resource cleanup.
Every outcome preserves `operations.status = Unknown` and the original `completed_at`.
The system must never submit `ManuallyClosed`.

A candidate snapshot confers no authority to submit. [octog/octog#93](https://github.com/octog/octog/pull/93)
proposes a transactional check for other `Executing` and unreviewed `Unknown` operations and a
restriction on requeue. That check alone cannot prove why the Task is suspended. Automatic
submission also requires transactional confirmation that ownership, review status, the sole
unresolved operation and the reason for suspension have not changed. Trusted durable evidence
must distinguish a single interruption from concurrent orchestration or approval blockers.
Keep the Task suspended if this cannot be proved. Any new transactional checks or persisted
fields require prior separate review and delivery. A pre-query snapshot cannot substitute.
This proposal leaves `submit`, the FSM, scheduler and ledger guard unchanged.

When manual and system submissions race, the first valid commit wins. The loser discards
stale results without retry. A crash before commit allows another read-only lookup on the
next boot. Exclude committed reviews from future queries. If later execution progress becomes
uncertain, spec §12.2 still applies. Automatic replay is forbidden on every path.

## Acceptance plan

Use temporary SQLite, a controlled clock, scripted verifiers and the actual persistent service
entry point. Assert zero replays of the external write in every scenario. This table proposes
amendments to the tracking issue. A-01 and A-02 check `review_status` per spec §11.4
and require approval of the revised expectations first.

| ID | Input and observable result |
| --- | --- |
| A-01 | A unique success receipt leaves the original status `Unknown`, records one `ConfirmedSuccess` review, one audit event and one Outbox row, and returns the Task to `Queued`. |
| A-02 | Authoritative final proof of absence preserves `Unknown`, records one `ConfirmedFailure` review and moves the Task to `Cancelled`. Check identity, evidence and cleanup for both verdicts. |
| A-03 | Inject timeout, 5xx, 401/403, CAPTCHA and malformed responses separately. Zero reviews, unchanged state and one sanitized diagnostic per query. |
| A-04 | Empty list, truncation, selector failure, visibility lag or expired data. Same expectations as A-03. |
| A-05 | No declaration, missing binding, several unresolved operations or another blocker. Zero queries and reviews, with human handling preserved. An additional definitive `Succeeded` row permits A-01. |
| A-06 | Declare one tool in temporary assembly. Start the service and observe only that tool being queried. Reject conflicting or unknown bindings. |
| A-07 | With shared fixtures and assertions, the base fails because it produced no review and the implementation passes. Misclassifying query failures or incomplete pages as absence must break A-03 and A-04. Compilation failure does not count. |
| A-08 | Architecture, Port purity, Clippy and repository gates pass. Lockfile and dependencies remain unchanged. |
| A-09 | Crash after lookup before submission, close all connections and restart from the same database. At most one query per boot and one review overall. Cover restart after commit, human races and rollback. |
| A-10 | Use 31/32/33 candidates and 3/4/5 concurrent requests to measure actual peak and total. Test before, at and after the 2-second and 10-second deadlines, cancellation, late results and task cleanup. |
| A-11 | Duplicate candidates trigger one lookup per pass. Resubmission with the same or a new review ID after commit is rejected without duplicate audit or cleanup. |
| A-12 | A negative compilation test confirms no write method on the read-only Port. Forged IDs, cross-account responses and multiple matches yield no review. Scripts cannot prove real platforms are read-only. |

## Drawbacks, alternatives and prior art

Manual review remains appropriate for tools without external correlation. A global lookup
policy lacks per-tool authorization and evidence rules. Fixed limits may leave later candidates
waiting indefinitely for manual review. Reuse the [RFC 0093](0093-operation-review.en.md)
review transaction and preserve execution facts separately from review outcomes per the
[specification](../PROJECT_SPEC.md). Removing bindings disables future lookups and preserves audits.

## Open questions and future possibilities

Before merge, resolve the acceptance amendments and prerequisite transaction guard. Real
adapters, browser lookups, durable cursors and live timeout triggers require separate review.
Real adapters must demonstrate read-only transport, fixed destinations and query-only
credentials from existing secret handling. This slice uses no real credentials or external network.
