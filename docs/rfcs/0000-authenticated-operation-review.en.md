---
title: "RFC 0000: Authenticated HTTP entry for Operation Review"
description: "Per-request authorization, evidence validation and atomic review of a single uncertain side effect."
---

English | [简体中文](0000-authenticated-operation-review.md)

- Proposal Name: `authenticated_operation_review`
- Start Date: 2026-12-27
- RFC PR: [octog/octog#0000](https://github.com/octog/octog/pull/0000)
- Tracking Issue: [octog/octog#89](https://github.com/octog/octog/issues/89)

# Summary

An authenticated, authorized operator could submit one human review through a trusted host.
The host verifies identity and evidence. The existing octog transaction records the decision
and transitions the Task. The standalone service always rejects reviews without a host grant.
Review this proposal together with [spec](../PROJECT_SPEC.md) §11.4.1.

# Motivation

A process can exit after an external action succeeds but before the result is recorded.
Startup recovery marks the Operation `Unknown` and suspends its Task for review. The existing
`OperationReviewHostService` has no HTTP caller. The existing trusted-host routes receive only
an authorization decision and cannot identify a reviewer.
[octog/octog#88](https://github.com/octog/octog/issues/88) requires traceable decisions backed
by evidence and forbids replay of the original operation.

# Guide-level explanation

The operator checks the external result in the host, selects a target and submits a registered
evidence reference. In this example, the host confirms the reference identifies a receipt
proving this operation succeeded.

```http
POST /api/operations/op-17/review HTTP/1.1
Content-Type: application/json

{"outcome":"ConfirmedSuccess","evidence_type":"ReadOnlyExternalQuery","evidence_ref":"ev-93f61c78d4814896b7e6702a92a2bce1"}
```

The host attaches authorization in process. Sending these bytes directly to the default
standalone service yields `401`. A committed review returns `204` with an empty body. A repeat
returns `409` without revealing the original review. All three decisions preserve
`operations.status = Unknown` and the original execution timestamps. Review time is separate.

| `outcome` stored in `review_status` | Task moves from `NeedsHumanCheck` to | Meaning |
| --- | --- | --- |
| `ConfirmedSuccess` | `Queued` | Normal Scheduler revalidation applies. No automatic replay. |
| `ConfirmedFailure` | `Cancelled` | Evidence confirms failure. |
| `ManuallyClosed` | `Cancelled` | The operator ends the investigation without inferring the external result. |

# Reference-level explanation

## Host and service boundary

1. Register the route on the main Router assembled by `build_persistent`. A trusted host may
   wrap that same Router, authenticate each request using its own credential source, authorize
   review of the specific Operation and inject a typed request extension with the permitted
   `operation_id`, a sanitized `reviewer` and a unique host-generated `review_id`. The host
   supplies a trusted clock and evidence validation. Never derive identity from client JSON,
   query parameters, ordinary request headers or a global authorization switch.
2. Route middleware checks the context, identity and target binding before body extraction or
   storage access. Missing authentication, insufficient permissions, a missing identity or a
   mismatched target all yield `401`. The default standalone service has no such context.
   Preserve other routes' authorization policies. Add no login, session, CSRF mechanism or
   configuration. Hosts using browser sessions own CSRF protection.
3. Require exactly the three fields in the example. Reject extra fields, query parameters,
   nulls and unknown enum values. Use an internal read-only Port to resolve `task_id`,
   `attempt_id`, `tool_name` and `args_hash` by Operation ID. A missing target yields `404`.
   No public read API or reliance on a nullable idempotency key is required.
4. The host verifies that a digest or controlled reference for `ReadOnlyExternalQuery`,
   `IdempotentResultQuery` or `HumanVoucher` corresponds to the target, evidence class and
   decision. A human voucher must bind all four fields above. Syntax alone cannot prove this.
   Reject unverifiable evidence, raw responses, credentials, sensitive paths and model output.
   Apply `OperationReviewRequest::validate` to require nonblank identifiers, identity and
   reference of at most 512 bytes each and a nonnegative epoch millisecond timestamp that fits
   in `i64`. Preserve the validated reference verbatim.
5. Inject a typed call boundary in `bootstrap/composition_root.rs` alone to reach
   `OperationReviewHostService::submit`. Keep runtime imports out of the HTTP Adapter and SQL
   inside `adapters/storage/`. Leave `main.rs` unchanged. Add no dependency, migration or
   external write.

## Transaction and errors

`OperationReviewRepository::submit` is the only write path. The internal lookup supplies
request data only. In one `BEGIN IMMEDIATE`, recheck ownership, target state
`Unknown + Unreviewed`, Task state `NeedsHumanCheck` and the legal FSM edge. Reject the entire
review if the Task has another `Executing` or unreviewed `Unknown` Operation. Requeue also
requires every other `Unknown` on that Task to have a `ConfirmedSuccess` review. Verify this
transaction guard separately before rollout. An HTTP preflight cannot enforce it. A decision
covering multiple operations requires separate review.

Commit or roll back the conditional update, one appended review, Task transition, audit event,
`task.operation_review` Outbox row, removal of the Task's tickets and approvals, and release
of the owning Attempt's locks together. Preserve other Attempts' locks. After rollback the
same review ID may be retried. After commit even a new ID cannot review the operation again.
The request starts no tool, worker or workspace and changes no approval or ticket lifetime.

Return only a stable `error` code on failure. Map typed errors without parsing error text.

| HTTP | `error` | Cause |
| --- | --- | --- |
| 401 | `unauthorized` | No valid host grant |
| 404 | `not_found` | Authorized lookup found no target |
| 409 | `review_conflict` | Duplicate, state or ownership conflict, or another unresolved operation |
| 422 | `invalid_request` | Invalid request or evidence |
| 503 | `service_unavailable` | Storage, host verification service or trusted clock unavailable |

The review table, events and Outbox may carry the sanitized identity and verified reference.
Keep references, evidence bodies, credentials and underlying error details out of logs and
error responses. To roll back access, stop injecting host grants. Keep committed facts intact.

## Proposed acceptance and prerequisites

Revise and reapprove the contract for [octog/octog#89](https://github.com/octog/octog/issues/89)
using the following matrix. Use temporary SQLite and the real composition entry. Record each
result, command and executed test count at the final commit.

| Rows | Observable results |
| --- | --- |
| A-01, A-02 | All three decisions follow the table above. After startup verify locks, tickets and approvals exist, then check cleanup and exactly one review, event and Outbox row. |
| A-03, A-04 | Cover missing fields, bad enums, blanks, 512/513 bytes, forged references, wrong state and absent targets. Compare table contents before and after each rejection. |
| A-05, A-08 | Existing routes, workspace tests, formatting, standalone binary check, Clippy, architecture and isolation gates pass. Lockfile unchanged. |
| A-06, A-10 | No new configuration or list API. Lookup targets one operation and the transaction guard is scoped to its Task. |
| A-07 | Submit anonymously using only the main Router interface already available on base. Expect 404/405 on base and 401 on head. A compile failure proves nothing about routing. |
| A-09, A-11 | Concurrent and repeated submissions succeed once. Inject a pre-commit failure and check full rollback. All decisions are rejected if another unresolved Operation shares the Task. |
| A-12 | Missing grant, forged headers, target mismatch and unauthorized malformed bodies all yield 401 with zero lookups and writes. With a grant, reject identity fields in JSON and record only the injected identity on valid requests. |

Host injection tests establish protected in-process access only. Report default binary denial,
real proxy and identity provider verification separately. The tests cannot establish
authenticated write access in the standalone service.

# Drawbacks

The host must verify identities and evidence. Each review adds an internal lookup. Tasks with
multiple unresolved operations still need a follow-up design.

# Rationale and alternatives

A library-only interface leaves HTTP operators without an entry point. Trusting a client's
claimed identity breaks audit attribution. Implementing login in octog expands credential
handling. Reusing the transaction keeps concurrency control and rollback together.

# Prior art

[RFC 0093](0093-operation-review.en.md) anticipates an authenticated workflow. This proposal
uses spec §11.4, §17.8, §17.9 and existing repository tests to resolve contradictory wording in
that RFC about execution fact changes and Task state after failure. Authorization ordering
follows the trusted-host retention orchestration routes.

# Unresolved questions

Before merge confirm that host injection satisfies A-12 and that default denial in the
standalone service meets the delivery boundary. Before implementation revise the execution
state expectations in A-01 and A-02, approve internal lookup and its file scope and confirm
the cross-operation transaction guard is in place. Direct operator authentication in the
standalone binary would require a separate design and approval.

# Future possibilities

[octog/octog#90](https://github.com/octog/octog/issues/90) covers read-only automatic
reconciliation separately. An operation query interface, multi-operation decisions and
standalone authentication integration are outside this proposal.
