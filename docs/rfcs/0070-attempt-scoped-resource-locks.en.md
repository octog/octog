# RFC 0070: Attempt-scoped Resource Lock Ownership

- Issue: [octog/octog#70](https://github.com/octog/octog/issues/70)
- Status: Implemented with this change
- Approval: User instruction “ok. just do it now.” on 2026-12-25, accepting the proposed
  expired-lease and Attempt-ownership contract

## Problem

`resource_locks` and `ResourceLockRepository` previously identified an owner only by Task. Two
Attempts of one Task were therefore indistinguishable. Renewal could revive an expired row, and a
stale Attempt could renew or release locks belonging to its replacement. Renewal also lacked the
expected resource set and current time, so full-set ownership and expiration could not be checked.

## Contract

`AttemptId` is the ownership generation; no separate counter is introduced. Acquisition, renewal,
release, fenced release and held-key checks carry both Task and Attempt identities. Reacquisition
is idempotent only for the same Attempt. A different Attempt conflicts while its predecessor's
lease remains active, including when both Attempts belong to one Task.

`ResourceLeaseRequest` carries `now_millis` explicitly. The same request supplies the complete
expected key set to `renew_all`. In one `BEGIN IMMEDIATE` transaction, renewal:

1. rejects an active conflicting owner with `NotOwner`;
2. rejects a missing expected key with `NotOwner`;
3. rejects an owned but expired lease with `LeaseExpired`;
4. updates every expected key only while Task, Attempt and unexpired ownership still match; and
5. rolls back every update unless the complete set renews successfully.

An expired lease cannot be renewed even without a takeover. The old Attempt must stop; a later
eligible execution may acquire the resource through the normal scheduling path. Release remains
idempotent and returns the number of rows removed, so a stale release removes zero rows rather
than mutating the replacement's lease.

Existing fused lifecycle operations retain their transactions but delete only the bound Attempt's
rows. Global expiry and orphan cleanup remain janitorial operations and need no Attempt input.
No production renewal loop is added by this RFC.

## Storage and upgrade

Migration 0021 rebuilds `resource_locks` with `key` as the sole primary key and stores
`owner_task_id`, `owner_attempt_id` and `expires_at`. One row per resource makes the single-owner
invariant structural rather than relying only on conflict queries.

The legacy schema has no Attempt identity and can contain ambiguous rows for one resource. Upgrade
therefore discards legacy leases instead of selecting an unverifiable owner. Locks are ephemeral;
Task, Attempt, Operation, approval and Outbox records are preserved. Startup recovery and normal
scheduling must reacquire required locks. `DataDirLease`, `boot_id`, Dispatch fencing and startup
`Unknown` handling are unchanged.

## Verification

Regression coverage includes expired-without-takeover renewal, same-Task takeover, stale renewal
and release, partial ownership loss without partial renewal, successful full-set renewal, and
concurrent renewal/acquisition with one final owner. Migration coverage seeds ambiguous legacy
owners, proves their removal and checks the new single-resource constraint. Existing approval,
Operation-review, parent-wait, monitoring and recovery suites protect lifecycle behavior.
