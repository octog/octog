// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Scenario table. One function per matrix scenario; each one records results and
//! assertions for both sub-clauses and never claims more than it observed.

use std::collections::BTreeSet;
use std::os::windows::io::AsRawHandle;
use std::sync::Mutex;
use std::time::Duration;

use crate::harness::{Harness, Tree, TreeOptions, field, value};
use crate::identity::{self, IdentityOutcome, IdentityRecord, Witness};
use crate::report::Evidence;
use crate::stop::{FixedClock, JobStage, Mechanism, RealClock, StopOutcome, StopReason};
use crate::win;
use crate::win::OwnedHandle;

type Scenario = fn(&mut Harness, &mut Evidence);

pub const SCENARIOS: &[(&str, Scenario)] = &[
    ("a01-tree-stop", a01_tree_stop),
    ("a02-child-exits-first", a02_child_exits_first),
    ("a02-exited-handle-open", a02_exited_handle_open),
    ("a02-grace-boundary", a02_grace_boundary),
    ("a03-no-child", a03_no_child),
    ("a03-no-handle", a03_no_handle),
    ("a03-grace-unset", a03_grace_unset),
    ("a03-grace-zero", a03_grace_zero),
    ("a04-breakaway-denied", a04_breakaway_denied),
    ("a04-breakaway-allowed", a04_breakaway_allowed),
    ("a04-job-create-failed", a04_job_create_failed),
    ("a04-job-assign-failed", a04_job_assign_failed),
    ("a04-kill-failed", a04_kill_failed),
    ("a04-reasons-distinct", a04_reasons_distinct),
    ("a07-pid-reuse", a07_pid_reuse),
    ("a09-restart-identity", a09_restart_identity),
    ("a09-crash-no-holder", a09_crash_no_holder),
    ("a09-crash-with-holder", a09_crash_with_holder),
    ("a09-handle-close", a09_handle_close),
    ("a09-cancel-during-stop", a09_cancel_during_stop),
    ("a09-grace-expiry", a09_grace_expiry),
    ("a10-deep-tree", a10_deep_tree),
];

fn never() -> bool {
    false
}

const KILL: u32 = win::PROCESS_TERMINATE | win::SYNCHRONIZE;

fn is_proven(outcome: &StopOutcome) -> bool {
    matches!(outcome, StopOutcome::Proven { .. })
}

fn as_input(
    job: &Option<Result<OwnedHandle, (JobStage, u32)>>,
) -> Option<Result<&OwnedHandle, (JobStage, u32)>> {
    job.as_ref()
        .map(|result| result.as_ref().map_err(|&(stage, code)| (stage, code)))
}

fn stop(
    h: &Harness,
    tree: &Tree,
    mechanism: Mechanism,
    job: &Option<Result<OwnedHandle, (JobStage, u32)>>,
    grace: Option<Duration>,
) -> (StopOutcome, crate::stop::StopDetail) {
    h.stop(
        tree.pid,
        &tree.expected,
        mechanism,
        as_input(job),
        grace,
        &RealClock::start(),
        &never,
        KILL,
    )
}

/// The claim must match what still runs: a proven stop with a survivor, or an unknown
/// result with nothing left and no failed call, would both be wrong.
fn assert_claim_matches_survivors(
    h: &Harness,
    tree: &Tree,
    outcome: &StopOutcome,
    ev: &mut Evidence,
    row: &str,
    scenario: &str,
) {
    let survivors = h.survivors(&tree.expected);
    ev.note(
        row,
        scenario,
        "survivors-after-stop",
        &format!("{survivors:?}"),
    );
    let consistent = if survivors.is_empty() {
        matches!(
            outcome,
            StopOutcome::Unknown(StopReason::RootExitedBeforeEnumeration)
        ) || is_proven(outcome)
    } else {
        !is_proven(outcome)
    };
    ev.assert(
        scenario,
        "stop.claim-matches-survivors",
        consistent,
        &outcome.reason(),
    );
    let (left, skipped) = h.reclaim(&tree.expected);
    for line in &skipped {
        ev.note(row, scenario, "reclaim-skipped", line);
    }
    ev.note(
        row,
        scenario,
        "survivors-after-reclaim",
        &format!("{left:?}"),
    );
    ev.assert(
        scenario,
        "stop.reclaim-leaves-nothing",
        left.is_empty(),
        &format!("{left:?}"),
    );
}

/// Reasons observed by the four A-04 error scenarios, checked by `a04_reasons_distinct`.
static A04_REASONS: Mutex<Vec<(&'static str, String)>> = Mutex::new(Vec::new());

fn record_a04(name: &'static str, reason: &StopReason) {
    if let Ok(mut reasons) = A04_REASONS.lock() {
        reasons.retain(|(known, _)| *known != name);
        reasons.push((name, reason.to_string()));
    }
}

fn a01_tree_stop(h: &mut Harness, ev: &mut Evidence) {
    for mechanism in [Mechanism::Job, Mechanism::Enumerate, Mechanism::Taskkill] {
        let scenario = format!("a01-tree-stop-{}", mechanism.name());
        let options = TreeOptions {
            child: true,
            wait_for_assign: mechanism == Mechanism::Job,
            ..Default::default()
        };
        let Ok((tree, job)) = h.start_tree(&options, (mechanism == Mechanism::Job).then_some(0))
        else {
            ev.assert(&scenario, "tree.ready", false, "worker not ready");
            continue;
        };
        h.assert_identity_proven(&tree, ev, &scenario, "A-01");
        let (outcome, detail) = stop(h, &tree, mechanism, &job, Some(Duration::from_secs(10)));
        ev.result(
            "A-01",
            &scenario,
            "stop",
            outcome.label(),
            &outcome.reason(),
        );
        ev.note("A-01", &scenario, "stop-ms", &detail.elapsed_ms.to_string());
        ev.note(
            "A-01",
            &scenario,
            "enumerated",
            &detail.enumerated.len().to_string(),
        );
        ev.note(
            "A-01",
            &scenario,
            "job-list",
            &detail.job_list.len().to_string(),
        );
        for line in &detail.outside_job {
            ev.note("A-01", &scenario, "outside-job", line);
        }
        for line in &detail.not_owned {
            ev.note("A-01", &scenario, "not-owned", line);
        }
        for line in &detail.walked {
            ev.note("A-01", &scenario, "walked", line);
        }
        ev.assert(
            &scenario,
            "stop.proven",
            is_proven(&outcome),
            &outcome.reason(),
        );
        ev.assert(
            &scenario,
            "stop.confirmed-three",
            matches!(outcome, StopOutcome::Proven { confirmed: 3 }),
            &outcome.reason(),
        );
        let survivors = h.survivors(&tree.expected);
        ev.assert(
            &scenario,
            "stop.no-survivor",
            survivors.is_empty(),
            &format!("{survivors:?}"),
        );
        h.finish_tree(tree);
    }
}

fn a02_child_exits_first(h: &mut Harness, ev: &mut Evidence) {
    for mechanism in [Mechanism::Job, Mechanism::Enumerate, Mechanism::Taskkill] {
        let scenario = format!("a02-child-exits-first-{}", mechanism.name());
        let options = TreeOptions {
            child: true,
            child_lifetime_ms: Some(300),
            wait_for_assign: mechanism == Mechanism::Job,
            ..Default::default()
        };
        let Ok((tree, job)) = h.start_tree(&options, (mechanism == Mechanism::Job).then_some(0))
        else {
            ev.assert(&scenario, "tree.ready", false, "worker not ready");
            continue;
        };
        let exited = h.wait_until_exited(tree.child_pid, Duration::from_secs(10));
        ev.assert(&scenario, "child.exited-before-stop", exited, "");
        let (outcome, detail) = stop(h, &tree, mechanism, &job, Some(Duration::from_secs(3)));
        ev.result(
            "A-02",
            &scenario,
            "stop",
            outcome.label(),
            &outcome.reason(),
        );
        ev.note("A-02", &scenario, "stop-ms", &detail.elapsed_ms.to_string());
        ev.note(
            "A-02",
            &scenario,
            "enumerated",
            &detail.enumerated.len().to_string(),
        );
        ev.note(
            "A-02",
            &scenario,
            "job-list",
            &detail.job_list.len().to_string(),
        );
        for line in &detail.outside_job {
            ev.note("A-02", &scenario, "outside-job", line);
        }
        for line in &detail.not_owned {
            ev.note("A-02", &scenario, "not-owned", line);
        }
        for line in &detail.walked {
            ev.note("A-02", &scenario, "walked", line);
        }
        if mechanism == Mechanism::Job {
            ev.assert(
                &scenario,
                "stop.proven",
                is_proven(&outcome),
                &outcome.reason(),
            );
        }
        assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-02", &scenario);
        h.finish_tree(tree);
    }
}

fn a02_exited_handle_open(h: &mut Harness, ev: &mut Evidence) {
    for mechanism in [Mechanism::Job, Mechanism::Enumerate] {
        let scenario = format!("a02-exited-handle-open-{}", mechanism.name());
        let options = TreeOptions {
            child: true,
            exit_after_ms: Some(300),
            wait_for_assign: mechanism == Mechanism::Job,
            ..Default::default()
        };
        let Ok((tree, job)) = h.start_tree(&options, (mechanism == Mechanism::Job).then_some(0))
        else {
            ev.assert(&scenario, "tree.ready", false, "worker not ready");
            continue;
        };
        let handle = tree.worker.as_ref().map(|w| w.as_raw_handle());
        let exited = handle.is_some_and(|handle| win::is_signaled(handle, 10_000).unwrap_or(false));
        ev.assert(&scenario, "worker.exited-with-handle-open", exited, "");
        let record = h.record_of(&tree);
        let by_handle = handle.map_or(
            IdentityOutcome::Unknown(identity::IdentityReason::NoRecord("handle")),
            |handle| identity::check_handle(handle, &record),
        );
        let by_pid = identity::check_creation_time(&record);
        let witness = identity::check_named_object(&record);
        ev.result(
            "A-02",
            &scenario,
            "identity",
            &format!("handle={}", by_handle.label()),
            &by_handle.reason(),
        );
        ev.result(
            "A-02",
            &scenario,
            "identity",
            &format!("creation-time-by-pid={}", by_pid.label()),
            &by_pid.reason(),
        );
        ev.result(
            "A-02",
            &scenario,
            "identity",
            &format!("named-object={}", witness.label()),
            "",
        );
        ev.note(
            "A-02",
            &scenario,
            "pid-state",
            &identity::process_state(tree.pid).label(),
        );
        ev.assert(
            &scenario,
            "identity.handle-proven",
            by_handle == IdentityOutcome::Proven,
            by_handle.label(),
        );
        let (outcome, detail) = stop(h, &tree, mechanism, &job, Some(Duration::from_secs(3)));
        ev.result(
            "A-02",
            &scenario,
            "stop",
            outcome.label(),
            &outcome.reason(),
        );
        ev.note("A-02", &scenario, "stop-ms", &detail.elapsed_ms.to_string());
        ev.note(
            "A-02",
            &scenario,
            "root-state-before-enumeration",
            &detail.root_state_before_enumeration,
        );
        ev.assert(
            &scenario,
            "stop.not-proven",
            !is_proven(&outcome),
            &outcome.reason(),
        );
        assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-02", &scenario);
        h.finish_tree(tree);
    }
}

fn a02_grace_boundary(h: &mut Harness, ev: &mut Evidence) {
    let grace = Duration::from_millis(500);
    let grace_ms = 500u128;

    // Observation exactly on the boundary after a kill was issued.
    let scenario = "a02-grace-boundary-exited";
    if let Ok((tree, job)) = h.start_tree(
        &TreeOptions {
            wait_for_assign: true,
            ..Default::default()
        },
        Some(0),
    ) {
        let (outcome, detail) = h.stop(
            tree.pid,
            &tree.expected,
            Mechanism::Job,
            as_input(&job),
            Some(grace),
            &FixedClock(grace_ms),
            &never,
            KILL,
        );
        ev.result("A-02", scenario, "stop", outcome.label(), &outcome.reason());
        ev.note("A-02", scenario, "stop-ms", &detail.elapsed_ms.to_string());
        let defined = is_proven(&outcome)
            || matches!(
                outcome,
                StopOutcome::Unknown(StopReason::GraceExpired { .. })
            );
        ev.assert(
            scenario,
            "stop.defined-at-boundary",
            defined,
            &outcome.reason(),
        );
        let (left, skipped) = h.reclaim(&tree.expected);
        for line in &skipped {
            ev.note("A-02", scenario, "reclaim-skipped", line);
        }
        ev.assert(
            scenario,
            "stop.reclaim-leaves-nothing",
            left.is_empty(),
            &format!("{left:?}"),
        );
        h.finish_tree(tree);
    } else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
    }

    // Observation exactly on the boundary with a process still running and no kill issued.
    let scenario = "a02-grace-boundary-alive";
    if let Ok((tree, _)) = h.start_tree(&TreeOptions::default(), None) {
        let (outcome, detail) = h.stop(
            tree.pid,
            &tree.expected,
            Mechanism::RequestOnly,
            None,
            Some(grace),
            &FixedClock(grace_ms),
            &never,
            KILL,
        );
        ev.result("A-02", scenario, "stop", outcome.label(), &outcome.reason());
        ev.assert(
            scenario,
            "stop.grace-expired-at-boundary",
            matches!(
                outcome,
                StopOutcome::Unknown(StopReason::GraceExpired { .. })
            ),
            &outcome.reason(),
        );
        let _ = detail;
        assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-02", scenario);
        h.finish_tree(tree);
    } else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
    }

    // A descendant that leaves on its own before the boundary with a real clock.
    let scenario = "a02-grace-before-boundary-real";
    let options = TreeOptions {
        child: true,
        child_breakaway: true,
        child_lifetime_ms: Some(300),
        grandchild_lifetime_ms: Some(300),
        wait_for_assign: true,
        ..Default::default()
    };
    if let Ok((tree, job)) = h.start_tree(&options, Some(win::JOB_OBJECT_LIMIT_BREAKAWAY_OK)) {
        let (outcome, detail) = h.stop(
            tree.pid,
            &tree.expected,
            Mechanism::Job,
            as_input(&job),
            Some(grace),
            &RealClock::start(),
            &never,
            KILL,
        );
        ev.result("A-02", scenario, "stop", outcome.label(), &outcome.reason());
        ev.note("A-02", scenario, "stop-ms", &detail.elapsed_ms.to_string());
        ev.assert(
            scenario,
            "stop.proven-before-boundary",
            is_proven(&outcome),
            &outcome.reason(),
        );
        h.finish_tree(tree);
    } else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
    }

    // A process still running after the boundary with a real clock.
    let scenario = "a02-grace-past-boundary-real";
    if let Ok((tree, _)) = h.start_tree(&TreeOptions::default(), None) {
        let (outcome, detail) = h.stop(
            tree.pid,
            &tree.expected,
            Mechanism::RequestOnly,
            None,
            Some(grace),
            &RealClock::start(),
            &never,
            KILL,
        );
        ev.result("A-02", scenario, "stop", outcome.label(), &outcome.reason());
        ev.note("A-02", scenario, "stop-ms", &detail.elapsed_ms.to_string());
        ev.assert(
            scenario,
            "stop.grace-expired-past-boundary",
            matches!(
                outcome,
                StopOutcome::Unknown(StopReason::GraceExpired { .. })
            ) && detail.elapsed_ms >= grace_ms,
            &outcome.reason(),
        );
        assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-02", scenario);
        h.finish_tree(tree);
    } else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
    }
}

fn a03_no_child(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a03-no-child";
    let Ok((tree, job)) = h.start_tree(
        &TreeOptions {
            wait_for_assign: true,
            ..Default::default()
        },
        Some(0),
    ) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    ev.assert(
        scenario,
        "tree.has-no-child",
        tree.child_pid == 0,
        &tree.child_pid.to_string(),
    );
    h.assert_identity_proven(&tree, ev, scenario, "A-03");
    let (outcome, _) = stop(h, &tree, Mechanism::Job, &job, Some(Duration::from_secs(5)));
    ev.result("A-03", scenario, "stop", outcome.label(), &outcome.reason());
    ev.assert(
        scenario,
        "stop.proven",
        is_proven(&outcome),
        &outcome.reason(),
    );
    h.finish_tree(tree);
}

fn a03_no_handle(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a03-no-handle";
    let Ok((mut tree, job)) = h.start_tree(
        &TreeOptions {
            wait_for_assign: true,
            ..Default::default()
        },
        Some(0),
    ) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    // The supervisor persists what it read through the handle before letting the handle go.
    let record = h.record_of(&tree);
    let closed = h.drop_handle(&mut tree);
    ev.assert(scenario, "handle.closed", closed, "");
    let by_handle = tree.worker.as_ref().map_or(
        IdentityOutcome::Unknown(identity::IdentityReason::NoRecord("handle")),
        |w| identity::check_handle(w.as_raw_handle(), &record),
    );
    let by_pid = identity::check_creation_time(&record);
    let witness = identity::check_named_object(&record);
    ev.result(
        "A-03",
        scenario,
        "identity",
        &format!("handle={}", by_handle.label()),
        &by_handle.reason(),
    );
    ev.result(
        "A-03",
        scenario,
        "identity",
        &format!("creation-time-by-pid={}", by_pid.label()),
        &by_pid.reason(),
    );
    ev.result(
        "A-03",
        scenario,
        "identity",
        &format!("named-object={}", witness.label()),
        "",
    );
    ev.assert(
        scenario,
        "identity.handle-has-no-record",
        matches!(
            by_handle,
            IdentityOutcome::Unknown(identity::IdentityReason::NoRecord(_))
        ),
        by_handle.label(),
    );
    ev.assert(
        scenario,
        "identity.creation-time-proven-without-handle",
        by_pid == IdentityOutcome::Proven,
        by_pid.label(),
    );
    let (outcome, _) = stop(h, &tree, Mechanism::Job, &job, Some(Duration::from_secs(5)));
    ev.result("A-03", scenario, "stop", outcome.label(), &outcome.reason());
    ev.assert(
        scenario,
        "stop.proven",
        is_proven(&outcome),
        &outcome.reason(),
    );
    h.finish_tree(tree);
}

fn grace_scenario(h: &mut Harness, ev: &mut Evidence, scenario: &str, grace: Option<Duration>) {
    let Ok((tree, job)) = h.start_tree(
        &TreeOptions {
            wait_for_assign: true,
            ..Default::default()
        },
        Some(0),
    ) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    let (outcome, _) = stop(h, &tree, Mechanism::Job, &job, grace);
    ev.result("A-03", scenario, "stop", outcome.label(), &outcome.reason());
    let defined = is_proven(&outcome)
        || matches!(
            outcome,
            StopOutcome::Unknown(StopReason::GraceExpired { .. })
        );
    ev.assert(scenario, "stop.defined", defined, &outcome.reason());
    assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-03", scenario);
    h.finish_tree(tree);
}

fn a03_grace_unset(h: &mut Harness, ev: &mut Evidence) {
    grace_scenario(h, ev, "a03-grace-unset", None);
}

fn a03_grace_zero(h: &mut Harness, ev: &mut Evidence) {
    grace_scenario(h, ev, "a03-grace-zero", Some(Duration::ZERO));
}

fn a04_breakaway_denied(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a04-breakaway-denied";
    let options = TreeOptions {
        child: true,
        child_breakaway: true,
        wait_for_assign: true,
        ..Default::default()
    };
    let Ok((tree, job)) = h.start_tree(&options, Some(0)) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    ev.result(
        "A-04",
        scenario,
        "stop",
        "breakaway-attempt",
        &format!("spawn-error={:?}", tree.child_spawn_error),
    );
    ev.assert(
        scenario,
        "breakaway.denied-by-job",
        tree.child_spawn_error.is_some() && tree.child_pid == 0,
        &format!("{:?}", tree.child_spawn_error),
    );
    let (outcome, _) = stop(h, &tree, Mechanism::Job, &job, Some(Duration::from_secs(5)));
    ev.result("A-04", scenario, "stop", outcome.label(), &outcome.reason());
    ev.assert(
        scenario,
        "stop.proven",
        is_proven(&outcome),
        &outcome.reason(),
    );
    h.finish_tree(tree);
}

fn a04_breakaway_allowed(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a04-breakaway-allowed";
    let options = TreeOptions {
        child: true,
        child_breakaway: true,
        wait_for_assign: true,
        ..Default::default()
    };
    let Ok((tree, job)) = h.start_tree(&options, Some(win::JOB_OBJECT_LIMIT_BREAKAWAY_OK)) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    ev.result(
        "A-04",
        scenario,
        "stop",
        "breakaway-attempt",
        &format!("spawn-error={:?}", tree.child_spawn_error),
    );
    ev.assert(
        scenario,
        "breakaway.escaped-job",
        tree.child_spawn_error.is_none() && tree.child_pid != 0,
        &format!("{:?}", tree.child_spawn_error),
    );
    let (outcome, detail) = stop(h, &tree, Mechanism::Job, &job, Some(Duration::from_secs(3)));
    ev.result("A-04", scenario, "stop", outcome.label(), &outcome.reason());
    ev.note(
        "A-04",
        scenario,
        "job-list",
        &format!("{:?}", detail.job_list),
    );
    for line in &detail.outside_job {
        ev.note("A-04", scenario, "outside-job", line);
    }
    for line in &detail.not_owned {
        ev.note("A-04", scenario, "not-owned", line);
    }
    for line in &detail.walked {
        ev.note("A-04", scenario, "walked", line);
    }
    ev.assert(
        scenario,
        "stop.unknown-when-descendant-escaped",
        matches!(outcome, StopOutcome::Unknown(StopReason::Breakaway { .. })),
        &outcome.reason(),
    );
    if let StopOutcome::Unknown(reason) = &outcome {
        record_a04("a04-breakaway-allowed", reason);
    }
    assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-04", scenario);
    h.finish_tree(tree);
}

/// A job that failed at `stage` must give its own reason, and the tree must still be
/// reported as running so that nothing is left behind silently.
fn failed_job_scenario(
    h: &mut Harness,
    ev: &mut Evidence,
    scenario: &'static str,
    job: Result<OwnedHandle, (JobStage, u32)>,
) {
    let Ok((tree, _)) = h.start_tree(
        &TreeOptions {
            child: true,
            ..Default::default()
        },
        None,
    ) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    let failed = job.as_ref().err().copied();
    ev.assert(
        scenario,
        "job.failed",
        failed.is_some(),
        &format!("{failed:?}"),
    );
    let (outcome, _) = stop(
        h,
        &tree,
        Mechanism::Job,
        &Some(job),
        Some(Duration::from_secs(2)),
    );
    let reason = match &outcome {
        StopOutcome::Unknown(reason) => Some(reason.clone()),
        StopOutcome::Proven { .. } => None,
    };
    ev.result("A-04", scenario, "stop", outcome.label(), &outcome.reason());
    ev.assert(
        scenario,
        "stop.unknown-without-touching-tree",
        reason.is_some(),
        &outcome.reason(),
    );
    let survivors = h.survivors(&tree.expected);
    ev.note(
        "A-04",
        scenario,
        "survivors-after-failed-job",
        &format!("{survivors:?}"),
    );
    ev.assert(
        scenario,
        "stop.failure-reports-tree-as-running",
        !survivors.is_empty(),
        &format!("{survivors:?}"),
    );
    if let Some(reason) = reason {
        record_a04(scenario, &reason);
    }
    assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-04", scenario);
    h.finish_tree(tree);
}

fn a04_job_create_failed(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a04-job-create-failed";
    // A name whose parent directory does not exist makes CreateJobObjectW fail for a
    // real reason. The process handle is null, so even if the call unexpectedly
    // succeeded nothing could be assigned, least of all this process.
    let missing = format!("Local\\octog-poc-missing-{}\\job", h.nonce);
    let job = h.create_job(0, Some(&missing), std::ptr::null_mut());
    failed_job_scenario(h, ev, scenario, job);
}

fn a04_job_assign_failed(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a04-job-assign-failed";
    // The job is created for real; the assignment receives an event handle, not a process.
    let blocker = win::create_event("Local\\octog-poc-assign-blocker");
    let job = match &blocker {
        Ok(blocker) => h.create_job(0, None, blocker.raw()),
        Err(code) => Err((JobStage::Create, *code)),
    };
    failed_job_scenario(h, ev, scenario, job);
}

fn a04_reasons_distinct(_h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a04-reasons-distinct";
    let reasons = A04_REASONS
        .lock()
        .map(|reasons| reasons.clone())
        .unwrap_or_default();
    for (name, reason) in &reasons {
        ev.note("A-04", scenario, name, reason);
    }
    let distinct: BTreeSet<String> = reasons
        .iter()
        .map(|(_, reason)| reason.split('(').next().unwrap_or(reason).to_string())
        .collect();
    ev.assert(
        scenario,
        "errors.four-recorded",
        reasons.len() == 4,
        &reasons.len().to_string(),
    );
    ev.assert(
        scenario,
        "errors.four-distinct",
        distinct.len() == 4,
        &distinct.len().to_string(),
    );
}

fn a04_kill_failed(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a04-kill-failed";
    let Ok((tree, _)) = h.start_tree(
        &TreeOptions {
            child: true,
            ..Default::default()
        },
        None,
    ) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    let (outcome, _) = h.stop(
        tree.pid,
        &tree.expected,
        Mechanism::Enumerate,
        None,
        Some(Duration::from_secs(2)),
        &RealClock::start(),
        &never,
        win::SYNCHRONIZE,
    );
    ev.result("A-04", scenario, "stop", outcome.label(), &outcome.reason());
    ev.assert(
        scenario,
        "stop.terminate-failed",
        matches!(
            outcome,
            StopOutcome::Unknown(StopReason::TerminateFailed { .. })
        ),
        &outcome.reason(),
    );
    if let StopOutcome::Unknown(reason) = &outcome {
        record_a04("a04-kill-failed", reason);
    }
    assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-04", scenario);
    h.finish_tree(tree);
}

fn a07_pid_reuse(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a07-pid-reuse";
    let Ok((tree, _)) = h.start_tree(&TreeOptions::default(), None) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    let record = h.record_of(&tree);
    // Keep the worker handle open after exit. The record below simulates PID reuse.
    h.write("stop.worker.flag", "stop\n");
    let exited = tree
        .worker
        .as_ref()
        .is_some_and(|w| win::is_signaled(w.as_raw_handle(), 10_000).unwrap_or(false));
    ev.assert(scenario, "worker.exited", exited, "");
    let decoy = h.spawn(&[
        "grandchild",
        h.dir.to_str().unwrap_or_default(),
        "--lifetime-ms",
        "20000",
    ]);
    let mut decoy = match decoy {
        Ok(decoy) => decoy,
        Err(_) => {
            ev.assert(scenario, "decoy.started", false, "spawn failed");
            h.finish_tree(tree);
            return;
        }
    };
    h.track(decoy.id());
    h.wait_for("grandchild.pid", Duration::from_secs(10));
    let decoy_pid = h
        .kv("grandchild.pid")
        .get("grandchild")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    // Simulated reuse: the record's number now belongs to the decoy.
    let reused = IdentityRecord {
        pid: decoy_pid,
        creation: record.creation,
        event: record.event.clone(),
    };
    let by_creation = identity::check_creation_time(&reused);
    let by_pid = identity::check_pid_only(&reused);
    let witness = identity::check_named_object(&reused);
    ev.result(
        "A-07",
        scenario,
        "identity",
        &format!("creation-time={}", by_creation.label()),
        &by_creation.reason(),
    );
    ev.result(
        "A-07",
        scenario,
        "identity",
        &format!("pid-only={}", by_pid.label()),
        &by_pid.reason(),
    );
    ev.result(
        "A-07",
        scenario,
        "identity",
        &format!("named-object={}", witness.label()),
        "",
    );
    ev.assert(
        scenario,
        "identity.decoy-is-not-the-recorded-process",
        decoy_pid != 0 && decoy_pid != tree.pid,
        &decoy_pid.to_string(),
    );
    ev.assert(
        scenario,
        "identity.creation-time-not-proven-on-pid-reuse",
        by_creation == IdentityOutcome::Mismatch,
        by_creation.label(),
    );
    ev.assert(
        scenario,
        "identity.pid-only-accepts-the-decoy",
        by_pid == IdentityOutcome::Proven,
        by_pid.label(),
    );
    ev.assert(
        scenario,
        "identity.named-object-gone",
        matches!(witness, Witness::Gone(_)),
        &witness.label(),
    );
    // A restarted supervisor reads the record from disk and compares again.
    h.write(
        "record.txt",
        &format!(
            "pid={}\ncreation={}\nevent=\n",
            decoy_pid,
            record.creation.unwrap_or(0)
        ),
    );
    if let Ok(lines) = crate::harness::resume_in_new_process(h, false) {
        let outcome = field(&lines, "creation", "outcome");
        ev.result(
            "A-07",
            scenario,
            "identity",
            &format!("resumed-creation-time={}", outcome.unwrap_or("?")),
            field(&lines, "creation", "reason").unwrap_or(""),
        );
        ev.assert(
            scenario,
            "identity.resumed-not-proven-on-pid-reuse",
            outcome == Some("mismatch"),
            outcome.unwrap_or("?"),
        );
    } else {
        ev.assert(
            scenario,
            "identity.resumed-not-proven-on-pid-reuse",
            false,
            "resume failed",
        );
    }
    let _ = decoy.kill();
    let _ = decoy.wait();
    h.finish_tree(tree);
}

fn a09_restart_identity(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a09-restart-identity";
    let Ok((tree, _)) = h.start_tree(&TreeOptions::default(), None) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    let record = h.record_of(&tree);
    h.write(
        "record.txt",
        &format!(
            "pid={}\ncreation={}\nevent={}\n",
            record.pid,
            record.creation.unwrap_or(0),
            record.event.clone().unwrap_or_default()
        ),
    );
    let Ok(lines) = crate::harness::resume_in_new_process(h, false) else {
        ev.assert(scenario, "resume.ran", false, "resume failed");
        h.finish_tree(tree);
        return;
    };
    let creation = field(&lines, "creation", "outcome").unwrap_or("?");
    let witness = crate::harness::value(&lines, "witness");
    let handle = field(&lines, "handle", "outcome").unwrap_or("?");
    ev.result(
        "A-09",
        scenario,
        "identity",
        &format!("resumed-creation-time={creation}"),
        "",
    );
    ev.result(
        "A-09",
        scenario,
        "identity",
        &format!("resumed-named-object={}", witness.unwrap_or("?")),
        "",
    );
    ev.result(
        "A-09",
        scenario,
        "identity",
        &format!("resumed-handle={handle}"),
        "",
    );
    ev.assert(
        scenario,
        "identity.resumed-creation-time-proven",
        creation == "proven",
        creation,
    );
    ev.assert(
        scenario,
        "identity.resumed-named-object-held",
        witness == Some("held"),
        witness.unwrap_or("?"),
    );
    ev.assert(
        scenario,
        "identity.resumed-handle-has-no-record",
        handle == "unknown",
        handle,
    );
    // Once the worker has exited, the same record no longer proves anything.
    h.write("stop.worker.flag", "stop\n");
    let exited = tree
        .worker
        .as_ref()
        .is_some_and(|w| win::is_signaled(w.as_raw_handle(), 10_000).unwrap_or(false));
    ev.assert(scenario, "worker.exited", exited, "");
    if let Ok(lines) = crate::harness::resume_in_new_process(h, false) {
        let creation = field(&lines, "creation", "outcome").unwrap_or("?");
        ev.result(
            "A-09",
            scenario,
            "identity",
            &format!("after-exit-creation-time={creation}"),
            field(&lines, "creation", "reason").unwrap_or(""),
        );
        let state = value(&lines, "state").unwrap_or("?");
        ev.result(
            "A-09",
            scenario,
            "identity",
            &format!("after-exit-state={state}"),
            "",
        );
        // The record still names the same process object if one is open; what matters is
        // that nothing of it runs any more.
        ev.assert(
            scenario,
            "identity.resumed-sees-no-live-worker-after-exit",
            state.starts_with("exited") || state.starts_with("gone"),
            state,
        );
    }
    h.finish_tree(tree);
}

fn a09_crash_no_holder(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a09-crash-no-holder";
    crash_scenario(h, ev, scenario, false);
}

fn a09_crash_with_holder(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a09-crash-with-holder";
    crash_scenario(h, ev, scenario, true);
}

fn crash_scenario(h: &mut Harness, ev: &mut Evidence, scenario: &str, with_holder: bool) {
    let dir = h.dir.to_str().unwrap_or_default().to_string();
    let nonce = h.nonce.clone();
    // The subject creates the job, so it starts first; a holder can only open the job
    // after the subject exists. The holder's own wait for the job is bounded and recorded.
    let mut subject = match h.spawn(&["crash-subject", &dir, "--nonce", &nonce]) {
        Ok(subject) => subject,
        Err(_) => {
            ev.assert(scenario, "subject.started", false, "spawn failed");
            return;
        }
    };
    let ready = h.wait_for("subject.ready", Duration::from_secs(45));
    ev.assert(scenario, "subject.ready", ready, "");
    let mut holder = None;
    if with_holder {
        const HOLDER_WAIT_MS: u64 = 10_000;
        holder = h
            .spawn(&[
                "job-holder",
                &dir,
                "--nonce",
                &nonce,
                "--wait-ms",
                &HOLDER_WAIT_MS.to_string(),
            ])
            .ok();
        h.wait_for(
            "holder.ready",
            Duration::from_millis(HOLDER_WAIT_MS + 5_000),
        );
        let status = h.kv("holder.ready");
        let opened = status.get("opened").is_some_and(|v| v == "1");
        ev.note(
            "A-09",
            scenario,
            "holder-wait-ms",
            &HOLDER_WAIT_MS.to_string(),
        );
        ev.note(
            "A-09",
            scenario,
            "holder-status",
            &format!(
                "opened={:?} waited-ms={:?}",
                status.get("opened"),
                status.get("waited-ms")
            ),
        );
        ev.assert(
            scenario,
            "holder.opened-job",
            opened,
            status
                .get("opened")
                .map_or("no holder.ready", String::as_str),
        );
    }
    let info = h.kv("subject.ready");
    let number = |key: &str| info.get(key).and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut expected = BTreeSet::new();
    for pid in [number("worker"), number("child"), number("grandchild")] {
        h.track(pid);
        if pid != 0 {
            expected.insert(pid);
        }
    }
    h.write("crash.now", "crash\n");
    let code = h.wait_role(&mut subject, Duration::from_secs(20));
    ev.note(
        "A-09",
        scenario,
        "subject-exit-code",
        &code.map_or("none".to_string(), |c| c.to_string()),
    );
    ev.assert(
        scenario,
        "subject.crashed",
        code == Some(9),
        &code.map_or("none".to_string(), |c| c.to_string()),
    );

    let record = IdentityRecord {
        pid: number("worker"),
        creation: info.get("creation").and_then(|v| v.parse().ok()),
        event: Some(crate::roles::event_name(&nonce)),
    };
    if with_holder {
        std::thread::sleep(Duration::from_millis(500));
        let alive = h.survivors(&expected);
        ev.note(
            "A-09",
            scenario,
            "survivors-500ms-after-crash",
            &format!("{alive:?}"),
        );
        ev.assert(
            scenario,
            "worker.alive-while-holder-keeps-job-open",
            !alive.is_empty(),
            &format!("{alive:?}"),
        );
        // Identity after the restart, before any control action.
        h.write(
            "record.txt",
            &format!(
                "pid={}\ncreation={}\nevent={}\n",
                record.pid,
                record.creation.unwrap_or(0),
                record.event.clone().unwrap_or_default()
            ),
        );
        if let Ok(lines) = crate::harness::resume_in_new_process(h, false) {
            let creation = field(&lines, "creation", "outcome").unwrap_or("?");
            ev.result(
                "A-09",
                scenario,
                "identity",
                &format!("resumed-creation-time={creation}"),
                field(&lines, "creation", "reason").unwrap_or(""),
            );
            ev.assert(
                scenario,
                "identity.resumed-recognises-original-worker",
                creation == "proven",
                creation,
            );
        }
        if let Ok(lines) = crate::harness::resume_in_new_process(h, true) {
            let job = value(&lines, "job");
            let survivors = value(&lines, "survivors");
            ev.result(
                "A-09",
                scenario,
                "stop",
                &format!("resumed-job={}", job.unwrap_or("?")),
                "",
            );
            ev.note(
                "A-09",
                scenario,
                "resumed-job-pids",
                value(&lines, "pids").unwrap_or("?"),
            );
            ev.assert(
                scenario,
                "stop.resumed-controls-original-job",
                job == Some("open") && survivors == Some("0"),
                &format!("{job:?}/{survivors:?}"),
            );
        }
        h.write("holder.stop", "stop\n");
        if let Some(mut holder) = holder {
            let _ = h.wait_role(&mut holder, Duration::from_secs(10));
        }
    } else {
        let gone = h.wait_until_gone(&expected, Duration::from_secs(5));
        ev.result(
            "A-09",
            scenario,
            "stop",
            if gone { "proven" } else { "unknown" },
            "kill-on-job-close-after-crash",
        );
        ev.note(
            "A-09",
            scenario,
            "survivors-after-crash",
            &format!("{:?}", h.survivors(&expected)),
        );
        ev.assert(scenario, "stop.kill-on-job-close-fires-on-crash", gone, "");
        h.write(
            "record.txt",
            &format!(
                "pid={}\ncreation={}\nevent={}\n",
                record.pid,
                record.creation.unwrap_or(0),
                record.event.clone().unwrap_or_default()
            ),
        );
        if let Ok(lines) = crate::harness::resume_in_new_process(h, true) {
            let job = value(&lines, "job");
            let creation = field(&lines, "creation", "outcome").unwrap_or("?");
            ev.result(
                "A-09",
                scenario,
                "identity",
                &format!("resumed-creation-time={creation}"),
                field(&lines, "creation", "reason").unwrap_or(""),
            );
            ev.result(
                "A-09",
                scenario,
                "stop",
                &format!("resumed-job={}", job.unwrap_or("?")),
                "",
            );
            let state = value(&lines, "state").unwrap_or("?");
            ev.result(
                "A-09",
                scenario,
                "identity",
                &format!("resumed-state={state}"),
                "",
            );
            ev.assert(
                scenario,
                "identity.resumed-sees-no-live-worker-after-crash",
                state.starts_with("exited") || state.starts_with("gone"),
                state,
            );
            ev.assert(
                scenario,
                "stop.resumed-cannot-open-job",
                job.is_some_and(|job| job.starts_with("err")),
                job.unwrap_or("?"),
            );
        }
        let (left, _skipped) = h.reclaim(&expected);
        ev.assert(
            scenario,
            "stop.reclaim-leaves-nothing",
            left.is_empty(),
            &format!("{left:?}"),
        );
    }
}

fn a09_handle_close(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a09-handle-close";
    let Ok((tree, job)) = h.start_tree(
        &TreeOptions {
            child: true,
            wait_for_assign: true,
            ..Default::default()
        },
        Some(win::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE),
    ) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    let gone = {
        // Closing the last job handle is the only stop action in this scenario.
        drop(job);
        h.wait_until_gone(&tree.expected, Duration::from_secs(5))
    };
    ev.result(
        "A-09",
        scenario,
        "stop",
        if gone { "proven" } else { "unknown" },
        "kill-on-job-close-on-handle-close",
    );
    ev.note(
        "A-09",
        scenario,
        "survivors-after-handle-close",
        &format!("{:?}", h.survivors(&tree.expected)),
    );
    ev.assert(scenario, "stop.kill-on-job-close-fires-on-close", gone, "");
    let record = h.record_of(&tree);
    let by_pid = identity::check_creation_time(&IdentityRecord {
        pid: record.pid,
        creation: record.creation,
        event: None,
    });
    ev.result(
        "A-09",
        scenario,
        "identity",
        &format!("creation-time-by-pid={}", by_pid.label()),
        &by_pid.reason(),
    );
    let state = identity::process_state(tree.pid).label();
    ev.note("A-09", scenario, "worker-state", &state);
    ev.assert(
        scenario,
        "identity.worker-not-running-after-handle-close",
        !identity::process_state(tree.pid).is_running(),
        &state,
    );
    h.finish_tree(tree);
}

fn a09_cancel_during_stop(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a09-cancel-during-stop";
    let Ok((tree, _)) = h.start_tree(&TreeOptions::default(), None) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    h.write("cancel.flag", "cancel\n");
    let cancel_path = h.path("cancel.flag");
    let cancelled = move || cancel_path.exists();
    let (outcome, detail) = h.stop(
        tree.pid,
        &tree.expected,
        Mechanism::RequestOnly,
        None,
        Some(Duration::from_secs(5)),
        &RealClock::start(),
        &cancelled,
        KILL,
    );
    ev.result("A-09", scenario, "stop", outcome.label(), &outcome.reason());
    ev.note("A-09", scenario, "stop-ms", &detail.elapsed_ms.to_string());
    ev.assert(
        scenario,
        "stop.cancelled-without-claim",
        matches!(outcome, StopOutcome::Unknown(StopReason::Cancelled)) && detail.elapsed_ms < 1_000,
        &outcome.reason(),
    );
    assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-09", scenario);
    h.finish_tree(tree);
}

fn a09_grace_expiry(h: &mut Harness, ev: &mut Evidence) {
    let scenario = "a09-grace-expiry";
    let Ok((tree, _)) = h.start_tree(&TreeOptions::default(), None) else {
        ev.assert(scenario, "tree.ready", false, "worker not ready");
        return;
    };
    let (outcome, detail) = h.stop(
        tree.pid,
        &tree.expected,
        Mechanism::RequestOnly,
        None,
        Some(Duration::from_millis(1_000)),
        &RealClock::start(),
        &never,
        KILL,
    );
    ev.result("A-09", scenario, "stop", outcome.label(), &outcome.reason());
    ev.note("A-09", scenario, "stop-ms", &detail.elapsed_ms.to_string());
    ev.assert(
        scenario,
        "stop.grace-expired",
        matches!(
            outcome,
            StopOutcome::Unknown(StopReason::GraceExpired { .. })
        ) && detail.elapsed_ms >= 1_000,
        &outcome.reason(),
    );
    assert_claim_matches_survivors(h, &tree, &outcome, ev, "A-09", scenario);
    h.finish_tree(tree);
}

fn a10_deep_tree(h: &mut Harness, ev: &mut Evidence) {
    const DEPTH: u64 = 3;
    const BRANCH: u64 = 3;
    const COUNT: usize = 40;
    for mechanism in [Mechanism::Job, Mechanism::Enumerate, Mechanism::Taskkill] {
        let scenario = format!("a10-deep-tree-{}", mechanism.name());
        // Each measurement gets its own tree; the previous tree's pid files must not
        // be counted as part of it.
        h.reset_tree_files();
        let dir = h.dir.to_str().unwrap_or_default().to_string();
        let mut args = vec![
            "node".to_string(),
            dir,
            "--depth".to_string(),
            DEPTH.to_string(),
            "--branch".to_string(),
            BRANCH.to_string(),
        ];
        if mechanism == Mechanism::Job {
            args.push("--wait-for-assign".to_string());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let Ok(mut root) = h.spawn(&refs) else {
            ev.assert(&scenario, "tree.started", false, "spawn failed");
            continue;
        };
        let root_pid = root.id();
        h.track(root_pid);
        let job = if mechanism == Mechanism::Job {
            let job = h.create_job(0, None, root.as_raw_handle());
            h.write("assigned.flag", "assigned\n");
            Some(job)
        } else {
            None
        };
        let expected = h.deep_tree_pids(COUNT, Duration::from_secs(90));
        ev.note("A-10", &scenario, "processes", &expected.len().to_string());
        ev.assert(
            &scenario,
            "tree.has-40-processes",
            expected.len() == COUNT,
            &expected.len().to_string(),
        );
        let (outcome, detail) = h.stop(
            root_pid,
            &expected,
            mechanism,
            as_input(&job),
            Some(Duration::from_secs(30)),
            &RealClock::start(),
            &never,
            KILL,
        );
        ev.result(
            "A-10",
            &scenario,
            "stop",
            outcome.label(),
            &outcome.reason(),
        );
        ev.note("A-10", &scenario, "stop-ms", &detail.elapsed_ms.to_string());
        ev.note(
            "A-10",
            &scenario,
            "handles-or-pids-touched",
            &detail.touched.to_string(),
        );
        ev.note(
            "A-10",
            &scenario,
            "enumerated",
            &detail.enumerated.len().to_string(),
        );
        for line in &detail.outside_job {
            ev.note("A-10", &scenario, "outside-job", line);
        }
        for line in &detail.not_owned {
            ev.note("A-10", &scenario, "not-owned", line);
        }
        for line in &detail.walked {
            ev.note("A-10", &scenario, "walked", line);
        }
        ev.assert(
            &scenario,
            "stop.proven",
            is_proven(&outcome),
            &outcome.reason(),
        );
        ev.assert(
            &scenario,
            "stop.within-upper-bound",
            detail.elapsed_ms < 30_000,
            &detail.elapsed_ms.to_string(),
        );
        let (left, _skipped) = h.reclaim(&expected);
        ev.assert(
            &scenario,
            "stop.reclaim-leaves-nothing",
            left.is_empty(),
            &format!("{left:?}"),
        );
        let _ = root.wait();
    }
}

/// Runs the selected scenarios, or all of them, and returns the process exit code.
pub fn run(args: &[String]) -> i32 {
    let mut selected: Vec<&str> = Vec::new();
    let mut evidence_path: Option<std::path::PathBuf> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--scenario"
            && let Some(name) = args.next()
        {
            selected.push(name);
        } else if arg == "--evidence" {
            evidence_path = args.next().map(std::path::PathBuf::from);
        }
    }
    // The aggregate needs all four observations in this process. The scenario table
    // runs each probe once, in order, even when it was also selected explicitly.
    if selected.contains(&"a04-reasons-distinct") {
        selected.extend([
            "a04-breakaway-allowed",
            "a04-job-create-failed",
            "a04-job-assign-failed",
            "a04-kill-failed",
        ]);
    }
    let unknown: Vec<&str> = selected
        .iter()
        .copied()
        .filter(|name| !SCENARIOS.iter().any(|(known, _)| known == name))
        .collect();
    if !unknown.is_empty() {
        eprintln!("unknown scenario(s): {}", unknown.join(", "));
        return 2;
    }
    let mut ev = Evidence::open(evidence_path.as_deref());
    crate::report::write_environment(&mut ev);
    ev.header("prototype", "windows-process-identity (octog/octog#67)");
    for (name, scenario) in SCENARIOS {
        if !selected.is_empty() && !selected.contains(name) {
            continue;
        }
        let mut harness = Harness::new(name);
        scenario(&mut harness, &mut ev);
        drop(harness);
    }
    ev.finish();
    if ev.failed == 0 { 0 } else { 1 }
}
