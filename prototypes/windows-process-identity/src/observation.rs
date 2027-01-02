// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Process observations that can be checked without a live Windows process table.

use std::collections::{BTreeMap, BTreeSet};

/// What opening and waiting on a process tells us about its liveness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessState {
    Running,
    Exited(u32),
    Gone(u32),
    Unopenable(u32),
}

impl ProcessState {
    /// With fixed access flags, error 87 is the missing-PID case for worker PIDs.
    /// PID 0 is special: Windows rejects it even though the idle process exists.
    pub fn open_failed(pid: u32, code: u32) -> Self {
        const ERROR_INVALID_PARAMETER: u32 = 87;
        if pid != 0 && code == ERROR_INVALID_PARAMETER {
            Self::Gone(code)
        } else {
            Self::Unopenable(code)
        }
    }

    /// Preserve the original Windows error code in the evidence.
    pub fn label(&self) -> String {
        match self {
            Self::Running => "running".to_string(),
            Self::Exited(code) => format!("exited({code})"),
            Self::Gone(code) => format!("gone({code})"),
            Self::Unopenable(code) => format!("unopenable({code})"),
        }
    }

    /// A process that cannot be opened for a reason other than "no such process" may still
    /// be alive, so it counts as running.
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running | Self::Unopenable(_))
    }
}

/// The raw parent walk remains visible even when a branch is excluded from confirmation.
pub struct Walk {
    pub touched: BTreeMap<u32, Option<u64>>,
    pub members: BTreeSet<u32>,
}

/// Walk a snapshot of (pid, parent pid) pairs, querying only reachable processes.
pub fn descendants(
    root: u32,
    root_creation: Option<u64>,
    edges: impl Iterator<Item = (u32, u32)>,
    mut created: impl FnMut(u32) -> Option<u64>,
) -> Walk {
    let mut children = BTreeMap::<u32, Vec<u32>>::new();
    for (pid, parent) in edges {
        children.entry(parent).or_default().push(pid);
    }
    let mut touched = BTreeMap::from([(root, created(root))]);
    let mut members = BTreeSet::from([root]);
    let mut pending = vec![root];
    while let Some(parent) = pending.pop() {
        for &pid in children.get(&parent).into_iter().flatten() {
            if touched.contains_key(&pid) {
                continue;
            }
            let creation = created(pid);
            touched.insert(pid, creation);
            pending.push(pid);
            // An older process belongs to a previous use of the PID. Its entire
            // branch is diagnostic only, including children born after this root.
            let older = creation
                .zip(root_creation)
                .is_some_and(|(time, start)| time < start);
            if members.contains(&parent) && !older {
                members.insert(pid);
            }
        }
    }
    Walk { touched, members }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reused_parent_pid_keeps_the_old_branch_only_in_diagnostics() {
        // PID 2 predates the current root, but its child 3 was born later.
        let edges = [(3, 2), (2, 1), (4, 1), (5, 4), (6, 1), (1, 6), (7, 8)];
        let times = [None, Some(10), Some(9), Some(12), Some(10), Some(11), None];
        let walk = descendants(1, Some(10), edges.into_iter(), |pid| times[pid as usize]);
        assert_eq!(walk.touched.len(), 6);
        assert_eq!(walk.touched[&2], Some(9));
        assert_eq!(walk.touched[&3], Some(12));
        assert_eq!(walk.members, BTreeSet::from([1, 4, 5, 6]));
    }

    #[test]
    fn missing_root_creation_cannot_exclude_any_branch() {
        let walk = descendants(1, None, [(2, 1), (3, 2)].into_iter(), |_| Some(1));
        assert_eq!(walk.members, BTreeSet::from([1, 2, 3]));
    }

    #[test]
    fn open_failures_are_not_exit_evidence_unless_the_pid_is_absent() {
        let denied = ProcessState::open_failed(42, 5);
        assert_eq!(denied, ProcessState::Unopenable(5));
        assert!(denied.is_running());
        assert_eq!(denied.label(), "unopenable(5)");
        assert!(ProcessState::open_failed(42, 8).is_running());
        assert!(ProcessState::open_failed(0, 87).is_running());
        assert_eq!(ProcessState::open_failed(42, 87), ProcessState::Gone(87));
        assert!(!ProcessState::Gone(87).is_running());
        assert!(ProcessState::Running.is_running());
        assert!(!ProcessState::Exited(0).is_running());
    }
}
