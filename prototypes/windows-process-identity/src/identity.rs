// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Sub-clause one: process identity against PID reuse.
//!
//! A record is proven to name the process it was written for only when an identity source
//! that is not the PID is read again and compares equal. Everything else is `Mismatch` (the
//! PID now names a process with a different identity) or `Unknown` with the reason.

use std::fmt;

use crate::observation::ProcessState;
use crate::win::{self, Handle, PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityOutcome {
    Proven,
    Mismatch,
    Unknown(IdentityReason),
}

impl IdentityOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Mismatch => "mismatch",
            Self::Unknown(_) => "unknown",
        }
    }

    pub fn reason(&self) -> String {
        match self {
            Self::Proven | Self::Mismatch => String::new(),
            Self::Unknown(reason) => reason.to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityReason {
    ProcessNotOpenable(u32),
    SourceUnreadable(&'static str, u32),
    NoRecord(&'static str),
}

impl fmt::Display for IdentityReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessNotOpenable(code) => write!(f, "process-not-openable({code})"),
            Self::SourceUnreadable(source, code) => write!(f, "source-unreadable({source},{code})"),
            Self::NoRecord(source) => write!(f, "no-record({source})"),
        }
    }
}

/// What a launch or a resumed supervisor knows about one worker.
#[derive(Clone, Debug, Default)]
pub struct IdentityRecord {
    pub pid: u32,
    pub creation: Option<u64>,
    pub event: Option<String>,
}

/// Identity through a process handle the supervisor has held since launch.
pub fn check_handle(handle: Handle, record: &IdentityRecord) -> IdentityOutcome {
    let Some(expected) = record.creation else {
        return IdentityOutcome::Unknown(IdentityReason::NoRecord("handle"));
    };
    match win::creation_time(handle) {
        Ok(now) if now == expected => IdentityOutcome::Proven,
        Ok(_) => IdentityOutcome::Mismatch,
        Err(code) => IdentityOutcome::Unknown(IdentityReason::SourceUnreadable("handle", code)),
    }
}

/// Identity through the process creation time read by PID.
pub fn check_creation_time(record: &IdentityRecord) -> IdentityOutcome {
    let process =
        match win::open_process(record.pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) {
            Ok(process) => process,
            Err(code) => return IdentityOutcome::Unknown(IdentityReason::ProcessNotOpenable(code)),
        };
    let Some(expected) = record.creation else {
        return IdentityOutcome::Unknown(IdentityReason::NoRecord("creation-time"));
    };
    match win::creation_time(process.raw()) {
        Ok(now) => {
            let same = now == expected;
            if same {
                IdentityOutcome::Proven
            } else {
                IdentityOutcome::Mismatch
            }
        }
        Err(code) => {
            IdentityOutcome::Unknown(IdentityReason::SourceUnreadable("creation-time", code))
        }
    }
}

/// Identity through the PID alone. The prototype uses it only as the red baseline.
pub fn check_pid_only(record: &IdentityRecord) -> IdentityOutcome {
    match win::open_process(record.pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) {
        Ok(_) => IdentityOutcome::Proven,
        Err(code) => IdentityOutcome::Unknown(IdentityReason::ProcessNotOpenable(code)),
    }
}

/// A named object the worker created. It is a liveness witness: it shows that some process
/// still holds the object, not which process the record's PID names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Witness {
    Held,
    Gone(u32),
    NoRecord,
}

impl Witness {
    pub fn label(&self) -> String {
        match self {
            Self::Held => "held".to_string(),
            Self::Gone(code) => format!("gone({code})"),
            Self::NoRecord => "no-record".to_string(),
        }
    }
}

pub fn check_named_object(record: &IdentityRecord) -> Witness {
    let Some(name) = &record.event else {
        return Witness::NoRecord;
    };
    match win::open_event(name) {
        Ok(_) => Witness::Held,
        Err(code) => Witness::Gone(code),
    }
}

pub fn process_state(pid: u32) -> ProcessState {
    let process = match win::open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) {
        Ok(process) => process,
        Err(code) => return ProcessState::open_failed(pid, code),
    };
    match win::is_signaled(process.raw(), 0) {
        Ok(true) => ProcessState::Exited(win::exit_code(process.raw()).unwrap_or(u32::MAX)),
        Ok(false) => ProcessState::Running,
        Err(code) => ProcessState::Unopenable(code),
    }
}
