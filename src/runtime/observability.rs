// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Phase 7 sanitized observability export.
//!
//! This module deliberately exposes stable strings rather than structured event objects: callers
//! that need typed data already have [`RuntimeSnapshot`], while exporters and audits need one
//! deterministic, grep-friendly format.

use crate::contracts::monitoring::RuntimeSnapshot;

/// A sanitized structured event that can be emitted by the normal `tracing` pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredEvent {
    event: &'static str,
    outcome: &'static str,
}

impl StructuredEvent {
    /// Creates an event with stable machine-readable fields.
    pub fn new(event: &'static str, outcome: &'static str) -> Self {
        Self { event, outcome }
    }

    /// Stable event name.
    pub fn event(&self) -> &'static str {
        self.event
    }

    /// Stable event outcome.
    pub fn outcome(&self) -> &'static str {
        self.outcome
    }
}

/// Deterministic, machine-readable metrics export.
///
/// Labels are restricted to snapshot values that are already sanitized. No prompt, model output,
/// credential, token, or path is accepted by this API. The output ends with a line feed, as the
/// Prometheus text format 0.0.4 requires of the last line.
pub fn export_metrics(snapshot: &RuntimeSnapshot) -> String {
    let mut lines = Vec::new();
    for count in &snapshot.tasks.counts {
        lines.push(format!(
            "octog_tasks_total{{status=\"{}\"}} {}",
            count.status.as_str(),
            count.count
        ));
    }
    lines.push(format!(
        "octog_queue_pending_submissions {}",
        snapshot.queue.pending_submissions
    ));
    lines.push(format!("octog_queue_queued {}", snapshot.queue.queued));
    lines.push(format!("octog_queue_running {}", snapshot.queue.running));
    lines.push(format!(
        "octog_resources_held {}",
        snapshot.queue.held_resources
    ));
    for (index, capacity) in snapshot.queue.capacity.iter().enumerate() {
        lines.push(format!(
            "octog_queue_capacity{{tier=\"{index}\"}} {capacity}"
        ));
    }
    for engine in &snapshot.engines.registered {
        lines.push(format!("octog_engines_registered{{engine=\"{engine}\"}} 1"));
    }
    for engine in &snapshot.engines.preferred {
        lines.push(format!("octog_engines_preferred{{engine=\"{engine}\"}} 1"));
    }
    for engine in &snapshot.engines.fallback {
        lines.push(format!("octog_engines_fallback{{engine=\"{engine}\"}} 1"));
    }
    let mut body = lines.join("\n");
    body.push('\n');
    body
}

/// Deterministic, sanitized audit export for lifecycle events.
pub fn export_audit(event: &StructuredEvent, task_id: Option<&str>) -> String {
    let task = task_id
        .map(sanitize_label)
        .unwrap_or_else(|| "none".to_string());
    format!(
        "event=\"{}\" outcome=\"{}\" task_id=\"{}\"",
        event.event, event.outcome, task
    )
}

/// Escapes backslashes, quotes, and newlines so a label cannot terminate its quoted context.
pub fn sanitize_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
