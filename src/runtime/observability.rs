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
/// credential, token, or path is accepted by this API. Engine labels are escaped here and
/// de-duplicated per metric, so one exposition never carries the same name and label set twice.
/// The output ends with a line feed, as the Prometheus text format 0.0.4 requires of the last
/// line.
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
    push_engine_lines(
        &mut lines,
        "octog_engines_registered",
        &snapshot.engines.registered,
    );
    push_engine_lines(
        &mut lines,
        "octog_engines_preferred",
        &snapshot.engines.preferred,
    );
    push_engine_lines(
        &mut lines,
        "octog_engines_fallback",
        &snapshot.engines.fallback,
    );
    let mut body = lines.join("\n");
    body.push('\n');
    body
}

/// Appends one `<name>{engine="<id>"} 1` line per distinct rendered label, in first-seen order.
///
/// The id is escaped so a quote or newline inside a configured id cannot terminate the label or
/// inject another exposition line. The same id may be listed by both Tracks; emitting each
/// rendered label once keeps the name and label set unique, which the text format requires.
/// De-duplication keys on the rendered value so it never depends on the escaper being injective.
fn push_engine_lines(lines: &mut Vec<String>, name: &str, engines: &[String]) {
    let mut seen: Vec<String> = Vec::new();
    for engine in engines {
        let label = sanitize_label(engine);
        if seen.contains(&label) {
            continue;
        }
        seen.push(label.clone());
        lines.push(format!("{name}{{engine=\"{label}\"}} 1"));
    }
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
