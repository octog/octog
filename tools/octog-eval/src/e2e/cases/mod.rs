// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! The cases of the acceptance matrix.
//!
//! Every case runs the real binary inside its own temporary root and returns evidence lines.
//! A case fails by returning an [`E2eError`] whose message names the assertion that did not
//! hold and whose detail carries the observed exit status, output, file or process state.

pub mod child_provider;
pub mod run_path;
pub mod service;

use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use crate::e2e::sandbox::{CaseRoot, Launched, http_get, wait_healthy};
use crate::e2e::{Context, E2eError};

/// How long a case waits for the service to answer `/healthz` on a cold start.
pub const START_LIMIT: Duration = Duration::from_secs(120);

/// Starts the service (the no-argument binary) for `root`.
///
/// `extra` is applied after the bind address, so a case may override any variable.
pub fn start_service(
    context: &Context,
    root: &CaseRoot,
    settings: Option<&Path>,
    extra: &[(&str, &str)],
    port: u16,
) -> Result<Launched, E2eError> {
    let mut env = root.environment(settings, &[]);
    env.insert(
        "OCTOG_SERVICE_BIND".to_string(),
        format!("127.0.0.1:{port}"),
    );
    for (name, value) in extra {
        env.insert(name.to_string(), value.to_string());
    }
    Launched::start(&context.executables.octog, &[], &env, root.path())
}

/// Waits for `/healthz` and returns its JSON body.
pub fn healthy(port: u16, process: &mut Launched) -> Result<Value, E2eError> {
    let body = wait_healthy(port, process, START_LIMIT).ok_or_else(|| {
        let (_, stderr) = process.captured();
        E2eError::new(
            "health",
            "the service did not answer /healthz",
            &format!(
                "exit {:?}; stderr: {}",
                process.try_exit().map(|status| status.to_string()),
                truncate(&stderr)
            ),
        )
    })?;
    serde_json::from_str(&body).map_err(|error| {
        E2eError::new(
            "health",
            "/healthz did not answer JSON",
            &format!("{error}: {}", truncate(&body)),
        )
    })
}

/// Reads the `boot_id` of a `/healthz` body.
pub fn boot_id(health: &Value) -> String {
    health["boot_id"].as_str().unwrap_or("").to_string()
}

/// Asserts that `text` holds no panic message: a boundary value must produce a defined result.
pub fn assert_no_panic(text: &str) -> Result<(), E2eError> {
    if text.contains("panicked at") {
        return Err(E2eError::new(
            "panic",
            "the binary panicked",
            &truncate(text),
        ));
    }
    Ok(())
}

/// The pid recorded in the data-directory lease, or `None` when no lease file exists.
pub fn lease_pid(root: &CaseRoot) -> Option<u32> {
    let text = std::fs::read_to_string(root.data.join("octog.lock")).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|pid| u32::try_from(pid).ok())
}

/// Asserts that the lease file is absent, as it must be after a clean stop.
pub fn assert_lease_released(root: &CaseRoot) -> Result<(), E2eError> {
    if root.data.join("octog.lock").exists() {
        return Err(E2eError::new(
            "lease",
            "the data-directory lease was not released on shutdown",
            "octog.lock still exists after the binary exited",
        ));
    }
    Ok(())
}

/// Stops the service with SIGINT and returns its captured exit; the status must be exit 0.
pub fn stop_clean(process: Launched) -> Result<crate::e2e::sandbox::Captured, E2eError> {
    process.signal("INT")?;
    let captured = process.finish()?;
    if !captured.status.success() {
        return Err(E2eError::new(
            "stop",
            "the service did not stop cleanly on SIGINT",
            &format!(
                "{}; stderr: {}",
                captured.outcome(),
                truncate(&captured.stderr)
            ),
        ));
    }
    Ok(captured)
}

/// Issues one `GET` and returns the status code and body, or an error naming the path.
pub fn get(port: u16, path: &str) -> Result<(u16, String), E2eError> {
    http_get(port, path).ok_or_else(|| E2eError::new("http", "no answer", path))
}

/// Asserts that `condition` holds, or fails with `message` and `detail`.
pub fn check(condition: bool, message: &str, detail: &str) -> Result<(), E2eError> {
    if condition {
        Ok(())
    } else {
        Err(E2eError::new("assert", message, detail))
    }
}

/// Bounds a captured output for an evidence line.
pub fn truncate(text: &str) -> String {
    const LIMIT: usize = 600;
    let text = text.trim();
    if text.len() <= LIMIT {
        return text.to_string();
    }
    let mut end = LIMIT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Asserts the post-run invariants shared by every case: the home directory holds no data
/// directory and every fake-bridge pid is gone.
pub fn assert_clean(root: &CaseRoot, pids: &[u32]) -> Result<Vec<String>, E2eError> {
    root.assert_home_clean()?;
    let residual = crate::e2e::sandbox::residual_pids(pids);
    for pid in &residual {
        crate::e2e::sandbox::kill_pid(*pid);
    }
    check(
        residual.is_empty(),
        "a process of the fake ACP executable survived the binary",
        &format!("pids still alive: {residual:?}"),
    )?;
    Ok(vec![
        "home directory holds no .octog, .claude, .codex or .npm entry".to_string(),
        format!("no residual process among {} recorded pid(s)", pids.len()),
    ])
}
