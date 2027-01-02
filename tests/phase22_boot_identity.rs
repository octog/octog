// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! B-05 / B-06 of #278 and the RFC 0269 §4b parity check: the boot identity is per process start,
//! stable inside one process, and `/healthz` reports it with the version and build commit.

mod support;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use octog::adapters::http::ProcessIdentity;
use octog::bootstrap::{BUILD_COMMIT, BUILD_COMMIT_UNKNOWN, boot_id};
use octog::contracts::errors::StorageError;
use octog::contracts::ports::ServiceHealth;
use support::{free_port, get_json, is_lower_hex, spawn, wait_healthy};
use tower::ServiceExt;

/// RFC 0269 §4b: the default `child_env` the Supervisor forwards. It is a copy on purpose: the
/// Supervisor cannot depend on octog, so this list is the single source both sides pin.
/// When you add an `ENV_*` constant to `bootstrap/config.rs`, add its variable here **and** to
/// RFC 0269 §4b; this test fails until you do.
///
/// The one exception is a constant that must never reach a child by contract:
/// `OCTOG_DEV_UNATTESTED_BRAIN` (RFC 0057 amendment 2027-01-02, octog/octog#175 T9-07) is a
/// debug-only admission switch read once at `octog run` preflight, and the amendment forbids
/// forwarding it to any child, so it is deliberately absent from the default `child_env`.
/// It is listed in `NEVER_FORWARDED` below; adding another name there needs the same
/// contract-level reason.
const RFC_0269_CHILD_ENV: &[&str] = &[
    "OCTOG_DATA_DIR",
    "OCTOG_ENGINE_CHAT",
    "OCTOG_ENGINE_TASK",
    "OCTOG_ENGINE_FALLBACK_CHAT",
    "OCTOG_ENGINE_FALLBACK_TASK",
    "OCTOG_LLM_BASE_URL",
    "OCTOG_LLM_MODEL",
    "OCTOG_LLM_API_KEY_ENV",
    "OCTOG_LLM_PROVIDER",
    "OCTOG_LLM_TASK_BASE_URL",
    "OCTOG_LLM_TASK_MODEL",
    "OCTOG_LLM_TASK_API_KEY_ENV",
    "OCTOG_LLM_TASK_PROVIDER",
    "OCTOG_SERVICE_BIND",
    "OCTOG_SERVICE_SHUTDOWN_TIMEOUT_MS",
    "OCTOG_SIGNAL_SOURCES_FILE",
];

/// `ENV_*` constants that are read by the parent only and must not be forwarded by the
/// Supervisor's default `child_env`.
const NEVER_FORWARDED: &[&str] = &["OCTOG_DEV_UNATTESTED_BRAIN"];

#[test]
fn default_child_env_equals_every_env_constant_in_config() {
    let source = include_str!("../src/bootstrap/config.rs");
    let mut constants: Vec<&str> = source
        .lines()
        .filter(|line| line.starts_with("pub const ENV_"))
        .filter_map(|line| line.split('"').nth(1))
        .filter(|name| !NEVER_FORWARDED.contains(name))
        .collect();
    constants.sort_unstable();
    let mut expected = RFC_0269_CHILD_ENV.to_vec();
    expected.sort_unstable();
    assert_eq!(
        constants, expected,
        "bootstrap/config.rs ENV_* constants and RFC 0269 §4b default child_env differ"
    );
}

#[test]
fn process_identity_is_stable_within_one_process() {
    let first = boot_id().expect("entropy");
    assert!(is_lower_hex(first, 32), "{first}");
    assert_eq!(first, boot_id().expect("entropy"));
}

#[test]
fn build_commit_is_full_hex_or_unknown() {
    assert!(
        BUILD_COMMIT_UNKNOWN == BUILD_COMMIT || is_lower_hex(BUILD_COMMIT, 40),
        "{BUILD_COMMIT}"
    );
}

struct NeverReady;

#[async_trait::async_trait]
impl ServiceHealth for NeverReady {
    async fn ready(&self) -> Result<(), StorageError> {
        Err(StorageError::Unavailable {
            reason: "not assembled in this test".to_string(),
        })
    }
}

#[tokio::test]
async fn health_router_reports_identity_and_keeps_readyz() {
    let identity = ProcessIdentity {
        version: octog::VERSION,
        commit: BUILD_COMMIT,
        boot_id: boot_id().expect("entropy"),
    };
    let router = octog::adapters::http::health_router(Arc::new(NeverReady), identity.clone());
    let response = router
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .expect("healthz");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let value: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        value,
        serde_json::json!({
            "status": "ok",
            "version": identity.version,
            "commit": identity.commit,
            "boot_id": identity.boot_id,
        })
    );

    let response = router
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .expect("readyz");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(&body[..], br#"{"ready":false}"#);
}

#[tokio::test]
async fn b05_two_starts_report_different_identities_and_an_assignment_is_adopted() {
    let first_dir = tempfile::tempdir().expect("tempdir");
    let mut first = spawn(first_dir.path(), free_port(), &[]);
    let first_body = wait_healthy(&mut first).await;
    assert!(
        is_lower_hex(first_body["boot_id"].as_str().expect("boot_id"), 32),
        "{first_body}"
    );
    let (status, again) = get_json(first.port, "/healthz").await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(again, first_body, "one process reports one identity");
    first.stop();

    let second_dir = tempfile::tempdir().expect("tempdir");
    let mut second = spawn(second_dir.path(), free_port(), &[]);
    let second_body = wait_healthy(&mut second).await;
    assert_ne!(
        first_body["boot_id"], second_body["boot_id"],
        "two consecutive starts draw different identities"
    );
    second.stop();

    let assigned = "00112233445566778899aabbccddeeff";
    let third_dir = tempfile::tempdir().expect("tempdir");
    let mut third = spawn(
        third_dir.path(),
        free_port(),
        &[("OCTOG_BOOT_ID", assigned)],
    );
    let third_body = wait_healthy(&mut third).await;
    assert_eq!(third_body["boot_id"], assigned);
    third.stop();
}
