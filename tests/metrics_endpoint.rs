// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Production `/metrics` boundary: the Prometheus text export of the sanitized runtime snapshot.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use octog::bootstrap::{Config, build_persistent};
use octog::contracts::monitoring::{RuntimeSnapshot, RuntimeSnapshotError};
use octog::contracts::ports::RuntimeMonitoring;
use octog::runtime::metrics_http::{METRICS_CONTENT_TYPE, metrics_router};
use octog::runtime::observability::export_metrics;
use tempfile::TempDir;
use tower::ServiceExt;

const METRICS_PATH: &str = "/metrics";

struct BrokenMonitoring;

#[async_trait]
impl RuntimeMonitoring for BrokenMonitoring {
    async fn snapshot(&self) -> Result<RuntimeSnapshot, RuntimeSnapshotError> {
        Err(RuntimeSnapshotError::Unavailable {
            reason: "C:\\Users\\alex\\private\\octog.db is locked: sk-live-secret".to_string(),
        })
    }
}

async fn get(router: Router, path: &str) -> (StatusCode, String, String) {
    let response = router
        .oneshot(
            Request::get(path)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("dispatch request");
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("content type")
        .to_str()
        .expect("content type is ASCII")
        .to_string();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read response body")
        .to_bytes();
    (
        status,
        content_type,
        String::from_utf8_lossy(&body).to_string(),
    )
}

#[tokio::test]
async fn a01_production_router_serves_metrics_as_prometheus_text() {
    let dir = TempDir::new().expect("temporary directory");
    let (mut composition, _publisher) = build_persistent(&Config::new(dir.path()))
        .await
        .expect("persistent composition boots");
    let router = composition
        .service()
        .expect("persistent composition wires the service lifecycle")
        .router();
    let monitoring = composition
        .monitoring()
        .expect("persistent composition wires runtime monitoring")
        .clone();

    let (status, content_type, body) = get(router, METRICS_PATH).await;
    assert_eq!(status, StatusCode::OK, "/metrics must be reachable");
    assert_eq!(content_type, METRICS_CONTENT_TYPE);
    let expected = export_metrics(&monitoring.snapshot().await.expect("snapshot"));
    assert_eq!(
        body, expected,
        "the route must serve exactly the Phase 7 export"
    );
    assert!(
        body.ends_with('\n'),
        "the Prometheus text format requires the last line to end with a line feed"
    );
    assert!(
        body.contains("octog_tasks_total{status=\"created\"}"),
        "the export must carry the Task counters: {body}"
    );
}

#[tokio::test]
async fn a02_snapshot_failure_is_a_sanitized_503() {
    let router = metrics_router(Arc::new(BrokenMonitoring));
    let (status, content_type, body) = get(router, METRICS_PATH).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(content_type, "text/plain; charset=utf-8");
    assert_eq!(body, "metrics unavailable\n");
    assert!(
        !body.contains("private") && !body.contains("sk-live") && !body.contains(':'),
        "no storage detail may cross the boundary: {body}"
    );
}
