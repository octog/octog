// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Prometheus text exposition of the runtime snapshot.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use super::observability::export_metrics;
use crate::contracts::ports::RuntimeMonitoring;

/// `Content-Type` of the Prometheus text format, version 0.0.4.
pub const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Creates the `/metrics` route over the sanitized runtime monitoring snapshot.
///
/// The body is [`export_metrics`] applied to the Port snapshot: only counters and already
/// sanitized label values are rendered, never prompts, model output, credentials or paths. A
/// snapshot failure is reported as a bare 503 so no storage detail crosses the boundary.
///
/// Like `/api/status`, this route carries no authenticator: the deployment must keep it on a
/// trusted monitoring network or behind a reverse proxy.
pub fn metrics_router(monitoring: Arc<dyn RuntimeMonitoring>) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .with_state(monitoring)
}

async fn metrics(State(monitoring): State<Arc<dyn RuntimeMonitoring>>) -> Response {
    match monitoring.snapshot().await {
        Ok(snapshot) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, METRICS_CONTENT_TYPE)],
            export_metrics(&snapshot),
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "metrics unavailable\n",
        )
            .into_response(),
    }
}
