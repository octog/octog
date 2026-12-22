// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Axum runtime status boundary (spec section 17.6). The Prometheus text view of the same
//! snapshot lives in [`crate::runtime::metrics_http`].

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::contracts::ports::RuntimeMonitoring;

/// Creates the `/api/status` route over the sanitized runtime monitoring snapshot.
///
/// The snapshot is produced by the runtime monitoring Port, which already strips prompts, model
/// output, credentials and paths; this layer only encodes it. A snapshot failure is reported as a
/// bare 503 so no storage detail crosses the boundary.
pub fn status_router(monitoring: Arc<dyn RuntimeMonitoring>) -> Router {
    Router::new()
        .route("/api/status", get(status))
        .with_state(monitoring)
}

async fn status(State(monitoring): State<Arc<dyn RuntimeMonitoring>>) -> Response {
    match monitoring.snapshot().await {
        Ok(snapshot) => Json(snapshot).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(StatusErrorResponse {
                status: "unavailable",
            }),
        )
            .into_response(),
    }
}

#[derive(Serialize)]
struct StatusErrorResponse {
    status: &'static str,
}
