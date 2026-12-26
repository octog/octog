// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Phase 6 Task HTTP API acceptance tests.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use octog::adapters::http::{ProcessIdentity, service_router};
use octog::bootstrap::{Config, build_persistent};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

async fn app() -> (axum::Router, TempDir) {
    let temp = TempDir::new().expect("temporary directory");
    let (composition, _publisher) = build_persistent(&Config::new(temp.path()))
        .await
        .expect("build persistent task service");
    (
        service_router(
            Arc::new(composition.task_manager().unwrap().clone()),
            composition.health().unwrap().clone(),
            ProcessIdentity {
                version: "test",
                commit: "unknown",
                boot_id: "0123456789abcdef0123456789abcdef",
            },
        ),
        temp,
    )
}

async fn send(app: axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.oneshot(request).await.expect("dispatch request");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read response body")
        .to_bytes();
    let value = serde_json::from_slice(&body).expect("decode response body");
    (status, value)
}

fn json_request(method: &str, uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("build request")
}

#[tokio::test]
async fn a01_valid_task_operations_delegate_to_runtime() {
    let (app, _temp) = app().await;
    let create = send(
        app.clone(),
        json_request(
            "POST",
            "/api/tasks",
            json!({ "task_id": "task-1", "created_at_millis": 100 }),
        ),
    )
    .await;
    assert_eq!(create.0, StatusCode::CREATED);
    assert_eq!(
        create.1,
        json!({ "task_id": "task-1", "status": "created", "created_at_millis": 100, "updated_at_millis": 100 })
    );

    let list = send(
        app.clone(),
        Request::get("/api/tasks").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(list.0, StatusCode::OK);
    assert_eq!(list.1, json!([create.1]));

    let get = send(
        app.clone(),
        Request::get("/api/tasks/task-1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(get.0, StatusCode::OK);
    assert_eq!(get.1, create.1);

    let cancel = send(
        app,
        json_request(
            "POST",
            "/api/tasks/task-1/cancel",
            json!({ "cancelled_at_millis": 110 }),
        ),
    )
    .await;
    assert_eq!(cancel.0, StatusCode::OK);
    assert_eq!(cancel.1["status"], "cancelled");
}

#[tokio::test]
async fn a02_invalid_input_returns_stable_4xx_body() {
    let (app, _temp) = app().await;
    let response = send(
        app,
        json_request(
            "POST",
            "/api/tasks",
            json!({ "task_id": "", "created_at_millis": 0 }),
        ),
    )
    .await;
    assert_eq!(response.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(response.1, json!({ "error": "invalid_task_request" }));
}

#[tokio::test]
async fn a02_invalid_json_returns_stable_4xx_body() {
    let (app, _temp) = app().await;
    let response = send(
        app,
        Request::post("/api/tasks")
            .header("content-type", "application/json")
            .body(Body::from("{"))
            .unwrap(),
    )
    .await;
    assert_eq!(response.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(response.1, json!({ "error": "invalid_json" }));
}

#[tokio::test]
async fn a03_domain_errors_map_without_leaking_internals() {
    let (app, _temp) = app().await;
    send(
        app.clone(),
        json_request(
            "POST",
            "/api/tasks",
            json!({ "task_id": "task-1", "created_at_millis": 100 }),
        ),
    )
    .await;

    let duplicate = send(
        app.clone(),
        json_request(
            "POST",
            "/api/tasks",
            json!({ "task_id": "task-1", "created_at_millis": 101 }),
        ),
    )
    .await;
    assert_eq!(duplicate.0, StatusCode::CONFLICT);
    assert_eq!(duplicate.1, json!({ "error": "task_conflict" }));

    let missing = send(
        app,
        Request::get("/api/tasks/missing")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(missing.1, json!({ "error": "task_not_found" }));
}

#[tokio::test]
async fn a03_illegal_transition_maps_to_422() {
    let (app, _temp) = app().await;
    send(
        app.clone(),
        json_request(
            "POST",
            "/api/tasks",
            json!({ "task_id": "task-1", "created_at_millis": 100 }),
        ),
    )
    .await;
    send(
        app.clone(),
        json_request(
            "POST",
            "/api/tasks/task-1/cancel",
            json!({ "cancelled_at_millis": 110 }),
        ),
    )
    .await;

    let illegal = send(
        app,
        json_request(
            "POST",
            "/api/tasks/task-1/cancel",
            json!({ "cancelled_at_millis": 120 }),
        ),
    )
    .await;
    assert_eq!(illegal.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(illegal.1, json!({ "error": "invalid_task_request" }));
}

#[tokio::test]
async fn a04_unknown_route_returns_standard_404() {
    let (app, _temp) = app().await;
    let response = send(
        app,
        Request::get("/api/unknown").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a05_task_api_schema_is_versioned_and_machine_readable() {
    let (app, _temp) = app().await;
    let response = send(
        app,
        Request::get("/api/schema/tasks")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.0, StatusCode::OK);
    assert_eq!(response.1["api_version"], "1");
    assert_eq!(response.1["schema"]["title"], "Octog Task API");
    assert_eq!(
        response.1["schema"]["properties"]["task_id"]["pattern"],
        "^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$"
    );
}
