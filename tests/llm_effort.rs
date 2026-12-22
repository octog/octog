// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! `reasoning_effort` negotiation (RFC 0012 §5.4, §8).
//!
//! The claim under test is narrow and mechanical: the field is either in the request body with the
//! right value, or it is **absent**. "Sent but ignored" is not a third state a provider offers, and
//! on compatible endpoints it is a 400.

mod common;

use std::time::Duration;

use common::{FakeProvider, Reply};

use octog::adapters::engines::llm::ModelProviderEngine;
use octog::adapters::engines::llm::capability::supports_reasoning_effort;
use octog::adapters::engines::llm::config::{LlmEngineConfig, ProviderKind};
use octog::contracts::models::{EffortTier, Track};
use octog::contracts::ports::{ExecutionEnginePort, SessionOptions};

fn text_reply() -> Reply {
    Reply::Sse(vec![
        serde_json::json!({
            "choices": [{ "delta": { "content": "ok" }, "finish_reason": "stop" }]
        })
        .to_string(),
    ])
}

fn options(effort: EffortTier) -> SessionOptions {
    SessionOptions {
        track: Track::Chat,
        workdir: ".".to_string(),
        effort,
        model: None,
        ..SessionOptions::default()
    }
}

/// Runs one prompt and returns the body of the request that was sent.
async fn request_body(config: LlmEngineConfig, effort: EffortTier) -> serde_json::Value {
    let provider = FakeProvider::start(vec![text_reply(), text_reply()]).await;
    let config = config
        .with_base_url(provider.base_url())
        .request_timeout(Duration::from_secs(5));
    let engine = ModelProviderEngine::new("llm:test", config, None).expect("valid configuration");
    let session = engine
        .create_session(options(effort))
        .await
        .expect("a session is created");

    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    session
        .prompt("hello".to_string(), event_tx)
        .await
        .expect("the turn succeeds");

    provider
        .requests()
        .first()
        .cloned()
        .expect("one request was sent")
}

#[tokio::test]
async fn a_reasoning_model_receives_the_requested_effort() {
    let body = request_body(
        LlmEngineConfig::new("o3-mini", "http://placeholder").provider(ProviderKind::OpenAi),
        EffortTier::High,
    )
    .await;

    assert_eq!(
        body.get("reasoning_effort")
            .and_then(|value| value.as_str()),
        Some("high"),
        "an o-series model must receive the tier it was given"
    );
}

#[tokio::test]
async fn a_non_reasoning_model_never_sees_the_field() {
    let body = request_body(
        LlmEngineConfig::new("gpt-4o", "http://placeholder").provider(ProviderKind::OpenAi),
        EffortTier::High,
    )
    .await;

    assert!(
        body.get("reasoning_effort").is_none(),
        "a model that does not support the field must not receive it: {body}"
    );
}

#[tokio::test]
async fn an_undeclared_compatible_endpoint_never_sees_the_field() {
    let body = request_body(
        LlmEngineConfig::new("local-model", "http://placeholder")
            .provider(ProviderKind::OpenAiCompatible),
        EffortTier::Medium,
    )
    .await;

    assert!(
        body.get("reasoning_effort").is_none(),
        "an undeclared compatible endpoint is treated as unsupported: {body}"
    );
}

#[tokio::test]
async fn a_declared_compatible_endpoint_receives_the_field() {
    let body = request_body(
        LlmEngineConfig::new("local-model", "http://placeholder")
            .provider(ProviderKind::OpenAiCompatible)
            .supports_reasoning_effort(true),
        EffortTier::Medium,
    )
    .await;

    assert_eq!(
        body.get("reasoning_effort")
            .and_then(|value| value.as_str()),
        Some("medium"),
        "an explicit declaration is the only way a compatible endpoint opts in"
    );
}

/// The table is an allowlist: anything not named is unsupported, including a name that merely
/// starts with `o`.
#[test]
fn the_capability_table_is_a_whitelist() {
    let openai = ProviderKind::OpenAi;
    for model in ["o1", "o3-mini", "o4-mini", "gpt-5", "gpt-5-mini"] {
        assert!(
            supports_reasoning_effort(openai, model, false),
            "{model} must be supported"
        );
    }
    for model in ["gpt-4o", "gpt-4.1", "opus", "open-chat", "o"] {
        assert!(
            !supports_reasoning_effort(openai, model, false),
            "{model} must not be supported"
        );
    }

    // A declaration only means something for compatible endpoints.
    assert!(supports_reasoning_effort(
        ProviderKind::OpenAiCompatible,
        "anything",
        true
    ));
    assert!(!supports_reasoning_effort(
        ProviderKind::OpenAiCompatible,
        "anything",
        false
    ));
    assert!(
        !supports_reasoning_effort(ProviderKind::OpenAi, "gpt-4o", true),
        "a declaration must not override the OpenAI table"
    );
}

/// Setting an effort on a model that ignores it is accepted, not an error (spec §2.3), and it
/// changes nothing about the request.
#[tokio::test]
async fn an_ignored_effort_request_is_still_accepted() {
    let provider = FakeProvider::start(vec![text_reply(), text_reply()]).await;
    let config =
        LlmEngineConfig::new("gpt-4o", provider.base_url()).request_timeout(Duration::from_secs(5));
    let engine = ModelProviderEngine::new("llm:test", config, None).expect("valid");
    let session = engine
        .create_session(options(EffortTier::Low))
        .await
        .expect("a session is created");

    session
        .set_effort(EffortTier::High)
        .await
        .expect("an unsupported tier is accepted and ignored");

    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    session
        .prompt("hello".to_string(), event_tx)
        .await
        .expect("the turn still succeeds");

    let body = provider.requests().first().cloned().expect("one request");
    assert!(
        body.get("reasoning_effort").is_none(),
        "the tier must not leak into the request: {body}"
    );
}

#[test]
fn the_engine_reports_dynamic_effort_only_when_it_can_honour_it() {
    let supported = ModelProviderEngine::new(
        "llm:test",
        LlmEngineConfig::new("o1", "http://placeholder"),
        None,
    )
    .expect("valid");
    assert!(
        supported.supports_dynamic_effort(),
        "an o-series model can honour a tier"
    );

    let unsupported = ModelProviderEngine::new(
        "llm:test",
        LlmEngineConfig::new("gpt-4o", "http://placeholder"),
        None,
    )
    .expect("valid");
    assert!(
        !unsupported.supports_dynamic_effort(),
        "a plain model cannot, and the Port must say so"
    );
}
