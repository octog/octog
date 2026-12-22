// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Tool-calling loop behaviour (RFC 0012 §5.2, §8).
//!
//! The point of these tests is the **loop**, not the transport: a scripted endpoint decides what
//! the model asks for, a scripted executor records what happened, and the assertions are about the
//! sequence — request, call, tool result, second request, final answer.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{FakeProvider, Reply};

use octog::adapters::engines::llm::ModelProviderEngine;
use octog::adapters::engines::llm::config::LlmEngineConfig;
use octog::contracts::errors::{AgentError, ToolError};
use octog::contracts::models::{EffortTier, Track};
use octog::contracts::ports::{
    ExecutionEnginePort, SessionOptions, ToolCallOutcome, ToolCallRequest, ToolExecutor,
};

/// Executor that records every call and answers with a canned outcome.
#[derive(Debug, Default)]
struct ScriptedTools {
    seen: Mutex<Vec<ToolCallRequest>>,
}

#[async_trait]
impl ToolExecutor for ScriptedTools {
    async fn execute(&self, request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(request.clone());
        }
        Ok(ToolCallOutcome {
            ok: true,
            output_json: r#"{"stdout":"a.txt"}"#.to_string(),
        })
    }
}

/// Executor that refuses every call, as a policy denial would.
#[derive(Debug)]
struct DenyAll;

#[async_trait]
impl ToolExecutor for DenyAll {
    async fn execute(&self, request: &ToolCallRequest) -> Result<ToolCallOutcome, ToolError> {
        Err(ToolError::Denied {
            tool: request.normalized_name.clone(),
            reason: "denied by test policy".to_string(),
        })
    }
}

/// One SSE frame carrying a complete tool call.
fn tool_call_frame(id: &str, name: &str, arguments: &str) -> String {
    serde_json::json!({
        "choices": [{
            "delta": { "tool_calls": [{
                "index": 0,
                "id": id,
                "function": { "name": name, "arguments": arguments }
            }] },
            "finish_reason": "tool_calls"
        }]
    })
    .to_string()
}

/// One SSE frame carrying text.
fn text_frame(text: &str) -> String {
    serde_json::json!({
        "choices": [{ "delta": { "content": text }, "finish_reason": null }]
    })
    .to_string()
}

fn engine(
    base_url: &str,
    max_steps: u32,
    executor: Option<Arc<dyn ToolExecutor>>,
) -> ModelProviderEngine {
    let config = LlmEngineConfig::new("test-model", base_url)
        .max_steps(max_steps)
        .request_timeout(Duration::from_secs(5));
    ModelProviderEngine::new("llm:test", config, executor).expect("configuration is valid")
}

fn options() -> SessionOptions {
    SessionOptions {
        track: Track::Chat,
        workdir: ".".to_string(),
        effort: EffortTier::Low,
        model: None,
        ..SessionOptions::default()
    }
}

#[tokio::test]
async fn a_tool_round_is_executed_and_reported_back_to_the_model() {
    let provider = FakeProvider::start(vec![
        Reply::Sse(vec![tool_call_frame("call_1", "Bash", r#"{"cmd":"ls"}"#)]),
        Reply::Sse(vec![text_frame("there is one file")]),
    ])
    .await;

    let tools = Arc::new(ScriptedTools::default());
    let engine = engine(&provider.base_url(), 4, Some(tools.clone()));
    let session = engine
        .create_session(options())
        .await
        .expect("a session is created");

    let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(64);
    let answer = session
        .prompt("list the files".to_string(), event_tx)
        .await
        .expect("the loop converges");

    assert_eq!(answer, "there is one file");

    let seen = tools.seen.lock().expect("lock").clone();
    assert_eq!(seen.len(), 1, "exactly one call reached the executor");
    assert_eq!(seen[0].call_id, "call_1");
    assert_eq!(seen[0].normalized_name, "Bash");
    assert_eq!(seen[0].arguments_json, r#"{"cmd":"ls"}"#);

    let mut events = Vec::new();
    while let Ok(event) = event_rx.try_recv() {
        events.push(event.kind().to_string());
    }
    assert!(
        events.contains(&"tool_started".to_string()),
        "the caller must see the call start: {events:?}"
    );
    assert!(
        events.contains(&"tool_completed".to_string()),
        "the caller must see the call finish: {events:?}"
    );
    assert_eq!(events.last().map(String::as_str), Some("completed"));

    // The second request must carry the assistant tool call and the tool result, or the model
    // cannot know what it asked for or what came back.
    let requests = provider.requests();
    assert_eq!(requests.len(), 2, "one request per round");
    let messages = requests[1]["messages"]
        .as_array()
        .expect("messages are an array");
    let roles: Vec<&str> = messages
        .iter()
        .filter_map(|message| message["role"].as_str())
        .collect();
    assert_eq!(roles, ["user", "assistant", "tool"]);
    assert_eq!(messages[2]["tool_call_id"].as_str(), Some("call_1"));
}

#[tokio::test]
async fn a_model_that_never_stops_calling_tools_is_a_failure_not_a_partial_answer() {
    let provider = FakeProvider::start(vec![
        Reply::Sse(vec![tool_call_frame("call_1", "Bash", "{}")]),
        Reply::Sse(vec![tool_call_frame("call_2", "Bash", "{}")]),
        Reply::Sse(vec![tool_call_frame("call_3", "Bash", "{}")]),
    ])
    .await;

    let engine = engine(
        &provider.base_url(),
        2,
        Some(Arc::new(ScriptedTools::default())),
    );
    let session = engine
        .create_session(options())
        .await
        .expect("a session is created");

    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(64);
    let error = session
        .prompt("loop forever".to_string(), event_tx)
        .await
        .expect_err("exhausting the budget is an error");

    assert_eq!(error, AgentError::ToolLoopExceeded { steps: 2 });
    assert_eq!(
        provider.requests().len(),
        2,
        "the engine must stop asking once the budget is spent"
    );
}

#[tokio::test]
async fn a_denied_tool_ends_the_turn_instead_of_being_retried() {
    let provider = FakeProvider::start(vec![
        Reply::Sse(vec![tool_call_frame("call_1", "Bash", "{}")]),
        Reply::Sse(vec![text_frame("should not be reached")]),
    ])
    .await;

    let engine = engine(&provider.base_url(), 4, Some(Arc::new(DenyAll)));
    let session = engine
        .create_session(options())
        .await
        .expect("a session is created");

    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(64);
    let error = session
        .prompt("write a file".to_string(), event_tx)
        .await
        .expect_err("a denial is final for the turn");

    assert!(
        error.to_string().contains("denied by test policy"),
        "unexpected error: {error}"
    );
    assert_eq!(
        provider.requests().len(),
        1,
        "a denial must not be sent back to the model as a retry opportunity"
    );
}

#[tokio::test]
async fn a_tool_call_without_an_executor_is_a_protocol_violation() {
    let provider = FakeProvider::start(vec![Reply::Sse(vec![tool_call_frame(
        "call_1", "Bash", "{}",
    )])])
    .await;

    let engine = engine(&provider.base_url(), 4, None);
    let session = engine
        .create_session(options())
        .await
        .expect("a session is created");

    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(64);
    let error = session
        .prompt("list files".to_string(), event_tx)
        .await
        .expect_err("no executor means the call cannot be honoured");

    assert!(
        error.to_string().contains("no tool executor"),
        "the error must name the missing wiring: {error}"
    );
}

#[tokio::test]
async fn a_wrapper_call_with_an_illegal_segment_is_rejected_before_execution() {
    // Ordinary tool names pass through untouched (only the MCP wrapper is expanded and validated),
    // so the failing case has to be a wrapper call whose segment breaks the rules.
    let provider = FakeProvider::start(vec![Reply::Sse(vec![tool_call_frame(
        "call_1",
        "call_mcp_tool",
        r#"{"server":"bad server","tool":"search"}"#,
    )])])
    .await;

    let tools = Arc::new(ScriptedTools::default());
    let engine = engine(&provider.base_url(), 4, Some(tools.clone()));
    let session = engine
        .create_session(options())
        .await
        .expect("a session is created");

    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(64);
    let error = session
        .prompt("do something".to_string(), event_tx)
        .await
        .expect_err("an illegal name never reaches the executor");

    assert!(
        error.to_string().contains("invalid tool name"),
        "unexpected error: {error}"
    );
    assert!(
        tools.seen.lock().expect("lock").is_empty(),
        "the executor must not be consulted for an invalid name"
    );
}

#[tokio::test]
async fn an_http_error_is_reported_with_the_provider_message() {
    let provider = FakeProvider::start(vec![Reply::Status(
        401,
        r#"{"error":{"message":"invalid api key"}}"#.to_string(),
    )])
    .await;

    let engine = engine(&provider.base_url(), 4, None);
    let session = engine
        .create_session(options())
        .await
        .expect("a session is created");

    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(64);
    let error = session
        .prompt("hello".to_string(), event_tx)
        .await
        .expect_err("a rejected request is an error");

    let message = error.to_string();
    assert!(
        message.contains("401"),
        "the status must survive: {message}"
    );
    assert!(
        message.contains("invalid api key"),
        "the provider explanation must survive: {message}"
    );
}

#[tokio::test]
async fn a_provider_that_never_answers_times_out() {
    let provider = FakeProvider::start(vec![Reply::Hang]).await;

    let config = LlmEngineConfig::new("test-model", provider.base_url())
        .request_timeout(Duration::from_millis(200));
    let engine = ModelProviderEngine::new("llm:test", config, None).expect("valid");

    let started = std::time::Instant::now();
    let error = engine.health_check().await.err();
    assert!(error.is_none(), "health_check does not spend a request");

    let session = engine
        .create_session(options())
        .await
        .expect("a session is created");
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(64);
    let error = session
        .prompt("hello".to_string(), event_tx)
        .await
        .expect_err("a silent provider must not hang the session");

    assert!(
        matches!(error, AgentError::Timeout { .. }),
        "expected a timeout, got {error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the timeout must be enforced, not advisory"
    );
}
