// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Local MCP Server adapter (spec section 6).
//!
//! The adapter uses the official Rust MCP SDK for protocol handling. Octog never serializes a
//! JSON-RPC frame here; it only supplies a server handler, a loopback listener, and the security
//! checks required before a tool is exposed or executed.

mod server;
pub mod sys_tools;

pub mod proxy;

pub use proxy::{McpServerSpec, McpToolProxy};
pub use server::{MCP_AUTH_META_KEY, McpServer, McpServerConfig, McpServerError, McpServerHandle};
