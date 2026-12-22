// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Local rules and policy: deterministic, IO-free.
//!
//! Phase 0 shipped `effort_router`; Phase 1 adds the engine routing policy (`routing`), the
//! tool-name normalization rules (`tool_name`) and the fail-closed permission policy
//! (`permission`). Phase 2 starts the tool metadata registry (`tool_registry`); `context_budget`
//! and `event_bus` land when they are first needed, in Phase 5 (context) and Phase 2
//! (tools/events).

pub mod agent_spec_validation;
pub mod context_budget;
pub mod effort_router;
pub mod json_digest;
pub mod notice_headline;
pub mod permission;
pub mod policy;
pub mod policy_scope;
pub mod retention_audit;
pub mod routing;
pub mod scoped_token;
pub mod signal_headline;
pub mod tool_name;
pub mod tool_registry;
