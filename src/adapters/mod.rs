// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Infrastructure adapters: the only layer that talks to the outside world.
//!
//! Adapters implement Ports declared in [`crate::contracts`] and must not depend on `runtime`
//! (spec §3.2). Composition happens in `bootstrap/composition_root.rs`, never here.

pub mod agent_spec;
pub mod engines;
pub mod gates;
pub mod http;
pub mod mcp;
pub mod memory;
pub mod sandbox;
pub mod signals;
pub mod skills;
pub mod storage;
pub mod worktree;
