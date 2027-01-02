// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Phase 23 acceptance tests through the product composition. Cargo builds
//! only `main.rs` in this directory: a file that is not a module here is
//! never compiled, linted or run.

mod p23_approval_timeout;
mod p23_d_claude_mode_mapping;
mod p23_run_readiness;
mod p23_surface_isolation;
#[path = "p23_t3_dispatch.rs"]
mod p23_t3_dispatch;
#[path = "p23_t4_concurrency.rs"]
mod p23_t4_concurrency;
#[path = "p23_t5_crash_recovery.rs"]
mod p23_t5_crash_recovery;

#[path = "../sensitive_output_boundary/support/mod.rs"]
pub mod boundary_support;
#[path = "p23_t11_review_tool_surface.rs"]
mod p23_t11_review_tool_surface;
#[path = "p23_t12_implement_run_path.rs"]
mod p23_t12_implement_run_path;
#[path = "p23_t6_mechanised_review.rs"]
mod p23_t6_mechanised_review;
#[path = "p23_t7_plugin_admission.rs"]
mod p23_t7_plugin_admission;
#[path = "p23_t8_tool_surface.rs"]
mod p23_t8_tool_surface;
#[path = "p23_t9_dev_brain_admission.rs"]
mod p23_t9_dev_brain_admission;
