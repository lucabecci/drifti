// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opt-in agent integrations.
//!
//! Agent-reported hook events are always labeled separately from OS-observed
//! and workspace-delta evidence, never collect prompts or tokens, and never
//! feed into trusted policy contracts.

pub mod claude_code;
pub mod codex;
pub mod hooks;
