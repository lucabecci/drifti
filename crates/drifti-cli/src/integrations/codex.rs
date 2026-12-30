// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opt-in Codex CLI integration: version validation, consent-gated hook
//! setup/uninstall, and redacted agent-reported event ingestion.
//!
//! Documented extension points validated against Codex CLI `>=0.100.0, <1.0.0`:
//! - Project-local hooks file: `.codex/hooks.json` (or explicit `--settings-path`)
//! - Supported hook events: `PreToolUse`, `PostToolUse`
//! - Hook command: `drifti codex hook-ingest`

use std::path::{Path, PathBuf};

pub use super::hooks::{
    apply_plan, redact_sensitive_text, reject_symlink, AgentIntegrationSpec, AgentReportedEvent,
    EventSource, HookConfigPlan, IngestOutcome, IntegrationError, VersionStatus,
    MAX_AGENT_LOG_BYTES, MAX_HOOK_INPUT_BYTES, MAX_SETTINGS_BYTES, MAX_STORED_EVENTS,
    SUPPORTED_HOOK_EVENTS,
};
use super::hooks::{
    check_version_for, ingest_hook_payload_for, parse_and_redact_hook_event_for, plan_setup_for,
    plan_uninstall_for, probe_binary, resolve_settings_path_for,
};

/// Documented Codex CLI version range validated for opt-in hooks.
pub const PINNED_VERSION_RANGE: &str = ">=0.100.0, <1.0.0";

/// Command owned by Drifti inside Codex hook entries.
pub const DRIFTI_HOOK_COMMAND: &str = "drifti codex hook-ingest";

/// Default project-local hooks file for opt-in Codex hooks.
pub const DEFAULT_SETTINGS_REL_PATH: &str = ".codex/hooks.json";

/// Local bounded JSONL log for sanitized agent-reported Codex events.
pub const AGENT_EVENTS_REL_PATH: &str = ".drifti/agent-events/codex.jsonl";

/// Integration spec for OpenAI Codex CLI.
pub const CODEX_SPEC: AgentIntegrationSpec = AgentIntegrationSpec {
    id: "codex",
    display_name: "Codex",
    default_binary: "codex",
    pinned_version_range: PINNED_VERSION_RANGE,
    min_version: (0, 100, 0),
    max_version_exclusive: (1, 0, 0),
    default_settings_rel_path: DEFAULT_SETTINGS_REL_PATH,
    hook_command: DRIFTI_HOOK_COMMAND,
    agent_events_rel_path: AGENT_EVENTS_REL_PATH,
};

#[must_use]
pub fn probe_codex_binary(binary: &str) -> VersionStatus {
    probe_binary(&CODEX_SPEC, binary)
}

#[must_use]
pub fn check_version_output(raw: &str) -> VersionStatus {
    check_version_for(&CODEX_SPEC, raw)
}

#[must_use]
pub fn resolve_settings_path(cwd: &Path, override_path: Option<&Path>) -> PathBuf {
    resolve_settings_path_for(&CODEX_SPEC, cwd, override_path)
}

pub fn plan_setup(existing_json: Option<&str>) -> Result<HookConfigPlan, IntegrationError> {
    plan_setup_for(&CODEX_SPEC, existing_json)
}

pub fn plan_uninstall(existing_json: Option<&str>) -> Result<HookConfigPlan, IntegrationError> {
    plan_uninstall_for(&CODEX_SPEC, existing_json)
}

pub fn parse_and_redact_hook_event(
    raw_bytes: &[u8],
) -> Result<AgentReportedEvent, IntegrationError> {
    parse_and_redact_hook_event_for(&CODEX_SPEC, raw_bytes)
}

pub fn ingest_hook_payload(
    cwd: &Path,
    raw_bytes: &[u8],
) -> Result<IngestOutcome, IntegrationError> {
    ingest_hook_payload_for(&CODEX_SPEC, cwd, raw_bytes)
}
