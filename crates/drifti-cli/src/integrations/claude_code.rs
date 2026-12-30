// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opt-in Claude Code integration: version validation, consent-gated hook
//! setup/uninstall, and redacted agent-reported event ingestion.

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

/// Documented Claude Code version range validated for opt-in hooks.
pub const PINNED_VERSION_RANGE: &str = ">=1.0.0, <3.0.0";

/// Command owned by Drifti inside Claude Code hook entries.
pub const DRIFTI_HOOK_COMMAND: &str = "drifti claude-code hook-ingest";

/// Default project-local settings file for opt-in Claude Code hooks.
pub const DEFAULT_SETTINGS_REL_PATH: &str = ".claude/settings.local.json";

/// Local bounded JSONL log for sanitized agent-reported events.
pub const AGENT_EVENTS_REL_PATH: &str = ".drifti/agent-events/claude-code.jsonl";

/// Integration spec for Claude Code.
pub const CLAUDE_CODE_SPEC: AgentIntegrationSpec = AgentIntegrationSpec {
    id: "claude_code",
    display_name: "Claude Code",
    default_binary: "claude",
    pinned_version_range: PINNED_VERSION_RANGE,
    min_version: (1, 0, 0),
    max_version_exclusive: (3, 0, 0),
    default_settings_rel_path: DEFAULT_SETTINGS_REL_PATH,
    hook_command: DRIFTI_HOOK_COMMAND,
    agent_events_rel_path: AGENT_EVENTS_REL_PATH,
};

impl VersionStatus {
    /// Visible warning for Claude Code compatibility.
    #[must_use]
    pub fn warning(&self) -> Option<String> {
        self.warning_for(&CLAUDE_CODE_SPEC)
    }
}

#[must_use]
pub fn probe_claude_binary(binary: &str) -> VersionStatus {
    probe_binary(&CLAUDE_CODE_SPEC, binary)
}

#[must_use]
pub fn check_version_output(raw: &str) -> VersionStatus {
    check_version_for(&CLAUDE_CODE_SPEC, raw)
}

#[must_use]
pub fn resolve_settings_path(cwd: &Path, override_path: Option<&Path>) -> PathBuf {
    resolve_settings_path_for(&CLAUDE_CODE_SPEC, cwd, override_path)
}

pub fn plan_setup(existing_json: Option<&str>) -> Result<HookConfigPlan, IntegrationError> {
    plan_setup_for(&CLAUDE_CODE_SPEC, existing_json)
}

pub fn plan_uninstall(existing_json: Option<&str>) -> Result<HookConfigPlan, IntegrationError> {
    plan_uninstall_for(&CLAUDE_CODE_SPEC, existing_json)
}

pub fn parse_and_redact_hook_event(
    raw_bytes: &[u8],
) -> Result<AgentReportedEvent, IntegrationError> {
    parse_and_redact_hook_event_for(&CLAUDE_CODE_SPEC, raw_bytes)
}

pub fn ingest_hook_payload(
    cwd: &Path,
    raw_bytes: &[u8],
) -> Result<IngestOutcome, IntegrationError> {
    ingest_hook_payload_for(&CLAUDE_CODE_SPEC, cwd, raw_bytes)
}
