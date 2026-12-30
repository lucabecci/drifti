// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opt-in Claude Code integration: version validation, consent-gated hook
//! setup/uninstall, and redacted agent-reported event ingestion.
//!
//! Documented extension points validated against Claude Code `>=1.0.0, <3.0.0`:
//! - Settings file: `.claude/settings.local.json` (or explicit `--settings-path`)
//! - Supported hook events: `PreToolUse`, `PostToolUse`
//! - Hook command: `drifti claude-code hook-ingest`
//!
//! Agent-reported events are tagged `source = "agent_reported"`, never collect
//! prompts, transcripts, or tokens, and never feed into trusted policy learning.

use std::collections::HashSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::render::text::sanitize_terminal_text;

/// Documented Claude Code version range validated for opt-in hooks.
pub const PINNED_VERSION_RANGE: &str = ">=1.0.0, <3.0.0";
const MIN_MAJOR: u64 = 1;
const MAX_MAJOR: u64 = 2;

/// Supported Claude Code hook lifecycle events.
pub const SUPPORTED_HOOK_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];

/// Command owned by Drifti inside Claude Code hook entries.
pub const DRIFTI_HOOK_COMMAND: &str = "drifti claude-code hook-ingest";

/// Default project-local settings file for opt-in Claude Code hooks.
pub const DEFAULT_SETTINGS_REL_PATH: &str = ".claude/settings.local.json";

/// Local bounded JSONL log for sanitized agent-reported events (separate from `.drifti/` SQLite OS store).
pub const AGENT_EVENTS_REL_PATH: &str = ".drifti/agent-events/claude-code.jsonl";

/// Maximum hook stdin payload accepted (64 KiB).
pub const MAX_HOOK_INPUT_BYTES: usize = 64 * 1024;

/// Maximum sanitized events retained in the local JSONL log.
pub const MAX_STORED_EVENTS: usize = 1024;

/// Maximum settings JSON file size read during setup/uninstall (1 MiB).
pub const MAX_SETTINGS_BYTES: usize = 1024 * 1024;

/// Maximum existing agent-events JSONL log size read during deduplication (2 MiB).
pub const MAX_AGENT_LOG_BYTES: usize = 2 * 1024 * 1024;

const MAX_TOOL_NAME_LEN: usize = 128;
const MAX_TARGET_HINT_LEN: usize = 256;

/// Distinguishes untrusted agent-reported telemetry from OS/workspace evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    /// Reported by an AI agent hook (advisory, never authoritative OS evidence).
    AgentReported,
    /// Observed by native OS tracing.
    OsObserved,
    /// Observed by portable workspace file snapshotting.
    WorkspaceDelta,
}

impl EventSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentReported => "agent_reported",
            Self::OsObserved => "os_observed",
            Self::WorkspaceDelta => "workspace_delta",
        }
    }
}

/// Compatibility status for the local Claude Code binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum VersionStatus {
    Supported { version: String },
    Absent,
    Incompatible { detected: String, reason: String },
    Unparseable { raw: String },
}

impl VersionStatus {
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        matches!(self, Self::Supported { .. })
    }

    /// Visible warning shown when hooks cannot be guaranteed, while keeping
    /// basic `drifti run -- claude ...` available.
    #[must_use]
    pub fn warning(&self) -> Option<String> {
        match self {
            Self::Supported { .. } => None,
            Self::Absent => Some(
                "Claude Code binary (`claude`) was not found on PATH; basic `drifti run -- <command>` remains available once installed."
                    .to_owned(),
            ),
            Self::Incompatible { detected, reason } => Some(format!(
                "Claude Code version {detected} is outside supported range {PINNED_VERSION_RANGE} ({reason}); basic `drifti run -- claude ...` remains available without hooks."
            )),
            Self::Unparseable { raw } => Some(format!(
                "Could not parse Claude Code version from `{}`; basic `drifti run -- claude ...` remains available without hooks.",
                sanitize_terminal_text(raw)
            )),
        }
    }
}

/// Preview and write plan for Claude Code settings configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookConfigPlan {
    pub changed: bool,
    pub already_installed: bool,
    pub preserved_hook_count: usize,
    pub preview_json: String,
}

/// Sanitized, redacted event reported by a Claude Code hook.
///
/// Explicitly omits prompts, transcripts, raw tool responses, raw commands,
/// file contents, and secret tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReportedEvent {
    pub source: EventSource,
    pub integration: String,
    pub hook_event: String,
    pub tool_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_hint: Option<String>,
    pub dedup_key: String,
}

/// Result of ingesting one hook payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum IngestOutcome {
    Recorded { event: AgentReportedEvent },
    Duplicate { event: AgentReportedEvent },
    CapacityReached { event: AgentReportedEvent },
}

/// Errors returned by Claude Code integration operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrationError {
    InvalidSettingsJson(String),
    SettingsRootNotObject,
    PayloadTooLarge { max_bytes: usize },
    MalformedPayload(String),
    UnsupportedHookEvent(String),
    MissingToolName,
    SymlinkNotAllowed(String),
    Io(String),
}

impl Display for IntegrationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSettingsJson(detail) => {
                write!(
                    formatter,
                    "existing Claude Code settings JSON is invalid: {detail}"
                )
            }
            Self::SettingsRootNotObject => {
                formatter.write_str("Claude Code settings root must be a JSON object")
            }
            Self::PayloadTooLarge { max_bytes } => {
                write!(formatter, "hook payload exceeds {max_bytes} bytes")
            }
            Self::MalformedPayload(detail) => {
                write!(formatter, "malformed hook event payload: {detail}")
            }
            Self::UnsupportedHookEvent(name) => {
                write!(
                    formatter,
                    "unsupported Claude Code hook event `{}` (supported: PreToolUse, PostToolUse)",
                    sanitize_terminal_text(name)
                )
            }
            Self::MissingToolName => formatter.write_str("hook event payload is missing tool_name"),
            Self::SymlinkNotAllowed(path) => write!(
                formatter,
                "refusing to read or write symlinked path `{}`",
                sanitize_terminal_text(path)
            ),
            Self::Io(detail) => write!(formatter, "I/O error: {detail}"),
        }
    }
}

impl Error for IntegrationError {}

/// Probes `binary --version` (typically `"claude"`) and validates against [`PINNED_VERSION_RANGE`].
#[must_use]
pub fn probe_claude_binary(binary: &str) -> VersionStatus {
    match Command::new(binary).arg("--version").output() {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let combined = if stdout.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            if !output.status.success() && combined.is_empty() {
                return VersionStatus::Unparseable {
                    raw: format!("exit {}", output.status.code().unwrap_or(1)),
                };
            }
            check_version_output(combined)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => VersionStatus::Absent,
        Err(error) => VersionStatus::Unparseable {
            raw: error.to_string(),
        },
    }
}

/// Parses a `claude --version` string and checks compatibility against [`PINNED_VERSION_RANGE`].
#[must_use]
pub fn check_version_output(raw: &str) -> VersionStatus {
    let trimmed = raw.trim();
    let Some((major, minor, patch)) = extract_semver(trimmed) else {
        return VersionStatus::Unparseable {
            raw: trimmed.chars().take(64).collect(),
        };
    };
    let version = format!("{major}.{minor}.{patch}");
    if major < MIN_MAJOR {
        VersionStatus::Incompatible {
            detected: version,
            reason: format!("major version below {MIN_MAJOR}.0.0"),
        }
    } else if major > MAX_MAJOR {
        VersionStatus::Incompatible {
            detected: version,
            reason: format!("major version above {MAX_MAJOR}.x is unvalidated"),
        }
    } else {
        VersionStatus::Supported { version }
    }
}

fn extract_semver(text: &str) -> Option<(u64, u64, u64)> {
    for token in text.split_whitespace() {
        let cleaned = token
            .trim_start_matches('v')
            .trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-');
        let core = cleaned.split('-').next().unwrap_or(cleaned);
        let mut parts = core.split('.');
        let (Some(maj), Some(min), Some(pat)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(major), Ok(minor), Ok(patch)) =
            (maj.parse::<u64>(), min.parse::<u64>(), pat.parse::<u64>())
        {
            return Some((major, minor, patch));
        }
    }
    None
}

/// Resolves the target settings path under `cwd`.
#[must_use]
pub fn resolve_settings_path(cwd: &Path, override_path: Option<&Path>) -> PathBuf {
    match override_path {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => cwd.join(path),
        None => cwd.join(DEFAULT_SETTINGS_REL_PATH),
    }
}

/// Builds an idempotent preview plan adding Drifti-owned hooks while preserving
/// every existing hook and top-level setting.
pub fn plan_setup(existing_json: Option<&str>) -> Result<HookConfigPlan, IntegrationError> {
    let mut root = parse_settings_object(existing_json)?;
    let hooks_obj = root
        .entry("hooks".to_owned())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            IntegrationError::InvalidSettingsJson("`hooks` field must be a JSON object".to_owned())
        })?;

    let preserved_hook_count = count_non_drifti_hooks(hooks_obj);
    let mut changed = false;

    for &event_name in SUPPORTED_HOOK_EVENTS {
        let list = hooks_obj
            .entry(event_name.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| {
                IntegrationError::InvalidSettingsJson(format!(
                    "`hooks.{event_name}` must be a JSON array"
                ))
            })?;

        if !array_has_drifti_hook(list) {
            list.push(drifti_matcher_entry());
            changed = true;
        }
    }

    let preview_json = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|error| IntegrationError::InvalidSettingsJson(error.to_string()))?;

    Ok(HookConfigPlan {
        changed,
        already_installed: !changed,
        preserved_hook_count,
        preview_json,
    })
}

/// Builds an idempotent preview plan removing ONLY Drifti-owned hook entries
/// while preserving all user-owned hooks and other settings.
pub fn plan_uninstall(existing_json: Option<&str>) -> Result<HookConfigPlan, IntegrationError> {
    let Some(raw) = existing_json else {
        return Ok(HookConfigPlan {
            changed: false,
            already_installed: false,
            preserved_hook_count: 0,
            preview_json: "{}".to_owned(),
        });
    };

    let mut root = parse_settings_object(Some(raw))?;
    let mut changed = false;

    if let Some(hooks_val) = root.get_mut("hooks") {
        let hooks_obj = hooks_val.as_object_mut().ok_or_else(|| {
            IntegrationError::InvalidSettingsJson("`hooks` field must be a JSON object".to_owned())
        })?;

        let mut empty_events = Vec::new();
        for (event_name, entries_val) in hooks_obj.iter_mut() {
            let Some(entries) = entries_val.as_array_mut() else {
                continue;
            };
            let mut event_changed = false;
            let mut kept_entries = Vec::with_capacity(entries.len());
            for mut entry in entries.drain(..) {
                let mut entry_had_drifti = false;
                if let Some(inner_hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                    let before_len = inner_hooks.len();
                    inner_hooks.retain(|hook| !is_drifti_hook_object(hook));
                    if inner_hooks.len() < before_len {
                        entry_had_drifti = true;
                        event_changed = true;
                        changed = true;
                    }
                    if !(entry_had_drifti && inner_hooks.is_empty()) {
                        kept_entries.push(entry);
                    }
                } else {
                    kept_entries.push(entry);
                }
            }
            *entries = kept_entries;
            if event_changed
                && entries.is_empty()
                && SUPPORTED_HOOK_EVENTS.contains(&event_name.as_str())
            {
                empty_events.push(event_name.clone());
            }
        }
        for event_name in empty_events {
            hooks_obj.remove(&event_name);
        }
        if changed && hooks_obj.is_empty() {
            root.remove("hooks");
        }
    }

    let preserved_hook_count = root
        .get("hooks")
        .and_then(Value::as_object)
        .map(count_non_drifti_hooks)
        .unwrap_or(0);

    let preview_json = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|error| IntegrationError::InvalidSettingsJson(error.to_string()))?;

    Ok(HookConfigPlan {
        changed,
        already_installed: false,
        preserved_hook_count,
        preview_json,
    })
}

/// Rejects symlinks on `path` (and its immediate parent if it exists).
pub fn reject_symlink(path: &Path) -> Result<(), IntegrationError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() {
                    return Err(IntegrationError::SymlinkNotAllowed(
                        parent.display().to_string(),
                    ));
                }
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(IntegrationError::SymlinkNotAllowed(
                path.display().to_string(),
            ));
        }
    }
    Ok(())
}

/// Applies `plan` to `settings_path` ONLY when `consent` is `true` and `plan.changed`.
/// Rejects symlinks and writes atomically via a sibling temporary file + rename.
pub fn apply_plan(
    settings_path: &Path,
    plan: &HookConfigPlan,
    consent: bool,
) -> Result<bool, IntegrationError> {
    if !consent || !plan.changed {
        return Ok(false);
    }
    reject_symlink(settings_path)?;
    let parent = settings_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| IntegrationError::Io(error.to_string()))?;
    reject_symlink(settings_path)?;

    let mut content = plan.preview_json.clone();
    if !content.ends_with('\n') {
        content.push('\n');
    }

    let file_name = settings_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("settings.local.json");
    let tmp_path = parent.join(format!(".{file_name}.drifti.tmp.{}", std::process::id()));
    let write_result = fs::write(&tmp_path, &content);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(IntegrationError::Io(error.to_string()));
    }
    if let Err(error) = fs::rename(&tmp_path, settings_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(IntegrationError::Io(error.to_string()));
    }
    Ok(true)
}

/// Parses, validates, and redacts a raw Claude Code hook JSON payload.
///
/// Explicitly ignores prompts, messages, transcripts, tool responses, raw
/// commands, file contents, and secret tokens.
pub fn parse_and_redact_hook_event(
    raw_bytes: &[u8],
) -> Result<AgentReportedEvent, IntegrationError> {
    if raw_bytes.len() > MAX_HOOK_INPUT_BYTES {
        return Err(IntegrationError::PayloadTooLarge {
            max_bytes: MAX_HOOK_INPUT_BYTES,
        });
    }
    let value: Value = serde_json::from_slice(raw_bytes)
        .map_err(|error| IntegrationError::MalformedPayload(error.to_string()))?;
    let obj = value.as_object().ok_or_else(|| {
        IntegrationError::MalformedPayload("root must be a JSON object".to_owned())
    })?;

    let hook_event = obj
        .get("hook_event_name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            IntegrationError::MalformedPayload("missing string field `hook_event_name`".to_owned())
        })?;
    if !SUPPORTED_HOOK_EVENTS.contains(&hook_event) {
        return Err(IntegrationError::UnsupportedHookEvent(
            hook_event.to_owned(),
        ));
    }

    let raw_tool = obj
        .get("tool_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(IntegrationError::MissingToolName)?;
    let tool_name = truncate_chars(&redact_sensitive_text(raw_tool), MAX_TOOL_NAME_LEN);

    let target_hint = obj
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|input| {
            input
                .get("file_path")
                .or_else(|| input.get("path"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(sanitize_target_hint);

    let tool_use_id = obj
        .get("tool_use_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|id| truncate_chars(&redact_sensitive_text(id), 64));

    let dedup_key = format!(
        "{}:{}:{}:{}",
        hook_event,
        tool_name,
        target_hint.as_deref().unwrap_or("-"),
        tool_use_id.as_deref().unwrap_or("-")
    );

    Ok(AgentReportedEvent {
        source: EventSource::AgentReported,
        integration: "claude_code".to_owned(),
        hook_event: hook_event.to_owned(),
        tool_name,
        target_hint,
        dedup_key,
    })
}

/// Parses, redacts, deduplicates, and records one agent-reported hook event
/// under `.drifti/agent-events/claude-code.jsonl`.
pub fn ingest_hook_payload(
    cwd: &Path,
    raw_bytes: &[u8],
) -> Result<IngestOutcome, IntegrationError> {
    use std::io::Read;

    let event = parse_and_redact_hook_event(raw_bytes)?;
    let log_path = cwd.join(AGENT_EVENTS_REL_PATH);
    reject_symlink(&log_path)?;

    let mut seen_keys = HashSet::new();
    let mut existing_lines = 0usize;
    if log_path.is_file() {
        let file =
            fs::File::open(&log_path).map_err(|error| IntegrationError::Io(error.to_string()))?;
        let mut bounded = String::new();
        let limit = u64::try_from(MAX_AGENT_LOG_BYTES).unwrap_or(u64::MAX);
        file.take(limit)
            .read_to_string(&mut bounded)
            .map_err(|error| IntegrationError::Io(error.to_string()))?;
        for line in bounded.lines() {
            existing_lines += 1;
            if let Ok(existing) = serde_json::from_str::<AgentReportedEvent>(line) {
                seen_keys.insert(existing.dedup_key);
            }
        }
    }

    if seen_keys.contains(&event.dedup_key) {
        return Ok(IngestOutcome::Duplicate { event });
    }

    if existing_lines >= MAX_STORED_EVENTS {
        return Ok(IngestOutcome::CapacityReached { event });
    }

    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).map_err(|error| IntegrationError::Io(error.to_string()))?;
    }
    reject_symlink(&log_path)?;

    let line = serde_json::to_string(&event)
        .map_err(|error| IntegrationError::MalformedPayload(error.to_string()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|error| IntegrationError::Io(error.to_string()))?;
    writeln!(file, "{line}").map_err(|error| IntegrationError::Io(error.to_string()))?;

    Ok(IngestOutcome::Recorded { event })
}

/// Redacts common API keys, tokens, credentials, and control/BiDi characters.
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let sanitized = sanitize_terminal_text(input);
    let mut words = Vec::new();
    let mut prev_was_bearer = false;

    for token in sanitized.split_whitespace() {
        if prev_was_bearer {
            words.push("[REDACTED]".to_owned());
            prev_was_bearer = false;
            continue;
        }
        if token.eq_ignore_ascii_case("bearer") {
            words.push("Bearer".to_owned());
            prev_was_bearer = true;
            continue;
        }
        words.push(redact_single_token(token));
    }
    words.join(" ")
}

fn redact_single_token(token: &str) -> String {
    if looks_like_secret_token(token) {
        return "[REDACTED]".to_owned();
    }
    if let Some((key, _value)) = split_secret_assignment(token) {
        return format!("{key}=[REDACTED]");
    }
    if token.contains('/') {
        let segments: Vec<String> = token
            .split('/')
            .map(|segment| {
                if looks_like_secret_token(segment) {
                    "[REDACTED]".to_owned()
                } else if let Some((key, _)) = split_secret_assignment(segment) {
                    format!("{key}=[REDACTED]")
                } else {
                    segment.to_owned()
                }
            })
            .collect();
        return segments.join("/");
    }
    token.to_owned()
}

fn sanitize_target_hint(raw: &str) -> String {
    let without_uri = raw
        .strip_prefix("file://")
        .or_else(|| raw.strip_prefix("FILE://"))
        .unwrap_or(raw);
    let unified = without_uri.replace('\\', "/");
    let has_traversal = unified.split('/').any(|segment| segment == "..");
    // Strip host absolute paths, file:// URIs, and traversal paths to basename first.
    let narrowed = if unified.starts_with('/') || is_windows_drive_prefix(&unified) || has_traversal
    {
        unified
            .rsplit('/')
            .find(|segment| !segment.is_empty())
            .unwrap_or("file")
            .to_owned()
    } else {
        unified
    };
    let redacted = redact_sensitive_text(&narrowed);
    truncate_chars(&redacted, MAX_TARGET_HINT_LEN)
}

fn is_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn looks_like_secret_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|ch: char| {
        matches!(
            ch,
            '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']' | '{' | '}' | '<' | '>'
        )
    });
    let candidate = trimmed
        .rsplit_once(':')
        .map(|(_, right)| right)
        .unwrap_or(trimmed);
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxs-",
        "eyJ",
        "-----BEGIN",
    ];
    PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix) || candidate.starts_with(prefix))
}

fn split_secret_assignment(token: &str) -> Option<(&str, &str)> {
    let (key, value) = token.split_once('=')?;
    let lower = key.to_ascii_lowercase();
    let sensitive_key = [
        "token",
        "secret",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "authorization",
        "auth",
        "private_key",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if sensitive_key && !value.is_empty() {
        Some((key, value))
    } else {
        None
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn parse_settings_object(
    existing_json: Option<&str>,
) -> Result<Map<String, Value>, IntegrationError> {
    let Some(raw) = existing_json else {
        return Ok(Map::new());
    };
    if raw.trim().is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|error| IntegrationError::InvalidSettingsJson(error.to_string()))?;
    parsed
        .as_object()
        .cloned()
        .ok_or(IntegrationError::SettingsRootNotObject)
}

fn drifti_matcher_entry() -> Value {
    serde_json::json!({
        "matcher": "*",
        "hooks": [
            {
                "type": "command",
                "command": DRIFTI_HOOK_COMMAND
            }
        ]
    })
}

fn is_drifti_hook_object(hook: &Value) -> bool {
    hook.get("command")
        .and_then(Value::as_str)
        .map(|cmd| cmd.trim() == DRIFTI_HOOK_COMMAND)
        .unwrap_or(false)
}

fn array_has_drifti_hook(entries: &[Value]) -> bool {
    entries.iter().any(|entry| {
        entry
            .get("hooks")
            .and_then(Value::as_array)
            .map(|hooks| hooks.iter().any(is_drifti_hook_object))
            .unwrap_or(false)
    })
}

fn count_non_drifti_hooks(hooks_obj: &Map<String, Value>) -> usize {
    hooks_obj
        .values()
        .filter_map(Value::as_array)
        .flat_map(|entries| entries.iter())
        .filter_map(|entry| entry.get("hooks").and_then(Value::as_array))
        .flat_map(|hooks| hooks.iter())
        .filter(|hook| !is_drifti_hook_object(hook))
        .count()
}
