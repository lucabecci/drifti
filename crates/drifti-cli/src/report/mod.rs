// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Versioned, sanitized observation report model shared between terminal
//! rendering and explicit offline HTML export.

pub mod export;
pub mod html;

use serde::{Deserialize, Serialize};

use crate::integrations::hooks::redact_sensitive_text;
use crate::render::text::sanitize_terminal_text;
use crate::result::{RunExitStatus, RunResult};

pub use export::{
    export_html_report, preflight_report_destination, resolve_report_path, ReportExportError,
};
pub use html::{escape_html, render_offline_html};

/// Schema version for [`SanitizedRunReport`].
pub const REPORT_SCHEMA_VERSION: &str = "1";

/// Evidence source label preserved across terminal and HTML reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    PortableWorkspaceDiff,
    LinuxPtrace,
    Unknown,
}

impl EvidenceSource {
    #[must_use]
    pub fn from_backend(backend: &str) -> Self {
        match backend {
            "portable" => Self::PortableWorkspaceDiff,
            "linux" => Self::LinuxPtrace,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortableWorkspaceDiff => "portable_workspace_diff",
            Self::LinuxPtrace => "linux_ptrace",
            Self::Unknown => "unknown",
        }
    }
}

/// Summary counts shared between terminal and offline HTML views.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportCounts {
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub events_observed: u64,
    pub skipped_files: usize,
    pub truncated: bool,
}

/// Redacted relative workspace paths grouped by change kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPaths {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

/// Versioned, sanitized run report model shared between terminal and HTML export.
///
/// Explicitly omits environment variables, child argv, prompts, raw file
/// contents, and transcripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedRunReport {
    pub schema_version: String,
    pub requested_backend: String,
    pub backend: String,
    pub source: EvidenceSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub coverage: String,
    pub elapsed_ms: u64,
    pub exit_status: RunExitStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_exit: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    pub counts: ReportCounts,
    pub paths: ReportPaths,
    pub not_observed: Vec<String>,
}

impl SanitizedRunReport {
    /// Builds a sanitized, versioned report from a [`RunResult`].
    #[must_use]
    pub fn from_run_result(result: &RunResult) -> Self {
        let added: Vec<String> = result
            .evidence
            .added
            .iter()
            .map(|path| redact_report_path(path))
            .collect();
        let modified: Vec<String> = result
            .evidence
            .modified
            .iter()
            .map(|path| redact_report_path(path))
            .collect();
        let deleted: Vec<String> = result
            .evidence
            .deleted
            .iter()
            .map(|path| redact_report_path(path))
            .collect();

        Self {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            requested_backend: sanitize_terminal_text(&result.requested_backend),
            backend: sanitize_terminal_text(&result.backend),
            source: EvidenceSource::from_backend(&result.backend),
            fallback_reason: result.fallback_reason.as_deref().map(redact_sensitive_text),
            coverage: sanitize_terminal_text(&result.coverage),
            elapsed_ms: result.elapsed_ms,
            exit_status: result.exit_status,
            child_exit: result.child_exit,
            signal: result.signal,
            counts: ReportCounts {
                added: added.len(),
                modified: modified.len(),
                deleted: deleted.len(),
                events_observed: result.evidence.events_observed,
                skipped_files: result.evidence.skipped_files,
                truncated: result.evidence.truncated,
            },
            paths: ReportPaths {
                added,
                modified,
                deleted,
            },
            not_observed: result
                .not_observed
                .iter()
                .map(|item| sanitize_terminal_text(item))
                .collect(),
        }
    }

    #[must_use]
    pub fn delta_total(&self) -> usize {
        self.counts.added + self.counts.modified + self.counts.deleted
    }

    #[must_use]
    pub fn exit_status_label(&self) -> String {
        match self.exit_status {
            RunExitStatus::Exited => match self.child_exit {
                Some(code) => format!("exited (code {code})"),
                None => "exited".to_owned(),
            },
            RunExitStatus::Interrupted => match self.signal {
                Some(sig) => format!("interrupted (signal {sig})"),
                None => "interrupted".to_owned(),
            },
        }
    }
}

/// Sanitizes and redacts a workspace-relative path for report display.
///
/// Strips `file://` prefixes, absolute host prefixes, and traversal components,
/// escapes terminal control/BiDi characters, and redacts embedded secret tokens
/// while preserving normal UTF-8 filenames and spaces.
#[must_use]
pub fn redact_report_path(raw: &str) -> String {
    let without_uri = raw
        .strip_prefix("file://")
        .or_else(|| raw.strip_prefix("FILE://"))
        .unwrap_or(raw);
    let unified = without_uri.replace('\\', "/");
    let has_traversal = unified.split('/').any(|segment| segment == "..");
    let narrowed = if unified.starts_with('/') || is_windows_drive_prefix(&unified) || has_traversal
    {
        unified
            .rsplit('/')
            .find(|segment| !segment.is_empty() && *segment != "." && *segment != "..")
            .unwrap_or("file")
            .to_owned()
    } else {
        unified
    };

    narrowed
        .split('/')
        .map(redact_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn redact_path_segment(segment: &str) -> String {
    let sanitized = sanitize_terminal_text(segment);
    if !sanitized.contains(' ') {
        return redact_sensitive_text(&sanitized);
    }
    // Preserve exact spacing in normal filenames while still redacting tokens.
    let mut out = String::with_capacity(sanitized.len());
    let mut word = String::new();
    let mut prev_was_bearer = false;

    for ch in sanitized.chars() {
        if ch.is_whitespace() {
            if !word.is_empty() {
                push_redacted_word(&mut out, &word, &mut prev_was_bearer);
                word.clear();
            }
            out.push(ch);
        } else {
            word.push(ch);
        }
    }
    if !word.is_empty() {
        push_redacted_word(&mut out, &word, &mut prev_was_bearer);
    }
    out
}

fn push_redacted_word(out: &mut String, word: &str, prev_was_bearer: &mut bool) {
    if *prev_was_bearer {
        out.push_str("[REDACTED]");
        *prev_was_bearer = false;
    } else if word.eq_ignore_ascii_case("bearer") {
        out.push_str("Bearer");
        *prev_was_bearer = true;
    } else {
        out.push_str(&redact_sensitive_text(word));
    }
}

fn is_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}
