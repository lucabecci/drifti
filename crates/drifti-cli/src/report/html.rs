// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Self-contained, offline HTML renderer for [`SanitizedRunReport`].
//!
//! Emits zero external resources, zero JavaScript, and strict HTML escaping on
//! every dynamic field.

use std::fmt::Write as _;

use super::SanitizedRunReport;

/// Escapes HTML special characters so untrusted filenames and strings cannot
/// inject markup or attributes.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Renders a self-contained offline HTML5 document from `report`.
///
/// Guarantees:
/// - Strict Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'`).
/// - No `<script>`, no remote URLs, no external stylesheets/fonts/images, no telemetry.
/// - Preserves schema version, coverage, source, skips, truncation, exit status,
///   counts, redacted paths, and limitations.
#[must_use]
pub fn render_offline_html(report: &SanitizedRunReport) -> String {
    let mut out = String::with_capacity(4096);
    let coverage_class = match report.coverage.as_str() {
        "complete" => "badge-ok",
        "incomplete" => "badge-warn",
        _ => "badge-err",
    };

    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';\">\n",
    );
    out.push_str("<title>Drifti Observation Report</title>\n");
    out.push_str("<style>\n");
    out.push_str(OFFLINE_STYLESHEET);
    out.push_str("\n</style>\n</head>\n<body>\n<main class=\"container\">\n");

    // Header
    out.push_str("<header class=\"header\">\n");
    out.push_str("<h1>Drifti Observation Report</h1>\n");
    let _ = writeln!(
        out,
        "<p class=\"meta\">Schema v{} &middot; <span class=\"badge {coverage_class}\">coverage: {}</span> &middot; source: <code>{}</code></p>",
        escape_html(&report.schema_version),
        escape_html(&report.coverage),
        escape_html(report.source.as_str()),
    );
    out.push_str("</header>\n");

    // Summary metadata
    out.push_str("<section class=\"card\">\n<h2>Run Summary</h2>\n<dl class=\"kv\">\n");
    let _ = writeln!(
        out,
        "<dt>Backend</dt><dd><code>{}</code> (requested: <code>{}</code>)</dd>",
        escape_html(&report.backend),
        escape_html(&report.requested_backend),
    );
    let _ = writeln!(
        out,
        "<dt>Source</dt><dd><code>{}</code></dd>",
        escape_html(report.source.as_str()),
    );
    if let Some(reason) = &report.fallback_reason {
        let _ = writeln!(out, "<dt>Fallback</dt><dd>{}</dd>", escape_html(reason),);
    }
    let _ = writeln!(
        out,
        "<dt>Coverage</dt><dd><code>{}</code></dd>",
        escape_html(&report.coverage),
    );
    let _ = writeln!(
        out,
        "<dt>Exit Status</dt><dd><code>{}</code></dd>",
        escape_html(&report.exit_status_label()),
    );
    let _ = writeln!(out, "<dt>Elapsed</dt><dd>{} ms</dd>", report.elapsed_ms,);
    out.push_str("</dl>\n</section>\n");

    // Counts grid
    out.push_str("<section class=\"card\">\n<h2>Evidence Counts</h2>\n<div class=\"counts\">\n");
    push_count_tile(&mut out, "Added", &report.counts.added.to_string());
    push_count_tile(&mut out, "Modified", &report.counts.modified.to_string());
    push_count_tile(&mut out, "Deleted", &report.counts.deleted.to_string());
    push_count_tile(
        &mut out,
        "Skipped",
        &report.counts.skipped_files.to_string(),
    );
    push_count_tile(
        &mut out,
        "Truncated",
        if report.counts.truncated {
            "true"
        } else {
            "false"
        },
    );
    push_count_tile(
        &mut out,
        "Events Observed",
        &report.counts.events_observed.to_string(),
    );
    out.push_str("</div>\n</section>\n");

    // Workspace deltas
    out.push_str("<section class=\"card\">\n<h2>Observed Paths (Redacted)</h2>\n");
    if report.backend == "portable" {
        if report.delta_total() == 0 {
            out.push_str("<p class=\"muted\">No workspace file changes.</p>\n");
        } else {
            out.push_str("<ul class=\"deltas\">\n");
            for path in &report.paths.added {
                let _ = writeln!(
                    out,
                    "<li class=\"delta-add\"><span class=\"sym\">+</span> <code>{}</code></li>",
                    escape_html(path),
                );
            }
            for path in &report.paths.modified {
                let _ = writeln!(
                    out,
                    "<li class=\"delta-mod\"><span class=\"sym\">~</span> <code>{}</code></li>",
                    escape_html(path),
                );
            }
            for path in &report.paths.deleted {
                let _ = writeln!(
                    out,
                    "<li class=\"delta-del\"><span class=\"sym\">-</span> <code>{}</code></li>",
                    escape_html(path),
                );
            }
            out.push_str("</ul>\n");
        }
    } else {
        let _ = writeln!(
            out,
            "<p class=\"muted\">{} semantic events observed (paths omitted in summary view).</p>",
            report.counts.events_observed,
        );
    }
    out.push_str("</section>\n");

    // Not observed / limitations
    out.push_str("<section class=\"card\">\n<h2>Not Observed</h2>\n<ul>\n");
    for item in &report.not_observed {
        let _ = writeln!(out, "<li>{}</li>", escape_html(item));
    }
    out.push_str("</ul>\n</section>\n");

    // Footer
    out.push_str("<footer class=\"footer\">\n");
    out.push_str(
        "<p>Generated locally by Drifti for offline review. Environment variables, command arguments, prompts, raw file contents, and transcripts are omitted.</p>\n",
    );
    out.push_str("</footer>\n</main>\n</body>\n</html>\n");
    out
}

fn push_count_tile(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "<div class=\"tile\"><span class=\"tile-label\">{}</span><span class=\"tile-value\">{}</span></div>",
        escape_html(label),
        escape_html(value),
    );
}

const OFFLINE_STYLESHEET: &str = "\
:root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; }
body { margin: 0; padding: 24px; background: Canvas; color: CanvasText; }
.container { max-width: 880px; margin: 0 auto; }
.header { margin-bottom: 20px; }
h1 { margin: 0 0 8px 0; font-size: 1.6rem; }
h2 { margin: 0 0 12px 0; font-size: 1.1rem; }
.meta { margin: 0; opacity: 0.85; font-size: 0.95rem; }
.card { border: 1px solid color-mix(in srgb, CanvasText 18%, transparent); border-radius: 8px; padding: 16px 20px; margin-bottom: 16px; }
.kv { display: grid; grid-template-columns: 150px 1fr; gap: 6px 12px; margin: 0; }
.kv dt { font-weight: 600; opacity: 0.8; }
.kv dd { margin: 0; }
.counts { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; }
.tile { border: 1px solid color-mix(in srgb, CanvasText 14%, transparent); border-radius: 6px; padding: 10px 12px; display: flex; flex-direction: column; }
.tile-label { font-size: 0.8rem; opacity: 0.75; }
.tile-value { font-size: 1.25rem; font-weight: 700; font-family: ui-monospace, monospace; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 0.85rem; }
.badge-ok { background: #14532d; color: #dcfce7; }
.badge-warn { background: #78350f; color: #fef3c7; }
.badge-err { background: #7f1d1d; color: #fee2e2; }
.deltas { list-style: none; padding: 0; margin: 0; font-family: ui-monospace, monospace; font-size: 0.9rem; }
.deltas li { padding: 3px 0; word-break: break-all; }
.sym { display: inline-block; width: 1.2em; font-weight: 700; }
.delta-add .sym { color: #16a34a; }
.delta-mod .sym { color: #d97706; }
.delta-del .sym { color: #dc2626; }
.muted { opacity: 0.75; margin: 0; }
.footer { font-size: 0.85rem; opacity: 0.75; margin-top: 20px; }
code { font-family: ui-monospace, monospace; }";
