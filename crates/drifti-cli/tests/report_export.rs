// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration and security tests for offline HTML report export:
//! - Preserves coverage, source, skips, truncation, and exit status.
//! - Matches terminal report counts from the shared versioned report model.
//! - Escapes hostile markup filenames and strips/redacts secret canaries.
//! - Omits environment variables, child argv, prompts, and transcripts.
//! - Refuses accidental overwrite (before spawn and atomically at write time).
//! - Fails closed on unwritable destinations and symlinks.

use std::fs;
use std::process::Command;

use drifti_cli::report::{
    render_offline_html, EvidenceSource, SanitizedRunReport, REPORT_SCHEMA_VERSION,
};
use drifti_cli::result::{ResultStatus, RunEvidenceSummary, RunExitStatus, RunResult};
use drifti_cli::{EXIT_INTERNAL, EXIT_USAGE};

fn drifti_bin() -> &'static str {
    env!("CARGO_BIN_EXE_drifti")
}

#[test]
fn offline_html_export_matches_terminal_counts_and_has_no_external_resources() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("keep.txt"), "before").expect("seed keep");
    fs::write(dir.path().join("remove.txt"), "gone").expect("seed remove");
    let report_path = dir.path().join("observation-report.html");

    #[cfg(unix)]
    let child_argv = [
        "sh",
        "-c",
        "printf 'added' > new_file.txt; printf 'after!' > keep.txt; rm remove.txt",
    ];
    #[cfg(windows)]
    let child_argv = [
        "cmd",
        "/C",
        "echo added>new_file.txt && echo after!>keep.txt && del remove.txt",
    ];

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["run", "--backend", "portable", "--report-html"])
        .arg(&report_path)
        .arg("--")
        .args(child_argv)
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("coverage: incomplete"));
    assert!(stdout.contains("exit status: exited (code 0)"));
    assert!(
        stdout.contains("evidence: 1 added, 1 modified, 1 deleted (skipped: 0, truncated: false)")
    );
    assert!(stdout.contains("report html:"));

    let html = fs::read_to_string(&report_path).expect("read exported html");
    // Offline & zero-telemetry invariants: strict CSP, zero scripts, zero external URLs.
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));

    // Preserves schema version, coverage, source, skips, truncation, exit status, and counts.
    assert!(html.contains(&format!("Schema v{REPORT_SCHEMA_VERSION}")));
    assert!(html.contains("portable_workspace_diff"));
    assert!(html.contains("coverage: incomplete"));
    assert!(html.contains("exited (code 0)"));
    assert!(
        html.contains("<span class=\"tile-label\">Added</span><span class=\"tile-value\">1</span>")
    );
    assert!(html
        .contains("<span class=\"tile-label\">Modified</span><span class=\"tile-value\">1</span>"));
    assert!(html
        .contains("<span class=\"tile-label\">Deleted</span><span class=\"tile-value\">1</span>"));
    assert!(html
        .contains("<span class=\"tile-label\">Skipped</span><span class=\"tile-value\">0</span>"));
    assert!(html.contains(
        "<span class=\"tile-label\">Truncated</span><span class=\"tile-value\">false</span>"
    ));
    assert!(html.contains("new_file.txt"));
    assert!(html.contains("keep.txt"));
    assert!(html.contains("remove.txt"));
    // Exported HTML file itself must not pollute its own workspace diff.
    assert!(!html.contains("observation-report.html"));
}

#[test]
fn hostile_markup_and_secret_canaries_are_escaped_or_omitted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report_path = dir.path().join("sanitized.html");

    let env_canary = "DRIFTI_ENV_CANARY_9f8e7d6c5b4a";
    let argv_canary = "sk-proj-ARGV_CANARY_SECRET_12345";
    let content_canary = "PROMPT_AND_TRANSCRIPT_CANARY_XYZ";

    #[cfg(unix)]
    let child_argv = [
        "sh",
        "-c",
        "printf '%s' \"$2\" > 'a&b<img src=x onerror=alert(1)>.txt'",
        "sh",
        argv_canary,
        content_canary,
    ];
    #[cfg(windows)]
    let child_argv = [
        "cmd",
        "/C",
        "echo PROMPT_AND_TRANSCRIPT_CANARY_XYZ>hostile_test.txt && rem sk-proj-ARGV_CANARY_SECRET_12345",
    ];

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .env("DRIFTI_TEST_SECRET_TOKEN", env_canary)
        .args(["run", "--backend", "portable", "--report-html"])
        .arg(&report_path)
        .arg("--")
        .args(child_argv)
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(0));
    let html = fs::read_to_string(&report_path).expect("read exported html");

    // Secret canaries from env, argv, and file content must never appear.
    assert!(!html.contains(env_canary));
    assert!(!html.contains(argv_canary));
    assert!(!html.contains(content_canary));

    #[cfg(unix)]
    {
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("a&amp;b&lt;img src=x onerror=alert(1)&gt;.txt"));
    }

    // Also verify model-level hostile markup & path-embedded token redaction across all platforms.
    let synthetic = RunResult {
        status: ResultStatus::Incomplete,
        requested_backend: "auto".to_owned(),
        backend: "portable".to_owned(),
        fallback_reason: Some("fallback <script>alert(1)</script> Bearer supersecret".to_owned()),
        coverage: "incomplete".to_owned(),
        elapsed_ms: 42,
        exit_status: RunExitStatus::Exited,
        child_exit: Some(7),
        signal: None,
        evidence: RunEvidenceSummary {
            added: vec![
                "dir/sk-proj-PATHSECRET/\" onclick=\"alert(1).txt".to_owned(),
                "a&b<script>evil()</script>.txt".to_owned(),
            ],
            modified: vec!["endpoint?foo=1&token=QUERYSECRET".to_owned()],
            deleted: vec![],
            events_observed: 3,
            skipped_files: 4,
            truncated: true,
        },
        not_observed: vec!["Reads & <network> not observed".to_owned()],
        report_html_path: None,
    };

    let report = SanitizedRunReport::from_run_result(&synthetic);
    assert_eq!(report.source, EvidenceSource::PortableWorkspaceDiff);
    assert_eq!(report.counts.added, 2);
    assert_eq!(report.counts.modified, 1);
    assert_eq!(report.counts.skipped_files, 4);
    assert!(report.counts.truncated);
    assert_eq!(report.exit_status_label(), "exited (code 7)");

    let rendered = render_offline_html(&report);
    assert!(!rendered.contains("<script>"));
    assert!(!rendered.contains("sk-proj-PATHSECRET"));
    assert!(!rendered.contains("QUERYSECRET"));
    assert!(!rendered.contains("supersecret"));
    assert!(rendered.contains("dir/[REDACTED]/&quot; onclick=&quot;alert(1).txt"));
    assert!(rendered.contains("a&amp;b&lt;script&gt;evil()&lt;/script&gt;.txt"));
    assert!(rendered.contains("endpoint?foo=1&amp;token=[REDACTED]"));
    assert!(rendered
        .contains("<span class=\"tile-label\">Skipped</span><span class=\"tile-value\">4</span>"));
    assert!(rendered.contains(
        "<span class=\"tile-label\">Truncated</span><span class=\"tile-value\">true</span>"
    ));
    assert!(rendered.contains("exited (code 7)"));
}

#[test]
fn refuses_accidental_overwrite_before_spawning_child() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report_path = dir.path().join("existing.html");
    let sentinel_html = "<html>sentinel-do-not-overwrite</html>";
    fs::write(&report_path, sentinel_html).expect("seed existing report");
    let side_effect = dir.path().join("child-ran.txt");

    #[cfg(unix)]
    let child_argv = ["sh", "-c", "printf 'ran' > child-ran.txt"];
    #[cfg(windows)]
    let child_argv = ["cmd", "/C", "echo ran>child-ran.txt"];

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["run", "--backend", "portable", "--report-html"])
        .arg(&report_path)
        .arg("--")
        .args(child_argv)
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(i32::from(EXIT_USAGE)));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing to overwrite existing report file"));
    assert_eq!(fs::read_to_string(&report_path).unwrap(), sentinel_html);
    // Preflight failed before spawning the child.
    assert!(!side_effect.exists());
}

#[test]
fn nonzero_incomplete_run_exports_exit_status_and_propagates_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report_path = dir.path().join("nonzero.html");

    #[cfg(unix)]
    let child_argv = ["sh", "-c", "exit 17"];
    #[cfg(windows)]
    let child_argv = ["cmd", "/C", "exit /B 17"];

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["run", "--backend", "portable", "--report-html"])
        .arg(&report_path)
        .arg("--")
        .args(child_argv)
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(17));
    let html = fs::read_to_string(&report_path).expect("read exported html");
    assert!(html.contains("coverage: incomplete"));
    assert!(html.contains("exited (code 17)"));
}

#[test]
fn rejects_unwritable_and_directory_destinations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_parent = dir.path().join("nonexistent-dir/report.html");

    #[cfg(unix)]
    let child_argv = ["true"];
    #[cfg(windows)]
    let child_argv = ["cmd", "/C", "exit /B 0"];

    let missing_output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["run", "--backend", "portable", "--report-html"])
        .arg(&missing_parent)
        .arg("--")
        .args(child_argv)
        .output()
        .expect("run missing parent");
    assert_eq!(missing_output.status.code(), Some(i32::from(EXIT_INTERNAL)));

    // Existing directory as destination is rejected as usage error.
    let existing_dir = dir.path().join("subdir");
    fs::create_dir_all(&existing_dir).expect("mkdir");
    let dir_output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["run", "--backend", "portable", "--report-html"])
        .arg(&existing_dir)
        .arg("--")
        .args(child_argv)
        .output()
        .expect("run dir dest");
    assert_eq!(dir_output.status.code(), Some(i32::from(EXIT_USAGE)));
}

#[cfg(unix)]
#[test]
fn rejects_symlink_target_and_symlink_ancestor_during_export() {
    use std::os::unix::fs::symlink;

    use drifti_cli::report::{export_html_report, ReportExportError};

    let workspace = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");

    let report = SanitizedRunReport::from_run_result(&RunResult {
        status: ResultStatus::Incomplete,
        requested_backend: "portable".to_owned(),
        backend: "portable".to_owned(),
        fallback_reason: None,
        coverage: "incomplete".to_owned(),
        elapsed_ms: 1,
        exit_status: RunExitStatus::Exited,
        child_exit: Some(0),
        signal: None,
        evidence: RunEvidenceSummary::default(),
        not_observed: vec![],
        report_html_path: None,
    });

    // Symlink target
    let link_target = workspace.path().join("link.html");
    symlink(outside.path().join("pwn.html"), &link_target).expect("symlink target");
    assert!(matches!(
        export_html_report(workspace.path(), &link_target, &report),
        Err(ReportExportError::SymlinkNotAllowed(_))
    ));
    assert!(!outside.path().join("pwn.html").exists());

    // Symlink ancestor directory
    let linked_dir = workspace.path().join("linked-dir");
    symlink(outside.path(), &linked_dir).expect("symlink dir");
    assert!(matches!(
        export_html_report(workspace.path(), &linked_dir.join("out.html"), &report),
        Err(ReportExportError::SymlinkNotAllowed(_))
    ));
    assert!(!outside.path().join("out.html").exists());

    // Symlink ancestor reached via `..` traversal (subdir/../linked-dir/out.html)
    let subdir = workspace.path().join("subdir");
    fs::create_dir_all(&subdir).expect("mkdir subdir");
    let traversed = std::path::Path::new("subdir/../linked-dir/via-dotdot.html");
    assert!(matches!(
        export_html_report(workspace.path(), traversed, &report),
        Err(ReportExportError::SymlinkNotAllowed(_))
    ));
    assert!(!outside.path().join("via-dotdot.html").exists());

    // Symlink sibling reached via `../linked-dir/out.html` from subdir
    let parent_traversed = std::path::Path::new("../linked-dir/via-parent.html");
    assert!(matches!(
        export_html_report(&subdir, parent_traversed, &report),
        Err(ReportExportError::SymlinkNotAllowed(_))
    ));
    assert!(!outside.path().join("via-parent.html").exists());
}

#[test]
fn refuses_overwrite_atomically_when_child_creates_report_path_mid_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report_path = dir.path().join("raced.html");

    #[cfg(unix)]
    let child_argv = ["sh", "-c", "printf 'child-created' > raced.html"];
    #[cfg(windows)]
    let child_argv = ["cmd", "/C", "echo child-created>raced.html"];

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["run", "--backend", "portable", "--report-html"])
        .arg(&report_path)
        .arg("--")
        .args(child_argv)
        .output()
        .expect("run raced");

    assert_eq!(output.status.code(), Some(i32::from(EXIT_USAGE)));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing to overwrite existing report file"));
    assert!(fs::read_to_string(&report_path)
        .unwrap()
        .contains("child-created"));
}
