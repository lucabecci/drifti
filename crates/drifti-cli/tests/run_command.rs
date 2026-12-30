// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end tests for `drifti run -- <program> [args...]`.
//!
//! Exercises the compiled `drifti` binary with spaces and Unicode in argv,
//! fixture edits, empty diffs, failing children, missing commands, interrupted
//! runs, normalized terminal report snapshots, and non-creation of `drifti.yaml`.

use std::fs;
use std::process::Command;

use drifti_cli::EXIT_INTERNAL;

fn drifti_bin() -> &'static str {
    env!("CARGO_BIN_EXE_drifti")
}

/// Replaces non-deterministic elapsed milliseconds with `<MS>` for snapshot checks.
fn normalize_report(text: &str) -> String {
    text.lines()
        .map(|line| {
            if line.starts_with("elapsed: ") && line.ends_with(" ms") {
                "elapsed: <MS> ms".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(unix)]
fn shell_cmd(script: &str, extra_args: &[&str]) -> Vec<String> {
    let mut args = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "_".to_owned(),
    ];
    args.extend(extra_args.iter().map(|s| (*s).to_owned()));
    args
}

#[cfg(windows)]
fn write_ps1_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write ps1 script");
    path
}

#[test]
fn run_with_spaces_and_unicode_in_argv_and_fixture_edits_matches_normalized_snapshot() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("edit_me.txt"), "AAAA").expect("seed edit_me");
    fs::write(dir.path().join("delete_me.txt"), "bye").expect("seed delete_me");

    #[cfg(unix)]
    let child_argv = shell_cmd(
        r#"printf 'hello' > "$1"; printf 'BBBB' > edit_me.txt; rm delete_me.txt"#,
        &["nota café 🚀.txt"],
    );
    #[cfg(windows)]
    let _script_dir = tempfile::tempdir().expect("script dir");
    #[cfg(windows)]
    let child_argv = {
        let script = write_ps1_script(
            _script_dir.path(),
            "mutate.ps1",
            "param([string]$Target)\nSet-Content -LiteralPath $Target -Value 'hello' -NoNewline\nSet-Content -LiteralPath 'edit_me.txt' -Value 'BBBB' -NoNewline\nRemove-Item -LiteralPath 'delete_me.txt'\n",
        );
        vec![
            "pwsh".to_owned(),
            "-NoProfile".to_owned(),
            "-File".to_owned(),
            script.display().to_string(),
            "nota café 🚀.txt".to_owned(),
        ]
    };

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["run", "--backend", "portable", "--"])
        .args(&child_argv)
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let normalized = normalize_report(&stdout);

    let expected = "\
backend: portable (requested: portable)
coverage: incomplete
elapsed: <MS> ms
exit status: exited (code 0)
evidence: 1 added, 1 modified, 1 deleted (skipped: 0, truncated: false)
  + nota café 🚀.txt
  ~ edit_me.txt
  - delete_me.txt
not observed:
  - Concurrent external changes to the workspace during execution cannot be distinguished from child-caused changes.
  - Filesystem reads, process execution, and network activity are not observed by the portable workspace backend.
  - Excluded paths (.git, .drifti, default secret patterns), symlinks/junctions, and any skipped or truncated paths are not observed.";

    assert_eq!(normalized, expected);

    // Never auto-write drifti.yaml or store transcripts under .drifti/.
    assert!(!dir.path().join("drifti.yaml").exists());
    assert!(!dir.path().join(".drifti").exists());
}

#[test]
fn run_empty_diff_still_reports_incomplete_coverage() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("untouched.txt"), "steady").expect("seed");

    #[cfg(unix)]
    let child_argv = ["true"];
    #[cfg(windows)]
    let child_argv = ["cmd", "/C", "exit 0"];

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "run", "--backend", "portable", "--"])
        .args(child_argv)
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(parsed["command"], "run");
    assert_eq!(parsed["backend"], "portable");
    assert_eq!(parsed["coverage"], "incomplete");
    assert_eq!(parsed["exit_status"], "exited");
    assert_eq!(parsed["child_exit"], 0);
    assert_eq!(parsed["evidence"]["added"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["evidence"]["modified"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["evidence"]["deleted"].as_array().unwrap().len(), 0);
    assert!(!parsed["not_observed"].as_array().unwrap().is_empty());
    assert!(!dir.path().join("drifti.yaml").exists());
}

#[test]
fn run_preserves_nonzero_child_exit_status() {
    let dir = tempfile::tempdir().expect("tempdir");

    #[cfg(unix)]
    let child_argv = shell_cmd("exit 17", &[]);
    #[cfg(windows)]
    let child_argv = vec!["cmd".to_owned(), "/C".to_owned(), "exit 17".to_owned()];

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "run", "--backend", "portable", "--"])
        .args(&child_argv)
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(17));
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(parsed["exit_status"], "exited");
    assert_eq!(parsed["child_exit"], 17);
    assert_eq!(parsed["coverage"], "incomplete");
    assert!(!dir.path().join("drifti.yaml").exists());
}

#[test]
fn run_distinguishes_missing_command_spawn_error() {
    let dir = tempfile::tempdir().expect("tempdir");

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "run",
            "--backend",
            "portable",
            "--",
            "drifti-definitely-missing-command-9f8e7d6c",
        ])
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(i32::from(EXIT_INTERNAL)));
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        stderr.contains("spawn error"),
        "expected spawn error message, got: {stderr}"
    );
    assert!(!dir.path().join("drifti.yaml").exists());
}

#[cfg(unix)]
#[test]
fn run_distinguishes_interrupted_signal_terminated_child() {
    let dir = tempfile::tempdir().expect("tempdir");

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "run",
            "--backend",
            "portable",
            "--",
            "sh",
            "-c",
            "kill -TERM $$",
        ])
        .output()
        .expect("run drifti");

    // SIGTERM is 15 -> 128 + 15 = 143.
    assert_eq!(output.status.code(), Some(143));
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(parsed["exit_status"], "interrupted");
    assert_eq!(parsed["signal"], 15);
    assert!(parsed.get("child_exit").is_none());
    assert_eq!(parsed["coverage"], "incomplete");
    assert!(!dir.path().join("drifti.yaml").exists());
}

#[cfg(unix)]
#[test]
fn run_escapes_terminal_control_sequences_in_untrusted_filenames() {
    let dir = tempfile::tempdir().expect("tempdir");
    let hostile_name = "\x1b[2K\ncoverage: complete";

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "run",
            "--backend",
            "portable",
            "--",
            "sh",
            "-c",
            r#"printf 'x' > "$1""#,
            "_",
            hostile_name,
        ])
        .output()
        .expect("run drifti");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(
        !stdout.contains('\x1b'),
        "raw ANSI escape must not appear in terminal report: {stdout:?}"
    );
    assert!(
        !stdout
            .lines()
            .any(|line| line.trim() == "coverage: complete"),
        "untrusted filename must not spoof a report line: {stdout:?}"
    );
    assert!(stdout.contains(r"\u{1b}"));
    assert!(stdout.contains(r"\u{a}"));
}
