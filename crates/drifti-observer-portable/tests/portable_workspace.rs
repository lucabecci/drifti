// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-platform fixture tests for `drifti-observer-portable`.
//!
//! Covers equal-size edits, deletion, empty diff, ignored secrets, escape
//! symlinks, inaccessible paths, budget exhaustion, non-zero child status,
//! and strict non-persistence of raw content, absolute paths, and digests.

use std::fs;
use std::num::NonZeroUsize;
use std::time::Duration;

use drifti_observer::{
    CapabilityDomain, CommandSpec, EventSink, ExecutionId, ObservationCoverage, ObservedEvent,
    ObservedResource, Observer, Operation,
};
use drifti_observer_portable::{
    PortableObserver, SkipReason, SnapshotLimits, TruncationReason, LIMITATION_CONCURRENT_CHANGES,
    LIMITATION_EXCLUDED_PATHS, LIMITATION_UNOBSERVED_DOMAINS,
};

fn fixture_bin() -> &'static str {
    env!("CARGO_BIN_EXE_portable-fixture")
}

fn drain_events(cursor: drifti_observer::EventCursor) -> Vec<ObservedEvent> {
    let mut events = Vec::new();
    while let Ok(event) = cursor.try_recv() {
        events.push(event);
    }
    events
}

#[test]
fn reports_sorted_relative_deltas_equal_size_edits_deletions_and_ignores_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    fs::write(root.join("same_size.txt"), "AAAA").expect("seed same_size");
    fs::write(root.join("removed.txt"), "old content").expect("seed removed");
    fs::write(root.join("unchanged.txt"), "steady").expect("seed unchanged");
    fs::write(root.join(".env"), "INITIAL_SECRET=123").expect("seed .env");
    fs::write(root.join("private.pem"), "-----BEGIN KEY-----\nSECRET\n").expect("seed pem");
    fs::create_dir_all(root.join(".drifti")).expect("seed .drifti");
    fs::write(root.join(".drifti/state.db"), "internal").expect("seed state");

    let observer = PortableObserver::new(ExecutionId::from_raw(101)).with_workspace_root(root);
    let command = CommandSpec::try_new(
        fixture_bin(),
        vec!["batch".to_owned()],
        Some(root.display().to_string()),
    )
    .expect("command");
    let (sink, cursor) = EventSink::bounded(NonZeroUsize::new(32).expect("capacity"));

    let (_sink, result) = observer.run_with_report(command, sink);
    let (execution, report) = result.expect("portable run");
    let events = drain_events(cursor);

    // AC-01: sorted relative paths added, modified (equal-size!), deleted.
    assert_eq!(report.delta.added, vec!["alpha.txt", "nested/dir/zeta.txt"]);
    assert_eq!(report.delta.modified, vec!["same_size.txt"]);
    assert_eq!(report.delta.deleted, vec!["removed.txt"]);
    assert_eq!(report.exit_code, Some(0));

    // AC-01: never emit reads, process, or network events; only FilesystemWrite.
    assert_eq!(events.len(), 4);
    let mut emitted_paths = Vec::new();
    for event in &events {
        assert_eq!(event.operation(), Operation::FilesystemWrite);
        match event.resource() {
            ObservedResource::File { path } => {
                assert!(!path.starts_with('/'), "path must be relative: {path}");
                assert!(
                    !path.contains('\\'),
                    "path must use forward slashes: {path}"
                );
                emitted_paths.push(path.as_str());
            }
            other => panic!("unexpected non-file resource: {other:?}"),
        }
    }
    assert_eq!(
        emitted_paths,
        vec![
            "alpha.txt",
            "nested/dir/zeta.txt",
            "removed.txt",
            "same_size.txt"
        ]
    );

    // AC-02: always INCOMPLETE with Process and Network unsupported.
    assert_eq!(
        execution.coverage().status(),
        ObservationCoverage::Incomplete
    );
    assert!(!execution.coverage().is_complete());
    assert!(execution
        .coverage()
        .unsupported_domains()
        .contains(&CapabilityDomain::Process));
    assert!(execution
        .coverage()
        .unsupported_domains()
        .contains(&CapabilityDomain::Network));
    assert!(!observer.capabilities().observes(CapabilityDomain::Process));
    assert!(!observer.capabilities().observes(CapabilityDomain::Network));
    assert!(observer
        .capabilities()
        .observes(CapabilityDomain::Filesystem));

    // AC-03: skipped files (.env, private.pem, .git, .drifti) and concurrent-change limitation surfaced.
    assert!(
        report
            .skipped_counts
            .get(&SkipReason::ExcludedSecret)
            .copied()
            .unwrap_or(0)
            >= 2
    );
    assert!(
        report
            .skipped_counts
            .get(&SkipReason::ExcludedControlDir)
            .copied()
            .unwrap_or(0)
            >= 1
    );
    assert!(report
        .limitations
        .iter()
        .any(|line| line == LIMITATION_CONCURRENT_CHANGES));
    assert!(report
        .limitations
        .iter()
        .any(|line| line == LIMITATION_UNOBSERVED_DOMAINS));
    assert!(report
        .limitations
        .iter()
        .any(|line| line == LIMITATION_EXCLUDED_PATHS));
    assert!(!report.truncated);

    // Security: no raw content, no secret values, no absolute workspace root, no digests in JSON.
    // Known SHA-256 of "BBBB" (equal-size edited content):
    const SHA256_BBBB: &str = "1e73080b857232c20a339368001598463c9778b36d71933997d76775427d0b3a";
    let report_json = serde_json::to_string(&report).expect("serialize report");
    let events_json = serde_json::to_string(&events).expect("serialize events");
    let canonical_root = fs::canonicalize(root)
        .expect("canonical")
        .display()
        .to_string();
    for payload in [&report_json, &events_json] {
        assert!(!payload.contains("NEW_SECRET_CANARY_ALPHA"));
        assert!(!payload.contains("NEW_SECRET_CANARY_BETA"));
        assert!(!payload.contains("DO_NOT_PERSIST_SECRET_VALUE"));
        assert!(!payload.contains("INITIAL_SECRET"));
        assert!(!payload.contains("BEGIN KEY"));
        assert!(!payload.contains("BBBB"));
        assert!(!payload.contains(&canonical_root));
        assert!(!payload.contains("digest"));
        assert!(!payload.to_ascii_lowercase().contains(SHA256_BBBB));
    }
}

#[test]
fn empty_diff_still_marks_incomplete_and_surfaces_limitations() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("readme.txt"), "hello").expect("seed");

    let observer =
        PortableObserver::new(ExecutionId::from_raw(102)).with_workspace_root(dir.path());
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));

    let (_sink, result) = observer.run_with_report(command, sink);
    let (execution, report) = result.expect("run");
    let events = drain_events(cursor);

    assert!(report.delta.is_empty());
    assert!(events.is_empty());
    assert_eq!(
        execution.coverage().status(),
        ObservationCoverage::Incomplete
    );
    assert_eq!(report.exit_code, Some(0));
    assert!(report
        .limitations
        .iter()
        .any(|line| line == LIMITATION_CONCURRENT_CHANGES));
}

#[test]
fn nonzero_child_status_is_preserved_alongside_workspace_deltas() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("same_size.txt"), "AAAA").expect("seed");
    fs::write(dir.path().join("removed.txt"), "bye").expect("seed");

    let observer =
        PortableObserver::new(ExecutionId::from_raw(103)).with_workspace_root(dir.path());
    let command = CommandSpec::try_new(
        fixture_bin(),
        vec!["batch".to_owned(), "17".to_owned()],
        None,
    )
    .expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(16).expect("cap"));

    let (_sink, result) = observer.run_with_report(command, sink);
    let (execution, report) = result.expect("run");

    assert_eq!(execution.exit_code(), Some(17));
    assert_eq!(report.exit_code, Some(17));
    assert_eq!(report.delta.modified, vec!["same_size.txt"]);
    assert_eq!(report.delta.deleted, vec!["removed.txt"]);
    assert_eq!(
        execution.coverage().status(),
        ObservationCoverage::Incomplete
    );
}

#[test]
fn escape_symlinks_dir_symlinks_and_loops_are_skipped_without_reading_outside_targets() {
    let workspace = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");
    let outside_secret = outside.path().join("outside_secret.txt");
    fs::write(&outside_secret, "OUTSIDE_ESCAPE_CANARY").expect("write outside");

    let link_path = workspace.path().join("escape_link.txt");
    let dir_link = workspace.path().join("escape_dir");
    let loop_link = workspace.path().join("loop_dir");

    #[cfg(unix)]
    let created_link = std::os::unix::fs::symlink(&outside_secret, &link_path).is_ok()
        && std::os::unix::fs::symlink(outside.path(), &dir_link).is_ok()
        && std::os::unix::fs::symlink(workspace.path(), &loop_link).is_ok();
    #[cfg(windows)]
    let created_link = std::os::windows::fs::symlink_file(&outside_secret, &link_path).is_ok()
        && std::os::windows::fs::symlink_dir(outside.path(), &dir_link).is_ok()
        && std::os::windows::fs::symlink_dir(workspace.path(), &loop_link).is_ok();

    if !created_link {
        // Windows runners without Developer Mode / SeCreateSymbolicLinkPrivilege
        // cannot create symlinks; skip symlink creation only when OS forbids it.
        return;
    }

    let observer =
        PortableObserver::new(ExecutionId::from_raw(104)).with_workspace_root(workspace.path());
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));

    let (_sink, result) = observer.run_with_report(command, sink);
    let (_execution, report) = result.expect("run");

    assert!(report.delta.is_empty());
    for name in ["escape_link.txt", "escape_dir", "loop_dir"] {
        assert!(
            report
                .skipped
                .iter()
                .any(|entry| entry.relative_path == name
                    && entry.reason == SkipReason::SymlinkOrJunction),
            "expected {name} to be skipped as SymlinkOrJunction"
        );
    }
    let json = serde_json::to_string(&report).expect("json");
    assert!(!json.contains("OUTSIDE_ESCAPE_CANARY"));
}

#[test]
fn budget_exhaustion_truncates_and_surfaces_reasons() {
    let dir = tempfile::tempdir().expect("tempdir");
    for index in 0..10 {
        fs::write(dir.path().join(format!("file_{index}.txt")), "0123456789").expect("write");
    }
    fs::create_dir_all(dir.path().join("a/b/c")).expect("nested");
    fs::write(dir.path().join("a/b/c/deep.txt"), "deep").expect("deep");
    fs::write(dir.path().join("large.bin"), vec![b'x'; 256]).expect("large");

    // 1. Entry budget + depth budget + file size skip.
    let limits = SnapshotLimits {
        max_entries: 3,
        max_depth: 1,
        max_file_bytes: 64,
        ..SnapshotLimits::default()
    };
    let observer = PortableObserver::new(ExecutionId::from_raw(105))
        .with_workspace_root(dir.path())
        .with_limits(limits);
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));
    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("run");
    assert!(report.truncated);
    assert!(report.truncations.contains(&TruncationReason::MaxEntries));
    assert!(report
        .limitations
        .iter()
        .any(|line| line.contains("entry limit reached")));

    // 2. Total byte budget exhaustion.
    let byte_limits = SnapshotLimits {
        max_total_bytes: 16,
        max_file_bytes: 64,
        ..SnapshotLimits::default()
    };
    let observer = PortableObserver::new(ExecutionId::from_raw(106))
        .with_workspace_root(dir.path())
        .with_limits(byte_limits);
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));
    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("run");
    assert!(report.truncated);
    assert!(report
        .truncations
        .contains(&TruncationReason::MaxTotalBytes));

    // 3. Runtime duration budget exhaustion (zero duration).
    let time_limits = SnapshotLimits {
        max_duration: Duration::ZERO,
        ..SnapshotLimits::default()
    };
    let observer = PortableObserver::new(ExecutionId::from_raw(107))
        .with_workspace_root(dir.path())
        .with_limits(time_limits);
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));
    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("run");
    assert!(report.truncated);
    assert!(report.truncations.contains(&TruncationReason::MaxDuration));

    // 4. Depth budget exhaustion + FileTooLarge skip.
    let depth_limits = SnapshotLimits {
        max_depth: 1,
        max_file_bytes: 64,
        ..SnapshotLimits::default()
    };
    let observer = PortableObserver::new(ExecutionId::from_raw(108))
        .with_workspace_root(dir.path())
        .with_limits(depth_limits);
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));
    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("run");
    assert!(report.truncated);
    assert!(report.truncations.contains(&TruncationReason::MaxDepth));
    assert!(report.skipped.iter().any(
        |entry| entry.relative_path == "large.bin" && entry.reason == SkipReason::FileTooLarge
    ));
}

#[cfg(unix)]
#[test]
fn inaccessible_paths_are_skipped_and_surfaced() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let locked_file = dir.path().join("unreadable.txt");
    let locked_dir = dir.path().join("unreadable_dir");
    fs::write(&locked_file, "secret").expect("write");
    fs::create_dir(&locked_dir).expect("mkdir");
    fs::write(locked_dir.join("inside.txt"), "hidden").expect("write inside");
    fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).expect("chmod dir 000");

    // When running as root (e.g. privileged containers), chmod 000 is still readable.
    let readable_anyway = fs::read(&locked_file).is_ok();
    if readable_anyway {
        let _ = fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755));
        return;
    }

    let observer =
        PortableObserver::new(ExecutionId::from_raw(109)).with_workspace_root(dir.path());
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));

    let (_sink, result) = observer.run_with_report(command, sink);
    let _ = fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o644));
    let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755));

    let (_exec, report) = result.expect("run");
    assert!(report
        .skipped
        .iter()
        .any(|entry| entry.relative_path == "unreadable.txt"
            && entry.reason == SkipReason::Inaccessible));
    assert!(report
        .skipped
        .iter()
        .any(|entry| entry.relative_path == "unreadable_dir"
            && entry.reason == SkipReason::Inaccessible));
}

#[cfg(windows)]
#[test]
fn inaccessible_paths_are_skipped_and_surfaced_on_windows() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let locked_file = dir.path().join("locked.txt");
    fs::write(&locked_file, "secret").expect("write");

    // Hold an exclusive handle with share_mode(0) so File::open fails with sharing violation.
    let _guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_file)
        .expect("exclusive lock");

    let observer =
        PortableObserver::new(ExecutionId::from_raw(110)).with_workspace_root(dir.path());
    let command = CommandSpec::try_new(fixture_bin(), vec!["noop".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));

    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("run");
    assert!(report.skipped.iter().any(
        |entry| entry.relative_path == "locked.txt" && entry.reason == SkipReason::Inaccessible
    ));
}

#[test]
fn child_writes_relative_marker_once_in_unicode_and_spaced_workspace() {
    let parent = tempfile::tempdir().expect("tempdir");
    let workspace = parent.path().join("workspace café dir");
    fs::create_dir_all(&workspace).expect("mkdir workspace");

    let observer =
        PortableObserver::new(ExecutionId::from_raw(111)).with_workspace_root(&workspace);

    #[cfg(unix)]
    let command = CommandSpec::try_new(
        "sh",
        vec![
            "-c".to_owned(),
            "printf 'marker-ok' > relative_marker.txt".to_owned(),
        ],
        None,
    )
    .expect("cmd");
    #[cfg(windows)]
    let command = CommandSpec::try_new(
        "cmd",
        vec![
            "/C".to_owned(),
            "<nul set /p =marker-ok>relative_marker.txt".to_owned(),
        ],
        None,
    )
    .expect("cmd");

    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(16).expect("cap"));
    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("run");

    assert_eq!(report.exit_code, Some(0));
    assert_eq!(report.delta.added, vec!["relative_marker.txt"]);
    let written = fs::read_to_string(workspace.join("relative_marker.txt")).expect("read marker");
    assert_eq!(written, "marker-ok");
}

#[cfg(windows)]
#[test]
fn windows_extended_root_preserves_child_cwd_and_rejects_unc_and_long_paths() {
    use drifti_observer::{ObservationFailureReason, ObserverError};

    let parent = tempfile::tempdir().expect("tempdir");
    let workspace = parent.path().join("win extended café");
    fs::create_dir_all(&workspace).expect("mkdir");
    let canonical = fs::canonicalize(&workspace).expect("canonicalize");
    assert!(canonical.to_string_lossy().starts_with(r"\\?\"));

    // Passing a `\\?\` extended local path directly must still run cmd.exe in `workspace`
    // (NOT fall back to C:\Windows).
    let observer =
        PortableObserver::new(ExecutionId::from_raw(112)).with_workspace_root(&canonical);
    let command = CommandSpec::try_new(
        "cmd",
        vec![
            "/C".to_owned(),
            "<nul set /p =ext-ok>extended_marker.txt".to_owned(),
        ],
        None,
    )
    .expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(16).expect("cap"));
    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("extended local run");
    assert_eq!(report.exit_code, Some(0));
    assert_eq!(report.delta.added, vec!["extended_marker.txt"]);
    assert_eq!(
        fs::read_to_string(workspace.join("extended_marker.txt")).expect("read marker"),
        "ext-ok"
    );

    // UNC root fails explicitly before spawning.
    let unc_observer = PortableObserver::new(ExecutionId::from_raw(113))
        .with_workspace_root(r"\\127.0.0.1\nonexistent-share-9f8e\dir");
    let unc_cmd =
        CommandSpec::try_new("cmd", vec!["/C".to_owned(), "exit 0".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));
    let (_sink, unc_res) = unc_observer.run_with_report(unc_cmd, sink);
    assert!(matches!(
        unc_res,
        Err(ObserverError::ObservationFailed {
            reason: ObservationFailureReason::Launch
        })
    ));

    // Overlong path (> 259 UTF-16 code units) fails explicitly before spawning.
    let mut deep = workspace.clone();
    for i in 0..20 {
        deep.push(format!("long_segment_{i:02}_abcdefghij"));
    }
    fs::create_dir_all(&deep).expect("mkdir deep");
    let long_observer =
        PortableObserver::new(ExecutionId::from_raw(114)).with_workspace_root(&deep);
    let long_cmd =
        CommandSpec::try_new("cmd", vec!["/C".to_owned(), "exit 0".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("cap"));
    let (_sink, long_res) = long_observer.run_with_report(long_cmd, sink);
    assert!(matches!(
        long_res,
        Err(ObserverError::ObservationFailed {
            reason: ObservationFailureReason::Launch
        })
    ));
}

#[cfg(windows)]
#[test]
fn windows_junction_escape_is_skipped_and_never_traversed() {
    let workspace = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");
    fs::write(outside.path().join("outside_secret.txt"), "top-secret").expect("seed outside");
    let junction = workspace.path().join("escape_junction");

    let mklink = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction.to_string_lossy(),
            &outside.path().to_string_lossy(),
        ])
        .output()
        .expect("mklink /J");
    assert!(
        mklink.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mklink.stderr)
    );

    let observer =
        PortableObserver::new(ExecutionId::from_raw(115)).with_workspace_root(workspace.path());
    let command =
        CommandSpec::try_new("cmd", vec!["/C".to_owned(), "exit 0".to_owned()], None).expect("cmd");
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(16).expect("cap"));
    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, report) = result.expect("run");

    assert!(report.delta.is_empty());
    assert!(report.skipped.iter().any(|entry| {
        entry.relative_path == "escape_junction" && entry.reason == SkipReason::SymlinkOrJunction
    }));
    assert!(!report
        .skipped
        .iter()
        .any(|entry| entry.relative_path.contains("outside_secret.txt")));
}
