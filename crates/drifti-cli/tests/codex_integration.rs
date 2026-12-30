// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixture tests for opt-in Codex CLI integration:
//! absent binary, incompatible version, preview + consent, preserving existing
//! hooks, idempotent setup and uninstall, malformed/duplicate event handling,
//! redaction (no prompts/tokens), and separation from OS evidence / learning.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use drifti_cli::integrations::codex::{
    check_version_output, ingest_hook_payload, parse_and_redact_hook_event, plan_setup,
    plan_uninstall, probe_codex_binary, EventSource, IngestOutcome, IntegrationError,
    VersionStatus, AGENT_EVENTS_REL_PATH, CODEX_SPEC, DRIFTI_HOOK_COMMAND, MAX_HOOK_INPUT_BYTES,
    MAX_STORED_EVENTS,
};
use drifti_cli::EXIT_USAGE;

fn drifti_bin() -> &'static str {
    env!("CARGO_BIN_EXE_drifti")
}

#[test]
fn absent_binary_and_incompatible_versions_warn_without_breaking_run() {
    let absent = probe_codex_binary("drifti-definitely-missing-codex-binary-9f8e7d6c");
    assert_eq!(absent, VersionStatus::Absent);
    assert!(absent.warning_for(&CODEX_SPEC).is_some());

    let too_old = check_version_output("codex-cli 0.50.0");
    assert!(matches!(too_old, VersionStatus::Incompatible { .. }));
    assert!(too_old
        .warning_for(&CODEX_SPEC)
        .expect("warning")
        .contains("drifti run -- codex"));

    let too_new = check_version_output("codex-cli 1.0.0");
    assert!(matches!(too_new, VersionStatus::Incompatible { .. }));
    assert!(too_new.warning_for(&CODEX_SPEC).is_some());

    let supported = check_version_output("codex-cli 0.180.0");
    assert_eq!(
        supported,
        VersionStatus::Supported {
            version: "0.180.0".to_owned()
        }
    );
    assert!(supported.warning_for(&CODEX_SPEC).is_none());

    let dir = tempfile::tempdir().expect("tempdir");
    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "codex",
            "status",
            "--binary",
            "drifti-definitely-missing-codex-binary-9f8e7d6c",
        ])
        .output()
        .expect("run status");
    assert_eq!(output.status.code(), Some(0));
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse status json");
    assert_eq!(parsed["command"], "codex");
    assert_eq!(parsed["status"], "not_ready");
    assert_eq!(parsed["version_status"]["state"], "absent");
    assert!(parsed["warning"].is_string());
}

#[test]
fn setup_requires_consent_preserves_existing_hooks_and_is_idempotent_with_clean_uninstall() {
    let dir = tempfile::tempdir().expect("tempdir");
    let settings_path = dir.path().join(".codex/hooks.json");
    fs::create_dir_all(settings_path.parent().unwrap()).expect("mkdir .codex");

    let initial = serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "echo user-codex-pre"
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "echo user-codex-stop"
                        }
                    ]
                }
            ]
        }
    });
    let initial_text = serde_json::to_string_pretty(&initial).expect("serialize initial");
    fs::write(&settings_path, &initial_text).expect("write initial");

    // Preview without --yes writes nothing.
    let preview = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "codex",
            "setup",
            "--binary",
            "drifti-missing-codex",
        ])
        .output()
        .expect("setup preview");
    assert_eq!(preview.status.code(), Some(0));
    let preview_json: serde_json::Value =
        serde_json::from_slice(&preview.stdout).expect("parse preview");
    assert_eq!(preview_json["consent_required"], true);
    assert_eq!(preview_json["wrote_config"], false);
    assert_eq!(preview_json["preserved_hook_count"], 2);
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), initial_text);

    // Apply with --yes writes Drifti hooks and preserves existing hooks.
    let apply = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "codex",
            "setup",
            "--yes",
            "--binary",
            "drifti-missing-codex",
        ])
        .output()
        .expect("setup apply");
    assert_eq!(apply.status.code(), Some(0));
    let apply_json: serde_json::Value = serde_json::from_slice(&apply.stdout).expect("parse apply");
    assert_eq!(apply_json["wrote_config"], true);
    assert_eq!(apply_json["changed"], true);

    let after_first = fs::read_to_string(&settings_path).unwrap();
    assert!(after_first.contains("echo user-codex-pre"));
    assert!(after_first.contains("echo user-codex-stop"));
    assert!(after_first.contains(DRIFTI_HOOK_COMMAND));

    // Idempotent second setup.
    let second = plan_setup(Some(&after_first)).expect("second plan");
    assert!(!second.changed);
    assert!(second.already_installed);

    // Uninstall preview without --yes writes nothing and requests consent.
    let uninstall_preview = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "codex", "uninstall"])
        .output()
        .expect("uninstall preview");
    assert_eq!(uninstall_preview.status.code(), Some(0));
    let uninstall_preview_json: serde_json::Value =
        serde_json::from_slice(&uninstall_preview.stdout).expect("parse uninstall preview");
    assert_eq!(uninstall_preview_json["consent_required"], true);
    assert_eq!(uninstall_preview_json["wrote_config"], false);
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), after_first);

    // Uninstall with --yes removes ONLY Drifti entries and preserves all user hooks.
    let uninstall = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "codex", "uninstall", "--yes"])
        .output()
        .expect("uninstall");
    assert_eq!(uninstall.status.code(), Some(0));
    let after_uninstall = fs::read_to_string(&settings_path).unwrap();
    assert!(!after_uninstall.contains(DRIFTI_HOOK_COMMAND));
    assert!(after_uninstall.contains("echo user-codex-pre"));
    assert!(after_uninstall.contains("echo user-codex-stop"));

    // Idempotent second uninstall.
    let uninstall_again = plan_uninstall(Some(&after_uninstall)).expect("second uninstall");
    assert!(!uninstall_again.changed);
    assert_eq!(uninstall_again.preserved_hook_count, 2);
}

#[test]
fn hook_ingest_distinguishes_source_deduplicates_redacts_and_handles_capacity() {
    let dir = tempfile::tempdir().expect("tempdir");

    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "shell",
        "tool_use_id": "call_01XYZ",
        "prompt": "CODEX_PRIVATE_PROMPT_NEVER_STORE",
        "tool_input": {
            "file_path": "/Users/dev/project/sk-proj-SECRETTOKEN/lib.rs",
            "command": "export OPENAI_API_KEY=sk-proj-LIVEKEY"
        },
        "tool_response": {
            "output": "ghp_9999999999SECRET"
        }
    });
    let payload_bytes = serde_json::to_vec(&payload).expect("serialize");

    let mut child = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "codex", "hook-ingest"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook-ingest");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&payload_bytes)
        .expect("write");
    let output = child.wait_with_output().expect("wait");
    assert_eq!(output.status.code(), Some(0));

    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("parse");
    assert_eq!(parsed["ingested"]["outcome"], "recorded");
    assert_eq!(parsed["ingested"]["event"]["source"], "agent_reported");
    assert_eq!(parsed["ingested"]["event"]["integration"], "codex");

    // Duplicate event is deduplicated.
    let dup = ingest_hook_payload(dir.path(), &payload_bytes).expect("dup");
    assert!(matches!(dup, IngestOutcome::Duplicate { .. }));

    // Log contains no prompts, tokens, or absolute host paths.
    let log = fs::read_to_string(dir.path().join(AGENT_EVENTS_REL_PATH)).expect("log");
    assert_eq!(log.lines().count(), 1);
    assert!(log.contains(EventSource::AgentReported.as_str()));
    assert!(!log.contains("CODEX_PRIVATE_PROMPT"));
    assert!(!log.contains("sk-proj-"));
    assert!(!log.contains("ghp_9999999999"));
    assert!(!log.contains("/Users/dev/project"));

    // Path-embedded token and query-string secret redaction.
    let token_event = parse_and_redact_hook_event(
        br#"{"hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{"file_path":"tmp/sk-proj-12345/out.txt"}}"#,
    )
    .expect("parse");
    assert_eq!(
        token_event.target_hint.as_deref(),
        Some("tmp/[REDACTED]/out.txt")
    );
    let query_event = parse_and_redact_hook_event(
        br#"{"hook_event_name":"PostToolUse","tool_name":"fetch","tool_input":{"path":"endpoint?foo=bar&token=SECRET123&api_key=KEY456"}}"#,
    )
    .expect("parse query");
    assert_eq!(
        query_event.target_hint.as_deref(),
        Some("endpoint?foo=bar&token=[REDACTED]&api_key=[REDACTED]")
    );

    // Malformed, unsupported, oversized payloads fail closed.
    assert!(matches!(
        ingest_hook_payload(dir.path(), b"bad json"),
        Err(IntegrationError::MalformedPayload(_))
    ));
    assert!(matches!(
        ingest_hook_payload(
            dir.path(),
            br#"{"hook_event_name":"UserPromptSubmit","tool_name":"shell"}"#
        ),
        Err(IntegrationError::UnsupportedHookEvent(_))
    ));
    assert!(matches!(
        ingest_hook_payload(dir.path(), &vec![b' '; MAX_HOOK_INPUT_BYTES + 1]),
        Err(IntegrationError::PayloadTooLarge { .. })
    ));

    // Capacity limit reports CapacityReached, not Duplicate.
    let log_path = dir.path().join(AGENT_EVENTS_REL_PATH);
    let mut seed = String::new();
    for i in 0..MAX_STORED_EVENTS {
        seed.push_str(&format!(
            "{{\"source\":\"agent_reported\",\"integration\":\"codex\",\"hook_event\":\"PreToolUse\",\"tool_name\":\"Read\",\"dedup_key\":\"c{i}\"}}\n"
        ));
    }
    fs::write(&log_path, seed).expect("seed");
    let at_cap = ingest_hook_payload(
        dir.path(),
        br#"{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_use_id":"new_1"}"#,
    )
    .expect("at cap");
    assert!(matches!(at_cap, IngestOutcome::CapacityReached { .. }));

    // Never writes drifti.yaml or feeds drifti learn.
    assert!(!dir.path().join("drifti.yaml").exists());
    let learn = Command::new(drifti_bin())
        .current_dir(dir.path())
        .arg("learn")
        .output()
        .expect("learn");
    assert_eq!(learn.status.code(), Some(i32::from(EXIT_USAGE)));
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_ancestor_directory_during_hook_ingest() {
    use std::os::unix::fs::symlink;

    let workspace = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");
    symlink(outside.path(), workspace.path().join(".drifti")).expect("symlink .drifti");

    let res = ingest_hook_payload(
        workspace.path(),
        br#"{"hook_event_name":"PreToolUse","tool_name":"shell","tool_use_id":"sym_1"}"#,
    );
    assert!(matches!(res, Err(IntegrationError::SymlinkNotAllowed(_))));
    assert!(!outside.path().join("agent-events/codex.jsonl").exists());
}
