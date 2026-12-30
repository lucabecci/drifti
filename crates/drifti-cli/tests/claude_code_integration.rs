// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixture tests for opt-in Claude Code integration:
//! absent binary, incompatible version, preview + consent, preserving existing
//! hooks, idempotent setup and uninstall, malformed/duplicate event handling,
//! redaction (no prompts/tokens), and separation from OS evidence / learning.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use drifti_cli::integrations::claude_code::{
    check_version_output, ingest_hook_payload, plan_setup, plan_uninstall, probe_claude_binary,
    redact_sensitive_text, EventSource, IngestOutcome, IntegrationError, VersionStatus,
    AGENT_EVENTS_REL_PATH, CLAUDE_CODE_SPEC, DRIFTI_HOOK_COMMAND, MAX_HOOK_INPUT_BYTES,
};
use drifti_cli::EXIT_USAGE;

fn drifti_bin() -> &'static str {
    env!("CARGO_BIN_EXE_drifti")
}

#[test]
fn absent_binary_and_incompatible_versions_warn_without_breaking_run() {
    let absent = probe_claude_binary("drifti-definitely-missing-claude-binary-9f8e7d6c");
    assert_eq!(absent, VersionStatus::Absent);
    assert!(absent.warning_for(&CLAUDE_CODE_SPEC).is_some());

    let too_old = check_version_output("0.9.4 (Claude Code)");
    assert!(matches!(too_old, VersionStatus::Incompatible { .. }));
    assert!(too_old
        .warning_for(&CLAUDE_CODE_SPEC)
        .expect("warning")
        .contains("drifti run -- claude"));

    let too_new = check_version_output("3.0.0 (Claude Code)");
    assert!(matches!(too_new, VersionStatus::Incompatible { .. }));
    assert!(too_new.warning_for(&CLAUDE_CODE_SPEC).is_some());

    let unparseable = check_version_output("claude unknown build");
    assert!(matches!(unparseable, VersionStatus::Unparseable { .. }));
    assert!(unparseable.warning_for(&CLAUDE_CODE_SPEC).is_some());

    let supported_v1 = check_version_output("1.0.48 (Claude Code)");
    assert_eq!(
        supported_v1,
        VersionStatus::Supported {
            version: "1.0.48".to_owned()
        }
    );
    assert!(supported_v1.warning_for(&CLAUDE_CODE_SPEC).is_none());

    let supported_v2 = check_version_output("2.1.3");
    assert_eq!(
        supported_v2,
        VersionStatus::Supported {
            version: "2.1.3".to_owned()
        }
    );
    assert!(supported_v2.warning_for(&CLAUDE_CODE_SPEC).is_none());

    // CLI status surfaces the warning cleanly when binary is absent.
    let dir = tempfile::tempdir().expect("tempdir");
    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "claude-code",
            "status",
            "--binary",
            "drifti-definitely-missing-claude-binary-9f8e7d6c",
        ])
        .output()
        .expect("run status");
    assert_eq!(output.status.code(), Some(0));
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse status json");
    assert_eq!(parsed["status"], "not_ready");
    assert_eq!(parsed["version_status"]["state"], "absent");
    assert!(parsed["warning"].is_string());
}

#[test]
fn setup_requires_consent_preserves_existing_hooks_and_is_idempotent_with_clean_uninstall() {
    let dir = tempfile::tempdir().expect("tempdir");
    let settings_path = dir.path().join(".claude/settings.local.json");
    fs::create_dir_all(settings_path.parent().unwrap()).expect("mkdir .claude");

    let initial = serde_json::json!({
        "permissions": {
            "allow": ["Read"]
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "echo user-pre-hook"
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
                            "command": "echo user-stop-hook"
                        }
                    ]
                }
            ]
        }
    });
    let initial_text = serde_json::to_string_pretty(&initial).expect("serialize initial");
    fs::write(&settings_path, &initial_text).expect("write initial settings");

    // 1. Preview without --yes must NOT write to disk.
    let preview = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "claude-code",
            "setup",
            "--binary",
            "drifti-missing-claude",
        ])
        .output()
        .expect("setup preview");
    assert_eq!(preview.status.code(), Some(0));
    let preview_json: serde_json::Value =
        serde_json::from_slice(&preview.stdout).expect("parse preview");
    assert_eq!(preview_json["consent_required"], true);
    assert_eq!(preview_json["wrote_config"], false);
    assert_eq!(preview_json["changed"], true);
    assert_eq!(preview_json["preserved_hook_count"], 2);
    assert_eq!(
        fs::read_to_string(&settings_path).expect("read after preview"),
        initial_text
    );

    // 2. Apply with --yes writes Drifti hooks and preserves existing hooks/settings.
    let apply = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "claude-code",
            "setup",
            "--yes",
            "--binary",
            "drifti-missing-claude",
        ])
        .output()
        .expect("setup apply");
    assert_eq!(apply.status.code(), Some(0));
    let apply_json: serde_json::Value = serde_json::from_slice(&apply.stdout).expect("parse apply");
    assert_eq!(apply_json["consent_required"], false);
    assert_eq!(apply_json["wrote_config"], true);
    assert_eq!(apply_json["changed"], true);
    assert_eq!(apply_json["preserved_hook_count"], 2);

    let after_first = fs::read_to_string(&settings_path).expect("read after setup");
    assert!(after_first.contains("echo user-pre-hook"));
    assert!(after_first.contains("echo user-stop-hook"));
    assert!(after_first.contains(DRIFTI_HOOK_COMMAND));
    assert!(after_first.contains("permissions"));

    // 3. Second setup --yes is idempotent (changed: false, no duplicate entries).
    let second = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "--format",
            "json",
            "claude-code",
            "setup",
            "--yes",
            "--binary",
            "drifti-missing-claude",
        ])
        .output()
        .expect("setup second");
    assert_eq!(second.status.code(), Some(0));
    let second_json: serde_json::Value =
        serde_json::from_slice(&second.stdout).expect("parse second");
    assert_eq!(second_json["changed"], false);
    assert_eq!(second_json["wrote_config"], false);
    assert_eq!(
        fs::read_to_string(&settings_path).expect("read after second"),
        after_first
    );

    // 4. Uninstall preview without --yes does NOT modify file.
    let uninstall_preview = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "claude-code", "uninstall"])
        .output()
        .expect("uninstall preview");
    assert_eq!(uninstall_preview.status.code(), Some(0));
    let up_json: serde_json::Value =
        serde_json::from_slice(&uninstall_preview.stdout).expect("parse uninstall preview");
    assert_eq!(up_json["consent_required"], true);
    assert_eq!(up_json["wrote_config"], false);
    assert_eq!(
        fs::read_to_string(&settings_path).expect("read after uninstall preview"),
        after_first
    );

    // 5. Uninstall --yes removes ONLY Drifti-owned hooks and preserves all user hooks/settings.
    let uninstall = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "claude-code", "uninstall", "--yes"])
        .output()
        .expect("uninstall apply");
    assert_eq!(uninstall.status.code(), Some(0));
    let u_json: serde_json::Value = serde_json::from_slice(&uninstall.stdout).expect("parse");
    assert_eq!(u_json["wrote_config"], true);
    assert_eq!(u_json["changed"], true);
    assert_eq!(u_json["preserved_hook_count"], 2);

    let after_uninstall = fs::read_to_string(&settings_path).expect("read after uninstall");
    assert!(!after_uninstall.contains(DRIFTI_HOOK_COMMAND));
    assert!(after_uninstall.contains("echo user-pre-hook"));
    assert!(after_uninstall.contains("echo user-stop-hook"));
    assert!(after_uninstall.contains("permissions"));

    // 6. Second uninstall --yes is idempotent.
    let uninstall_again = plan_uninstall(Some(&after_uninstall)).expect("second uninstall plan");
    assert!(!uninstall_again.changed);
    assert_eq!(uninstall_again.preserved_hook_count, 2);
}

#[test]
fn malformed_existing_settings_fails_closed_without_overwriting() {
    let malformed = "{ not valid json";
    assert!(matches!(
        plan_setup(Some(malformed)),
        Err(IntegrationError::InvalidSettingsJson(_))
    ));
    assert!(matches!(
        plan_uninstall(Some(malformed)),
        Err(IntegrationError::InvalidSettingsJson(_))
    ));
}

#[test]
fn hook_ingest_distinguishes_source_deduplicates_redacts_and_never_collects_prompts_or_tokens() {
    let dir = tempfile::tempdir().expect("tempdir");

    let payload = serde_json::json!({
        "session_id": "sess-sk-ant-api03-SECRET_SESSION",
        "transcript_path": "/Users/dev/.claude/transcript.jsonl",
        "hook_event_name": "PostToolUse",
        "tool_name": "Edit",
        "tool_use_id": "toolu_01ABC",
        "prompt": "TOP_SECRET_USER_PROMPT_DO_NOT_COLLECT",
        "messages": [{"role": "user", "content": "ANOTHER_PRIVATE_PROMPT"}],
        "tool_input": {
            "file_path": "/Users/dev/project/src/main.rs",
            "command": "curl -H 'Authorization: Bearer my-secret-jwt' https://example.com",
            "content": "AWS_SECRET=AKIAIOSFODNN7EXAMPLE"
        },
        "tool_response": {
            "stdout": "ghp_1234567890abcdefSECRETTOKEN"
        }
    });
    let payload_bytes = serde_json::to_vec(&payload).expect("serialize payload");

    // 1. First ingest via CLI stdin records the sanitized event.
    let mut child = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["--format", "json", "claude-code", "hook-ingest"])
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
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    assert_eq!(output.status.code(), Some(0));

    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("parse json");
    assert_eq!(parsed["ingested"]["outcome"], "recorded");
    assert_eq!(parsed["ingested"]["event"]["source"], "agent_reported");
    assert_eq!(parsed["ingested"]["event"]["hook_event"], "PostToolUse");
    assert_eq!(parsed["ingested"]["event"]["tool_name"], "Edit");
    assert_eq!(parsed["ingested"]["event"]["target_hint"], "main.rs");

    // 2. Duplicate event is deduplicated cleanly.
    let dup = ingest_hook_payload(dir.path(), &payload_bytes).expect("duplicate ingest");
    assert!(matches!(dup, IngestOutcome::Duplicate { .. }));

    // 3. Stored log has exactly 1 line, tagged agent_reported, with ZERO prompts, tokens, or absolute paths.
    let log_content = fs::read_to_string(dir.path().join(AGENT_EVENTS_REL_PATH)).expect("read log");
    assert_eq!(log_content.lines().count(), 1);
    let stdout_str = String::from_utf8(output.stdout).expect("utf8");
    for text in [&log_content, &stdout_str] {
        assert!(text.contains(EventSource::AgentReported.as_str()));
        assert!(!text.contains("TOP_SECRET_USER_PROMPT"));
        assert!(!text.contains("ANOTHER_PRIVATE_PROMPT"));
        assert!(!text.contains("SECRET_SESSION"));
        assert!(!text.contains("my-secret-jwt"));
        assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!text.contains("ghp_1234567890abcdef"));
        assert!(!text.contains("/Users/dev/project"));
        assert!(!text.contains("transcript.jsonl"));
    }

    // 4. Direct redaction helper scrubs tokens and secret assignments.
    let redacted = redact_sensitive_text(
        "Bearer eyJhbGciOiJIUzI1NiJ9 sk-ant-12345 ghp_abcdef AKIA1234567890 api_key=hunter2",
    );
    assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!redacted.contains("sk-ant-12345"));
    assert!(!redacted.contains("ghp_abcdef"));
    assert!(!redacted.contains("AKIA1234567890"));
    assert!(!redacted.contains("hunter2"));
    assert!(redacted.contains("[REDACTED]"));

    // 5. Agent-reported events never write drifti.yaml or feed into trusted policy learning.
    assert!(!dir.path().join("drifti.yaml").exists());
    let learn = Command::new(drifti_bin())
        .current_dir(dir.path())
        .arg("learn")
        .output()
        .expect("run learn");
    assert_eq!(learn.status.code(), Some(i32::from(EXIT_USAGE)));
}

#[test]
fn hook_ingest_rejects_malformed_unsupported_and_oversized_payloads() {
    let dir = tempfile::tempdir().expect("tempdir");

    assert!(matches!(
        ingest_hook_payload(dir.path(), b"not json"),
        Err(IntegrationError::MalformedPayload(_))
    ));
    assert!(matches!(
        ingest_hook_payload(
            dir.path(),
            br#"{"hook_event_name":"Notification","tool_name":"Bash"}"#
        ),
        Err(IntegrationError::UnsupportedHookEvent(_))
    ));
    assert!(matches!(
        ingest_hook_payload(dir.path(), br#"{"hook_event_name":"PreToolUse"}"#),
        Err(IntegrationError::MissingToolName)
    ));
    let oversized = vec![b' '; MAX_HOOK_INPUT_BYTES + 1];
    assert!(matches!(
        ingest_hook_payload(dir.path(), &oversized),
        Err(IntegrationError::PayloadTooLarge { .. })
    ));
}

#[test]
fn redacts_tokens_embedded_in_paths_uris_and_brackets() {
    use drifti_cli::integrations::claude_code::parse_and_redact_hook_event;

    for raw_path in [
        "/tmp/sk-ant-api03-SECRET_BASENAME",
        "tmp/sk-ant-12345/out.txt",
        "file:///Users/dev/ghp_1234567890abcdef",
        "../../Users/dev/AKIAIOSFODNN7EXAMPLE",
    ] {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": { "file_path": raw_path }
        });
        let event = parse_and_redact_hook_event(&serde_json::to_vec(&payload).unwrap())
            .expect("parse event");
        let serialized = serde_json::to_string(&event).expect("serialize");
        assert!(!serialized.contains("SECRET_BASENAME"), "{serialized}");
        assert!(!serialized.contains("sk-ant-12345"), "{serialized}");
        assert!(!serialized.contains("ghp_1234567890abcdef"), "{serialized}");
        assert!(!serialized.contains("AKIAIOSFODNN7EXAMPLE"), "{serialized}");
        assert!(!serialized.contains("/Users/dev"), "{serialized}");
        assert!(serialized.contains("[REDACTED]"), "{serialized}");
    }
}

#[test]
fn capacity_limit_reports_capacity_reached_not_duplicate() {
    use drifti_cli::integrations::claude_code::MAX_STORED_EVENTS;

    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join(AGENT_EVENTS_REL_PATH);
    fs::create_dir_all(log_path.parent().unwrap()).expect("mkdir");
    let mut seed = String::new();
    for i in 0..MAX_STORED_EVENTS {
        seed.push_str(&format!(
            "{{\"source\":\"agent_reported\",\"integration\":\"claude_code\",\"hook_event\":\"PreToolUse\",\"tool_name\":\"Read\",\"dedup_key\":\"k{i}\"}}\n"
        ));
    }
    fs::write(&log_path, seed).expect("seed log");

    let payload = br#"{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_use_id":"fresh_1"}"#;
    let outcome = ingest_hook_payload(dir.path(), payload).expect("ingest at capacity");
    assert!(matches!(outcome, IngestOutcome::CapacityReached { .. }));
}

#[test]
fn uninstall_preserves_shared_matcher_sibling_and_preexisting_empty_event_array() {
    let settings = serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        { "type": "command", "command": "echo keep-me" },
                        { "type": "command", "command": DRIFTI_HOOK_COMMAND }
                    ]
                }
            ],
            "PostToolUse": []
        }
    });
    let plan = plan_uninstall(Some(&serde_json::to_string(&settings).unwrap())).expect("plan");
    assert!(plan.changed);
    assert_eq!(plan.preserved_hook_count, 1);
    let parsed: serde_json::Value = serde_json::from_str(&plan.preview_json).expect("json");
    assert!(parsed["hooks"]["PreToolUse"].as_array().unwrap().len() == 1);
    assert!(parsed["hooks"]["PostToolUse"].is_array());
    assert!(!plan.preview_json.contains(DRIFTI_HOOK_COMMAND));
    assert!(plan.preview_json.contains("echo keep-me"));
}

#[cfg(unix)]
#[test]
fn symlinked_settings_file_is_rejected_and_incompatible_binary_keeps_basic_run() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let outside = tempfile::tempdir().expect("outside");
    let outside_file = outside.path().join("victim.json");
    fs::write(&outside_file, "{}").expect("write victim");
    fs::create_dir_all(dir.path().join(".claude")).expect("mkdir .claude");
    std::os::unix::fs::symlink(
        &outside_file,
        dir.path().join(".claude/settings.local.json"),
    )
    .expect("symlink");

    let output = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args(["claude-code", "setup", "--yes", "--binary", "missing"])
        .output()
        .expect("setup symlink");
    assert_eq!(output.status.code(), Some(i32::from(EXIT_USAGE)));
    assert_eq!(fs::read_to_string(&outside_file).unwrap(), "{}");

    // Fake incompatible Claude Code binary: status warns, basic `drifti run` still works.
    let fake_claude = outside.path().join("fake-claude");
    fs::write(&fake_claude, "#!/bin/sh\necho '0.9.4 (Claude Code)'\n").expect("write fake");
    fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).expect("chmod");

    let status = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "claude-code",
            "status",
            "--binary",
            fake_claude.to_str().unwrap(),
            "--settings-path",
            outside.path().join("ok.json").to_str().unwrap(),
        ])
        .output()
        .expect("status text");
    assert_eq!(status.status.code(), Some(0));
    let status_text = String::from_utf8(status.stdout).expect("utf8");
    assert!(status_text.contains("warning:"));
    assert!(status_text.contains("0.9.4"));

    let run = Command::new(drifti_bin())
        .current_dir(dir.path())
        .args([
            "run",
            "--backend",
            "portable",
            "--",
            fake_claude.to_str().unwrap(),
            "--version",
        ])
        .output()
        .expect("basic run");
    assert_eq!(run.status.code(), Some(0));
}
