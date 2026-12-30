// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{self, Write};

use crate::output::OutputConfig;
use crate::result::{
    ClaudeCodeResult, CommandResult, DiffResult, DoctorResult, GenerateResult, InitResult,
    LearnResult, ObserveResult, RunExitStatus, RunResult, VerifyResult,
};

pub fn render(
    result: &CommandResult,
    output: &OutputConfig,
    use_color: bool,
    stdout: &mut impl Write,
) -> io::Result<()> {
    match result {
        CommandResult::Init(body) => render_init(body, stdout),
        CommandResult::Run(body) => render_run(body, stdout),
        CommandResult::Doctor(body) => render_doctor(body, output, stdout),
        CommandResult::ClaudeCode(body) => render_agent_integration("claude_code", body, stdout),
        CommandResult::Codex(body) => render_agent_integration("codex", body, stdout),
        CommandResult::Observe(body) => render_observe(body, stdout),
        CommandResult::Verify(body) => render_verify(body, stdout),
        CommandResult::Learn(body) => render_learn(body, output, stdout),
        CommandResult::Generate(body) => render_generate(body, output, stdout),
        CommandResult::Diff(body) => render_diff(body, stdout),
    }?;
    let _ = use_color;
    Ok(())
}

fn render_init(result: &InitResult, stdout: &mut impl Write) -> io::Result<()> {
    writeln!(
        stdout,
        "status: {}\nstate directory ready at {}\ncontract file present: {}",
        result.status.as_str(),
        result.state_dir,
        result.contract_present
    )
}

fn render_run(result: &RunResult, stdout: &mut impl Write) -> io::Result<()> {
    writeln!(
        stdout,
        "backend: {} (requested: {})",
        result.backend, result.requested_backend
    )?;
    if let Some(reason) = &result.fallback_reason {
        writeln!(stdout, "fallback: {reason}")?;
    }
    writeln!(stdout, "coverage: {}", result.coverage)?;
    writeln!(stdout, "elapsed: {} ms", result.elapsed_ms)?;
    match result.exit_status {
        RunExitStatus::Exited => {
            if let Some(code) = result.child_exit {
                writeln!(stdout, "exit status: exited (code {code})")?;
            } else {
                writeln!(stdout, "exit status: exited")?;
            }
        }
        RunExitStatus::Interrupted => {
            if let Some(sig) = result.signal {
                writeln!(stdout, "exit status: interrupted (signal {sig})")?;
            } else {
                writeln!(stdout, "exit status: interrupted")?;
            }
        }
    }

    let delta_total = result.evidence.added.len()
        + result.evidence.modified.len()
        + result.evidence.deleted.len();
    if result.backend == "portable" {
        writeln!(
            stdout,
            "evidence: {} added, {} modified, {} deleted (skipped: {}, truncated: {})",
            result.evidence.added.len(),
            result.evidence.modified.len(),
            result.evidence.deleted.len(),
            result.evidence.skipped_files,
            result.evidence.truncated
        )?;
        if delta_total == 0 {
            writeln!(stdout, "  no workspace file changes")?;
        } else {
            for path in &result.evidence.added {
                writeln!(stdout, "  + {}", sanitize_terminal_text(path))?;
            }
            for path in &result.evidence.modified {
                writeln!(stdout, "  ~ {}", sanitize_terminal_text(path))?;
            }
            for path in &result.evidence.deleted {
                writeln!(stdout, "  - {}", sanitize_terminal_text(path))?;
            }
        }
    } else {
        writeln!(
            stdout,
            "evidence: {} semantic events observed",
            result.evidence.events_observed
        )?;
    }

    writeln!(stdout, "not observed:")?;
    for item in &result.not_observed {
        writeln!(stdout, "  - {item}")?;
    }
    Ok(())
}

fn render_doctor(
    result: &DoctorResult,
    output: &OutputConfig,
    stdout: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        stdout,
        "status: {}\nready: {}\nstore: {}\nbackend: {} (requested: {})",
        result.status.as_str(),
        result.ready,
        if result.store_open {
            "open"
        } else {
            "unavailable"
        },
        result.selected_backend.as_deref().unwrap_or("unavailable"),
        result.requested_backend
    )?;
    if let Some(reason) = &result.fallback_reason {
        writeln!(stdout, "fallback: {reason}")?;
    }
    if let Some(valid) = result.contract_valid {
        writeln!(stdout, "contract valid: {valid}")?;
    }
    if output.mode.verbose {
        for finding in &result.findings {
            writeln!(
                stdout,
                "  {}: {} — {}",
                finding.check, finding.status, finding.explanation
            )?;
        }
    } else if !result.ready {
        for finding in result
            .findings
            .iter()
            .filter(|finding| finding.status != "Available")
        {
            writeln!(
                stdout,
                "  {}: {} — {}",
                finding.check, finding.status, finding.explanation
            )?;
        }
    }
    Ok(())
}

fn render_observe(result: &ObserveResult, stdout: &mut impl Write) -> io::Result<()> {
    writeln!(
        stdout,
        "status: {}\nexecution: {}\ncoverage: {}",
        result.status.as_str(),
        result.execution_id,
        result.coverage
    )?;
    if let Some(code) = result.child_exit {
        writeln!(stdout, "child exit: {code}")?;
    }
    Ok(())
}

fn render_verify(result: &VerifyResult, stdout: &mut impl Write) -> io::Result<()> {
    writeln!(
        stdout,
        "status: {}\ncoverage: {}",
        result.status.as_str(),
        result.coverage
    )?;
    for evaluation in &result.evaluations {
        if evaluation.decision == "DENIED" || evaluation.decision == "INDETERMINATE" {
            writeln!(
                stdout,
                "  {} {:?}",
                evaluation.decision, evaluation.capability
            )?;
        }
    }
    if let Some(code) = result.child_exit {
        writeln!(stdout, "child exit: {code}")?;
    }
    Ok(())
}

fn render_learn(
    result: &LearnResult,
    output: &OutputConfig,
    stdout: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        stdout,
        "Capability Profile (observed)\nstatus: {}\ncapabilities: {}",
        result.status.as_str(),
        result.capability_count
    )?;
    if output.mode.verbose {
        for entry in &result.profile {
            writeln!(
                stdout,
                "  {} — {}",
                entry.label,
                entry.capability.action().as_str()
            )?;
        }
    }
    Ok(())
}

fn render_generate(
    result: &GenerateResult,
    output: &OutputConfig,
    stdout: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        stdout,
        "status: {}\nproposal only: {}\nwrote drifti.yaml: {}",
        result.status.as_str(),
        result.proposal,
        result.wrote_contract
    )?;
    if output.mode.verbose {
        if let Some(yaml) = &result.yaml_preview {
            writeln!(stdout, "{yaml}")?;
        }
    }
    Ok(())
}

fn render_diff(result: &DiffResult, stdout: &mut impl Write) -> io::Result<()> {
    writeln!(
        stdout,
        "status: {}\nfindings: {}",
        result.status.as_str(),
        result.findings.len()
    )?;
    for finding in &result.findings {
        writeln!(stdout, "  {}", finding.kind)?;
    }
    Ok(())
}

fn render_agent_integration(
    integration: &str,
    result: &ClaudeCodeResult,
    stdout: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        stdout,
        "integration: {integration}\naction: {}\nstatus: {}\npinned version: {}",
        result.action,
        result.status.as_str(),
        result.pinned_version_range
    )?;
    if let Some(warning) = &result.warning {
        writeln!(stdout, "warning: {}", sanitize_terminal_text(warning))?;
    }
    if let Some(path) = &result.settings_path {
        writeln!(stdout, "settings: {}", sanitize_terminal_text(path))?;
    }
    if result.action == "setup" || result.action == "uninstall" || result.action == "status" {
        writeln!(
            stdout,
            "changed: {}\nwrote config: {}\npreserved existing hooks: {}",
            result.changed, result.wrote_config, result.preserved_hook_count
        )?;
    }
    if result.consent_required {
        writeln!(
            stdout,
            "preview only: pass --yes to apply the configuration changes below"
        )?;
    }
    if let Some(preview) = &result.preview_json {
        for line in preview.lines() {
            writeln!(stdout, "{}", sanitize_terminal_text(line))?;
        }
    }
    if let Some(ingested) = &result.ingested {
        let (event, outcome_label) = match ingested {
            crate::integrations::claude_code::IngestOutcome::Recorded { event } => {
                (event, "recorded")
            }
            crate::integrations::claude_code::IngestOutcome::Duplicate { event } => {
                (event, "duplicate")
            }
            crate::integrations::claude_code::IngestOutcome::CapacityReached { event } => {
                (event, "capacity_reached")
            }
        };
        writeln!(
            stdout,
            "source: {} (advisory, not OS evidence)\nhook_event: {}\ntool: {}\noutcome: {}",
            event.source.as_str(),
            sanitize_terminal_text(&event.hook_event),
            sanitize_terminal_text(&event.tool_name),
            outcome_label
        )?;
    }
    Ok(())
}

/// Escapes terminal control characters and Unicode BiDi overrides so untrusted
/// filenames cannot inject escape sequences or forge report lines.
pub(crate) fn sanitize_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() || is_bidi_override(ch) {
            for escaped in ch.escape_unicode() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}
