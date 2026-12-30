// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clap command tree for the MVP CLI (SPEC-009).

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use drifti_observer::BackendSelection;

use crate::output::{ColorPolicy, OutputFormat};

/// CLI value enum for `--backend`.
#[derive(ValueEnum, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BackendArg {
    /// Prefer usable Linux tracing; otherwise select portable when available.
    #[default]
    Auto,
    /// Require the portable workspace observer.
    Portable,
    /// Require the native Linux observer.
    Linux,
}

impl From<BackendArg> for BackendSelection {
    fn from(arg: BackendArg) -> Self {
        match arg {
            BackendArg::Auto => Self::Auto,
            BackendArg::Portable => Self::Portable,
            BackendArg::Linux => Self::Linux,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "drifti",
    about = "Capability contracts for AI agents.",
    version,
    after_help = "Examples:\n  drifti init\n  drifti doctor\n  drifti run -- ./scripts/demo.sh\n  drifti observe -- cargo build\n  drifti verify -- ./scripts/check.sh"
)]
pub struct DriftiCli {
    /// Output format for structured results.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text, global = true)]
    pub format: OutputFormat,

    /// Suppress non-essential output.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Show additional detail while running.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Color policy (`NO_COLOR` is respected when set to auto).
    #[arg(long, value_enum, default_value_t = ColorPolicy::Auto, global = true)]
    pub color: ColorPolicy,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize Drifti metadata in the current repository.
    #[command(
        about = "Initialize Drifti metadata in the current repository.",
        after_help = "Example:\n  drifti init"
    )]
    Init,

    /// Run a command with inherited terminal streams and print an observation report.
    #[command(
        about = "Run a command with inherited terminal streams and print an observation report.",
        after_help = "Example:\n  drifti run -- ./examples/local-demo/demo.sh\n  drifti run --backend portable -- git status\n  drifti run --report-html ./drifti-report.html -- git status",
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    Run {
        /// Observation backend to use (auto, portable, or linux).
        #[arg(long, value_enum, default_value_t = BackendArg::Auto)]
        backend: BackendArg,

        /// Export a self-contained offline HTML report to this path (refuses to overwrite existing files).
        #[arg(long, value_name = "PATH")]
        report_html: Option<PathBuf>,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Run a command under observation and record evidence locally.
    #[command(
        about = "Run a command under observation and record evidence locally.",
        after_help = "Example:\n  drifti observe -- echo hello",
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    Observe {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Learn a capability profile from stored observations.
    #[command(
        about = "Learn a capability profile from stored observations.",
        after_help = "Example:\n  drifti learn"
    )]
    Learn,

    /// Propose a capability contract from the learned profile.
    #[command(
        about = "Propose a capability contract from the learned profile.",
        after_help = "Example:\n  drifti generate --write"
    )]
    Generate {
        /// Write the proposed contract to the workspace when implemented.
        #[arg(long)]
        write: bool,
    },

    /// Run a command and verify it against the trusted contract.
    #[command(
        about = "Run a command and verify it against the trusted contract.",
        after_help = "Example:\n  drifti verify -- cargo test",
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    Verify {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Show capability drift between profile and contract.
    #[command(
        about = "Show capability drift between profile and contract.",
        after_help = "Example:\n  drifti diff"
    )]
    Diff,

    /// Check local prerequisites for observation and verification.
    #[command(
        about = "Check local prerequisites for observation and verification.",
        after_help = "Example:\n  drifti doctor\n  drifti doctor --backend linux"
    )]
    Doctor {
        /// Observation backend to evaluate (auto, portable, or linux).
        #[arg(long, value_enum, default_value_t = BackendArg::Auto)]
        backend: BackendArg,
    },

    /// Manage opt-in Claude Code hook integration.
    #[command(
        name = "claude-code",
        about = "Manage opt-in Claude Code hook integration (preview before writing).",
        after_help = "Example:\n  drifti claude-code status\n  drifti claude-code setup\n  drifti claude-code setup --yes\n  drifti claude-code uninstall --yes"
    )]
    ClaudeCode {
        #[command(subcommand)]
        action: ClaudeCodeAction,
    },

    /// Manage opt-in Codex CLI hook integration.
    #[command(
        name = "codex",
        about = "Manage opt-in Codex CLI hook integration (preview before writing).",
        after_help = "Example:\n  drifti codex status\n  drifti codex setup\n  drifti codex setup --yes\n  drifti codex uninstall --yes"
    )]
    Codex {
        #[command(subcommand)]
        action: CodexAction,
    },
}

/// Subcommands for `drifti codex`.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum CodexAction {
    /// Check Codex CLI version compatibility and hook installation status.
    Status {
        /// Path or name of the Codex binary to probe.
        #[arg(long, default_value = "codex")]
        binary: String,
        /// Override path to the Codex hooks JSON file.
        #[arg(long)]
        settings_path: Option<std::path::PathBuf>,
    },
    /// Preview or apply opt-in Codex hooks (`--yes` required to write).
    Setup {
        /// Confirm consent to write the previewed hook configuration.
        #[arg(long)]
        yes: bool,
        /// Path or name of the Codex binary to probe.
        #[arg(long, default_value = "codex")]
        binary: String,
        /// Override path to the Codex hooks JSON file.
        #[arg(long)]
        settings_path: Option<std::path::PathBuf>,
    },
    /// Preview or remove only Drifti-owned Codex hook entries (`--yes` required to write).
    Uninstall {
        /// Confirm consent to remove Drifti-owned hook entries.
        #[arg(long)]
        yes: bool,
        /// Override path to the Codex hooks JSON file.
        #[arg(long)]
        settings_path: Option<std::path::PathBuf>,
    },
    /// Ingest one sanitized Codex hook event from stdin (called by Codex hooks).
    HookIngest,
}

/// Subcommands for `drifti claude-code`.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum ClaudeCodeAction {
    /// Check Claude Code version compatibility and hook installation status.
    Status {
        /// Path or name of the Claude Code binary to probe.
        #[arg(long, default_value = "claude")]
        binary: String,
        /// Override path to the Claude Code settings JSON file.
        #[arg(long)]
        settings_path: Option<std::path::PathBuf>,
    },
    /// Preview or apply opt-in Claude Code hooks (`--yes` required to write).
    Setup {
        /// Confirm consent to write the previewed hook configuration.
        #[arg(long)]
        yes: bool,
        /// Path or name of the Claude Code binary to probe.
        #[arg(long, default_value = "claude")]
        binary: String,
        /// Override path to the Claude Code settings JSON file.
        #[arg(long)]
        settings_path: Option<std::path::PathBuf>,
    },
    /// Preview or remove only Drifti-owned Claude Code hook entries (`--yes` required to write).
    Uninstall {
        /// Confirm consent to remove Drifti-owned hook entries.
        #[arg(long)]
        yes: bool,
        /// Override path to the Claude Code settings JSON file.
        #[arg(long)]
        settings_path: Option<std::path::PathBuf>,
    },
    /// Ingest one sanitized Claude Code hook event from stdin (called by Claude Code hooks).
    HookIngest,
}

impl DriftiCli {
    pub fn try_parse_from<I, T>(args: I) -> clap::error::Result<Self>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        <Self as Parser>::try_parse_from(args)
    }
}
