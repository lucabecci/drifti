// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic CLI parsing tests (no TTY).

use clap::CommandFactory;
use drifti_cli::app::StubApplicationServices;
use drifti_cli::cli::{Commands, DriftiCli};
use drifti_cli::{run_with_services, EXIT_INTERNAL, EXIT_SUCCESS, EXIT_USAGE};

#[test]
fn root_help_is_well_formed() {
    DriftiCli::command().debug_assert();
}

#[test]
fn help_and_version_exit_zero() {
    assert_eq!(
        run_with_services(&StubApplicationServices, ["drifti", "--help"]),
        i32::from(EXIT_SUCCESS)
    );
    assert_eq!(
        run_with_services(&StubApplicationServices, ["drifti", "--version"]),
        i32::from(EXIT_SUCCESS)
    );
}

#[test]
fn parse_init() {
    let cli = DriftiCli::try_parse_from(["drifti", "init"]).expect("parse init");
    assert!(matches!(cli.command, Commands::Init));
}

#[test]
fn parse_learn_diff_doctor() {
    DriftiCli::try_parse_from(["drifti", "learn"]).expect("parse learn");
    DriftiCli::try_parse_from(["drifti", "diff"]).expect("parse diff");
    let default_doctor =
        DriftiCli::try_parse_from(["drifti", "doctor"]).expect("parse doctor default");
    assert!(matches!(
        default_doctor.command,
        Commands::Doctor {
            backend: drifti_cli::cli::BackendArg::Auto
        }
    ));
    let portable_doctor = DriftiCli::try_parse_from(["drifti", "doctor", "--backend", "portable"])
        .expect("parse doctor portable");
    assert!(matches!(
        portable_doctor.command,
        Commands::Doctor {
            backend: drifti_cli::cli::BackendArg::Portable
        }
    ));
    let linux_doctor = DriftiCli::try_parse_from(["drifti", "doctor", "--backend", "linux"])
        .expect("parse doctor linux");
    assert!(matches!(
        linux_doctor.command,
        Commands::Doctor {
            backend: drifti_cli::cli::BackendArg::Linux
        }
    ));
}

#[test]
fn reserved_native_backends_are_rejected_by_cli() {
    for reserved in ["macos", "windows"] {
        let error = DriftiCli::try_parse_from(["drifti", "doctor", "--backend", reserved])
            .expect_err("reserved backend should be rejected");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
    }
}

#[test]
fn parse_generate_with_write_flag() {
    let cli = DriftiCli::try_parse_from(["drifti", "generate", "--write"]).expect("parse generate");
    assert!(matches!(cli.command, Commands::Generate { write: true }));
}

#[test]
fn parse_run_trailing_command_and_backend() {
    let default_run =
        DriftiCli::try_parse_from(["drifti", "run", "--", "echo", "hello world", "café"])
            .expect("parse run");
    assert!(matches!(
        default_run.command,
        Commands::Run {
            backend: drifti_cli::cli::BackendArg::Auto,
            report_html: None,
            ref command
        } if command == &["echo", "hello world", "café"]
    ));

    let portable_run = DriftiCli::try_parse_from([
        "drifti",
        "run",
        "--backend",
        "portable",
        "--report-html",
        "out/report.html",
        "--",
        "cargo",
        "test",
    ])
    .expect("parse run portable");
    assert!(matches!(
        portable_run.command,
        Commands::Run {
            backend: drifti_cli::cli::BackendArg::Portable,
            report_html: Some(ref path),
            ref command
        } if path == std::path::Path::new("out/report.html") && command == &["cargo", "test"]
    ));
}

#[test]
fn run_without_separator_fails_before_stub() {
    let code = run_with_services(&StubApplicationServices, ["drifti", "run", "echo", "hello"]);
    assert_eq!(code, i32::from(EXIT_USAGE));
}

#[test]
fn run_empty_after_separator_fails_before_stub() {
    let code = run_with_services(&StubApplicationServices, ["drifti", "run", "--"]);
    assert_eq!(code, i32::from(EXIT_USAGE));
}

#[test]
fn parse_observe_trailing_command() {
    let cli = DriftiCli::try_parse_from(["drifti", "observe", "--", "echo", "hello"])
        .expect("parse observe");
    assert!(matches!(
        cli.command,
        Commands::Observe { ref command } if command == &["echo", "hello"]
    ));
}

#[test]
fn parse_verify_trailing_command() {
    let cli = DriftiCli::try_parse_from(["drifti", "verify", "--", "cargo", "test"])
        .expect("parse verify");
    assert!(matches!(
        cli.command,
        Commands::Verify { ref command } if command == &["cargo", "test"]
    ));
}

#[test]
fn parse_verify_allows_hyphen_values() {
    let cli = DriftiCli::try_parse_from(["drifti", "verify", "--", "cargo", "test", "--", "lib"])
        .expect("parse verify with nested separator");
    assert!(matches!(
        cli.command,
        Commands::Verify { ref command } if command == &["cargo", "test", "--", "lib"]
    ));
}

#[test]
fn invalid_format_is_rejected_by_clap() {
    let error =
        DriftiCli::try_parse_from(["drifti", "--format", "xml", "init"]).expect_err("xml format");
    assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
}

#[test]
fn observe_without_separator_fails_before_stub() {
    let code = run_with_services(
        &StubApplicationServices,
        ["drifti", "observe", "echo", "hello"],
    );
    assert_eq!(code, i32::from(EXIT_USAGE));
}

#[test]
fn observe_without_command_fails_before_stub() {
    let code = run_with_services(&StubApplicationServices, ["drifti", "observe"]);
    assert_eq!(code, i32::from(EXIT_USAGE));
}

#[test]
fn observe_empty_after_separator_fails_before_stub() {
    let code = run_with_services(&StubApplicationServices, ["drifti", "observe", "--"]);
    assert_eq!(code, i32::from(EXIT_USAGE));
}

#[test]
fn verify_without_separator_fails_before_stub() {
    let code = run_with_services(
        &StubApplicationServices,
        ["drifti", "verify", "cargo", "test"],
    );
    assert_eq!(code, i32::from(EXIT_USAGE));
}

#[test]
fn init_stub_returns_not_implemented_exit() {
    let code = run_with_services(&StubApplicationServices, ["drifti", "init"]);
    assert_eq!(code, i32::from(EXIT_INTERNAL));
}

#[test]
fn subcommand_help_smoke() {
    let root = DriftiCli::command();
    for sub in root.get_subcommands() {
        if sub.get_name() == "help" {
            continue;
        }
        sub.clone().debug_assert();
    }
}

#[test]
fn subcommand_help_lists_examples() {
    let root = DriftiCli::command();
    for name in [
        "init",
        "run",
        "observe",
        "learn",
        "generate",
        "verify",
        "diff",
        "doctor",
        "claude-code",
        "codex",
    ] {
        let sub = root
            .find_subcommand(name)
            .unwrap_or_else(|| panic!("missing subcommand {name}"));
        let after = sub
            .get_after_help()
            .map(|text| text.to_string())
            .unwrap_or_default();
        assert!(
            after.contains("Example"),
            "{name} help should include an example"
        );
    }
}
