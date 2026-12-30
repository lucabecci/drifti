// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end verification that `doctor` and `run` selection agree, never double-spawn,
//! and incomplete observation coverage never produces a clean verification.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use drifti_cli::app::{CommandContext, MvpApplicationServices};
use drifti_cli::exit::{
    map_command_outcome, CommandExitClass, CommandExitInput, EXIT_INCOMPLETE, EXIT_SUCCESS,
    EXIT_VIOLATION,
};
use drifti_cli::output::{ColorPolicy, OutputConfig, OutputFormat};
use drifti_cli::result::{CommandResult, ResultStatus};
use drifti_core::capability::Capability;
use drifti_core::policy::{CompiledPolicy, Coverage, Rule, RuleId};
use drifti_core::resource::{FileResource, FilesystemAnchor};
use drifti_observer::{
    run_with_selection, BackendSelection, BackendStatus, CapabilityDomain, CommandSpec, EventSink,
    ExecutionCoverage, ExecutionId, ExecutionResult, ObservationCoverage, Observer,
    ObserverBackend, ObserverCapabilities, ObserverError, StaticBackendProbe,
};

struct StubObserver {
    spawns: Arc<AtomicUsize>,
    coverage: ExecutionCoverage,
}

impl Observer for StubObserver {
    fn capabilities(&self) -> ObserverCapabilities {
        ObserverCapabilities::new([CapabilityDomain::Filesystem])
    }

    fn run(
        &self,
        _command: CommandSpec,
        sink: EventSink,
    ) -> (EventSink, Result<ExecutionResult, ObserverError>) {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        (
            sink,
            Ok(ExecutionResult::new(
                ExecutionId::from_raw(1),
                self.coverage.clone(),
                Some(0),
            )),
        )
    }
}

#[test]
fn doctor_and_run_agree_across_backend_selection_matrix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ctx = CommandContext {
        cwd: dir.path().to_path_buf(),
        output: OutputConfig::new(OutputFormat::Json, false, false, ColorPolicy::Never),
    };

    let linux_states = [
        BackendStatus::Available,
        BackendStatus::unavailable("host OS is macos"),
        BackendStatus::unavailable("ptrace permission denied"),
    ];
    let portable_states = [
        BackendStatus::Available,
        BackendStatus::unavailable("portable adapter unavailable"),
    ];
    let requests = [
        BackendSelection::Auto,
        BackendSelection::Portable,
        BackendSelection::Linux,
    ];

    for linux in &linux_states {
        for portable in &portable_states {
            for requested in requests {
                let probe = StaticBackendProbe {
                    linux: linux.clone(),
                    portable: portable.clone(),
                };
                let doctor_cmd = MvpApplicationServices
                    .doctor_with_probe(&ctx, requested, &probe)
                    .expect("doctor");
                let CommandResult::Doctor(doctor) = doctor_cmd else {
                    panic!("expected doctor result");
                };

                let spawns = Arc::new(AtomicUsize::new(0));
                let spawns_ref = Arc::clone(&spawns);
                let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(4).expect("capacity"));
                let command = CommandSpec::try_new("demo", Vec::<String>::new(), None).unwrap();

                let (_sink, run_result) = run_with_selection(
                    requested,
                    &probe,
                    move |_backend: ObserverBackend| StubObserver {
                        spawns: spawns_ref,
                        coverage: ExecutionCoverage::declared(
                            ObservationCoverage::Incomplete,
                            [CapabilityDomain::Network],
                        )
                        .expect("coverage"),
                    },
                    command,
                    sink,
                );

                match run_result {
                    Ok(executed) => {
                        assert!(doctor.ready, "doctor must report ready when run succeeds");
                        assert_eq!(doctor.status, ResultStatus::Ok);
                        assert_eq!(
                            doctor.selected_backend.as_deref(),
                            Some(executed.selection.selected.as_str())
                        );
                        assert_eq!(doctor.fallback_reason, executed.selection.fallback_reason);
                        assert_eq!(spawns.load(Ordering::SeqCst), 1, "must spawn exactly once");
                    }
                    Err(_) => {
                        assert!(
                            !doctor.ready,
                            "doctor must report not ready when run selection fails"
                        );
                        assert_eq!(doctor.status, ResultStatus::NotReady);
                        assert!(doctor.selected_backend.is_none());
                        assert_eq!(
                            spawns.load(Ordering::SeqCst),
                            0,
                            "must fail before spawning any child"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn incomplete_portable_or_degraded_evidence_never_produces_clean_verification() {
    let cap = Capability::filesystem_read(
        FileResource::new(FilesystemAnchor::Repo, "src/lib.rs").expect("file"),
    );
    let allow_policy = CompiledPolicy::new(vec![Rule::allow(
        RuleId::new("allow-src").expect("rule id"),
        cap.clone(),
    )]);

    for obs_coverage in [
        ObservationCoverage::Incomplete,
        ObservationCoverage::Unsupported,
    ] {
        let policy_coverage = match obs_coverage {
            ObservationCoverage::Complete => Coverage::Complete,
            ObservationCoverage::Incomplete => Coverage::Incomplete,
            ObservationCoverage::Unsupported => Coverage::Unsupported,
        };
        let evaluation = allow_policy.evaluate(&cap, policy_coverage);
        assert_eq!(evaluation.decision().as_str(), "INDETERMINATE");

        let exit = map_command_outcome(CommandExitInput {
            class: CommandExitClass::Incomplete,
            process_exit: Some(0),
        });
        assert_eq!(exit, EXIT_INCOMPLETE);
        assert_ne!(exit, EXIT_SUCCESS);
    }

    // Explicit deny still maps to violation even under incomplete coverage.
    let deny_policy = CompiledPolicy::new(vec![Rule::deny(
        RuleId::new("deny-src").expect("rule id"),
        cap.clone(),
    )]);
    let evaluation = deny_policy.evaluate(&cap, Coverage::Incomplete);
    assert_eq!(evaluation.decision().as_str(), "DENIED");
    assert_eq!(
        map_command_outcome(CommandExitInput {
            class: CommandExitClass::Violation,
            process_exit: Some(0),
        }),
        EXIT_VIOLATION
    );
}

#[test]
fn portable_observer_never_feeds_snapshots_into_trusted_policy_learning() {
    use drifti_cli::app::{AppError, ApplicationServices};
    use drifti_observer_portable::PortableObserver;

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("note.txt"), "before").expect("seed");

    let observer =
        PortableObserver::new(ExecutionId::from_raw(201)).with_workspace_root(dir.path());
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("capacity"));
    // Use a guaranteed-missing binary or no-op? Even a failed launch or real run
    // must never populate `.drifti/` or `drifti.yaml`.
    #[cfg(unix)]
    let command = CommandSpec::try_new("true", Vec::<String>::new(), None).expect("cmd");
    #[cfg(windows)]
    let command =
        CommandSpec::try_new("cmd", vec!["/C".to_owned(), "exit 0".to_owned()], None).expect("cmd");

    let (_sink, result) = observer.run_with_report(command, sink);
    let (_exec, _report) = result.expect("portable run");

    // Portable snapshots must never create `.drifti/` store entries or `drifti.yaml`.
    assert!(!dir.path().join(".drifti").exists());
    assert!(!dir.path().join("drifti.yaml").exists());

    // Learning on this workspace must still find zero trusted executions.
    let ctx = CommandContext {
        cwd: dir.path().to_path_buf(),
        output: OutputConfig::new(OutputFormat::Json, false, false, ColorPolicy::Never),
    };
    let learn_err = MvpApplicationServices
        .learn(&ctx)
        .expect_err("portable snapshots must not enter trusted policy learning");
    assert!(matches!(learn_err, AppError::User { .. }));
}
