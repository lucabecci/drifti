// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Table tests for platform-neutral backend selection and single-launch invariants.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use drifti_observer::{
    run_with_selection, select_backend, BackendSelection, BackendStatus, CapabilityDomain,
    CommandSpec, EventSink, ExecutionCoverage, ExecutionId, ExecutionResult, ObservationCoverage,
    ObservationFailureReason, Observer, ObserverBackend, ObserverCapabilities, ObserverError,
    SelectedRunError, SelectionError, SelectionOutcome, StaticBackendProbe,
};

struct CountingObserver {
    spawns: Arc<AtomicUsize>,
    outcome: Result<ExecutionResult, ObserverError>,
}

impl Observer for CountingObserver {
    fn capabilities(&self) -> ObserverCapabilities {
        ObserverCapabilities::new([CapabilityDomain::Filesystem])
    }

    fn run(
        &self,
        _command: CommandSpec,
        sink: EventSink,
    ) -> (EventSink, Result<ExecutionResult, ObserverError>) {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        (sink, self.outcome.clone())
    }
}

fn sample_command() -> CommandSpec {
    CommandSpec::try_new("demo-agent", vec!["--check".to_owned()], None).expect("command")
}

fn sink() -> EventSink {
    let (sink, _cursor) = EventSink::bounded(NonZeroUsize::new(8).expect("capacity"));
    sink
}

#[test]
fn selection_table_covers_os_permission_denial_portable_unavailability_and_overrides() {
    struct Case {
        name: &'static str,
        requested: BackendSelection,
        linux: BackendStatus,
        portable: BackendStatus,
        expected: Result<SelectionOutcome, SelectionError>,
    }

    let cases = [
        Case {
            name: "auto prefers linux when both available",
            requested: BackendSelection::Auto,
            linux: BackendStatus::Available,
            portable: BackendStatus::Available,
            expected: Ok(SelectionOutcome {
                requested: BackendSelection::Auto,
                selected: ObserverBackend::Linux,
                fallback_reason: None,
            }),
        },
        Case {
            name: "auto selects linux even if portable is unavailable",
            requested: BackendSelection::Auto,
            linux: BackendStatus::Available,
            portable: BackendStatus::unavailable("portable adapter not compiled"),
            expected: Ok(SelectionOutcome {
                requested: BackendSelection::Auto,
                selected: ObserverBackend::Linux,
                fallback_reason: None,
            }),
        },
        Case {
            name: "auto falls back to portable on non-linux OS with reason",
            requested: BackendSelection::Auto,
            linux: BackendStatus::unavailable("host OS is macos"),
            portable: BackendStatus::Available,
            expected: Ok(SelectionOutcome {
                requested: BackendSelection::Auto,
                selected: ObserverBackend::Portable,
                fallback_reason: Some("host OS is macos".to_owned()),
            }),
        },
        Case {
            name: "auto falls back to portable on linux permission denial with reason",
            requested: BackendSelection::Auto,
            linux: BackendStatus::unavailable("tracing blocked by Yama policy"),
            portable: BackendStatus::Available,
            expected: Ok(SelectionOutcome {
                requested: BackendSelection::Auto,
                selected: ObserverBackend::Portable,
                fallback_reason: Some("tracing blocked by Yama policy".to_owned()),
            }),
        },
        Case {
            name: "auto fails when neither linux nor portable is available",
            requested: BackendSelection::Auto,
            linux: BackendStatus::unavailable("host OS is windows"),
            portable: BackendStatus::unavailable("portable adapter unavailable"),
            expected: Err(SelectionError::NoBackendAvailable {
                linux_reason: "host OS is windows".to_owned(),
                portable_reason: "portable adapter unavailable".to_owned(),
            }),
        },
        Case {
            name: "explicit linux succeeds when available",
            requested: BackendSelection::Linux,
            linux: BackendStatus::Available,
            portable: BackendStatus::Available,
            expected: Ok(SelectionOutcome {
                requested: BackendSelection::Linux,
                selected: ObserverBackend::Linux,
                fallback_reason: None,
            }),
        },
        Case {
            name: "explicit linux fails on permission denial without falling back to portable",
            requested: BackendSelection::Linux,
            linux: BackendStatus::unavailable("tracing blocked by Yama policy"),
            portable: BackendStatus::Available,
            expected: Err(SelectionError::RequestedUnavailable {
                requested: ObserverBackend::Linux,
                reason: "tracing blocked by Yama policy".to_owned(),
            }),
        },
        Case {
            name: "explicit portable overrides usable linux",
            requested: BackendSelection::Portable,
            linux: BackendStatus::Available,
            portable: BackendStatus::Available,
            expected: Ok(SelectionOutcome {
                requested: BackendSelection::Portable,
                selected: ObserverBackend::Portable,
                fallback_reason: None,
            }),
        },
        Case {
            name: "explicit portable fails when unavailable even if linux is usable",
            requested: BackendSelection::Portable,
            linux: BackendStatus::Available,
            portable: BackendStatus::unavailable("portable adapter unavailable"),
            expected: Err(SelectionError::RequestedUnavailable {
                requested: ObserverBackend::Portable,
                reason: "portable adapter unavailable".to_owned(),
            }),
        },
    ];

    for case in cases {
        let probe = StaticBackendProbe {
            linux: case.linux,
            portable: case.portable,
        };
        let actual = select_backend(case.requested, &probe);
        assert_eq!(actual, case.expected, "case failed: {}", case.name);
    }
}

#[test]
fn explicit_unavailable_requests_fail_before_spawn() {
    let probes = [
        (
            BackendSelection::Linux,
            StaticBackendProbe {
                linux: BackendStatus::unavailable("permission denied"),
                portable: BackendStatus::Available,
            },
        ),
        (
            BackendSelection::Portable,
            StaticBackendProbe {
                linux: BackendStatus::Available,
                portable: BackendStatus::unavailable("portable adapter unavailable"),
            },
        ),
        (
            BackendSelection::Auto,
            StaticBackendProbe {
                linux: BackendStatus::unavailable("unsupported OS"),
                portable: BackendStatus::unavailable("portable adapter unavailable"),
            },
        ),
    ];

    for (requested, probe) in probes {
        let built = Arc::new(AtomicUsize::new(0));
        let spawns = Arc::new(AtomicUsize::new(0));
        let built_ref = Arc::clone(&built);
        let spawns_ref = Arc::clone(&spawns);

        let (_sink, result) = run_with_selection(
            requested,
            &probe,
            move |_backend| {
                built_ref.fetch_add(1, Ordering::SeqCst);
                CountingObserver {
                    spawns: spawns_ref,
                    outcome: Ok(ExecutionResult::new(
                        ExecutionId::from_raw(1),
                        ExecutionCoverage::no_events_seen(),
                        Some(0),
                    )),
                }
            },
            sample_command(),
            sink(),
        );

        assert!(
            matches!(result, Err(SelectedRunError::Selection(_))),
            "expected selection failure for {requested}"
        );
        assert_eq!(
            built.load(Ordering::SeqCst),
            0,
            "observer must not be built on selection failure"
        );
        assert_eq!(
            spawns.load(Ordering::SeqCst),
            0,
            "child must not be spawned on selection failure"
        );
    }
}

#[test]
fn started_child_is_never_retried_on_error_or_degraded_coverage() {
    let probe = StaticBackendProbe {
        linux: BackendStatus::Available,
        portable: BackendStatus::Available,
    };

    let failure_outcomes = [
        Err(ObserverError::ObservationFailed {
            reason: ObservationFailureReason::Launch,
        }),
        Err(ObserverError::ObservationFailed {
            reason: ObservationFailureReason::TraceInterrupted,
        }),
    ];

    for outcome in failure_outcomes {
        let spawns = Arc::new(AtomicUsize::new(0));
        let spawns_ref = Arc::clone(&spawns);
        let expected = outcome.clone();

        let (_sink, result) = run_with_selection(
            BackendSelection::Auto,
            &probe,
            move |backend| {
                assert_eq!(backend, ObserverBackend::Linux);
                CountingObserver {
                    spawns: spawns_ref,
                    outcome,
                }
            },
            sample_command(),
            sink(),
        );

        assert_eq!(
            spawns.load(Ordering::SeqCst),
            1,
            "started child must never be retried"
        );
        match result {
            Err(SelectedRunError::Observer { selection, error }) => {
                assert_eq!(selection.selected, ObserverBackend::Linux);
                assert_eq!(Err(error), expected);
            }
            other => panic!("expected observer error without retry, got {other:?}"),
        }
    }

    // Non-zero exit and incomplete coverage also execute exactly once.
    let spawns = Arc::new(AtomicUsize::new(0));
    let spawns_ref = Arc::clone(&spawns);
    let incomplete =
        ExecutionCoverage::declared(ObservationCoverage::Incomplete, [CapabilityDomain::Network])
            .expect("coverage");

    let (_sink, result) = run_with_selection(
        BackendSelection::Auto,
        &probe,
        move |_backend| CountingObserver {
            spawns: spawns_ref,
            outcome: Ok(ExecutionResult::new(
                ExecutionId::from_raw(7),
                incomplete.clone(),
                Some(42),
            )),
        },
        sample_command(),
        sink(),
    );

    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    let execution = result.expect("single execution");
    assert_eq!(execution.selection.selected, ObserverBackend::Linux);
    assert_eq!(execution.execution.exit_code(), Some(42));
    assert_eq!(
        execution.execution.coverage().status(),
        ObservationCoverage::Incomplete
    );
}

#[test]
fn empty_unavailable_reason_uses_conservative_fallback_text() {
    let status = BackendStatus::unavailable("   ");
    assert_eq!(
        status,
        BackendStatus::Unavailable {
            reason: "backend prerequisites are not satisfied".to_owned(),
        }
    );
}
