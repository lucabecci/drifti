// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observer launch preflight and platform diagnostics (SPEC-010).

use drifti_observer::{
    select_backend, BackendProbe, BackendSelection, BackendStatus, SelectionError,
    StaticBackendProbe,
};

use crate::result::DoctorFindingView;

/// Metadata persisted with a traced execution.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Default)]
pub struct ObservationRunOptions {
    /// Contract schema version when the run is a verify execution.
    pub contract_version: Option<String>,
}

/// Evaluated backend selection and findings for `drifti doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorDiagnostics {
    pub observer_ready: bool,
    pub requested_backend: String,
    pub selected_backend: Option<String>,
    pub fallback_reason: Option<String>,
    pub findings: Vec<DoctorFindingView>,
}

/// Evaluates `requested` against `probe` using the same [`select_backend`]
/// contract used by run execution, so `doctor` and `run` always agree.
#[must_use]
pub fn evaluate_doctor_selection(
    requested: BackendSelection,
    probe: &dyn BackendProbe,
    mut findings: Vec<DoctorFindingView>,
) -> DoctorDiagnostics {
    match select_backend(requested, probe) {
        Ok(outcome) => {
            if let Some(reason) = &outcome.fallback_reason {
                findings.push(DoctorFindingView {
                    check: "Backend".to_owned(),
                    status: "Fallback".to_owned(),
                    explanation: format!(
                        "Linux tracing unavailable ({reason}); selected {} backend.",
                        outcome.selected
                    ),
                });
            }
            DoctorDiagnostics {
                observer_ready: true,
                requested_backend: requested.as_str().to_owned(),
                selected_backend: Some(outcome.selected.as_str().to_owned()),
                fallback_reason: outcome.fallback_reason,
                findings,
            }
        }
        Err(error) => {
            let status = if findings
                .iter()
                .any(|finding| finding.status == "Unsupported")
            {
                "Unavailable"
            } else {
                "Unsupported"
            };
            findings.push(DoctorFindingView {
                check: "Backend".to_owned(),
                status: status.to_owned(),
                explanation: format_selection_error(&error),
            });
            DoctorDiagnostics {
                observer_ready: false,
                requested_backend: requested.as_str().to_owned(),
                selected_backend: None,
                fallback_reason: None,
                findings,
            }
        }
    }
}

fn format_selection_error(error: &SelectionError) -> String {
    error.to_string()
}

/// Collects host probe status and diagnostic findings for `drifti doctor`.
#[must_use]
pub fn collect_doctor_diagnostics(requested: BackendSelection) -> DoctorDiagnostics {
    let (probe, findings) = host_probe_and_findings();
    evaluate_doctor_selection(requested, &probe, findings)
}

/// Returns the host [`StaticBackendProbe`] shared by `doctor` and `run`.
#[must_use]
pub fn host_backend_probe() -> StaticBackendProbe {
    host_probe_and_findings().0
}

fn host_probe_and_findings() -> (StaticBackendProbe, Vec<DoctorFindingView>) {
    let portable = if drifti_observer_portable::PORTABLE_BACKEND_COMPILED {
        BackendStatus::Available
    } else {
        BackendStatus::unavailable("Portable workspace observer is not available in this build.")
    };

    #[cfg(target_os = "linux")]
    {
        let report = drifti_observer_linux::DoctorReport::run();
        let findings = report
            .findings()
            .iter()
            .map(|finding| DoctorFindingView {
                check: format!("{:?}", finding.check),
                status: format!("{:?}", finding.status),
                explanation: finding.explanation.clone(),
            })
            .collect();
        let linux = if linux::observer_launch_ready(&report) {
            BackendStatus::Available
        } else {
            BackendStatus::unavailable(linux::unavailable_reason(&report))
        };
        (StaticBackendProbe { linux, portable }, findings)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let explanation = format!(
            "Native process observation is unsupported on {} (Linux ptrace is required).",
            std::env::consts::OS
        );
        let findings = vec![DoctorFindingView {
            check: "Observation".to_owned(),
            status: "Unsupported".to_owned(),
            explanation: explanation.clone(),
        }];
        let probe = StaticBackendProbe {
            linux: BackendStatus::unavailable(explanation),
            portable,
        };
        (probe, findings)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use drifti_observer_linux::{DoctorCheck, DoctorReport, DoctorStatus};

    use crate::app::AppError;

    /// Whether the Linux observer can attempt a traced launch on this host.
    #[must_use]
    pub fn observer_launch_ready(report: &DoctorReport) -> bool {
        report.findings().iter().all(|finding| {
            matches!(
                (finding.check, finding.status),
                (DoctorCheck::Kernel, DoctorStatus::Available)
                    | (DoctorCheck::Proc, DoctorStatus::Available)
                    | (DoctorCheck::Ptrace, DoctorStatus::Available)
                    | (
                        DoctorCheck::Yama,
                        DoctorStatus::Available | DoctorStatus::Restricted
                    )
                    | (DoctorCheck::Yama, DoctorStatus::Unknown)
            ) || finding.status == DoctorStatus::Restricted
        }) && report.findings().iter().any(|finding| {
            finding.check == DoctorCheck::Ptrace && finding.status == DoctorStatus::Available
        })
    }

    #[must_use]
    pub fn unavailable_reason(report: &DoctorReport) -> String {
        let reasons: Vec<_> = report
            .findings()
            .iter()
            .filter(|finding| {
                matches!(
                    finding.status,
                    DoctorStatus::Unavailable | DoctorStatus::Unknown
                ) && finding.check != DoctorCheck::Yama
            })
            .map(|finding| finding.explanation.as_str())
            .collect();
        if reasons.is_empty() {
            "ptrace is not available on this host".to_owned()
        } else {
            reasons.join("; ")
        }
    }

    /// Blocks observe/verify launch when ptrace prerequisites are missing.
    pub fn ensure_observer_preflight() -> Result<(), AppError> {
        let report = DoctorReport::run();
        if observer_launch_ready(&report) {
            return Ok(());
        }
        Err(AppError::Internal {
            message: format!("observer preflight failed: {}", unavailable_reason(&report)),
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::ensure_observer_preflight;
