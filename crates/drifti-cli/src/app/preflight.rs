// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observer launch preflight and platform diagnostics (SPEC-010).

use crate::result::DoctorFindingView;

/// Metadata persisted with a traced execution.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Default)]
pub struct ObservationRunOptions {
    /// Contract schema version when the run is a verify execution.
    pub contract_version: Option<String>,
}

/// Collects observer readiness and diagnostic findings for `drifti doctor`.
#[must_use]
pub fn collect_doctor_diagnostics() -> (bool, Vec<DoctorFindingView>) {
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
        (linux::observer_launch_ready(&report), findings)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let findings = vec![DoctorFindingView {
            check: "Observation".to_owned(),
            status: "Unsupported".to_owned(),
            explanation: format!(
                "Native process observation is unsupported on {} (Linux ptrace is required).",
                std::env::consts::OS
            ),
        }];
        (false, findings)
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

    /// Blocks observe/verify launch when ptrace prerequisites are missing.
    pub fn ensure_observer_preflight() -> Result<(), AppError> {
        let report = DoctorReport::run();
        if observer_launch_ready(&report) {
            return Ok(());
        }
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
        let detail = if reasons.is_empty() {
            "ptrace is not available on this host".to_owned()
        } else {
            reasons.join("; ")
        };
        Err(AppError::Internal {
            message: format!("observer preflight failed: {detail}"),
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::ensure_observer_preflight;
