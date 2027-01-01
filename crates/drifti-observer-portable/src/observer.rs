// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Portable workspace-change observer implementing [`drifti_observer::Observer`].
//!
//! Snapshots regular files under a canonical workspace before and after running
//! one child process, reports sorted relative workspace deltas (added, modified,
//! deleted), always marks coverage `INCOMPLETE` with `Process` and `Network`
//! unsupported, and never feeds snapshots into trusted policy learning.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use drifti_observer::{
    CapabilityDomain, CommandSpec, EventSink, EvidenceMeta, ExecutionCoverage, ExecutionId,
    ExecutionResult, MonotonicTimestamp, ObservationCoverage, ObservationFailureReason,
    ObservedEvent, ObservedResource, Observer, ObserverCapabilities, ObserverError, Operation,
    Outcome, ProcessIdentity,
};
use serde::{Deserialize, Serialize};

use crate::snapshot::{
    capture_snapshot, diff_snapshots, resolve_workspace_paths, SkipReason, SkippedEntry,
    SnapshotLimits, TruncationReason, WorkspaceDelta,
};

/// Explicit, honest limitations always surfaced by portable observation.
pub const LIMITATION_CONCURRENT_CHANGES: &str =
    "Concurrent external changes to the workspace during execution cannot be distinguished from child-caused changes.";
pub const LIMITATION_UNOBSERVED_DOMAINS: &str =
    "Filesystem reads, process execution, and network activity are not observed by the portable workspace backend.";
pub const LIMITATION_EXCLUDED_PATHS: &str =
    "Excluded paths (.git, .drifti, default secret patterns), symlinks/junctions, and any skipped or truncated paths are not observed.";

/// Structured report for one portable workspace observation run.
///
/// Contains only sorted relative paths, counts, coverage, exit status, and
/// explicit limitations. Never contains raw file bytes, absolute paths, or
/// content digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableRunReport {
    pub execution_id: ExecutionId,
    pub coverage: ExecutionCoverage,
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    pub delta: WorkspaceDelta,
    pub skipped: Vec<SkippedEntry>,
    pub skipped_counts: BTreeMap<SkipReason, usize>,
    pub truncated: bool,
    pub truncations: BTreeSet<TruncationReason>,
    pub limitations: Vec<String>,
}

/// Portable workspace-change observer.
///
/// Implements [`Observer`] without OS-specific tracing APIs. Coverage is
/// always [`ObservationCoverage::Incomplete`].
#[derive(Debug, Clone)]
pub struct PortableObserver {
    execution_id: ExecutionId,
    workspace_root: Option<PathBuf>,
    limits: SnapshotLimits,
}

impl PortableObserver {
    /// Creates a portable observer with default [`SnapshotLimits`].
    #[must_use]
    pub fn new(execution_id: ExecutionId) -> Self {
        Self {
            execution_id,
            workspace_root: None,
            limits: SnapshotLimits::default(),
        }
    }

    /// Sets an explicit workspace root (used when `CommandSpec::current_dir` is `None`).
    #[must_use]
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Overrides traversal, byte, and runtime bounds.
    #[must_use]
    pub fn with_limits(mut self, limits: SnapshotLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Runs `command` between before/after snapshots, emits workspace delta
    /// events into `sink`, and returns both [`ExecutionResult`] and the
    /// structured [`PortableRunReport`].
    pub fn run_with_report(
        &self,
        command: CommandSpec,
        sink: EventSink,
    ) -> (
        EventSink,
        Result<(ExecutionResult, PortableRunReport), ObserverError>,
    ) {
        let workspace_path = match (command.current_dir(), &self.workspace_root) {
            (Some(dir), _) => PathBuf::from(dir),
            (None, Some(root)) => root.clone(),
            (None, None) => match std::env::current_dir() {
                Ok(dir) => dir,
                Err(_) => {
                    return (
                        sink,
                        Err(ObserverError::ObservationFailed {
                            reason: ObservationFailureReason::Launch,
                        }),
                    );
                }
            },
        };

        let workspace_paths = match resolve_workspace_paths(&workspace_path) {
            Ok(paths) => paths,
            Err(_) => {
                return (
                    sink,
                    Err(ObserverError::ObservationFailed {
                        reason: ObservationFailureReason::Launch,
                    }),
                );
            }
        };

        let origin = Instant::now();
        let before = capture_snapshot(&workspace_paths.canonical_root, self.limits);

        let mut child = match Command::new(command.program())
            .args(command.args())
            .current_dir(&workspace_paths.execution_cwd)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(child) => child,
            Err(_) => {
                return (
                    sink,
                    Err(ObserverError::ObservationFailed {
                        reason: ObservationFailureReason::Launch,
                    }),
                );
            }
        };

        let child_pid = child.id();
        let status = match child.wait() {
            Ok(status) => status,
            Err(_) => {
                return (
                    sink,
                    Err(ObserverError::ObservationFailed {
                        reason: ObservationFailureReason::TraceInterrupted,
                    }),
                );
            }
        };

        let after = capture_snapshot(&workspace_paths.canonical_root, self.limits);
        let (delta, skipped, skipped_counts, truncations) =
            diff_snapshots(before, after, self.limits.max_skipped_entries);

        let mut delta_paths: Vec<&str> = delta
            .added
            .iter()
            .chain(delta.modified.iter())
            .chain(delta.deleted.iter())
            .map(String::as_str)
            .collect();
        delta_paths.sort_unstable();
        delta_paths.dedup();

        let elapsed_nanos = u64::try_from(origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
        for (index, relative_path) in delta_paths.into_iter().enumerate() {
            let resource = match ObservedResource::file(relative_path) {
                Ok(resource) => resource,
                Err(_) => {
                    return (
                        sink,
                        Err(ObserverError::ObservationFailed {
                            reason: ObservationFailureReason::TraceInterrupted,
                        }),
                    );
                }
            };
            let event = ObservedEvent::new(
                self.execution_id,
                u64::try_from(index).unwrap_or(u64::MAX),
                MonotonicTimestamp::from_nanos(elapsed_nanos),
                ProcessIdentity::new(Some(child_pid), None),
                None,
                Operation::FilesystemWrite,
                resource,
                Outcome::success(),
                EvidenceMeta::empty(),
            );
            if let Err(error) = sink.emit(event) {
                return (sink, Err(ObserverError::Sink(error)));
            }
        }

        let coverage = portable_coverage();
        let exit_code = status.code();
        let signal = exit_signal(&status);
        let truncated = !truncations.is_empty();

        let mut limitations = vec![
            LIMITATION_CONCURRENT_CHANGES.to_owned(),
            LIMITATION_UNOBSERVED_DOMAINS.to_owned(),
            LIMITATION_EXCLUDED_PATHS.to_owned(),
        ];
        for reason in &truncations {
            limitations.push(format!("Snapshot truncated: {}.", reason.as_str()));
        }

        let execution = ExecutionResult::new(self.execution_id, coverage.clone(), exit_code);
        let report = PortableRunReport {
            execution_id: self.execution_id,
            coverage,
            exit_code,
            signal,
            delta,
            skipped,
            skipped_counts,
            truncated,
            truncations,
            limitations,
        };

        (sink, Ok((execution, report)))
    }
}

impl Observer for PortableObserver {
    fn capabilities(&self) -> ObserverCapabilities {
        ObserverCapabilities::new([CapabilityDomain::Filesystem])
    }

    fn run(
        &self,
        command: CommandSpec,
        sink: EventSink,
    ) -> (EventSink, Result<ExecutionResult, ObserverError>) {
        let (sink, result) = self.run_with_report(command, sink);
        (sink, result.map(|(execution, _report)| execution))
    }
}

/// Coverage declared by every portable workspace observation run:
/// always `INCOMPLETE`, with `Process` and `Network` unsupported.
#[must_use]
pub fn portable_coverage() -> ExecutionCoverage {
    ExecutionCoverage::declared(
        ObservationCoverage::Incomplete,
        [CapabilityDomain::Process, CapabilityDomain::Network],
    )
    .expect("INCOMPLETE with unsupported domains is always valid")
}

fn exit_signal(status: &std::process::ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}
