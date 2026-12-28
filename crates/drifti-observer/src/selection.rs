// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Platform-neutral backend selection and single-launch execution guard.
//!
//! Callers request [`BackendSelection::Auto`], [`BackendSelection::Portable`],
//! or [`BackendSelection::Linux`]. Native macOS and Windows backends are
//! reserved for future decisions and are not representable here.
//!
//! [`select_backend`] resolves a request deterministically against a
//! [`BackendProbe`]. Both `doctor` and `run` share this resolution so they
//! agree on backend choice, fallback reasons, and unavailability.
//!
//! [`run_with_selection`] enforces two invariants:
//! - Unavailable requests fail before any observer is constructed or child
//!   process is launched.
//! - Once an observer is invoked for a child process, the child is never
//!   retried on a fallback backend.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use serde::{Deserialize, Serialize};

use crate::observer::{CommandSpec, ExecutionResult, Observer, ObserverError};
use crate::sink::EventSink;

/// User-facing backend preference for `run` and `doctor`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendSelection {
    /// Prefer usable Linux tracing; otherwise report the reason and select
    /// the portable observer when available.
    #[default]
    Auto,
    /// Require the portable workspace observer.
    Portable,
    /// Require the native Linux observer.
    Linux,
}

impl BackendSelection {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Portable => "portable",
            Self::Linux => "linux",
        }
    }
}

impl Display for BackendSelection {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Concrete observation backend chosen by [`select_backend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObserverBackend {
    /// Native Linux tracing backend.
    Linux,
    /// Portable workspace-change observer.
    Portable,
}

impl ObserverBackend {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Portable => "portable",
        }
    }
}

impl Display for ObserverBackend {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Availability reported by a [`BackendProbe`] for one backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BackendStatus {
    /// Backend prerequisites are satisfied and launch may be attempted.
    Available,
    /// Backend cannot be used on this host or build, with an explicit reason.
    Unavailable { reason: String },
}

impl BackendStatus {
    /// Builds an unavailable status, substituting a conservative default if
    /// `reason` is empty or whitespace-only.
    #[must_use]
    pub fn unavailable(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            Self::Unavailable {
                reason: "backend prerequisites are not satisfied".to_owned(),
            }
        } else {
            Self::Unavailable {
                reason: trimmed.to_owned(),
            }
        }
    }

    /// Whether this backend is available.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }
}

/// Environment probe queried by [`select_backend`].
pub trait BackendProbe {
    /// Whether native Linux tracing is usable on this host.
    fn linux_status(&self) -> BackendStatus;

    /// Whether the portable observer is available in this build and host.
    fn portable_status(&self) -> BackendStatus;
}

/// Static probe backed by precomputed [`BackendStatus`] values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticBackendProbe {
    pub linux: BackendStatus,
    pub portable: BackendStatus,
}

impl BackendProbe for StaticBackendProbe {
    fn linux_status(&self) -> BackendStatus {
        self.linux.clone()
    }

    fn portable_status(&self) -> BackendStatus {
        self.portable.clone()
    }
}

/// Result of a successful backend selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionOutcome {
    /// Preference supplied by the caller.
    pub requested: BackendSelection,
    /// Concrete backend selected for execution.
    pub selected: ObserverBackend,
    /// Why `auto` could not use Linux tracing before selecting `portable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

/// Failure to select a usable backend before spawning a child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelectionError {
    /// An explicit backend request (`linux` or `portable`) is unavailable.
    RequestedUnavailable {
        requested: ObserverBackend,
        reason: String,
    },
    /// `auto` found neither Linux tracing nor portable observation available.
    NoBackendAvailable {
        linux_reason: String,
        portable_reason: String,
    },
}

impl Display for SelectionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestedUnavailable { requested, reason } => {
                write!(formatter, "{requested} backend is unavailable: {reason}")
            }
            Self::NoBackendAvailable {
                linux_reason,
                portable_reason,
            } => write!(
                formatter,
                "no observation backend is available (linux: {linux_reason}; portable: {portable_reason})"
            ),
        }
    }
}

impl Error for SelectionError {}

/// Resolves `requested` against `probe` deterministically.
///
/// - `auto`: selects `linux` when available; otherwise selects `portable` when
///   available and records the Linux unavailability reason in `fallback_reason`;
///   otherwise returns [`SelectionError::NoBackendAvailable`].
/// - `linux`: selects `linux` or fails with [`SelectionError::RequestedUnavailable`].
/// - `portable`: selects `portable` or fails with [`SelectionError::RequestedUnavailable`].
pub fn select_backend(
    requested: BackendSelection,
    probe: &dyn BackendProbe,
) -> Result<SelectionOutcome, SelectionError> {
    match requested {
        BackendSelection::Linux => match probe.linux_status() {
            BackendStatus::Available => Ok(SelectionOutcome {
                requested,
                selected: ObserverBackend::Linux,
                fallback_reason: None,
            }),
            BackendStatus::Unavailable { reason } => Err(SelectionError::RequestedUnavailable {
                requested: ObserverBackend::Linux,
                reason,
            }),
        },
        BackendSelection::Portable => match probe.portable_status() {
            BackendStatus::Available => Ok(SelectionOutcome {
                requested,
                selected: ObserverBackend::Portable,
                fallback_reason: None,
            }),
            BackendStatus::Unavailable { reason } => Err(SelectionError::RequestedUnavailable {
                requested: ObserverBackend::Portable,
                reason,
            }),
        },
        BackendSelection::Auto => match probe.linux_status() {
            BackendStatus::Available => Ok(SelectionOutcome {
                requested,
                selected: ObserverBackend::Linux,
                fallback_reason: None,
            }),
            BackendStatus::Unavailable {
                reason: linux_reason,
            } => match probe.portable_status() {
                BackendStatus::Available => Ok(SelectionOutcome {
                    requested,
                    selected: ObserverBackend::Portable,
                    fallback_reason: Some(linux_reason),
                }),
                BackendStatus::Unavailable {
                    reason: portable_reason,
                } => Err(SelectionError::NoBackendAvailable {
                    linux_reason,
                    portable_reason,
                }),
            },
        },
    }
}

/// Completed execution paired with the backend selection that ran it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedExecution {
    pub selection: SelectionOutcome,
    pub execution: ExecutionResult,
}

/// Error from [`run_with_selection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectedRunError {
    /// Backend selection failed before any observer was built or child spawned.
    Selection(SelectionError),
    /// The chosen observer returned an error. The child is never retried.
    Observer {
        selection: SelectionOutcome,
        error: ObserverError,
    },
}

impl Display for SelectedRunError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Selection(error) => Display::fmt(error, formatter),
            Self::Observer { selection, error } => {
                write!(formatter, "{} backend failed: {error}", selection.selected)
            }
        }
    }
}

impl Error for SelectedRunError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Selection(error) => Some(error),
            Self::Observer { error, .. } => Some(error),
        }
    }
}

/// Resolves the backend and invokes the chosen [`Observer`] at most once.
///
/// If selection fails, `build_observer` is never called so no child process is
/// spawned. Once the chosen observer runs, any error or degraded coverage is
/// returned directly without retrying the child on another backend.
pub fn run_with_selection<F, O>(
    requested: BackendSelection,
    probe: &dyn BackendProbe,
    build_observer: F,
    command: CommandSpec,
    sink: EventSink,
) -> (EventSink, Result<SelectedExecution, SelectedRunError>)
where
    F: FnOnce(ObserverBackend) -> O,
    O: Observer,
{
    let selection = match select_backend(requested, probe) {
        Ok(selection) => selection,
        Err(error) => return (sink, Err(SelectedRunError::Selection(error))),
    };
    let observer = build_observer(selection.selected);
    let (sink, result) = observer.run(command, sink);
    match result {
        Ok(execution) => (
            sink,
            Ok(SelectedExecution {
                selection,
                execution,
            }),
        ),
        Err(error) => (sink, Err(SelectedRunError::Observer { selection, error })),
    }
}
