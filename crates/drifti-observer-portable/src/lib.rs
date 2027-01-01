// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Portable workspace-change observer backend for Drifti.
//!
//! Snapshots regular files under a canonical workspace root before and after
//! one child process, compares transient SHA-256 content digests in memory,
//! excludes `.git`, `.drifti`, and common secret files by default, skips
//! symlinks and Windows junctions, and enforces explicit traversal, byte, and
//! runtime limits.
//!
//! Portable observation always declares [`drifti_observer::ObservationCoverage::Incomplete`]
//! with `Process` and `Network` unsupported, never attributes filesystem reads
//! or network activity, and never feeds snapshots into trusted policy learning.

#![forbid(unsafe_code)]

mod exclusions;
mod observer;
mod sha256;
mod snapshot;

pub use exclusions::{classify_default_exclusion, ExclusionKind};
pub use observer::{
    portable_coverage, PortableObserver, PortableRunReport, LIMITATION_CONCURRENT_CHANGES,
    LIMITATION_EXCLUDED_PATHS, LIMITATION_UNOBSERVED_DOMAINS,
};
pub use snapshot::{
    canonicalize_workspace, resolve_workspace_paths, SkipReason, SkippedEntry, SnapshotLimits,
    TruncationReason, WorkspaceDelta, WorkspaceError, WorkspacePaths, DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_DURATION, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_SKIPPED_ENTRIES,
    DEFAULT_MAX_TOTAL_BYTES, MAX_RELATIVE_PATH_BYTES,
};

/// `true` when the portable workspace observer crate is compiled in.
pub const PORTABLE_BACKEND_COMPILED: bool = true;
