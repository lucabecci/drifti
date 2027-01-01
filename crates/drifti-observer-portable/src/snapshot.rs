// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded canonical workspace snapshotting and transient in-memory diffing.
//!
//! Snapshots traverse regular files under a canonical workspace root using
//! `symlink_metadata`, skip symlinks and Windows junctions/reparse points,
//! exclude `.git`, `.drifti`, and common secret files by default, and compute
//! transient SHA-256 fingerprints in memory. Fingerprints are discarded as
//! soon as [`WorkspaceDelta`] is computed and are never persisted or emitted.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::exclusions::{classify_default_exclusion, ExclusionKind};
use crate::sha256::Sha256;

const READ_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum relative path length in bytes (aligned with `drifti-observer` identity cap).
pub const MAX_RELATIVE_PATH_BYTES: usize = 4096;

/// Default maximum number of filesystem entries inspected per snapshot pass.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;
/// Default maximum directory nesting depth below the workspace root.
pub const DEFAULT_MAX_DEPTH: usize = 32;
/// Default maximum size of a single regular file to hash (16 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Default maximum total bytes hashed across one snapshot pass (128 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
/// Default maximum wall-clock duration for one snapshot pass.
pub const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(10);
/// Default maximum detailed skip entries retained in the report.
pub const DEFAULT_MAX_SKIPPED_ENTRIES: usize = 512;

/// Documented traversal, byte, and runtime bounds for portable snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotLimits {
    /// Maximum entries inspected per snapshot pass.
    pub max_entries: usize,
    /// Maximum directory depth below the workspace root (`0` = root entries only).
    pub max_depth: usize,
    /// Maximum size in bytes of any single file hashed.
    pub max_file_bytes: u64,
    /// Maximum cumulative bytes hashed across one snapshot pass.
    pub max_total_bytes: u64,
    /// Maximum elapsed time per snapshot pass.
    pub max_duration: Duration,
    /// Maximum individual [`SkippedEntry`] items kept in a report.
    pub max_skipped_entries: usize,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_duration: DEFAULT_MAX_DURATION,
            max_skipped_entries: DEFAULT_MAX_SKIPPED_ENTRIES,
        }
    }
}

/// Why a workspace entry was skipped during snapshotting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Excluded control directory (`.git`, `.drifti`).
    ExcludedControlDir,
    /// Excluded default secret filename or extension (`.env`, `*.pem`, etc.).
    ExcludedSecret,
    /// Symlink or Windows junction/reparse point skipped without following.
    SymlinkOrJunction,
    /// Non-regular entry (FIFO, socket, device).
    NonRegularFile,
    /// Entry or directory could not be read due to permissions or I/O error.
    Inaccessible,
    /// Regular file exceeded [`SnapshotLimits::max_file_bytes`].
    FileTooLarge,
    /// Relative path exceeded [`MAX_RELATIVE_PATH_BYTES`] or contained NUL.
    PathTooLong,
}

/// One skipped relative path and the reason it was skipped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub relative_path: String,
    pub reason: SkipReason,
}

/// Why a snapshot pass stopped early before covering the entire workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationReason {
    MaxEntries,
    MaxDepth,
    MaxTotalBytes,
    MaxDuration,
}

impl TruncationReason {
    /// Stable human-readable description.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxEntries => "entry limit reached",
            Self::MaxDepth => "directory depth limit reached",
            Self::MaxTotalBytes => "total byte budget exhausted",
            Self::MaxDuration => "snapshot runtime budget exhausted",
        }
    }
}

/// Sorted relative paths that changed between before and after snapshots.
///
/// Paths use `/` separators and are strictly relative to the canonical
/// workspace root. No file bytes, digests, or absolute paths are stored here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDelta {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

impl WorkspaceDelta {
    /// Whether no regular-file changes were detected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }

    /// Total number of changed paths across added, modified, and deleted.
    #[must_use]
    pub fn total_changes(&self) -> usize {
        self.added.len() + self.modified.len() + self.deleted.len()
    }
}

/// Error resolving the canonical workspace root before snapshotting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceError {
    /// Workspace path does not exist or could not be canonicalized.
    CanonicalizeFailed(String),
    /// Workspace path is not a directory.
    NotADirectory,
    /// Canonical workspace cannot be represented safely as a child working directory.
    UnsupportedExecutionPath(String),
}

impl Display for WorkspaceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::CanonicalizeFailed(detail) => {
                write!(
                    formatter,
                    "workspace root could not be canonicalized: {detail}"
                )
            }
            Self::NotADirectory => formatter.write_str("workspace root is not a directory"),
            Self::UnsupportedExecutionPath(detail) => {
                write!(
                    formatter,
                    "workspace path is unsupported for child execution: {detail}"
                )
            }
        }
    }
}

impl Error for WorkspaceError {}

/// Canonical snapshot root paired with a child-compatible execution working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePaths {
    pub canonical_root: PathBuf,
    pub execution_cwd: PathBuf,
}

/// Resolves and validates a canonical workspace directory.
pub fn canonicalize_workspace(root: &Path) -> Result<PathBuf, WorkspaceError> {
    let canonical = fs::canonicalize(root)
        .map_err(|error| WorkspaceError::CanonicalizeFailed(error.to_string()))?;
    let meta = fs::metadata(&canonical)
        .map_err(|error| WorkspaceError::CanonicalizeFailed(error.to_string()))?;
    if !meta.is_dir() {
        return Err(WorkspaceError::NotADirectory);
    }
    Ok(canonical)
}

/// Resolves both the canonical snapshot boundary root and the child execution CWD.
///
/// On Windows, `fs::canonicalize` produces extended-length verbatim paths
/// (`\\?\C:\...` or `\\?\UNC\...`). Standard shells such as `cmd.exe` reject
/// `\\?\` as an unsupported UNC path and fall back to `%SystemRoot%`. When
/// `canonical_root` is a standard local drive path whose non-verbatim form fits
/// within `MAX_PATH` (259 UTF-16 code units) and re-canonicalizes to the exact
/// same `canonical_root`, `execution_cwd` uses that non-verbatim path. UNC and
/// non-representable long paths fail closed before spawning any child.
pub fn resolve_workspace_paths(root: &Path) -> Result<WorkspacePaths, WorkspaceError> {
    let canonical_root = canonicalize_workspace(root)?;
    let execution_cwd = resolve_execution_cwd(&canonical_root)?;
    Ok(WorkspacePaths {
        canonical_root,
        execution_cwd,
    })
}

fn resolve_execution_cwd(canonical_root: &Path) -> Result<PathBuf, WorkspaceError> {
    #[cfg(not(windows))]
    {
        Ok(canonical_root.to_path_buf())
    }
    #[cfg(windows)]
    {
        let raw = canonical_root.to_str().ok_or_else(|| {
            WorkspaceError::UnsupportedExecutionPath("workspace path is not valid UTF-8".to_owned())
        })?;
        let candidate = windows_execution_cwd_candidate(raw)?;
        let re_canonical = fs::canonicalize(&candidate).map_err(|error| {
            WorkspaceError::UnsupportedExecutionPath(format!(
                "execution directory could not be verified: {error}"
            ))
        })?;
        if re_canonical != canonical_root {
            return Err(WorkspaceError::UnsupportedExecutionPath(
                "execution directory did not resolve to the canonical workspace root".to_owned(),
            ));
        }
        Ok(candidate)
    }
}

/// Validates a canonical Windows path string and extracts a non-verbatim
/// local drive path (`<drive>:\...`) suitable for `CreateProcess` / `cmd.exe`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_execution_cwd_candidate(raw: &str) -> Result<PathBuf, WorkspaceError> {
    const MAX_WIN_CWD_UTF16: usize = 259;

    if raw.starts_with(r"\\?\UNC\") || raw.starts_with(r"\\?\unc\") {
        return Err(WorkspaceError::UnsupportedExecutionPath(
            "UNC network paths are unsupported as child working directories".to_owned(),
        ));
    }

    let candidate_str = if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest
    } else if raw.starts_with(r"\\") {
        return Err(WorkspaceError::UnsupportedExecutionPath(
            "UNC network paths are unsupported as child working directories".to_owned(),
        ));
    } else {
        raw
    };

    let bytes = candidate_str.as_bytes();
    let is_drive_path = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !is_drive_path {
        return Err(WorkspaceError::UnsupportedExecutionPath(
            "workspace path is not a local drive directory".to_owned(),
        ));
    }

    if candidate_str.encode_utf16().count() > MAX_WIN_CWD_UTF16 {
        return Err(WorkspaceError::UnsupportedExecutionPath(
            "workspace path exceeds Windows MAX_PATH (259 UTF-16 units) for child working directory"
                .to_owned(),
        ));
    }

    Ok(PathBuf::from(candidate_str))
}

/// Private transient file fingerprint kept strictly in memory.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    digest: [u8; 32],
}

/// Transient in-memory workspace snapshot.
pub(crate) struct WorkspaceSnapshot {
    files: BTreeMap<String, FileFingerprint>,
    pub(crate) skipped: Vec<SkippedEntry>,
    pub(crate) skipped_counts: BTreeMap<SkipReason, usize>,
    pub(crate) truncations: BTreeSet<TruncationReason>,
}

/// Captures a bounded snapshot of regular files under `canonical_root`.
pub(crate) fn capture_snapshot(canonical_root: &Path, limits: SnapshotLimits) -> WorkspaceSnapshot {
    let mut state = WalkState {
        canonical_root: canonical_root.to_path_buf(),
        limits,
        started: Instant::now(),
        visited_entries: 0,
        hashed_bytes: 0,
        files: BTreeMap::new(),
        skipped: Vec::new(),
        skipped_counts: BTreeMap::new(),
        truncations: BTreeSet::new(),
    };

    state.walk_dir(canonical_root, "", 0);

    state.skipped.sort();
    state.skipped.dedup();

    WorkspaceSnapshot {
        files: state.files,
        skipped: state.skipped,
        skipped_counts: state.skipped_counts,
        truncations: state.truncations,
    }
}

/// Compares `before` and `after` snapshots and drops all transient digests.
pub(crate) fn diff_snapshots(
    before: WorkspaceSnapshot,
    after: WorkspaceSnapshot,
    max_skipped_entries: usize,
) -> (
    WorkspaceDelta,
    Vec<SkippedEntry>,
    BTreeMap<SkipReason, usize>,
    BTreeSet<TruncationReason>,
) {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();

    for (path, after_fp) in &after.files {
        match before.files.get(path) {
            None => added.push(path.clone()),
            Some(before_fp) if before_fp != after_fp => modified.push(path.clone()),
            Some(_) => {}
        }
    }

    for path in before.files.keys() {
        if !after.files.contains_key(path) {
            deleted.push(path.clone());
        }
    }

    let mut skipped = before.skipped;
    skipped.extend(after.skipped);
    skipped.sort();
    skipped.dedup();
    if skipped.len() > max_skipped_entries {
        skipped.truncate(max_skipped_entries);
    }

    let mut skipped_counts = BTreeMap::new();
    for (reason, count) in before.skipped_counts {
        skipped_counts.insert(reason, count);
    }
    for (reason, count) in after.skipped_counts {
        skipped_counts
            .entry(reason)
            .and_modify(|existing| *existing = (*existing).max(count))
            .or_insert(count);
    }

    let mut truncations = before.truncations;
    truncations.extend(after.truncations);

    // Explicitly drop transient snapshots so digests do not outlive the diff.
    drop(before.files);
    drop(after.files);

    (
        WorkspaceDelta {
            added,
            modified,
            deleted,
        },
        skipped,
        skipped_counts,
        truncations,
    )
}

struct WalkState {
    canonical_root: PathBuf,
    limits: SnapshotLimits,
    started: Instant,
    visited_entries: usize,
    hashed_bytes: u64,
    files: BTreeMap<String, FileFingerprint>,
    skipped: Vec<SkippedEntry>,
    skipped_counts: BTreeMap<SkipReason, usize>,
    truncations: BTreeSet<TruncationReason>,
}

impl WalkState {
    fn is_aborted(&self) -> bool {
        self.truncations.contains(&TruncationReason::MaxEntries)
            || self.truncations.contains(&TruncationReason::MaxTotalBytes)
            || self.truncations.contains(&TruncationReason::MaxDuration)
    }

    fn walk_dir(&mut self, dir: &Path, rel_prefix: &str, depth: usize) {
        if self.is_aborted() || self.check_duration() {
            return;
        }
        if depth > self.limits.max_depth {
            self.truncations.insert(TruncationReason::MaxDepth);
            return;
        }
        if !rel_prefix.is_empty() {
            match fs::canonicalize(dir) {
                Ok(resolved) if resolved.starts_with(&self.canonical_root) => {}
                Ok(_) => {
                    self.record_skip(rel_prefix.to_owned(), SkipReason::SymlinkOrJunction);
                    return;
                }
                Err(_) => {
                    self.record_skip(rel_prefix.to_owned(), SkipReason::Inaccessible);
                    return;
                }
            }
        }

        let read_dir = match fs::read_dir(dir) {
            Ok(iter) => iter,
            Err(_) => {
                let label = if rel_prefix.is_empty() {
                    ".".to_owned()
                } else {
                    rel_prefix.to_owned()
                };
                self.record_skip(label, SkipReason::Inaccessible);
                return;
            }
        };

        let remaining = self.limits.max_entries.saturating_sub(self.visited_entries);
        let mut entries = Vec::with_capacity(remaining.min(256));
        for item in read_dir {
            if self.check_duration() {
                return;
            }
            if entries.len() >= remaining {
                self.truncations.insert(TruncationReason::MaxEntries);
                break;
            }
            match item {
                Ok(entry) => {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    entries.push((name, entry.path()));
                }
                Err(_) => {
                    let label = if rel_prefix.is_empty() {
                        ".".to_owned()
                    } else {
                        rel_prefix.to_owned()
                    };
                    self.record_skip(label, SkipReason::Inaccessible);
                }
            }
        }
        entries.sort_by(|left, right| left.0.cmp(&right.0));

        for (name, path) in entries {
            if self.is_aborted() || self.check_duration() {
                return;
            }
            if self.visited_entries >= self.limits.max_entries {
                self.truncations.insert(TruncationReason::MaxEntries);
                return;
            }
            self.visited_entries += 1;

            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };

            if rel_path.len() > MAX_RELATIVE_PATH_BYTES || rel_path.contains('\0') {
                let truncated_label: String = rel_path.chars().take(128).collect();
                self.record_skip(truncated_label, SkipReason::PathTooLong);
                continue;
            }

            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => {
                    self.record_skip(rel_path, SkipReason::Inaccessible);
                    continue;
                }
            };

            if is_symlink_or_reparse(&meta) {
                self.record_skip(rel_path, SkipReason::SymlinkOrJunction);
                continue;
            }

            let is_dir = meta.is_dir();
            if let Some(kind) = classify_default_exclusion(&name, is_dir) {
                let reason = match kind {
                    ExclusionKind::ControlDir => SkipReason::ExcludedControlDir,
                    ExclusionKind::Secret => SkipReason::ExcludedSecret,
                };
                self.record_skip(rel_path, reason);
                continue;
            }

            if is_dir {
                self.walk_dir(&path, &rel_path, depth + 1);
                if self.is_aborted() {
                    return;
                }
                continue;
            }

            if !meta.is_file() {
                self.record_skip(rel_path, SkipReason::NonRegularFile);
                continue;
            }

            if meta.len() > self.limits.max_file_bytes {
                self.record_skip(rel_path, SkipReason::FileTooLarge);
                continue;
            }

            match self.hash_regular_file(&path, &meta) {
                HashOutcome::Hashed(fp) => {
                    self.files.insert(rel_path, fp);
                }
                HashOutcome::Skipped(reason) => {
                    self.record_skip(rel_path, reason);
                }
                HashOutcome::Truncated(reason) => {
                    self.truncations.insert(reason);
                    return;
                }
            }
        }
    }

    fn hash_regular_file(&mut self, path: &Path, lstat_meta: &Metadata) -> HashOutcome {
        let mut file = match open_regular_no_follow(path) {
            Ok(file) => file,
            Err(error) => return classify_open_error(&error),
        };

        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(_) => return HashOutcome::Skipped(SkipReason::Inaccessible),
        };
        if is_symlink_or_reparse(&meta) {
            return HashOutcome::Skipped(SkipReason::SymlinkOrJunction);
        }
        if !meta.is_file() {
            return HashOutcome::Skipped(SkipReason::NonRegularFile);
        }
        if !same_file_identity(lstat_meta, &meta) {
            return HashOutcome::Skipped(SkipReason::SymlinkOrJunction);
        }

        let mut hasher = Sha256::new();
        let mut buf = [0u8; READ_CHUNK_BYTES];
        let mut file_bytes: u64 = 0;

        loop {
            if self.check_duration() {
                return HashOutcome::Truncated(TruncationReason::MaxDuration);
            }
            let read = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return HashOutcome::Skipped(SkipReason::Inaccessible),
            };
            let chunk_u64 = read as u64;
            file_bytes = file_bytes.saturating_add(chunk_u64);
            if file_bytes > self.limits.max_file_bytes {
                return HashOutcome::Skipped(SkipReason::FileTooLarge);
            }
            let next_total = self.hashed_bytes.saturating_add(chunk_u64);
            if next_total > self.limits.max_total_bytes {
                return HashOutcome::Truncated(TruncationReason::MaxTotalBytes);
            }
            self.hashed_bytes = next_total;
            hasher.update(&buf[..read]);
        }

        HashOutcome::Hashed(FileFingerprint {
            len: file_bytes,
            digest: hasher.finalize(),
        })
    }

    fn check_duration(&mut self) -> bool {
        if self.started.elapsed() >= self.limits.max_duration {
            self.truncations.insert(TruncationReason::MaxDuration);
            true
        } else {
            false
        }
    }

    fn record_skip(&mut self, relative_path: String, reason: SkipReason) {
        *self.skipped_counts.entry(reason).or_insert(0) += 1;
        if self.skipped.len() < self.limits.max_skipped_entries {
            self.skipped.push(SkippedEntry {
                relative_path,
                reason,
            });
        }
    }
}

enum HashOutcome {
    Hashed(FileFingerprint),
    Skipped(SkipReason),
    Truncated(TruncationReason),
}

fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn open_regular_no_follow(path: &Path) -> std::io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) on Darwin.
        options.custom_flags(0x0100 | 0x0004);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x20000) | O_NONBLOCK (0x0800) on Linux x86_64.
        options.custom_flags(0x20000 | 0x0800);
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x10000) | O_NONBLOCK (0x0800) on Linux aarch64.
        options.custom_flags(0x10000 | 0x0800);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) prevents following symlinks/junctions.
        options.custom_flags(0x0020_0000);
    }

    options.open(path)
}

fn classify_open_error(error: &std::io::Error) -> HashOutcome {
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if error.raw_os_error() == Some(ELOOP) {
        return HashOutcome::Skipped(SkipReason::SymlinkOrJunction);
    }

    let _ = error;
    HashOutcome::Skipped(SkipReason::Inaccessible)
}

fn same_file_identity(lstat_meta: &Metadata, open_meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        lstat_meta.dev() == open_meta.dev() && lstat_meta.ino() == open_meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (lstat_meta, open_meta);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{windows_execution_cwd_candidate, WorkspaceError};

    #[test]
    fn windows_cwd_candidate_accepts_verbatim_local_drive_and_rejects_unc_and_long_paths() {
        let normal = windows_execution_cwd_candidate(r"\\?\D:\a\_temp\drifti smoke café")
            .expect("normal local verbatim drive path");
        assert_eq!(normal.to_string_lossy(), r"D:\a\_temp\drifti smoke café");

        let unc_verbatim = windows_execution_cwd_candidate(r"\\?\UNC\server\share\dir");
        assert!(matches!(
            unc_verbatim,
            Err(WorkspaceError::UnsupportedExecutionPath(_))
        ));

        let unc_bare = windows_execution_cwd_candidate(r"\\server\share\dir");
        assert!(matches!(
            unc_bare,
            Err(WorkspaceError::UnsupportedExecutionPath(_))
        ));

        let long_path = format!(r"\\?\D:\{}", "a".repeat(260));
        let long_res = windows_execution_cwd_candidate(&long_path);
        assert!(matches!(
            long_res,
            Err(WorkspaceError::UnsupportedExecutionPath(_))
        ));
    }
}
