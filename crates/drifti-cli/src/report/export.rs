// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Safe, overwrite-refusing local export for offline HTML reports.

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::integrations::hooks::{reject_symlink_within, IntegrationError};

use super::html::render_offline_html;
use super::SanitizedRunReport;

/// Errors returned when exporting an offline report to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportExportError {
    AlreadyExists(PathBuf),
    SymlinkNotAllowed(String),
    NotAFile(PathBuf),
    Io(String),
}

impl Display for ReportExportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists(path) => write!(
                f,
                "refusing to overwrite existing report file: {}",
                path.display()
            ),
            Self::SymlinkNotAllowed(path) => {
                write!(f, "refusing to write report through symlink: {path}")
            }
            Self::NotAFile(path) => {
                write!(
                    f,
                    "report destination is not a writable file path: {}",
                    path.display()
                )
            }
            Self::Io(message) => write!(f, "report export I/O error: {message}"),
        }
    }
}

impl Error for ReportExportError {}

/// Resolves `dest` against `cwd` when relative.
#[must_use]
pub fn resolve_report_path(cwd: &Path, dest: &Path) -> PathBuf {
    if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        cwd.join(dest)
    }
}

/// Validates that `dest` is safe to create BEFORE spawning a child command.
///
/// Rejects existing files (refusing accidental overwrite), directories,
/// symlinks on target or workspace ancestors, and missing parent directories.
pub fn preflight_report_destination(cwd: &Path, dest: &Path) -> Result<PathBuf, ReportExportError> {
    let resolved = resolve_report_path(cwd, dest);
    validate_symlink_free(cwd, &resolved)?;

    if let Ok(meta) = fs::symlink_metadata(&resolved) {
        if meta.is_dir() {
            return Err(ReportExportError::NotAFile(resolved));
        }
        return Err(ReportExportError::AlreadyExists(resolved));
    }

    let Some(parent) = resolved.parent() else {
        return Err(ReportExportError::NotAFile(resolved));
    };
    if !parent.as_os_str().is_empty() && !parent.is_dir() {
        return Err(ReportExportError::Io(format!(
            "parent directory does not exist: {}",
            parent.display()
        )));
    }
    Ok(resolved)
}

/// Atomically creates and writes the offline HTML report to `dest`.
///
/// Uses `OpenOptions::create_new(true)` (`O_CREAT | O_EXCL`) so accidental
/// overwrite is refused atomically even if another process created the file
/// after preflight.
pub fn export_html_report(
    cwd: &Path,
    dest: &Path,
    report: &SanitizedRunReport,
) -> Result<PathBuf, ReportExportError> {
    let resolved = resolve_report_path(cwd, dest);
    validate_symlink_free(cwd, &resolved)?;

    if let Ok(meta) = fs::symlink_metadata(&resolved) {
        if meta.is_dir() {
            return Err(ReportExportError::NotAFile(resolved));
        }
        return Err(ReportExportError::AlreadyExists(resolved));
    }

    let html = render_offline_html(report);
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&resolved)
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            return Err(ReportExportError::AlreadyExists(resolved));
        }
        Err(error) => return Err(ReportExportError::Io(error.to_string())),
    };

    if let Err(error) = file.write_all(html.as_bytes()).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&resolved);
        return Err(ReportExportError::Io(error.to_string()));
    }

    Ok(resolved)
}

fn validate_symlink_free(cwd: &Path, resolved: &Path) -> Result<(), ReportExportError> {
    reject_symlink_within(Some(cwd), resolved).map_err(|error| match error {
        IntegrationError::SymlinkNotAllowed(path) => ReportExportError::SymlinkNotAllowed(path),
        other => ReportExportError::Io(other.to_string()),
    })
}
