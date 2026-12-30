// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Default exclusion rules for `.git`, `.drifti`, and common secret files.
//!
//! Excluded paths are never opened, read, or hashed.

/// Classification for a path excluded by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExclusionKind {
    /// Repository or tool metadata directory (`.git`, `.drifti`).
    ControlDir,
    /// Common secret or credential file/directory.
    Secret,
}

const CONTROL_DIRS: &[&str] = &[".git", ".drifti"];

const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg"];

const SECRET_EXACT_NAMES: &[&str] = &[
    ".env",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".htpasswd",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.json",
    "secrets.toml",
];

const SECRET_EXTENSIONS: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore"];

/// Returns `Some(ExclusionKind)` when a single path component should be
/// excluded by default without opening or reading it.
#[must_use]
pub fn classify_default_exclusion(file_name: &str, is_dir: bool) -> Option<ExclusionKind> {
    let lower = file_name.to_ascii_lowercase();
    if CONTROL_DIRS.contains(&lower.as_str()) {
        return Some(ExclusionKind::ControlDir);
    }
    if is_dir && SECRET_DIRS.contains(&lower.as_str()) {
        return Some(ExclusionKind::Secret);
    }
    if SECRET_EXACT_NAMES.contains(&lower.as_str()) || lower.starts_with(".env.") {
        return Some(ExclusionKind::Secret);
    }
    if SECRET_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return Some(ExclusionKind::Secret);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{classify_default_exclusion, ExclusionKind};

    #[test]
    fn excludes_git_drifti_and_common_secrets_case_insensitively() {
        assert_eq!(
            classify_default_exclusion(".git", true),
            Some(ExclusionKind::ControlDir)
        );
        assert_eq!(
            classify_default_exclusion(".drifti", true),
            Some(ExclusionKind::ControlDir)
        );
        assert_eq!(
            classify_default_exclusion(".env", false),
            Some(ExclusionKind::Secret)
        );
        assert_eq!(
            classify_default_exclusion(".ENV.production", false),
            Some(ExclusionKind::Secret)
        );
        assert_eq!(
            classify_default_exclusion("server.KEY", false),
            Some(ExclusionKind::Secret)
        );
        assert_eq!(
            classify_default_exclusion("cert.pem", false),
            Some(ExclusionKind::Secret)
        );
        assert_eq!(
            classify_default_exclusion("id_rsa", false),
            Some(ExclusionKind::Secret)
        );
        assert_eq!(
            classify_default_exclusion(".ssh", true),
            Some(ExclusionKind::Secret)
        );
        assert_eq!(classify_default_exclusion("src", true), None);
        assert_eq!(classify_default_exclusion("main.rs", false), None);
    }
}
