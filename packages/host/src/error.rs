//! Error types for the UpgradeProof host staging boundary.

use std::fmt;
use std::io;

/// Categorized failure reasons for staging setup, path confinement, and cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingErrorKind {
    /// Invalid `StagingConfig` limits or options.
    InvalidConfig,
    /// Invalid, relative, remote/UNC/device, missing, or non-directory root path.
    InvalidRoot,
    /// Invalid external run identifier.
    InvalidRunId,
    /// Unsafe or malformed relative path inside an input/output staging root.
    InvalidRelativePath,
    /// Symlink, NTFS junction, Windows reparse point, or canonical containment escape.
    PathEscape,
    /// Required staged target path or run directory does not exist.
    TargetNotFound,
    /// A run directory with the same ID already exists (never overwritten or reused).
    RunAlreadyExists,
    /// Previously validated staging or app-data root changed identity or disappeared.
    RootChanged,
    /// Cleanup was rejected because guest execution may still be active or unknown.
    RunNotQuiescent,
    /// Cleanup target failed ownership, boundary, or fail-closed reparse checks.
    CleanupRefused,
    /// Partial preparation failed and rolling back newly created directories also failed.
    PartialRollbackFailed,
    /// Underlying filesystem I/O failure.
    IoError,
}

/// Structured, sanitized error returned by [`crate::StagingManager`] and path helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingError {
    kind: StagingErrorKind,
    message: String,
    io_kind: Option<io::ErrorKind>,
}

impl StagingError {
    /// Creates a structured staging error without underlying `io::ErrorKind`.
    #[must_use]
    pub fn new(kind: StagingErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            io_kind: None,
        }
    }

    /// Creates a structured staging error preserving the sanitized `std::io::ErrorKind`.
    #[must_use]
    pub fn with_io(kind: StagingErrorKind, message: impl Into<String>, err: &io::Error) -> Self {
        Self {
            kind,
            message: format!("{}: {}", message.into(), err.kind()),
            io_kind: Some(err.kind()),
        }
    }

    /// Returns the error category.
    #[must_use]
    pub const fn kind(&self) -> StagingErrorKind {
        self.kind
    }

    /// Returns the human-readable failure reason.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the underlying `std::io::ErrorKind` when the failure originated from I/O.
    #[must_use]
    pub const fn io_kind(&self) -> Option<io::ErrorKind> {
        self.io_kind
    }
}

impl fmt::Display for StagingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for StagingError {}
