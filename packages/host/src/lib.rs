//! Trusted host boundary crate for UpgradeProof (`UP-024`).
//!
//! `upgradeproof-host` owns host-side filesystem staging for future Windows Sandbox runs.
//! It strictly separates trusted host directory provisioning, lexical + disk-confined path
//! resolution, and quiescent cleanup from guest execution (`UP-025`–`UP-029`).
//!
//! Security guarantees and explicit boundaries:
//! - Never executes target installers, scripts, commands, or application code.
//! - Never reads, parses, executes, or renders guest output.
//! - Never follows symlinks, NTFS junctions, or Windows reparse points during root validation,
//!   path resolution, or recursive cleanup.
//! - Never deletes staging directories automatically on `Drop`.
//! - Path-level checks reduce symlink/traversal risk on a host-controlled root, but are not
//!   race-proof against concurrent guest modifications; cleanup and future artifact collection
//!   (`UP-028`) must occur only after the host controller (`UP-027`) confirms guest termination.

#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod error;
pub mod path;
pub mod staging;

pub use error::{StagingError, StagingErrorKind};
pub use path::{
    is_reparse_or_symlink, resolve_confined_path, validate_relative_path, validate_run_id,
    SafeRelativePath, ValidatedRunId, DEFAULT_MAX_RELATIVE_PATH_LEN, DEFAULT_MAX_RUN_ID_LEN,
    MIN_RUN_ID_LEN,
};
pub use staging::{
    CleanupReport, GuestQuiescenceState, PreparedStaging, ReparseCleanupPolicy, StagingConfig,
    StagingManager,
};
