//! Trusted host boundary crate for UpgradeProof (`UP-024`, `UP-025`).
//!
//! `upgradeproof-host` owns host-side filesystem staging and secure `.wsb` configuration
//! generation for future Windows Sandbox runs. It strictly separates trusted host directory
//! provisioning, lexical + disk-confined path resolution, deterministic `.wsb` emission, and
//! quiescent cleanup from guest execution (`UP-026`–`UP-029`).
//!
//! Security guarantees and explicit boundaries:
//! - Never launches Windows Sandbox, invokes `WindowsSandbox.exe` / `wsb.exe`, or runs target
//!   installers, scripts, commands, or application code.
//! - Never performs network access or spawns host subprocesses.
//! - Never reads, parses, executes, or renders guest output.
//! - Never follows symlinks, NTFS junctions, or Windows reparse points during root validation,
//!   path resolution, `.wsb` emission, or recursive cleanup.
//! - Never deletes staging directories automatically on `Drop`.
//! - Path-level checks reduce symlink/traversal risk on a host-controlled root, but are not
//!   race-proof against concurrent guest modifications; `.wsb` generation requires `NeverStarted`
//!   with an empty `output/` directory, and cleanup / future artifact collection (`UP-028`) must
//!   occur only after the host controller (`UP-027`) confirms guest termination.

#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod error;
mod fs_atomic;
pub mod guest;
pub mod path;
pub mod staging;
pub mod wsb;

pub use error::{StagingError, StagingErrorKind};
pub use guest::{
    compute_sha256_bytes, compute_sha256_streaming, GuestBootstrapAsset, GuestBootstrapError,
    GuestBootstrapErrorKind, GuestInputManifest, StagedContractSnapshot, StagedFileKind,
    StagedPayloadFile, GUEST_BOOTSTRAP_SCRIPT_FILE_NAME, GUEST_BOOTSTRAP_SCRIPT_REL_PATH,
    GUEST_CONTRACT_SNAPSHOT_FILE_NAME, GUEST_INPUT_MANIFEST_VERSION, GUEST_MANIFEST_FILE_NAME,
    GUEST_MAX_AGGREGATE_PAYLOAD_BYTES, GUEST_MAX_INDIVIDUAL_FILE_BYTES, GUEST_MAX_MANIFEST_BYTES,
    GUEST_MAX_PAYLOAD_FILES, GUEST_MAX_RELATIVE_PATH_LEN, GUEST_MAX_RESULT_BYTES,
    GUEST_RESULT_FILE_NAME, GUEST_RESULT_VERSION,
};
pub use path::{
    is_reparse_or_symlink, resolve_confined_path, validate_relative_path, validate_run_id,
    SafeRelativePath, ValidatedRunId, DEFAULT_MAX_RELATIVE_PATH_LEN, DEFAULT_MAX_RUN_ID_LEN,
    MIN_RUN_ID_LEN,
};
pub use staging::{
    CleanupReport, GuestQuiescenceState, PreparedStaging, ReparseCleanupPolicy, StagingConfig,
    StagingManager,
};
pub use wsb::{
    GeneratedWsb, WsbError, WsbErrorKind, WsbGenerator, GUEST_INPUT_FOLDER, GUEST_LOGON_COMMAND,
    GUEST_OUTPUT_FOLDER, WSB_FILE_NAME,
};
