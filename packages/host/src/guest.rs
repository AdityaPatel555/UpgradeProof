//! Secure Windows Sandbox guest bootstrap asset staging and input manifest builder (`UP-026`).
//!
//! Provides:
//! - [`GuestBootstrapAsset::stage`]: atomically installs the crate-bundled PowerShell 5.1 guest
//!   bootstrap script into `<run-root>/input/scripts/Start-UpgradeProofGuest.ps1` without
//!   overwriting, without following reparse points, and without executing the script.
//! - [`GuestInputManifest`]: narrowly scoped, deterministic v1 input manifest representation and
//!   confined writer for `<run-root>/input/manifest.json`.
//! - Pure-Rust streaming FIPS 180-4 SHA-256 hashing ([`compute_sha256_streaming`],
//!   [`compute_sha256_bytes`]) preserving `upgradeproof-host`'s zero-runtime-dependency policy.
//!
//! Host-to-guest trust handoff:
//! - Future `UP-027` (Sandbox lifecycle adapter) must verify the staged bootstrap script on disk
//!   against [`GuestBootstrapAsset::bundled_script_sha256`] prior to launching Windows Sandbox,
//!   because guest-side self-hashing cannot authenticate code that is already running.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::error::{StagingError, StagingErrorKind};
use crate::fs_atomic::{
    create_unique_temp_file, ensure_destination_absent, publish_new_file_no_overwrite,
    rollback_temp_file, AtomicPublishError,
};
use crate::path::{
    check_single_dir_no_reparse, is_reparse_or_symlink, paths_equal, validate_relative_path,
    validate_run_id, DEFAULT_MAX_RUN_ID_LEN,
};
use crate::staging::{
    InitialStagingError, PreparedStaging, StagingManager, VerifiedInitialStaging,
};

/// Canonical filename of the guest bootstrap script inside `input/scripts/`.
pub const GUEST_BOOTSTRAP_SCRIPT_FILE_NAME: &str = "Start-UpgradeProofGuest.ps1";

/// Canonical input-relative path of the guest bootstrap entry script.
pub const GUEST_BOOTSTRAP_SCRIPT_REL_PATH: &str = "scripts/Start-UpgradeProofGuest.ps1";

/// Canonical filename of the staged guest input manifest inside `input/`.
pub const GUEST_MANIFEST_FILE_NAME: &str = "manifest.json";

/// Canonical filename of the mandatory staged contract snapshot inside `input/`.
pub const GUEST_CONTRACT_SNAPSHOT_FILE_NAME: &str = "contract.snapshot.json";

/// Canonical filename written by the guest bootstrap inside `output/`.
pub const GUEST_RESULT_FILE_NAME: &str = "guest-result.json";

/// Supported version of the guest input manifest format.
pub const GUEST_INPUT_MANIFEST_VERSION: u32 = 1;

/// Supported version of the guest bootstrap result format.
pub const GUEST_RESULT_VERSION: u32 = 1;

/// Fixed maximum raw byte size permitted for `input/manifest.json` (`1 MiB`).
pub const GUEST_MAX_MANIFEST_BYTES: usize = 1_048_576;

/// Fixed maximum number of payload file entries permitted in `files` (`512`).
pub const GUEST_MAX_PAYLOAD_FILES: usize = 512;

/// Fixed maximum byte size permitted for an individual staged file (`4 GiB`).
pub const GUEST_MAX_INDIVIDUAL_FILE_BYTES: u64 = 4_294_967_296;

/// Fixed maximum aggregate byte size across `contract.snapshot.json` and `files` (`8 GiB`).
pub const GUEST_MAX_AGGREGATE_PAYLOAD_BYTES: u64 = 8_589_934_592;

/// Fixed maximum raw byte size permitted for `output/guest-result.json` (`64 KiB`).
pub const GUEST_MAX_RESULT_BYTES: usize = 65_536;

/// Fixed maximum character length permitted for a staged relative path (`260`).
pub const GUEST_MAX_RELATIVE_PATH_LEN: usize = 260;

const BUNDLED_GUEST_BOOTSTRAP_SCRIPT: &[u8] =
    include_bytes!("../guest/Start-UpgradeProofGuest.ps1");
const STREAM_CHUNK_BYTES: usize = 65_536;

/// Categorized failure reasons for guest bootstrap asset staging and input manifest operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestBootstrapErrorKind {
    /// Invalid external run identifier.
    InvalidRunId,
    /// `StagingManager`'s canonical root identity changed unexpectedly.
    RootChanged,
    /// `PreparedStaging` paths do not match the supplied `StagingManager`.
    OwnershipMismatch,
    /// Guest quiescence state is not `NeverStarted`.
    InvalidLifecycleState,
    /// Required staging layout directories are missing or not ordinary directories.
    InvalidLayout,
    /// Symlink, NTFS junction, Windows reparse point, or canonical containment escape.
    PathEscape,
    /// Staging `output/` directory is unexpectedly non-empty before launch.
    NonEmptyOutput,
    /// Target script or manifest file already exists and must never be overwritten.
    AlreadyExists,
    /// Manifest metadata, version, digest format, or reserved path rules failed validation.
    InvalidManifest,
    /// Staged relative path failed lexical or Windows safety validation.
    InvalidPath,
    /// Duplicate or case-colliding relative path entry in the manifest.
    DuplicatePath,
    /// Required staged contract snapshot or payload file is missing or not a regular file.
    TargetNotFound,
    /// Staged file length on disk does not match the manifest's `size_bytes`.
    SizeMismatch,
    /// Staged file SHA-256 digest on disk does not match the manifest's `sha256`.
    HashMismatch,
    /// Manifest, file count, individual file size, or aggregate byte limit exceeded.
    ResourceLimitExceeded,
    /// Filesystem I/O failure.
    IoError,
}

/// Structured, sanitized error returned by [`GuestBootstrapAsset`] and [`GuestInputManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestBootstrapError {
    kind: GuestBootstrapErrorKind,
    message: String,
    io_kind: Option<io::ErrorKind>,
}

impl GuestBootstrapError {
    /// Creates a structured guest bootstrap error without an `io::ErrorKind`.
    #[must_use]
    pub fn new(kind: GuestBootstrapErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            io_kind: None,
        }
    }

    /// Creates a structured guest bootstrap error preserving only the sanitized `io::ErrorKind`.
    #[must_use]
    pub fn with_io(
        kind: GuestBootstrapErrorKind,
        message: impl Into<String>,
        err: &io::Error,
    ) -> Self {
        Self {
            kind,
            message: format!("{}: {}", message.into(), err.kind()),
            io_kind: Some(err.kind()),
        }
    }

    /// Returns the categorized error kind.
    #[must_use]
    pub const fn kind(&self) -> GuestBootstrapErrorKind {
        self.kind
    }

    /// Returns the sanitized failure message.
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

impl fmt::Display for GuestBootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for GuestBootstrapError {}

impl From<InitialStagingError> for GuestBootstrapError {
    fn from(err: InitialStagingError) -> Self {
        match err {
            InitialStagingError::InvalidRunId(msg) => {
                Self::new(GuestBootstrapErrorKind::InvalidRunId, msg)
            }
            InitialStagingError::RootChanged(msg) => {
                Self::new(GuestBootstrapErrorKind::RootChanged, msg)
            }
            InitialStagingError::OwnershipMismatch(msg) => {
                Self::new(GuestBootstrapErrorKind::OwnershipMismatch, msg)
            }
            InitialStagingError::InvalidLifecycleState(msg) => {
                Self::new(GuestBootstrapErrorKind::InvalidLifecycleState, msg)
            }
            InitialStagingError::InvalidLayout(msg) => {
                Self::new(GuestBootstrapErrorKind::InvalidLayout, msg)
            }
            InitialStagingError::PathEscape(msg) => {
                Self::new(GuestBootstrapErrorKind::PathEscape, msg)
            }
            InitialStagingError::NonEmptyOutput(msg) => {
                Self::new(GuestBootstrapErrorKind::NonEmptyOutput, msg)
            }
            InitialStagingError::IoError(msg, Some(kind)) => {
                let io_err = io::Error::from(kind);
                Self::with_io(GuestBootstrapErrorKind::IoError, msg, &io_err)
            }
            InitialStagingError::IoError(msg, None) => {
                Self::new(GuestBootstrapErrorKind::IoError, msg)
            }
        }
    }
}

impl From<StagingError> for GuestBootstrapError {
    fn from(err: StagingError) -> Self {
        let kind = match err.kind() {
            StagingErrorKind::InvalidRunId => GuestBootstrapErrorKind::InvalidRunId,
            StagingErrorKind::InvalidRelativePath => GuestBootstrapErrorKind::InvalidPath,
            StagingErrorKind::PathEscape => GuestBootstrapErrorKind::PathEscape,
            StagingErrorKind::TargetNotFound => GuestBootstrapErrorKind::TargetNotFound,
            StagingErrorKind::RootChanged => GuestBootstrapErrorKind::RootChanged,
            StagingErrorKind::RunNotQuiescent => GuestBootstrapErrorKind::InvalidLifecycleState,
            StagingErrorKind::InvalidRoot => GuestBootstrapErrorKind::InvalidLayout,
            _ => GuestBootstrapErrorKind::IoError,
        };
        if let Some(io_kind) = err.io_kind() {
            let io_err = io::Error::from(io_kind);
            Self::with_io(kind, err.message(), &io_err)
        } else {
            Self::new(kind, err.message())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum StageAssetStep {
    AfterTempCreate,
    BeforeRevalidate,
    BeforePublish,
}

/// Narrowly scoped stager for the crate-bundled UP-026 guest bootstrap script.
#[derive(Debug, Clone, Copy, Default)]
pub struct GuestBootstrapAsset;

impl GuestBootstrapAsset {
    /// Returns the immutable UTF-8 bytes of the bundled `Start-UpgradeProofGuest.ps1` script.
    #[must_use]
    pub const fn bundled_script_bytes() -> &'static [u8] {
        BUNDLED_GUEST_BOOTSTRAP_SCRIPT
    }

    /// Computes the canonical lowercase 64-hex SHA-256 digest of the bundled bootstrap script.
    ///
    /// Future `UP-027` should verify `<run-root>/input/scripts/Start-UpgradeProofGuest.ps1`
    /// against this digest prior to starting Windows Sandbox.
    #[must_use]
    pub fn bundled_script_sha256() -> String {
        compute_sha256_bytes(BUNDLED_GUEST_BOOTSTRAP_SCRIPT)
    }

    /// Installs the bundled `Start-UpgradeProofGuest.ps1` script into
    /// `<run-root>/input/scripts/Start-UpgradeProofGuest.ps1`.
    ///
    /// Security invariants:
    /// - Uses only the script bundled with `upgradeproof-host`, never a caller-supplied script.
    /// - Requires `GuestQuiescenceState::NeverStarted`, valid staging ownership, ordinary
    ///   non-reparse staging boundaries, and an empty `output/` directory.
    /// - Resolves destination strictly inside `<run-root>/input/scripts/` via safe input path APIs.
    /// - Publishes with create-new/no-overwrite semantics (never overwrites existing scripts).
    /// - Never executes the staged script.
    pub fn stage(
        manager: &StagingManager,
        staged: &PreparedStaging,
    ) -> Result<PathBuf, GuestBootstrapError> {
        Self::stage_with_hook(manager, staged, |_, _| Ok(()))
    }

    pub(crate) fn stage_with_hook<F>(
        manager: &StagingManager,
        staged: &PreparedStaging,
        mut hook: F,
    ) -> Result<PathBuf, GuestBootstrapError>
    where
        F: FnMut(StageAssetStep, &Path) -> Result<(), GuestBootstrapError>,
    {
        if BUNDLED_GUEST_BOOTSTRAP_SCRIPT.is_empty() {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::InvalidLayout,
                "bundled guest bootstrap script is empty",
            ));
        }

        let (verified, dest_path) = validate_script_destination(manager, staged)?;
        let scripts_dir = verified.input_root.join("scripts");
        ensure_dest_absent(&dest_path, "Start-UpgradeProofGuest.ps1")?;

        check_scripts_dir_safe(&scripts_dir)?;
        let (temp_path, mut temp_file) =
            create_unique_temp_file(&scripts_dir, ".Start-UpgradeProofGuest.ps1.tmp").map_err(
                |err| {
                    map_atomic_err(
                        err,
                        "Start-UpgradeProofGuest.ps1",
                        "failed to create temporary guest bootstrap script file",
                    )
                },
            )?;

        let result = (|| -> Result<(), GuestBootstrapError> {
            hook(StageAssetStep::AfterTempCreate, &temp_path)?;

            temp_file
                .write_all(BUNDLED_GUEST_BOOTSTRAP_SCRIPT)
                .map_err(|err| {
                    GuestBootstrapError::with_io(
                        GuestBootstrapErrorKind::IoError,
                        "failed to write bundled guest bootstrap script",
                        &err,
                    )
                })?;
            temp_file.sync_all().map_err(|err| {
                GuestBootstrapError::with_io(
                    GuestBootstrapErrorKind::IoError,
                    "failed to sync temporary guest bootstrap script",
                    &err,
                )
            })?;
            drop(temp_file);

            hook(StageAssetStep::BeforeRevalidate, &temp_path)?;

            let (reverified, re_dest) = validate_script_destination(manager, staged)?;
            if reverified.input_root != verified.input_root || re_dest != dest_path {
                return Err(GuestBootstrapError::new(
                    GuestBootstrapErrorKind::OwnershipMismatch,
                    "verified staging layout changed before bootstrap script publish",
                ));
            }
            ensure_dest_absent(&re_dest, "Start-UpgradeProofGuest.ps1")?;

            hook(StageAssetStep::BeforePublish, &temp_path)?;

            publish_new_file_no_overwrite(&temp_path, &re_dest).map_err(|err| {
                map_atomic_err(
                    err,
                    "Start-UpgradeProofGuest.ps1",
                    "failed to publish guest bootstrap script atomically without overwrite",
                )
            })?;
            Ok(())
        })();

        match result {
            Ok(()) => Ok(dest_path),
            Err(primary_err) => {
                if let Err(rb_err) = rollback_temp_file(&temp_path) {
                    let msg = match rb_err {
                        AtomicPublishError::PathEscape(s) => s.to_owned(),
                        AtomicPublishError::AlreadyExists => "unexpected collision".to_owned(),
                        AtomicPublishError::Io(io_err) => format!("{}", io_err.kind()),
                    };
                    return Err(GuestBootstrapError::new(
                        GuestBootstrapErrorKind::IoError,
                        format!(
                            "bootstrap script staging failed ({}); temporary rollback also failed ({msg})",
                            primary_err.message()
                        ),
                    ));
                }
                Err(primary_err)
            }
        }
    }
}

/// Role classification for staged payload files listed in [`GuestInputManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StagedFileKind {
    /// Installer binary staged for target installation or upgrade.
    Installer,
    /// Auxiliary helper script staged inside `input/scripts/`.
    Script,
    /// Seed fixture or baseline data file.
    Fixture,
    /// Staged CLI or verification helper binary.
    Tool,
    /// Other read-only input asset.
    Other,
}

impl StagedFileKind {
    /// Returns the canonical lowercase JSON string representation of this file role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Installer => "installer",
            Self::Script => "script",
            Self::Fixture => "fixture",
            Self::Tool => "tool",
            Self::Other => "other",
        }
    }
}

/// Mandatory `contract.snapshot.json` descriptor inside [`GuestInputManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedContractSnapshot {
    path: String,
    size_bytes: u64,
    sha256: String,
}

impl StagedContractSnapshot {
    /// Constructs a validated `contract_snapshot` entry for `contract.snapshot.json`.
    pub fn new(size_bytes: u64, sha256: impl Into<String>) -> Result<Self, GuestBootstrapError> {
        if size_bytes == 0 {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::InvalidManifest,
                "contract.snapshot.json size_bytes must be at least 1 byte",
            ));
        }
        if size_bytes > GUEST_MAX_INDIVIDUAL_FILE_BYTES {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::ResourceLimitExceeded,
                "contract.snapshot.json size_bytes exceeds the 4 GiB individual file limit",
            ));
        }
        let normalized_sha = normalize_hex_sha256(&sha256.into(), "contract_snapshot.sha256")?;
        Ok(Self {
            path: GUEST_CONTRACT_SNAPSHOT_FILE_NAME.to_owned(),
            size_bytes,
            sha256: normalized_sha,
        })
    }

    /// Returns `"contract.snapshot.json"`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the declared byte length of `contract.snapshot.json`.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Returns the canonical lowercase 64-character hex SHA-256 digest.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Validated staged payload entry inside [`GuestInputManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedPayloadFile {
    path: String,
    kind: StagedFileKind,
    size_bytes: u64,
    sha256: String,
}

impl StagedPayloadFile {
    /// Validates and constructs a staged payload file manifest entry.
    pub fn new(
        path: impl Into<String>,
        kind: StagedFileKind,
        size_bytes: u64,
        sha256: impl Into<String>,
    ) -> Result<Self, GuestBootstrapError> {
        let raw_path = path.into();
        let safe = validate_relative_path(&raw_path, GUEST_MAX_RELATIVE_PATH_LEN)?;
        let normalized = safe.as_posix().to_owned();

        if normalized.eq_ignore_ascii_case(GUEST_MANIFEST_FILE_NAME)
            || normalized.eq_ignore_ascii_case(GUEST_BOOTSTRAP_SCRIPT_REL_PATH)
        {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::InvalidManifest,
                "manifest files list must not contain manifest.json or the bootstrap control script",
            ));
        }
        if normalized.eq_ignore_ascii_case(GUEST_CONTRACT_SNAPSHOT_FILE_NAME) {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::DuplicatePath,
                "contract.snapshot.json is declared separately and must not be duplicated in files",
            ));
        }
        if size_bytes > GUEST_MAX_INDIVIDUAL_FILE_BYTES {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::ResourceLimitExceeded,
                "staged payload file size_bytes exceeds the 4 GiB individual file limit",
            ));
        }
        let normalized_sha = normalize_hex_sha256(&sha256.into(), "files[].sha256")?;

        Ok(Self {
            path: normalized,
            kind,
            size_bytes,
            sha256: normalized_sha,
        })
    }

    /// Returns the normalized POSIX-style relative path under `input/`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the declared payload file role.
    #[must_use]
    pub const fn kind(&self) -> StagedFileKind {
        self.kind
    }

    /// Returns the declared byte length.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Returns the canonical lowercase 64-character hex SHA-256 digest.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Narrowly scoped, deterministic v1 guest input manifest (`C:\UpgradeProof\Input\manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestInputManifest {
    manifest_version: u32,
    run_id: String,
    contract_snapshot: StagedContractSnapshot,
    files: Vec<StagedPayloadFile>,
}

impl GuestInputManifest {
    /// Validates all manifest fields, uniqueness, and resource limits, and sorts `files`
    /// deterministically by case-folded normalized relative path.
    pub fn new(
        run_id: impl Into<String>,
        contract_snapshot: StagedContractSnapshot,
        mut files: Vec<StagedPayloadFile>,
    ) -> Result<Self, GuestBootstrapError> {
        let validated_run_id = validate_run_id(&run_id.into(), DEFAULT_MAX_RUN_ID_LEN)?;

        if files.len() > GUEST_MAX_PAYLOAD_FILES {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::ResourceLimitExceeded,
                format!(
                    "manifest payload file count ({}) exceeds maximum ({GUEST_MAX_PAYLOAD_FILES})",
                    files.len()
                ),
            ));
        }

        let mut seen = HashSet::with_capacity(files.len() + 1);
        seen.insert(GUEST_CONTRACT_SNAPSHOT_FILE_NAME.to_lowercase());

        let mut total_bytes = contract_snapshot.size_bytes;
        for entry in &files {
            let folded = entry.path.to_lowercase();
            if !seen.insert(folded) {
                return Err(GuestBootstrapError::new(
                    GuestBootstrapErrorKind::DuplicatePath,
                    "manifest contains duplicate or case-colliding payload relative paths",
                ));
            }
            total_bytes = total_bytes.checked_add(entry.size_bytes).ok_or_else(|| {
                GuestBootstrapError::new(
                    GuestBootstrapErrorKind::ResourceLimitExceeded,
                    "aggregate payload byte count overflowed u64",
                )
            })?;
            if total_bytes > GUEST_MAX_AGGREGATE_PAYLOAD_BYTES {
                return Err(GuestBootstrapError::new(
                    GuestBootstrapErrorKind::ResourceLimitExceeded,
                    "aggregate staged payload size exceeds the 8 GiB limit",
                ));
            }
        }

        files.sort_by(|a, b| {
            a.path
                .to_lowercase()
                .cmp(&b.path.to_lowercase())
                .then_with(|| a.path.cmp(&b.path))
        });

        Ok(Self {
            manifest_version: GUEST_INPUT_MANIFEST_VERSION,
            run_id: validated_run_id.as_str().to_owned(),
            contract_snapshot,
            files,
        })
    }

    /// Returns `1` (`GUEST_INPUT_MANIFEST_VERSION`).
    #[must_use]
    pub const fn manifest_version(&self) -> u32 {
        self.manifest_version
    }

    /// Returns the validated external run identifier.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Returns the mandatory `contract.snapshot.json` entry.
    #[must_use]
    pub const fn contract_snapshot(&self) -> &StagedContractSnapshot {
        &self.contract_snapshot
    }

    /// Returns the deterministically sorted staged payload entries.
    #[must_use]
    pub fn files(&self) -> &[StagedPayloadFile] {
        &self.files
    }

    /// Serializes this manifest into deterministic UTF-8 JSON without BOM, enforcing the
    /// fixed `1 MiB` manifest size ceiling.
    pub fn to_canonical_json(&self) -> Result<String, GuestBootstrapError> {
        let mut out = String::with_capacity(512 + self.files.len() * 160);
        out.push_str("{\n");
        let _ = writeln!(out, "  \"manifest_version\": {},", self.manifest_version);
        out.push_str("  \"run_id\": ");
        push_json_escaped_string(&mut out, &self.run_id);
        out.push_str(",\n");

        out.push_str("  \"contract_snapshot\": {\n");
        out.push_str("    \"path\": ");
        push_json_escaped_string(&mut out, &self.contract_snapshot.path);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "    \"size_bytes\": {},",
            self.contract_snapshot.size_bytes
        );
        out.push_str("    \"sha256\": ");
        push_json_escaped_string(&mut out, &self.contract_snapshot.sha256);
        out.push_str("\n  },\n");

        if self.files.is_empty() {
            out.push_str("  \"files\": []\n");
        } else {
            out.push_str("  \"files\": [\n");
            for (idx, file) in self.files.iter().enumerate() {
                out.push_str("    {\n");
                out.push_str("      \"path\": ");
                push_json_escaped_string(&mut out, &file.path);
                out.push_str(",\n");
                out.push_str("      \"kind\": ");
                push_json_escaped_string(&mut out, file.kind.as_str());
                out.push_str(",\n");
                let _ = writeln!(out, "      \"size_bytes\": {},", file.size_bytes);
                out.push_str("      \"sha256\": ");
                push_json_escaped_string(&mut out, &file.sha256);
                if idx + 1 < self.files.len() {
                    out.push_str("\n    },\n");
                } else {
                    out.push_str("\n    }\n");
                }
            }
            out.push_str("  ]\n");
        }
        out.push_str("}\n");

        if out.len() > GUEST_MAX_MANIFEST_BYTES {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::ResourceLimitExceeded,
                "serialized input manifest exceeds the 1 MiB limit",
            ));
        }
        Ok(out)
    }

    /// Verifies that `staged` matches this manifest's `run_id`, confirms `contract.snapshot.json`
    /// and every listed payload file exist inside `<run-root>/input/` as ordinary non-reparse
    /// files matching their exact byte sizes and SHA-256 digests, and atomically publishes
    /// `<run-root>/input/manifest.json` without overwriting an existing manifest.
    pub fn write_to_staging(
        &self,
        manager: &StagingManager,
        staged: &PreparedStaging,
    ) -> Result<PathBuf, GuestBootstrapError> {
        let verified = verify_public_staging_handle(manager, staged)?;
        if verified.run_id != self.run_id {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::OwnershipMismatch,
                "manifest run_id does not match PreparedStaging run_id",
            ));
        }

        verify_staged_file_on_disk(
            manager,
            &verified.run_id,
            self.contract_snapshot.path(),
            self.contract_snapshot.size_bytes(),
            self.contract_snapshot.sha256(),
        )?;

        for entry in &self.files {
            verify_staged_file_on_disk(
                manager,
                &verified.run_id,
                entry.path(),
                entry.size_bytes(),
                entry.sha256(),
            )?;
        }

        let json = self.to_canonical_json()?;
        let dest_path =
            manager.resolve_input_path(&verified.run_id, GUEST_MANIFEST_FILE_NAME, false)?;
        if dest_path.parent() != Some(verified.input_root.as_path()) {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::PathEscape,
                "manifest destination escaped input root",
            ));
        }
        ensure_dest_absent(&dest_path, GUEST_MANIFEST_FILE_NAME)?;

        let (temp_path, mut temp_file) =
            create_unique_temp_file(&verified.input_root, ".manifest.json.tmp").map_err(|err| {
                map_atomic_err(
                    err,
                    GUEST_MANIFEST_FILE_NAME,
                    "failed to create temporary guest input manifest file",
                )
            })?;

        let result = (|| -> Result<(), GuestBootstrapError> {
            temp_file.write_all(json.as_bytes()).map_err(|err| {
                GuestBootstrapError::with_io(
                    GuestBootstrapErrorKind::IoError,
                    "failed to write guest input manifest bytes",
                    &err,
                )
            })?;
            temp_file.sync_all().map_err(|err| {
                GuestBootstrapError::with_io(
                    GuestBootstrapErrorKind::IoError,
                    "failed to sync temporary guest input manifest",
                    &err,
                )
            })?;
            drop(temp_file);

            let reverified = verify_public_staging_handle(manager, staged)?;
            if reverified.input_root != verified.input_root {
                return Err(GuestBootstrapError::new(
                    GuestBootstrapErrorKind::OwnershipMismatch,
                    "verified staging layout changed before manifest publish",
                ));
            }
            ensure_dest_absent(&dest_path, GUEST_MANIFEST_FILE_NAME)?;

            publish_new_file_no_overwrite(&temp_path, &dest_path).map_err(|err| {
                map_atomic_err(
                    err,
                    GUEST_MANIFEST_FILE_NAME,
                    "failed to publish manifest.json atomically without overwrite",
                )
            })?;
            Ok(())
        })();

        match result {
            Ok(()) => Ok(dest_path),
            Err(primary_err) => {
                let _ = rollback_temp_file(&temp_path);
                Err(primary_err)
            }
        }
    }
}

/// Computes the canonical lowercase 64-character hex SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn compute_sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

/// Streams `reader` in bounded 64 KiB chunks and returns `(byte_count, lowercase_hex_sha256)`.
pub fn compute_sha256_streaming<R: Read>(mut reader: R) -> io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.checked_add(n as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "stream byte count overflow")
        })?;
        hasher.update(&buf[..n]);
    }

    Ok((total_bytes, hasher.finalize_hex()))
}

fn verify_staged_file_on_disk(
    manager: &StagingManager,
    run_id: &str,
    rel_path: &str,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), GuestBootstrapError> {
    let resolved = manager.resolve_input_path(run_id, rel_path, true)?;
    let meta = fs::symlink_metadata(&resolved).map_err(|err| {
        GuestBootstrapError::with_io(
            GuestBootstrapErrorKind::IoError,
            "failed to stat staged input file",
            &err,
        )
    })?;
    if is_reparse_or_symlink(&meta) {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::PathEscape,
            "staged input file is a symlink, junction, or reparse point",
        ));
    }
    if !meta.is_file() {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::TargetNotFound,
            "staged input path is not a regular file",
        ));
    }
    if meta.len() > GUEST_MAX_INDIVIDUAL_FILE_BYTES {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::ResourceLimitExceeded,
            "staged input file exceeds the 4 GiB individual file size limit",
        ));
    }
    if meta.len() != expected_size {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::SizeMismatch,
            "staged input file length does not match manifest size_bytes",
        ));
    }

    let file = File::open(&resolved).map_err(|err| {
        GuestBootstrapError::with_io(
            GuestBootstrapErrorKind::IoError,
            "failed to open staged input file for SHA-256 verification",
            &err,
        )
    })?;
    let (streamed_size, actual_sha) = compute_sha256_streaming(file).map_err(|err| {
        GuestBootstrapError::with_io(
            GuestBootstrapErrorKind::IoError,
            "failed to stream staged input file for SHA-256 verification",
            &err,
        )
    })?;
    if streamed_size != expected_size {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::SizeMismatch,
            "streamed staged input file length does not match manifest size_bytes",
        ));
    }
    if actual_sha != expected_sha256 {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::HashMismatch,
            "staged input file SHA-256 does not match manifest digest",
        ));
    }

    Ok(())
}

fn verify_public_staging_handle(
    manager: &StagingManager,
    staged: &PreparedStaging,
) -> Result<VerifiedInitialStaging, GuestBootstrapError> {
    for path in [&staged.run_root, &staged.input_root, &staged.output_root] {
        let Some(raw) = path.to_str() else {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::PathEscape,
                "staged handle path must be valid UTF-8",
            ));
        };
        if raw.starts_with(r"\\") || raw.starts_with("//") {
            return Err(GuestBootstrapError::new(
                GuestBootstrapErrorKind::PathEscape,
                "UNC, device, and extended-length paths are forbidden in staging handles",
            ));
        }
    }
    Ok(manager.verify_initial_staging(staged)?)
}

fn validate_script_destination(
    manager: &StagingManager,
    staged: &PreparedStaging,
) -> Result<(VerifiedInitialStaging, PathBuf), GuestBootstrapError> {
    let verified = verify_public_staging_handle(manager, staged)?;
    let expected_scripts_dir = verified.input_root.join("scripts");
    check_scripts_dir_safe(&expected_scripts_dir)?;

    let dest_path =
        manager.resolve_input_path(&verified.run_id, GUEST_BOOTSTRAP_SCRIPT_REL_PATH, false)?;
    let Some(parent) = dest_path.parent() else {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::PathEscape,
            "resolved bootstrap script destination lacks parent directory",
        ));
    };
    if !paths_equal(parent, &expected_scripts_dir) {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::PathEscape,
            "resolved bootstrap script destination fell outside input/scripts/",
        ));
    }
    if paths_equal(parent, &verified.output_root) {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::PathEscape,
            "bootstrap script destination must never reside inside output/",
        ));
    }

    Ok((verified, dest_path))
}

fn check_scripts_dir_safe(scripts_dir: &Path) -> Result<(), GuestBootstrapError> {
    check_single_dir_no_reparse(scripts_dir, StagingErrorKind::TargetNotFound)
        .map_err(GuestBootstrapError::from)
}

fn ensure_dest_absent(dest_path: &Path, file_label: &str) -> Result<(), GuestBootstrapError> {
    ensure_destination_absent(dest_path).map_err(|err| {
        map_atomic_err(
            err,
            file_label,
            "failed to inspect staged destination file path",
        )
    })
}

fn map_atomic_err(err: AtomicPublishError, file_label: &str, io_msg: &str) -> GuestBootstrapError {
    match err {
        AtomicPublishError::AlreadyExists => GuestBootstrapError::new(
            GuestBootstrapErrorKind::AlreadyExists,
            format!("{file_label} already exists and will never be overwritten"),
        ),
        AtomicPublishError::PathEscape(msg) => {
            GuestBootstrapError::new(GuestBootstrapErrorKind::PathEscape, msg)
        }
        AtomicPublishError::Io(io_err) => {
            GuestBootstrapError::with_io(GuestBootstrapErrorKind::IoError, io_msg, &io_err)
        }
    }
}

fn normalize_hex_sha256(raw: &str, field_name: &str) -> Result<String, GuestBootstrapError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GuestBootstrapError::new(
            GuestBootstrapErrorKind::InvalidManifest,
            format!("{field_name} must be an exact 64-character hexadecimal SHA-256 digest"),
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

fn push_json_escaped_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation requiring zero external runtime dependencies.
struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buffer: [u8; 64],
    buffer_len: usize,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: Self::H0,
            bit_len: 0,
            buffer: [0u8; 64],
            buffer_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.bit_len = self
            .bit_len
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        let mut offset = 0;

        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            if data.len() < need {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..64].copy_from_slice(&data[..need]);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
            offset = need;
        }

        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            self.compress(&block);
            offset += 64;
        }

        if offset < data.len() {
            let rem = data.len() - offset;
            self.buffer[..rem].copy_from_slice(&data[offset..]);
            self.buffer_len = rem;
        }
    }

    fn finalize_hex(mut self) -> String {
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let final_block = self.buffer;
        self.compress(&final_block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            let _ = write!(out, "{word:08x}");
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let (chunks, _) = block.as_chunks::<4>();
        for (slot, chunk) in w[..16].iter_mut().zip(chunks.iter()) {
            *slot = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&wi, &ki) in w.iter().zip(Self::K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staging::StagingConfig;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("up026_unit_{label}_{pid}_{nanos}_{seq}"));
        fs::create_dir(&dir).expect("create temp dir");
        dir
    }

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sha256_matches_nist_vectors_and_streaming() {
        assert_eq!(
            compute_sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            compute_sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            compute_sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let large = vec![0x5a_u8; 200_000];
        let expected = compute_sha256_bytes(&large);
        let (len, streamed) = compute_sha256_streaming(io::Cursor::new(&large)).expect("stream");
        assert_eq!(len, 200_000);
        assert_eq!(streamed, expected);
    }

    #[test]
    fn script_stage_rollback_preserves_siblings_and_rejects_publish_race() {
        let guard = TempCleanup(unique_temp_dir("stage_rb"));
        let manager = StagingManager::new(StagingConfig::new(&guard.0)).expect("init manager");
        let staged = manager.prepare_run("run_stage_rb").expect("prepare run");
        let sibling_file = staged.input_scripts_root().join("install-previous.ps1");
        fs::write(&sibling_file, b"Write-Host 'keep'").expect("write sibling");

        let mut observed_temp: Option<PathBuf> = None;
        let err = GuestBootstrapAsset::stage_with_hook(&manager, &staged, |step, temp| {
            if step == StageAssetStep::BeforePublish {
                observed_temp = Some(temp.to_path_buf());
                return Err(GuestBootstrapError::new(
                    GuestBootstrapErrorKind::IoError,
                    "simulated failure prior to publish",
                ));
            }
            Ok(())
        })
        .expect_err("simulated error must fail closed");
        assert_eq!(err.kind(), GuestBootstrapErrorKind::IoError);

        let temp_path = observed_temp.expect("hook observed temp file");
        assert!(!temp_path.exists());
        assert!(!staged
            .input_scripts_root()
            .join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME)
            .exists());
        assert_eq!(fs::read(&sibling_file).unwrap(), b"Write-Host 'keep'");

        let final_script = staged
            .input_scripts_root()
            .join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME);
        let mut race_temp: Option<PathBuf> = None;
        let race_err = GuestBootstrapAsset::stage_with_hook(&manager, &staged, |step, temp| {
            if step == StageAssetStep::BeforePublish {
                race_temp = Some(temp.to_path_buf());
                fs::write(&final_script, b"# pre-existing").expect("simulate race");
            }
            Ok(())
        })
        .expect_err("race must never overwrite");
        assert_eq!(race_err.kind(), GuestBootstrapErrorKind::AlreadyExists);
        assert!(!race_temp.unwrap().exists());
        assert_eq!(fs::read(&final_script).unwrap(), b"# pre-existing");
    }
}
