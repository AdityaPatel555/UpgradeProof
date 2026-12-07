//! Per-run staging layout management, quiescence guards, and confined cleanup (UP-024).

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{StagingError, StagingErrorKind};
use crate::path::{
    canonicalize_local_path, check_single_dir_no_reparse, inspect_dir_identity_and_canonical,
    inspect_existing_dir_no_reparse, is_reparse_or_symlink, is_strict_subpath, paths_equal,
    resolve_confined_path, validate_root_lexical, validate_run_id, DirIdentity,
    DEFAULT_MAX_RELATIVE_PATH_LEN, DEFAULT_MAX_RUN_ID_LEN, MIN_RUN_ID_LEN,
};

const MAX_CLEANUP_DEPTH: usize = 128;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;

/// Policy when confined cleanup encounters an unexpected symlink, junction, or reparse point
/// inside a run's subdirectories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReparseCleanupPolicy {
    /// Remove the link/junction entry itself without traversing or modifying its target,
    /// and record its relative path in [`CleanupReport`].
    #[default]
    UnlinkWithoutTraversing,
    /// Abort cleanup immediately without removing or traversing the reparse point.
    FailClosed,
}

/// Configuration for [`StagingManager`].
///
/// The `app_data_root` must be explicitly injected by the caller (for example `%LOCALAPPDATA%`
/// in production or a temporary directory in tests). The effective staging root is
/// `<app_data_root>/UpgradeProof/runs/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingConfig {
    /// Local filesystem app-data directory under which `UpgradeProof/runs/` lives.
    pub app_data_root: PathBuf,
    /// Maximum allowed length of a run identifier (default `64`, minimum `2`).
    pub max_run_id_len: usize,
    /// Maximum allowed length of a relative path inside `input/` or `output/` (default `260`).
    pub max_relative_path_len: usize,
    /// Behavior when cleanup encounters an unexpected symlink, junction, or reparse point.
    pub reparse_cleanup_policy: ReparseCleanupPolicy,
}

impl StagingConfig {
    /// Creates a [`StagingConfig`] with strict default limits for `app_data_root`.
    #[must_use]
    pub fn new(app_data_root: impl Into<PathBuf>) -> Self {
        Self {
            app_data_root: app_data_root.into(),
            max_run_id_len: DEFAULT_MAX_RUN_ID_LEN,
            max_relative_path_len: DEFAULT_MAX_RELATIVE_PATH_LEN,
            reparse_cleanup_policy: ReparseCleanupPolicy::UnlinkWithoutTraversing,
        }
    }

    /// Sets a custom maximum run ID length (`2..=128`).
    #[must_use]
    pub const fn with_max_run_id_len(mut self, max_len: usize) -> Self {
        self.max_run_id_len = max_len;
        self
    }

    /// Sets a custom maximum relative path length (`1..=4096`).
    #[must_use]
    pub const fn with_max_relative_path_len(mut self, max_len: usize) -> Self {
        self.max_relative_path_len = max_len;
        self
    }

    /// Configures how cleanup responds to unexpected symlinks, junctions, or reparse points.
    #[must_use]
    pub const fn with_reparse_cleanup_policy(mut self, policy: ReparseCleanupPolicy) -> Self {
        self.reparse_cleanup_policy = policy;
        self
    }

    fn validate(&self) -> Result<(), StagingError> {
        if !(MIN_RUN_ID_LEN..=128).contains(&self.max_run_id_len) {
            return Err(StagingError::new(
                StagingErrorKind::InvalidConfig,
                format!(
                    "max_run_id_len ({}) must be between {MIN_RUN_ID_LEN} and 128",
                    self.max_run_id_len
                ),
            ));
        }
        if !(1..=4096).contains(&self.max_relative_path_len) {
            return Err(StagingError::new(
                StagingErrorKind::InvalidConfig,
                format!(
                    "max_relative_path_len ({}) must be between 1 and 4096",
                    self.max_relative_path_len
                ),
            ));
        }
        Ok(())
    }
}

/// Host-observed guest lifecycle and output-quiescence state for a staged run.
///
/// Cleanup is allowed only when the guest has never started (`NeverStarted`) or after the
/// trusted host controller confirms that Sandbox execution has terminated and guest writes have
/// stopped (`StoppedQuiescent`).
///
/// Trust-boundary note: this type models explicit host lifecycle discipline rather than an
/// OS-enforced file lock. Future `UP-027` (Sandbox lifecycle adapter) is responsible for
/// confirming Windows Sandbox process/job exit before transitioning a run to `StoppedQuiescent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestQuiescenceState {
    /// Guest execution never started for this staged run.
    NeverStarted,
    /// Guest is running or writes to `output/` may still be in flight.
    RunningOrWriting,
    /// Guest lifecycle state cannot be confirmed; cleanup must fail closed.
    Unknown,
    /// Trusted host controller confirmed guest termination and output quiescence.
    StoppedQuiescent,
}

impl GuestQuiescenceState {
    /// Returns `true` only when destructive run cleanup is safe to proceed.
    #[must_use]
    pub const fn is_cleanup_permitted(self) -> bool {
        matches!(self, Self::NeverStarted | Self::StoppedQuiescent)
    }
}

/// Canonical per-run staging handle returned by [`StagingManager::prepare_run`].
///
/// Dropping this handle does **not** automatically delete any staging directories; cleanup must
/// be invoked explicitly after confirming guest quiescence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedStaging {
    /// Validated external run identifier.
    pub run_id: String,
    /// Canonical run directory `<app-data-root>/UpgradeProof/runs/<run-id>`.
    pub run_root: PathBuf,
    /// Canonical read-only input directory `<run_root>/input`.
    pub input_root: PathBuf,
    /// Canonical empty writable output directory `<run_root>/output`.
    pub output_root: PathBuf,
    quiescence: GuestQuiescenceState,
}

impl PreparedStaging {
    /// Canonical path to `<run_root>/input/artifacts`.
    #[must_use]
    pub fn input_artifacts_root(&self) -> PathBuf {
        self.input_root.join("artifacts")
    }

    /// Canonical path to `<run_root>/input/scripts`.
    #[must_use]
    pub fn input_scripts_root(&self) -> PathBuf {
        self.input_root.join("scripts")
    }

    /// Returns the current host-recorded guest quiescence state.
    #[must_use]
    pub const fn quiescence_state(&self) -> GuestQuiescenceState {
        self.quiescence
    }

    /// Marks the guest as active (`RunningOrWriting`) before or during Sandbox launch.
    ///
    /// Fails closed if the run was already marked `StoppedQuiescent` or `Unknown`.
    pub fn mark_guest_running(&mut self) -> Result<(), StagingError> {
        match self.quiescence {
            GuestQuiescenceState::NeverStarted | GuestQuiescenceState::RunningOrWriting => {
                self.quiescence = GuestQuiescenceState::RunningOrWriting;
                Ok(())
            }
            GuestQuiescenceState::Unknown | GuestQuiescenceState::StoppedQuiescent => {
                Err(StagingError::new(
                    StagingErrorKind::RunNotQuiescent,
                    format!(
                        "cannot transition run {} to RunningOrWriting from {:?}",
                        self.run_id, self.quiescence
                    ),
                ))
            }
        }
    }

    /// Marks guest quiescence as `Unknown`, blocking destructive cleanup until resolved.
    pub fn mark_guest_unknown(&mut self) {
        self.quiescence = GuestQuiescenceState::Unknown;
    }

    /// Records that the trusted host controller confirmed Sandbox termination and output quiescence.
    ///
    /// Callers (`UP-027`) must only invoke this after verifying that the guest process/job has
    /// genuinely exited and no guest handles remain open.
    pub fn mark_guest_stopped_quiescent(&mut self) {
        self.quiescence = GuestQuiescenceState::StoppedQuiescent;
    }
}

/// Structured audit report produced by [`StagingManager::cleanup_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    /// Run identifier whose staging directory was removed.
    pub run_id: String,
    /// Canonical path of the removed run root.
    pub run_root: PathBuf,
    /// Quiescence state under which cleanup was authorized.
    pub quiescence_state: GuestQuiescenceState,
    /// Count of regular files removed inside the run directory.
    pub removed_files: usize,
    /// Count of directories removed (including the run root itself).
    pub removed_dirs: usize,
    /// Count of unexpected symlinks, junctions, or reparse points unlinked without traversal.
    pub unlinked_reparse_points: usize,
    /// Normalized relative paths of any unexpected reparse points encountered inside the run.
    pub reparse_relative_paths: Vec<String>,
}

/// Verified canonical per-run staging directories confirmed for initial WSB generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedInitialStaging {
    pub run_id: String,
    pub run_root: PathBuf,
    pub input_root: PathBuf,
    pub output_root: PathBuf,
}

/// Categorized failure from [`StagingManager::verify_initial_staging_for_wsb`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InitialStagingError {
    InvalidRunId(String),
    RootChanged(String),
    OwnershipMismatch(String),
    InvalidLifecycleState(String),
    InvalidLayout(String),
    PathEscape(String),
    NonEmptyOutput(String),
    IoError(String, Option<io::ErrorKind>),
}

impl InitialStagingError {
    pub(crate) fn into_staging_error(self) -> StagingError {
        match self {
            Self::InvalidRunId(msg) => StagingError::new(StagingErrorKind::InvalidRunId, msg),
            Self::RootChanged(msg) => StagingError::new(StagingErrorKind::RootChanged, msg),
            Self::OwnershipMismatch(msg) => {
                StagingError::new(StagingErrorKind::CleanupRefused, msg)
            }
            Self::InvalidLifecycleState(msg) => {
                StagingError::new(StagingErrorKind::RunNotQuiescent, msg)
            }
            Self::InvalidLayout(msg) => StagingError::new(StagingErrorKind::TargetNotFound, msg),
            Self::PathEscape(msg) => StagingError::new(StagingErrorKind::PathEscape, msg),
            Self::NonEmptyOutput(msg) => StagingError::new(StagingErrorKind::IoError, msg),
            Self::IoError(msg, Some(kind)) => {
                let err = io::Error::from(kind);
                StagingError::with_io(StagingErrorKind::IoError, msg, &err)
            }
            Self::IoError(msg, None) => StagingError::new(StagingErrorKind::IoError, msg),
        }
    }
}

/// Trusted host manager for isolated per-run Windows Sandbox staging directories.
#[derive(Debug, Clone)]
pub struct StagingManager {
    config: StagingConfig,
    canonical_app_data_root: PathBuf,
    canonical_upgrade_proof_root: PathBuf,
    canonical_staging_root: PathBuf,
    app_data_identity: DirIdentity,
    upgrade_proof_identity: DirIdentity,
    staging_identity: DirIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum PrepareStep {
    RunRoot,
    Input,
    Artifacts,
    Scripts,
    Output,
}

impl StagingManager {
    /// Validates `config.app_data_root`, ensures `<app-data-root>/UpgradeProof/runs/` exists
    /// without traversing symlinks/junctions/reparse points, and records canonical root identity.
    pub fn new(config: StagingConfig) -> Result<Self, StagingError> {
        config.validate()?;
        validate_root_lexical(&config.app_data_root)?;
        inspect_existing_dir_no_reparse(&config.app_data_root)?;

        let (app_data_identity, canonical_app_data_root) =
            inspect_dir_identity_and_canonical(&config.app_data_root).map_err(|err| {
                if err.kind() == StagingErrorKind::RootChanged {
                    StagingError::new(StagingErrorKind::InvalidRoot, err.message())
                } else {
                    err
                }
            })?;

        let upgrade_proof_candidate = canonical_app_data_root.join("UpgradeProof");
        let (created_upgrade_proof, upgrade_proof_identity, canonical_upgrade_proof_root) =
            ensure_child_dir(&canonical_app_data_root, &upgrade_proof_candidate)?;

        let runs_candidate = canonical_upgrade_proof_root.join("runs");
        let (_created_runs, staging_identity, canonical_staging_root) =
            match ensure_child_dir(&canonical_upgrade_proof_root, &runs_candidate) {
                Ok(res) => res,
                Err(err) => {
                    if created_upgrade_proof {
                        let _ = fs::remove_dir(&canonical_upgrade_proof_root);
                    }
                    return Err(err);
                }
            };

        Ok(Self {
            config,
            canonical_app_data_root,
            canonical_upgrade_proof_root,
            canonical_staging_root,
            app_data_identity,
            upgrade_proof_identity,
            staging_identity,
        })
    }

    /// Returns the injected configuration.
    #[must_use]
    pub const fn config(&self) -> &StagingConfig {
        &self.config
    }

    /// Returns the canonical local `app_data_root`.
    #[must_use]
    pub fn app_data_root(&self) -> &Path {
        &self.canonical_app_data_root
    }

    /// Returns the canonical `<app-data-root>/UpgradeProof` directory.
    #[must_use]
    pub fn upgrade_proof_root(&self) -> &Path {
        &self.canonical_upgrade_proof_root
    }

    /// Returns the canonical `<app-data-root>/UpgradeProof/runs` staging root.
    #[must_use]
    pub fn staging_root(&self) -> &Path {
        &self.canonical_staging_root
    }

    /// Creates an isolated per-run staging directory tree atomically.
    ///
    /// Layout:
    /// - `<staging_root>/<run_id>/`
    /// - `<staging_root>/<run_id>/input/artifacts/`
    /// - `<staging_root>/<run_id>/input/scripts/`
    /// - `<staging_root>/<run_id>/output/` (guaranteed completely empty)
    pub fn prepare_run(&self, run_id: &str) -> Result<PreparedStaging, StagingError> {
        self.prepare_run_with_hook(run_id, |_| Ok(()))
    }

    pub(crate) fn prepare_run_with_hook<F>(
        &self,
        run_id: &str,
        mut hook: F,
    ) -> Result<PreparedStaging, StagingError>
    where
        F: FnMut(PrepareStep) -> Result<(), StagingError>,
    {
        let validated_id = validate_run_id(run_id, self.config.max_run_id_len)?;
        self.revalidate_roots()?;

        let run_dir = self.canonical_staging_root.join(validated_id.as_str());
        match fs::create_dir(&run_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                return Err(StagingError::new(
                    StagingErrorKind::RunAlreadyExists,
                    format!(
                        "staging directory for run {:?} already exists",
                        validated_id.as_str()
                    ),
                ));
            }
            Err(err) => {
                return Err(StagingError::with_io(
                    StagingErrorKind::IoError,
                    "failed to create run staging directory",
                    &err,
                ));
            }
        }

        let mut created_dirs = vec![run_dir.clone()];

        let result = (|| -> Result<PreparedStaging, StagingError> {
            hook(PrepareStep::RunRoot)?;

            let run_root = verify_created_subdir(&self.canonical_staging_root, &run_dir)?;

            let input_dir = run_root.join("input");
            create_tracked_dir(&input_dir, &mut created_dirs)?;
            hook(PrepareStep::Input)?;
            let input_root = verify_created_subdir(&run_root, &input_dir)?;

            let artifacts_dir = input_root.join("artifacts");
            create_tracked_dir(&artifacts_dir, &mut created_dirs)?;
            hook(PrepareStep::Artifacts)?;
            let _artifacts_root = verify_created_subdir(&input_root, &artifacts_dir)?;

            let scripts_dir = input_root.join("scripts");
            create_tracked_dir(&scripts_dir, &mut created_dirs)?;
            hook(PrepareStep::Scripts)?;
            let _scripts_root = verify_created_subdir(&input_root, &scripts_dir)?;

            let output_dir = run_root.join("output");
            create_tracked_dir(&output_dir, &mut created_dirs)?;
            hook(PrepareStep::Output)?;
            let output_root = verify_created_subdir(&run_root, &output_dir)?;

            ensure_dir_empty(&output_root)?;

            Ok(PreparedStaging {
                run_id: validated_id.as_str().to_owned(),
                run_root,
                input_root,
                output_root,
                quiescence: GuestQuiescenceState::NeverStarted,
            })
        })();

        match result {
            Ok(prepared) => Ok(prepared),
            Err(primary_err) => {
                if let Err(rollback_err) = rollback_created_dirs(&run_dir, created_dirs) {
                    return Err(StagingError::new(
                        StagingErrorKind::PartialRollbackFailed,
                        format!(
                            "staging preparation failed ({primary_err}); rollback of newly created directories also failed ({rollback_err})"
                        ),
                    ));
                }
                Err(primary_err)
            }
        }
    }

    /// Resolves a relative path safely inside `<staging_root>/<run_id>/input/`.
    pub fn resolve_input_path(
        &self,
        run_id: &str,
        relative_path: &str,
        require_exists: bool,
    ) -> Result<PathBuf, StagingError> {
        self.resolve_run_subdir_path(run_id, "input", relative_path, require_exists)
    }

    /// Resolves a relative path safely inside `<staging_root>/<run_id>/output/`.
    pub fn resolve_output_path(
        &self,
        run_id: &str,
        relative_path: &str,
        require_exists: bool,
    ) -> Result<PathBuf, StagingError> {
        self.resolve_run_subdir_path(run_id, "output", relative_path, require_exists)
    }

    fn resolve_run_subdir_path(
        &self,
        run_id: &str,
        subdir_name: &str,
        relative_path: &str,
        require_exists: bool,
    ) -> Result<PathBuf, StagingError> {
        let validated_id = validate_run_id(run_id, self.config.max_run_id_len)?;
        self.revalidate_roots()?;

        let expected_run = self.canonical_staging_root.join(validated_id.as_str());
        check_single_dir_no_reparse(&expected_run, StagingErrorKind::TargetNotFound)?;
        let run_root = canonicalize_local_path(&expected_run, StagingErrorKind::TargetNotFound)?;
        if !is_strict_subpath(&self.canonical_staging_root, &run_root)
            || !run_root
                .parent()
                .is_some_and(|p| paths_equal(p, &self.canonical_staging_root))
        {
            return Err(StagingError::new(
                StagingErrorKind::PathEscape,
                "run root escaped manager staging root",
            ));
        }

        let expected_sub = run_root.join(subdir_name);
        check_single_dir_no_reparse(&expected_sub, StagingErrorKind::TargetNotFound)?;
        let sub_root = canonicalize_local_path(&expected_sub, StagingErrorKind::TargetNotFound)?;
        if !is_strict_subpath(&run_root, &sub_root)
            || !sub_root.parent().is_some_and(|p| paths_equal(p, &run_root))
        {
            return Err(StagingError::new(
                StagingErrorKind::PathEscape,
                format!("{subdir_name} root escaped run root"),
            ));
        }

        resolve_confined_path(
            &sub_root,
            relative_path,
            require_exists,
            self.config.max_relative_path_len,
        )
    }

    /// Removes a single manager-owned run directory identified by `staged` after verifying
    /// ownership and guest quiescence.
    pub fn cleanup_run(&self, staged: &PreparedStaging) -> Result<CleanupReport, StagingError> {
        let validated_id = validate_run_id(&staged.run_id, self.config.max_run_id_len)?;
        if !staged.quiescence.is_cleanup_permitted() {
            return Err(StagingError::new(
                StagingErrorKind::RunNotQuiescent,
                format!(
                    "refusing cleanup for run {:?} while guest quiescence state is {:?}",
                    validated_id.as_str(),
                    staged.quiescence
                ),
            ));
        }

        self.revalidate_roots()?;

        let expected_run = self.canonical_staging_root.join(validated_id.as_str());
        let expected_input = expected_run.join("input");
        let expected_output = expected_run.join("output");
        if !paths_equal(&staged.run_root, &expected_run)
            || !paths_equal(&staged.input_root, &expected_input)
            || !paths_equal(&staged.output_root, &expected_output)
        {
            return Err(StagingError::new(
                StagingErrorKind::CleanupRefused,
                "prepared staging paths do not match this StagingManager's canonical run layout",
            ));
        }

        self.cleanup_verified_run_dir(validated_id.as_str(), staged.quiescence)
    }

    /// Removes a single manager-owned run directory by `run_id` when `quiescence` confirms
    /// guest non-execution or termination.
    pub fn cleanup_run_with_state(
        &self,
        run_id: &str,
        quiescence: GuestQuiescenceState,
    ) -> Result<CleanupReport, StagingError> {
        let validated_id = validate_run_id(run_id, self.config.max_run_id_len)?;
        if !quiescence.is_cleanup_permitted() {
            return Err(StagingError::new(
                StagingErrorKind::RunNotQuiescent,
                format!(
                    "refusing cleanup for run {:?} while guest quiescence state is {:?}",
                    validated_id.as_str(),
                    quiescence
                ),
            ));
        }

        self.revalidate_roots()?;
        self.cleanup_verified_run_dir(validated_id.as_str(), quiescence)
    }

    /// Validates that `staged` belongs to this [`StagingManager`], retains a canonical initial
    /// layout free of reparse points, remains in [`GuestQuiescenceState::NeverStarted`], and has
    /// an empty `output/` directory.
    pub fn validate_initial_staging(&self, staged: &PreparedStaging) -> Result<(), StagingError> {
        self.verify_initial_staging_for_wsb(staged)
            .map(|_| ())
            .map_err(InitialStagingError::into_staging_error)
    }

    pub(crate) fn verify_initial_staging_for_wsb(
        &self,
        staged: &PreparedStaging,
    ) -> Result<VerifiedInitialStaging, InitialStagingError> {
        if staged.quiescence_state() != GuestQuiescenceState::NeverStarted {
            return Err(InitialStagingError::InvalidLifecycleState(format!(
                "refusing initial configuration while guest quiescence state is {:?}",
                staged.quiescence_state()
            )));
        }

        let validated_id = validate_run_id(&staged.run_id, self.config.max_run_id_len)
            .map_err(|err| InitialStagingError::InvalidRunId(err.message().to_owned()))?;

        self.revalidate_roots().map_err(|err| match err.kind() {
            StagingErrorKind::PathEscape => {
                InitialStagingError::PathEscape(err.message().to_owned())
            }
            _ => InitialStagingError::RootChanged(err.message().to_owned()),
        })?;

        let expected_run = self.canonical_staging_root.join(validated_id.as_str());
        let expected_input = expected_run.join("input");
        let expected_output = expected_run.join("output");
        if has_non_canonical_raw_segments(&staged.run_root)
            || has_non_canonical_raw_segments(&staged.input_root)
            || has_non_canonical_raw_segments(&staged.output_root)
            || !paths_equal(&staged.run_root, &expected_run)
            || !paths_equal(&staged.input_root, &expected_input)
            || !paths_equal(&staged.output_root, &expected_output)
        {
            return Err(InitialStagingError::OwnershipMismatch(
                "prepared staging paths do not match this StagingManager's canonical run layout"
                    .to_owned(),
            ));
        }

        let canon_run =
            verify_boundary_dir(&self.canonical_staging_root, &expected_run, "run_root")?;
        let canon_input = verify_boundary_dir(&canon_run, &canon_run.join("input"), "input")?;
        let _canon_artifacts = verify_boundary_dir(
            &canon_input,
            &canon_input.join("artifacts"),
            "input/artifacts",
        )?;
        let _canon_scripts =
            verify_boundary_dir(&canon_input, &canon_input.join("scripts"), "input/scripts")?;
        let canon_output = verify_boundary_dir(&canon_run, &canon_run.join("output"), "output")?;

        match is_dir_empty(&canon_output) {
            Ok(true) => {}
            Ok(false) => {
                return Err(InitialStagingError::NonEmptyOutput(
                    "output directory must be empty before initial configuration generation"
                        .to_owned(),
                ));
            }
            Err(err) => {
                return Err(InitialStagingError::IoError(
                    "failed to inspect output directory emptiness".to_owned(),
                    err.io_kind(),
                ));
            }
        }

        Ok(VerifiedInitialStaging {
            run_id: validated_id.as_str().to_owned(),
            run_root: canon_run,
            input_root: canon_input,
            output_root: canon_output,
        })
    }

    fn cleanup_verified_run_dir(
        &self,
        run_id: &str,
        quiescence_state: GuestQuiescenceState,
    ) -> Result<CleanupReport, StagingError> {
        let candidate_run = self.canonical_staging_root.join(run_id);
        let run_meta = fs::symlink_metadata(&candidate_run).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                StagingError::new(
                    StagingErrorKind::TargetNotFound,
                    format!("run staging directory for {run_id:?} does not exist"),
                )
            } else {
                StagingError::with_io(
                    StagingErrorKind::CleanupRefused,
                    "failed to inspect run staging directory before cleanup",
                    &err,
                )
            }
        })?;

        if is_reparse_or_symlink(&run_meta) {
            return Err(StagingError::new(
                StagingErrorKind::CleanupRefused,
                "refusing cleanup: run root itself is a symlink, junction, or reparse point",
            ));
        }
        if !run_meta.is_dir() {
            return Err(StagingError::new(
                StagingErrorKind::CleanupRefused,
                "refusing cleanup: run root is not a directory",
            ));
        }

        let canon_run = canonicalize_local_path(&candidate_run, StagingErrorKind::CleanupRefused)?;
        if !is_strict_subpath(&self.canonical_staging_root, &canon_run)
            || !canon_run
                .parent()
                .is_some_and(|p| paths_equal(p, &self.canonical_staging_root))
        {
            return Err(StagingError::new(
                StagingErrorKind::CleanupRefused,
                "refusing cleanup: run root canonicalized outside manager staging root",
            ));
        }

        // Manager-owned boundary subdirectories must never themselves be reparse points.
        for boundary_name in ["input", "output"] {
            let boundary_path = canon_run.join(boundary_name);
            if let Ok(meta) = fs::symlink_metadata(&boundary_path) {
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    return Err(StagingError::new(
                        StagingErrorKind::CleanupRefused,
                        format!(
                            "refusing cleanup: {boundary_name:?} boundary directory was replaced by a non-directory or reparse point"
                        ),
                    ));
                }
            }
        }

        let mut stats = CleanupStats::default();
        remove_dir_contents_safely(
            &canon_run,
            "",
            0,
            self.config.reparse_cleanup_policy,
            &mut stats,
        )?;

        fs::remove_dir(&canon_run).map_err(|err| {
            StagingError::with_io(
                StagingErrorKind::CleanupRefused,
                "failed to remove emptied run root directory",
                &err,
            )
        })?;
        stats.removed_dirs += 1;

        Ok(CleanupReport {
            run_id: run_id.to_owned(),
            run_root: canon_run,
            quiescence_state,
            removed_files: stats.removed_files,
            removed_dirs: stats.removed_dirs,
            unlinked_reparse_points: stats.unlinked_reparse_points,
            reparse_relative_paths: stats.reparse_relative_paths,
        })
    }

    fn revalidate_roots(&self) -> Result<(), StagingError> {
        inspect_existing_dir_no_reparse(&self.canonical_app_data_root).map_err(|err| {
            if err.kind() == StagingErrorKind::PathEscape {
                err
            } else {
                StagingError::new(StagingErrorKind::RootChanged, err.message())
            }
        })?;

        let (app_id, app_canon) =
            inspect_dir_identity_and_canonical(&self.canonical_app_data_root)?;
        if app_id != self.app_data_identity
            || !paths_equal(&app_canon, &self.canonical_app_data_root)
        {
            return Err(StagingError::new(
                StagingErrorKind::RootChanged,
                "app_data_root directory identity or canonical path changed unexpectedly",
            ));
        }

        let (up_id, up_canon) =
            inspect_dir_identity_and_canonical(&self.canonical_upgrade_proof_root)?;
        if up_id != self.upgrade_proof_identity
            || !paths_equal(&up_canon, &self.canonical_upgrade_proof_root)
            || !is_strict_subpath(&app_canon, &up_canon)
        {
            return Err(StagingError::new(
                StagingErrorKind::RootChanged,
                "UpgradeProof root directory identity or canonical path changed unexpectedly",
            ));
        }

        let (runs_id, runs_canon) =
            inspect_dir_identity_and_canonical(&self.canonical_staging_root)?;
        if runs_id != self.staging_identity
            || !paths_equal(&runs_canon, &self.canonical_staging_root)
            || !is_strict_subpath(&up_canon, &runs_canon)
        {
            return Err(StagingError::new(
                StagingErrorKind::RootChanged,
                "staging root directory identity or canonical path changed unexpectedly",
            ));
        }

        Ok(())
    }
}

#[derive(Default)]
struct CleanupStats {
    removed_files: usize,
    removed_dirs: usize,
    unlinked_reparse_points: usize,
    reparse_relative_paths: Vec<String>,
}

fn ensure_child_dir(
    parent_canonical: &Path,
    child: &Path,
) -> Result<(bool, DirIdentity, PathBuf), StagingError> {
    let created = match fs::symlink_metadata(child) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(StagingError::new(
                    StagingErrorKind::PathEscape,
                    "pre-existing staging ancestor is a symlink, junction, or reparse point",
                ));
            }
            if !meta.is_dir() {
                return Err(StagingError::new(
                    StagingErrorKind::InvalidRoot,
                    "pre-existing staging ancestor path is not a directory",
                ));
            }
            false
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(child).map_err(|create_err| {
                StagingError::with_io(
                    StagingErrorKind::InvalidRoot,
                    "failed to create staging root directory",
                    &create_err,
                )
            })?;
            true
        }
        Err(err) => {
            return Err(StagingError::with_io(
                StagingErrorKind::InvalidRoot,
                "failed to inspect staging ancestor directory",
                &err,
            ));
        }
    };

    let (identity, canon) = match inspect_dir_identity_and_canonical(child) {
        Ok(res) => res,
        Err(err) => {
            if created {
                let _ = fs::remove_dir(child);
            }
            return Err(err);
        }
    };

    if !is_strict_subpath(parent_canonical, &canon)
        || !canon
            .parent()
            .is_some_and(|p| paths_equal(p, parent_canonical))
    {
        if created {
            let _ = fs::remove_dir(child);
        }
        return Err(StagingError::new(
            StagingErrorKind::PathEscape,
            "staging root component resolved outside expected parent directory",
        ));
    }

    Ok((created, identity, canon))
}

fn create_tracked_dir(dir: &Path, created_dirs: &mut Vec<PathBuf>) -> Result<(), StagingError> {
    fs::create_dir(dir).map_err(|err| {
        StagingError::with_io(
            StagingErrorKind::IoError,
            "failed to create run subdirectory",
            &err,
        )
    })?;
    created_dirs.push(dir.to_path_buf());
    Ok(())
}

fn verify_created_subdir(parent_canonical: &Path, child: &Path) -> Result<PathBuf, StagingError> {
    check_single_dir_no_reparse(child, StagingErrorKind::IoError)?;
    let child_canonical = canonicalize_local_path(child, StagingErrorKind::IoError)?;
    if !is_strict_subpath(parent_canonical, &child_canonical)
        || !child_canonical
            .parent()
            .is_some_and(|p| paths_equal(p, parent_canonical))
    {
        return Err(StagingError::new(
            StagingErrorKind::PathEscape,
            "created staging subdirectory escaped its expected parent directory",
        ));
    }
    Ok(child_canonical)
}

fn is_dir_empty(dir: &Path) -> Result<bool, StagingError> {
    let mut iter = fs::read_dir(dir).map_err(|err| {
        StagingError::with_io(
            StagingErrorKind::IoError,
            "failed to verify emptiness of staged directory",
            &err,
        )
    })?;
    Ok(iter.next().is_none())
}

fn ensure_dir_empty(dir: &Path) -> Result<(), StagingError> {
    if !is_dir_empty(dir)? {
        return Err(StagingError::new(
            StagingErrorKind::IoError,
            "newly prepared output directory is unexpectedly non-empty",
        ));
    }
    Ok(())
}

fn has_non_canonical_raw_segments(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return true;
    };
    let rest = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let after_root = if rest.len() >= 3
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && rest.as_bytes()[1] == b':'
        && matches!(rest.as_bytes()[2], b'\\' | b'/')
    {
        &rest[3..]
    } else if let Some(unix_rest) = rest.strip_prefix('/') {
        unix_rest
    } else {
        return true;
    };
    if after_root.is_empty() || after_root.ends_with(['\\', '/']) {
        return true;
    }
    after_root
        .split(['\\', '/'])
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn verify_boundary_dir(
    expected_parent: &Path,
    candidate: &Path,
    label: &str,
) -> Result<PathBuf, InitialStagingError> {
    check_single_dir_no_reparse(candidate, StagingErrorKind::TargetNotFound).map_err(|err| {
        match err.kind() {
            StagingErrorKind::PathEscape => InitialStagingError::PathEscape(format!(
                "{label} directory is a symlink, junction, or reparse point"
            )),
            StagingErrorKind::TargetNotFound => InitialStagingError::InvalidLayout(format!(
                "required staging directory {label} is missing or not a directory"
            )),
            _ => InitialStagingError::IoError(
                format!("failed to inspect staging directory {label}"),
                err.io_kind(),
            ),
        }
    })?;

    let (_identity, canon) =
        inspect_dir_identity_and_canonical(candidate).map_err(|err| match err.kind() {
            StagingErrorKind::PathEscape => InitialStagingError::PathEscape(format!(
                "{label} directory handle resolved to a reparse point or junction"
            )),
            _ => InitialStagingError::InvalidLayout(format!(
                "required staging directory {label} could not be verified as a canonical directory"
            )),
        })?;

    if !is_strict_subpath(expected_parent, &canon)
        || !canon
            .parent()
            .is_some_and(|p| paths_equal(p, expected_parent))
    {
        return Err(InitialStagingError::PathEscape(format!(
            "{label} directory escaped expected canonical parent"
        )));
    }

    Ok(canon)
}

fn rollback_created_dirs(run_dir: &Path, created_dirs: Vec<PathBuf>) -> Result<(), StagingError> {
    for dir in created_dirs.into_iter().rev() {
        if dir != run_dir && !is_strict_subpath(run_dir, &dir) {
            return Err(StagingError::new(
                StagingErrorKind::CleanupRefused,
                "rollback target fell outside newly created run directory",
            ));
        }
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    return Err(StagingError::new(
                        StagingErrorKind::CleanupRefused,
                        "rollback encountered non-directory or reparse point",
                    ));
                }
                fs::remove_dir(&dir).map_err(|err| {
                    StagingError::with_io(
                        StagingErrorKind::IoError,
                        "failed to remove newly created directory during rollback",
                        &err,
                    )
                })?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(StagingError::with_io(
                    StagingErrorKind::IoError,
                    "failed to inspect newly created directory during rollback",
                    &err,
                ));
            }
        }
    }
    Ok(())
}

fn remove_dir_contents_safely(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    reparse_policy: ReparseCleanupPolicy,
    stats: &mut CleanupStats,
) -> Result<(), StagingError> {
    if depth >= MAX_CLEANUP_DEPTH {
        return Err(StagingError::new(
            StagingErrorKind::CleanupRefused,
            format!("cleanup directory nesting exceeded safety limit ({MAX_CLEANUP_DEPTH})"),
        ));
    }

    let dir_meta = fs::symlink_metadata(dir).map_err(|err| {
        StagingError::with_io(
            StagingErrorKind::CleanupRefused,
            "failed to stat directory during cleanup",
            &err,
        )
    })?;
    if is_reparse_or_symlink(&dir_meta) || !dir_meta.is_dir() {
        return Err(StagingError::new(
            StagingErrorKind::CleanupRefused,
            "refusing to read directory entries of a reparse point or non-directory",
        ));
    }

    let entries = fs::read_dir(dir).map_err(|err| {
        StagingError::with_io(
            StagingErrorKind::CleanupRefused,
            "failed to list staging directory entries during cleanup",
            &err,
        )
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            StagingError::with_io(
                StagingErrorKind::CleanupRefused,
                "failed to read directory entry during cleanup",
                &err,
            )
        })?;
        let entry_path = entry.path();
        let name = entry.file_name();
        let rel_path = if rel_prefix.is_empty() {
            name.to_string_lossy().into_owned()
        } else {
            format!("{rel_prefix}/{}", name.to_string_lossy())
        };

        let meta = fs::symlink_metadata(&entry_path).map_err(|err| {
            StagingError::with_io(
                StagingErrorKind::CleanupRefused,
                format!("failed to inspect entry {rel_path:?} during cleanup"),
                &err,
            )
        })?;

        if is_reparse_or_symlink(&meta) {
            match reparse_policy {
                ReparseCleanupPolicy::FailClosed => {
                    return Err(StagingError::new(
                        StagingErrorKind::CleanupRefused,
                        format!(
                            "unexpected symlink, junction, or reparse point encountered at {rel_path:?}"
                        ),
                    ));
                }
                ReparseCleanupPolicy::UnlinkWithoutTraversing => {
                    unlink_reparse_entry_without_following(&entry_path, &meta, &rel_path)?;
                    stats.unlinked_reparse_points += 1;
                    stats.reparse_relative_paths.push(rel_path);
                    continue;
                }
            }
        }

        if meta.is_dir() {
            remove_dir_contents_safely(&entry_path, &rel_path, depth + 1, reparse_policy, stats)?;
            fs::remove_dir(&entry_path).map_err(|err| {
                StagingError::with_io(
                    StagingErrorKind::CleanupRefused,
                    format!("failed to remove directory {rel_path:?}"),
                    &err,
                )
            })?;
            stats.removed_dirs += 1;
        } else {
            remove_regular_file(&entry_path, &meta, &rel_path)?;
            stats.removed_files += 1;
        }
    }

    Ok(())
}

fn unlink_reparse_entry_without_following(
    path: &Path,
    meta: &Metadata,
    rel_path: &str,
) -> Result<(), StagingError> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            // `RemoveDirectoryW` removes a Windows NTFS junction or directory symlink entry
            // without traversing or deleting anything inside the link target.
            fs::remove_dir(path).map_err(|err| {
                StagingError::with_io(
                    StagingErrorKind::CleanupRefused,
                    format!("failed to unlink directory reparse point {rel_path:?}"),
                    &err,
                )
            })?;
        } else {
            fs::remove_file(path).map_err(|err| {
                StagingError::with_io(
                    StagingErrorKind::CleanupRefused,
                    format!("failed to unlink file reparse point {rel_path:?}"),
                    &err,
                )
            })?;
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = meta;
        fs::remove_file(path).map_err(|err| {
            StagingError::with_io(
                StagingErrorKind::CleanupRefused,
                format!("failed to unlink symlink {rel_path:?}"),
                &err,
            )
        })
    }
}

fn remove_regular_file(path: &Path, meta: &Metadata, rel_path: &str) -> Result<(), StagingError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            // Re-verify non-reparse regular file before clearing read-only attribute.
            let latest = fs::symlink_metadata(path).map_err(|stat_err| {
                StagingError::with_io(
                    StagingErrorKind::CleanupRefused,
                    format!("failed to re-stat file {rel_path:?} during cleanup"),
                    &stat_err,
                )
            })?;
            if is_reparse_or_symlink(&latest) || !latest.is_file() {
                return Err(StagingError::new(
                    StagingErrorKind::CleanupRefused,
                    format!("entry {rel_path:?} became a reparse point or non-file during cleanup"),
                ));
            }
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                fs::set_permissions(path, perms).map_err(|perm_err| {
                    StagingError::with_io(
                        StagingErrorKind::CleanupRefused,
                        format!("failed to clear readonly permission on {rel_path:?}"),
                        &perm_err,
                    )
                })?;
                fs::remove_file(path).map_err(|retry_err| {
                    StagingError::with_io(
                        StagingErrorKind::CleanupRefused,
                        format!("failed to remove file {rel_path:?}"),
                        &retry_err,
                    )
                })
            } else {
                Err(StagingError::with_io(
                    StagingErrorKind::CleanupRefused,
                    format!("permission denied removing file {rel_path:?}"),
                    &err,
                ))
            }
        }
        Err(err) => Err(StagingError::with_io(
            StagingErrorKind::CleanupRefused,
            format!("failed to remove file {rel_path:?}"),
            &err,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("up024_unit_{label}_{pid}_{nanos}"));
        fs::create_dir(&dir).expect("create unit temp dir");
        dir
    }

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn partial_preparation_failure_rolls_back_only_newly_created_directories() {
        let guard = TempCleanup(unique_temp_dir("rollback"));
        let manager = StagingManager::new(StagingConfig::new(&guard.0)).expect("init manager");

        let sibling = manager
            .prepare_run("run_existing")
            .expect("prepare sibling");
        let marker = sibling.input_artifacts_root().join("keep.txt");
        fs::write(&marker, b"preserve-me").expect("write sibling marker");

        let err = manager
            .prepare_run_with_hook("run_partial", |step| {
                if step == PrepareStep::Artifacts {
                    return Err(StagingError::new(
                        StagingErrorKind::IoError,
                        "simulated failure after artifacts dir creation",
                    ));
                }
                Ok(())
            })
            .expect_err("partial failure must return error");
        assert_eq!(err.kind(), StagingErrorKind::IoError);

        assert!(
            !manager.staging_root().join("run_partial").exists(),
            "partially created run dir must be rolled back completely"
        );
        assert_eq!(
            fs::read(&marker).expect("sibling marker intact"),
            b"preserve-me"
        );
    }

    #[test]
    fn partial_preparation_rollback_failure_surfaces_error_without_touching_siblings() {
        let guard = TempCleanup(unique_temp_dir("rollback_fail"));
        let manager = StagingManager::new(StagingConfig::new(&guard.0)).expect("init manager");

        let sibling = manager.prepare_run("run_sibling").expect("prepare sibling");
        let sibling_marker = sibling.output_root.join("keep.json");
        fs::write(&sibling_marker, b"{}").expect("write sibling file");

        let err = manager
            .prepare_run_with_hook("run_broken", |step| {
                if step == PrepareStep::Input {
                    // Dropping an unexpected file inside the newly created `input` dir makes
                    // `remove_dir` fail cleanly during LIFO rollback so we verify reporting.
                    let blocker = manager.staging_root().join("run_broken/input/blocker.txt");
                    fs::write(blocker, b"block-rmdir").expect("write rollback blocker");
                    return Err(StagingError::new(
                        StagingErrorKind::IoError,
                        "simulated failure mid-creation",
                    ));
                }
                Ok(())
            })
            .expect_err("rollback failure must be reported");

        assert_eq!(err.kind(), StagingErrorKind::PartialRollbackFailed);
        assert_eq!(
            fs::read(&sibling_marker).expect("sibling output intact"),
            b"{}"
        );
    }
}
