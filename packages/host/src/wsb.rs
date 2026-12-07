//! Secure, deterministic Windows Sandbox (`.wsb`) configuration generator (UP-025).
//!
//! Emits a minimal, hardened `.wsb` XML configuration from a verified [`PreparedStaging`] handle
//! owned by a [`StagingManager`], without launching Windows Sandbox, spawning subprocesses,
//! performing network operations, or accepting caller-supplied commands or XML fragments.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::path::{
    check_single_dir_no_reparse, has_control_char, is_reparse_or_symlink,
    is_reserved_windows_device_name, WINDOWS_INVALID_CHARS,
};
#[cfg(windows)]
use crate::path::{ensure_local_drive, OsStrWideLen};
use crate::staging::{
    InitialStagingError, PreparedStaging, StagingManager, VerifiedInitialStaging,
};

/// Canonical filename written inside `<run-root>/` for a Windows Sandbox configuration.
pub const WSB_FILE_NAME: &str = "sandbox.wsb";

/// Fixed guest mount point for the read-only per-run input staging directory.
pub const GUEST_INPUT_FOLDER: &str = r"C:\UpgradeProof\Input";

/// Fixed guest mount point for the writable per-run output staging directory.
pub const GUEST_OUTPUT_FOLDER: &str = r"C:\UpgradeProof\Output";

/// Fixed internally authored guest logon command invoking the future UP-026 bootstrap script.
pub const GUEST_LOGON_COMMAND: &str = r#"powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\UpgradeProof\Input\scripts\Start-UpgradeProofGuest.ps1""#;

/// Maximum UTF-16 code unit count permitted for standard non-extended Win32 directory paths.
#[cfg(windows)]
const MAX_WSB_HOST_PATH_UTF16_LEN: usize = 247;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Categorized failure reasons for `.wsb` configuration validation, rendering, and emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsbErrorKind {
    /// Invalid run identifier on the supplied `PreparedStaging`.
    InvalidRunId,
    /// The `StagingManager`'s canonical roots changed identity or disappeared.
    RootChanged,
    /// `PreparedStaging` paths do not match the supplied `StagingManager`'s canonical run layout.
    OwnershipMismatch,
    /// Guest lifecycle state is not `NeverStarted`.
    InvalidLifecycleState,
    /// Required staging directories (`run_root`, `input`, `input/artifacts`, `input/scripts`, `output`)
    /// are missing or not ordinary directories.
    InvalidLayout,
    /// Symlink, NTFS junction, Windows reparse point, or canonical containment escape detected.
    PathEscape,
    /// Per-run `output/` directory is non-empty prior to initial configuration generation.
    NonEmptyOutput,
    /// Host mapping path cannot be represented safely as an absolute local `.wsb` `<HostFolder>`.
    UnsafeHostPath,
    /// Destination `sandbox.wsb` already exists (regular file, directory, symlink, or reparse point).
    AlreadyExists,
    /// Filesystem I/O failure during `.wsb` validation, temporary creation, or publish.
    IoError,
}

/// Structured, sanitized error returned by [`WsbGenerator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsbError {
    kind: WsbErrorKind,
    message: String,
    io_kind: Option<io::ErrorKind>,
}

impl WsbError {
    /// Creates a structured WSB error without an underlying `io::ErrorKind`.
    #[must_use]
    pub fn new(kind: WsbErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            io_kind: None,
        }
    }

    /// Creates a structured WSB error preserving only the sanitized `std::io::ErrorKind`.
    #[must_use]
    pub fn with_io(kind: WsbErrorKind, message: impl Into<String>, err: &io::Error) -> Self {
        Self {
            kind,
            message: format!("{}: {}", message.into(), err.kind()),
            io_kind: Some(err.kind()),
        }
    }

    /// Returns the error category.
    #[must_use]
    pub const fn kind(&self) -> WsbErrorKind {
        self.kind
    }

    /// Returns the sanitized, human-readable failure reason.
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

impl fmt::Display for WsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for WsbError {}

impl From<InitialStagingError> for WsbError {
    fn from(err: InitialStagingError) -> Self {
        match err {
            InitialStagingError::InvalidRunId(msg) => Self::new(WsbErrorKind::InvalidRunId, msg),
            InitialStagingError::RootChanged(msg) => Self::new(WsbErrorKind::RootChanged, msg),
            InitialStagingError::OwnershipMismatch(msg) => {
                Self::new(WsbErrorKind::OwnershipMismatch, msg)
            }
            InitialStagingError::InvalidLifecycleState(msg) => {
                Self::new(WsbErrorKind::InvalidLifecycleState, msg)
            }
            InitialStagingError::InvalidLayout(msg) => Self::new(WsbErrorKind::InvalidLayout, msg),
            InitialStagingError::PathEscape(msg) => Self::new(WsbErrorKind::PathEscape, msg),
            InitialStagingError::NonEmptyOutput(msg) => {
                Self::new(WsbErrorKind::NonEmptyOutput, msg)
            }
            InitialStagingError::IoError(msg, Some(kind)) => {
                let io_err = io::Error::from(kind);
                Self::with_io(WsbErrorKind::IoError, msg, &io_err)
            }
            InitialStagingError::IoError(msg, None) => Self::new(WsbErrorKind::IoError, msg),
        }
    }
}

/// Result returned by [`WsbGenerator::write`] after safely publishing `<run-root>/sandbox.wsb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedWsb {
    /// Validated external run identifier.
    pub run_id: String,
    /// Canonical destination path `<run-root>/sandbox.wsb` written by this call.
    pub path: PathBuf,
    /// Deterministic UTF-8 XML content written to `path`.
    pub xml: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WriteStep {
    AfterTempCreate,
    BeforeRevalidate,
    BeforePublish,
}

/// Generator for hardened, deterministic Windows Sandbox `.wsb` configurations.
#[derive(Debug, Clone, Copy, Default)]
pub struct WsbGenerator;

impl WsbGenerator {
    /// Validates `staged` against `manager` and renders deterministic `.wsb` XML in memory
    /// without writing files or launching Windows Sandbox.
    pub fn render(manager: &StagingManager, staged: &PreparedStaging) -> Result<String, WsbError> {
        let (_verified, xml) = validate_and_render(manager, staged)?;
        Ok(xml)
    }

    /// Validates `staged` against `manager`, renders deterministic `.wsb` XML, and writes
    /// `<run-root>/sandbox.wsb` using non-overwriting atomic publish semantics.
    pub fn write(
        manager: &StagingManager,
        staged: &PreparedStaging,
    ) -> Result<GeneratedWsb, WsbError> {
        Self::write_with_hook(manager, staged, |_, _| Ok(()))
    }

    pub(crate) fn write_with_hook<F>(
        manager: &StagingManager,
        staged: &PreparedStaging,
        mut hook: F,
    ) -> Result<GeneratedWsb, WsbError>
    where
        F: FnMut(WriteStep, &Path) -> Result<(), WsbError>,
    {
        let (verified, xml) = validate_and_render(manager, staged)?;
        let wsb_path = verified.run_root.join(WSB_FILE_NAME);
        ensure_destination_absent(&wsb_path)?;

        // Re-verify `run_root` immediately before creating the temporary file inside it.
        check_run_root_not_reparse(&verified.run_root)?;
        let (temp_path, mut temp_file) = create_unique_temp_file(&verified.run_root)?;

        let result = (|| -> Result<(), WsbError> {
            hook(WriteStep::AfterTempCreate, &temp_path)?;

            temp_file.write_all(xml.as_bytes()).map_err(|err| {
                WsbError::with_io(
                    WsbErrorKind::IoError,
                    "failed to write WSB configuration bytes to temporary file",
                    &err,
                )
            })?;
            temp_file.sync_all().map_err(|err| {
                WsbError::with_io(
                    WsbErrorKind::IoError,
                    "failed to sync temporary WSB configuration file",
                    &err,
                )
            })?;
            drop(temp_file);

            hook(WriteStep::BeforeRevalidate, &temp_path)?;

            // Revalidate staging roots, layout, lifecycle, emptiness, and destination absence
            // immediately before publishing so stale/tampered state fails closed.
            let (reverified, re_xml) = validate_and_render(manager, staged)?;
            if reverified.run_root != verified.run_root || re_xml != xml {
                return Err(WsbError::new(
                    WsbErrorKind::OwnershipMismatch,
                    "verified staging layout changed before WSB publish",
                ));
            }
            let re_wsb_path = reverified.run_root.join(WSB_FILE_NAME);
            ensure_destination_absent(&re_wsb_path)?;

            hook(WriteStep::BeforePublish, &temp_path)?;

            publish_new_file_no_overwrite(&temp_path, &re_wsb_path)?;
            Ok(())
        })();

        match result {
            Ok(()) => Ok(GeneratedWsb {
                run_id: verified.run_id,
                path: wsb_path,
                xml,
            }),
            Err(primary_err) => {
                if let Err(rollback_err) = rollback_temp_file(&temp_path) {
                    return Err(WsbError::new(
                        WsbErrorKind::IoError,
                        format!(
                            "WSB write failed ({}); temporary file rollback also failed ({})",
                            primary_err.message(),
                            rollback_err.message()
                        ),
                    ));
                }
                Err(primary_err)
            }
        }
    }
}

fn validate_and_render(
    manager: &StagingManager,
    staged: &PreparedStaging,
) -> Result<(VerifiedInitialStaging, String), WsbError> {
    // Reject tampered or extended-length public handle paths explicitly before path normalization
    // or ownership equivalence masks verbatim prefixes or trailing non-canonical components.
    validate_wsb_host_path(&staged.run_root)?;
    validate_wsb_host_path(&staged.input_root)?;
    validate_wsb_host_path(&staged.output_root)?;

    let verified = manager.verify_initial_staging_for_wsb(staged)?;

    let input_str = validate_wsb_host_path(&verified.input_root)?;
    let output_str = validate_wsb_host_path(&verified.output_root)?;
    let _run_str = validate_wsb_host_path(&verified.run_root)?;

    let xml = render_wsb_xml(&input_str, &output_str);
    Ok((verified, xml))
}

/// Validates that `path` is a canonical absolute local directory path safe to embed inside a `.wsb`
/// `<HostFolder>` element.
///
/// Rejects relative paths, UNC paths, network drives, NT device/verbatim (`\\?\`, `\\.\`) paths
/// without stripping prefixes, control characters, traversal components, and paths exceeding
/// standard Win32 directory bounds.
pub(crate) fn validate_wsb_host_path(path: &Path) -> Result<String, WsbError> {
    let raw = path.to_str().ok_or_else(|| {
        WsbError::new(
            WsbErrorKind::UnsafeHostPath,
            "host mapping path must be valid UTF-8",
        )
    })?;

    if raw.is_empty() || raw.trim().is_empty() {
        return Err(WsbError::new(
            WsbErrorKind::UnsafeHostPath,
            "host mapping path must not be empty or whitespace-only",
        ));
    }
    if raw != raw.trim() {
        return Err(WsbError::new(
            WsbErrorKind::UnsafeHostPath,
            "host mapping path must not have leading or trailing whitespace",
        ));
    }
    if has_control_char(raw) {
        return Err(WsbError::new(
            WsbErrorKind::UnsafeHostPath,
            "host mapping path must not contain control characters",
        ));
    }
    if raw.chars().any(|ch| WINDOWS_INVALID_CHARS.contains(&ch)) {
        return Err(WsbError::new(
            WsbErrorKind::UnsafeHostPath,
            "host mapping path contains disallowed Windows path characters",
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(WsbError::new(
            WsbErrorKind::UnsafeHostPath,
            "UNC, NT device, and \\\\?\\ extended-length paths are forbidden in .wsb mappings",
        ));
    }
    if !path.is_absolute() {
        return Err(WsbError::new(
            WsbErrorKind::UnsafeHostPath,
            "host mapping path must be an absolute local path",
        ));
    }

    #[cfg(windows)]
    {
        if raw.len() >= 3 && raw.contains('/') {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "Windows .wsb host mapping paths must use canonical backslashes",
            ));
        }

        let mut components = path.components();
        let drive = match (components.next(), components.next()) {
            (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => match prefix.kind() {
                Prefix::Disk(drive) => drive,
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_)
                | Prefix::VerbatimDisk(_) => {
                    return Err(WsbError::new(
                        WsbErrorKind::UnsafeHostPath,
                        "host mapping path must use a standard local drive path (UNC/device/verbatim prefixes are forbidden)",
                    ));
                }
            },
            _ => {
                return Err(WsbError::new(
                    WsbErrorKind::UnsafeHostPath,
                    "host mapping path must begin with a local drive letter and root backslash",
                ));
            }
        };

        ensure_local_drive(drive)
            .map_err(|err| WsbError::new(WsbErrorKind::UnsafeHostPath, err.message().to_owned()))?;

        if path.as_os_str().encode_wide_len() > MAX_WSB_HOST_PATH_UTF16_LEN {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path exceeds Win32 standard directory path length limit",
            ));
        }

        let after_drive = &raw[3..];
        if after_drive.is_empty() {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "drive root paths must never be mapped into Windows Sandbox",
            ));
        }
        if after_drive.ends_with(['\\', '/']) {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path must not end with a trailing separator",
            ));
        }

        validate_segments(after_drive, ['\\', '/'])?;
    }

    #[cfg(not(windows))]
    {
        if raw.contains('\\') || raw.contains(':') {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path contains Windows-unsafe backslash or colon syntax",
            ));
        }
        let mut components = path.components();
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path must start at filesystem root",
            ));
        }
        let after_root = &raw[1..];
        if after_root.is_empty() {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "filesystem root paths must never be mapped into Windows Sandbox",
            ));
        }
        if after_root.ends_with('/') {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path must not end with a trailing separator",
            ));
        }

        validate_segments(after_root, ['/'])?;
    }

    Ok(raw.to_owned())
}

fn validate_segments<const N: usize>(rest: &str, seps: [char; N]) -> Result<(), WsbError> {
    for seg in rest.split(seps) {
        if seg.is_empty() {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path must not contain empty segments",
            ));
        }
        if seg == "." || seg == ".." {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path must not contain '.' or '..' components",
            ));
        }
        if seg.contains(':') {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path segments must not contain ':'",
            ));
        }
        if seg.ends_with(char::is_whitespace) || seg.ends_with('.') {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path segments must not end with whitespace or a dot",
            ));
        }
        if is_reserved_windows_device_name(seg) {
            return Err(WsbError::new(
                WsbErrorKind::UnsafeHostPath,
                "host mapping path must not contain a reserved Windows device name",
            ));
        }
    }
    Ok(())
}

/// Escapes XML predefined text-node entities (`&`, `<`, `>`, `"`, `'`) without raw pass-through.
pub(crate) fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_wsb_xml(input_host_path: &str, output_host_path: &str) -> String {
    let escaped_input = escape_xml_text(input_host_path);
    let escaped_output = escape_xml_text(output_host_path);
    let escaped_guest_input = escape_xml_text(GUEST_INPUT_FOLDER);
    let escaped_guest_output = escape_xml_text(GUEST_OUTPUT_FOLDER);
    let escaped_logon_cmd = escape_xml_text(GUEST_LOGON_COMMAND);

    // ProtectedClient stays explicitly `Disable` for the initial MVP profile until
    // validated against the actual sample upgrade workflow on a supported Windows host.
    // MemoryInMB is omitted rather than derived from an unvalidated host memory formula.
    format!(
        "<Configuration>\n\
         \x20\x20<vGPU>Disable</vGPU>\n\
         \x20\x20<Networking>Disable</Networking>\n\
         \x20\x20<AudioInput>Disable</AudioInput>\n\
         \x20\x20<VideoInput>Disable</VideoInput>\n\
         \x20\x20<ClipboardRedirection>Disable</ClipboardRedirection>\n\
         \x20\x20<PrinterRedirection>Disable</PrinterRedirection>\n\
         \x20\x20<ProtectedClient>Disable</ProtectedClient>\n\
         \x20\x20<MappedFolders>\n\
         \x20\x20\x20\x20<MappedFolder>\n\
         \x20\x20\x20\x20\x20\x20<HostFolder>{escaped_input}</HostFolder>\n\
         \x20\x20\x20\x20\x20\x20<SandboxFolder>{escaped_guest_input}</SandboxFolder>\n\
         \x20\x20\x20\x20\x20\x20<ReadOnly>true</ReadOnly>\n\
         \x20\x20\x20\x20</MappedFolder>\n\
         \x20\x20\x20\x20<MappedFolder>\n\
         \x20\x20\x20\x20\x20\x20<HostFolder>{escaped_output}</HostFolder>\n\
         \x20\x20\x20\x20\x20\x20<SandboxFolder>{escaped_guest_output}</SandboxFolder>\n\
         \x20\x20\x20\x20\x20\x20<ReadOnly>false</ReadOnly>\n\
         \x20\x20\x20\x20</MappedFolder>\n\
         \x20\x20</MappedFolders>\n\
         \x20\x20<LogonCommand>\n\
         \x20\x20\x20\x20<Command>{escaped_logon_cmd}</Command>\n\
         \x20\x20</LogonCommand>\n\
         </Configuration>\n"
    )
}

fn check_run_root_not_reparse(run_root: &Path) -> Result<(), WsbError> {
    check_single_dir_no_reparse(run_root, crate::error::StagingErrorKind::TargetNotFound).map_err(
        |err| match err.kind() {
            crate::error::StagingErrorKind::PathEscape => WsbError::new(
                WsbErrorKind::PathEscape,
                "run_root directory is a symlink, junction, or reparse point",
            ),
            crate::error::StagingErrorKind::TargetNotFound => WsbError::new(
                WsbErrorKind::InvalidLayout,
                "run_root directory is missing or not a directory",
            ),
            _ => WsbError::new(
                WsbErrorKind::IoError,
                "failed to inspect run_root directory",
            ),
        },
    )
}

fn ensure_destination_absent(wsb_path: &Path) -> Result<(), WsbError> {
    match fs::symlink_metadata(wsb_path) {
        Ok(_meta) => Err(WsbError::new(
            WsbErrorKind::AlreadyExists,
            "sandbox.wsb already exists and will never be overwritten",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(WsbError::with_io(
            WsbErrorKind::IoError,
            "failed to inspect destination sandbox.wsb path",
            &err,
        )),
    }
}

fn create_unique_temp_file(run_root: &Path) -> Result<(PathBuf, fs::File), WsbError> {
    let pid = std::process::id();
    for _attempt in 0..16 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = run_root.join(format!(".sandbox.wsb.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(WsbError::with_io(
                    WsbErrorKind::IoError,
                    "failed to create temporary WSB configuration file",
                    &err,
                ));
            }
        }
    }
    Err(WsbError::new(
        WsbErrorKind::IoError,
        "failed to allocate unique temporary WSB configuration filename",
    ))
}

fn publish_new_file_no_overwrite(temp_path: &Path, dest_path: &Path) -> Result<(), WsbError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }

        let src_wide: Vec<u16> = temp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_wide: Vec<u16> = dest_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `src_wide` and `dst_wide` are valid NUL-terminated UTF-16 strings.
        // Passing `dw_flags = 0` (omitting `MOVEFILE_REPLACE_EXISTING`) guarantees Windows refuses
        // to overwrite any pre-existing file, directory, symlink, or reparse point at `dest_path`.
        let ok = unsafe { MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), 0) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists
                || matches!(err.raw_os_error(), Some(80 | 183))
            {
                return Err(WsbError::new(
                    WsbErrorKind::AlreadyExists,
                    "sandbox.wsb already exists and will never be overwritten",
                ));
            }
            return Err(WsbError::with_io(
                WsbErrorKind::IoError,
                "failed to publish sandbox.wsb atomically without overwrite",
                &err,
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        fs::hard_link(temp_path, dest_path).map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                WsbError::new(
                    WsbErrorKind::AlreadyExists,
                    "sandbox.wsb already exists and will never be overwritten",
                )
            } else {
                WsbError::with_io(
                    WsbErrorKind::IoError,
                    "failed to publish sandbox.wsb atomically without overwrite",
                    &err,
                )
            }
        })?;
        fs::remove_file(temp_path).map_err(|err| {
            WsbError::with_io(
                WsbErrorKind::IoError,
                "published sandbox.wsb but failed to remove temporary file",
                &err,
            )
        })
    }
}

fn rollback_temp_file(temp_path: &Path) -> Result<(), WsbError> {
    match fs::symlink_metadata(temp_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_file() {
                return Err(WsbError::new(
                    WsbErrorKind::PathEscape,
                    "temporary WSB file became a symlink, reparse point, or non-file before rollback",
                ));
            }
            fs::remove_file(temp_path).map_err(|err| {
                WsbError::with_io(
                    WsbErrorKind::IoError,
                    "failed to remove temporary WSB file during rollback",
                    &err,
                )
            })
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(WsbError::with_io(
            WsbErrorKind::IoError,
            "failed to inspect temporary WSB file during rollback",
            &err,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staging::StagingConfig;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let pid = std::process::id();
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("up025_unit_{label}_{pid}_{nanos}_{seq}"));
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
    fn xml_text_escaping_escapes_all_required_special_characters() {
        let raw = r#"C:\R&D\app<v2>'s "quoted">path"#;
        let escaped = escape_xml_text(raw);
        assert_eq!(
            escaped,
            "C:\\R&amp;D\\app&lt;v2&gt;&apos;s &quot;quoted&quot;&gt;path"
        );
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('"'));
        assert!(!escaped.contains('\''));

        let injection = r"C:\safe</HostFolder><Networking>Enable</Networking><HostFolder>C:\";
        let xml = render_wsb_xml(injection, r"C:\safe\output");
        assert!(xml.contains("<Networking>Disable</Networking>"));
        assert!(!xml.contains("<Networking>Enable</Networking>"));
        assert!(xml.contains("&lt;/HostFolder&gt;&lt;Networking&gt;Enable&lt;/Networking&gt;"));
    }

    #[test]
    fn host_path_validation_rejects_unc_device_extended_and_drive_roots() {
        let bad_paths = [
            "",
            "   ",
            "relative/input",
            r".\input",
            r"..\input",
            r"\\server\share\run\input",
            "//server/share/run/input",
            r"\\.\PhysicalDrive0",
            r"\\.\C:\runs\r1\input",
            r"\\?\C:\runs\r1\input",
            r"\\?\UNC\server\share\input",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\input",
            r"C:\",
            r"C:\runs\r1\input\",
            r"C:\runs\r1\.\input",
            r"C:\runs\r1\..\r2\input",
            r"C:\runs\r1\input:stream",
            "C:\\runs\\r1\0input",
            r"C:\runs\CON\input",
            r"C:\runs\r1\input.",
        ];

        for raw in bad_paths {
            let err = validate_wsb_host_path(Path::new(raw))
                .expect_err(&format!("must reject unsafe path {raw:?}"));
            assert_eq!(err.kind(), WsbErrorKind::UnsafeHostPath);
            assert!(
                !err.message().contains(raw) || raw.trim().is_empty(),
                "error message must not echo raw filesystem paths: {}",
                err.message()
            );
        }

        #[cfg(windows)]
        {
            let over_limit = format!(r"C:\{}\input", "a".repeat(250));
            let err = validate_wsb_host_path(Path::new(&over_limit))
                .expect_err("must reject >= 248 UTF-16 Windows directory paths");
            assert_eq!(err.kind(), WsbErrorKind::UnsafeHostPath);

            let valid = validate_wsb_host_path(Path::new(r"C:\UpgradeProof\runs\r1\input"))
                .expect("valid local drive path");
            assert_eq!(valid, r"C:\UpgradeProof\runs\r1\input");
        }
    }

    #[test]
    fn write_rollback_removes_only_temp_file_and_preserves_preexisting_files() {
        let guard = TempCleanup(unique_temp_dir("write_rollback"));
        let manager = StagingManager::new(StagingConfig::new(&guard.0)).expect("init manager");
        let staged = manager.prepare_run("run_wsb_rb").expect("prepare run");
        let sibling = manager
            .prepare_run("run_wsb_sibling")
            .expect("prepare sibling");

        let pre_artifact = staged.input_artifacts_root().join("installer.exe");
        let pre_note = staged.run_root.join("host-note.txt");
        let sibling_wsb = sibling.run_root.join(WSB_FILE_NAME);
        fs::write(&pre_artifact, b"binary-bytes").expect("write pre_artifact");
        fs::write(&pre_note, b"keep-me").expect("write pre_note");
        fs::write(&sibling_wsb, b"<KeepSibling/>").expect("write sibling wsb");

        let mut observed_temp: Option<PathBuf> = None;
        let err = WsbGenerator::write_with_hook(&manager, &staged, |step, temp| {
            if step == WriteStep::BeforePublish {
                observed_temp = Some(temp.to_path_buf());
                assert!(temp.is_file(), "temp file should exist prior to publish");
                return Err(WsbError::new(
                    WsbErrorKind::IoError,
                    "simulated failure prior to publish",
                ));
            }
            Ok(())
        })
        .expect_err("simulated failure must fail closed");
        assert_eq!(err.kind(), WsbErrorKind::IoError);

        let temp_path = observed_temp.expect("hook saw temp path");
        assert!(
            !temp_path.exists(),
            "temporary file created by failed attempt must be rolled back"
        );
        assert!(
            !staged.run_root.join(WSB_FILE_NAME).exists(),
            "failed write must never leave partial or final sandbox.wsb"
        );
        assert_eq!(fs::read(&pre_artifact).unwrap(), b"binary-bytes");
        assert_eq!(fs::read(&pre_note).unwrap(), b"keep-me");
        assert_eq!(fs::read(&sibling_wsb).unwrap(), b"<KeepSibling/>");
    }

    #[test]
    fn publish_race_never_overwrites_newly_appeared_destination_and_rolls_back_temp() {
        let guard = TempCleanup(unique_temp_dir("publish_race"));
        let manager = StagingManager::new(StagingConfig::new(&guard.0)).expect("init manager");
        let staged = manager.prepare_run("run_wsb_race").expect("prepare run");
        let final_wsb = staged.run_root.join(WSB_FILE_NAME);

        let mut observed_temp: Option<PathBuf> = None;
        let err = WsbGenerator::write_with_hook(&manager, &staged, |step, temp| {
            if step == WriteStep::BeforePublish {
                observed_temp = Some(temp.to_path_buf());
                fs::write(&final_wsb, b"<RacedExisting/>").expect("simulate racing destination");
            }
            Ok(())
        })
        .expect_err("publish must never overwrite racing destination");
        assert_eq!(err.kind(), WsbErrorKind::AlreadyExists);

        let temp_path = observed_temp.expect("hook saw temp path");
        assert!(!temp_path.exists(), "temp file must be rolled back");
        assert_eq!(fs::read(&final_wsb).unwrap(), b"<RacedExisting/>");
    }
}
