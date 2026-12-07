//! Run ID validation, safe relative-path validation, root checks, and confined path resolution.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use crate::error::{StagingError, StagingErrorKind};

/// Minimum allowed run ID length aligned with UpgradeProof domain identifiers.
pub const MIN_RUN_ID_LEN: usize = 2;

/// Default maximum allowed run ID length aligned with UpgradeProof domain identifiers.
pub const DEFAULT_MAX_RUN_ID_LEN: usize = 64;

/// Default maximum allowed relative path length aligned with `upgradeproof.security.paths`.
pub const DEFAULT_MAX_RELATIVE_PATH_LEN: usize = 260;

pub(crate) const WINDOWS_INVALID_CHARS: [char; 6] = ['<', '>', '"', '|', '?', '*'];

const WINDOWS_RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Validated UpgradeProof run identifier safe for single-segment directory creation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedRunId(String);

impl ValidatedRunId {
    /// Returns the validated run ID string unchanged (never silently rewritten).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ValidatedRunId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ValidatedRunId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lexically validated relative path normalized to forward-slash POSIX segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SafeRelativePath {
    normalized_posix: String,
    segments: Vec<String>,
}

impl SafeRelativePath {
    /// Normalized forward-slash relative path string.
    #[must_use]
    pub fn as_posix(&self) -> &str {
        &self.normalized_posix
    }

    /// Validated individual path components.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Appends validated segments onto `root` (caller must still validate disk confinement).
    #[must_use]
    pub fn join_under(&self, root: &Path) -> PathBuf {
        let mut out = root.to_path_buf();
        for seg in &self.segments {
            out.push(seg);
        }
        out
    }
}

pub(crate) fn is_reserved_windows_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    WINDOWS_RESERVED_NAMES.contains(&upper.as_str())
}

pub(crate) fn has_control_char(value: &str) -> bool {
    value
        .chars()
        .any(|ch| (ch as u32) < 32 || (ch as u32) == 127)
}

/// Validates an external run ID strictly without rewriting it.
///
/// Aligns with UpgradeProof's `validate_identifier()` convention (`2..=64` ASCII chars matching
/// `^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$` without `..`), and additionally rejects trailing dots and
/// Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, with or
/// without suffixes after `.`).
pub fn validate_run_id(raw: &str, max_len: usize) -> Result<ValidatedRunId, StagingError> {
    if max_len < MIN_RUN_ID_LEN {
        return Err(StagingError::new(
            StagingErrorKind::InvalidConfig,
            format!("max_run_id_len ({max_len}) must be at least {MIN_RUN_ID_LEN}"),
        ));
    }
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not be empty or whitespace-only",
        ));
    }
    if raw != raw.trim() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not contain leading or trailing whitespace",
        ));
    }
    if has_control_char(raw) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not contain control characters",
        ));
    }
    if raw.starts_with(['/', '\\']) || raw.contains(['/', '\\']) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not contain path separators",
        ));
    }
    if raw.contains(':') {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not contain drive prefixes or alternate data stream ':' syntax",
        ));
    }
    if raw.contains("..") || raw == "." {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not contain traversal segments",
        ));
    }
    if raw.ends_with('.') {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not end with a dot",
        ));
    }

    let char_len = raw.chars().count();
    if char_len < MIN_RUN_ID_LEN || char_len > max_len {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            format!("run_id length ({char_len}) must be between {MIN_RUN_ID_LEN} and {max_len}"),
        ));
    }

    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not be empty",
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must start with an ASCII letter or digit",
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id may contain only ASCII letters, digits, '.', '_', and '-'",
        ));
    }

    if is_reserved_windows_device_name(raw) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRunId,
            "run_id must not use a reserved Windows device name",
        ));
    }

    Ok(ValidatedRunId(raw.to_owned()))
}

/// Validates a relative path lexically against traversal, UNC, NT device, ADS, and Windows hazards.
///
/// Lexical validation is necessary but not sufficient on disk. Use [`resolve_confined_path`]
/// (or [`crate::StagingManager::resolve_input_path`] / [`crate::StagingManager::resolve_output_path`])
/// to enforce symlink, junction, reparse-point, and canonical confinement checks.
pub fn validate_relative_path(raw: &str, max_len: usize) -> Result<SafeRelativePath, StagingError> {
    if max_len == 0 {
        return Err(StagingError::new(
            StagingErrorKind::InvalidConfig,
            "max_relative_path_len must be at least 1",
        ));
    }
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRelativePath,
            "relative path must not be empty or whitespace-only",
        ));
    }
    let char_len = raw.chars().count();
    if char_len > max_len {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRelativePath,
            format!("relative path length ({char_len}) exceeds maximum {max_len}"),
        ));
    }
    if raw != raw.trim() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRelativePath,
            "relative path must not have leading or trailing whitespace",
        ));
    }
    if has_control_char(raw) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRelativePath,
            "relative path must not contain control characters",
        ));
    }
    if let Some(bad) = raw.chars().find(|ch| WINDOWS_INVALID_CHARS.contains(ch)) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRelativePath,
            format!("relative path contains disallowed character {bad:?}"),
        ));
    }
    if raw.starts_with(['/', '\\']) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRelativePath,
            "absolute, root-relative, UNC, and NT device paths are forbidden",
        ));
    }
    if raw.contains(':') {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRelativePath,
            "drive prefixes and NTFS alternate data stream ':' syntax are forbidden",
        ));
    }

    let mut segments = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRelativePath,
                "relative path must not contain empty segments or trailing slashes",
            ));
        }
        if seg == "." || seg == ".." {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRelativePath,
                format!("unsafe path segment {seg:?} is forbidden"),
            ));
        }
        if seg.ends_with(char::is_whitespace) || seg.ends_with('.') {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRelativePath,
                format!("segment {seg:?} must not end with whitespace or a dot"),
            ));
        }
        if is_reserved_windows_device_name(seg) {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRelativePath,
                format!("segment {seg:?} uses a reserved Windows device name"),
            ));
        }
        segments.push(seg.to_owned());
    }

    let normalized_posix = segments.join("/");
    Ok(SafeRelativePath {
        normalized_posix,
        segments,
    })
}

/// Returns `true` if `meta` represents a symlink, Windows NTFS junction, or reparse point.
#[must_use]
pub fn is_reparse_or_symlink(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Validates a caller-supplied `app_data_root` lexically before touching the filesystem.
pub(crate) fn validate_root_lexical(raw: &Path) -> Result<(), StagingError> {
    let raw_str = raw.to_str().ok_or_else(|| {
        StagingError::new(
            StagingErrorKind::InvalidRoot,
            "app_data_root must be valid UTF-8",
        )
    })?;
    if raw_str.is_empty() || raw_str.trim().is_empty() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRoot,
            "app_data_root must not be empty or whitespace-only",
        ));
    }
    if raw_str != raw_str.trim() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRoot,
            "app_data_root must not have leading or trailing whitespace",
        ));
    }
    if has_control_char(raw_str) {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRoot,
            "app_data_root must not contain control characters",
        ));
    }
    if let Some(bad) = raw_str
        .chars()
        .find(|ch| WINDOWS_INVALID_CHARS.contains(ch))
    {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRoot,
            format!("app_data_root contains disallowed character {bad:?}"),
        ));
    }
    if !raw.is_absolute() {
        return Err(StagingError::new(
            StagingErrorKind::InvalidRoot,
            "app_data_root must be an absolute path",
        ));
    }

    #[cfg(windows)]
    {
        if raw_str.starts_with(r"\\") || raw_str.starts_with("//") {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRoot,
                "UNC and NT device/verbatim paths are forbidden for app_data_root",
            ));
        }

        let mut components = raw.components();
        let drive_letter = match (components.next(), components.next()) {
            (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => match prefix.kind() {
                Prefix::Disk(drive) => drive,
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_)
                | Prefix::VerbatimDisk(_) => {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "app_data_root must use a standard local drive path (UNC/device/verbatim prefixes are forbidden)",
                    ));
                }
            },
            _ => {
                return Err(StagingError::new(
                    StagingErrorKind::InvalidRoot,
                    "app_data_root must include a local drive prefix and root directory",
                ));
            }
        };

        win_fs::ensure_local_drive(drive_letter)?;

        // Check raw lexical segments after `X:\` so Rust's `Path::components()` normalization
        // cannot hide trailing `\.`, `\.\`, or double separators.
        let after_drive = &raw_str[3..];
        let trimmed_after_drive = after_drive.strip_suffix(['\\', '/']).unwrap_or(after_drive);
        if !trimmed_after_drive.is_empty() {
            for seg in trimmed_after_drive.split(['\\', '/']) {
                if seg.is_empty() {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "app_data_root must not contain empty path segments",
                    ));
                }
                if seg == "." || seg == ".." {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "app_data_root must not contain '.' or '..' traversal components",
                    ));
                }
            }
        }

        for comp in components {
            match comp {
                Component::Normal(seg) => {
                    let seg_str = seg.to_str().ok_or_else(|| {
                        StagingError::new(
                            StagingErrorKind::InvalidRoot,
                            "app_data_root contains non-UTF-8 segment",
                        )
                    })?;
                    if seg_str.contains(':') {
                        return Err(StagingError::new(
                            StagingErrorKind::InvalidRoot,
                            "app_data_root must not contain ':' in path segments",
                        ));
                    }
                    if seg_str.ends_with(char::is_whitespace) || seg_str.ends_with('.') {
                        return Err(StagingError::new(
                            StagingErrorKind::InvalidRoot,
                            "app_data_root segment must not end with whitespace or a dot",
                        ));
                    }
                    if is_reserved_windows_device_name(seg_str) {
                        return Err(StagingError::new(
                            StagingErrorKind::InvalidRoot,
                            "app_data_root must not contain a reserved Windows device name",
                        ));
                    }
                }
                Component::ParentDir | Component::CurDir => {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "app_data_root must not contain '.' or '..' traversal components",
                    ));
                }
                Component::Prefix(_) | Component::RootDir => {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "unexpected root component inside app_data_root",
                    ));
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        let after_root = &raw_str[1..];
        let trimmed_after_root = after_root.strip_suffix('/').unwrap_or(after_root);
        if !trimmed_after_root.is_empty() {
            for seg in trimmed_after_root.split('/') {
                if seg.is_empty() {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "app_data_root must not contain empty path segments",
                    ));
                }
                if seg == "." || seg == ".." {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "app_data_root must not contain '.' or '..' traversal components",
                    ));
                }
            }
        }

        let mut components = raw.components();
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRoot,
                "app_data_root must start at filesystem root",
            ));
        }
        for comp in components {
            match comp {
                Component::Normal(_) => {}
                Component::ParentDir | Component::CurDir => {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "app_data_root must not contain '.' or '..' traversal components",
                    ));
                }
                Component::Prefix(_) | Component::RootDir => {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "unexpected root component inside app_data_root",
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Inspects an existing directory path (and its existing ancestors on non-macOS hosts) for
/// symlinks, NTFS junctions, and reparse points.
pub(crate) fn inspect_existing_dir_no_reparse(path: &Path) -> Result<(), StagingError> {
    #[cfg(target_os = "macos")]
    {
        // macOS maps `/var -> /private/var` and `/tmp -> /private/tmp` at the OS root.
        // Validate the target directory itself directly on macOS.
        check_single_dir_no_reparse(path, StagingErrorKind::InvalidRoot)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let mut cursor = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::Prefix(prefix) => cursor.push(prefix.as_os_str()),
                Component::RootDir => {
                    cursor.push(comp.as_os_str());
                    check_single_dir_no_reparse(&cursor, StagingErrorKind::InvalidRoot)?;
                }
                Component::Normal(seg) => {
                    cursor.push(seg);
                    check_single_dir_no_reparse(&cursor, StagingErrorKind::InvalidRoot)?;
                }
                Component::ParentDir | Component::CurDir => {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRoot,
                        "traversal component encountered while checking path",
                    ));
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn check_single_dir_no_reparse(
    path: &Path,
    missing_kind: StagingErrorKind,
) -> Result<(), StagingError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            StagingError::new(missing_kind, "directory does not exist")
        } else {
            StagingError::with_io(missing_kind, "failed to inspect directory metadata", &err)
        }
    })?;

    if is_reparse_or_symlink(&meta) {
        return Err(StagingError::new(
            StagingErrorKind::PathEscape,
            "symlink, NTFS junction, or Windows reparse point detected",
        ));
    }
    if !meta.is_dir() {
        return Err(StagingError::new(
            missing_kind,
            "expected a directory but found a non-directory entry",
        ));
    }
    Ok(())
}

/// Canonicalizes an existing path and verifies it resides on a local filesystem (no UNC/device paths).
pub(crate) fn canonicalize_local_path(
    path: &Path,
    missing_kind: StagingErrorKind,
) -> Result<PathBuf, StagingError> {
    let canonical = fs::canonicalize(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            StagingError::new(missing_kind, "target path does not exist")
        } else {
            StagingError::with_io(missing_kind, "failed to canonicalize path", &err)
        }
    })?;

    normalize_canonical_local_path(canonical)
}

pub(crate) fn normalize_canonical_local_path(canonical: PathBuf) -> Result<PathBuf, StagingError> {
    #[cfg(windows)]
    {
        let mut components = canonical.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRoot,
                "canonical Windows path lacked a drive prefix",
            ));
        };
        let drive = match prefix.kind() {
            Prefix::VerbatimDisk(drive) | Prefix::Disk(drive) => drive,
            Prefix::UNC(_, _)
            | Prefix::VerbatimUNC(_, _)
            | Prefix::DeviceNS(_)
            | Prefix::Verbatim(_) => {
                return Err(StagingError::new(
                    StagingErrorKind::InvalidRoot,
                    "canonical path resolved outside local drives (UNC or NT device namespace)",
                ));
            }
        };
        win_fs::ensure_local_drive(drive)?;

        if let Some(stripped) = strip_verbatim_disk_prefix(&canonical) {
            // Only drop `\\?\` when the standard Win32 path stays safely below MAX_PATH dir bounds
            // and points to a non-reparse filesystem entry.
            let utf16_len = stripped.as_os_str().encode_wide_len();
            if utf16_len < 248 {
                if let Ok(meta) = fs::symlink_metadata(&stripped) {
                    if !is_reparse_or_symlink(&meta) {
                        return Ok(stripped);
                    }
                }
            }
        }
        Ok(canonical)
    }

    #[cfg(not(windows))]
    {
        Ok(canonical)
    }
}

#[cfg(windows)]
pub(crate) trait OsStrWideLen {
    fn encode_wide_len(&self) -> usize;
}

#[cfg(windows)]
impl OsStrWideLen for std::ffi::OsStr {
    fn encode_wide_len(&self) -> usize {
        use std::os::windows::ffi::OsStrExt;
        self.encode_wide().count()
    }
}

#[cfg(windows)]
fn strip_verbatim_disk_prefix(path: &Path) -> Option<PathBuf> {
    let raw = path.to_str()?;
    let rest = raw.strip_prefix(r"\\?\")?;
    let bytes = rest.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        Some(PathBuf::from(rest))
    } else {
        None
    }
}

#[cfg(windows)]
pub(crate) fn ensure_local_drive(drive_letter: u8) -> Result<(), StagingError> {
    win_fs::ensure_local_drive(drive_letter)
}

/// Compares two paths component-by-component (case-insensitively on Windows).
#[must_use]
pub(crate) fn paths_equal(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut ca = a.components();
        let mut cb = b.components();
        loop {
            match (ca.next(), cb.next()) {
                (None, None) => return true,
                (Some(pa), Some(pb)) => {
                    if !component_eq_ci(&pa, &pb) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// Returns `true` iff `candidate` is strictly inside `root` (never equal to `root`, never sibling prefix).
#[must_use]
pub(crate) fn is_strict_subpath(root: &Path, candidate: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut root_comps = root.components();
        let mut cand_comps = candidate.components();
        for r in &mut root_comps {
            let Some(c) = cand_comps.next() else {
                return false;
            };
            if !component_eq_ci(&r, &c) {
                return false;
            }
        }
        cand_comps.next().is_some()
    }
    #[cfg(not(windows))]
    {
        candidate != root && candidate.starts_with(root)
    }
}

#[cfg(windows)]
fn component_eq_ci(a: &Component<'_>, b: &Component<'_>) -> bool {
    match (a, b) {
        (Component::Prefix(pa), Component::Prefix(pb)) => prefix_eq_ci(pa.kind(), pb.kind()),
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(sa), Component::Normal(sb)) => os_str_eq_ci(sa, sb),
        _ => false,
    }
}

#[cfg(windows)]
fn prefix_eq_ci(a: Prefix<'_>, b: Prefix<'_>) -> bool {
    match (a, b) {
        (Prefix::Disk(da), Prefix::Disk(db))
        | (Prefix::VerbatimDisk(da), Prefix::VerbatimDisk(db))
        | (Prefix::Disk(da), Prefix::VerbatimDisk(db))
        | (Prefix::VerbatimDisk(da), Prefix::Disk(db)) => da.eq_ignore_ascii_case(&db),
        (Prefix::UNC(sa, sha), Prefix::UNC(sb, shb))
        | (Prefix::VerbatimUNC(sa, sha), Prefix::VerbatimUNC(sb, shb)) => {
            os_str_eq_ci(sa, sb) && os_str_eq_ci(sha, shb)
        }
        (Prefix::DeviceNS(da), Prefix::DeviceNS(db))
        | (Prefix::Verbatim(da), Prefix::Verbatim(db)) => os_str_eq_ci(da, db),
        _ => false,
    }
}

#[cfg(windows)]
fn os_str_eq_ci(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    match (a.to_str(), b.to_str()) {
        (Some(sa), Some(sb)) => sa.to_lowercase() == sb.to_lowercase(),
        _ => a == b,
    }
}

/// Platform directory identity used to detect unexpected root directory replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirIdentity {
    #[cfg(windows)]
    volume_serial: u32,
    #[cfg(windows)]
    file_index: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

pub(crate) fn inspect_dir_identity_and_canonical(
    path: &Path,
) -> Result<(DirIdentity, PathBuf), StagingError> {
    #[cfg(windows)]
    {
        win_fs::inspect_dir_identity_and_path(path)
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        check_single_dir_no_reparse(path, StagingErrorKind::RootChanged)?;
        let meta = fs::symlink_metadata(path).map_err(|err| {
            StagingError::with_io(
                StagingErrorKind::RootChanged,
                "failed to stat directory identity",
                &err,
            )
        })?;
        let canonical = canonicalize_local_path(path, StagingErrorKind::RootChanged)?;
        Ok((
            DirIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            canonical,
        ))
    }

    #[cfg(not(any(windows, unix)))]
    {
        check_single_dir_no_reparse(path, StagingErrorKind::RootChanged)?;
        let canonical = canonicalize_local_path(path, StagingErrorKind::RootChanged)?;
        Ok((DirIdentity {}, canonical))
    }
}

/// Validates `raw_relative_path` lexically, inspects every existing component under `root` for
/// symlinks/junctions/reparse points, and returns the canonical confined path.
///
/// The returned path is guaranteed to be strictly inside `root` (never equal to `root` itself).
pub fn resolve_confined_path(
    root: &Path,
    raw_relative_path: &str,
    require_exists: bool,
    max_len: usize,
) -> Result<PathBuf, StagingError> {
    let safe = validate_relative_path(raw_relative_path, max_len)?;

    check_single_dir_no_reparse(root, StagingErrorKind::InvalidRoot)?;
    let root_real = canonicalize_local_path(root, StagingErrorKind::InvalidRoot)?;

    let mut current = root.to_path_buf();
    let mut missing_from_idx: Option<usize> = None;

    for (idx, seg) in safe.segments().iter().enumerate() {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(StagingError::new(
                        StagingErrorKind::PathEscape,
                        format!("symlink or reparse point detected at component {seg:?}"),
                    ));
                }
                if idx + 1 < safe.segments().len() && !meta.is_dir() {
                    return Err(StagingError::new(
                        StagingErrorKind::InvalidRelativePath,
                        format!("cannot traverse through non-directory component {seg:?}"),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if require_exists {
                    return Err(StagingError::new(
                        StagingErrorKind::TargetNotFound,
                        format!("target path component {seg:?} does not exist"),
                    ));
                }
                missing_from_idx = Some(idx);
                break;
            }
            Err(err) => {
                return Err(StagingError::with_io(
                    StagingErrorKind::IoError,
                    format!("failed to inspect path component {seg:?}"),
                    &err,
                ));
            }
        }
    }

    let candidate_real = match missing_from_idx {
        None => canonicalize_local_path(&current, StagingErrorKind::TargetNotFound)?,
        Some(idx) => {
            let mut existing_parent = root.to_path_buf();
            for seg in &safe.segments()[..idx] {
                existing_parent.push(seg);
            }
            let existing_real =
                canonicalize_local_path(&existing_parent, StagingErrorKind::InvalidRoot)?;
            if idx == 0 {
                if !paths_equal(&existing_real, &root_real) {
                    return Err(StagingError::new(
                        StagingErrorKind::PathEscape,
                        "resolved root escaped permitted root boundary",
                    ));
                }
            } else if !is_strict_subpath(&root_real, &existing_real) {
                return Err(StagingError::new(
                    StagingErrorKind::PathEscape,
                    "existing parent directory escaped permitted root",
                ));
            }
            let mut joined = existing_real;
            for seg in &safe.segments()[idx..] {
                joined.push(seg);
            }
            joined
        }
    };

    if !is_strict_subpath(&root_real, &candidate_real) {
        return Err(StagingError::new(
            StagingErrorKind::PathEscape,
            "resolved path must stay strictly inside permitted root",
        ));
    }

    Ok(candidate_real)
}

#[cfg(windows)]
mod win_fs {
    use std::ffi::OsString;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use super::{normalize_canonical_local_path, DirIdentity, FILE_ATTRIBUTE_REPARSE_POINT};
    use crate::error::{StagingError, StagingErrorKind};

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_ALL: u32 = 0x0001 | 0x0002 | 0x0004;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const DRIVE_UNKNOWN: u32 = 0;
    const DRIVE_NO_ROOT_DIR: u32 = 1;
    const DRIVE_REMOTE: u32 = 4;

    #[repr(C)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut core::ffi::c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFinalPathNameByHandleW(
            h_file: *mut core::ffi::c_void,
            lpsz_file_path: *mut u16,
            cch_file_path: u32,
            dw_flags: u32,
        ) -> u32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    }

    pub(super) fn ensure_local_drive(drive_letter: u8) -> Result<(), StagingError> {
        if !drive_letter.is_ascii_alphabetic() {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRoot,
                "invalid Windows drive letter",
            ));
        }
        let root_utf16: [u16; 4] = [
            u16::from(drive_letter),
            u16::from(b':'),
            u16::from(b'\\'),
            0,
        ];
        // SAFETY: `root_utf16` is a valid NUL-terminated UTF-16 drive root string.
        let drive_type = unsafe { GetDriveTypeW(root_utf16.as_ptr()) };
        if matches!(drive_type, DRIVE_UNKNOWN | DRIVE_NO_ROOT_DIR | DRIVE_REMOTE) {
            return Err(StagingError::new(
                StagingErrorKind::InvalidRoot,
                format!(
                    "drive {}: is not a mounted local drive (drive_type={drive_type})",
                    char::from(drive_letter)
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn inspect_dir_identity_and_path(
        path: &Path,
    ) -> Result<(DirIdentity, PathBuf), StagingError> {
        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    StagingError::new(StagingErrorKind::RootChanged, "directory does not exist")
                } else {
                    StagingError::with_io(
                        StagingErrorKind::RootChanged,
                        "failed to open directory handle for validation",
                        &err,
                    )
                }
            })?;

        let raw_handle = handle.as_raw_handle();
        let mut info = ByHandleFileInformation {
            file_attributes: 0,
            creation_time: FileTime {
                low_date_time: 0,
                high_date_time: 0,
            },
            last_access_time: FileTime {
                low_date_time: 0,
                high_date_time: 0,
            },
            last_write_time: FileTime {
                low_date_time: 0,
                high_date_time: 0,
            },
            volume_serial_number: 0,
            file_size_high: 0,
            file_size_low: 0,
            number_of_links: 0,
            file_index_high: 0,
            file_index_low: 0,
        };

        // SAFETY: `raw_handle` is a valid open Win32 directory handle for the lifetime of `handle`,
        // and `info` is a properly aligned mutable `ByHandleFileInformation` struct.
        let ok = unsafe { GetFileInformationByHandle(raw_handle, &mut info) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return Err(StagingError::with_io(
                StagingErrorKind::RootChanged,
                "GetFileInformationByHandle failed during directory verification",
                &err,
            ));
        }

        if (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(StagingError::new(
                StagingErrorKind::PathEscape,
                "directory handle points to a reparse point or junction",
            ));
        }
        if (info.file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(StagingError::new(
                StagingErrorKind::RootChanged,
                "opened target handle is not a directory",
            ));
        }

        let canonical_from_handle = final_path_from_handle(raw_handle)?;
        let normalized = normalize_canonical_local_path(canonical_from_handle)?;
        let file_index = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);

        Ok((
            DirIdentity {
                volume_serial: info.volume_serial_number,
                file_index,
            },
            normalized,
        ))
    }

    fn final_path_from_handle(raw_handle: *mut core::ffi::c_void) -> Result<PathBuf, StagingError> {
        let mut buf = vec![0u16; 512];
        // SAFETY: `raw_handle` is a valid handle and `buf` provides `buf.len()` writable `u16` elements.
        let len =
            unsafe { GetFinalPathNameByHandleW(raw_handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
        if len == 0 {
            let err = io::Error::last_os_error();
            return Err(StagingError::with_io(
                StagingErrorKind::RootChanged,
                "GetFinalPathNameByHandleW failed",
                &err,
            ));
        }

        let written = if (len as usize) >= buf.len() {
            buf.resize(len as usize + 1, 0);
            // SAFETY: `buf` has been resized to the required `len + 1` UTF-16 code units.
            let len2 = unsafe {
                GetFinalPathNameByHandleW(raw_handle, buf.as_mut_ptr(), buf.len() as u32, 0)
            };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                let err = io::Error::last_os_error();
                return Err(StagingError::with_io(
                    StagingErrorKind::RootChanged,
                    "GetFinalPathNameByHandleW failed after resize",
                    &err,
                ));
            }
            len2 as usize
        } else {
            len as usize
        };

        let os_str = OsString::from_wide(&buf[..written]);
        Ok(PathBuf::from(os_str))
    }
}
