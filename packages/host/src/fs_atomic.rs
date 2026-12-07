//! Shared atomic, non-overwriting file publication helpers for `upgradeproof-host`.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::path::is_reparse_or_symlink;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(crate) enum AtomicPublishError {
    AlreadyExists,
    PathEscape(&'static str),
    Io(io::Error),
}

pub(crate) fn ensure_destination_absent(dest_path: &Path) -> Result<(), AtomicPublishError> {
    match fs::symlink_metadata(dest_path) {
        Ok(_meta) => Err(AtomicPublishError::AlreadyExists),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AtomicPublishError::Io(err)),
    }
}

pub(crate) fn create_unique_temp_file(
    parent_dir: &Path,
    prefix: &str,
) -> Result<(PathBuf, fs::File), AtomicPublishError> {
    let pid = std::process::id();
    for _attempt in 0..32 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent_dir.join(format!("{prefix}.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(AtomicPublishError::Io(err)),
        }
    }
    Err(AtomicPublishError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted unique temporary filename attempts",
    )))
}

pub(crate) fn publish_new_file_no_overwrite(
    temp_path: &Path,
    dest_path: &Path,
) -> Result<(), AtomicPublishError> {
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
                return Err(AtomicPublishError::AlreadyExists);
            }
            return Err(AtomicPublishError::Io(err));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        fs::hard_link(temp_path, dest_path).map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                AtomicPublishError::AlreadyExists
            } else {
                AtomicPublishError::Io(err)
            }
        })?;
        fs::remove_file(temp_path).map_err(AtomicPublishError::Io)
    }
}

pub(crate) fn rollback_temp_file(temp_path: &Path) -> Result<(), AtomicPublishError> {
    match fs::symlink_metadata(temp_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_file() {
                return Err(AtomicPublishError::PathEscape(
                    "temporary file became a symlink, reparse point, or non-file before rollback",
                ));
            }
            fs::remove_file(temp_path).map_err(AtomicPublishError::Io)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AtomicPublishError::Io(err)),
    }
}
