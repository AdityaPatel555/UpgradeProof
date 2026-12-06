//! Crash-safe JSON persistence and backup restoration for `Sample Notes` v1 and v2 state files.
//!
//! Normal writes (`write_json_file_atomic`) serialize and flush (`sync_all`) to a unique
//! same-directory staging file first, snapshot any existing target into `<file>.bak` via a staged
//! synced write, and replace the target without deleting it beforehand.
//!
//! Backup restoration (`recover_backup_if_needed`) uses a dedicated path: when the primary file
//! is missing or syntactically corrupted (non-UTF-8 or invalid JSON) and `<file>.bak` validates
//! as v1 or v2 state, it writes and flushes the validated backup into a unique same-directory
//! staging file, replaces the primary directly without rotating the corrupted primary over
//! `<file>.bak`, verifies the restored primary on disk, and deletes `<file>.bak` only after
//! verification succeeds. If restoration fails at any point, `<file>.bak` is preserved intact.
//!
//! Boundary: user-space `sync_all()` + single-call OS rename eliminates the delete-before-rename
//! and recovery-backup-clobber windows, while not claiming hardware power-loss durability across
//! un-flushed storage caches or directory metadata where unsupported (such as Windows filesystems).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::state::{
    PersistedState, StateError, StateV1, StateV2, STATE_SCHEMA_V1, STATE_SCHEMA_V2,
};

/// File name stored inside the application data directory.
pub const STATE_FILE_NAME: &str = "state.json";

/// Backup file name written before migrating `state.json` from v1 to v2.
pub const V1_BACKUP_FILE_NAME: &str = "state.v1.backup.json";

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Returns the canonical file path for `state.json` under `state_dir`.
#[must_use]
pub fn state_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATE_FILE_NAME)
}

/// Returns the backup file path written before migrating v1 state to v2.
#[must_use]
pub fn v1_backup_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(V1_BACKUP_FILE_NAME)
}

/// Returns the transient crash-recovery backup path paired with `target`.
#[must_use]
pub fn replacement_backup_path(target: &Path) -> PathBuf {
    let mut name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".bak");
    target.with_file_name(name)
}

fn unique_staging_path(target: &Path, tag: &str) -> PathBuf {
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "state.json".into());
    name.push(format!(".{tag}.{pid}.{seq}.tmp"));
    target.with_file_name(name)
}

trait ReplacementOps {
    fn write_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    fn replace_existing(&self, from: &Path, to: &Path) -> io::Result<()>;
}

struct StdReplacementOps;

impl ReplacementOps for StdReplacementOps {
    fn write_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = fs::File::create(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    fn replace_existing(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
}

fn write_bytes_crash_safe(
    target: &Path,
    bytes: &[u8],
    ops: &dyn ReplacementOps,
) -> Result<PathBuf, StateError> {
    ensure_parent_dir(target)?;

    let staging = unique_staging_path(target, "stage");
    if let Err(err) = ops.write_synced(&staging, bytes) {
        let _ = fs::remove_file(&staging);
        return Err(err.into());
    }

    let backup = replacement_backup_path(target);
    let created_backup = if target.exists() {
        let existing_bytes = match fs::read(target) {
            Ok(data) => data,
            Err(err) => {
                let _ = fs::remove_file(&staging);
                return Err(err.into());
            }
        };
        let backup_stage = unique_staging_path(target, "bakstage");
        if let Err(err) = ops.write_synced(&backup_stage, &existing_bytes) {
            let _ = fs::remove_file(&backup_stage);
            let _ = fs::remove_file(&staging);
            return Err(err.into());
        }
        if let Err(err) = ops.replace_existing(&backup_stage, &backup) {
            let _ = fs::remove_file(&backup_stage);
            let _ = fs::remove_file(&staging);
            return Err(err.into());
        }
        true
    } else {
        false
    };

    if let Err(err) = ops.replace_existing(&staging, target) {
        let _ = fs::remove_file(&staging);
        return Err(err.into());
    }

    if created_backup && backup.exists() {
        let _ = fs::remove_file(&backup);
    }

    Ok(target.to_path_buf())
}

/// Crash-safely writes `value` as pretty JSON to `target` without deleting `target` first.
pub fn write_json_file_atomic<T: Serialize>(
    target: &Path,
    value: &T,
) -> Result<PathBuf, StateError> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    write_bytes_crash_safe(target, json.as_bytes(), &StdReplacementOps)
}

fn parse_and_validate_state_str(raw: &str) -> Result<PersistedState, StateError> {
    let value: serde_json::Value = serde_json::from_str(raw)?;
    let version = value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            StateError::Validation("missing or invalid integer schema_version".to_string())
        })?;

    match version {
        STATE_SCHEMA_V1 => {
            let state: StateV1 = serde_json::from_value(value)?;
            state.validate()?;
            Ok(PersistedState::V1(state))
        }
        STATE_SCHEMA_V2 => {
            let state: StateV2 = serde_json::from_value(value)?;
            state.validate()?;
            Ok(PersistedState::V2(state))
        }
        other => Err(StateError::UnsupportedSchemaVersion {
            expected: STATE_SCHEMA_V2,
            actual: other,
        }),
    }
}

fn read_and_validate_state_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<PersistedState, StateError> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|err| StateError::Validation(format!("{context} is not valid UTF-8: {err}")))?;
    parse_and_validate_state_str(raw)
}

fn ensure_parent_dir(target: &Path) -> Result<(), StateError> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn restore_backup_crash_safe(
    target: &Path,
    backup: &Path,
    ops: &dyn ReplacementOps,
) -> Result<bool, StateError> {
    // 1. Read and validate the existing backup before creating or mutating any files.
    let backup_bytes = fs::read(backup)?;
    let expected_state = read_and_validate_state_bytes(&backup_bytes, "backup file")?;

    // 2-3. Write validated backup contents into a unique same-directory staging file and flush it.
    ensure_parent_dir(target)?;
    let staging = unique_staging_path(target, "restore");
    if let Err(err) = ops.write_synced(&staging, &backup_bytes) {
        let _ = fs::remove_file(&staging);
        return Err(err.into());
    }

    // 4. Replace the missing or corrupted primary directly without rotating it over `.bak`.
    if let Err(err) = ops.replace_existing(&staging, target) {
        let _ = fs::remove_file(&staging);
        return Err(err.into());
    }

    // 5. Read back and verify the restored primary before removing the backup.
    let restored_bytes = match fs::read(target) {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = fs::remove_file(&staging);
            return Err(err.into());
        }
    };
    let restored_state = match read_and_validate_state_bytes(&restored_bytes, "restored primary") {
        Ok(state) => state,
        Err(err) => {
            let _ = fs::remove_file(&staging);
            return Err(err);
        }
    };
    if restored_bytes != backup_bytes || restored_state != expected_state {
        let _ = fs::remove_file(&staging);
        return Err(StateError::Validation(
            "restored primary does not match validated backup".to_string(),
        ));
    }

    // 6. Remove `.bak` only after successful restoration and verification.
    let _ = fs::remove_file(backup);
    Ok(true)
}

fn recover_backup_if_needed_with_ops(
    target: &Path,
    ops: &dyn ReplacementOps,
) -> Result<bool, StateError> {
    let backup = replacement_backup_path(target);
    if !backup.exists() {
        return Ok(false);
    }

    let primary_needs_recovery = match fs::read(target) {
        Ok(raw_bytes) => match std::str::from_utf8(&raw_bytes) {
            Ok(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
                Ok(_) => {
                    // Primary JSON is intact; remove stale backup only if primary validates cleanly.
                    if parse_and_validate_state_str(raw).is_ok() {
                        let _ = fs::remove_file(&backup);
                    }
                    false
                }
                Err(_) => true,
            },
            Err(_) => true,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(err) => return Err(err.into()),
    };

    if !primary_needs_recovery {
        return Ok(false);
    }

    restore_backup_crash_safe(target, &backup, ops)
}

/// Restores `target` from `<target>.bak` if `target` is missing or corrupted (non-UTF-8 or
/// invalid JSON) and `<target>.bak` validates as v1 or v2 state.
///
/// Uses a dedicated staging-and-verify path that never overwrites `<target>.bak` with corrupted
/// primary contents, preserving `<target>.bak` if restoration fails at any step. Cleans up stale
/// `<target>.bak` once `target` validates cleanly.
pub fn recover_backup_if_needed(target: &Path) -> Result<bool, StateError> {
    recover_backup_if_needed_with_ops(target, &StdReplacementOps)
}

/// Atomically writes `StateV1` as pretty JSON to `state_dir/state.json`.
pub fn save_state_v1_atomic(state_dir: &Path, state: &StateV1) -> Result<PathBuf, StateError> {
    state.validate()?;
    write_json_file_atomic(&state_file_path(state_dir), state)
}

/// Atomically writes a pre-migration v1 backup snapshot to `state_dir/state.v1.backup.json`.
pub fn save_v1_backup_atomic(state_dir: &Path, state: &StateV1) -> Result<PathBuf, StateError> {
    state.validate()?;
    write_json_file_atomic(&v1_backup_file_path(state_dir), state)
}

/// Atomically writes `StateV2` as pretty JSON to `state_dir/state.json`.
pub fn save_state_v2_atomic(state_dir: &Path, state: &StateV2) -> Result<PathBuf, StateError> {
    state.validate()?;
    write_json_file_atomic(&state_file_path(state_dir), state)
}

/// Loads and validates `StateV1` from `state_dir/state.json` (recovering from `.bak` if needed).
pub fn load_state_v1(state_dir: &Path) -> Result<StateV1, StateError> {
    let target = state_file_path(state_dir);
    let _ = recover_backup_if_needed(&target)?;
    let raw = fs::read_to_string(&target)?;
    let state: StateV1 = serde_json::from_str(&raw)?;
    state.validate()?;
    Ok(state)
}

/// Loads and validates `StateV2` from `state_dir/state.json` (recovering from `.bak` if needed).
pub fn load_state_v2(state_dir: &Path) -> Result<StateV2, StateError> {
    let target = state_file_path(state_dir);
    let _ = recover_backup_if_needed(&target)?;
    let raw = fs::read_to_string(&target)?;
    let state: StateV2 = serde_json::from_str(&raw)?;
    state.validate()?;
    Ok(state)
}

/// Loads `state.json` dispatching on `schema_version` (`1` or `2`), recovering from `.bak` if needed.
pub fn load_any_state(state_dir: &Path) -> Result<PersistedState, StateError> {
    let target = state_file_path(state_dir);
    let _ = recover_backup_if_needed(&target)?;
    let raw = fs::read_to_string(&target)?;
    parse_and_validate_state_str(&raw)
}

/// Loads `state.json` if present (or recoverable from `.bak`), otherwise creates default v1 state.
pub fn init_or_load_v1(state_dir: &Path, app_version: &str) -> Result<StateV1, StateError> {
    let target = state_file_path(state_dir);
    let _ = recover_backup_if_needed(&target)?;
    if target.exists() {
        return load_state_v1(state_dir);
    }
    let state = StateV1::empty_default(app_version);
    save_state_v1_atomic(state_dir, &state)?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::state::{RecordV1, RecordV2};

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "upgradeproof_m0_test_{label}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            #[cfg(windows)]
            #[allow(clippy::permissions_set_readonly_false)]
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    if let Ok(meta) = entry.metadata() {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(entry.path(), perms);
                        }
                    }
                }
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct FaultyOps {
        fail_write_call: Option<usize>,
        fail_replace_call: Option<usize>,
        noop_replace_call: Option<usize>,
        write_calls: Cell<usize>,
        replace_calls: Cell<usize>,
    }

    impl FaultyOps {
        fn new(fail_write_call: Option<usize>, fail_replace_call: Option<usize>) -> Self {
            Self {
                fail_write_call,
                fail_replace_call,
                noop_replace_call: None,
                write_calls: Cell::new(0),
                replace_calls: Cell::new(0),
            }
        }

        fn with_noop_replace(noop_replace_call: usize) -> Self {
            Self {
                fail_write_call: None,
                fail_replace_call: None,
                noop_replace_call: Some(noop_replace_call),
                write_calls: Cell::new(0),
                replace_calls: Cell::new(0),
            }
        }
    }

    impl ReplacementOps for FaultyOps {
        fn write_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
            let call = self.write_calls.get() + 1;
            self.write_calls.set(call);
            if self.fail_write_call == Some(call) {
                // Simulate a partial write before I/O failure.
                let mut file = fs::File::create(path)?;
                let half = bytes.len() / 2;
                file.write_all(&bytes[..half])?;
                return Err(io::Error::other("injected write failure"));
            }
            StdReplacementOps.write_synced(path, bytes)
        }

        fn replace_existing(&self, from: &Path, to: &Path) -> io::Result<()> {
            let call = self.replace_calls.get() + 1;
            self.replace_calls.set(call);
            if self.fail_replace_call == Some(call) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected replacement failure",
                ));
            }
            if self.noop_replace_call == Some(call) {
                let _ = fs::remove_file(from);
                return Ok(());
            }
            StdReplacementOps.replace_existing(from, to)
        }
    }

    fn sample_v1_with_note(title: &str) -> StateV1 {
        let mut state = StateV1::empty_default("1.0.0");
        state.records.push(RecordV1 {
            id: "rec_0001".to_string(),
            folder_id: Some("fld_inbox".to_string()),
            title: title.to_string(),
            body: "Preserved across atomic save and reload.".to_string(),
            tags: vec!["alpha".to_string(), "beta".to_string()],
            archived: false,
            due_date: Some("2026-12-31".to_string()),
            created_at: "2026-01-01T00:00:00Z".to_string(),
        });
        state
    }

    #[test]
    fn round_trip_save_and_load_preserves_state() {
        let guard = TempDirGuard::new("round_trip_v1");
        let state = sample_v1_with_note("First synthetic note");

        let written = save_state_v1_atomic(&guard.0, &state).expect("save v1 state");
        assert!(written.ends_with("state.json"));
        assert!(!replacement_backup_path(&written).exists());

        let updated = sample_v1_with_note("Second synthetic note");
        save_state_v1_atomic(&guard.0, &updated).expect("overwrite existing state safely");
        assert!(!replacement_backup_path(&written).exists());

        let loaded = load_state_v1(&guard.0).expect("load v1 state");
        assert_eq!(loaded, updated);
    }

    #[test]
    fn round_trip_save_and_load_preserves_v2_state() {
        let guard = TempDirGuard::new("round_trip_v2");
        let mut state = StateV2::empty_default("2.0.0");
        state.records.push(RecordV2 {
            id: "rec_0001".to_string(),
            folder_id: Some("fld_inbox".to_string()),
            title: "V2 note".to_string(),
            body: "Three sample words".to_string(),
            tags: vec!["v2".to_string()],
            archived: false,
            due_date: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            word_count: 3,
            priority: "normal".to_string(),
        });

        save_state_v2_atomic(&guard.0, &state).expect("save v2 state");
        let loaded = load_any_state(&guard.0).expect("load any v2");
        assert_eq!(loaded, PersistedState::V2(state));
    }

    #[test]
    fn failed_staging_write_preserves_existing_state_and_cleans_temp() {
        let guard = TempDirGuard::new("failed_write");
        let initial = sample_v1_with_note("Original preserved note");
        save_state_v1_atomic(&guard.0, &initial).expect("initial save");

        let replacement = sample_v1_with_note("Should never land");
        let mut bytes = serde_json::to_string_pretty(&replacement).expect("serialize");
        bytes.push('\n');

        let ops = FaultyOps::new(Some(1), None);
        let err = write_bytes_crash_safe(&state_file_path(&guard.0), bytes.as_bytes(), &ops)
            .expect_err("staging write should fail");
        assert!(err.to_string().contains("injected write failure"));

        let loaded = load_state_v1(&guard.0).expect("original state still intact");
        assert_eq!(loaded, initial);

        let leftover_tmps: Vec<_> = fs::read_dir(&guard.0)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "temp staging files leaked");
    }

    #[test]
    fn failed_replacement_preserves_existing_state_and_backup() {
        let guard = TempDirGuard::new("failed_replace");
        let initial = sample_v1_with_note("Original before failed replace");
        save_state_v1_atomic(&guard.0, &initial).expect("initial save");

        let replacement = sample_v1_with_note("Replacement blocked");
        let mut bytes = serde_json::to_string_pretty(&replacement).expect("serialize");
        bytes.push('\n');

        // Call 1 = write_synced(staging), Call 2 = write_synced(backup_stage);
        // Replace Call 1 = backup_stage -> backup, Replace Call 2 = staging -> target (fail).
        let ops = FaultyOps::new(None, Some(2));
        let target = state_file_path(&guard.0);
        let err = write_bytes_crash_safe(&target, bytes.as_bytes(), &ops)
            .expect_err("replacement should fail");
        assert!(err.to_string().contains("injected replacement failure"));

        assert!(target.exists(), "primary target must still exist");
        assert!(
            replacement_backup_path(&target).exists(),
            "backup must remain intact after failed replacement"
        );
        let loaded = load_state_v1(&guard.0).expect("original state intact");
        assert_eq!(loaded, initial);
    }

    #[cfg(windows)]
    #[test]
    fn real_readonly_target_replacement_failure_preserves_previous_state() {
        let guard = TempDirGuard::new("readonly_replace");
        let initial = sample_v1_with_note("Read-only protected state");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");

        let orig_perms = fs::metadata(&target).expect("metadata").permissions();
        let mut readonly_perms = orig_perms.clone();
        readonly_perms.set_readonly(true);
        fs::set_permissions(&target, readonly_perms).expect("set readonly");

        let updated = sample_v1_with_note("Blocked overwrite");
        let err = save_state_v1_atomic(&guard.0, &updated)
            .expect_err("replacing read-only target on Windows must fail");
        assert!(matches!(err, StateError::Io(_)));

        fs::set_permissions(&target, orig_perms).expect("restore original permissions");

        let loaded = load_state_v1(&guard.0).expect("original state still readable");
        assert_eq!(loaded, initial);
    }

    fn leftover_tmp_files(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
            .collect()
    }

    #[test]
    fn recovery_restores_missing_primary_from_valid_backup() {
        let guard = TempDirGuard::new("recover_missing_primary");
        let initial = sample_v1_with_note("Recoverable missing primary");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        fs::write(&backup, &initial_bytes).expect("seed backup");
        fs::remove_file(&target).expect("remove primary");

        let recovered = recover_backup_if_needed(&target).expect("recover missing primary");
        assert!(recovered);
        assert_eq!(load_state_v1(&guard.0).expect("load recovered"), initial);
        assert!(!backup.exists());
        assert!(leftover_tmp_files(&guard.0).is_empty());
    }

    #[test]
    fn recovery_restores_corrupted_primary_from_valid_backup() {
        let guard = TempDirGuard::new("recover_corrupt_primary");
        let initial = sample_v1_with_note("Recoverable corrupt primary");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        fs::write(&backup, &initial_bytes).expect("seed backup");
        fs::write(&target, b"{\"schema_version\": 1, \"truncated\":").expect("corrupt primary");

        let recovered = load_any_state(&guard.0).expect("recover corrupt primary");
        assert_eq!(recovered, PersistedState::V1(initial.clone()));
        assert!(!backup.exists());
        assert!(leftover_tmp_files(&guard.0).is_empty());

        // Non-UTF-8 byte corruption also triggers dedicated recovery.
        fs::write(&backup, &initial_bytes).expect("re-seed backup");
        fs::write(&target, [0xff, 0xfe, 0x00, 0x80]).expect("write non-utf8 primary");
        let recovered_bin = load_state_v1(&guard.0).expect("recover binary-corrupt primary");
        assert_eq!(recovered_bin, initial);
        assert!(!backup.exists());
        assert!(leftover_tmp_files(&guard.0).is_empty());
    }

    #[test]
    fn failed_recovery_replacement_preserves_valid_backup() {
        let guard = TempDirGuard::new("recover_fail_replace");
        let initial = sample_v1_with_note("Valid backup must survive replace failure");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        let corrupt_bytes = b"{\"schema_version\": 1, \"corrupt\":";
        fs::write(&backup, &initial_bytes).expect("seed valid backup");
        fs::write(&target, corrupt_bytes).expect("corrupt primary");

        let ops = FaultyOps::new(None, Some(1));
        let err = recover_backup_if_needed_with_ops(&target, &ops)
            .expect_err("injected replacement failure must abort recovery");
        assert!(err.to_string().contains("injected replacement failure"));
        assert_eq!(ops.write_calls.get(), 1);
        assert_eq!(ops.replace_calls.get(), 1);

        assert_eq!(
            fs::read(&backup).expect("backup still readable"),
            initial_bytes,
            "valid backup must never be overwritten by corrupted primary"
        );
        assert_eq!(
            fs::read(&target).expect("primary still readable"),
            corrupt_bytes
        );
        assert!(leftover_tmp_files(&guard.0).is_empty());

        // A subsequent clean recovery succeeds because `.bak` remained intact.
        assert!(recover_backup_if_needed(&target).expect("subsequent recovery succeeds"));
        assert_eq!(load_state_v1(&guard.0).expect("load recovered"), initial);
        assert!(!backup.exists());
    }

    #[test]
    fn failed_recovery_staging_write_preserves_valid_backup() {
        let guard = TempDirGuard::new("recover_fail_stage");
        let initial = sample_v1_with_note("Valid backup must survive staging write failure");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        let corrupt_bytes = b"not-json-at-all";
        fs::write(&backup, &initial_bytes).expect("seed valid backup");
        fs::write(&target, corrupt_bytes).expect("corrupt primary");

        let ops = FaultyOps::new(Some(1), None);
        let err = recover_backup_if_needed_with_ops(&target, &ops)
            .expect_err("injected staging write failure must abort recovery");
        assert!(err.to_string().contains("injected write failure"));
        assert_eq!(ops.write_calls.get(), 1);
        assert_eq!(ops.replace_calls.get(), 0);

        assert_eq!(
            fs::read(&backup).expect("backup preserved"),
            initial_bytes,
            "valid backup must remain intact when staging write fails"
        );
        assert_eq!(fs::read(&target).expect("primary untouched"), corrupt_bytes);
        assert!(leftover_tmp_files(&guard.0).is_empty());

        assert!(recover_backup_if_needed(&target).expect("recovery still succeeds"));
        assert_eq!(load_state_v1(&guard.0).expect("load recovered"), initial);
    }

    #[test]
    fn failed_recovery_verification_preserves_valid_backup() {
        let guard = TempDirGuard::new("recover_fail_verify");
        let initial = sample_v1_with_note("Valid backup survives unapplied replacement");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        let corrupt_bytes = b"{\"broken\":";
        fs::write(&backup, &initial_bytes).expect("seed valid backup");
        fs::write(&target, corrupt_bytes).expect("corrupt primary");

        let ops = FaultyOps::with_noop_replace(1);
        let err = recover_backup_if_needed_with_ops(&target, &ops)
            .expect_err("verification must fail if primary remained corrupted");
        assert!(matches!(err, StateError::Json(_)));
        assert_eq!(fs::read(&backup).expect("backup preserved"), initial_bytes);
        assert_eq!(fs::read(&target).expect("primary untouched"), corrupt_bytes);
        assert!(leftover_tmp_files(&guard.0).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn real_readonly_primary_recovery_failure_preserves_valid_backup() {
        let guard = TempDirGuard::new("recover_readonly_primary");
        let initial = sample_v1_with_note("Valid backup survives readonly primary");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        let corrupt_bytes = b"{\"corrupt\":";
        fs::write(&backup, &initial_bytes).expect("seed valid backup");
        fs::write(&target, corrupt_bytes).expect("corrupt primary");

        let orig_perms = fs::metadata(&target).expect("metadata").permissions();
        let mut readonly_perms = orig_perms.clone();
        readonly_perms.set_readonly(true);
        fs::set_permissions(&target, readonly_perms).expect("set readonly");

        let err = recover_backup_if_needed(&target)
            .expect_err("replacing read-only corrupted primary on Windows must fail");
        assert!(matches!(err, StateError::Io(_)));
        assert_eq!(fs::read(&backup).expect("backup preserved"), initial_bytes);
        assert!(leftover_tmp_files(&guard.0).is_empty());

        fs::set_permissions(&target, orig_perms).expect("restore permissions");
        assert!(recover_backup_if_needed(&target).expect("recovery succeeds after chmod"));
        assert_eq!(load_state_v1(&guard.0).expect("load recovered"), initial);
    }

    #[test]
    fn valid_primary_removes_stale_backup_without_overwriting_primary() {
        let guard = TempDirGuard::new("stale_backup");
        let current = sample_v1_with_note("Current valid primary");
        let stale = sample_v1_with_note("Stale older backup");
        let target = save_state_v1_atomic(&guard.0, &current).expect("save current");
        let backup = replacement_backup_path(&target);

        let mut stale_json = serde_json::to_string_pretty(&stale).expect("serialize stale");
        stale_json.push('\n');
        fs::write(&backup, stale_json.as_bytes()).expect("seed stale backup");

        let recovered = recover_backup_if_needed(&target).expect("check recovery");
        assert!(!recovered);
        assert!(!backup.exists(), "stale backup should be cleaned up");
        assert_eq!(load_state_v1(&guard.0).expect("load current"), current);
    }

    #[test]
    fn invalid_backup_with_corrupted_primary_preserves_both_and_errors() {
        let guard = TempDirGuard::new("invalid_backup");
        let target = state_file_path(&guard.0);
        let backup = replacement_backup_path(&target);
        let corrupt_primary = b"{\"primary\":";

        // Case 1: syntactically invalid JSON backup
        let corrupt_backup = b"{\"backup\":";
        fs::write(&target, corrupt_primary).expect("write corrupt primary");
        fs::write(&backup, corrupt_backup).expect("write corrupt backup");

        let err = recover_backup_if_needed(&target).expect_err("corrupt backup must fail");
        assert!(matches!(err, StateError::Json(_)));
        assert_eq!(fs::read(&backup).expect("backup kept"), corrupt_backup);
        assert_eq!(fs::read(&target).expect("primary kept"), corrupt_primary);
        assert!(leftover_tmp_files(&guard.0).is_empty());

        // Case 2: syntactically valid JSON backup with invalid domain state (wrong app_id)
        let mut bad_domain = sample_v1_with_note("Bad domain backup");
        bad_domain.app_id = "com.example.wrong".to_string();
        let bad_domain_bytes =
            serde_json::to_vec_pretty(&bad_domain).expect("serialize bad domain");
        fs::write(&backup, &bad_domain_bytes).expect("write domain-invalid backup");

        let domain_err =
            recover_backup_if_needed(&target).expect_err("domain-invalid backup must fail");
        assert!(matches!(domain_err, StateError::Validation(_)));
        assert_eq!(fs::read(&backup).expect("backup kept"), bad_domain_bytes);
        assert_eq!(fs::read(&target).expect("primary kept"), corrupt_primary);
        assert!(leftover_tmp_files(&guard.0).is_empty());
    }

    #[test]
    fn rejects_wrong_schema_version_on_load() {
        let guard = TempDirGuard::new("wrong_schema_v1");
        let target = state_file_path(&guard.0);
        let backup = replacement_backup_path(&target);
        let bad = serde_json::json!({
            "schema_version": 99,
            "app_id": crate::APP_ID,
            "app_version": "1.0.0",
            "preferences": { "theme": "light", "autosave_seconds": 30, "show_archived": false },
            "folders": [],
            "records": []
        });
        let bad_bytes = serde_json::to_vec_pretty(&bad).expect("serialize v99");
        fs::write(&target, &bad_bytes).expect("write bad state");

        let err = load_state_v1(&guard.0).expect_err("expected unsupported schema version");
        assert!(matches!(
            err,
            StateError::UnsupportedSchemaVersion {
                expected: 1,
                actual: 99
            }
        ));

        // Wrong but validly encoded schema version in primary must not be overwritten by `.bak`
        // and must not delete `.bak` either.
        let valid_v1 = sample_v1_with_note("Older v1 backup");
        let valid_v1_bytes = serde_json::to_vec_pretty(&valid_v1).expect("serialize v1");
        fs::write(&backup, &valid_v1_bytes).expect("seed v1 backup");

        assert!(!recover_backup_if_needed(&target).expect("valid JSON v99 skips recovery"));
        assert_eq!(fs::read(&target).expect("primary unchanged"), bad_bytes);
        assert_eq!(fs::read(&backup).expect("backup preserved"), valid_v1_bytes);
        let err_with_bak = load_any_state(&guard.0).expect_err("v99 must still reject");
        assert!(matches!(
            err_with_bak,
            StateError::UnsupportedSchemaVersion {
                expected: 2,
                actual: 99
            }
        ));

        // Corrupted primary + wrong-schema-version backup rejects without destroying backup.
        fs::write(&target, b"{\"corrupt\":").expect("corrupt primary");
        fs::write(&backup, &bad_bytes).expect("write v99 backup");
        let bak_err = recover_backup_if_needed(&target).expect_err("v99 backup must be rejected");
        assert!(matches!(
            bak_err,
            StateError::UnsupportedSchemaVersion {
                expected: 2,
                actual: 99
            }
        ));
        assert_eq!(fs::read(&backup).expect("v99 backup preserved"), bad_bytes);
        assert!(leftover_tmp_files(&guard.0).is_empty());
    }

    #[test]
    fn successful_recovery_followed_by_normal_write() {
        let guard = TempDirGuard::new("recover_then_write");
        let initial = sample_v1_with_note("Recovered note");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        fs::write(&backup, &initial_bytes).expect("seed backup");
        fs::write(&target, b"{\"corrupted\":").expect("corrupt primary");

        let loaded_recovered = load_state_v1(&guard.0).expect("recover and load");
        assert_eq!(loaded_recovered, initial);
        assert!(!backup.exists());

        let next_state = sample_v1_with_note("Post-recovery normal write");
        save_state_v1_atomic(&guard.0, &next_state).expect("normal write after recovery");

        assert!(!backup.exists());
        assert!(leftover_tmp_files(&guard.0).is_empty());
        assert_eq!(load_state_v1(&guard.0).expect("load updated"), next_state);
    }
}
