//! Crash-safe JSON persistence helpers for `Sample Notes` v1 and v2 state files.
//!
//! Writes serialize and flush to a unique same-directory staging file first, preserve
//! an intact backup (`<file>.bak`) whenever replacing an existing file, and perform
//! replacement without deleting the target file beforehand. This eliminates the
//! delete-before-rename data-loss window, while acknowledging that user-space file
//! operations do not prove full hardware power-loss durability across storage caches.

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
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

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

/// Restores `target` from `<target>.bak` if `target` is missing or JSON-corrupted and the
/// backup parses as valid v1 or v2 state. Cleans up stale `.bak` once `target` is valid.
pub fn recover_backup_if_needed(target: &Path) -> Result<bool, StateError> {
    let backup = replacement_backup_path(target);
    if !backup.exists() {
        return Ok(false);
    }

    let primary_needs_recovery = match fs::read_to_string(target) {
        Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(_) => {
                // Primary JSON is intact; remove stale backup if primary validates cleanly.
                if parse_and_validate_state_str(&raw).is_ok() {
                    let _ = fs::remove_file(&backup);
                }
                false
            }
            Err(_) => true,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(err) => return Err(err.into()),
    };

    if !primary_needs_recovery {
        return Ok(false);
    }

    let backup_raw = fs::read_to_string(&backup)?;
    parse_and_validate_state_str(&backup_raw)?;
    write_bytes_crash_safe(target, backup_raw.as_bytes(), &StdReplacementOps)?;
    let _ = fs::remove_file(&backup);
    Ok(true)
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
        write_calls: Cell<usize>,
        replace_calls: Cell<usize>,
    }

    impl FaultyOps {
        fn new(fail_write_call: Option<usize>, fail_replace_call: Option<usize>) -> Self {
            Self {
                fail_write_call,
                fail_replace_call,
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

    #[test]
    fn recovery_restores_missing_or_corrupt_primary_from_valid_backup() {
        let guard = TempDirGuard::new("backup_recovery");
        let initial = sample_v1_with_note("Recoverable note");
        let target = save_state_v1_atomic(&guard.0, &initial).expect("initial save");
        let backup = replacement_backup_path(&target);

        let initial_bytes = fs::read(&target).expect("read initial");
        fs::write(&backup, &initial_bytes).expect("seed backup");

        // Case 1: primary missing
        fs::remove_file(&target).expect("simulate missing primary");
        let recovered = init_or_load_v1(&guard.0, "1.0.0").expect("recover missing primary");
        assert_eq!(recovered, initial);
        assert!(target.exists());
        assert!(!backup.exists());

        // Case 2: primary truncated/corrupt JSON while valid backup exists
        fs::write(&backup, &initial_bytes).expect("re-seed backup");
        fs::write(&target, b"{\"schema_version\": 1, \"truncated\":").expect("corrupt primary");
        let recovered_any = load_any_state(&guard.0).expect("recover corrupt primary");
        assert_eq!(recovered_any, PersistedState::V1(initial));
        assert!(!backup.exists());
    }

    #[test]
    fn rejects_wrong_schema_version_on_load() {
        let guard = TempDirGuard::new("wrong_schema_v1");
        let bad = serde_json::json!({
            "schema_version": 99,
            "app_id": crate::APP_ID,
            "app_version": "1.0.0",
            "preferences": { "theme": "light", "autosave_seconds": 30, "show_archived": false },
            "folders": [],
            "records": []
        });
        fs::write(state_file_path(&guard.0), bad.to_string()).expect("write bad state");

        let err = load_state_v1(&guard.0).expect_err("expected unsupported schema version");
        assert!(matches!(
            err,
            StateError::UnsupportedSchemaVersion {
                expected: 1,
                actual: 99
            }
        ));
    }
}
