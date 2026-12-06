//! Atomic JSON persistence helpers for `Sample Notes` v1 and v2 state files.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::state::{
    PersistedState, StateError, StateV1, StateV2, STATE_SCHEMA_V1, STATE_SCHEMA_V2,
};

/// File name stored inside the application data directory.
pub const STATE_FILE_NAME: &str = "state.json";

/// Backup file name written before migrating `state.json` from v1 to v2.
pub const V1_BACKUP_FILE_NAME: &str = "state.v1.backup.json";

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

fn write_json_atomic<T: Serialize>(target: &Path, value: &T) -> Result<PathBuf, StateError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(value)?;

    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }

    if target.exists() {
        fs::remove_file(target)?;
    }
    fs::rename(&tmp, target)?;
    Ok(target.to_path_buf())
}

/// Atomically writes `StateV1` as pretty JSON to `state_dir/state.json`.
pub fn save_state_v1_atomic(state_dir: &Path, state: &StateV1) -> Result<PathBuf, StateError> {
    state.validate()?;
    write_json_atomic(&state_file_path(state_dir), state)
}

/// Atomically writes a pre-migration v1 backup snapshot to `state_dir/state.v1.backup.json`.
pub fn save_v1_backup_atomic(state_dir: &Path, state: &StateV1) -> Result<PathBuf, StateError> {
    state.validate()?;
    write_json_atomic(&v1_backup_file_path(state_dir), state)
}

/// Atomically writes `StateV2` as pretty JSON to `state_dir/state.json`.
pub fn save_state_v2_atomic(state_dir: &Path, state: &StateV2) -> Result<PathBuf, StateError> {
    state.validate()?;
    write_json_atomic(&state_file_path(state_dir), state)
}

/// Loads and validates `StateV1` from `state_dir/state.json`.
pub fn load_state_v1(state_dir: &Path) -> Result<StateV1, StateError> {
    let target = state_file_path(state_dir);
    let raw = fs::read_to_string(&target)?;
    let state: StateV1 = serde_json::from_str(&raw)?;
    state.validate()?;
    Ok(state)
}

/// Loads and validates `StateV2` from `state_dir/state.json`.
pub fn load_state_v2(state_dir: &Path) -> Result<StateV2, StateError> {
    let target = state_file_path(state_dir);
    let raw = fs::read_to_string(&target)?;
    let state: StateV2 = serde_json::from_str(&raw)?;
    state.validate()?;
    Ok(state)
}

/// Loads `state.json` dispatching on `schema_version` (`1` or `2`).
pub fn load_any_state(state_dir: &Path) -> Result<PersistedState, StateError> {
    let target = state_file_path(state_dir);
    let raw = fs::read_to_string(&target)?;
    let value: serde_json::Value = serde_json::from_str(&raw)?;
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

/// Loads `state.json` if present, or creates and saves an empty default v1 state.
pub fn init_or_load_v1(state_dir: &Path, app_version: &str) -> Result<StateV1, StateError> {
    let target = state_file_path(state_dir);
    if target.exists() {
        return load_state_v1(state_dir);
    }
    let state = StateV1::empty_default(app_version);
    save_state_v1_atomic(state_dir, &state)?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{RecordV1, RecordV2};

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "upgradeproof_m0_test_{label}_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn round_trip_save_and_load_preserves_state() {
        let guard = TempDirGuard::new("round_trip_v1");
        let mut state = StateV1::empty_default("1.0.0");
        state.records.push(RecordV1 {
            id: "rec_0001".to_string(),
            folder_id: Some("fld_inbox".to_string()),
            title: "First synthetic note".to_string(),
            body: "Preserved across atomic save and reload.".to_string(),
            tags: vec!["alpha".to_string(), "beta".to_string()],
            archived: false,
            due_date: Some("2026-12-31".to_string()),
            created_at: "2026-01-01T00:00:00Z".to_string(),
        });

        let written = save_state_v1_atomic(&guard.0, &state).expect("save v1 state");
        assert!(written.ends_with("state.json"));
        assert!(!guard.0.join("state.json.tmp").exists());

        let loaded = load_state_v1(&guard.0).expect("load v1 state");
        assert_eq!(loaded, state);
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
