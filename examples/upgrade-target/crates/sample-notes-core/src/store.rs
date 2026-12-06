//! Atomic JSON persistence helpers for `Sample Notes` state files.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::state::{StateError, StateV1};

/// File name stored inside the application data directory.
pub const STATE_FILE_NAME: &str = "state.json";

/// Returns the canonical file path for `state.json` under `state_dir`.
#[must_use]
pub fn state_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATE_FILE_NAME)
}

/// Atomically writes `state` as pretty JSON to `state_dir/state.json`.
pub fn save_state_v1_atomic(state_dir: &Path, state: &StateV1) -> Result<PathBuf, StateError> {
    state.validate()?;
    fs::create_dir_all(state_dir)?;

    let target = state_file_path(state_dir);
    let tmp = state_dir.join("state.json.tmp");
    let json = serde_json::to_string_pretty(state)?;

    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }

    if target.exists() {
        fs::remove_file(&target)?;
    }
    fs::rename(&tmp, &target)?;
    Ok(target)
}

/// Loads and validates `StateV1` from `state_dir/state.json`.
pub fn load_state_v1(state_dir: &Path) -> Result<StateV1, StateError> {
    let target = state_file_path(state_dir);
    let raw = fs::read_to_string(&target)?;
    let state: StateV1 = serde_json::from_str(&raw)?;
    state.validate()?;
    Ok(state)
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
    use crate::state::RecordV1;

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
