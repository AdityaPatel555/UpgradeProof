//! Deterministic v1-to-v2 state migration logic for `Sample Notes`.

use std::path::Path;

use crate::state::{
    compute_word_count, FolderV2, MigrationRecord, PersistedState, PreferencesV2, RecordV2,
    StateError, StateV1, StateV2, DEFAULT_V2_PRIORITY, DEFAULT_V2_SORT, STATE_SCHEMA_V1,
    STATE_SCHEMA_V2,
};
use crate::store::{
    load_any_state, recover_backup_if_needed, save_state_v2_atomic, save_v1_backup_atomic,
    state_file_path, v1_backup_file_path,
};
use crate::APP_ID;

/// Migrates a validated v1 state snapshot to schema v2 while preserving IDs and relationships.
pub fn migrate_v1_to_v2(v1: &StateV1, target_app_version: &str) -> Result<StateV2, StateError> {
    v1.validate()?;

    let preferences = PreferencesV2 {
        theme: v1.preferences.theme.clone(),
        autosave_seconds: v1.preferences.autosave_seconds,
        show_archived: v1.preferences.show_archived,
        default_sort: DEFAULT_V2_SORT.to_string(),
    };

    let folders = v1
        .folders
        .iter()
        .map(|f| FolderV2 {
            id: f.id.clone(),
            name: f.name.clone(),
            color: f.color.clone(),
            pinned: false,
        })
        .collect();

    let records = v1
        .records
        .iter()
        .map(|r| RecordV2 {
            id: r.id.clone(),
            folder_id: r.folder_id.clone(),
            title: r.title.clone(),
            body: r.body.clone(),
            tags: r.tags.clone(),
            archived: r.archived,
            due_date: r.due_date.clone(),
            created_at: r.created_at.clone(),
            word_count: compute_word_count(&r.body),
            priority: DEFAULT_V2_PRIORITY.to_string(),
        })
        .collect();

    let v2 = StateV2 {
        schema_version: STATE_SCHEMA_V2,
        app_id: APP_ID.to_string(),
        app_version: target_app_version.to_string(),
        preferences,
        folders,
        records,
        migration: Some(MigrationRecord {
            from_schema: STATE_SCHEMA_V1,
            to_schema: STATE_SCHEMA_V2,
            migrated_from_app_version: v1.app_version.clone(),
        }),
    };

    v2.validate()?;
    Ok(v2)
}

/// Test-only migration defects used to prove continuity checks detect data regressions.
#[cfg(any(test, feature = "test-broken-migration"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokenMigrationFault {
    DropLastRecord,
    CorruptFirstBody,
    DropFolderLink,
    BadWordCount,
}

#[cfg(any(test, feature = "test-broken-migration"))]
impl BrokenMigrationFault {
    /// Parses a test fault identifier (`drop-last`, `corrupt-body`, `drop-link`, `bad-word-count`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "drop-last" => Ok(Self::DropLastRecord),
            "corrupt-body" => Ok(Self::CorruptFirstBody),
            "drop-link" => Ok(Self::DropFolderLink),
            "bad-word-count" => Ok(Self::BadWordCount),
            other => Err(format!(
                "unknown broken migration fault '{other}' (expected drop-last, corrupt-body, drop-link, or bad-word-count)"
            )),
        }
    }
}

/// Test-only intentionally flawed v1-to-v2 migration that injects `fault`.
#[cfg(any(test, feature = "test-broken-migration"))]
pub fn migrate_v1_to_v2_broken(
    v1: &StateV1,
    target_app_version: &str,
    fault: BrokenMigrationFault,
) -> Result<StateV2, StateError> {
    let mut v2 = migrate_v1_to_v2(v1, target_app_version)?;
    match fault {
        BrokenMigrationFault::DropLastRecord => {
            if v2.records.pop().is_none() {
                return Err(StateError::Validation(
                    "DropLastRecord fault requires at least one v1 record".to_string(),
                ));
            }
        }
        BrokenMigrationFault::CorruptFirstBody => {
            let first = v2.records.first_mut().ok_or_else(|| {
                StateError::Validation(
                    "CorruptFirstBody fault requires at least one v1 record".to_string(),
                )
            })?;
            first.body = "[corrupted during migration]".to_string();
        }
        BrokenMigrationFault::DropFolderLink => {
            let linked = v2
                .records
                .iter_mut()
                .find(|r| r.folder_id.is_some())
                .ok_or_else(|| {
                    StateError::Validation(
                        "DropFolderLink fault requires at least one record with a folder_id"
                            .to_string(),
                    )
                })?;
            linked.folder_id = None;
        }
        BrokenMigrationFault::BadWordCount => {
            let first = v2.records.first_mut().ok_or_else(|| {
                StateError::Validation(
                    "BadWordCount fault requires at least one v1 record".to_string(),
                )
            })?;
            first.word_count = first.word_count.saturating_add(99);
        }
    }
    v2.validate()?;
    Ok(v2)
}

/// Initializes a new v2 state, loads an existing v2 state, or migrates an existing v1 state.
///
/// When migrating from v1, preserves `state.v1.backup.json` before replacing `state.json`.
pub fn init_or_load_v2_with_migration(
    state_dir: &Path,
    target_app_version: &str,
) -> Result<StateV2, StateError> {
    let target = state_file_path(state_dir);
    let _ = recover_backup_if_needed(&target)?;
    if !target.exists() {
        let fresh = StateV2::empty_default(target_app_version);
        save_state_v2_atomic(state_dir, &fresh)?;
        return Ok(fresh);
    }

    match load_any_state(state_dir)? {
        PersistedState::V2(v2) => Ok(v2),
        PersistedState::V1(v1) => {
            let backup_path = v1_backup_file_path(state_dir);
            if !backup_path.exists() {
                save_v1_backup_atomic(state_dir, &v1)?;
            }
            let migrated = migrate_v1_to_v2(&v1, target_app_version)?;
            save_state_v2_atomic(state_dir, &migrated)?;
            Ok(migrated)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::fixtures::{generate_v1_fixture, FixturePreset, DEFAULT_FIXTURE_SEED};
    use crate::store::{load_state_v2, save_state_v1_atomic};

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "upgradeproof_m0_mig_{label}_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn migrates_all_presets_preserving_ids_fields_and_relationships() {
        for preset in [
            FixturePreset::Normal,
            FixturePreset::Empty,
            FixturePreset::EdgeCases,
            FixturePreset::Large,
        ] {
            let v1 = generate_v1_fixture(preset, DEFAULT_FIXTURE_SEED, "1.0.0");
            let v2 = migrate_v1_to_v2(&v1, "2.0.0").expect("migration should succeed");

            assert_eq!(v2.schema_version, 2);
            assert_eq!(v2.app_version, "2.0.0");
            assert_eq!(v2.preferences.theme, v1.preferences.theme);
            assert_eq!(
                v2.preferences.autosave_seconds,
                v1.preferences.autosave_seconds
            );
            assert_eq!(v2.preferences.show_archived, v1.preferences.show_archived);
            assert_eq!(v2.preferences.default_sort, DEFAULT_V2_SORT);
            assert_eq!(v2.folders.len(), v1.folders.len());
            assert_eq!(v2.records.len(), v1.records.len());

            for (old_f, new_f) in v1.folders.iter().zip(v2.folders.iter()) {
                assert_eq!(new_f.id, old_f.id);
                assert_eq!(new_f.name, old_f.name);
                assert_eq!(new_f.color, old_f.color);
                assert!(!new_f.pinned);
            }

            for (old_r, new_r) in v1.records.iter().zip(v2.records.iter()) {
                assert_eq!(new_r.id, old_r.id);
                assert_eq!(new_r.folder_id, old_r.folder_id);
                assert_eq!(new_r.title, old_r.title);
                assert_eq!(new_r.body, old_r.body);
                assert_eq!(new_r.tags, old_r.tags);
                assert_eq!(new_r.archived, old_r.archived);
                assert_eq!(new_r.due_date, old_r.due_date);
                assert_eq!(new_r.created_at, old_r.created_at);
                assert_eq!(new_r.word_count, compute_word_count(&old_r.body));
                assert_eq!(new_r.priority, DEFAULT_V2_PRIORITY);
            }

            assert_eq!(
                v2.migration,
                Some(MigrationRecord {
                    from_schema: 1,
                    to_schema: 2,
                    migrated_from_app_version: "1.0.0".to_string(),
                })
            );
        }
    }

    #[test]
    fn startup_migration_writes_backup_and_is_idempotent() {
        let guard = TempDirGuard::new("startup_backup");
        let v1 = generate_v1_fixture(FixturePreset::EdgeCases, DEFAULT_FIXTURE_SEED, "1.0.0");
        save_state_v1_atomic(&guard.0, &v1).expect("save v1 state");

        let first =
            init_or_load_v2_with_migration(&guard.0, "2.0.0").expect("first v2 startup migration");
        assert!(v1_backup_file_path(&guard.0).exists());
        let backup_raw = fs::read_to_string(v1_backup_file_path(&guard.0)).expect("read backup");
        let backup_parsed: StateV1 = serde_json::from_str(&backup_raw).expect("parse backup");
        assert_eq!(backup_parsed, v1);

        let disk_v2 = load_state_v2(&guard.0).expect("load migrated v2");
        assert_eq!(disk_v2, first);

        let second =
            init_or_load_v2_with_migration(&guard.0, "2.0.0").expect("idempotent second load");
        assert_eq!(second, first);
    }
}
