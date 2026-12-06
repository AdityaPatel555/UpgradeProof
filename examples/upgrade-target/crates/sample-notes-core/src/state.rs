//! Versioned state models and validation for `Sample Notes` v1 and v2.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::APP_ID;

/// Current v1 on-disk JSON schema version.
pub const STATE_SCHEMA_V1: u32 = 1;

/// Current v2 on-disk JSON schema version.
pub const STATE_SCHEMA_V2: u32 = 2;

/// Default v2 sort preference introduced in schema v2.
pub const DEFAULT_V2_SORT: &str = "created_desc";

/// Default v2 note priority introduced in schema v2.
pub const DEFAULT_V2_PRIORITY: &str = "normal";

/// User preferences persisted in v1 state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferencesV1 {
    pub theme: String,
    pub autosave_seconds: u32,
    pub show_archived: bool,
}

impl Default for PreferencesV1 {
    fn default() -> Self {
        Self {
            theme: "light".to_string(),
            autosave_seconds: 30,
            show_archived: false,
        }
    }
}

/// User preferences persisted in v2 state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferencesV2 {
    pub theme: String,
    pub autosave_seconds: u32,
    pub show_archived: bool,
    pub default_sort: String,
}

impl Default for PreferencesV2 {
    fn default() -> Self {
        Self {
            theme: "light".to_string(),
            autosave_seconds: 30,
            show_archived: false,
            default_sort: DEFAULT_V2_SORT.to_string(),
        }
    }
}

/// Synthetic folder / category entity with a stable ID (v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderV1 {
    pub id: String,
    pub name: String,
    pub color: String,
}

/// Synthetic folder / category entity with a stable ID (v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderV2 {
    pub id: String,
    pub name: String,
    pub color: String,
    pub pinned: bool,
}

/// Synthetic note record entity with stable ID and optional folder relationship (v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordV1 {
    pub id: String,
    pub folder_id: Option<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub archived: bool,
    pub due_date: Option<String>,
    pub created_at: String,
}

/// Synthetic note record entity with stable ID and v2 transformed/default fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordV2 {
    pub id: String,
    pub folder_id: Option<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub archived: bool,
    pub due_date: Option<String>,
    pub created_at: String,
    pub word_count: usize,
    pub priority: String,
}

/// Deterministic migration provenance recorded inside v2 state when upgraded from v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRecord {
    pub from_schema: u32,
    pub to_schema: u32,
    pub migrated_from_app_version: String,
}

/// Root v1 persisted state structure written to `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateV1 {
    pub schema_version: u32,
    pub app_id: String,
    pub app_version: String,
    pub preferences: PreferencesV1,
    pub folders: Vec<FolderV1>,
    pub records: Vec<RecordV1>,
}

/// Root v2 persisted state structure written to `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateV2 {
    pub schema_version: u32,
    pub app_id: String,
    pub app_version: String,
    pub preferences: PreferencesV2,
    pub folders: Vec<FolderV2>,
    pub records: Vec<RecordV2>,
    pub migration: Option<MigrationRecord>,
}

/// Schema-agnostic persisted state returned by store loaders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PersistedState {
    V1(StateV1),
    V2(StateV2),
}

impl PersistedState {
    /// Returns the numeric schema version of the state payload.
    #[must_use]
    pub fn schema_version(&self) -> u32 {
        match self {
            Self::V1(s) => s.schema_version,
            Self::V2(s) => s.schema_version,
        }
    }
}

/// Errors produced when validating or persisting `Sample Notes` state.
#[derive(Debug)]
pub enum StateError {
    Io(std::io::Error),
    Json(serde_json::Error),
    UnsupportedSchemaVersion { expected: u32, actual: u32 },
    Validation(String),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error accessing state: {err}"),
            Self::Json(err) => write!(f, "JSON error parsing or serializing state: {err}"),
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported state schema_version: expected {expected}, got {actual}"
                )
            }
            Self::Validation(msg) => write!(f, "state validation failed: {msg}"),
        }
    }
}

impl std::error::Error for StateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::UnsupportedSchemaVersion { .. } | Self::Validation(_) => None,
        }
    }
}

impl From<std::io::Error> for StateError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for StateError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

/// Computes deterministic whitespace-delimited word count for v2 `word_count`.
#[must_use]
pub fn compute_word_count(body: &str) -> usize {
    body.split_whitespace().count()
}

fn validate_entity_graph<'a>(
    schema_version: u32,
    expected_schema: u32,
    app_id: &str,
    folder_ids_iter: impl Iterator<Item = &'a str>,
    record_refs_iter: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> Result<(), StateError> {
    if schema_version != expected_schema {
        return Err(StateError::UnsupportedSchemaVersion {
            expected: expected_schema,
            actual: schema_version,
        });
    }
    if app_id != APP_ID {
        return Err(StateError::Validation(format!(
            "unexpected app_id '{app_id}', expected '{APP_ID}'"
        )));
    }

    let mut folder_ids = HashSet::new();
    for fid in folder_ids_iter {
        if fid.trim().is_empty() {
            return Err(StateError::Validation(
                "folder id must not be empty".to_string(),
            ));
        }
        if !folder_ids.insert(fid) {
            return Err(StateError::Validation(format!(
                "duplicate folder id '{fid}'"
            )));
        }
    }

    let mut record_ids = HashSet::new();
    for (rid, folder_ref) in record_refs_iter {
        if rid.trim().is_empty() {
            return Err(StateError::Validation(
                "record id must not be empty".to_string(),
            ));
        }
        if !record_ids.insert(rid) {
            return Err(StateError::Validation(format!(
                "duplicate record id '{rid}'"
            )));
        }
        if let Some(target_fid) = folder_ref {
            if !folder_ids.contains(target_fid) {
                return Err(StateError::Validation(format!(
                    "record '{rid}' references missing folder '{target_fid}'"
                )));
            }
        }
    }

    Ok(())
}

fn next_sequential_record_id<'a>(existing: impl Iterator<Item = &'a str>, count: usize) -> String {
    let used: HashSet<&str> = existing.collect();
    let mut next_index = count + 1;
    loop {
        let candidate = format!("rec_{next_index:04}");
        if !used.contains(candidate.as_str()) {
            return candidate;
        }
        next_index += 1;
    }
}

impl StateV1 {
    /// Creates an empty, valid v1 state with one default folder (`Inbox`).
    #[must_use]
    pub fn empty_default(app_version: impl Into<String>) -> Self {
        Self {
            schema_version: STATE_SCHEMA_V1,
            app_id: APP_ID.to_string(),
            app_version: app_version.into(),
            preferences: PreferencesV1::default(),
            folders: vec![FolderV1 {
                id: "fld_inbox".to_string(),
                name: "Inbox".to_string(),
                color: "slate".to_string(),
            }],
            records: Vec::new(),
        }
    }

    /// Validates v1 schema invariants: schema version, app ID, unique IDs, and folder links.
    pub fn validate(&self) -> Result<(), StateError> {
        validate_entity_graph(
            self.schema_version,
            STATE_SCHEMA_V1,
            &self.app_id,
            self.folders.iter().map(|f| f.id.as_str()),
            self.records
                .iter()
                .map(|r| (r.id.as_str(), r.folder_id.as_deref())),
        )
    }

    /// Appends a synthetic note with a deterministic sequential ID (`rec_NNNN`).
    pub fn append_note(
        &mut self,
        title: String,
        body: String,
        folder_id: Option<String>,
        created_at: String,
    ) -> Result<RecordV1, StateError> {
        if let Some(fid) = &folder_id {
            if !self.folders.iter().any(|f| &f.id == fid) {
                return Err(StateError::Validation(format!(
                    "cannot add note to unknown folder '{fid}'"
                )));
            }
        }

        let id = next_sequential_record_id(
            self.records.iter().map(|r| r.id.as_str()),
            self.records.len(),
        );
        let record = RecordV1 {
            id,
            folder_id,
            title,
            body,
            tags: vec!["manual".to_string()],
            archived: false,
            due_date: None,
            created_at,
        };
        self.records.push(record.clone());
        self.validate()?;
        Ok(record)
    }
}

impl StateV2 {
    /// Creates an empty, valid v2 state with one default folder (`Inbox`).
    #[must_use]
    pub fn empty_default(app_version: impl Into<String>) -> Self {
        Self {
            schema_version: STATE_SCHEMA_V2,
            app_id: APP_ID.to_string(),
            app_version: app_version.into(),
            preferences: PreferencesV2::default(),
            folders: vec![FolderV2 {
                id: "fld_inbox".to_string(),
                name: "Inbox".to_string(),
                color: "slate".to_string(),
                pinned: false,
            }],
            records: Vec::new(),
            migration: None,
        }
    }

    /// Validates v2 schema invariants: schema version, app ID, unique IDs, folder links, and v2 fields.
    pub fn validate(&self) -> Result<(), StateError> {
        validate_entity_graph(
            self.schema_version,
            STATE_SCHEMA_V2,
            &self.app_id,
            self.folders.iter().map(|f| f.id.as_str()),
            self.records
                .iter()
                .map(|r| (r.id.as_str(), r.folder_id.as_deref())),
        )?;
        if self.preferences.default_sort.trim().is_empty() {
            return Err(StateError::Validation(
                "v2 preferences.default_sort must not be empty".to_string(),
            ));
        }
        for record in &self.records {
            if record.priority.trim().is_empty() {
                return Err(StateError::Validation(format!(
                    "v2 record '{}' priority must not be empty",
                    record.id
                )));
            }
        }
        Ok(())
    }

    /// Appends a synthetic note with v2 fields and persists valid invariants.
    pub fn append_note(
        &mut self,
        title: String,
        body: String,
        folder_id: Option<String>,
        created_at: String,
    ) -> Result<RecordV2, StateError> {
        if let Some(fid) = &folder_id {
            if !self.folders.iter().any(|f| &f.id == fid) {
                return Err(StateError::Validation(format!(
                    "cannot add note to unknown folder '{fid}'"
                )));
            }
        }

        let id = next_sequential_record_id(
            self.records.iter().map(|r| r.id.as_str()),
            self.records.len(),
        );
        let word_count = compute_word_count(&body);
        let record = RecordV2 {
            id,
            folder_id,
            title,
            body,
            tags: vec!["manual".to_string()],
            archived: false,
            due_date: None,
            created_at,
            word_count,
            priority: DEFAULT_V2_PRIORITY.to_string(),
        };
        self.records.push(record.clone());
        self.validate()?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_default_validates() {
        let v1 = StateV1::empty_default("1.0.0");
        assert!(v1.validate().is_ok());
        assert_eq!(v1.schema_version, 1);
        assert_eq!(v1.folders.len(), 1);

        let v2 = StateV2::empty_default("2.0.0");
        assert!(v2.validate().is_ok());
        assert_eq!(v2.schema_version, 2);
        assert_eq!(v2.preferences.default_sort, DEFAULT_V2_SORT);
    }

    #[test]
    fn rejects_broken_folder_reference() {
        let mut state = StateV1::empty_default("1.0.0");
        state.records.push(RecordV1 {
            id: "rec_0001".to_string(),
            folder_id: Some("fld_missing".to_string()),
            title: "Orphan".to_string(),
            body: "Broken link".to_string(),
            tags: vec![],
            archived: false,
            due_date: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        });

        let err = state.validate().expect_err("expected missing folder error");
        assert!(err.to_string().contains("fld_missing"));
    }

    #[test]
    fn rejects_duplicate_record_ids() {
        let mut state = StateV1::empty_default("1.0.0");
        let rec = RecordV1 {
            id: "rec_0001".to_string(),
            folder_id: Some("fld_inbox".to_string()),
            title: "One".to_string(),
            body: "Body".to_string(),
            tags: vec![],
            archived: false,
            due_date: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        };
        state.records.push(rec.clone());
        state.records.push(rec);

        let err = state.validate().expect_err("expected duplicate ID error");
        assert!(err.to_string().contains("duplicate record id"));
    }

    #[test]
    fn v2_rejects_empty_priority() {
        let mut v2 = StateV2::empty_default("2.0.0");
        v2.records.push(RecordV2 {
            id: "rec_0001".to_string(),
            folder_id: Some("fld_inbox".to_string()),
            title: "Note".to_string(),
            body: "Hello world".to_string(),
            tags: vec![],
            archived: false,
            due_date: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            word_count: 2,
            priority: "  ".to_string(),
        });
        let err = v2.validate().expect_err("expected empty priority error");
        assert!(err.to_string().contains("priority"));
    }
}
