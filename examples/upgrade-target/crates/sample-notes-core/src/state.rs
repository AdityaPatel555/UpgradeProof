//! Versioned state models and validation for `Sample Notes` v1 (`schema_version = 1`).

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::APP_ID;

/// Current v1 on-disk JSON schema version.
pub const STATE_SCHEMA_V1: u32 = 1;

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

/// Synthetic folder / category entity with a stable ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderV1 {
    pub id: String,
    pub name: String,
    pub color: String,
}

/// Synthetic note record entity with stable ID and optional folder relationship.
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
        if self.schema_version != STATE_SCHEMA_V1 {
            return Err(StateError::UnsupportedSchemaVersion {
                expected: STATE_SCHEMA_V1,
                actual: self.schema_version,
            });
        }
        if self.app_id != APP_ID {
            return Err(StateError::Validation(format!(
                "unexpected app_id '{}', expected '{APP_ID}'",
                self.app_id
            )));
        }

        let mut folder_ids = HashSet::with_capacity(self.folders.len());
        for folder in &self.folders {
            if folder.id.trim().is_empty() {
                return Err(StateError::Validation(
                    "folder id must not be empty".to_string(),
                ));
            }
            if !folder_ids.insert(folder.id.as_str()) {
                return Err(StateError::Validation(format!(
                    "duplicate folder id '{}'",
                    folder.id
                )));
            }
        }

        let mut record_ids = HashSet::with_capacity(self.records.len());
        for record in &self.records {
            if record.id.trim().is_empty() {
                return Err(StateError::Validation(
                    "record id must not be empty".to_string(),
                ));
            }
            if !record_ids.insert(record.id.as_str()) {
                return Err(StateError::Validation(format!(
                    "duplicate record id '{}'",
                    record.id
                )));
            }
            if let Some(folder_id) = &record.folder_id {
                if !folder_ids.contains(folder_id.as_str()) {
                    return Err(StateError::Validation(format!(
                        "record '{}' references missing folder '{}'",
                        record.id, folder_id
                    )));
                }
            }
        }

        Ok(())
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

        let mut next_index = self.records.len() + 1;
        let id = loop {
            let candidate = format!("rec_{next_index:04}");
            if !self.records.iter().any(|r| r.id == candidate) {
                break candidate;
            }
            next_index += 1;
        };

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_default_validates() {
        let state = StateV1::empty_default("1.0.0");
        assert!(state.validate().is_ok());
        assert_eq!(state.schema_version, 1);
        assert_eq!(state.folders.len(), 1);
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
}
