//! Deterministic v1-to-v2 state continuity verifier for `Sample Notes`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::state::{
    compute_word_count, FolderV1, FolderV2, RecordV1, RecordV2, StateV1, StateV2,
    DEFAULT_V2_PRIORITY, DEFAULT_V2_SORT, STATE_SCHEMA_V2,
};

/// Top-level continuity verification verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum VerificationStatus {
    Passed,
    Failed,
}

/// Deterministic mismatch entry recorded when observed v2 state violates continuity expectations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discrepancy {
    pub check_id: String,
    pub target_id: String,
    pub expected: serde_json::Value,
    pub observed: serde_json::Value,
    pub message: String,
}

/// Reproducible JSON verification report emitted by `verify_v1_to_v2_continuity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub report_version: u32,
    pub status: VerificationStatus,
    pub baseline_app_version: String,
    pub observed_app_version: String,
    pub baseline_record_count: usize,
    pub observed_record_count: usize,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub discrepancies: Vec<Discrepancy>,
}

struct CheckTracker {
    checks_passed: usize,
    discrepancies: Vec<Discrepancy>,
}

impl CheckTracker {
    fn new() -> Self {
        Self {
            checks_passed: 0,
            discrepancies: Vec::new(),
        }
    }

    fn record_check(
        &mut self,
        ok: bool,
        check_id: &str,
        target_id: &str,
        expected: serde_json::Value,
        observed: serde_json::Value,
        message: String,
    ) {
        if ok {
            self.checks_passed += 1;
        } else {
            self.discrepancies.push(Discrepancy {
                check_id: check_id.to_string(),
                target_id: target_id.to_string(),
                expected,
                observed,
                message,
            });
        }
    }
}

fn check_header_and_preferences(tracker: &mut CheckTracker, before: &StateV1, after: &StateV2) {
    tracker.record_check(
        after.schema_version == STATE_SCHEMA_V2,
        "schema-version",
        "$.schema_version",
        json!(STATE_SCHEMA_V2),
        json!(after.schema_version),
        format!(
            "expected schema_version {STATE_SCHEMA_V2}, got {}",
            after.schema_version
        ),
    );

    let validation = after.validate();
    tracker.record_check(
        validation.is_ok(),
        "v2-invariants",
        "$",
        json!("valid"),
        json!(validation
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_else(|| "valid".to_string())),
        validation
            .err()
            .map_or_else(String::new, |err| err.to_string()),
    );

    let prefs_preserved = after.preferences.theme == before.preferences.theme
        && after.preferences.autosave_seconds == before.preferences.autosave_seconds
        && after.preferences.show_archived == before.preferences.show_archived;
    tracker.record_check(
        prefs_preserved,
        "preferences-preserved",
        "$.preferences",
        json!(before.preferences),
        json!({
            "theme": after.preferences.theme,
            "autosave_seconds": after.preferences.autosave_seconds,
            "show_archived": after.preferences.show_archived,
        }),
        "v1 preferences were not preserved in v2 state".to_string(),
    );

    tracker.record_check(
        after.preferences.default_sort == DEFAULT_V2_SORT,
        "preferences-default-sort",
        "$.preferences.default_sort",
        json!(DEFAULT_V2_SORT),
        json!(after.preferences.default_sort),
        format!(
            "expected default_sort '{DEFAULT_V2_SORT}', got '{}'",
            after.preferences.default_sort
        ),
    );
}

fn check_folders(tracker: &mut CheckTracker, before: &[FolderV1], after: &[FolderV2]) {
    let observed_map: BTreeMap<&str, &FolderV2> =
        after.iter().map(|f| (f.id.as_str(), f)).collect();
    let expected_map: BTreeMap<&str, &FolderV1> =
        before.iter().map(|f| (f.id.as_str(), f)).collect();

    for (id, old_f) in &expected_map {
        match observed_map.get(id) {
            None => tracker.record_check(
                false,
                "folder-preserved",
                id,
                json!(old_f),
                serde_json::Value::Null,
                format!("folder '{id}' missing after migration"),
            ),
            Some(new_f) => {
                let matches =
                    new_f.name == old_f.name && new_f.color == old_f.color && !new_f.pinned;
                tracker.record_check(
                    matches,
                    "folder-preserved",
                    id,
                    json!({ "id": old_f.id, "name": old_f.name, "color": old_f.color, "pinned": false }),
                    json!(new_f),
                    format!("folder '{id}' fields changed unexpectedly"),
                );
            }
        }
    }

    for id in observed_map.keys() {
        if !expected_map.contains_key(id) {
            tracker.record_check(
                false,
                "no-unexpected-folders",
                id,
                serde_json::Value::Null,
                json!(observed_map[id]),
                format!("unexpected extra folder '{id}' created during migration"),
            );
        }
    }
}

fn check_records(tracker: &mut CheckTracker, before: &[RecordV1], after: &[RecordV2]) {
    let observed_map: BTreeMap<&str, &RecordV2> =
        after.iter().map(|r| (r.id.as_str(), r)).collect();
    let expected_map: BTreeMap<&str, &RecordV1> =
        before.iter().map(|r| (r.id.as_str(), r)).collect();

    tracker.record_check(
        after.len() == before.len(),
        "record-count",
        "$.records",
        json!(before.len()),
        json!(after.len()),
        format!(
            "expected {} record(s), observed {}",
            before.len(),
            after.len()
        ),
    );

    for (id, old_r) in &expected_map {
        let Some(new_r) = observed_map.get(id) else {
            tracker.record_check(
                false,
                "record-preserved",
                id,
                json!(old_r),
                serde_json::Value::Null,
                format!("record '{id}' dropped during migration"),
            );
            continue;
        };

        let fields_ok = new_r.folder_id == old_r.folder_id
            && new_r.title == old_r.title
            && new_r.body == old_r.body
            && new_r.tags == old_r.tags
            && new_r.archived == old_r.archived
            && new_r.due_date == old_r.due_date
            && new_r.created_at == old_r.created_at;
        tracker.record_check(
            fields_ok,
            "record-fields-preserved",
            id,
            json!({
                "folder_id": old_r.folder_id,
                "title": old_r.title,
                "body": old_r.body,
                "tags": old_r.tags,
                "archived": old_r.archived,
                "due_date": old_r.due_date,
                "created_at": old_r.created_at,
            }),
            json!({
                "folder_id": new_r.folder_id,
                "title": new_r.title,
                "body": new_r.body,
                "tags": new_r.tags,
                "archived": new_r.archived,
                "due_date": new_r.due_date,
                "created_at": new_r.created_at,
            }),
            format!("record '{id}' v1 fields were mutated during migration"),
        );

        let expected_words = compute_word_count(&old_r.body);
        tracker.record_check(
            new_r.word_count == expected_words,
            "record-transform-word-count",
            id,
            json!(expected_words),
            json!(new_r.word_count),
            format!(
                "record '{id}' word_count mismatch: expected {expected_words}, got {}",
                new_r.word_count
            ),
        );

        tracker.record_check(
            new_r.priority == DEFAULT_V2_PRIORITY,
            "record-default-priority",
            id,
            json!(DEFAULT_V2_PRIORITY),
            json!(new_r.priority),
            format!(
                "record '{id}' priority mismatch: expected '{DEFAULT_V2_PRIORITY}', got '{}'",
                new_r.priority
            ),
        );
    }

    for id in observed_map.keys() {
        if !expected_map.contains_key(id) {
            tracker.record_check(
                false,
                "no-unexpected-records",
                id,
                serde_json::Value::Null,
                json!(observed_map[id]),
                format!("unexpected extra record '{id}' appeared during migration"),
            );
        }
    }
}

/// Compares baseline v1 state against observed v2 state and returns a deterministic report.
#[must_use]
pub fn verify_v1_to_v2_continuity(before: &StateV1, after: &StateV2) -> VerificationReport {
    let mut tracker = CheckTracker::new();
    check_header_and_preferences(&mut tracker, before, after);
    check_folders(&mut tracker, &before.folders, &after.folders);
    check_records(&mut tracker, &before.records, &after.records);

    let checks_failed = tracker.discrepancies.len();
    let status = if checks_failed == 0 {
        VerificationStatus::Passed
    } else {
        VerificationStatus::Failed
    };

    VerificationReport {
        report_version: 1,
        status,
        baseline_app_version: before.app_version.clone(),
        observed_app_version: after.app_version.clone(),
        baseline_record_count: before.records.len(),
        observed_record_count: after.records.len(),
        checks_passed: tracker.checks_passed,
        checks_failed,
        discrepancies: tracker.discrepancies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{generate_v1_fixture, FixturePreset, DEFAULT_FIXTURE_SEED};
    use crate::migration::{migrate_v1_to_v2, migrate_v1_to_v2_broken, BrokenMigrationFault};

    #[test]
    fn verifier_passes_for_valid_migration_across_all_presets() {
        for preset in [
            FixturePreset::Normal,
            FixturePreset::Empty,
            FixturePreset::EdgeCases,
            FixturePreset::Large,
        ] {
            let v1 = generate_v1_fixture(preset, DEFAULT_FIXTURE_SEED, "1.0.0");
            let v2 = migrate_v1_to_v2(&v1, "2.0.0").expect("valid migration");
            let report = verify_v1_to_v2_continuity(&v1, &v2);
            assert_eq!(
                report.status,
                VerificationStatus::Passed,
                "preset {preset} failed unexpectedly: {:?}",
                report.discrepancies
            );
            assert_eq!(report.checks_failed, 0);
            assert!(report.discrepancies.is_empty());
        }
    }

    #[test]
    fn verifier_catches_dropped_record_deterministically() {
        let v1 = generate_v1_fixture(FixturePreset::Normal, DEFAULT_FIXTURE_SEED, "1.0.0");
        let broken = migrate_v1_to_v2_broken(&v1, "2.0.0", BrokenMigrationFault::DropLastRecord)
            .expect("broken migration constructed");

        let report_a = verify_v1_to_v2_continuity(&v1, &broken);
        let report_b = verify_v1_to_v2_continuity(&v1, &broken);

        assert_eq!(report_a, report_b);
        assert_eq!(report_a.status, VerificationStatus::Failed);
        assert_eq!(report_a.baseline_record_count, 24);
        assert_eq!(report_a.observed_record_count, 23);
        assert!(report_a
            .discrepancies
            .iter()
            .any(|d| d.check_id == "record-preserved" && d.target_id == "rec_0024"));
        assert_eq!(
            serde_json::to_string_pretty(&report_a).expect("serialize report a"),
            serde_json::to_string_pretty(&report_b).expect("serialize report b")
        );
    }

    #[test]
    fn verifier_catches_corrupted_body_dropped_link_and_bad_transform() {
        let v1 = generate_v1_fixture(FixturePreset::EdgeCases, DEFAULT_FIXTURE_SEED, "1.0.0");

        let corrupted =
            migrate_v1_to_v2_broken(&v1, "2.0.0", BrokenMigrationFault::CorruptFirstBody)
                .expect("corrupt body migration");
        let corrupt_report = verify_v1_to_v2_continuity(&v1, &corrupted);
        assert_eq!(corrupt_report.status, VerificationStatus::Failed);
        assert!(corrupt_report
            .discrepancies
            .iter()
            .any(|d| d.check_id == "record-fields-preserved" && d.target_id == "rec_edge_dup_1"));

        let unlinked = migrate_v1_to_v2_broken(&v1, "2.0.0", BrokenMigrationFault::DropFolderLink)
            .expect("drop link migration");
        let unlink_report = verify_v1_to_v2_continuity(&v1, &unlinked);
        assert_eq!(unlink_report.status, VerificationStatus::Failed);
        assert!(unlink_report
            .discrepancies
            .iter()
            .any(|d| d.check_id == "record-fields-preserved" && d.target_id == "rec_edge_dup_1"));

        let bad_words = migrate_v1_to_v2_broken(&v1, "2.0.0", BrokenMigrationFault::BadWordCount)
            .expect("bad word count migration");
        let word_report = verify_v1_to_v2_continuity(&v1, &bad_words);
        assert_eq!(word_report.status, VerificationStatus::Failed);
        assert!(word_report.discrepancies.iter().any(|d| d.check_id
            == "record-transform-word-count"
            && d.target_id == "rec_edge_dup_1"));
    }
}
