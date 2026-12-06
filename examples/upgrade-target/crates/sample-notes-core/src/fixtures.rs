//! Deterministic synthetic fixture generator for `Sample Notes` v1 state.
//!
//! Uses a fixed-seed SplitMix64 generator and synthetic vocabularies so outputs
//! are repeatable byte-for-byte and never access real host user data.

use std::fmt;

use crate::state::{FolderV1, PreferencesV1, RecordV1, StateV1, STATE_SCHEMA_V1};
use crate::APP_ID;

/// Default deterministic seed used across standard M0 fixtures.
pub const DEFAULT_FIXTURE_SEED: u64 = 42;

/// Supported synthetic fixture dataset presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixturePreset {
    Normal,
    Empty,
    EdgeCases,
    Large,
}

impl FixturePreset {
    /// Parses a preset name (`normal`, `empty`, `edge`, `edge_cases`, `large`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "normal" => Ok(Self::Normal),
            "empty" => Ok(Self::Empty),
            "edge" | "edge_cases" | "edge-cases" => Ok(Self::EdgeCases),
            "large" => Ok(Self::Large),
            other => Err(format!(
                "unknown fixture preset '{other}' (expected normal, empty, edge_cases, or large)"
            )),
        }
    }
}

impl fmt::Display for FixturePreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Normal => write!(f, "normal"),
            Self::Empty => write!(f, "empty"),
            Self::EdgeCases => write!(f, "edge_cases"),
            Self::Large => write!(f, "large"),
        }
    }
}

/// Pure, portable SplitMix64 PRNG so fixture generation is identical across platforms.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        debug_assert!(bound > 0);
        (self.next_u64() % (bound as u64)) as usize
    }
}

const TOPICS: &[&str] = &[
    "Release Checklist",
    "Migration Verification",
    "Backup Policy",
    "Desktop Preferences",
    "Contract Assertions",
    "Installer Packaging",
    "Evidence Collection",
    "Fixture Seed Notes",
];

const PHRASES: &[&str] = &[
    "Verify stable IDs survive across version upgrades.",
    "Preserve user-configured folders and optional due dates.",
    "Validate atomic state writes without host side effects.",
    "Synthetic record content generated strictly from fixed seed.",
    "Ensure nullable fields remain explicitly represented.",
    "Check ordering and tag arrays remain intact after migration.",
];

const TAG_POOL: &[&str] = &[
    "synthetic",
    "continuity",
    "release",
    "desktop",
    "migration",
    "qa",
];

const FOLDER_SPECS: &[(&str, &str, &str)] = &[
    ("fld_inbox", "Inbox", "slate"),
    ("fld_work", "Work", "blue"),
    ("fld_personal", "Personal", "green"),
    ("fld_archive", "Archive", "gray"),
    ("fld_release", "Release QA", "amber"),
    ("fld_docs", "Documentation", "indigo"),
    ("fld_notes", "Scratchpad", "teal"),
    ("fld_backlog", "Backlog", "purple"),
];

fn synthetic_timestamp(day_offset: usize, second_offset: usize) -> String {
    let day = 1 + (day_offset % 28);
    let hour = (second_offset / 3600) % 24;
    let minute = (second_offset / 60) % 60;
    let second = second_offset % 60;
    format!("2026-01-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn synthetic_folders(count: usize) -> Vec<FolderV1> {
    FOLDER_SPECS
        .iter()
        .take(count)
        .map(|(id, name, color)| FolderV1 {
            id: (*id).to_string(),
            name: (*name).to_string(),
            color: (*color).to_string(),
        })
        .collect()
}

fn generate_seeded_records(
    rng: &mut SplitMix64,
    folders: &[FolderV1],
    count: usize,
) -> Vec<RecordV1> {
    let mut records = Vec::with_capacity(count);
    for idx in 1..=count {
        let topic = TOPICS[rng.next_usize(TOPICS.len())];
        let phrase_a = PHRASES[rng.next_usize(PHRASES.len())];
        let phrase_b = PHRASES[rng.next_usize(PHRASES.len())];

        let folder_id = if folders.is_empty() || rng.next_usize(6) == 0 {
            None
        } else {
            Some(folders[rng.next_usize(folders.len())].id.clone())
        };

        let tag_a = TAG_POOL[rng.next_usize(TAG_POOL.len())];
        let tag_b = TAG_POOL[rng.next_usize(TAG_POOL.len())];
        let tags = if tag_a == tag_b {
            vec![tag_a.to_string()]
        } else {
            vec![tag_a.to_string(), tag_b.to_string()]
        };

        let archived = rng.next_usize(5) == 0;
        let due_date = if rng.next_usize(3) == 0 {
            Some(format!("2026-02-{:02}", 1 + rng.next_usize(28)))
        } else {
            None
        };

        let day_offset = rng.next_usize(28);
        let second_offset = rng.next_usize(86_400);

        records.push(RecordV1 {
            id: format!("rec_{idx:04}"),
            folder_id,
            title: format!("{topic} #{idx}"),
            body: format!("{phrase_a} {phrase_b}"),
            tags,
            archived,
            due_date,
            created_at: synthetic_timestamp(day_offset, second_offset),
        });
    }
    records
}

fn edge_case_state(seed: u64, app_version: &str) -> StateV1 {
    let mut rng = SplitMix64::new(seed);
    let folders = vec![
        FolderV1 {
            id: "fld_work_primary".to_string(),
            name: "Work".to_string(),
            color: "blue".to_string(),
        },
        FolderV1 {
            id: "fld_work_secondary".to_string(),
            name: "Work".to_string(),
            color: "teal".to_string(),
        },
        FolderV1 {
            id: "fld_unicode".to_string(),
            name: "日本語・ملفات 📝".to_string(),
            color: "indigo".to_string(),
        },
    ];

    let mut records = vec![
        RecordV1 {
            id: "rec_edge_dup_1".to_string(),
            folder_id: Some("fld_work_primary".to_string()),
            title: "Duplicate Title".to_string(),
            body: "First record sharing a human-readable title but distinct ID.".to_string(),
            tags: vec!["duplicate-name".to_string()],
            archived: false,
            due_date: None,
            created_at: "2026-01-02T09:00:00Z".to_string(),
        },
        RecordV1 {
            id: "rec_edge_dup_2".to_string(),
            folder_id: Some("fld_work_secondary".to_string()),
            title: "Duplicate Title".to_string(),
            body: "Second record sharing the same title in a second folder also named Work."
                .to_string(),
            tags: vec!["duplicate-name".to_string(), "linked".to_string()],
            archived: true,
            due_date: Some("2026-03-15".to_string()),
            created_at: "2026-01-03T10:30:00Z".to_string(),
        },
        RecordV1 {
            id: "rec_edge_unicode".to_string(),
            folder_id: Some("fld_unicode".to_string()),
            title: "Café 🚀 移行テスト اختبار".to_string(),
            body: "Unicode body: 記録保持 résumé naïve — line1\nline2 with emoji ✅".to_string(),
            tags: vec!["unicode".to_string(), "emoji".to_string()],
            archived: false,
            due_date: None,
            created_at: "2026-01-04T11:15:00Z".to_string(),
        },
        RecordV1 {
            id: "rec_edge_special_chars".to_string(),
            folder_id: None,
            title: "Quotes \" & <script>alert('xss')</script>".to_string(),
            body: "Backslash \\ path-like text and empty-nullable folder_id.".to_string(),
            tags: vec![],
            archived: false,
            due_date: None,
            created_at: "2026-01-05T12:00:00Z".to_string(),
        },
        RecordV1 {
            id: "rec_edge_empty_body".to_string(),
            folder_id: Some("fld_work_primary".to_string()),
            title: "Zero word body".to_string(),
            body: String::new(),
            tags: vec!["boundary".to_string()],
            archived: false,
            due_date: Some("2026-04-01".to_string()),
            created_at: "2026-01-06T13:45:00Z".to_string(),
        },
    ];

    records.extend(generate_seeded_records(&mut rng, &folders, 3));

    StateV1 {
        schema_version: STATE_SCHEMA_V1,
        app_id: APP_ID.to_string(),
        app_version: app_version.to_string(),
        preferences: PreferencesV1 {
            theme: "dark".to_string(),
            autosave_seconds: 15,
            show_archived: true,
        },
        folders,
        records,
    }
}

/// Generates a deterministic v1 synthetic state for `preset` and `seed`.
#[must_use]
pub fn generate_v1_fixture(preset: FixturePreset, seed: u64, app_version: &str) -> StateV1 {
    let mut rng = SplitMix64::new(seed);
    match preset {
        FixturePreset::Empty => StateV1 {
            schema_version: STATE_SCHEMA_V1,
            app_id: APP_ID.to_string(),
            app_version: app_version.to_string(),
            preferences: PreferencesV1::default(),
            folders: Vec::new(),
            records: Vec::new(),
        },
        FixturePreset::Normal => {
            let folders = synthetic_folders(4);
            let records = generate_seeded_records(&mut rng, &folders, 24);
            StateV1 {
                schema_version: STATE_SCHEMA_V1,
                app_id: APP_ID.to_string(),
                app_version: app_version.to_string(),
                preferences: PreferencesV1::default(),
                folders,
                records,
            }
        }
        FixturePreset::EdgeCases => edge_case_state(seed, app_version),
        FixturePreset::Large => {
            let folders = synthetic_folders(8);
            let records = generate_seeded_records(&mut rng, &folders, 500);
            StateV1 {
                schema_version: STATE_SCHEMA_V1,
                app_id: APP_ID.to_string(),
                app_version: app_version.to_string(),
                preferences: PreferencesV1 {
                    theme: "system".to_string(),
                    autosave_seconds: 60,
                    show_archived: false,
                },
                folders,
                records,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_seed_generation_is_repeatable_across_all_presets() {
        for preset in [
            FixturePreset::Normal,
            FixturePreset::Empty,
            FixturePreset::EdgeCases,
            FixturePreset::Large,
        ] {
            let first = generate_v1_fixture(preset, DEFAULT_FIXTURE_SEED, "1.0.0");
            let second = generate_v1_fixture(preset, DEFAULT_FIXTURE_SEED, "1.0.0");
            assert_eq!(first, second);
            assert_eq!(
                serde_json::to_string_pretty(&first).expect("serialize first"),
                serde_json::to_string_pretty(&second).expect("serialize second")
            );
            first
                .validate()
                .expect("generated fixture must satisfy v1 invariants");
        }
    }

    #[test]
    fn different_seeds_change_seeded_datasets() {
        let a = generate_v1_fixture(FixturePreset::Normal, 42, "1.0.0");
        let b = generate_v1_fixture(FixturePreset::Normal, 99, "1.0.0");
        assert_ne!(a, b);
    }

    #[test]
    fn edge_cases_cover_duplicates_unicode_nullable_and_empty_body() {
        let state = generate_v1_fixture(FixturePreset::EdgeCases, DEFAULT_FIXTURE_SEED, "1.0.0");
        assert!(state.folders.iter().filter(|f| f.name == "Work").count() == 2);
        assert!(
            state
                .records
                .iter()
                .filter(|r| r.title == "Duplicate Title")
                .count()
                == 2
        );
        assert!(state.records.iter().any(|r| r.folder_id.is_none()));
        assert!(state.records.iter().any(|r| r.due_date.is_none()));
        assert!(state.records.iter().any(|r| r.body.is_empty()));
        assert!(state.records.iter().any(|r| r.title.contains("🚀")));
    }

    #[test]
    fn fixture_output_contains_no_host_user_identifiers() {
        let state = generate_v1_fixture(FixturePreset::Normal, DEFAULT_FIXTURE_SEED, "1.0.0");
        let serialized = serde_json::to_string(&state).expect("serialize fixture");
        assert!(!serialized.contains("C:\\Users\\"));
        assert!(!serialized.contains("/home/"));
        for var in ["USERNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Ok(val) = std::env::var(var) {
                let trimmed = val.trim();
                if trimmed.len() >= 4 {
                    assert!(
                        !serialized.contains(trimmed),
                        "fixture leaked host env var {var}"
                    );
                }
            }
        }
    }
}
