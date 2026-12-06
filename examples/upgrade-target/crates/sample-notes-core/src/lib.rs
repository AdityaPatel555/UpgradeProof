//! Core domain types, persisted state models, and atomic store for `Sample Notes`.

pub mod fixtures;
pub mod migration;
pub mod state;
pub mod store;
pub mod verifier;

use serde::{Deserialize, Serialize};

/// Stable application identifier used across v1.0.0 and v2.0.0 releases.
pub const APP_ID: &str = "com.upgradeproof.samplenotes";

/// Human-readable application name.
pub const APP_NAME: &str = "Sample Notes";

/// Build-time target release metadata returned to the sample app shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdentity {
    pub app_id: String,
    pub app_name: String,
    pub app_version: String,
    pub state_schema_version: u32,
}

impl AppIdentity {
    /// Builds the identity summary for the selected release version and schema version.
    #[must_use]
    pub fn new(app_version: impl Into<String>, state_schema_version: u32) -> Self {
        Self {
            app_id: APP_ID.to_string(),
            app_name: APP_NAME.to_string(),
            app_version: app_version.into(),
            state_schema_version,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_identity_preserves_stable_id() {
        let v1 = AppIdentity::new("1.0.0", 1);
        assert_eq!(v1.app_id, "com.upgradeproof.samplenotes");
        assert_eq!(v1.app_name, "Sample Notes");
        assert_eq!(v1.app_version, "1.0.0");
        assert_eq!(v1.state_schema_version, 1);
    }
}
