//! Tauri 2 shell for the UpgradeProof M0 sample target (`Sample Notes`).

use sample_notes_core::AppIdentity;

/// Returns the running release identity and state schema version to the UI.
#[tauri::command]
fn get_app_info(app: tauri::AppHandle) -> AppIdentity {
    let version = app.package_info().version.to_string();
    let schema_version = if cfg!(feature = "mode-v1") || version.starts_with("1.") {
        1
    } else {
        2
    };
    AppIdentity::new(version, schema_version)
}

/// Starts the Sample Notes Tauri application shell.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_app_info])
        .run(tauri::generate_context!())
        .expect("error while running Sample Notes Tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_constants_match_core_identity() {
        let info = AppIdentity::new("1.0.0", 1);
        assert_eq!(info.app_id, sample_notes_core::APP_ID);
    }
}
