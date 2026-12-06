//! Tauri 2 shell and persisted state bridge for `Sample Notes` (v1.0.0 and v2.0.0).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sample_notes_core::migration::init_or_load_v2_with_migration;
use sample_notes_core::state::PersistedState;
use sample_notes_core::store::{
    init_or_load_v1, save_state_v1_atomic, save_state_v2_atomic, state_file_path,
};
use sample_notes_core::AppIdentity;
use serde::Serialize;
use tauri::{Manager, State};

struct AppRuntime {
    state_dir: PathBuf,
    app_version: String,
    is_v1_release: bool,
    lock: Mutex<()>,
}

/// State payload exposed to the Sample Notes UI.
#[derive(Debug, Clone, Serialize)]
struct UiStateResponse {
    identity: AppIdentity,
    state_file: String,
    state: PersistedState,
}

#[derive(Debug)]
struct LaunchArgs {
    state_dir_override: Option<PathBuf>,
    headless_init: bool,
}

fn is_v1_release(app_version: &str) -> bool {
    cfg!(feature = "mode-v1") || app_version.starts_with("1.")
}

fn parse_launch_args<I, S>(args: I) -> Result<LaunchArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().skip(1);
    let mut state_dir_override = None;
    let mut headless_init = false;

    while let Some(arg) = iter.next() {
        match arg.as_ref() {
            "--headless-init" => headless_init = true,
            "--state-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--state-dir requires a directory path".to_string())?;
                if val.as_ref().trim().is_empty() {
                    return Err("--state-dir path must not be empty".to_string());
                }
                state_dir_override = Some(PathBuf::from(val.as_ref()));
            }
            _ => {}
        }
    }

    Ok(LaunchArgs {
        state_dir_override,
        headless_init,
    })
}

fn init_or_load_for_release(
    state_dir: &Path,
    app_version: &str,
    v1_mode: bool,
) -> Result<PersistedState, String> {
    if v1_mode {
        let state = init_or_load_v1(state_dir, app_version).map_err(|err| err.to_string())?;
        return Ok(PersistedState::V1(state));
    }

    let migrated_or_loaded =
        init_or_load_v2_with_migration(state_dir, app_version).map_err(|err| err.to_string())?;
    Ok(PersistedState::V2(migrated_or_loaded))
}

/// Returns the running release identity and state schema version to the UI.
#[tauri::command]
fn get_app_info(runtime: State<'_, AppRuntime>) -> AppIdentity {
    let schema_version = if runtime.is_v1_release { 1 } else { 2 };
    AppIdentity::new(runtime.app_version.clone(), schema_version)
}

/// Reads the current persisted `state.json` from the app data directory.
#[tauri::command]
fn get_state(runtime: State<'_, AppRuntime>) -> Result<UiStateResponse, String> {
    let _guard = runtime
        .lock
        .lock()
        .map_err(|_| "runtime state lock poisoned".to_string())?;
    let state = init_or_load_for_release(
        &runtime.state_dir,
        &runtime.app_version,
        runtime.is_v1_release,
    )?;
    Ok(UiStateResponse {
        identity: AppIdentity::new(runtime.app_version.clone(), state.schema_version()),
        state_file: state_file_path(&runtime.state_dir)
            .to_string_lossy()
            .into_owned(),
        state,
    })
}

/// Appends a synthetic note and persists it atomically to `state.json`.
#[tauri::command]
fn add_note(
    runtime: State<'_, AppRuntime>,
    title: String,
    body: String,
    folder_id: Option<String>,
) -> Result<UiStateResponse, String> {
    let trimmed_title = title.trim().to_string();
    if trimmed_title.is_empty() {
        return Err("note title must not be empty".to_string());
    }

    let _guard = runtime
        .lock
        .lock()
        .map_err(|_| "runtime state lock poisoned".to_string())?;
    let mut state = init_or_load_for_release(
        &runtime.state_dir,
        &runtime.app_version,
        runtime.is_v1_release,
    )?;

    match &mut state {
        PersistedState::V1(v1) => {
            v1.append_note(
                trimmed_title,
                body,
                folder_id,
                "2026-01-01T00:00:00Z".to_string(),
            )
            .map_err(|err| err.to_string())?;
            save_state_v1_atomic(&runtime.state_dir, v1).map_err(|err| err.to_string())?;
        }
        PersistedState::V2(v2) => {
            v2.append_note(
                trimmed_title,
                body,
                folder_id,
                "2026-01-01T00:00:00Z".to_string(),
            )
            .map_err(|err| err.to_string())?;
            save_state_v2_atomic(&runtime.state_dir, v2).map_err(|err| err.to_string())?;
        }
    }

    Ok(UiStateResponse {
        identity: AppIdentity::new(runtime.app_version.clone(), state.schema_version()),
        state_file: state_file_path(&runtime.state_dir)
            .to_string_lossy()
            .into_owned(),
        state,
    })
}

/// Starts the Sample Notes Tauri application shell.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let launch_args = parse_launch_args(std::env::args()).expect("invalid launch arguments");

    tauri::Builder::default()
        .setup(move |app| {
            let app_version = app.package_info().version.to_string();
            let v1_mode = is_v1_release(&app_version);
            let state_dir = match &launch_args.state_dir_override {
                Some(path) => path.clone(),
                None => app.path().app_data_dir()?,
            };
            init_or_load_for_release(&state_dir, &app_version, v1_mode)
                .map_err(|msg| -> Box<dyn std::error::Error> { msg.into() })?;

            if launch_args.headless_init {
                app.handle().exit(0);
                return Ok(());
            }

            app.manage(AppRuntime {
                state_dir,
                app_version,
                is_v1_release: v1_mode,
                lock: Mutex::new(()),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![get_app_info, get_state, add_note])
        .run(tauri::generate_context!())
        .expect("error while running Sample Notes Tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_launch_args_supports_headless_and_state_dir() {
        let parsed = parse_launch_args([
            "sample-notes.exe",
            "--headless-init",
            "--state-dir",
            "C:\\temp\\run1",
        ])
        .expect("valid launch args");
        assert!(parsed.headless_init);
        assert_eq!(
            parsed.state_dir_override,
            Some(PathBuf::from("C:\\temp\\run1"))
        );
    }

    #[test]
    fn parse_launch_args_rejects_missing_state_dir_value() {
        let err = parse_launch_args(["sample-notes.exe", "--state-dir"])
            .expect_err("missing --state-dir value must fail");
        assert!(err.contains("--state-dir"));
    }

    #[test]
    fn shell_constants_match_core_identity() {
        let info = AppIdentity::new("2.0.0", 2);
        assert_eq!(info.app_id, sample_notes_core::APP_ID);
        assert_eq!(info.state_schema_version, 2);
    }
}
