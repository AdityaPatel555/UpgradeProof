//! Deterministic CLI helper for seeding `Sample Notes` v1 fixtures and migrating state.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use sample_notes_core::fixtures::{generate_v1_fixture, FixturePreset, DEFAULT_FIXTURE_SEED};
use sample_notes_core::migration::{init_or_load_v2_with_migration, migrate_v1_to_v2};
use sample_notes_core::state::StateV1;
use sample_notes_core::store::save_state_v1_atomic;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         sample-notes-cli seed [--preset normal|empty|edge_cases|large] [--seed N] [--state-dir DIR | --stdout]\n  \
         sample-notes-cli migrate (--state-dir DIR | --in FILE --out FILE)"
    );
}

fn run_seed(args: &[String]) -> Result<(), String> {
    let mut preset = FixturePreset::Normal;
    let mut seed = DEFAULT_FIXTURE_SEED;
    let mut state_dir: Option<PathBuf> = None;
    let mut to_stdout = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--preset" => {
                i += 1;
                let val = args.get(i).ok_or("--preset requires a value")?;
                preset = FixturePreset::parse(val)?;
            }
            "--seed" => {
                i += 1;
                let val = args.get(i).ok_or("--seed requires a numeric value")?;
                seed = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid seed '{val}'"))?;
            }
            "--state-dir" => {
                i += 1;
                let val = args.get(i).ok_or("--state-dir requires a path")?;
                state_dir = Some(PathBuf::from(val));
            }
            "--stdout" => {
                to_stdout = true;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let state = generate_v1_fixture(preset, seed, "1.0.0");
    if let Some(dir) = state_dir {
        let written = save_state_v1_atomic(&dir, &state).map_err(|e| e.to_string())?;
        println!(
            "Wrote {} record(s) to {}",
            state.records.len(),
            written.display()
        );
    }
    if to_stdout || args.iter().all(|a| a != "--state-dir") {
        let json = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
        println!("{json}");
    }

    Ok(())
}

fn run_migrate(args: &[String]) -> Result<(), String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                i += 1;
                let val = args.get(i).ok_or("--state-dir requires a path")?;
                state_dir = Some(PathBuf::from(val));
            }
            "--in" => {
                i += 1;
                let val = args.get(i).ok_or("--in requires a file path")?;
                input_path = Some(PathBuf::from(val));
            }
            "--out" => {
                i += 1;
                let val = args.get(i).ok_or("--out requires a file path")?;
                output_path = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    if let Some(dir) = state_dir {
        let v2 = init_or_load_v2_with_migration(&dir, "2.0.0").map_err(|e| e.to_string())?;
        println!(
            "Migrated {} record(s) in {} to schema v{}",
            v2.records.len(),
            dir.display(),
            v2.schema_version
        );
        return Ok(());
    }

    let (Some(in_p), Some(out_p)) = (input_path, output_path) else {
        return Err("provide either --state-dir DIR or both --in FILE and --out FILE".to_string());
    };
    let raw = fs::read_to_string(&in_p).map_err(|e| e.to_string())?;
    let v1: StateV1 = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let v2 = migrate_v1_to_v2(&v1, "2.0.0").map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&v2).map_err(|e| e.to_string())?;
    if let Some(parent) = out_p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(&out_p, format!("{json}\n")).map_err(|e| e.to_string())?;
    println!(
        "Migrated {} record(s) from {} to {}",
        v2.records.len(),
        in_p.display(),
        out_p.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print_usage();
        return ExitCode::from(2);
    };

    let result = match cmd.as_str() {
        "seed" => run_seed(&args[1..]),
        "migrate" => run_migrate(&args[1..]),
        "--help" | "-h" => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        other => Err(format!("unknown subcommand '{other}'")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}
