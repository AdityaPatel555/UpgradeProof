//! Deterministic CLI helper for seeding `Sample Notes` v1 fixtures.

use std::path::PathBuf;
use std::process::ExitCode;

use sample_notes_core::fixtures::{generate_v1_fixture, FixturePreset, DEFAULT_FIXTURE_SEED};
use sample_notes_core::store::save_state_v1_atomic;

fn print_usage() {
    eprintln!(
        "Usage:\n  sample-notes-cli seed [--preset normal|empty|edge_cases|large] [--seed N] [--state-dir DIR | --stdout]"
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print_usage();
        return ExitCode::from(2);
    };

    let result = match cmd.as_str() {
        "seed" => run_seed(&args[1..]),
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
