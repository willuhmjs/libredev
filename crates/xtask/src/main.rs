//! Deterministic development tasks (spec 33 R2.2).
//!
//! `cargo run -p xtask -- openapi --write` regenerates the repository-root
//! `openapi.json` snapshot from the mounted operation surface plus the
//! `libredev-types` schema catalog. `--check` verifies the committed bytes
//! match a fresh generation (the CI generation gate). The snapshot must be
//! reproducible from the source tree alone: stable ordering, pretty JSON, no
//! timestamps or machine paths.

mod document;
mod surface;

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Repository root, resolved at compile time so the command works from any
/// working directory under `cargo run`.
fn snapshot_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|crates| crates.parent())
        .expect("repository root above crates/xtask")
        .join("openapi.json")
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: cargo run -p xtask -- openapi --write | --check\n\n\
         openapi --write   regenerate openapi.json from the mounted surface\n\
         openapi --check   verify openapi.json matches a fresh generation (CI gate)"
    );
    ExitCode::from(2)
}

fn openapi(args: &[String]) -> ExitCode {
    let mode = match args.first().map(String::as_str) {
        Some("--write") => Mode::Write,
        Some("--check") => Mode::Check,
        _ => return usage(),
    };
    if args.len() > 1 {
        eprintln!("xtask: unexpected extra arguments: {}", args[1..].join(" "));
        return ExitCode::from(2);
    }
    let path = snapshot_path();
    let rendered = document::render();
    match mode {
        Mode::Write => {
            if let Err(error) = fs::write(&path, &rendered) {
                eprintln!("xtask: failed to write {}: {error}", path.display());
                return ExitCode::FAILURE;
            }
            let (paths, operations, schemas) = document::stats();
            println!(
                "xtask: wrote {} ({paths} paths, {operations} operations, {schemas} schemas)",
                path.display()
            );
            ExitCode::SUCCESS
        }
        Mode::Check => match fs::read_to_string(&path) {
            Ok(committed) if committed == rendered => {
                let (paths, operations, schemas) = document::stats();
                println!(
                    "xtask: openapi.json is current ({paths} paths, {operations} operations, {schemas} schemas)"
                );
                ExitCode::SUCCESS
            }
            Ok(committed) => {
                let stale_paths = committed.matches("\n    \"/").count();
                eprintln!(
                    "xtask: openapi.json is stale (committed snapshot has {stale_paths} path \
                     entries; a fresh generation differs). Run:\n  \
                     cargo run -p xtask -- openapi --write\n\
                     and commit the result."
                );
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!(
                    "xtask: cannot read {} ({error}); run `cargo run -p xtask -- openapi --write`",
                    path.display()
                );
                ExitCode::FAILURE
            }
        },
    }
}

enum Mode {
    Write,
    Check,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some("openapi") = args.first().map(String::as_str) {
        openapi(&args[1..])
    } else {
        let mut stderr = std::io::stderr();
        let _ = writeln!(stderr, "xtask: unknown command: {:?}", args.first());
        usage()
    }
}
