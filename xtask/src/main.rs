//! Repository automation tasks.
//!
//! Run tasks with `cargo xtask <task>` (the alias is defined in
//! `.cargo/config.toml`).

mod corpus;
mod experiment;

use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);

    match args.next().as_deref() {
        Some("ci") => ci(),
        Some("soak") => soak(),
        Some("rules-doc") => rules_doc(),
        Some("ffi-header") => ffi_header(args.next().as_deref() == Some("--check")),
        Some("fixture") => fixture(),
        Some("corpus") => match args.next().as_deref() {
            Some("fetch") => corpus::fetch(),
            Some("status") => corpus::status(),
            _ => Err("usage: cargo xtask corpus <fetch|status>".into()),
        },
        Some("experiment") => experiment::run(args.collect()),
        Some("goblin-worker") => {
            let path = args.next().ok_or("usage: xtask goblin-worker <file>")?;
            experiment::goblin_worker(&path)
        }
        Some("peaudit-worker") => {
            let path = args.next().ok_or("usage: xtask peaudit-worker <file>")?;
            experiment::peaudit_worker(&path)
        }
        Some("help") | None => {
            print_help();
            Ok(())
        }
        Some(other) => Err(format!("unknown task `{other}`; try `cargo xtask help`").into()),
    }
}

fn ci() -> Result<(), Box<dyn std::error::Error>> {
    corpus::load_manifest()?;
    println!("corpus manifest is valid");
    run_cargo(&["fmt", "--all", "--check"])?;
    ffi_header(true)?;
    run_cargo(&[
        "clippy",
        "--workspace",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ])?;
    run_cargo(&["test", "--workspace"])?;
    run_cargo_with_env(
        &["doc", "--workspace", "--no-deps"],
        "RUSTDOCFLAGS",
        "-D warnings",
    )?;
    Ok(())
}

/// Runs the long stability soak, which `cargo test` skips as `#[ignore]`.
///
/// A soak that never runs proves nothing, so CI has a scheduled job that calls
/// this task; locally it is the same command.
fn soak() -> Result<(), Box<dyn std::error::Error>> {
    run_cargo(&[
        "test",
        "-p",
        "peaudit-core",
        "--release",
        "--test",
        "soak",
        "--",
        "--ignored",
        "--nocapture",
    ])
}

fn rules_doc() -> Result<(), Box<dyn std::error::Error>> {
    let path = "docs/rules.md";
    let text = peaudit_core::analysis::rules::markdown();
    std::fs::write(path, text)?;
    println!("wrote {path}");
    Ok(())
}

/// Generates `include/peaudit.h` from the FFI crate, or checks that the
/// committed header is up to date.
fn ffi_header(check: bool) -> Result<(), Box<dyn std::error::Error>> {
    let path = "include/peaudit.h";
    let bindings = cbindgen::Builder::new()
        .with_crate("crates/peaudit-ffi")
        .with_config(cbindgen::Config::from_file("cbindgen.toml")?)
        .generate()
        .map_err(|err| format!("cbindgen failed: {err}"))?;

    let mut buffer = Vec::new();
    bindings.write(&mut buffer);
    let generated = String::from_utf8(buffer)?;

    if check {
        let committed = std::fs::read_to_string(path)?;
        if committed == generated {
            println!("{path} is up to date");
            return Ok(());
        }
        return Err(
            format!("{path} is stale; run `cargo xtask ffi-header` and commit the result").into(),
        );
    }

    std::fs::create_dir_all("include")?;
    std::fs::write(path, generated)?;
    println!("wrote {path}");
    Ok(())
}

/// Writes the deterministic PE fixture used by the C smoke test.
///
/// The bytes come from `PeBuilder`, so the fixture can be regenerated instead
/// of being an unexplained binary blob.
fn fixture() -> Result<(), Box<dyn std::error::Error>> {
    let path = "testdata/minimal-pe32.exe";
    let bytes = peaudit_core::testutil::PeBuilder::pe32().into_bytes();
    std::fs::create_dir_all("testdata")?;
    std::fs::write(path, bytes)?;
    println!("wrote {path}");
    Ok(())
}

fn run_cargo(args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    run_cargo_with_env(args, "CARGO_TERM_COLOR", "always")
}

fn run_cargo_with_env(
    args: &[&str],
    key: &str,
    value: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("+ {key}={value} cargo {}", args.join(" "));

    let status = Command::new("cargo").args(args).env(key, value).status()?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("command failed with {status}: cargo {}", args.join(" ")).into())
    }
}

fn print_help() {
    println!(
        "\
Usage: cargo xtask <task>

Tasks:
  ci          Run the same checks as CI (fmt, clippy, test, doc)
  soak        Run the ignored stability soak (release, 1M mutated inputs)
  rules-doc   Regenerate docs/rules.md from RuleMeta
  ffi-header  Regenerate include/peaudit.h (`--check` verifies only)
  fixture     Regenerate testdata/minimal-pe32.exe from PeBuilder
  corpus      Clone the pinned Corkami corpus (`fetch`) or show `status`
  experiment  Analyze a corpus and write raw.jsonl, CSV tables, environment
  help        Show this help

Experiment options:
  --dataset <corkami|system32|all>  Corpus to analyse (required)
  --out <dir>                       Output directory
  --limit <n>                       Stride sample of n files
  --no-differential                 Skip the goblin comparison
"
    );
}
