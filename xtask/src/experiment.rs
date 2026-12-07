//! Reproducible corpus experiments.
//!
//! `cargo xtask experiment --dataset <corkami|system32> --out <dir>` analyses a
//! corpus with the real pipeline and writes:
//!
//! - `raw.jsonl` — one JSON object per file (ignored by git, regenerated);
//! - `summary.csv` — the same data in a flat table for spreadsheets;
//! - `rules.csv` — expectation and observation counts per rule;
//! - `environment.json` — OS, CPU, toolchain, commit and corpus revision;
//! - `summary.md` — aggregate tables used to write the thesis chapter.
//!
//! The experiment answers the questions the roadmap asks for phase 11: parse
//! status distribution, panics, score distribution, false positives, timing,
//! Corkami recall and agreement with a second parser (`goblin`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use peaudit_core::analysis::calibration;
use peaudit_core::analysis::{AnalysisOptions, analyze};
use peaudit_core::hash::HashSelection;
use peaudit_core::limits::Limits;
use peaudit_core::pe::{ParseState, PeFile};
use peaudit_core::report::Report;
use serde::{Deserialize, Serialize};

use crate::corpus;

/// Which corpus an experiment runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dataset {
    Corkami,
    System32,
    /// Both corpora, each into its own subdirectory.
    All,
}

impl Dataset {
    fn parse(value: &str) -> Result<Self, Box<dyn std::error::Error>> {
        match value {
            "corkami" => Ok(Self::Corkami),
            "system32" => Ok(Self::System32),
            "all" => Ok(Self::All),
            other => Err(format!("unknown dataset `{other}`; use corkami, system32 or all").into()),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Corkami => "corkami",
            Self::System32 => "system32",
            Self::All => "all",
        }
    }
}

/// Parsed command line.
#[derive(Clone)]
struct Options {
    dataset: Dataset,
    out: PathBuf,
    limit: Option<usize>,
    differential: bool,
}

/// One finding reduced to the fields an experiment needs.
#[derive(Debug, Serialize)]
struct FindingRecord {
    id: String,
    severity: String,
    confidence: String,
    title: String,
    message: String,
}

/// One parser diagnostic.
#[derive(Debug, Serialize)]
struct DiagnosticRecord {
    code: String,
    severity: String,
}

/// What `goblin` saw, when the differential parser is enabled.
#[derive(Debug, Default, Serialize, Deserialize)]
struct GoblinRecord {
    ok: bool,
    panic: bool,
    error: Option<String>,
    is_64: Option<bool>,
    sections_declared: Option<u16>,
    sections: Option<usize>,
    entry: Option<u32>,
    image_base: Option<u64>,
}

/// What `peaudit` saw at the model level, for the differential comparison.
#[derive(Debug, Serialize)]
struct PeauditView {
    state: String,
    sections_declared: Option<u16>,
    sections_present: usize,
    is_64: Option<bool>,
    entry: Option<u32>,
    image_base: Option<u64>,
}

/// Agreement between the two parsers. Fields are absent when the value cannot
/// be compared (a parser failed, or the header is missing).
#[derive(Debug, Default, Serialize)]
struct Agreement {
    format: Option<bool>,
    sections_declared: Option<bool>,
    entry: Option<bool>,
    image_base: Option<bool>,
}

/// One line of `raw.jsonl`.
#[derive(Debug, Serialize)]
struct RawRecord {
    file: String,
    size: u64,
    status: String,
    elapsed_us: u64,
    spec: Option<u32>,
    loader: Option<u32>,
    security: Option<u32>,
    security_level: Option<String>,
    findings: Vec<FindingRecord>,
    diagnostics: Vec<DiagnosticRecord>,
    expected: Vec<String>,
    matched: Vec<String>,
    missed: Vec<String>,
    status_ok: Option<bool>,
    peaudit: PeauditView,
    goblin: Option<GoblinRecord>,
    agreement: Option<Agreement>,
}

/// One line of `summary.csv`.
///
/// `elapsed_us` is not part of that file; it goes to `timings.csv`, which is
/// not committed.
struct SummaryRow {
    file: String,
    size: u64,
    status: String,
    status_ok: String,
    elapsed_us: u64,
    security: String,
    level: String,
    findings: String,
    diagnostics: String,
    goblin_ok: String,
    agree_sections: String,
    agree_format: String,
    agree_entry: String,
    agree_base: String,
}

/// Aggregates written to `summary.md`.
#[derive(Default)]
struct Stats {
    files: usize,
    bytes: u64,
    panics: usize,
    statuses: BTreeMap<String, usize>,
    levels: BTreeMap<String, usize>,
    findings: BTreeMap<String, usize>,
    finding_files: BTreeMap<String, usize>,
    diagnostics: BTreeMap<String, usize>,
    structural_files: usize,
    entropy_files: usize,
    fp_files: usize,
    fp_findings: Vec<String>,
    parse_failures: Vec<String>,
    unreadable: Vec<String>,
    expected_files: usize,
    recalled_files: usize,
    expected_checks: usize,
    matched_checks: usize,
    rule_expect: BTreeMap<String, usize>,
    rule_match: BTreeMap<String, usize>,
    category_expect: BTreeMap<String, usize>,
    category_match: BTreeMap<String, usize>,
    misses: Vec<String>,
    status_mismatches: Vec<String>,
    times_us: Vec<u64>,
    goblin_ok: usize,
    goblin_err: usize,
    goblin_panic: usize,
    compared: usize,
    format_total: usize,
    sections_total: usize,
    entry_total: usize,
    base_total: usize,
    agree_format: usize,
    agree_sections: usize,
    agree_entry: usize,
    agree_base: usize,
}

/// Runs the experiment.
pub fn run(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let options = parse_args(args)?;
    // Captured before anything is written: summary.csv, rules.csv and
    // summary.md are tracked, so a check after the run would always see them as
    // modified and report `dirty: true` even on a clean checkout.
    let dirty = git_dirty();

    if options.dataset != Dataset::All {
        return run_one(options, dirty);
    }

    // `all` is the one-command reproduction of the phase 11 tables: both
    // corpora, each into its own directory so the file names do not collide.
    let base = options.out.clone();
    for dataset in [Dataset::Corkami, Dataset::System32] {
        let single = Options {
            dataset,
            out: base.join(dataset.as_str()),
            ..options.clone()
        };
        run_one(single, dirty)?;
    }
    Ok(())
}

/// Runs one dataset into `options.out`.
fn run_one(options: Options, dirty: Option<bool>) -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();

    std::fs::create_dir_all(&options.out)?;

    let (directory, manifest) = match options.dataset {
        Dataset::Corkami => {
            let manifest = corpus::load_manifest()?;
            let directory = corpus::binary_dir(&manifest);
            if !directory.is_dir() {
                return Err(format!(
                    "{} is missing; run `cargo xtask corpus fetch`",
                    directory.display()
                )
                .into());
            }
            (directory, Some(manifest))
        }
        Dataset::System32 => (corpus::system_corpus_dir(), None),
        Dataset::All => return Err("`all` is expanded by the caller".into()),
    };

    let available = corpus::collect_pe_files(&directory)?;
    let available_count = available.len();
    let files = corpus::stride(available, options.limit);
    if files.is_empty() {
        return Err(format!("no PE files in {}", directory.display()).into());
    }

    let analysis = AnalysisOptions {
        limits: Limits::default(),
        hashes: HashSelection::NONE,
    };

    let raw_path = options.out.join("raw.jsonl");
    let mut raw = BufWriter::new(File::create(&raw_path)?);

    let mut stats = Stats::default();
    let mut rows = Vec::with_capacity(files.len());

    for path in &files {
        let name = file_name(path);
        let case = manifest
            .as_ref()
            .and_then(|manifest| manifest.files.get(&name));
        let expected: Vec<String> = case.map(|case| case.expect.clone()).unwrap_or_default();

        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                // Antivirus software on the reference host quarantines some
                // Corkami files. The run must still finish and say which files
                // it could not read; they are excluded from the recall
                // denominator because no parser saw them.
                let expected_note = if expected.is_empty() {
                    String::new()
                } else {
                    format!(", expected {}", expected.join(", "))
                };
                stats
                    .unreadable
                    .push(format!("{name}: {err}{expected_note}"));
                continue;
            }
        };

        let file_started = Instant::now();
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| analyze(&bytes, &analysis)));
        let elapsed_us = elapsed_us(file_started.elapsed());

        let report = match outcome {
            Ok(report) => report,
            Err(_) => {
                stats.panics += 1;
                eprintln!("panic while analysing {name}");
                continue;
            }
        };

        let observed: BTreeSet<&str> = report.findings.iter().map(|finding| finding.id).collect();
        let matched: Vec<String> = expected
            .iter()
            .filter(|id| observed.contains(id.as_str()))
            .cloned()
            .collect();
        let missed: Vec<String> = expected
            .iter()
            .filter(|id| !observed.contains(id.as_str()))
            .cloned()
            .collect();
        let status_ok = case
            .and_then(|case| case.status.as_deref())
            .map(|want| want == report.parse.status);
        let view = peaudit_view(&bytes);
        let (goblin, agreement) = if options.differential {
            let goblin = goblin_view(path);
            let agreement = compare(&view, &goblin);
            (Some(goblin), Some(agreement))
        } else {
            (None, None)
        };

        let findings: Vec<FindingRecord> = report
            .findings
            .iter()
            .map(|finding| FindingRecord {
                id: finding.id.to_owned(),
                severity: finding.severity.as_str().to_owned(),
                confidence: finding.confidence.as_str().to_owned(),
                title: finding.title.to_owned(),
                message: finding.message.clone(),
            })
            .collect();
        let diagnostics: Vec<DiagnosticRecord> = report
            .parse
            .diagnostics
            .iter()
            .map(|diagnostic| DiagnosticRecord {
                code: diagnostic.code.to_owned(),
                severity: diagnostic.severity.to_owned(),
            })
            .collect();

        let security = report.verdicts.as_ref().map(|verdicts| verdicts.security);
        let (spec, loader, security_score, level) = match security {
            Some(verdict) => (
                report.verdicts.as_ref().map(|v| v.spec.score),
                report.verdicts.as_ref().map(|v| v.loader.score),
                Some(verdict.score),
                Some(verdict.level.as_str().to_owned()),
            ),
            None => (None, None, None, None),
        };

        accumulate(
            &mut stats,
            &name,
            &bytes,
            &report,
            &diagnostics,
            elapsed_us,
            case,
            &expected,
            &matched,
            &missed,
            status_ok,
            &goblin,
            &agreement,
            options.dataset == Dataset::System32,
        );

        rows.push(SummaryRow {
            file: name.clone(),
            size: bytes.len() as u64,
            status: report.parse.status.to_owned(),
            status_ok: status_ok
                .map(|ok| if ok { "yes" } else { "no" })
                .unwrap_or_default()
                .to_owned(),
            elapsed_us,
            security: security_score
                .map(|score| score.to_string())
                .unwrap_or_default(),
            level: level.clone().unwrap_or_default(),
            findings: joined_ids(&findings),
            diagnostics: diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.as_str())
                .collect::<Vec<_>>()
                .join("|"),
            goblin_ok: goblin
                .as_ref()
                .map(|goblin| if goblin.ok { "yes" } else { "no" })
                .unwrap_or_default()
                .to_owned(),
            agree_sections: flag(agreement.as_ref().and_then(|a| a.sections_declared)),
            agree_format: flag(agreement.as_ref().and_then(|a| a.format)),
            agree_entry: flag(agreement.as_ref().and_then(|a| a.entry)),
            agree_base: flag(agreement.as_ref().and_then(|a| a.image_base)),
        });

        let record = RawRecord {
            file: name,
            size: bytes.len() as u64,
            status: report.parse.status.to_owned(),
            elapsed_us,
            spec,
            loader,
            security: security_score,
            security_level: level,
            findings,
            diagnostics,
            expected,
            matched,
            missed,
            status_ok,
            peaudit: view,
            goblin,
            agreement,
        };
        serde_json::to_writer(&mut raw, &record)?;
        raw.write_all(b"\n")?;
    }
    raw.flush()?;

    let elapsed = started.elapsed().as_secs_f64();

    write_summary_csv(&options.out.join("summary.csv"), &rows)?;
    write_timings_csv(&options.out.join("timings.csv"), &rows)?;
    write_rules_csv(&options.out.join("rules.csv"), &stats)?;
    write_environment(
        &options.out.join("environment.json"),
        &options,
        &directory,
        available_count,
        dirty,
        manifest.as_ref(),
    )?;
    write_summary(
        &options.out.join("summary.md"),
        &options,
        &stats,
        &directory,
        available_count,
        manifest.as_ref(),
        elapsed,
    )?;

    print_summary(&options, &stats, elapsed);

    Ok(())
}

/// Parses the command line.
fn parse_args(args: Vec<String>) -> Result<Options, Box<dyn std::error::Error>> {
    let mut dataset = None;
    let mut out = None;
    let mut limit = None;
    let mut differential = true;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dataset" => {
                let value = args
                    .next()
                    .ok_or("`--dataset` needs a value (corkami or system32)")?;
                dataset = Some(Dataset::parse(&value)?);
            }
            "--out" => {
                let value = args.next().ok_or("`--out` needs a directory")?;
                out = Some(PathBuf::from(value));
            }
            "--limit" => {
                let value = args.next().ok_or("`--limit` needs a number")?;
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| format!("`--limit {value}` is not a number"))?;
                limit = Some(parsed);
            }
            "--no-differential" => differential = false,
            other => {
                return Err(
                    format!("unknown experiment option `{other}`; see `cargo xtask help`").into(),
                );
            }
        }
    }

    let dataset = dataset.ok_or("`--dataset <corkami|system32|all>` is required")?;
    let out = out.unwrap_or_else(|| {
        let base = PathBuf::from("docs/experiments");
        if dataset == Dataset::All {
            base.join(utc_date())
        } else {
            base.join(format!("{}-{}", utc_date(), dataset.as_str()))
        }
    });

    Ok(Options {
        dataset,
        out,
        limit,
        differential,
    })
}

/// Records one analysed file in the aggregates.
#[allow(clippy::too_many_arguments)]
fn accumulate(
    stats: &mut Stats,
    name: &str,
    bytes: &[u8],
    report: &Report,
    diagnostics: &[DiagnosticRecord],
    elapsed_us: u64,
    case: Option<&corpus::Case>,
    expected: &[String],
    matched: &[String],
    missed: &[String],
    status_ok: Option<bool>,
    goblin: &Option<GoblinRecord>,
    agreement: &Option<Agreement>,
    track_false_positives: bool,
) {
    stats.files += 1;
    stats.bytes += bytes.len() as u64;
    stats.times_us.push(elapsed_us);
    *stats
        .statuses
        .entry(report.parse.status.to_owned())
        .or_default() += 1;

    if let Some(level) = &report.verdicts.as_ref().map(|v| v.security.level.as_str()) {
        *stats.levels.entry((*level).to_owned()).or_default() += 1;
    }

    let mut structural = false;
    let mut entropy = false;
    let mut unexpected = false;
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    for finding in &report.findings {
        *stats.findings.entry(finding.id.to_owned()).or_default() += 1;
        if seen_ids.insert(finding.id) {
            *stats
                .finding_files
                .entry(finding.id.to_owned())
                .or_default() += 1;
        }
        if calibration::is_structural(finding.id) {
            structural = true;
            if track_false_positives && !calibration::is_documented_system_finding(finding.id) {
                unexpected = true;
                stats
                    .fp_findings
                    .push(format!("{name}: {} — {}", finding.id, finding.message));
            }
        } else {
            entropy = true;
        }
    }
    stats.structural_files += usize::from(structural);
    stats.entropy_files += usize::from(entropy);
    stats.fp_files += usize::from(unexpected);

    for diagnostic in diagnostics {
        *stats
            .diagnostics
            .entry(diagnostic.code.clone())
            .or_default() += 1;
    }
    if report.parse.status == ParseState::Failed.as_str() {
        stats.parse_failures.push(name.to_owned());
    }

    let checks_status = case.and_then(|case| case.status.as_deref()).is_some();
    if case.is_some() && (!expected.is_empty() || checks_status) {
        stats.expected_files += 1;
        stats.expected_checks += expected.len();
        stats.matched_checks += matched.len();
        // A file counts as recalled when every expectation fired and the parse
        // status, when pinned, is right. A status-only case has no rule checks
        // but is still a check of its own.
        if missed.is_empty() && status_ok != Some(false) {
            stats.recalled_files += 1;
        }
        for id in expected {
            *stats.rule_expect.entry(id.clone()).or_default() += 1;
            let category = id.split('-').nth(1).unwrap_or("?");
            *stats
                .category_expect
                .entry(category.to_owned())
                .or_default() += 1;
            if matched.contains(id) {
                *stats.rule_match.entry(id.clone()).or_default() += 1;
                *stats.category_match.entry(category.to_owned()).or_default() += 1;
            }
        }
        if !missed.is_empty() {
            let observed: Vec<&str> = report.findings.iter().map(|finding| finding.id).collect();
            let note = case
                .and_then(|case| case.note.as_deref())
                .map(|note| format!(" — {note}"))
                .unwrap_or_default();
            stats.misses.push(format!(
                "{name}: expected {}, observed [{}]{note}",
                missed.join(", "),
                observed.join(", ")
            ));
        }
        if let Some(false) = status_ok {
            let want = case
                .and_then(|case| case.status.clone())
                .unwrap_or_default();
            stats.status_mismatches.push(format!(
                "{name}: expected status {want}, got {}",
                report.parse.status
            ));
        }
    }

    if let Some(goblin) = goblin {
        if goblin.panic {
            stats.goblin_panic += 1;
        } else if goblin.ok {
            stats.goblin_ok += 1;
        } else {
            stats.goblin_err += 1;
        }
    }
    if let Some(agreement) = agreement {
        stats.compared += 1;
        let fields = [
            (
                agreement.format,
                &mut stats.agree_format,
                &mut stats.format_total,
            ),
            (
                agreement.sections_declared,
                &mut stats.agree_sections,
                &mut stats.sections_total,
            ),
            (
                agreement.entry,
                &mut stats.agree_entry,
                &mut stats.entry_total,
            ),
            (
                agreement.image_base,
                &mut stats.agree_base,
                &mut stats.base_total,
            ),
        ];
        for (value, matched, total) in fields {
            if let Some(value) = value {
                *total += 1;
                *matched += usize::from(value);
            }
        }
    }
}

/// Reads the header-level view of `peaudit` for the differential table.
fn peaudit_view(bytes: &[u8]) -> PeauditView {
    let file = PeFile::parse(bytes, &Limits::default());
    PeauditView {
        state: file.state().as_str().to_owned(),
        sections_declared: file.coff.map(|coff| coff.number_of_sections),
        sections_present: file.sections.len(),
        is_64: file.optional.map(|optional| optional.is_pe32_plus()),
        entry: file
            .optional
            .map(|optional| optional.address_of_entry_point),
        image_base: file.optional.map(|optional| optional.image_base),
    }
}

/// Runs `goblin` in a child process.
///
/// `catch_unwind` handles a panic but not an allocation failure: `goblin`
/// aborts the process on at least one Corkami file that declares 65 536
/// sections (it asks for a multi-megabyte vector before checking the header).
/// The child isolates that abort, and the experiment records it as a rejected
/// parse instead of dying with the parser under test.
fn goblin_view(path: &Path) -> GoblinRecord {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => return goblin_error(format!("cannot locate the xtask binary: {err}")),
    };

    match Command::new(exe).arg("goblin-worker").arg(path).output() {
        Ok(output) if output.status.success() => match serde_json::from_slice(&output.stdout) {
            Ok(record) => record,
            Err(err) => goblin_error(format!("unreadable worker output: {err}")),
        },
        Ok(output) => goblin_error(format!(
            "worker aborted ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(err) => goblin_error(format!("cannot start the worker: {err}")),
    }
}

fn goblin_error(message: String) -> GoblinRecord {
    GoblinRecord {
        ok: false,
        panic: true,
        error: Some(message),
        ..GoblinRecord::default()
    }
}

/// Child process: parses one file with `goblin` and prints the record as JSON.
pub fn goblin_worker(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    let record = goblin_parse(&bytes);
    println!("{}", serde_json::to_string(&record)?);
    Ok(())
}

/// Child process: prints `peaudit`'s header-level view as JSON.
///
/// The counterpart of [`goblin_worker`] for the analogue comparison: external
/// tools return their own header model, so the driver needs the same four
/// fields from `peaudit` in a machine-readable form.
pub fn peaudit_worker(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    println!("{}", serde_json::to_string(&peaudit_view(&bytes))?);
    Ok(())
}

/// Parses bytes with `goblin`, catching a panic inside the child process.
fn goblin_parse(bytes: &[u8]) -> GoblinRecord {
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| goblin::pe::PE::parse(bytes)));
    match outcome {
        Ok(Ok(pe)) => GoblinRecord {
            ok: true,
            panic: false,
            error: None,
            is_64: Some(pe.is_64),
            sections_declared: Some(pe.header.coff_header.number_of_sections),
            sections: Some(pe.sections.len()),
            entry: Some(pe.entry),
            image_base: Some(pe.image_base),
        },
        Ok(Err(err)) => GoblinRecord {
            ok: false,
            panic: false,
            error: Some(err.to_string()),
            ..GoblinRecord::default()
        },
        Err(_) => GoblinRecord {
            ok: false,
            panic: true,
            error: None,
            ..GoblinRecord::default()
        },
    }
}

/// Compares the two views field by field.
fn compare(view: &PeauditView, goblin: &GoblinRecord) -> Agreement {
    if !goblin.ok {
        return Agreement::default();
    }
    Agreement {
        format: agree(view.is_64, goblin.is_64),
        sections_declared: agree(view.sections_declared, goblin.sections_declared),
        entry: agree(view.entry, goblin.entry),
        image_base: agree(view.image_base, goblin.image_base),
    }
}

/// Compares one field, but only when both parsers produced a value.
///
/// A partial parse leaves the field unknown on our side; that is not a
/// disagreement, it is the absence of one, and counting it as a mismatch would
/// blame the analyzer for reporting less than the other parser could see.
fn agree<T: PartialEq>(ours: Option<T>, theirs: Option<T>) -> Option<bool> {
    match (ours, theirs) {
        (Some(ours), Some(theirs)) => Some(ours == theirs),
        _ => None,
    }
}

fn joined_ids(findings: &[FindingRecord]) -> String {
    findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect::<Vec<_>>()
        .join("|")
}

fn flag(value: Option<bool>) -> String {
    match value {
        Some(true) => "yes".to_owned(),
        Some(false) => "no".to_owned(),
        None => String::new(),
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn elapsed_us(elapsed: std::time::Duration) -> u64 {
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

/// Writes the per-file CSV table.
///
/// Wall-clock time is kept out of this file on purpose: `summary.csv` is
/// committed, and a timing column made every row differ on every run, hiding
/// the rows that actually changed. Timings live in `timings.csv`.
fn write_summary_csv(path: &Path, rows: &[SummaryRow]) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = BufWriter::new(File::create(path)?);
    writeln!(
        out,
        "file,size,status,status_ok,security,level,findings,diagnostics,goblin_ok,\
         agree_sections,agree_format,agree_entry,agree_image_base"
    )?;
    for row in rows {
        writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv(&row.file),
            row.size,
            row.status,
            row.status_ok,
            row.security,
            row.level,
            csv(&row.findings),
            csv(&row.diagnostics),
            row.goblin_ok,
            row.agree_sections,
            row.agree_format,
            row.agree_entry,
            row.agree_base
        )?;
    }
    Ok(())
}

/// Writes the per-file timings, which change on every run.
fn write_timings_csv(path: &Path, rows: &[SummaryRow]) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = BufWriter::new(File::create(path)?);
    writeln!(out, "file,size,elapsed_us")?;
    for row in rows {
        writeln!(out, "{},{},{}", csv(&row.file), row.size, row.elapsed_us)?;
    }
    Ok(())
}

/// Writes expectation versus observation counts per rule.
fn write_rules_csv(path: &Path, stats: &Stats) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = BufWriter::new(File::create(path)?);
    writeln!(out, "id,severity,expected,matched,observed")?;
    let severities: BTreeMap<&str, &str> = peaudit_core::analysis::registry::rules()
        .iter()
        .map(|rule| (rule.meta().id, rule.meta().severity.as_str()))
        .collect();

    let ids: BTreeSet<&String> = stats
        .rule_expect
        .keys()
        .chain(stats.findings.keys())
        .collect();
    for id in ids {
        writeln!(
            out,
            "{id},{},{},{},{}",
            severities.get(id.as_str()).copied().unwrap_or(""),
            stats.rule_expect.get(id).copied().unwrap_or(0),
            stats.rule_match.get(id).copied().unwrap_or(0),
            stats.findings.get(id).copied().unwrap_or(0)
        )?;
    }
    Ok(())
}

/// Writes the machine-readable environment.
fn write_environment(
    path: &Path,
    options: &Options,
    directory: &Path,
    files_available: usize,
    dirty: Option<bool>,
    manifest: Option<&corpus::Manifest>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[derive(Serialize)]
    struct Environment<'a> {
        tool: &'static str,
        version: &'static str,
        date_utc: String,
        os: &'static str,
        arch: &'static str,
        os_version: Option<String>,
        cpu: Option<String>,
        rustc: Option<String>,
        commit: Option<String>,
        dirty: Option<bool>,
        dataset: &'a str,
        directory: String,
        /// PE files found in the directory before the stride sample.
        files_available: usize,
        file_limit: Option<usize>,
        differential: bool,
        hashes: &'static str,
        corkami_commit: Option<&'a str>,
        corkami_manifest: Option<&'static str>,
    }

    // Untracked files are the experiment's own output, so they must not make a
    // clean checkout look modified. The value is captured before the run writes
    // its tracked artifacts (see `run_one`).
    let environment = Environment {
        tool: "peaudit",
        version: env!("CARGO_PKG_VERSION"),
        date_utc: utc_date(),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        os_version: command_output("cmd", &["/c", "ver"]),
        cpu: std::env::var("PROCESSOR_IDENTIFIER").ok(),
        rustc: command_output("rustc", &["-V"]),
        commit: command_output("git", &["rev-parse", "HEAD"]),
        dirty,
        dataset: options.dataset.as_str(),
        directory: directory.display().to_string(),
        files_available,
        file_limit: options.limit,
        differential: options.differential,
        hashes: "none",
        corkami_commit: manifest.map(|manifest| manifest.commit.as_str()),
        corkami_manifest: manifest.map(|_| corpus::MANIFEST_PATH),
    };

    let text = serde_json::to_string_pretty(&environment)?;
    std::fs::write(path, text + "\n")?;
    Ok(())
}

/// Writes the human-readable aggregate tables.
fn write_summary(
    path: &Path,
    options: &Options,
    stats: &Stats,
    directory: &Path,
    files_available: usize,
    manifest: Option<&corpus::Manifest>,
    elapsed: f64,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = String::new();
    out.push_str("# Experiment summary\n\n");
    out.push_str(&format!("- dataset: `{}`\n", options.dataset.as_str()));
    out.push_str(&format!("- directory: `{}`\n", directory.display()));
    out.push_str(&format!("- date (UTC): {}\n", utc_date()));
    out.push_str(&format!(
        "- files: {} of {} PE file(s)\n",
        stats.files, files_available
    ));
    out.push_str(&format!(
        "- bytes: {} ({:.2} MiB)\n",
        stats.bytes,
        stats.bytes as f64 / (1024.0 * 1024.0)
    ));
    out.push_str(&format!(
        "- wall time: {elapsed:.2} s ({:.1} files/s, {:.1} MiB/s)\n",
        stats.files as f64 / elapsed.max(f64::EPSILON),
        stats.bytes as f64 / (1024.0 * 1024.0) / elapsed.max(f64::EPSILON)
    ));
    out.push_str(&format!("- panics: {}\n", stats.panics));
    if let Some(manifest) = manifest {
        out.push_str(&format!("- corkami commit: `{}`\n", manifest.commit));
    }
    out.push_str("\n## Parse status\n\n| status | files |\n|---|---|\n");
    for (status, count) in &stats.statuses {
        out.push_str(&format!("| {status} | {count} |\n"));
    }
    if !stats.parse_failures.is_empty() {
        out.push_str("\nParse failures: ");
        out.push_str(&stats.parse_failures.join(", "));
        out.push('\n');
    }
    if !stats.unreadable.is_empty() {
        out.push_str("\nUnreadable files:\n\n");
        for entry in &stats.unreadable {
            out.push_str(&format!("- {entry}\n"));
        }
    }

    out.push_str("\n## Security score\n\n| level | files |\n|---|---|\n");
    for (level, count) in &stats.levels {
        out.push_str(&format!("| {level} | {count} |\n"));
    }

    out.push_str("\n## Findings\n\n| rule | findings | files |\n|---|---|---|\n");
    for (id, count) in &stats.findings {
        out.push_str(&format!(
            "| {id} | {count} | {} |\n",
            stats.finding_files.get(id).copied().unwrap_or(0)
        ));
    }
    out.push_str(&format!(
        "\nFiles with a structural finding: {}; with an entropy finding: {}.\n",
        stats.structural_files, stats.entropy_files
    ));

    if options.dataset == Dataset::System32 {
        out.push_str("\n## False positives\n\n");
        let rate = if stats.files == 0 {
            0.0
        } else {
            stats.fp_files as f64 * 100.0 / stats.files as f64
        };
        out.push_str(&format!(
            "Structural findings outside the documented allowlist: {} file(s), {rate:.2}%.\n\n",
            stats.fp_files
        ));
        for finding in &stats.fp_findings {
            out.push_str(&format!("- {finding}\n"));
        }
    }

    if stats.expected_files > 0 {
        out.push_str("\n## Corkami recall\n\n");
        let file_rate = stats.recalled_files as f64 * 100.0 / stats.expected_files.max(1) as f64;
        let check_rate = stats.matched_checks as f64 * 100.0 / stats.expected_checks.max(1) as f64;
        out.push_str(&format!(
            "- file recall: {}/{} ({file_rate:.1}%)\n",
            stats.recalled_files, stats.expected_files
        ));
        out.push_str(&format!(
            "- expectation recall: {}/{} ({check_rate:.1}%)\n",
            stats.matched_checks, stats.expected_checks
        ));
        out.push_str("\n| category | expected | matched | recall |\n|---|---|---|---|\n");
        for (category, expected) in &stats.category_expect {
            let matched = stats.category_match.get(category).copied().unwrap_or(0);
            out.push_str(&format!(
                "| {category} | {expected} | {matched} | {:.0}% |\n",
                matched as f64 * 100.0 / (*expected).max(1) as f64
            ));
        }
        out.push_str("\n| rule | expected | matched | observed |\n|---|---|---|---|\n");
        for (id, expected) in &stats.rule_expect {
            out.push_str(&format!(
                "| {id} | {expected} | {} | {} |\n",
                stats.rule_match.get(id).copied().unwrap_or(0),
                stats.findings.get(id).copied().unwrap_or(0)
            ));
        }
        if !stats.misses.is_empty() {
            out.push_str("\nMisses:\n\n");
            for miss in &stats.misses {
                out.push_str(&format!("- {miss}\n"));
            }
        }
        if !stats.status_mismatches.is_empty() {
            out.push_str("\nStatus mismatches:\n\n");
            for mismatch in &stats.status_mismatches {
                out.push_str(&format!("- {mismatch}\n"));
            }
        }
    }

    if options.differential {
        out.push_str("\n## Differential parser (goblin)\n\n");
        out.push_str(&format!(
            "- goblin parsed: {}, rejected: {}, panicked: {}\n",
            stats.goblin_ok, stats.goblin_err, stats.goblin_panic
        ));
        out.push_str(&format!(
            "- agreement on values both parsers reported: format {}, section count {}, entry point {}, image base {}\n",
            agree_rate(stats.agree_format, stats.format_total),
            agree_rate(stats.agree_sections, stats.sections_total),
            agree_rate(stats.agree_entry, stats.entry_total),
            agree_rate(stats.agree_base, stats.base_total)
        ));
    }

    if !stats.diagnostics.is_empty() {
        out.push_str("\n## Diagnostics\n\n| code | files |\n|---|---|\n");
        for (code, count) in &stats.diagnostics {
            out.push_str(&format!("| {code} | {count} |\n"));
        }
    }

    let times = percentiles(&stats.times_us);
    out.push_str("\n## Time per file\n\n");
    out.push_str("| median | p95 | max |\n|---|---|---|\n");
    out.push_str(&format!(
        "| {:.2} ms | {:.2} ms | {:.2} ms |\n",
        times.0 as f64 / 1000.0,
        times.1 as f64 / 1000.0,
        times.2 as f64 / 1000.0
    ));

    std::fs::write(path, out)?;
    Ok(())
}

fn agree_rate(matches: usize, total: usize) -> String {
    if total == 0 {
        return "n/a".to_owned();
    }
    format!(
        "{matches}/{total} ({:.1}%)",
        matches as f64 * 100.0 / total as f64
    )
}

/// Returns `(median, p95, max)` of the samples.
fn percentiles(samples: &[u64]) -> (u64, u64, u64) {
    if samples.is_empty() {
        return (0, 0, 0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let len = sorted.len();
    let median = sorted.get(len / 2).copied().unwrap_or(0);
    let p95 = sorted
        .get((len * 95 / 100).min(len - 1))
        .copied()
        .unwrap_or(0);
    let max = sorted.last().copied().unwrap_or(0);
    (median, p95, max)
}

/// Prints the headline numbers to the terminal.
fn print_summary(options: &Options, stats: &Stats, elapsed: f64) {
    println!(
        "{}: {} files, {} bytes, {:.2} s, {} panic(s), {} unreadable",
        options.dataset.as_str(),
        stats.files,
        stats.bytes,
        elapsed,
        stats.panics,
        stats.unreadable.len()
    );
    println!("parse status: {:?}", stats.statuses);
    println!("findings: {:?}", stats.findings);
    if stats.expected_files > 0 {
        println!(
            "recall: files {}/{}, expectations {}/{}",
            stats.recalled_files, stats.expected_files, stats.matched_checks, stats.expected_checks
        );
    }
    if options.differential {
        println!(
            "goblin: {} parsed, {} rejected, {} panic(s)",
            stats.goblin_ok, stats.goblin_err, stats.goblin_panic
        );
    }
    let (median, p95, max) = percentiles(&stats.times_us);
    println!(
        "time: median {:.2} ms, p95 {:.2} ms, max {:.2} ms",
        median as f64 / 1000.0,
        p95 as f64 / 1000.0,
        max as f64 / 1000.0
    );
    println!("wrote {}", options.out.display());
}

/// Quotes a CSV field when it contains a comma, quote or newline.
fn csv(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

/// Runs a command and returns trimmed stdout, or `None` when it is unavailable.
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Returns `true` when tracked files differ from `HEAD`.
///
/// Untracked files are ignored: a fetched corpus and the experiment's own
/// output are expected to be untracked.
fn git_dirty() -> Option<bool> {
    command_output("git", &["status", "--porcelain", "--untracked-files=no"])
        .map(|status| !status.is_empty())
}

/// UTC date in `YYYY-MM-DD`, without pulling a date crate into the workspace.
fn utc_date() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);

    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}
