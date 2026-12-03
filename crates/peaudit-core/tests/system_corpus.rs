//! Parse real system binaries and report what the parser saw.
//!
//! The test is ignored by default: it needs a corpus that is not part of the
//! repository. Point `PEAUDIT_SYSTEM_CORPUS` at a directory of PE files (the
//! default is `C:\Windows\System32`) and run
//!
//! ```powershell
//! $env:PEAUDIT_SYSTEM_CORPUS = "C:\Windows\System32"
//! cargo test -p peaudit-core --test system_corpus -- --ignored --nocapture
//! ```
//!
//! `PEAUDIT_CORPUS_LIMIT` caps the number of files (default 200). When the
//! directory holds more files than the limit, the sample is taken with a
//! uniform stride over the sorted list, so the whole name range is represented
//! instead of a prefix.
//!
//! The purpose is not to assert a specific result per file: it is to prove that
//! a large, real, varied set of images never makes the parser panic and never
//! produces an error-level diagnostic. Warnings and infos are printed as a
//! histogram so that a regression is visible as a change in the summary.

// Test code may panic: a failed assertion is the intended outcome there.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use peaudit_core::analysis::registry;
use peaudit_core::analysis::rule::{AnalysisContext, Findings};
use peaudit_core::pe::ResourceTarget;
use peaudit_core::{Derived, DiagSeverity, Limits, ParseState, PeFile, RvaMapping, RvaStrategy};

/// Default corpus directory used when the environment variable is absent.
const DEFAULT_CORPUS: &str = r"C:\Windows\System32";

/// Default number of files to parse.
const DEFAULT_LIMIT: usize = 200;

/// Returns the corpus directory and the file limit from the environment.
fn corpus_settings() -> (PathBuf, usize) {
    let directory = std::env::var_os("PEAUDIT_SYSTEM_CORPUS")
        .map_or_else(|| PathBuf::from(DEFAULT_CORPUS), PathBuf::from);
    let limit = std::env::var("PEAUDIT_CORPUS_LIMIT")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value: &usize| *value > 0)
        .unwrap_or(DEFAULT_LIMIT);
    (directory, limit)
}

/// Returns `true` for the extensions this test treats as PE images.
fn is_pe_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("exe")
                || extension.eq_ignore_ascii_case("dll")
                || extension.eq_ignore_ascii_case("sys")
        })
}

/// Collects up to `limit` PE files from `directory`, sorted for determinism.
///
/// When the directory holds more files than `limit`, the sample is taken with a
/// uniform stride over the whole sorted list rather than from its head. A
/// prefix is a biased sample: the first thousand names in `System32` stop at
/// `E`, so `kernel32.dll`, `ntdll.dll` and `user32.dll` — the images a parser
/// differential is most likely to target — would never be looked at.
fn collect_files(directory: &Path, limit: usize) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && is_pe_extension(path))
        .collect();
    files.sort();

    if files.len() <= limit {
        return files;
    }
    // `limit > 0` is guaranteed by `corpus_settings`; guard anyway so a direct
    // caller cannot divide by zero.
    if limit == 0 {
        return Vec::new();
    }

    let step = files.len() / limit;
    (0..limit)
        .filter_map(|index| files.get(index.saturating_mul(step)).cloned())
        .collect()
}

/// Builds a one-line description of where the parser stopped.
fn describe(file: &PeFile) -> String {
    let sections = file.coff.map_or(0, |coff| coff.number_of_sections);
    format!(
        "state={} sections={}/{} directories={} errors={}",
        file.state(),
        file.sections.len(),
        sections,
        file.directories.len(),
        file.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity() == DiagSeverity::Error)
            .count()
    )
}

/// Structural findings that are known to describe real properties of the sample
/// rather than defects of the analyzer.
///
/// Each case was verified by hand:
///
/// - `PE-OPT-008`: `atimpc64.dll` ships with a stale checksum. An independent
///   implementation of the algorithm over the same bytes gives the same value,
///   and the Authenticode signature is valid, so the field was wrong when the
///   image was built, not altered afterwards.
/// - `PE-RICH-001`: the Rich checksum of `tcblaunch.exe` does not validate. The
///   entry list decodes to plausible Visual Studio build numbers, so the stored
///   key is stale, not the parse.
/// - `PE-OVL-*`: `amdsmi.exe`, a driver installer, carries an 11 MiB appended
///   blob after the image; overlay findings are exactly what those rules exist
///   to report.
/// - `PE-IMP-005`: `dbgeng.dll`, the Windows debugger engine, imports both
///   `WriteProcessMemory` and `CreateRemoteThread` because that is how a
///   debugger works. The rule is a zero-weight note precisely so that this
///   combination is visible without being treated as evidence.
/// - `PE-RES-002`: 78 payloads on 63 system images are above 7.2 bits/byte.
///   They are compressed resources (PNG icons, ICC colour profiles, manifests
///   stored as `RT_RCDATA`); the rule is `Low` with medium confidence for
///   exactly this reason and only points at where packed data may live.
/// - `PE-TLS-001`: 11 system images declare TLS callbacks. Presence alone is an
///   `Info` note with zero weight: Windows uses the mechanism for runtime
///   initialisation, and the same mechanism is popular in anti-debugging.
/// - `PE-DBG-002`: 21 system images embed an absolute PDB path such as
///   `c:\constructicon\builds\...` or `D:\a\_work\1\s\...`. That is how a build
///   agent lays out its output, not a defect; the rule is an `Info` note with
///   zero weight that only records where the image was built.
/// - `PE-RICH-003`: 5 images (`AuthFWSnapin.dll`, `fhuxapi.dll`,
///   `Microsoft.Windows.Storage.Core.dll`, `TsWpfWrp.exe`,
///   `Windows.Help.Runtime.dll`) carry a CodeView PDB but no Rich header. The
///   Rich header is a linker fingerprint, not a loader requirement, and an image
///   may legitimately be relinked or stripped; the rule is a zero-weight note.
///
/// Any other structural finding on a system image is treated as a false
/// positive until proven otherwise.
fn is_expected_structural(id: &str) -> bool {
    matches!(
        id,
        "PE-OPT-008"
            | "PE-RICH-001"
            | "PE-RICH-003"
            | "PE-IMP-005"
            | "PE-RES-002"
            | "PE-TLS-001"
            | "PE-DBG-002"
    ) || id.starts_with("PE-OVL-")
}

#[test]
#[ignore = "needs a PE corpus; set PEAUDIT_SYSTEM_CORPUS and run with --ignored"]
fn system_corpus_parses_without_errors() {
    let (directory, limit) = corpus_settings();
    let files = collect_files(&directory, limit);

    assert!(
        !files.is_empty(),
        "no PE files found in {}; set PEAUDIT_SYSTEM_CORPUS",
        directory.display()
    );

    let limits = Limits::default();
    let mut states: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut codes: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    let mut rva_failures: Vec<String> = Vec::new();
    let mut header_mismatches = 0usize;
    let mut image_mismatches = 0usize;
    let mut checksums_set = 0usize;
    let mut checksum_mismatches = 0usize;
    let mut checksum_failures: Vec<String> = Vec::new();
    let mut rich_failures: Vec<String> = Vec::new();
    let mut overlays = 0usize;
    let mut certificates = 0usize;
    let mut truncated_sections = 0usize;
    let mut high_entropy_sections = 0usize;
    let mut total_sections = 0usize;
    let mut total_directories = 0usize;
    let mut files_with_imports = 0usize;
    let mut import_descriptors = 0usize;
    let mut import_thunks = 0usize;
    let mut ordinal_thunks = 0usize;
    let mut import_tables_unmapped = 0usize;
    let mut import_tables_truncated = 0usize;
    let mut thunk_tables_truncated = 0usize;
    let mut import_names_unreadable = 0usize;
    let mut files_with_exports = 0usize;
    let mut export_functions = 0usize;
    let mut export_names = 0usize;
    let mut forwarded_exports = 0usize;
    let mut unreadable_forwarders = 0usize;
    let mut export_directories_unmapped = 0usize;
    let mut export_arrays_unmapped = 0usize;
    let mut export_arrays_truncated = 0usize;
    let mut export_names_out_of_range = 0usize;
    let mut export_dll_names_unreadable = 0usize;
    let mut files_with_resources = 0usize;
    let mut resource_nodes = 0usize;
    let mut resource_payloads = 0usize;
    let mut resource_cycles = 0usize;
    let mut resource_depth_exceeded = 0usize;
    let mut resource_unreadable = 0usize;
    let mut resource_truncated = 0usize;
    let mut resource_limit = 0usize;
    let mut resource_payloads_outside = 0usize;
    let mut resource_directories_unmapped = 0usize;
    let mut files_with_tls = 0usize;
    let mut tls_callbacks = 0usize;
    let mut tls_callback_arrays = 0usize;
    let mut tls_directories_unmapped = 0usize;
    let mut tls_directories_truncated = 0usize;
    let mut tls_arrays_unmapped = 0usize;
    let mut tls_arrays_unterminated = 0usize;
    let mut tls_arrays_truncated = 0usize;
    let mut tls_unmapped_targets = 0usize;
    let mut tls_limit = 0usize;
    let mut files_with_debug = 0usize;
    let mut debug_entries = 0usize;
    let mut debug_directories_unmapped = 0usize;
    let mut debug_truncated = 0usize;
    let mut debug_trailing = 0usize;
    let mut debug_rva_unmapped = 0usize;
    let mut debug_payloads_outside = 0usize;
    let mut codeview_records = 0usize;
    let mut pdb_paths = 0usize;
    let mut pdb_paths_truncated = 0usize;
    let mut debug_limit = 0usize;
    let mut files_with_certificates = 0usize;
    let mut certificate_entries = 0usize;
    let mut pkcs_entries = 0usize;
    let mut certificate_truncated = 0usize;
    let mut certificate_size_not_aligned = 0usize;
    let mut certificate_outside_file = 0usize;
    let mut certificate_invalid_lengths = 0usize;
    let mut certificate_past_table = 0usize;
    let mut certificate_payloads_outside = 0usize;
    let mut certificate_unparsed = 0usize;
    let mut certificate_limit = 0usize;
    let mut rich_headers = 0usize;
    let mut rich_mismatches = 0usize;
    let mut rich_zeroed = 0usize;
    let mut rich_truncated = 0usize;
    let mut rich_max_entries = 0usize;
    let mut findings_total = 0usize;
    let mut structural_findings = 0usize;
    let mut unexpected_structural: Vec<String> = Vec::new();
    let mut entropy_findings = 0usize;
    let mut files_with_entropy = 0usize;
    let mut files_with_structural = 0usize;
    let mut finding_ids: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut finding_examples: Vec<String> = Vec::new();

    for path in &files {
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        let Ok(bytes) = fs::read(path) else {
            failures.push(format!("{name}: unreadable"));
            continue;
        };

        let file = PeFile::parse(&bytes, &limits);
        *states.entry(file.state().as_str()).or_default() += 1;
        total_sections += file.sections.len();
        total_directories += file.directories.len();

        let derived = Derived::compute(&bytes, &file, &limits);
        if let Some(headers) = derived.headers_size {
            if !headers.covers_headers() {
                header_mismatches += 1;
            }
        }
        if derived.image_size.and_then(|image| image.is_consistent()) == Some(false) {
            image_mismatches += 1;
        }
        if derived.overlay.is_present() {
            overlays += 1;
        }
        if derived.overlay.certificate.is_some() {
            certificates += 1;
        }
        for entry in &derived.section_entropy {
            if entry.truncated {
                truncated_sections += 1;
            }
            if entry.is_high_entropy() {
                high_entropy_sections += 1;
            }
        }
        if derived.checksum.is_set() {
            checksums_set += 1;
            if derived.checksum.is_consistent() == Some(false) {
                checksum_mismatches += 1;
                checksum_failures.push(name.clone());
            }
        }

        if let Some(rich) = &file.rich {
            rich_headers += 1;
            rich_max_entries = rich_max_entries.max(rich.entry_slots);
            if rich.dans_zeroed {
                rich_zeroed += 1;
            }
            if rich.truncated {
                rich_truncated += 1;
            }
            if rich.checksum_matches() == Some(false) {
                rich_mismatches += 1;
                rich_failures.push(name.clone());
            }
        }

        let imports = &file.imports;
        files_with_imports += usize::from(!imports.descriptors.is_empty());
        import_descriptors += imports.descriptors.len();
        import_tables_truncated += usize::from(imports.truncated);
        if imports.directory_rva != 0 && imports.directory_offset.is_none() {
            import_tables_unmapped += 1;
        }
        for descriptor in &imports.descriptors {
            if descriptor.name_rva != 0 && descriptor.name.is_none() {
                import_names_unreadable += 1;
            }
            thunk_tables_truncated += usize::from(descriptor.thunks.truncated);
            import_thunks += descriptor.thunks.thunks.len();
            ordinal_thunks += descriptor
                .thunks
                .thunks
                .iter()
                .filter(|thunk| thunk.is_ordinal())
                .count();
        }

        let exports = &file.exports;
        files_with_exports += usize::from(!exports.functions.is_empty());
        export_functions += exports.functions.len();
        export_names += exports.names.len();
        export_directories_unmapped += usize::from(exports.is_unmapped());
        if exports.directory_rva != 0 && exports.dll_name.is_none() {
            export_dll_names_unreadable += 1;
        }
        export_arrays_unmapped += [
            exports.address_table,
            exports.name_table,
            exports.ordinal_table,
        ]
        .iter()
        .filter(|array| array.is_unmapped())
        .count();
        export_arrays_truncated += [
            exports.address_table,
            exports.name_table,
            exports.ordinal_table,
        ]
        .iter()
        .filter(|array| array.truncated)
        .count();
        export_names_out_of_range += exports.names_out_of_range;
        for function in &exports.functions {
            if function.forwarded && function.forwarder.is_none() {
                unreadable_forwarders += 1;
            }
            forwarded_exports += usize::from(function.forwarded);
        }

        let resources = &file.resources;
        files_with_resources += usize::from(resources.root().is_some());
        resource_nodes += resources.nodes.len();
        resource_payloads += resources.data_count();
        resource_cycles += resources.cycles;
        resource_depth_exceeded += resources.depth_exceeded;
        resource_unreadable += resources.unreadable_nodes;
        resource_limit += usize::from(resources.limit_exceeded);
        resource_directories_unmapped += usize::from(resources.is_unmapped());
        for node in &resources.nodes {
            resource_truncated += usize::from(node.truncated);
            for entry in node.leaves() {
                if let ResourceTarget::Data(data) = entry.target {
                    resource_payloads_outside += usize::from(data.outside_file);
                }
            }
        }

        let tls = &file.tls;
        files_with_tls += usize::from(!tls.is_absent());
        tls_callbacks += tls.callbacks.len();
        tls_callback_arrays += usize::from(tls.callbacks_rva.is_some());
        tls_directories_unmapped += usize::from(tls.is_unmapped());
        tls_directories_truncated += usize::from(tls.directory_truncated);
        tls_arrays_unmapped += usize::from(tls.callbacks_array_unmapped);
        tls_arrays_unterminated += usize::from(tls.callbacks_unterminated());
        tls_arrays_truncated += usize::from(tls.callbacks_truncated);
        tls_unmapped_targets += tls
            .callbacks
            .iter()
            .filter(|callback| !callback.is_mapped())
            .count();
        tls_limit += usize::from(tls.limit_exceeded);

        let debug = &file.debug;
        files_with_debug += usize::from(!debug.is_absent());
        debug_entries += debug.entries.len();
        debug_directories_unmapped += usize::from(debug.is_unmapped());
        debug_truncated += usize::from(debug.truncated);
        debug_trailing += usize::from(debug.trailing_bytes != 0);
        debug_rva_unmapped += debug
            .entries
            .iter()
            .filter(|entry| entry.rva_unmapped())
            .count();
        debug_payloads_outside += debug
            .entries
            .iter()
            .filter(|entry| entry.data_outside_file)
            .count();
        for entry in &debug.entries {
            if let Some(codeview) = &entry.codeview {
                codeview_records += 1;
                if codeview.pdb_path.is_some() {
                    pdb_paths += 1;
                }
                pdb_paths_truncated += usize::from(codeview.pdb_path_truncated);
            }
        }
        debug_limit += usize::from(debug.limit_exceeded);

        let certificates = &file.certificates;
        files_with_certificates += usize::from(!certificates.is_absent());
        certificate_entries += certificates.entries.len();
        certificate_truncated += usize::from(certificates.truncated);
        certificate_size_not_aligned += usize::from(certificates.size_not_aligned);
        certificate_outside_file += usize::from(certificates.is_outside_file());
        certificate_unparsed += usize::from(certificates.unparsed_bytes != 0);
        certificate_limit += usize::from(certificates.limit_exceeded);
        for entry in &certificates.entries {
            pkcs_entries += usize::from(entry.is_pkcs_signed_data());
            certificate_invalid_lengths += usize::from(entry.invalid_length);
            certificate_past_table += usize::from(entry.past_table);
            certificate_payloads_outside += usize::from(entry.payload_outside_file);
        }

        let context = AnalysisContext {
            data: &bytes,
            file: &file,
            derived: &derived,
        };
        let mut collected = Findings::new();
        for rule in registry::rules() {
            rule.evaluate(&context, &mut collected);
        }
        findings_total += collected.len();
        let mut file_has_entropy = false;
        let mut file_has_structural = false;
        for finding in collected.as_slice() {
            *finding_ids.entry(finding.id).or_default() += 1;
            if finding.id.starts_with("PE-ENT-") {
                entropy_findings += 1;
                file_has_entropy = true;
            } else {
                structural_findings += 1;
                file_has_structural = true;
                if !is_expected_structural(finding.id) {
                    unexpected_structural
                        .push(format!("{name}: {} — {}", finding.id, finding.message));
                }
            }
            if finding_examples.len() < 20 {
                finding_examples.push(format!("{name}: {} — {}", finding.id, finding.message));
            }
        }
        files_with_entropy += usize::from(file_has_entropy);
        files_with_structural += usize::from(file_has_structural);

        for diagnostic in &file.diagnostics {
            if diagnostic.severity() == DiagSeverity::Error {
                failures.push(format!(
                    "{name}: {} ({})",
                    diagnostic.code(),
                    describe(&file)
                ));
            }
            *codes.entry(diagnostic.code().as_str()).or_default() += 1;
        }

        // The property the RVA model rests on: the start of a section must map
        // to its raw pointer under every strategy, at least for real images
        // where both sizes are non-zero.
        for section in &file.sections {
            if section.size_of_raw_data == 0 || section.virtual_size == 0 {
                continue;
            }
            let expected = RvaMapping::FileOffset(u64::from(section.pointer_to_raw_data));
            for strategy in [
                RvaStrategy::Spec,
                RvaStrategy::Loader,
                RvaStrategy::MaxVirtualRaw,
            ] {
                if file.map_rva(section.virtual_address, strategy) != expected {
                    rva_failures.push(format!(
                        "{name}: section at VA {:#x} does not map to {expected} under {strategy}",
                        section.virtual_address
                    ));
                }
            }
        }
    }

    println!("corpus: {}", directory.display());
    println!("files parsed: {}", files.len());
    for (state, count) in &states {
        println!("  state {state}: {count}");
    }
    println!("  sections: {total_sections}, directories: {total_directories}");
    println!("  headers not covering the table: {header_mismatches}");
    println!("  SizeOfImage mismatches: {image_mismatches}");
    println!("  overlays: {overlays}");
    println!("  certificate tables: {certificates}");
    println!("  sections with truncated raw data: {truncated_sections}");
    println!("  sections with entropy >= 7.2 bits/byte: {high_entropy_sections}");
    println!("  checksums set: {checksums_set}, mismatches: {checksum_mismatches}");
    for name in &checksum_failures {
        println!("    checksum mismatch: {name}");
    }
    println!(
        "  rich headers: {rich_headers}, mismatches: {rich_mismatches}, zeroed: {rich_zeroed}, \
         truncated: {rich_truncated}, max entries: {rich_max_entries}"
    );
    for name in &rich_failures {
        println!("    rich mismatch: {name}");
    }
    println!(
        "  imports: {files_with_imports} files, {import_descriptors} descriptors, \
         {import_thunks} thunks ({ordinal_thunks} by ordinal)"
    );
    println!(
        "  import problems: unmapped tables {import_tables_unmapped}, truncated tables \
         {import_tables_truncated}, truncated thunk arrays {thunk_tables_truncated}, \
         unreadable names {import_names_unreadable}"
    );
    println!(
        "  exports: {files_with_exports} files, {export_functions} functions, \
         {export_names} names, {forwarded_exports} forwarded"
    );
    println!(
        "  export problems: unmapped directories {export_directories_unmapped}, unmapped arrays \
         {export_arrays_unmapped}, truncated arrays {export_arrays_truncated}, \
         out-of-range names {export_names_out_of_range}, unreadable dll names \
         {export_dll_names_unreadable}, unreadable forwarders {unreadable_forwarders}"
    );
    println!(
        "  resources: {files_with_resources} files, {resource_nodes} directories, \
         {resource_payloads} payloads"
    );
    println!(
        "  resource problems: unmapped directories {resource_directories_unmapped}, cycles \
         {resource_cycles}, depth exceeded {resource_depth_exceeded}, unreadable directories \
         {resource_unreadable}, truncated directories {resource_truncated}, payloads outside the \
         file {resource_payloads_outside}, record limit {resource_limit}"
    );
    println!(
        "  tls: {files_with_tls} files, {tls_callback_arrays} callback arrays, {tls_callbacks} \
         callbacks"
    );
    println!(
        "  tls problems: unmapped directories {tls_directories_unmapped}, truncated directories \
         {tls_directories_truncated}, unmapped callback arrays {tls_arrays_unmapped}, unterminated \
         arrays {tls_arrays_unterminated}, truncated arrays {tls_arrays_truncated}, unmapped \
         targets {tls_unmapped_targets}, limit {tls_limit}"
    );
    println!(
        "  debug: {files_with_debug} files, {debug_entries} entries, {codeview_records} CodeView \
         records, {pdb_paths} PDB paths"
    );
    println!(
        "  debug problems: unmapped directories {debug_directories_unmapped}, truncated \
         directories {debug_truncated}, sizes with trailing bytes {debug_trailing}, unmapped \
         entry RVAs {debug_rva_unmapped}, payloads outside the file {debug_payloads_outside}, \
         truncated PDB paths {pdb_paths_truncated}, entry limit {debug_limit}"
    );
    println!(
        "  certificates: {files_with_certificates} files, {certificate_entries} records, \
         {pkcs_entries} PKCS#7"
    );
    println!(
        "  certificate problems: truncated tables {certificate_truncated}, sizes not aligned \
         {certificate_size_not_aligned}, tables outside the file {certificate_outside_file}, \
         invalid lengths {certificate_invalid_lengths}, records past the table \
         {certificate_past_table}, payloads outside the file {certificate_payloads_outside}, \
         tables with unparsed bytes {certificate_unparsed}, record limit {certificate_limit}"
    );
    println!("  findings: {findings_total}");
    println!(
        "  structural: {structural_findings} on {files_with_structural} files, \
         entropy: {entropy_findings} on {files_with_entropy} files"
    );
    for (id, count) in &finding_ids {
        println!("  {id}: {count}");
    }
    for example in &finding_examples {
        println!("    {example}");
    }
    if !codes.is_empty() {
        println!("diagnostics:");
        for (code, count) in &codes {
            println!("  {code}: {count}");
        }
    }

    assert!(
        failures.is_empty(),
        "error-level diagnostics on real binaries:\n{}",
        failures.join("\n")
    );
    assert!(
        rva_failures.is_empty(),
        "section starts do not map to their raw pointers:\n{}",
        rva_failures.join("\n")
    );
    assert_eq!(
        header_mismatches, 0,
        "SizeOfHeaders does not cover the section table on real binaries"
    );
    assert_eq!(
        image_mismatches, 0,
        "SizeOfImage does not match the computed extent on real binaries"
    );
    // A shipped image occasionally carries a stale value: the stride sample
    // contains `atimpc64.dll`, whose stored checksum does not match an
    // independent computation over the same bytes even though its signature is
    // valid. A broken algorithm would mismatch on nearly every image, so a
    // small share is a regression guard rather than a purity claim.
    assert!(
        checksum_mismatches * 1000 <= files.len() * 5,
        "stored checksums do not match the computed ones on {} of {} files:\n{}",
        checksum_mismatches,
        files.len(),
        checksum_failures.join("\n")
    );
    // The same reasoning as for checksums: one Rich header in the sample does
    // not validate, and the entry list itself decodes to plausible build
    // numbers, so the key is stale. A regression in the algorithm would move
    // the share far above 1%.
    assert!(
        rich_mismatches * 100 <= rich_headers.max(1),
        "Rich checksums do not validate on {} of {} headers:\n{}",
        rich_mismatches,
        rich_headers,
        rich_failures.join("\n")
    );
    assert_eq!(
        truncated_sections, 0,
        "a section declares more raw data than the file holds on real binaries"
    );
    // The import parser is descriptive: a table that does not map, a thunk array
    // that runs off the file, or a name that cannot be read is recorded as a
    // flag instead of a diagnostic, so the corpus is the only place these
    // regressions show up. On shipped images none of them occurs.
    assert_eq!(
        import_tables_unmapped, 0,
        "import directory does not map on real binaries"
    );
    assert_eq!(
        import_tables_truncated, 0,
        "import descriptors do not terminate within the file on real binaries"
    );
    assert_eq!(
        thunk_tables_truncated, 0,
        "import thunk arrays do not terminate within the file on real binaries"
    );
    assert_eq!(
        import_names_unreadable, 0,
        "module names are not readable on real binaries"
    );
    assert!(
        files_with_imports * 2 >= files.len(),
        "only {files_with_imports} of {} files declare imports; the parser may be skipping them",
        files.len()
    );
    // Export arrays are the same kind of evidence: read from nested RVAs, kept
    // as flags when they cannot be resolved. A real image whose directory or
    // array does not map would mean the parser mis-resolved an RVA, because
    // the loader itself must resolve them to use the DLL.
    assert_eq!(
        export_directories_unmapped, 0,
        "export directory does not map on real binaries"
    );
    assert_eq!(
        export_arrays_unmapped, 0,
        "an export array is declared but does not map on real binaries"
    );
    assert_eq!(
        export_arrays_truncated, 0,
        "an export array runs past the end of the file on real binaries"
    );
    assert_eq!(
        export_names_out_of_range, 0,
        "a name points past the export address table on real binaries"
    );
    assert_eq!(
        export_dll_names_unreadable, 0,
        "an export directory has an unreadable DLL name on real binaries"
    );
    assert_eq!(
        unreadable_forwarders, 0,
        "a forwarded export has an unreadable target on real binaries"
    );
    // Forwarders are detected by an RVA inside the export directory range.
    // System DLLs forward heavily (kernel32 to kernelbase), so zero means the
    // range is wrong rather than that the sample is unusual.
    assert!(
        forwarded_exports > 0,
        "no forwarded export was found; the directory range is probably wrong"
    );
    assert!(
        files_with_exports * 4 >= files.len(),
        "only {files_with_exports} of {} files declare exports; the parser may be skipping them",
        files.len()
    );
    // The resource tree is the only recursive structure in the model. Every
    // counter below is a way a hostile file can make a recursive walk loop,
    // overflow or run off the file; none of them may fire on shipped images.
    assert_eq!(
        resource_directories_unmapped, 0,
        "the resource directory does not map on real binaries"
    );
    assert_eq!(
        resource_cycles, 0,
        "a resource directory repeats on its own path on real binaries"
    );
    assert_eq!(
        resource_depth_exceeded, 0,
        "a resource tree is deeper than the safety cap on real binaries"
    );
    assert_eq!(
        resource_unreadable, 0,
        "a resource directory header is not in the file on real binaries"
    );
    assert_eq!(
        resource_truncated, 0,
        "a resource directory declares more entries than the file holds on real binaries"
    );
    assert_eq!(
        resource_payloads_outside, 0,
        "a resource payload does not fit in the file on real binaries"
    );
    assert_eq!(
        resource_limit, 0,
        "the resource record budget fired on real binaries"
    );
    assert!(
        files_with_resources * 4 >= files.len(),
        "only {files_with_resources} of {} files carry resources; the parser may be skipping them",
        files.len()
    );
    // TLS callbacks are virtual addresses, not RVAs: every target needs the
    // image base subtracted before it maps. A directory, an array or a target
    // that does not resolve on a shipped image means the arithmetic or the
    // width (4 bytes in PE32, 8 in PE32+) is wrong, not that the image is odd.
    assert_eq!(
        tls_directories_unmapped, 0,
        "the TLS directory does not map on real binaries"
    );
    assert_eq!(
        tls_directories_truncated, 0,
        "a TLS directory does not fit in the file on real binaries"
    );
    assert_eq!(
        tls_arrays_unmapped, 0,
        "AddressOfCallBacks does not map on real binaries"
    );
    assert_eq!(
        tls_arrays_unterminated, 0,
        "a TLS callback array has no terminator on real binaries"
    );
    assert_eq!(
        tls_arrays_truncated, 0,
        "a TLS callback array runs past the file on real binaries"
    );
    assert_eq!(
        tls_unmapped_targets, 0,
        "a TLS callback address does not resolve to the image on real binaries"
    );
    assert_eq!(
        tls_limit, 0,
        "the TLS callback budget fired on real binaries"
    );
    // The debug directory is a flat array of 28-byte records, and each record
    // addresses its payload twice: PointerToRawData for debuggers, the RVA for
    // the loader. A shipped image gets both right, so a directory that does not
    // map, a size that is not a whole number of records, or a payload outside
    // the file means the parser misread the layout.
    assert_eq!(
        debug_directories_unmapped, 0,
        "the debug directory does not map on real binaries"
    );
    assert_eq!(
        debug_truncated, 0,
        "the debug directory runs past the file on real binaries"
    );
    assert_eq!(
        debug_trailing, 0,
        "a debug directory size leaves trailing bytes on real binaries"
    );
    assert_eq!(
        debug_rva_unmapped, 0,
        "a debug entry RVA does not resolve to the image on real binaries"
    );
    assert_eq!(
        debug_payloads_outside, 0,
        "a debug payload lies outside the file on real binaries"
    );
    assert_eq!(
        pdb_paths_truncated, 0,
        "a CodeView PDB path has no terminator on real binaries"
    );
    assert_eq!(
        debug_limit, 0,
        "the debug entry budget fired on real binaries"
    );
    // Compilers that emit a PDB — the normal case for Microsoft toolchains —
    // leave a CodeView record behind, so an empty result would mean the entry
    // array or the payload pointer is misread. The exact share is reported, not
    // asserted: some images ship without debug data on purpose.
    assert!(
        codeview_records > 0,
        "no CodeView record in {} debug-carrying files; the parser may be skipping payloads",
        files_with_debug
    );
    assert!(
        pdb_paths > 0,
        "no PDB path in {codeview_records} CodeView records; the header size may be wrong"
    );
    // Every signed image carries one PKCS#7 record in the certificate table,
    // and the table is padded to whole 8-byte units. A shipped signature that
    // does not fit the file, a length below the header or leftovers inside the
    // table would mean the walk misread the layout.
    assert_eq!(
        certificate_truncated, 0,
        "a certificate table runs past the file on real binaries"
    );
    assert_eq!(
        certificate_size_not_aligned, 0,
        "a certificate table size is not a multiple of 8 on real binaries"
    );
    assert_eq!(
        certificate_outside_file, 0,
        "a declared certificate table lies entirely outside the file on real binaries"
    );
    assert_eq!(
        certificate_invalid_lengths, 0,
        "a WIN_CERTIFICATE length is below the header size on real binaries"
    );
    assert_eq!(
        certificate_past_table, 0,
        "a WIN_CERTIFICATE record reaches past its table on real binaries"
    );
    assert_eq!(
        certificate_payloads_outside, 0,
        "certificate data lies outside the file on real binaries"
    );
    assert_eq!(
        certificate_unparsed, 0,
        "a certificate table has unparsed bytes on real binaries"
    );
    assert_eq!(
        certificate_limit, 0,
        "the certificate record budget fired on real binaries"
    );
    assert!(
        pkcs_entries > 0,
        "no PKCS#7 record in {} certificate tables; the directory field may be read as an RVA",
        files_with_certificates
    );
    assert!(
        certificate_entries >= files_with_certificates,
        "only {certificate_entries} records in {files_with_certificates} tables; a table is empty"
    );
    // TLS is optional and uncommon compared with imports or resources, so the
    // count is reported rather than bounded: a sample may legitimately hold few.
    assert!(
        unexpected_structural.is_empty(),
        "structural rules fire on real binaries outside the documented cases; every hit is a \
         false positive until proven otherwise:\n{}",
        unexpected_structural.join("\n")
    );
    // Entropy is a measurement, not a verdict: compressed resources and packed
    // code in a real system directory legitimately reach the thresholds. With a
    // representative stride sample the observed share is 1.9% of files, so this
    // bound is tight on purpose: it is a regression guard that fires when the
    // signal spreads, not a quality target (`materials/rules_catalog.md`,
    // section 9).
    assert!(
        files_with_entropy * 100 <= files.len() * 2,
        "entropy findings on {files_with_entropy} of {} files exceed 2%:\n{}",
        files.len(),
        finding_examples.join("\n")
    );

    let complete = states
        .get(ParseState::Complete.as_str())
        .copied()
        .unwrap_or(0);
    assert!(
        complete * 10 >= files.len() * 9,
        "only {complete} of {} files parsed completely: {states:?}",
        files.len()
    );
}
