//! Rules over the debug directory.
//!
//! The debug directory is a flat array of 28-byte records that link an image to
//! its linker output: timestamps, build identifiers and, above all, CodeView
//! records with a PDB path. The loader ignores the directory, so a broken one
//! does not stop execution — but a debugger or a symbol server follows the
//! pointers, and a mismatch between the two addresses in a record is a way to
//! show one payload to a debugger and another to a structural parser.
//!
//! The parser keeps every anomaly as a model flag (ADR-0005), so the rules only
//! compare those flags with the specification. The PDB path is the one heuristic
//! here: a path is not bound by the format, but an absolute build path from the
//! machine that produced the image is a useful, zero-weight note.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::pe::{CodeView, optional};

use super::PE_SPEC;

/// Maximum number of anomalies one rule reports.
const MAX_REPORTED: usize = 8;

/// Number of path characters shown in a finding before it is elided.
const MAX_PATH_DISPLAY: usize = 120;

/// File offset of the debug directory entry (index 6).
fn directory_entry_offset(ctx: &AnalysisContext<'_>) -> Option<u64> {
    ctx.file.offsets.directories.map(|base| {
        base as u64 + u64::from(optional::DIRECTORY_DEBUG) * optional::DIRECTORY_SIZE as u64
    })
}

/// Renders a PDB path for a message without letting a hostile length through.
fn display_path(path: &[u8]) -> String {
    let text = String::from_utf8_lossy(path);
    let mut out: String = text.chars().take(MAX_PATH_DISPLAY).collect();
    if text.chars().count() > MAX_PATH_DISPLAY {
        out.push('…');
    }
    out
}

/// Returns `true` for a drive-letter or UNC path.
///
/// A relative path such as `build\app.pdb` is what a reproducible build leaves
/// behind; `C:\Users\...` names the machine on the build agent and is worth a
/// note, not a verdict.
fn is_absolute_path(path: &[u8]) -> bool {
    let drive = matches!(path.first(), Some(byte) if byte.is_ascii_alphabetic())
        && path.get(1) == Some(&b':')
        && matches!(path.get(2), Some(b'\\' | b'/'));
    drive || path.starts_with(b"\\\\")
}

/// `PE-DBG-001`: the debug directory or a payload does not fit the file.
pub struct DirectoryBounds;

impl DirectoryBounds {
    const META: RuleMeta = RuleMeta {
        id: "PE-DBG-001",
        title: "Debug directory вне образа",
        description: "Каталог отладочной информации объявлен, но его RVA не отображается в \
                      файл, размер не кратен 28 байтам, запись ссылается на неотображаемый \
                      адрес, а payload выходит за конец файла. Загрузчик этот каталог не \
                      читает, поэтому нарушение не мешает запуску, но отладчик и сервер \
                      символов пойдут по указателям, которых в файле нет.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Debug,
        family: "debug-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for DirectoryBounds {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let debug = &ctx.file.debug;
        if debug.is_absent() {
            return;
        }
        let entry = directory_entry_offset(ctx);

        if debug.is_unmapped() {
            out.push(
                Self::META
                    .finding(format!(
                        "Директория debug по RVA {:#x} не отображается в файл",
                        debug.directory_rva
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[debug].virtualAddress")
                            .at_opt(entry)
                            .expected("RVA, указывающий в секцию с данными")
                            .actual(format!("{:#x}", debug.directory_rva)),
                    ),
            );
            return;
        }

        // A cap that stopped the walk is a parser diagnostic; a directory that
        // really ends before its records do is a finding. Reporting both would
        // describe one event twice (ADR-0005).
        if debug.truncated && !debug.limit_exceeded {
            out.push(
                Self::META
                    .finding(format!(
                        "Debug directory объявляет {} записей, прочитано {}",
                        debug.declared_entries,
                        debug.entries.len()
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[debug].size")
                            .at_opt(entry.map(|offset| offset.saturating_add(4)))
                            .expected(format!("{} записей по 28 байт", debug.declared_entries))
                            .actual(format!("{} записей в файле", debug.entries.len())),
                    ),
            );
        }

        if debug.trailing_bytes != 0 {
            out.push(
                Self::META
                    .finding(format!(
                        "Размер debug directory не кратен 28: {} байт в хвосте",
                        debug.trailing_bytes
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[debug].size")
                            .at_opt(entry.map(|offset| offset.saturating_add(4)))
                            .expected("Size = 28 × число записей")
                            .actual(format!(
                                "{} записей и {} лишних байт",
                                debug.declared_entries, debug.trailing_bytes
                            )),
                    ),
            );
        }

        let mut reported = 0usize;
        for record in &debug.entries {
            if reported >= MAX_REPORTED {
                return;
            }
            if record.rva_unmapped() {
                out.push(
                    Self::META
                        .finding(format!(
                            "Debug entry #{}: RVA {:#x} не отображается в файл",
                            record.index, record.address_of_raw_data
                        ))
                        .with_evidence(
                            field("debug.entries[].addressOfRawData")
                                .at(record.offset)
                                .expected("RVA внутри образа")
                                .actual(format!("{:#x}", record.address_of_raw_data)),
                        ),
                );
                reported = reported.saturating_add(1);
            }
            if record.data_outside_file {
                out.push(
                    Self::META
                        .finding(format!(
                            "Payload debug entry #{} ({} байт) выходит за конец файла",
                            record.index, record.size_of_data
                        ))
                        .with_evidence(
                            field("debug.entries[].pointerToRawData")
                                .at(record.offset)
                                .expected("payload внутри файла")
                                .actual(format!(
                                    "{} байт, смещение {:#x}",
                                    record.size_of_data, record.pointer_to_raw_data
                                )),
                        ),
                );
                reported = reported.saturating_add(1);
            }
        }
    }
}

/// `PE-DBG-002`: a PDB path is absolute or has no terminator.
pub struct SuspiciousPdbPath;

impl SuspiciousPdbPath {
    const META: RuleMeta = RuleMeta {
        id: "PE-DBG-002",
        title: "Аномальный PDB-путь",
        description: "CodeView-запись содержит абсолютный путь к PDB на машине сборки или \
                      путь без завершающего NUL в пределах записи. Формат путь не ограничивает, \
                      поэтому это заметка с нулевым весом: абсолютный путь выдаёт окружение \
                      сборки, а обрезанный может скрывать настоящий адрес от инструментов, \
                      которые читают его иначе.",
        severity: Severity::Info,
        confidence: Confidence::Low,
        category: Category::Debug,
        family: "debug-pdb",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for SuspiciousPdbPath {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let debug = &ctx.file.debug;
        if debug.is_absent() {
            return;
        }
        let mut reported = 0usize;

        for record in &debug.entries {
            let Some(codeview) = &record.codeview else {
                continue;
            };
            if reported >= MAX_REPORTED {
                return;
            }
            if codeview.pdb_path_truncated {
                out.push(
                    Self::META
                        .finding("PDB-путь в CodeView-записи не завершён NUL в пределах записи")
                        .with_evidence(
                            field("debug.codeview.pdbPath")
                                .at(record.offset)
                                .expected("NUL-терминированная строка внутри SizeOfData")
                                .actual("терминатор не найден"),
                        ),
                );
                reported = reported.saturating_add(1);
                continue;
            }
            let Some(path) = codeview_path(ctx, codeview) else {
                continue;
            };
            if !is_absolute_path(path) {
                continue;
            }
            out.push(
                Self::META
                    .finding(format!(
                        "PDB-путь в CodeView-записи абсолютный: {}",
                        display_path(path)
                    ))
                    .with_evidence(
                        field("debug.codeview.pdbPath")
                            .at(record.offset)
                            .expected("относительный путь воспроизводимой сборки")
                            .actual(display_path(path)),
                    ),
            );
            reported = reported.saturating_add(1);
        }
    }
}

/// Returns the PDB path bytes of a CodeView record.
fn codeview_path<'a>(ctx: &AnalysisContext<'a>, codeview: &CodeView) -> Option<&'a [u8]> {
    codeview.pdb_path(ctx.data)
}

static BOUNDS: DirectoryBounds = DirectoryBounds;
static PDB_PATH: SuspiciousPdbPath = SuspiciousPdbPath;

/// Every debug rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[&BOUNDS, &PDB_PATH];

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::debug::{CODEVIEW_RSDS, DEBUG_DIRECTORY_SIZE, RSDS_HEADER_SIZE};
    use crate::pe::optional;
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;

    /// Patches the debug directory entry (index 6).
    fn set_debug_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset()
            + optional::DIRECTORY_DEBUG as usize * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes one 28-byte record at `offset`.
    #[allow(clippy::too_many_arguments)] // mirrors the record layout
    fn write_entry(
        builder: &mut PeBuilder,
        offset: usize,
        kind: u32,
        size_of_data: u32,
        address_of_raw_data: u32,
        pointer_to_raw_data: u32,
    ) {
        let mut bytes = [0u8; DEBUG_DIRECTORY_SIZE];
        bytes[12..16].copy_from_slice(&kind.to_le_bytes());
        bytes[16..20].copy_from_slice(&size_of_data.to_le_bytes());
        bytes[20..24].copy_from_slice(&address_of_raw_data.to_le_bytes());
        bytes[24..28].copy_from_slice(&pointer_to_raw_data.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Writes an `RSDS` CodeView record at `offset`.
    fn write_rsds(builder: &mut PeBuilder, offset: usize, path: &str) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&CODEVIEW_RSDS);
        bytes.extend_from_slice(&[7u8; 16]);
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Size of an `RSDS` record with `path`.
    fn rsds_size(path: &str) -> u32 {
        u32::try_from(RSDS_HEADER_SIZE + path.len() + 1).unwrap_or(u32::MAX)
    }

    /// A `PE32` image with one CodeView entry at file offset `RAW + 0x40`.
    fn one_codeview(path: &str) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(
            &mut builder,
            RAW,
            2,
            rsds_size(path),
            0x1040,
            (RAW + 0x40) as u32,
        );
        write_rsds(&mut builder, RAW + 0x40, path);
        builder.into_bytes()
    }

    /// Runs every debug rule and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    #[test]
    fn a_relative_pdb_path_is_clean() {
        assert!(run_all(&one_codeview("build\\app.pdb")).is_empty());
    }

    #[test]
    fn an_unmapped_directory_is_pe_dbg_001() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x9000, DEBUG_DIRECTORY_SIZE as u32);
        assert_eq!(run_all(builder.bytes()), ["PE-DBG-001"]);
    }

    #[test]
    fn a_size_with_trailing_bytes_is_pe_dbg_001() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32 + 4);
        write_entry(&mut builder, RAW, 0, 0, 0, 0);
        assert_eq!(run_all(builder.bytes()), ["PE-DBG-001"]);
    }

    #[test]
    fn a_directory_that_ends_before_its_records_is_pe_dbg_001() {
        let mut builder = PeBuilder::pe32();
        // First record at 0x3e0 fits, the second would end at 0x418.
        set_debug_directory(&mut builder, 0x11E0, (DEBUG_DIRECTORY_SIZE * 2) as u32);
        write_entry(&mut builder, 0x3E0, 0, 0, 0, 0);
        assert_eq!(run_all(builder.bytes()), ["PE-DBG-001"]);
    }

    #[test]
    fn an_unmapped_entry_rva_is_pe_dbg_001() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(&mut builder, RAW, 0, 0, 0x9000, 0);
        assert_eq!(run_all(builder.bytes()), ["PE-DBG-001"]);
    }

    #[test]
    fn a_payload_outside_the_file_is_pe_dbg_001() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(&mut builder, RAW, 0, 0x200, 0x1040, (RAW + 0x100) as u32);
        assert_eq!(run_all(builder.bytes()), ["PE-DBG-001"]);
    }

    #[test]
    fn an_absolute_pdb_path_is_pe_dbg_002() {
        assert_eq!(run_all(&one_codeview("C:\\build\\app.pdb")), ["PE-DBG-002"]);
    }

    #[test]
    fn a_unc_pdb_path_is_pe_dbg_002() {
        assert_eq!(
            run_all(&one_codeview("\\\\agent\\share\\app.pdb")),
            ["PE-DBG-002"]
        );
    }

    #[test]
    fn a_pdb_path_without_terminator_is_pe_dbg_002() {
        let path = "build\\app.pdb";
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        // Four bytes of path, no NUL before SizeOfData runs out.
        write_entry(
            &mut builder,
            RAW,
            2,
            RSDS_HEADER_SIZE as u32 + 4,
            0x1040,
            (RAW + 0x40) as u32,
        );
        write_rsds(&mut builder, RAW + 0x40, path);
        assert_eq!(run_all(builder.bytes()), ["PE-DBG-002"]);
    }
}
