//! Rules over the export directory.
//!
//! Exports are the reverse of imports: they describe what other modules may
//! call. The directory is a fixed 40-byte header plus three arrays whose
//! lengths are declared separately, so the interesting defects are
//! disagreements between those lengths and the bytes actually present.
//!
//! A forwarded export names another module instead of pointing at code. The
//! target lives in a DLL that may not be on this machine, so the rule checks
//! what is checkable without loading anything: that the forwarder string is
//! readable and has the `Module.Function` shape. Whether the target module
//! exists is deliberately out of scope.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SPEC_LOADER_SECURITY, SPEC_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::pe::ExportTable;

use super::PE_SPEC;

/// Maximum number of anomalies one rule reports.
const MAX_REPORTED: usize = 8;

/// File offset of the export directory entry (index 0).
fn directory_entry_offset(ctx: &AnalysisContext<'_>) -> Option<u64> {
    ctx.file.offsets.directories.map(|base| base as u64)
}

/// File offset of one entry of the export address table.
fn function_offset(table: &ExportTable, index: usize) -> Option<u64> {
    let start = table.address_table.offset?;
    Some(start.saturating_add((index as u64).saturating_mul(4)))
}

/// Returns `true` when a forwarder string is not `Module.Function`.
fn malformed_forwarder(bytes: &[u8]) -> bool {
    let Some(dot) = bytes.iter().position(|&byte| byte == b'.') else {
        return true;
    };
    dot == 0 || dot + 1 == bytes.len()
}

/// `PE-EXP-001`: the export directory does not map or is cut short.
pub struct DirectoryOutsideImage;

impl DirectoryOutsideImage {
    const META: RuleMeta = RuleMeta {
        id: "PE-EXP-001",
        title: "Директория экспортов вне образа",
        description: "Каталог экспортов объявлен, но его RVA не отображается в секцию либо сам \
                      40-байтный IMAGE_EXPORT_DIRECTORY не помещается в файл. Загрузчик читает \
                      этот заголовок при загрузке модуля, поэтому неверный адрес означает, что \
                      экспортируемые функции описаны не там, где лежат, и разбор по объявленной \
                      структуре ничего не значит.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Export,
        family: "export-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for DirectoryOutsideImage {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let exports = &ctx.file.exports;
        if exports.is_absent() {
            return;
        }
        if exports.is_unmapped() {
            out.push(
                Self::META
                    .finding(format!(
                        "Директория экспортов по RVA {:#x} не отображается в файл",
                        exports.directory_rva
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[export].virtualAddress")
                            .at_opt(directory_entry_offset(ctx))
                            .expected("RVA, указывающий в секцию с данными")
                            .actual(format!("{:#x}", exports.directory_rva)),
                    ),
            );
            return;
        }
        if !exports.directory_truncated {
            return;
        }

        out.push(
            Self::META
                .finding("Заголовок IMAGE_EXPORT_DIRECTORY обрезан концом файла")
                .with_evidence(
                    field("optional.dataDirectories[export]")
                        .at_opt(exports.directory_offset)
                        .expected("40 байт заголовка в файле")
                        .actual("меньше 40 байт до конца файла"),
                ),
        );
    }
}

/// `PE-EXP-002`: a forwarded export has no readable target.
pub struct BrokenForwarder;

impl BrokenForwarder {
    const META: RuleMeta = RuleMeta {
        id: "PE-EXP-002",
        title: "Forwarded export вне образа",
        description: "Экспорт помечен как forwarded — его RVA указывает внутрь каталога \
                      экспортов, где должна лежать строка Module.Function, — но строка не \
                      читается или не имеет формы Module.Function. Загрузчик пытается \
                      перенаправить вызов по этой строке, поэтому повреждённый форвардер \
                      означает, что адрес подменён или каталог перенесён.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Export,
        family: "export-bounds",
        profiles: SPEC_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for BrokenForwarder {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let exports = &ctx.file.exports;
        if exports.is_absent() {
            return;
        }
        let mut reported = 0usize;

        for function in &exports.functions {
            if reported >= MAX_REPORTED {
                return;
            }
            if !function.forwarded {
                continue;
            }
            let label = function.name_bytes(ctx.data).map_or_else(
                || format!("ординал {}", function.ordinal),
                |bytes| String::from_utf8_lossy(bytes).into_owned(),
            );
            let offset = function_offset(exports, function.index);

            let Some(forwarder) = function.forwarder_bytes(ctx.data) else {
                out.push(
                    Self::META
                        .finding(format!("Форвардер экспорта {label} не читается"))
                        .with_evidence(
                            field("exports.addressTable[].rva")
                                .at_opt(offset)
                                .expected("NUL-терминированная строка Module.Function")
                                .actual(format!("RVA {:#x}", function.rva)),
                        ),
                );
                reported += 1;
                continue;
            };
            if !malformed_forwarder(forwarder) {
                continue;
            }

            out.push(
                Self::META
                    .finding(format!(
                        "Форвардер экспорта {label} имеет неверную форму: {}",
                        String::from_utf8_lossy(forwarder)
                    ))
                    .with_evidence(
                        field("exports.addressTable[].rva")
                            .at_opt(offset)
                            .expected("Module.Function")
                            .actual(String::from_utf8_lossy(forwarder).into_owned()),
                    ),
            );
            reported += 1;
        }
    }
}

/// `PE-EXP-003`: the three export arrays disagree with each other.
pub struct InconsistentArrays;

impl InconsistentArrays {
    const META: RuleMeta = RuleMeta {
        id: "PE-EXP-003",
        title: "Несогласованные массивы экспорта",
        description: "Таблицы адресов, имён и ординалов описывают один и тот же набор функций, \
                      поэтому их объявленные длины должны сходиться, а каждый индекс в таблице \
                      ординалов — попадать в таблицу адресов. Расхождение означает, что каталог \
                      правили по частям: загрузчик и статический анализ увидят разные наборы \
                      экспортов.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Export,
        family: "export-arrays",
        profiles: SPEC_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for InconsistentArrays {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let exports = &ctx.file.exports;
        if exports.is_absent() || exports.directory_truncated {
            // A header that was not read cannot be compared with anything.
            return;
        }
        let entry = directory_entry_offset(ctx);

        for (label, array) in [
            ("address", &exports.address_table),
            ("name", &exports.name_table),
            ("ordinal", &exports.ordinal_table),
        ] {
            if array.truncated {
                out.push(
                    Self::META
                        .finding(format!(
                            "Таблица экспорта {label}: прочитано {} из {} записей",
                            array.present, array.declared
                        ))
                        .with_evidence(
                            field("exports.array")
                                .at_opt(array.offset.or(entry))
                                .expected("все объявленные записи в файле")
                                .actual(format!("{} из {}", array.present, array.declared)),
                        ),
                );
            }
        }

        if exports.name_table.declared != exports.ordinal_table.declared {
            out.push(
                Self::META
                    .finding(format!(
                        "Таблица имён объявляет {} записей, таблица ординалов — {}",
                        exports.name_table.declared, exports.ordinal_table.declared
                    ))
                    .with_evidence(
                        field("exports.ordinalTable.size")
                            .at_opt(exports.name_table.offset.or(entry))
                            .expected(format!("{} записей", exports.name_table.declared))
                            .actual(format!("{} записей", exports.ordinal_table.declared)),
                    ),
            );
        }

        if exports.names_out_of_range > 0 {
            out.push(
                Self::META
                    .finding(format!(
                        "{} имён ссылаются за пределы таблицы адресов",
                        exports.names_out_of_range
                    ))
                    .with_evidence(
                        field("exports.ordinalTable[].index")
                            .at_opt(exports.ordinal_table.offset.or(entry))
                            .expected(format!("индекс < {}", exports.address_table.declared))
                            .actual(format!(
                                "{} индексов вне диапазона",
                                exports.names_out_of_range
                            )),
                    ),
            );
        }

        let orphans = exports
            .names
            .iter()
            .filter(|name| name.function_index.is_none())
            .count();
        if orphans > 0 {
            out.push(
                Self::META
                    .finding(format!("{orphans} имён без записи в таблице ординалов"))
                    .with_evidence(
                        field("exports.names[].functionIndex")
                            .at_opt(exports.ordinal_table.offset.or(entry))
                            .expected("каждому имени соответствует ординал")
                            .actual(format!("{orphans} имён без индекса")),
                    ),
            );
        }
    }
}

static DIRECTORY: DirectoryOutsideImage = DirectoryOutsideImage;
static FORWARDER: BrokenForwarder = BrokenForwarder;
static ARRAYS: InconsistentArrays = InconsistentArrays;

/// Every export rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[&DIRECTORY, &FORWARDER, &ARRAYS];

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::coff;
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;

    /// Patches the export directory entry (index 0).
    fn set_export_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset();
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Marks the image as a DLL.
    fn set_dll(builder: &mut PeBuilder) {
        let offset = builder.coff_offset() + coff::CHARACTERISTICS_OFFSET;
        assert!(builder.patch_u16(
            offset,
            coff::FILE_EXECUTABLE_IMAGE | coff::FILE_32BIT_MACHINE | coff::FILE_DLL
        ));
    }

    /// Writes the 40-byte `IMAGE_EXPORT_DIRECTORY` at `offset`.
    #[allow(clippy::too_many_arguments)]
    fn write_header(
        builder: &mut PeBuilder,
        offset: usize,
        name_rva: u32,
        base: u32,
        functions: u32,
        names: u32,
        address_rva: u32,
        name_rva_table: u32,
        ordinal_rva: u32,
    ) {
        let mut bytes = [0u8; 40];
        bytes[12..16].copy_from_slice(&name_rva.to_le_bytes());
        bytes[16..20].copy_from_slice(&base.to_le_bytes());
        bytes[20..24].copy_from_slice(&functions.to_le_bytes());
        bytes[24..28].copy_from_slice(&names.to_le_bytes());
        bytes[28..32].copy_from_slice(&address_rva.to_le_bytes());
        bytes[32..36].copy_from_slice(&name_rva_table.to_le_bytes());
        bytes[36..40].copy_from_slice(&ordinal_rva.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Writes a NUL-terminated string at `offset`.
    fn write_str(builder: &mut PeBuilder, offset: usize, text: &str) {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// A DLL exporting one function `foo` at RVA 0x1100.
    fn one_export() -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_export_directory(&mut builder, 0x1000, 0x40);
        write_header(&mut builder, RAW, 0x1080, 1, 1, 1, 0x1040, 0x1044, 0x1048);
        assert!(builder.patch_u32(RAW + 0x40, 0x1100));
        assert!(builder.patch_u32(RAW + 0x44, 0x1080));
        assert!(builder.patch_u16(RAW + 0x48, 0));
        write_str(&mut builder, RAW + 0x80, "foo");
        builder.into_bytes()
    }

    /// Runs every export rule and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    #[test]
    fn a_plain_export_is_clean() {
        assert!(run_all(&one_export()).is_empty());
    }

    #[test]
    fn an_unmapped_directory_is_pe_exp_001() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_export_directory(&mut builder, 0x9000, 40);
        assert_eq!(run_all(builder.bytes()), ["PE-EXP-001"]);
    }

    #[test]
    fn a_truncated_header_is_pe_exp_001() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        // The header starts 8 bytes before the end of the file.
        set_export_directory(&mut builder, 0x11F8, 40);
        assert_eq!(run_all(builder.bytes()), ["PE-EXP-001"]);
    }

    #[test]
    fn an_unreadable_forwarder_is_pe_exp_002() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        // The directory claims the whole section, so RVAs past the raw data are
        // inside it but have no bytes behind them.
        set_export_directory(&mut builder, 0x1000, 0x1000);
        write_header(&mut builder, RAW, 0x1080, 1, 1, 1, 0x1040, 0x1044, 0x1048);
        // Forwarded: inside [0x1000, 0x2000), but in the zero-filled tail.
        assert!(builder.patch_u32(RAW + 0x40, 0x1800));
        assert!(builder.patch_u32(RAW + 0x44, 0x1080));
        assert!(builder.patch_u16(RAW + 0x48, 0));
        write_str(&mut builder, RAW + 0x80, "foo");

        assert_eq!(run_all(builder.bytes()), ["PE-EXP-002"]);
    }

    #[test]
    fn a_malformed_forwarder_is_pe_exp_002() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_export_directory(&mut builder, 0x1000, 0x60);
        write_header(&mut builder, RAW, 0x1080, 1, 1, 1, 0x1040, 0x1044, 0x1048);
        // Inside the directory range, but with no module part.
        assert!(builder.patch_u32(RAW + 0x40, 0x1050));
        assert!(builder.patch_u32(RAW + 0x44, 0x1080));
        assert!(builder.patch_u16(RAW + 0x48, 0));
        write_str(&mut builder, RAW + 0x50, "NoDot");
        write_str(&mut builder, RAW + 0x80, "foo");

        assert_eq!(run_all(builder.bytes()), ["PE-EXP-002"]);
    }

    #[test]
    fn a_clean_forwarder_is_not_reported() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_export_directory(&mut builder, 0x1000, 0x60);
        write_header(&mut builder, RAW, 0x1080, 1, 1, 1, 0x1040, 0x1044, 0x1048);
        assert!(builder.patch_u32(RAW + 0x40, 0x1050));
        assert!(builder.patch_u32(RAW + 0x44, 0x1080));
        assert!(builder.patch_u16(RAW + 0x48, 0));
        write_str(&mut builder, RAW + 0x50, "KERNEL32.Sleep");
        write_str(&mut builder, RAW + 0x80, "Foo");

        assert!(run_all(builder.bytes()).is_empty());
    }

    #[test]
    fn a_name_ordinal_past_the_address_table_is_pe_exp_003() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_export_directory(&mut builder, 0x1000, 0x40);
        write_header(&mut builder, RAW, 0x1080, 1, 1, 1, 0x1040, 0x1044, 0x1048);
        assert!(builder.patch_u32(RAW + 0x40, 0x1100));
        assert!(builder.patch_u32(RAW + 0x44, 0x1080));
        // Ordinal-table index 5 with a single function in the address table.
        assert!(builder.patch_u16(RAW + 0x48, 5));
        write_str(&mut builder, RAW + 0x80, "foo");

        assert_eq!(run_all(builder.bytes()), ["PE-EXP-003"]);
    }

    #[test]
    fn mismatched_name_and_ordinal_counts_are_pe_exp_003() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_export_directory(&mut builder, 0x1000, 0x40);
        // Two names declared, one ordinal: the tables are not parallel.
        write_header(&mut builder, RAW, 0x1080, 1, 1, 2, 0x1040, 0x1044, 0x1048);
        assert!(builder.patch_u32(RAW + 0x40, 0x1100));
        assert!(builder.patch_u32(RAW + 0x44, 0x1080));
        assert!(builder.patch_u32(RAW + 0x48, 0x1084));
        assert!(builder.patch_u16(RAW + 0x4C, 0));
        write_str(&mut builder, RAW + 0x80, "foo");
        write_str(&mut builder, RAW + 0x84, "bar");

        assert_eq!(run_all(builder.bytes()), ["PE-EXP-003"]);
    }
}
