//! Rules over the import directory.
//!
//! Imports are the part of an image that the loader resolves before any of its
//! code runs, so they are bounded by the specification and easy to compare:
//! the descriptor chain must end with an all-zero descriptor, every thunk must
//! point at a readable name or an ordinal, and a module name must be a string.
//!
//! Two rules here are deliberately structural rather than behavioural. The
//! "all imports by ordinal" check (`PE-IMP-004`) describes a real property of
//! the file without claiming it is malicious, and the API-combination rule
//! (`PE-IMP-005`) is a note with zero weight: the same calls appear in debuggers
//! and installers, so it must not move the score on its own.
//!
//! The parser already records every anomaly as a model flag (ADR-0005), so the
//! rules only compare the flag with the specification and attach an offset.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::pe::{
    ImportDescriptor, ImportThunkKind,
    imports::IMPORT_DESCRIPTOR_SIZE,
    optional::{self, SUBSYSTEM_WINDOWS_CUI, SUBSYSTEM_WINDOWS_GUI},
};

use super::PE_SPEC;

/// Maximum number of anomalies one rule reports.
///
/// A crafted table can repeat one defect thousands of times; the report must
/// stay bounded and the deduplication must not be defeated.
const MAX_REPORTED: usize = 8;

/// Functions that write into another process's memory.
const REMOTE_WRITE_APIS: &[&[u8]] = &[
    b"WriteProcessMemory",
    b"NtWriteVirtualMemory",
    b"ZwWriteVirtualMemory",
];

/// Functions that start code in another process.
const REMOTE_THREAD_APIS: &[&[u8]] = &[
    b"CreateRemoteThread",
    b"CreateRemoteThreadEx",
    b"NtCreateThreadEx",
    b"ZwCreateThreadEx",
    b"RtlCreateUserThread",
];

/// File offset of directory entry `index`, when the array was parsed.
fn directory_entry_offset(ctx: &AnalysisContext<'_>, index: u32) -> Option<u64> {
    let base = ctx.file.offsets.directories?;
    Some(base as u64 + u64::from(index) * optional::DIRECTORY_SIZE as u64)
}

/// Returns the module name for a message, or its RVA when it is unreadable.
fn module_label(data: &[u8], descriptor: &ImportDescriptor) -> String {
    descriptor.dll_name(data).map_or_else(
        || format!("RVA {:#x}", descriptor.name_rva),
        |bytes| String::from_utf8_lossy(bytes).into_owned(),
    )
}

/// `PE-IMP-001`: the import directory does not map or does not fit the file.
pub struct DirectoryOutsideImage;

impl DirectoryOutsideImage {
    const META: RuleMeta = RuleMeta {
        id: "PE-IMP-001",
        title: "Директория импортов вне образа",
        description: "Каталог импортов объявлен, но его RVA не отображается ни в одну секцию \
                      либо объявленный размер выходит за конец файла. Загрузчик не сможет \
                      прочитать дескрипторы: он либо откажется загружать образ, либо прочитает \
                      по этому адресу чужие байты. Оба варианта означают, что таблица импортов \
                      описана не там, где лежит.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Import,
        family: "import-bounds",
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
        let imports = &ctx.file.imports;
        if imports.is_absent() {
            return;
        }
        let entry = directory_entry_offset(ctx, optional::DIRECTORY_IMPORT);

        let Some(start) = imports.directory_offset else {
            out.push(
                Self::META
                    .finding(format!(
                        "Директория импортов по RVA {:#x} не отображается в файл",
                        imports.directory_rva
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[import].virtualAddress")
                            .at_opt(entry)
                            .expected("RVA, указывающий в секцию с данными")
                            .actual(format!("{:#x}", imports.directory_rva)),
                    ),
            );
            return;
        };

        if imports.directory_size == 0 {
            return;
        }
        let end = start.saturating_add(u64::from(imports.directory_size));
        if end <= ctx.data.len() as u64 {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Директория импортов {start:#x}..{end:#x} выходит за конец файла ({} байт)",
                    ctx.data.len()
                ))
                .with_evidence(
                    field("optional.dataDirectories[import].size")
                        .at_opt(entry)
                        .expected(format!("<= {:#x} байт до конца файла", ctx.data.len()))
                        .actual(format!("{:#x}", imports.directory_size)),
                ),
        );
    }
}

/// `PE-IMP-002`: the descriptor array has no terminator.
pub struct UnterminatedDescriptors;

impl UnterminatedDescriptors {
    const META: RuleMeta = RuleMeta {
        id: "PE-IMP-002",
        title: "Цикл или переполнение дескрипторов импорта",
        description: "Цепочка IMAGE_IMPORT_DESCRIPTOR должна заканчиваться полностью нулевым \
                      дескриптором. Без него загрузчик читает следующий блок как ещё один \
                      импорт: это либо ошибка компоновки, либо способ заставить анализатор и \
                      загрузчик увидеть разные таблицы. Разбор останавливает конец файла или \
                      safety-лимит, поэтому истинное число дескрипторов может быть больше \
                      прочитанного.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Import,
        family: "import-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for UnterminatedDescriptors {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let imports = &ctx.file.imports;
        // An absent directory has nothing to terminate; a terminated chain is
        // exactly what the specification asks for.
        if imports.is_absent() || imports.terminated {
            return;
        }
        let Some(start) = imports.directory_offset else {
            // PE-IMP-001 already reports a directory that maps nowhere.
            return;
        };
        let terminator = start.saturating_add(
            (imports.descriptors.len() as u64).saturating_mul(IMPORT_DESCRIPTOR_SIZE as u64),
        );

        out.push(
            Self::META
                .finding(format!(
                    "{} дескрипторов импорта без нулевого терминатора",
                    imports.descriptors.len()
                ))
                .with_evidence(
                    field("optional.dataDirectories[import]")
                        .at(terminator)
                        .expected("нулевой IMAGE_IMPORT_DESCRIPTOR")
                        .actual(if imports.truncated {
                            "цепочка оборвана концом файла или лимитом".to_owned()
                        } else {
                            "дескриптор не обнаружен".to_owned()
                        }),
                ),
        );
    }
}

/// `PE-IMP-003`: a thunk array or a name does not resolve.
pub struct BrokenThunks;

impl BrokenThunks {
    const META: RuleMeta = RuleMeta {
        id: "PE-IMP-003",
        title: "Thunk или имя импорта вне границ",
        description: "Таблица thunk'ов, запись IMAGE_IMPORT_BY_NAME или имя модуля не \
                      отображаются в файл. Загрузчик разрешает импорт по этим адресам, поэтому \
                      нечитаемая запись означает, что таблица описывает не то, что в файле: \
                      адрес подменён, секция усечена или таблица перенесена.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Import,
        family: "import-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for BrokenThunks {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let imports = &ctx.file.imports;
        if imports.is_absent() {
            return;
        }
        let mut reported = 0usize;

        for descriptor in &imports.descriptors {
            if reported >= MAX_REPORTED {
                return;
            }
            let module = module_label(ctx.data, descriptor);

            if descriptor.name.is_none() && descriptor.name_rva != 0 {
                out.push(
                    Self::META
                        .finding(format!(
                            "Имя модуля по RVA {:#x} не читается",
                            descriptor.name_rva
                        ))
                        .with_evidence(
                            field("imports.name")
                                .at(descriptor.offset.saturating_add(12))
                                .expected("NUL-терминированная строка в файле")
                                .actual(format!("RVA {:#x}", descriptor.name_rva)),
                        ),
                );
                reported += 1;
            }

            let thunks = &descriptor.thunks;
            if thunks.rva == 0 {
                continue;
            }
            if thunks.is_unmapped() {
                out.push(
                    Self::META
                        .finding(format!(
                            "Таблица thunk'ов модуля {module} по RVA {:#x} не отображается",
                            thunks.rva
                        ))
                        .with_evidence(
                            field("imports.originalFirstThunk")
                                .at(descriptor.offset)
                                .expected("RVA внутри образа")
                                .actual(format!("{:#x}", thunks.rva)),
                        ),
                );
                reported += 1;
                continue;
            }
            if thunks.truncated {
                out.push(
                    Self::META
                        .finding(format!(
                            "Таблица thunk'ов модуля {module} обрывается на {} записи",
                            thunks.thunks.len()
                        ))
                        .with_evidence(
                            field("imports.thunks")
                                .at_opt(thunks.offset)
                                .expected("нулевой thunk-терминатор")
                                .actual("конец файла или safety-лимит"),
                        ),
                );
                reported += 1;
            }

            for thunk in &thunks.thunks {
                if reported >= MAX_REPORTED {
                    return;
                }
                match &thunk.kind {
                    ImportThunkKind::Ordinal { .. } => {}
                    ImportThunkKind::Name {
                        rva: None,
                        name: None,
                        ..
                    } => {
                        out.push(
                            Self::META
                                .finding(format!(
                                    "Thunk {} модуля {module} не помещается в 32-битный RVA",
                                    thunk.index
                                ))
                                .with_evidence(
                                    field("imports.thunks[].value")
                                        .at(thunk.offset)
                                        .expected("RVA меньше 2^32")
                                        .actual(format!("{:#x}", thunk.value)),
                                ),
                        );
                        reported += 1;
                    }
                    ImportThunkKind::Name { name: None, .. } => {
                        out.push(
                            Self::META
                                .finding(format!(
                                    "Имя в thunk {} модуля {module} не читается",
                                    thunk.index
                                ))
                                .with_evidence(
                                    field("imports.thunks[].name")
                                        .at(thunk.offset)
                                        .expected("IMAGE_IMPORT_BY_NAME в файле")
                                        .actual(format!("{:#x}", thunk.value)),
                                ),
                        );
                        reported += 1;
                    }
                    ImportThunkKind::Name { .. } => {}
                }
            }
        }
    }
}

/// `PE-IMP-004`: an executable without imports, or imports only by ordinal.
pub struct MissingOrOrdinalImports;

impl MissingOrOrdinalImports {
    const META: RuleMeta = RuleMeta {
        id: "PE-IMP-004",
        title: "Нет импортов или только ординалы",
        description: "Пользовательский EXE обычно импортирует хотя бы функции среды выполнения. \
                      Пустая таблица импортов характерна для шелл-кода, упакованных заглушек и \
                      образов, которые разрешают API сами. Импорт только по ординалам скрывает \
                      имена функций от статического анализа. Правило описательное: оно отмечает \
                      свойство файла, а не доказывает вредоносность.",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        category: Category::Import,
        family: "import-shape",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for MissingOrOrdinalImports {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let imports = &ctx.file.imports;
        let (Some(coff), Some(header)) = (ctx.file.coff, ctx.file.optional) else {
            return;
        };
        // Only user-mode executables: a DLL may legitimately import nothing,
        // and a driver resolves its imports at load time through the kernel.
        let user_exe = !coff.is_dll()
            && coff.is_executable_image()
            && matches!(
                header.subsystem,
                SUBSYSTEM_WINDOWS_GUI | SUBSYSTEM_WINDOWS_CUI
            );

        if imports.descriptors.is_empty() {
            if !user_exe {
                return;
            }
            out.push(
                Self::META
                    .finding("Исполняемый файл без таблицы импортов")
                    .with_evidence(
                        field("optional.dataDirectories[import].virtualAddress")
                            .at_opt(directory_entry_offset(ctx, optional::DIRECTORY_IMPORT))
                            .expected("таблица импортов с хотя бы одним модулем")
                            .actual(if imports.is_absent() {
                                "директория отсутствует"
                            } else {
                                "директория пуста"
                            }),
                    ),
            );
            return;
        }

        let mut total = 0usize;
        let mut ordinals = 0usize;
        for descriptor in &imports.descriptors {
            for thunk in &descriptor.thunks.thunks {
                total += 1;
                ordinals += usize::from(thunk.is_ordinal());
            }
        }
        // A descriptor with no thunks at all is a different defect: it is
        // reported by PE-IMP-003 and must not be read as "everything ordinal".
        if total == 0 || ordinals != total {
            return;
        }

        out.push(
            Self::META
                .finding(format!("Все {total} импортов — по ординалам"))
                .with_evidence(
                    field("imports.thunks[].ordinal")
                        .at_opt(ctx.file.imports.directory_offset)
                        .expected("импорт по имени")
                        .actual(format!("{ordinals} из {total} по ординалам")),
                ),
        );
    }
}

/// `PE-IMP-005`: the import set contains a remote-injection combination.
pub struct RemoteApiSet;

impl RemoteApiSet {
    const META: RuleMeta = RuleMeta {
        id: "PE-IMP-005",
        title: "Подозрительный набор API",
        description: "Один модуль импортирует и запись в память другого процесса, и создание \
                      потока в нём. Это минимальный набор для классической инъекции кода. \
                      Правило — заметка с нулевым весом: те же функции вызывают отладчики, \
                      установщики и средства мониторинга, поэтому совпадение само по себе \
                      ничего не доказывает и не должно менять оценку.",
        severity: Severity::Info,
        confidence: Confidence::Low,
        category: Category::Import,
        family: "import-apis",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for RemoteApiSet {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let imports = &ctx.file.imports;
        if imports.is_absent() {
            return;
        }
        let mut writes: Vec<String> = Vec::new();
        let mut threads: Vec<String> = Vec::new();
        for descriptor in &imports.descriptors {
            for thunk in &descriptor.thunks.thunks {
                let Some(name) = thunk.name(ctx.data) else {
                    continue;
                };
                if REMOTE_WRITE_APIS
                    .iter()
                    .any(|api| name.eq_ignore_ascii_case(api))
                {
                    writes.push(String::from_utf8_lossy(name).into_owned());
                }
                if REMOTE_THREAD_APIS
                    .iter()
                    .any(|api| name.eq_ignore_ascii_case(api))
                {
                    threads.push(String::from_utf8_lossy(name).into_owned());
                }
            }
        }
        if writes.is_empty() || threads.is_empty() {
            return;
        }
        writes.sort_unstable();
        writes.dedup();
        threads.sort_unstable();
        threads.dedup();

        out.push(
            Self::META
                .finding(format!(
                    "Импортирует запись в память другого процесса ({}), создание удалённого \
                     потока ({})",
                    writes.join(", "),
                    threads.join(", ")
                ))
                .with_evidence(
                    field("imports.byName")
                        .at_opt(imports.directory_offset)
                        .expected("набор API, объяснимый назначением модуля")
                        .actual(format!(
                            "{} запись + {} поток",
                            writes.join("/"),
                            threads.join("/")
                        )),
                ),
        );
    }
}

static DIRECTORY: DirectoryOutsideImage = DirectoryOutsideImage;
static DESCRIPTORS: UnterminatedDescriptors = UnterminatedDescriptors;
static THUNKS: BrokenThunks = BrokenThunks;
static SHAPE: MissingOrOrdinalImports = MissingOrOrdinalImports;
static APIS: RemoteApiSet = RemoteApiSet;

/// Every import rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[&DIRECTORY, &DESCRIPTORS, &THUNKS, &SHAPE, &APIS];

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::{coff, optional};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;

    /// Descriptor array: `RVA 0x1000`.
    const DESC: usize = RAW;
    /// First thunk table: `RVA 0x1040`.
    const THUNK_A: usize = RAW + 0x40;
    /// Second thunk table: `RVA 0x1050`.
    const THUNK_B: usize = RAW + 0x50;
    /// First `IMAGE_IMPORT_BY_NAME` record: `RVA 0x1080`.
    const RECORD_A: u32 = 0x1080;
    /// Second `IMAGE_IMPORT_BY_NAME` record: `RVA 0x10A0`.
    const RECORD_B: u32 = 0x10A0;
    /// First module name: `RVA 0x10C0`.
    const MODULE_A: usize = RAW + 0xC0;
    /// Second module name: `RVA 0x10E0`.
    const MODULE_B: usize = RAW + 0xE0;

    /// Patches the import directory entry (index 1).
    fn set_import_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset() + optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes one 20-byte descriptor at `offset`.
    fn write_descriptor(
        builder: &mut PeBuilder,
        offset: usize,
        original_first_thunk: u32,
        name_rva: u32,
        first_thunk: u32,
    ) {
        let mut bytes = [0u8; 20];
        bytes[0..4].copy_from_slice(&original_first_thunk.to_le_bytes());
        bytes[12..16].copy_from_slice(&name_rva.to_le_bytes());
        bytes[16..20].copy_from_slice(&first_thunk.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Writes a NUL-terminated string at `offset`.
    fn write_str(builder: &mut PeBuilder, offset: usize, text: &str) {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Writes one name thunk at `offset` and its `IMAGE_IMPORT_BY_NAME` record.
    fn write_named_thunk(builder: &mut PeBuilder, offset: usize, record_rva: u32, name: &str) {
        assert!(builder.patch_u32(offset, record_rva));
        let record = RAW + (record_rva as usize - 0x1000);
        assert!(builder.patch_u16(record, 0));
        write_str(builder, record + 2, name);
    }

    /// A `PE32` DLL with one named import of `name`.
    ///
    /// A DLL, not an EXE: an EXE without imports is `PE-IMP-004` by design, and
    /// a fixture must break exactly one thing.
    fn named_import(name: &str) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x1000, 20);
        write_descriptor(&mut builder, DESC, 0x1040, 0x10C0, 0x1040);
        write_named_thunk(&mut builder, THUNK_A, RECORD_A, name);
        assert!(builder.patch_u32(THUNK_A + 4, 0));
        write_str(&mut builder, MODULE_A, "KERNEL32.dll");
        builder.into_bytes()
    }

    /// Marks the image as a DLL.
    fn set_dll(builder: &mut PeBuilder) {
        let offset = builder.coff_offset() + coff::CHARACTERISTICS_OFFSET;
        assert!(builder.patch_u16(
            offset,
            coff::FILE_EXECUTABLE_IMAGE | coff::FILE_32BIT_MACHINE | coff::FILE_DLL
        ));
    }

    /// Runs every import rule and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    #[test]
    fn a_named_import_is_clean() {
        assert!(run_all(&named_import("CreateFileA")).is_empty());
    }

    #[test]
    fn an_unmapped_directory_is_pe_imp_001() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x9000, 40);
        assert_eq!(run_all(builder.bytes()), ["PE-IMP-001"]);
    }

    #[test]
    fn a_directory_size_past_the_file_is_pe_imp_001() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x1000, 0x1000);
        write_descriptor(&mut builder, RAW, 0, 0, 0);
        assert!(run_all(builder.bytes()).contains(&"PE-IMP-001"));
    }

    #[test]
    fn a_missing_terminator_is_pe_imp_002() {
        // One descriptor at 0x3E0 that is not all-zero, and only 12 bytes of
        // file left after it: the next descriptor cannot be read, so the chain
        // ends without a terminator.
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x11E0, 20);
        let mut descriptor = [0u8; 20];
        descriptor[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(builder.patch_bytes(0x3E0, &descriptor));
        assert_eq!(run_all(builder.bytes()), ["PE-IMP-002"]);
    }

    #[test]
    fn an_unmapped_thunk_table_is_pe_imp_003() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x1000, 20);
        write_descriptor(&mut builder, DESC, 0x9000, 0x10C0, 0x9000);
        write_str(&mut builder, MODULE_A, "KERNEL32.dll");
        assert_eq!(run_all(builder.bytes()), ["PE-IMP-003"]);
    }

    #[test]
    fn an_unreadable_import_name_is_pe_imp_003() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x1000, 20);
        write_descriptor(&mut builder, DESC, 0x1040, 0x10C0, 0x1040);
        // The thunk points at an RVA that does not map.
        assert!(builder.patch_u32(THUNK_A, 0x9000));
        assert!(builder.patch_u32(THUNK_A + 4, 0));
        write_str(&mut builder, MODULE_A, "KERNEL32.dll");

        // The mapped RVA is not backed by bytes, so the name is unreadable.
        let ids = run_all(builder.bytes());
        assert_eq!(ids, ["PE-IMP-003"]);
    }

    #[test]
    fn an_exe_without_imports_is_pe_imp_004() {
        // `PeBuilder::pe32()` is an executable with no import directory.
        assert_eq!(run_all(PeBuilder::pe32().bytes()), ["PE-IMP-004"]);
    }

    #[test]
    fn a_dll_without_imports_is_clean() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        assert!(run_all(builder.bytes()).is_empty());
    }

    #[test]
    fn all_ordinal_imports_are_pe_imp_004() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x1000, 20);
        write_descriptor(&mut builder, DESC, 0x1040, 0x10C0, 0x1040);
        assert!(builder.patch_u32(THUNK_A, 0x8000_0005));
        assert!(builder.patch_u32(THUNK_A + 4, 0));
        write_str(&mut builder, MODULE_A, "KERNEL32.dll");

        assert_eq!(run_all(builder.bytes()), ["PE-IMP-004"]);
    }

    #[test]
    fn a_remote_injection_pair_is_pe_imp_005() {
        // Two importing descriptors: one API from each list.
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, DESC, 0x1040, 0x10C0, 0x1040);
        write_descriptor(&mut builder, DESC + 20, 0x1050, 0x10E0, 0x1050);
        write_named_thunk(&mut builder, THUNK_A, RECORD_A, "WriteProcessMemory");
        assert!(builder.patch_u32(THUNK_A + 4, 0));
        write_named_thunk(&mut builder, THUNK_B, RECORD_B, "CreateRemoteThread");
        assert!(builder.patch_u32(THUNK_B + 4, 0));
        write_str(&mut builder, MODULE_A, "KERNEL32.dll");
        write_str(&mut builder, MODULE_B, "KERNEL32.dll");

        let ids = run_all(builder.bytes());
        assert_eq!(ids, ["PE-IMP-005"]);
    }

    #[test]
    fn an_ordinary_api_pair_is_clean() {
        let mut builder = PeBuilder::pe32();
        set_dll(&mut builder);
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, DESC, 0x1040, 0x10C0, 0x1040);
        write_descriptor(&mut builder, DESC + 20, 0x1050, 0x10E0, 0x1050);
        write_named_thunk(&mut builder, THUNK_A, RECORD_A, "CreateFileA");
        assert!(builder.patch_u32(THUNK_A + 4, 0));
        write_named_thunk(&mut builder, THUNK_B, RECORD_B, "ReadFile");
        assert!(builder.patch_u32(THUNK_B + 4, 0));
        write_str(&mut builder, MODULE_A, "KERNEL32.dll");
        write_str(&mut builder, MODULE_B, "KERNEL32.dll");

        assert!(run_all(builder.bytes()).is_empty());
    }
}
