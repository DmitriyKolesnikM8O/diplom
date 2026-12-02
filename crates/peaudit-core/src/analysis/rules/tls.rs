//! Rules over the TLS directory.
//!
//! The TLS directory is unusual in two ways: it holds **virtual addresses**
//! rather than RVAs, and its callback array is code that runs before the entry
//! point. That makes it a legitimate initialisation mechanism and a convenient
//! place to hide work, so the rules here stay descriptive: presence alone is an
//! `Info` note with zero weight, and only a broken structure or a callback in
//! non-executable memory escalates.
//!
//! The parser records every anomaly as a model flag and keeps the section index
//! of each callback (ADR-0005), so a rule does not recompute the address
//! translation.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::pe::optional;

use super::PE_SPEC;

/// Maximum number of non-executable callbacks reported individually.
const MAX_REPORTED: usize = 8;

/// File offset of the TLS directory entry (index 9).
fn directory_entry_offset(ctx: &AnalysisContext<'_>) -> Option<u64> {
    ctx.file.offsets.directories.map(|base| {
        base as u64 + u64::from(optional::DIRECTORY_TLS) * optional::DIRECTORY_SIZE as u64
    })
}

/// File offset of the `AddressOfCallBacks` field inside the TLS directory.
fn callbacks_field_offset(ctx: &AnalysisContext<'_>, is_64: bool) -> Option<u64> {
    let start = ctx.file.tls.directory_offset?;
    // 0 for `PE32+`: Start, End, Index are 8 bytes each; 0 for `PE32`: 4 each.
    let field_offset = if is_64 { 24 } else { 12 };
    Some(start.saturating_add(field_offset))
}

/// `PE-TLS-001`: the image declares TLS callbacks.
pub struct CallbacksPresent;

impl CallbacksPresent {
    const META: RuleMeta = RuleMeta {
        id: "PE-TLS-001",
        title: "TLS callbacks присутствуют",
        description: "Образ объявляет адреса функций, которые загрузчик вызывает до точки \
                      входа. Механизм штатный: его используют инициализация, антиотладочные \
                      приёмы и среда выполнения. Правило — заметка с нулевым весом, которая \
                      фиксирует факт, но не меняет оценку.",
        severity: Severity::Info,
        confidence: Confidence::High,
        category: Category::Tls,
        family: "tls-shape",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for CallbacksPresent {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let tls = &ctx.file.tls;
        if tls.is_absent() || tls.callbacks.is_empty() {
            return;
        }

        out.push(
            Self::META
                .finding(format!("Объявлено TLS callbacks: {}", tls.callbacks.len()))
                .with_evidence(
                    field("tls.addressOfCallbacks")
                        .at_opt(callbacks_field_offset(ctx, tls.is_64))
                        .expected("список функций инициализации")
                        .actual(format!(
                            "{} callback'ов по RVA {:#x}",
                            tls.callbacks.len(),
                            tls.callbacks_rva.unwrap_or(0)
                        )),
                ),
        );
    }
}

/// `PE-TLS-002`: the directory or a callback does not map.
pub struct OutsideImage;

impl OutsideImage {
    const META: RuleMeta = RuleMeta {
        id: "PE-TLS-002",
        title: "TLS вне образа",
        description: "Директория TLS, массив callbacks или сам callback не отображаются в файл. \
                      Все указатели TLS — виртуальные адреса, поэтому неверное значение означает, \
                      что загрузчик либо не найдёт функции инициализации, либо прочитает по этому \
                      адресу чужие байты. Оба варианта — нарушение структуры, а не эвристика.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Tls,
        family: "tls-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for OutsideImage {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let tls = &ctx.file.tls;
        if tls.is_absent() {
            return;
        }
        let entry = directory_entry_offset(ctx);

        if tls.is_unmapped() {
            out.push(
                Self::META
                    .finding(format!(
                        "Директория TLS по RVA {:#x} не отображается в файл",
                        tls.directory_rva
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[tls].virtualAddress")
                            .at_opt(entry)
                            .expected("RVA, указывающий в секцию с данными")
                            .actual(format!("{:#x}", tls.directory_rva)),
                    ),
            );
            return;
        }

        if tls.directory_truncated {
            out.push(
                Self::META
                    .finding("Заголовок IMAGE_TLS_DIRECTORY обрезан концом файла")
                    .with_evidence(
                        field("optional.dataDirectories[tls]")
                            .at_opt(tls.directory_offset)
                            .expected(if tls.is_64 {
                                "40 байт структуры в файле"
                            } else {
                                "24 байта структуры в файле"
                            })
                            .actual("меньше длины структуры до конца файла"),
                    ),
            );
        }

        if tls.callbacks_array_unmapped {
            out.push(
                Self::META
                    .finding(format!(
                        "Массив callbacks по адресу {:#x} не отображается в файл",
                        tls.address_of_callbacks
                    ))
                    .with_evidence(
                        field("tls.addressOfCallbacks")
                            .at_opt(callbacks_field_offset(ctx, tls.is_64))
                            .expected("VA массива внутри образа")
                            .actual(format!("{:#x}", tls.address_of_callbacks)),
                    ),
            );
        }

        if let Some(callback) = tls.first_unmapped_callback() {
            out.push(
                Self::META
                    .finding(format!(
                        "TLS callback #{} по адресу {:#x} не отображается в файл",
                        callback.index, callback.va
                    ))
                    .with_evidence(
                        field("tls.callbacks[].target")
                            .at(callback.offset)
                            .expected("VA, разрешающийся в секцию")
                            .actual(format!("{:#x}", callback.va)),
                    ),
            );
        }
    }
}

/// `PE-TLS-003`: a callback points into non-executable memory.
pub struct NonExecutableCallback;

impl NonExecutableCallback {
    const META: RuleMeta = RuleMeta {
        id: "PE-TLS-003",
        title: "Callback в неисполняемой памяти",
        description: "Адрес TLS callback попадает в секцию без права выполнения. Загрузчик \
                      передаст управление по этому адресу до точки входа, поэтому вызывать \
                      оттуда код нельзя: адрес либо указывает на данные, либо неверно вычислен. \
                      Правило смотрит только на флаг секции и не анализирует байты.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        category: Category::Tls,
        family: "tls-bounds",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for NonExecutableCallback {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let tls = &ctx.file.tls;
        if tls.is_absent() {
            return;
        }
        let mut reported = 0usize;

        for callback in &tls.callbacks {
            if reported >= MAX_REPORTED {
                return;
            }
            let Some(index) = callback.section else {
                // Unmapped addresses are PE-TLS-002; the headers are not a
                // section and cannot be a legitimate callback target either.
                continue;
            };
            let Some(section) = ctx.file.sections.get(index) else {
                continue;
            };
            if section.is_executable() {
                continue;
            }

            out.push(
                Self::META
                    .finding(format!(
                        "TLS callback #{} указывает в секцию {}, у которой нет права выполнения",
                        callback.index,
                        section.name_str().unwrap_or("<unnamed>")
                    ))
                    .with_evidence(
                        field("tls.callbacks[].target")
                            .at(callback.offset)
                            .expected(format!(
                                "RVA внутри секции {} с SCN_MEM_EXECUTE",
                                section.name_str().unwrap_or("<unnamed>")
                            ))
                            .actual(format!(
                                "RVA {:#x}, characteristics {:#x}",
                                callback.rva.unwrap_or(0),
                                section.characteristics
                            )),
                    ),
            );
            reported = reported.saturating_add(1);
        }
    }
}

/// `PE-TLS-004`: the callback array has no zero terminator.
pub struct UnterminatedCallbacks;

impl UnterminatedCallbacks {
    const META: RuleMeta = RuleMeta {
        id: "PE-TLS-004",
        title: "Массив callbacks без терминатора",
        description: "Массив адресов TLS callbacks должен заканчиваться нулевым адресом. Без \
                      него загрузчик читает следующие байты как продолжение массива: это либо \
                      ошибка компоновки, либо способ заставить анализатор и загрузчик увидеть \
                      разное число функций инициализации. Разбор останавливает конец файла или \
                      safety-лимит, поэтому истинная длина массива может быть больше \
                      прочитанной.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Tls,
        family: "tls-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for UnterminatedCallbacks {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let tls = &ctx.file.tls;
        // An array that does not map is PE-TLS-002: there is nothing to
        // terminate, and reporting it twice would be one event, two messages.
        if tls.is_absent() || tls.callbacks_array_unmapped || !tls.callbacks_unterminated() {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Массив TLS callbacks по RVA {:#x} не завершён нулевым адресом ({} записей)",
                    tls.callbacks_rva.unwrap_or(0),
                    tls.callbacks.len()
                ))
                .with_evidence(
                    field("tls.callbacks[]")
                        .at_opt(callbacks_field_offset(ctx, tls.is_64))
                        .expected("нулевой адрес после последнего callback")
                        .actual(if tls.callbacks_truncated {
                            "конец файла или safety-лимит"
                        } else {
                            "терминатор не найден"
                        }),
                ),
        );
    }
}

static PRESENT: CallbacksPresent = CallbacksPresent;
static OUTSIDE: OutsideImage = OutsideImage;
static NON_EXEC: NonExecutableCallback = NonExecutableCallback;
static UNTERMINATED: UnterminatedCallbacks = UnterminatedCallbacks;

/// Every TLS rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[&PRESENT, &OUTSIDE, &NON_EXEC, &UNTERMINATED];

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::{optional, section};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;
    /// `ImageBase` of a `PeBuilder` image.
    const IMAGE_BASE: u32 = 0x0040_0000;
    /// `AddressOfCallBacks` offset inside `IMAGE_TLS_DIRECTORY32`.
    const CALLBACKS_FIELD32: usize = 12;

    /// Patches the TLS directory entry (index 9).
    fn set_tls_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset()
            + optional::DIRECTORY_TLS as usize * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes the 24-byte `IMAGE_TLS_DIRECTORY32` at `offset`.
    fn write_tls32(builder: &mut PeBuilder, offset: usize, callbacks_va: u32) {
        let mut bytes = [0u8; 24];
        bytes[CALLBACKS_FIELD32..CALLBACKS_FIELD32 + 4]
            .copy_from_slice(&callbacks_va.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Writes callback addresses (as VAs) and, unless `terminate` is false,
    /// the zero terminator.
    fn write_callbacks(builder: &mut PeBuilder, offset: usize, rvas: &[u32], terminate: bool) {
        for (index, rva) in rvas.iter().enumerate() {
            let va = IMAGE_BASE + *rva;
            assert!(builder.patch_u32(offset + index * 4, va));
        }
        if terminate {
            assert!(builder.patch_u32(offset + rvas.len() * 4, 0));
        }
    }

    /// A TLS directory whose callback array is at `array_offset`.
    fn one_tls(rvas: &[u32], array_offset: usize) -> Vec<u8> {
        one_tls_raw(rvas, array_offset, true)
    }

    /// Like [`one_tls`], but optionally leaves the array unterminated.
    fn one_tls_raw(rvas: &[u32], array_offset: usize, terminate: bool) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, 24);
        let array_rva = 0x1000 + u32::try_from(array_offset - RAW).unwrap_or(0);
        write_tls32(&mut builder, RAW, IMAGE_BASE + array_rva);
        write_callbacks(&mut builder, array_offset, rvas, terminate);
        builder.into_bytes()
    }

    /// Runs every TLS rule and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    #[test]
    fn a_directory_without_callbacks_is_clean() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, 24);
        write_tls32(&mut builder, RAW, 0);
        assert!(run_all(builder.bytes()).is_empty());
    }

    #[test]
    fn a_callback_is_pe_tls_001() {
        let bytes = one_tls(&[0x1100], RAW + 0x40);
        assert_eq!(run_all(&bytes), ["PE-TLS-001"]);
    }

    #[test]
    fn an_unmapped_directory_is_pe_tls_002() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x9000, 24);
        assert_eq!(run_all(builder.bytes()), ["PE-TLS-002"]);
    }

    #[test]
    fn an_unmapped_callback_array_is_pe_tls_002() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, 24);
        write_tls32(&mut builder, RAW, IMAGE_BASE + 0x9000);
        assert_eq!(run_all(builder.bytes()), ["PE-TLS-002"]);
    }

    #[test]
    fn a_callback_in_a_non_executable_section_is_pe_tls_003() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, 24);
        write_tls32(&mut builder, RAW, IMAGE_BASE + 0x1040);
        write_callbacks(&mut builder, RAW + 0x40, &[0x1100], true);
        // Keep SCN_CNT_CODE so the entry-point rule stays quiet, drop EXECUTE.
        let flags = section::SCN_CNT_CODE | section::SCN_MEM_READ;
        let entry = builder.sections_offset() + section::CHARACTERISTICS_OFFSET;
        assert!(builder.patch_u32(entry, flags));

        assert_eq!(run_all(builder.bytes()), ["PE-TLS-001", "PE-TLS-003"]);
    }

    #[test]
    fn an_unterminated_callback_array_is_pe_tls_004() {
        // The array starts at the last four bytes of the file, so one address
        // fits and the zero terminator has nowhere to live.
        let bytes = one_tls_raw(&[0x1100], RAW + 0x1FC, false);
        assert_eq!(run_all(&bytes), ["PE-TLS-001", "PE-TLS-004"]);
    }
}
