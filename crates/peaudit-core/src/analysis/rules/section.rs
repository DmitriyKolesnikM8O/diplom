//! Rules over the section table.
//!
//! Sections are the part of the image the loader actually maps, so a mistake
//! here is where parser differentials become exploitable: one tool sees data
//! inside the file, another sees it outside, one maps a page twice, another
//! does not. These rules compare the declared table with the file and with
//! itself.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY, SPEC_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::pe::{SectionHeader, section};

use super::{PE_SPEC, mapped_span};

/// Returns the file offset of a field inside a section table entry.
fn entry_offset(ctx: &AnalysisContext<'_>, index: usize, field_offset: usize) -> Option<u64> {
    ctx.file
        .offsets
        .sections
        .and_then(|base| base.checked_add(index.checked_mul(section::SECTION_HEADER_SIZE)?))
        .and_then(|entry| entry.checked_add(field_offset))
        .map(|offset| offset as u64)
}

/// Returns the section name, or a placeholder for a non-UTF-8 name.
fn name(section: &SectionHeader) -> &str {
    section.name_str().unwrap_or("<unnamed>")
}

/// `PE-SEC-001`: a section's raw data does not fit in the file.
pub struct RawBeyondFile;

impl RawBeyondFile {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-001",
        title: "Сырые данные секции вне файла",
        description: "PointerToRawData + SizeOfRawData выходит за конец файла. Загрузчик \
                      отобразит только присутствующие байты, а инструмент, читающий по \
                      объявленному размеру, получит ошибку или мусор. Обрезанная секция — \
                      типичный способ спрятать настоящий код в хвосте, который никто не \
                      проверяет.",
        severity: Severity::Critical,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-raw-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for RawBeyondFile {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let file_size = ctx.data.len() as u64;

        for (index, section) in ctx.file.sections.iter().enumerate() {
            let Some(entry) = ctx.derived.section(index) else {
                continue;
            };
            if !entry.truncated {
                continue;
            }

            let pointer = u64::from(section.pointer_to_raw_data);
            let size = u64::from(section.size_of_raw_data);
            let end = pointer.saturating_add(size);
            let available = entry.data.size;

            out.push(
                Self::META
                    .finding(format!(
                        "Секция #{index} {} объявляет {size:#x} байт с {pointer:#x}, а в файле \
                         есть только {available:#x}",
                        name(section)
                    ))
                    .with_evidence(
                        field("sections[].pointerToRawData")
                            .at_opt(entry_offset(
                                ctx,
                                index,
                                section::POINTER_TO_RAW_DATA_OFFSET,
                            ))
                            .expected(format!("pointer + size <= {file_size:#x}"))
                            .actual(format!("{pointer:#x} + {size:#x} = {end:#x}")),
                    ),
            );
        }
    }
}

/// `PE-SEC-002`: `VirtualSize` is zero but raw data is present.
pub struct EmptyVirtualSize;

impl EmptyVirtualSize {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-002",
        title: "VirtualSize = 0 при наличии данных",
        description: "VirtualSize задаёт размер секции в памяти. Если он равен нулю, а \
                      SizeOfRawData больше нуля, загрузчик использует SizeOfRawData, а парсер, \
                      доверяющий VirtualSize, решит, что секция пуста. Разные ответы на вопрос \
                      «что отображено» — основа parser differential.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-virtual-size",
        profiles: SPEC_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for EmptyVirtualSize {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        for (index, section) in ctx.file.sections.iter().enumerate() {
            if section.virtual_size != 0 || section.size_of_raw_data == 0 {
                continue;
            }

            out.push(
                Self::META
                    .finding(format!(
                        "Секция #{index} {} имеет VirtualSize = 0 при SizeOfRawData = {:#x}",
                        name(section),
                        section.size_of_raw_data
                    ))
                    .with_evidence(
                        field("sections[].virtualSize")
                            .at_opt(entry_offset(ctx, index, section::VIRTUAL_SIZE_OFFSET))
                            .expected("ненулевой размер при наличии данных")
                            .actual("0"),
                    ),
            );
        }
    }
}

/// `PE-SEC-003`: `SizeOfRawData` is not a multiple of `FileAlignment`.
///
/// The loader reads raw data in file-aligned blocks, while a parser that trusts
/// `SizeOfRawData` stops at the exact byte. A size that is not a multiple of
/// `FileAlignment` therefore makes the two read different amounts, and it is
/// also how a payload is appended to a section without moving its declared end.
pub struct UnalignedRawSize;

impl UnalignedRawSize {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-003",
        title: "SizeOfRawData не кратен FileAlignment",
        description: "Размер сырых данных секции не кратен FileAlignment. Загрузчик читает \
                      данные блоками выравнивания, а инструмент, доверяющий SizeOfRawData, \
                      остановится на объявленном байте. Хвост блока при этом остаётся в файле \
                      и не попадает в отчёт: так дописывают данные, не меняя конец секции.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-raw-bounds",
        profiles: SPEC_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for UnalignedRawSize {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(header) = ctx.file.optional else {
            return;
        };
        let alignment = u64::from(header.file_alignment);
        if alignment == 0 {
            return;
        }

        for (index, section) in ctx.file.sections.iter().enumerate() {
            let size = u64::from(section.size_of_raw_data);
            if size == 0 || size % alignment == 0 {
                continue;
            }

            let aligned = size.saturating_add(alignment - 1) / alignment * alignment;
            out.push(
                Self::META
                    .finding(format!(
                        "Секция #{index} {} объявляет {size:#x} байт сырых данных, это не \
                         кратно FileAlignment ({alignment:#x}); загрузчик прочитает {aligned:#x}",
                        name(section)
                    ))
                    .with_evidence(
                        field("sections[].sizeOfRawData")
                            .at_opt(entry_offset(ctx, index, section::SIZE_OF_RAW_DATA_OFFSET))
                            .expected(format!("кратно {alignment:#x}"))
                            .actual(format!("{size:#x}")),
                    ),
            );
        }
    }
}

/// `PE-SEC-005`: two sections overlap in memory.
pub struct VirtualOverlap;

impl VirtualOverlap {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-005",
        title: "Пересечение секций в памяти",
        description: "Две секции занимают пересекающиеся диапазоны RVA. Загрузчик отобразит их \
                      поверх друг друга, и содержимое по общим адресам будет зависеть от \
                      порядка отображения. Один парсер увидит код одной секции, другой — \
                      данные другой.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-overlap",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for VirtualOverlap {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        for (index, first) in ctx.file.sections.iter().enumerate() {
            let (first_start, first_end) = mapped_span(first);
            if first_start == first_end {
                continue;
            }

            for (offset, second) in ctx
                .file
                .sections
                .iter()
                .skip(index.saturating_add(1))
                .enumerate()
            {
                let second_index = index.saturating_add(1).saturating_add(offset);
                let (second_start, second_end) = mapped_span(second);
                if second_start == second_end {
                    continue;
                }

                let start = first_start.max(second_start);
                let end = first_end.min(second_end);
                if start >= end {
                    continue;
                }

                out.push(
                    Self::META
                        .finding(format!(
                            "Секции #{index} {} ({first_start:#x}..{first_end:#x}) и \
                             #{second_index} {} ({second_start:#x}..{second_end:#x}) \
                             пересекаются на {:#x} байт",
                            name(first),
                            name(second),
                            end.saturating_sub(start)
                        ))
                        .with_evidence(
                            field("sections[].virtualAddress")
                                .expected("непересекающиеся диапазоны RVA")
                                .actual(format!(
                                    "{first_start:#x}..{first_end:#x} и \
                                     {second_start:#x}..{second_end:#x}"
                                )),
                        ),
                );
            }
        }
    }
}

/// `PE-SEC-007`: a section is both writable and executable.
pub struct WritableExecutable;

impl WritableExecutable {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-007",
        title: "Секция одновременно записываемая и исполняемая",
        description: "Флаги MEM_WRITE и MEM_EXECUTE вместе дают страницу W+X: код может \
                      переписать сам себя, а данные — стать кодом. Легитимные образы держат \
                      код и данные раздельно; W+X чаще встречается у распаковщиков, \
                      шеллкодов и инжекторов.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-permissions",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for WritableExecutable {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        for (index, section) in ctx.file.sections.iter().enumerate() {
            if !section.is_writable_and_executable() {
                continue;
            }

            out.push(
                Self::META
                    .finding(format!(
                        "Секция #{index} {} имеет права на запись и исполнение одновременно",
                        name(section)
                    ))
                    .with_evidence(
                        field("sections[].characteristics")
                            .at_opt(entry_offset(ctx, index, section::CHARACTERISTICS_OFFSET))
                            .expected("MEM_WRITE и MEM_EXECUTE не вместе")
                            .actual(format!("{:#010x}", section.characteristics)),
                    ),
            );
        }
    }
}

/// `PE-SEC-012`: a section's raw data starts inside the headers.
pub struct RawInsideHeaders;

impl RawInsideHeaders {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-012",
        title: "Сырые данные секции внутри заголовков",
        description: "PointerToRawData меньше SizeOfHeaders: объявленные данные секции лежат \
                      там, где находятся заголовки. Загрузчик отобразит секцию из области, \
                      которую другой инструмент считает заголовками, и содержимое по одному \
                      адресу будет разным в зависимости от того, что именно читать.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-raw-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for RawInsideHeaders {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(header) = ctx.file.optional else {
            return;
        };
        let headers_end = u64::from(header.size_of_headers);
        if headers_end == 0 {
            return;
        }
        // When the declared boundary is already past the end of the file, the
        // root cause is `SizeOfHeaders` itself and `PE-OPT-013` reports it.
        // Comparing section pointers against a region that does not exist would
        // add one finding per section without telling anything new.
        if headers_end > ctx.data.len() as u64 {
            return;
        }

        for (index, section) in ctx.file.sections.iter().enumerate() {
            if section.size_of_raw_data == 0 {
                continue;
            }
            let pointer = u64::from(section.pointer_to_raw_data);
            if pointer >= headers_end {
                continue;
            }

            out.push(
                Self::META
                    .finding(format!(
                        "Секция #{index} {} начинается с {pointer:#x}, внутри заголовков \
                         (SizeOfHeaders = {headers_end:#x})",
                        name(section)
                    ))
                    .with_evidence(
                        field("sections[].pointerToRawData")
                            .at_opt(entry_offset(
                                ctx,
                                index,
                                section::POINTER_TO_RAW_DATA_OFFSET,
                            ))
                            .expected(format!(">= {headers_end:#x}"))
                            .actual(format!("{pointer:#x}")),
                    ),
            );
        }
    }
}

/// `PE-SEC-013`: the section table ends with empty sections.
pub struct TrailingEmptySections;

impl TrailingEmptySections {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-013",
        title: "Хвостовые пустые секции",
        description: "В конце таблицы объявлены секции с нулевыми VirtualSize и SizeOfRawData. \
                      Они ничего не отображают, но входят в NumberOfSections: инструменты, \
                      читающие таблицу целиком, и инструменты, останавливающиеся на первой \
                      пустой секции, увидят разное число секций. Это классический приём \
                      расхождения парсеров.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-virtual-size",
        profiles: SPEC_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for TrailingEmptySections {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let empty =
            |section: &SectionHeader| section.virtual_size == 0 && section.size_of_raw_data == 0;

        let trailing = ctx
            .file
            .sections
            .iter()
            .rev()
            .take_while(|section| empty(section))
            .count();
        if trailing == 0 {
            return;
        }

        let first = ctx.file.sections.len().saturating_sub(trailing);
        out.push(
            Self::META
                .finding(format!(
                    "В конце таблицы {trailing} пустых секций, начиная с индекса {first}"
                ))
                .with_evidence(
                    field("sections[].virtualSize")
                        .expected("последняя секция непустая")
                        .actual(format!(
                            "{trailing} секций с VirtualSize = 0 и SizeOfRawData = 0"
                        )),
                ),
        );
    }
}

/// Minimum number of non-zero bytes in a gap before it is reported.
///
/// Linkers pad between sections with zeros and occasionally leave a stray byte.
/// A deliberate payload is larger than that, so the threshold keeps alignment
/// padding out of the report.
const MIN_HIDDEN_GAP_DATA: usize = 16;

/// One section's raw range, clipped to the file.
#[derive(Debug, Clone, Copy)]
struct RawRange {
    start: u64,
    end: u64,
    index: usize,
}

/// `PE-SEC-019`: data lies between the raw ranges of two sections.
///
/// The overlay partition covers bytes before the first section and after the
/// last one, but not the holes between them. A file can therefore carry a
/// payload in a gap while every section still ends where it says it does, and a
/// scanner that walks the section table never reads those bytes.
pub struct HiddenBetweenSections;

impl HiddenBetweenSections {
    const META: RuleMeta = RuleMeta {
        id: "PE-SEC-019",
        title: "Данные между секциями вне отображения",
        description: "Между сырыми диапазонами двух секций лежат ненулевые байты, которые не \
                      принадлежат ни одной секции и не являются overlay. Загрузчик их не \
                      отображает, а инструмент, читающий только секции, их не видит. \
                      Щель появляется, когда дописывают данные и сдвигают следующую секцию, \
                      не меняя концы предыдущих.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Section,
        family: "section-hidden-data",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for HiddenBetweenSections {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(header) = ctx.file.optional else {
            return;
        };
        let file_size = ctx.data.len() as u64;
        if file_size == 0 {
            return;
        }

        let mut ranges: Vec<RawRange> = ctx
            .file
            .sections
            .iter()
            .enumerate()
            .filter_map(|(index, section)| {
                let start = u64::from(section.pointer_to_raw_data);
                let size = u64::from(section.size_of_raw_data);
                if size == 0 || start >= file_size {
                    return None;
                }
                let end = start.saturating_add(size).min(file_size);
                (start < end).then_some(RawRange { start, end, index })
            })
            .collect();
        if ranges.is_empty() {
            return;
        }
        ranges.sort_unstable_by_key(|range| range.start);

        // Start at the end of the headers: bytes inside them are described by
        // the header rules, and the first raw range is normally adjacent.
        let mut cursor = u64::from(header.size_of_headers).min(file_size);
        let mut previous = None;
        for range in ranges {
            if range.start > cursor {
                report_gap(ctx, out, cursor, range.start, previous, range.index);
            }
            cursor = cursor.max(range.end);
            previous = Some(range.index);
        }
    }
}

/// Reports one gap when it holds enough non-zero bytes.
fn report_gap(
    ctx: &AnalysisContext<'_>,
    out: &mut Findings,
    start: u64,
    end: u64,
    previous: Option<usize>,
    next: usize,
) {
    let length = end.saturating_sub(start);
    if length < MIN_HIDDEN_GAP_DATA as u64 {
        return;
    }
    let Some(bytes) = usize::try_from(start)
        .ok()
        .zip(usize::try_from(end).ok())
        .and_then(|(start, end)| ctx.data.get(start..end))
    else {
        return;
    };
    let non_zero = bytes.iter().filter(|byte| **byte != 0).count();
    if non_zero < MIN_HIDDEN_GAP_DATA {
        return;
    }

    let placement = match previous {
        Some(previous) => format!("Между секциями #{previous} и #{next}"),
        None => format!("Перед секцией #{next}"),
    };
    out.push(
        HiddenBetweenSections::META
            .finding(format!(
                "{placement} лежит {length:#x} байт вне отображаемых секций, \
                 ненулевых {non_zero}"
            ))
            .with_evidence(
                field("sections[].pointerToRawData")
                    .expected("сырые диапазоны идут подряд до последней секции")
                    .actual(format!(
                        "разрыв {start:#x}..{end:#x}, {non_zero} ненулевых байт"
                    )),
            ),
    );
}

static RAW_BEYOND_FILE: RawBeyondFile = RawBeyondFile;
static EMPTY_VIRTUAL_SIZE: EmptyVirtualSize = EmptyVirtualSize;
static UNALIGNED_RAW_SIZE: UnalignedRawSize = UnalignedRawSize;
static VIRTUAL_OVERLAP: VirtualOverlap = VirtualOverlap;
static WRITABLE_EXECUTABLE: WritableExecutable = WritableExecutable;
static RAW_INSIDE_HEADERS: RawInsideHeaders = RawInsideHeaders;
static TRAILING_EMPTY_SECTIONS: TrailingEmptySections = TrailingEmptySections;
static HIDDEN_BETWEEN_SECTIONS: HiddenBetweenSections = HiddenBetweenSections;

/// Every section rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[
    &RAW_BEYOND_FILE,
    &EMPTY_VIRTUAL_SIZE,
    &UNALIGNED_RAW_SIZE,
    &VIRTUAL_OVERLAP,
    &WRITABLE_EXECUTABLE,
    &RAW_INSIDE_HEADERS,
    &TRAILING_EMPTY_SECTIONS,
    &HIDDEN_BETWEEN_SECTIONS,
];

#[cfg(test)]
mod tests {
    use super::{
        EmptyVirtualSize, HiddenBetweenSections, RawBeyondFile, RawInsideHeaders,
        TrailingEmptySections, UnalignedRawSize, VirtualOverlap, WritableExecutable,
    };
    use crate::analysis::rules::test_support;
    use crate::pe::{optional, section};
    use crate::testutil::PeBuilder;

    fn write_section(builder: &mut PeBuilder, index: usize, bytes: [u32; 5]) {
        let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
        // virtual size, virtual address, raw size, raw pointer, characteristics
        assert!(builder.patch_u32(entry + section::VIRTUAL_SIZE_OFFSET, bytes[0]));
        assert!(builder.patch_u32(entry + section::VIRTUAL_ADDRESS_OFFSET, bytes[1]));
        assert!(builder.patch_u32(entry + section::SIZE_OF_RAW_DATA_OFFSET, bytes[2]));
        assert!(builder.patch_u32(entry + section::POINTER_TO_RAW_DATA_OFFSET, bytes[3]));
        assert!(builder.patch_u32(entry + section::CHARACTERISTICS_OFFSET, bytes[4]));
    }

    #[test]
    fn a_section_inside_the_file_is_accepted() {
        let findings = test_support::run(&RawBeyondFile, &PeBuilder::pe32());
        assert!(findings.is_empty());
    }

    #[test]
    fn a_truncated_section_is_a_finding() {
        let mut builder = PeBuilder::pe32();
        write_section(
            &mut builder,
            0,
            [0x1000, 0x1000, 0x1000, 0x200, 0x6000_0020],
        );

        let findings = test_support::run(&RawBeyondFile, &builder);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings.as_slice().first().map(|f| f.id),
            Some("PE-SEC-001")
        );
    }

    #[test]
    fn a_zero_virtual_size_with_data_is_a_finding() {
        let mut builder = PeBuilder::pe32();
        write_section(&mut builder, 0, [0, 0x1000, 0x200, 0x200, 0x6000_0020]);

        let findings = test_support::run(&EmptyVirtualSize, &builder);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn an_empty_section_is_accepted_by_the_virtual_size_rule() {
        let mut builder = PeBuilder::pe32();
        write_section(&mut builder, 0, [0, 0x1000, 0, 0, 0]);

        let findings = test_support::run(&EmptyVirtualSize, &builder);
        assert!(findings.is_empty());
    }

    #[test]
    fn the_default_table_has_no_overlap() {
        let findings = test_support::run(&VirtualOverlap, &PeBuilder::pe32());
        assert!(findings.is_empty());
    }

    #[test]
    fn overlapping_sections_are_a_finding() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + crate::pe::coff::NUMBER_OF_SECTIONS_OFFSET,
            2
        ));
        write_section(&mut builder, 0, [0x1000, 0x1000, 0x200, 0x200, 0x6000_0020]);
        write_section(&mut builder, 1, [0x1000, 0x1800, 0x200, 0x400, 0x4000_0040]);

        let findings = test_support::run(&VirtualOverlap, &builder);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn a_normal_text_section_is_not_writable_and_executable() {
        let findings = test_support::run(&WritableExecutable, &PeBuilder::pe32());
        assert!(findings.is_empty());
    }

    #[test]
    fn a_writable_executable_section_is_a_finding() {
        let mut builder = PeBuilder::pe32();
        write_section(
            &mut builder,
            0,
            [
                0x1000,
                0x1000,
                0x200,
                0x200,
                section::SCN_MEM_EXECUTE | section::SCN_MEM_WRITE | section::SCN_CNT_CODE,
            ],
        );

        let findings = test_support::run(&WritableExecutable, &builder);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings.as_slice().first().map(|f| f.id),
            Some("PE-SEC-007")
        );
    }

    #[test]
    fn sections_with_the_same_name_are_reported_separately() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + crate::pe::coff::NUMBER_OF_SECTIONS_OFFSET,
            2
        ));

        let flags = section::SCN_MEM_EXECUTE | section::SCN_MEM_WRITE | section::SCN_CNT_CODE;
        for (index, address) in [(0usize, 0x1000u32), (1, 0x2000)] {
            let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
            // Two sections with the same name are a concealment trick; the
            // report must not collapse them into one finding.
            assert!(builder.patch_bytes(entry, b".text\0\0\0"));
            write_section(&mut builder, index, [0x1000, address, 0x200, 0x200, flags]);
        }

        let findings = test_support::run(&WritableExecutable, &builder);
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn raw_data_after_the_headers_is_accepted() {
        let findings = test_support::run(&RawInsideHeaders, &PeBuilder::pe32());
        assert!(findings.is_empty());
    }

    #[test]
    fn raw_data_inside_the_headers_is_a_finding() {
        let mut builder = PeBuilder::pe32();
        write_section(&mut builder, 0, [0x1000, 0x1000, 0x200, 0x100, 0x6000_0020]);
        assert!(builder.patch_u32(
            builder.optional_offset() + optional::SIZE_OF_HEADERS_OFFSET,
            0x200
        ));

        let findings = test_support::run(&RawInsideHeaders, &builder);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn a_headers_boundary_beyond_the_file_is_left_to_the_size_rule() {
        let mut builder = PeBuilder::pe32();
        write_section(&mut builder, 0, [0x1000, 0x1000, 0x200, 0x200, 0x6000_0020]);
        // `SizeOfHeaders` covers the whole file and more: the root cause is
        // reported by `PE-OPT-013`, so this rule must stay silent instead of
        // flagging every section as "inside the headers".
        assert!(builder.patch_u32(
            builder.optional_offset() + optional::SIZE_OF_HEADERS_OFFSET,
            0x10000
        ));

        let findings = test_support::run(&RawInsideHeaders, &builder);
        assert!(findings.is_empty());
    }

    #[test]
    fn a_non_empty_last_section_is_accepted() {
        let findings = test_support::run(&TrailingEmptySections, &PeBuilder::pe32());
        assert!(findings.is_empty());
    }

    #[test]
    fn a_trailing_empty_section_is_a_finding() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + crate::pe::coff::NUMBER_OF_SECTIONS_OFFSET,
            2
        ));
        write_section(&mut builder, 0, [0x1000, 0x1000, 0x200, 0x200, 0x6000_0020]);
        write_section(&mut builder, 1, [0, 0, 0, 0, 0]);

        let findings = test_support::run(&TrailingEmptySections, &builder);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn an_aligned_raw_size_is_accepted() {
        let findings = test_support::run(&UnalignedRawSize, &PeBuilder::pe32());
        assert!(findings.is_empty());
    }

    #[test]
    fn an_unaligned_raw_size_is_a_finding() {
        let mut builder = PeBuilder::pe32();
        // The default file alignment is 0x200; 0x300 is in the middle of a
        // block, so the loader reads more than the header declares.
        write_section(&mut builder, 0, [0x1000, 0x1000, 0x300, 0x200, 0x6000_0020]);

        let findings = test_support::run(&UnalignedRawSize, &builder);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings.as_slice().first().map(|f| f.id),
            Some("PE-SEC-003")
        );
    }

    /// A two-section image with a controllable gap between the raw ranges.
    fn sections_with_gap() -> PeBuilder {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + crate::pe::coff::NUMBER_OF_SECTIONS_OFFSET,
            2
        ));
        // 0x200..0x300 and 0x380..0x400: the gap is 0x300..0x380.
        write_section(&mut builder, 0, [0x1000, 0x1000, 0x100, 0x200, 0x6000_0020]);
        write_section(&mut builder, 1, [0x1000, 0x2000, 0x80, 0x380, 0x4000_0040]);
        builder
    }

    #[test]
    fn a_zero_filled_gap_is_padding_not_a_finding() {
        let findings = test_support::run(&HiddenBetweenSections, &sections_with_gap());
        assert!(findings.is_empty());
    }

    #[test]
    fn data_in_a_gap_between_sections_is_a_finding() {
        let mut builder = sections_with_gap();
        assert!(builder.patch_bytes(0x300, b"hidden payload that nobody maps"));
        assert!(builder.patch_bytes(0x380, b"\0\0\0\0"));

        let findings = test_support::run(&HiddenBetweenSections, &builder);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings.as_slice().first().map(|f| f.id),
            Some("PE-SEC-019")
        );
    }

    #[test]
    fn data_after_the_last_section_is_left_to_the_overlay_rules() {
        let mut builder = PeBuilder::pe32();
        write_section(&mut builder, 0, [0x1000, 0x1000, 0x100, 0x200, 0x6000_0020]);
        assert!(builder.patch_bytes(0x300, b"trailing payload"));

        let findings = test_support::run(&HiddenBetweenSections, &builder);
        assert!(findings.is_empty());
    }
}
