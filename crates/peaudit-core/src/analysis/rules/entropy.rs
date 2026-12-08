//! Rules over byte-distribution measurements.
//!
//! Entropy is not a verdict: compressed resources, encrypted installers and
//! legitimate packers all raise it. The rules therefore compare measurements
//! with structural context — a section, its name, its size — and keep the
//! confidence of the noisy cases low instead of switching the check off
//! (`materials/rules_catalog.md`, section 9).
//!
//! Every number comes from [`crate::derived::Derived`]: rules never rescan the
//! file, so two findings cannot disagree because they measured different
//! ranges.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::SECURITY_ONLY;
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::derived::SectionEntropy;
use crate::entropy::{
    EMPTY_CODE_RATIO, HIGH_ENTROPY_THRESHOLD, PLAIN_DATA_THRESHOLD, WINDOW_SPIKE_THRESHOLD,
};

use super::PE_SPEC;

/// Minimum section size for an entropy measurement to be meaningful.
///
/// A 100-byte stub can reach 8.0 bits per byte by chance; below this size the
/// number says nothing about the content.
const MIN_MEASURED_SIZE: u64 = 4096;

/// Returns the section name, or a placeholder for a missing or non-UTF-8 name.
fn name<'a>(ctx: &'a AnalysisContext<'_>, index: usize) -> &'a str {
    ctx.file
        .sections
        .get(index)
        .and_then(|section| section.name_str())
        .unwrap_or("<unnamed>")
}

/// Returns the first section with `name` and its measurement.
fn find<'a>(ctx: &'a AnalysisContext<'_>, name: &str) -> Option<(usize, &'a SectionEntropy)> {
    let index = ctx
        .file
        .sections
        .iter()
        .position(|section| section.name_str() == Some(name))?;
    Some((index, ctx.derived.section(index)?))
}

/// `PE-ENT-001`: the file as a whole looks packed or encrypted.
pub struct FileEntropy;

impl FileEntropy {
    const META: RuleMeta = RuleMeta {
        id: "PE-ENT-001",
        title: "Высокая энтропия файла",
        description: "Энтропия всего файла выше 7.2 бит на байт. Так выглядит упакованный \
                      или зашифрованный образ: код сжат в один поток, и распределение байт \
                      близко к равномерному. Легитимные инсталляторы и самораспаковывающиеся \
                      архивы дают то же значение, поэтому находка — сигнал присмотреться, \
                      а не приговор.",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        category: Category::Entropy,
        family: "entropy-file",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "1.0.0",
    };
}

impl Rule for FileEntropy {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let entropy = ctx.derived.file_entropy;
        if entropy <= HIGH_ENTROPY_THRESHOLD {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Энтропия файла {entropy:.2} бит/байт выше порога {HIGH_ENTROPY_THRESHOLD}"
                ))
                .with_evidence(
                    field("metrics.entropy.file")
                        .expected(format!("<= {HIGH_ENTROPY_THRESHOLD}"))
                        .actual(format!("{entropy:.4}")),
                ),
        );
    }
}

/// `PE-ENT-002`: an executable section looks packed or encrypted.
pub struct SectionEntropyRule;

impl SectionEntropyRule {
    const META: RuleMeta = RuleMeta {
        id: "PE-ENT-002",
        title: "Высокая энтропия секции",
        description: "Исполняемая секция больше 4 КиБ имеет энтропию выше 7.2 бит на байт. \
                      Сжатый или зашифрованный код неотличим по распределению байт от \
                      случайного, а большой объём исключает совпадение. Секции данных не \
                      проверяются: сжатые ресурсы и плотные таблицы — обычное дело, за них \
                      отвечает PE-RES-002, и смешивать их с кодом значило бы выдавать ложные \
                      срабатывания.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        category: Category::Entropy,
        family: "entropy-section",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "1.0.0",
    };
}

impl Rule for SectionEntropyRule {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        for entry in &ctx.derived.section_entropy {
            if entry.data.size < MIN_MEASURED_SIZE || entry.entropy <= HIGH_ENTROPY_THRESHOLD {
                continue;
            }
            // Code is where packing shows: a section that cannot run is data,
            // and compressed data is not an anomaly.
            let Some(header) = ctx.file.sections.get(entry.index) else {
                continue;
            };
            if !header.is_executable() {
                continue;
            }

            let section = name(ctx, entry.index);
            let finding = Self::META
                .finding(format!(
                    "Секция #{} {section} имеет энтропию {:.2} бит/байт на {} байт",
                    entry.index, entry.entropy, entry.data.size
                ))
                .with_evidence(
                    field("metrics.entropy.sections[].entropy")
                        .at(entry.data.offset)
                        .expected(format!("<= {HIGH_ENTROPY_THRESHOLD}"))
                        .actual(format!("{:.4}", entry.entropy)),
                );
            out.push(finding);
        }
    }
}

/// `PE-ENT-003`: a high-entropy window inside an executable section.
pub struct WindowSpike;

impl WindowSpike {
    const META: RuleMeta = RuleMeta {
        id: "PE-ENT-003",
        title: "Всплеск энтропии в скользящем окне",
        description: "В скользящем окне исполняемой секции энтропия достигает 7.8 бит на байт. \
                      Обычный машинный код такой однородности не даёт; так выглядит \
                      зашифрованный или сжатый блок, вставленный в код. Данные вне кода \
                      (ресурсы, .rdata) проверяются отдельно: сжатые ресурсы — норма, и \
                      смешивать их с кодом значило бы выдавать ложные срабатывания. Смещение \
                      окна показывает, где искать.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        category: Category::Entropy,
        family: "entropy-window",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "1.0.0",
    };
}

impl Rule for WindowSpike {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(window) = ctx.derived.code_window else {
            return;
        };
        if window.entropy < WINDOW_SPIKE_THRESHOLD {
            return;
        }
        let offset = window.offset;
        let section = name(ctx, window.section);

        out.push(
            Self::META
                .finding(format!(
                    "Окно {} байт на {offset:#x} в секции #{} {section} имеет энтропию {:.2} бит/байт",
                    ctx.derived.window_entropy.window_size, window.section, window.entropy
                ))
                .with_evidence(
                    field("metrics.entropy.window.code.max")
                        .at(offset)
                        .expected(format!("< {WINDOW_SPIKE_THRESHOLD} в исполняемой секции"))
                        .actual(format!(
                            "{:.4} в секции #{}, {} окон по всему файлу",
                            window.entropy, window.section, ctx.derived.window_entropy.windows
                        )),
                ),
        );
    }
}

/// `PE-ENT-004`: the code section is packed while the data sections are not.
pub struct PackedCode;

impl PackedCode {
    const META: RuleMeta = RuleMeta {
        id: "PE-ENT-004",
        title: "Упакованный код",
        description: "Секция кода имеет высокую энтропию, а секции данных — низкую. При \
                      обычной упаковке сжимают весь образ, и данные выглядят так же случайно, \
                      как код; картина «шумный код рядом с обычными данными» означает, что \
                      сжат только код или в него встроен зашифрованный блок.",
        severity: Severity::Medium,
        confidence: Confidence::Low,
        category: Category::Entropy,
        family: "entropy-code",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "1.0.0",
    };
}

impl Rule for PackedCode {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some((text_index, text)) = find(ctx, ".text") else {
            return;
        };
        if text.data.size < MIN_MEASURED_SIZE || text.entropy <= HIGH_ENTROPY_THRESHOLD {
            return;
        }

        let plain = [".data", ".rdata"]
            .into_iter()
            .filter_map(|section| find(ctx, section))
            .find(|(_, entry)| {
                entry.data.size >= MIN_MEASURED_SIZE && entry.entropy <= PLAIN_DATA_THRESHOLD
            });
        let Some((data_index, data)) = plain else {
            return;
        };

        out.push(
            Self::META
                .finding(format!(
                    "Секция #{text_index} .text имеет энтропию {:.2}, а секция #{data_index} {} — {:.2}",
                    text.entropy,
                    name(ctx, data_index),
                    data.entropy
                ))
                .with_evidence(
                    field("metrics.entropy.sections[].entropy")
                        .at(text.data.offset)
                        .expected(format!(
                            "код и данные сопоставимы; данные <= {PLAIN_DATA_THRESHOLD}"
                        ))
                        .actual(format!(
                            ".text {:.4} против {} {:.4}",
                            text.entropy,
                            name(ctx, data_index),
                            data.entropy
                        )),
                ),
        );
    }
}

/// `PE-ENT-005`: the code section is almost entirely zero.
pub struct EmptyCode;

impl EmptyCode {
    const META: RuleMeta = RuleMeta {
        id: "PE-ENT-005",
        title: "Аномально низкая энтропия кода",
        description: "Секция .text почти целиком заполнена нулями. Настоящий код так не \
                      выглядит: либо секция объявлена ради размера и адресов, либо код \
                      лежит в другом месте и загружается во время работы. В обоих случаях \
                      карта секций перестаёт описывать то, что выполняется.",
        severity: Severity::Info,
        confidence: Confidence::Medium,
        category: Category::Entropy,
        family: "entropy-code",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "1.0.0",
    };
}

impl Rule for EmptyCode {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some((index, entry)) = find(ctx, ".text") else {
            return;
        };
        if entry.content_size < MIN_MEASURED_SIZE {
            return;
        }
        let ratio = entry.zeros as f64 / entry.content_size as f64;
        if ratio < EMPTY_CODE_RATIO {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Секция #{index} .text на {:.0}% состоит из нулей при размере {} байт",
                    ratio * 100.0,
                    entry.content_size
                ))
                .with_evidence(
                    field("metrics.entropy.sections[].entropy")
                        .at(entry.data.offset)
                        .expected(format!("нулей меньше {:.0}%", EMPTY_CODE_RATIO * 100.0))
                        .actual(format!(
                            "{:.2} бит/байт, {} из {} байт нулевые",
                            entry.entropy, entry.zeros, entry.content_size
                        )),
                ),
        );
    }
}

static FILE_ENTROPY: FileEntropy = FileEntropy;
static SECTION_ENTROPY: SectionEntropyRule = SectionEntropyRule;
static WINDOW_SPIKE_RULE: WindowSpike = WindowSpike;
static PACKED_CODE: PackedCode = PackedCode;
static EMPTY_CODE: EmptyCode = EmptyCode;

/// Every entropy rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[
    &FILE_ENTROPY,
    &SECTION_ENTROPY,
    &WINDOW_SPIKE_RULE,
    &PACKED_CODE,
    &EMPTY_CODE,
];

#[cfg(test)]
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::section;
    use crate::testutil::PeBuilder;

    /// Runs every entropy rule over `bytes` and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        test_support::run_all(RULES, bytes)
    }

    /// Writes `size` pseudo-random bytes at `offset`, cycling through all values.
    fn fill_random(bytes: &mut [u8], offset: usize, size: usize) {
        let Some(slot) = bytes.get_mut(offset..offset.saturating_add(size)) else {
            return;
        };
        for (index, byte) in slot.iter_mut().enumerate() {
            *byte = (index % 256) as u8;
        }
    }

    /// Writes raw and virtual sizes and the raw pointer of an existing entry.
    fn set_raw(builder: &mut PeBuilder, index: usize, pointer: u32, size: u32) {
        let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
        assert!(builder.patch_u32(entry + 8, size));
        assert!(builder.patch_u32(entry + 16, size));
        assert!(builder.patch_u32(entry + 20, pointer));
    }

    /// Marks an existing entry as initialised data: readable, not executable.
    fn set_data_flags(builder: &mut PeBuilder, index: usize) {
        let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
        let flags = section::SCN_CNT_INITIALIZED_DATA | section::SCN_MEM_READ;
        assert!(builder.patch_u32(entry + 36, flags));
    }

    #[test]
    fn a_plain_image_has_no_entropy_findings() {
        assert!(run_all(PeBuilder::pe32().bytes()).is_empty());
    }

    #[test]
    fn a_high_entropy_file_is_pe_ent_001() {
        let mut bytes = PeBuilder::pe32().into_bytes();
        // Keep the headers readable, make the rest uniform.
        let start = 0x200.min(bytes.len());
        let len = bytes.len().saturating_sub(start);
        fill_random(&mut bytes, start, len);
        bytes.extend((0..=255u8).cycle().take(16 * 1024));

        let ids = run_all(&bytes);
        assert!(ids.contains(&"PE-ENT-001"), "{ids:?}");
    }

    #[test]
    fn a_high_entropy_section_is_pe_ent_002() {
        let mut builder = PeBuilder::pe32();
        set_raw(&mut builder, 0, 0x200, 0x1000);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x1200, 0);
        fill_random(&mut bytes, 0x200, 0x1000);

        let ids = run_all(&bytes);
        assert!(ids.contains(&"PE-ENT-002"), "{ids:?}");
    }

    #[test]
    fn a_high_entropy_data_section_is_not_pe_ent_002() {
        let mut builder = PeBuilder::pe32();
        set_raw(&mut builder, 0, 0x200, 0x1000);
        set_data_flags(&mut builder, 0);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x1200, 0);
        fill_random(&mut bytes, 0x200, 0x1000);

        // Compressed resources and dense tables live here: not a packing signal.
        let ids = run_all(&bytes);
        assert!(!ids.contains(&"PE-ENT-002"), "{ids:?}");
    }

    #[test]
    fn a_small_high_entropy_section_is_not_reported() {
        let mut builder = PeBuilder::pe32();
        set_raw(&mut builder, 0, 0x200, 0x200);
        let mut bytes = builder.into_bytes();
        fill_random(&mut bytes, 0x200, 0x200);

        assert!(!run_all(&bytes).contains(&"PE-ENT-002"));
    }

    #[test]
    fn a_high_entropy_window_is_pe_ent_003() {
        // Half of the code section is a plain filler, half is a dense block:
        // the section and file entropies stay moderate, and only the window
        // pass sees the block.
        let mut builder = PeBuilder::pe32();
        set_raw(&mut builder, 0, 0x200, 0x2000);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x2200, 0x90);
        fill_random(&mut bytes, 0x1200, 0x1000);

        let ids = run_all(&bytes);
        assert!(ids.contains(&"PE-ENT-003"), "{ids:?}");
        assert!(!ids.contains(&"PE-ENT-001"), "{ids:?}");
        assert!(!ids.contains(&"PE-ENT-002"), "{ids:?}");
    }

    #[test]
    fn a_code_spike_is_not_masked_by_a_denser_data_block() {
        // The global maximum window lies in `.data`: a uniform block reaches
        // 8.0, while the spike inside `.text` covers 240 values and stops at
        // 7.91. A rule that filters the global maximum by offset would see only
        // the data block and stay silent. Code is measured per section, so the
        // spike in `.text` is still found.
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + crate::pe::coff::NUMBER_OF_SECTIONS_OFFSET,
            2
        ));
        let second = builder.sections_offset() + section::SECTION_HEADER_SIZE;
        assert!(builder.patch_bytes(second, b".data\0\0\0"));
        assert!(builder.patch_u32(
            second + 36,
            section::SCN_CNT_INITIALIZED_DATA | section::SCN_MEM_READ
        ));
        set_raw(&mut builder, 0, 0x200, 0x2000);
        set_raw(&mut builder, 1, 0x2200, 0x2000);

        let mut bytes = builder.into_bytes();
        bytes.resize(0x4200, 0x90);
        let Some(text) = bytes.get_mut(0x1200..0x2200) else {
            panic!("fixture has a code section");
        };
        for (index, byte) in text.iter_mut().enumerate() {
            *byte = (index % 240) as u8;
        }
        let Some(data) = bytes.get_mut(0x3200..0x4200) else {
            panic!("fixture has a data section");
        };
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = (index % 256) as u8;
        }

        let ids = run_all(&bytes);
        assert!(ids.contains(&"PE-ENT-003"), "{ids:?}");
    }

    #[test]
    fn a_spike_outside_code_is_not_pe_ent_003() {
        // Compressed resources and .rdata routinely reach the window threshold;
        // the rule is about code, so the same block in a data section stays quiet.
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + crate::pe::coff::NUMBER_OF_SECTIONS_OFFSET,
            2
        ));
        let second = builder.sections_offset() + section::SECTION_HEADER_SIZE;
        assert!(builder.patch_bytes(second, b".data\0\0\0"));
        assert!(builder.patch_u32(
            second + 36,
            section::SCN_CNT_INITIALIZED_DATA | section::SCN_MEM_READ
        ));
        set_raw(&mut builder, 0, 0x200, 0x1000);
        set_raw(&mut builder, 1, 0x1200, 0x1000);

        let mut bytes = builder.into_bytes();
        bytes.resize(0x2200, 0x90);
        fill_random(&mut bytes, 0x1200, 0x1000);

        let ids = run_all(&bytes);
        assert!(!ids.contains(&"PE-ENT-003"), "{ids:?}");
    }

    #[test]
    fn packed_code_next_to_plain_data_is_pe_ent_004() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + crate::pe::coff::NUMBER_OF_SECTIONS_OFFSET,
            2
        ));
        let second = builder.sections_offset() + section::SECTION_HEADER_SIZE;
        assert!(builder.patch_bytes(second, b".data\0\0\0"));
        set_raw(&mut builder, 0, 0x200, 0x1000);
        set_raw(&mut builder, 1, 0x1200, 0x1000);

        let mut bytes = builder.into_bytes();
        bytes.resize(0x2200, 0);
        fill_random(&mut bytes, 0x200, 0x1000);

        let ids = run_all(&bytes);
        assert!(ids.contains(&"PE-ENT-004"), "{ids:?}");
    }

    #[test]
    fn an_empty_code_section_is_pe_ent_005() {
        let mut builder = PeBuilder::pe32();
        set_raw(&mut builder, 0, 0x200, 0x1000);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x1200, 0);

        let ids = run_all(&bytes);
        assert!(ids.contains(&"PE-ENT-005"), "{ids:?}");
    }

    #[test]
    fn a_filled_code_section_is_not_pe_ent_005() {
        let mut builder = PeBuilder::pe32();
        set_raw(&mut builder, 0, 0x200, 0x1000);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x1200, 0x90);

        assert!(!run_all(&bytes).contains(&"PE-ENT-005"));
    }
}
