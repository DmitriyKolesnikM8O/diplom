//! Rules over the Rich header.
//!
//! The Rich header is not part of the loader's model: Windows ignores it, so
//! editing or removing the block never breaks the image. That makes it a
//! favourite target for anti-forensics — strip the build fingerprint, keep the
//! file running — and a good place for deterministic checks that do not depend
//! on heuristics about code.
//!
//! The parser models the block (see [`crate::pe::rich`]); these rules only
//! compare what it found with what the format implies.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};

use super::PE_SPEC;

/// Number of entries above which the block is considered implausible.
const MAX_PLAUSIBLE_ENTRIES: usize = 10_000;

/// Maximum number of anomalies reported individually by one rule.
///
/// A crafted file can repeat one value thousands of times; the report must stay
/// bounded and the deduplication in [`Findings`] must not be defeated.
const MAX_REPORTED_ANOMALIES: usize = 8;

/// Returns the offset of the PE signature, if the headers locate it.
fn pe_offset(ctx: &AnalysisContext<'_>) -> Option<usize> {
    ctx.file
        .offsets
        .pe_signature
        .or_else(|| ctx.file.dos.map(|dos| dos.pe_offset as usize))
}

/// `PE-RICH-001`: the stored key does not match the recomputed checksum.
pub struct ChecksumMismatch;

impl ChecksumMismatch {
    const META: RuleMeta = RuleMeta {
        id: "PE-RICH-001",
        title: "Невалидный ключ Rich",
        description: "Ключ в конце Rich-блока должен совпадать с checksum, вычисленным по \
                      DOS-заглушке и записям. Несовпадение означает, что блок изменили после \
                      сборки: убрали или подменили записи, перенесли блок. Легитимный линкер \
                      такого не делает.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Rich,
        family: "rich-integrity",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for ChecksumMismatch {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(rich) = &ctx.file.rich else {
            return;
        };
        // A zero key is a separate, stronger signal: PE-RICH-002 reports it,
        // and a second message about the same block would only repeat it.
        if rich.key == 0 {
            return;
        }
        let Some(computed) = rich.checksum else {
            return;
        };
        if computed == rich.key {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Ключ Rich {:#010x} не совпадает с checksum {computed:#010x}",
                    rich.key
                ))
                .with_evidence(
                    field("rich.key")
                        .at(rich.offset.saturating_add(4) as u64)
                        .expected(format!("{computed:#010x}"))
                        .actual(format!("{:#010x}", rich.key)),
                ),
        );
    }
}

/// `PE-RICH-002`: the key is zero or the `DanS` block was zeroed.
pub struct ZeroedHeader;

impl ZeroedHeader {
    const META: RuleMeta = RuleMeta {
        id: "PE-RICH-002",
        title: "Зануление Rich-заголовка",
        description: "Ключ равен нулю или сигнатура DanS заменена нулями. Оба варианта означают \
                      намеренную попытку убрать сведения о сборке: загрузчик Rich не читает, \
                      поэтому файл продолжает работать, а атрибуция теряется.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Rich,
        family: "rich-integrity",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for ZeroedHeader {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(rich) = &ctx.file.rich else {
            return;
        };

        if rich.key == 0 {
            out.push(
                Self::META
                    .finding("Ключ Rich равен нулю: блок не мог быть создан линкером")
                    .with_evidence(
                        field("rich.key")
                            .at(rich.offset.saturating_add(4) as u64)
                            .expected("ненулевой ключ")
                            .actual("0x00000000"),
                    ),
            );
            return;
        }

        if !rich.dans_zeroed {
            return;
        }
        let dans = rich.dans_offset.unwrap_or(rich.offset);
        out.push(
            Self::META
                .finding("Сигнатура DanS заменена нулями, записи и ключ сохранены")
                .with_evidence(
                    field("rich.dans")
                        .at(dans as u64)
                        .expected("DanS, XOR-нутый с ключом")
                        .actual("00 00 00 00"),
                ),
        );
    }
}

/// `PE-RICH-004`: duplicate or anomalous `comp.id` values.
pub struct BuildIds;

impl BuildIds {
    const META: RuleMeta = RuleMeta {
        id: "PE-RICH-004",
        title: "Несогласованные build ID",
        description: "Линкер агрегирует записи по comp.id, поэтому одно значение не должно \
                      встречаться дважды, а count не должен быть нулевым. Дубликаты и нулевые \
                      счётчики появляются, когда блок правят вручную: добавляют записи, чтобы \
                      подделать отпечаток инструментов, или обнуляют часть полей.",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        category: Category::Rich,
        family: "rich-entries",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for BuildIds {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(rich) = &ctx.file.rich else {
            return;
        };

        let mut ids: Vec<u32> = rich.entries.iter().map(|entry| entry.comp_id).collect();
        ids.sort_unstable();

        let mut duplicates: Vec<(u32, usize)> = Vec::new();
        let mut index = 0;
        while let Some(&value) = ids.get(index) {
            let mut end = index + 1;
            while ids.get(end) == Some(&value) {
                end += 1;
            }
            let count = end - index;
            if count > 1 {
                duplicates.push((value, count));
            }
            index = end;
        }

        for &(comp_id, count) in duplicates.iter().take(MAX_REPORTED_ANOMALIES) {
            out.push(
                Self::META
                    .finding(format!(
                        "comp.id {comp_id:#010x} встречается {count} раз: записи Rich не уникальны"
                    ))
                    .with_evidence(
                        field("rich.entries[].compId")
                            .at(rich.offset as u64)
                            .expected("уникальные comp.id")
                            .actual(format!("{comp_id:#010x} x {count}")),
                    ),
            );
        }

        let zero_counts = rich.entries.iter().filter(|entry| entry.count == 0).count();
        if zero_counts > 0 {
            let first = rich
                .entries
                .iter()
                .find(|entry| entry.count == 0)
                .map_or(0, |entry| entry.comp_id);
            out.push(
                Self::META
                    .finding(format!("{zero_counts} записей Rich имеют count = 0"))
                    .with_evidence(
                        field("rich.entries[].count")
                            .at(rich.offset as u64)
                            .expected("count > 0")
                            .actual(format!(
                                "count = 0 у {zero_counts} записей, первая {first:#010x}"
                            )),
                    ),
            );
        }
    }
}

/// `PE-RICH-005`: the block overlaps the PE header.
pub struct HeaderOverlap;

impl HeaderOverlap {
    const META: RuleMeta = RuleMeta {
        id: "PE-RICH-005",
        title: "Rich-блок перекрывает PE-заголовок",
        description: "Конец Rich-блока заходит за e_lfanew, то есть блок пересекается с \
                      PE-сигнатурой или COFF-заголовком. Такой файл не мог быть создан \
                      линкером: блок либо дописан поверх заголовков, либо e_lfanew уменьшен, \
                      чтобы спрятать настоящую точку входа разбора.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Rich,
        family: "rich-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for HeaderOverlap {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(rich) = &ctx.file.rich else {
            return;
        };
        let Some(pe_offset) = pe_offset(ctx) else {
            return;
        };
        let end = rich.block_end();
        if end <= pe_offset {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Rich-блок {:#x}..{end:#x} заходит за PE-сигнатуру {pe_offset:#x}",
                    rich.offset
                ))
                .with_evidence(
                    field("rich.offset")
                        .at(rich.offset as u64)
                        .expected(format!("конец блока <= {pe_offset:#x}"))
                        .actual(format!("блок {:#x}..{end:#x}", rich.offset)),
                ),
        );
    }
}

/// `PE-RICH-006`: the block declares an implausible number of entries.
pub struct EntryCount;

impl EntryCount {
    const META: RuleMeta = RuleMeta {
        id: "PE-RICH-006",
        title: "Абсурдное число записей Rich",
        description: "Блок объявляет больше десяти тысяч записей. Реальный Rich-заголовок \
                      содержит единицы или десятки записей; огромное число означает, что \
                      e_lfanew или положение Rich подобраны так, чтобы раздуть разбор, либо \
                      блок сфабрикован. Модель хранит только безопасное число записей, но \
                      истинный размер виден здесь.",
        severity: Severity::Low,
        confidence: Confidence::High,
        category: Category::Rich,
        family: "rich-entries",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for EntryCount {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(rich) = &ctx.file.rich else {
            return;
        };
        if rich.entry_slots <= MAX_PLAUSIBLE_ENTRIES {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Rich-блок объявляет {} записей при разумном пределе {MAX_PLAUSIBLE_ENTRIES}",
                    rich.entry_slots
                ))
                .with_evidence(
                    field("rich.entrySlots")
                        .at(rich.offset as u64)
                        .expected(format!("<= {MAX_PLAUSIBLE_ENTRIES}"))
                        .actual(rich.entry_slots.to_string()),
                ),
        );
    }
}

/// `PE-RICH-007`: non-zero bytes between the Rich block and the PE signature.
pub struct TrailingGap;

impl TrailingGap {
    const META: RuleMeta = RuleMeta {
        id: "PE-RICH-007",
        title: "Разрыв между Rich и PE-заголовком",
        description: "Между концом Rich-блока и PE-сигнатурой лежат ненулевые байты. Линкер \
                      дополняет этот промежуток нулями; данные в нём не отображаются и не \
                      проверяются, поэтому туда удобно дописать строку, второй заголовок или \
                      полезную нагрузку.",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        category: Category::Rich,
        family: "rich-layout",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for TrailingGap {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(rich) = &ctx.file.rich else {
            return;
        };
        let Some(pe_offset) = pe_offset(ctx) else {
            return;
        };
        let start = rich.block_end();
        if start >= pe_offset {
            return;
        }
        let Some(gap) = ctx.data.get(start..pe_offset) else {
            return;
        };
        let nonzero = gap.iter().filter(|&&byte| byte != 0).count();
        if nonzero == 0 {
            return;
        }
        let first = gap.iter().position(|&byte| byte != 0).unwrap_or(0);

        out.push(
            Self::META
                .finding(format!(
                    "Между Rich и PE-сигнатурой {nonzero} ненулевых байт, первый на {:#x}",
                    start.saturating_add(first)
                ))
                .with_evidence(
                    field("rich.trailingBytes")
                        .at(start as u64)
                        .expected("нулевое заполнение до PE-сигнатуры")
                        .actual(format!(
                            "{nonzero} ненулевых байт, первый на {:#x}",
                            start.saturating_add(first)
                        )),
                ),
        );
    }
}

static CHECKSUM: ChecksumMismatch = ChecksumMismatch;
static ZEROED: ZeroedHeader = ZeroedHeader;
static BUILD_IDS: BuildIds = BuildIds;
static OVERLAP: HeaderOverlap = HeaderOverlap;
static ENTRY_COUNT: EntryCount = EntryCount;
static TRAILING_GAP: TrailingGap = TrailingGap;

/// Every Rich rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[
    &CHECKSUM,
    &ZEROED,
    &BUILD_IDS,
    &OVERLAP,
    &ENTRY_COUNT,
    &TRAILING_GAP,
];

#[cfg(test)]
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::dos;
    use crate::testutil::PeBuilder;

    /// Runs every Rich rule over `bytes` and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    fn valid_entries() -> [(u32, u32); 2] {
        [(0x0001_0000, 0x0554), (0x0103_72D3, 0x0004)]
    }

    #[test]
    fn a_plain_image_has_no_rich_findings() {
        assert!(run_all(PeBuilder::pe32().bytes()).is_empty());
    }

    #[test]
    fn a_valid_rich_header_has_no_findings() {
        let builder = PeBuilder::pe32().with_rich(&valid_entries());
        assert!(run_all(builder.bytes()).is_empty());
    }

    #[test]
    fn a_wrong_key_is_pe_rich_001() {
        let builder = PeBuilder::pe32().with_rich_key(&valid_entries(), 0xDEAD_BEEF);
        assert_eq!(run_all(builder.bytes()), ["PE-RICH-001"]);
    }

    #[test]
    fn a_zero_key_is_pe_rich_002() {
        let builder = PeBuilder::pe32().with_rich_key(&valid_entries(), 0);
        assert_eq!(run_all(builder.bytes()), ["PE-RICH-002"]);
    }

    #[test]
    fn a_zeroed_dans_block_is_pe_rich_002() {
        let mut builder = PeBuilder::pe32().with_rich(&valid_entries());
        let dans = builder.dans_offset().expect("rich header");
        assert!(builder.patch_bytes(dans, &[0u8; 16]));
        assert_eq!(run_all(builder.bytes()), ["PE-RICH-002"]);
    }

    #[test]
    fn a_duplicate_comp_id_is_pe_rich_004() {
        let builder = PeBuilder::pe32().with_rich(&[(0x0001_0000, 1), (0x0001_0000, 2)]);
        assert_eq!(run_all(builder.bytes()), ["PE-RICH-004"]);
    }

    #[test]
    fn a_zero_count_is_pe_rich_004() {
        let builder = PeBuilder::pe32().with_rich(&[(0x0001_0000, 0)]);
        assert_eq!(run_all(builder.bytes()), ["PE-RICH-004"]);
    }

    #[test]
    fn a_block_that_overlaps_the_signature_is_pe_rich_005() {
        let mut builder = PeBuilder::pe32().with_rich(&valid_entries());
        let rich = builder.rich_offset().expect("rich header");
        assert!(builder.patch_u32(dos::E_LFANEW_OFFSET, (rich + 4) as u32));

        let ids = run_all(builder.bytes());
        assert!(ids.contains(&"PE-RICH-005"), "{ids:?}");
    }

    #[test]
    fn an_absurd_entry_count_is_pe_rich_006() {
        let entries: Vec<(u32, u32)> = (0..=10_000).map(|index| (index as u32, 1)).collect();
        let builder = PeBuilder::pe32().with_rich(&entries);
        assert_eq!(run_all(builder.bytes()), ["PE-RICH-006"]);
    }

    #[test]
    fn a_nonzero_gap_is_pe_rich_007() {
        let builder = PeBuilder::pe32().with_rich(&valid_entries());
        let pe = builder.pe_offset();
        let mut bytes = builder.into_bytes();
        for _ in 0..8 {
            bytes.insert(pe, 0xAA);
        }
        if let Some(slot) = bytes.get_mut(dos::E_LFANEW_OFFSET..dos::E_LFANEW_OFFSET + 4) {
            slot.copy_from_slice(&((pe + 8) as u32).to_le_bytes());
        }

        assert_eq!(run_all(&bytes), ["PE-RICH-007"]);
    }
}
