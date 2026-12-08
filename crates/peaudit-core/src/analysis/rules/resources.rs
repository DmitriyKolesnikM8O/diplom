//! Rules over the resource tree.
//!
//! The resource directory is a tree stored as offsets relative to one base
//! RVA. The parser keeps every anomaly as a model flag (ADR-0005), so the rules
//! only compare those flags with the specification: a cycle, a node that
//! cannot be read, an entry array that ends before the declared count, a
//! payload past the end of the file, a tree deeper than the parser cap.
//!
//! `PE-RES-003` from `materials/rules_catalog.md` is deliberately **not**
//! implemented: "count above the limit" is the safety budget
//! ([`crate::limits::Limits::max_resource_nodes`]), and the parser already
//! reports it as `limit.exceeded`. A finding would repeat one event (ADR-0005).
//!
//! Entropy of a payload is a heuristic, not a conformance check: compressed
//! resources are normal, so the rule aggregates the payloads of one section
//! into a single informational finding. The report points at the place where
//! packed data may sit, but the score stays silent: an icon PNG and an
//! encrypted blob look the same to Shannon entropy.

use std::collections::BTreeMap;

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::entropy::{HIGH_ENTROPY_THRESHOLD, shannon_entropy};
use crate::pe::{ResourceData, ResourceEntry, ResourceName, ResourceTarget, optional};

use super::PE_SPEC;

/// Payloads at or below this size are too small for an entropy verdict.
const MIN_PAYLOAD_SIZE: u64 = 4096;

/// Maximum number of sections one pass reports.
const MAX_REPORTED: usize = 8;

/// File offset of the resource directory entry (index 2).
fn directory_entry_offset(ctx: &AnalysisContext<'_>) -> Option<u64> {
    ctx.file.offsets.directories.map(|base| {
        base as u64 + u64::from(optional::DIRECTORY_RESOURCE) * optional::DIRECTORY_SIZE as u64
    })
}

/// Returns the payload of a leaf entry.
fn leaf_data(entry: &ResourceEntry) -> Option<&ResourceData> {
    match &entry.target {
        ResourceTarget::Data(data) => Some(data),
        ResourceTarget::Directory { .. } => None,
    }
}

/// Names a leaf by its identifier so a finding can be checked by hand.
fn leaf_label(entry: &ResourceEntry) -> String {
    match &entry.name {
        ResourceName::Id(id) => format!("id {id}"),
        ResourceName::Name(name) => format!("имя @ {:#x}", name.offset),
    }
}

/// Section name for a message; `<unnamed>` when the name is not valid UTF-8.
fn section_name<'a>(ctx: &'a AnalysisContext<'_>, index: usize) -> &'a str {
    ctx.file
        .sections
        .get(index)
        .and_then(|section| section.name_str())
        .unwrap_or("<unnamed>")
}

/// `PE-RES-001`: the tree cycles, runs past the file, or is too deep.
pub struct TreeBounds;

impl TreeBounds {
    const META: RuleMeta = RuleMeta {
        id: "PE-RES-001",
        title: "Цикл, границы или глубина дерева ресурсов",
        description: "Дерево ресурсов должно быть конечным и лежать в файле. Повтор узла на \
                      текущем пути превращает рекурсивный обход в бесконечный; узел, чей \
                      заголовок или записи не помещаются в файл, описывает данные, которых нет; \
                      payload, объявленный за концом файла, загрузчик прочитать не сможет. \
                      Отдельно отмечается дерево глубже safety-лимита: парсер не прячет такие \
                      узлы молча, а сообщает о них как о находке.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Resource,
        family: "resource-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "1.0.0",
    };
}

impl Rule for TreeBounds {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let tree = &ctx.file.resources;
        if tree.is_absent() {
            return;
        }
        let entry = directory_entry_offset(ctx);
        if tree.is_unmapped() {
            out.push(
                Self::META
                    .finding(format!(
                        "Директория ресурсов по RVA {:#x} не отображается в файл",
                        tree.directory_rva
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[resource].virtualAddress")
                            .at_opt(entry)
                            .expected("RVA, указывающий в секцию с данными")
                            .actual(format!("{:#x}", tree.directory_rva)),
                    ),
            );
            return;
        }

        if tree.cycles > 0 {
            out.push(
                Self::META
                    .finding(format!(
                        "Дерево ресурсов содержит {} повторяющихся узлов",
                        tree.cycles
                    ))
                    .with_evidence(
                        field("resources.directory")
                            .at_opt(tree.base_offset)
                            .expected("конечное дерево без повторов на пути")
                            .actual(format!("{} циклов", tree.cycles)),
                    ),
            );
        }

        if tree.depth_exceeded > 0 {
            out.push(
                Self::META
                    .finding(format!(
                        "{} узлов ресурсов глубже safety-лимита",
                        tree.depth_exceeded
                    ))
                    .with_evidence(
                        field("resources.directory")
                            .at_opt(tree.base_offset)
                            .expected("глубина в пределах лимита разбора")
                            .actual(format!("{} узлов не раскрыто", tree.depth_exceeded)),
                    ),
            );
        }

        if tree.unreadable_nodes > 0 {
            out.push(
                Self::META
                    .finding(format!(
                        "{} заголовков ресурсов не читаются",
                        tree.unreadable_nodes
                    ))
                    .with_evidence(
                        field("resources.directory")
                            .at_opt(tree.base_offset)
                            .expected("16-байтный IMAGE_RESOURCE_DIRECTORY в файле")
                            .actual(format!("{} узлов вне файла", tree.unreadable_nodes)),
                    ),
            );
        }

        let truncated: Vec<&crate::pe::ResourceNode> =
            tree.nodes.iter().filter(|node| node.truncated).collect();
        if let Some(node) = truncated.first() {
            out.push(
                Self::META
                    .finding(format!(
                        "{} узлов ресурсов объявляют больше записей, чем есть в файле",
                        truncated.len()
                    ))
                    .with_evidence(
                        field("resources.directories[].entries")
                            .at(node.file_offset)
                            .expected(format!("{} записей", node.declared_entries()))
                            .actual(format!("{} записей прочитано", node.entries.len())),
                    ),
            );
        }

        let mut outside = 0usize;
        let mut first_outside: Option<&ResourceData> = None;
        for node in &tree.nodes {
            for entry in node.leaves() {
                if let Some(data) = leaf_data(entry)
                    && data.outside_file
                {
                    outside = outside.saturating_add(1);
                    first_outside = first_outside.or(Some(data));
                }
            }
        }
        if let Some(data) = first_outside {
            out.push(
                Self::META
                    .finding(format!("{outside} payload ресурсов выходят за конец файла"))
                    .with_evidence(
                        field("resources.data[].size")
                            .at_opt(data.entry_file_offset)
                            .expected("payload внутри файла")
                            .actual(format!("RVA {:#x}, {} байт", data.rva, data.size)),
                    ),
            );
        }
    }
}

/// `PE-RES-002`: many resource payloads of one section look packed or encrypted.
///
/// The rule reports the section, not every payload: eight compressed icons in
/// `.rsrc` are one observation about that section, and a list of eight findings
/// would repeat the same measurement and inflate the entropy family's score.
pub struct PayloadEntropy;

impl PayloadEntropy {
    const META: RuleMeta = RuleMeta {
        id: "PE-RES-002",
        title: "Высокая энтропия ресурса",
        description: "Payload ресурса больше 4 КиБ имеет энтропию выше 7.2 бит на байт. \
                      Сжатые и зашифрованные данные неотличимы по распределению байт, а \
                      легитимные ресурсы (PNG-иконки, манифесты, ICC-профили) сжаты почти \
                      всегда, поэтому правило информационное: оно указывает место, где могут \
                      лежать упакованные данные, и не влияет на score. Payload'ы одной секции \
                      сводятся в одну находку — это одно наблюдение, а не N дефектов.",
        severity: Severity::Info,
        confidence: Confidence::Medium,
        category: Category::Resource,
        family: "entropy-section",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "1.0.0",
    };
}

/// The highest-entropy payload of one section, kept for a single finding.
struct SectionGroup {
    count: usize,
    max_entropy: f64,
    max_label: String,
    max_rva: u32,
    max_size: u32,
    max_offset: Option<u64>,
}

impl Rule for PayloadEntropy {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let tree = &ctx.file.resources;
        if tree.is_absent() || tree.is_unmapped() {
            return;
        }
        // One file length is enough to read each byte once; a hostile tree can
        // point thousands of leaves at the same payload, and the rule must stay
        // linear in the input size.
        let mut budget = ctx.data.len() as u64;
        // `None` collects payloads that no section maps, which the model allows
        // even though the loader would not reach them.
        let mut groups: BTreeMap<Option<usize>, SectionGroup> = BTreeMap::new();

        'payloads: for node in &tree.nodes {
            for entry in node.leaves() {
                let Some(data) = leaf_data(entry) else {
                    continue;
                };
                // A payload outside the file is PE-RES-001, not an entropy case.
                if data.outside_file {
                    continue;
                }
                let size = u64::from(data.size);
                if size <= MIN_PAYLOAD_SIZE {
                    continue;
                }
                // The budget is spent even on payloads that turn out to be
                // plain: the scan has read their bytes either way.
                if size > budget {
                    break 'payloads;
                }
                budget = budget.saturating_sub(size);
                let Some(start) = data.file_offset else {
                    continue;
                };
                let Some(end) = start.checked_add(size) else {
                    continue;
                };
                let (Ok(start), Ok(end)) = (usize::try_from(start), usize::try_from(end)) else {
                    continue;
                };
                let Some(bytes) = ctx.data.get(start..end) else {
                    continue;
                };
                let entropy = shannon_entropy(bytes);
                if entropy <= HIGH_ENTROPY_THRESHOLD {
                    continue;
                }

                let group = groups
                    .entry(ctx.file.section_index_of_rva(data.rva))
                    .or_insert_with(|| SectionGroup {
                        count: 0,
                        max_entropy: 0.0,
                        max_label: String::new(),
                        max_rva: data.rva,
                        max_size: data.size,
                        max_offset: None,
                    });
                group.count = group.count.saturating_add(1);
                if entropy > group.max_entropy {
                    group.max_entropy = entropy;
                    group.max_label = leaf_label(entry);
                    group.max_rva = data.rva;
                    group.max_size = data.size;
                    group.max_offset = data.entry_file_offset;
                }
            }
        }

        for (section, group) in groups.into_iter().take(MAX_REPORTED) {
            let place = match section {
                Some(index) => format!("Секция #{index} {}", section_name(ctx, index)),
                None => "Вне секций".to_owned(),
            };
            let (message, actual) = if group.count == 1 {
                (
                    format!(
                        "{place}: ресурс {} (RVA {:#x}, {} байт) имеет энтропию {:.2} бит/байт",
                        group.max_label, group.max_rva, group.max_size, group.max_entropy
                    ),
                    format!("{:.2} бит/байт", group.max_entropy),
                )
            } else {
                (
                    format!(
                        "{place}: payload ресурсов выше {HIGH_ENTROPY_THRESHOLD} бит/байт — {}, \
                         максимум {:.2} (RVA {:#x}, {} байт)",
                        group.count, group.max_entropy, group.max_rva, group.max_size
                    ),
                    format!(
                        "{}, максимум {:.2} бит/байт",
                        group.count, group.max_entropy
                    ),
                )
            };

            out.push(
                Self::META.finding(message).with_evidence(
                    field("resources.data[].entropy")
                        .at_opt(group.max_offset)
                        .expected(format!("<= {HIGH_ENTROPY_THRESHOLD} бит/байт"))
                        .actual(actual),
                ),
            );
        }
    }
}

static BOUNDS: TreeBounds = TreeBounds;
static ENTROPY: PayloadEntropy = PayloadEntropy;

/// Every resource rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[&BOUNDS, &ENTROPY];

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::{ENTROPY, MIN_PAYLOAD_SIZE, RULES};
    use crate::analysis::finding::Severity;
    use crate::analysis::rules::test_support;
    use crate::pe::{optional, section};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;

    /// Patches the resource directory entry (index 2).
    fn set_resource_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset() + 2 * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes a root directory with one numeric entry pointing at `target`.
    fn write_root(builder: &mut PeBuilder, name: u32, target: u32) {
        let mut header = [0u8; 16];
        header[14..16].copy_from_slice(&1u16.to_le_bytes());
        assert!(builder.patch_bytes(RAW, &header));

        let mut entry = [0u8; 8];
        entry[0..4].copy_from_slice(&name.to_le_bytes());
        entry[4..8].copy_from_slice(&target.to_le_bytes());
        assert!(builder.patch_bytes(RAW + 16, &entry));
    }

    /// Writes the 16-byte `IMAGE_RESOURCE_DATA_ENTRY` at `offset`.
    fn write_data_entry(builder: &mut PeBuilder, offset: usize, rva: u32, size: u32) {
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&rva.to_le_bytes());
        bytes[4..8].copy_from_slice(&size.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Sets the virtual and raw sizes of an existing section entry.
    fn set_raw(builder: &mut PeBuilder, index: usize, pointer: u32, size: u32) {
        let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
        assert!(builder.patch_u32(entry + 8, size));
        assert!(builder.patch_u32(entry + 16, size));
        assert!(builder.patch_u32(entry + 20, pointer));
    }

    /// A resource directory with one payload of `size` bytes at RVA 0x1100.
    fn one_resource(size: u32) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, 0x1000, 0x100);
        // Entry target 0x40 is a data entry, not a directory (high bit clear).
        write_root(&mut builder, 10, 0x40);
        write_data_entry(&mut builder, RAW + 0x40, 0x1100, size);
        builder.into_bytes()
    }

    /// Distance between two payloads inside the single `.text` section.
    const PAYLOAD_STRIDE: usize = 0x2000;

    /// A resource directory with `count` leaves, each with its own payload.
    ///
    /// Every payload lies inside the one section, so the rule has to group them:
    /// one section means one finding, and the payloads must be distinct or the
    /// fixture would describe a single payload three times.
    fn several_resources(size: u32, count: usize) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        let raw_size = u32::try_from(PAYLOAD_STRIDE.saturating_mul(count)).unwrap_or(0);
        // The section has to have room for every payload and its RVA.
        set_raw(&mut builder, 0, 0x200, raw_size);
        set_resource_directory(&mut builder, 0x1000, 0x100);

        let mut header = [0u8; 16];
        header[14..16].copy_from_slice(&u16::try_from(count).unwrap_or(0).to_le_bytes());
        assert!(builder.patch_bytes(RAW, &header));

        const FIRST_RVA: u32 = 0x1100;
        for index in 0..count {
            let index32 = u32::try_from(index).unwrap_or(0);
            let target = 0x40 + 16 * index32;
            let mut entry = [0u8; 8];
            entry[0..4].copy_from_slice(&(10 + index32).to_le_bytes());
            entry[4..8].copy_from_slice(&target.to_le_bytes());
            assert!(builder.patch_bytes(RAW + 16 + 8 * index, &entry));

            let rva = FIRST_RVA
                .saturating_add(index32.saturating_mul(u32::try_from(PAYLOAD_STRIDE).unwrap_or(0)));
            let data_at = RAW.saturating_add(usize::try_from(target).unwrap_or(0));
            write_data_entry(&mut builder, data_at, rva, size);
        }

        let mut bytes = builder.into_bytes();
        let total = RAW.saturating_add(usize::try_from(raw_size).unwrap_or(0));
        bytes.resize(total, 0);

        // Deterministic pseudo-random fill: every byte value occurs evenly.
        let mut state = 0x1234_5678u32;
        let payload = usize::try_from(size).unwrap_or(0);
        for index in 0..count {
            let start = RAW + 0x100 + index.saturating_mul(PAYLOAD_STRIDE);
            let Some(slot) = bytes.get_mut(start..start.saturating_add(payload)) else {
                continue;
            };
            for byte in slot {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (state >> 24) as u8;
            }
        }
        bytes
    }

    /// Grows `bytes` to hold the payload and fills the tail with every byte value.
    fn with_payload(mut bytes: Vec<u8>, size: usize) -> Vec<u8> {
        bytes.resize(RAW + 0x100 + size, 0);
        let mut state = 0x1234_5678u32;
        for byte in &mut bytes[RAW + 0x100..] {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        bytes
    }

    /// Runs every resource rule and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        test_support::run_all(RULES, bytes)
    }

    #[test]
    fn a_small_payload_is_clean() {
        assert!(run_all(&one_resource(16)).is_empty());
    }

    #[test]
    fn an_unmapped_directory_is_pe_res_001() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, 0x9000, 0x100);
        assert_eq!(run_all(builder.bytes()), ["PE-RES-001"]);
    }

    #[test]
    fn a_payload_outside_the_file_is_pe_res_001() {
        let bytes = one_resource(0x1000);
        assert_eq!(run_all(&bytes), ["PE-RES-001"]);
    }

    #[test]
    fn a_cycle_is_pe_res_001() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, 0x1000, 0x100);
        // High bit set, offset 0: the root points back at itself.
        write_root(&mut builder, 10, 0x8000_0000);
        assert_eq!(run_all(builder.bytes()), ["PE-RES-001"]);
    }

    #[test]
    fn a_high_entropy_payload_is_pe_res_002() {
        let size = u32::try_from(MIN_PAYLOAD_SIZE + 1024).unwrap_or(0);
        let payload = usize::try_from(size).unwrap_or(0);
        // The declared payload must actually exist: grow the file up to its end.
        let bytes = with_payload(one_resource(size), payload);
        assert_eq!(bytes.len(), RAW + 0x100 + payload);

        assert_eq!(run_all(&bytes), ["PE-RES-002"]);
    }

    #[test]
    fn payloads_of_one_section_are_reported_once() {
        let size = u32::try_from(MIN_PAYLOAD_SIZE + 1024).unwrap_or(0);
        let bytes = several_resources(size, 3);

        let findings = test_support::run_bytes(&ENTROPY, &bytes);
        assert_eq!(findings.len(), 1, "{:?}", findings.as_slice());
        let finding = findings.as_slice().first();
        assert_eq!(finding.map(|f| f.id), Some("PE-RES-002"));
        assert_eq!(finding.map(|f| f.severity), Some(Severity::Info));
        assert!(
            finding.is_some_and(|f| f.message.contains("payload ресурсов выше")),
            "{:?}",
            findings.as_slice()
        );
    }
}
