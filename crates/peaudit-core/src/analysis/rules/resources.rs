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
//! resources are normal, so the rule is `Low` with medium confidence and only
//! looks at payloads large enough for the measurement to mean something.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::entropy::{HIGH_ENTROPY_THRESHOLD, shannon_entropy};
use crate::pe::{ResourceData, ResourceEntry, ResourceName, ResourceTarget, optional};

use super::PE_SPEC;

/// Payloads at or below this size are too small for an entropy verdict.
const MIN_PAYLOAD_SIZE: u64 = 4096;

/// Maximum number of entropy findings one pass reports.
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
        since: "0.1.0",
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
                if let Some(data) = leaf_data(entry) {
                    if data.outside_file {
                        outside = outside.saturating_add(1);
                        first_outside = first_outside.or(Some(data));
                    }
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

/// `PE-RES-002`: a resource payload looks packed or encrypted.
pub struct PayloadEntropy;

impl PayloadEntropy {
    const META: RuleMeta = RuleMeta {
        id: "PE-RES-002",
        title: "Высокая энтропия ресурса",
        description: "Payload ресурса больше 4 КиБ имеет энтропию выше 7.2 бит на байт. \
                      Сжатые и зашифрованные ресурсы встречаются легитимно, поэтому правило \
                      описательное: оно отмечает место, где могут лежать упакованные данные, \
                      но не утверждает, что они вредоносны.",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        category: Category::Resource,
        family: "resource-entropy",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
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
        let mut reported = 0usize;

        for node in &tree.nodes {
            for entry in node.leaves() {
                if reported >= MAX_REPORTED {
                    return;
                }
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
                if size > budget {
                    return;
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

                out.push(
                    Self::META
                        .finding(format!(
                            "Ресурс {} (RVA {:#x}, {} байт) имеет энтропию {entropy:.2} бит/байт",
                            leaf_label(entry),
                            data.rva,
                            data.size
                        ))
                        .with_evidence(
                            field("resources.data[].entropy")
                                .at_opt(data.entry_file_offset)
                                .expected(format!("<= {HIGH_ENTROPY_THRESHOLD} бит/байт"))
                                .actual(format!("{entropy:.2} бит/байт")),
                        ),
                );
                reported = reported.saturating_add(1);
            }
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
    use super::{MIN_PAYLOAD_SIZE, RULES};
    use crate::analysis::rules::test_support;
    use crate::pe::optional;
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

    /// A resource directory with one payload of `size` bytes at RVA 0x1100.
    fn one_resource(size: u32) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, 0x1000, 0x100);
        // Entry target 0x40 is a data entry, not a directory (high bit clear).
        write_root(&mut builder, 10, 0x40);
        write_data_entry(&mut builder, RAW + 0x40, 0x1100, size);
        builder.into_bytes()
    }

    /// Runs every resource rule and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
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
        let mut bytes = one_resource(size);
        // The declared payload must actually exist: grow the file up to its end.
        bytes.resize(RAW + 0x100 + payload, 0);
        // Deterministic pseudo-random fill: every byte value occurs evenly.
        let mut state = 0x1234_5678u32;
        for byte in &mut bytes[RAW + 0x100..] {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        assert_eq!(bytes.len(), RAW + 0x100 + payload);

        assert_eq!(run_all(&bytes), ["PE-RES-002"]);
    }
}
