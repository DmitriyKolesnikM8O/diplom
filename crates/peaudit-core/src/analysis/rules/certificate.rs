//! Rules over the attribute certificate table.
//!
//! The certificate table is the one data directory addressed by a **file
//! offset**, not an RVA, and the loader never maps it. Windows reads it only
//! when it verifies a signature, while a structural parser sees it as an
//! ordinary region after the sections — a natural place to put bytes that one
//! consumer sees and another does not.
//!
//! The rules stay structural: the PKCS#7 blob is opaque by design (AGENTS.md
//! excludes signature verification), so what is checked is the layout every
//! signing tool must agree on — the table inside the file, its size a whole
//! number of 8-byte units, every `WIN_CERTIFICATE` length followable, and no
//! overlap with section data. A table that starts before the last section is a
//! conflict, not a signature.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_LOADER_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::pe::optional;

use super::PE_SPEC;

/// Maximum number of anomalies one rule reports.
const MAX_REPORTED: usize = 8;

/// File offset of the certificate directory entry (index 4).
fn directory_entry_offset(ctx: &AnalysisContext<'_>) -> Option<u64> {
    ctx.file.offsets.directories.map(|base| {
        base as u64 + u64::from(optional::DIRECTORY_SECURITY) * optional::DIRECTORY_SIZE as u64
    })
}

/// File offset of the `Size` field of the certificate directory entry.
fn directory_size_offset(ctx: &AnalysisContext<'_>) -> Option<u64> {
    directory_entry_offset(ctx).map(|offset| offset.saturating_add(4))
}

/// `PE-CERT-001`: the certificate table is broken or does not fit the file.
pub struct InvalidTable;

impl InvalidTable {
    const META: RuleMeta = RuleMeta {
        id: "PE-CERT-001",
        title: "Certificate table невалиден",
        description: "Таблица сертификатов объявлена за концом файла, её размер не кратен \
                      8 байтам, запись WIN_CERTIFICATE короче заголовка, выходит за таблицу \
                      или её payload не помещается в файл. Проверяющая подпись программа и \
                      структурный анализатор читают такую таблицу по-разному: одна часть \
                      записей для них просто не существует.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Certificate,
        family: "certificate-bounds",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for InvalidTable {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let table = &ctx.file.certificates;
        if table.is_absent() {
            return;
        }
        let entry = directory_entry_offset(ctx);
        let size_field = directory_size_offset(ctx);

        if table.is_outside_file() {
            out.push(
                Self::META
                    .finding(format!(
                        "Certificate table объявлена по смещению {:#x}, но файл кончается раньше",
                        table.start.unwrap_or(0)
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[certificate].virtualAddress")
                            .at_opt(entry)
                            .expected("файловое смещение внутри файла")
                            .actual(format!("{:#x}", table.start.unwrap_or(0))),
                    ),
            );
        } else if table.truncated {
            out.push(
                Self::META
                    .finding(format!(
                        "Certificate table объявляет {} байт, в файле только {}",
                        table.declared_size, table.present_size
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[certificate].size")
                            .at_opt(size_field)
                            .expected("таблица целиком внутри файла")
                            .actual(format!(
                                "{} из {} байт",
                                table.present_size, table.declared_size
                            )),
                    ),
            );
        }

        if table.size_not_aligned {
            out.push(
                Self::META
                    .finding(format!(
                        "Size certificate table ({}) не кратен 8",
                        table.directory_size
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[certificate].size")
                            .at_opt(size_field)
                            .expected("Size = 8 × число записей")
                            .actual(format!("{}", table.directory_size)),
                    ),
            );
        }

        let mut reported = 0usize;
        for record in &table.entries {
            if reported >= MAX_REPORTED {
                return;
            }
            if record.invalid_length {
                out.push(Self::META.finding(format!(
                    "WIN_CERTIFICATE #{}: dwLength {} меньше 8-байтного заголовка",
                    record.index, record.length
                )));
                reported = reported.saturating_add(1);
            }
            if record.past_table {
                out.push(Self::META.finding(format!(
                    "WIN_CERTIFICATE #{}: dwLength {} выходит за объявленный размер таблицы",
                    record.index, record.length
                )));
                reported = reported.saturating_add(1);
            }
            if record.payload_outside_file {
                out.push(Self::META.finding(format!(
                    "WIN_CERTIFICATE #{}: сертификат ({} байт) выходит за конец файла",
                    record.index, record.certificate_size
                )));
                reported = reported.saturating_add(1);
            }
        }

        if table.unparsed_bytes != 0 {
            out.push(
                Self::META
                    .finding(format!(
                        "{} байт certificate table не разобраны",
                        table.unparsed_bytes
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[certificate].size")
                            .at_opt(size_field)
                            .expected("таблица из целых WIN_CERTIFICATE")
                            .actual(format!("{} байт в хвосте", table.unparsed_bytes)),
                    ),
            );
        }
    }
}

/// `PE-CERT-002`: data follows the certificate table.
pub struct DataAfterSignature;

impl DataAfterSignature {
    const META: RuleMeta = RuleMeta {
        id: "PE-CERT-002",
        title: "Данные после подписи",
        description: "После таблицы сертификатов в файле лежат ещё данные. Authenticode \
                      подписывает образ и таблицу, но не хвост за ней, поэтому такой хвост \
                      не проверяется при проверке подписи и не отображается загрузчиком. \
                      Это место, где может лежать вторая полезная нагрузка.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        category: Category::Certificate,
        family: "certificate-layout",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for DataAfterSignature {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some(trailing) = ctx.derived.overlay.trailing else {
            return;
        };
        if trailing.is_empty() {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "После certificate table {} байт данных со смещения {:#x}",
                    trailing.size, trailing.offset
                ))
                .with_evidence(
                    field("overlay.trailing")
                        .at(trailing.offset)
                        .expected("файл заканчивается таблицей сертификатов")
                        .actual(format!("{} байт после таблицы", trailing.size)),
                ),
        );
    }
}

/// `PE-CERT-003`: a size is declared with no table.
pub struct SizeWithoutTable;

impl SizeWithoutTable {
    const META: RuleMeta = RuleMeta {
        id: "PE-CERT-003",
        title: "Директория без подписи",
        description: "Directory entry 4 объявляет ненулевой Size, но её VirtualAddress равен \
                      нулю. Для этого каталога VirtualAddress — файловое смещение, поэтому \
                      нулевое значение означает «таблицы нет»; размер без смещения описывает \
                      подпись, которой в файле не лежит. Инструменты, читающие только Size, \
                      могут считать образ подписанным.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Certificate,
        family: "certificate-layout",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for SizeWithoutTable {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let table = &ctx.file.certificates;
        if !table.is_absent() || table.directory_size == 0 {
            return;
        }

        out.push(
            Self::META
                .finding(format!(
                    "Directory entry 4 объявляет Size {}, но файловое смещение равно нулю",
                    table.directory_size
                ))
                .with_evidence(
                    field("optional.dataDirectories[certificate].size")
                        .at_opt(directory_size_offset(ctx))
                        .expected("Size = 0 при отсутствии таблицы")
                        .actual(format!("{}", table.directory_size)),
                ),
        );
    }
}

/// `PE-CERT-004`: the certificate table overlaps section data.
pub struct TableOverlap;

impl TableOverlap {
    const META: RuleMeta = RuleMeta {
        id: "PE-CERT-004",
        title: "Certificate table пересекается с секцией",
        description: "Диапазон таблицы сертификатов пересекается с raw-данными секции. Таблица \
                      должна лежать после образа: если она начинается внутри секции, то либо \
                      секция, либо подпись описаны не там, где лежат, и один из потребителей \
                      прочитает чужие байты. Правило сравнивает только объявленные диапазоны и \
                      не разбирает содержимое.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Certificate,
        family: "certificate-overlap",
        profiles: SPEC_LOADER_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for TableOverlap {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let table = &ctx.file.certificates;
        let Some(start) = table.start else {
            return;
        };
        let end = start.saturating_add(table.declared_size);
        if end <= start {
            return;
        }
        let mut reported = 0usize;

        for section in &ctx.file.sections {
            if reported >= MAX_REPORTED {
                return;
            }
            if section.size_of_raw_data == 0 {
                continue;
            }
            let raw_start = u64::from(section.pointer_to_raw_data);
            let raw_end = raw_start.saturating_add(u64::from(section.size_of_raw_data));
            if raw_end <= raw_start || start >= raw_end || raw_start >= end {
                continue;
            }

            out.push(
                Self::META
                    .finding(format!(
                        "Certificate table [{start:#x}, {end:#x}) пересекается с секцией {} \
                         [{raw_start:#x}, {raw_end:#x})",
                        section.name_str().unwrap_or("<unnamed>")
                    ))
                    .with_evidence(
                        field("optional.dataDirectories[certificate]")
                            .at_opt(directory_entry_offset(ctx))
                            .expected("таблица после последней секции")
                            .actual(format!(
                                "пересечение с raw-диапазоном секции {}",
                                section.name_str().unwrap_or("<unnamed>")
                            )),
                    ),
            );
            reported = reported.saturating_add(1);
        }
    }
}

static INVALID: InvalidTable = InvalidTable;
static AFTER: DataAfterSignature = DataAfterSignature;
static SIZE_WITHOUT_TABLE: SizeWithoutTable = SizeWithoutTable;
static OVERLAP: TableOverlap = TableOverlap;

/// Every certificate rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] = &[&INVALID, &AFTER, &SIZE_WITHOUT_TABLE, &OVERLAP];

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::cert::{
        WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA, WIN_CERTIFICATE_HEADER_SIZE,
    };
    use crate::pe::optional;
    use crate::testutil::PeBuilder;

    /// File offset where the fixtures put the certificate table.
    const TABLE: usize = 0x400;

    /// Patches the certificate directory entry (index 4).
    fn set_certificate(builder: &mut PeBuilder, offset: u32, size: u32) {
        let entry = builder.directories_offset()
            + optional::DIRECTORY_SECURITY as usize * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, offset));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Builds the default image followed by a zero-filled certificate table.
    fn table_fixture(size: usize) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, TABLE as u32, size as u32);
        let mut bytes = builder.into_bytes();
        bytes.resize(TABLE + size, 0);
        bytes
    }

    /// Writes one `WIN_CERTIFICATE` header at `offset`.
    fn write_header(bytes: &mut [u8], offset: usize, length: u32, revision: u16, kind: u16) {
        let end = offset + WIN_CERTIFICATE_HEADER_SIZE;
        assert!(end <= bytes.len());
        bytes[offset..offset + 4].copy_from_slice(&length.to_le_bytes());
        bytes[offset + 4..offset + 6].copy_from_slice(&revision.to_le_bytes());
        bytes[offset + 6..offset + 8].copy_from_slice(&kind.to_le_bytes());
    }

    /// Writes a whole record: the header plus `length - 8` payload bytes.
    fn write_record(bytes: &mut [u8], offset: usize, length: u32) {
        write_header(
            bytes,
            offset,
            length,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );
        let payload = length as usize - WIN_CERTIFICATE_HEADER_SIZE;
        let end = offset + WIN_CERTIFICATE_HEADER_SIZE + payload;
        assert!(end <= bytes.len());
        bytes[offset + WIN_CERTIFICATE_HEADER_SIZE..end].fill(0xAA);
    }

    /// Runs every certificate rule and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    #[test]
    fn a_valid_pkcs7_table_is_clean() {
        let mut bytes = table_fixture(0x20);
        write_record(&mut bytes, TABLE, 0x20);
        assert!(run_all(&bytes).is_empty());
    }

    #[test]
    fn a_table_outside_the_file_is_pe_cert_001() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0x1000, 0x20);
        assert_eq!(run_all(builder.bytes()), ["PE-CERT-001"]);
    }

    #[test]
    fn a_truncated_table_is_pe_cert_001() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, TABLE as u32, 0x40);
        let mut bytes = builder.into_bytes();
        bytes.resize(TABLE + 0x20, 0);
        write_record(&mut bytes, TABLE, 0x20);
        assert_eq!(run_all(&bytes), ["PE-CERT-001"]);
    }

    #[test]
    fn a_size_not_multiple_of_eight_is_pe_cert_001() {
        let mut bytes = table_fixture(0x21);
        write_record(&mut bytes, TABLE, 0x20);
        assert!(run_all(&bytes).contains(&"PE-CERT-001"));
    }

    #[test]
    fn a_length_below_the_header_is_pe_cert_001() {
        let mut bytes = table_fixture(0x20);
        write_header(
            &mut bytes,
            TABLE,
            4,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );
        assert!(run_all(&bytes).contains(&"PE-CERT-001"));
    }

    #[test]
    fn a_record_past_the_table_is_pe_cert_001() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, TABLE as u32, 0x10);
        let mut bytes = builder.into_bytes();
        bytes.resize(TABLE + 0x20, 0);
        write_record(&mut bytes, TABLE, 0x20);
        assert!(run_all(&bytes).contains(&"PE-CERT-001"));
    }

    #[test]
    fn a_payload_outside_the_file_is_pe_cert_001() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, TABLE as u32, 0x20);
        let mut bytes = builder.into_bytes();
        bytes.resize(TABLE + 0x10, 0);
        write_header(
            &mut bytes,
            TABLE,
            0x20,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );
        assert!(run_all(&bytes).contains(&"PE-CERT-001"));
    }

    #[test]
    fn data_after_the_table_is_pe_cert_002() {
        let mut bytes = table_fixture(0x20);
        write_record(&mut bytes, TABLE, 0x20);
        bytes.resize(TABLE + 0x40, 0xAA);
        assert_eq!(run_all(&bytes), ["PE-CERT-002"]);
    }

    #[test]
    fn a_size_without_an_offset_is_pe_cert_003() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0, 0x100);
        assert_eq!(run_all(builder.bytes()), ["PE-CERT-003"]);
    }

    #[test]
    fn a_table_overlapping_a_section_is_pe_cert_004() {
        // The table starts at 0x300, inside the raw data of the only section.
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0x300, 0x20);
        let mut bytes = builder.into_bytes();
        write_record(&mut bytes, 0x300, 0x20);
        assert_eq!(run_all(&bytes), ["PE-CERT-004"]);
    }
}
