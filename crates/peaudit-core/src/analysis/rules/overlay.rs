//! Rules over data that the loader never maps.
//!
//! The overlay is the simplest place to hide a payload: it survives signing,
//! breaks no header check and is invisible to a parser that stops at the last
//! section. The region itself is found by [`crate::pe::overlay`]; these rules
//! describe what is in it and whether it conflicts with the certificate table.
//!
//! Presence alone is a metric, not a judgement (`PE-OVL-001`, score `0`):
//! installers, self-extracting archives and signed images legitimately carry
//! bytes after the image.

use crate::analysis::finding::{Category, Confidence, Severity};
use crate::analysis::profile::{SECURITY_ONLY, SPEC_SECURITY};
use crate::analysis::rule::{AnalysisContext, Findings, Rule, RuleMeta, field};
use crate::pe::{DataRegion, PE_SIGNATURE, optional};

use super::PE_SPEC;

/// Overlay size above which an entropy measurement is meaningful.
const MIN_ENTROPY_SIZE: u64 = 1024;

/// Overlay entropy above which the bytes look packed or encrypted.
const HIGH_OVERLAY_ENTROPY: f64 = 7.0;

/// Overlay size above which a large share of the file is suspicious.
const MIN_HUGE_SIZE: u64 = 1024 * 1024;

/// Prefix of the overlay scanned for an embedded image.
const MAX_NESTED_SCAN: u64 = 1024 * 1024;

/// Magic values that turn an overlay into a second file.
///
/// The longer forms are used where the short one would be ambiguous: `PK` alone
/// also appears in ordinary text, `PK\x03\x04` is a local file header.
const SIGNATURES: &[(&[u8], &str)] = &[
    (b"MZ", "DOS/PE-образ"),
    (b"PE\0\0", "PE-заголовок"),
    (b"\x7FELF", "ELF-образ"),
    (b"PK\x03\x04", "ZIP-архив"),
    (b"PK\x05\x06", "пустой ZIP-архив"),
    (b"PK\x07\x08", "ZIP-поток"),
    (b"7z\xBC\xAF\x27\x1C", "7z-архив"),
    (b"Rar!\x1A\x07", "RAR-архив"),
];

/// Overlay regions in file order, labelled for the message.
fn regions(ctx: &AnalysisContext<'_>) -> [(&'static str, Option<DataRegion>); 2] {
    [
        ("leading", ctx.derived.overlay.leading),
        ("trailing", ctx.derived.overlay.trailing),
    ]
}

/// Returns the bytes of `region`, clipped to the file.
fn region_bytes<'a>(ctx: &'a AnalysisContext<'_>, region: DataRegion) -> Option<&'a [u8]> {
    let start = usize::try_from(region.offset).ok()?;
    let end = usize::try_from(region.end()).ok()?;
    ctx.data.get(start..end)
}

/// Returns the certificate directory, if it is set.
fn certificate_directory(ctx: &AnalysisContext<'_>) -> Option<(u64, u64)> {
    let directory = ctx
        .file
        .directories
        .iter()
        .find(|directory| directory.index == optional::DIRECTORY_SECURITY)?;
    if directory.virtual_address == 0 || directory.size == 0 {
        return None;
    }
    Some((
        u64::from(directory.virtual_address),
        u64::from(directory.size),
    ))
}

/// `PE-OVL-001`: the file carries data outside the image.
pub struct OverlayPresent;

impl OverlayPresent {
    const META: RuleMeta = RuleMeta {
        id: "PE-OVL-001",
        title: "Overlay присутствует",
        description: "После последней секции (и вне таблицы сертификатов) лежат данные. \
                      Загрузчик их не отображает, поэтому они не могут сломать образ и не \
                      проверяются при разборе заголовков. Само по себе наличие overlay — \
                      метрика: так выглядят инсталляторы и самораспаковывающиеся архивы; \
                      значение имеет содержимое, которое проверяют следующие правила.",
        severity: Severity::Info,
        confidence: Confidence::High,
        category: Category::Overlay,
        family: "overlay-presence",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for OverlayPresent {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let overlay = &ctx.derived.overlay;
        if !overlay.is_present() {
            return;
        }
        let offset = overlay
            .leading
            .map(|region| region.offset)
            .or_else(|| overlay.trailing.map(|region| region.offset))
            .unwrap_or(0);

        out.push(
            Self::META
                .finding(format!(
                    "Данные вне образа: {} байт, первая область с {offset:#x}",
                    overlay.total_size()
                ))
                .with_evidence(
                    field("metrics.overlay")
                        .at(offset)
                        .expected("данных вне образа нет")
                        .actual(format!("{} байт", overlay.total_size())),
                ),
        );
    }
}

/// `PE-OVL-002`: the overlay looks packed or encrypted.
pub struct OverlayEntropy;

impl OverlayEntropy {
    const META: RuleMeta = RuleMeta {
        id: "PE-OVL-002",
        title: "Высокая энтропия overlay",
        description: "Байты вне образа имеют энтропию выше 7.0 бит на байт при размере больше \
                      килобайта. Так выглядит зашифрованный или сжатый полезный груз: \
                      распределение близко к равномерному, и восстановить структуру без \
                      распаковки нельзя. Сжатый ресурс в overlay даёт то же значение, поэтому \
                      уверенность средняя.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        category: Category::Overlay,
        family: "overlay-entropy",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for OverlayEntropy {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let measured = ctx.derived.overlay_entropy;
        if measured.size <= MIN_ENTROPY_SIZE || measured.entropy <= HIGH_OVERLAY_ENTROPY {
            return;
        }
        let offset = ctx
            .derived
            .overlay
            .leading
            .map(|region| region.offset)
            .or_else(|| ctx.derived.overlay.trailing.map(|region| region.offset))
            .unwrap_or(0);

        out.push(
            Self::META
                .finding(format!(
                    "Энтропия overlay {:.2} бит/байт на {} байт",
                    measured.entropy, measured.size
                ))
                .with_evidence(
                    field("metrics.entropy.overlay.entropy")
                        .at(offset)
                        .expected(format!("<= {HIGH_OVERLAY_ENTROPY}"))
                        .actual(format!("{:.4}", measured.entropy)),
                ),
        );
    }
}

/// `PE-OVL-003`: the overlay starts with a recognizable file header.
pub struct OverlaySignature;

impl OverlaySignature {
    const META: RuleMeta = RuleMeta {
        id: "PE-OVL-003",
        title: "Исполняемый или архивный заголовок в overlay",
        description: "Данные вне образа начинаются с сигнатуры другого файла: MZ, PE, ELF, \
                      ZIP, 7z или RAR. Это уже не «данные после секций», а второй файл, \
                      дописанный к образу. Загрузчик его не увидит, а извлечь и запустить \
                      может любой распаковщик — типичная схема доставки.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Overlay,
        family: "overlay-signature",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for OverlaySignature {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        for (label, region) in regions(ctx) {
            let Some(region) = region else {
                continue;
            };
            let Some(bytes) = region_bytes(ctx, region) else {
                continue;
            };
            let Some((signature, kind)) = SIGNATURES
                .iter()
                .find(|(signature, _)| bytes.starts_with(signature))
            else {
                continue;
            };

            out.push(
                Self::META
                    .finding(format!(
                        "Overlay ({label}) на {:#x} начинается с сигнатуры {kind}",
                        region.offset
                    ))
                    .with_evidence(
                        field("overlay.signature")
                            .at(region.offset)
                            .expected("данные без заголовка файла")
                            .actual(format!(
                                "{kind}: {}",
                                signature
                                    .iter()
                                    .map(|byte| format!("{byte:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            )),
                    ),
            );
        }
    }
}

/// `PE-OVL-004`: the overlay and the certificate table contradict each other.
pub struct CertificateConflict;

impl CertificateConflict {
    const META: RuleMeta = RuleMeta {
        id: "PE-OVL-004",
        title: "Конфликт overlay с таблицей сертификатов",
        description: "Таблица сертификатов выходит за конец файла или пересекается с данными \
                      вне образа. Спецификация требует, чтобы она лежала после секций и \
                      входила в файл целиком: подпись, которая обрезана или наложена на \
                      overlay, не проверяется, а данные под ней можно подменить, не меняя \
                      оглавление подписи.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Overlay,
        family: "overlay-certificate",
        profiles: SPEC_SECURITY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for CertificateConflict {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let Some((offset, size)) = certificate_directory(ctx) else {
            return;
        };
        let end = offset.saturating_add(size);
        let file_size = ctx.data.len() as u64;

        if end > file_size {
            out.push(
                Self::META
                    .finding(format!(
                        "Таблица сертификатов {offset:#x}..{end:#x} выходит за файл {file_size:#x}"
                    ))
                    .with_evidence(
                        field("directories[certificate].virtualAddress")
                            .expected(format!("offset + size <= {file_size:#x}"))
                            .actual(format!("{offset:#x} + {size:#x} = {end:#x}")),
                    ),
            );
            return;
        }

        for (label, region) in regions(ctx) {
            let Some(region) = region else {
                continue;
            };
            if offset >= region.end() || region.offset >= end {
                continue;
            }
            out.push(
                Self::META
                    .finding(format!(
                        "Таблица сертификатов {offset:#x}..{end:#x} пересекает overlay ({label}) \
                         {:#x}..{:#x}",
                        region.offset,
                        region.end()
                    ))
                    .with_evidence(
                        field("directories[certificate].size")
                            .at(region.offset)
                            .expected("сертификат вне данных overlay")
                            .actual(format!(
                                "certificate {offset:#x}..{end:#x}, overlay {:#x}..{:#x}",
                                region.offset,
                                region.end()
                            )),
                    ),
            );
        }
    }
}

/// `PE-OVL-005`: the overlay is most of the file.
pub struct HugeOverlay;

impl HugeOverlay {
    const META: RuleMeta = RuleMeta {
        id: "PE-OVL-005",
        title: "Огромный overlay",
        description: "Данные вне образа занимают больше половины файла и больше мегабайта. \
                      Образ при этом может быть крошечным: всё остальное — груз, который \
                      загрузчик не видит. Для инсталлятора это норма, для исполняемого файла \
                      с одной секцией — признак того, что полезная часть лежит в хвосте.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        category: Category::Overlay,
        family: "overlay-size",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for HugeOverlay {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let size = ctx.derived.overlay.total_size();
        let file_size = ctx.data.len() as u64;
        if size <= MIN_HUGE_SIZE || size.saturating_mul(2) <= file_size {
            return;
        }
        let offset = ctx
            .derived
            .overlay
            .leading
            .map(|region| region.offset)
            .or_else(|| ctx.derived.overlay.trailing.map(|region| region.offset))
            .unwrap_or(0);

        out.push(
            Self::META
                .finding(format!(
                    "Overlay {size} байт — {:.1}% файла размером {file_size} байт",
                    size as f64 * 100.0 / file_size.max(1) as f64
                ))
                .with_evidence(
                    field("metrics.overlay")
                        .at(offset)
                        .expected(format!("<= 50% файла или <= {MIN_HUGE_SIZE} байт"))
                        .actual(format!("{size} из {file_size} байт")),
                ),
        );
    }
}

/// `PE-OVL-006`: another image is embedded in the overlay.
pub struct NestedImage;

impl NestedImage {
    const META: RuleMeta = RuleMeta {
        id: "PE-OVL-006",
        title: "Вложенный PE в overlay",
        description: "В первых мегабайтах данных вне образа по ненулевому смещению найдена \
                      сигнатура PE или пара MZ с корректным e_lfanew и PE-заголовком. Это \
                      готовый исполняемый файл внутри файла: его достаточно вырезать, чтобы \
                      получить отдельный образ. Легитимные инсталляторы тоже так делают, \
                      поэтому находка требует контекста, но структурно это сокрытие.",
        severity: Severity::High,
        confidence: Confidence::High,
        category: Category::Overlay,
        family: "overlay-nested",
        profiles: SECURITY_ONLY,
        references: &[PE_SPEC, "materials/rules_catalog.md"],
        since: "0.1.0",
    };
}

impl Rule for NestedImage {
    fn meta(&self) -> &'static RuleMeta {
        &Self::META
    }

    fn evaluate(&self, ctx: &AnalysisContext<'_>, out: &mut Findings) {
        let mut budget = MAX_NESTED_SCAN;

        for (label, region) in regions(ctx) {
            let Some(region) = region else {
                continue;
            };
            if budget == 0 {
                break;
            }
            let Some(bytes) = region_bytes(ctx, region) else {
                continue;
            };
            let scanned = usize::try_from(region.size.min(budget)).unwrap_or(0);
            let Some(prefix) = bytes.get(..scanned) else {
                continue;
            };
            budget = budget.saturating_sub(prefix.len() as u64);

            let Some(relative) = nested_offset(prefix) else {
                continue;
            };
            out.push(
                Self::META
                    .finding(format!(
                        "В overlay ({label}) на {:#x} найден вложенный образ",
                        region.offset.saturating_add(relative as u64)
                    ))
                    .with_evidence(
                        field("overlay.nestedPe")
                            .at(region.offset.saturating_add(relative as u64))
                            .expected("нет исполняемого файла внутри overlay")
                            .actual(format!(
                                "смещение {relative:#x} внутри области {label}, размер области {}",
                                region.size
                            )),
                    ),
            );
            return;
        }
    }
}

/// Returns the first offset after `0` that starts a PE image.
///
/// A bare `PE\0\0` is enough: four specific bytes at a non-zero offset are not
/// a coincidence. The `MZ` form additionally requires a plausible `e_lfanew`
/// and a signature there, so an accidental `MZ` in compressed data does not
/// fire.
fn nested_offset(bytes: &[u8]) -> Option<usize> {
    let mut index = 1;
    while index < bytes.len() {
        let Some(rest) = bytes.get(index..) else {
            break;
        };
        if rest.starts_with(&PE_SIGNATURE) || (rest.starts_with(b"MZ") && has_pe_header(rest)) {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Returns `true` if `mz` carries a PE header at a plausible `e_lfanew`.
fn has_pe_header(mz: &[u8]) -> bool {
    let Some(raw) = mz
        .get(0x3C..0x40)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
    else {
        return false;
    };
    let lfanew = u32::from_le_bytes(raw) as usize;
    if !(0x40..=0x1000).contains(&lfanew) {
        return false;
    }
    let Some(signature) = lfanew
        .checked_add(PE_SIGNATURE.len())
        .and_then(|end| mz.get(lfanew..end))
    else {
        return false;
    };
    signature == PE_SIGNATURE
}

static PRESENT: OverlayPresent = OverlayPresent;
static ENTROPY: OverlayEntropy = OverlayEntropy;
static SIGNATURE: OverlaySignature = OverlaySignature;
static CERTIFICATE: CertificateConflict = CertificateConflict;
static HUGE: HugeOverlay = HugeOverlay;
static NESTED: NestedImage = NestedImage;

/// Every overlay rule, in registry order.
pub(crate) static RULES: &[&dyn Rule] =
    &[&PRESENT, &ENTROPY, &SIGNATURE, &CERTIFICATE, &HUGE, &NESTED];

#[cfg(test)]
mod tests {
    use super::RULES;
    use crate::analysis::rules::test_support;
    use crate::pe::optional;
    use crate::testutil::PeBuilder;

    /// Runs every overlay rule over `bytes` and returns the identifiers that fired.
    fn run_all(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in RULES {
            let findings = test_support::run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    /// Writes the certificate directory entry.
    fn set_certificate(builder: &mut PeBuilder, offset: u32, size: u32) {
        let entry = builder.directories_offset()
            + optional::DIRECTORY_SECURITY as usize * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, offset));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Appends `tail` to the default image.
    fn image_with_tail(tail: &[u8]) -> Vec<u8> {
        let mut bytes = PeBuilder::pe32().into_bytes();
        bytes.extend_from_slice(tail);
        bytes
    }

    /// Returns `size` bytes cycling through all 256 values.
    fn random_bytes(size: usize) -> Vec<u8> {
        (0..size).map(|index| (index % 256) as u8).collect()
    }

    #[test]
    fn a_plain_image_has_no_overlay_findings() {
        assert!(run_all(PeBuilder::pe32().bytes()).is_empty());
    }

    #[test]
    fn any_overlay_is_pe_ovl_001() {
        let ids = run_all(&image_with_tail(&[0xCC; 0x100]));
        assert_eq!(ids, ["PE-OVL-001"]);
    }

    #[test]
    fn a_high_entropy_overlay_is_pe_ovl_002() {
        let ids = run_all(&image_with_tail(&random_bytes(4096)));
        assert!(ids.contains(&"PE-OVL-002"), "{ids:?}");
    }

    #[test]
    fn a_small_overlay_is_not_measured_for_entropy() {
        let ids = run_all(&image_with_tail(&random_bytes(512)));
        assert!(!ids.contains(&"PE-OVL-002"), "{ids:?}");
    }

    #[test]
    fn a_zip_header_is_pe_ovl_003() {
        let ids = run_all(&image_with_tail(b"PK\x03\x04rest of the archive"));
        assert!(ids.contains(&"PE-OVL-003"), "{ids:?}");
    }

    #[test]
    fn an_mz_header_is_pe_ovl_003() {
        let ids = run_all(&image_with_tail(b"MZ\x90\x00stub"));
        assert!(ids.contains(&"PE-OVL-003"), "{ids:?}");
    }

    #[test]
    fn a_certificate_past_the_end_is_pe_ovl_004() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0x400, 0x1000);
        let ids = run_all(builder.bytes());
        assert!(ids.contains(&"PE-OVL-004"), "{ids:?}");
    }

    #[test]
    fn a_certificate_overlapping_the_overlay_is_pe_ovl_004() {
        // The certificate starts inside the image and ends inside the overlay,
        // so the overlay partition cannot subtract it.
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0x300, 0x200);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x600, 0xCC);

        let ids = run_all(&bytes);
        assert!(ids.contains(&"PE-OVL-004"), "{ids:?}");
    }

    #[test]
    fn a_certificate_at_the_end_is_not_pe_ovl_004() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0x400, 0x100);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x500, 0xCC);

        assert!(!run_all(&bytes).contains(&"PE-OVL-004"));
    }

    #[test]
    fn an_overlay_larger_than_half_the_file_is_pe_ovl_005() {
        let ids = run_all(&image_with_tail(&vec![0xCC; 0x100000 + 0x800]));
        assert!(ids.contains(&"PE-OVL-005"), "{ids:?}");
    }

    #[test]
    fn a_small_share_is_not_pe_ovl_005() {
        let ids = run_all(&image_with_tail(&vec![0xCC; 0x100000]));
        assert!(!ids.contains(&"PE-OVL-005"), "{ids:?}");
    }

    #[test]
    fn an_embedded_image_is_pe_ovl_006() {
        let mut tail = vec![0x90; 0x40];
        let mut embedded = PeBuilder::pe32().into_bytes();
        // Give the embedded image a valid e_lfanew relative to its own start.
        tail.append(&mut embedded);
        let ids = run_all(&image_with_tail(&tail));
        assert!(ids.contains(&"PE-OVL-006"), "{ids:?}");
    }

    #[test]
    fn a_bare_pe_signature_is_pe_ovl_006() {
        let mut tail = vec![0x90; 0x40];
        tail.extend_from_slice(b"PE\0\0");
        tail.extend_from_slice(&[0u8; 16]);
        let ids = run_all(&image_with_tail(&tail));
        assert!(ids.contains(&"PE-OVL-006"), "{ids:?}");
    }

    #[test]
    fn a_signature_at_the_overlay_start_is_not_pe_ovl_006() {
        // Offset zero is the overlay's own start and belongs to PE-OVL-003.
        let ids = run_all(&image_with_tail(b"MZ\x90\x00stub"));
        assert!(!ids.contains(&"PE-OVL-006"), "{ids:?}");
    }

    #[test]
    fn a_short_overlay_is_not_scanned_for_a_nested_image() {
        let ids = run_all(&image_with_tail(&[0x90; 8]));
        assert!(!ids.contains(&"PE-OVL-006"), "{ids:?}");
    }
}
