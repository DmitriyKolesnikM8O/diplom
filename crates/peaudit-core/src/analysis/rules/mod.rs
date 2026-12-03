//! The rules that ship with `peaudit`.
//!
//! Each module covers one structure: COFF header, optional header, section
//! table, import and export directories, resource tree, TLS and debug
//! directories, attribute certificate table, Rich header, overlay and
//! byte-distribution measurements. Rules are independent functions over
//! [`crate::analysis::rule::AnalysisContext`] and never read each other's
//! output.
//!
//! A rule must not repeat a parser diagnostic (ADR-0005). Conditions the parser
//! already reports — a missing `MZ`, a mismatched optional header size, an
//! unknown magic, more than sixteen data directories — are therefore not
//! implemented as rules, even though `materials/rules_catalog.md` lists them.

pub mod certificate;
pub mod coff;
pub mod debug;
pub mod entropy;
pub mod exports;
pub mod imports;
pub mod optional;
pub mod overlay;
pub mod resources;
pub mod rich;
pub mod section;
pub mod tls;

use crate::analysis::registry;
use crate::pe::SectionHeader;

/// The normative description of the PE format.
pub const PE_SPEC: &str = "https://learn.microsoft.com/windows/win32/debug/pe-format";

/// Number of path characters shown in a finding before it is elided.
const MAX_PATH_DISPLAY: usize = 120;

/// Renders a file path for a message without letting a hostile length through.
///
/// The path is read from the file, so a malformed or enormous string must not
/// reach the message verbatim. Invalid UTF-8 is replaced rather than rejected:
/// the point is to show the bytes, not to validate the encoding.
pub(crate) fn display_path(path: &[u8]) -> String {
    let text = String::from_utf8_lossy(path);
    let mut out: String = text.chars().take(MAX_PATH_DISPLAY).collect();
    if text.chars().count() > MAX_PATH_DISPLAY {
        out.push('…');
    }
    out
}

/// Returns the virtual span a section occupies once mapped.
///
/// The loader maps `max(VirtualSize, SizeOfRawData)` bytes, so an RVA in the
/// raw-only tail is still reachable even when `VirtualSize` is smaller. Rules
/// that judge reachability or overlap must use this span, not `VirtualSize`
/// alone, or they would contradict [`crate::pe::RvaStrategy::Loader`].
pub(crate) fn mapped_span(section: &SectionHeader) -> (u64, u64) {
    let start = u64::from(section.virtual_address);
    let size = u64::from(section.virtual_size.max(section.size_of_raw_data));
    (start, start.saturating_add(size))
}

/// Renders `docs/rules.md`.
///
/// The output is a pure function of the rule registry, which makes it testable:
/// the repository keeps the generated file under version control and a test
/// fails when it drifts from [`markdown`].
#[must_use]
pub fn markdown() -> String {
    use core::fmt::Write as _;

    let rules = registry::rules();
    let mut out = String::new();

    out.push_str("# Правила `peaudit`\n\n");
    out.push_str(
        "> Файл сгенерирован командой `cargo xtask rules-doc`. \
         Не редактировать вручную.\n\
         > Источник — `RuleMeta` каждого правила в \
         `crates/peaudit-core/src/analysis/rules/`.\n\
         > Каталог-бэклог (что ещё планируется) — `materials/rules_catalog.md`.\n\n",
    );
    let _ = writeln!(out, "Всего правил: {}.\n", rules.len());

    out.push_str("| ID | Severity | Confidence | Profiles | Правило |\n");
    out.push_str("|---|---|---|---|---|\n");
    for rule in rules {
        let meta = rule.meta();
        let profiles = meta
            .profiles
            .iter()
            .map(|profile| profile.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} |",
            meta.id,
            meta.severity.as_str(),
            meta.confidence.as_str(),
            profiles,
            meta.title
        );
    }

    for rule in rules {
        let meta = rule.meta();
        out.push('\n');
        let _ = writeln!(out, "## {} — {}", meta.id, meta.title);
        out.push('\n');
        let _ = writeln!(out, "- **Severity:** {}", meta.severity.as_str());
        let _ = writeln!(out, "- **Confidence:** {}", meta.confidence.as_str());
        let _ = writeln!(out, "- **Category:** {}", meta.category.as_str());
        let _ = writeln!(out, "- **Since:** {}", meta.since);
        if !meta.references.is_empty() {
            let _ = writeln!(out, "- **References:** {}", meta.references.join(", "));
        }
        out.push('\n');
        out.push_str(meta.description);
        out.push('\n');
    }

    out
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::analysis::rule::{AnalysisContext, Findings, Rule};
    use crate::derived::Derived;
    use crate::limits::Limits;
    use crate::pe::PeFile;
    use crate::testutil::PeBuilder;

    /// Runs one rule over a builder fixture.
    pub fn run(rule: &dyn Rule, builder: &PeBuilder) -> Findings {
        run_bytes(rule, builder.bytes())
    }

    /// Runs several rules over the same bytes and returns the identifiers that
    /// fired, in registry order.
    pub fn run_all(rules: &[&dyn Rule], bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for rule in rules {
            let findings = run_bytes(*rule, bytes);
            ids.extend(findings.as_slice().iter().map(|finding| finding.id));
        }
        ids
    }

    /// Runs one rule over raw bytes.
    pub fn run_bytes(rule: &dyn Rule, bytes: &[u8]) -> Findings {
        let file = PeFile::parse(bytes, &Limits::default());
        let derived = Derived::compute(bytes, &file, &Limits::default());
        let ctx = AnalysisContext {
            data: bytes,
            file: &file,
            derived: &derived,
        };
        let mut out = Findings::new();
        rule.evaluate(&ctx, &mut out);
        out
    }
}

/// Cross-module tests: one structural defect, one expected set of findings.
///
/// Rules live in separate modules but share one registry, so a condition covered
/// by two modules would score the same defect twice. These fixtures run the
/// whole registry and compare the complete set of identifiers, which catches a
/// duplicate even when both rules use different wording.
#[cfg(test)]
mod interactions {
    use super::{registry, test_support};
    use crate::pe::cert::{
        WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA, WIN_CERTIFICATE_HEADER_SIZE,
    };
    use crate::pe::{coff, optional};
    use crate::testutil::PeBuilder;

    /// `ImageBase` of a `PeBuilder` image.
    const IMAGE_BASE: u32 = 0x0040_0000;

    /// File offset of the only section's raw data.
    const RAW: usize = 0x200;

    /// `AddressOfCallBacks` offset inside `IMAGE_TLS_DIRECTORY32`.
    const CALLBACKS_FIELD32: usize = 12;

    /// A builder that does not claim an executable image.
    ///
    /// The default fixture is a user-mode EXE without imports, which is
    /// `PE-IMP-004` by design. These tests are about directory layout, so the
    /// flag is cleared to keep the expected set focused.
    fn image() -> PeBuilder {
        let mut builder = PeBuilder::pe32();
        let offset = builder.coff_offset() + coff::CHARACTERISTICS_OFFSET;
        assert!(builder.patch_u16(offset, coff::FILE_32BIT_MACHINE));
        builder
    }

    /// Runs every registered rule and returns the sorted identifiers that fired.
    fn run(bytes: &[u8]) -> Vec<&'static str> {
        let mut ids = test_support::run_all(registry::rules(), bytes);
        ids.sort_unstable();
        ids
    }

    /// Patches the certificate directory entry (index 4).
    fn set_certificate(builder: &mut PeBuilder, offset: u32, size: u32) {
        let entry = builder.directories_offset()
            + optional::DIRECTORY_SECURITY as usize * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, offset));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes one `WIN_CERTIFICATE` header at `offset`.
    #[allow(clippy::indexing_slicing)] // the fixture asserts the range first
    fn write_record(bytes: &mut [u8], offset: usize, length: u32) {
        let end = offset + WIN_CERTIFICATE_HEADER_SIZE;
        assert!(end <= bytes.len());
        bytes[offset..offset + 4].copy_from_slice(&length.to_le_bytes());
        bytes[offset + 4..offset + 6].copy_from_slice(&WIN_CERT_REVISION_2_0.to_le_bytes());
        bytes[offset + 6..offset + 8]
            .copy_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
    }

    /// Returns the image followed by `size` zero bytes.
    fn with_tail(builder: PeBuilder, size: usize) -> Vec<u8> {
        let mut bytes = builder.into_bytes();
        bytes.resize(bytes.len() + size, 0);
        bytes
    }

    #[test]
    fn a_plain_image_is_clean() {
        assert!(run(image().bytes()).is_empty());
    }

    #[test]
    fn a_certificate_past_the_end_is_only_pe_cert_001() {
        let mut builder = image();
        set_certificate(&mut builder, 0x1000, 0x20);

        assert_eq!(run(builder.bytes()), ["PE-CERT-001"]);
    }

    #[test]
    fn data_after_the_certificate_is_only_pe_cert_002() {
        // The trailing bytes are an overlay region too, but the judgement about
        // them belongs to the certificate rules; PE-OVL-001 stays quiet.
        let mut builder = image();
        set_certificate(&mut builder, 0x400, 0x10);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x410, 0);
        write_record(&mut bytes, 0x400, 0x10);
        bytes.resize(0x420, 0xAA);

        assert_eq!(run(&bytes), ["PE-CERT-002"]);
    }

    #[test]
    fn a_certificate_inside_a_section_is_only_pe_cert_004() {
        let mut builder = image();
        set_certificate(&mut builder, 0x300, 0x20);
        let mut bytes = builder.into_bytes();
        write_record(&mut bytes, 0x300, 0x20);

        assert_eq!(run(&bytes), ["PE-CERT-004"]);
    }

    #[test]
    fn a_valid_certificate_at_the_end_is_clean() {
        let mut builder = image();
        set_certificate(&mut builder, 0x400, 0x10);
        let mut bytes = with_tail(builder, 0x10);
        write_record(&mut bytes, 0x400, 0x10);

        assert!(run(&bytes).is_empty());
    }

    #[test]
    fn an_unmapped_callback_array_is_only_pe_tls_002() {
        // The array cannot be read, so there is no callback to judge and
        // PE-TLS-004 (unterminated list) must not add a second finding.
        let mut builder = image();
        let entry = builder.directories_offset()
            + optional::DIRECTORY_TLS as usize * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, 0x1000));
        assert!(builder.patch_u32(entry + 4, 24));

        let mut directory = [0u8; 24];
        directory[CALLBACKS_FIELD32..CALLBACKS_FIELD32 + 4]
            .copy_from_slice(&(IMAGE_BASE + 0x9000).to_le_bytes());
        assert!(builder.patch_bytes(RAW, &directory));

        assert_eq!(run(builder.bytes()), ["PE-TLS-002"]);
    }
}
