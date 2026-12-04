//! Property tests for the whole pipeline.
//!
//! The unit tests next to each parser check specific fields and specific
//! diagnostics. These tests ask a different question: for an arbitrary byte
//! string, or for a mutation of a valid image, does `analyze` always return a
//! report that satisfies the public contract, without panicking and without
//! allocating a model larger than the input justifies?
//!
//! The contract checked here is the one a consumer relies on:
//!
//! - the report describes the bytes it was given (`file.size`);
//! - `parse.status` is one of the three documented values;
//! - verdicts exist exactly when the headers were read (ADR-0006);
//! - every score is in `0..=100`;
//! - findings are sorted and unique, and every id is registered.
//!
//! Test code may unwrap: a failed assertion is the intended outcome here.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;

use peaudit_core::analysis::registry;
use peaudit_core::analysis::{AnalysisOptions, analyze};
use peaudit_core::report::Report;
use peaudit_core::testutil::PeBuilder;
use proptest::prelude::*;

/// Analyzes with the default options, the way a library caller would.
fn scan(bytes: &[u8]) -> Report {
    analyze(bytes, &AnalysisOptions::default())
}

/// Asserts every invariant that must hold for any input.
fn assert_report_contract(bytes: &[u8], report: &Report) {
    assert_eq!(report.schema_version, "1.4");
    assert_eq!(report.file.size, bytes.len() as u64);

    assert!(
        matches!(report.parse.status, "failed" | "partial" | "complete"),
        "unexpected parse status: {}",
        report.parse.status
    );

    // ADR-0006: nothing is judged when the headers were not read.
    assert_eq!(
        report.verdicts.is_none(),
        report.parse.status == "failed",
        "verdicts must be absent exactly when parsing failed"
    );

    if let Some(verdicts) = &report.verdicts {
        for verdict in [verdicts.spec, verdicts.loader, verdicts.security] {
            assert!(verdict.score <= 100, "score above 100: {}", verdict.score);
        }
    }

    let mut seen = HashSet::new();
    for finding in &report.findings {
        assert!(
            registry::rules()
                .iter()
                .any(|rule| rule.meta().id == finding.id),
            "unregistered rule id: {}",
            finding.id
        );
        assert!(
            seen.insert((finding.id, finding.message.as_str())),
            "duplicate finding: {} / {}",
            finding.id,
            finding.message
        );
    }

    for pair in report.findings.windows(2) {
        let (first, second) = (&pair[0], &pair[1]);
        let ordered = first.severity > second.severity
            || (first.severity == second.severity && first.id <= second.id);
        assert!(
            ordered,
            "findings are out of order: {} then {}",
            first.id, second.id
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Arbitrary bytes, including empty and header-less inputs.
    #[test]
    fn arbitrary_bytes_always_produce_a_valid_report(bytes in prop::collection::vec(any::<u8>(), 0..8192)) {
        let report = scan(&bytes);
        assert_report_contract(&bytes, &report);
    }

    /// Byte flips, field substitutions and truncation of a valid PE reach much
    /// deeper into the parser than random bytes do.
    #[test]
    fn mutated_images_always_produce_a_valid_report(
        edits in prop::collection::vec((0usize..0x400, any::<u8>()), 1..8),
        truncate_at in prop::option::of(0usize..0x400),
    ) {
        let mut bytes = PeBuilder::pe32().into_bytes();
        for (offset, value) in edits {
            if let Some(byte) = bytes.get_mut(offset) {
                *byte = value;
            }
        }
        if let Some(length) = truncate_at {
            bytes.truncate(length);
        }

        let report = scan(&bytes);
        assert_report_contract(&bytes, &report);
    }

    /// Every prefix of a valid image is a separate partial file.
    #[test]
    fn prefixes_always_produce_a_valid_report(limit in 0usize..0x400) {
        let bytes = PeBuilder::pe32().into_bytes();
        let prefix = &bytes[..limit.min(bytes.len())];
        let report = scan(prefix);
        assert_report_contract(prefix, &report);
    }
}

/// Two runs over the same bytes must be byte-identical: no timestamps, no hash
/// map ordering, no rule state.
#[test]
fn analysis_is_deterministic() {
    let bytes = PeBuilder::pe32().into_bytes();
    let first = serde_json::to_string(&scan(&bytes)).expect("report serializes");
    let second = serde_json::to_string(&scan(&bytes)).expect("report serializes");
    assert_eq!(first, second);
}

/// The model must never claim more sections than the input can hold, even when
/// the COFF header declares a huge number.
#[test]
fn a_huge_section_count_does_not_create_a_huge_model() {
    use peaudit_core::pe::coff;

    let mut builder = PeBuilder::pe32();
    let offset = builder.coff_offset() + coff::NUMBER_OF_SECTIONS_OFFSET;
    assert!(builder.patch_u16(offset, u16::MAX));

    let bytes = builder.into_bytes();
    let report = scan(&bytes);
    assert_report_contract(&bytes, &report);
    assert!(
        report
            .parse
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "limit.exceeded"),
        "the safety cap must be reported as a diagnostic"
    );
}

/// A section may declare four gigabytes of raw data in a one-kilobyte file.
/// The parser must keep the declared value and let the rule report it, not try
/// to allocate or read that range.
#[test]
fn a_giant_raw_size_is_reported_not_allocated() {
    use peaudit_core::pe::section;

    let mut builder = PeBuilder::pe32();
    let entry = builder.sections_offset();
    assert!(builder.patch_u32(entry + section::VIRTUAL_SIZE_OFFSET, u32::MAX));
    assert!(builder.patch_u32(entry + section::SIZE_OF_RAW_DATA_OFFSET, u32::MAX));

    let bytes = builder.into_bytes();
    let report = scan(&bytes);
    assert_report_contract(&bytes, &report);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "PE-SEC-001"),
        "the impossible raw range must be reported"
    );
}
