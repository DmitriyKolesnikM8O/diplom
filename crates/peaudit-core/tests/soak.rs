//! Long-running stability soak.
//!
//! This is the substitute for a nightly fuzzing campaign the roadmap allows
//! when a fuzzer does not fit the machine: one million mutated inputs, run in
//! release, each analyzed by the full pipeline. A panic, an out-of-bounds read
//! or a report that violates the contract fails the test.
//!
//! It is `#[ignore]`d because it takes minutes in debug and should not slow the
//! normal suite down. Run it explicitly:
//!
//! ```text
//! cargo test -p peaudit-core --release --test soak -- --ignored --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Instant;

use peaudit_core::analysis::{AnalysisOptions, analyze};
use peaudit_core::hash::HashSelection;
use peaudit_core::testutil::PeBuilder;

/// Number of cases. The roadmap asks for a million inputs when a fuzzer is not
/// available; hashes are disabled because they do not affect parser stability
/// and would only add a full pass per case.
const CASES: u64 = 1_000_000;

/// SplitMix64: deterministic, tiny and good enough to shuffle bytes.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut value = *state;
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

/// Builds one case: either a truncation of a valid image with byte flips, or a
/// short random buffer. Both shapes appear in real malformed samples.
fn mutate(original: &[u8], state: &mut u64) -> Vec<u8> {
    let roll = next(state) % 16;

    if roll == 0 {
        let length = (next(state) % 4096) as usize;
        let mut bytes = vec![0u8; length];
        for byte in &mut bytes {
            *byte = (next(state) & 0xFF) as u8;
        }
        return bytes;
    }

    let mut bytes = original.to_vec();
    let length = (next(state) as usize) % (original.len() + 1);
    bytes.truncate(length);

    let edits = 1 + next(state) % 8;
    for _ in 0..edits {
        if bytes.is_empty() {
            break;
        }
        let index = (next(state) as usize) % bytes.len();
        bytes[index] = (next(state) & 0xFF) as u8;
    }

    bytes
}

#[test]
#[ignore = "one million cases; run in release with --ignored"]
fn a_million_mutated_inputs_never_panic() {
    let original = PeBuilder::pe32().into_bytes();
    let options = AnalysisOptions {
        limits: peaudit_core::limits::Limits::default(),
        hashes: HashSelection::NONE,
    };

    let started = Instant::now();
    let mut state = 0x5EED_1234_ABCD_9876_u64;

    for case in 0..CASES {
        let bytes = mutate(&original, &mut state);
        let report = analyze(&bytes, &options);

        assert_eq!(
            report.file.size,
            bytes.len() as u64,
            "case {case}: the report describes another input"
        );
        assert!(
            matches!(report.parse.status, "failed" | "partial" | "complete"),
            "case {case}: unexpected status {}",
            report.parse.status
        );
        assert_eq!(
            report.verdicts.is_none(),
            report.parse.status == "failed",
            "case {case}: verdicts and parse status disagree"
        );
    }

    println!("{CASES} cases in {:.1} s", started.elapsed().as_secs_f64());
}
