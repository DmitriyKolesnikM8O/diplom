//! Calibration policy shared by the corpus test and the experiment tool.
//!
//! A structural finding on a shipped Windows image is treated as a false
//! positive unless it belongs to one of the documented cases below. The list
//! lives in the library so `tests/system_corpus.rs` and `cargo xtask
//! experiment` compute the same number instead of drifting apart.
//!
//! Every entry was verified by hand; the rationale is in the corpus test and in
//! `docs/experiments/2026-12-03-phase8-directories-corpus.md`.

/// Structural rule IDs that are known to describe the sample rather than a
/// defect of the analyzer.
pub const DOCUMENTED_SYSTEM_FINDINGS: &[&str] = &[
    // A stale checksum stored by the build, not altered afterwards.
    "PE-OPT-008",
    // A Rich key that does not validate while the entries decode to plausible
    // build numbers.
    "PE-RICH-001",
    // A CodeView PDB without a Rich header: the image was relinked or stripped.
    "PE-RICH-003",
    // Memory-write plus remote-thread imports: this is how debuggers work.
    "PE-IMP-005",
    // TLS callbacks are a runtime mechanism, not a verdict.
    "PE-TLS-001",
    // Absolute PDB paths that record the build agent layout.
    "PE-DBG-002",
];

/// Returns `true` when a structural finding on a system image is documented.
///
/// Overlay findings are all accepted: an installer legitimately carries an
/// appended payload, and the overlay rules are descriptive by design.
#[must_use]
pub fn is_documented_system_finding(id: &str) -> bool {
    DOCUMENTED_SYSTEM_FINDINGS.contains(&id) || id.starts_with("PE-OVL-")
}

/// Returns `true` when the finding is a structural rule rather than a
/// measurement of byte distribution.
///
/// `PE-RES-002` measures payload entropy exactly like `PE-ENT-*` measures
/// section, file and window entropy, so it belongs on the measurement side: a
/// compressed icon is not a conformance defect, and counting it as one inflates
/// both the false-positive rate and the score.
#[must_use]
pub fn is_structural(id: &str) -> bool {
    !(id.starts_with("PE-ENT-") || id == "PE-RES-002")
}
