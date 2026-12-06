//! Shannon entropy and sliding-window profiles.
//!
//! Entropy is a structural signal, not a verdict: packed or encrypted data has
//! high entropy, but so do legitimate compressed resources. Rules interpret the
//! numbers; this module only measures them.
//!
//! The sliding window is incremental: adding and removing one byte updates the
//! `Σ c·log₂c` term in constant time, so a full pass over a 10 MiB file costs
//! one log₂ per byte rather than 256.

/// Entropy value, in bits per byte, at or above which a region is considered
/// packed or encrypted.
///
/// One number for the whole analyzer: the per-section `high` flag in the report
/// and the thresholds of `PE-ENT-001`/`PE-ENT-002` must agree, otherwise a
/// consumer sees `high: true` and no finding. The overlay threshold is separate
/// (`PE-OVL-002`): it measures a different region and answers a different
/// question.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

/// Entropy at or above which a single sliding window is a spike.
///
/// Higher than [`HIGH_ENTROPY_THRESHOLD`] on purpose: a 4 KiB window of ordinary
/// code can reach 7.2 by chance, while 7.8 over four kilobytes means the bytes
/// are actually uniform.
pub const WINDOW_SPIKE_THRESHOLD: f64 = 7.8;

/// Entropy at or below which data looks plainly structured.
///
/// Used to tell "packed code next to ordinary data" from "everything packed".
pub const PLAIN_DATA_THRESHOLD: f64 = 5.0;

/// Share of zero bytes above which a code section carries no code.
pub const EMPTY_CODE_RATIO: f64 = 0.9;

/// Shannon entropy of `data`, in bits per byte.
///
/// Returns `0.0` for an empty input and for a buffer of identical bytes.
/// The maximum, `8.0`, is reached when all 256 byte values occur equally often.
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    // `u32` is enough for the 512 MiB the parser accepts, and a direct index is
    // safe: a byte is always a valid index into 256 counters.
    let mut counts = [0u32; 256];
    #[allow(clippy::indexing_slicing)]
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }

    entropy_from_counts(&counts, data.len())
}

/// Shannon entropy of the concatenation of `regions`, in bits per byte.
///
/// Used where a structure is split in the file but has to be judged as one
/// blob: the overlay before and after the certificate table, for example.
/// Counting is done once over all regions, so the result is the entropy of the
/// joined bytes without allocating them.
#[must_use]
pub fn shannon_entropy_regions(regions: &[&[u8]]) -> f64 {
    let mut counts = [0u32; 256];
    let mut len = 0usize;
    for region in regions {
        #[allow(clippy::indexing_slicing)]
        for &byte in *region {
            counts[usize::from(byte)] += 1;
        }
        len = len.saturating_add(region.len());
    }

    if len == 0 {
        return 0.0;
    }

    entropy_from_counts(&counts, len)
}

/// Highest-entropy window found in a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct WindowMax {
    /// Entropy of the best window, in bits per byte.
    pub entropy: f64,
    /// Offset of the first window with [`WindowMax::entropy`].
    pub offset: usize,
    /// Number of windows evaluated.
    pub windows: usize,
}

/// Returns the highest-entropy window of `window_size` bytes inside `data`.
///
/// [`None`] when windows are disabled or `data` is shorter than one window.
///
/// The pass is the same incremental one as [`EntropyProfile::compute`], but only
/// the maximum is kept. Callers that need an answer for a region — the entropy
/// of code, for example — pass that region instead of scanning the whole file
/// and then filtering by offset: a spike outside the region would otherwise mask
/// the spike inside it.
#[must_use]
pub fn max_window(data: &[u8], window_size: usize) -> Option<WindowMax> {
    if window_size == 0 || data.len() < window_size {
        return None;
    }

    let windows = data.len() - window_size + 1;
    let mut state = WindowState::new(window_size);
    if let Some(first) = data.get(..window_size) {
        for &byte in first {
            state.add(byte);
        }
    }

    let mut best = WindowMax {
        entropy: state.entropy(),
        offset: 0,
        windows,
    };

    let incoming = data.get(window_size..).unwrap_or_default();
    for (index, (&outgoing, &incoming)) in data.iter().zip(incoming).enumerate() {
        state.step(outgoing, incoming);

        let entropy = state.entropy();
        if entropy > best.entropy {
            best.entropy = entropy;
            best.offset = index.saturating_add(1);
        }
    }

    Some(best)
}

/// Entropy summary of one buffer.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct EntropyProfile {
    /// Entropy of the whole buffer, in bits per byte.
    pub overall: f64,
    /// Highest entropy observed in any window; `0.0` if no window was evaluated.
    pub max_window: f64,
    /// Offset of the first window with [`EntropyProfile::max_window`].
    pub max_window_offset: usize,
    /// Number of windows whose entropy is at or above the threshold.
    pub windows_above_threshold: usize,
    /// Number of windows evaluated.
    pub windows: usize,
    /// Window size used for the profile; `0` means windows were disabled.
    pub window_size: usize,
}

impl EntropyProfile {
    /// Computes the overall entropy and a sliding-window profile.
    ///
    /// Windows are evaluated only when `window_size` is non-zero and does not
    /// exceed the input length. A window is counted as high-entropy when its
    /// value is greater than or equal to `threshold`.
    #[must_use]
    pub fn compute(data: &[u8], window_size: usize, threshold: f64) -> Self {
        let overall = shannon_entropy(data);

        if window_size == 0 || data.len() < window_size {
            return Self {
                overall,
                max_window: 0.0,
                max_window_offset: 0,
                windows_above_threshold: 0,
                windows: 0,
                window_size,
            };
        }

        let windows = data.len() - window_size + 1;
        let mut state = WindowState::new(window_size);

        if let Some(first) = data.get(..window_size) {
            for &byte in first {
                state.add(byte);
            }
        }

        let mut max_window = state.entropy();
        let mut max_window_offset = 0;
        let mut windows_above_threshold = usize::from(max_window >= threshold);

        let incoming = data.get(window_size..).unwrap_or_default();
        for (index, (&outgoing, &incoming)) in data.iter().zip(incoming).enumerate() {
            state.step(outgoing, incoming);

            let entropy = state.entropy();
            if entropy > max_window {
                max_window = entropy;
                max_window_offset = index.saturating_add(1);
            }
            if entropy >= threshold {
                windows_above_threshold = windows_above_threshold.saturating_add(1);
            }
        }

        Self {
            overall,
            max_window,
            max_window_offset,
            windows_above_threshold,
            windows,
            window_size,
        }
    }

    /// Returns `true` if the overall entropy is at or above
    /// [`HIGH_ENTROPY_THRESHOLD`].
    #[must_use]
    pub fn is_high_entropy(&self) -> bool {
        self.overall >= HIGH_ENTROPY_THRESHOLD
    }
}

/// Sliding-window profile plus the highest-entropy window inside each region.
///
/// `regions` are `[start, end)` ranges of `data`, sorted by start and
/// non-overlapping. A window is charged to a region only when it lies entirely
/// inside it, so the result for one region matches [`max_window`] over that
/// slice. One scan produces both answers: the file-wide profile a global rule
/// needs and the per-region maximum a code rule needs.
///
/// The caller must fall back to separate passes when regions overlap: a single
/// scan cannot attribute one window to several regions without extra
/// bookkeeping, and overlapping section headers are exactly the malformed case
/// where the simpler two-pass answer is cheap enough.
#[must_use]
pub(crate) fn profile_with_regions(
    data: &[u8],
    window_size: usize,
    threshold: f64,
    regions: &[(usize, usize)],
) -> (EntropyProfile, Vec<Option<WindowMax>>) {
    let mut region_max = vec![None; regions.len()];

    if window_size == 0 || data.len() < window_size {
        return (
            EntropyProfile {
                overall: shannon_entropy(data),
                max_window: 0.0,
                max_window_offset: 0,
                windows_above_threshold: 0,
                windows: 0,
                window_size,
            },
            region_max,
        );
    }

    // The profile's `overall` is the entropy of the same bytes the window pass
    // walks: the first window plus every byte that enters afterwards. Counting
    // them here costs one increment per byte and saves a second full pass.
    let mut totals = [0u32; 256];
    let windows = data.len() - window_size + 1;
    let mut state = WindowState::new(window_size);
    if let Some(first) = data.get(..window_size) {
        for &byte in first {
            state.add(byte);
            if let Some(slot) = totals.get_mut(usize::from(byte)) {
                *slot = slot.saturating_add(1);
            }
        }
    }

    let mut max_window = state.entropy();
    let mut max_window_offset = 0;
    let mut windows_above_threshold = usize::from(max_window >= threshold);
    let mut cursor = 0usize;
    record_region(
        regions,
        &mut region_max,
        &mut cursor,
        0,
        window_size,
        max_window,
    );

    let incoming = data.get(window_size..).unwrap_or_default();
    for (index, (&outgoing, &incoming)) in data.iter().zip(incoming).enumerate() {
        state.step(outgoing, incoming);
        if let Some(slot) = totals.get_mut(usize::from(incoming)) {
            *slot = slot.saturating_add(1);
        }

        let offset = index.saturating_add(1);
        let entropy = state.entropy();
        if entropy > max_window {
            max_window = entropy;
            max_window_offset = offset;
        }
        if entropy >= threshold {
            windows_above_threshold = windows_above_threshold.saturating_add(1);
        }
        record_region(
            regions,
            &mut region_max,
            &mut cursor,
            offset,
            window_size,
            entropy,
        );
    }

    (
        EntropyProfile {
            overall: entropy_from_counts(&totals, data.len()),
            max_window,
            max_window_offset,
            windows_above_threshold,
            windows,
            window_size,
        },
        region_max,
    )
}

/// Charges one window to the region that contains it, if any.
fn record_region(
    regions: &[(usize, usize)],
    region_max: &mut [Option<WindowMax>],
    cursor: &mut usize,
    offset: usize,
    window_size: usize,
    entropy: f64,
) {
    // Regions are sorted and disjoint, so the cursor only moves forward: once a
    // region ends, no later window can belong to it.
    while let Some(&(_, end)) = regions.get(*cursor) {
        if end <= offset {
            *cursor = cursor.saturating_add(1);
        } else {
            break;
        }
    }
    let Some(&(start, end)) = regions.get(*cursor) else {
        return;
    };
    if start > offset || offset.saturating_add(window_size) > end {
        return;
    }
    let Some(slot) = region_max.get_mut(*cursor) else {
        return;
    };
    if slot.is_some_and(|best| best.entropy >= entropy) {
        return;
    }
    *slot = Some(WindowMax {
        entropy,
        offset,
        windows: end.saturating_sub(start).saturating_sub(window_size) + 1,
    });
}

/// `c·log₂c`, with `0·log₂0` defined as `0`.
fn count_log_count(count: u64) -> f64 {
    if count == 0 {
        return 0.0;
    }
    let count = count as f64;
    count * count.log2()
}

fn entropy_from_counts(counts: &[u32; 256], len: usize) -> f64 {
    let len_f = len as f64;
    let sum: f64 = counts
        .iter()
        .map(|&count| count_log_count(u64::from(count)))
        .sum();
    (len_f.log2() - sum / len_f).clamp(0.0, 8.0)
}

/// Mutable state of one sliding window.
///
/// `log2` dominates the cost of a window step, so for reasonable window sizes
/// the values of `c·log₂c` are precomputed into a lookup table. The window
/// length is constant, so its logarithm and reciprocal are computed once: the
/// per-byte step then costs two table lookups, two additions and one multiply.
struct WindowState {
    counts: [u64; 256],
    sum: f64,
    log_counts: Option<Vec<f64>>,
    /// `log₂(window_size)`, constant for the whole pass.
    log_len: f64,
    /// `1 / window_size`, so the per-byte step avoids a division.
    inv_len: f64,
}

/// Windows up to this size use lookup tables; the table costs 16 bytes per
/// entry and larger windows are rare in practice.
const MAX_LOG_TABLE_SIZE: usize = 1 << 16;

impl WindowState {
    fn new(window_size: usize) -> Self {
        let log_counts = if window_size <= MAX_LOG_TABLE_SIZE {
            Some(
                (0..=window_size)
                    .map(|count| count_log_count(count as u64))
                    .collect(),
            )
        } else {
            None
        };
        let len = window_size.max(1) as f64;

        Self {
            counts: [0u64; 256],
            sum: 0.0,
            log_counts,
            log_len: len.log2(),
            inv_len: 1.0 / len,
        }
    }

    fn count(&self, byte: u8) -> u64 {
        self.counts
            .get(usize::from(byte))
            .copied()
            .unwrap_or_default()
    }

    fn count_log(&self, count: u64) -> f64 {
        match self
            .log_counts
            .as_ref()
            .and_then(|table| table.get(count as usize))
        {
            Some(&value) => value,
            None => count_log_count(count),
        }
    }

    fn add(&mut self, byte: u8) {
        let count = self.count(byte);
        self.sum += self.count_log(count.saturating_add(1)) - self.count_log(count);
        if let Some(slot) = self.counts.get_mut(usize::from(byte)) {
            *slot = slot.saturating_add(1);
        }
    }

    /// Slides the window by one byte.
    ///
    /// `sum` is a running total, so its dependency chain sets the speed of the
    /// whole pass. Both deltas are therefore combined into one addition instead
    /// of updating the total twice per byte.
    fn step(&mut self, outgoing: u8, incoming: u8) {
        if outgoing == incoming {
            // The multiset of the window did not change, so neither did `sum`.
            return;
        }

        let out_count = self.count(outgoing);
        let out_remaining = out_count.saturating_sub(1);
        let in_count = self.count(incoming);
        let delta = (self.count_log(out_remaining) - self.count_log(out_count))
            + (self.count_log(in_count.saturating_add(1)) - self.count_log(in_count));
        self.sum += delta;

        if let Some(slot) = self.counts.get_mut(usize::from(outgoing)) {
            *slot = out_remaining;
        }
        if let Some(slot) = self.counts.get_mut(usize::from(incoming)) {
            *slot = in_count.saturating_add(1);
        }
    }

    fn entropy(&self) -> f64 {
        (self.log_len - self.sum * self.inv_len).clamp(0.0, 8.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EntropyProfile, WindowState, max_window, profile_with_regions, shannon_entropy,
        shannon_entropy_regions,
    };

    const EPSILON: f64 = 1e-9;

    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < EPSILON,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn empty_input_has_zero_entropy() {
        assert_close(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn identical_bytes_have_zero_entropy() {
        assert_close(shannon_entropy(&[0u8; 1024]), 0.0);
        assert_close(shannon_entropy(&[0xAAu8; 512]), 0.0);
    }

    #[test]
    fn uniform_bytes_have_maximum_entropy() {
        let data: Vec<u8> = (0..=255u8).collect();
        assert_close(shannon_entropy(&data), 8.0);
    }

    #[test]
    fn two_equally_likely_symbols_have_one_bit() {
        let mut data = vec![0u8; 500];
        data.extend(vec![1u8; 500]);
        assert_close(shannon_entropy(&data), 1.0);
    }

    #[test]
    fn four_equally_likely_symbols_have_two_bits() {
        let mut data = Vec::new();
        for value in 0..4u8 {
            data.extend(vec![value; 250]);
        }
        assert_close(shannon_entropy(&data), 2.0);
    }

    #[test]
    fn single_byte_has_zero_entropy() {
        assert_close(shannon_entropy(&[42]), 0.0);
    }

    #[test]
    fn profile_of_uniform_data_reaches_eight() {
        let data: Vec<u8> = (0..=255u8).collect();
        let profile = EntropyProfile::compute(&data, 256, 7.0);
        assert_eq!(profile.windows, 1);
        assert_close(profile.overall, 8.0);
        assert_close(profile.max_window, 8.0);
        assert_eq!(profile.max_window_offset, 0);
        assert_eq!(profile.windows_above_threshold, 1);
    }

    #[test]
    fn profile_finds_the_highest_window() {
        let data = [0u8, 0, 0, 0, 1, 2, 3, 4];
        // Windows of four: [0,0,0,0] = 0, [0,0,0,1] ≈ 0.81, [0,0,1,2] = 1.5,
        // [0,1,2,3] = 2.0 and [1,2,3,4] = 2.0. The first maximum is reported.
        let profile = EntropyProfile::compute(&data, 4, 1.9);
        assert_eq!(profile.windows, 5);
        assert_eq!(profile.window_size, 4);
        assert_eq!(profile.max_window_offset, 3);
        assert_close(profile.max_window, 2.0);
        assert_eq!(profile.windows_above_threshold, 2);
    }

    #[test]
    fn profile_counts_every_window_above_zero_threshold() {
        let data = [0u8; 10];
        let profile = EntropyProfile::compute(&data, 4, 0.0);
        assert_eq!(profile.windows, 7);
        assert_eq!(profile.windows_above_threshold, 7);
        assert_close(profile.max_window, 0.0);
        assert_eq!(profile.max_window_offset, 0);
    }

    #[test]
    fn profile_of_short_input_has_no_windows() {
        let data = [1u8, 2, 3];
        let profile = EntropyProfile::compute(&data, 16, 7.0);
        assert_eq!(profile.windows, 0);
        assert_eq!(profile.window_size, 16);
        assert_close(profile.max_window, 0.0);
        assert_eq!(profile.windows_above_threshold, 0);
        assert!(profile.overall > 0.0);
    }

    #[test]
    fn zero_window_disables_windows() {
        let data = [1u8, 2, 3, 4];
        let profile = EntropyProfile::compute(&data, 0, 7.0);
        assert_eq!(profile.windows, 0);
        assert_eq!(profile.window_size, 0);
        assert_close(profile.max_window, 0.0);
        assert!(profile.overall > 0.0);
    }

    #[test]
    fn high_entropy_flag_uses_default_threshold() {
        let uniform: Vec<u8> = (0..=255u8).collect();
        assert!(EntropyProfile::compute(&uniform, 64, 7.0).is_high_entropy());
        assert!(!EntropyProfile::compute(&[0u8; 256], 64, 7.0).is_high_entropy());
    }

    /// Deterministic xorshift64* generator, as in `bytes.rs`: property tests
    /// stay repeatable and the core crate stays dependency-free.
    fn next_random(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[test]
    fn arbitrary_inputs_stay_within_bounds() {
        let mut state = 0xDEAD_BEEF_CAFE_F00D_u64;
        for _ in 0..2_000 {
            let len = (next_random(&mut state) % 512) as usize;
            let mut data = vec![0u8; len];
            for byte in &mut data {
                *byte = (next_random(&mut state) & 0xFF) as u8;
            }
            let window = (next_random(&mut state) % 64) as usize;
            let profile = EntropyProfile::compute(&data, window, 7.0);

            assert!((0.0..=8.0).contains(&profile.overall));
            assert!((0.0..=8.0).contains(&profile.max_window));
            assert!(profile.windows_above_threshold <= profile.windows);
            if profile.windows > 0 {
                assert!(profile.max_window_offset + window <= data.len());
            }
            let expected_windows = if window == 0 || len < window {
                0
            } else {
                len - window + 1
            };
            assert_eq!(profile.windows, expected_windows);
        }
    }

    #[test]
    fn incremental_window_matches_direct_entropy() {
        let mut state = 0x0BAD_F00D_1234_5678_u64;
        for _ in 0..64 {
            let len = 64 + (next_random(&mut state) % 960) as usize;
            let window = 8 + (next_random(&mut state) % 120) as usize;
            if window > len {
                continue;
            }

            let mut data = vec![0u8; len];
            for byte in &mut data {
                *byte = (next_random(&mut state) & 0xFF) as u8;
            }

            let mut window_state = WindowState::new(window);
            if let Some(initial) = data.get(..window) {
                for &byte in initial {
                    window_state.add(byte);
                }
            }

            for offset in 0..=(len - window) {
                let Some(slice) = data.get(offset..offset + window) else {
                    continue;
                };
                let direct = shannon_entropy(slice);
                let incremental = window_state.entropy();
                assert!(
                    (incremental - direct).abs() < 1e-6,
                    "offset {offset}: incremental {incremental} vs direct {direct}"
                );

                if offset + window < len {
                    if let (Some(outgoing), Some(incoming)) =
                        (data.get(offset), data.get(offset + window))
                    {
                        window_state.step(*outgoing, *incoming);
                    }
                }
            }
        }
    }

    #[test]
    fn profile_maximum_matches_direct_maximum() {
        let mut state = 0xFEED_FACE_CAFE_BEEF_u64;
        for _ in 0..32 {
            let len = 32 + (next_random(&mut state) % 256) as usize;
            let window = 4 + (next_random(&mut state) % 32) as usize;
            if window > len {
                continue;
            }

            let mut data = vec![0u8; len];
            for byte in &mut data {
                *byte = (next_random(&mut state) & 0xFF) as u8;
            }

            let profile = EntropyProfile::compute(&data, window, 7.0);
            let mut expected_max = 0.0_f64;
            for offset in 0..=(len - window) {
                let Some(slice) = data.get(offset..offset + window) else {
                    continue;
                };
                let direct = shannon_entropy(slice);
                if direct > expected_max {
                    expected_max = direct;
                }
            }

            assert!(
                (profile.max_window - expected_max).abs() < 1e-9,
                "profile {} vs direct {expected_max}",
                profile.max_window
            );
        }
    }

    #[test]
    fn one_scan_matches_the_global_profile_and_per_region_maxima() {
        let mut state = 0x1234_5678_9ABC_DEF0_u64;
        for _ in 0..32 {
            let len = 64 + (next_random(&mut state) % 512) as usize;
            let window = 4 + (next_random(&mut state) % 40) as usize;
            if window > len {
                continue;
            }

            let mut data = vec![0u8; len];
            for byte in &mut data {
                *byte = (next_random(&mut state) & 0xFF) as u8;
            }

            // Two disjoint halves. A half shorter than the window simply yields
            // no maximum, which the comparison below accepts on both sides.
            let regions = [(0usize, len / 2), (len / 2, len)];

            let (profile, maxima) = profile_with_regions(&data, window, 7.0, &regions);
            let direct = EntropyProfile::compute(&data, window, 7.0);

            assert_eq!(profile.windows, direct.windows);
            assert_eq!(
                profile.windows_above_threshold,
                direct.windows_above_threshold
            );
            assert!((profile.overall - direct.overall).abs() < 1e-9);
            assert!((profile.max_window - direct.max_window).abs() < 1e-9);

            for (slot, &(start, end)) in maxima.iter().zip(&regions) {
                let slice = data.get(start..end).unwrap_or_default();
                match (slot, max_window(slice, window)) {
                    (Some(actual), Some(expected)) => {
                        assert!((actual.entropy - expected.entropy).abs() < 1e-9);
                        assert_eq!(actual.offset, start + expected.offset);
                        assert_eq!(actual.windows, expected.windows);
                    }
                    (None, None) => {}
                    _ => panic!("region {start}..{end}: window presence differs"),
                }
            }
        }
    }

    #[test]
    fn regions_are_measured_as_one_buffer() {
        let first: Vec<u8> = (0..=127u8).collect();
        let second: Vec<u8> = (128..=255u8).collect();
        let joined: Vec<u8> = (0..=255u8).collect();

        assert_close(
            shannon_entropy_regions(&[&first, &second]),
            shannon_entropy(&joined),
        );
        assert_close(shannon_entropy_regions(&[&joined]), 8.0);
    }

    #[test]
    fn regions_of_identical_bytes_have_zero_entropy() {
        assert_close(shannon_entropy_regions(&[&[0u8; 16], &[0u8; 32]]), 0.0);
    }

    #[test]
    fn an_empty_region_list_has_zero_entropy() {
        assert_close(shannon_entropy_regions(&[]), 0.0);
        assert_close(shannon_entropy_regions(&[&[]]), 0.0);
    }

    #[test]
    #[ignore = "manual benchmark: cargo test -p peaudit-core --release bench_entropy_10mb -- --ignored --nocapture"]
    fn bench_entropy_10mb() {
        const SIZE: usize = 10 * 1024 * 1024;
        let mut state = 0x1234_5678_9ABC_DEF0_u64;
        let mut data = vec![0u8; SIZE];
        for byte in &mut data {
            *byte = (next_random(&mut state) & 0xFF) as u8;
        }

        let started = std::time::Instant::now();
        let profile = EntropyProfile::compute(&data, 4096, 7.0);
        let elapsed = started.elapsed();

        let millis = elapsed.as_secs_f64() * 1000.0;
        let throughput = (SIZE as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
        println!(
            "entropy 10 MiB: {millis:.1} ms, {throughput:.1} MiB/s, overall {:.4}, windows {}",
            profile.overall, profile.windows
        );
        assert!(profile.overall > 0.0);
    }
}
