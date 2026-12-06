//! Values computed from the parsed headers.
//!
//! Parsing answers "what does the file declare"; derivation answers "what
//! follows from it". The two stages are kept apart on purpose: a rule compares
//! the declaration with the derived value, so a mismatch becomes a finding with
//! both numbers in the evidence instead of a judgement hidden in the parser.
//!
//! Derivation never fails. A value that cannot be computed — no optional header,
//! no sections, zero alignment — is [`None`], not a diagnostic: the file is
//! simply not in a state where the question makes sense.
//!
//! The values here come in two kinds: some need only the parsed model
//! ([`HeadersSize`], [`ImageSize`]), others need the bytes as well
//! ([`OverlayInfo`], [`ChecksumInfo`], [`SectionEntropy`]). Derivation takes both,
//! so a caller cannot accidentally compute a checksum over a buffer different
//! from the one that was parsed.
//!
//! Entropy is measured here, once, and reused by every rule: a rule that needs
//! "is this section packed" must not rescan the file, and two rules must not
//! disagree because they scanned different ranges.

use crate::entropy::{
    EntropyProfile, HIGH_ENTROPY_THRESHOLD, WINDOW_SPIKE_THRESHOLD, WindowMax, max_window,
    profile_with_regions, shannon_entropy, shannon_entropy_regions,
};
use crate::limits::Limits;
use crate::pe::section;
use crate::pe::{ChecksumInfo, DataRegion, OverlayInfo, PeFile, SectionHeader};

/// Largest prefix of the file scanned for entropy spikes, in bytes.
///
/// The window pass costs one logarithm per byte, so a hostile 512 MiB input
/// would turn a triage run into a benchmark. The prefix is enough to find a
/// payload appended to a real image; a file larger than this is already
/// reported by its overall entropy.
///
/// The same prefix bounds the per-section code windows: a section that crosses
/// the cap is measured only up to it, so one huge `.text` cannot make the pass
/// cost more than the global profile (see ADR-0008).
pub const MAX_WINDOW_SCAN: usize = 16 * 1024 * 1024;

/// The already parsed model, plus the values computed from it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Derived {
    /// Layout of the header region, present when the optional header was read.
    pub headers_size: Option<HeadersSize>,
    /// Declared and computed `SizeOfImage`, present when the optional header was
    /// read.
    pub image_size: Option<ImageSize>,
    /// Data after the headers that is not part of the image.
    pub overlay: OverlayInfo,
    /// Stored and computed PE checksum.
    pub checksum: ChecksumInfo,
    /// Entropy of every parsed section, in table order.
    pub section_entropy: Vec<SectionEntropy>,
    /// Shannon entropy of the whole file, in bits per byte.
    pub file_entropy: f64,
    /// Sliding-window entropy profile of the file prefix.
    pub window_entropy: EntropyProfile,
    /// Highest-entropy window inside executable code, if any.
    ///
    /// Measured per executable section, not by filtering the global profile:
    /// with a global maximum, a denser block in `.rsrc` would hide a spike in
    /// `.text` and the rule would depend on which region happened to be noisier.
    pub code_window: Option<CodeWindow>,
    /// Entropy of the overlay regions taken together.
    pub overlay_entropy: OverlayEntropy,
}

/// Highest-entropy window inside executable code.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CodeWindow {
    /// Index of the section the window belongs to.
    pub section: usize,
    /// File offset of the first window with [`CodeWindow::entropy`].
    pub offset: u64,
    /// Entropy of the best window, in bits per byte.
    pub entropy: f64,
}

impl Derived {
    /// Computes every derived value for `data`.
    ///
    /// `limits` supplies the entropy window size; zero disables the window pass,
    /// as in [`EntropyProfile::compute`].
    #[must_use]
    pub fn compute(data: &[u8], file: &PeFile, limits: &Limits) -> Self {
        let overlay = OverlayInfo::compute(data, file);
        let regions = overlay_regions(data, &overlay);
        let scanned = data.get(..MAX_WINDOW_SCAN.min(data.len())).unwrap_or(data);

        // Two independent budgets, each one file's worth of bytes. Valid section
        // raw ranges are disjoint and lie inside the file, so neither pass ever
        // reaches its budget; a malformed file whose headers all point at the
        // same megabytes is bounded instead of rescanning them 4096 times.
        let mut entropy_budget = ScanBudget::new(data.len());
        let section_entropy = file
            .sections
            .iter()
            .enumerate()
            .map(|(index, section)| measure_section(data, index, section, &mut entropy_budget))
            .collect();

        let mut code_budget = ScanBudget::new(data.len());
        let window_size = limits.max_entropy_window;
        // One scan answers both questions — the file-wide profile and the best
        // window per executable section — when the section ranges allow it.
        // Overlapping ranges (malformed headers) fall back to two passes; both
        // paths clip to `scanned`, so a huge `.text` cannot outrun the cap.
        let (window_entropy, code_window) =
            match code_regions(data, file, scanned.len(), &mut code_budget) {
                Some(regions) => {
                    let ranges: Vec<(usize, usize)> = regions
                        .iter()
                        .map(|&(start, end, _)| (start, end))
                        .collect();
                    let (profile, maxima) =
                        profile_with_regions(scanned, window_size, WINDOW_SPIKE_THRESHOLD, &ranges);
                    (profile, best_code_window(&regions, &maxima))
                }
                None => {
                    let mut fallback_budget = ScanBudget::new(data.len());
                    (
                        EntropyProfile::compute(scanned, window_size, WINDOW_SPIKE_THRESHOLD),
                        measure_code_window(
                            data,
                            file,
                            window_size,
                            scanned.len(),
                            &mut fallback_budget,
                        ),
                    )
                }
            };
        // The profile already counted every byte of the scanned prefix. When the
        // prefix is the whole file, that count is the file entropy; counting the
        // same bytes a second time would double the pass for no new information.
        let file_entropy = if scanned.len() == data.len() {
            window_entropy.overall
        } else {
            shannon_entropy(data)
        };

        Self {
            headers_size: HeadersSize::compute(file),
            image_size: ImageSize::compute(file),
            overlay,
            checksum: ChecksumInfo::compute(data, file),
            section_entropy,
            file_entropy,
            window_entropy,
            code_window,
            overlay_entropy: OverlayEntropy {
                entropy: shannon_entropy_regions(&regions),
                size: overlay.total_size(),
            },
        }
    }

    /// Returns the entry for the section at `index` in the table.
    #[must_use]
    pub fn section(&self, index: usize) -> Option<&SectionEntropy> {
        self.section_entropy.get(index)
    }
}

/// Entropy of the overlay, measured over every overlay region at once.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct OverlayEntropy {
    /// Shannon entropy, in bits per byte; `0.0` when there is no overlay.
    pub entropy: f64,
    /// Number of overlay bytes measured.
    pub size: u64,
}

/// Slices of the file that belong to the overlay, in file order.
fn overlay_regions<'a>(data: &'a [u8], overlay: &OverlayInfo) -> Vec<&'a [u8]> {
    let mut regions = Vec::new();
    for region in [overlay.leading, overlay.trailing].into_iter().flatten() {
        let (Some(start), Some(end)) = (
            usize::try_from(region.offset).ok(),
            usize::try_from(region.end()).ok(),
        ) else {
            continue;
        };
        if let Some(slice) = data.get(start..end) {
            regions.push(slice);
        }
    }
    regions
}

/// Entropy of one section's file bytes.
///
/// Entropy is measured over the bytes that are actually present and fit the
/// per-pass scan budget, not over `VirtualSize`: zero-filled tails are created
/// by the loader, and a section whose raw data is cut short would otherwise
/// look far less random than it is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SectionEntropy {
    /// Index of the section in the table.
    pub index: usize,
    /// File range the measurement covers.
    ///
    /// `offset` is the declared `PointerToRawData`; `size` is the part that
    /// exists in the file and fits the scan budget. For a section fully inside
    /// the file next to disjoint sections this is exactly the raw range.
    pub data: DataRegion,
    /// Shannon entropy of the measured bytes, in bits per byte.
    pub entropy: f64,
    /// `true` when the section declares more raw data than the file holds.
    ///
    /// The measurement is then taken over fewer bytes than declared, so a rule
    /// must report the truncation (`PE-SEC-001`) rather than trust the number.
    pub truncated: bool,
    /// Number of bytes the section describes in memory: `min(VirtualSize, data.size)`.
    ///
    /// The linker pads raw data to `FileAlignment`, and that tail is not
    /// content. Judging "is this section empty" over the raw range would flag
    /// every small section.
    pub content_size: u64,
    /// Number of zero bytes among the first [`SectionEntropy::content_size`]
    /// bytes.
    pub zeros: u64,
}

impl SectionEntropy {
    /// Returns `true` if the entropy is at or above
    /// [`HIGH_ENTROPY_THRESHOLD`].
    #[must_use]
    pub fn is_high_entropy(&self) -> bool {
        self.entropy >= HIGH_ENTROPY_THRESHOLD
    }
}

/// Bytes one section-scanning pass may still cover.
///
/// A valid image's section raw ranges are disjoint and lie inside the file, so
/// a pass over all of them never reads more than the file size. A malformed
/// image can point thousands of section headers at the same bytes: uncapped,
/// the entropy passes would read the same 512 MiB up to 4096 times each. The
/// budget keeps every pass linear in the input; sections after exhaustion are
/// measured over zero bytes, and rules that require a minimum size skip them.
struct ScanBudget {
    remaining: usize,
}

impl ScanBudget {
    fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    /// Charges `len` bytes and returns how many of them may be read.
    fn take(&mut self, len: usize) -> usize {
        let granted = len.min(self.remaining);
        self.remaining -= granted;
        granted
    }
}

/// Measures one section, clipping its raw range to the file and the scan budget.
fn measure_section(
    data: &[u8],
    index: usize,
    section: &SectionHeader,
    budget: &mut ScanBudget,
) -> SectionEntropy {
    let offset = u64::from(section.pointer_to_raw_data);
    let declared = u64::from(section.size_of_raw_data);
    let bytes = section_bytes(data, section);
    let present = bytes.map_or(0, |bytes| bytes.len() as u64);
    let (size, content_size, entropy, zeros) = match bytes {
        Some(bytes) => {
            let measured = budget.take(bytes.len());
            let scanned = bytes.get(..measured).unwrap_or_default();
            // Raw data is padded to `FileAlignment`; only the declared virtual
            // extent is content, and only it can be "almost all zero".
            let content = (scanned.len() as u64).min(u64::from(section.virtual_size));
            let zeros = usize::try_from(content)
                .ok()
                .and_then(|len| scanned.get(..len))
                .map_or(0, |slice| {
                    slice.iter().filter(|&&byte| byte == 0).count() as u64
                });
            (
                scanned.len() as u64,
                content,
                shannon_entropy(scanned),
                zeros,
            )
        }
        None => (0, 0, 0.0, 0),
    };

    SectionEntropy {
        index,
        data: DataRegion { offset, size },
        entropy,
        // Truncation is about the file, not the budget: a budget-limited
        // section still has all of its declared bytes on disk.
        truncated: present < declared,
        content_size,
        zeros,
    }
}

/// Raw bytes of `section` that are actually present in `data`.
fn section_bytes<'a>(data: &'a [u8], section: &SectionHeader) -> Option<&'a [u8]> {
    let offset = u64::from(section.pointer_to_raw_data);
    let declared = u64::from(section.size_of_raw_data);
    let available = (data.len() as u64).saturating_sub(offset).min(declared);

    // `usize::try_from` keeps a 32-bit target honest: a range that cannot even
    // be addressed is treated as absent rather than wrapped.
    usize::try_from(offset)
        .ok()
        .zip(usize::try_from(available).ok())
        .and_then(|(start, size)| data.get(start..start.saturating_add(size)))
}

/// Executable bytes that may be scanned for a window.
///
/// Returns the file offset and the slice, clipped to the `scanned_len` prefix
/// and to the shared [`ScanBudget`]. Both the combined pass and the per-section
/// fallback use this helper, so they measure exactly the same bytes; clipping
/// to the prefix also keeps the window pass bounded by [`MAX_WINDOW_SCAN`] even
/// when one `.text` section is larger than the whole cap.
fn window_section<'a>(
    data: &'a [u8],
    section: &SectionHeader,
    scanned_len: usize,
    budget: &mut ScanBudget,
) -> Option<(usize, &'a [u8])> {
    let start = usize::try_from(u64::from(section.pointer_to_raw_data)).ok()?;
    let bytes = section_bytes(data, section)?;
    let available = scanned_len.saturating_sub(start).min(bytes.len());
    let granted = budget.take(available);
    if granted == 0 {
        return None;
    }
    let scanned = bytes.get(..granted)?;
    Some((start, scanned))
}

/// Highest-entropy window across the executable sections.
///
/// Sections are measured one by one: concatenating them would invent windows
/// that span two sections and do not exist in the file. The pass charges every
/// section to the shared [`ScanBudget`], so overlapping raw ranges cannot make
/// it rescan the same bytes once per header.
fn measure_code_window(
    data: &[u8],
    file: &PeFile,
    window_size: usize,
    scanned_len: usize,
    budget: &mut ScanBudget,
) -> Option<CodeWindow> {
    if window_size == 0 {
        return None;
    }

    let mut best: Option<CodeWindow> = None;
    for (index, section) in file.sections.iter().enumerate() {
        if section.characteristics & section::SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let Some((start, scanned)) = window_section(data, section, scanned_len, budget) else {
            continue;
        };
        let Some(measured) = max_window(scanned, window_size) else {
            continue;
        };

        let candidate = CodeWindow {
            section: index,
            offset: (start as u64).saturating_add(measured.offset as u64),
            entropy: measured.entropy,
        };
        if best.is_none_or(|current| candidate.entropy > current.entropy) {
            best = Some(candidate);
        }
    }

    best
}

/// Executable section ranges that one entropy scan can measure together.
///
/// Returns [`None`] when the ranges overlap: a single scan cannot attribute one
/// window to several regions without extra bookkeeping, so the caller falls
/// back to [`measure_code_window`]. Ranges are clipped by `scanned_len` and by
/// `budget` in table order, exactly as the fallback does, so both paths measure
/// the same bytes.
fn code_regions(
    data: &[u8],
    file: &PeFile,
    scanned_len: usize,
    budget: &mut ScanBudget,
) -> Option<Vec<(usize, usize, usize)>> {
    let mut regions = Vec::new();
    for (index, section) in file.sections.iter().enumerate() {
        if section.characteristics & section::SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let Some((start, scanned)) = window_section(data, section, scanned_len, budget) else {
            continue;
        };
        let end = start.checked_add(scanned.len())?;
        regions.push((start, end, index));
    }

    // A section table is usually sorted, but nothing requires it. Sorting here
    // lets an unsorted-but-disjoint table take the fast path; the section index
    // travels with the range, so the result still names the right section.
    regions.sort_unstable_by_key(|&(start, _, _)| start);
    let mut previous_end = 0usize;
    for &(start, end, _) in &regions {
        if start < previous_end {
            return None;
        }
        previous_end = end;
    }
    Some(regions)
}

/// Picks the highest-entropy window across the measured regions.
///
/// Ties keep the earlier region in file order; the fallback keeps table order.
/// Both are deterministic for a given file, and disjoint regions make an exact
/// tie a corner case rather than a routine one.
fn best_code_window(
    regions: &[(usize, usize, usize)],
    maxima: &[Option<WindowMax>],
) -> Option<CodeWindow> {
    let mut best: Option<CodeWindow> = None;
    for (&(_, _, index), measured) in regions.iter().zip(maxima) {
        let Some(measured) = measured else {
            continue;
        };
        // `profile_with_regions` reports the offset in the scanned prefix, which
        // starts at file offset zero, so no per-region adjustment is needed.
        let candidate = CodeWindow {
            section: index,
            offset: measured.offset as u64,
            entropy: measured.entropy,
        };
        if best.is_none_or(|current| candidate.entropy > current.entropy) {
            best = Some(candidate);
        }
    }
    best
}

/// Layout of the header region: what the file declares and what it requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadersSize {
    /// `SizeOfHeaders` as declared in the optional header.
    pub declared: u32,
    /// End of the section table as the file declares it, in bytes from the
    /// start of the file.
    ///
    /// Computed from the **declared** section count, not from the entries the
    /// parser managed to read: the loader needs room for every declared entry,
    /// and a truncated table is reported separately by `sections.truncated`.
    pub required: u64,
    /// `FileAlignment`; `0` when the image declares none.
    pub file_alignment: u32,
}

impl HeadersSize {
    /// Derives the layout, or returns [`None`] without an optional header.
    #[must_use]
    pub fn compute(file: &PeFile) -> Option<Self> {
        let optional = file.optional?;
        Some(Self {
            declared: optional.size_of_headers,
            required: file.section_table_end()?,
            file_alignment: optional.file_alignment,
        })
    }

    /// Returns `true` if `SizeOfHeaders` covers every header structure.
    #[must_use]
    pub fn covers_headers(&self) -> bool {
        u64::from(self.declared) >= self.required
    }

    /// Returns how many bytes `SizeOfHeaders` is short by; `0` when it covers
    /// the headers.
    #[must_use]
    pub fn shortfall(&self) -> u64 {
        self.required.saturating_sub(u64::from(self.declared))
    }

    /// Returns `SizeOfHeaders` rounded up to `FileAlignment`.
    ///
    /// [`None`] when `FileAlignment` is zero, because no rounding rule exists.
    #[must_use]
    pub fn aligned_declared(&self) -> Option<u64> {
        align_up(u64::from(self.declared), self.file_alignment)
    }

    /// Returns the required header end rounded up to `FileAlignment`.
    ///
    /// [`None`] when `FileAlignment` is zero.
    #[must_use]
    pub fn aligned_required(&self) -> Option<u64> {
        align_up(self.required, self.file_alignment)
    }

    /// Returns `true` if `SizeOfHeaders` is a multiple of `FileAlignment`.
    ///
    /// [`None`] when `FileAlignment` is zero.
    #[must_use]
    pub fn declared_is_aligned(&self) -> Option<bool> {
        if self.file_alignment == 0 {
            return None;
        }
        Some(u64::from(self.declared) % u64::from(self.file_alignment) == 0)
    }
}

/// `SizeOfImage`, as declared and as computed from the sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageSize {
    /// `SizeOfImage` as declared in the optional header.
    pub declared: u32,
    /// `align_up(max(VirtualAddress + VirtualSize), SectionAlignment)`.
    ///
    /// The maximum is taken over the whole table rather than the last entry: a
    /// reordered table must not change the answer, and the reordering itself is
    /// a finding.
    ///
    /// [`None`] when the image has no sections or `SectionAlignment` is zero.
    pub computed: Option<u64>,
    /// `SectionAlignment`.
    pub section_alignment: u32,
}

impl ImageSize {
    /// Derives the value, or returns [`None`] without an optional header.
    #[must_use]
    pub fn compute(file: &PeFile) -> Option<Self> {
        let optional = file.optional?;
        let end = file
            .sections
            .iter()
            .map(|section| {
                u64::from(section.virtual_address).saturating_add(u64::from(section.virtual_size))
            })
            .max();

        Some(Self {
            declared: optional.size_of_image,
            computed: end.and_then(|end| align_up(end, optional.section_alignment)),
            section_alignment: optional.section_alignment,
        })
    }

    /// Returns `true` if the declared value equals the computed one.
    ///
    /// [`None`] when the value could not be computed.
    #[must_use]
    pub fn is_consistent(&self) -> Option<bool> {
        self.computed
            .map(|computed| computed == u64::from(self.declared))
    }
}

/// Rounds `value` up to a multiple of `alignment`.
///
/// Returns [`None`] for a zero alignment: the specification allows it only for
/// files smaller than the page size, which the analyzer does not special-case.
fn align_up(value: u64, alignment: u32) -> Option<u64> {
    if alignment == 0 {
        return None;
    }
    let alignment = u64::from(alignment);
    Some(value.div_ceil(alignment).saturating_mul(alignment))
}

#[cfg(test)]
mod tests {
    use super::{Derived, ScanBudget, code_regions};
    use crate::limits::Limits;
    use crate::pe::{PeFile, coff, optional, section};
    use crate::testutil::PeBuilder;
    /// Parses the builder and returns the derived values with the model.
    fn derive(builder: &PeBuilder) -> (PeFile, Derived) {
        let file = PeFile::parse(builder.bytes(), &Limits::default());
        let derived = Derived::compute(builder.bytes(), &file, &Limits::default());
        (file, derived)
    }

    /// Writes `virtual_address` and `virtual_size` into an existing entry.
    fn write_section(
        builder: &mut PeBuilder,
        index: usize,
        virtual_address: u32,
        virtual_size: u32,
    ) {
        let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
        assert!(builder.patch_u32(entry + 8, virtual_size));
        assert!(builder.patch_u32(entry + 12, virtual_address));
    }

    #[test]
    fn headers_size_covers_the_section_table() {
        let builder = PeBuilder::pe32();
        let required = u64::try_from(builder.sections_offset() + section::SECTION_HEADER_SIZE)
            .expect("offset fits in u64");
        let (_, derived) = derive(&builder);
        let headers = derived.headers_size.expect("headers size");

        assert_eq!(headers.declared, 0x200);
        assert_eq!(headers.required, required);
        assert_eq!(headers.file_alignment, 0x200);
        assert!(headers.covers_headers());
        assert_eq!(headers.shortfall(), 0);
        assert_eq!(headers.declared_is_aligned(), Some(true));
        assert_eq!(headers.aligned_declared(), Some(0x200));
        assert_eq!(headers.aligned_required(), Some(0x200));
    }

    #[test]
    fn a_short_size_of_headers_is_visible() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u32(
            builder.optional_offset() + optional::SIZE_OF_HEADERS_OFFSET,
            0x100
        ));
        let (_, derived) = derive(&builder);
        let headers = derived.headers_size.expect("headers size");
        let required = u64::try_from(builder.sections_offset() + section::SECTION_HEADER_SIZE)
            .expect("offset fits in u64");

        assert!(!headers.covers_headers());
        assert_eq!(headers.shortfall(), required - 0x100);
    }

    #[test]
    fn a_misaligned_size_of_headers_is_visible() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u32(
            builder.optional_offset() + optional::SIZE_OF_HEADERS_OFFSET,
            0x201
        ));
        let (_, derived) = derive(&builder);
        let headers = derived.headers_size.expect("headers size");

        assert_eq!(headers.declared_is_aligned(), Some(false));
        assert_eq!(headers.aligned_declared(), Some(0x400));
    }

    #[test]
    fn missing_file_alignment_disables_alignment_checks() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u32(
            builder.optional_offset() + optional::FILE_ALIGNMENT_OFFSET,
            0
        ));
        let (_, derived) = derive(&builder);
        let headers = derived.headers_size.expect("headers size");

        assert_eq!(headers.declared_is_aligned(), None);
        assert_eq!(headers.aligned_declared(), None);
        assert_eq!(headers.aligned_required(), None);
    }

    #[test]
    fn without_an_optional_header_there_is_no_derived_layout() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + coff::SIZE_OF_OPTIONAL_HEADER_OFFSET,
            0
        ));
        let (file, derived) = derive(&builder);

        assert!(file.optional.is_none());
        assert!(derived.headers_size.is_none());
        assert!(derived.image_size.is_none());
        // Without an optional header the section table is read straight after
        // COFF, so the "sections" are garbage — but they are still measured.
        assert!(derived.checksum.computed.is_none());
    }

    #[test]
    fn required_counts_declared_sections_even_when_parsing_stops() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + coff::NUMBER_OF_SECTIONS_OFFSET,
            u16::MAX
        ));
        let (file, derived) = derive(&builder);
        let headers = derived.headers_size.expect("headers size");
        let expected = u64::try_from(builder.sections_offset()).expect("offset fits in u64")
            + u64::from(u16::MAX) * section::SECTION_HEADER_SIZE as u64;

        assert!(file.sections.len() < usize::from(u16::MAX));
        assert_eq!(headers.required, expected);
        assert!(!headers.covers_headers());
    }

    #[test]
    fn image_size_matches_the_computed_extent() {
        let builder = PeBuilder::pe32();
        let (_, derived) = derive(&builder);
        let image = derived.image_size.expect("image size");

        assert_eq!(image.declared, 0x2000);
        assert_eq!(image.section_alignment, 0x1000);
        assert_eq!(image.computed, Some(0x2000));
        assert_eq!(image.is_consistent(), Some(true));
    }

    #[test]
    fn image_size_is_computed_from_the_highest_section_end() {
        let mut builder = PeBuilder::pe32();
        write_section(&mut builder, 0, 0x2800, 0x900);
        let (_, derived) = derive(&builder);
        let image = derived.image_size.expect("image size");

        // 0x2800 + 0x900 = 0x3100, rounded up to 0x4000.
        assert_eq!(image.computed, Some(0x4000));
        assert_eq!(image.is_consistent(), Some(false));
    }

    #[test]
    fn image_size_uses_the_maximum_not_the_last_entry() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(builder.coff_offset() + coff::NUMBER_OF_SECTIONS_OFFSET, 2));
        write_section(&mut builder, 0, 0x3000, 0x1000);
        write_section(&mut builder, 1, 0x1000, 0x1000);
        let (file, derived) = derive(&builder);
        let image = derived.image_size.expect("image size");

        assert_eq!(file.sections.len(), 2);
        assert_eq!(image.computed, Some(0x4000));
    }

    #[test]
    fn zero_section_alignment_makes_the_image_size_uncomputable() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u32(
            builder.optional_offset() + optional::SECTION_ALIGNMENT_OFFSET,
            0
        ));
        let (_, derived) = derive(&builder);
        let image = derived.image_size.expect("image size");

        assert_eq!(image.section_alignment, 0);
        assert_eq!(image.computed, None);
        assert_eq!(image.is_consistent(), None);
    }

    #[test]
    fn zero_sections_have_no_computed_image_size() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(builder.coff_offset() + coff::NUMBER_OF_SECTIONS_OFFSET, 0));
        let (file, derived) = derive(&builder);
        let headers = derived.headers_size.expect("headers size");
        let image = derived.image_size.expect("image size");

        assert!(file.sections.is_empty());
        assert_eq!(image.computed, None);
        // The table position is recorded even for an empty table.
        assert_eq!(
            headers.required,
            u64::try_from(builder.sections_offset()).expect("offset fits in u64")
        );
        assert!(headers.covers_headers());
    }

    #[test]
    fn derived_includes_overlay_and_checksum() {
        let mut bytes = PeBuilder::pe32().into_bytes();
        bytes.resize(bytes.len() + 0x10, 0xCC);
        let file = PeFile::parse(&bytes, &Limits::default());
        let derived = Derived::compute(&bytes, &file, &Limits::default());

        assert!(derived.overlay.is_present());
        assert_eq!(derived.overlay.total_size(), 0x10);
        assert_eq!(derived.checksum.stored, Some(0));
        assert!(derived.checksum.computed.is_some());
        assert_eq!(derived.checksum.is_consistent(), Some(false));
    }

    /// Writes raw location fields of an existing section entry.
    fn write_raw(builder: &mut PeBuilder, index: usize, pointer: u32, size: u32) {
        let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
        assert!(builder.patch_u32(entry + 16, size));
        assert!(builder.patch_u32(entry + 20, pointer));
    }

    #[test]
    fn every_section_gets_an_entropy_entry() {
        let builder = PeBuilder::pe32();
        let (_, derived) = derive(&builder);
        let entry = derived.section(0).expect("one section");

        assert_eq!(derived.section_entropy.len(), 1);
        assert_eq!(entry.index, 0);
        assert_eq!(
            entry.data,
            crate::pe::DataRegion {
                offset: 0x200,
                size: 0x200
            }
        );
        // The fixture's section is zero-filled.
        assert_eq!(entry.entropy, 0.0);
        assert!(!entry.truncated);
        assert!(!entry.is_high_entropy());
        assert!(derived.section(1).is_none());
    }

    #[test]
    fn entropy_measures_the_section_bytes() {
        let mut bytes = PeBuilder::pe32().into_bytes();
        let Some(raw) = bytes.get_mut(0x200..0x400) else {
            panic!("fixture has a raw section");
        };
        for (index, byte) in raw.iter_mut().enumerate() {
            *byte = (index % 256) as u8;
        }

        let file = PeFile::parse(&bytes, &Limits::default());
        let derived = Derived::compute(&bytes, &file, &Limits::default());
        let entry = derived.section(0).expect("one section");

        assert_eq!(entry.entropy, 8.0);
        assert!(entry.is_high_entropy());
        assert!(!entry.truncated);
    }

    #[test]
    fn a_truncated_section_is_marked_and_measured_over_what_exists() {
        let mut builder = PeBuilder::pe32();
        write_raw(&mut builder, 0, 0x200, 0x1000);
        let (_, derived) = derive(&builder);
        let entry = derived.section(0).expect("one section");

        // The file is 0x400 bytes, so only 0x200 of the declared 0x1000 exist.
        assert_eq!(
            entry.data,
            crate::pe::DataRegion {
                offset: 0x200,
                size: 0x200
            }
        );
        assert!(entry.truncated);
        assert_eq!(entry.entropy, 0.0);
    }

    #[test]
    fn a_section_past_the_end_of_file_has_no_bytes() {
        let mut builder = PeBuilder::pe32();
        write_raw(&mut builder, 0, 0x1000, 0x200);
        let (_, derived) = derive(&builder);
        let entry = derived.section(0).expect("one section");

        assert_eq!(entry.data.size, 0);
        assert_eq!(entry.data.offset, 0x1000);
        assert!(entry.truncated);
        assert_eq!(entry.entropy, 0.0);
    }

    #[test]
    fn a_section_without_raw_data_is_not_truncated() {
        let mut builder = PeBuilder::pe32();
        write_raw(&mut builder, 0, 0x200, 0);
        let (_, derived) = derive(&builder);
        let entry = derived.section(0).expect("one section");

        assert_eq!(entry.data.size, 0);
        assert!(!entry.truncated);
        assert_eq!(entry.entropy, 0.0);
    }

    #[test]
    fn zero_sections_have_no_entropy_entries() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(builder.coff_offset() + coff::NUMBER_OF_SECTIONS_OFFSET, 0));
        let (file, derived) = derive(&builder);

        assert!(file.sections.is_empty());
        assert!(derived.section_entropy.is_empty());
    }

    #[test]
    fn overlapping_section_headers_cannot_rescan_the_same_bytes() {
        let mut builder = PeBuilder::pe32();
        let sections = builder.sections_offset();
        let Some(first) = builder
            .bytes()
            .get(sections..sections + section::SECTION_HEADER_SIZE)
            .map(<[u8]>::to_vec)
        else {
            panic!("fixture has a section header");
        };
        for index in 1..4 {
            assert!(builder.patch_bytes(sections + index * section::SECTION_HEADER_SIZE, &first));
        }
        assert!(builder.patch_u16(builder.coff_offset() + coff::NUMBER_OF_SECTIONS_OFFSET, 4));

        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());
        assert_eq!(file.sections.len(), 4);
        let derived = Derived::compute(&bytes, &file, &Limits::default());

        // The file is 0x400 bytes and every header claims the same 0x200-byte
        // range. Without a budget each pass would read that range four times;
        // with one file's worth of bytes the first two sections are measured
        // and the rest over zero bytes.
        let sizes: Vec<u64> = derived
            .section_entropy
            .iter()
            .map(|entry| entry.data.size)
            .collect();
        assert_eq!(sizes, [0x200, 0x200, 0, 0]);
        assert!(
            derived
                .section_entropy
                .iter()
                .map(|entry| entry.data.size)
                .sum::<u64>()
                <= bytes.len() as u64
        );
        // `truncated` reports the file, not the budget: every section is fully
        // present on disk, it simply was not scanned twice.
        assert!(derived.section_entropy.iter().all(|entry| !entry.truncated));
    }

    #[test]
    fn the_code_window_is_measured_inside_executable_sections() {
        let mut builder = PeBuilder::pe32();
        write_raw(&mut builder, 0, 0x200, 0x2000);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x2200, 0);
        let Some(raw) = bytes.get_mut(0x200..0x2200) else {
            panic!("fixture has a raw section");
        };
        for (index, byte) in raw.iter_mut().enumerate() {
            *byte = (index % 256) as u8;
        }

        let file = PeFile::parse(&bytes, &Limits::default());
        let derived = Derived::compute(&bytes, &file, &Limits::default());
        let window = derived
            .code_window
            .expect("the fixture section is executable");

        assert_eq!(window.section, 0);
        // The first window is a full 0..=255 cycle, so it is already the best.
        assert_eq!(window.offset, 0x200);
        assert!((window.entropy - 8.0).abs() < 1e-9);
    }

    #[test]
    fn a_non_executable_section_has_no_code_window() {
        let mut builder = PeBuilder::pe32();
        let entry = builder.sections_offset();
        assert!(builder.patch_u32(
            entry + section::CHARACTERISTICS_OFFSET,
            section::SCN_MEM_READ
        ));
        let (_, derived) = derive(&builder);

        assert!(derived.code_window.is_none());
        // The global profile still covers the whole file.
        assert_eq!(derived.window_entropy.window_size, 4096);
    }

    /// Adds an executable section header at `index` with the given raw range.
    fn add_executable_section(builder: &mut PeBuilder, index: usize, pointer: u32, size: u32) {
        assert!(builder.patch_u16(
            builder.coff_offset() + coff::NUMBER_OF_SECTIONS_OFFSET,
            u16::try_from(index + 1).expect("section count fits in u16"),
        ));
        write_raw(builder, index, pointer, size);
        let entry = builder.sections_offset() + index * section::SECTION_HEADER_SIZE;
        assert!(builder.patch_u32(
            entry + section::CHARACTERISTICS_OFFSET,
            section::SCN_MEM_EXECUTE | section::SCN_MEM_READ,
        ));
    }

    #[test]
    fn code_regions_sort_an_unsorted_section_table() {
        let mut builder = PeBuilder::pe32();
        // Section 0 starts later in the file than section 1.
        add_executable_section(&mut builder, 0, 0x400, 0x100);
        add_executable_section(&mut builder, 1, 0x200, 0x100);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x600, 0);
        let file = PeFile::parse(&bytes, &Limits::default());

        let mut budget = ScanBudget::new(bytes.len());
        let regions =
            code_regions(&bytes, &file, bytes.len(), &mut budget).expect("ranges are disjoint");

        assert_eq!(regions, [(0x200, 0x300, 1), (0x400, 0x500, 0)]);
    }

    #[test]
    fn overlapping_code_regions_use_the_fallback() {
        let mut builder = PeBuilder::pe32();
        add_executable_section(&mut builder, 0, 0x200, 0x2000);
        add_executable_section(&mut builder, 1, 0x200, 0x2000);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x2200, 0);
        let Some(raw) = bytes.get_mut(0x200..0x2200) else {
            panic!("fixture has a raw section");
        };
        for (index, byte) in raw.iter_mut().enumerate() {
            *byte = (index % 256) as u8;
        }
        let file = PeFile::parse(&bytes, &Limits::default());

        let mut budget = ScanBudget::new(bytes.len());
        assert!(code_regions(&bytes, &file, bytes.len(), &mut budget).is_none());

        // The fallback still reports the first section on a tie, as before.
        let derived = Derived::compute(&bytes, &file, &Limits::default());
        let window = derived.code_window.expect("sections are executable");
        assert_eq!(window.section, 0);
        assert_eq!(window.offset, 0x200);
    }

    #[test]
    fn code_regions_are_clipped_to_the_scanned_prefix() {
        let mut builder = PeBuilder::pe32();
        // The section is declared as 0x400 bytes, but only the first 0x200 of
        // them lie inside the scanned prefix.
        write_raw(&mut builder, 0, 0x200, 0x400);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x600, 0);
        let file = PeFile::parse(&bytes, &Limits::default());

        let mut budget = ScanBudget::new(bytes.len());
        let regions = code_regions(&bytes, &file, 0x400, &mut budget).expect("one clipped region");

        assert_eq!(regions, [(0x200, 0x400, 0)]);
    }

    #[test]
    fn the_code_budget_stops_after_the_available_bytes() {
        let mut builder = PeBuilder::pe32();
        add_executable_section(&mut builder, 0, 0x200, 0x100);
        add_executable_section(&mut builder, 1, 0x400, 0x100);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x600, 0);
        let file = PeFile::parse(&bytes, &Limits::default());

        let mut budget = ScanBudget::new(0x100);
        let regions =
            code_regions(&bytes, &file, bytes.len(), &mut budget).expect("ranges are disjoint");

        // The second section is dropped: the pass already read one file's worth.
        assert_eq!(regions, [(0x200, 0x300, 0)]);
    }

    #[test]
    fn the_code_window_picks_the_best_of_several_executable_sections() {
        let mut builder = PeBuilder::pe32();
        add_executable_section(&mut builder, 0, 0x200, 0x2000);
        add_executable_section(&mut builder, 1, 0x2200, 0x2000);
        let mut bytes = builder.into_bytes();
        bytes.resize(0x4200, 0);
        // Section 0 stays zero; section 1 is a full cycle, so its window is 8.
        let Some(raw) = bytes.get_mut(0x2200..0x4200) else {
            panic!("fixture has a raw section");
        };
        for (index, byte) in raw.iter_mut().enumerate() {
            *byte = (index % 256) as u8;
        }
        let file = PeFile::parse(&bytes, &Limits::default());

        let derived = Derived::compute(&bytes, &file, &Limits::default());
        let window = derived.code_window.expect("sections are executable");

        assert_eq!(window.section, 1);
        assert_eq!(window.offset, 0x2200);
        assert!((window.entropy - 8.0).abs() < 1e-9);
    }
}
