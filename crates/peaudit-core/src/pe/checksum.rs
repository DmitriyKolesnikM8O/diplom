//! The PE checksum, computed the way Windows computes it.
//!
//! The value is a 16-bit ones'-complement sum of the file treated as
//! little-endian 16-bit words, plus the file length, with one subtraction: the
//! four bytes of the `CheckSum` field itself are treated as zero, otherwise the
//! value would depend on itself.
//!
//! The algorithm is specified but easy to get subtly wrong, so the rules of this
//! implementation are stated explicitly:
//!
//! - words are read little-endian, and an odd trailing byte is added as a word
//!   with a zero high byte;
//! - the `CheckSum` field is **masked to zero**, not skipped by word index, so a
//!   field that is not four-byte aligned still behaves as the specification
//!   says;
//! - carries are folded once at the end; the accumulator is 128-bit, so no sum
//!   of 16-bit words or of packed 8-byte chunks can wrap. A 64-bit accumulator
//!   would: `2^64 ≡ 1 (mod 65535)`, so every wrap would shift the residue;
//! - the file length is added **after** the final fold and is not folded again.
//!
//! Only the comparison matters to the analyzer: Windows verifies the checksum
//! for drivers and a few other images, never for ordinary user-mode executables,
//! so a mismatch is a finding whose severity depends on the image kind.

use crate::pe::{PeFile, optional};

/// Number of bytes in the `CheckSum` field.
const CHECKSUM_FIELD_SIZE: usize = 4;

/// Computes the PE checksum of `data`.
///
/// `checksum_field` is the offset of the four-byte `CheckSum` field; pass
/// [`None`] to sum every byte (useful for pinning the algorithm itself). Bytes
/// outside `data` are not read, so a field that lies past the end is simply not
/// masked.
#[must_use]
pub fn compute_checksum(data: &[u8], checksum_field: Option<usize>) -> u32 {
    // Summing 16-bit words modulo 0xFFFF is the same as summing the bytes
    // modulo 0xFFFF, because 2^16 ≡ 1 (mod 65535). Eight bytes can therefore be
    // folded in as one `u64` and reduced at the end, instead of masking the
    // checksum field and branching once per word.
    //
    // The accumulator must be wider than one chunk, and it must not be allowed
    // to wrap: `2^64 ≡ 1 (mod 65535)`, so every `u64` overflow would change the
    // residue by one. `u128` holds `len/8` chunks of at most `2^64` without
    // wrapping for any input this analyzer accepts, so the fold below is the
    // only reduction.
    let mut sum: u128 = 0;
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let Ok(word) = <[u8; 8]>::try_from(chunk) else {
            break;
        };
        sum += u128::from(u64::from_le_bytes(word));
    }

    let mut words = chunks.remainder().chunks_exact(2);
    for chunk in &mut words {
        let Ok(word) = <[u8; 2]>::try_from(chunk) else {
            break;
        };
        sum += u128::from(u16::from_le_bytes(word));
    }
    if let Some(&byte) = words.remainder().first() {
        sum += u128::from(byte);
    }

    // The field is masked, not skipped: a field that is not four-byte aligned
    // covers one byte of each neighbouring word. Removing the byte from the
    // sum is the same as zeroing it in its word.
    if let Some(start) = checksum_field {
        for offset in start..start.saturating_add(CHECKSUM_FIELD_SIZE) {
            if let Some(&byte) = data.get(offset) {
                let shift = (offset & 1) * 8;
                sum -= u128::from(byte) << shift;
            }
        }
    }

    // Fold the carries until the value fits in 16 bits. The loop runs at most a
    // few times even for a 512 MiB input.
    while sum > u128::from(u16::MAX) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    (sum as u32).saturating_add(length)
}

/// The stored and computed checksum of an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChecksumInfo {
    /// `CheckSum` as stored in the optional header.
    pub stored: Option<u32>,
    /// Checksum computed over the file with the field masked.
    ///
    /// [`None`] when the optional header is missing: without it there is no
    /// field to mask and no stored value to compare against.
    pub computed: Option<u32>,
}

impl ChecksumInfo {
    /// Computes both values for `data`.
    #[must_use]
    pub fn compute(data: &[u8], file: &PeFile) -> Self {
        let field = file
            .offsets
            .optional
            .and_then(|offset| offset.checked_add(optional::CHECKSUM_OFFSET));
        Self {
            stored: file.optional.map(|header| header.checksum),
            computed: field.map(|field| compute_checksum(data, Some(field))),
        }
    }

    /// Returns `true` if the stored value equals the computed one.
    ///
    /// [`None`] when there is nothing to compare.
    #[must_use]
    pub fn is_consistent(&self) -> Option<bool> {
        match (self.stored, self.computed) {
            (Some(stored), Some(computed)) => Some(stored == computed),
            _ => None,
        }
    }

    /// Returns `true` if a non-zero checksum is stored.
    ///
    /// Zero means "not set": linkers leave it alone unless the image is meant to
    /// be verified, so it must not be reported as a mismatch.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.stored.is_some_and(|stored| stored != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::{ChecksumInfo, compute_checksum};
    use crate::limits::Limits;
    use crate::pe::{PeFile, coff, optional};
    use crate::testutil::PeBuilder;

    #[test]
    fn an_empty_input_has_a_zero_checksum() {
        assert_eq!(compute_checksum(&[], None), 0);
        assert_eq!(compute_checksum(&[], Some(0)), 0);
    }

    #[test]
    fn words_are_summed_with_the_file_length() {
        // 0x3231 + 0x3433 = 0x6664, plus the four bytes of input.
        assert_eq!(compute_checksum(b"1234", None), 0x6668);
        // The odd trailing byte is added as a word.
        assert_eq!(compute_checksum(b"12345", None), 0x669E);
        assert_eq!(compute_checksum(b"123456789", None), 0xD512);
    }

    #[test]
    fn the_checksum_field_is_masked_not_skipped() {
        // Both words collapse to zero, so only the length remains.
        assert_eq!(compute_checksum(&[0xFF; 4], Some(0)), 4);

        // An unaligned field at offset 1 covers bytes 1..5, so only the first
        // byte of the first word survives: 0x00FF plus the length.
        assert_eq!(compute_checksum(&[0xFF; 4], Some(1)), 0x103);
    }

    #[test]
    fn a_field_past_the_end_masks_nothing() {
        assert_eq!(
            compute_checksum(b"1234", Some(4)),
            compute_checksum(b"1234", None)
        );
    }

    #[test]
    fn the_field_value_does_not_change_the_result() {
        let mut builder = PeBuilder::pe32();
        let field = builder.optional_offset() + optional::CHECKSUM_OFFSET;
        let before = compute_checksum(builder.bytes(), Some(field));
        assert!(builder.patch_u32(field, 0xDEAD_BEEF));
        assert_eq!(compute_checksum(builder.bytes(), Some(field)), before);
    }

    /// Vectors produced by `MapFileAndCheckSumW` from `imagehlp.dll` for the
    /// bytes of the fixtures below, so the implementation is pinned to Windows
    /// and not to itself.
    #[test]
    fn windows_vectors_match() {
        let pe32 = PeBuilder::pe32();
        let field = pe32.optional_offset() + optional::CHECKSUM_OFFSET;
        assert_eq!(compute_checksum(pe32.bytes(), Some(field)), 0x0000_9205);

        let pe32plus = PeBuilder::pe32plus();
        let field = pe32plus.optional_offset() + optional::CHECKSUM_OFFSET;
        assert_eq!(compute_checksum(pe32plus.bytes(), Some(field)), 0x0000_36EF);
    }

    /// The algorithm written out word by word, as an oracle for the chunked
    /// implementation: it has no accumulator trick to get wrong.
    fn reference_checksum(data: &[u8], field: Option<usize>) -> u32 {
        let mut words: Vec<u16> = data
            .chunks(2)
            .map(|chunk| match chunk {
                [low, high] => u16::from_le_bytes([*low, *high]),
                [low] => u16::from(*low),
                _ => 0,
            })
            .collect();
        if let Some(start) = field {
            for offset in start..start.saturating_add(4) {
                if data.get(offset).is_some() {
                    let shift = (offset & 1) * 8;
                    if let Some(word) = words.get_mut(offset / 2) {
                        *word &= !(0x00FF_u16 << shift);
                    }
                }
            }
        }
        let mut sum: u64 = words.iter().map(|&word| u64::from(word)).sum();
        while sum > u64::from(u16::MAX) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        (sum as u32).saturating_add(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    #[test]
    fn dense_inputs_match_the_word_by_word_oracle() {
        // The pinned Windows vectors are sparse fixtures: their bytes are mostly
        // zero, so an accumulator that wraps still lands on the right residue.
        // Dense input does not — this is the case the corpus regression hit.
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        for size in [0usize, 1, 2, 7, 8, 9, 1023, 4096, 64 * 1024] {
            let mut data = vec![0_u8; size];
            for byte in &mut data {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state >> 33) as u8;
            }

            assert_eq!(
                compute_checksum(&data, None),
                reference_checksum(&data, None),
                "unmasked, size {size}"
            );
            for field in [size / 2, size / 2 + 1, size.saturating_sub(2)] {
                assert_eq!(
                    compute_checksum(&data, Some(field)),
                    reference_checksum(&data, Some(field)),
                    "masked at {field}, size {size}"
                );
            }
        }
    }

    #[test]
    fn writing_the_computed_value_makes_the_image_consistent() {
        let mut builder = PeBuilder::pe32();
        let field = builder.optional_offset() + optional::CHECKSUM_OFFSET;
        let computed = compute_checksum(builder.bytes(), Some(field));
        assert!(builder.patch_u32(field, computed));

        let file = PeFile::parse(builder.bytes(), &Limits::default());
        let info = ChecksumInfo::compute(builder.bytes(), &file);
        assert_eq!(info.stored, Some(computed));
        assert_eq!(info.is_consistent(), Some(true));
        assert!(info.is_set());
    }

    #[test]
    fn a_zero_stored_checksum_is_not_set() {
        let builder = PeBuilder::pe32();
        let file = PeFile::parse(builder.bytes(), &Limits::default());
        let info = ChecksumInfo::compute(builder.bytes(), &file);

        assert_eq!(info.stored, Some(0));
        assert!(!info.is_set());
        assert_eq!(info.is_consistent(), Some(false));
    }

    #[test]
    fn without_an_optional_header_there_is_nothing_to_compare() {
        let mut builder = PeBuilder::pe32();
        assert!(builder.patch_u16(
            builder.coff_offset() + coff::SIZE_OF_OPTIONAL_HEADER_OFFSET,
            0
        ));
        let file = PeFile::parse(builder.bytes(), &Limits::default());
        let info = ChecksumInfo::compute(builder.bytes(), &file);

        assert_eq!(info.stored, None);
        assert_eq!(info.computed, None);
        assert_eq!(info.is_consistent(), None);
        assert!(!info.is_set());
    }
}
