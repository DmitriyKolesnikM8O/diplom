//! The Rich header.
//!
//! The Rich header is an undocumented block that the Microsoft linker writes
//! between the DOS stub and the PE signature. It lists the toolchain components
//! used to build the image (`comp.id`, `count`) and is XOR-obfuscated with a
//! checksum key. Windows ignores the block, so it can be edited or zeroed
//! without breaking the file — which is exactly why it is useful for
//! attribution and why attackers strip it.
//!
//! Layout, all fields little-endian:
//!
//! ```text
//! DanS ^ key | 0 ^ key | 0 ^ key | 0 ^ key   (16 bytes, the DanS block)
//! comp.id ^ key | count ^ key                (8 bytes per entry)
//! "Rich" | key                               (8 bytes, never masked)
//! ```
//!
//! The key is a checksum over the DOS stub and the entries. The linker starts
//! from the file offset of the DanS block, adds `rol32(byte[i], i % 32)` for
//! every stub byte and `rol32(comp.id, count % 32)` for every entry, and
//! treats `e_lfanew` as zero. The algorithm was reconstructed from the linker
//! and verified on real system images; see
//! `docs/experiments/2026-11-28-rich-header-corpus.md`.
//!
//! A "Rich" string in the DOS stub is not proof of a header: the marker can
//! occur by chance. [`RichHeader::parse`] therefore requires a `DanS` block or
//! a checksum that proves a zeroed `DanS` block, and returns [`None`] otherwise.

use crate::pe::dos;

/// The four-byte `Rich` marker that closes the header.
pub const RICH_MAGIC: [u8; 4] = *b"Rich";

/// The `DanS` marker as a little-endian word, before XOR with the key.
pub const DANS_MAGIC: u32 = 0x536E_6144;

/// Size of the `DanS` block: the marker and three zero words.
pub const DANS_BLOCK_SIZE: usize = 16;

/// Size of one `(comp.id, count)` entry.
pub const ENTRY_SIZE: usize = 8;

/// Size of the trailing `Rich` marker and the key.
pub const RICH_BLOCK_SIZE: usize = 8;

/// Safety cap on the number of entries kept in the model.
///
/// The cap is local to this module rather than a [`crate::limits::Limits`]
/// field: the block is not part of the loader's model, and changing `Limits`
/// would change the report schema. The true slot count is kept in
/// [`RichHeader::entry_slots`], so a rule can still report an absurd count.
pub const MAX_ENTRIES: usize = 16_384;

/// One `(comp.id, count)` pair of the Rich header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RichEntry {
    /// Toolchain component identifier: product id in the low word, build
    /// number in the high word.
    pub comp_id: u32,
    /// Number of times the component was used.
    pub count: u32,
}

impl RichEntry {
    /// Returns the low word of [`Self::comp_id`], the product identifier.
    #[must_use]
    pub const fn product_id(self) -> u16 {
        (self.comp_id & 0xFFFF) as u16
    }

    /// Returns the high word of [`Self::comp_id`], the build number.
    #[must_use]
    pub const fn build(self) -> u16 {
        (self.comp_id >> 16) as u16
    }
}

/// A parsed Rich header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichHeader {
    /// File offset of the `Rich` marker.
    pub offset: usize,
    /// The key stored after `Rich`.
    pub key: u32,
    /// File offset of the `DanS` block, when it is readable.
    pub dans_offset: Option<usize>,
    /// `true` when the `DanS` block was zeroed and only the checksum proves
    /// that the header is genuine.
    pub dans_zeroed: bool,
    /// The checksum recomputed from the stub and the entries.
    ///
    /// [`None`] when the block start is unknown, because the checksum cannot be
    /// reconstructed without it.
    pub checksum: Option<u32>,
    /// Entries that were read, in file order. Capped at [`MAX_ENTRIES`].
    pub entries: Vec<RichEntry>,
    /// Number of entry slots in the block, even when [`Self::entries`] was
    /// capped.
    pub entry_slots: usize,
    /// Bytes between the end of the `Rich` marker and the PE signature.
    pub trailing_bytes: usize,
    /// `true` when [`Self::entries`] was truncated by [`MAX_ENTRIES`].
    pub truncated: bool,
}

impl RichHeader {
    /// Parses the Rich header of an image whose PE signature is at `pe_offset`.
    ///
    /// Returns [`None`] when the file has no genuine Rich header. The function
    /// never panics: every access goes through [`slice::get`].
    #[must_use]
    pub fn parse(data: &[u8], pe_offset: usize) -> Option<Self> {
        let search_end = pe_offset.min(data.len());
        if search_end <= dos::DOS_HEADER_SIZE {
            return None;
        }
        let offset = find_last(data, &RICH_MAGIC, dos::DOS_HEADER_SIZE, search_end)?;
        let key = read_u32(data, offset.checked_add(4)?)?;
        let block_end = offset.checked_add(RICH_BLOCK_SIZE)?;
        let trailing_bytes = pe_offset.saturating_sub(block_end);

        let (dans_offset, dans_zeroed) = match find_dans(data, offset, key) {
            Some(dans) => (dans, false),
            None => (recover_zeroed_dans(data, offset, key)?, true),
        };

        let start = dans_offset.checked_add(DANS_BLOCK_SIZE)?;
        let slots = offset.saturating_sub(start) / ENTRY_SIZE;
        let keep = slots.min(MAX_ENTRIES);
        let mut entries = Vec::with_capacity(keep);
        for index in 0..keep {
            let Some(position) = index
                .checked_mul(ENTRY_SIZE)
                .and_then(|delta| start.checked_add(delta))
            else {
                break;
            };
            let (Some(comp_id), Some(count)) = (
                read_u32(data, position),
                read_u32(data, position.saturating_add(4)),
            ) else {
                break;
            };
            entries.push(RichEntry {
                comp_id: comp_id ^ key,
                count: count ^ key,
            });
        }

        Some(Self {
            offset,
            key,
            dans_offset: Some(dans_offset),
            dans_zeroed,
            checksum: compute_checksum(data, dans_offset, offset, key),
            entries,
            entry_slots: slots,
            trailing_bytes,
            truncated: slots > MAX_ENTRIES,
        })
    }

    /// Returns the file offset just past the `Rich` marker.
    #[must_use]
    pub fn block_end(&self) -> usize {
        self.offset.saturating_add(RICH_BLOCK_SIZE)
    }

    /// Returns `true` when the stored key matches the recomputed checksum.
    ///
    /// Returns [`None`] when the checksum could not be recomputed.
    #[must_use]
    pub fn checksum_matches(&self) -> Option<bool> {
        self.checksum.map(|checksum| checksum == self.key)
    }
}

/// Recomputes the Rich checksum from the file bytes.
///
/// The sum starts at `dans_offset`, covers `data[..dans_offset]` while
/// skipping `e_lfanew` (the linker treats it as zero), and then adds one
/// rotated `comp.id` per entry between `dans_offset + 16` and `rich_offset`.
///
/// Returns [`None`] when the ranges are out of bounds.
#[must_use]
pub fn compute_checksum(
    data: &[u8],
    dans_offset: usize,
    rich_offset: usize,
    key: u32,
) -> Option<u32> {
    let stub = data.get(..dans_offset)?;
    let mut sum = u32::try_from(dans_offset).ok()?;
    for (index, &byte) in stub.iter().enumerate() {
        if (dos::E_LFANEW_OFFSET..dos::E_LFANEW_OFFSET + 4).contains(&index) {
            continue;
        }
        sum = sum.wrapping_add(u32::from(byte).rotate_left((index % 32) as u32));
    }

    let mut position = dans_offset.checked_add(DANS_BLOCK_SIZE)?;
    while let Some(end) = position.checked_add(ENTRY_SIZE) {
        if end > rich_offset {
            break;
        }
        let comp_id = read_u32(data, position)? ^ key;
        let count = read_u32(data, position.saturating_add(4))? ^ key;
        sum = sum.wrapping_add(comp_id.rotate_left(count % 32));
        position = end;
    }

    Some(sum)
}

/// Returns the last occurrence of `needle` in `haystack[from..to]`.
fn find_last(haystack: &[u8], needle: &[u8], from: usize, to: usize) -> Option<usize> {
    let window = haystack.get(from..to)?;
    window
        .windows(needle.len())
        .rposition(|candidate| candidate == needle)
        .map(|position| from + position)
}

/// Finds the `DanS` block by XOR-searching backwards from `Rich`.
fn find_dans(data: &[u8], rich_offset: usize, key: u32) -> Option<usize> {
    let expected = DANS_MAGIC ^ key;
    let mut offset = rich_offset.checked_sub(DANS_BLOCK_SIZE)? & !3;
    if offset < dos::DOS_HEADER_SIZE {
        return None;
    }
    loop {
        if read_u32(data, offset) == Some(expected) {
            return Some(offset);
        }
        if offset < dos::DOS_HEADER_SIZE + 4 {
            return None;
        }
        offset -= 4;
    }
}

/// Reconstructs the position of a zeroed `DanS` block.
///
/// When the marker is overwritten with zeros, the entries and the key survive,
/// so the checksum still identifies the original block. The function walks the
/// possible block starts in the window that could hold at most [`MAX_ENTRIES`]
/// entries, checks the masked zero signature, and accepts the start whose
/// checksum equals the key.
fn recover_zeroed_dans(data: &[u8], rich_offset: usize, key: u32) -> Option<usize> {
    if !rich_offset.is_multiple_of(8) || rich_offset < dos::DOS_HEADER_SIZE + DANS_BLOCK_SIZE {
        return None;
    }

    const WINDOW: usize = MAX_ENTRIES * ENTRY_SIZE + DANS_BLOCK_SIZE;
    let floor = rich_offset.saturating_sub(WINDOW).max(dos::DOS_HEADER_SIZE);
    let first = floor.checked_add(7)? & !7;
    let last = rich_offset.checked_sub(DANS_BLOCK_SIZE)?;
    if first > last {
        return None;
    }

    // prefix[j] is the checksum of the stub ending at `first + 8 * j`.
    let mut prefix = Vec::new();
    let mut sum = 0u32;
    for (index, &byte) in data.get(..first)?.iter().enumerate() {
        if (dos::E_LFANEW_OFFSET..dos::E_LFANEW_OFFSET + 4).contains(&index) {
            continue;
        }
        sum = sum.wrapping_add(u32::from(byte).rotate_left((index % 32) as u32));
    }
    let mut offset = first;
    loop {
        prefix.push(sum.wrapping_add(u32::try_from(offset).ok()?));
        if offset >= last {
            break;
        }
        let next = offset.checked_add(8)?;
        for (index, &byte) in data.get(offset..next)?.iter().enumerate() {
            let absolute = offset.saturating_add(index);
            sum = sum.wrapping_add(u32::from(byte).rotate_left((absolute % 32) as u32));
        }
        offset = next;
    }

    // entry_sums[k] is the contribution of the last k entry slots.
    let slots = last.saturating_sub(first) / 8;
    let mut entry_sums: Vec<u32> = Vec::with_capacity(slots.saturating_add(1));
    entry_sums.push(0);
    for count in 1..=slots {
        let start = rich_offset.checked_sub(count.checked_mul(8)?)?;
        let comp_id = read_u32(data, start)? ^ key;
        let uses = read_u32(data, start.saturating_add(4))? ^ key;
        let previous = entry_sums.last().copied()?;
        entry_sums.push(previous.wrapping_add(comp_id.rotate_left(uses % 32)));
    }

    // Prefer the block start closest to `Rich`: it assumes the fewest entries.
    for index in (0..=slots).rev() {
        let dans = first.checked_add(index.checked_mul(8)?)?;
        if read_u32(data, dans) != Some(0) {
            continue;
        }
        let padding = [
            read_u32(data, dans.saturating_add(4))?,
            read_u32(data, dans.saturating_add(8))?,
            read_u32(data, dans.saturating_add(12))?,
        ];
        if padding.iter().any(|&word| word != 0 && word != key) {
            continue;
        }
        let entries = slots.checked_sub(index)?;
        let computed = prefix.get(index)?.wrapping_add(*entry_sums.get(entries)?);
        if computed == key {
            return Some(dans);
        }
    }

    None
}

/// Reads a little-endian `u32`, returning [`None`] when it is out of bounds.
fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::{
        DANS_BLOCK_SIZE, DANS_MAGIC, ENTRY_SIZE, MAX_ENTRIES, RICH_BLOCK_SIZE, RICH_MAGIC,
        RichHeader, compute_checksum, read_u32,
    };

    /// Writes a little-endian `u32` at `offset`.
    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        if let Some(slot) = bytes.get_mut(offset..offset + 4) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
    }

    /// Builds a header with `entries` and returns the bytes and `e_lfanew`.
    ///
    /// With `key = None` the key is the checksum the algorithm computes, so the
    /// header is valid. A concrete key produces the checksum-mismatch fixture.
    fn build(entries: &[(u32, u32)], key: Option<u32>) -> (Vec<u8>, usize) {
        let dans = 0x80;
        let rich = dans + DANS_BLOCK_SIZE + entries.len() * ENTRY_SIZE;
        let pe = (rich + RICH_BLOCK_SIZE + 7) & !7;
        let mut bytes = vec![0u8; pe];

        put_u32(&mut bytes, dans, DANS_MAGIC);
        for (index, &(comp_id, count)) in entries.iter().enumerate() {
            let offset = dans + DANS_BLOCK_SIZE + index * ENTRY_SIZE;
            put_u32(&mut bytes, offset, comp_id);
            put_u32(&mut bytes, offset + 4, count);
        }
        if let Some(slot) = bytes.get_mut(rich..rich + 4) {
            slot.copy_from_slice(&RICH_MAGIC);
        }

        let chosen = key.unwrap_or_else(|| {
            compute_checksum(&bytes, dans, rich, 0).expect("the stub and entries are in bounds")
        });
        for offset in (dans..rich).step_by(4) {
            if let Some(word) = read_u32(&bytes, offset) {
                put_u32(&mut bytes, offset, word ^ chosen);
            }
        }
        put_u32(&mut bytes, rich + 4, chosen);

        (bytes, pe)
    }

    #[test]
    fn a_zero_stub_checksum_is_the_dans_offset() {
        let bytes = vec![0u8; 0x80];
        assert_eq!(compute_checksum(&bytes, 0x80, 0x80, 0), Some(0x80));
    }

    #[test]
    fn entries_are_rotated_by_their_count() {
        // One entry: comp.id 0x00010000 rotated left by 0x14 is 0x10.
        let (bytes, pe) = build(&[(0x0001_0000, 0x14)], None);
        let rich = RichHeader::parse(&bytes, pe).expect("header");
        assert_eq!(rich.checksum, Some(0x90));
        assert_eq!(rich.key, 0x90);
    }

    #[test]
    fn a_well_formed_header_is_parsed() {
        let entries = [(0x0001_0000u32, 0x0554u32), (0x0103_72D3, 0x0004)];
        let (bytes, pe) = build(&entries, None);

        let rich = RichHeader::parse(&bytes, pe).expect("header");
        assert_eq!(rich.offset, 0x80 + DANS_BLOCK_SIZE + 2 * ENTRY_SIZE);
        assert_eq!(rich.dans_offset, Some(0x80));
        assert!(!rich.dans_zeroed);
        assert!(!rich.truncated);
        assert_eq!(rich.entry_slots, 2);
        assert_eq!(rich.entries.len(), 2);
        assert_eq!(rich.trailing_bytes, 0);
        assert_eq!(rich.checksum, Some(rich.key));
        assert_eq!(rich.checksum_matches(), Some(true));
        assert_eq!(rich.block_end(), rich.offset + RICH_BLOCK_SIZE);

        let first = rich.entries.first().expect("entry");
        assert_eq!(first.product_id(), 0x0000);
        assert_eq!(first.build(), 0x0001);
    }

    #[test]
    fn a_wrong_key_is_reported_as_a_mismatch() {
        let (bytes, pe) = build(&[(0x0001_0000, 0x0554)], Some(0xDEAD_BEEF));
        let rich = RichHeader::parse(&bytes, pe).expect("header");

        assert_eq!(rich.key, 0xDEAD_BEEF);
        assert_eq!(rich.checksum_matches(), Some(false));
    }

    #[test]
    fn a_zeroed_dans_block_is_recovered_from_the_checksum() {
        let entries = [(0x0001_0000u32, 0x0554u32), (0x0103_72D3, 0x0004)];
        let (mut bytes, pe) = build(&entries, None);
        if let Some(block) = bytes.get_mut(0x80..0x80 + DANS_BLOCK_SIZE) {
            block.fill(0);
        }

        let rich = RichHeader::parse(&bytes, pe).expect("header");
        assert!(rich.dans_zeroed);
        assert_eq!(rich.dans_offset, Some(0x80));
        assert_eq!(rich.entries.len(), 2);
        assert_eq!(rich.checksum_matches(), Some(true));
    }

    #[test]
    fn a_zeroed_block_with_no_entries_is_recovered() {
        let (mut bytes, pe) = build(&[], None);
        if let Some(block) = bytes.get_mut(0x80..0x80 + DANS_BLOCK_SIZE) {
            block.fill(0);
        }

        let rich = RichHeader::parse(&bytes, pe).expect("header");
        assert!(rich.dans_zeroed);
        assert_eq!(rich.entry_slots, 0);
        assert!(rich.entries.is_empty());
        assert_eq!(rich.checksum_matches(), Some(true));
    }

    #[test]
    fn a_random_rich_string_is_not_a_header() {
        let mut bytes = vec![0xAAu8; 0x200];
        let rich = 0x100;
        if let Some(slot) = bytes.get_mut(rich..rich + 4) {
            slot.copy_from_slice(&RICH_MAGIC);
        }
        put_u32(&mut bytes, rich + 4, 0x1234_5678);

        assert!(RichHeader::parse(&bytes, 0x180).is_none());
    }

    #[test]
    fn the_entry_count_is_capped_but_the_checksum_is_not() {
        let entries: Vec<(u32, u32)> = (0..=MAX_ENTRIES).map(|index| (index as u32, 1)).collect();
        let (bytes, pe) = build(&entries, None);

        let rich = RichHeader::parse(&bytes, pe).expect("header");
        assert!(rich.truncated);
        assert_eq!(rich.entries.len(), MAX_ENTRIES);
        assert_eq!(rich.entry_slots, MAX_ENTRIES + 1);
        // The checksum must be computed over every slot, not only the kept ones.
        assert_eq!(rich.checksum_matches(), Some(true));
    }

    #[test]
    fn trailing_bytes_are_measured() {
        let (mut bytes, pe) = build(&[(0x0001_0000, 0x0554)], None);
        // Insert eight garbage bytes between the Rich block and the PE
        // signature, then move `e_lfanew` accordingly.
        for _ in 0..8 {
            bytes.insert(pe, 0xAA);
        }
        put_u32(&mut bytes, 0x3C, (pe + 8) as u32);

        let rich = RichHeader::parse(&bytes, pe + 8).expect("header");
        assert_eq!(rich.trailing_bytes, 8);
    }

    #[test]
    fn a_pe_offset_inside_the_dos_header_has_no_header() {
        assert!(RichHeader::parse(&[0u8; 0x80], 0x20).is_none());
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x1234_5678_9ABC_DEF0_u64;
        for _ in 0..500 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let length = (state % 512) as usize;
            let mut bytes = vec![0u8; length];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state & 0xFF) as u8;
            }
            let pe_offset = (state % 600) as usize;
            let _ = RichHeader::parse(&bytes, pe_offset);
        }
    }
}
