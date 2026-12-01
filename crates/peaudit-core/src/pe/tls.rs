//! TLS directory: per-thread initialization callbacks.
//!
//! The TLS directory is a small structure of **virtual addresses**, not RVAs:
//! every pointer it holds is an address in the loaded image, so the parser has
//! to subtract `ImageBase` before it can map anything. `PE32` stores 32-bit
//! addresses in a 24-byte structure, `PE32+` stores 64-bit addresses in a
//! 40-byte one.
//!
//! The interesting part is the callback array, which `AddressOfCallBacks`
//! points at: an array of addresses terminated by a zero address. The array is
//! linear, so the only way to make the parser loop is to omit the terminator;
//! [`Limits::max_tls_callbacks`] bounds that, and unlike a missing import
//! terminator it is a finding worth reporting (`PE-TLS-004`) rather than a
//! routine truncation.
//!
//! Everything is descriptive: a directory outside the image, an array that does
//! not map, a callback whose address falls below `ImageBase`, or an array that
//! runs past the file is a model flag (ADR-0005). Only the safety cap produces
//! a diagnostic, because then the model really contains less than the file
//! declares.
//!
//! The parser keeps the section index of every callback so a rule can tell
//! whether the target lives in executable memory without recomputing the
//! mapping.

use crate::bytes::Reader;
use crate::error::Diagnostic;
use crate::limits::Limits;
use crate::pe::{
    DataDirectory, PeFile, RvaMapping, RvaStrategy, limit_diagnostic, map_file_offset, optional,
    slice_at,
};

/// Size of one `IMAGE_TLS_DIRECTORY32`.
pub const TLS_DIRECTORY32_SIZE: usize = 24;
/// Size of one `IMAGE_TLS_DIRECTORY64`.
pub const TLS_DIRECTORY64_SIZE: usize = 40;
/// Size of one callback address in a `PE32` image.
pub const CALLBACK32_SIZE: usize = 4;
/// Size of one callback address in a `PE32+` image.
pub const CALLBACK64_SIZE: usize = 8;

/// One entry of the callback array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlsCallback {
    /// Position in the array, starting at zero.
    pub index: usize,
    /// File offset of the array slot that holds this address.
    pub offset: u64,
    /// The callback address exactly as stored: a VA, not an RVA.
    pub va: u64,
    /// `va - ImageBase`, absent when the address is below `ImageBase` or does
    /// not fit in 32 bits.
    pub rva: Option<u32>,
    /// How the RVA maps under [`RvaStrategy::Spec`], or [`RvaMapping::Unmapped`]
    /// when no RVA could be computed.
    pub mapping: RvaMapping,
    /// Index of the section whose span contains the RVA, absent when the target
    /// is outside every section (headers, gaps, or an uncomputed RVA).
    ///
    /// This is what `PE-TLS-003` inspects: a callback in a section without
    /// `SCN_MEM_EXECUTE` is suspicious regardless of the bytes there.
    pub section: Option<usize>,
}

impl TlsCallback {
    /// Returns `true` when the callback address resolves to the image.
    #[must_use]
    pub const fn is_mapped(&self) -> bool {
        self.mapping.is_mapped()
    }

    /// Returns the file offset the callback points at, when it is file-backed.
    #[must_use]
    pub const fn file_offset(&self) -> Option<u64> {
        self.mapping.file_offset()
    }
}

/// The TLS directory as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsDirectory {
    /// `VirtualAddress` of directory entry 9.
    pub directory_rva: u32,
    /// `Size` of directory entry 9.
    pub directory_size: u32,
    /// File offset of the directory, absent when the RVA does not map.
    pub directory_offset: Option<u64>,
    /// `true` when the image is `PE32+` and addresses are 64-bit.
    pub is_64: bool,
    /// `StartAddressOfRawData`, a VA.
    pub start_address_of_raw_data: u64,
    /// `EndAddressOfRawData`, a VA.
    pub end_address_of_raw_data: u64,
    /// `AddressOfIndex`, a VA.
    pub address_of_index: u64,
    /// `AddressOfCallBacks`, a VA of the callback array.
    pub address_of_callbacks: u64,
    /// `SizeOfZeroFill`.
    pub size_of_zero_fill: u32,
    /// `Characteristics`, including the alignment bits.
    pub characteristics: u32,
    /// `true` when the directory structure itself does not fit in the file.
    pub directory_truncated: bool,
    /// RVA of the callback array, absent when `AddressOfCallBacks` is zero or
    /// cannot be turned into an RVA.
    pub callbacks_rva: Option<u32>,
    /// Callbacks that were read, without the zero terminator.
    pub callbacks: Vec<TlsCallback>,
    /// `true` when the zero terminator was seen.
    pub callbacks_terminated: bool,
    /// `true` when the array ended at end-of-file or at the safety limit first.
    pub callbacks_truncated: bool,
    /// `true` when `AddressOfCallBacks` is not zero but the array does not map.
    pub callbacks_array_unmapped: bool,
    /// `true` when [`Limits::max_tls_callbacks`] stopped the array.
    pub limit_exceeded: bool,
}

impl TlsDirectory {
    /// Returns `true` when the directory entry declares no TLS.
    ///
    /// A zero RVA means "no TLS directory" whatever `Size` says, as for the
    /// other nested directories.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.directory_rva == 0
    }

    /// Returns `true` when an RVA was declared but it maps nowhere.
    #[must_use]
    pub const fn is_unmapped(&self) -> bool {
        self.directory_rva != 0 && self.directory_offset.is_none()
    }

    /// Returns `true` when the directory declares a callback array.
    #[must_use]
    pub const fn declares_callbacks(&self) -> bool {
        self.address_of_callbacks != 0
    }

    /// Returns `true` when the callback array was read but never terminated.
    #[must_use]
    pub const fn callbacks_unterminated(&self) -> bool {
        self.callbacks_rva.is_some() && !self.callbacks_terminated
    }

    /// Returns the first callback that does not resolve to the image.
    #[must_use]
    pub fn first_unmapped_callback(&self) -> Option<&TlsCallback> {
        self.callbacks.iter().find(|callback| !callback.is_mapped())
    }
}

/// Parses the TLS directory of `file`.
///
/// `data` is the whole file; `file` must already contain the optional header
/// and the section table, because the directory holds VAs that are turned into
/// RVAs and then into file offsets.
pub(crate) fn parse(
    data: &[u8],
    file: &PeFile,
    limits: &Limits,
) -> (TlsDirectory, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(directory) = find_directory(file) else {
        return (TlsDirectory::default(), diagnostics);
    };
    let is_64 = file.optional.is_some_and(|header| header.is_pe32_plus());
    let mut tls = TlsDirectory {
        directory_rva: directory.virtual_address,
        directory_size: directory.size,
        is_64,
        ..TlsDirectory::default()
    };
    if directory.virtual_address == 0 {
        return (tls, diagnostics);
    }
    let Some(start) = map_file_offset(file, directory.virtual_address) else {
        return (tls, diagnostics);
    };
    tls.directory_offset = Some(start);

    let size = if is_64 {
        TLS_DIRECTORY64_SIZE
    } else {
        TLS_DIRECTORY32_SIZE
    };
    let Some(fields) =
        slice_at(data, start, size).and_then(|raw| DirectoryFields::parse(raw, is_64))
    else {
        tls.directory_truncated = true;
        return (tls, diagnostics);
    };
    tls.start_address_of_raw_data = fields.start_address_of_raw_data;
    tls.end_address_of_raw_data = fields.end_address_of_raw_data;
    tls.address_of_index = fields.address_of_index;
    tls.address_of_callbacks = fields.address_of_callbacks;
    tls.size_of_zero_fill = fields.size_of_zero_fill;
    tls.characteristics = fields.characteristics;

    if fields.address_of_callbacks == 0 {
        return (tls, diagnostics);
    }
    let image_base = file.optional.map_or(0, |header| header.image_base);
    let Some(callbacks_rva) = va_to_rva(image_base, fields.address_of_callbacks) else {
        tls.callbacks_array_unmapped = true;
        return (tls, diagnostics);
    };
    tls.callbacks_rva = Some(callbacks_rva);
    let Some(callbacks_offset) = map_file_offset(file, callbacks_rva) else {
        tls.callbacks_array_unmapped = true;
        return (tls, diagnostics);
    };

    let width = if is_64 {
        CALLBACK64_SIZE
    } else {
        CALLBACK32_SIZE
    };
    let mut offset = callbacks_offset;
    for index in 0..limits.max_tls_callbacks {
        let Some(va) = read_va(data, offset, width) else {
            tls.callbacks_truncated = true;
            break;
        };
        if va == 0 {
            tls.callbacks_terminated = true;
            break;
        }
        tls.callbacks
            .push(callback(file, image_base, index, offset, va));
        offset = offset.saturating_add(width as u64);
    }
    if !tls.callbacks_terminated && !tls.callbacks_truncated {
        // The loop ran out of budget before seeing the zero terminator: the
        // model now holds fewer callbacks than the file declares.
        tls.callbacks_truncated = true;
        tls.limit_exceeded = true;
        diagnostics.push(limit_diagnostic(
            offset,
            "TLS callback count",
            limits.max_tls_callbacks,
        ));
    }

    (tls, diagnostics)
}

/// Builds one callback from the address stored in the array.
fn callback(file: &PeFile, image_base: u64, index: usize, offset: u64, va: u64) -> TlsCallback {
    let rva = va_to_rva(image_base, va);
    let mapping = rva.map_or(RvaMapping::Unmapped, |rva| {
        file.map_rva(rva, RvaStrategy::Spec)
    });
    let section = rva.and_then(|rva| file.section_index_of_rva(rva));
    TlsCallback {
        index,
        offset,
        va,
        rva,
        mapping,
        section,
    }
}

/// Turns a virtual address into an RVA by subtracting the image base.
///
/// Returns [`None`] when the address is below the base or the difference does
/// not fit in 32 bits; both mean the address does not belong to this image.
fn va_to_rva(image_base: u64, va: u64) -> Option<u32> {
    u32::try_from(va.checked_sub(image_base)?).ok()
}

/// Reads one callback address of the given width.
fn read_va(data: &[u8], offset: u64, width: usize) -> Option<u64> {
    let bytes = slice_at(data, offset, width)?;
    let mut reader = Reader::new(bytes);
    if width == CALLBACK64_SIZE {
        reader.read_u64().ok()
    } else {
        reader.read_u32().ok().map(u64::from)
    }
}

/// Returns the TLS directory entry, if the optional header has one.
fn find_directory(file: &PeFile) -> Option<DataDirectory> {
    file.directories
        .iter()
        .find(|directory| directory.index == optional::DIRECTORY_TLS)
        .copied()
}

/// The fields of `IMAGE_TLS_DIRECTORY32` or `IMAGE_TLS_DIRECTORY64` the model
/// keeps.
#[derive(Debug, Clone, Copy)]
struct DirectoryFields {
    start_address_of_raw_data: u64,
    end_address_of_raw_data: u64,
    address_of_index: u64,
    address_of_callbacks: u64,
    size_of_zero_fill: u32,
    characteristics: u32,
}

impl DirectoryFields {
    /// Reads the fields, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8], is_64: bool) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let (start, end, index, callbacks) = if is_64 {
            (
                reader.read_u64().ok()?,
                reader.read_u64().ok()?,
                reader.read_u64().ok()?,
                reader.read_u64().ok()?,
            )
        } else {
            (
                u64::from(reader.read_u32().ok()?),
                u64::from(reader.read_u32().ok()?),
                u64::from(reader.read_u32().ok()?),
                u64::from(reader.read_u32().ok()?),
            )
        };
        Some(Self {
            start_address_of_raw_data: start,
            end_address_of_raw_data: end,
            address_of_index: index,
            address_of_callbacks: callbacks,
            size_of_zero_fill: reader.read_u32().ok()?,
            characteristics: reader.read_u32().ok()?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::{
        CALLBACK32_SIZE, CALLBACK64_SIZE, TLS_DIRECTORY32_SIZE, TLS_DIRECTORY64_SIZE, TlsDirectory,
        va_to_rva,
    };
    use crate::limits::Limits;
    use crate::pe::{ParseState, PeFile, RvaMapping, optional, section};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;
    /// Preferred base of the `PE32` fixture.
    const IMAGE_BASE32: u32 = 0x0040_0000;
    /// Preferred base of the `PE32+` fixture.
    const IMAGE_BASE64: u64 = 0x0000_0001_4000_0000;

    /// Patches the TLS directory entry (index 9).
    fn set_tls_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset() + 9 * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes an `IMAGE_TLS_DIRECTORY32` at `offset`.
    fn write_tls32(builder: &mut PeBuilder, offset: usize, callbacks_va: u32) {
        let mut bytes = [0u8; TLS_DIRECTORY32_SIZE];
        bytes[12..16].copy_from_slice(&callbacks_va.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Writes an `IMAGE_TLS_DIRECTORY64` at `offset`.
    fn write_tls64(builder: &mut PeBuilder, offset: usize, callbacks_va: u64) {
        let mut bytes = [0u8; TLS_DIRECTORY64_SIZE];
        bytes[24..32].copy_from_slice(&callbacks_va.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// A `PE32` image with one callback and a terminator.
    fn one_callback32() -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY32_SIZE as u32);
        write_tls32(&mut builder, RAW, IMAGE_BASE32 | 0x1040);
        assert!(builder.patch_bytes(RAW + 0x40, &(IMAGE_BASE32 | 0x1060).to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x44, &0u32.to_le_bytes()));
        builder.into_bytes()
    }

    fn parse(bytes: &[u8]) -> PeFile {
        let file = PeFile::parse(bytes, &Limits::default());
        assert_eq!(file.state(), ParseState::Complete, "{:?}", file.diagnostics);
        assert!(file.diagnostics.is_empty(), "{:?}", file.diagnostics);
        file
    }

    #[test]
    fn a_pe32_callback_is_stored_as_a_va_and_mapped_back() {
        let bytes = one_callback32();
        let file = parse(&bytes);
        let tls = &file.tls;

        assert_eq!(tls.directory_offset, Some(RAW as u64));
        assert!(!tls.directory_truncated);
        assert!(!tls.is_64);
        assert_eq!(tls.address_of_callbacks, u64::from(IMAGE_BASE32 | 0x1040));
        assert_eq!(tls.callbacks_rva, Some(0x1040));
        assert!(tls.callbacks_terminated);
        assert!(!tls.callbacks_truncated);
        assert!(!tls.callbacks_array_unmapped);
        assert!(!tls.limit_exceeded);

        assert_eq!(tls.callbacks.len(), 1);
        let callback = &tls.callbacks[0];
        assert_eq!(callback.index, 0);
        assert_eq!(callback.offset, (RAW + 0x40) as u64);
        assert_eq!(callback.va, u64::from(IMAGE_BASE32 | 0x1060));
        assert_eq!(callback.rva, Some(0x1060));
        assert_eq!(callback.mapping, RvaMapping::FileOffset(0x260));
        assert_eq!(callback.file_offset(), Some(0x260));
        assert_eq!(callback.section, Some(0));
        assert!(callback.is_mapped());
    }

    #[test]
    fn pe32plus_uses_eight_byte_addresses() {
        let mut builder = PeBuilder::pe32plus();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY64_SIZE as u32);
        write_tls64(&mut builder, RAW, IMAGE_BASE64 + 0x1040);
        assert!(builder.patch_bytes(RAW + 0x40, &(IMAGE_BASE64 + 0x1060).to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x48, &0u64.to_le_bytes()));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let tls = &file.tls;

        assert!(tls.is_64);
        assert_eq!(tls.callbacks_rva, Some(0x1040));
        assert_eq!(tls.callbacks.len(), 1);
        let callback = &tls.callbacks[0];
        assert_eq!(callback.va, IMAGE_BASE64 + 0x1060);
        assert_eq!(callback.rva, Some(0x1060));
        assert_eq!(callback.mapping, RvaMapping::FileOffset(0x260));
        assert_eq!(callback.section, Some(0));
    }

    #[test]
    fn a_directory_without_callbacks_is_still_a_directory() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY32_SIZE as u32);
        write_tls32(&mut builder, RAW, 0);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let tls = &file.tls;

        assert!(!tls.is_absent());
        assert!(!tls.declares_callbacks());
        assert_eq!(tls.callbacks_rva, None);
        assert!(tls.callbacks.is_empty());
        assert!(!tls.callbacks_terminated);
        assert!(!tls.callbacks_truncated);
        assert!(!tls.callbacks_array_unmapped);
    }

    #[test]
    fn an_absent_directory_is_reported_as_absent() {
        let bytes = PeBuilder::pe32().into_bytes();
        let file = parse(&bytes);

        assert!(file.tls.is_absent());
        assert_eq!(file.tls, TlsDirectory::default());
    }

    #[test]
    fn a_zero_rva_is_absent_even_when_a_size_is_declared() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0, TLS_DIRECTORY32_SIZE as u32);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert!(file.tls.is_absent());
        assert_eq!(file.tls.directory_size, TLS_DIRECTORY32_SIZE as u32);
        assert!(file.tls.directory_offset.is_none());
    }

    #[test]
    fn a_directory_outside_the_image_is_recorded_but_not_read() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x9000, TLS_DIRECTORY32_SIZE as u32);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert!(file.tls.is_unmapped());
        assert!(!file.tls.is_absent());
        assert_eq!(file.tls.directory_rva, 0x9000);
        assert!(file.tls.callbacks.is_empty());
    }

    #[test]
    fn a_directory_that_does_not_fit_is_marked_truncated() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY32_SIZE as u32);
        builder.truncate(RAW + 8);
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());

        assert_eq!(file.tls.directory_offset, Some(RAW as u64));
        assert!(file.tls.directory_truncated);
        assert!(file.tls.callbacks.is_empty());
        assert!(!file.tls.is_unmapped());
    }

    #[test]
    fn a_callback_array_outside_the_image_is_flagged() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY32_SIZE as u32);
        write_tls32(&mut builder, RAW, IMAGE_BASE32 | 0x9000);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let tls = &file.tls;

        assert!(tls.callbacks_array_unmapped);
        assert_eq!(tls.callbacks_rva, Some(0x9000));
        assert!(tls.callbacks.is_empty());
        assert!(!tls.callbacks_terminated);
        assert!(!tls.callbacks_truncated);
    }

    #[test]
    fn a_callback_below_the_image_base_has_no_rva() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY32_SIZE as u32);
        write_tls32(&mut builder, RAW, IMAGE_BASE32 | 0x1040);
        // 0x1000 is below ImageBase 0x00400000: it cannot be an address in
        // this image even though the array slot is readable.
        assert!(builder.patch_bytes(RAW + 0x40, &0x1000u32.to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x44, &0u32.to_le_bytes()));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let tls = &file.tls;

        assert_eq!(tls.callbacks.len(), 1);
        let callback = &tls.callbacks[0];
        assert_eq!(callback.va, 0x1000);
        assert_eq!(callback.rva, None);
        assert_eq!(callback.mapping, RvaMapping::Unmapped);
        assert_eq!(callback.section, None);
        assert!(!callback.is_mapped());
        assert_eq!(
            tls.first_unmapped_callback().map(|entry| entry.index),
            Some(0)
        );
    }

    #[test]
    fn an_unterminated_array_that_reaches_eof_is_truncated() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY32_SIZE as u32);
        write_tls32(&mut builder, RAW, IMAGE_BASE32 | 0x1040);
        for index in 0..3 {
            let slot = RAW + 0x40 + index * CALLBACK32_SIZE;
            let value = IMAGE_BASE32 | (0x1060 + index as u32 * 4);
            assert!(builder.patch_bytes(slot, &value.to_le_bytes()));
        }
        // Cut the file right after the third slot: no terminator remains.
        builder.truncate(RAW + 0x4C);

        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());
        let tls = &file.tls;

        assert_eq!(tls.callbacks.len(), 3);
        assert!(!tls.callbacks_terminated);
        assert!(tls.callbacks_truncated);
        assert!(!tls.limit_exceeded);
        assert!(!file.has_errors(), "{:?}", file.diagnostics);
        assert!(tls.callbacks_unterminated());
    }

    #[test]
    fn the_callback_budget_stops_the_array_and_reports_one_diagnostic() {
        let mut builder = PeBuilder::pe32();
        set_tls_directory(&mut builder, 0x1000, TLS_DIRECTORY32_SIZE as u32);
        write_tls32(&mut builder, RAW, IMAGE_BASE32 | 0x1040);
        for index in 0..3 {
            let slot = RAW + 0x40 + index * CALLBACK32_SIZE;
            let value = IMAGE_BASE32 | (0x1060 + index as u32 * 4);
            assert!(builder.patch_bytes(slot, &value.to_le_bytes()));
        }
        // A terminator is present, but the budget must win first.
        assert!(builder.patch_bytes(RAW + 0x4C, &0u32.to_le_bytes()));

        let limits = Limits {
            max_tls_callbacks: 2,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);
        let tls = &file.tls;

        assert_eq!(tls.callbacks.len(), 2);
        assert!(!tls.callbacks_terminated);
        assert!(tls.callbacks_truncated);
        assert!(tls.limit_exceeded);
        assert_eq!(
            file.diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code() == crate::codes::LIMIT_EXCEEDED)
                .count(),
            1
        );
    }

    #[test]
    fn a_callback_in_a_non_executable_section_keeps_that_section() {
        let mut bytes = one_callback32();
        let characteristics_offset = PeBuilder::pe32().sections_offset() + 36;
        if let Some(slot) = bytes.get_mut(characteristics_offset..characteristics_offset + 4) {
            slot.copy_from_slice(&(section::SCN_CNT_CODE | section::SCN_MEM_READ).to_le_bytes());
        }

        let file = parse(&bytes);
        assert!(!file.sections[0].is_executable());
        assert_eq!(file.tls.callbacks[0].section, Some(0));
        assert!(file.tls.callbacks[0].is_mapped());
    }

    #[test]
    fn a_va_below_the_base_or_past_u32_has_no_rva() {
        assert_eq!(va_to_rva(0x0040_0000, 0x0040_1000), Some(0x1000));
        assert_eq!(va_to_rva(0x0040_0000, 0x1000), None);
        assert_eq!(va_to_rva(0, 0xFFFF_FFFF), Some(0xFFFF_FFFF));
        assert_eq!(va_to_rva(0, 0x1_0000_0000), None);
    }

    #[test]
    fn directory_sizes_match_the_specification() {
        assert_eq!(TLS_DIRECTORY32_SIZE, 24);
        assert_eq!(TLS_DIRECTORY64_SIZE, 40);
        assert_eq!(CALLBACK32_SIZE, 4);
        assert_eq!(CALLBACK64_SIZE, 8);
    }
}
