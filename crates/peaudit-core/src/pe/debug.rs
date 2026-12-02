//! Debug directory: linker metadata, CodeView records and PDB paths.
//!
//! Unlike the import, export and resource directories, the debug directory is
//! a **flat array**: data directory entry 6 gives the RVA and the byte size of
//! an array of 28-byte `IMAGE_DEBUG_DIRECTORY` records. The number of records
//! is `Size / 28`; a size that is not a whole number of records leaves trailing
//! bytes, which is worth reporting rather than silently dropping.
//!
//! Each record describes a payload twice: `AddressOfRawData` is an RVA, which
//! is what the loader maps, and `PointerToRawData` is a file offset, which is
//! what debuggers use. A well-formed image has both and they agree; the parser
//! keeps both answers so a disagreement stays visible. The payload of a
//! `CodeView` record starts with a signature — `RSDS` (PDB 7.0, a GUID, an age
//! and a path) or the older `NB10` (a timestamp, an age and a path).
//!
//! The PDB path is a NUL-terminated string inside the record, so it is bounded
//! both by `SizeOfData` and by [`Limits::max_string_len`]. A path with no
//! terminator within that budget is recorded as truncated, not read past the
//! record.
//!
//! Everything is descriptive (ADR-0005): a directory that does not map, an
//! entry whose RVA does not resolve, a payload that runs past the file or a
//! missing terminator is a model flag. Only [`Limits::max_debug_entries`]
//! produces a diagnostic, because the cap really drops entries.

use crate::bytes::Reader;
use crate::error::{Diagnostic, ErrorKind};
use crate::limits::Limits;
use crate::pe::{
    DataDirectory, NameRef, PeFile, RvaMapping, RvaStrategy, limit_diagnostic, map_file_offset,
    optional, slice_at,
};

/// Size of one `IMAGE_DEBUG_DIRECTORY`.
pub const DEBUG_DIRECTORY_SIZE: usize = 28;
/// `IMAGE_DEBUG_TYPE_CODEVIEW`: the record carries a CodeView signature and a
/// PDB path.
pub const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
/// CodeView 7.0 signature: GUID, age and PDB path.
pub const CODEVIEW_RSDS: [u8; 4] = *b"RSDS";
/// CodeView 2.0 signature: timestamp, age and PDB path.
pub const CODEVIEW_NB10: [u8; 4] = *b"NB10";
/// Size of the `RSDS` header before the PDB path.
pub const RSDS_HEADER_SIZE: usize = 24;
/// Size of the `NB10` header before the PDB path.
pub const NB10_HEADER_SIZE: usize = 16;

/// One `IMAGE_DEBUG_DIRECTORY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugEntry {
    /// Position in the array, starting at zero.
    pub index: usize,
    /// File offset of the 28-byte record.
    pub offset: u64,
    /// `Characteristics`, reserved and normally zero.
    pub characteristics: u32,
    /// `TimeDateStamp` of the payload.
    pub timestamp: u32,
    /// `MajorVersion` of the format used by the payload.
    pub major_version: u16,
    /// `MinorVersion` of the format used by the payload.
    pub minor_version: u16,
    /// `Type`: what the payload describes, such as
    /// [`IMAGE_DEBUG_TYPE_CODEVIEW`].
    pub kind: u32,
    /// `SizeOfData` in bytes.
    pub size_of_data: u32,
    /// `AddressOfRawData`: the payload as an RVA.
    pub address_of_raw_data: u32,
    /// `PointerToRawData`: the payload as a file offset.
    pub pointer_to_raw_data: u32,
    /// How [`DebugEntry::address_of_raw_data`] maps under
    /// [`RvaStrategy::Spec`], or [`RvaMapping::Unmapped`] when the field is
    /// zero.
    pub mapping: RvaMapping,
    /// File offset the payload is read from: `PointerToRawData` when it is
    /// set, otherwise the mapped RVA. Absent when neither resolves.
    pub data_offset: Option<u64>,
    /// `true` when the declared payload does not fit in the file.
    pub data_outside_file: bool,
    /// The CodeView record, when the entry is one and its signature is
    /// readable.
    pub codeview: Option<CodeView>,
}

impl DebugEntry {
    /// Returns `true` when the entry describes a CodeView record.
    #[must_use]
    pub const fn is_codeview(&self) -> bool {
        self.kind == IMAGE_DEBUG_TYPE_CODEVIEW
    }

    /// Returns `true` when an RVA was declared but it maps nowhere.
    #[must_use]
    pub fn rva_unmapped(&self) -> bool {
        self.address_of_raw_data != 0 && !self.mapping.is_mapped()
    }
}

/// The start of a CodeView payload.
///
/// The GUID is kept as raw bytes: the core formats nothing, and a rule that
/// needs to display it can do so without pulling a formatting dependency into
/// the parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeView {
    /// The four signature bytes, such as [`CODEVIEW_RSDS`].
    pub signature: [u8; 4],
    /// GUID of an `RSDS` record, absent for other signatures or when the
    /// header does not fit.
    pub guid: Option<[u8; 16]>,
    /// Build timestamp of an `NB10` record, absent otherwise.
    pub timestamp: Option<u32>,
    /// Age: the number of times the PDB was rewritten.
    pub age: Option<u32>,
    /// PDB path, absent when it is not readable or not terminated.
    pub pdb_path: Option<NameRef>,
    /// `true` when the path has no terminator within the record or
    /// [`Limits::max_string_len`].
    pub pdb_path_truncated: bool,
}

impl CodeView {
    /// Returns the PDB path bytes, when they are readable.
    #[must_use]
    pub fn pdb_path<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.pdb_path?.bytes(data)
    }
}

/// The debug directory as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DebugDirectory {
    /// `VirtualAddress` of directory entry 6.
    pub directory_rva: u32,
    /// `Size` of directory entry 6.
    pub directory_size: u32,
    /// File offset of the first record, absent when the RVA does not map.
    pub directory_offset: Option<u64>,
    /// `Size / 28`, as declared.
    pub declared_entries: usize,
    /// `Size % 28`: bytes after the last whole record.
    pub trailing_bytes: usize,
    /// Records that were read.
    pub entries: Vec<DebugEntry>,
    /// `true` when fewer records were read than declared, either because the
    /// file ends or because [`Limits::max_debug_entries`] stopped the walk.
    pub truncated: bool,
    /// `true` when [`Limits::max_debug_entries`] stopped the walk.
    pub limit_exceeded: bool,
}

impl DebugDirectory {
    /// Returns `true` when the directory entry declares no debug data.
    ///
    /// A zero RVA means "no debug directory" whatever `Size` says, as for the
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

    /// Returns the first CodeView record, if the image has one.
    #[must_use]
    pub fn first_codeview(&self) -> Option<&CodeView> {
        self.entries
            .iter()
            .find_map(|entry| entry.codeview.as_ref())
    }
}

/// Parses the debug directory of `file`.
///
/// `data` is the whole file; `file` must already contain the optional header
/// and the section table, because the entry payloads are addressed by RVA.
pub(crate) fn parse(
    data: &[u8],
    file: &PeFile,
    limits: &Limits,
) -> (DebugDirectory, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(directory) = find_directory(file) else {
        return (DebugDirectory::default(), diagnostics);
    };
    let mut debug = DebugDirectory {
        directory_rva: directory.virtual_address,
        directory_size: directory.size,
        ..DebugDirectory::default()
    };
    if directory.virtual_address == 0 {
        return (debug, diagnostics);
    }
    let Some(start) = map_file_offset(file, directory.virtual_address) else {
        return (debug, diagnostics);
    };
    debug.directory_offset = Some(start);

    let size = usize::try_from(directory.size).unwrap_or(usize::MAX);
    debug.declared_entries = size / DEBUG_DIRECTORY_SIZE;
    debug.trailing_bytes = size % DEBUG_DIRECTORY_SIZE;

    let mut count = debug.declared_entries;
    if count > limits.max_debug_entries {
        debug.limit_exceeded = true;
        count = limits.max_debug_entries;
        diagnostics.push(limit_diagnostic(
            start,
            "debug entry count",
            limits.max_debug_entries,
        ));
    }

    for index in 0..count {
        let delta = (index as u64).saturating_mul(DEBUG_DIRECTORY_SIZE as u64);
        let offset = start.saturating_add(delta);
        let Some(raw) = slice_at(data, offset, DEBUG_DIRECTORY_SIZE) else {
            break;
        };
        let Some(fields) = EntryFields::parse(raw) else {
            break;
        };
        debug
            .entries
            .push(build_entry(data, file, limits, index, offset, fields));
    }
    debug.truncated = debug.entries.len() < debug.declared_entries;

    (debug, diagnostics)
}

/// Builds one entry and resolves its payload.
fn build_entry(
    data: &[u8],
    file: &PeFile,
    limits: &Limits,
    index: usize,
    offset: u64,
    fields: EntryFields,
) -> DebugEntry {
    let mapping = if fields.address_of_raw_data == 0 {
        RvaMapping::Unmapped
    } else {
        file.map_rva(fields.address_of_raw_data, RvaStrategy::Spec)
    };
    // A debugger follows PointerToRawData; the loader follows the RVA. When
    // both are present they must agree, and a rule can compare them.
    let data_offset = if fields.pointer_to_raw_data != 0 {
        Some(u64::from(fields.pointer_to_raw_data))
    } else {
        mapping.file_offset()
    };
    let data_outside_file = data_offset.is_some_and(|start| {
        let size = usize::try_from(fields.size_of_data).unwrap_or(usize::MAX);
        usize::try_from(start)
            .ok()
            .and_then(|start| start.checked_add(size))
            .is_none_or(|end| end > data.len())
    });
    let codeview = if fields.kind == IMAGE_DEBUG_TYPE_CODEVIEW {
        data_offset.and_then(|start| parse_codeview(data, start, fields.size_of_data, limits))
    } else {
        None
    };

    DebugEntry {
        index,
        offset,
        characteristics: fields.characteristics,
        timestamp: fields.timestamp,
        major_version: fields.major_version,
        minor_version: fields.minor_version,
        kind: fields.kind,
        size_of_data: fields.size_of_data,
        address_of_raw_data: fields.address_of_raw_data,
        pointer_to_raw_data: fields.pointer_to_raw_data,
        mapping,
        data_offset,
        data_outside_file,
        codeview,
    }
}

/// Reads the CodeView header and its PDB path.
fn parse_codeview(
    data: &[u8],
    offset: u64,
    size_of_data: u32,
    limits: &Limits,
) -> Option<CodeView> {
    if size_of_data < 4 {
        return None;
    }
    let signature: [u8; 4] = slice_at(data, offset, 4)?.try_into().ok()?;
    let mut codeview = CodeView {
        signature,
        guid: None,
        timestamp: None,
        age: None,
        pdb_path: None,
        pdb_path_truncated: false,
    };
    let header_size = match signature {
        CODEVIEW_RSDS => {
            if let Some(raw) = slice_at(data, offset, RSDS_HEADER_SIZE) {
                codeview.guid = raw
                    .get(4..20)
                    .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok());
                codeview.age = raw
                    .get(20..24)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .map(u32::from_le_bytes);
            }
            RSDS_HEADER_SIZE
        }
        CODEVIEW_NB10 => {
            if let Some(raw) = slice_at(data, offset, NB10_HEADER_SIZE) {
                codeview.timestamp = raw
                    .get(8..12)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .map(u32::from_le_bytes);
                codeview.age = raw
                    .get(12..16)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .map(u32::from_le_bytes);
            }
            NB10_HEADER_SIZE
        }
        // An unknown signature is kept so a rule can name it; there is no
        // documented layout to read a path from.
        _ => return Some(codeview),
    };

    let budget = usize::try_from(size_of_data)
        .unwrap_or(usize::MAX)
        .saturating_sub(header_size)
        .min(limits.max_string_len);
    if budget == 0 {
        return Some(codeview);
    }
    let path_offset = offset.saturating_add(header_size as u64);
    let (path, truncated) = read_path(data, path_offset, budget);
    codeview.pdb_path = path;
    codeview.pdb_path_truncated = truncated;
    Some(codeview)
}

/// Reads a NUL-terminated path bounded by `max_len`.
///
/// Returns the reference and a flag that distinguishes "longer than the
/// budget" from "not there at all", which the caller cannot tell apart from a
/// plain [`Option`].
fn read_path(data: &[u8], offset: u64, max_len: usize) -> (Option<NameRef>, bool) {
    let Ok(start) = usize::try_from(offset) else {
        return (None, false);
    };
    let mut reader = Reader::new(data);
    if reader.seek(start).is_err() {
        return (None, false);
    }
    match reader.read_cstr(max_len) {
        Ok(bytes) => (
            Some(NameRef {
                offset,
                len: bytes.len(),
            }),
            false,
        ),
        Err(error) if error.kind() == ErrorKind::LimitExceeded => (None, true),
        Err(_) => (None, false),
    }
}

/// Returns the debug directory entry, if the optional header has one.
fn find_directory(file: &PeFile) -> Option<DataDirectory> {
    file.directories
        .iter()
        .find(|directory| directory.index == optional::DIRECTORY_DEBUG)
        .copied()
}

/// The eight fields of one `IMAGE_DEBUG_DIRECTORY` the model keeps.
#[derive(Debug, Clone, Copy)]
struct EntryFields {
    characteristics: u32,
    timestamp: u32,
    major_version: u16,
    minor_version: u16,
    kind: u32,
    size_of_data: u32,
    address_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

impl EntryFields {
    /// Reads the fields, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        Some(Self {
            characteristics: reader.read_u32().ok()?,
            timestamp: reader.read_u32().ok()?,
            major_version: reader.read_u16().ok()?,
            minor_version: reader.read_u16().ok()?,
            kind: reader.read_u32().ok()?,
            size_of_data: reader.read_u32().ok()?,
            address_of_raw_data: reader.read_u32().ok()?,
            pointer_to_raw_data: reader.read_u32().ok()?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::{
        CODEVIEW_NB10, CODEVIEW_RSDS, DEBUG_DIRECTORY_SIZE, DebugDirectory, RSDS_HEADER_SIZE,
    };
    use crate::limits::Limits;
    use crate::pe::{ParseState, PeFile, RvaMapping, optional};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;

    /// Patches the debug directory entry (index 6).
    fn set_debug_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset() + 6 * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes one 28-byte record at `offset`.
    fn write_entry(
        builder: &mut PeBuilder,
        offset: usize,
        kind: u32,
        size_of_data: u32,
        address_of_raw_data: u32,
        pointer_to_raw_data: u32,
    ) {
        let mut bytes = [0u8; DEBUG_DIRECTORY_SIZE];
        bytes[12..16].copy_from_slice(&kind.to_le_bytes());
        bytes[16..20].copy_from_slice(&size_of_data.to_le_bytes());
        bytes[20..24].copy_from_slice(&address_of_raw_data.to_le_bytes());
        bytes[24..28].copy_from_slice(&pointer_to_raw_data.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Writes an `RSDS` CodeView record at `offset` and returns its size.
    fn write_rsds(builder: &mut PeBuilder, offset: usize, guid: [u8; 16], age: u32, path: &str) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&CODEVIEW_RSDS);
        bytes.extend_from_slice(&guid);
        bytes.extend_from_slice(&age.to_le_bytes());
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// Size of an `RSDS` record with `path`.
    fn rsds_size(path: &str) -> u32 {
        u32::try_from(RSDS_HEADER_SIZE + path.len() + 1).unwrap_or(u32::MAX)
    }

    /// A `PE32` image with one CodeView entry at file offset `RAW + 0x40`.
    fn one_codeview() -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(
            &mut builder,
            RAW,
            2,
            rsds_size("build\\app.pdb"),
            0x1040,
            (RAW + 0x40) as u32,
        );
        write_rsds(&mut builder, RAW + 0x40, [7u8; 16], 3, "build\\app.pdb");
        builder.into_bytes()
    }

    fn parse(bytes: &[u8]) -> PeFile {
        let file = PeFile::parse(bytes, &Limits::default());
        assert_eq!(file.state(), ParseState::Complete, "{:?}", file.diagnostics);
        assert!(file.diagnostics.is_empty(), "{:?}", file.diagnostics);
        file
    }

    #[test]
    fn a_codeview_record_is_read_with_its_pdb_path() {
        let bytes = one_codeview();
        let file = parse(&bytes);
        let debug = &file.debug;

        assert_eq!(debug.directory_offset, Some(RAW as u64));
        assert_eq!(debug.declared_entries, 1);
        assert_eq!(debug.trailing_bytes, 0);
        assert!(!debug.truncated);
        assert!(!debug.limit_exceeded);
        assert_eq!(debug.entries.len(), 1);

        let entry = &debug.entries[0];
        assert_eq!(entry.index, 0);
        assert_eq!(entry.offset, RAW as u64);
        assert!(entry.is_codeview());
        assert_eq!(entry.size_of_data, rsds_size("build\\app.pdb"));
        assert_eq!(entry.address_of_raw_data, 0x1040);
        assert_eq!(entry.pointer_to_raw_data, (RAW + 0x40) as u32);
        assert_eq!(entry.mapping, RvaMapping::FileOffset((RAW + 0x40) as u64));
        assert_eq!(entry.data_offset, Some((RAW + 0x40) as u64));
        assert!(!entry.data_outside_file);
        assert!(!entry.rva_unmapped());

        let codeview = entry.codeview.as_ref().unwrap();
        assert_eq!(codeview.signature, CODEVIEW_RSDS);
        assert_eq!(codeview.guid, Some([7u8; 16]));
        assert_eq!(codeview.age, Some(3));
        assert_eq!(
            codeview.pdb_path(&bytes),
            Some(b"build\\app.pdb".as_slice())
        );
        assert!(!codeview.pdb_path_truncated);
    }

    #[test]
    fn nb10_records_carry_a_timestamp_instead_of_a_guid() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        let path = "old.pdb";
        let size = u32::try_from(16 + path.len() + 1).unwrap_or(u32::MAX);
        write_entry(&mut builder, RAW, 2, size, 0x1040, (RAW + 0x40) as u32);
        let mut payload = Vec::new();
        payload.extend_from_slice(&CODEVIEW_NB10);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0x1234u32.to_le_bytes());
        payload.extend_from_slice(&7u32.to_le_bytes());
        payload.extend_from_slice(path.as_bytes());
        payload.push(0);
        assert!(builder.patch_bytes(RAW + 0x40, &payload));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let codeview = file.debug.entries[0].codeview.as_ref().unwrap();

        assert_eq!(codeview.signature, CODEVIEW_NB10);
        assert_eq!(codeview.guid, None);
        assert_eq!(codeview.timestamp, Some(0x1234));
        assert_eq!(codeview.age, Some(7));
        assert_eq!(codeview.pdb_path(&bytes), Some(path.as_bytes()));
    }

    #[test]
    fn an_unknown_codeview_signature_is_kept_without_a_path() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(&mut builder, RAW, 2, 8, 0x1040, (RAW + 0x40) as u32);
        assert!(builder.patch_bytes(RAW + 0x40, b"XXXX\x01\x02\x03\x04"));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let codeview = file.debug.entries[0].codeview.as_ref().unwrap();

        assert_eq!(codeview.signature, *b"XXXX");
        assert_eq!(codeview.guid, None);
        assert_eq!(codeview.age, None);
        assert_eq!(codeview.pdb_path, None);
        assert!(!codeview.pdb_path_truncated);
    }

    #[test]
    fn a_non_codeview_entry_has_no_codeview_record() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        // IMAGE_DEBUG_TYPE_REPRO (16) carries a hash, not a CodeView record.
        write_entry(&mut builder, RAW, 16, 4, 0x1040, (RAW + 0x40) as u32);
        assert!(builder.patch_bytes(RAW + 0x40, &[1, 2, 3, 4]));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let entry = &file.debug.entries[0];

        assert!(!entry.is_codeview());
        assert!(entry.codeview.is_none());
        assert_eq!(entry.data_offset, Some((RAW + 0x40) as u64));
    }

    #[test]
    fn two_records_are_read_in_order() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, (2 * DEBUG_DIRECTORY_SIZE) as u32);
        write_entry(
            &mut builder,
            RAW,
            2,
            rsds_size("a.pdb"),
            0x1040,
            (RAW + 0x40) as u32,
        );
        write_entry(
            &mut builder,
            RAW + DEBUG_DIRECTORY_SIZE,
            16,
            4,
            0x1080,
            (RAW + 0x80) as u32,
        );
        write_rsds(&mut builder, RAW + 0x40, [1u8; 16], 1, "a.pdb");
        assert!(builder.patch_bytes(RAW + 0x80, &[0xAA; 4]));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let debug = &file.debug;

        assert_eq!(debug.declared_entries, 2);
        assert_eq!(debug.entries.len(), 2);
        assert!(debug.entries[0].codeview.is_some());
        assert!(debug.entries[1].codeview.is_none());
        assert_eq!(debug.entries[1].index, 1);
        assert_eq!(
            debug.first_codeview().map(|cv| cv.signature),
            Some(CODEVIEW_RSDS)
        );
    }

    #[test]
    fn an_absent_directory_is_reported_as_absent() {
        let bytes = PeBuilder::pe32().into_bytes();
        let file = parse(&bytes);

        assert!(file.debug.is_absent());
        assert_eq!(file.debug, DebugDirectory::default());
    }

    #[test]
    fn a_zero_rva_is_absent_even_when_a_size_is_declared() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0, DEBUG_DIRECTORY_SIZE as u32);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert!(file.debug.is_absent());
        assert_eq!(file.debug.directory_size, DEBUG_DIRECTORY_SIZE as u32);
        assert!(file.debug.directory_offset.is_none());
    }

    #[test]
    fn a_directory_outside_the_image_is_recorded_but_not_read() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x9000, DEBUG_DIRECTORY_SIZE as u32);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert!(file.debug.is_unmapped());
        assert!(!file.debug.is_absent());
        assert_eq!(file.debug.directory_rva, 0x9000);
        assert!(file.debug.entries.is_empty());
    }

    #[test]
    fn a_size_that_is_not_a_whole_number_of_records_leaves_trailing_bytes() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, (DEBUG_DIRECTORY_SIZE + 2) as u32);
        write_entry(&mut builder, RAW, 16, 4, 0x1040, (RAW + 0x40) as u32);
        assert!(builder.patch_bytes(RAW + 0x40, &[0; 4]));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert_eq!(file.debug.declared_entries, 1);
        assert_eq!(file.debug.trailing_bytes, 2);
        assert_eq!(file.debug.entries.len(), 1);
        assert!(!file.debug.truncated);
    }

    #[test]
    fn a_directory_that_ends_at_eof_is_truncated() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, (2 * DEBUG_DIRECTORY_SIZE) as u32);
        write_entry(&mut builder, RAW, 16, 4, 0x1040, (RAW + 0x40) as u32);
        assert!(builder.patch_bytes(RAW + 0x40, &[0; 4]));
        // Cut inside the second record.
        builder.truncate(RAW + DEBUG_DIRECTORY_SIZE + 8);

        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());

        assert_eq!(file.debug.declared_entries, 2);
        assert_eq!(file.debug.entries.len(), 1);
        assert!(file.debug.truncated);
        assert!(!file.debug.limit_exceeded);
        assert!(!file.has_errors(), "{:?}", file.diagnostics);
    }

    #[test]
    fn the_entry_budget_stops_the_walk_and_reports_one_diagnostic() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, (2 * DEBUG_DIRECTORY_SIZE) as u32);
        write_entry(&mut builder, RAW, 16, 4, 0x1040, (RAW + 0x40) as u32);
        write_entry(
            &mut builder,
            RAW + DEBUG_DIRECTORY_SIZE,
            16,
            4,
            0x1040,
            (RAW + 0x40) as u32,
        );
        assert!(builder.patch_bytes(RAW + 0x40, &[0; 4]));

        let limits = Limits {
            max_debug_entries: 1,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);

        assert_eq!(file.debug.entries.len(), 1);
        assert!(file.debug.truncated);
        assert!(file.debug.limit_exceeded);
        assert_eq!(
            file.diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code() == crate::codes::LIMIT_EXCEEDED)
                .count(),
            1
        );
    }

    #[test]
    fn an_unmapped_rva_still_reads_the_payload_through_the_file_pointer() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(
            &mut builder,
            RAW,
            2,
            rsds_size("x.pdb"),
            0x9000,
            (RAW + 0x40) as u32,
        );
        write_rsds(&mut builder, RAW + 0x40, [2u8; 16], 4, "x.pdb");

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let entry = &file.debug.entries[0];

        assert_eq!(entry.mapping, RvaMapping::Unmapped);
        assert!(entry.rva_unmapped());
        assert_eq!(entry.data_offset, Some((RAW + 0x40) as u64));
        assert_eq!(
            entry.codeview.as_ref().unwrap().pdb_path(&bytes),
            Some(b"x.pdb".as_slice())
        );
    }

    #[test]
    fn a_zero_file_pointer_falls_back_to_the_rva() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(&mut builder, RAW, 2, rsds_size("y.pdb"), 0x1040, 0);
        write_rsds(&mut builder, RAW + 0x40, [3u8; 16], 5, "y.pdb");

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let entry = &file.debug.entries[0];

        assert_eq!(entry.mapping, RvaMapping::FileOffset((RAW + 0x40) as u64));
        assert_eq!(entry.data_offset, Some((RAW + 0x40) as u64));
        assert_eq!(
            entry.codeview.as_ref().unwrap().pdb_path(&bytes),
            Some(b"y.pdb".as_slice())
        );
    }

    #[test]
    fn a_payload_past_the_end_of_file_is_flagged() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(&mut builder, RAW, 16, 0x40, 0, 0x3F0);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let entry = &file.debug.entries[0];

        assert_eq!(entry.data_offset, Some(0x3F0));
        assert!(entry.data_outside_file);
    }

    #[test]
    fn a_pdb_path_longer_than_the_budget_is_marked_truncated() {
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(
            &mut builder,
            RAW,
            2,
            rsds_size("a-very-long-pdb-name.pdb"),
            0x1040,
            (RAW + 0x40) as u32,
        );
        write_rsds(
            &mut builder,
            RAW + 0x40,
            [4u8; 16],
            1,
            "a-very-long-pdb-name.pdb",
        );

        let limits = Limits {
            max_string_len: 4,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);
        let codeview = file.debug.entries[0].codeview.as_ref().unwrap();

        assert_eq!(codeview.pdb_path, None);
        assert!(codeview.pdb_path_truncated);
    }

    #[test]
    fn the_path_is_bounded_by_the_record_size() {
        // SizeOfData covers only the RSDS header: the bytes after it belong to
        // another record and must not be read as a path.
        let mut builder = PeBuilder::pe32();
        set_debug_directory(&mut builder, 0x1000, DEBUG_DIRECTORY_SIZE as u32);
        write_entry(
            &mut builder,
            RAW,
            2,
            RSDS_HEADER_SIZE as u32,
            0x1040,
            (RAW + 0x40) as u32,
        );
        write_rsds(&mut builder, RAW + 0x40, [5u8; 16], 2, "hidden.pdb");

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let codeview = file.debug.entries[0].codeview.as_ref().unwrap();

        assert_eq!(codeview.pdb_path, None);
        assert!(!codeview.pdb_path_truncated);
    }

    #[test]
    fn record_size_matches_the_specification() {
        assert_eq!(DEBUG_DIRECTORY_SIZE, 28);
        assert_eq!(RSDS_HEADER_SIZE, 24);
        assert_eq!(CODEVIEW_RSDS.as_slice(), b"RSDS");
        assert_eq!(CODEVIEW_NB10.as_slice(), b"NB10");
    }
}
