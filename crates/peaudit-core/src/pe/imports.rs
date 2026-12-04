//! Import directory: what the image needs from other modules.
//!
//! The table is a chain of 20-byte descriptors terminated by an all-zero
//! descriptor. Each descriptor points at an array of thunks, terminated by a
//! zero thunk; a thunk is 4 bytes in `PE32` and 8 in `PE32+`, and its high bit
//! selects an ordinal instead of an `IMAGE_IMPORT_BY_NAME` RVA.
//!
//! The parser is descriptive, not judgemental. A table without a terminator, a
//! thunk that points outside the file, or a name that cannot be read is stored
//! as a flag, so a rule can report it with an offset and the model still
//! reflects what the file declares (ADR-0005). Only safety caps produce a
//! diagnostic, because then the model really contains less than the file.
//!
//! Thunk arrays are linear: the only way to make the parser loop is to omit the
//! terminator, and that costs one descriptor per 20 bytes until
//! [`Limits::max_imports`] stops it. Descriptors are cheap to repeat, so the
//! total number of thunks read is also capped by the number of entries the file
//! could physically hold: thousands of descriptors pointing at one array must
//! not multiply the model by the descriptor count.

use crate::bytes::Reader;
use crate::error::Diagnostic;
use crate::limits::Limits;
use crate::pe::{
    DataDirectory, NameRef, PeFile, cstr_ref, limit_diagnostic, map_file_offset, optional, slice_at,
};

/// Size of one `IMAGE_IMPORT_DESCRIPTOR`.
pub const IMPORT_DESCRIPTOR_SIZE: usize = 20;
/// Size of one thunk in a `PE32` image.
pub const THUNK32_SIZE: usize = 4;
/// Size of one thunk in a `PE32+` image.
pub const THUNK64_SIZE: usize = 8;
/// High bit of a 32-bit thunk: the low 16 bits are an ordinal.
pub const ORDINAL_FLAG32: u32 = 0x8000_0000;
/// High bit of a 64-bit thunk: the low 16 bits are an ordinal.
pub const ORDINAL_FLAG64: u64 = 0x8000_0000_0000_0000;

/// One `IMAGE_IMPORT_DESCRIPTOR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDescriptor {
    /// Position in the descriptor array, starting at zero.
    pub index: usize,
    /// File offset of the descriptor itself.
    pub offset: u64,
    /// RVA of the name-hint table; zero when the loader should use
    /// [`ImportDescriptor::first_thunk`].
    pub original_first_thunk: u32,
    /// Build timestamp of the DLL, as written by the linker.
    pub timestamp: u32,
    /// Forwarder chain index.
    pub forwarder_chain: u32,
    /// RVA of the module name.
    pub name_rva: u32,
    /// RVA of the import address table.
    pub first_thunk: u32,
    /// Module name, absent when its RVA does not map to readable bytes.
    pub name: Option<NameRef>,
    /// The thunk array this descriptor points at.
    pub thunks: ThunkTable,
}

impl ImportDescriptor {
    /// Returns the RVA the loader reads thunks from.
    ///
    /// `OriginalFirstThunk == 0` is not an empty table: the loader falls back
    /// to `FirstThunk`, which is what bound and hand-written images rely on.
    #[must_use]
    pub const fn thunk_rva(&self) -> u32 {
        if self.original_first_thunk == 0 {
            self.first_thunk
        } else {
            self.original_first_thunk
        }
    }

    /// Returns the module name bytes.
    #[must_use]
    pub fn dll_name<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.name?.bytes(data)
    }
}

/// One entry of a thunk array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportThunk {
    /// Position in the array, starting at zero.
    pub index: usize,
    /// File offset of the thunk itself.
    pub offset: u64,
    /// Raw thunk value, before the ordinal flag is removed.
    pub value: u64,
    /// What the value resolves to.
    pub kind: ImportThunkKind,
}

impl ImportThunk {
    /// Returns `true` if the thunk names a function by ordinal.
    #[must_use]
    pub const fn is_ordinal(&self) -> bool {
        matches!(self.kind, ImportThunkKind::Ordinal { .. })
    }

    /// Returns the function name bytes, when the thunk is a readable name.
    #[must_use]
    pub fn name<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        match self.kind {
            ImportThunkKind::Ordinal { .. } => None,
            ImportThunkKind::Name { name, .. } => name?.bytes(data),
        }
    }
}

/// How a thunk resolves to a function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportThunkKind {
    /// The high bit was set; the low 16 bits are the ordinal.
    Ordinal {
        /// Ordinal number inside the DLL.
        ordinal: u16,
    },
    /// The value is an RVA of an `IMAGE_IMPORT_BY_NAME`.
    Name {
        /// RVA from the thunk, absent when it does not fit in 32 bits.
        rva: Option<u32>,
        /// Hint index, absent when the record is not readable.
        hint: Option<u16>,
        /// Function name, absent when the record is not readable.
        name: Option<NameRef>,
    },
}

/// A thunk array belonging to one descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThunkTable {
    /// RVA from the descriptor; zero when the descriptor has no table.
    pub rva: u32,
    /// File offset of the first thunk, absent when the RVA does not map.
    pub offset: Option<u64>,
    /// `true` when the zero terminator was seen.
    pub terminated: bool,
    /// `true` when the array ended at end-of-file or at a safety limit first.
    pub truncated: bool,
    /// Thunks that were read.
    pub thunks: Vec<ImportThunk>,
}

impl ThunkTable {
    /// Returns `true` when the descriptor declared a table but it maps nowhere.
    #[must_use]
    pub const fn is_unmapped(&self) -> bool {
        self.rva != 0 && self.offset.is_none()
    }
}

/// The import directory as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportTable {
    /// `VirtualAddress` of directory entry 1.
    pub directory_rva: u32,
    /// `Size` of directory entry 1.
    pub directory_size: u32,
    /// File offset of the first descriptor, absent when the RVA does not map.
    pub directory_offset: Option<u64>,
    /// `true` when the all-zero terminator was seen.
    pub terminated: bool,
    /// `true` when the array ended at end-of-file or at a safety limit first.
    pub truncated: bool,
    /// Descriptors that were read, without the terminator.
    pub descriptors: Vec<ImportDescriptor>,
}

impl ImportTable {
    /// Returns `true` when the directory entry declares no table.
    ///
    /// A zero RVA means "no import directory" whatever `Size` says, which is
    /// how the loader reads it.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.directory_rva == 0
    }

    /// Returns the descriptor for `module`, compared byte for byte.
    #[must_use]
    pub fn find_module<'a>(
        &'a self,
        data: &'a [u8],
        module: &[u8],
    ) -> Option<&'a ImportDescriptor> {
        self.descriptors
            .iter()
            .find(|descriptor| descriptor.dll_name(data) == Some(module))
    }
}

/// Parses the import directory of `file`.
///
/// `data` is the whole file; `file` must already contain the optional header
/// and the section table, because both are needed to turn RVAs into offsets.
pub(crate) fn parse(data: &[u8], file: &PeFile, limits: &Limits) -> (ImportTable, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(directory) = find_directory(file) else {
        return (ImportTable::default(), diagnostics);
    };
    let mut table = ImportTable {
        directory_rva: directory.virtual_address,
        directory_size: directory.size,
        ..ImportTable::default()
    };
    if directory.virtual_address == 0 {
        return (table, diagnostics);
    }
    let Some(start) = map_file_offset(file, directory.virtual_address) else {
        return (table, diagnostics);
    };
    table.directory_offset = Some(start);

    let width = thunk_width(file);
    let mut budget = ThunkBudget::new(data.len(), width, limits.max_total_thunks);
    let mut offset = start;
    for index in 0..limits.max_imports {
        let Some(raw) = slice_at(data, offset, IMPORT_DESCRIPTOR_SIZE) else {
            table.truncated = true;
            break;
        };
        let Some(fields) = DescriptorFields::parse(raw) else {
            table.truncated = true;
            break;
        };
        if fields.is_terminator() {
            table.terminated = true;
            break;
        }

        let name = map_file_offset(file, fields.name_rva)
            .and_then(|name_offset| cstr_ref(data, name_offset, limits.max_string_len));
        let thunks = parse_thunks(
            data,
            file,
            fields.thunk_rva(),
            limits,
            width,
            &mut budget,
            &mut diagnostics,
        );
        table.descriptors.push(ImportDescriptor {
            index,
            offset,
            original_first_thunk: fields.original_first_thunk,
            timestamp: fields.timestamp,
            forwarder_chain: fields.forwarder_chain,
            name_rva: fields.name_rva,
            first_thunk: fields.first_thunk,
            name,
            thunks,
        });
        offset = offset.saturating_add(IMPORT_DESCRIPTOR_SIZE as u64);
    }
    if !table.terminated && !table.truncated {
        table.truncated = true;
        diagnostics.push(limit_diagnostic(
            offset,
            "import descriptor count",
            limits.max_imports,
        ));
    }

    (table, diagnostics)
}

/// Parses one thunk array.
fn parse_thunks(
    data: &[u8],
    file: &PeFile,
    rva: u32,
    limits: &Limits,
    width: usize,
    budget: &mut ThunkBudget,
    diagnostics: &mut Vec<Diagnostic>,
) -> ThunkTable {
    let mut table = ThunkTable {
        rva,
        ..ThunkTable::default()
    };
    if rva == 0 {
        return table;
    }
    let Some(start) = map_file_offset(file, rva) else {
        return table;
    };
    table.offset = Some(start);

    let mut offset = start;
    for index in 0..limits.max_thunks_per_import {
        let Some(value) = read_thunk(data, offset, width) else {
            table.truncated = true;
            break;
        };
        if value == 0 {
            table.terminated = true;
            break;
        }
        // The terminator above is checked first, so an array that ends exactly
        // when the file-wide budget runs out is still reported as terminated.
        if budget.remaining == 0 {
            table.truncated = true;
            if !budget.reported {
                budget.reported = true;
                diagnostics.push(limit_diagnostic(offset, "import thunk total", budget.total));
            }
            break;
        }
        table.thunks.push(import_thunk(
            data, file, index, offset, value, width, limits,
        ));
        budget.remaining = budget.remaining.saturating_sub(1);
        offset = offset.saturating_add(width as u64);
    }
    if !table.terminated && !table.truncated {
        table.truncated = true;
        diagnostics.push(limit_diagnostic(
            offset,
            "import thunk count",
            limits.max_thunks_per_import,
        ));
    }

    table
}

/// How many thunk entries the whole import directory may still read.
///
/// A thunk occupies `width` bytes, so the file holds at most `len / width`
/// distinct entries. The cap is shared by every descriptor on purpose: a
/// hostile image can point thousands of descriptors at one array, which would
/// otherwise multiply the model (and its memory) by the descriptor count. The
/// shared budget keeps the table proportional to the file, and the first
/// descriptor that exceeds it ends the reading with a single diagnostic.
///
/// The file-size bound alone is not enough: the parser accepts files up to
/// [`Limits::max_file_size`](crate::limits::Limits::max_file_size), so a valid
/// but enormous file could still ask for a model larger than memory.
/// `max_total_thunks` is the absolute ceiling.
struct ThunkBudget {
    /// Entries that may still be read.
    remaining: usize,
    /// Upper bound, kept for the diagnostic message.
    total: usize,
    /// `true` once the diagnostic has been reported.
    reported: bool,
}

impl ThunkBudget {
    fn new(data_len: usize, width: usize, cap: usize) -> Self {
        let by_file = data_len / width.max(1);
        let total = by_file.clamp(1, cap.max(1));
        Self {
            remaining: total,
            total,
            reported: false,
        }
    }
}

/// Builds one thunk from its raw value.
fn import_thunk(
    data: &[u8],
    file: &PeFile,
    index: usize,
    offset: u64,
    value: u64,
    width: usize,
    limits: &Limits,
) -> ImportThunk {
    let ordinal_flag = if width == THUNK64_SIZE {
        ORDINAL_FLAG64
    } else {
        u64::from(ORDINAL_FLAG32)
    };
    if value & ordinal_flag != 0 {
        return ImportThunk {
            index,
            offset,
            value,
            kind: ImportThunkKind::Ordinal {
                ordinal: (value & u64::from(u16::MAX)) as u16,
            },
        };
    }

    let rva = u32::try_from(value).ok();
    let (hint, name) =
        rva.and_then(|rva| map_file_offset(file, rva))
            .map_or((None, None), |record| {
                let hint = slice_at(data, record, 2).and_then(|bytes| {
                    let array: [u8; 2] = bytes.try_into().ok()?;
                    Some(u16::from_le_bytes(array))
                });
                let name = record
                    .checked_add(2)
                    .and_then(|start| cstr_ref(data, start, limits.max_string_len));
                (hint, name)
            });

    ImportThunk {
        index,
        offset,
        value,
        kind: ImportThunkKind::Name { rva, hint, name },
    }
}

/// Returns the import directory entry, if the optional header has one.
fn find_directory(file: &PeFile) -> Option<DataDirectory> {
    file.directories
        .iter()
        .find(|directory| directory.index == optional::DIRECTORY_IMPORT)
        .copied()
}

/// Returns `4` for `PE32` and `8` for `PE32+`.
fn thunk_width(file: &PeFile) -> usize {
    match file.optional {
        Some(header) if header.is_pe32_plus() => THUNK64_SIZE,
        _ => THUNK32_SIZE,
    }
}

/// Reads a thunk of the given width.
fn read_thunk(data: &[u8], offset: u64, width: usize) -> Option<u64> {
    let bytes = slice_at(data, offset, width)?;
    let mut reader = Reader::new(bytes);
    if width == THUNK64_SIZE {
        reader.read_u64().ok()
    } else {
        reader.read_u32().ok().map(u64::from)
    }
}

/// The five fields of one descriptor, before nested structures are resolved.
#[derive(Debug, Clone, Copy)]
struct DescriptorFields {
    original_first_thunk: u32,
    timestamp: u32,
    forwarder_chain: u32,
    name_rva: u32,
    first_thunk: u32,
}

impl DescriptorFields {
    /// Reads the fields, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        Some(Self {
            original_first_thunk: reader.read_u32().ok()?,
            timestamp: reader.read_u32().ok()?,
            forwarder_chain: reader.read_u32().ok()?,
            name_rva: reader.read_u32().ok()?,
            first_thunk: reader.read_u32().ok()?,
        })
    }

    /// Returns `true` for the all-zero descriptor that ends the array.
    fn is_terminator(self) -> bool {
        self.original_first_thunk == 0
            && self.timestamp == 0
            && self.forwarder_chain == 0
            && self.name_rva == 0
            && self.first_thunk == 0
    }

    /// Returns the RVA of the thunk array, preferring `OriginalFirstThunk`.
    fn thunk_rva(self) -> u32 {
        if self.original_first_thunk == 0 {
            self.first_thunk
        } else {
            self.original_first_thunk
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::{IMPORT_DESCRIPTOR_SIZE, ImportTable, ImportThunkKind, ORDINAL_FLAG32};
    use crate::limits::Limits;
    use crate::pe::{ParseState, PeFile, optional};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;

    /// Patches the import directory entry (index 1).
    fn set_import_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset() + optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes one descriptor at `offset`.
    fn write_descriptor(
        builder: &mut PeBuilder,
        offset: usize,
        original_first_thunk: u32,
        name_rva: u32,
        first_thunk: u32,
    ) {
        let mut bytes = [0u8; IMPORT_DESCRIPTOR_SIZE];
        bytes[0..4].copy_from_slice(&original_first_thunk.to_le_bytes());
        bytes[12..16].copy_from_slice(&name_rva.to_le_bytes());
        bytes[16..20].copy_from_slice(&first_thunk.to_le_bytes());
        assert!(builder.patch_bytes(offset, &bytes));
    }

    /// A PE32 image with one descriptor, one name thunk and a DLL name.
    fn named_import() -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0x1040, 0x1050, 0x1040);

        // Import-by-name record: hint 5, then "CreateFileW\0".
        assert!(builder.patch_bytes(RAW + 0x60, &[5, 0]));
        assert!(builder.patch_bytes(RAW + 0x62, b"CreateFileW\0"));
        // Thunk array: RVA 0x1060, then the terminator.
        assert!(builder.patch_bytes(RAW + 0x40, &0x1060u32.to_le_bytes()));
        // Module name: "kernel32.dll\0".
        assert!(builder.patch_bytes(RAW + 0x50, b"kernel32.dll\0"));
        builder.into_bytes()
    }

    fn parse(bytes: &[u8]) -> PeFile {
        let file = PeFile::parse(bytes, &Limits::default());
        assert_eq!(file.state(), ParseState::Complete, "{:?}", file.diagnostics);
        assert!(file.diagnostics.is_empty(), "{:?}", file.diagnostics);
        file
    }

    #[test]
    fn a_named_import_is_parsed_with_its_module_and_function() {
        let bytes = named_import();
        let file = parse(&bytes);
        let table = &file.imports;

        assert_eq!(table.descriptors.len(), 1);
        assert!(table.terminated);
        assert!(!table.truncated);
        assert_eq!(table.directory_offset, Some(RAW as u64));

        let descriptor = &table.descriptors[0];
        assert_eq!(descriptor.index, 0);
        assert_eq!(descriptor.thunk_rva(), 0x1040);
        assert_eq!(
            descriptor.dll_name(&bytes),
            Some(b"kernel32.dll".as_slice())
        );

        assert_eq!(descriptor.thunks.thunks.len(), 1);
        assert!(descriptor.thunks.terminated);
        assert!(!descriptor.thunks.truncated);
        let thunk = &descriptor.thunks.thunks[0];
        assert!(!thunk.is_ordinal());
        assert_eq!(thunk.name(&bytes), Some(b"CreateFileW".as_slice()));
        assert_eq!(
            thunk.kind,
            ImportThunkKind::Name {
                rva: Some(0x1060),
                hint: Some(5),
                name: Some(crate::pe::NameRef {
                    offset: (RAW + 0x62) as u64,
                    len: 11
                })
            }
        );
    }

    #[test]
    fn original_first_thunk_zero_falls_back_to_first_thunk() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0, 0x1050, 0x1040);
        assert!(builder.patch_bytes(RAW + 0x60, &[0, 0]));
        assert!(builder.patch_bytes(RAW + 0x62, b"Sleep\0"));
        assert!(builder.patch_bytes(RAW + 0x40, &0x1060u32.to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x50, b"kernel32.dll\0"));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let descriptor = &file.imports.descriptors[0];

        assert_eq!(descriptor.thunk_rva(), 0x1040);
        assert_eq!(descriptor.thunks.thunks.len(), 1);
        assert_eq!(
            descriptor.thunks.thunks[0].name(&bytes),
            Some(b"Sleep".as_slice())
        );
    }

    #[test]
    fn an_ordinal_thunk_does_not_look_for_a_name() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0x1040, 0x1050, 0x1040);
        let ordinal = ORDINAL_FLAG32 | 7;
        assert!(builder.patch_bytes(RAW + 0x40, &ordinal.to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x50, b"ws2_32.dll\0"));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let thunk = &file.imports.descriptors[0].thunks.thunks[0];

        assert!(thunk.is_ordinal());
        assert_eq!(thunk.kind, ImportThunkKind::Ordinal { ordinal: 7 });
        assert_eq!(thunk.name(&bytes), None);
    }

    #[test]
    fn pe32plus_uses_eight_byte_thunks() {
        let mut builder = PeBuilder::pe32plus();
        set_import_directory(&mut builder, 0x1000, 40);

        write_descriptor(&mut builder, RAW, 0x1040, 0x1050, 0x1040);
        assert!(builder.patch_bytes(RAW + 0x60, &[1, 0]));
        assert!(builder.patch_bytes(RAW + 0x62, b"CreateFileW\0"));
        assert!(builder.patch_bytes(RAW + 0x40, &0x1060u64.to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x50, b"kernel32.dll\0"));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let thunk = &file.imports.descriptors[0].thunks.thunks[0];

        assert_eq!(thunk.name(&bytes), Some(b"CreateFileW".as_slice()));
        assert_eq!(
            thunk.kind,
            ImportThunkKind::Name {
                rva: Some(0x1060),
                hint: Some(1),
                name: Some(crate::pe::NameRef {
                    offset: (RAW + 0x62) as u64,
                    len: 11
                })
            }
        );
    }

    #[test]
    fn a_directory_outside_the_image_is_recorded_but_not_read() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x9000, 40);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert_eq!(file.imports.directory_rva, 0x9000);
        assert_eq!(file.imports.directory_offset, None);
        assert!(file.imports.descriptors.is_empty());
        assert!(!file.imports.terminated);
        assert!(!file.imports.truncated);
    }

    #[test]
    fn an_absent_directory_is_reported_as_absent() {
        let bytes = PeBuilder::pe32().into_bytes();
        let file = parse(&bytes);

        assert!(file.imports.is_absent());
        assert_eq!(file.imports, ImportTable::default());
    }

    #[test]
    fn a_zero_rva_is_absent_even_when_a_size_is_declared() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0, 40);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        // The loader ignores the size when the RVA is zero; reading the DOS
        // header as a descriptor would invent imports.
        assert!(file.imports.is_absent());
        assert_eq!(file.imports.directory_size, 40);
        assert!(file.imports.descriptors.is_empty());
        assert!(file.imports.directory_offset.is_none());
    }

    #[test]
    fn a_table_without_a_terminator_stops_at_the_limit() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        for index in 0..3 {
            write_descriptor(
                &mut builder,
                RAW + index * IMPORT_DESCRIPTOR_SIZE,
                0x1040,
                0x1050,
                0x1040,
            );
        }
        assert!(builder.patch_bytes(RAW + 0x50, b"kernel32.dll\0"));
        assert!(builder.patch_bytes(RAW + 0x40, &0u32.to_le_bytes()));

        let limits = Limits {
            max_imports: 2,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);

        assert_eq!(file.imports.descriptors.len(), 2);
        assert!(!file.imports.terminated);
        assert!(file.imports.truncated);
        assert!(file.has_diagnostic(crate::codes::LIMIT_EXCEEDED));
        assert_eq!(
            file.imports.descriptors[0].dll_name(&bytes),
            Some(b"kernel32.dll".as_slice())
        );
    }

    #[test]
    fn a_table_that_ends_at_end_of_file_is_truncated() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0x1040, 0x1050, 0x1040);
        let mut bytes = builder.into_bytes();
        // Cut in the middle of the second descriptor: the terminator is gone.
        bytes.truncate(RAW + IMPORT_DESCRIPTOR_SIZE + 8);
        let file = PeFile::parse(&bytes, &Limits::default());

        assert_eq!(file.imports.descriptors.len(), 1);
        assert!(!file.imports.terminated);
        assert!(file.imports.truncated);
        assert!(!file.has_errors(), "{:?}", file.diagnostics);
    }

    #[test]
    fn a_thunk_array_that_runs_past_end_of_file_is_truncated() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0x1040, 0x1050, 0x1040);
        // The section claims raw data past the file: RVA 0x1200 maps past EOF.
        let entry = builder.sections_offset();
        assert!(builder.patch_u32(entry + 16, 0x400));
        let mut bytes = builder.into_bytes();
        // Point the thunk at the missing tail.
        write_descriptor_at(&mut bytes, RAW, 0x1200);
        let file = PeFile::parse(&bytes, &Limits::default());

        let thunks = &file.imports.descriptors[0].thunks;
        assert_eq!(thunks.offset, Some(0x400));
        assert!(thunks.truncated);
        assert!(!thunks.terminated);
        assert!(thunks.thunks.is_empty());
    }

    #[test]
    fn an_unreadable_name_keeps_the_thunk_and_records_the_failure() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0x1040, 0x1050, 0x1040);
        // Thunk points at a record inside the file whose string has no NUL in
        // four bytes: the hint is readable, the name is not.
        assert!(builder.patch_bytes(RAW + 0x40, &0x1060u32.to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x60, &[0, 0]));
        assert!(builder.patch_bytes(RAW + 0x62, b"abcdef"));
        assert!(builder.patch_bytes(RAW + 0x50, b"kernel32.dll\0"));

        let limits = Limits {
            max_string_len: 4,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);
        let thunk = &file.imports.descriptors[0].thunks.thunks[0];

        assert_eq!(
            thunk.kind,
            ImportThunkKind::Name {
                rva: Some(0x1060),
                hint: Some(0),
                name: None
            }
        );
        assert_eq!(thunk.name(&bytes), None);
    }

    #[test]
    fn a_thunk_rva_that_does_not_fit_in_32_bits_has_no_name() {
        let mut builder = PeBuilder::pe32plus();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0x1040, 0x1050, 0x1040);
        let entry = builder.sections_offset();
        assert!(builder.patch_u32(entry + 8, 0x1000));
        assert!(builder.patch_u32(entry + 12, 0x1000));
        assert!(builder.patch_u32(entry + 16, 0x200));
        assert!(builder.patch_u32(entry + 20, 0x200));
        // A 64-bit thunk whose value is not an ordinal and does not fit in u32.
        let value = 0x0000_0001_0000_1060u64;
        assert!(builder.patch_bytes(RAW + 0x40, &value.to_le_bytes()));
        assert!(builder.patch_bytes(RAW + 0x50, b"kernel32.dll\0"));

        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());
        let thunk = &file.imports.descriptors[0].thunks.thunks[0];

        assert_eq!(
            thunk.kind,
            ImportThunkKind::Name {
                rva: None,
                hint: None,
                name: None
            }
        );
    }

    #[test]
    fn find_module_compares_the_name_bytes() {
        let bytes = named_import();
        let file = parse(&bytes);

        assert!(file.imports.find_module(&bytes, b"kernel32.dll").is_some());
        assert!(file.imports.find_module(&bytes, b"KERNEL32.DLL").is_none());
        assert!(file.imports.find_module(&bytes, b"user32.dll").is_none());
    }

    #[test]
    fn name_ref_refuses_a_range_that_no_longer_fits() {
        let reference = crate::pe::NameRef { offset: 2, len: 4 };
        assert_eq!(reference.bytes(b"abcdef"), Some(b"cdef".as_slice()));
        assert_eq!(reference.bytes(b"abc"), None);
        assert_eq!(
            crate::pe::NameRef {
                offset: u64::MAX,
                len: 1
            }
            .bytes(b"abc"),
            None
        );
    }

    #[test]
    fn descriptors_that_share_one_thunk_array_stop_at_the_file_budget() {
        let mut builder = PeBuilder::pe32();
        // Nine descriptors so that the tenth (all-zero) entry is still inside
        // the declared size and the chain terminates normally.
        set_import_directory(&mut builder, 0x1000, 9 * IMPORT_DESCRIPTOR_SIZE as u32);
        let shared_thunk_rva = 0x10C0;
        for index in 0..8 {
            write_descriptor(
                &mut builder,
                RAW + index * IMPORT_DESCRIPTOR_SIZE,
                shared_thunk_rva,
                0,
                shared_thunk_rva,
            );
        }
        // One 64-entry array, no terminator inside the budget: every value is
        // nonzero and points at an unmapped RVA, so the point is the count.
        for index in 0..64 {
            assert!(builder.patch_bytes(RAW + 0xC0 + index * 4, &0x5000u32.to_le_bytes()));
        }

        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());

        // The file is 0x400 bytes and a thunk is 4 bytes: 256 entries in all.
        let read: usize = file
            .imports
            .descriptors
            .iter()
            .map(|descriptor| descriptor.thunks.thunks.len())
            .sum();
        assert_eq!(read, 256, "{:?}", file.diagnostics);

        assert_eq!(file.imports.descriptors.len(), 8);
        assert!(file.imports.descriptors[3].thunks.terminated);
        assert_eq!(file.imports.descriptors[3].thunks.thunks.len(), 64);

        // The fifth descriptor sees a real, nonzero thunk but no budget left:
        // the table stops instead of copying the shared array again.
        let stopped = &file.imports.descriptors[4];
        assert!(stopped.thunks.truncated);
        assert!(!stopped.thunks.terminated);
        assert!(stopped.thunks.thunks.is_empty());

        // One diagnostic for the whole table, not one per descriptor.
        let limits = file
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code() == crate::codes::LIMIT_EXCEEDED)
            .count();
        assert_eq!(limits, 1, "{:?}", file.diagnostics);
    }

    #[test]
    fn the_total_thunk_cap_overrides_the_file_size_budget() {
        let mut builder = PeBuilder::pe32();
        set_import_directory(&mut builder, 0x1000, 40);
        write_descriptor(&mut builder, RAW, 0x10C0, 0x1050, 0x10C0);
        // A long array with no terminator and no zero entry. The file-derived
        // budget would allow hundreds of entries; the absolute cap is three.
        for index in 0..8 {
            assert!(builder.patch_bytes(RAW + 0xC0 + index * 4, &0x5000u32.to_le_bytes()));
        }
        assert!(builder.patch_bytes(RAW + 0x50, b"kernel32.dll\0"));

        let limits = Limits {
            max_total_thunks: 3,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);

        let thunks = &file.imports.descriptors[0].thunks;
        assert_eq!(thunks.thunks.len(), 3);
        assert!(thunks.truncated);
        assert!(!thunks.terminated);

        let diagnostics = file
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code() == crate::codes::LIMIT_EXCEEDED)
            .count();
        assert_eq!(diagnostics, 1, "{:?}", file.diagnostics);
    }

    /// Overwrites only the `OriginalFirstThunk` and `FirstThunk` fields.
    fn write_descriptor_at(bytes: &mut [u8], offset: usize, thunk_rva: u32) {
        if let Some(field) = bytes.get_mut(offset..offset + 4) {
            field.copy_from_slice(&thunk_rva.to_le_bytes());
        }
        if let Some(field) = bytes.get_mut(offset + 16..offset + 20) {
            field.copy_from_slice(&thunk_rva.to_le_bytes());
        }
    }
}
