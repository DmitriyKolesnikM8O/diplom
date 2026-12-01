//! Export directory: what the image offers to other modules.
//!
//! The directory is a 40-byte `IMAGE_EXPORT_DIRECTORY` followed by three
//! arrays: the export address table (one RVA per ordinal), the name pointer
//! table (one RVA per named export) and the ordinal table (one 16-bit index
//! into the address table, parallel to the name table). Names are attached to
//! functions through the ordinal table, not by position: the two tables have
//! different lengths and a name may refer to any function.
//!
//! A function is **forwarded** when its RVA points back inside the export
//! directory instead of at code; the bytes there are a `Module.Function`
//! string that another DLL exports. Detection is purely structural: whether
//! the target maps is left to a rule (`PE-EXP-002`).
//!
//! The parser is descriptive, as in [`crate::pe::imports`]: an array that does
//! not map, ends at end-of-file, or names a function that does not exist is a
//! model flag, because the model then still reflects what the file declares.
//! Only [`Limits::max_exports`] produces a diagnostic, because the cap really
//! drops entries.

use crate::bytes::Reader;
use crate::error::Diagnostic;
use crate::limits::Limits;
use crate::pe::{
    DataDirectory, NameRef, PeFile, cstr_ref, limit_diagnostic, map_file_offset, optional, slice_at,
};

/// Size of one `IMAGE_EXPORT_DIRECTORY`.
pub const EXPORT_DIRECTORY_SIZE: usize = 40;
/// Size of one entry of the export address table or the name pointer table.
pub const EXPORT_ADDRESS_SIZE: usize = 4;
/// Size of one entry of the export ordinal table.
pub const EXPORT_ORDINAL_SIZE: usize = 2;

/// One slot of the export address table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFunction {
    /// Index in the address table, starting at zero.
    pub index: usize,
    /// Ordinal the loader assigns: `ordinal_base + index`.
    pub ordinal: u32,
    /// RVA of the function, or of the forwarder string.
    pub rva: u32,
    /// `true` when [`ExportFunction::rva`] falls inside the directory range.
    pub forwarded: bool,
    /// `Module.Function` string, present only when the export is forwarded and
    /// its bytes are readable.
    pub forwarder: Option<NameRef>,
    /// Name attached through the ordinal table, if the export has one.
    pub name: Option<NameRef>,
}

impl ExportFunction {
    /// Returns `true` for an unused slot: the address table may contain holes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rva == 0
    }

    /// Returns the function name bytes, when the export is named.
    #[must_use]
    pub fn name_bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.name?.bytes(data)
    }

    /// Returns the forwarder bytes, when the export is forwarded and readable.
    #[must_use]
    pub fn forwarder_bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.forwarder?.bytes(data)
    }
}

/// One entry of the name pointer table, with its ordinal-table index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportName {
    /// Position in the name pointer table, starting at zero.
    pub index: usize,
    /// RVA of the name string.
    pub name_rva: u32,
    /// Name bytes, absent when the string is not readable.
    pub name: Option<NameRef>,
    /// Index into the export address table, absent when the ordinal table has
    /// no entry for this name.
    pub function_index: Option<u16>,
}

impl ExportName {
    /// Returns the name bytes, when the string is readable.
    #[must_use]
    pub fn name_bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.name?.bytes(data)
    }
}

/// Where an export array lives and how much of it could be read.
///
/// The three arrays are described separately because each can fail on its own:
/// a valid address table with an unmapped ordinal table is exactly the
/// inconsistency `PE-EXP-003` is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExportArray {
    /// RVA from the directory header; zero means the array is absent.
    pub rva: u32,
    /// File offset of the first entry, absent when the RVA does not map.
    pub offset: Option<u64>,
    /// Number of entries the directory declares.
    pub declared: u32,
    /// Number of entries that were read.
    pub present: usize,
    /// `true` when the array ended at end-of-file or at a safety cap first.
    pub truncated: bool,
}

impl ExportArray {
    /// Returns `true` when the header declares no RVA for this array.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.rva == 0
    }

    /// Returns `true` when an RVA was declared but it maps nowhere.
    #[must_use]
    pub const fn is_unmapped(&self) -> bool {
        self.rva != 0 && self.offset.is_none()
    }
}

/// The export directory as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportTable {
    /// `VirtualAddress` of directory entry 0.
    pub directory_rva: u32,
    /// `Size` of directory entry 0.
    pub directory_size: u32,
    /// File offset of the directory header, absent when the RVA does not map.
    pub directory_offset: Option<u64>,
    /// `true` when fewer than [`EXPORT_DIRECTORY_SIZE`] bytes were available.
    pub directory_truncated: bool,
    /// RVA of the DLL name.
    pub dll_name_rva: u32,
    /// DLL name, absent when it is not readable.
    pub dll_name: Option<NameRef>,
    /// Ordinal assigned to address-table index 0.
    pub ordinal_base: u32,
    /// The export address table.
    pub address_table: ExportArray,
    /// The name pointer table.
    pub name_table: ExportArray,
    /// The ordinal table parallel to the name pointer table.
    pub ordinal_table: ExportArray,
    /// Functions from the address table, in table order.
    pub functions: Vec<ExportFunction>,
    /// Named exports, in name-table order.
    pub names: Vec<ExportName>,
    /// Names whose ordinal-table index points past the address table.
    pub names_out_of_range: usize,
}

impl ExportTable {
    /// Returns `true` when the directory entry declares no table.
    ///
    /// A zero RVA means "no export directory" whatever `Size` says, which is
    /// how the loader reads it.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.directory_rva == 0
    }

    /// Returns `true` when an RVA was declared but it maps nowhere.
    #[must_use]
    pub const fn is_unmapped(&self) -> bool {
        self.directory_rva != 0 && self.directory_offset.is_none()
    }

    /// Returns the DLL name bytes.
    #[must_use]
    pub fn dll_name_bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.dll_name?.bytes(data)
    }

    /// Returns the export with the given ordinal.
    #[must_use]
    pub fn function_by_ordinal(&self, ordinal: u32) -> Option<&ExportFunction> {
        self.functions
            .iter()
            .find(|function| function.ordinal == ordinal)
    }

    /// Returns the export called `name`, compared byte for byte.
    #[must_use]
    pub fn find_function<'a>(&'a self, data: &'a [u8], name: &[u8]) -> Option<&'a ExportFunction> {
        self.functions
            .iter()
            .find(|function| function.name_bytes(data) == Some(name))
    }
}

/// Parses the export directory of `file`.
///
/// `data` is the whole file; `file` must already contain the optional header
/// and the section table, because both are needed to turn RVAs into offsets.
pub(crate) fn parse(data: &[u8], file: &PeFile, limits: &Limits) -> (ExportTable, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(directory) = find_directory(file) else {
        return (ExportTable::default(), diagnostics);
    };
    let mut table = ExportTable {
        directory_rva: directory.virtual_address,
        directory_size: directory.size,
        ..ExportTable::default()
    };
    // A zero RVA is "no directory": the loader ignores Size in that case, and
    // reading the DOS header as an export directory would invent entries.
    if directory.virtual_address == 0 {
        return (table, diagnostics);
    }
    let Some(start) = map_file_offset(file, directory.virtual_address) else {
        return (table, diagnostics);
    };
    table.directory_offset = Some(start);

    let Some(header) = slice_at(data, start, EXPORT_DIRECTORY_SIZE).and_then(ExportHeader::parse)
    else {
        table.directory_truncated = true;
        return (table, diagnostics);
    };

    table.dll_name_rva = header.name_rva;
    table.dll_name = map_file_offset(file, header.name_rva)
        .and_then(|offset| cstr_ref(data, offset, limits.max_string_len));
    table.ordinal_base = header.ordinal_base;

    let function_count = capped_count(
        header.functions,
        limits.max_exports,
        start.saturating_add(field::FUNCTIONS),
        "export address count",
        &mut diagnostics,
    );
    let name_count = capped_count(
        header.names,
        limits.max_exports,
        start.saturating_add(field::NAMES),
        "export name count",
        &mut diagnostics,
    );

    let (address_table, addresses) = read_array(
        data,
        file,
        header.address_of_functions,
        header.functions,
        function_count,
        EXPORT_ADDRESS_SIZE,
    );
    let (name_table, name_pointers) = read_array(
        data,
        file,
        header.address_of_names,
        header.names,
        name_count,
        EXPORT_ADDRESS_SIZE,
    );
    let (ordinal_table, ordinal_indexes) = read_array(
        data,
        file,
        header.address_of_name_ordinals,
        header.names,
        name_count,
        EXPORT_ORDINAL_SIZE,
    );

    table.address_table = address_table;
    table.name_table = name_table;
    table.ordinal_table = ordinal_table;
    table.functions = export_functions(data, file, limits, &table, &addresses);
    table.names = export_names(data, file, limits, &name_pointers, &ordinal_indexes);
    table.names_out_of_range = attach_names(&mut table.functions, &table.names);

    (table, diagnostics)
}

/// Builds the address-table entries, marking forwarders.
fn export_functions(
    data: &[u8],
    file: &PeFile,
    limits: &Limits,
    table: &ExportTable,
    addresses: &[u64],
) -> Vec<ExportFunction> {
    let directory_start = u64::from(table.directory_rva);
    let directory_end = directory_start.saturating_add(u64::from(table.directory_size));
    let mut functions = Vec::with_capacity(addresses.len());
    for (index, address) in addresses.iter().enumerate() {
        // The value was read as a 32-bit word, so the conversion never fails;
        // a default keeps the table aligned with the declared indices even if
        // it ever did.
        let rva = u32::try_from(*address).unwrap_or_default();
        // The loader reads a forwarder when the RVA points inside the export
        // directory itself; the string there names the target module and
        // function. It needs no `Size` check beyond that: a forwarder is a
        // C string, and the directory bounds it.
        let forwarded = u64::from(rva) >= directory_start && u64::from(rva) < directory_end;
        let forwarder = if forwarded {
            map_file_offset(file, rva)
                .and_then(|offset| cstr_ref(data, offset, limits.max_string_len))
        } else {
            None
        };
        functions.push(ExportFunction {
            index,
            ordinal: table
                .ordinal_base
                .saturating_add(u32::try_from(index).unwrap_or(u32::MAX)),
            rva,
            forwarded,
            forwarder,
            name: None,
        });
    }
    functions
}

/// Builds the name-table entries together with their ordinal-table index.
fn export_names(
    data: &[u8],
    file: &PeFile,
    limits: &Limits,
    name_pointers: &[u64],
    ordinal_indexes: &[u64],
) -> Vec<ExportName> {
    let mut names = Vec::with_capacity(name_pointers.len());
    for (index, pointer) in name_pointers.iter().enumerate() {
        // Read as a 32-bit word; the default keeps name entries aligned with
        // their ordinal-table slots (see `export_functions`).
        let name_rva = u32::try_from(*pointer).unwrap_or_default();
        let name = map_file_offset(file, name_rva)
            .and_then(|offset| cstr_ref(data, offset, limits.max_string_len));
        let function_index = ordinal_indexes
            .get(index)
            .and_then(|value| u16::try_from(*value).ok());
        names.push(ExportName {
            index,
            name_rva,
            name,
            function_index,
        });
    }
    names
}

/// Attaches names to functions through the ordinal table.
///
/// Returns the number of names whose index points past the address table: the
/// parser cannot place them, and that inconsistency belongs to `PE-EXP-003`.
fn attach_names(functions: &mut [ExportFunction], names: &[ExportName]) -> usize {
    let mut out_of_range = 0usize;
    for entry in names {
        let Some(index) = entry.function_index else {
            continue;
        };
        match functions.get_mut(usize::from(index)) {
            Some(function) => {
                if function.name.is_none() {
                    function.name = entry.name;
                }
            }
            None => out_of_range = out_of_range.saturating_add(1),
        }
    }
    out_of_range
}

/// Caps a declared count at `limit` and reports the cap.
///
/// The diagnostic points at the header field that declared the count, so a
/// reader can find the number the file asked for.
fn capped_count(
    declared: u32,
    limit: usize,
    field_offset: u64,
    context: &'static str,
    diagnostics: &mut Vec<Diagnostic>,
) -> usize {
    let declared = usize::try_from(declared).unwrap_or(usize::MAX);
    if declared > limit {
        diagnostics.push(limit_diagnostic(field_offset, context, limit));
        limit
    } else {
        declared
    }
}

/// Reads up to `count` values of `width` bytes from the array at `rva`.
///
/// `declared` is kept in the result so that a caller can tell an array that
/// ended early from one that was never fully declared.
fn read_array(
    data: &[u8],
    file: &PeFile,
    rva: u32,
    declared: u32,
    count: usize,
    width: usize,
) -> (ExportArray, Vec<u64>) {
    let mut array = ExportArray {
        rva,
        declared,
        ..ExportArray::default()
    };
    if rva == 0 {
        return (array, Vec::new());
    }
    let Some(start) = map_file_offset(file, rva) else {
        return (array, Vec::new());
    };
    array.offset = Some(start);

    let mut values = Vec::with_capacity(count);
    let mut offset = start;
    for _ in 0..count {
        let Some(value) = read_value(data, offset, width) else {
            break;
        };
        values.push(value);
        offset = offset.saturating_add(width as u64);
    }
    array.present = values.len();
    // Compared against the declared count, not the capped one, so both an
    // end-of-file and a safety cap show up as "the model is incomplete".
    array.truncated = values.len() < usize::try_from(declared).unwrap_or(usize::MAX);
    (array, values)
}

/// Reads one table entry, widening it to 64 bits.
fn read_value(data: &[u8], offset: u64, width: usize) -> Option<u64> {
    let bytes = slice_at(data, offset, width)?;
    let mut reader = Reader::new(bytes);
    if width == EXPORT_ADDRESS_SIZE {
        reader.read_u32().ok().map(u64::from)
    } else {
        reader.read_u16().ok().map(u64::from)
    }
}

/// Returns the export directory entry, if the optional header has one.
fn find_directory(file: &PeFile) -> Option<DataDirectory> {
    file.directories
        .iter()
        .find(|directory| directory.index == optional::DIRECTORY_EXPORT)
        .copied()
}

/// Field offsets inside `IMAGE_EXPORT_DIRECTORY`.
mod field {
    /// `NumberOfFunctions`.
    pub(super) const FUNCTIONS: u64 = 20;
    /// `NumberOfNames`.
    pub(super) const NAMES: u64 = 24;
}

/// The fields of `IMAGE_EXPORT_DIRECTORY` the model keeps.
#[derive(Debug, Clone, Copy)]
struct ExportHeader {
    name_rva: u32,
    ordinal_base: u32,
    functions: u32,
    names: u32,
    address_of_functions: u32,
    address_of_names: u32,
    address_of_name_ordinals: u32,
}

impl ExportHeader {
    /// Reads the header, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        // Characteristics, TimeDateStamp, MajorVersion and MinorVersion are
        // not part of the model; only the counts and the pointers matter.
        let _characteristics = reader.read_u32().ok()?;
        let _timestamp = reader.read_u32().ok()?;
        let _major = reader.read_u16().ok()?;
        let _minor = reader.read_u16().ok()?;
        Some(Self {
            name_rva: reader.read_u32().ok()?,
            ordinal_base: reader.read_u32().ok()?,
            functions: reader.read_u32().ok()?,
            names: reader.read_u32().ok()?,
            address_of_functions: reader.read_u32().ok()?,
            address_of_names: reader.read_u32().ok()?,
            address_of_name_ordinals: reader.read_u32().ok()?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::{EXPORT_DIRECTORY_SIZE, ExportTable};
    use crate::limits::Limits;
    use crate::pe::{ParseState, PeFile};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;
    /// File offset of the address table.
    const FUNCTIONS: usize = RAW + 0x28;
    /// File offset of the name pointer table.
    const NAMES: usize = RAW + 0x30;
    /// File offset of the ordinal table.
    const ORDINALS: usize = RAW + 0x38;

    /// Patches the export directory entry (index 0).
    fn set_export_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset();
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes the directory header at the start of the section.
    fn write_directory_header(
        builder: &mut PeBuilder,
        name_rva: u32,
        base: u32,
        functions: u32,
        names: u32,
    ) {
        write_directory_header_with(
            builder,
            name_rva,
            base,
            functions,
            names,
            [0x1028, 0x1030, 0x1038],
        );
    }

    /// Writes the header with explicit array RVAs.
    fn write_directory_header_with(
        builder: &mut PeBuilder,
        name_rva: u32,
        base: u32,
        functions: u32,
        names: u32,
        addresses: [u32; 3],
    ) {
        let [
            address_of_functions,
            address_of_names,
            address_of_name_ordinals,
        ] = addresses;
        let mut bytes = [0u8; EXPORT_DIRECTORY_SIZE];
        bytes[12..16].copy_from_slice(&name_rva.to_le_bytes());
        bytes[16..20].copy_from_slice(&base.to_le_bytes());
        bytes[20..24].copy_from_slice(&functions.to_le_bytes());
        bytes[24..28].copy_from_slice(&names.to_le_bytes());
        bytes[28..32].copy_from_slice(&address_of_functions.to_le_bytes());
        bytes[32..36].copy_from_slice(&address_of_names.to_le_bytes());
        bytes[36..40].copy_from_slice(&address_of_name_ordinals.to_le_bytes());
        assert!(builder.patch_bytes(RAW, &bytes));
    }

    /// A PE32 image exporting two functions, one of them forwarded.
    ///
    /// Layout: directory at RVA 0x1000, address table at 0x1028, name table at
    /// 0x1030, ordinal table at 0x1038, strings from 0x1040. The forwarder
    /// string at 0x1070 must stay inside the directory range 0x1000..0x1100,
    /// which is how the loader tells a forwarder from code.
    fn exported_image() -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_export_directory(&mut builder, 0x1000, 0x100);
        write_directory_header(&mut builder, 0x1040, 5, 2, 2);

        // Address table: a real function, then a forwarder string.
        assert!(builder.patch_bytes(FUNCTIONS, &[0x00, 0x11, 0, 0, 0x70, 0x10, 0, 0]));
        // Name table: "FuncA" and "FuncFwd".
        assert!(builder.patch_bytes(NAMES, &[0x50, 0x10, 0, 0, 0x60, 0x10, 0, 0]));
        // Ordinal table: name 0 -> function 0, name 1 -> function 1.
        assert!(builder.patch_bytes(ORDINALS, &[0, 0, 1, 0]));
        assert!(builder.patch_bytes(RAW + 0x40, b"sample.dll\0"));
        assert!(builder.patch_bytes(RAW + 0x50, b"FuncA\0"));
        assert!(builder.patch_bytes(RAW + 0x60, b"FuncFwd\0"));
        assert!(builder.patch_bytes(RAW + 0x70, b"other.Func\0"));
        builder.into_bytes()
    }

    fn parse(bytes: &[u8]) -> PeFile {
        let file = PeFile::parse(bytes, &Limits::default());
        assert_eq!(file.state(), ParseState::Complete, "{:?}", file.diagnostics);
        assert!(file.diagnostics.is_empty(), "{:?}", file.diagnostics);
        file
    }

    #[test]
    fn a_named_export_is_parsed_with_its_ordinal_and_name() {
        let bytes = exported_image();
        let file = parse(&bytes);
        let table = &file.exports;

        assert_eq!(table.directory_offset, Some(RAW as u64));
        assert!(!table.directory_truncated);
        assert_eq!(table.ordinal_base, 5);
        assert_eq!(table.dll_name_bytes(&bytes), Some(b"sample.dll".as_slice()));

        assert_eq!(table.address_table.declared, 2);
        assert_eq!(table.address_table.present, 2);
        assert!(!table.address_table.truncated);
        assert_eq!(table.address_table.offset, Some(FUNCTIONS as u64));

        assert_eq!(table.functions.len(), 2);
        let first = &table.functions[0];
        assert_eq!(first.index, 0);
        assert_eq!(first.ordinal, 5);
        assert_eq!(first.rva, 0x1100);
        assert!(!first.forwarded);
        assert_eq!(first.name_bytes(&bytes), Some(b"FuncA".as_slice()));

        let second = &table.functions[1];
        assert_eq!(second.index, 1);
        assert_eq!(second.ordinal, 6);
        assert_eq!(second.rva, 0x1070);
        assert!(second.forwarded);
        assert_eq!(
            second.forwarder_bytes(&bytes),
            Some(b"other.Func".as_slice())
        );
        assert_eq!(second.name_bytes(&bytes), Some(b"FuncFwd".as_slice()));

        assert_eq!(table.names.len(), 2);
        assert_eq!(table.names[1].function_index, Some(1));
        assert_eq!(table.names_out_of_range, 0);
    }

    #[test]
    fn ordinals_start_at_the_declared_base() {
        let bytes = exported_image();
        let file = parse(&bytes);

        assert!(file.exports.function_by_ordinal(5).is_some());
        assert!(file.exports.function_by_ordinal(6).is_some());
        assert!(file.exports.function_by_ordinal(0).is_none());
        assert!(file.exports.function_by_ordinal(7).is_none());
    }

    #[test]
    fn a_forwarder_that_cannot_be_read_is_still_flagged() {
        let bytes = exported_image();
        let limits = Limits {
            max_string_len: 4,
            ..Limits::default()
        };
        let file = PeFile::parse(&bytes, &limits);
        let function = &file.exports.functions[1];

        // "other.Func" does not fit in four bytes: the export is still marked
        // as forwarded, but the target cannot be reported (PE-EXP-002).
        assert!(function.forwarded);
        assert_eq!(function.forwarder, None);
    }

    #[test]
    fn a_name_index_past_the_address_table_is_counted() {
        let mut builder = PeBuilder::pe32();
        set_export_directory(&mut builder, 0x1000, 0x100);
        write_directory_header(&mut builder, 0x1040, 0, 2, 2);
        assert!(builder.patch_bytes(FUNCTIONS, &[0x00, 0x11, 0, 0, 0x00, 0x12, 0, 0]));
        assert!(builder.patch_bytes(NAMES, &[0x50, 0x10, 0, 0, 0x60, 0x10, 0, 0]));
        // The second name claims to belong to function 7 of a two-entry table.
        assert!(builder.patch_bytes(ORDINALS, &[0, 0, 7, 0]));
        assert!(builder.patch_bytes(RAW + 0x50, b"FuncA\0"));
        assert!(builder.patch_bytes(RAW + 0x60, b"FuncB\0"));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert_eq!(file.exports.names_out_of_range, 1);
        assert_eq!(file.exports.names[1].function_index, Some(7));
        assert_eq!(file.exports.functions[1].name, None);
    }

    #[test]
    fn a_table_that_ends_at_end_of_file_is_truncated() {
        let bytes = exported_image();
        let truncated = &bytes[..FUNCTIONS + 4];
        let file = PeFile::parse(truncated, &Limits::default());

        assert_eq!(file.exports.address_table.present, 1);
        assert!(file.exports.address_table.truncated);
        assert!(!file.exports.address_table.is_unmapped());
        assert!(file.exports.name_table.truncated);
        assert!(file.exports.ordinal_table.truncated);
    }

    #[test]
    fn a_count_over_the_limit_is_reported_and_capped() {
        let bytes = exported_image();
        let limits = Limits {
            max_exports: 1,
            ..Limits::default()
        };
        let file = PeFile::parse(&bytes, &limits);

        assert_eq!(file.exports.address_table.declared, 2);
        assert_eq!(file.exports.address_table.present, 1);
        assert!(file.exports.address_table.truncated);
        assert_eq!(file.exports.name_table.present, 1);
        assert_eq!(file.exports.ordinal_table.present, 1);
        assert_eq!(file.exports.functions.len(), 1);
        assert_eq!(file.exports.names.len(), 1);
        assert_eq!(
            file.diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code() == crate::codes::LIMIT_EXCEEDED)
                .count(),
            2,
            "one diagnostic per declared count: functions and names"
        );
    }

    #[test]
    fn a_directory_outside_the_image_is_recorded_but_not_read() {
        let mut builder = PeBuilder::pe32();
        set_export_directory(&mut builder, 0x9000, 40);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert_eq!(file.exports.directory_rva, 0x9000);
        assert!(file.exports.is_unmapped());
        assert!(!file.exports.is_absent());
        assert!(file.exports.functions.is_empty());
        assert_eq!(
            file.exports,
            ExportTable {
                directory_rva: 0x9000,
                directory_size: 40,
                ..ExportTable::default()
            }
        );
    }

    #[test]
    fn an_absent_directory_is_reported_as_absent() {
        let bytes = PeBuilder::pe32().into_bytes();
        let file = parse(&bytes);

        assert!(file.exports.is_absent());
        assert_eq!(file.exports, ExportTable::default());
    }

    #[test]
    fn a_zero_rva_is_absent_even_when_a_size_is_declared() {
        let mut builder = PeBuilder::pe32();
        set_export_directory(&mut builder, 0, 40);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert!(file.exports.is_absent());
        assert_eq!(file.exports.directory_size, 40);
        assert!(file.exports.directory_offset.is_none());
    }

    #[test]
    fn a_header_that_does_not_fit_is_marked_truncated() {
        let mut builder = PeBuilder::pe32();
        set_export_directory(&mut builder, 0x1000, 0x100);
        builder.truncate(RAW + 20);
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());

        assert_eq!(file.exports.directory_offset, Some(RAW as u64));
        assert!(file.exports.directory_truncated);
        assert!(file.exports.functions.is_empty());
        assert!(file.exports.address_table.is_absent());
    }

    #[test]
    fn find_function_compares_the_name_bytes() {
        let bytes = exported_image();
        let file = parse(&bytes);

        assert!(file.exports.find_function(&bytes, b"FuncA").is_some());
        assert!(file.exports.find_function(&bytes, b"FuncFwd").is_some());
        assert!(file.exports.find_function(&bytes, b"funca").is_none());
        assert!(file.exports.find_function(&bytes, b"Sleep").is_none());
    }

    #[test]
    fn an_address_table_without_names_is_still_read() {
        let mut builder = PeBuilder::pe32();
        set_export_directory(&mut builder, 0x1000, 0x100);
        write_directory_header_with(&mut builder, 0x1040, 0, 1, 0, [0x1028, 0, 0]);
        assert!(builder.patch_bytes(FUNCTIONS, &[0x00, 0x11, 0, 0]));
        assert!(builder.patch_bytes(RAW + 0x40, b"sample.dll\0"));

        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert_eq!(file.exports.functions.len(), 1);
        assert!(file.exports.functions[0].name.is_none());
        assert!(file.exports.name_table.is_absent());
        assert!(file.exports.ordinal_table.is_absent());
        assert!(!file.exports.address_table.truncated);
        assert!(!file.exports.name_table.truncated);
    }
}
