//! The attribute certificate table: the Authenticode signature and its neighbours.
//!
//! This is the one data directory whose `VirtualAddress` is **not** an RVA: it
//! is a file offset, and its `Size` is the length of the table. The table lives
//! after the sections, so the loader never maps it, but every signing and
//! verification tool reads it — which makes it a place where a file can say one
//! thing to a signature checker and another to a structural parser.
//!
//! The table is a sequence of `WIN_CERTIFICATE` records. Each record starts with
//! an 8-byte header — `dwLength`, `wRevision`, `wCertificateType` — followed by
//! `dwLength - 8` bytes of certificate data. Records are aligned to 8 bytes, so
//! the next header starts at `align_up(offset + dwLength, 8)`, not immediately
//! after the payload.
//!
//! Only the structure is read here: the PKCS#7 blob is deliberately opaque
//! (AGENTS.md excludes signature verification). What the model keeps is what a
//! rule needs to describe a broken table: whether the declared range runs past
//! the file, whether `Size` is a whole number of 8-byte units, and for every
//! record its declared length, revision, type and payload range. A `dwLength`
//! below the header size cannot be followed, so the walk stops there and the
//! rest of the table is reported as unparsed rather than guessed at.
//!
//! A zero file offset means "no certificate table" whatever `Size` says, as for
//! the other nested directories; the mismatch itself is left to `PE-CERT-003`.
//! Everything is a model flag, not a diagnostic (ADR-0005); only
//! [`Limits::max_certificates`] produces a diagnostic, because the cap really
//! drops records.

use crate::bytes::Reader;
use crate::error::Diagnostic;
use crate::limits::Limits;
use crate::pe::{DataDirectory, PeFile, limit_diagnostic, optional, slice_at};

/// Size of a `WIN_CERTIFICATE` header before the certificate data.
pub const WIN_CERTIFICATE_HEADER_SIZE: usize = 8;
/// Alignment of every `WIN_CERTIFICATE` record in the table.
pub const WIN_CERTIFICATE_ALIGNMENT: usize = 8;
/// `WIN_CERT_REVISION_1_0`: the original Authenticode layout.
pub const WIN_CERT_REVISION_1_0: u16 = 0x0100;
/// `WIN_CERT_REVISION_2_0`: the current Authenticode layout.
pub const WIN_CERT_REVISION_2_0: u16 = 0x0200;
/// `WIN_CERT_TYPE_X509`: the payload is an X.509 certificate, not a PKCS#7 blob.
pub const WIN_CERT_TYPE_X509: u16 = 0x0001;
/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`: the payload is a PKCS#7 `SignedData`.
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
/// `WIN_CERT_TYPE_RESERVED_1`, reserved by the specification.
pub const WIN_CERT_TYPE_RESERVED_1: u16 = 0x0003;
/// `WIN_CERT_TYPE_TS_STACK_SIGNED`: a timestamp signature.
pub const WIN_CERT_TYPE_TS_STACK_SIGNED: u16 = 0x0004;

/// One `WIN_CERTIFICATE` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateEntry {
    /// Position in the table, starting at zero.
    pub index: usize,
    /// File offset of the 8-byte header.
    pub offset: u64,
    /// `dwLength`: the whole record, header included.
    pub length: u32,
    /// `wRevision`, such as [`WIN_CERT_REVISION_2_0`].
    pub revision: u16,
    /// `wCertificateType`, such as [`WIN_CERT_TYPE_PKCS_SIGNED_DATA`].
    pub kind: u16,
    /// File offset of the certificate data, absent when `dwLength` is shorter
    /// than the header.
    pub certificate_offset: Option<u64>,
    /// Declared size of the certificate data: `dwLength - 8`.
    pub certificate_size: u32,
    /// `true` when `dwLength` is shorter than the 8-byte header, so the record
    /// cannot be followed.
    pub invalid_length: bool,
    /// `true` when `dwLength` reaches past the range the table declares.
    pub past_table: bool,
    /// `true` when the declared certificate data does not fit in the file.
    pub payload_outside_file: bool,
}

impl CertificateEntry {
    /// Returns `true` when the payload claims to be a PKCS#7 signature.
    #[must_use]
    pub const fn is_pkcs_signed_data(&self) -> bool {
        self.kind == WIN_CERT_TYPE_PKCS_SIGNED_DATA
    }

    /// Returns the first offset after the record as the table lays it out.
    ///
    /// Records are padded to 8 bytes, so this is `align_up(offset + length, 8)`
    /// and not simply `offset + length`.
    #[must_use]
    pub fn aligned_end(&self) -> u64 {
        align_up(self.offset.saturating_add(u64::from(self.length)))
    }
}

/// The attribute certificate table as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertificateTable {
    /// `VirtualAddress` of directory entry 4, which is a **file offset**.
    pub directory_offset: u32,
    /// `Size` of directory entry 4.
    pub directory_size: u32,
    /// The file offset the table starts at, absent when the directory is unused.
    pub start: Option<u64>,
    /// `Size`, as declared.
    pub declared_size: u64,
    /// Bytes of the table that are actually in the file.
    pub present_size: u64,
    /// `true` when the declared table runs past the end of the file.
    pub truncated: bool,
    /// `true` when `Size` is not a whole number of 8-byte units.
    pub size_not_aligned: bool,
    /// Records that were read.
    pub entries: Vec<CertificateEntry>,
    /// Bytes after the last record that cannot form a header.
    ///
    /// Always zero when [`CertificateTable::truncated`] is set: the tail is
    /// then explained by the truncation, not by a stray remainder.
    pub unparsed_bytes: usize,
    /// `true` when [`Limits::max_certificates`] stopped the walk.
    pub limit_exceeded: bool,
}

impl CertificateTable {
    /// Returns `true` when the directory is unused.
    ///
    /// A zero file offset means "no table" whatever `Size` says, as for the
    /// other nested directories. A non-zero `Size` next to a zero offset is the
    /// anomaly `PE-CERT-003` describes, and it stays visible in
    /// [`CertificateTable::directory_size`].
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.directory_offset == 0
    }

    /// Returns `true` when a table was declared but none of it is in the file.
    #[must_use]
    pub fn is_outside_file(&self) -> bool {
        self.start.is_some() && self.present_size == 0
    }

    /// Returns the first record that claims a PKCS#7 signature.
    #[must_use]
    pub fn first_pkcs_signed_data(&self) -> Option<&CertificateEntry> {
        self.entries
            .iter()
            .find(|entry| entry.is_pkcs_signed_data())
    }
}

/// Parses the attribute certificate table of `file`.
pub(crate) fn parse(
    data: &[u8],
    file: &PeFile,
    limits: &Limits,
) -> (CertificateTable, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(directory) = find_directory(file) else {
        return (CertificateTable::default(), diagnostics);
    };
    let mut table = CertificateTable {
        directory_offset: directory.virtual_address,
        directory_size: directory.size,
        size_not_aligned: usize::try_from(directory.size)
            .is_ok_and(|size| size % WIN_CERTIFICATE_ALIGNMENT != 0),
        ..CertificateTable::default()
    };
    if directory.virtual_address == 0 {
        return (table, diagnostics);
    }

    let start = u64::from(directory.virtual_address);
    let declared = u64::from(directory.size);
    let available = (data.len() as u64).saturating_sub(start);
    let present = declared.min(available);
    table.start = Some(start);
    table.declared_size = declared;
    table.present_size = present;
    table.truncated = present < declared;
    if present == 0 {
        return (table, diagnostics);
    }

    let present_end = start.saturating_add(present);
    let declared_end = start.saturating_add(declared);
    let mut position = start;
    while position.saturating_add(WIN_CERTIFICATE_HEADER_SIZE as u64) <= present_end {
        if table.entries.len() >= limits.max_certificates {
            table.limit_exceeded = true;
            diagnostics.push(limit_diagnostic(
                position,
                "certificate count",
                limits.max_certificates,
            ));
            break;
        }
        let Some(raw) = slice_at(data, position, WIN_CERTIFICATE_HEADER_SIZE) else {
            break;
        };
        let Some(fields) = EntryFields::parse(raw) else {
            break;
        };
        let entry = build_entry(data, position, declared_end, table.entries.len(), fields);
        let stop = entry.invalid_length;
        let next = entry.aligned_end();
        table.entries.push(entry);
        // A header shorter than the specification cannot be followed: the next
        // record could start anywhere, and guessing would invent structure.
        if stop || next <= position {
            break;
        }
        position = next;
    }
    if !table.truncated {
        table.unparsed_bytes = usize::try_from(present_end.saturating_sub(position)).unwrap_or(0);
    }

    (table, diagnostics)
}

/// Builds one record and resolves its payload range.
fn build_entry(
    data: &[u8],
    position: u64,
    declared_end: u64,
    index: usize,
    fields: EntryFields,
) -> CertificateEntry {
    let invalid_length = fields.length < WIN_CERTIFICATE_HEADER_SIZE as u32;
    let certificate_offset =
        (!invalid_length).then(|| position.saturating_add(WIN_CERTIFICATE_HEADER_SIZE as u64));
    let certificate_size = fields
        .length
        .saturating_sub(WIN_CERTIFICATE_HEADER_SIZE as u32);
    let past_table = position.saturating_add(u64::from(fields.length)) > declared_end;
    let payload_outside_file = certificate_offset
        .is_some_and(|start| start.saturating_add(u64::from(certificate_size)) > data.len() as u64);

    CertificateEntry {
        index,
        offset: position,
        length: fields.length,
        revision: fields.revision,
        kind: fields.kind,
        certificate_offset,
        certificate_size,
        invalid_length,
        past_table,
        payload_outside_file,
    }
}

/// Rounds `offset` up to [`WIN_CERTIFICATE_ALIGNMENT`].
fn align_up(offset: u64) -> u64 {
    let mask = WIN_CERTIFICATE_ALIGNMENT as u64 - 1;
    offset.saturating_add(mask) & !mask
}

/// Returns directory entry 4, if the optional header has one.
fn find_directory(file: &PeFile) -> Option<DataDirectory> {
    file.directories
        .iter()
        .find(|directory| directory.index == optional::DIRECTORY_SECURITY)
        .copied()
}

/// The three fields of one `WIN_CERTIFICATE` header.
#[derive(Debug, Clone, Copy)]
struct EntryFields {
    length: u32,
    revision: u16,
    kind: u16,
}

impl EntryFields {
    /// Reads the header fields, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        Some(Self {
            length: reader.read_u32().ok()?,
            revision: reader.read_u16().ok()?,
            kind: reader.read_u16().ok()?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::{
        CertificateTable, WIN_CERT_REVISION_1_0, WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA, WIN_CERT_TYPE_X509, WIN_CERTIFICATE_ALIGNMENT,
        WIN_CERTIFICATE_HEADER_SIZE,
    };
    use crate::limits::Limits;
    use crate::pe::{ParseState, PeFile, optional};
    use crate::testutil::PeBuilder;

    /// File offset where the fixtures put the certificate table.
    const TABLE: usize = 0x400;

    /// Patches the certificate directory entry (index 4).
    fn set_certificate(builder: &mut PeBuilder, offset: u32, size: u32) {
        let entry = builder.directories_offset() + 4 * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, offset));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Builds the default image followed by a zero-filled certificate table.
    fn table_fixture(size: usize) -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, TABLE as u32, size as u32);
        let mut bytes = builder.into_bytes();
        bytes.resize(TABLE + size, 0);
        bytes
    }

    /// Writes one `WIN_CERTIFICATE` header at `offset`.
    fn write_header(bytes: &mut [u8], offset: usize, length: u32, revision: u16, kind: u16) {
        let end = offset + WIN_CERTIFICATE_HEADER_SIZE;
        assert!(end <= bytes.len());
        bytes[offset..offset + 4].copy_from_slice(&length.to_le_bytes());
        bytes[offset + 4..offset + 6].copy_from_slice(&revision.to_le_bytes());
        bytes[offset + 6..offset + 8].copy_from_slice(&kind.to_le_bytes());
    }

    /// Writes a whole record: the header plus `length - 8` payload bytes.
    fn write_record(bytes: &mut [u8], offset: usize, length: u32, revision: u16, kind: u16) {
        write_header(bytes, offset, length, revision, kind);
        let payload = length as usize - WIN_CERTIFICATE_HEADER_SIZE;
        let end = offset + WIN_CERTIFICATE_HEADER_SIZE + payload;
        assert!(end <= bytes.len());
        let byte = u8::try_from(offset).unwrap_or(0xAA);
        bytes[offset + WIN_CERTIFICATE_HEADER_SIZE..end].fill(byte);
    }

    fn parse(bytes: &[u8]) -> PeFile {
        let file = PeFile::parse(bytes, &Limits::default());
        assert_eq!(file.state(), ParseState::Complete, "{:?}", file.diagnostics);
        assert!(file.diagnostics.is_empty(), "{:?}", file.diagnostics);
        file
    }

    #[test]
    fn an_absent_table_is_reported_as_absent() {
        let bytes = PeBuilder::pe32().into_bytes();
        let file = parse(&bytes);

        assert!(file.certificates.is_absent());
        assert_eq!(file.certificates, CertificateTable::default());
        assert!(!file.certificates.is_outside_file());
    }

    #[test]
    fn a_zero_offset_is_absent_even_when_a_size_is_declared() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0, 0x100);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        // PE-CERT-003's case: a size without an offset stays visible in the
        // model, but nothing is read from the DOS header.
        assert!(file.certificates.is_absent());
        assert_eq!(file.certificates.directory_size, 0x100);
        assert_eq!(file.certificates.start, None);
        assert!(file.certificates.entries.is_empty());
    }

    #[test]
    fn a_pkcs7_record_is_read_with_its_payload_range() {
        let mut bytes = table_fixture(0x20);
        write_record(
            &mut bytes,
            TABLE,
            0x20,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);
        let table = &file.certificates;

        assert!(!table.is_absent());
        assert_eq!(table.start, Some(TABLE as u64));
        assert_eq!(table.declared_size, 0x20);
        assert_eq!(table.present_size, 0x20);
        assert!(!table.truncated);
        assert!(!table.size_not_aligned);
        assert_eq!(table.unparsed_bytes, 0);
        assert_eq!(table.entries.len(), 1);

        let entry = &table.entries[0];
        assert_eq!(entry.index, 0);
        assert_eq!(entry.offset, TABLE as u64);
        assert_eq!(entry.length, 0x20);
        assert_eq!(entry.revision, WIN_CERT_REVISION_2_0);
        assert_eq!(entry.kind, WIN_CERT_TYPE_PKCS_SIGNED_DATA);
        assert_eq!(
            entry.certificate_offset,
            Some((TABLE + WIN_CERTIFICATE_HEADER_SIZE) as u64)
        );
        assert_eq!(entry.certificate_size, 0x18);
        assert!(!entry.invalid_length);
        assert!(!entry.past_table);
        assert!(!entry.payload_outside_file);
        assert!(entry.is_pkcs_signed_data());
        assert_eq!(entry.aligned_end(), 0x420);
        assert_eq!(table.first_pkcs_signed_data(), Some(entry));
    }

    #[test]
    fn the_next_record_starts_at_the_next_eight_byte_boundary() {
        // 0x14 is not a multiple of 8: the second header sits at 0x418.
        let mut bytes = table_fixture(0x28);
        write_record(
            &mut bytes,
            TABLE,
            0x14,
            WIN_CERT_REVISION_1_0,
            WIN_CERT_TYPE_X509,
        );
        write_record(
            &mut bytes,
            TABLE + 0x18,
            0x10,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);
        let table = &file.certificates;

        assert_eq!(table.entries.len(), 2);
        assert_eq!(table.entries[0].length, 0x14);
        assert_eq!(table.entries[1].offset, (TABLE + 0x18) as u64);
        assert_eq!(table.entries[1].index, 1);
        assert_eq!(table.unparsed_bytes, 0);
    }

    #[test]
    fn a_length_below_the_header_size_stops_the_walk() {
        let mut bytes = table_fixture(0x20);
        write_header(
            &mut bytes,
            TABLE,
            4,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);
        let table = &file.certificates;

        assert_eq!(table.entries.len(), 1);
        let entry = &table.entries[0];
        assert!(entry.invalid_length);
        assert_eq!(entry.certificate_offset, None);
        assert_eq!(entry.certificate_size, 0);
        assert!(!entry.past_table);
        assert_eq!(table.unparsed_bytes, 0x20);
    }

    #[test]
    fn a_record_reaching_past_the_table_is_flagged() {
        let mut bytes = table_fixture(0x10);
        write_header(
            &mut bytes,
            TABLE,
            0x100,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);
        let table = &file.certificates;

        assert_eq!(table.entries.len(), 1);
        let entry = &table.entries[0];
        assert!(entry.past_table);
        assert!(entry.payload_outside_file);
        assert_eq!(table.unparsed_bytes, 0);
    }

    #[test]
    fn a_table_running_past_the_end_of_file_is_truncated() {
        let mut bytes = table_fixture(0x20);
        write_header(
            &mut bytes,
            TABLE,
            0x20,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );
        // Cut the table in half: only the header and 8 payload bytes remain.
        bytes.truncate(TABLE + 0x10);

        let file = PeFile::parse(&bytes, &Limits::default());
        let table = &file.certificates;

        assert!(!file.has_errors(), "{:?}", file.diagnostics);
        assert_eq!(table.declared_size, 0x20);
        assert_eq!(table.present_size, 0x10);
        assert!(table.truncated);
        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.unparsed_bytes, 0);
    }

    #[test]
    fn a_size_that_is_not_a_multiple_of_eight_is_flagged() {
        let mut bytes = table_fixture(0x14);
        write_record(
            &mut bytes,
            TABLE,
            0x10,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);
        let table = &file.certificates;

        assert!(table.size_not_aligned);
        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.unparsed_bytes, 4);
    }

    #[test]
    fn bytes_that_cannot_hold_a_header_are_counted_as_unparsed() {
        let mut bytes = table_fixture(0x0C);
        write_record(
            &mut bytes,
            TABLE,
            0x08,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);

        assert_eq!(file.certificates.entries.len(), 1);
        assert_eq!(file.certificates.entries[0].certificate_size, 0);
        assert_eq!(file.certificates.unparsed_bytes, 4);
    }

    #[test]
    fn a_table_entirely_past_the_end_of_file_is_outside() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0x900, 0x10);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let table = &file.certificates;

        assert!(!table.is_absent());
        assert!(table.is_outside_file());
        assert_eq!(table.start, Some(0x900));
        assert_eq!(table.present_size, 0);
        assert!(table.truncated);
        assert!(table.entries.is_empty());
        assert_eq!(table.unparsed_bytes, 0);
    }

    #[test]
    fn an_unknown_type_is_kept_verbatim() {
        let mut bytes = table_fixture(0x10);
        write_record(&mut bytes, TABLE, 0x10, 0x0999, 0x00FF);

        let file = parse(&bytes);
        let entry = &file.certificates.entries[0];

        assert_eq!(entry.revision, 0x0999);
        assert_eq!(entry.kind, 0x00FF);
        assert!(!entry.is_pkcs_signed_data());
    }

    #[test]
    fn the_record_budget_stops_the_walk_and_reports_one_diagnostic() {
        let mut bytes = table_fixture(0x20);
        write_record(
            &mut bytes,
            TABLE,
            0x10,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );
        write_record(
            &mut bytes,
            TABLE + 0x10,
            0x10,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let limits = Limits {
            max_certificates: 1,
            ..Limits::default()
        };
        let file = PeFile::parse(&bytes, &limits);
        let table = &file.certificates;

        assert_eq!(table.entries.len(), 1);
        assert!(table.limit_exceeded);
        assert_eq!(
            file.diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code() == crate::codes::LIMIT_EXCEEDED)
                .count(),
            1
        );
    }

    #[test]
    fn a_table_inside_the_headers_is_parsed_but_not_judged() {
        // The parser follows the directory wherever it points; deciding that a
        // table inside the headers is wrong belongs to PE-CERT-004. 0x1F0 lies
        // inside SizeOfHeaders but after every header structure.
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, 0x1F0, 0x10);
        let mut bytes = builder.into_bytes();
        bytes.resize(TABLE + 0x10, 0);
        write_record(
            &mut bytes,
            0x1F0,
            0x10,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);

        assert_eq!(file.certificates.start, Some(0x1F0));
        assert_eq!(file.certificates.entries.len(), 1);
    }

    #[test]
    fn a_pe32plus_image_reads_the_same_table() {
        let mut builder = PeBuilder::pe32plus();
        set_certificate(&mut builder, TABLE as u32, 0x10);
        let mut bytes = builder.into_bytes();
        bytes.resize(TABLE + 0x10, 0);
        write_record(
            &mut bytes,
            TABLE,
            0x10,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        );

        let file = parse(&bytes);

        assert_eq!(file.certificates.entries.len(), 1);
        assert!(file.certificates.entries[0].is_pkcs_signed_data());
    }

    #[test]
    fn a_huge_declared_size_does_not_allocate_an_entry_per_eight_bytes() {
        let mut builder = PeBuilder::pe32();
        set_certificate(&mut builder, TABLE as u32, u32::MAX);
        let mut bytes = builder.into_bytes();
        // Sixteen 8-byte records are present; the budget allows eight.
        bytes.resize(TABLE + 0x80, 0);
        for index in 0..16 {
            write_record(
                &mut bytes,
                TABLE + index * 0x08,
                0x08,
                WIN_CERT_REVISION_2_0,
                WIN_CERT_TYPE_PKCS_SIGNED_DATA,
            );
        }

        let limits = Limits {
            max_certificates: 8,
            ..Limits::default()
        };
        let file = PeFile::parse(&bytes, &limits);
        let table = &file.certificates;

        assert!(table.truncated);
        assert!(table.limit_exceeded);
        assert_eq!(table.entries.len(), 8);
    }

    #[test]
    fn constants_match_the_specification() {
        assert_eq!(WIN_CERTIFICATE_HEADER_SIZE, 8);
        assert_eq!(WIN_CERTIFICATE_ALIGNMENT, 8);
        assert_eq!(WIN_CERT_REVISION_1_0, 0x0100);
        assert_eq!(WIN_CERT_REVISION_2_0, 0x0200);
        assert_eq!(WIN_CERT_TYPE_X509, 0x0001);
        assert_eq!(WIN_CERT_TYPE_PKCS_SIGNED_DATA, 0x0002);
    }
}
