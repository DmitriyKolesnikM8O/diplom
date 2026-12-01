//! Resource directory: the tree of icons, manifests, version info and so on.
//!
//! Unlike the import and export tables, the resource directory is a **tree**
//! stored as offsets relative to one base RVA. Every directory is a 16-byte
//! `IMAGE_RESOURCE_DIRECTORY` followed by `NumberOfNamedEntries +
//! NumberOfIdEntries` records of 8 bytes. A record either points at another
//! directory (high bit of `OffsetToData`) or at a 16-byte
//! `IMAGE_RESOURCE_DATA_ENTRY` that holds the RVA and size of the payload.
//!
//! The canonical shape is three levels — type, name, language — which is
//! [`crate::spec::RESOURCE_TREE_DEPTH`]. The parser does not enforce it: it
//! walks up to [`Limits::max_resource_depth`] so that a rule (`PE-RES-001`) can
//! report a deeper tree instead of the parser silently hiding it.
//!
//! A tree can **cycle**: an entry may point back at a directory that is
//! already on the current path. The parser keeps a path stack, refuses to
//! descend into a repeated directory, and counts it. This is the one place a
//! malformed PE can turn a recursive walk into infinite work, so the check is
//! explicit rather than implied by the depth cap.
//!
//! Anomalies are model flags, as everywhere else: an entry out of bounds, a
//! truncated node, a value that does not map. Only the record budget
//! ([`Limits::max_resource_nodes`], which also bounds the entries so that a
//! 65535-entry directory cannot blow up memory) produces a diagnostic.

use crate::bytes::Reader;
use crate::error::Diagnostic;
use crate::limits::Limits;
use crate::pe::{DataDirectory, PeFile, limit_diagnostic, map_file_offset, optional, slice_at};

/// Size of one `IMAGE_RESOURCE_DIRECTORY`.
pub const RESOURCE_DIRECTORY_SIZE: usize = 16;
/// Size of one directory entry.
pub const RESOURCE_ENTRY_SIZE: usize = 8;
/// Size of one `IMAGE_RESOURCE_DATA_ENTRY`.
pub const RESOURCE_DATA_ENTRY_SIZE: usize = 16;
/// High bit of a name or offset field: the low 31 bits are an offset.
pub const HIGH_BIT: u32 = 0x8000_0000;
/// Mask that removes [`HIGH_BIT`] from an offset field.
pub const OFFSET_MASK: u32 = 0x7FFF_FFFF;

/// A name of a resource directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceName {
    /// A numeric identifier, such as `RT_RCDATA` (10) or language `0x409`.
    Id(u32),
    /// A `IMAGE_RESOURCE_DIR_STRING_U` reference.
    Name(ResourceNameRef),
}

/// A UTF-16 resource name, kept as a reference into the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResourceNameRef {
    /// Offset of the length field relative to the resource base.
    pub offset: u32,
    /// File offset of the length field, absent when it does not map.
    pub file_offset: Option<u64>,
    /// Declared length in UTF-16 code units, clamped to
    /// [`Limits::max_string_len`]; absent when the length field is unreadable.
    pub length: Option<u16>,
    /// `true` when the declared name is longer than the safety limit and only
    /// the prefix is described.
    pub truncated: bool,
}

impl ResourceNameRef {
    /// Returns the raw UTF-16LE bytes of the name, if they fit in the file.
    ///
    /// Decoding to text is left to the caller: the core keeps no file bytes of
    /// its own, and a rule that only looks for a manifest needs the bytes.
    #[must_use]
    pub fn utf16<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.file_offset?)
            .ok()
            .and_then(|offset| offset.checked_add(2))?;
        let len = usize::from(self.length?).checked_mul(2)?;
        let end = start.checked_add(len)?;
        data.get(start..end)
    }
}

impl ResourceName {
    /// Returns the numeric identifier, if this name is one.
    #[must_use]
    pub const fn id(&self) -> Option<u32> {
        match self {
            Self::Id(id) => Some(*id),
            Self::Name(_) => None,
        }
    }

    /// Returns the name reference, if this is a string name.
    #[must_use]
    pub const fn name(&self) -> Option<ResourceNameRef> {
        match self {
            Self::Id(_) => None,
            Self::Name(name) => Some(*name),
        }
    }
}

/// One `IMAGE_RESOURCE_DATA_ENTRY`: the payload a leaf points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ResourceData {
    /// Offset of the data entry relative to the resource base.
    pub offset: u32,
    /// File offset of the data entry, absent when it does not fit in the file.
    pub entry_file_offset: Option<u64>,
    /// RVA of the payload.
    pub rva: u32,
    /// Size of the payload in bytes.
    pub size: u32,
    /// `CodePage` of the payload.
    pub code_page: u32,
    /// File offset of the payload, absent when the RVA does not map.
    pub file_offset: Option<u64>,
    /// `true` when the declared payload does not fit in the file.
    pub outside_file: bool,
}

/// Where a directory entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceTarget {
    /// Another directory, with its index in [`ResourceTree::nodes`] when it was
    /// expanded; [`None`] when a cycle, the depth cap or the record budget
    /// stopped the walk.
    Directory {
        /// Offset relative to the resource base.
        offset: u32,
        /// Index of the expanded node, absent when it was not expanded.
        node: Option<usize>,
    },
    /// A leaf with the payload description.
    Data(ResourceData),
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    /// Position in the entry array, including named entries first.
    pub index: usize,
    /// File offset of the 8-byte record.
    pub file_offset: u64,
    /// Numeric or string name.
    pub name: ResourceName,
    /// Subdirectory or payload.
    pub target: ResourceTarget,
}

/// One `IMAGE_RESOURCE_DIRECTORY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceNode {
    /// Index in [`ResourceTree::nodes`].
    pub index: usize,
    /// Offset relative to the resource base.
    pub offset: u32,
    /// File offset of the directory header.
    pub file_offset: u64,
    /// Depth below the root, starting at 1 for the root itself.
    pub depth: u8,
    /// `NumberOfNamedEntries`.
    pub named_entries: u16,
    /// `NumberOfIdEntries`.
    pub id_entries: u16,
    /// Entries that were read.
    pub entries: Vec<ResourceEntry>,
    /// `true` when fewer entries were read than the header declares.
    pub truncated: bool,
}

impl ResourceNode {
    /// Returns the declared entry count.
    #[must_use]
    pub const fn declared_entries(&self) -> usize {
        self.named_entries as usize + self.id_entries as usize
    }

    /// Returns the first entry with the given numeric identifier.
    #[must_use]
    pub fn entry_by_id(&self, id: u32) -> Option<&ResourceEntry> {
        self.entries
            .iter()
            .find(|entry| entry.name.id() == Some(id))
    }

    /// Returns the entries that point at a directory.
    pub fn directories(&self) -> impl Iterator<Item = &ResourceEntry> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.target, ResourceTarget::Directory { .. }))
    }

    /// Returns the entries that point at a payload.
    pub fn leaves(&self) -> impl Iterator<Item = &ResourceEntry> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.target, ResourceTarget::Data(_)))
    }
}

/// The resource tree as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResourceTree {
    /// `VirtualAddress` of directory entry 2.
    pub directory_rva: u32,
    /// `Size` of directory entry 2.
    pub directory_size: u32,
    /// File offset of the resource base, absent when the RVA does not map.
    pub base_offset: Option<u64>,
    /// Directories in walk order; the root is index 0 when the base maps.
    pub nodes: Vec<ResourceNode>,
    /// Directories not expanded because they repeat on the current path.
    pub cycles: usize,
    /// Directories not expanded because they are deeper than
    /// [`Limits::max_resource_depth`].
    pub depth_exceeded: usize,
    /// Directories not expanded because their header is not in the file.
    pub unreadable_nodes: usize,
    /// `true` when [`Limits::max_resource_nodes`] stopped the walk.
    pub limit_exceeded: bool,
}

impl ResourceTree {
    /// Returns `true` when the directory entry declares no tree.
    ///
    /// A zero RVA means "no resources" whatever `Size` says, as for imports
    /// and exports.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.directory_rva == 0
    }

    /// Returns `true` when an RVA was declared but it maps nowhere.
    #[must_use]
    pub const fn is_unmapped(&self) -> bool {
        self.directory_rva != 0 && self.base_offset.is_none()
    }

    /// Returns the root directory, if the base mapped and its header was read.
    #[must_use]
    pub fn root(&self) -> Option<&ResourceNode> {
        self.nodes.first()
    }

    /// Returns the node at `index`.
    #[must_use]
    pub fn node(&self, index: usize) -> Option<&ResourceNode> {
        self.nodes.get(index)
    }

    /// Counts the payload leaves across the whole tree.
    #[must_use]
    pub fn data_count(&self) -> usize {
        self.nodes.iter().map(|node| node.leaves().count()).sum()
    }
}

/// Parses the resource tree of `file`.
///
/// `data` is the whole file; `file` must already contain the optional header
/// and the section table, because both are needed to turn RVAs into offsets.
pub(crate) fn parse(
    data: &[u8],
    file: &PeFile,
    limits: &Limits,
) -> (ResourceTree, Vec<Diagnostic>) {
    let Some(directory) = find_directory(file) else {
        return (ResourceTree::default(), Vec::new());
    };
    let mut builder = Builder {
        data,
        file,
        limits,
        base: 0,
        tree: ResourceTree {
            directory_rva: directory.virtual_address,
            directory_size: directory.size,
            ..ResourceTree::default()
        },
        records: 0,
        limit_reported: false,
        path: Vec::new(),
        diagnostics: Vec::new(),
    };
    if directory.virtual_address == 0 {
        return builder.finish();
    }
    let Some(base) = map_file_offset(file, directory.virtual_address) else {
        return builder.finish();
    };
    builder.base = base;
    builder.tree.base_offset = Some(base);
    builder.build_node(0, 1);
    builder.finish()
}

/// Walks the tree, keeping the arena, the path stack and the record budget.
struct Builder<'a> {
    data: &'a [u8],
    file: &'a PeFile,
    limits: &'a Limits,
    base: u64,
    tree: ResourceTree,
    records: usize,
    limit_reported: bool,
    path: Vec<u32>,
    diagnostics: Vec<Diagnostic>,
}

impl Builder<'_> {
    /// Returns the tree and the diagnostics collected while walking.
    fn finish(self) -> (ResourceTree, Vec<Diagnostic>) {
        (self.tree, self.diagnostics)
    }

    /// Builds the directory at `offset` and every directory below it.
    ///
    /// Returns the index of the new node, or [`None`] when the directory is
    /// not expanded (cycle, depth cap, budget, or an unreadable header).
    fn build_node(&mut self, offset: u32, depth: u8) -> Option<usize> {
        if self.path.contains(&offset) {
            self.tree.cycles = self.tree.cycles.saturating_add(1);
            return None;
        }
        if depth > self.limits.max_resource_depth {
            self.tree.depth_exceeded = self.tree.depth_exceeded.saturating_add(1);
            return None;
        }

        let file_offset = self.base.saturating_add(u64::from(offset));
        let Some(header) = slice_at(self.data, file_offset, RESOURCE_DIRECTORY_SIZE)
            .and_then(DirectoryHeader::parse)
        else {
            self.tree.unreadable_nodes = self.tree.unreadable_nodes.saturating_add(1);
            return None;
        };
        if !self.reserve(file_offset) {
            return None;
        }

        let declared = usize::from(header.named_entries) + usize::from(header.id_entries);
        let mut entries = Vec::with_capacity(declared.min(16));
        let mut truncated = false;
        for index in 0..declared {
            let entry_offset = file_offset
                .saturating_add(RESOURCE_DIRECTORY_SIZE as u64)
                .saturating_add((index as u64).saturating_mul(RESOURCE_ENTRY_SIZE as u64));
            let Some(raw) = slice_at(self.data, entry_offset, RESOURCE_ENTRY_SIZE) else {
                truncated = true;
                break;
            };
            let Some(fields) = EntryFields::parse(raw) else {
                truncated = true;
                break;
            };
            if !self.reserve(entry_offset) {
                truncated = true;
                break;
            }
            entries.push(ResourceEntry {
                index,
                file_offset: entry_offset,
                name: self.read_name(fields.name),
                target: self.read_target(fields.offset),
            });
        }

        let node_index = self.tree.nodes.len();
        self.tree.nodes.push(ResourceNode {
            index: node_index,
            offset,
            file_offset,
            depth,
            named_entries: header.named_entries,
            id_entries: header.id_entries,
            entries,
            truncated,
        });

        // Children are expanded after the node is in the arena, so the walk
        // never holds a borrow of the arena across a recursive call.
        let children: Vec<(usize, u32)> = self
            .tree
            .nodes
            .get(node_index)
            .map(|node| {
                node.entries
                    .iter()
                    .filter_map(|entry| match entry.target {
                        ResourceTarget::Directory { offset, node: None } => {
                            Some((entry.index, offset))
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        self.path.push(offset);
        for (entry_index, child_offset) in children {
            let Some(child) = self.build_node(child_offset, depth.saturating_add(1)) else {
                continue;
            };
            let entry = self
                .tree
                .nodes
                .get_mut(node_index)
                .and_then(|node| node.entries.get_mut(entry_index));
            if let Some(entry) = entry {
                if let ResourceTarget::Directory { node, .. } = &mut entry.target {
                    *node = Some(child);
                }
            }
        }
        self.path.pop();

        Some(node_index)
    }

    /// Charges one record (a node or an entry) to the safety budget.
    fn reserve(&mut self, offset: u64) -> bool {
        if self.records >= self.limits.max_resource_nodes {
            self.tree.limit_exceeded = true;
            if !self.limit_reported {
                self.limit_reported = true;
                self.diagnostics.push(limit_diagnostic(
                    offset,
                    "resource record count",
                    self.limits.max_resource_nodes,
                ));
            }
            return false;
        }
        self.records = self.records.saturating_add(1);
        true
    }

    /// Reads the name field of an entry.
    fn read_name(&self, field: u32) -> ResourceName {
        if field & HIGH_BIT == 0 {
            return ResourceName::Id(field);
        }
        let offset = field & OFFSET_MASK;
        let file_offset = self.base.saturating_add(u64::from(offset));
        let Some(raw) = slice_at(self.data, file_offset, 2) else {
            return ResourceName::Name(ResourceNameRef {
                offset,
                file_offset: None,
                length: None,
                truncated: false,
            });
        };
        let mut reader = Reader::new(raw);
        let declared = usize::from(reader.read_u16().unwrap_or(0));
        let limit = self.limits.max_string_len;
        let truncated = declared > limit;
        let length = u16::try_from(declared.min(limit)).unwrap_or(u16::MAX);
        ResourceName::Name(ResourceNameRef {
            offset,
            file_offset: Some(file_offset),
            length: Some(length),
            truncated,
        })
    }

    /// Reads the target field of an entry.
    fn read_target(&self, field: u32) -> ResourceTarget {
        let offset = field & OFFSET_MASK;
        if field & HIGH_BIT != 0 {
            return ResourceTarget::Directory { offset, node: None };
        }
        ResourceTarget::Data(self.read_data_entry(offset))
    }

    /// Reads a leaf payload description.
    fn read_data_entry(&self, offset: u32) -> ResourceData {
        let file_offset = self.base.saturating_add(u64::from(offset));
        let Some(raw) = slice_at(self.data, file_offset, RESOURCE_DATA_ENTRY_SIZE) else {
            return ResourceData {
                offset,
                outside_file: true,
                ..ResourceData::default()
            };
        };
        let fields = DataEntryFields::parse(raw).unwrap_or_default();
        let mapped = map_file_offset(self.file, fields.rva);
        let end = mapped
            .and_then(|start| usize::try_from(start).ok())
            .and_then(|start| {
                start.checked_add(usize::try_from(fields.size).unwrap_or(usize::MAX))
            });
        let inside_file = end.is_some_and(|end| end <= self.data.len());
        ResourceData {
            offset,
            entry_file_offset: Some(file_offset),
            rva: fields.rva,
            size: fields.size,
            code_page: fields.code_page,
            file_offset: mapped,
            outside_file: !inside_file,
        }
    }
}

/// Returns the resource directory entry, if the optional header has one.
fn find_directory(file: &PeFile) -> Option<DataDirectory> {
    file.directories
        .iter()
        .find(|directory| directory.index == optional::DIRECTORY_RESOURCE)
        .copied()
}

/// The fields of `IMAGE_RESOURCE_DIRECTORY` the model keeps.
#[derive(Debug, Clone, Copy)]
struct DirectoryHeader {
    named_entries: u16,
    id_entries: u16,
}

impl DirectoryHeader {
    /// Reads the header, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let _characteristics = reader.read_u32().ok()?;
        let _timestamp = reader.read_u32().ok()?;
        let _major = reader.read_u16().ok()?;
        let _minor = reader.read_u16().ok()?;
        Some(Self {
            named_entries: reader.read_u16().ok()?,
            id_entries: reader.read_u16().ok()?,
        })
    }
}

/// The two fields of one directory entry.
#[derive(Debug, Clone, Copy)]
struct EntryFields {
    name: u32,
    offset: u32,
}

impl EntryFields {
    /// Reads the entry, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        Some(Self {
            name: reader.read_u32().ok()?,
            offset: reader.read_u32().ok()?,
        })
    }
}

/// The fields of `IMAGE_RESOURCE_DATA_ENTRY` the model keeps.
#[derive(Debug, Clone, Copy, Default)]
struct DataEntryFields {
    rva: u32,
    size: u32,
    code_page: u32,
}

impl DataEntryFields {
    /// Reads the entry, or returns [`None`] if the slice is short.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        Some(Self {
            rva: reader.read_u32().ok()?,
            size: reader.read_u32().ok()?,
            code_page: reader.read_u32().ok()?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // each test asserts the expected length before indexing
mod tests {
    use super::{
        HIGH_BIT, RESOURCE_DATA_ENTRY_SIZE, RESOURCE_DIRECTORY_SIZE, RESOURCE_ENTRY_SIZE,
        ResourceData, ResourceName, ResourceTarget, ResourceTree,
    };
    use crate::limits::Limits;
    use crate::pe::{ParseState, PeFile, optional};
    use crate::testutil::PeBuilder;

    /// File offset of the only section's raw data in the fixture.
    const RAW: usize = 0x200;
    /// RVA of the section, and therefore of the resource base.
    const BASE_RVA: u32 = 0x1000;

    /// Patches the resource directory entry (index 2).
    fn set_resource_directory(builder: &mut PeBuilder, rva: u32, size: u32) {
        let entry = builder.directories_offset() + 2 * optional::DIRECTORY_SIZE;
        assert!(builder.patch_u32(entry, rva));
        assert!(builder.patch_u32(entry + 4, size));
    }

    /// Writes a directory header at `offset` (relative to the base).
    fn write_directory(builder: &mut PeBuilder, offset: usize, named: u16, ids: u16) {
        let mut bytes = [0u8; RESOURCE_DIRECTORY_SIZE];
        bytes[12..14].copy_from_slice(&named.to_le_bytes());
        bytes[14..16].copy_from_slice(&ids.to_le_bytes());
        assert!(builder.patch_bytes(RAW + offset, &bytes));
    }

    /// Writes one directory entry at `offset`.
    fn write_entry(builder: &mut PeBuilder, offset: usize, name: u32, target: u32) {
        let mut bytes = [0u8; RESOURCE_ENTRY_SIZE];
        bytes[0..4].copy_from_slice(&name.to_le_bytes());
        bytes[4..8].copy_from_slice(&target.to_le_bytes());
        assert!(builder.patch_bytes(RAW + offset, &bytes));
    }

    /// Writes one data entry at `offset`.
    fn write_data_entry(
        builder: &mut PeBuilder,
        offset: usize,
        rva: u32,
        size: u32,
        code_page: u32,
    ) {
        let mut bytes = [0u8; RESOURCE_DATA_ENTRY_SIZE];
        bytes[0..4].copy_from_slice(&rva.to_le_bytes());
        bytes[4..8].copy_from_slice(&size.to_le_bytes());
        bytes[8..12].copy_from_slice(&code_page.to_le_bytes());
        assert!(builder.patch_bytes(RAW + offset, &bytes));
    }

    /// Writes a length-prefixed UTF-16 name at `offset` (relative to the base).
    fn write_name(builder: &mut PeBuilder, offset: usize, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut bytes = Vec::with_capacity(2 + units.len() * 2);
        bytes.extend_from_slice(&u16::try_from(units.len()).unwrap_or(u16::MAX).to_le_bytes());
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(builder.patch_bytes(RAW + offset, &bytes));
    }

    /// A canonical three-level tree: type 10 -> name 101 -> language 0x409.
    fn three_level_tree() -> Vec<u8> {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 0, 1);
        write_entry(&mut builder, 0x10, 10, HIGH_BIT | 0x18);
        write_directory(&mut builder, 0x18, 0, 1);
        write_entry(&mut builder, 0x28, 101, HIGH_BIT | 0x30);
        write_directory(&mut builder, 0x30, 0, 1);
        write_entry(&mut builder, 0x40, 0x409, 0x50);
        write_data_entry(&mut builder, 0x50, 0x1100, 0x10, 0);
        builder.into_bytes()
    }

    fn parse(bytes: &[u8]) -> PeFile {
        let file = PeFile::parse(bytes, &Limits::default());
        assert_eq!(file.state(), ParseState::Complete, "{:?}", file.diagnostics);
        assert!(file.diagnostics.is_empty(), "{:?}", file.diagnostics);
        file
    }

    #[test]
    fn a_three_level_tree_is_walked_to_the_payload() {
        let bytes = three_level_tree();
        let file = parse(&bytes);
        let tree = &file.resources;

        assert_eq!(tree.base_offset, Some(RAW as u64));
        assert_eq!(tree.nodes.len(), 3);
        assert_eq!(tree.data_count(), 1);
        assert_eq!(tree.cycles, 0);
        assert_eq!(tree.depth_exceeded, 0);
        assert_eq!(tree.unreadable_nodes, 0);
        assert!(!tree.limit_exceeded);

        let root = tree.root().unwrap();
        assert_eq!(root.depth, 1);
        assert_eq!(root.declared_entries(), 1);
        assert!(!root.truncated);
        let type_entry = &root.entries[0];
        assert_eq!(type_entry.name, ResourceName::Id(10));
        let ResourceTarget::Directory { offset, node } = type_entry.target else {
            panic!("the type entry must point at a directory");
        };
        assert_eq!(offset, 0x18);
        assert_eq!(node, Some(1));

        let names = tree.node(1).unwrap();
        assert_eq!(names.depth, 2);
        assert_eq!(names.entries[0].name, ResourceName::Id(101));

        let languages = tree.node(2).unwrap();
        assert_eq!(languages.depth, 3);
        assert_eq!(languages.entries[0].name, ResourceName::Id(0x409));
        let ResourceTarget::Data(data) = languages.entries[0].target else {
            panic!("the language entry must point at a payload");
        };
        assert_eq!(data.rva, 0x1100);
        assert_eq!(data.size, 0x10);
        assert_eq!(data.file_offset, Some(0x300));
        assert!(!data.outside_file);
    }

    #[test]
    fn a_named_entry_keeps_its_utf16_string() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 1, 0);
        write_entry(&mut builder, 0x10, HIGH_BIT | 0x60, HIGH_BIT | 0x18);
        write_directory(&mut builder, 0x18, 0, 0);
        write_name(&mut builder, 0x60, "TREE1");

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let entry = &file.resources.root().unwrap().entries[0];
        let ResourceName::Name(name) = entry.name else {
            panic!("the entry must carry a string name");
        };
        assert_eq!(name.offset, 0x60);
        assert_eq!(name.file_offset, Some((RAW + 0x60) as u64));
        assert_eq!(name.length, Some(5));
        assert!(!name.truncated);
        let expected: Vec<u8> = "TREE1".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(name.utf16(&bytes), Some(expected.as_slice()));
    }

    #[test]
    fn a_name_longer_than_the_limit_is_marked_truncated() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 1, 0);
        write_entry(&mut builder, 0x10, HIGH_BIT | 0x60, HIGH_BIT | 0x18);
        write_directory(&mut builder, 0x18, 0, 0);
        write_name(&mut builder, 0x60, "TREE1");

        let limits = Limits {
            max_string_len: 2,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);
        let ResourceName::Name(name) = file.resources.root().unwrap().entries[0].name else {
            panic!("the entry must carry a string name");
        };
        assert_eq!(name.length, Some(2));
        assert!(name.truncated);
        assert_eq!(name.utf16(&bytes), Some(&b"T\0R\0"[..]));
    }

    #[test]
    fn a_name_string_past_the_end_of_file_has_no_bytes() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 1, 0);
        write_entry(&mut builder, 0x10, HIGH_BIT | 0x1F8, HIGH_BIT | 0x18);
        write_directory(&mut builder, 0x18, 0, 0);
        // The length field fits, the 400-unit string that follows does not.
        assert!(builder.patch_bytes(RAW + 0x1F8, &400u16.to_le_bytes()));

        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());
        let ResourceName::Name(name) = file.resources.root().unwrap().entries[0].name else {
            panic!("the entry must carry a string name");
        };
        assert_eq!(name.length, Some(400));
        assert_eq!(name.utf16(&bytes), None);
    }

    #[test]
    fn a_directory_that_points_at_itself_is_a_cycle() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 0, 1);
        write_entry(&mut builder, 0x10, 10, HIGH_BIT);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let tree = &file.resources;

        assert_eq!(tree.nodes.len(), 1);
        assert_eq!(tree.cycles, 1);
        let ResourceTarget::Directory { offset, node } = tree.root().unwrap().entries[0].target
        else {
            panic!("the entry must point at a directory");
        };
        assert_eq!(offset, 0);
        assert_eq!(node, None);
    }

    #[test]
    fn a_two_node_cycle_is_counted_once() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 0, 1);
        write_entry(&mut builder, 0x10, 10, HIGH_BIT | 0x18);
        write_directory(&mut builder, 0x18, 0, 1);
        write_entry(&mut builder, 0x28, 101, HIGH_BIT);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let tree = &file.resources;

        assert_eq!(tree.nodes.len(), 2);
        assert_eq!(tree.cycles, 1);
        assert!(!tree.limit_exceeded);
    }

    #[test]
    fn a_tree_deeper_than_the_cap_is_not_expanded() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 0, 1);
        write_entry(&mut builder, 0x10, 1, HIGH_BIT | 0x18);
        write_directory(&mut builder, 0x18, 0, 1);
        write_entry(&mut builder, 0x28, 2, HIGH_BIT | 0x30);
        write_directory(&mut builder, 0x30, 0, 1);
        write_entry(&mut builder, 0x40, 3, HIGH_BIT | 0x48);
        write_directory(&mut builder, 0x48, 0, 0);

        let limits = Limits {
            max_resource_depth: 2,
            ..Limits::default()
        };
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &limits);
        let tree = &file.resources;

        assert_eq!(tree.nodes.len(), 2);
        assert_eq!(tree.depth_exceeded, 1);
        assert_eq!(tree.cycles, 0);
        let ResourceTarget::Directory { offset, node } = tree.node(1).unwrap().entries[0].target
        else {
            panic!("the entry must point at a directory");
        };
        assert_eq!(offset, 0x30);
        assert_eq!(node, None);
    }

    #[test]
    fn the_record_budget_stops_the_walk_and_reports_one_diagnostic() {
        let bytes = three_level_tree();
        // The root node and its single entry are the two records the budget
        // allows; the child directory is refused.
        let limits = Limits {
            max_resource_nodes: 2,
            ..Limits::default()
        };
        let file = PeFile::parse(&bytes, &limits);
        let tree = &file.resources;

        assert!(tree.limit_exceeded);
        assert_eq!(tree.nodes.len(), 1);
        assert_eq!(tree.root().unwrap().entries.len(), 1);
        assert!(!tree.root().unwrap().truncated);
        let ResourceTarget::Directory { node, .. } = tree.root().unwrap().entries[0].target else {
            panic!("the entry must point at a directory");
        };
        assert_eq!(node, None);
        assert_eq!(
            file.diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code() == crate::codes::LIMIT_EXCEEDED)
                .count(),
            1
        );
    }

    #[test]
    fn a_budget_of_one_leaves_the_root_without_entries() {
        let bytes = three_level_tree();
        let limits = Limits {
            max_resource_nodes: 1,
            ..Limits::default()
        };
        let file = PeFile::parse(&bytes, &limits);
        let tree = &file.resources;

        assert_eq!(tree.nodes.len(), 1);
        assert!(tree.root().unwrap().entries.is_empty());
        assert!(tree.root().unwrap().truncated);
        assert!(tree.limit_exceeded);
    }

    #[test]
    fn a_directory_header_that_does_not_fit_is_counted() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        builder.truncate(RAW + 8);
        let bytes = builder.into_bytes();
        let file = PeFile::parse(&bytes, &Limits::default());

        assert_eq!(file.resources.base_offset, Some(RAW as u64));
        assert!(file.resources.nodes.is_empty());
        assert_eq!(file.resources.unreadable_nodes, 1);
        assert!(!file.resources.is_unmapped());
    }

    #[test]
    fn payloads_outside_the_file_are_flagged() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 0, 1);
        // RVA 0x11F0 maps to 0x3F0, but 0x20 bytes do not fit before EOF.
        write_entry(&mut builder, 0x10, 10, 0x50);
        write_data_entry(&mut builder, 0x50, 0x11F0, 0x20, 0);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let ResourceTarget::Data(data) = file.resources.root().unwrap().entries[0].target else {
            panic!("the entry must point at a payload");
        };
        assert_eq!(data.file_offset, Some(0x3F0));
        assert!(data.outside_file);
    }

    #[test]
    fn an_unmapped_payload_rva_has_no_file_offset() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 0, 1);
        write_entry(&mut builder, 0x10, 10, 0x50);
        write_data_entry(&mut builder, 0x50, 0x9000, 0x10, 1200);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let ResourceTarget::Data(data) = file.resources.root().unwrap().entries[0].target else {
            panic!("the entry must point at a payload");
        };
        assert_eq!(data.file_offset, None);
        assert!(data.outside_file);
        assert_eq!(data.code_page, 1200);
    }

    #[test]
    fn a_data_entry_that_does_not_fit_is_flagged() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, BASE_RVA, 0x100);
        write_directory(&mut builder, 0x00, 0, 1);
        write_entry(&mut builder, 0x10, 10, 0x1F8);

        let bytes = builder.into_bytes();
        let file = parse(&bytes);
        let ResourceTarget::Data(data) = file.resources.root().unwrap().entries[0].target else {
            panic!("the entry must point at a payload");
        };
        assert_eq!(
            data,
            ResourceData {
                offset: 0x1F8,
                entry_file_offset: None,
                outside_file: true,
                ..ResourceData::default()
            }
        );
    }

    #[test]
    fn an_absent_directory_is_reported_as_absent() {
        let bytes = PeBuilder::pe32().into_bytes();
        let file = parse(&bytes);

        assert!(file.resources.is_absent());
        assert_eq!(file.resources, ResourceTree::default());
    }

    #[test]
    fn a_zero_rva_is_absent_even_when_a_size_is_declared() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, 0, 0x100);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert!(file.resources.is_absent());
        assert_eq!(file.resources.directory_size, 0x100);
        assert!(file.resources.base_offset.is_none());
    }

    #[test]
    fn a_directory_outside_the_image_is_recorded_but_not_read() {
        let mut builder = PeBuilder::pe32();
        set_resource_directory(&mut builder, 0x9000, 0x100);
        let bytes = builder.into_bytes();
        let file = parse(&bytes);

        assert!(file.resources.is_unmapped());
        assert!(!file.resources.is_absent());
        assert!(file.resources.nodes.is_empty());
        assert_eq!(file.resources.directory_rva, 0x9000);
    }

    #[test]
    fn node_accessors_find_entries_and_count_leaves() {
        let bytes = three_level_tree();
        let file = parse(&bytes);
        let root = file.resources.root().unwrap();

        assert!(root.entry_by_id(10).is_some());
        assert!(root.entry_by_id(11).is_none());
        assert_eq!(root.directories().count(), 1);
        assert_eq!(root.leaves().count(), 0);
        assert_eq!(file.resources.node(1).unwrap().leaves().count(), 0);
        assert_eq!(file.resources.node(2).unwrap().leaves().count(), 1);
        assert!(file.resources.node(3).is_none());
    }
}
