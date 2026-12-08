//! Criterion benchmarks for the analysis pipeline.
//!
//! Run with `cargo bench -p peaudit-core`. The images are synthetic, so the
//! numbers describe the parser and the rules rather than one compiler output.
//! Sizes cover the range reported in the thesis: 1 KiB to 100 MiB.
//!
//! Hashing is disabled in the `analyze` group on purpose: the corpus experiment
//! runs with `--no-hashes`, and a digest is a separate pass over the file that
//! would hide the cost of parsing and the rules. Peak memory and allocation
//! counts are measured by `examples/perf.rs`, not here.

use std::hint::black_box;
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use peaudit_core::entropy::{EntropyProfile, max_window, shannon_entropy};
use peaudit_core::pe::compute_checksum;
use peaudit_core::pe::optional;
use peaudit_core::pe::rich::RichHeader;
use peaudit_core::pe::section;
use peaudit_core::testutil::PeBuilder;
use peaudit_core::{AnalysisOptions, HashSelection, Limits, PeFile, analyze};

/// Bytes before the first section's raw data in a `PeBuilder` image.
const HEADERS_SIZE: usize = 0x200;

/// `FileAlignment` used by every synthetic image.
const FILE_ALIGNMENT: usize = 0x200;

/// RVA of the first section.
const SECTION_RVA: usize = 0x1000;

/// One `IMAGE_IMPORT_DESCRIPTOR`.
const DESCRIPTOR_SIZE: usize = 20;

/// Number of thunks in the import-heavy image.
const THUNK_COUNT: usize = 60_000;

fn align_up(value: usize, alignment: usize) -> usize {
    value.saturating_add(alignment - 1) / alignment * alignment
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(field) = bytes.get_mut(offset..offset.saturating_add(4)) {
        field.copy_from_slice(&value.to_le_bytes());
    }
}

/// Builds a valid PE32 image with one `.text` section of at least `size` bytes.
///
/// `fill` decides the section contents: constant bytes for padding, a
/// pseudo-random stream for entropy.
fn image_with_section(size: usize, mut fill: impl FnMut() -> u8) -> Vec<u8> {
    let builder = PeBuilder::pe32();
    let optional_offset = builder.optional_offset();
    let sections_offset = builder.sections_offset();
    let mut bytes = builder.into_bytes();

    let target = align_up(size.max(HEADERS_SIZE + FILE_ALIGNMENT), FILE_ALIGNMENT);
    bytes.resize(target, 0);
    let raw_size = target - HEADERS_SIZE;
    if let Some(data) = bytes.get_mut(HEADERS_SIZE..) {
        for byte in data {
            *byte = fill();
        }
    }

    let image_size = align_up(SECTION_RVA + raw_size, 0x1000);
    write_u32(
        &mut bytes,
        optional_offset + optional::SIZE_OF_IMAGE_OFFSET,
        image_size as u32,
    );
    write_u32(
        &mut bytes,
        sections_offset + section::VIRTUAL_SIZE_OFFSET,
        raw_size as u32,
    );
    write_u32(
        &mut bytes,
        sections_offset + section::SIZE_OF_RAW_DATA_OFFSET,
        raw_size as u32,
    );
    bytes
}

/// Deterministic byte stream; `rand` is not worth a dependency for a fixture.
struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn byte(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u8
    }
}

fn random_image(size: usize) -> Vec<u8> {
    let mut lcg = Lcg::new(0x5EED_1234);
    image_with_section(size, || lcg.byte())
}

/// Converts a file offset in the first section to its RVA.
fn rva_of(offset: usize) -> u32 {
    (offset - HEADERS_SIZE + SECTION_RVA) as u32
}

/// Builds an image with one import descriptor and [`THUNK_COUNT`] thunks.
///
/// Every thunk names the same function, which keeps the fixture small while
/// still exercising the per-thunk path: the parser maps each entry, reads the
/// hint and the name, and pushes a model object.
fn import_heavy_image() -> Vec<u8> {
    let builder = PeBuilder::pe32();
    let directories_offset = builder.directories_offset();
    let mut bytes = image_with_section(1 << 20, || 0);

    let descriptor = HEADERS_SIZE;
    let thunk_array = descriptor + DESCRIPTOR_SIZE * 2;
    let name_entry = thunk_array + (THUNK_COUNT + 1) * 4;
    let dll_name = name_entry + 16;

    write_u32(&mut bytes, descriptor, rva_of(thunk_array));
    write_u32(&mut bytes, descriptor + 12, rva_of(dll_name));
    write_u32(&mut bytes, descriptor + 16, rva_of(thunk_array));
    // The second descriptor stays all-zero and terminates the chain.

    let name_rva = rva_of(name_entry);
    for index in 0..THUNK_COUNT {
        write_u32(&mut bytes, thunk_array + index * 4, name_rva);
    }

    if let Some(entry) = bytes.get_mut(name_entry..name_entry + 16) {
        entry.copy_from_slice(b"\0\0LoadLibraryA\0\0");
    }
    if let Some(name) = bytes.get_mut(dll_name..dll_name + 13) {
        name.copy_from_slice(b"kernel32.dll\0");
    }

    // Import directory: index 1 in the data directory array.
    write_u32(&mut bytes, directories_offset + 8, SECTION_RVA as u32);
    write_u32(
        &mut bytes,
        directories_offset + 12,
        (DESCRIPTOR_SIZE * 2) as u32,
    );
    bytes
}

fn bench_parse(c: &mut Criterion) {
    let mut group = c.benchmark_group("parse");
    for size in [1 << 10, 100 * 1024, 1 << 20, 10 << 20] {
        let data = image_with_section(size, || 0);
        // No `Throughput`: `PeFile::parse` reads headers and the section table,
        // not the section contents, so bytes-per-second would be misleading.
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, data| {
            b.iter(|| PeFile::parse(black_box(data), &Limits::default()));
        });
    }
    group.finish();
}

fn bench_analyze(c: &mut Criterion) {
    let options = AnalysisOptions {
        hashes: HashSelection::NONE,
        ..AnalysisOptions::default()
    };
    let mut group = c.benchmark_group("analyze");
    for size in [1 << 10, 100 * 1024, 1 << 20, 10 << 20] {
        // Random contents, not zeros: a zero section exercises the sliding
        // window's early return and a serial counter in `shannon_entropy`, both
        // of which a packed or encrypted section would not.
        let data = random_image(size);
        group.throughput(Throughput::Bytes(data.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, data| {
            b.iter(|| analyze(black_box(data), &options));
        });
    }
    group.finish();
}

fn bench_large(c: &mut Criterion) {
    let options = AnalysisOptions {
        hashes: HashSelection::NONE,
        ..AnalysisOptions::default()
    };
    let data = random_image(100 << 20);

    let mut group = c.benchmark_group("throughput");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(10));
    group.throughput(Throughput::Bytes(data.len() as u64));
    group.bench_function("parse_100MiB", |b| {
        b.iter(|| PeFile::parse(black_box(&data), &Limits::default()));
    });
    group.bench_function("analyze_100MiB", |b| {
        b.iter(|| analyze(black_box(&data), &options));
    });
    group.finish();
}

fn bench_entropy(c: &mut Criterion) {
    let data = random_image(10 << 20);

    let mut group = c.benchmark_group("entropy");
    group.throughput(Throughput::Bytes(data.len() as u64));
    group.bench_function("shannon_10MiB", |b| {
        b.iter(|| shannon_entropy(black_box(&data)));
    });
    group.bench_function("max_window_10MiB", |b| {
        b.iter(|| max_window(black_box(&data), 4096));
    });
    group.bench_function("profile_10MiB", |b| {
        b.iter(|| EntropyProfile::compute(black_box(&data), 4096, 7.8));
    });
    group.bench_function("checksum_10MiB", |b| {
        b.iter(|| compute_checksum(black_box(&data), Some(0x80)));
    });
    group.finish();
}

fn bench_rich(c: &mut Criterion) {
    let entries: Vec<(u32, u32)> = (0..64)
        .map(|index| (0x0100_0000u32 | index, 1 + index))
        .collect();
    let builder = PeBuilder::pe32().with_rich(&entries);
    let pe_offset = builder.pe_offset();
    let data = builder.into_bytes();

    let mut group = c.benchmark_group("rich");
    group.bench_function("parse_64_entries", |b| {
        b.iter(|| RichHeader::parse(black_box(&data), pe_offset));
    });
    group.finish();
}

fn bench_imports(c: &mut Criterion) {
    let data = import_heavy_image();

    let mut group = c.benchmark_group("imports");
    group.throughput(Throughput::Bytes(data.len() as u64));
    group.bench_function("parse_60000_thunks", |b| {
        b.iter(|| PeFile::parse(black_box(&data), &Limits::default()));
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_parse,
    bench_analyze,
    bench_large,
    bench_entropy,
    bench_rich,
    bench_imports
);
criterion_main!(benches);
