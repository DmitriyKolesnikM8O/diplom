// A counting global allocator is the only way to measure the analyzer's heap use
// without changing the library. The `unsafe` is confined to the two allocator
// methods below; the analyzer crate itself still forbids unsafe code.

//! Measures peak heap use and allocation counts per analysis stage.
//!
//! Run with `cargo run --release -p peaudit-core --example perf`. Criterion
//! reports time; this example reports memory, which criterion does not cover.
//!
//! The fixture is the same synthetic image the benchmarks use: one `.text`
//! section whose raw data fills the whole file. Peak heap therefore includes
//! the file buffer itself, which is what a CLI run holds in memory too.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use peaudit_core::pe::compute_checksum;
use peaudit_core::testutil::PeBuilder;
use peaudit_core::{AnalysisOptions, Derived, HashSelection, Limits, PeFile, analyze};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static TRACKING: AtomicBool = AtomicBool::new(false);

// SAFETY: both methods forward to `System` unchanged and only add atomic
// bookkeeping around the call. No pointer is created or invalidated here.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` is forwarded from the caller unchanged.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() && TRACKING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the pointer and layout come from this allocator.
        unsafe { System.dealloc(pointer, layout) };
        if TRACKING.load(Ordering::Relaxed) {
            CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const HEADERS_SIZE: usize = 0x200;
const FILE_ALIGNMENT: usize = 0x200;
const SECTION_RVA: usize = 0x1000;

fn align_up(value: usize, alignment: usize) -> usize {
    value.saturating_add(alignment - 1) / alignment * alignment
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(field) = bytes.get_mut(offset..offset.saturating_add(4)) {
        field.copy_from_slice(&value.to_le_bytes());
    }
}

fn image_with_section(size: usize, mut fill: impl FnMut() -> u8) -> Vec<u8> {
    let builder = PeBuilder::pe32();
    let optional_offset = builder.optional_offset();
    let sections_offset = builder.sections_offset();
    let mut bytes = builder.into_bytes();

    let target = align_up(size.max(HEADERS_SIZE + FILE_ALIGNMENT), FILE_ALIGNMENT);
    bytes.resize(target, 0);
    let raw_size = target - HEADERS_SIZE;
    if let Some(section) = bytes.get_mut(HEADERS_SIZE..) {
        for byte in section {
            *byte = fill();
        }
    }

    let image_size = align_up(SECTION_RVA + raw_size, 0x1000);
    write_u32(
        &mut bytes,
        optional_offset + peaudit_core::pe::optional::SIZE_OF_IMAGE_OFFSET,
        image_size as u32,
    );
    write_u32(
        &mut bytes,
        sections_offset + peaudit_core::pe::section::VIRTUAL_SIZE_OFFSET,
        raw_size as u32,
    );
    write_u32(
        &mut bytes,
        sections_offset + peaudit_core::pe::section::SIZE_OF_RAW_DATA_OFFSET,
        raw_size as u32,
    );
    bytes
}

/// Deterministic byte stream, matching the benchmark fixture.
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

fn reset() {
    CURRENT.store(0, Ordering::Relaxed);
    PEAK.store(0, Ordering::Relaxed);
    ALLOCATIONS.store(0, Ordering::Relaxed);
}

fn memory(label: &str, size: usize) {
    let options = AnalysisOptions {
        hashes: HashSelection::NONE,
        ..AnalysisOptions::default()
    };

    // Tracking starts before the fixture is built, so the peak includes the
    // file buffer a CLI run holds in memory as well as the model and the report.
    reset();
    TRACKING.store(true, Ordering::Relaxed);
    let data = random_image(size);
    let report = analyze(&data, &options);
    let peak = PEAK.load(Ordering::Relaxed);
    let allocations = ALLOCATIONS.load(Ordering::Relaxed);
    TRACKING.store(false, Ordering::Relaxed);

    let ratio = peak as f64 / data.len().max(1) as f64;
    println!(
        "{label:>8} {:>9} {:>10} {:>8.2}x {:>8} {:>4}",
        data.len(),
        peak,
        ratio,
        allocations,
        report.findings.len()
    );
}

fn time_stage(label: &str, size: usize) {
    let data = random_image(size);
    let options = AnalysisOptions {
        hashes: HashSelection::NONE,
        ..AnalysisOptions::default()
    };
    let limits = Limits::default();
    let file = PeFile::parse(&data, &limits);

    let mut best_parse = f64::MAX;
    let mut best_derived = f64::MAX;
    let mut best_analyze = f64::MAX;
    let mut best_checksum = f64::MAX;
    let mut best_shannon = f64::MAX;
    for _ in 0..7 {
        let started = Instant::now();
        let parsed = PeFile::parse(&data, &limits);
        best_parse = best_parse.min(started.elapsed().as_secs_f64());
        std::hint::black_box(&parsed);

        let started = Instant::now();
        let derived = Derived::compute(&data, &file, &limits);
        best_derived = best_derived.min(started.elapsed().as_secs_f64());
        std::hint::black_box(&derived);

        let started = Instant::now();
        let report = analyze(&data, &options);
        best_analyze = best_analyze.min(started.elapsed().as_secs_f64());
        std::hint::black_box(&report);

        let started = Instant::now();
        std::hint::black_box(compute_checksum(&data, Some(0x80)));
        best_checksum = best_checksum.min(started.elapsed().as_secs_f64());

        let started = Instant::now();
        std::hint::black_box(peaudit_core::entropy::shannon_entropy(&data));
        best_shannon = best_shannon.min(started.elapsed().as_secs_f64());
    }

    let bytes = data.len() as f64;
    println!(
        "{label:>8} {:>9.3} {:>9.3} {:>9.3} {:>9.3} {:>9.3} {:>7.1}",
        best_parse * 1e3,
        best_derived * 1e3,
        best_analyze * 1e3,
        best_checksum * 1e3,
        best_shannon * 1e3,
        bytes / best_analyze / 1e6
    );
}

fn main() {
    println!("stage timings (best of 7, milliseconds; analyze throughput MB/s)");
    println!(
        "{:>8} {:>9} {:>9} {:>9} {:>9} {:>9} {:>7}",
        "size", "parse", "derived", "analyze", "checksum", "shannon", "MB/s"
    );
    for size in [1 << 10, 100 * 1024, 1 << 20, 10 << 20, 100 << 20] {
        time_stage(&size.to_string(), size);
    }

    println!();
    println!("peak heap including the file buffer (bytes, ratio to file)");
    println!(
        "{:>8} {:>9} {:>10} {:>8} {:>8} {:>4}",
        "size", "file", "peak", "ratio", "allocs", "find"
    );
    for size in [1 << 10, 100 * 1024, 1 << 20, 10 << 20, 100 << 20] {
        memory(&size.to_string(), size);
    }
}
