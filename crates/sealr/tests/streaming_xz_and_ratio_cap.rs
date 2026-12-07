use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bzip2::Compression;
use bzip2::write::BzEncoder;
use sealr::{
    AdmissionStatus, ApplyOptions, FindingCode, Policy, Request, Source,
    TarBzip2InterpretationProfile, TarXzInterpretationProfile, apply_with_options,
};
use sha2::{Digest, Sha256};

struct CountingAllocator;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static SERIALIZE: Mutex<()> = Mutex::new(());

fn record_allocation(bytes: usize) {
    if TRACKING.load(Ordering::Relaxed) {
        ALLOCATED.fetch_add(bytes, Ordering::Relaxed);
    }
}

// Safety: delegates directly to the process System allocator with unchanged
// pointers and layouts while recording allocation sizes when armed.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Safety: caller provides a valid layout for System::alloc.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            record_allocation(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // Safety: caller provides a valid layout for System::alloc_zeroed.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            record_allocation(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // Safety: caller provides a matching pointer and layout.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Safety: caller provides a matching pointer, layout, and new size.
        let replacement = unsafe { System.realloc(pointer, layout, new_size) };
        if !replacement.is_null() {
            record_allocation(new_size.saturating_sub(layout.size()));
        }
        replacement
    }
}

struct TrackingGuard;

impl TrackingGuard {
    fn begin() -> Self {
        ALLOCATED.store(0, Ordering::SeqCst);
        TRACKING.store(true, Ordering::SeqCst);
        Self
    }

    fn allocated(&self) -> usize {
        ALLOCATED.load(Ordering::SeqCst)
    }
}

impl Drop for TrackingGuard {
    fn drop(&mut self) {
        TRACKING.store(false, Ordering::SeqCst);
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn temp_file(name: &str) -> PathBuf {
    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).unwrap();
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    std::env::temp_dir().join(format!("sealr-stream-test-{suffix}-{name}"))
}

fn write_octal(field: &mut [u8], value: u64) {
    field.fill(b'0');
    let octal = format!("{value:o}");
    let digits = field.len() - 1;
    field[digits - octal.len()..digits].copy_from_slice(octal.as_bytes());
    field[digits] = 0;
}

fn ustar_zero_file(name: &str, payload_len: usize) -> Vec<u8> {
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], payload_len as u64);
    write_octal(&mut header[136..148], 1_788_000_000);
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[265..269].copy_from_slice(b"root");
    header[297..301].copy_from_slice(b"root");
    write_octal(&mut header[329..337], 0);
    write_octal(&mut header[337..345], 0);
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..154].copy_from_slice(format!("{checksum:06o}").as_bytes());
    header[154] = 0;
    header[155] = b' ';

    let padded = payload_len.next_multiple_of(512);
    let mut tar = vec![0_u8; 512 + padded + 1024];
    tar[..512].copy_from_slice(&header);
    tar
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Build a single-block XZ stream using uncompressed LZMA2 chunks and SHA-256
/// integrity check (dictionary prop = 0 -> 4 KiB dictionary).
fn build_single_block_xz_sha256(content: &[u8]) -> Vec<u8> {
    const HEADER_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
    const FOOTER_MAGIC: [u8; 2] = *b"YZ";
    const CHECK_SHA256: u8 = 0x0A;
    const LZMA2_FILTER_ID: u64 = 0x21;

    let mut lzma2 = Vec::with_capacity(content.len() + (content.len() / 0xFFFF + 2) * 3);
    let mut first = true;
    for chunk in content.chunks(0xFFFF) {
        lzma2.push(if first { 0x01 } else { 0x02 });
        first = false;
        let size = (chunk.len() - 1) as u16;
        lzma2.extend_from_slice(&size.to_be_bytes());
        lzma2.extend_from_slice(chunk);
    }
    lzma2.push(0x00);

    let check_value = Sha256::digest(content);

    let mut header = vec![0_u8, 0x00];
    push_varint(&mut header, LZMA2_FILTER_ID);
    push_varint(&mut header, 1);
    header.push(0); // 4 KiB dictionary
    while !(header.len() + 4).is_multiple_of(4) {
        header.push(0);
    }
    header[0] = ((header.len() + 4) / 4 - 1) as u8;
    let header_crc = crc32(&header);
    header.extend_from_slice(&header_crc.to_le_bytes());

    let mut stream = Vec::with_capacity(lzma2.len() + 256);
    stream.extend_from_slice(&HEADER_MAGIC);
    stream.push(0);
    stream.push(CHECK_SHA256);
    stream.extend_from_slice(&crc32(&[0, CHECK_SHA256]).to_le_bytes());

    let block_start = stream.len();
    stream.extend_from_slice(&header);
    stream.extend_from_slice(&lzma2);
    let unpadded = (stream.len() - block_start + check_value.len()) as u64;
    while !(stream.len() - block_start).is_multiple_of(4) {
        stream.push(0);
    }
    stream.extend_from_slice(&check_value);

    let index_start = stream.len();
    stream.push(0);
    push_varint(&mut stream, 1);
    push_varint(&mut stream, unpadded);
    push_varint(&mut stream, content.len() as u64);
    while !(stream.len() - index_start).is_multiple_of(4) {
        stream.push(0);
    }
    let index_crc = crc32(&stream[index_start..]);
    stream.extend_from_slice(&index_crc.to_le_bytes());
    let index_len = stream.len() - index_start;

    let backward = (index_len as u32 / 4) - 1;
    let mut footer_body = backward.to_le_bytes().to_vec();
    footer_body.push(0);
    footer_body.push(CHECK_SHA256);
    stream.extend_from_slice(&crc32(&footer_body).to_le_bytes());
    stream.extend_from_slice(&footer_body);
    stream.extend_from_slice(&FOOTER_MAGIC);
    stream
}

#[test]
fn large_single_block_xz_stream_does_not_allocate_whole_block_on_heap() {
    let _lock = SERIALIZE.lock().unwrap();
    const PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
    let tar = ustar_zero_file("zeros.bin", PAYLOAD_BYTES);
    let xz_bytes = build_single_block_xz_sha256(&tar);
    drop(tar);
    let path = temp_file("large.tar.xz");
    fs::write(&path, &xz_bytes).unwrap();
    drop(xz_bytes);

    let policy = Policy::default_v9();
    let options = ApplyOptions::new()
        .with_tar_xz_interpretation_profile(TarXzInterpretationProfile::UstarPortableV1);

    let tracking = TrackingGuard::begin();
    let outcome = apply_with_options(
        Request {
            source: Source::Path(&path),
            policy: &policy,
            dest: None,
        },
        &options,
    );
    let allocated = tracking.allocated();
    drop(tracking);
    let _ = fs::remove_file(&path);

    assert!(
        matches!(outcome.admission, AdmissionStatus::Admitted),
        "expected large legitimate single-block xz to be admitted, got {:?}",
        outcome.view.findings
    );
    assert_eq!(outcome.view.members[0].uncomp_bytes, PAYLOAD_BYTES as u64);
    // Previously decode + ready-boundary audit allocated two 16 MiB Vecs (>32 MiB).
    assert!(
        allocated < 8 * 1024 * 1024,
        "16 MiB single-block xz allocated {allocated} heap bytes (expected streaming < 8 MiB)"
    );
}

#[test]
fn tiny_bzip2_bomb_stops_early_during_decode_with_quota_ratio() {
    let _lock = SERIALIZE.lock().unwrap();
    const PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
    let tar = ustar_zero_file("zeros.bin", PAYLOAD_BYTES);
    let mut encoder = BzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&tar).unwrap();
    let bz2_bytes = encoder.finish().unwrap();
    drop(tar);
    assert!(
        bz2_bytes.len() < 2048,
        "expected tiny bzip2 bomb, got {} bytes",
        bz2_bytes.len()
    );

    let policy = Policy::default_v11();
    let options = ApplyOptions::new()
        .with_tar_bzip2_interpretation_profile(TarBzip2InterpretationProfile::UstarPortableV1);

    let tracking = TrackingGuard::begin();
    let outcome = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("bomb.tar.bz2"),
                data: &bz2_bytes,
            },
            policy: &policy,
            dest: None,
        },
        &options,
    );
    let allocated = tracking.allocated();
    drop(tracking);

    assert!(matches!(outcome.admission, AdmissionStatus::Denied));
    assert_eq!(outcome.view.findings.len(), 1);
    assert_eq!(outcome.view.findings[0].code, FindingCode::QuotaRatio);
    assert!(
        outcome.view.findings[0]
            .detail
            .contains("stopped early during decode"),
        "detail was {}",
        outcome.view.findings[0].detail
    );
    assert!(
        allocated < 8 * 1024 * 1024,
        "tiny bzip2 bomb allocated {allocated} heap bytes"
    );
}
