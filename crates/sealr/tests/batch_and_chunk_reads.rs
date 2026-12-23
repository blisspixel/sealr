use std::io::{Cursor, Write};

use sealr::{
    ApplyOptions, MAX_BATCH_READ_MEMBERS, MAX_BATCH_READ_TOTAL_BYTES, MemberReadErrorKind, Policy,
    Request, RetentionPlan, RetentionStatus, SOURCE_CHUNK_BYTES, SOURCE_CHUNK_TREE_SCHEMA, Source,
    TarGzipInterpretationProfile, TarInterpretationProfile, VerifiedArchive,
    ZipInterpretationProfile, apply, apply_with_options,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn build_zip(file_count: usize, pad_bytes: usize) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.add_directory("folder/", stored).unwrap();
        for index in 0..file_count {
            let options = if index % 2 == 0 { stored } else { deflated };
            writer
                .start_file(format!("files/f{index:02}.txt"), options)
                .unwrap();
            let body = format!("body-{index:02}-verified");
            writer.write_all(body.as_bytes()).unwrap();
        }
        if pad_bytes > 0 {
            writer.start_file("pad.bin", stored).unwrap();
            writer.write_all(&vec![0x5a_u8; pad_bytes]).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn build_tar() -> Vec<u8> {
    let mut bytes = Vec::new();
    for (name, body) in [
        ("alpha.txt", b"alpha-body".as_slice()),
        ("beta.txt", b"beta-body".as_slice()),
    ] {
        let mut header = [0_u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", body.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let sum_oct = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(sum_oct.as_bytes());
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(body);
        bytes.resize(bytes.len().next_multiple_of(512), 0);
    }
    bytes.resize(bytes.len() + 1024, 0);
    bytes
}

#[test]
fn source_chunk_root_is_deterministic_across_backends_and_sensitive_to_changes() {
    assert_eq!(SOURCE_CHUNK_BYTES, 65_536);
    assert_eq!(SOURCE_CHUNK_TREE_SCHEMA, "sealr.source-chunk-merkle.v1");

    let zip = build_zip(2, SOURCE_CHUNK_BYTES + 123);
    let policy = Policy::default_v1();
    let mem_outcome = apply(Request {
        source: Source::Bytes {
            path: Some("mem.zip"),
            data: &zip,
        },
        policy: &policy,
        dest: None,
    });
    let mem_root = mem_outcome
        .verified_archive()
        .unwrap()
        .source_chunk_root()
        .unwrap()
        .to_owned();
    assert_eq!(mem_root.len(), 64);

    let mut random = [0_u8; 12];
    getrandom::fill(&mut random).unwrap();
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("sealr-chunk-root-{suffix}.zip"));
    std::fs::write(&path, &zip).unwrap();

    let path_outcome = apply(Request {
        source: Source::Path(&path),
        policy: &policy,
        dest: None,
    });
    let path_root = path_outcome
        .verified_archive()
        .unwrap()
        .source_chunk_root()
        .unwrap()
        .to_owned();
    assert_eq!(mem_root, path_root);

    let mut altered = zip;
    altered[0] ^= 1;
    let altered_outcome = apply(Request {
        source: Source::Bytes {
            path: None,
            data: &altered,
        },
        policy: &policy,
        dest: None,
    });
    // Mutating the first LFH signature rejects, so check with valid differing payload content.
    assert!(altered_outcome.verified_archive().is_none());
    let different_zip = build_zip(2, SOURCE_CHUNK_BYTES + 124);
    let different_outcome = apply(Request {
        source: Source::Bytes {
            path: None,
            data: &different_zip,
        },
        policy: &policy,
        dest: None,
    });
    assert_ne!(
        different_outcome
            .verified_archive()
            .unwrap()
            .source_chunk_root()
            .unwrap(),
        mem_root
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn read_members_batch_handles_order_mixed_retention_bounds_and_errors() {
    assert_eq!(MAX_BATCH_READ_MEMBERS, 64);
    assert_eq!(MAX_BATCH_READ_TOTAL_BYTES, 63 * 1024 * 1024);

    let zip = build_zip(65, 0);
    let policy = Policy::default_v1();
    let retention = RetentionPlan::new(64, 64)
        .with_path("files/f00.txt")
        .unwrap()
        .with_path("files/f63.txt")
        .unwrap();
    let options = ApplyOptions::new()
        .with_interpretation_profile(ZipInterpretationProfile::StrictAsciiV2)
        .with_retention(retention);
    let outcome = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("batch.zip"),
                data: &zip,
            },
            policy: &policy,
            dest: None,
        },
        &options,
    );
    let archive: &VerifiedArchive = outcome.verified_archive().unwrap();
    assert_eq!(
        archive.retention_status("files/f00.txt"),
        RetentionStatus::Retained
    );
    assert_eq!(
        archive.retention_status("files/f01.txt"),
        RetentionStatus::NotRequested
    );

    // Empty batch returns Ok(empty) without allocating outputs.
    assert!(archive.read_members_batch(&[], 0, 0).unwrap().is_empty());

    // Arbitrary reversed order mixing retained and unretained across all 64 max members.
    let owned: Vec<String> = (0..64)
        .rev()
        .map(|i| format!("files/f{i:02}.txt"))
        .collect();
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    let batch = archive.read_members_batch(&refs, 64, 64 * 64).unwrap();
    assert_eq!(batch.len(), 64);
    for (pos, bytes) in batch.iter().enumerate() {
        let idx = 63 - pos;
        assert_eq!(bytes, format!("body-{idx:02}-verified").as_bytes());
    }

    // Reject 65 members cleanly before allocating/returning.
    let owned65: Vec<String> = (0..65).map(|i| format!("files/f{i:02}.txt")).collect();
    let refs65: Vec<&str> = owned65.iter().map(String::as_str).collect();
    let err = archive
        .read_members_batch(&refs65, 64, 64 * 65)
        .unwrap_err();
    assert_eq!(err.kind(), MemberReadErrorKind::LimitExceeded);

    // Duplicate path returns DuplicatePath cleanly.
    let dup = archive
        .read_members_batch(
            &["files/f00.txt", "files/f01.txt", "files/f00.txt"],
            64,
            256,
        )
        .unwrap_err();
    assert_eq!(dup.kind(), MemberReadErrorKind::DuplicatePath);

    // Missing member and directory fail atomically.
    let missing = archive
        .read_members_batch(&["files/f00.txt", "files/missing.txt"], 64, 256)
        .unwrap_err();
    assert_eq!(missing.kind(), MemberReadErrorKind::NotFound);

    let dir = archive
        .read_members_batch(&["files/f00.txt", "folder"], 64, 256)
        .unwrap_err();
    assert_eq!(dir.kind(), MemberReadErrorKind::NotFile);

    // Tight per-member and total caps reject cleanly.
    let member_cap = archive
        .read_members_batch(&["files/f00.txt", "files/f01.txt"], 15, 256)
        .unwrap_err();
    assert_eq!(member_cap.kind(), MemberReadErrorKind::LimitExceeded);

    let total_cap = archive
        .read_members_batch(&["files/f00.txt", "files/f01.txt"], 64, 31)
        .unwrap_err();
    assert_eq!(total_cap.kind(), MemberReadErrorKind::LimitExceeded);
}

#[test]
fn read_members_batch_works_across_non_zip_formats() {
    let tar = build_tar();
    let tar_outcome = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("pair.tar"),
                data: &tar,
            },
            policy: &Policy::default_v2(),
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_interpretation_profile(TarInterpretationProfile::UstarPortableV1),
    );
    let tar_archive = tar_outcome.verified_archive().unwrap();
    let results = tar_archive
        .read_members_batch(&["beta.txt", "alpha.txt"], 64, 64)
        .unwrap();
    assert_eq!(results, vec![b"beta-body".to_vec(), b"alpha-body".to_vec()]);

    let len = u16::try_from(tar.len()).unwrap();
    let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255, 0x01];
    gzip.extend_from_slice(&len.to_le_bytes());
    gzip.extend_from_slice(&(!len).to_le_bytes());
    gzip.extend_from_slice(&tar);
    gzip.extend_from_slice(&crc32fast::hash(&tar).to_le_bytes());
    gzip.extend_from_slice(&(tar.len() as u32).to_le_bytes());

    let gz_outcome = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("pair.tar.gz"),
                data: &gzip,
            },
            policy: &Policy::default_v4(),
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_gzip_interpretation_profile(TarGzipInterpretationProfile::UstarPortableV1),
    );
    let gz_archive = gz_outcome.verified_archive().unwrap();
    assert!(gz_archive.source_chunk_root().is_some());
    let gz_results = gz_archive
        .read_members_batch(&["beta.txt", "alpha.txt"], 64, 64)
        .unwrap();
    assert_eq!(
        gz_results,
        vec![b"beta-body".to_vec(), b"alpha-body".to_vec()]
    );
}
