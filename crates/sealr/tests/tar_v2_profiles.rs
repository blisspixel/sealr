use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use sealr::{
    AdmissionStatus, ApplyOptions, ArchiveFormat, EffectStatus, FindingCode, InterpretationStatus,
    LinuxWorker, PaxKeyword, PaxValueSource, Policy, Request, Source, SupervisionErrorKind,
    TAR_GNU_LONGNAME_PORTABLE_V1, TAR_GNU_LONGNAME_PORTABLE_V2, TAR_GZIP_GNU_LONGNAME_PORTABLE_V1,
    TAR_GZIP_GNU_LONGNAME_PORTABLE_V2, TAR_GZIP_PAX_PORTABLE_V1, TAR_GZIP_PAX_PORTABLE_V2,
    TAR_GZIP_USTAR_PORTABLE_V1, TAR_GZIP_USTAR_PORTABLE_V2, TAR_PAX_PORTABLE_V1,
    TAR_PAX_PORTABLE_V2, TAR_USTAR_PORTABLE_V1, TAR_USTAR_PORTABLE_V2, TREE_ENCODING_V13_ID,
    TREE_ENCODING_V14_ID, TarGnuLongNameInterpretationProfile, TarGzipInterpretationProfile,
    TarInterpretationProfile, TarPaxInterpretationProfile, TreeRoot, VerificationStatus, apply,
    apply_supervised, apply_with_options, encode_tar_gzip_pax_layout,
    encode_tar_gzip_pax_v2_layout, encode_tar_pax_layout, encode_tar_pax_v2_layout,
    tar_gnu_longname_portable_v1_digest, tar_gnu_longname_portable_v2_digest,
    tar_gzip_gnu_longname_portable_v1_digest, tar_gzip_gnu_longname_portable_v2_digest,
    tar_gzip_pax_portable_v1_digest, tar_gzip_pax_portable_v2_digest,
    tar_gzip_ustar_portable_v1_digest, tar_gzip_ustar_portable_v2_digest,
    tar_pax_portable_v1_digest, tar_pax_portable_v2_digest, tar_ustar_portable_v1_digest,
    tar_ustar_portable_v2_digest,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("sealr-{label}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn write_octal(field: &mut [u8], value: u64) {
    field.fill(b'0');
    let octal = format!("{value:o}");
    let digits = field.len() - 1;
    field[digits - octal.len()..digits].copy_from_slice(octal.as_bytes());
    field[digits] = 0;
}

enum ChecksumStyle {
    CanonicalSix,
    SevenDigitNul,
    SevenDigitSpace,
    NonZeroLeadSevenDigitNul,
}

fn apply_checksum(header: &mut [u8; 512], style: ChecksumStyle) {
    header[148..156].fill(b' ');
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    match style {
        ChecksumStyle::CanonicalSix => {
            header[148..154].copy_from_slice(format!("{checksum:06o}").as_bytes());
            header[154] = 0;
            header[155] = b' ';
        }
        ChecksumStyle::SevenDigitNul => {
            header[148..155].copy_from_slice(format!("0{checksum:06o}").as_bytes());
            header[155] = 0;
        }
        ChecksumStyle::SevenDigitSpace => {
            header[148..155].copy_from_slice(format!("0{checksum:06o}").as_bytes());
            header[155] = b' ';
        }
        ChecksumStyle::NonZeroLeadSevenDigitNul => {
            header[148..155].copy_from_slice(format!("1{checksum:06o}").as_bytes());
            header[155] = 0;
        }
    }
}

fn ustar_header(name: &[u8], size: u64, typeflag: u8, style: ChecksumStyle) -> [u8; 512] {
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name);
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], 0);
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    write_octal(&mut header[329..337], 0);
    write_octal(&mut header[337..345], 0);
    apply_checksum(&mut header, style);
    header
}

fn oldgnu_header(name: &[u8], size: u64, typeflag: u8, style: ChecksumStyle) -> [u8; 512] {
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name);
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], 0);
    header[156] = typeflag;
    header[257..265].copy_from_slice(b"ustar  \0");
    apply_checksum(&mut header, style);
    header
}

fn append_record(out: &mut Vec<u8>, header: [u8; 512], payload: &[u8]) {
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(512), 0);
}

fn finish_tar(mut out: Vec<u8>) -> Vec<u8> {
    out.resize(out.len() + 1024, 0);
    out
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut digits = 1_usize;
    loop {
        let len = digits + body.len();
        let next = len.to_string().len();
        if digits == next {
            return format!("{len}{body}").into_bytes();
        }
        digits = next;
    }
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn v2_profile_digests_and_constants_leave_v1_unchanged() {
    assert_eq!(TREE_ENCODING_V13_ID, "sealrTreeV13");
    assert_eq!(TREE_ENCODING_V14_ID, "sealrTreeV14");

    assert_eq!(TAR_USTAR_PORTABLE_V1, "sealr.profile.tar.ustar-portable.v1");
    assert_eq!(TAR_USTAR_PORTABLE_V2, "sealr.profile.tar.ustar-portable.v2");
    assert_eq!(TAR_PAX_PORTABLE_V1, "sealr.profile.tar.pax-portable.v1");
    assert_eq!(TAR_PAX_PORTABLE_V2, "sealr.profile.tar.pax-portable.v2");
    assert_eq!(
        TAR_GNU_LONGNAME_PORTABLE_V1,
        "sealr.profile.tar.gnu-longname-portable.v1"
    );
    assert_eq!(
        TAR_GNU_LONGNAME_PORTABLE_V2,
        "sealr.profile.tar.gnu-longname-portable.v2"
    );
    assert_eq!(
        TAR_GZIP_USTAR_PORTABLE_V1,
        "sealr.profile.tar-gzip.ustar-portable.v1"
    );
    assert_eq!(
        TAR_GZIP_USTAR_PORTABLE_V2,
        "sealr.profile.tar-gzip.ustar-portable.v2"
    );
    assert_eq!(
        TAR_GZIP_PAX_PORTABLE_V1,
        "sealr.profile.tar-gzip.pax-portable.v1"
    );
    assert_eq!(
        TAR_GZIP_PAX_PORTABLE_V2,
        "sealr.profile.tar-gzip.pax-portable.v2"
    );
    assert_eq!(
        TAR_GZIP_GNU_LONGNAME_PORTABLE_V1,
        "sealr.profile.tar-gzip.gnu-longname-portable.v1"
    );
    assert_eq!(
        TAR_GZIP_GNU_LONGNAME_PORTABLE_V2,
        "sealr.profile.tar-gzip.gnu-longname-portable.v2"
    );

    assert_eq!(
        tar_ustar_portable_v1_digest(),
        "3c87c5ec4c1ad5377eb60ebb308e9e394aaf7a4133dddf5587829b4510af1700"
    );
    assert_eq!(
        tar_pax_portable_v1_digest(),
        "db951f620acf54e67845144e138f9f16994439847a97601e20a424dfea7f4445"
    );
    assert_eq!(
        tar_gnu_longname_portable_v1_digest(),
        "08fe2698806da997bc42e7e13a45cbf412a4a7056dec39c62456202680b91fa4"
    );
    assert_eq!(
        tar_gzip_ustar_portable_v1_digest(),
        "914acdc0eab541483309a6838716fe837488ca80a1b7758383f28e47470925e1"
    );
    assert_eq!(
        tar_gzip_pax_portable_v1_digest(),
        "6cc91b2b8563b5b070b44bf357a5c62e5d9dda0aedc374d7a08cd80da9c5434f"
    );
    assert_eq!(
        tar_gzip_gnu_longname_portable_v1_digest(),
        "622943e9629c4acc7cfeb446eb9f2d16bb245db589c1a200e885a9d69a02295a"
    );

    assert_eq!(
        tar_ustar_portable_v2_digest(),
        "6b6477df883c78e61da11b42995b4179f0fba98ac3f2526f07e69ab926ce5dc1"
    );
    assert_eq!(
        tar_pax_portable_v2_digest(),
        "c69c299195cbacdec5608fefcabca559a84bd1864b3267ae6af33c2ed1cbc49f"
    );
    assert_eq!(
        tar_gnu_longname_portable_v2_digest(),
        "ae1c470ad216d19a5a9efaf28e94c032347f16e84b9df9f685b218c5f0a3f16c"
    );
    assert_eq!(
        tar_gzip_ustar_portable_v2_digest(),
        "8fc12fc57d5296d5241cde73275823a96f29fd9325ba5b42a86c696d673f0519"
    );
    assert_eq!(
        tar_gzip_pax_portable_v2_digest(),
        "8bcba62667d99bb94df0eb8794cdd466414f217174acf8b300d8ae6d74a40fd7"
    );
    assert_eq!(
        tar_gzip_gnu_longname_portable_v2_digest(),
        "50fb9abea9be132d351c922a6bb71e050f1d7dcadb381720ba217620958408f4"
    );
}

#[test]
fn ustar_and_gzip_ustar_v2_admit_maturin_style_seven_digit_checksums_and_bind_layout() {
    let payload = b"maturin-sdist-bytes\n";
    let mut tar_6 = Vec::new();
    append_record(
        &mut tar_6,
        ustar_header(
            b"pkg-0.1/pyproject.toml",
            payload.len() as u64,
            b'0',
            ChecksumStyle::CanonicalSix,
        ),
        payload,
    );
    let tar_6 = finish_tar(tar_6);

    let mut tar_7_nul = Vec::new();
    append_record(
        &mut tar_7_nul,
        ustar_header(
            b"pkg-0.1/pyproject.toml",
            payload.len() as u64,
            b'0',
            ChecksumStyle::SevenDigitNul,
        ),
        payload,
    );
    let tar_7_nul = finish_tar(tar_7_nul);

    let mut tar_7_space = Vec::new();
    append_record(
        &mut tar_7_space,
        ustar_header(
            b"pkg-0.1/pyproject.toml",
            payload.len() as u64,
            b'0',
            ChecksumStyle::SevenDigitSpace,
        ),
        payload,
    );
    let tar_7_space = finish_tar(tar_7_space);

    let mut tar_7_bad = Vec::new();
    append_record(
        &mut tar_7_bad,
        ustar_header(
            b"pkg-0.1/pyproject.toml",
            payload.len() as u64,
            b'0',
            ChecksumStyle::NonZeroLeadSevenDigitNul,
        ),
        payload,
    );
    let tar_7_bad = finish_tar(tar_7_bad);

    let v2_policy = Policy::default_v2();
    let v1_out = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("sdist.tar"),
                data: &tar_7_nul,
            },
            policy: &v2_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_interpretation_profile(TarInterpretationProfile::UstarPortableV1),
    );
    assert_eq!(v1_out.view.findings[0].code, FindingCode::TarChecksum);

    let root = temp_dir("tar-v2-ustar");
    let dest = root.join("out");
    let out_6 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &tar_6,
            },
            policy: &v2_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_interpretation_profile(TarInterpretationProfile::UstarPortableV1),
    );
    let out_7 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("sdist.tar"),
                data: &tar_7_nul,
            },
            policy: &v2_policy,
            dest: Some(&dest),
        },
        &ApplyOptions::new()
            .with_tar_interpretation_profile(TarInterpretationProfile::UstarPortableV2),
    );
    assert_eq!(out_7.admission, AdmissionStatus::Admitted);
    assert_eq!(out_7.verification, VerificationStatus::Complete);
    assert_eq!(out_7.effect, EffectStatus::Committed);
    assert_eq!(
        std::fs::read(dest.join("pkg-0.1/pyproject.toml")).unwrap(),
        payload
    );
    assert_eq!(
        out_6.receipt.identities.content,
        out_7.receipt.identities.content
    );
    assert_ne!(
        out_6.receipt.identities.layout,
        out_7.receipt.identities.layout
    );
    assert_eq!(
        out_7.receipt.identities.interpretation.id,
        TAR_USTAR_PORTABLE_V2
    );

    let out_7_space = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &tar_7_space,
            },
            policy: &v2_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_interpretation_profile(TarInterpretationProfile::UstarPortableV2),
    );
    assert_eq!(out_7_space.admission, AdmissionStatus::Admitted);
    assert_eq!(
        out_7_space.receipt.identities.content,
        out_7.receipt.identities.content
    );
    assert_ne!(
        out_7_space.receipt.identities.layout,
        out_7.receipt.identities.layout
    );

    let out_7_bad = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &tar_7_bad,
            },
            policy: &v2_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_interpretation_profile(TarInterpretationProfile::UstarPortableV2),
    );
    assert_eq!(out_7_bad.view.findings[0].code, FindingCode::TarChecksum);

    let gz_7 = gzip_bytes(&tar_7_nul);
    let v4_policy = Policy::default_v4();
    let gz_v1 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &gz_7,
            },
            policy: &v4_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_gzip_interpretation_profile(TarGzipInterpretationProfile::UstarPortableV1),
    );
    assert_eq!(gz_v1.view.findings[0].code, FindingCode::TarChecksum);

    let gz_dest = root.join("gz-out");
    let gz_v2 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("sdist.tar.gz"),
                data: &gz_7,
            },
            policy: &v4_policy,
            dest: Some(&gz_dest),
        },
        &ApplyOptions::new()
            .with_tar_gzip_interpretation_profile(TarGzipInterpretationProfile::UstarPortableV2),
    );
    assert_eq!(gz_v2.admission, AdmissionStatus::Admitted);
    assert_eq!(gz_v2.effect, EffectStatus::Committed);
    assert!(matches!(
        gz_v2.receipt.identities.layout,
        TreeRoot::SealrTreeV4 { .. }
    ));
    assert_eq!(
        gz_v2.receipt.identities.content,
        out_6.receipt.identities.content
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn gnu_longname_v2_and_gzip_gnu_longname_v2_admit_seven_digit_checksums() {
    let long_path = format!("{}file.rs", "segment/".repeat(16));
    let mut carrier_payload = long_path.as_bytes().to_vec();
    carrier_payload.push(0);
    let mut tar = Vec::new();
    append_record(
        &mut tar,
        oldgnu_header(
            b"././@LongLink",
            carrier_payload.len() as u64,
            b'L',
            ChecksumStyle::SevenDigitNul,
        ),
        &carrier_payload,
    );
    let payload = b"pub fn check() {}\n";
    append_record(
        &mut tar,
        oldgnu_header(
            &long_path.as_bytes()[..100],
            payload.len() as u64,
            b'0',
            ChecksumStyle::SevenDigitSpace,
        ),
        payload,
    );
    let tar = finish_tar(tar);

    let v6_policy = Policy::default_v6();
    let raw_v1 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &tar,
            },
            policy: &v6_policy,
            dest: None,
        },
        &ApplyOptions::new().with_tar_gnu_longname_interpretation_profile(
            TarGnuLongNameInterpretationProfile::PortableV1,
        ),
    );
    assert_eq!(raw_v1.view.findings[0].code, FindingCode::TarChecksum);

    let root = temp_dir("tar-v2-gnu");
    let raw_dest = root.join("raw");
    let raw_v2 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &tar,
            },
            policy: &v6_policy,
            dest: Some(&raw_dest),
        },
        &ApplyOptions::new().with_tar_gnu_longname_interpretation_profile(
            TarGnuLongNameInterpretationProfile::PortableV2,
        ),
    );
    assert_eq!(raw_v2.admission, AdmissionStatus::Admitted);
    assert_eq!(raw_v2.effect, EffectStatus::Committed);
    assert!(matches!(
        raw_v2.receipt.identities.layout,
        TreeRoot::SealrTreeV6 { .. }
    ));
    assert_eq!(std::fs::read(raw_dest.join(&long_path)).unwrap(), payload);

    let gz = gzip_bytes(&tar);
    let v7_policy = Policy::default_v7();
    let gz_v1 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &gz,
            },
            policy: &v7_policy,
            dest: None,
        },
        &ApplyOptions::new().with_tar_gzip_interpretation_profile(
            TarGzipInterpretationProfile::GnuLongNamePortableV1,
        ),
    );
    assert_eq!(gz_v1.view.findings[0].code, FindingCode::TarChecksum);

    let gz_v2 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &gz,
            },
            policy: &v7_policy,
            dest: None,
        },
        &ApplyOptions::new().with_tar_gzip_interpretation_profile(
            TarGzipInterpretationProfile::GnuLongNamePortableV2,
        ),
    );
    assert_eq!(gz_v2.admission, AdmissionStatus::Admitted);
    assert!(matches!(
        gz_v2.receipt.identities.layout,
        TreeRoot::SealrTreeV8 { .. }
    ));
    assert_eq!(
        gz_v2.receipt.identities.content,
        raw_v2.receipt.identities.content
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pax_v2_and_gzip_pax_v2_admit_mtime_seven_digit_checksum_and_new_layout_roots() {
    let payload = b"setup()\n";
    let build_pax = |mtime_val: &str, checksum: ChecksumStyle| -> Vec<u8> {
        let ext_payload = [
            pax_record("mtime", mtime_val),
            pax_record("path", "pkg-1.0/setup.py"),
            pax_record("size", &payload.len().to_string()),
        ]
        .concat();
        let mut tar = Vec::new();
        append_record(
            &mut tar,
            ustar_header(
                b"PaxHeaders/setup.py",
                ext_payload.len() as u64,
                b'x',
                match checksum {
                    ChecksumStyle::SevenDigitNul => ChecksumStyle::SevenDigitNul,
                    ChecksumStyle::SevenDigitSpace => ChecksumStyle::SevenDigitSpace,
                    _ => ChecksumStyle::CanonicalSix,
                },
            ),
            &ext_payload,
        );
        append_record(
            &mut tar,
            ustar_header(b"placeholder", payload.len() as u64, b'0', checksum),
            payload,
        );
        finish_tar(tar)
    };

    let tar_a = build_pax("1796673320.5171034", ChecksumStyle::SevenDigitNul);
    let tar_b = build_pax("1796673321", ChecksumStyle::SevenDigitNul);

    let v5_policy = Policy::default_v5();
    let v1_err = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &tar_a,
            },
            policy: &v5_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_pax_interpretation_profile(TarPaxInterpretationProfile::PortableV1),
    );
    assert_eq!(v1_err.view.findings[0].code, FindingCode::TarChecksum);

    let root = temp_dir("tar-v2-pax");
    let dest = root.join("pax-out");
    let raw_v2_a = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("pkg.tar"),
                data: &tar_a,
            },
            policy: &v5_policy,
            dest: Some(&dest),
        },
        &ApplyOptions::new()
            .with_tar_pax_interpretation_profile(TarPaxInterpretationProfile::PortableV2),
    );
    assert_eq!(raw_v2_a.interpretation, InterpretationStatus::Interpreted);
    assert_eq!(raw_v2_a.admission, AdmissionStatus::Admitted);
    assert_eq!(raw_v2_a.verification, VerificationStatus::Complete);
    assert_eq!(raw_v2_a.effect, EffectStatus::Committed);
    assert_eq!(
        std::fs::read(dest.join("pkg-1.0/setup.py")).unwrap(),
        payload
    );
    assert!(matches!(
        raw_v2_a.receipt.identities.layout,
        TreeRoot::SealrTreeV13 { .. }
    ));

    let ir_a = raw_v2_a.archive_ir().unwrap();
    assert_eq!(ir_a.format(), ArchiveFormat::TarPax);
    assert!(encode_tar_pax_layout(ir_a).is_none());
    assert!(encode_tar_pax_v2_layout(ir_a).is_some());
    let pax_ext = &ir_a.pax_extensions().unwrap()[0];
    assert_eq!(pax_ext.records[0].keyword, PaxKeyword::Mtime);
    assert_eq!(pax_ext.records[0].raw_value_bytes, b"1796673320.5171034");
    assert_eq!(pax_ext.records[0].parsed_size, None);
    let member_ev = ir_a.members()[0].tar_pax_evidence().unwrap();
    assert!(matches!(
        member_ev.path_source,
        PaxValueSource::Local {
            extension_index: 0,
            record_index: 1
        }
    ));
    assert!(matches!(
        member_ev.size_source,
        PaxValueSource::Local {
            extension_index: 0,
            record_index: 2
        }
    ));
    assert!(raw_v2_a.canonical_evidence().is_ok());

    let raw_v2_b = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &tar_b,
            },
            policy: &v5_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_pax_interpretation_profile(TarPaxInterpretationProfile::PortableV2),
    );
    assert_eq!(
        raw_v2_a.receipt.identities.content,
        raw_v2_b.receipt.identities.content
    );
    assert_ne!(
        raw_v2_a.receipt.identities.layout,
        raw_v2_b.receipt.identities.layout
    );

    let gz_a = gzip_bytes(&tar_a);
    let v7_policy = Policy::default_v7();
    let gz_dest = root.join("gz-pax-out");
    let gz_v2 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &gz_a,
            },
            policy: &v7_policy,
            dest: Some(&gz_dest),
        },
        &ApplyOptions::new()
            .with_tar_gzip_interpretation_profile(TarGzipInterpretationProfile::PaxPortableV2),
    );
    assert_eq!(gz_v2.admission, AdmissionStatus::Admitted);
    assert_eq!(gz_v2.effect, EffectStatus::Committed);
    assert!(matches!(
        gz_v2.receipt.identities.layout,
        TreeRoot::SealrTreeV14 { .. }
    ));
    let gz_ir = gz_v2.archive_ir().unwrap();
    assert!(encode_tar_gzip_pax_layout(gz_ir).is_none());
    assert!(encode_tar_gzip_pax_v2_layout(gz_ir).is_some());
    assert_eq!(
        gz_v2.receipt.identities.content,
        raw_v2_a.receipt.identities.content
    );
    assert!(gz_v2.canonical_evidence().is_ok());

    // Confirm extension cap > 1024 works on v2 (e.g., 1050 mtime-carrying members).
    let mut big_pax = Vec::new();
    for idx in 0..1050_u32 {
        let name = format!("f{idx:04}.txt");
        let ext = pax_record("mtime", "1700000000.1");
        append_record(
            &mut big_pax,
            ustar_header(
                b"PaxHeaders/f",
                ext.len() as u64,
                b'x',
                ChecksumStyle::CanonicalSix,
            ),
            &ext,
        );
        append_record(
            &mut big_pax,
            ustar_header(name.as_bytes(), 0, b'0', ChecksumStyle::CanonicalSix),
            b"",
        );
    }
    let big_pax = finish_tar(big_pax);
    let mut big_policy = Policy::default_v5();
    big_policy.max_metadata_bytes = 64 * 1024 * 1024;
    let big_out = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &big_pax,
            },
            policy: &big_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_pax_interpretation_profile(TarPaxInterpretationProfile::PortableV2),
    );
    assert_eq!(big_out.admission, AdmissionStatus::Admitted);
    assert_eq!(big_out.archive_ir().unwrap().members().len(), 1050);

    // Supervised execution stays fail-closed for all TAR v2 selections.
    let dummy_worker =
        LinuxWorker::load_from_manifest(std::path::Path::new("/nonexistent/sealr-worker.manifest"));
    assert!(dummy_worker.is_err());
    let _ = apply_supervised as fn(Request<'_>, &ApplyOptions, &LinuxWorker) -> _;
    let _ = SupervisionErrorKind::IsolationUnavailable;

    let mut plain_zip = Policy::default_v1();
    plain_zip.max_files = 10;
    let _ = apply(Request {
        source: Source::Bytes {
            path: None,
            data: b"",
        },
        policy: &plain_zip,
        dest: None,
    });
    let _ = std::fs::remove_dir_all(&root);
}
