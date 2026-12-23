use std::io::Write;

use flate2::Compression;
use flate2::write::DeflateEncoder;
use sealr::{
    ARCHIVE_RATIO_MEMBER_CEILING, AdmissionStatus, ApplyOptions, FindingCode, Policy,
    PolicyDocumentV13, RatioScope, Request, Source, Verdict, ZipInterpretationProfile, apply,
    apply_with_options,
};

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0_u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn deflate_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

struct ZipSpec<'a> {
    name: &'a str,
    method: u16,
    comp: Vec<u8>,
    declared_comp: u64,
    declared_uncomp: u64,
    crc: u32,
}

fn build_zip32_custom(entries: &[ZipSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for entry in entries {
        let offset = u32::try_from(out.len()).unwrap();
        let name_bytes = entry.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap();
        let comp_u32 = u32::try_from(entry.declared_comp).unwrap();
        let uncomp_u32 = u32::try_from(entry.declared_uncomp).unwrap();

        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&entry.crc.to_le_bytes());
        out.extend_from_slice(&comp_u32.to_le_bytes());
        out.extend_from_slice(&uncomp_u32.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&entry.comp);

        cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        cd.extend_from_slice(&20_u16.to_le_bytes());
        cd.extend_from_slice(&20_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&entry.method.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&entry.crc.to_le_bytes());
        cd.extend_from_slice(&comp_u32.to_le_bytes());
        cd.extend_from_slice(&uncomp_u32.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u32.to_le_bytes());
        cd.extend_from_slice(&offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len()).unwrap();
    let cd_size = u32::try_from(cd.len()).unwrap();
    let count = u16::try_from(entries.len()).unwrap();
    out.extend_from_slice(&cd);

    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

fn build_zip64_archive(entries: &[ZipSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for entry in entries {
        let offset = u64::try_from(out.len()).unwrap();
        let name_bytes = entry.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap();

        let mut local_extra = Vec::new();
        local_extra.extend_from_slice(&0x0001_u16.to_le_bytes());
        local_extra.extend_from_slice(&16_u16.to_le_bytes());
        local_extra.extend_from_slice(&entry.declared_uncomp.to_le_bytes());
        local_extra.extend_from_slice(&entry.declared_comp.to_le_bytes());

        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&45_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&entry.crc.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&local_extra);
        out.extend_from_slice(&entry.comp);

        let mut cd_extra = Vec::new();
        cd_extra.extend_from_slice(&0x0001_u16.to_le_bytes());
        cd_extra.extend_from_slice(&24_u16.to_le_bytes());
        cd_extra.extend_from_slice(&entry.declared_uncomp.to_le_bytes());
        cd_extra.extend_from_slice(&entry.declared_comp.to_le_bytes());
        cd_extra.extend_from_slice(&offset.to_le_bytes());

        cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        cd.extend_from_slice(&45_u16.to_le_bytes());
        cd.extend_from_slice(&45_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&entry.method.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&entry.crc.to_le_bytes());
        cd.extend_from_slice(&u32::MAX.to_le_bytes());
        cd.extend_from_slice(&u32::MAX.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u32.to_le_bytes());
        cd.extend_from_slice(&u32::MAX.to_le_bytes());
        cd.extend_from_slice(name_bytes);
        cd.extend_from_slice(&cd_extra);
    }

    let cd_offset = u64::try_from(out.len()).unwrap();
    let cd_size = u64::try_from(cd.len()).unwrap();
    let count = u64::try_from(entries.len()).unwrap();
    out.extend_from_slice(&cd);

    let eocd64_offset = u64::try_from(out.len()).unwrap();
    out.extend_from_slice(&0x0606_4b50_u32.to_le_bytes());
    out.extend_from_slice(&44_u64.to_le_bytes());
    out.extend_from_slice(&45_u16.to_le_bytes());
    out.extend_from_slice(&45_u16.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());

    out.extend_from_slice(&0x0706_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&eocd64_offset.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());

    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

fn pseudo_random_bytes(len: usize) -> Vec<u8> {
    let mut state = 0x1234_5678_9abc_def0_u64;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        out.push((state >> 56) as u8);
    }
    out
}

fn wheel_like_entries() -> (Vec<u8>, Vec<u8>, Vec<ZipSpec<'static>>) {
    // High-ratio zero-padded member (~235:1, similar to scipy/pillow wheel members)
    // alongside an incompressible payload so overall archive ratio stays < 10:1.
    let zero_payload = vec![0_u8; 32 * 1024];
    let zero_comp = deflate_bytes(&zero_payload);
    assert!(
        (zero_payload.len() as u64) > 100 * (zero_comp.len() as u64),
        "zero payload comp={} uncomp={}",
        zero_comp.len(),
        zero_payload.len()
    );
    assert!((zero_payload.len() as u64) <= ARCHIVE_RATIO_MEMBER_CEILING * (zero_comp.len() as u64));

    let dense_payload = pseudo_random_bytes(48 * 1024);
    let specs = vec![
        ZipSpec {
            name: "pkg/padded_lib.so",
            method: 8,
            declared_comp: zero_comp.len() as u64,
            declared_uncomp: zero_payload.len() as u64,
            crc: crc32(&zero_payload),
            comp: zero_comp,
        },
        ZipSpec {
            name: "pkg/dense.bin",
            method: 0,
            declared_comp: dense_payload.len() as u64,
            declared_uncomp: dense_payload.len() as u64,
            crc: crc32(&dense_payload),
            comp: dense_payload.clone(),
        },
    ];
    (zero_payload, dense_payload, specs)
}

#[test]
fn archive_ratio_budget_admits_wheel_like_zip32_and_zip64_while_default_refuses() {
    let (zero_payload, dense_payload, specs) = wheel_like_entries();
    let zip32_bytes = build_zip32_custom(&specs);
    let zip64_bytes = build_zip64_archive(&specs);

    // Default v1 and default v13 (PerMember) still refuse with quota.ratio.
    for policy in [Policy::default_v1(), Policy::default_v13()] {
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("wheel.whl"),
                data: &zip32_bytes,
            },
            policy: &policy,
            dest: None,
        });
        assert!(matches!(out.verdict, Verdict::Rejected));
        assert_eq!(out.view.findings[0].code, FindingCode::QuotaRatio);
    }

    // Opt-in archive ratio budget on v13 admits both ZIP32 and ZIP64, including
    // materialization and VerifiedArchive member/prefix reads on the 250:1 member.
    let archive_policy = Policy::default_v13().with_ratio_scope(RatioScope::Archive);

    let temp_dir =
        std::env::temp_dir().join(format!("sealr-archive-ratio-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let dest32 = temp_dir.join("out32");

    let out32 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("wheel.whl"),
                data: &zip32_bytes,
            },
            policy: &archive_policy,
            dest: Some(&dest32),
        },
        &ApplyOptions::new(),
    );
    assert!(
        matches!(out32.verdict, Verdict::Allowed { wrote: true }),
        "{:?}",
        out32.view.findings
    );
    assert_eq!(
        std::fs::read(dest32.join("pkg/padded_lib.so")).unwrap(),
        zero_payload
    );
    assert_eq!(
        std::fs::read(dest32.join("pkg/dense.bin")).unwrap(),
        dense_payload
    );

    let verified32 = out32.verified_archive().unwrap();
    assert_eq!(
        verified32
            .read_member("pkg/padded_lib.so", 1024 * 1024)
            .unwrap(),
        zero_payload
    );
    assert_eq!(
        verified32
            .read_member_prefix("pkg/padded_lib.so", 64)
            .unwrap(),
        zero_payload[..64]
    );

    let out64 = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("wheel64.whl"),
                data: &zip64_bytes,
            },
            policy: &archive_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_interpretation_profile(ZipInterpretationProfile::Zip64StrictAsciiV1),
    );
    assert!(
        matches!(out64.verdict, Verdict::Allowed { wrote: false }),
        "{:?}",
        out64.view.findings
    );
    assert_eq!(
        out64
            .verified_archive()
            .unwrap()
            .read_member("pkg/padded_lib.so", 1024 * 1024)
            .unwrap(),
        zero_payload
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn archive_ratio_budget_still_refuses_single_member_bomb_and_member_ceiling_bypass() {
    // Pure zip bomb (~500:1 overall) fails archive-level planning budget.
    let bomb_data = vec![0_u8; 256 * 1024];
    let bomb_comp = deflate_bytes(&bomb_data);
    let single_bomb = build_zip32_custom(&[ZipSpec {
        name: "bomb.bin",
        method: 8,
        declared_comp: bomb_comp.len() as u64,
        declared_uncomp: bomb_data.len() as u64,
        crc: crc32(&bomb_data),
        comp: bomb_comp.clone(),
    }]);

    let archive_policy = Policy::default_v13().with_ratio_scope(RatioScope::Archive);
    let bomb_out = apply(Request {
        source: Source::Bytes {
            path: None,
            data: &single_bomb,
        },
        policy: &archive_policy,
        dest: None,
    });
    assert!(matches!(bomb_out.verdict, Verdict::Rejected));
    assert_eq!(bomb_out.admission, AdmissionStatus::Denied);
    assert_eq!(bomb_out.view.findings[0].code, FindingCode::QuotaRatio);
    assert!(bomb_out.view.findings[0].detail.contains("archive total"));

    // Padded bomb: 64 KiB incompressible member + a member claiming >1032:1 expansion
    // where the overall archive ratio stays well below 100:1 (~32:1) must still be
    // refused by the 1,032 per-member sanity ceiling.
    let pad = pseudo_random_bytes(16 * 1024);
    let crafted_source = vec![0_u8; 512 * 1024];
    let crafted_comp = deflate_bytes(&crafted_source);
    let declared_crafted_uncomp = 2 * 1024 * 1024_u64;
    assert!(
        declared_crafted_uncomp > ARCHIVE_RATIO_MEMBER_CEILING * (crafted_comp.len() as u64),
        "expected > 1032:1 declared ratio (got {}:{})",
        declared_crafted_uncomp,
        crafted_comp.len()
    );
    let mut policy = archive_policy.clone();
    policy.max_ratio = Some(100);
    let mut big_pad = Vec::with_capacity(64 * 1024);
    while big_pad.len() < 64 * 1024 {
        big_pad.extend_from_slice(&pad);
    }
    let padded_bomb = build_zip32_custom(&[
        ZipSpec {
            name: "pad.bin",
            method: 0,
            declared_comp: big_pad.len() as u64,
            declared_uncomp: big_pad.len() as u64,
            crc: crc32(&big_pad),
            comp: big_pad,
        },
        ZipSpec {
            name: "crafted.bin",
            method: 8,
            declared_comp: crafted_comp.len() as u64,
            declared_uncomp: declared_crafted_uncomp,
            crc: crc32(&crafted_source),
            comp: crafted_comp,
        },
    ]);
    let ceiling_out = apply(Request {
        source: Source::Bytes {
            path: None,
            data: &padded_bomb,
        },
        policy: &policy,
        dest: None,
    });
    assert!(matches!(ceiling_out.verdict, Verdict::Rejected));
    assert_eq!(ceiling_out.view.findings[0].code, FindingCode::QuotaRatio);
    assert!(
        ceiling_out.view.findings[0]
            .detail
            .contains("per-member sanity ceiling")
    );
}

#[test]
fn archive_ratio_budget_enforces_streaming_bounds_zero_and_none() {
    let small = b"hello world hello world hello world".to_vec();
    let small_comp = deflate_bytes(&small);
    let zip_bytes = build_zip32_custom(&[ZipSpec {
        name: "a.txt",
        method: 8,
        declared_comp: small_comp.len() as u64,
        declared_uncomp: small.len() as u64,
        crc: crc32(&small),
        comp: small_comp,
    }]);

    let mut zero_ratio = Policy::default_v13().with_ratio_scope(RatioScope::Archive);
    zero_ratio.max_ratio = Some(0);
    let out_zero = apply(Request {
        source: Source::Bytes {
            path: None,
            data: &zip_bytes,
        },
        policy: &zero_ratio,
        dest: None,
    });
    assert!(matches!(out_zero.verdict, Verdict::Rejected));
    assert_eq!(out_zero.view.findings[0].code, FindingCode::QuotaRatio);

    let mut off_ratio = Policy::default_v13().with_ratio_scope(RatioScope::Archive);
    off_ratio.max_ratio = None;
    let out_off = apply(Request {
        source: Source::Bytes {
            path: None,
            data: &zip_bytes,
        },
        policy: &off_ratio,
        dest: None,
    });
    assert!(matches!(out_off.verdict, Verdict::Allowed { wrote: false }));

    let doc: PolicyDocumentV13 = serde_json::from_str(
        &serde_json::to_string(&Policy::default_v13().with_ratio_scope(RatioScope::Archive))
            .unwrap(),
    )
    .unwrap();
    let validated = doc.validate().unwrap();
    assert_eq!(validated.policy().ratio_scope(), RatioScope::Archive);
}

#[test]
fn archive_ratio_budget_preserves_tar_and_sevenz_behavior() {
    let archive_policy = Policy::default_v13().with_ratio_scope(RatioScope::Archive);
    let tar_out = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: b"not-a-tar",
            },
            policy: &archive_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_tar_interpretation_profile(sealr::TarInterpretationProfile::UstarPortableV1),
    );
    assert!(matches!(tar_out.verdict, Verdict::Rejected));
    assert_eq!(tar_out.view.findings[0].code, FindingCode::TarTruncated);

    let sevenz_out = apply_with_options(
        Request {
            source: Source::Bytes {
                path: None,
                data: &[0_u8; 32],
            },
            policy: &archive_policy,
            dest: None,
        },
        &ApplyOptions::new()
            .with_sevenz_interpretation_profile(sealr::SevenZInterpretationProfile::CopyPortableV1),
    );
    assert!(matches!(sevenz_out.verdict, Verdict::Rejected));
    assert_eq!(sevenz_out.view.findings[0].code, FindingCode::FormatMagic);
}
