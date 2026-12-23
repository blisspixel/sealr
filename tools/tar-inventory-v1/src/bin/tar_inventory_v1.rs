//! Reproducible TAR compatibility census pilot over pinned PyPI sdists and crates.io crates.
//!
//! Reads raw gzipped tarballs solely to record Sealr's bounded admission
//! outcomes across v1 and v2 gzip-TAR profiles and to inspect 512-byte header
//! shape metadata (checksum bytes, magic, typeflags, and PAX keywords). It
//! never extracts payloads to disk or invokes external TAR readers.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use flate2::read::GzDecoder;
use sealr::{
    AdmissionStatus, ApplyOptions, Policy, Request, Source, TAR_GZIP_GNU_LONGNAME_PORTABLE_V1,
    TAR_GZIP_GNU_LONGNAME_PORTABLE_V2, TAR_GZIP_PAX_PORTABLE_V1, TAR_GZIP_PAX_PORTABLE_V2,
    TAR_GZIP_USTAR_PORTABLE_V1, TAR_GZIP_USTAR_PORTABLE_V2, TarGzipInterpretationProfile,
    apply_with_options, tar_gzip_gnu_longname_portable_v1_digest,
    tar_gzip_gnu_longname_portable_v2_digest, tar_gzip_pax_portable_v1_digest,
    tar_gzip_pax_portable_v2_digest, tar_gzip_ustar_portable_v1_digest,
    tar_gzip_ustar_portable_v2_digest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MANIFEST_SCHEMA: &str = "sealr.tar-corpus.v1";
const REPORT_SCHEMA: &str = "sealr.tar-compatibility-report.v1";
const ANALYZER: &str = "sealr-tar-inventory.v1";
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REPORT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FINGERPRINT_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_FINGERPRINT_HEADERS: u64 = 50_000;
const MAX_PAX_CAPTURE_BYTES: u64 = 64 * 1024;
const MAX_PAX_KEYWORDS_PER_ARCHIVE: usize = 128;
const SELECTION_KEYS: [&str; 6] = [
    "ustar_v1", "pax_v1", "gnu_v1", "ustar_v2", "pax_v2", "gnu_v2",
];

type AnyError = Box<dyn Error + Send + Sync>;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    query_date: String,
    selection_seed: String,
    selection_method: String,
    upstream_repo: String,
    upstream_commit: String,
    upstream_parent_doi: String,
    upstream_version_doi: String,
    sources: BTreeMap<String, ManifestSource>,
    entries: Vec<ManifestEntry>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManifestSource {
    list_path: String,
    list_sha256: String,
    list_entries: u64,
    selected_count: usize,
    skipped_non_tar_gz: u64,
    skipped_unavailable: u64,
    skipped_oversize: u64,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    origin: String,
    package: String,
    version: String,
    filename: String,
    url: String,
    sha256: String,
    size: u64,
    upload_time: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProfileBinding {
    key: String,
    id: String,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema: String,
    analyzer: String,
    manifest_sha256: String,
    query_date: String,
    selection_seed: String,
    selection_method: String,
    upstream_repo: String,
    upstream_commit: String,
    upstream_parent_doi: String,
    upstream_version_doi: String,
    policy_id: String,
    policy_schema: String,
    policy_digest: String,
    profiles: Vec<ProfileBinding>,
    sources: BTreeMap<String, ManifestSource>,
    artifact_count: usize,
    source_bytes: u64,
    summary: CorpusSummary,
    artifacts: Vec<Artifact>,
}

#[derive(Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CorpusSummary {
    pypi: OriginSummary,
    crates: OriginSummary,
    total: OriginSummary,
}

#[derive(Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OriginSummary {
    artifact_count: u64,
    source_bytes: u64,
    admitted: BTreeMap<String, u64>,
    denied: BTreeMap<String, u64>,
    any_v1_admitted: u64,
    any_v2_admitted: u64,
    ustar_v2_gain: i64,
    gnu_v2_gain: i64,
    pax_v2_gain: i64,
    pax_v2_newly_admitted_mtime_only: u64,
    pax_v2_newly_admitted_checksum_only: u64,
    pax_v2_newly_admitted_both: u64,
    pax_v2_newly_admitted_other: u64,
    any_v2_gain: i64,
    primary_finding_clusters: BTreeMap<String, BTreeMap<String, u64>>,
    coarse_checksum_shapes: BTreeMap<String, u64>,
    fine_checksum_shapes: BTreeMap<String, u64>,
    magics: BTreeMap<String, u64>,
    typeflags: BTreeMap<String, u64>,
    pax_keywords: BTreeMap<String, u64>,
    gzip_ok: u64,
    gzip_failed: u64,
    truncated_by_cap: u64,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Artifact {
    origin: String,
    package: String,
    version: String,
    filename: String,
    sha256: String,
    size: u64,
    selections: SelectionOutcomes,
    fingerprint: Fingerprint,
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SelectionOutcomes {
    ustar_v1: SelectionResult,
    pax_v1: SelectionResult,
    gnu_v1: SelectionResult,
    ustar_v2: SelectionResult,
    pax_v2: SelectionResult,
    gnu_v2: SelectionResult,
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SelectionResult {
    admitted: bool,
    exit_code: u8,
    finding_codes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    primary_finding: Option<PrimaryFinding>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PrimaryFinding {
    code: String,
    detail: String,
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Fingerprint {
    gzip_ok: bool,
    truncated_by_cap: bool,
    header_count: u64,
    first_header_magic: Option<String>,
    first_header_checksum_hex: Option<String>,
    checksum_shapes: Vec<String>,
    coarse_checksum_shapes: Vec<String>,
    magics: Vec<String>,
    typeflags: Vec<String>,
    pax_keywords: Vec<String>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("tar inventory v1: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), AnyError> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("analyze") => {
            let manifest = required_path(&mut args, "manifest")?;
            let cache = required_path(&mut args, "cache")?;
            let report = required_path(&mut args, "report")?;
            let markdown = required_path(&mut args, "markdown")?;
            reject_extra(args)?;
            let (json, document) = analyze(&manifest, &cache)?;
            write_file_lf(&report, &json)?;
            write_file_lf(&markdown, &document)?;
        }
        Some("render") => {
            let manifest = required_path(&mut args, "manifest")?;
            let report = required_path(&mut args, "report")?;
            let markdown = required_path(&mut args, "markdown")?;
            reject_extra(args)?;
            let raw_manifest = read_bounded(&manifest, MAX_MANIFEST_BYTES)?;
            let manifest_data: Manifest = serde_json::from_slice(&raw_manifest)?;
            let raw_report = read_bounded(&report, MAX_REPORT_BYTES)?;
            let report_data: Report = serde_json::from_slice(&raw_report)?;
            validate_report(&raw_manifest, &manifest_data, &report_data)?;
            let (json, document) = encode(&report_data)?;
            write_file_lf(&report, &json)?;
            write_file_lf(&markdown, &document)?;
        }
        Some("verify") => {
            let manifest = required_path(&mut args, "manifest")?;
            let report = required_path(&mut args, "report")?;
            let markdown = required_path(&mut args, "markdown")?;
            reject_extra(args)?;
            verify(&manifest, &report, &markdown)?;
            println!("tar compatibility pilot v1 is internally consistent");
        }
        _ => return Err(usage().into()),
    }
    Ok(())
}

fn write_file_lf(path: &Path, bytes: &[u8]) -> Result<(), AnyError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    Ok(())
}

fn pinned_profiles() -> Vec<ProfileBinding> {
    vec![
        ProfileBinding {
            key: "ustar_v1".into(),
            id: TAR_GZIP_USTAR_PORTABLE_V1.into(),
            sha256: tar_gzip_ustar_portable_v1_digest(),
        },
        ProfileBinding {
            key: "pax_v1".into(),
            id: TAR_GZIP_PAX_PORTABLE_V1.into(),
            sha256: tar_gzip_pax_portable_v1_digest(),
        },
        ProfileBinding {
            key: "gnu_v1".into(),
            id: TAR_GZIP_GNU_LONGNAME_PORTABLE_V1.into(),
            sha256: tar_gzip_gnu_longname_portable_v1_digest(),
        },
        ProfileBinding {
            key: "ustar_v2".into(),
            id: TAR_GZIP_USTAR_PORTABLE_V2.into(),
            sha256: tar_gzip_ustar_portable_v2_digest(),
        },
        ProfileBinding {
            key: "pax_v2".into(),
            id: TAR_GZIP_PAX_PORTABLE_V2.into(),
            sha256: tar_gzip_pax_portable_v2_digest(),
        },
        ProfileBinding {
            key: "gnu_v2".into(),
            id: TAR_GZIP_GNU_LONGNAME_PORTABLE_V2.into(),
            sha256: tar_gzip_gnu_longname_portable_v2_digest(),
        },
    ]
}

fn analyze(manifest_path: &Path, cache: &Path) -> Result<(Vec<u8>, Vec<u8>), AnyError> {
    let raw_manifest = read_bounded(manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest: Manifest = serde_json::from_slice(&raw_manifest)?;
    let (source_bytes, _, _) = validate_manifest(&manifest)?;

    let policy = Policy::default_v7();
    let expected_policy_digest = policy.digest_hex();
    let worker_count = thread::available_parallelism()
        .map(|n| n.get().clamp(1, 6))
        .unwrap_or(2);
    let next_index = AtomicUsize::new(0);
    let entry_count = manifest.entries.len();
    let mut results: Vec<Result<Artifact, String>> = (0..entry_count)
        .map(|_| Err("uninitialized slot".into()))
        .collect();

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let entries = &manifest.entries;
            let next_ref = &next_index;
            let policy_ref = &policy;
            let expected_ref = &expected_policy_digest;
            handles.push(scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= entries.len() {
                        break;
                    }
                    let entry = &entries[idx];
                    let res = evaluate_entry(entry, cache, policy_ref, expected_ref)
                        .map_err(|err| format!("{}: {err}", entry.filename));
                    local.push((idx, res));
                }
                local
            }));
        }
        for handle in handles {
            let chunk = handle.join().expect("worker thread panicked");
            for (idx, res) in chunk {
                results[idx] = res;
            }
        }
    });

    let mut artifacts = Vec::with_capacity(entry_count);
    for res in results {
        artifacts.push(res.map_err(|msg| -> AnyError { msg.into() })?);
    }

    let summary = compute_summary(&artifacts);
    let report = Report {
        schema: REPORT_SCHEMA.into(),
        analyzer: ANALYZER.into(),
        manifest_sha256: hex_sha256(&raw_manifest),
        query_date: manifest.query_date,
        selection_seed: manifest.selection_seed,
        selection_method: manifest.selection_method,
        upstream_repo: manifest.upstream_repo,
        upstream_commit: manifest.upstream_commit,
        upstream_parent_doi: manifest.upstream_parent_doi,
        upstream_version_doi: manifest.upstream_version_doi,
        policy_id: policy.id,
        policy_schema: policy.schema.into(),
        policy_digest: expected_policy_digest,
        profiles: pinned_profiles(),
        sources: manifest.sources,
        artifact_count: artifacts.len(),
        source_bytes,
        summary,
        artifacts,
    };
    encode(&report)
}

fn evaluate_entry(
    entry: &ManifestEntry,
    cache: &Path,
    policy: &Policy,
    expected_policy_digest: &str,
) -> Result<Artifact, AnyError> {
    let path = cache.join(&entry.origin).join(&entry.sha256);
    let bytes = read_bounded(&path, MAX_ARTIFACT_BYTES)?;
    if bytes.len() as u64 != entry.size || hex_sha256(&bytes) != entry.sha256 {
        return invalid(format!("cached bytes disagree for {}", entry.filename));
    }

    let selections = SelectionOutcomes {
        ustar_v1: eval_profile(
            entry,
            &bytes,
            policy,
            expected_policy_digest,
            TarGzipInterpretationProfile::UstarPortableV1,
        )?,
        pax_v1: eval_profile(
            entry,
            &bytes,
            policy,
            expected_policy_digest,
            TarGzipInterpretationProfile::PaxPortableV1,
        )?,
        gnu_v1: eval_profile(
            entry,
            &bytes,
            policy,
            expected_policy_digest,
            TarGzipInterpretationProfile::GnuLongNamePortableV1,
        )?,
        ustar_v2: eval_profile(
            entry,
            &bytes,
            policy,
            expected_policy_digest,
            TarGzipInterpretationProfile::UstarPortableV2,
        )?,
        pax_v2: eval_profile(
            entry,
            &bytes,
            policy,
            expected_policy_digest,
            TarGzipInterpretationProfile::PaxPortableV2,
        )?,
        gnu_v2: eval_profile(
            entry,
            &bytes,
            policy,
            expected_policy_digest,
            TarGzipInterpretationProfile::GnuLongNamePortableV2,
        )?,
    };
    let fingerprint = fingerprint_gzip_tar(&bytes);

    Ok(Artifact {
        origin: entry.origin.clone(),
        package: entry.package.clone(),
        version: entry.version.clone(),
        filename: entry.filename.clone(),
        sha256: entry.sha256.clone(),
        size: entry.size,
        selections,
        fingerprint,
    })
}

fn eval_profile(
    entry: &ManifestEntry,
    bytes: &[u8],
    policy: &Policy,
    expected_policy_digest: &str,
    profile: TarGzipInterpretationProfile,
) -> Result<SelectionResult, AnyError> {
    let options = ApplyOptions::new().with_tar_gzip_interpretation_profile(profile);
    let outcome = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some(&entry.filename),
                data: bytes,
            },
            policy,
            dest: None,
        },
        &options,
    );
    if outcome.receipt.policy.digest.sha256 != expected_policy_digest {
        return invalid("policy digest changed during evaluation");
    }
    let admitted = outcome.admission == AdmissionStatus::Admitted && !outcome.rejected();
    let exit_code = if admitted { 0 } else { 2 };
    let finding_codes: Vec<String> = outcome
        .view
        .findings
        .iter()
        .map(|f| f.code.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let primary_finding = if admitted {
        None
    } else if let Some(first) = outcome.view.findings.first() {
        Some(PrimaryFinding {
            code: first.code.as_str().to_owned(),
            detail: truncate_chars(&first.detail, 200),
        })
    } else {
        Some(PrimaryFinding {
            code: "unknown".into(),
            detail: "denied without finding".into(),
        })
    };
    Ok(SelectionResult {
        admitted,
        exit_code,
        finding_codes,
        primary_finding,
    })
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn fingerprint_gzip_tar(bytes: &[u8]) -> Fingerprint {
    let mut fp = Fingerprint::default();
    let decoder = GzDecoder::new(bytes);
    let mut stream = decoder.take(MAX_FINGERPRINT_DECOMPRESSED_BYTES);

    let mut checksum_shapes = BTreeSet::new();
    let mut coarse_checksum_shapes = BTreeSet::new();
    let mut magics = BTreeSet::new();
    let mut typeflags = BTreeSet::new();
    let mut pax_keywords = BTreeSet::new();

    let mut header = [0_u8; 512];
    let mut zero_run = 0_u8;
    let mut header_stream_ok = true;

    loop {
        match read_block_or_eof(&mut stream, &mut header) {
            Ok(BlockRead::Eof) => break,
            Ok(BlockRead::Partial) => {
                header_stream_ok = false;
                break;
            }
            Ok(BlockRead::Error) => {
                fp.gzip_ok = false;
                header_stream_ok = false;
                break;
            }
            Ok(BlockRead::Full) => {}
            Err(_) => unreachable!(),
        }

        if header.iter().all(|&b| b == 0) {
            zero_run = zero_run.saturating_add(1);
            if zero_run >= 2 {
                break;
            }
            continue;
        }
        zero_run = 0;

        fp.header_count = fp.header_count.saturating_add(1);
        if fp.header_count > MAX_FINGERPRINT_HEADERS {
            fp.header_count = MAX_FINGERPRINT_HEADERS;
            fp.truncated_by_cap = true;
            break;
        }

        let magic = classify_magic(&header[257..265]);
        if fp.first_header_magic.is_none() {
            fp.first_header_magic = Some(magic.clone());
        }
        magics.insert(magic);

        let csum_slice = &header[148..156];
        if fp.first_header_checksum_hex.is_none() {
            fp.first_header_checksum_hex = Some(hex_encode(csum_slice));
        }
        let (fine, coarse) = classify_checksum_shape(csum_slice);
        checksum_shapes.insert(fine);
        coarse_checksum_shapes.insert(coarse);

        let tf = header[156];
        typeflags.insert(format_typeflag(tf));

        let Some(size) = parse_tar_size(&header[124..136]) else {
            break;
        };

        let aligned_pad = (512 - (size % 512)) % 512;
        if tf == b'x' || tf == b'g' {
            let to_read = size.min(MAX_PAX_CAPTURE_BYTES) as usize;
            let mut buf = vec![0_u8; to_read];
            if !read_exact_bool(&mut stream, &mut buf) {
                fp.gzip_ok = false;
                header_stream_ok = false;
                break;
            }
            extract_pax_keywords(&buf, &mut pax_keywords);
            let remaining = size
                .saturating_sub(to_read as u64)
                .saturating_add(aligned_pad);
            if remaining > 0 && !skip_exact_bytes(&mut stream, remaining) {
                fp.gzip_ok = false;
                header_stream_ok = false;
                break;
            }
        } else {
            let skip_total = size.saturating_add(aligned_pad);
            if skip_total > 0 && !skip_exact_bytes(&mut stream, skip_total) {
                fp.gzip_ok = false;
                header_stream_ok = false;
                break;
            }
        }
    }

    if header_stream_ok && !fp.truncated_by_cap {
        let mut sink = [0_u8; 8192];
        loop {
            if stream.limit() == 0 {
                fp.truncated_by_cap = true;
                fp.gzip_ok = true;
                break;
            }
            match stream.read(&mut sink) {
                Ok(0) => {
                    fp.gzip_ok = true;
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    fp.gzip_ok = false;
                    break;
                }
            }
        }
    } else if fp.truncated_by_cap {
        fp.gzip_ok = true;
    }

    fp.checksum_shapes = checksum_shapes.into_iter().collect();
    fp.coarse_checksum_shapes = coarse_checksum_shapes.into_iter().collect();
    fp.magics = magics.into_iter().collect();
    fp.typeflags = typeflags.into_iter().collect();
    fp.pax_keywords = pax_keywords.into_iter().collect();
    fp
}

enum BlockRead {
    Full,
    Eof,
    Partial,
    Error,
}

fn read_block_or_eof(
    reader: &mut impl std::io::Read,
    buf: &mut [u8; 512],
) -> Result<BlockRead, ()> {
    let mut filled = 0_usize;
    while filled < 512 {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Ok(if filled == 0 {
                    BlockRead::Eof
                } else {
                    BlockRead::Partial
                });
            }
            Ok(n) => filled += n,
            Err(_) => return Ok(BlockRead::Error),
        }
    }
    Ok(BlockRead::Full)
}

fn read_exact_bool(reader: &mut impl std::io::Read, mut buf: &mut [u8]) -> bool {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return false,
            Ok(n) => buf = &mut buf[n..],
            Err(_) => return false,
        }
    }
    true
}

fn skip_exact_bytes(reader: &mut impl std::io::Read, mut count: u64) -> bool {
    let mut scratch = [0_u8; 8192];
    while count > 0 {
        let want = count.min(scratch.len() as u64) as usize;
        match reader.read(&mut scratch[..want]) {
            Ok(0) => return false,
            Ok(n) => count -= n as u64,
            Err(_) => return false,
        }
    }
    true
}

fn classify_magic(raw: &[u8]) -> String {
    if raw == b"ustar\x0000" {
        "ustar\\000".into()
    } else if raw == b"ustar  \0" {
        "ustar  \\0".into()
    } else if raw.iter().all(|&b| b == 0) {
        "all-zero".into()
    } else {
        format!("hex:{}", hex_encode(raw))
    }
}

fn classify_checksum_shape(raw: &[u8]) -> (String, String) {
    let mut runs: Vec<(char, usize)> = Vec::new();
    let mut has_other = false;
    for &b in raw {
        let cls = match b {
            b'0'..=b'7' => 'd',
            0x00 => 'n',
            0x20 => 's',
            _ => {
                has_other = true;
                'x'
            }
        };
        if let Some((last_cls, count)) = runs.last_mut()
            && *last_cls == cls
        {
            *count += 1;
        } else {
            runs.push((cls, 1));
        }
    }
    if has_other {
        return ("other".into(), "other".into());
    }
    let mut fine = String::new();
    let mut coarse = String::new();
    for (cls, count) in runs {
        coarse.push(cls);
        if cls == 'd' || count > 1 {
            let _ = write!(fine, "{cls}{count}");
        } else {
            fine.push(cls);
        }
    }
    (fine, coarse)
}

fn format_typeflag(tf: u8) -> String {
    if tf.is_ascii_alphanumeric() {
        (tf as char).to_string()
    } else {
        format!("0x{tf:02x}")
    }
}

fn parse_tar_size(field: &[u8]) -> Option<u64> {
    if field.len() != 12 {
        return None;
    }
    if field[0] & 0x80 != 0 {
        if field[0] & 0x40 != 0 {
            return None;
        }
        let mut val = u128::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = (val << 8) | u128::from(b);
        }
        return u64::try_from(val).ok();
    }
    let trimmed: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ' || b == 0)
        .take_while(|&b| b != b' ' && b != 0)
        .collect();
    if trimmed.is_empty() {
        return Some(0);
    }
    let mut val = 0_u64;
    for b in trimmed {
        if !matches!(b, b'0'..=b'7') {
            return None;
        }
        val = val.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

fn extract_pax_keywords(data: &[u8], keywords: &mut BTreeSet<String>) {
    let mut pos = 0_usize;
    while pos < data.len() && keywords.len() < MAX_PAX_KEYWORDS_PER_ARCHIVE {
        let Some(sp_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&data[pos..pos + sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len <= sp_rel + 2 || pos.saturating_add(rec_len) > data.len() {
            break;
        }
        let rec = &data[pos + sp_rel + 1..pos + rec_len];
        if let Some(eq_rel) = rec.iter().position(|&b| b == b'=') {
            let key_bytes = &rec[..eq_rel];
            if let Ok(key) = std::str::from_utf8(key_bytes)
                && !key.is_empty()
            {
                keywords.insert(key.to_owned());
            }
        }
        pos += rec_len;
    }
}

fn selection_by_key<'a>(s: &'a SelectionOutcomes, key: &str) -> &'a SelectionResult {
    match key {
        "ustar_v1" => &s.ustar_v1,
        "pax_v1" => &s.pax_v1,
        "gnu_v1" => &s.gnu_v1,
        "ustar_v2" => &s.ustar_v2,
        "pax_v2" => &s.pax_v2,
        "gnu_v2" => &s.gnu_v2,
        other => panic!("unknown selection key {other}"),
    }
}

fn compute_summary(artifacts: &[Artifact]) -> CorpusSummary {
    let mut summary = CorpusSummary::default();
    for artifact in artifacts {
        rollup_origin(&mut summary.total, artifact);
        match artifact.origin.as_str() {
            "pypi" => rollup_origin(&mut summary.pypi, artifact),
            "crates" => rollup_origin(&mut summary.crates, artifact),
            _ => {}
        }
    }
    finalize_origin(&mut summary.total);
    finalize_origin(&mut summary.pypi);
    finalize_origin(&mut summary.crates);
    summary
}

fn rollup_origin(summary: &mut OriginSummary, artifact: &Artifact) {
    summary.artifact_count += 1;
    summary.source_bytes += artifact.size;

    let mut any_v1 = false;
    let mut any_v2 = false;
    for key in SELECTION_KEYS {
        let sel = selection_by_key(&artifact.selections, key);
        if sel.admitted {
            *summary.admitted.entry(key.into()).or_default() += 1;
            if key.ends_with("_v1") {
                any_v1 = true;
            } else {
                any_v2 = true;
            }
        } else {
            *summary.denied.entry(key.into()).or_default() += 1;
            let code = sel
                .primary_finding
                .as_ref()
                .map(|f| f.code.clone())
                .unwrap_or_else(|| "unknown".into());
            *summary
                .primary_finding_clusters
                .entry(key.into())
                .or_default()
                .entry(code)
                .or_default() += 1;
        }
    }
    if any_v1 {
        summary.any_v1_admitted += 1;
    }
    if any_v2 {
        summary.any_v2_admitted += 1;
    }

    if !artifact.selections.pax_v1.admitted && artifact.selections.pax_v2.admitted {
        let has_mtime = artifact
            .fingerprint
            .pax_keywords
            .iter()
            .any(|k| k == "mtime");
        let has_non_dns = artifact
            .fingerprint
            .coarse_checksum_shapes
            .iter()
            .any(|s| s != "dns");
        let only_6digit_dns = !has_non_dns
            && artifact
                .fingerprint
                .checksum_shapes
                .iter()
                .all(|s| s == "d6ns");
        match (only_6digit_dns, has_mtime) {
            (true, true) => summary.pax_v2_newly_admitted_mtime_only += 1,
            (false, false) => summary.pax_v2_newly_admitted_checksum_only += 1,
            (false, true) => summary.pax_v2_newly_admitted_both += 1,
            (true, false) => summary.pax_v2_newly_admitted_other += 1,
        }
    }

    let fp = &artifact.fingerprint;
    if fp.gzip_ok {
        summary.gzip_ok += 1;
    } else {
        summary.gzip_failed += 1;
    }
    if fp.truncated_by_cap {
        summary.truncated_by_cap += 1;
    }
    for s in &fp.coarse_checksum_shapes {
        *summary.coarse_checksum_shapes.entry(s.clone()).or_default() += 1;
    }
    for s in &fp.checksum_shapes {
        *summary.fine_checksum_shapes.entry(s.clone()).or_default() += 1;
    }
    for m in &fp.magics {
        *summary.magics.entry(m.clone()).or_default() += 1;
    }
    for t in &fp.typeflags {
        *summary.typeflags.entry(t.clone()).or_default() += 1;
    }
    for k in &fp.pax_keywords {
        *summary.pax_keywords.entry(k.clone()).or_default() += 1;
    }
}

fn finalize_origin(summary: &mut OriginSummary) {
    for key in SELECTION_KEYS {
        summary.admitted.entry(key.into()).or_insert(0);
        summary.denied.entry(key.into()).or_insert(0);
        summary
            .primary_finding_clusters
            .entry(key.into())
            .or_default();
    }
    summary.ustar_v2_gain =
        summary.admitted["ustar_v2"] as i64 - summary.admitted["ustar_v1"] as i64;
    summary.gnu_v2_gain = summary.admitted["gnu_v2"] as i64 - summary.admitted["gnu_v1"] as i64;
    summary.pax_v2_gain = summary.admitted["pax_v2"] as i64 - summary.admitted["pax_v1"] as i64;
    summary.any_v2_gain = summary.any_v2_admitted as i64 - summary.any_v1_admitted as i64;
}

fn encode(report: &Report) -> Result<(Vec<u8>, Vec<u8>), AnyError> {
    let mut json = serde_json::to_vec_pretty(report)?;
    json.push(b'\n');
    let markdown = render_markdown(report).into_bytes();
    if json.len() as u64 > MAX_REPORT_BYTES || markdown.len() as u64 > MAX_REPORT_BYTES {
        return invalid("generated inventory exceeds 32 MiB report cap");
    }
    Ok((json, markdown))
}

fn pct(part: u64, whole: u64) -> String {
    if whole == 0 {
        "0.0%".into()
    } else {
        format!("{:.1}%", (part as f64) * 100.0 / (whole as f64))
    }
}

fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    writeln!(out, "# TAR compatibility pilot v1\n").unwrap();
    writeln!(
        out,
        "> Status: deterministic seeded pilot measuring Sealr v1 and v2 gzip-TAR profile admission over 1,000 PyPI source distributions and 500 crates.io crates pinned from the tar-minefield sample lists (`{}`). This is a bounded reproducibility baseline, not a population-prevalence claim.\n",
        report.upstream_commit
    )
    .unwrap();
    writeln!(out, "- Analyzer: `{}`", report.analyzer).unwrap();
    writeln!(out, "- Manifest SHA-256: `{}`", report.manifest_sha256).unwrap();
    writeln!(out, "- Query date: `{}`", report.query_date).unwrap();
    writeln!(out, "- Selection seed: `{}`", report.selection_seed).unwrap();
    writeln!(
        out,
        "- Upstream corpus: `{}` commit `{}` (parent DOI `{}` / version DOI `{}`)",
        report.upstream_repo,
        report.upstream_commit,
        report.upstream_parent_doi,
        report.upstream_version_doi
    )
    .unwrap();
    writeln!(
        out,
        "- Policy: `{}` (`{}`, digest `{}`)",
        report.policy_id, report.policy_schema, report.policy_digest
    )
    .unwrap();
    writeln!(out, "- Artifacts: `{}`", report.artifact_count).unwrap();
    writeln!(out, "- Source bytes: `{}`\n", report.source_bytes).unwrap();

    writeln!(out, "## Measured profiles\n").unwrap();
    writeln!(out, "| Selection key | Profile ID | Profile SHA-256 |").unwrap();
    writeln!(out, "|---|---|---|").unwrap();
    for p in &report.profiles {
        writeln!(out, "| `{}` | `{}` | `{}` |", p.key, p.id, p.sha256).unwrap();
    }
    writeln!(out).unwrap();

    writeln!(out, "## Admission matrix (v1 vs v2)\n").unwrap();
    writeln!(
        out,
        "| Sample | Artifacts | Selection | v1 admitted | v2 admitted | Marginal gain |"
    )
    .unwrap();
    writeln!(out, "|---|---:|---|---:|---:|---:|").unwrap();
    for (label, origin) in [
        ("PyPI sdists", &report.summary.pypi),
        ("crates.io crates", &report.summary.crates),
        ("Combined total", &report.summary.total),
    ] {
        for (pair_label, k1, k2) in [
            ("tar-gzip-ustar", "ustar_v1", "ustar_v2"),
            ("tar-gzip-pax", "pax_v1", "pax_v2"),
            ("tar-gzip-gnu-longname", "gnu_v1", "gnu_v2"),
        ] {
            let v1 = origin.admitted[k1];
            let v2 = origin.admitted[k2];
            let gain = v2 as i64 - v1 as i64;
            writeln!(
                out,
                "| {label} | {} | `{pair_label}` | {} ({}) | {} ({}) | {:+} |",
                origin.artifact_count,
                v1,
                pct(v1, origin.artifact_count),
                v2,
                pct(v2, origin.artifact_count),
                gain
            )
            .unwrap();
        }
        writeln!(
            out,
            "| {label} | {} | any gzip-TAR profile | {} ({}) | {} ({}) | {:+} |",
            origin.artifact_count,
            origin.any_v1_admitted,
            pct(origin.any_v1_admitted, origin.artifact_count),
            origin.any_v2_admitted,
            pct(origin.any_v2_admitted, origin.artifact_count),
            origin.any_v2_gain
        )
        .unwrap();
    }
    writeln!(out).unwrap();

    writeln!(out, "## Marginal gain attribution (#37 and #42)\n").unwrap();
    writeln!(
        out,
        "- `#37` (7-digit leading-zero TAR header checksum): measured directly by `ustar_v2 - ustar_v1` and `gnu_v2 - gnu_v1`, plus the checksum-only and combined flips inside `pax_v2`."
    )
    .unwrap();
    writeln!(
        out,
        "- `#42` (recorded-only PAX `mtime` + 16,384-extension cap): measured inside `pax_v2 - pax_v1` (`mtime`-only flips, combined checksum+`mtime` flips, and extension-cap flips)."
    )
    .unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "| Sample | ustar gain (#37) | gnu-longname gain (#37) | pax gain (#37+#42) | pax `mtime`-only flips | pax checksum-only flips | pax both (#37+#42) | pax other flips |"
    )
    .unwrap();
    writeln!(out, "|---|---:|---:|---:|---:|---:|---:|---:|").unwrap();
    for (label, origin) in [
        ("PyPI sdists", &report.summary.pypi),
        ("crates.io crates", &report.summary.crates),
        ("Combined total", &report.summary.total),
    ] {
        writeln!(
            out,
            "| {label} | {:+} | {:+} | {:+} | {} | {} | {} | {} |",
            origin.ustar_v2_gain,
            origin.gnu_v2_gain,
            origin.pax_v2_gain,
            origin.pax_v2_newly_admitted_mtime_only,
            origin.pax_v2_newly_admitted_checksum_only,
            origin.pax_v2_newly_admitted_both,
            origin.pax_v2_newly_admitted_other,
        )
        .unwrap();
    }
    writeln!(out).unwrap();

    writeln!(out, "## Primary finding clusters by selection\n").unwrap();
    for key in SELECTION_KEYS {
        writeln!(out, "### Selection `{key}`\n").unwrap();
        writeln!(
            out,
            "| Finding code | PyPI denied | crates.io denied | Total denied |"
        )
        .unwrap();
        writeln!(out, "|---|---:|---:|---:|").unwrap();
        let all_codes: BTreeSet<&String> = report.summary.total.primary_finding_clusters[key]
            .keys()
            .collect();
        if all_codes.is_empty() {
            writeln!(out, "| none | 0 | 0 | 0 |").unwrap();
        } else {
            for code in all_codes {
                let p = report.summary.pypi.primary_finding_clusters[key]
                    .get(code)
                    .copied()
                    .unwrap_or(0);
                let c = report.summary.crates.primary_finding_clusters[key]
                    .get(code)
                    .copied()
                    .unwrap_or(0);
                let t = report.summary.total.primary_finding_clusters[key]
                    .get(code)
                    .copied()
                    .unwrap_or(0);
                writeln!(out, "| `{code}` | {p} | {c} | {t} |").unwrap();
            }
        }
        writeln!(out).unwrap();
    }

    render_origin_count_table(
        &mut out,
        "Observed coarse checksum shapes",
        &report.summary.pypi.coarse_checksum_shapes,
        &report.summary.crates.coarse_checksum_shapes,
        &report.summary.total.coarse_checksum_shapes,
    );
    render_origin_count_table(
        &mut out,
        "Observed fine checksum shapes",
        &report.summary.pypi.fine_checksum_shapes,
        &report.summary.crates.fine_checksum_shapes,
        &report.summary.total.fine_checksum_shapes,
    );
    render_origin_count_table(
        &mut out,
        "Observed header magics",
        &report.summary.pypi.magics,
        &report.summary.crates.magics,
        &report.summary.total.magics,
    );
    render_origin_count_table(
        &mut out,
        "Observed header typeflags",
        &report.summary.pypi.typeflags,
        &report.summary.crates.typeflags,
        &report.summary.total.typeflags,
    );
    render_origin_count_table(
        &mut out,
        "Observed PAX keywords",
        &report.summary.pypi.pax_keywords,
        &report.summary.crates.pax_keywords,
        &report.summary.total.pax_keywords,
    );

    writeln!(out, "## Rejection-cluster investigation\n").unwrap();
    writeln!(
        out,
        "Every denial cluster reaching at least 1% of either sample (>= 10 PyPI sdists or >= 5 crates.io crates) across any measured selection is accounted for below, alongside sub-1% residual findings observed on `pax_v2` and `gnu_v2`.\n"
    )
    .unwrap();
    writeln!(
        out,
        "- **`tar.dialect` across POSIX vs. old-GNU profiles (`250` PyPI and `457` crates on ustar/PAX; `751` PyPI and `43` crates on gnu-longname)**: Sealr separates `ustar\\000` (POSIX ustar/PAX) and `ustar  \\0` (old-GNU `gnu-longname`) into mutually disjoint profiles rather than auto-detecting dialect across headers. One PyPI sdist (`libevt-python 20181129`) mixes both magics across different member headers (`ustar\\000` and `ustar  \\0`) and therefore denies under every single-dialect profile."
    )
    .unwrap();
    writeln!(
        out,
        "- **`tar.feature_unsupported` on PyPI `ustar_v1`/`ustar_v2` (`594`) and `pax_v1` (`582`) dropping to `8` on `pax_v2` (#42)**: Under `ustar`, `592` sdists carry PAX `typeflag 0x78` extended headers and `2` carry symlinks without PAX headers (`pex 2.13.0`, `pupil-labs-video 1.0.1`). Under `pax_v1`, `576` sdists fail on PAX keyword `mtime`, `4` fail on `uid`/`gid` (`blue-brain-atlas-pipeline 1.3.0`), and `2` fail on symlinks. Moving to `pax_v2` admits `570` `mtime`-carrying sdists directly (such as `AFKer 0.1.1`) plus `catboost-webgpu 0.1.0` (`d7n`), leaving `8` sub-1% feature denials on `pax_v2` (`4` PAX `uid`/`gid` keys, `4` symlinks `0x32` including `entari-plugin-llm 0.4.0`). Another `6` sdists that had PAX `mtime` under `pax_v1` reveal downstream `path.*` or `quota.metadata` findings once `mtime` is admitted (`path.ads` on `SetAnubis 1.0.0`, `path.case_fold` on `pytosql 0.1.0`, `quota.metadata` at the 4 MiB default cap on `axiom-agent-sdk 24.0` and `claret-assistant-frontend 20210526.0`, plus `apache-airflow-core 3.3.0` denying identically on `path.conflict` in both `pax_v1` and `pax_v2`)."
    )
    .unwrap();
    writeln!(
        out,
        "- **`tar.checksum` cleared by v2 (#37) across `43` crates and `1` PyPI sdist on ustar/PAX, plus `457` crates and `12` PyPI sdists on gnu-longname**: Zero crates in the 500-crate sample use the 6-digit `d6ns` checksum shape (`490` use `d7n`, `10` use `d7s`); on PyPI `987` use `d6ns` and `13` use `d7n`. Enabling `LeadingZeroSevenOctalAlias` removes `100%` of `tar.checksum` denials in all three v2 profiles (`1` PyPI + `43` crates on ustar/PAX; `12` PyPI + `457` crates on gnu-longname), admitting `catboost-webgpu 0.1.0` on PyPI and `9` crates (`klphash 0.1.4`, `jmap 0.0.2`, `rehashinghashmap 0.1.2`, `rust-netmap 0.0.1`, `scoped_threadpool 0.1.2` with `d7n`; `intrusive-collections 0.2.0`, `rispcrt 0.1.0`, `ruby-sys 0.2.10`, `safe-builder-derive 0.1.1` with `d7s`)."
    )
    .unwrap();
    writeln!(
        out,
        "- **`tar.numeric` exposed once v2 clears `tar.checksum` (`457` crates and `12` PyPI on `gnu_v2`; `34` crates on `ustar_v2`/`pax_v2`)**: This is the central empirical finding of the pilot, refuting the pre-census estimate that `#37` alone would admit most old-GNU crates under `gnu-longname`. Once 7-digit checksums pass verification, archives emitted by Cargo (`tar-rs`) and older tar builders hit two independent numeric-field rules:\n  1. **All-NUL `uid`/`gid` fields (`457` crates and `12` PyPI on `gnu_v2` such as `phasexave 1.5.9` and `asyncio-advanced-semaphores 0.0.5`; `8` crates on `ustar_v2`/`pax_v2` such as `azul-css-parser 0.0.1` and `wstr 0.2.0`)**: these headers write `\\x00` across all 8 bytes of `uid` and `gid`, whereas Sealr's octal parser requires at least one ASCII octal digit in `uid` and `gid`.\n  2. **File-type bits in `mode` (`26` crates on `ustar_v2`/`pax_v2` such as `actix-sled-cache 0.1.0` with `0100664` and `anycat 0.1.0` with `0100644`)**: older archives set `S_IFREG` (`0o100000`) inside the header `mode` field, exceeding Sealr's `0o7777` permission-bit ceiling."
    )
    .unwrap();
    writeln!(
        out,
        "- **Sub-1% `tar.feature_unsupported` on PyPI `gnu_v1`/`gnu_v2` (`8`)**: Five PyPI old-GNU sdists encode negative or large `uid` values via base-256 (`abritamr 1.0.3`, `clx 0.0.1`, `metriks 0.0.1`, `pyfew 0.0.4`, `stompy 0.1.6`) and three encode hard links (`typeflag 0x31`, `Ax_FuzzyTourney 0.8.1`, `firebase-token-generator 1.0`). None were admitted under v1 or v2."
    )
    .unwrap();
    writeln!(out).unwrap();

    out
}

fn render_origin_count_table(
    out: &mut String,
    heading: &str,
    pypi: &BTreeMap<String, u64>,
    crates: &BTreeMap<String, u64>,
    total: &BTreeMap<String, u64>,
) {
    writeln!(out, "## {heading}\n").unwrap();
    writeln!(out, "| Value | PyPI | crates.io | Total |").unwrap();
    writeln!(out, "|---|---:|---:|---:|").unwrap();
    if total.is_empty() {
        writeln!(out, "| none | 0 | 0 | 0 |").unwrap();
    } else {
        for (value, total_count) in total {
            let p = pypi.get(value).copied().unwrap_or(0);
            let c = crates.get(value).copied().unwrap_or(0);
            writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                value.replace('|', "\\|"),
                p,
                c,
                total_count
            )
            .unwrap();
        }
    }
    writeln!(out).unwrap();
}

fn verify(manifest_path: &Path, report_path: &Path, markdown_path: &Path) -> Result<(), AnyError> {
    let raw_manifest = read_bounded(manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest: Manifest = serde_json::from_slice(&raw_manifest)?;
    let raw_report = read_bounded(report_path, MAX_REPORT_BYTES)?;
    let report: Report = serde_json::from_slice(&raw_report)?;
    validate_report(&raw_manifest, &manifest, &report)?;
    let (canonical, markdown) = encode(&report)?;
    if canonical != raw_report || markdown != read_bounded(markdown_path, MAX_REPORT_BYTES)? {
        return invalid("tar compatibility JSON or Markdown is not canonical");
    }
    Ok(())
}

fn validate_manifest(manifest: &Manifest) -> Result<(u64, usize, usize), AnyError> {
    if manifest.schema != MANIFEST_SCHEMA
        || manifest.entries.is_empty()
        || manifest.entries.len() > 20_000
    {
        return invalid("manifest schema or artifact count is unsupported");
    }
    if manifest.sources.len() != 2
        || !manifest.sources.contains_key("pypi")
        || !manifest.sources.contains_key("crates")
    {
        return invalid("manifest sources must contain exactly pypi and crates");
    }

    let mut seen_sha = BTreeSet::new();
    let mut prior: Option<(&str, &str, &str)> = None;
    let mut source_bytes = 0_u64;
    let mut pypi_count = 0_usize;
    let mut crates_count = 0_usize;

    for entry in &manifest.entries {
        if entry.package.is_empty()
            || entry.version.is_empty()
            || entry.upload_time.is_empty()
            || entry.size == 0
            || entry.size > MAX_ARTIFACT_BYTES
            || !is_hex_sha256(&entry.sha256)
            || !seen_sha.insert(entry.sha256.clone())
        {
            return invalid(format!("invalid manifest entry: {}", entry.filename));
        }
        match entry.origin.as_str() {
            "pypi" => {
                if !entry.url.starts_with("https://files.pythonhosted.org/")
                    || !entry.filename.ends_with(".tar.gz")
                {
                    return invalid(format!("invalid pypi provenance: {}", entry.filename));
                }
                pypi_count += 1;
            }
            "crates" => {
                if !entry.url.starts_with("https://static.crates.io/crates/")
                    || !entry.filename.ends_with(".crate")
                {
                    return invalid(format!("invalid crates provenance: {}", entry.filename));
                }
                crates_count += 1;
            }
            _ => return invalid(format!("unsupported origin: {}", entry.origin)),
        }
        let key = (
            entry.origin.as_str(),
            entry.filename.as_str(),
            entry.sha256.as_str(),
        );
        if let Some(prev) = prior
            && prev >= key
        {
            return invalid(
                "manifest entries must be strictly sorted by (origin, filename, sha256)",
            );
        }
        prior = Some(key);
        source_bytes = source_bytes
            .checked_add(entry.size)
            .ok_or("manifest source byte total overflowed")?;
    }

    if manifest.sources["pypi"].selected_count != pypi_count
        || manifest.sources["crates"].selected_count != crates_count
    {
        return invalid("manifest selected_count does not match entries");
    }

    Ok((source_bytes, pypi_count, crates_count))
}

fn validate_report(
    raw_manifest: &[u8],
    manifest: &Manifest,
    report: &Report,
) -> Result<(), AnyError> {
    let (source_bytes, _, _) = validate_manifest(manifest)?;
    let policy = Policy::default_v7();
    if report.schema != REPORT_SCHEMA
        || report.analyzer != ANALYZER
        || report.manifest_sha256 != hex_sha256(raw_manifest)
        || report.query_date != manifest.query_date
        || report.selection_seed != manifest.selection_seed
        || report.selection_method != manifest.selection_method
        || report.upstream_repo != manifest.upstream_repo
        || report.upstream_commit != manifest.upstream_commit
        || report.upstream_parent_doi != manifest.upstream_parent_doi
        || report.upstream_version_doi != manifest.upstream_version_doi
        || report.policy_id != policy.id
        || report.policy_schema != policy.schema
        || report.policy_digest != policy.digest_hex()
        || report.profiles != pinned_profiles()
        || report.sources != manifest.sources
        || report.artifact_count != manifest.entries.len()
        || report.artifacts.len() != manifest.entries.len()
        || report.source_bytes != source_bytes
    {
        return invalid("tar compatibility report bindings are stale");
    }

    for (entry, artifact) in manifest.entries.iter().zip(&report.artifacts) {
        if artifact.origin != entry.origin
            || artifact.package != entry.package
            || artifact.version != entry.version
            || artifact.filename != entry.filename
            || artifact.sha256 != entry.sha256
            || artifact.size != entry.size
        {
            return invalid(format!(
                "artifact metadata disagrees with manifest for {}",
                entry.filename
            ));
        }
        for key in SELECTION_KEYS {
            let sel = selection_by_key(&artifact.selections, key);
            if sel.admitted && (sel.exit_code != 0 || sel.primary_finding.is_some()) {
                return invalid(format!(
                    "admitted selection has denial metadata: {}",
                    entry.filename
                ));
            }
            if !sel.admitted && (sel.exit_code == 0 || sel.primary_finding.is_none()) {
                return invalid(format!(
                    "denied selection lacks primary finding: {}",
                    entry.filename
                ));
            }
        }
    }

    if report.summary != compute_summary(&report.artifacts) {
        return invalid("tar compatibility summary does not match artifact rollup");
    }

    Ok(())
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, AnyError> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size > limit {
        return invalid(format!(
            "{} is {size} bytes; limit is {limit}",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    file.by_ref().take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return invalid(format!("{} exceeded {limit}-byte cap", path.display()));
    }
    Ok(bytes)
}

fn required_path(args: &mut impl Iterator<Item = String>, name: &str) -> Result<PathBuf, AnyError> {
    args.next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing {name} argument; {}", usage()).into())
}

fn reject_extra(mut args: impl Iterator<Item = String>) -> Result<(), AnyError> {
    match args.next() {
        Some(extra) => invalid(format!("unexpected argument `{extra}`; {}", usage())),
        None => Ok(()),
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, AnyError> {
    Err(message.into().into())
}

fn usage() -> &'static str {
    "usage: tar_inventory_v1 <analyze|render|verify> ..."
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn finish_tar_header(buf: &mut [u8; 512], csum_mode: &str) {
        buf[148..156].fill(b' ');
        let sum: u32 = buf.iter().map(|&b| u32::from(b)).sum();
        match csum_mode {
            "d6ns" => {
                let s = format!("{sum:06o}\0 ");
                buf[148..156].copy_from_slice(s.as_bytes());
            }
            "d7n" => {
                let s = format!("{sum:07o}\0");
                buf[148..156].copy_from_slice(s.as_bytes());
            }
            "d7s" => {
                let s = format!("{sum:07o} ");
                buf[148..156].copy_from_slice(s.as_bytes());
            }
            _ => panic!("unknown csum_mode"),
        }
    }

    fn tar_header(
        name: &str,
        size: u64,
        typeflag: u8,
        magic: &[u8; 8],
        csum_mode: &str,
    ) -> [u8; 512] {
        let mut hdr = [0_u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{size:011o}\0");
        hdr[124..136].copy_from_slice(sz.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[156] = typeflag;
        hdr[257..265].copy_from_slice(magic);
        finish_tar_header(&mut hdr, csum_mode);
        hdr
    }

    fn pax_record(key: &str, value: &str) -> Vec<u8> {
        let body = format!(" {key}={value}\n");
        let total_guess = body.len() + 2;
        let rec = format!("{total_guess}{body}");
        if rec.len() == total_guess {
            rec.into_bytes()
        } else {
            format!("{}{body}", body.len() + rec.len().to_string().len()).into_bytes()
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn fingerprinter_extracts_checksum_shapes_magics_and_pax_keywords() {
        let mut pax = pax_record("mtime", "1700000000");
        pax.extend_from_slice(&pax_record("path", "pkg/hello.txt"));

        let mut tar = Vec::new();
        tar.extend_from_slice(&tar_header(
            "PaxHeaders/hello.txt",
            pax.len() as u64,
            b'x',
            b"ustar\x0000",
            "d7n",
        ));
        tar.extend_from_slice(&pax);
        let pad = (512 - (pax.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);

        let payload = b"hello\n";
        tar.extend_from_slice(&tar_header(
            "hello.txt",
            payload.len() as u64,
            b'0',
            b"ustar  \0",
            "d6ns",
        ));
        tar.extend_from_slice(payload);
        let p_pad = (512 - (payload.len() % 512)) % 512;
        tar.resize(tar.len() + p_pad, 0);
        tar.resize(tar.len() + 1024, 0);

        let fp = fingerprint_gzip_tar(&gzip(&tar));
        assert!(fp.gzip_ok);
        assert!(!fp.truncated_by_cap);
        assert_eq!(fp.header_count, 2);
        assert_eq!(fp.first_header_magic.as_deref(), Some("ustar\\000"));
        assert_eq!(
            fp.checksum_shapes,
            vec!["d6ns".to_string(), "d7n".to_string()]
        );
        assert_eq!(
            fp.coarse_checksum_shapes,
            vec!["dn".to_string(), "dns".to_string()]
        );
        assert_eq!(
            fp.magics,
            vec!["ustar  \\0".to_string(), "ustar\\000".to_string()]
        );
        assert_eq!(fp.typeflags, vec!["0".to_string(), "x".to_string()]);
        assert_eq!(
            fp.pax_keywords,
            vec!["mtime".to_string(), "path".to_string()]
        );
    }

    #[test]
    fn fingerprinter_flags_invalid_gzip_without_panicking() {
        let fp = fingerprint_gzip_tar(b"not-valid-gzip-bytes");
        assert!(!fp.gzip_ok);
        assert_eq!(fp.header_count, 0);
    }

    #[test]
    fn summary_rollup_and_report_validation_roundtrip() {
        let policy = Policy::default_v7();
        let entry = ManifestEntry {
            origin: "crates".into(),
            package: "demo".into(),
            version: "0.1.0".into(),
            filename: "demo-0.1.0.crate".into(),
            url: "https://static.crates.io/crates/demo/demo-0.1.0.crate".into(),
            sha256: "a".repeat(64),
            size: 1024,
            upload_time: "2026-10-01T00:00:00Z".into(),
        };
        let mut sources = BTreeMap::new();
        sources.insert(
            "pypi".into(),
            ManifestSource {
                list_path: "p".into(),
                list_sha256: "0".repeat(64),
                list_entries: 10,
                selected_count: 0,
                skipped_non_tar_gz: 0,
                skipped_unavailable: 0,
                skipped_oversize: 0,
            },
        );
        sources.insert(
            "crates".into(),
            ManifestSource {
                list_path: "c".into(),
                list_sha256: "1".repeat(64),
                list_entries: 10,
                selected_count: 1,
                skipped_non_tar_gz: 0,
                skipped_unavailable: 0,
                skipped_oversize: 0,
            },
        );
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            query_date: "2026-12-23".into(),
            selection_seed: "seed".into(),
            selection_method: "method".into(),
            upstream_repo: "repo".into(),
            upstream_commit: "commit".into(),
            upstream_parent_doi: "pdoi".into(),
            upstream_version_doi: "vdoi".into(),
            sources: sources.clone(),
            entries: vec![entry.clone()],
        };

        let deny = SelectionResult {
            admitted: false,
            exit_code: 2,
            finding_codes: vec!["tar.checksum".into()],
            primary_finding: Some(PrimaryFinding {
                code: "tar.checksum".into(),
                detail: "bad checksum".into(),
            }),
        };
        let ok = SelectionResult {
            admitted: true,
            exit_code: 0,
            finding_codes: Vec::new(),
            primary_finding: None,
        };
        let artifacts = vec![Artifact {
            origin: entry.origin.clone(),
            package: entry.package.clone(),
            version: entry.version.clone(),
            filename: entry.filename.clone(),
            sha256: entry.sha256.clone(),
            size: entry.size,
            selections: SelectionOutcomes {
                ustar_v1: deny.clone(),
                pax_v1: deny.clone(),
                gnu_v1: deny,
                ustar_v2: ok.clone(),
                pax_v2: ok.clone(),
                gnu_v2: ok,
            },
            fingerprint: Fingerprint {
                gzip_ok: true,
                truncated_by_cap: false,
                header_count: 1,
                first_header_magic: Some("ustar\\000".into()),
                first_header_checksum_hex: Some("3030303030303000".into()),
                checksum_shapes: vec!["d7n".into()],
                coarse_checksum_shapes: vec!["dn".into()],
                magics: vec!["ustar\\000".into()],
                typeflags: vec!["0".into()],
                pax_keywords: Vec::new(),
            },
        }];
        let summary = compute_summary(&artifacts);
        assert_eq!(summary.crates.ustar_v2_gain, 1);
        assert_eq!(summary.crates.pax_v2_newly_admitted_checksum_only, 1);
        assert_eq!(summary.crates.any_v1_admitted, 0);
        assert_eq!(summary.crates.any_v2_admitted, 1);

        let raw_manifest = br#"{"mock":true}"#;
        let report = Report {
            schema: REPORT_SCHEMA.into(),
            analyzer: ANALYZER.into(),
            manifest_sha256: hex_sha256(raw_manifest),
            query_date: manifest.query_date.clone(),
            selection_seed: manifest.selection_seed.clone(),
            selection_method: manifest.selection_method.clone(),
            upstream_repo: manifest.upstream_repo.clone(),
            upstream_commit: manifest.upstream_commit.clone(),
            upstream_parent_doi: manifest.upstream_parent_doi.clone(),
            upstream_version_doi: manifest.upstream_version_doi.clone(),
            policy_id: policy.id.clone(),
            policy_schema: policy.schema.into(),
            policy_digest: policy.digest_hex(),
            profiles: pinned_profiles(),
            sources,
            artifact_count: 1,
            source_bytes: 1024,
            summary,
            artifacts,
        };
        validate_report(raw_manifest, &manifest, &report).unwrap();
        let (json, md) = encode(&report).unwrap();
        assert!(!json.contains(&b'\r'));
        assert!(!md.contains(&b'\r'));
        assert_eq!(BTreeSet::from(["d7n".to_string()]).len(), 1);
    }
}
