//! Admitted-set differential oracle and seed/ledger verifier for ZIP32 profiles.
//!
//! For any input admitted by Sealr under `sealr.profile.zip.strict-ascii.v1` or
//! `sealr.profile.zip.portable-utf8.v1`, this offline research tool decodes the
//! exact same bytes with `zip` (9.2.2) and requires identical canonical member
//! paths, file-vs-directory kinds, and payload bytes, or an explicit ledger
//! entry documenting the disagreement class and reason. It never enters the
//! library, runtime binary, or public fuzz artifact pipeline.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Read as _};
use std::path::{Path, PathBuf};
use std::time::Instant;

use sealr::{
    AdmissionStatus, ApplyOptions, MemberKind, Policy, Request, Source, ZIP_PORTABLE_UTF8_V1,
    ZIP_STRICT_ASCII_V1, ZipInterpretationProfile, apply_with_options, zip_portable_utf8_v1_digest,
    zip_strict_ascii_v1_digest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

const LEDGER_SCHEMA: &str = "sealr.zip32-differential-ledger.v1";
const ORACLE_CRATE: &str = "zip";
const ORACLE_VERSION: &str = "9.2.2";
const MAX_INPUT_BYTES: usize = 1_048_576;
const MAX_FILES: u64 = 256;
const MAX_MEMBER_BYTES: u64 = 65_536;
const MAX_TOTAL_BYTES: u64 = 262_144;
const MAX_METADATA_BYTES: u64 = 262_144;
const MAX_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MUTATION_BYTES: usize = 65_536;

type AnyError = Box<dyn Error>;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Ledger {
    schema: String,
    oracle: OracleMeta,
    profiles: Vec<ProfilePin>,
    entries: Vec<LedgerEntry>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OracleMeta {
    #[serde(rename = "crate")]
    crate_name: String,
    version: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProfilePin {
    id: String,
    sha256: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LedgerEntry {
    id: String,
    profile: String,
    class: String,
    rule_pattern: String,
    oracle_version: String,
    reason: String,
    fixture_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EntrySpec {
    is_dir: bool,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OracleOutcome {
    SealrDenied,
    Agreed,
    Ledgered {
        entry_id: String,
        class: String,
    },
    UnledgeredDisagreement {
        profile: &'static str,
        class: &'static str,
        detail: String,
        input_sha256: String,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("zip32 differential oracle: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), AnyError> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("verify-ledger") => {
            let ledger_path = required_path(&mut args, "ledger")?;
            reject_extra(args)?;
            verify_ledger_cmd(&ledger_path)
        }
        Some("replay-corpus") => {
            let ledger_path = required_path(&mut args, "ledger")?;
            let dirs: Vec<PathBuf> = args.map(PathBuf::from).collect();
            if dirs.is_empty() {
                return Err(usage().into());
            }
            replay_corpus_cmd(&ledger_path, &dirs)
        }
        Some("mutate") => {
            let ledger_path = required_path(&mut args, "ledger")?;
            let mut dirs = Vec::new();
            let mut iterations: u64 = 50_000;
            let mut seed: u64 = 20_261_223;
            let mut private_repro_dir: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--iterations" => {
                        let raw = args.next().ok_or("missing --iterations value")?;
                        iterations = raw.parse()?;
                    }
                    "--seed" => {
                        let raw = args.next().ok_or("missing --seed value")?;
                        seed = raw.parse()?;
                    }
                    "--private-reproducer-dir" => {
                        let raw = args
                            .next()
                            .ok_or("missing --private-reproducer-dir value")?;
                        private_repro_dir = Some(PathBuf::from(raw));
                    }
                    other if !other.starts_with("--") => dirs.push(PathBuf::from(other)),
                    other => return Err(format!("unknown option `{other}`; {}", usage()).into()),
                }
            }
            if dirs.is_empty() {
                return Err(usage().into());
            }
            mutate_cmd(
                &ledger_path,
                &dirs,
                iterations,
                seed,
                private_repro_dir.as_deref(),
            )
        }
        _ => Err(usage().into()),
    }
}

fn fuzz_zip32_policy() -> Policy {
    let mut policy = Policy::default_v1();
    policy.max_archive_bytes = MAX_INPUT_BYTES as u64;
    policy.max_files = MAX_FILES;
    policy.max_member_bytes = MAX_MEMBER_BYTES;
    policy.max_total_bytes = MAX_TOTAL_BYTES;
    policy.max_metadata_bytes = MAX_METADATA_BYTES;
    policy
}

fn load_and_validate_ledger(path: &Path) -> Result<Ledger, AnyError> {
    let raw = read_bounded(path, MAX_LEDGER_BYTES)?;
    let ledger: Ledger = serde_json::from_slice(&raw)?;
    if ledger.schema != LEDGER_SCHEMA {
        return Err(format!("unsupported ledger schema `{}`", ledger.schema).into());
    }
    if ledger.oracle.crate_name != ORACLE_CRATE || ledger.oracle.version != ORACLE_VERSION {
        return Err(format!(
            "oracle mismatch: expected {ORACLE_CRATE} {ORACLE_VERSION}, got {} {}",
            ledger.oracle.crate_name, ledger.oracle.version
        )
        .into());
    }
    let expected_pins = vec![
        ProfilePin {
            id: ZIP_STRICT_ASCII_V1.into(),
            sha256: zip_strict_ascii_v1_digest(),
        },
        ProfilePin {
            id: ZIP_PORTABLE_UTF8_V1.into(),
            sha256: zip_portable_utf8_v1_digest(),
        },
    ];
    if ledger.profiles != expected_pins {
        return Err("ledger profile digests disagree with compiled Sealr profiles".into());
    }
    let mut seen_ids = BTreeSet::new();
    for entry in &ledger.entries {
        if entry.id.is_empty() || !seen_ids.insert(entry.id.clone()) {
            return Err(format!("duplicate or empty ledger id `{}`", entry.id).into());
        }
        if entry.oracle_version != ORACLE_VERSION {
            return Err(format!("stale oracle version in ledger entry `{}`", entry.id).into());
        }
        if entry.profile != ZIP_STRICT_ASCII_V1 && entry.profile != ZIP_PORTABLE_UTF8_V1 {
            return Err(format!(
                "unknown profile `{}` in entry `{}`",
                entry.profile, entry.id
            )
            .into());
        }
    }
    Ok(ledger)
}

fn verify_ledger_cmd(path: &Path) -> Result<(), AnyError> {
    let ledger = load_and_validate_ledger(path)?;
    let empty_ledger = Ledger {
        schema: ledger.schema.clone(),
        oracle: ledger.oracle.clone(),
        profiles: ledger.profiles.clone(),
        entries: Vec::new(),
    };
    let policy = fuzz_zip32_policy();
    for entry in &ledger.entries {
        let bytes = hex_decode(&entry.fixture_hex)?;
        let profile = parse_profile_id(&entry.profile)?;
        match compare_admitted(profile, &policy, &bytes, &empty_ledger) {
            OracleOutcome::UnledgeredDisagreement { class, detail, .. } => {
                if class != entry.class
                    || (!entry.rule_pattern.is_empty() && !detail.contains(&entry.rule_pattern))
                {
                    return Err(format!(
                        "ledger entry `{}` reproduced `{class}` ({detail}) instead of `{}` ({})",
                        entry.id, entry.class, entry.rule_pattern
                    )
                    .into());
                }
            }
            other => {
                return Err(format!(
                    "ledger entry `{}` did not reproduce its disagreement (got {other:?})",
                    entry.id
                )
                .into());
            }
        }
    }
    println!(
        "zip32 differential oracle ledger verified: {} pinned entry(ies), oracle={} {}",
        ledger.entries.len(),
        ORACLE_CRATE,
        ORACLE_VERSION
    );
    Ok(())
}

fn replay_corpus_cmd(ledger_path: &Path, dirs: &[PathBuf]) -> Result<(), AnyError> {
    let ledger = load_and_validate_ledger(ledger_path)?;
    let seeds = load_corpus_files(dirs)?;
    let policy = fuzz_zip32_policy();

    let mut admitted_strict = 0_u64;
    let mut admitted_utf8 = 0_u64;
    let mut agreed = 0_u64;
    let mut ledgered = 0_u64;
    let mut unledgered = 0_u64;

    for bytes in &seeds {
        for (profile, counter) in [
            (
                ZipInterpretationProfile::StrictAsciiV1,
                &mut admitted_strict,
            ),
            (ZipInterpretationProfile::PortableUtf8V1, &mut admitted_utf8),
        ] {
            match compare_admitted(profile, &policy, bytes, &ledger) {
                OracleOutcome::SealrDenied => {}
                OracleOutcome::Agreed => {
                    *counter += 1;
                    agreed += 1;
                }
                OracleOutcome::Ledgered { .. } => {
                    *counter += 1;
                    ledgered += 1;
                }
                OracleOutcome::UnledgeredDisagreement {
                    profile,
                    class,
                    detail,
                    input_sha256,
                } => {
                    *counter += 1;
                    unledgered += 1;
                    eprintln!(
                        "UNLEDGERED DISAGREEMENT: profile={profile} class={class} sha256={input_sha256} detail={detail}"
                    );
                }
            }
        }
    }

    println!(
        "replay complete: files={} admitted_strict_ascii_v1={} admitted_portable_utf8_v1={} agreed={} ledgered={} unledgered={}",
        seeds.len(),
        admitted_strict,
        admitted_utf8,
        agreed,
        ledgered,
        unledgered
    );
    if unledgered > 0 {
        return Err(format!("observed {unledgered} unledgered disagreement(s)").into());
    }
    Ok(())
}

fn mutate_cmd(
    ledger_path: &Path,
    dirs: &[PathBuf],
    iterations: u64,
    seed: u64,
    private_repro_dir: Option<&Path>,
) -> Result<(), AnyError> {
    if let Some(dir) = private_repro_dir {
        fs::create_dir_all(dir)?;
    }
    let ledger = load_and_validate_ledger(ledger_path)?;
    let seeds = load_corpus_files(dirs)?;
    if seeds.is_empty() {
        return Err("no seed files loaded".into());
    }
    let policy = fuzz_zip32_policy();

    let mut rng = XorShift64::new(seed.max(1));
    let mut admitted_strict = 0_u64;
    let mut admitted_utf8 = 0_u64;
    let mut distinct_admitted = BTreeSet::new();
    let mut agreed = 0_u64;
    let mut ledgered_by_class: BTreeMap<String, u64> = BTreeMap::new();
    let mut unledgered_by_class: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut unledgered_total = 0_u64;

    let started = Instant::now();
    for iter in 0..iterations {
        let base_idx = rng.next_usize(seeds.len());
        let peer_idx = rng.next_usize(seeds.len());
        let input = mutate_zip_candidate(&seeds[base_idx], &seeds[peer_idx], &mut rng);

        let profile = if iter % 2 == 0 {
            ZipInterpretationProfile::StrictAsciiV1
        } else {
            ZipInterpretationProfile::PortableUtf8V1
        };

        match compare_admitted(profile, &policy, &input, &ledger) {
            OracleOutcome::SealrDenied => {}
            OracleOutcome::Agreed => {
                if iter % 2 == 0 {
                    admitted_strict += 1;
                } else {
                    admitted_utf8 += 1;
                }
                distinct_admitted.insert(hex_sha256(&input));
                agreed += 1;
            }
            OracleOutcome::Ledgered { class, .. } => {
                if iter % 2 == 0 {
                    admitted_strict += 1;
                } else {
                    admitted_utf8 += 1;
                }
                distinct_admitted.insert(hex_sha256(&input));
                *ledgered_by_class.entry(class).or_default() += 1;
            }
            OracleOutcome::UnledgeredDisagreement {
                profile,
                class,
                detail,
                input_sha256,
            } => {
                if iter % 2 == 0 {
                    admitted_strict += 1;
                } else {
                    admitted_utf8 += 1;
                }
                distinct_admitted.insert(input_sha256.clone());
                *unledgered_by_class
                    .entry((profile.to_owned(), class.to_owned()))
                    .or_default() += 1;
                unledgered_total += 1;
                if let Some(dir) = private_repro_dir {
                    let repro_path = dir.join(format!("{class}-{}.zip", &input_sha256[..16]));
                    if !repro_path.exists() {
                        fs::write(&repro_path, &input)?;
                    }
                }
                if unledgered_total <= 10 {
                    eprintln!(
                        "UNLEDGERED: profile={profile} class={class} sha256={input_sha256} detail={detail}"
                    );
                }
            }
        }
    }
    let elapsed = started.elapsed();
    let ms = elapsed.as_millis().max(1);
    let eps = (iterations as u128 * 1000) / ms;

    println!(
        "mutate complete: iterations={iterations} elapsed_ms={ms} execs_per_sec={eps} admitted_strict_ascii_v1={admitted_strict} admitted_portable_utf8_v1={admitted_utf8} distinct_admitted_sha256={} agreed={agreed} ledgered={ledgered_by_class:?} unledgered={unledgered_total}",
        distinct_admitted.len(),
    );
    if !unledgered_by_class.is_empty() {
        for ((profile, class), count) in &unledgered_by_class {
            eprintln!("unledgered class summary: profile={profile} class={class} count={count}");
        }
        return Err(format!("observed {unledgered_total} unledgered disagreement(s)").into());
    }
    Ok(())
}

fn compare_admitted(
    profile: ZipInterpretationProfile,
    policy: &Policy,
    bytes: &[u8],
    ledger: &Ledger,
) -> OracleOutcome {
    if bytes.len() > MAX_INPUT_BYTES {
        return OracleOutcome::SealrDenied;
    }
    let profile_id = profile.id();
    let options = ApplyOptions::new().with_interpretation_profile(profile);
    let outcome = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("fuzz.zip"),
                data: bytes,
            },
            policy,
            dest: None,
        },
        &options,
    );
    if outcome.admission != AdmissionStatus::Admitted || outcome.rejected() {
        return OracleOutcome::SealrDenied;
    }

    let Some(archive) = outcome.verified_archive() else {
        return make_disagreement(
            profile_id,
            "sealr_missing_verified_archive",
            "admitted outcome returned no VerifiedArchive",
            bytes,
            ledger,
        );
    };

    let mut sealr_map = BTreeMap::new();
    for member in archive.members() {
        let entry = match member.kind {
            MemberKind::Directory => EntrySpec {
                is_dir: true,
                bytes: Vec::new(),
            },
            MemberKind::File => match archive.read_member(&member.canonical_path, MAX_MEMBER_BYTES)
            {
                Ok(payload) => EntrySpec {
                    is_dir: false,
                    bytes: payload,
                },
                Err(err) => {
                    return make_disagreement(
                        profile_id,
                        "sealr_read_error",
                        &format!("{}: {err}", member.canonical_path),
                        bytes,
                        ledger,
                    );
                }
            },
            _ => {
                return make_disagreement(
                    profile_id,
                    "sealr_unknown_member_kind",
                    &member.canonical_path,
                    bytes,
                    ledger,
                );
            }
        };
        if sealr_map
            .insert(member.canonical_path.clone(), entry)
            .is_some()
        {
            return make_disagreement(
                profile_id,
                "sealr_duplicate_member",
                &member.canonical_path,
                bytes,
                ledger,
            );
        }
    }

    let mut zip_reader = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(z) => z,
        Err(err) => {
            return make_disagreement(
                profile_id,
                "oracle_open_error",
                &format!("zip {ORACLE_VERSION} open failed: {err}"),
                bytes,
                ledger,
            );
        }
    };

    let mut oracle_map = BTreeMap::new();
    for i in 0..zip_reader.len() {
        let mut file = match zip_reader.by_index(i) {
            Ok(f) => f,
            Err(err) => {
                return make_disagreement(
                    profile_id,
                    "oracle_read_error",
                    &format!("by_index({i}) failed: {err}"),
                    bytes,
                    ledger,
                );
            }
        };
        let is_dir = file.is_dir();
        let raw_name = match file.name() {
            Ok(name) => name.into_owned(),
            Err(err) => {
                return make_disagreement(
                    profile_id,
                    "oracle_read_error",
                    &format!("by_index({i}) name failed: {err}"),
                    bytes,
                    ledger,
                );
            }
        };
        let key = if is_dir {
            raw_name.strip_suffix('/').unwrap_or(&raw_name).to_owned()
        } else {
            raw_name
        };
        let spec = if is_dir {
            EntrySpec {
                is_dir: true,
                bytes: Vec::new(),
            }
        } else {
            let mut payload = Vec::new();
            if let Err(err) = file
                .by_ref()
                .take(MAX_MEMBER_BYTES + 1)
                .read_to_end(&mut payload)
            {
                return make_disagreement(
                    profile_id,
                    "oracle_read_error",
                    &format!("{key}: read error: {err}"),
                    bytes,
                    ledger,
                );
            }
            if payload.len() as u64 > MAX_MEMBER_BYTES {
                return make_disagreement(
                    profile_id,
                    "oracle_read_error",
                    &format!("{key}: exceeded member cap"),
                    bytes,
                    ledger,
                );
            }
            EntrySpec {
                is_dir: false,
                bytes: payload,
            }
        };
        if oracle_map.insert(key.clone(), spec).is_some() {
            return make_disagreement(
                profile_id,
                "oracle_duplicate_path",
                &format!("zip {ORACLE_VERSION} repeated path `{key}`"),
                bytes,
                ledger,
            );
        }
    }

    if sealr_map.len() != oracle_map.len() || !sealr_map.keys().eq(oracle_map.keys()) {
        let sealr_only: Vec<&String> = sealr_map
            .keys()
            .filter(|k| !oracle_map.contains_key(*k))
            .take(4)
            .collect();
        let oracle_only: Vec<&String> = oracle_map
            .keys()
            .filter(|k| !sealr_map.contains_key(*k))
            .take(4)
            .collect();
        return make_disagreement(
            profile_id,
            "entry_set_mismatch",
            &format!("sealr_only={sealr_only:?} oracle_only={oracle_only:?}"),
            bytes,
            ledger,
        );
    }

    for (path, s_entry) in &sealr_map {
        let o_entry = &oracle_map[path];
        if s_entry.is_dir != o_entry.is_dir {
            return make_disagreement(
                profile_id,
                "entry_kind_mismatch",
                &format!(
                    "{path}: sealr is_dir={} oracle is_dir={}",
                    s_entry.is_dir, o_entry.is_dir
                ),
                bytes,
                ledger,
            );
        }
        if s_entry.bytes != o_entry.bytes {
            return make_disagreement(
                profile_id,
                "entry_content_mismatch",
                &format!(
                    "{path}: sealr len={} oracle len={}",
                    s_entry.bytes.len(),
                    o_entry.bytes.len()
                ),
                bytes,
                ledger,
            );
        }
    }

    OracleOutcome::Agreed
}

fn make_disagreement(
    profile: &'static str,
    class: &'static str,
    detail: &str,
    bytes: &[u8],
    ledger: &Ledger,
) -> OracleOutcome {
    for entry in &ledger.entries {
        if entry.profile == profile
            && entry.class == class
            && (entry.rule_pattern.is_empty() || detail.contains(&entry.rule_pattern))
        {
            return OracleOutcome::Ledgered {
                entry_id: entry.id.clone(),
                class: entry.class.clone(),
            };
        }
    }
    OracleOutcome::UnledgeredDisagreement {
        profile,
        class,
        detail: detail.chars().take(240).collect(),
        input_sha256: hex_sha256(bytes),
    }
}

fn mutate_zip_candidate(base: &[u8], peer: &[u8], rng: &mut XorShift64) -> Vec<u8> {
    let mut out = base.to_vec();
    if out.len() > MAX_MUTATION_BYTES {
        out.truncate(MAX_MUTATION_BYTES);
    }
    let ops = 1 + rng.next_usize(4);
    for _ in 0..ops {
        if out.is_empty() {
            out = vec![0x50, 0x4b, 0x05, 0x06];
        }
        match rng.next_usize(8) {
            0 => {
                // Flip a bit.
                let idx = rng.next_usize(out.len());
                out[idx] ^= 1_u8 << rng.next_usize(8);
            }
            1 => {
                // Write interesting 8/16/32-bit boundary word.
                let idx = rng.next_usize(out.len());
                let interesting = [0_u8, 1, 2, 0x08, 0x10, 0x2f, 0x5c, 0x7f, 0x80, 0xff];
                out[idx] = interesting[rng.next_usize(interesting.len())];
            }
            2 if out.len() >= 4 => {
                // Splice interesting little-endian u16/u32.
                let idx = rng.next_usize(out.len() - 3);
                let vals = [
                    0_u32, 1, 6, 0xffff, 0xffffffff, 0x04034b50, 0x02014b50, 0x06054b50, 0x08074b50,
                ];
                let chosen = vals[rng.next_usize(vals.len())].to_le_bytes();
                let take = if rng.next_usize(2) == 0 { 2 } else { 4 };
                out[idx..idx + take].copy_from_slice(&chosen[..take]);
            }
            3 if out.len() > 8 => {
                // Delete a small chunk.
                let start = rng.next_usize(out.len() - 1);
                let max_del = (out.len() - start).min(64);
                let del = 1 + rng.next_usize(max_del);
                out.drain(start..start + del);
            }
            4 if out.len() + 32 <= MAX_MUTATION_BYTES => {
                // Insert repeated or dictionary bytes (paths, extras, descriptors, NFD accent).
                let tokens: [&[u8]; 6] = [
                    b"\x01\x00\x10\x00",
                    b"\x75\x70\x05\x00\x01",
                    b"../",
                    b"\\",
                    b"\xcc\x81",
                    b"\x50\x4b\x07\x08",
                ];
                let tok = tokens[rng.next_usize(tokens.len())];
                let idx = rng.next_usize(out.len() + 1);
                out.splice(idx..idx, tok.iter().copied());
            }
            5 if !peer.is_empty() && out.len() >= 8 && peer.len() >= 8 => {
                // Cross-seed suffix splice.
                let cut_a = rng.next_usize(out.len());
                let cut_b = rng.next_usize(peer.len());
                out.truncate(cut_a);
                let take = (peer.len() - cut_b).min(MAX_MUTATION_BYTES.saturating_sub(out.len()));
                out.extend_from_slice(&peer[cut_b..cut_b + take]);
            }
            6 => {
                // Structure-preserving ZIP header fuzz (flags / ext_attrs / method / name char / version)
                // keeping signatures intact to drive more candidates past ZIP checksums into admission.
                mutate_zip_fields(&mut out, rng);
            }
            _ => {
                // Trim or extend EOCD comment tail.
                if out.len() >= 22 {
                    let eocd_tail = rng.next_usize(16);
                    out.resize(
                        out.len().saturating_add(eocd_tail).min(MAX_MUTATION_BYTES),
                        0x41,
                    );
                }
            }
        }
    }
    out
}

fn mutate_zip_fields(buf: &mut [u8], rng: &mut XorShift64) {
    let len = buf.len();
    for pos in 0..len.saturating_sub(30) {
        if &buf[pos..pos + 4] == b"PK\x03\x04" && pos + 30 <= len {
            let name_len = u16::from_le_bytes([buf[pos + 26], buf[pos + 27]]) as usize;
            match rng.next_usize(5) {
                0 => {
                    // Mutate flags symmetrically? Keep bit 11/3 perturbations.
                    let mask = [0x0800_u16, 0x0008, 0x0001, 0x0002, 0x0040][rng.next_usize(5)];
                    let flags = u16::from_le_bytes([buf[pos + 6], buf[pos + 7]]) ^ mask;
                    buf[pos + 6..pos + 8].copy_from_slice(&flags.to_le_bytes());
                }
                1 if pos + 30 + name_len <= len && name_len > 0 => {
                    // Mutate filename byte without breaking short length.
                    let k = rng.next_usize(name_len);
                    let ch = [b'a', b'A', b'/', b'\\', b'.', 0x00, 0xc3][rng.next_usize(7)];
                    buf[pos + 30 + k] = ch;
                }
                2 => {
                    // Mutate version needed.
                    buf[pos + 4] = [10, 20, 45, 63][rng.next_usize(4)];
                }
                _ => {}
            }
            if rng.next_usize(3) == 0 {
                break;
            }
        } else if &buf[pos..pos + 4] == b"PK\x01\x02" && pos + 46 <= len {
            match rng.next_usize(4) {
                0 => {
                    // Mutate version_made_by upper byte (MS-DOS vs Unix) + external_attrs.
                    buf[pos + 5] = [0, 3, 10, 19][rng.next_usize(4)];
                    let attrs: u32 = [0, 0x10, 0x0000_0020, 0x41ed_0000, 0x81a4_0000, 0xa1ff_0000]
                        [rng.next_usize(6)];
                    buf[pos + 38..pos + 42].copy_from_slice(&attrs.to_le_bytes());
                }
                1 => {
                    let mask = [0x0800_u16, 0x0008, 0x0001][rng.next_usize(3)];
                    let flags = u16::from_le_bytes([buf[pos + 8], buf[pos + 9]]) ^ mask;
                    buf[pos + 8..pos + 10].copy_from_slice(&flags.to_le_bytes());
                }
                2 => {
                    let name_len = u16::from_le_bytes([buf[pos + 28], buf[pos + 29]]) as usize;
                    if pos + 46 + name_len <= len && name_len > 0 {
                        let k = rng.next_usize(name_len);
                        let ch = [b'a', b'A', b'/', b'\\', b'.', 0x00][rng.next_usize(6)];
                        buf[pos + 46 + k] = ch;
                    }
                }
                _ => {}
            }
        }
    }
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() % (bound as u64)) as usize
    }
}

fn load_corpus_files(dirs: &[PathBuf]) -> Result<Vec<Vec<u8>>, AnyError> {
    let mut paths = Vec::new();
    for dir in dirs {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                paths.push(path);
            }
        }
    }
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        out.push(read_bounded(&path, MAX_INPUT_BYTES as u64)?);
    }
    Ok(out)
}

fn parse_profile_id(id: &str) -> Result<ZipInterpretationProfile, AnyError> {
    match id {
        ZIP_STRICT_ASCII_V1 => Ok(ZipInterpretationProfile::StrictAsciiV1),
        ZIP_PORTABLE_UTF8_V1 => Ok(ZipInterpretationProfile::PortableUtf8V1),
        _ => Err(format!("unsupported ZIP32 oracle profile `{id}`").into()),
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, AnyError> {
    let file = fs::File::open(path)?;
    let size = file.metadata()?.len();
    if size > limit {
        return Err(format!("{} exceeds {limit}-byte cap", path.display()).into());
    }
    let mut buf = Vec::with_capacity(size as usize);
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(format!("{} exceeded {limit}-byte cap", path.display()).into());
    }
    Ok(buf)
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, AnyError> {
    if !raw.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let (chunks, _) = raw.as_bytes().as_chunks::<2>();
    for pair in chunks {
        let s = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(s, 16)?);
    }
    Ok(out)
}

fn required_path(args: &mut impl Iterator<Item = String>, name: &str) -> Result<PathBuf, AnyError> {
    args.next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing {name}; {}", usage()).into())
}

fn reject_extra(mut args: impl Iterator<Item = String>) -> Result<(), AnyError> {
    match args.next() {
        Some(extra) => Err(format!("unexpected argument `{extra}`; {}", usage()).into()),
        None => Ok(()),
    }
}

fn usage() -> &'static str {
    "usage: zip32_differential_oracle <verify-ledger <ledger> | replay-corpus <ledger> <dir>... | mutate <ledger> <dir>... [--iterations N] [--seed S] [--private-reproducer-dir PATH]>"
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use zip::write::SimpleFileOptions;

    use super::*;

    fn empty_ledger() -> Ledger {
        Ledger {
            schema: LEDGER_SCHEMA.into(),
            oracle: OracleMeta {
                crate_name: ORACLE_CRATE.into(),
                version: ORACLE_VERSION.into(),
            },
            profiles: vec![
                ProfilePin {
                    id: ZIP_STRICT_ASCII_V1.into(),
                    sha256: zip_strict_ascii_v1_digest(),
                },
                ProfilePin {
                    id: ZIP_PORTABLE_UTF8_V1.into(),
                    sha256: zip_portable_utf8_v1_digest(),
                },
            ],
            entries: Vec::new(),
        }
    }

    #[test]
    fn admitted_stored_and_utf8_archives_agree_with_zip_crate() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            writer
                .add_directory("pkg/", SimpleFileOptions::default())
                .unwrap();
            writer
                .start_file(
                    "pkg/caf\u{00e9}.txt",
                    SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(b"hello\n").unwrap();
            writer.finish().unwrap();
        }
        let bytes = cursor.into_inner();
        let ledger = empty_ledger();
        let policy = fuzz_zip32_policy();

        assert_eq!(
            compare_admitted(
                ZipInterpretationProfile::StrictAsciiV1,
                &policy,
                &bytes,
                &ledger
            ),
            OracleOutcome::Agreed
        );
        assert_eq!(
            compare_admitted(
                ZipInterpretationProfile::PortableUtf8V1,
                &policy,
                &bytes,
                &ledger
            ),
            OracleOutcome::Agreed
        );
    }

    #[test]
    fn malformed_bytes_fail_closed_in_sealr_and_never_fail_oracle() {
        let ledger = empty_ledger();
        let policy = fuzz_zip32_policy();
        assert_eq!(
            compare_admitted(
                ZipInterpretationProfile::StrictAsciiV1,
                &policy,
                b"PK\x03\x04bad",
                &ledger
            ),
            OracleOutcome::SealrDenied
        );
    }
}
