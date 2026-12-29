//! Independent offline post-quantum release-authenticity verifier.
//!
//! Evaluates `sealr.release-manifest.v1` release manifests against an
//! independently provisioned `sealr.trust-roots.v1` trust-root set without
//! changing archive admission semantics or weakening the existing GitHub
//! immutable-release, `SHA256SUMS`, and build-provenance attestation gate.
//!
//! No production signing keys are embedded here, and no FIPS validation is
//! claimed. When no native FIPS 204 verifier backend is configured, hybrid and
//! post-quantum-strict profiles fail closed rather than silently downgrading.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_compact::{PublicKey as Ed25519PublicKey, Signature as Ed25519Signature};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as _, Verifier as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::{VerifyError, decode_hex, reject_duplicate_json_properties};

pub const RELEASE_MANIFEST_SCHEMA: &str = "sealr.release-manifest.v1";
pub const TRUST_ROOTS_SCHEMA: &str = "sealr.trust-roots.v1";
pub const RELEASE_VERIFICATION_RECEIPT_SCHEMA: &str = "sealr.release-verification-receipt.v1";
pub const EXPECTED_REPOSITORY: &str = "blisspixel/sealr";
pub const EXPECTED_SIGNER_WORKFLOW: &str =
    "github.com/blisspixel/sealr/.github/workflows/release.yml";
pub const RELEASE_MANIFEST_SIGNING_DOMAIN: &str = "sealr.release-manifest.v1\n";

pub const MAX_RELEASE_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_TRUST_ROOTS_BYTES: usize = 256 * 1024;
pub const MAX_ATTESTATION_EVIDENCE_BYTES: usize = 64 * 1024;

pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
pub const ED25519_SIGNATURE_BYTES: usize = 64;
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2_592;
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;

const MAX_SIGNATURES: usize = 16;
const MAX_ROOT_KEYS: usize = 64;
const MAX_REVOKED_KEYS: usize = 256;
const MAX_KEY_ID_BYTES: usize = 128;

// RFC 8410 Ed25519 SubjectPublicKeyInfo DER prefix (OID 1.3.101.112, 32-byte key).
const ED25519_SPKI_DER_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

// NIST / RFC 9881 ML-DSA-87 SubjectPublicKeyInfo DER prefix
// (OID 2.16.840.1.101.3.4.3.19, 2592-byte raw public key, absent parameters).
const ML_DSA_87_SPKI_DER_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithm {
    Ed25519,
    MlDsa87,
}

impl SignatureAlgorithm {
    pub fn parse(raw: &str) -> Result<Self, VerifyError> {
        match raw {
            "ed25519" => Ok(Self::Ed25519),
            "ml-dsa-87" => Ok(Self::MlDsa87),
            other => Err(VerifyError::new(format!(
                "unsupported signature algorithm suite {other:?}"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PUBLIC_KEY_BYTES,
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_BYTES,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SIGNATURE_BYTES,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_BYTES,
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseVerificationProfile {
    LegacyAttested,
    DualAnchorHybrid,
    PostQuantumStrict,
}

impl ReleaseVerificationProfile {
    pub fn parse(raw: &str) -> Result<Self, VerifyError> {
        match raw {
            "legacy-attested" => Ok(Self::LegacyAttested),
            "dual-anchor-hybrid" => Ok(Self::DualAnchorHybrid),
            "post-quantum-strict" => Ok(Self::PostQuantumStrict),
            other => Err(VerifyError::new(format!(
                "unsupported release verification profile {other:?}"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LegacyAttested => "legacy-attested",
            Self::DualAnchorHybrid => "dual-anchor-hybrid",
            Self::PostQuantumStrict => "post-quantum-strict",
        }
    }
}

impl fmt::Display for ReleaseVerificationProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTarget {
    LinuxX86_64Gnu,
    MacosAarch64,
    WindowsX86_64Msvc,
}

impl ReleaseTarget {
    pub fn parse(raw: &str) -> Result<Self, VerifyError> {
        match raw {
            "x86_64-unknown-linux-gnu" => Ok(Self::LinuxX86_64Gnu),
            "aarch64-apple-darwin" => Ok(Self::MacosAarch64),
            "x86_64-pc-windows-msvc" => Ok(Self::WindowsX86_64Msvc),
            other => Err(VerifyError::new(format!(
                "unsupported release target {other:?}"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64Gnu => "x86_64-unknown-linux-gnu",
            Self::MacosAarch64 => "aarch64-apple-darwin",
            Self::WindowsX86_64Msvc => "x86_64-pc-windows-msvc",
        }
    }

    pub const fn archive_ext(self) -> &'static str {
        match self {
            Self::LinuxX86_64Gnu | Self::MacosAarch64 => "tar.gz",
            Self::WindowsX86_64Msvc => "zip",
        }
    }

    pub fn expected_archive_name(self, version: &SemVer) -> String {
        format!("sealr-{version}-{}.{}", self.as_str(), self.archive_ext())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrereleaseIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(left), Self::Numeric(right)) => left.cmp(right),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(left), Self::AlphaNumeric(right)) => left.cmp(right),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseIdent>,
    raw: String,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, VerifyError> {
        if raw.is_empty() || !raw.is_ascii() || raw.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(VerifyError::new(format!(
                "invalid semantic version {raw:?}"
            )));
        }
        if raw.contains('+') {
            return Err(VerifyError::new(format!(
                "version {raw:?} contains unsupported build metadata"
            )));
        }
        let (core, pre_str) = match raw.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (raw, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(VerifyError::new(format!(
                "version {raw:?} must have major.minor.patch"
            )));
        }
        let major = parse_semver_u64(parts[0], raw)?;
        let minor = parse_semver_u64(parts[1], raw)?;
        let patch = parse_semver_u64(parts[2], raw)?;
        let mut prerelease = Vec::new();
        if let Some(pre) = pre_str {
            if pre.is_empty() {
                return Err(VerifyError::new(format!(
                    "version {raw:?} has an empty prerelease section"
                )));
            }
            for ident in pre.split('.') {
                if ident.is_empty()
                    || !ident
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return Err(VerifyError::new(format!(
                        "version {raw:?} has invalid prerelease identifier {ident:?}"
                    )));
                }
                if ident.bytes().all(|byte| byte.is_ascii_digit()) {
                    prerelease.push(PrereleaseIdent::Numeric(parse_semver_u64(ident, raw)?));
                } else {
                    prerelease.push(PrereleaseIdent::AlphaNumeric(ident.to_owned()));
                }
            }
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
            raw: raw.to_owned(),
        })
    }
}

fn parse_semver_u64(part: &str, raw: &str) -> Result<u64, VerifyError> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VerifyError::new(format!(
            "version {raw:?} has non-numeric component {part:?}"
        )));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(VerifyError::new(format!(
            "version {raw:?} has leading zero in {part:?}"
        )));
    }
    part.parse::<u64>()
        .map_err(|_| VerifyError::new(format!("version {raw:?} component {part:?} overflows u64")))
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UtcTimestamp {
    unix_seconds: i64,
}

impl UtcTimestamp {
    pub fn parse_rfc3339_utc(raw: &str) -> Result<Self, VerifyError> {
        // Strict YYYY-MM-DDTHH:MM:SSZ format (20 ASCII bytes).
        let bytes = raw.as_bytes();
        if bytes.len() != 20
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
            || bytes[19] != b'Z'
        {
            return Err(VerifyError::new(format!(
                "timestamp {raw:?} must be RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)"
            )));
        }
        let year = parse_fixed_digits(&raw[0..4], raw)? as i32;
        let month = parse_fixed_digits(&raw[5..7], raw)?;
        let day = parse_fixed_digits(&raw[8..10], raw)?;
        let hour = parse_fixed_digits(&raw[11..13], raw)?;
        let minute = parse_fixed_digits(&raw[14..16], raw)?;
        let second = parse_fixed_digits(&raw[17..19], raw)?;

        if !(1970..=9999).contains(&year) {
            return Err(VerifyError::new(format!(
                "timestamp {raw:?} year {year} is outside 1970..=9999"
            )));
        }
        if !(1..=12).contains(&month) {
            return Err(VerifyError::new(format!(
                "timestamp {raw:?} has invalid month {month}"
            )));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(VerifyError::new(format!(
                "timestamp {raw:?} has invalid day {day} for {year:04}-{month:02}"
            )));
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(VerifyError::new(format!(
                "timestamp {raw:?} has invalid time component"
            )));
        }
        let days = days_from_civil(year, month, day);
        let unix_seconds = days
            .checked_mul(86_400)
            .and_then(|value| value.checked_add(i64::from(hour) * 3_600))
            .and_then(|value| value.checked_add(i64::from(minute) * 60))
            .and_then(|value| value.checked_add(i64::from(second)))
            .ok_or_else(|| VerifyError::new(format!("timestamp {raw:?} overflows i64")))?;
        Ok(Self { unix_seconds })
    }

    pub fn now_system() -> Result<Self, VerifyError> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| VerifyError::new("system clock is before the Unix epoch"))?;
        let unix_seconds = i64::try_from(duration.as_secs())
            .map_err(|_| VerifyError::new("system clock exceeds supported timestamp range"))?;
        Ok(Self { unix_seconds })
    }

    pub const fn unix_seconds(self) -> i64 {
        self.unix_seconds
    }
}

fn parse_fixed_digits(slice: &str, raw: &str) -> Result<u32, VerifyError> {
    if !slice.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VerifyError::new(format!(
            "timestamp {raw:?} contains non-digit characters in {slice:?}"
        )));
    }
    slice
        .parse::<u32>()
        .map_err(|_| VerifyError::new(format!("timestamp {raw:?} component {slice:?} is invalid")))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant's civil-from-days inverse algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseDigests {
    pub sha256: String,
    pub sha384: String,
    pub sha512: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSignature {
    pub key_id: String,
    pub algorithm: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema: String,
    pub repository: String,
    pub version: String,
    pub tag: String,
    pub source_commit: String,
    pub target: String,
    pub archive_name: String,
    pub archive_size: u64,
    pub digests: ReleaseDigests,
    pub issued_at: String,
    pub expires_at: String,
    pub manifest_epoch: u64,
    pub attestation_required: bool,
    pub signatures: Vec<ReleaseSignature>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key_hex: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootSet {
    pub schema: String,
    pub repository: String,
    pub min_version: String,
    pub min_manifest_epoch: u64,
    pub roots: Vec<TrustRootKey>,
    pub revoked_key_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubAttestationEvidence {
    pub verified: bool,
    pub immutable_release_verified: bool,
    pub repository: String,
    pub signer_workflow: String,
    pub source_digest: String,
    pub source_ref: String,
    pub signer_digest: String,
    pub deny_self_hosted_runners: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedArchiveDigests {
    pub size: u64,
    pub sha256: String,
    pub sha384: Option<String>,
    pub sha512: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedDigests {
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseVerificationReceipt {
    pub schema: String,
    pub profile: ReleaseVerificationProfile,
    pub repository: String,
    pub version: String,
    pub tag: String,
    pub source_commit: String,
    pub target: String,
    pub archive_name: String,
    pub archive_size: u64,
    pub manifest_epoch: u64,
    pub unsigned_local_evidence: bool,
    pub github_attestation_verified: bool,
    pub independent_root_authenticated: bool,
    pub verified_digests: VerifiedDigests,
    pub verified_algorithms: Vec<String>,
    pub verified_key_ids: Vec<String>,
    pub crypto_backend: String,
    pub fips_validation_claimed: bool,
}

pub trait SignatureVerifier {
    fn backend_name(&self) -> &'static str;

    fn verify_signature(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError>;
}

/// Native pure-Rust offline cryptographic backend for RFC 8032 Ed25519
/// (`ed25519-compact`) and NIST FIPS 204 ML-DSA-87 (`fips204`).
///
/// Performs real offline signature verification with zero C/FFI or network
/// calls. This is a pure-Rust software implementation and does not claim
/// FIPS 140-3 or FIPS 204 module validation (`fips_validation_claimed` stays
/// `false`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeCryptoVerifier;

impl SignatureVerifier for NativeCryptoVerifier {
    fn backend_name(&self) -> &'static str {
        "native-fips204-ed25519"
    }

    fn verify_signature(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        if public_key.len() != algorithm.public_key_len() {
            return Err(VerifyError::new(format!(
                "{algorithm} public key length {} does not match required {} bytes",
                public_key.len(),
                algorithm.public_key_len()
            )));
        }
        if signature.len() != algorithm.signature_len() {
            return Err(VerifyError::new(format!(
                "{algorithm} signature length {} does not match required {} bytes",
                signature.len(),
                algorithm.signature_len()
            )));
        }
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let pk = Ed25519PublicKey::from_slice(public_key).map_err(|error| {
                    VerifyError::new(format!("invalid ed25519 public key: {error}"))
                })?;
                let sig = Ed25519Signature::from_slice(signature).map_err(|error| {
                    VerifyError::new(format!("invalid ed25519 signature: {error}"))
                })?;
                pk.verify(message, &sig).map_err(|error| {
                    VerifyError::new(format!("ed25519 signature verification failed: {error}"))
                })
            }
            SignatureAlgorithm::MlDsa87 => {
                let pk_bytes: [u8; ml_dsa_87::PK_LEN] = public_key.try_into().map_err(|_| {
                    VerifyError::new("ml-dsa-87 public key byte length conversion failed")
                })?;
                let sig_bytes: [u8; ml_dsa_87::SIG_LEN] = signature.try_into().map_err(|_| {
                    VerifyError::new("ml-dsa-87 signature byte length conversion failed")
                })?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_bytes).map_err(|detail| {
                    VerifyError::new(format!("invalid ml-dsa-87 public key: {detail}"))
                })?;
                // FIPS 204 Algorithm 3 ML-DSA.Verify(pk, M, sig, ctx = "") over
                // the domain-separated canonical manifest payload.
                if !pk.verify(message, &sig_bytes, &[]) {
                    return Err(VerifyError::new("ml-dsa-87 signature verification failed"));
                }
                Ok(())
            }
        }
    }
}

/// Fail-closed backend for testing or environments without a configured
/// cryptographic verification provider.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableCryptoBackend;

impl SignatureVerifier for UnavailableCryptoBackend {
    fn backend_name(&self) -> &'static str {
        "unavailable-fail-closed"
    }

    fn verify_signature(
        &self,
        algorithm: SignatureAlgorithm,
        _public_key: &[u8],
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), VerifyError> {
        Err(VerifyError::new(format!(
            "no cryptographic verification backend is available for {algorithm}; failing closed"
        )))
    }
}

/// Opt-in host OpenSSL 3.5+ CLI backend for Ed25519 and FIPS 204 ML-DSA-87.
///
/// Fails closed if `openssl` is missing, older than 3.5.0, rejects the key or
/// signature format, or returns a non-zero exit status. Never invents bespoke
/// cryptography.
#[derive(Clone, Debug)]
pub struct OpenSslCliVerifier {
    binary: PathBuf,
}

impl Default for OpenSslCliVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenSslCliVerifier {
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from("openssl"),
        }
    }

    pub fn with_binary(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    pub fn probe_version(&self) -> Result<(u32, u32, u32), VerifyError> {
        let output = Command::new(&self.binary)
            .arg("version")
            .output()
            .map_err(|error| {
                VerifyError::new(format!(
                    "openssl backend unavailable ({}): {error}",
                    self.binary.display()
                ))
            })?;
        if !output.status.success() {
            return Err(VerifyError::new(format!(
                "openssl version probe failed with exit status {}",
                output.status
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let version = parse_openssl_version(&stdout)?;
        if version < (3, 5, 0) {
            return Err(VerifyError::new(format!(
                "openssl {}.{}.{} is below 3.5.0 required for FIPS 204 ML-DSA-87 support",
                version.0, version.1, version.2
            )));
        }
        Ok(version)
    }
}

impl SignatureVerifier for OpenSslCliVerifier {
    fn backend_name(&self) -> &'static str {
        "openssl-cli-3.5+"
    }

    fn verify_signature(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        if public_key.len() != algorithm.public_key_len() {
            return Err(VerifyError::new(format!(
                "{algorithm} public key length {} does not match required {} bytes",
                public_key.len(),
                algorithm.public_key_len()
            )));
        }
        if signature.len() != algorithm.signature_len() {
            return Err(VerifyError::new(format!(
                "{algorithm} signature length {} does not match required {} bytes",
                signature.len(),
                algorithm.signature_len()
            )));
        }

        let _ = self.probe_version()?;
        let spki_der = encode_spki_der(algorithm, public_key)?;
        let temp_dir = ScratchTempDir::new()?;
        let pub_path = temp_dir.path().join("pubkey.der");
        let msg_path = temp_dir.path().join("payload.bin");
        let sig_path = temp_dir.path().join("signature.bin");
        fs::write(&pub_path, &spki_der)
            .map_err(|error| VerifyError::new(format!("write temporary public key: {error}")))?;
        fs::write(&msg_path, message)
            .map_err(|error| VerifyError::new(format!("write temporary payload: {error}")))?;
        fs::write(&sig_path, signature)
            .map_err(|error| VerifyError::new(format!("write temporary signature: {error}")))?;

        let output = Command::new(&self.binary)
            .arg("pkeyutl")
            .arg("-verify")
            .arg("-pubin")
            .arg("-inkey")
            .arg(&pub_path)
            .arg("-keyform")
            .arg("DER")
            .arg("-rawin")
            .arg("-in")
            .arg(&msg_path)
            .arg("-sigfile")
            .arg(&sig_path)
            .output()
            .map_err(|error| {
                VerifyError::new(format!("openssl pkeyutl invocation failed: {error}"))
            })?;

        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            let detail = detail.trim();
            return Err(VerifyError::new(if detail.is_empty() {
                format!("openssl rejected {algorithm} signature")
            } else {
                format!("openssl rejected {algorithm} signature: {detail}")
            }));
        }
        Ok(())
    }
}

struct ScratchTempDir(PathBuf);

impl ScratchTempDir {
    fn new() -> Result<Self, VerifyError> {
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let sequence = TEMP_DIR_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let candidate = base.join(format!(
                "sealr-release-auth-{}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(VerifyError::new(format!(
                        "create temporary verifier directory: {error}"
                    )));
                }
            }
        }
        Err(VerifyError::new(
            "could not allocate unique temporary verifier directory",
        ))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse_openssl_version(text: &str) -> Result<(u32, u32, u32), VerifyError> {
    let trimmed = text.trim();
    let rest = trimmed.strip_prefix("OpenSSL ").ok_or_else(|| {
        VerifyError::new(format!(
            "unrecognized openssl version output {trimmed:?}; OpenSSL 3.5+ is required"
        ))
    })?;
    let token = rest.split_whitespace().next().unwrap_or("");
    let clean = token.split('-').next().unwrap_or("");
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() != 3 {
        return Err(VerifyError::new(format!(
            "cannot parse OpenSSL semantic version from {trimmed:?}"
        )));
    }
    let major = parts[0]
        .parse::<u32>()
        .map_err(|_| VerifyError::new(format!("invalid OpenSSL major version in {trimmed:?}")))?;
    let minor = parts[1]
        .parse::<u32>()
        .map_err(|_| VerifyError::new(format!("invalid OpenSSL minor version in {trimmed:?}")))?;
    let patch_digits: String = parts[2]
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if patch_digits.is_empty() {
        return Err(VerifyError::new(format!(
            "invalid OpenSSL patch version in {trimmed:?}"
        )));
    }
    let patch = patch_digits
        .parse::<u32>()
        .map_err(|_| VerifyError::new(format!("invalid OpenSSL patch version in {trimmed:?}")))?;
    Ok((major, minor, patch))
}

fn encode_spki_der(
    algorithm: SignatureAlgorithm,
    public_key: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    if public_key.len() != algorithm.public_key_len() {
        return Err(VerifyError::new(format!(
            "{algorithm} public key length {} does not match {} bytes",
            public_key.len(),
            algorithm.public_key_len()
        )));
    }
    let prefix: &[u8] = match algorithm {
        SignatureAlgorithm::Ed25519 => &ED25519_SPKI_DER_PREFIX,
        SignatureAlgorithm::MlDsa87 => &ML_DSA_87_SPKI_DER_PREFIX,
    };
    let mut der = Vec::with_capacity(prefix.len() + public_key.len());
    der.extend_from_slice(prefix);
    der.extend_from_slice(public_key);
    Ok(der)
}

pub fn compute_archive_digests_reader<R: Read>(
    reader: &mut R,
) -> Result<ObservedArchiveDigests, VerifyError> {
    let mut sha256 = Sha256::new();
    let mut sha384 = Sha384::new();
    let mut sha512 = Sha512::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut size: u64 = 0;

    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| VerifyError::new(format!("archive read: {error}")))?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        sha256.update(chunk);
        sha384.update(chunk);
        sha512.update(chunk);
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| VerifyError::new("archive byte length overflowed u64"))?;
    }

    Ok(ObservedArchiveDigests {
        size,
        sha256: encode_hex(&sha256.finalize()),
        sha384: Some(encode_hex(&sha384.finalize())),
        sha512: Some(encode_hex(&sha512.finalize())),
    })
}

pub fn compute_archive_digests_path(path: &Path) -> Result<ObservedArchiveDigests, VerifyError> {
    let mut file =
        File::open(path).map_err(|error| VerifyError::new(format!("archive open: {error}")))?;
    compute_archive_digests_reader(&mut file)
}

pub fn compute_archive_digests_bytes(bytes: &[u8]) -> ObservedArchiveDigests {
    ObservedArchiveDigests {
        size: bytes.len() as u64,
        sha256: encode_hex(&Sha256::digest(bytes)),
        sha384: Some(encode_hex(&Sha384::digest(bytes))),
        sha512: Some(encode_hex(&Sha512::digest(bytes))),
    }
}

pub fn parse_release_manifest_json(bytes: &[u8]) -> Result<ReleaseManifest, VerifyError> {
    verify_bounded(bytes, MAX_RELEASE_MANIFEST_BYTES, "release manifest")?;
    reject_duplicate_json_properties(bytes)?;
    serde_json::from_slice(bytes)
        .map_err(|error| VerifyError::new(format!("release manifest JSON: {error}")))
}

pub fn parse_trust_roots_json(bytes: &[u8]) -> Result<TrustRootSet, VerifyError> {
    verify_bounded(bytes, MAX_TRUST_ROOTS_BYTES, "trust root set")?;
    reject_duplicate_json_properties(bytes)?;
    serde_json::from_slice(bytes)
        .map_err(|error| VerifyError::new(format!("trust root set JSON: {error}")))
}

pub fn parse_github_attestation_json(
    bytes: &[u8],
) -> Result<GitHubAttestationEvidence, VerifyError> {
    verify_bounded(
        bytes,
        MAX_ATTESTATION_EVIDENCE_BYTES,
        "GitHub attestation evidence",
    )?;
    reject_duplicate_json_properties(bytes)?;
    serde_json::from_slice(bytes)
        .map_err(|error| VerifyError::new(format!("GitHub attestation evidence JSON: {error}")))
}

/// Constructs the exact domain-separated canonical signed payload binding every
/// release metadata field in `sealr.release-manifest.v1` (excluding `signatures`).
pub fn canonical_signed_payload(manifest: &ReleaseManifest) -> Result<Vec<u8>, VerifyError> {
    validate_manifest_structure(manifest)?;

    // Deterministic RFC 8785 key order (UTF-16 code unit lexicographical).
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(RELEASE_MANIFEST_SIGNING_DOMAIN.as_bytes());
    out.push(b'{');
    write_json_kv_str(&mut out, "archive_name", &manifest.archive_name, true);
    write_json_kv_u64(&mut out, "archive_size", manifest.archive_size, false);
    write_json_kv_bool(
        &mut out,
        "attestation_required",
        manifest.attestation_required,
        false,
    );
    out.extend_from_slice(b",\"digests\":{");
    write_json_kv_str(&mut out, "sha256", &manifest.digests.sha256, true);
    write_json_kv_str(&mut out, "sha384", &manifest.digests.sha384, false);
    write_json_kv_str(&mut out, "sha512", &manifest.digests.sha512, false);
    out.push(b'}');
    write_json_kv_str(&mut out, "expires_at", &manifest.expires_at, false);
    write_json_kv_str(&mut out, "issued_at", &manifest.issued_at, false);
    write_json_kv_u64(&mut out, "manifest_epoch", manifest.manifest_epoch, false);
    write_json_kv_str(&mut out, "repository", &manifest.repository, false);
    write_json_kv_str(&mut out, "schema", &manifest.schema, false);
    write_json_kv_str(&mut out, "source_commit", &manifest.source_commit, false);
    write_json_kv_str(&mut out, "tag", &manifest.tag, false);
    write_json_kv_str(&mut out, "target", &manifest.target, false);
    write_json_kv_str(&mut out, "version", &manifest.version, false);
    out.push(b'}');
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_release_manifest_json(
    manifest_bytes: &[u8],
    trust_roots_bytes: Option<&[u8]>,
    observed_archive: &ObservedArchiveDigests,
    github_attestation: Option<&GitHubAttestationEvidence>,
    profile: ReleaseVerificationProfile,
    verification_time: UtcTimestamp,
    verifier: &dyn SignatureVerifier,
) -> Result<ReleaseVerificationReceipt, VerifyError> {
    let manifest = parse_release_manifest_json(manifest_bytes)?;
    let trust_roots = trust_roots_bytes.map(parse_trust_roots_json).transpose()?;
    verify_release_manifest(
        &manifest,
        trust_roots.as_ref(),
        observed_archive,
        github_attestation,
        profile,
        verification_time,
        verifier,
    )
}

pub fn verify_release_manifest(
    manifest: &ReleaseManifest,
    trust_roots: Option<&TrustRootSet>,
    observed_archive: &ObservedArchiveDigests,
    github_attestation: Option<&GitHubAttestationEvidence>,
    profile: ReleaseVerificationProfile,
    verification_time: UtcTimestamp,
    verifier: &dyn SignatureVerifier,
) -> Result<ReleaseVerificationReceipt, VerifyError> {
    let parsed = validate_manifest_structure(manifest)?;

    // Always require valid GitHub immutable-release + provenance attestation
    // evidence across every profile so the existing release gate is never weakened.
    verify_github_attestation(manifest, github_attestation)?;

    // Enforce manifest validity window.
    if verification_time < parsed.issued_at {
        return Err(VerifyError::new(
            "release manifest issued_at is in the future relative to verification time",
        ));
    }
    if verification_time > parsed.expires_at {
        return Err(VerifyError::new(
            "release manifest has expired relative to verification time",
        ));
    }

    // Verify observed archive size and algorithm-agile digests.
    let verified_digests = verify_archive_digests(manifest, observed_archive, profile)?;

    // Validate trust roots whenever provided, and require them for independently
    // anchored profiles.
    let validated_roots = match trust_roots {
        Some(roots) => {
            let validated = validate_trust_root_set(roots)?;
            enforce_rollback_floor(&parsed.version, manifest.manifest_epoch, &validated)?;
            Some(validated)
        }
        None => {
            if matches!(
                profile,
                ReleaseVerificationProfile::DualAnchorHybrid
                    | ReleaseVerificationProfile::PostQuantumStrict
            ) {
                return Err(VerifyError::new(format!(
                    "profile {profile} requires an independently provisioned trust-root set"
                )));
            }
            None
        }
    };

    // Parse and validate wire format of every signature entry up front so
    // malformed or unknown algorithm suites can never hide in any profile.
    let decoded_signatures = decode_and_validate_signatures(&manifest.signatures)?;

    match profile {
        ReleaseVerificationProfile::LegacyAttested => Ok(ReleaseVerificationReceipt {
            schema: RELEASE_VERIFICATION_RECEIPT_SCHEMA.to_owned(),
            profile,
            repository: manifest.repository.clone(),
            version: manifest.version.clone(),
            tag: manifest.tag.clone(),
            source_commit: manifest.source_commit.clone(),
            target: manifest.target.clone(),
            archive_name: manifest.archive_name.clone(),
            archive_size: manifest.archive_size,
            manifest_epoch: manifest.manifest_epoch,
            unsigned_local_evidence: false,
            github_attestation_verified: true,
            independent_root_authenticated: false,
            verified_digests,
            verified_algorithms: Vec::new(),
            verified_key_ids: Vec::new(),
            crypto_backend: verifier.backend_name().to_owned(),
            fips_validation_claimed: false,
        }),
        ReleaseVerificationProfile::DualAnchorHybrid
        | ReleaseVerificationProfile::PostQuantumStrict => {
            let roots = validated_roots.expect("trust roots required for signed profiles");
            let payload = canonical_signed_payload(manifest)?;
            let mut verified_algorithms = BTreeSet::new();
            let mut verified_key_ids = BTreeSet::new();
            let mut verified_ed25519_keys = BTreeSet::new();
            let mut verified_mldsa87_keys = BTreeSet::new();

            for signature in &decoded_signatures {
                if roots.revoked_key_ids.contains(signature.key_id) {
                    return Err(VerifyError::new(format!(
                        "signature references revoked root key {:?}",
                        signature.key_id
                    )));
                }

                // In PostQuantumStrict, Ed25519 signatures are optional and may
                // accompany a dual-signed manifest even when the verifier only
                // provisions ML-DSA-87 trust roots. If an Ed25519 root IS
                // provisioned, verify it rather than ignoring a tampered entry.
                let required_by_profile = match profile {
                    ReleaseVerificationProfile::DualAnchorHybrid => true,
                    ReleaseVerificationProfile::PostQuantumStrict => {
                        signature.algorithm == SignatureAlgorithm::MlDsa87
                            || roots.keys.contains_key(signature.key_id)
                    }
                    ReleaseVerificationProfile::LegacyAttested => false,
                };
                if !required_by_profile {
                    continue;
                }

                let root = roots.keys.get(signature.key_id).ok_or_else(|| {
                    VerifyError::new(format!(
                        "signature references untrusted root key {:?}",
                        signature.key_id
                    ))
                })?;
                if roots.revoked_public_keys.contains(&root.public_key) {
                    return Err(VerifyError::new(format!(
                        "signature key {:?} reuses revoked root public key material",
                        signature.key_id
                    )));
                }

                if root.algorithm != signature.algorithm {
                    return Err(VerifyError::new(format!(
                        "signature algorithm {} does not match trust root {:?} algorithm {}",
                        signature.algorithm, signature.key_id, root.algorithm
                    )));
                }
                if verification_time < root.not_before || verification_time > root.not_after {
                    return Err(VerifyError::new(format!(
                        "trust root key {:?} is outside its validity window at verification time",
                        signature.key_id
                    )));
                }
                if parsed.issued_at < root.not_before || parsed.issued_at > root.not_after {
                    return Err(VerifyError::new(format!(
                        "release manifest issued_at is outside trust root key {:?} validity window",
                        signature.key_id
                    )));
                }

                verifier
                    .verify_signature(
                        signature.algorithm,
                        &root.public_key,
                        &payload,
                        &signature.bytes,
                    )
                    .map_err(|error| {
                        error.context(&format!(
                            "signature verification failed for key {:?} ({})",
                            signature.key_id, signature.algorithm
                        ))
                    })?;

                verified_algorithms.insert(signature.algorithm);
                verified_key_ids.insert(signature.key_id.to_owned());
                match signature.algorithm {
                    SignatureAlgorithm::Ed25519 => {
                        verified_ed25519_keys.insert(signature.key_id);
                    }
                    SignatureAlgorithm::MlDsa87 => {
                        verified_mldsa87_keys.insert(signature.key_id);
                    }
                }
            }

            if !verified_ed25519_keys.is_disjoint(&verified_mldsa87_keys) {
                return Err(VerifyError::new(
                    "RFC 10073 section 9.3 violation: ed25519 and ml-dsa-87 signatures must use distinct keys",
                ));
            }

            match profile {
                ReleaseVerificationProfile::DualAnchorHybrid => {
                    if !verified_algorithms.contains(&SignatureAlgorithm::Ed25519) {
                        return Err(VerifyError::new(
                            "dual-anchor-hybrid profile requires a valid ed25519 signature",
                        ));
                    }
                    if !verified_algorithms.contains(&SignatureAlgorithm::MlDsa87) {
                        return Err(VerifyError::new(
                            "dual-anchor-hybrid profile requires a valid ml-dsa-87 signature",
                        ));
                    }
                }
                ReleaseVerificationProfile::PostQuantumStrict => {
                    if !verified_algorithms.contains(&SignatureAlgorithm::MlDsa87) {
                        return Err(VerifyError::new(
                            "post-quantum-strict profile requires a valid ml-dsa-87 signature",
                        ));
                    }
                }
                ReleaseVerificationProfile::LegacyAttested => unreachable!(),
            }

            Ok(ReleaseVerificationReceipt {
                schema: RELEASE_VERIFICATION_RECEIPT_SCHEMA.to_owned(),
                profile,
                repository: manifest.repository.clone(),
                version: manifest.version.clone(),
                tag: manifest.tag.clone(),
                source_commit: manifest.source_commit.clone(),
                target: manifest.target.clone(),
                archive_name: manifest.archive_name.clone(),
                archive_size: manifest.archive_size,
                manifest_epoch: manifest.manifest_epoch,
                unsigned_local_evidence: false,
                github_attestation_verified: true,
                independent_root_authenticated: true,
                verified_digests,
                verified_algorithms: verified_algorithms
                    .into_iter()
                    .map(|alg| alg.as_str().to_owned())
                    .collect(),
                verified_key_ids: verified_key_ids.into_iter().collect(),
                crypto_backend: verifier.backend_name().to_owned(),
                fips_validation_claimed: false,
            })
        }
    }
}

struct ParsedManifestMeta {
    version: SemVer,
    issued_at: UtcTimestamp,
    expires_at: UtcTimestamp,
}

fn validate_manifest_structure(
    manifest: &ReleaseManifest,
) -> Result<ParsedManifestMeta, VerifyError> {
    if manifest.schema != RELEASE_MANIFEST_SCHEMA {
        return Err(VerifyError::new(format!(
            "unsupported release manifest schema {:?}",
            manifest.schema
        )));
    }
    if manifest.repository != EXPECTED_REPOSITORY {
        return Err(VerifyError::new(format!(
            "release manifest repository {:?} does not match {EXPECTED_REPOSITORY:?}",
            manifest.repository
        )));
    }
    let version = SemVer::parse(&manifest.version)?;
    let expected_tag = format!("v{version}");
    if manifest.tag != expected_tag {
        return Err(VerifyError::new(format!(
            "release manifest tag {:?} does not match expected {expected_tag:?}",
            manifest.tag
        )));
    }
    verify_fixed_hex(&manifest.source_commit, 40, "source_commit")?;
    let target = ReleaseTarget::parse(&manifest.target)?;
    let expected_archive = target.expected_archive_name(&version);
    if manifest.archive_name != expected_archive {
        return Err(VerifyError::new(format!(
            "release manifest archive_name {:?} does not match expected {expected_archive:?}",
            manifest.archive_name
        )));
    }
    if manifest.archive_size == 0 {
        return Err(VerifyError::new(
            "release manifest archive_size must be > 0",
        ));
    }
    verify_fixed_hex(&manifest.digests.sha256, 64, "digests.sha256")?;
    verify_fixed_hex(&manifest.digests.sha384, 96, "digests.sha384")?;
    verify_fixed_hex(&manifest.digests.sha512, 128, "digests.sha512")?;

    let issued_at = UtcTimestamp::parse_rfc3339_utc(&manifest.issued_at)?;
    let expires_at = UtcTimestamp::parse_rfc3339_utc(&manifest.expires_at)?;
    if expires_at <= issued_at {
        return Err(VerifyError::new(
            "release manifest expires_at must be strictly after issued_at",
        ));
    }
    if manifest.manifest_epoch == 0 {
        return Err(VerifyError::new(
            "release manifest manifest_epoch must be >= 1",
        ));
    }
    if !manifest.attestation_required {
        return Err(VerifyError::new(
            "release manifest must set attestation_required=true; GitHub build provenance cannot be disabled",
        ));
    }
    if manifest.signatures.len() > MAX_SIGNATURES {
        return Err(VerifyError::new(format!(
            "release manifest exceeds maximum of {MAX_SIGNATURES} signatures"
        )));
    }
    Ok(ParsedManifestMeta {
        version,
        issued_at,
        expires_at,
    })
}

fn verify_github_attestation(
    manifest: &ReleaseManifest,
    attestation: Option<&GitHubAttestationEvidence>,
) -> Result<(), VerifyError> {
    let attestation = attestation.ok_or_else(|| {
        VerifyError::new(
            "missing GitHub build provenance attestation evidence; release authenticity cannot bypass GitHub attestation",
        )
    })?;
    if !attestation.verified {
        return Err(VerifyError::new(
            "GitHub build provenance attestation is not verified",
        ));
    }
    if !attestation.immutable_release_verified {
        return Err(VerifyError::new(
            "GitHub immutable release state is not verified",
        ));
    }
    if attestation.repository != manifest.repository {
        return Err(VerifyError::new(format!(
            "GitHub attestation repository {:?} does not match manifest repository {:?}",
            attestation.repository, manifest.repository
        )));
    }
    if attestation.signer_workflow != EXPECTED_SIGNER_WORKFLOW {
        return Err(VerifyError::new(format!(
            "GitHub attestation signer_workflow {:?} does not match {EXPECTED_SIGNER_WORKFLOW:?}",
            attestation.signer_workflow
        )));
    }
    if attestation.source_digest != manifest.source_commit {
        return Err(VerifyError::new(
            "GitHub attestation source_digest does not match manifest source_commit",
        ));
    }
    let expected_ref = format!("refs/tags/{}", manifest.tag);
    if attestation.source_ref != expected_ref {
        return Err(VerifyError::new(format!(
            "GitHub attestation source_ref {:?} does not match expected {expected_ref:?}",
            attestation.source_ref
        )));
    }
    if attestation.signer_digest != manifest.source_commit {
        return Err(VerifyError::new(
            "GitHub attestation signer_digest does not match manifest source_commit",
        ));
    }
    if !attestation.deny_self_hosted_runners {
        return Err(VerifyError::new(
            "GitHub attestation must enforce deny_self_hosted_runners=true",
        ));
    }
    Ok(())
}

fn verify_archive_digests(
    manifest: &ReleaseManifest,
    observed: &ObservedArchiveDigests,
    profile: ReleaseVerificationProfile,
) -> Result<VerifiedDigests, VerifyError> {
    if observed.size != manifest.archive_size {
        return Err(VerifyError::new(format!(
            "observed archive size {} does not match manifest archive_size {}",
            observed.size, manifest.archive_size
        )));
    }
    verify_fixed_hex(&observed.sha256, 64, "observed archive sha256")?;
    if observed.sha256 != manifest.digests.sha256 {
        return Err(VerifyError::new(
            "observed archive SHA-256 digest does not match manifest digests.sha256",
        ));
    }

    let require_agile = matches!(
        profile,
        ReleaseVerificationProfile::DualAnchorHybrid
            | ReleaseVerificationProfile::PostQuantumStrict
    );

    let verified_sha384 = match observed.sha384.as_deref() {
        Some(actual) => {
            verify_fixed_hex(actual, 96, "observed archive sha384")?;
            if actual != manifest.digests.sha384 {
                return Err(VerifyError::new(
                    "observed archive SHA-384 digest does not match manifest digests.sha384",
                ));
            }
            Some(actual.to_owned())
        }
        None if require_agile => {
            return Err(VerifyError::new(format!(
                "profile {profile} requires observed archive SHA-384 digest verification"
            )));
        }
        None => None,
    };

    let verified_sha512 = match observed.sha512.as_deref() {
        Some(actual) => {
            verify_fixed_hex(actual, 128, "observed archive sha512")?;
            if actual != manifest.digests.sha512 {
                return Err(VerifyError::new(
                    "observed archive SHA-512 digest does not match manifest digests.sha512",
                ));
            }
            Some(actual.to_owned())
        }
        None if require_agile => {
            return Err(VerifyError::new(format!(
                "profile {profile} requires observed archive SHA-512 digest verification"
            )));
        }
        None => None,
    };

    Ok(VerifiedDigests {
        sha256: observed.sha256.clone(),
        sha384: verified_sha384,
        sha512: verified_sha512,
    })
}

struct ValidatedRootKey {
    algorithm: SignatureAlgorithm,
    public_key: Vec<u8>,
    not_before: UtcTimestamp,
    not_after: UtcTimestamp,
}

struct ValidatedTrustRootSet {
    min_version: SemVer,
    min_manifest_epoch: u64,
    keys: HashMap<String, ValidatedRootKey>,
    revoked_key_ids: HashSet<String>,
    revoked_public_keys: HashSet<Vec<u8>>,
}

fn validate_trust_root_set(roots: &TrustRootSet) -> Result<ValidatedTrustRootSet, VerifyError> {
    if roots.schema != TRUST_ROOTS_SCHEMA {
        return Err(VerifyError::new(format!(
            "unsupported trust root set schema {:?}",
            roots.schema
        )));
    }
    if roots.repository != EXPECTED_REPOSITORY {
        return Err(VerifyError::new(format!(
            "trust root set repository {:?} does not match {EXPECTED_REPOSITORY:?}",
            roots.repository
        )));
    }
    let min_version = SemVer::parse(&roots.min_version)?;
    if roots.roots.len() > MAX_ROOT_KEYS {
        return Err(VerifyError::new(format!(
            "trust root set exceeds maximum of {MAX_ROOT_KEYS} root keys"
        )));
    }
    if roots.revoked_key_ids.len() > MAX_REVOKED_KEYS {
        return Err(VerifyError::new(format!(
            "trust root set exceeds maximum of {MAX_REVOKED_KEYS} revoked key ids"
        )));
    }

    let mut keys = HashMap::with_capacity(roots.roots.len());
    let mut seen_public_keys: HashMap<Vec<u8>, String> = HashMap::with_capacity(roots.roots.len());
    let mut ed25519_keys: HashMap<[u8; 32], String> = HashMap::new();
    let mut mldsa87_rho_prefixes: HashMap<[u8; 32], String> = HashMap::new();
    for entry in &roots.roots {
        validate_key_id(&entry.key_id)?;
        let algorithm = SignatureAlgorithm::parse(&entry.algorithm)?;
        let public_key = decode_hex(&entry.public_key_hex, "trust root public_key_hex")?;
        if public_key.len() != algorithm.public_key_len() {
            return Err(VerifyError::new(format!(
                "trust root key {:?} ({algorithm}) public key is {} bytes, expected exact {} bytes",
                entry.key_id,
                public_key.len(),
                algorithm.public_key_len()
            )));
        }
        // RFC 10073 section 9.3 key separation: forbid reusing identical raw
        // public key material across distinct key IDs or roles.
        if let Some(existing_id) = seen_public_keys.insert(public_key.clone(), entry.key_id.clone())
        {
            return Err(VerifyError::new(format!(
                "RFC 10073 section 9.3 key separation violation: trust root {:?} reuses public key bytes already assigned to {:?}",
                entry.key_id, existing_id
            )));
        }
        // Also forbid sharing a 32-byte key/seed prefix between classical
        // Ed25519 keys and ML-DSA-87 public keys (whose first 32 bytes are rho).
        let prefix: [u8; 32] = public_key[..32]
            .try_into()
            .expect("all supported public keys are at least 32 bytes");
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                if let Some(pq_id) = mldsa87_rho_prefixes.get(&prefix) {
                    return Err(VerifyError::new(format!(
                        "RFC 10073 section 9.3 key separation violation: ed25519 key {:?} shares 32-byte key material with ml-dsa-87 key {:?}",
                        entry.key_id, pq_id
                    )));
                }
                ed25519_keys.insert(prefix, entry.key_id.clone());
            }
            SignatureAlgorithm::MlDsa87 => {
                if let Some(ed_id) = ed25519_keys.get(&prefix) {
                    return Err(VerifyError::new(format!(
                        "RFC 10073 section 9.3 key separation violation: ml-dsa-87 key {:?} shares 32-byte key material with ed25519 key {:?}",
                        entry.key_id, ed_id
                    )));
                }
                mldsa87_rho_prefixes.insert(prefix, entry.key_id.clone());
            }
        }
        let not_before = UtcTimestamp::parse_rfc3339_utc(&entry.not_before)?;
        let not_after = UtcTimestamp::parse_rfc3339_utc(&entry.not_after)?;
        if not_after <= not_before {
            return Err(VerifyError::new(format!(
                "trust root key {:?} not_after must be strictly after not_before",
                entry.key_id
            )));
        }
        if keys
            .insert(
                entry.key_id.clone(),
                ValidatedRootKey {
                    algorithm,
                    public_key,
                    not_before,
                    not_after,
                },
            )
            .is_some()
        {
            return Err(VerifyError::new(format!(
                "trust root set contains duplicate key_id {:?}",
                entry.key_id
            )));
        }
    }

    let mut revoked_key_ids = HashSet::with_capacity(roots.revoked_key_ids.len());
    let mut revoked_public_keys = HashSet::new();
    for revoked in &roots.revoked_key_ids {
        validate_key_id(revoked)?;
        if !revoked_key_ids.insert(revoked.clone()) {
            return Err(VerifyError::new(format!(
                "trust root set contains duplicate revoked_key_id {revoked:?}"
            )));
        }
        if let Some(root_key) = keys.get(revoked) {
            revoked_public_keys.insert(root_key.public_key.clone());
        }
    }

    Ok(ValidatedTrustRootSet {
        min_version,
        min_manifest_epoch: roots.min_manifest_epoch,
        keys,
        revoked_key_ids,
        revoked_public_keys,
    })
}

fn enforce_rollback_floor(
    version: &SemVer,
    manifest_epoch: u64,
    roots: &ValidatedTrustRootSet,
) -> Result<(), VerifyError> {
    if version < &roots.min_version {
        return Err(VerifyError::new(format!(
            "release version {version} is below monotonic rollback floor {}",
            roots.min_version
        )));
    }
    if manifest_epoch < roots.min_manifest_epoch {
        return Err(VerifyError::new(format!(
            "release manifest_epoch {manifest_epoch} is below monotonic rollback floor {}",
            roots.min_manifest_epoch
        )));
    }
    Ok(())
}

struct DecodedSignature<'a> {
    key_id: &'a str,
    algorithm: SignatureAlgorithm,
    bytes: Vec<u8>,
}

fn decode_and_validate_signatures(
    signatures: &[ReleaseSignature],
) -> Result<Vec<DecodedSignature<'_>>, VerifyError> {
    let mut seen_keys = HashSet::with_capacity(signatures.len());
    let mut seen_sig_bytes: HashSet<Vec<u8>> = HashSet::with_capacity(signatures.len());
    let mut decoded = Vec::with_capacity(signatures.len());
    for entry in signatures {
        validate_key_id(&entry.key_id)?;
        if !seen_keys.insert(entry.key_id.as_str()) {
            return Err(VerifyError::new(format!(
                "release manifest contains duplicate signature for key_id {:?}",
                entry.key_id
            )));
        }
        let algorithm = SignatureAlgorithm::parse(&entry.algorithm)?;
        let bytes = decode_hex(&entry.signature_hex, "signature_hex")?;
        if bytes.len() != algorithm.signature_len() {
            return Err(VerifyError::new(format!(
                "signature for key {:?} ({algorithm}) is {} bytes, expected exact {} bytes",
                entry.key_id,
                bytes.len(),
                algorithm.signature_len()
            )));
        }
        if !seen_sig_bytes.insert(bytes.clone()) {
            return Err(VerifyError::new(format!(
                "release manifest contains duplicate signature bytes for key_id {:?}",
                entry.key_id
            )));
        }
        decoded.push(DecodedSignature {
            key_id: entry.key_id.as_str(),
            algorithm,
            bytes,
        });
    }
    Ok(decoded)
}

fn validate_key_id(key_id: &str) -> Result<(), VerifyError> {
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_BYTES {
        return Err(VerifyError::new(format!(
            "key_id {key_id:?} must be 1 through {MAX_KEY_ID_BYTES} ASCII characters"
        )));
    }
    if !key_id.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
    }) {
        return Err(VerifyError::new(format!(
            "key_id {key_id:?} contains disallowed characters; allowed set is [a-z0-9._-]"
        )));
    }
    Ok(())
}

fn verify_fixed_hex(
    value: &str,
    expected_hex_chars: usize,
    label: &str,
) -> Result<(), VerifyError> {
    if value.len() != expected_hex_chars {
        return Err(VerifyError::new(format!(
            "{label} must contain {expected_hex_chars} lowercase hexadecimal characters"
        )));
    }
    let _ = decode_hex(value, label)?;
    Ok(())
}

fn verify_bounded(bytes: &[u8], limit: usize, label: &str) -> Result<(), VerifyError> {
    if bytes.is_empty() {
        return Err(VerifyError::new(format!("{label} is empty")));
    }
    if bytes.len() > limit {
        return Err(VerifyError::new(format!(
            "{label} exceeds the {limit}-byte limit"
        )));
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("writing to a string cannot fail");
    }
    output
}

fn write_json_kv_str(out: &mut Vec<u8>, key: &str, value: &str, first: bool) {
    if !first {
        out.push(b',');
    }
    write_json_string(key, out);
    out.push(b':');
    write_json_string(value, out);
}

fn write_json_kv_u64(out: &mut Vec<u8>, key: &str, value: u64, first: bool) {
    if !first {
        out.push(b',');
    }
    write_json_string(key, out);
    out.push(b':');
    out.extend_from_slice(value.to_string().as_bytes());
}

fn write_json_kv_bool(out: &mut Vec<u8>, key: &str, value: bool, first: bool) {
    if !first {
        out.push(b',');
    }
    write_json_string(key, out);
    out.push(b':');
    out.extend_from_slice(if value { b"true" } else { b"false" });
}

fn write_json_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for character in text.chars() {
        match character {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{000c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            control if (control as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", control as u32).as_bytes());
            }
            other => {
                let mut encoded = [0_u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut encoded).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-only deterministic synthetic signer and verifier.
    ///
    /// Strictly compiled only under `#[cfg(test)]` and explicitly labeled
    /// synthetic; never compiled into production binaries and never claims
    /// cryptographic or FIPS security.
    struct SyntheticTestCrypto;

    impl SyntheticTestCrypto {
        fn derive_public_key(algorithm: SignatureAlgorithm, label: &str) -> Vec<u8> {
            expand_deterministic_bytes(
                b"sealr-synthetic-test-pubkey-v1",
                algorithm.as_str().as_bytes(),
                label.as_bytes(),
                b"",
                algorithm.public_key_len(),
            )
        }

        fn sign(algorithm: SignatureAlgorithm, public_key: &[u8], message: &[u8]) -> Vec<u8> {
            assert_eq!(public_key.len(), algorithm.public_key_len());
            expand_deterministic_bytes(
                b"sealr-synthetic-test-sig-v1",
                algorithm.as_str().as_bytes(),
                public_key,
                message,
                algorithm.signature_len(),
            )
        }
    }

    impl SignatureVerifier for SyntheticTestCrypto {
        fn backend_name(&self) -> &'static str {
            "synthetic-test-only-not-cryptographic"
        }

        fn verify_signature(
            &self,
            algorithm: SignatureAlgorithm,
            public_key: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), VerifyError> {
            if public_key.len() != algorithm.public_key_len() {
                return Err(VerifyError::new(
                    "synthetic test public key length mismatch",
                ));
            }
            if signature.len() != algorithm.signature_len() {
                return Err(VerifyError::new("synthetic test signature length mismatch"));
            }
            let expected = Self::sign(algorithm, public_key, message);
            if expected == signature {
                Ok(())
            } else {
                Err(VerifyError::new("synthetic test signature mismatch"))
            }
        }
    }

    fn expand_deterministic_bytes(
        domain: &[u8],
        alg: &[u8],
        key: &[u8],
        msg: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut counter: u32 = 0;
        while out.len() < len {
            let mut hasher = Sha512::new();
            hasher.update(domain);
            hasher.update([0]);
            hasher.update(alg);
            hasher.update([0]);
            hasher.update((key.len() as u64).to_be_bytes());
            hasher.update(key);
            hasher.update((msg.len() as u64).to_be_bytes());
            hasher.update(msg);
            hasher.update(counter.to_be_bytes());
            let block = hasher.finalize();
            let remaining = len - out.len();
            let take = remaining.min(block.len());
            out.extend_from_slice(&block[..take]);
            counter += 1;
        }
        out
    }

    struct Fixture {
        archive_bytes: Vec<u8>,
        observed: ObservedArchiveDigests,
        attestation: GitHubAttestationEvidence,
        roots: TrustRootSet,
        manifest: ReleaseManifest,
        now: UtcTimestamp,
        ed_key_old: Vec<u8>,
        pq_key_old: Vec<u8>,
        ed_key_new: Vec<u8>,
        pq_key_new: Vec<u8>,
    }

    impl Fixture {
        fn build() -> Self {
            let archive_bytes =
                b"sealr synthetic release archive fixture bytes v0.1.0-alpha.21".to_vec();
            let observed = compute_archive_digests_bytes(&archive_bytes);
            let commit = "603239ebc91e18abb96d753f6ab08c2e6550eeba".to_owned();
            let version = "0.1.0-alpha.21".to_owned();
            let tag = format!("v{version}");
            let target = "x86_64-unknown-linux-gnu".to_owned();
            let archive_name = format!("sealr-{version}-{target}.tar.gz");

            let ed_key_old =
                SyntheticTestCrypto::derive_public_key(SignatureAlgorithm::Ed25519, "ed-root-2026");
            let pq_key_old = SyntheticTestCrypto::derive_public_key(
                SignatureAlgorithm::MlDsa87,
                "mldsa87-root-2026",
            );
            let ed_key_new =
                SyntheticTestCrypto::derive_public_key(SignatureAlgorithm::Ed25519, "ed-root-2027");
            let pq_key_new = SyntheticTestCrypto::derive_public_key(
                SignatureAlgorithm::MlDsa87,
                "mldsa87-root-2027",
            );

            let roots = TrustRootSet {
                schema: TRUST_ROOTS_SCHEMA.to_owned(),
                repository: EXPECTED_REPOSITORY.to_owned(),
                min_version: "0.1.0-alpha.21".to_owned(),
                min_manifest_epoch: 10,
                roots: vec![
                    TrustRootKey {
                        key_id: "root-ed25519-2026".to_owned(),
                        algorithm: "ed25519".to_owned(),
                        public_key_hex: encode_hex(&ed_key_old),
                        not_before: "2026-01-01T00:00:00Z".to_owned(),
                        not_after: "2027-06-30T23:59:59Z".to_owned(),
                    },
                    TrustRootKey {
                        key_id: "root-mldsa87-2026".to_owned(),
                        algorithm: "ml-dsa-87".to_owned(),
                        public_key_hex: encode_hex(&pq_key_old),
                        not_before: "2026-01-01T00:00:00Z".to_owned(),
                        not_after: "2027-06-30T23:59:59Z".to_owned(),
                    },
                    TrustRootKey {
                        key_id: "root-ed25519-2027".to_owned(),
                        algorithm: "ed25519".to_owned(),
                        public_key_hex: encode_hex(&ed_key_new),
                        not_before: "2026-12-01T00:00:00Z".to_owned(),
                        not_after: "2028-12-31T23:59:59Z".to_owned(),
                    },
                    TrustRootKey {
                        key_id: "root-mldsa87-2027".to_owned(),
                        algorithm: "ml-dsa-87".to_owned(),
                        public_key_hex: encode_hex(&pq_key_new),
                        not_before: "2026-12-01T00:00:00Z".to_owned(),
                        not_after: "2028-12-31T23:59:59Z".to_owned(),
                    },
                ],
                revoked_key_ids: Vec::new(),
            };

            let mut manifest = ReleaseManifest {
                schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
                repository: EXPECTED_REPOSITORY.to_owned(),
                version,
                tag: tag.clone(),
                source_commit: commit.clone(),
                target,
                archive_name,
                archive_size: observed.size,
                digests: ReleaseDigests {
                    sha256: observed.sha256.clone(),
                    sha384: observed.sha384.clone().unwrap(),
                    sha512: observed.sha512.clone().unwrap(),
                },
                issued_at: "2026-12-20T00:00:00Z".to_owned(),
                expires_at: "2027-03-20T00:00:00Z".to_owned(),
                manifest_epoch: 12,
                attestation_required: true,
                signatures: Vec::new(),
            };

            let payload = canonical_signed_payload(&manifest).unwrap();
            manifest.signatures.push(ReleaseSignature {
                key_id: "root-ed25519-2026".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature_hex: encode_hex(&SyntheticTestCrypto::sign(
                    SignatureAlgorithm::Ed25519,
                    &ed_key_old,
                    &payload,
                )),
            });
            manifest.signatures.push(ReleaseSignature {
                key_id: "root-mldsa87-2026".to_owned(),
                algorithm: "ml-dsa-87".to_owned(),
                signature_hex: encode_hex(&SyntheticTestCrypto::sign(
                    SignatureAlgorithm::MlDsa87,
                    &pq_key_old,
                    &payload,
                )),
            });

            let attestation = GitHubAttestationEvidence {
                verified: true,
                immutable_release_verified: true,
                repository: EXPECTED_REPOSITORY.to_owned(),
                signer_workflow: EXPECTED_SIGNER_WORKFLOW.to_owned(),
                source_digest: commit.clone(),
                source_ref: format!("refs/tags/{tag}"),
                signer_digest: commit,
                deny_self_hosted_runners: true,
            };

            let now = UtcTimestamp::parse_rfc3339_utc("2026-12-29T00:00:00Z").unwrap();

            Self {
                archive_bytes,
                observed,
                attestation,
                roots,
                manifest,
                now,
                ed_key_old,
                pq_key_old,
                ed_key_new,
                pq_key_new,
            }
        }
    }

    #[test]
    fn valid_legacy_attested_preserves_baseline_and_marks_unanchored() {
        let fixture = Fixture::build();
        let receipt = verify_release_manifest(
            &fixture.manifest,
            None,
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::LegacyAttested,
            fixture.now,
            &UnavailableCryptoBackend,
        )
        .expect("legacy attested baseline should pass");

        assert_eq!(receipt.schema, RELEASE_VERIFICATION_RECEIPT_SCHEMA);
        assert_eq!(receipt.profile, ReleaseVerificationProfile::LegacyAttested);
        assert!(!receipt.unsigned_local_evidence);
        assert!(receipt.github_attestation_verified);
        assert!(!receipt.independent_root_authenticated);
        assert!(!receipt.fips_validation_claimed);
        assert!(receipt.verified_algorithms.is_empty());
        assert_eq!(receipt.verified_digests.sha256, fixture.observed.sha256);
    }

    #[test]
    fn valid_dual_anchor_hybrid_verifies_ed25519_mldsa87_and_all_digests() {
        let fixture = Fixture::build();
        let receipt = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .expect("dual-anchor-hybrid should verify");

        assert_eq!(
            receipt.profile,
            ReleaseVerificationProfile::DualAnchorHybrid
        );
        assert!(!receipt.unsigned_local_evidence);
        assert!(receipt.github_attestation_verified);
        assert!(receipt.independent_root_authenticated);
        assert!(!receipt.fips_validation_claimed);
        assert_eq!(receipt.verified_algorithms, vec!["ed25519", "ml-dsa-87"]);
        assert_eq!(
            receipt.verified_key_ids,
            vec!["root-ed25519-2026", "root-mldsa87-2026"]
        );
        assert_eq!(
            receipt.verified_digests.sha384.as_deref(),
            fixture.observed.sha384.as_deref()
        );
        assert_eq!(
            receipt.verified_digests.sha512.as_deref(),
            fixture.observed.sha512.as_deref()
        );
    }

    #[test]
    fn valid_post_quantum_strict_verifies_mldsa87_with_pq_only_roots() {
        let mut fixture = Fixture::build();
        fixture
            .manifest
            .signatures
            .retain(|sig| sig.algorithm == "ml-dsa-87");
        fixture
            .roots
            .roots
            .retain(|root| root.algorithm == "ml-dsa-87");

        let receipt = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::PostQuantumStrict,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .expect("post-quantum-strict should verify");

        assert!(receipt.independent_root_authenticated);
        assert!(receipt.github_attestation_verified);
        assert!(!receipt.fips_validation_claimed);
        assert_eq!(receipt.verified_algorithms, vec!["ml-dsa-87"]);
        assert_eq!(receipt.verified_key_ids, vec!["root-mldsa87-2026"]);
    }

    #[test]
    fn altered_archive_bytes_and_individual_digest_mismatches_fail_closed() {
        let fixture = Fixture::build();

        let mut altered = fixture.archive_bytes.clone();
        altered[0] ^= 0x01;
        let altered_digests = compute_archive_digests_bytes(&altered);
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &altered_digests,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("SHA-256"));

        let mut bad_sha384 = fixture.observed.clone();
        bad_sha384.sha384 = Some("0".repeat(96));
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &bad_sha384,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("SHA-384"));

        let mut bad_sha512 = fixture.observed.clone();
        bad_sha512.sha512 = Some("0".repeat(128));
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &bad_sha512,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::PostQuantumStrict,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("SHA-512"));

        let missing_agile = ObservedArchiveDigests {
            size: fixture.observed.size,
            sha256: fixture.observed.sha256.clone(),
            sha384: None,
            sha512: None,
        };
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &missing_agile,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                None,
                &missing_agile,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::LegacyAttested,
                fixture.now,
                &UnavailableCryptoBackend,
            )
            .is_ok()
        );
    }

    #[test]
    fn altered_manifest_fields_invalidate_signatures_or_structure() {
        // Mutating version/tag/archive_name/commit/target/repo without re-signing fails.
        let mut fixture = Fixture::build();
        fixture.manifest.version = "0.1.0-alpha.22".to_owned();
        fixture.manifest.tag = "v0.1.0-alpha.22".to_owned();
        fixture.manifest.archive_name =
            "sealr-0.1.0-alpha.22-x86_64-unknown-linux-gnu.tar.gz".to_owned();
        fixture.attestation.source_ref = "refs/tags/v0.1.0-alpha.22".to_owned();
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        let mut fixture = Fixture::build();
        fixture.manifest.source_commit = "a".repeat(40);
        fixture.attestation.source_digest = "a".repeat(40);
        fixture.attestation.signer_digest = "a".repeat(40);
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        let mut fixture = Fixture::build();
        fixture.manifest.target = "aarch64-apple-darwin".to_owned();
        fixture.manifest.archive_name =
            "sealr-0.1.0-alpha.21-aarch64-apple-darwin.tar.gz".to_owned();
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        let mut fixture = Fixture::build();
        fixture.manifest.repository = "evil/sealr".to_owned();
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );
    }

    #[test]
    fn missing_or_stripped_pq_signature_fails_closed() {
        let mut fixture = Fixture::build();
        fixture.manifest.signatures.clear();
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        // Strip ML-DSA-87 signature (Ed25519-only downgrade attack).
        let mut fixture = Fixture::build();
        fixture
            .manifest
            .signatures
            .retain(|sig| sig.algorithm == "ed25519");
        for profile in [
            ReleaseVerificationProfile::DualAnchorHybrid,
            ReleaseVerificationProfile::PostQuantumStrict,
        ] {
            let error = verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                profile,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .unwrap_err();
            assert!(error.to_string().contains("ml-dsa-87"));
        }
    }

    #[test]
    fn wrong_length_invalid_and_unknown_algorithm_signatures_fail_closed() {
        // Truncated ML-DSA-87 signature (4626 bytes instead of 4627).
        let mut fixture = Fixture::build();
        fixture.manifest.signatures[1].signature_hex = "ab".repeat(ML_DSA_87_SIGNATURE_BYTES - 1);
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("4627"));

        // Oversized Ed25519 signature (65 bytes instead of 64).
        let mut fixture = Fixture::build();
        fixture.manifest.signatures[0].signature_hex = "cd".repeat(ED25519_SIGNATURE_BYTES + 1);
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("64"));

        // Corrupted ML-DSA-87 signature of exact 4627-byte length.
        let mut fixture = Fixture::build();
        let mut corrupted =
            decode_hex(&fixture.manifest.signatures[1].signature_hex, "sig").unwrap();
        corrupted[100] ^= 0xff;
        fixture.manifest.signatures[1].signature_hex = encode_hex(&corrupted);
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::PostQuantumStrict,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        // Unknown algorithm suite rejected even in LegacyAttested.
        let mut fixture = Fixture::build();
        fixture.manifest.signatures[1].algorithm = "dilithium-draft-2".to_owned();
        let error = verify_release_manifest(
            &fixture.manifest,
            None,
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::LegacyAttested,
            fixture.now,
            &UnavailableCryptoBackend,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported signature algorithm")
        );
    }

    #[test]
    fn key_substitution_revocation_and_rotation_work_strictly() {
        // Key substitution: valid signature under an untrusted attacker key.
        let mut fixture = Fixture::build();
        let attacker_pq = SyntheticTestCrypto::derive_public_key(
            SignatureAlgorithm::MlDsa87,
            "attacker-untrusted",
        );
        let payload = canonical_signed_payload(&fixture.manifest).unwrap();
        fixture.manifest.signatures[1] = ReleaseSignature {
            key_id: "attacker-mldsa87".to_owned(),
            algorithm: "ml-dsa-87".to_owned(),
            signature_hex: encode_hex(&SyntheticTestCrypto::sign(
                SignatureAlgorithm::MlDsa87,
                &attacker_pq,
                &payload,
            )),
        };
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("untrusted root key"));

        // Revoked key ID fails even if key remains in `roots`.
        let mut fixture = Fixture::build();
        fixture
            .roots
            .revoked_key_ids
            .push("root-mldsa87-2026".to_owned());
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("revoked root key"));

        // Key rotation: re-sign with rotated 2027 roots while revoking 2026 roots.
        let mut fixture = Fixture::build();
        fixture.roots.revoked_key_ids = vec![
            "root-ed25519-2026".to_owned(),
            "root-mldsa87-2026".to_owned(),
        ];
        let payload = canonical_signed_payload(&fixture.manifest).unwrap();
        fixture.manifest.signatures = vec![
            ReleaseSignature {
                key_id: "root-ed25519-2027".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature_hex: encode_hex(&SyntheticTestCrypto::sign(
                    SignatureAlgorithm::Ed25519,
                    &fixture.ed_key_new,
                    &payload,
                )),
            },
            ReleaseSignature {
                key_id: "root-mldsa87-2027".to_owned(),
                algorithm: "ml-dsa-87".to_owned(),
                signature_hex: encode_hex(&SyntheticTestCrypto::sign(
                    SignatureAlgorithm::MlDsa87,
                    &fixture.pq_key_new,
                    &payload,
                )),
            },
        ];
        let receipt = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .expect("rotated 2027 roots should verify");
        assert_eq!(
            receipt.verified_key_ids,
            vec!["root-ed25519-2027", "root-mldsa87-2027"]
        );
        // Ensure unused old fields remain referenced cleanly.
        assert_eq!(fixture.ed_key_old.len(), ED25519_PUBLIC_KEY_BYTES);
        assert_eq!(fixture.pq_key_old.len(), ML_DSA_87_PUBLIC_KEY_BYTES);
    }

    #[test]
    fn rollback_and_expiry_checks_fail_closed() {
        // Version rollback (prerelease ordering: alpha.21 < alpha.22 and alpha.21 < 0.1.0).
        let mut fixture = Fixture::build();
        fixture.roots.min_version = "0.1.0-alpha.22".to_owned();
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("rollback floor"));

        let mut fixture = Fixture::build();
        fixture.roots.min_version = "0.1.0".to_owned();
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        // Manifest epoch rollback.
        let mut fixture = Fixture::build();
        fixture.roots.min_manifest_epoch = fixture.manifest.manifest_epoch + 1;
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("manifest_epoch"));

        // Expired manifest.
        let fixture = Fixture::build();
        let after_expiry = UtcTimestamp::parse_rfc3339_utc("2027-03-20T00:00:01Z").unwrap();
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            after_expiry,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("expired"));

        // Expired root key at verification time (even though manifest itself is still valid).
        let mut fixture = Fixture::build();
        fixture.roots.roots[1].not_after = "2026-12-25T00:00:00Z".to_owned();
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("validity window"));
    }

    #[test]
    fn missing_or_unverified_github_attestation_fails_even_when_signatures_pass() {
        let fixture = Fixture::build();
        for profile in [
            ReleaseVerificationProfile::LegacyAttested,
            ReleaseVerificationProfile::DualAnchorHybrid,
            ReleaseVerificationProfile::PostQuantumStrict,
        ] {
            let error = verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                None,
                profile,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .unwrap_err();
            assert!(error.to_string().contains("GitHub build provenance"));
        }

        let mut bad_attestation = fixture.attestation.clone();
        bad_attestation.verified = false;
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&bad_attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        let mut bad_immutable = fixture.attestation.clone();
        bad_immutable.immutable_release_verified = false;
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&bad_immutable),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        let mut bad_manifest = fixture.manifest.clone();
        bad_manifest.attestation_required = false;
        assert!(
            verify_release_manifest(
                &bad_manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &SyntheticTestCrypto,
            )
            .is_err()
        );
    }

    #[test]
    fn duplicate_json_keys_and_wrong_root_key_lengths_are_rejected() {
        let fixture = Fixture::build();
        let manifest_json = serde_json::to_string(&fixture.manifest).unwrap();
        let duplicated = manifest_json.replacen(
            "\"manifest_epoch\":12",
            "\"manifest_epoch\":12,\"manifest_epoch\":12",
            1,
        );
        let error = parse_release_manifest_json(duplicated.as_bytes()).unwrap_err();
        assert!(error.to_string().contains("duplicate object property"));

        let roots_json = serde_json::to_string(&fixture.roots).unwrap();
        let duplicated_roots = roots_json.replacen(
            "\"min_manifest_epoch\":10",
            "\"min_manifest_epoch\":10,\"min_manifest_epoch\":10",
            1,
        );
        assert!(parse_trust_roots_json(duplicated_roots.as_bytes()).is_err());

        let mut bad_roots = fixture.roots.clone();
        bad_roots.roots[1].public_key_hex = "00".repeat(ML_DSA_87_PUBLIC_KEY_BYTES - 1);
        let error = verify_release_manifest(
            &fixture.manifest,
            Some(&bad_roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &SyntheticTestCrypto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("2592"));
    }

    #[test]
    fn unavailable_and_missing_openssl_backends_fail_closed() {
        let fixture = Fixture::build();
        for profile in [
            ReleaseVerificationProfile::DualAnchorHybrid,
            ReleaseVerificationProfile::PostQuantumStrict,
        ] {
            let error = verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                profile,
                fixture.now,
                &UnavailableCryptoBackend,
            )
            .unwrap_err();
            assert!(error.to_string().contains("failing closed"));
        }

        let missing_openssl = OpenSslCliVerifier::with_binary("nonexistent-sealr-openssl-probe");
        assert!(missing_openssl.probe_version().is_err());
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::PostQuantumStrict,
                fixture.now,
                &missing_openssl,
            )
            .is_err()
        );
    }

    #[test]
    fn openssl_version_parser_and_spki_der_headers_match_standards() {
        assert_eq!(
            parse_openssl_version("OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)\n")
                .unwrap(),
            (3, 5, 0)
        );
        assert_eq!(
            parse_openssl_version("OpenSSL 3.6.1-dev xx XXX xxxx").unwrap(),
            (3, 6, 1)
        );
        assert!(parse_openssl_version("LibreSSL 3.8.2").is_err());
        assert!(parse_openssl_version("OpenSSL 3.4").is_err());

        let ed_der = encode_spki_der(SignatureAlgorithm::Ed25519, &[0x11; 32]).unwrap();
        assert_eq!(ed_der.len(), 12 + 32);
        assert_eq!(&ed_der[..12], &ED25519_SPKI_DER_PREFIX);

        let pq_der = encode_spki_der(SignatureAlgorithm::MlDsa87, &[0x22; 2_592]).unwrap();
        assert_eq!(pq_der.len(), 22 + 2_592);
        assert_eq!(&pq_der[..22], &ML_DSA_87_SPKI_DER_PREFIX);
    }

    #[test]
    fn semver_ordering_handles_prereleases_correctly() {
        let v_a2 = SemVer::parse("0.1.0-alpha.2").unwrap();
        let v_a10 = SemVer::parse("0.1.0-alpha.10").unwrap();
        let v_a21 = SemVer::parse("0.1.0-alpha.21").unwrap();
        let v_rel = SemVer::parse("0.1.0").unwrap();
        assert!(v_a2 < v_a10);
        assert!(v_a10 < v_a21);
        assert!(v_a21 < v_rel);
        assert!(SemVer::parse("0.1.0+build.1").is_err());
        assert!(SemVer::parse("01.0.0").is_err());
    }

    #[test]
    fn bounded_reads_unknown_fields_targets_and_rfc3339_dates_are_enforced() {
        let oversized_manifest = vec![b' '; MAX_RELEASE_MANIFEST_BYTES + 1];
        assert!(parse_release_manifest_json(&oversized_manifest).is_err());
        let oversized_roots = vec![b' '; MAX_TRUST_ROOTS_BYTES + 1];
        assert!(parse_trust_roots_json(&oversized_roots).is_err());

        let fixture = Fixture::build();
        let mut raw_value: serde_json::Value = serde_json::to_value(&fixture.manifest).unwrap();
        raw_value["unexpected_field"] = serde_json::json!(true);
        let with_unknown = serde_json::to_vec(&raw_value).unwrap();
        assert!(parse_release_manifest_json(&with_unknown).is_err());

        // Windows .zip target verifies cleanly when signed for that target.
        let mut win = Fixture::build();
        win.manifest.target = "x86_64-pc-windows-msvc".to_owned();
        win.manifest.archive_name = "sealr-0.1.0-alpha.21-x86_64-pc-windows-msvc.zip".to_owned();
        let payload = canonical_signed_payload(&win.manifest).unwrap();
        win.manifest.signatures = vec![
            ReleaseSignature {
                key_id: "root-ed25519-2026".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature_hex: encode_hex(&SyntheticTestCrypto::sign(
                    SignatureAlgorithm::Ed25519,
                    &win.ed_key_old,
                    &payload,
                )),
            },
            ReleaseSignature {
                key_id: "root-mldsa87-2026".to_owned(),
                algorithm: "ml-dsa-87".to_owned(),
                signature_hex: encode_hex(&SyntheticTestCrypto::sign(
                    SignatureAlgorithm::MlDsa87,
                    &win.pq_key_old,
                    &payload,
                )),
            },
        ];
        assert!(
            verify_release_manifest(
                &win.manifest,
                Some(&win.roots),
                &win.observed,
                Some(&win.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                win.now,
                &SyntheticTestCrypto,
            )
            .is_ok()
        );

        // Future issued_at fails closed.
        let before_issued = UtcTimestamp::parse_rfc3339_utc("2026-12-19T23:59:59Z").unwrap();
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                before_issued,
                &SyntheticTestCrypto,
            )
            .is_err()
        );

        // Leap-year date validation.
        assert!(UtcTimestamp::parse_rfc3339_utc("2024-02-29T12:00:00Z").is_ok());
        assert!(UtcTimestamp::parse_rfc3339_utc("2026-02-29T12:00:00Z").is_err());
    }

    struct RealCryptoFixture {
        manifest: ReleaseManifest,
        roots: TrustRootSet,
        observed: ObservedArchiveDigests,
        attestation: GitHubAttestationEvidence,
        now: UtcTimestamp,
        pq_alt_pk: Vec<u8>,
    }

    fn build_real_crypto_fixture() -> RealCryptoFixture {
        use ed25519_compact::{KeyPair, Seed};
        use fips204::traits::{KeyGen as _, Signer as _};

        let archive = b"real-crypto sealr release archive fixture bytes";
        let observed = compute_archive_digests_bytes(archive);
        let commit = "603239ebc91e18abb96d753f6ab08c2e6550eeba".to_owned();

        let ed_kp = KeyPair::from_seed(Seed::new([0x11_u8; 32]));
        let (pq_pk, pq_sk) = ml_dsa_87::KG::keygen_from_seed(&[0x22_u8; 32]);
        let (pq_alt_pk, _pq_alt_sk) = ml_dsa_87::KG::keygen_from_seed(&[0x33_u8; 32]);

        let mut manifest = ReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
            repository: EXPECTED_REPOSITORY.to_owned(),
            version: "0.1.0-alpha.21".to_owned(),
            tag: "v0.1.0-alpha.21".to_owned(),
            source_commit: commit.clone(),
            target: "x86_64-unknown-linux-gnu".to_owned(),
            archive_name: "sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
            archive_size: observed.size,
            digests: ReleaseDigests {
                sha256: observed.sha256.clone(),
                sha384: observed.sha384.clone().unwrap(),
                sha512: observed.sha512.clone().unwrap(),
            },
            issued_at: "2026-12-20T00:00:00Z".to_owned(),
            expires_at: "2027-03-20T00:00:00Z".to_owned(),
            manifest_epoch: 20,
            attestation_required: true,
            signatures: Vec::new(),
        };

        let payload = canonical_signed_payload(&manifest).expect("canonical payload");
        let ed_sig = ed_kp.sk.sign(&payload, None);
        let pq_sig = pq_sk
            .try_sign_with_seed(&[0x44_u8; 32], &payload, &[])
            .expect("real ML-DSA-87 sign");

        manifest.signatures = vec![
            ReleaseSignature {
                key_id: "root-ed25519-real-2026".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature_hex: encode_hex(ed_sig.as_ref()),
            },
            ReleaseSignature {
                key_id: "root-mldsa87-real-2026".to_owned(),
                algorithm: "ml-dsa-87".to_owned(),
                signature_hex: encode_hex(&pq_sig),
            },
        ];

        let roots = TrustRootSet {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            repository: EXPECTED_REPOSITORY.to_owned(),
            min_version: "0.1.0-alpha.21".to_owned(),
            min_manifest_epoch: 15,
            roots: vec![
                TrustRootKey {
                    key_id: "root-ed25519-real-2026".to_owned(),
                    algorithm: "ed25519".to_owned(),
                    public_key_hex: encode_hex(ed_kp.pk.as_ref()),
                    not_before: "2026-01-01T00:00:00Z".to_owned(),
                    not_after: "2028-01-01T00:00:00Z".to_owned(),
                },
                TrustRootKey {
                    key_id: "root-mldsa87-real-2026".to_owned(),
                    algorithm: "ml-dsa-87".to_owned(),
                    public_key_hex: encode_hex(&pq_pk.into_bytes()),
                    not_before: "2026-01-01T00:00:00Z".to_owned(),
                    not_after: "2028-01-01T00:00:00Z".to_owned(),
                },
            ],
            revoked_key_ids: Vec::new(),
        };

        let attestation = GitHubAttestationEvidence {
            verified: true,
            immutable_release_verified: true,
            repository: EXPECTED_REPOSITORY.to_owned(),
            signer_workflow: EXPECTED_SIGNER_WORKFLOW.to_owned(),
            source_digest: commit.clone(),
            source_ref: "refs/tags/v0.1.0-alpha.21".to_owned(),
            signer_digest: commit,
            deny_self_hosted_runners: true,
        };

        RealCryptoFixture {
            manifest,
            roots,
            observed,
            attestation,
            now: UtcTimestamp::parse_rfc3339_utc("2026-12-28T12:00:00Z").unwrap(),
            pq_alt_pk: pq_alt_pk.into_bytes().to_vec(),
        }
    }

    #[test]
    fn native_crypto_verifier_accepts_valid_dual_anchor_hybrid_and_pq_strict() {
        let fixture = build_real_crypto_fixture();

        let hybrid = verify_release_manifest(
            &fixture.manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &NativeCryptoVerifier,
        )
        .expect("real dual-anchor hybrid manifest must verify");
        assert!(hybrid.github_attestation_verified);
        assert!(hybrid.independent_root_authenticated);
        assert!(!hybrid.fips_validation_claimed);
        assert_eq!(hybrid.crypto_backend, "native-fips204-ed25519");
        assert_eq!(hybrid.verified_algorithms, vec!["ed25519", "ml-dsa-87"]);

        let mut pq_only_manifest = fixture.manifest.clone();
        pq_only_manifest
            .signatures
            .retain(|entry| entry.algorithm == "ml-dsa-87");
        let pq_strict = verify_release_manifest(
            &pq_only_manifest,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::PostQuantumStrict,
            fixture.now,
            &NativeCryptoVerifier,
        )
        .expect("real ML-DSA-87 post-quantum-strict manifest must verify");
        assert!(pq_strict.independent_root_authenticated);
        assert!(!pq_strict.fips_validation_claimed);
        assert_eq!(pq_strict.verified_algorithms, vec!["ml-dsa-87"]);
    }

    #[test]
    fn native_crypto_verifier_rejects_single_bit_flips_wrong_key_and_revocation() {
        let fixture = build_real_crypto_fixture();

        // Single-bit flip in the 4,627-byte FIPS 204 ML-DSA-87 signature fails closed.
        let mut flipped_pq = fixture.manifest.clone();
        let mut pq_bytes = decode_hex(&flipped_pq.signatures[1].signature_hex, "pq sig").unwrap();
        assert_eq!(pq_bytes.len(), ML_DSA_87_SIGNATURE_BYTES);
        pq_bytes[2048] ^= 0x01;
        flipped_pq.signatures[1].signature_hex = encode_hex(&pq_bytes);
        let err = verify_release_manifest(
            &flipped_pq,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::PostQuantumStrict,
            fixture.now,
            &NativeCryptoVerifier,
        )
        .expect_err("single-bit flip in ML-DSA-87 signature must fail");
        assert!(err.to_string().contains("ml-dsa-87"));

        // Single-bit flip in Ed25519 signature fails closed in dual-anchor-hybrid.
        let mut flipped_ed = fixture.manifest.clone();
        let mut ed_bytes = decode_hex(&flipped_ed.signatures[0].signature_hex, "ed sig").unwrap();
        ed_bytes[31] ^= 0x80;
        flipped_ed.signatures[0].signature_hex = encode_hex(&ed_bytes);
        let err = verify_release_manifest(
            &flipped_ed,
            Some(&fixture.roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &NativeCryptoVerifier,
        )
        .expect_err("single-bit flip in Ed25519 signature must fail");
        assert!(err.to_string().contains("ed25519"));

        // Single-bit change in signed manifest metadata fails closed.
        let mut tampered_epoch = fixture.manifest.clone();
        tampered_epoch.manifest_epoch += 1;
        assert!(
            verify_release_manifest(
                &tampered_epoch,
                Some(&fixture.roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::DualAnchorHybrid,
                fixture.now,
                &NativeCryptoVerifier,
            )
            .is_err()
        );

        // Wrong ML-DSA-87 public key fails closed.
        let mut wrong_pk_roots = fixture.roots.clone();
        wrong_pk_roots.roots[1].public_key_hex = encode_hex(&fixture.pq_alt_pk);
        assert!(
            verify_release_manifest(
                &fixture.manifest,
                Some(&wrong_pk_roots),
                &fixture.observed,
                Some(&fixture.attestation),
                ReleaseVerificationProfile::PostQuantumStrict,
                fixture.now,
                &NativeCryptoVerifier,
            )
            .is_err()
        );

        // Revoked key fails closed even with a cryptographically valid signature.
        let mut revoked_roots = fixture.roots.clone();
        revoked_roots
            .revoked_key_ids
            .push("root-mldsa87-real-2026".to_owned());
        let err = verify_release_manifest(
            &fixture.manifest,
            Some(&revoked_roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::PostQuantumStrict,
            fixture.now,
            &NativeCryptoVerifier,
        )
        .expect_err("revoked ML-DSA-87 root must fail");
        assert!(err.to_string().contains("revoked"));
    }

    #[test]
    fn rfc10073_key_separation_rejects_duplicate_and_cross_algorithm_key_material() {
        let fixture = build_real_crypto_fixture();

        // Reusing identical raw ML-DSA-87 public key bytes under two key_ids is rejected.
        let mut aliased_roots = fixture.roots.clone();
        aliased_roots.roots.push(TrustRootKey {
            key_id: "root-mldsa87-alias".to_owned(),
            algorithm: "ml-dsa-87".to_owned(),
            public_key_hex: fixture.roots.roots[1].public_key_hex.clone(),
            not_before: "2026-01-01T00:00:00Z".to_owned(),
            not_after: "2028-01-01T00:00:00Z".to_owned(),
        });
        let err = verify_release_manifest(
            &fixture.manifest,
            Some(&aliased_roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &NativeCryptoVerifier,
        )
        .expect_err("duplicate raw public key material must fail RFC 10073 section 9.3");
        assert!(err.to_string().contains("RFC 10073 section 9.3"));

        // Sharing the 32-byte leading key/rho material between Ed25519 and ML-DSA-87 is rejected.
        let mut shared_prefix_roots = fixture.roots.clone();
        let pq_prefix_hex = shared_prefix_roots.roots[1].public_key_hex[..64].to_owned();
        shared_prefix_roots.roots[0].public_key_hex = pq_prefix_hex;
        let err = verify_release_manifest(
            &fixture.manifest,
            Some(&shared_prefix_roots),
            &fixture.observed,
            Some(&fixture.attestation),
            ReleaseVerificationProfile::DualAnchorHybrid,
            fixture.now,
            &NativeCryptoVerifier,
        )
        .expect_err("shared 32-byte classical/PQ key material must fail RFC 10073 section 9.3");
        assert!(err.to_string().contains("RFC 10073 section 9.3"));
    }
}
