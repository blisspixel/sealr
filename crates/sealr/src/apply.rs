use std::collections::BTreeMap;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

#[cfg(test)]
use std::fs;

use crate::canonical_json::CanonicalJsonError;
use crate::covering::{
    audit_bzip2_wrapper_covering, audit_covering, audit_gzip_wrapper_covering,
    audit_sevenz_covering, audit_tar_covering, audit_tar_gnu_longname_covering,
    audit_tar_pax_covering, audit_xz_wrapper_covering, audit_zip64_covering,
    audit_zstd_wrapper_covering,
};
use crate::findings::{Finding, FindingCode, Severity};
use crate::hints::{self, TarWrapperClass};
use crate::identity::OutcomeIdentities;
use crate::ir::{
    ArchiveFormat, ArchiveIR, Bzip2WrapperEvidence, GnuLongNameCarrierEvidence,
    GzipWrapperEvidence, IrMember, MemberKind, MemberVerification, NormalizationAction,
    PaxExtensionEvidence, PaxRecordEvidence, SevenZInterpretationProfile, TarArchiveCovering,
    TarBzip2InterpretationProfile, TarGnuLongNameInterpretationProfile,
    TarGzipInterpretationProfile, TarInterpretationProfile, TarPaxInterpretationProfile,
    TarXzInterpretationProfile, TarZstdInterpretationProfile, XzWrapperEvidence,
    ZipInterpretationProfile, ZstdWrapperEvidence,
};
use crate::jail::{jail_name_for_profile, portable_name_violation, profile_case_fold};
use crate::materialize::{
    CapabilityMaterializer, MaterializationMeta, MemberFileTarget, process_member_to_file,
};
use crate::outcome::{
    AdmissionStatus, DigestHex, EffectStatus, InterpretationStatus, SemanticAxes, SourceDigest,
    StoppingPhase, VerificationStatus, ViewCompleteness,
};
use crate::policy::{
    CompiledControls, POLICY_FORMAT_TAR_GNU_LONGNAME, POLICY_FORMAT_TAR_PAX,
    POLICY_FORMAT_TAR_USTAR, Policy, RatioScope, ResourceBudget, hex_sha256, ratio_exceeds,
};
use crate::quota::{QuotaError, QuotaState};
use crate::ratio::{
    DerivedDecodeCap, MAX_EXCLUDED_TAR_FRAMING, archive_member_sanity_ceiling,
    derived_tar_decode_cap, derived_tar_ratio_numerator,
};
use crate::sevenz;
use crate::snapshot::{
    DomainRange, SnapshotDomainId, SnapshotKind, SnapshotSet, SourceSnapshot, TransformGraph,
    TransformProfile,
};
use crate::tar;
use crate::tar_gnu;
use crate::tar_pax;
use crate::verification::{
    PayloadPlan, PayloadRatioPolicy, digest_hex, planned_payload_reader, verify_payload_with_ratio,
};
use crate::verified::{RetentionBuild, RetentionPlan, VerifiedArchive};
use crate::zip::{self, ZipMember};
use crate::{bzip2, bzip2::Bzip2ErrorKind};
use crate::{gzip, gzip::GzipErrorKind};
use crate::{xz, xz::XzErrorKind};
use crate::{zstd, zstd::ZstdErrorKind};
use crc32fast::Hasher as Crc;
use serde::Serialize;

// PKWARE APPNOTE 4.4.4: traditional encryption, strong encryption, and
// central-directory encryption with masked local-header values.
const ZIP_ENCRYPTION_FLAGS: u16 = (1 << 0) | (1 << 6) | (1 << 13);

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Source<'a> {
    Path(&'a Path),
    Bytes {
        path: Option<&'a str>,
        data: &'a [u8],
    },
}

#[derive(Clone, Debug)]
pub struct Request<'a> {
    pub source: Source<'a>,
    pub policy: &'a Policy,
    pub dest: Option<&'a Path>,
}

/// Optional capabilities requested for one archive operation.
///
/// The selected interpretation profile participates in archive admission and
/// interpretation identity, but remains separate from resource-policy
/// identity. A retention request is independently bounded and reports its
/// result through the resulting [`VerifiedArchive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArchiveSelection {
    Zip(ZipInterpretationProfile),
    TarUstar(TarInterpretationProfile),
    TarGzipUstar(TarGzipInterpretationProfile),
    TarPax(TarPaxInterpretationProfile),
    TarGnuLongName(TarGnuLongNameInterpretationProfile),
    TarZstdUstar(TarZstdInterpretationProfile),
    TarXzUstar(TarXzInterpretationProfile),
    TarBzip2Ustar(TarBzip2InterpretationProfile),
    SevenZCopy(SevenZInterpretationProfile),
}

impl Default for ArchiveSelection {
    fn default() -> Self {
        Self::Zip(ZipInterpretationProfile::StrictAsciiV1)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApplyOptions {
    retention: Option<RetentionPlan>,
    selection: ArchiveSelection,
    stage_retention_path: Option<PathBuf>,
}

impl ApplyOptions {
    /// Create options that request no additional capabilities.
    pub fn new() -> Self {
        Self::default()
    }

    /// Request the supplied bounded retention plan.
    pub fn with_retention(mut self, plan: RetentionPlan) -> Self {
        self.retention = Some(plan);
        self
    }

    /// Ask the operation to write `sealr.stage-retention.v1` to `path` after
    /// the stage exists.
    ///
    /// The file is removed when that stage is removed or published. A process
    /// killed after the write leaves the file. This is not a receipt field,
    /// not a parent listing, and not a power-loss guarantee. Windows has no
    /// recorded file identifier, so a requested path fails closed there.
    pub fn with_stage_retention_path(mut self, path: PathBuf) -> Self {
        self.stage_retention_path = Some(path);
        self
    }

    pub(crate) fn stage_retention_path(&self) -> Option<&Path> {
        self.stage_retention_path.as_deref()
    }

    /// Select the exact ZIP interpretation used by this operation.
    ///
    /// The default preserves the Alpha.3 `strict-ascii.v1` compatibility
    /// language. Select `StrictAsciiV2` for the closed Alpha.4 flag and
    /// extra-field contract.
    pub fn with_interpretation_profile(mut self, profile: ZipInterpretationProfile) -> Self {
        self.selection = ArchiveSelection::Zip(profile);
        self
    }

    /// Select an exact TAR interpretation for this operation.
    ///
    /// Selecting a TAR profile is explicit. Sealr does not guess between ZIP,
    /// TAR, and future containers from a filename or a recoverable parse.
    pub fn with_tar_interpretation_profile(mut self, profile: TarInterpretationProfile) -> Self {
        self.selection = ArchiveSelection::TarUstar(profile);
        self
    }

    /// Select one strict single-member gzip-wrapped raw TAR dialect explicitly.
    ///
    /// The profile names the exact frozen inner language (portable ustar,
    /// restricted PAX, or restricted old-GNU long-name). Each composition is a
    /// separate policy format and interpretation identity; none aliases or
    /// widens another selection.
    pub fn with_tar_gzip_interpretation_profile(
        mut self,
        profile: TarGzipInterpretationProfile,
    ) -> Self {
        self.selection = ArchiveSelection::TarGzipUstar(profile);
        self
    }

    /// Select the restricted raw POSIX PAX profile explicitly.
    pub fn with_tar_pax_interpretation_profile(
        mut self,
        profile: TarPaxInterpretationProfile,
    ) -> Self {
        self.selection = ArchiveSelection::TarPax(profile);
        self
    }

    /// Select the restricted raw old-GNU long-name profile explicitly.
    pub fn with_tar_gnu_longname_interpretation_profile(
        mut self,
        profile: TarGnuLongNameInterpretationProfile,
    ) -> Self {
        self.selection = ArchiveSelection::TarGnuLongName(profile);
        self
    }

    /// Select one strict single-frame zstd-wrapped raw TAR dialect explicitly.
    pub fn with_tar_zstd_interpretation_profile(
        mut self,
        profile: TarZstdInterpretationProfile,
    ) -> Self {
        self.selection = ArchiveSelection::TarZstdUstar(profile);
        self
    }

    /// Select one restricted single-stream xz-wrapped raw TAR dialect explicitly.
    pub fn with_tar_xz_interpretation_profile(
        mut self,
        profile: TarXzInterpretationProfile,
    ) -> Self {
        self.selection = ArchiveSelection::TarXzUstar(profile);
        self
    }

    /// Return the selected xz-wrapped TAR interpretation, when requested.
    pub fn tar_xz_interpretation_profile(&self) -> Option<TarXzInterpretationProfile> {
        match self.selection {
            ArchiveSelection::TarXzUstar(profile) => Some(profile),
            ArchiveSelection::Zip(_)
            | ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Select one restricted single-stream bzip2-wrapped raw TAR dialect
    /// explicitly.
    pub fn with_tar_bzip2_interpretation_profile(
        mut self,
        profile: TarBzip2InterpretationProfile,
    ) -> Self {
        self.selection = ArchiveSelection::TarBzip2Ustar(profile);
        self
    }

    /// Return the selected bzip2-wrapped TAR interpretation, when requested.
    pub fn tar_bzip2_interpretation_profile(&self) -> Option<TarBzip2InterpretationProfile> {
        match self.selection {
            ArchiveSelection::TarBzip2Ustar(profile) => Some(profile),
            ArchiveSelection::Zip(_)
            | ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Select the restricted Copy-only 7z container interpretation explicitly.
    pub fn with_sevenz_interpretation_profile(
        mut self,
        profile: SevenZInterpretationProfile,
    ) -> Self {
        self.selection = ArchiveSelection::SevenZCopy(profile);
        self
    }

    /// Return the selected 7z container interpretation, when requested.
    pub fn sevenz_interpretation_profile(&self) -> Option<SevenZInterpretationProfile> {
        match self.selection {
            ArchiveSelection::SevenZCopy(profile) => Some(profile),
            ArchiveSelection::Zip(_)
            | ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_) => None,
        }
    }

    /// Return the requested retention plan, when present.
    pub fn retention_plan(&self) -> Option<&RetentionPlan> {
        self.retention.as_ref()
    }

    /// Return the ZIP profile value for compatibility with ZIP-only callers.
    ///
    /// Multi-format callers should use [`ApplyOptions::archive_selection`] or
    /// [`ApplyOptions::zip_interpretation_profile`]. TAR selection returns the
    /// compatibility default here; it does not select or authorize ZIP.
    pub fn interpretation_profile(&self) -> ZipInterpretationProfile {
        self.zip_interpretation_profile()
            .unwrap_or(ZipInterpretationProfile::StrictAsciiV1)
    }

    /// Return the selected ZIP profile, or `None` when another format is selected.
    pub fn zip_interpretation_profile(&self) -> Option<ZipInterpretationProfile> {
        match self.selection {
            ArchiveSelection::Zip(profile) => Some(profile),
            ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Return the selected TAR interpretation, when the operation targets TAR.
    pub fn tar_interpretation_profile(&self) -> Option<TarInterpretationProfile> {
        match self.selection {
            ArchiveSelection::Zip(_) => None,
            ArchiveSelection::TarUstar(profile) => Some(profile),
            ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Return the selected gzip-wrapped TAR interpretation, when requested.
    pub fn tar_gzip_interpretation_profile(&self) -> Option<TarGzipInterpretationProfile> {
        match self.selection {
            ArchiveSelection::TarGzipUstar(profile) => Some(profile),
            ArchiveSelection::Zip(_)
            | ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Return the selected zstd-wrapped TAR interpretation, when requested.
    pub fn tar_zstd_interpretation_profile(&self) -> Option<TarZstdInterpretationProfile> {
        match self.selection {
            ArchiveSelection::TarZstdUstar(profile) => Some(profile),
            ArchiveSelection::Zip(_)
            | ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Return the selected restricted PAX interpretation, when requested.
    pub fn tar_pax_interpretation_profile(&self) -> Option<TarPaxInterpretationProfile> {
        match self.selection {
            ArchiveSelection::TarPax(profile) => Some(profile),
            ArchiveSelection::Zip(_)
            | ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarGnuLongName(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Return the selected old-GNU long-name interpretation, when requested.
    pub fn tar_gnu_longname_interpretation_profile(
        &self,
    ) -> Option<TarGnuLongNameInterpretationProfile> {
        match self.selection {
            ArchiveSelection::TarGnuLongName(profile) => Some(profile),
            ArchiveSelection::Zip(_)
            | ArchiveSelection::TarUstar(_)
            | ArchiveSelection::TarGzipUstar(_)
            | ArchiveSelection::TarPax(_)
            | ArchiveSelection::TarZstdUstar(_)
            | ArchiveSelection::TarXzUstar(_)
            | ArchiveSelection::TarBzip2Ustar(_)
            | ArchiveSelection::SevenZCopy(_) => None,
        }
    }

    /// Return the explicit container and interpretation selection.
    pub fn archive_selection(&self) -> ArchiveSelection {
        self.selection
    }

    /// Return the container format selected for this operation.
    pub fn archive_format(&self) -> crate::ArchiveFormat {
        match self.selection {
            ArchiveSelection::Zip(profile) => profile.archive_format(),
            ArchiveSelection::TarUstar(_) => crate::ArchiveFormat::TarUstar,
            ArchiveSelection::TarGzipUstar(profile) => profile.archive_format(),
            ArchiveSelection::TarPax(_) => crate::ArchiveFormat::TarPax,
            ArchiveSelection::TarGnuLongName(_) => crate::ArchiveFormat::TarGnuLongName,
            ArchiveSelection::TarZstdUstar(profile) => profile.archive_format(),
            ArchiveSelection::TarXzUstar(profile) => profile.archive_format(),
            ArchiveSelection::TarBzip2Ustar(profile) => profile.archive_format(),
            ArchiveSelection::SevenZCopy(profile) => profile.archive_format(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub enum Verdict {
    Allowed { wrote: bool },
    Rejected,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct MemberView {
    pub path: String,
    pub kind: &'static str,
    pub comp_bytes: u64,
    pub uncomp_bytes: u64,
    pub method: &'static str,
    pub crc32: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct View {
    pub schema: &'static str,
    pub source: SourceMeta,
    pub policy: PolicyMeta,
    pub interpretation: InterpretationStatus,
    pub admission: AdmissionStatus,
    pub verification: VerificationStatus,
    pub effect: EffectStatus,
    pub view_completeness: ViewCompleteness,
    pub verdict: &'static str,
    pub wrote: bool,
    pub findings: Vec<Finding>,
    pub members: Vec<MemberView>,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct SourceMeta {
    pub path: Option<String>,
    pub digest: SourceDigest,
    pub magic: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct PolicyMeta {
    pub id: String,
    pub digest: DigestHex,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct Receipt {
    pub schema: &'static str,
    pub verdict: &'static str,
    pub wrote: bool,
    pub interpretation: InterpretationStatus,
    pub admission: AdmissionStatus,
    pub verification: VerificationStatus,
    pub effect: EffectStatus,
    pub view_completeness: ViewCompleteness,
    pub source: SourceDigest,
    pub source_snapshot: SnapshotKind,
    pub policy: PolicyMeta,
    pub identities: OutcomeIdentities,
    pub view_digest: DigestHex,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonicalization: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view_schema: Option<&'static str>,
    pub tool: ToolMeta,
    pub environment: EnvMeta,
    pub materialization: MaterializationMeta,
    pub signed: bool,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct ToolMeta {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct EnvMeta {
    pub os: &'static str,
    pub arch: &'static str,
    pub kernel_jail: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[must_use = "archive outcomes contain the admission decision and evidence"]
#[non_exhaustive]
pub struct Outcome {
    pub interpretation: InterpretationStatus,
    pub admission: AdmissionStatus,
    pub verification: VerificationStatus,
    pub effect: EffectStatus,
    pub view_completeness: ViewCompleteness,
    pub verdict: Verdict,
    pub receipt: Receipt,
    pub view: View,
    /// Effect-independent archive interpretation when planning produced a member list.
    /// Absent when ingest or structure failed before a tree existed.
    #[serde(skip)]
    archive_ir: Option<ArchiveIR>,
    /// Opaque authority for bounded member reads after complete verification.
    #[serde(skip)]
    verified_archive: Option<VerifiedArchive>,
}

impl Outcome {
    pub fn rejected(&self) -> bool {
        matches!(self.verdict, Verdict::Rejected)
    }

    pub fn wrote(&self) -> bool {
        matches!(self.verdict, Verdict::Allowed { wrote: true })
    }

    /// Read-only interpreted archive evidence, when structure planning completed.
    ///
    /// This evidence view is available after planning. Only
    /// [`Self::verified_archive`] grants authority to read verified member bytes.
    pub fn archive_ir(&self) -> Option<&ArchiveIR> {
        self.verified_archive
            .as_ref()
            .map(VerifiedArchive::archive_ir)
            .or(self.archive_ir.as_ref())
    }

    /// Opaque verified capability, available only after every member passes.
    pub fn verified_archive(&self) -> Option<&VerifiedArchive> {
        self.verified_archive.as_ref()
    }

    /// Consume the outcome and retain only its verified archive capability.
    pub fn into_verified_archive(self) -> Option<VerifiedArchive> {
        self.verified_archive
    }

    /// Process exit class: 0 admitted and completely verified without effect failure,
    /// 2 not admitted or not completely verified, 3 admitted but effect failed.
    pub fn cli_exit_code(&self) -> u8 {
        compat_exit_code(&self.admission, &self.verification, &self.effect)
    }

    /// Record for a stage whose cleanup failed.
    ///
    /// This is absent from [`Receipt`] and from [`Self::canonical_evidence`].
    /// A caller that wants a later process to remove that stage has to store
    /// the record itself. Successful cleanup and a killed process produce none.
    pub fn stage_retention(&self) -> Option<&crate::stage_witness::StageRetention> {
        self.receipt.materialization.stage_retention.as_ref()
    }

    /// Emit this outcome's evidence in the canonical RFC 8785 lineage:
    /// `sealr.view.v2` and `sealr.receipt.v3`.
    ///
    /// The returned byte vectors are the exact canonical documents — the bytes
    /// a consumer stores ARE the bytes the digests cover, so hashing the view
    /// bytes reproduces the receipt's `view_digest` and hashing the receipt
    /// bytes produces its externally nameable digest. The shipped
    /// `sealr.view.v1` / `sealr.receipt.v2` documents on this outcome are
    /// untouched: this is a pure post-construction emission with the identical
    /// semantic content, differing only in the schema identifiers, the two
    /// canonicalization-binding receipt fields, and the digest coverage.
    ///
    /// Canonicalization is total over every reachable evidence document — the
    /// only numeric fields are verified byte counts bounded by real ingested
    /// bytes — so failure indicates an internal regression and fails closed
    /// with the registered `evidence.canonicalization` finding and no bytes.
    pub fn canonical_evidence(&self) -> Result<CanonicalEvidence, Finding> {
        let canonicalization_failure = |what: &str, error: &CanonicalJsonError| {
            Finding::error(
                FindingCode::EvidenceCanonicalization,
                format!("the {what} did not canonicalize: {error}"),
            )
        };

        let mut view = self.view.clone();
        view.schema = "sealr.view.v2";
        let view_bytes = crate::canonical_json::jcs_bytes(&view)
            .map_err(|error| canonicalization_failure("view", &error))?;
        let view_digest = crate::policy::hex_sha256(&view_bytes);

        let mut receipt = self.receipt.clone();
        receipt.schema = "sealr.receipt.v3";
        receipt.canonicalization = Some("rfc8785");
        receipt.view_schema = Some("sealr.view.v2");
        receipt.view_digest = DigestHex {
            sha256: view_digest.clone(),
        };
        let receipt_bytes = crate::canonical_json::jcs_bytes(&receipt)
            .map_err(|error| canonicalization_failure("receipt", &error))?;
        let receipt_digest = crate::policy::hex_sha256(&receipt_bytes);

        Ok(CanonicalEvidence {
            view_bytes,
            receipt_bytes,
            view_digest,
            receipt_digest,
        })
    }
}

/// One outcome's evidence in the canonical RFC 8785 lineage, where the emitted
/// bytes are exactly the digested bytes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CanonicalEvidence {
    /// Exact `sealr.view.v2` canonical bytes.
    pub view_bytes: Vec<u8>,
    /// Exact `sealr.receipt.v3` canonical bytes.
    pub receipt_bytes: Vec<u8>,
    /// Lowercase-hex SHA-256 of `view_bytes`; also carried inside the receipt.
    pub view_digest: String,
    /// Lowercase-hex SHA-256 of `receipt_bytes`. A receipt cannot contain its
    /// own digest; this is the name an external system binds.
    pub receipt_digest: String,
}

pub fn apply(req: Request<'_>) -> Outcome {
    apply_with_options(req, &ApplyOptions::default())
}

/// Apply policy and optionally request independently bounded capabilities.
///
/// Default options have the same semantics as [`apply`]. Selecting another
/// archive selection changes the accepted container language and recorded
/// interpretation identity; retention alone does not change admission.
pub fn apply_with_options(req: Request<'_>, options: &ApplyOptions) -> Outcome {
    match options.selection {
        ArchiveSelection::TarUstar(profile) => {
            return apply_tar_with_options(&req, options, profile);
        }
        ArchiveSelection::TarGzipUstar(profile) => {
            return apply_tar_gzip_with_options(&req, options, profile);
        }
        ArchiveSelection::TarPax(profile) => {
            return apply_tar_pax_with_options(&req, options, profile);
        }
        ArchiveSelection::TarGnuLongName(profile) => {
            return apply_tar_gnu_longname_with_options(&req, options, profile);
        }
        ArchiveSelection::TarZstdUstar(profile) => {
            return apply_tar_zstd_with_options(&req, options, profile);
        }
        ArchiveSelection::TarXzUstar(profile) => {
            return apply_tar_xz_with_options(&req, options, profile);
        }
        ArchiveSelection::TarBzip2Ustar(profile) => {
            return apply_tar_bzip2_with_options(&req, options, profile);
        }
        ArchiveSelection::SevenZCopy(profile) => {
            return apply_sevenz_with_options(&req, options, profile);
        }
        ArchiveSelection::Zip(_) => {}
    }
    let ArchiveSelection::Zip(profile) = options.selection else {
        unreachable!("archive selection is closed over implemented variants")
    };
    let planning_context = match PlanningContext::compile(req.policy, profile) {
        Ok(context) => context,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), req.policy.clone()),
                vec![finding.clone()],
                None,
                MaterializationMeta::not_started(req.dest.is_some(), req.policy.durability()),
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::without_source_for(profile),
            );
        }
    };
    match apply_inner(&req, planning_context, options) {
        Ok(o) => o,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            reject_only(
                (failure.path, failure.digest, req.policy.clone()),
                vec![failure.finding.clone()],
                None,
                MaterializationMeta::not_started(req.dest.is_some(), req.policy.durability()),
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for(digest, profile),
            )
        }
    }
}

fn apply_tar_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: TarInterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(POLICY_FORMAT_TAR_USTAR) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_tar(SourceDigest::unavailable(), profile),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_tar(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base = OutcomeIdentities::unavailable_for_tar(source_digest.clone(), profile);
    plan_tar_domains(
        req,
        options,
        SnapshotSet::from_original(snapshot),
        TransformGraph::empty(),
        SnapshotDomainId::ORIGINAL,
        TarPlanProfile::Raw(profile),
        controls,
        controls.budget.max_metadata_bytes,
        source_digest,
        identities_base,
        initial_materialization,
    )
}

fn apply_tar_pax_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: TarPaxInterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(POLICY_FORMAT_TAR_PAX) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_tar_pax(SourceDigest::unavailable(), profile),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_tar_pax(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base =
        OutcomeIdentities::unavailable_for_tar_pax(source_digest.clone(), profile);
    plan_tar_pax(
        req,
        options,
        SnapshotSet::from_original(snapshot),
        TransformGraph::empty(),
        SnapshotDomainId::ORIGINAL,
        PaxPlanProfile::Raw(profile),
        controls,
        controls.budget.max_metadata_bytes,
        source_digest,
        identities_base,
        initial_materialization,
    )
}

fn apply_tar_gnu_longname_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: TarGnuLongNameInterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(POLICY_FORMAT_TAR_GNU_LONGNAME) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_tar_gnu_longname(
                    SourceDigest::unavailable(),
                    profile,
                ),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_tar_gnu_longname(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base =
        OutcomeIdentities::unavailable_for_tar_gnu_longname(source_digest.clone(), profile);
    plan_tar_gnu_longname(
        req,
        options,
        SnapshotSet::from_original(snapshot),
        TransformGraph::empty(),
        SnapshotDomainId::ORIGINAL,
        GnuLongNamePlanProfile::Raw(profile),
        controls,
        controls.budget.max_metadata_bytes,
        source_digest,
        identities_base,
        initial_materialization,
    )
}

fn apply_tar_gzip_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: TarGzipInterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(profile.policy_format()) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_tar_gzip(SourceDigest::unavailable(), profile),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_tar_gzip(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base =
        OutcomeIdentities::unavailable_for_tar_gzip(source_digest.clone(), profile);
    let mut snapshots = SnapshotSet::from_original(snapshot);
    let mut transforms = TransformGraph::empty();
    let decode_cap = derived_tar_decode_cap(
        controls.budget.max_derived_archive_bytes,
        snapshots.original().len(),
        controls.budget.max_ratio,
    );
    let transformed = match gzip::transform_single_member(
        &mut snapshots,
        &mut transforms,
        gzip::GzipLimits {
            max_metadata_bytes: controls.budget.max_metadata_bytes,
            max_output_bytes: decode_cap.limit,
        },
    ) {
        Ok(transformed) => transformed,
        Err(error) => {
            let original = snapshots.original();
            let (finding, axes) = if error.kind == GzipErrorKind::OutputLimit
                && let Some(max_ratio) = decode_cap.ratio_bound
            {
                early_derived_ratio_failure("gzip", decode_cap, max_ratio, original.len())
            } else {
                let axes = gzip_failure_axes(&error);
                let finding = hint_format_finding(error.into_finding(), original);
                (finding, axes)
            };
            let observed_magic = observed_gzip_magic(original);
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };
    if transformed.output_domain != SnapshotDomainId::FIRST_DERIVED {
        let finding = Finding::error(
            FindingCode::CoveringInconsistent,
            "gzip transform did not produce the expected derived snapshot domain",
        );
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "gz",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    let wrapper = GzipWrapperEvidence {
        flags: transformed.header.flags,
        modification_time: transformed.header.modification_time,
        extra_flags: transformed.header.extra_flags,
        operating_system: transformed.header.operating_system,
        header: transformed.header.header,
        extra: transformed.header.extra,
        extra_subfield_count: transformed.header.extra_subfield_count,
        original_name: transformed.header.original_name,
        comment: transformed.header.comment,
        header_crc16: transformed.header.header_crc16,
        compressed_payload: transformed.compressed_payload,
        trailer: transformed.trailer,
        declared_crc32: transformed.declared_crc32,
        declared_isize: transformed.declared_isize,
        derived_output_len: transformed.output_len,
        derived_output_sha256: transformed.output_sha256,
    };
    if let Err(finding) = audit_gzip_wrapper_covering(snapshots.original(), &wrapper) {
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "gz",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    let wrapper_metadata = match wrapper.header.len.checked_add(wrapper.trailer.len) {
        Some(value) => value,
        None => {
            let finding = Finding::error(
                FindingCode::QuotaOverflow,
                "gzip wrapper metadata total overflowed u64",
            );
            let original = snapshots.original();
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                "gz",
                policy,
                vec![finding.clone()],
                Vec::new(),
                initial_materialization,
                SemanticAxes::structure_stop(
                    InterpretationStatus::Interpreted,
                    AdmissionStatus::Denied,
                    &finding,
                ),
                identities_base,
            );
        }
    };
    let tar_metadata_budget = controls
        .budget
        .max_metadata_bytes
        .checked_sub(wrapper_metadata)
        .expect("gzip decoder already enforced the wrapper metadata cap");
    match profile {
        TarGzipInterpretationProfile::UstarPortableV1
        | TarGzipInterpretationProfile::UstarPortableV2 => plan_tar_domains(
            req,
            options,
            snapshots,
            transforms,
            SnapshotDomainId::FIRST_DERIVED,
            TarPlanProfile::Gzip(profile, Box::new(wrapper)),
            controls,
            tar_metadata_budget,
            source_digest,
            identities_base,
            initial_materialization,
        ),
        TarGzipInterpretationProfile::PaxPortableV1
        | TarGzipInterpretationProfile::PaxPortableV2 => plan_tar_pax(
            req,
            options,
            snapshots,
            transforms,
            SnapshotDomainId::FIRST_DERIVED,
            PaxPlanProfile::Gzip(profile, Box::new(wrapper)),
            controls,
            tar_metadata_budget,
            source_digest,
            identities_base,
            initial_materialization,
        ),
        TarGzipInterpretationProfile::GnuLongNamePortableV1
        | TarGzipInterpretationProfile::GnuLongNamePortableV2 => plan_tar_gnu_longname(
            req,
            options,
            snapshots,
            transforms,
            SnapshotDomainId::FIRST_DERIVED,
            GnuLongNamePlanProfile::Gzip(profile, Box::new(wrapper)),
            controls,
            tar_metadata_budget,
            source_digest,
            identities_base,
            initial_materialization,
        ),
    }
}

fn apply_tar_zstd_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: TarZstdInterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(profile.policy_format()) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_tar_zstd(SourceDigest::unavailable(), profile),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_tar_zstd(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base =
        OutcomeIdentities::unavailable_for_tar_zstd(source_digest.clone(), profile);
    let mut snapshots = SnapshotSet::from_original(snapshot);
    let mut transforms = TransformGraph::empty();
    let decode_cap = derived_tar_decode_cap(
        controls.budget.max_derived_archive_bytes,
        snapshots.original().len(),
        controls.budget.max_ratio,
    );
    let transformed = match zstd::transform_single_frame(
        &mut snapshots,
        &mut transforms,
        zstd::ZstdLimits {
            max_metadata_bytes: controls.budget.max_metadata_bytes,
            max_output_bytes: decode_cap.limit,
        },
    ) {
        Ok(transformed) => transformed,
        Err(error) => {
            let original = snapshots.original();
            let (finding, axes) = if error.kind == ZstdErrorKind::OutputLimit
                && let Some(max_ratio) = decode_cap.ratio_bound
            {
                early_derived_ratio_failure("zstd", decode_cap, max_ratio, original.len())
            } else {
                let axes = zstd_failure_axes(&error);
                let finding = hint_format_finding(error.into_finding(), original);
                (finding, axes)
            };
            let observed_magic = observed_zstd_magic(original);
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };
    if transformed.output_domain != SnapshotDomainId::FIRST_DERIVED {
        let finding = Finding::error(
            FindingCode::CoveringInconsistent,
            "zstd transform did not produce the expected derived snapshot domain",
        );
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "zst",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    let wrapper = ZstdWrapperEvidence {
        descriptor: transformed.header.descriptor,
        single_segment: transformed.header.single_segment,
        checksum_flag: transformed.header.checksum_flag,
        window_descriptor: transformed.header.window_descriptor,
        window_size: transformed.header.window_size,
        frame_content_size: transformed.header.frame_content_size,
        header: transformed.header.header,
        compressed_payload: transformed.compressed_payload,
        trailer: transformed.trailer,
        declared_checksum: transformed.declared_checksum,
        derived_output_len: transformed.output_len,
        derived_output_sha256: transformed.output_sha256,
    };
    if let Err(finding) = audit_zstd_wrapper_covering(snapshots.original(), &wrapper) {
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "zst",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    let wrapper_metadata = wrapper
        .header
        .len
        .checked_add(wrapper.trailer.len)
        .expect("audited zstd wrapper metadata fits u64");
    let tar_metadata_budget = controls
        .budget
        .max_metadata_bytes
        .checked_sub(wrapper_metadata)
        .expect("zstd decoder already enforced the wrapper metadata cap");
    plan_tar_domains(
        req,
        options,
        snapshots,
        transforms,
        SnapshotDomainId::FIRST_DERIVED,
        TarPlanProfile::Zstd(profile, Box::new(wrapper)),
        controls,
        tar_metadata_budget,
        source_digest,
        identities_base,
        initial_materialization,
    )
}

fn observed_zstd_magic(source: &SourceSnapshot<'_>) -> &'static str {
    if source.len() < 4 {
        return "unknown";
    }
    let mut magic = [0_u8; 4];
    match source.read_exact_at(0, &mut magic) {
        Ok(()) if u32::from_le_bytes(magic) == 0xFD2F_B528 => "zst",
        _ => "unknown",
    }
}

fn zstd_failure_axes(error: &zstd::ZstdError) -> SemanticAxes {
    let finding = error.finding();
    let (interpretation, admission) = match error.kind {
        ZstdErrorKind::Source => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        ZstdErrorKind::SkippableFrame
        | ZstdErrorKind::ReservedBits
        | ZstdErrorKind::Dictionary
        | ZstdErrorKind::WindowBounds
        | ZstdErrorKind::ConcatenatedFrame => (
            InterpretationStatus::Unsupported,
            AdmissionStatus::NotEvaluated,
        ),
        ZstdErrorKind::HeaderLimit | ZstdErrorKind::OutputLimit => {
            (InterpretationStatus::Interpreted, AdmissionStatus::Denied)
        }
        ZstdErrorKind::TransformAuthority | ZstdErrorKind::DecoderDisagreement => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        ZstdErrorKind::Magic
        | ZstdErrorKind::Truncated
        | ZstdErrorKind::FrameStream
        | ZstdErrorKind::TrailingInput
        | ZstdErrorKind::DataChecksum
        | ZstdErrorKind::DeclaredSize => (
            InterpretationStatus::Malformed,
            AdmissionStatus::NotEvaluated,
        ),
    };
    SemanticAxes::structure_stop(interpretation, admission, finding)
}

fn apply_tar_xz_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: TarXzInterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(profile.policy_format()) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_tar_xz(SourceDigest::unavailable(), profile),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_tar_xz(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base = OutcomeIdentities::unavailable_for_tar_xz(source_digest.clone(), profile);
    let mut snapshots = SnapshotSet::from_original(snapshot);
    let mut transforms = TransformGraph::empty();
    let decode_cap = derived_tar_decode_cap(
        controls.budget.max_derived_archive_bytes,
        snapshots.original().len(),
        controls.budget.max_ratio,
    );
    let transformed = match xz::transform_single_stream(
        &mut snapshots,
        &mut transforms,
        xz::XzLimits {
            max_metadata_bytes: controls.budget.max_metadata_bytes,
            max_output_bytes: decode_cap.limit,
        },
    ) {
        Ok(transformed) => transformed,
        Err(error) => {
            let original = snapshots.original();
            let (finding, axes) = if error.kind == XzErrorKind::OutputLimit
                && let Some(max_ratio) = decode_cap.ratio_bound
            {
                early_derived_ratio_failure("xz", decode_cap, max_ratio, original.len())
            } else {
                let axes = xz_failure_axes(&error);
                let finding = hint_format_finding(error.into_finding(), original);
                (finding, axes)
            };
            let observed_magic = observed_xz_magic(original);
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };
    if transformed.output_domain != SnapshotDomainId::FIRST_DERIVED {
        let finding = Finding::error(
            FindingCode::CoveringInconsistent,
            "xz transform did not produce the expected derived snapshot domain",
        );
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "xz",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    if transformed
        .blocks
        .iter()
        .try_fold(0_u64, |total, block| {
            total.checked_add(block.compressed.len)
        })
        .is_none()
    {
        let finding = Finding::error(
            FindingCode::QuotaOverflow,
            "xz compressed total overflowed u64",
        );
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "xz",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Interpreted,
                AdmissionStatus::Denied,
                &finding,
            ),
            identities_base,
        );
    }
    let wrapper = XzWrapperEvidence {
        check_id: transformed.check_id,
        header: transformed.header,
        blocks: transformed
            .blocks
            .into_iter()
            .map(|block| crate::ir::XzBlockEvidence {
                header: block.header,
                compressed: block.compressed,
                padding: block.padding,
                check: block.check,
                dict_size: block.dict_size,
                declared_compressed: block.declared_compressed,
                declared_uncompressed: block.declared_uncompressed,
                uncompressed_len: block.uncompressed_len,
                check_value: block.check_value,
            })
            .collect(),
        index: transformed.index,
        footer: transformed.footer,
        derived_output_len: transformed.output_len,
        derived_output_sha256: transformed.output_sha256,
    };
    if let Err(finding) = audit_xz_wrapper_covering(snapshots.original(), &wrapper) {
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "xz",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    let wrapper_metadata = wrapper
        .blocks
        .iter()
        .try_fold(
            crate::xz::STREAM_HEADER_LEN + crate::xz::STREAM_FOOTER_LEN + wrapper.index.len,
            |total, block| {
                total
                    .checked_add(block.header.len)
                    .and_then(|value| value.checked_add(block.padding.len))
                    .and_then(|value| value.checked_add(block.check.len))
            },
        )
        .expect("audited xz wrapper metadata fits u64");
    let tar_metadata_budget = controls
        .budget
        .max_metadata_bytes
        .checked_sub(wrapper_metadata)
        .expect("xz decoder already enforced the wrapper metadata cap");
    plan_tar_domains(
        req,
        options,
        snapshots,
        transforms,
        SnapshotDomainId::FIRST_DERIVED,
        TarPlanProfile::Xz(profile, Box::new(wrapper)),
        controls,
        tar_metadata_budget,
        source_digest,
        identities_base,
        initial_materialization,
    )
}

fn observed_xz_magic(source: &SourceSnapshot<'_>) -> &'static str {
    if source.len() < 6 {
        return "unknown";
    }
    let mut magic = [0_u8; 6];
    match source.read_exact_at(0, &mut magic) {
        Ok(()) if magic == [0xFD, b'7', b'z', b'X', b'Z', 0x00] => "xz",
        _ => "unknown",
    }
}

fn xz_failure_axes(error: &xz::XzError) -> SemanticAxes {
    let finding = error.finding();
    let (interpretation, admission) = match error.kind {
        XzErrorKind::Source => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        XzErrorKind::CheckUnsupported
        | XzErrorKind::FilterUnsupported
        | XzErrorKind::DictBounds
        | XzErrorKind::BlockBounds
        | XzErrorKind::EmptyStream
        | XzErrorKind::ConcatenatedStream => (
            InterpretationStatus::Unsupported,
            AdmissionStatus::NotEvaluated,
        ),
        XzErrorKind::HeaderLimit | XzErrorKind::OutputLimit => {
            (InterpretationStatus::Interpreted, AdmissionStatus::Denied)
        }
        XzErrorKind::TransformAuthority | XzErrorKind::DecoderDisagreement => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        XzErrorKind::Magic
        | XzErrorKind::Truncated
        | XzErrorKind::StreamStructure
        | XzErrorKind::TrailingInput
        | XzErrorKind::CheckMismatch
        | XzErrorKind::DeclaredSize => (
            InterpretationStatus::Malformed,
            AdmissionStatus::NotEvaluated,
        ),
    };
    SemanticAxes::structure_stop(interpretation, admission, finding)
}

fn apply_tar_bzip2_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: TarBzip2InterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(profile.policy_format()) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_tar_bzip2(SourceDigest::unavailable(), profile),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_tar_bzip2(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base =
        OutcomeIdentities::unavailable_for_tar_bzip2(source_digest.clone(), profile);
    let mut snapshots = SnapshotSet::from_original(snapshot);
    let mut transforms = TransformGraph::empty();
    let decode_cap = derived_tar_decode_cap(
        controls.budget.max_derived_archive_bytes,
        snapshots.original().len(),
        controls.budget.max_ratio,
    );
    let transformed = match bzip2::transform_single_stream(
        &mut snapshots,
        &mut transforms,
        bzip2::Bzip2Limits {
            max_metadata_bytes: controls.budget.max_metadata_bytes,
            max_output_bytes: decode_cap.limit,
        },
    ) {
        Ok(transformed) => transformed,
        Err(error) => {
            let original = snapshots.original();
            let (finding, axes) = if error.kind == Bzip2ErrorKind::OutputLimit
                && let Some(max_ratio) = decode_cap.ratio_bound
            {
                early_derived_ratio_failure("bzip2", decode_cap, max_ratio, original.len())
            } else {
                let axes = bzip2_failure_axes(&error);
                let finding = hint_format_finding(error.into_finding(), original);
                (finding, axes)
            };
            let observed_magic = observed_bzip2_magic(original);
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };
    if transformed.output_domain != SnapshotDomainId::FIRST_DERIVED {
        let finding = Finding::error(
            FindingCode::CoveringInconsistent,
            "bzip2 transform did not produce the expected derived snapshot domain",
        );
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "bz2",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    // Structural metadata is bit-granular: the header, every block frame, and
    // the padded footer round up to whole bytes; everything else is the
    // compressed payload the ratio bound compares against.
    let metadata_bits = 32_u64
        + 81 * transformed.block_bit_offsets.len() as u64
        + 80
        + u64::from(transformed.padding_bits);
    let wrapper_metadata = metadata_bits.div_ceil(8);
    let wrapper = Bzip2WrapperEvidence {
        level: transformed.level,
        header: transformed.header,
        payload_bits: transformed.payload_bits,
        padding_bits: transformed.padding_bits,
        block_bit_offsets: transformed.block_bit_offsets,
        block_crcs: transformed.block_crcs,
        combined_crc: transformed.combined_crc,
        derived_output_len: transformed.output_len,
        derived_output_sha256: transformed.output_sha256,
    };
    if let Err(finding) = audit_bzip2_wrapper_covering(snapshots.original(), &wrapper) {
        let original = snapshots.original();
        return finish(
            (original.path_owned(), source_digest, original.kind()),
            "bz2",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Indeterminate,
                AdmissionStatus::NotEvaluated,
                &finding,
            ),
            identities_base,
        );
    }
    let tar_metadata_budget = controls
        .budget
        .max_metadata_bytes
        .checked_sub(wrapper_metadata)
        .expect("bzip2 decoder already enforced the wrapper metadata cap");
    plan_tar_domains(
        req,
        options,
        snapshots,
        transforms,
        SnapshotDomainId::FIRST_DERIVED,
        TarPlanProfile::Bzip2(profile, Box::new(wrapper)),
        controls,
        tar_metadata_budget,
        source_digest,
        identities_base,
        initial_materialization,
    )
}

fn observed_bzip2_magic(source: &SourceSnapshot<'_>) -> &'static str {
    if source.len() < 4 {
        return "unknown";
    }
    let mut magic = [0_u8; 4];
    match source.read_exact_at(0, &mut magic) {
        Ok(()) if magic[..3] == *b"BZh" && magic[3].is_ascii_digit() && magic[3] != b'0' => "bz2",
        _ => "unknown",
    }
}

fn bzip2_failure_axes(error: &bzip2::Bzip2Error) -> SemanticAxes {
    let finding = error.finding();
    let (interpretation, admission) = match error.kind {
        Bzip2ErrorKind::Source => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        Bzip2ErrorKind::VersionUnsupported
        | Bzip2ErrorKind::LevelBounds
        | Bzip2ErrorKind::RandomizedBlock
        | Bzip2ErrorKind::BlockBounds
        | Bzip2ErrorKind::EmptyStream
        | Bzip2ErrorKind::ConcatenatedStream => (
            InterpretationStatus::Unsupported,
            AdmissionStatus::NotEvaluated,
        ),
        Bzip2ErrorKind::HeaderLimit | Bzip2ErrorKind::OutputLimit => {
            (InterpretationStatus::Interpreted, AdmissionStatus::Denied)
        }
        Bzip2ErrorKind::TransformAuthority | Bzip2ErrorKind::DecoderDisagreement => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        Bzip2ErrorKind::Magic
        | Bzip2ErrorKind::Truncated
        | Bzip2ErrorKind::StreamStructure
        | Bzip2ErrorKind::TrailingInput
        | Bzip2ErrorKind::CheckMismatch => (
            InterpretationStatus::Malformed,
            AdmissionStatus::NotEvaluated,
        ),
    };
    SemanticAxes::structure_stop(interpretation, admission, finding)
}

fn apply_sevenz_with_options(
    req: &Request<'_>,
    options: &ApplyOptions,
    profile: SevenZInterpretationProfile,
) -> Outcome {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let controls = match policy.compile_for_format(profile.policy_format()) {
        Ok(controls) => controls,
        Err(finding) => {
            return reject_only(
                (None, SourceDigest::unavailable(), policy.clone()),
                vec![finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::policy_compile_failed(&finding),
                SnapshotKind::Unavailable,
                OutcomeIdentities::unavailable_for_sevenz(SourceDigest::unavailable(), profile),
            );
        }
    };
    let snapshot = match read_source(&req.source, controls.budget) {
        Ok(snapshot) => snapshot,
        Err(failure) => {
            let admission = if failure.finding.code == FindingCode::QuotaArchive {
                AdmissionStatus::Denied
            } else {
                AdmissionStatus::NotEvaluated
            };
            let digest = failure.digest.clone();
            return reject_only(
                (failure.path, failure.digest, policy.clone()),
                vec![failure.finding.clone()],
                None,
                initial_materialization,
                SemanticAxes::source_failure(&failure.finding, admission),
                failure.snapshot_kind,
                OutcomeIdentities::unavailable_for_sevenz(digest, profile),
            );
        }
    };
    let source_digest = snapshot.digest().clone();
    let identities_base = OutcomeIdentities::unavailable_for_sevenz(source_digest.clone(), profile);
    let budget = controls.budget;
    let observed_magic = if sevenz::recognizes_sevenz(&snapshot) {
        "7z"
    } else {
        "unknown"
    };
    let parsed = match sevenz::parse_copy_portable_v1(
        &snapshot,
        budget.max_files,
        budget.max_metadata_bytes,
    ) {
        Ok(parsed) => parsed,
        Err(finding) => {
            let axes = parse_failure_axes(&finding);
            return finish(
                (snapshot.path_owned(), source_digest, snapshot.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };
    if parsed.members.len() as u64 > budget.max_files {
        let finding = Finding::error(
            FindingCode::QuotaFiles,
            format!("{} entries", parsed.members.len()),
        );
        return finish(
            (snapshot.path_owned(), source_digest, snapshot.kind()),
            "7z",
            policy,
            vec![finding.clone()],
            Vec::new(),
            initial_materialization,
            SemanticAxes::structure_stop(
                InterpretationStatus::Interpreted,
                AdmissionStatus::Denied,
                &finding,
            ),
            identities_base,
        );
    }

    let evidence = crate::ir::SevenZArchiveEvidence {
        version_minor: parsed.version_minor,
        pack_region: parsed.pack_region,
        next_header: parsed.next_header,
        next_header_crc: parsed.next_header_crc,
        folders: parsed
            .folders
            .iter()
            .map(|folder| crate::ir::SevenZFolderEvidence {
                pack_stream: folder.pack_stream,
                pack_crc: folder.pack_crc,
                unpack_size: folder.unpack_size,
                folder_crc: folder.folder_crc,
                substreams: folder
                    .substreams
                    .iter()
                    .map(|substream| crate::ir::SevenZSubStreamEvidence {
                        payload: substream.payload,
                        declared_crc: substream.declared_crc,
                    })
                    .collect(),
            })
            .collect(),
        name_region_bytes: parsed.name_region_bytes,
        dummy_bytes: parsed.dummy_bytes,
    };

    let mut findings = Vec::new();
    let mut planned = Vec::new();
    let mut dest_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut fold_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut declared_total = QuotaState::new(budget.max_total_bytes);
    for member in parsed.members {
        if member.size > budget.max_member_bytes {
            findings.push(
                Finding::error(FindingCode::QuotaMember, "declared member too large")
                    .on(&member.name),
            );
            continue;
        }
        if let Some(max_ratio) = budget.max_ratio
            && ratio_exceeds(member.size, member.size, max_ratio)
        {
            findings.push(
                Finding::error(
                    FindingCode::QuotaRatio,
                    format!(
                        "declared {}:{} exceeds {max_ratio}:1",
                        member.size, member.size
                    ),
                )
                .on(&member.name),
            );
            continue;
        }
        match declared_total.consume(member.size) {
            Ok(_) => {}
            Err(QuotaError::Overflow) => {
                findings.push(Finding::error(
                    FindingCode::QuotaOverflow,
                    "declared uncompressed total overflowed u64",
                ));
                break;
            }
            Err(QuotaError::Exceeded { .. }) => {
                findings.push(Finding::error(
                    FindingCode::QuotaTotal,
                    "declared total too large",
                ));
                break;
            }
        }

        let mut actions = Vec::new();
        let jailed_name = if member.is_dir {
            match member.name.strip_suffix('/') {
                Some(name) => {
                    actions.push(NormalizationAction::StripDirectoryTrailingSlash);
                    name
                }
                None => member.name.as_str(),
            }
        } else {
            &member.name
        };
        match jail_name_for_profile(
            jailed_name,
            budget.max_path_depth,
            ZipInterpretationProfile::PortableUtf8V1,
        ) {
            Ok(jailed) => {
                if let Some(detail) = portable_name_violation(&jailed) {
                    findings.push(
                        Finding::error(FindingCode::PathInvalidChar, detail).on(&member.name),
                    );
                    continue;
                }
                actions.extend(jailed.actions);
                let parts = jailed.components;
                let joined = parts.join("/");
                let fold = profile_case_fold(&joined, ZipInterpretationProfile::PortableUtf8V1);
                if dest_seen.contains_key(&joined) {
                    findings.push(
                        Finding::error(FindingCode::PathConflict, "duplicate destination path")
                            .on(&member.name),
                    );
                    continue;
                }
                if fold_seen.contains_key(&fold) {
                    findings.push(
                        Finding::error(FindingCode::PathCaseFold, "case-fold collision")
                            .on(&member.name),
                    );
                    continue;
                }
                if let Some(conflict) = path_conflict(&dest_seen, &joined, member.is_dir) {
                    findings.push(
                        Finding::error(
                            FindingCode::PathConflict,
                            format!("file/directory conflict with {conflict}"),
                        )
                        .on(&member.name),
                    );
                    continue;
                }
                if let Some(conflict) = path_conflict(&fold_seen, &fold, member.is_dir) {
                    findings.push(
                        Finding::error(
                            FindingCode::PathCaseFold,
                            format!("case-fold topology conflict with {conflict}"),
                        )
                        .on(&member.name),
                    );
                    continue;
                }
                dest_seen.insert(joined, member.is_dir);
                fold_seen.insert(fold, member.is_dir);
                planned.push((member, parts, actions));
            }
            Err(finding) => findings.push(finding),
        }
    }

    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Error)
    {
        let cause = first_error(&findings);
        return finish(
            (snapshot.path_owned(), source_digest, snapshot.kind()),
            "7z",
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            SemanticAxes::denied_at_admission(&cause),
            identities_base,
        );
    }

    let members = planned
        .into_iter()
        .map(|(member, components, actions)| {
            IrMember::from_sevenz_planned(member, components, actions)
        })
        .collect();
    let ir = ArchiveIR::with_sevenz(profile, source_digest.clone(), evidence, members);
    let payloads = ir.members().iter().map(PayloadPlan::from_ir).collect();
    if let Err(finding) = audit_sevenz_covering(&snapshot, &ir) {
        findings.push(finding);
        let cause = first_error(&findings);
        let axes = SemanticAxes::structure_stop(
            InterpretationStatus::Malformed,
            AdmissionStatus::Denied,
            &cause,
        );
        let outcome = finish(
            (snapshot.path_owned(), source_digest, snapshot.kind()),
            "7z",
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            axes,
            identities_base,
        );
        return with_ir(outcome, ir);
    }
    let ready = ReadyArchive {
        snapshots: SnapshotSet::from_original(snapshot),
        transforms: TransformGraph::empty(),
        ir,
        payloads,
        findings,
        budget,
        ratio_scope: RatioScope::PerMember,
        member_sync: controls.effect.member_sync,
        directory_sync: controls.effect.directory_sync,
        source_digest,
        identities_base,
        magic: "7z",
    };
    match execute_ready_archive(req, options, ready, initial_materialization) {
        Ok(outcome) => outcome,
        Err(_) => unreachable!("ready 7z execution does not reacquire the source"),
    }
}

struct DerivedTarCharge {
    codec: &'static str,
    decoded_len: u64,
    compressed_len: u64,
}

fn bzip2_compressed_payload_len(
    block_count: u64,
    padding_bits: u8,
    source_len: u64,
) -> Option<u64> {
    let metadata_bits = 32_u64
        .checked_add(81_u64.checked_mul(block_count)?)?
        .checked_add(80)?
        .checked_add(u64::from(padding_bits))?;
    source_len.checked_sub(metadata_bits.div_ceil(8))
}

fn charge_gzip(wrapper: &GzipWrapperEvidence) -> DerivedTarCharge {
    DerivedTarCharge {
        codec: "gzip",
        decoded_len: wrapper.derived_output_len,
        compressed_len: wrapper.compressed_payload.len,
    }
}

fn charge_zstd(wrapper: &ZstdWrapperEvidence) -> DerivedTarCharge {
    DerivedTarCharge {
        codec: "zstd",
        decoded_len: wrapper.derived_output_len,
        compressed_len: wrapper.compressed_payload.len,
    }
}

fn charge_xz(wrapper: &XzWrapperEvidence) -> Result<DerivedTarCharge, Finding> {
    let compressed_len = wrapper
        .blocks
        .iter()
        .try_fold(0_u64, |total, block| {
            total.checked_add(block.compressed.len)
        })
        .ok_or_else(|| {
            Finding::error(
                FindingCode::QuotaOverflow,
                "xz compressed total overflowed u64",
            )
        })?;
    Ok(DerivedTarCharge {
        codec: "xz",
        decoded_len: wrapper.derived_output_len,
        compressed_len,
    })
}

fn charge_bzip2(
    wrapper: &Bzip2WrapperEvidence,
    source_len: u64,
) -> Result<DerivedTarCharge, Finding> {
    let compressed_len = bzip2_compressed_payload_len(
        u64::try_from(wrapper.block_bit_offsets.len()).unwrap_or(u64::MAX),
        wrapper.padding_bits,
        source_len,
    )
    .ok_or_else(|| {
        Finding::error(
            FindingCode::QuotaOverflow,
            "bzip2 compressed payload length overflowed u64",
        )
    })?;
    Ok(DerivedTarCharge {
        codec: "bzip2",
        decoded_len: wrapper.derived_output_len,
        compressed_len,
    })
}

fn ustar_derived_charge(
    profile: &TarPlanProfile,
    source_len: u64,
) -> Result<Option<DerivedTarCharge>, Finding> {
    match profile {
        TarPlanProfile::Raw(_) => Ok(None),
        TarPlanProfile::Gzip(_, wrapper) => Ok(Some(charge_gzip(wrapper))),
        TarPlanProfile::Zstd(_, wrapper) => Ok(Some(charge_zstd(wrapper))),
        TarPlanProfile::Xz(_, wrapper) => charge_xz(wrapper).map(Some),
        TarPlanProfile::Bzip2(_, wrapper) => charge_bzip2(wrapper, source_len).map(Some),
    }
}

fn pax_derived_charge(profile: &PaxPlanProfile) -> Option<DerivedTarCharge> {
    match profile {
        PaxPlanProfile::Raw(_) => None,
        PaxPlanProfile::Gzip(_, wrapper) => Some(charge_gzip(wrapper)),
    }
}

fn gnu_derived_charge(profile: &GnuLongNamePlanProfile) -> Option<DerivedTarCharge> {
    match profile {
        GnuLongNamePlanProfile::Raw(_) => None,
        GnuLongNamePlanProfile::Gzip(_, wrapper) => Some(charge_gzip(wrapper)),
    }
}

fn ustar_wrapper_class(profile: &TarPlanProfile) -> TarWrapperClass {
    match profile {
        TarPlanProfile::Raw(_) => TarWrapperClass::Raw,
        TarPlanProfile::Gzip(_, _) => TarWrapperClass::Gzip,
        TarPlanProfile::Zstd(_, _) => TarWrapperClass::Zstd,
        TarPlanProfile::Xz(_, _) => TarWrapperClass::Xz,
        TarPlanProfile::Bzip2(_, _) => TarWrapperClass::Bzip2,
    }
}

fn early_derived_ratio_failure(
    codec: &'static str,
    decode_cap: DerivedDecodeCap,
    max_ratio: u64,
    source_len: u64,
) -> (Finding, SemanticAxes) {
    let min_numerator = decode_cap
        .limit
        .saturating_sub(MAX_EXCLUDED_TAR_FRAMING)
        .saturating_add(1);
    let finding = Finding::error(
        FindingCode::QuotaRatio,
        format!(
            "derived {codec} output {min_numerator}:{source_len} exceeds {max_ratio}:1 (stopped early during decode at {} bytes)",
            decode_cap.limit,
        ),
    );
    let axes = SemanticAxes::structure_stop(
        InterpretationStatus::Interpreted,
        AdmissionStatus::Denied,
        &finding,
    );
    (finding, axes)
}

fn derived_numerator(
    decoded_len: u64,
    covering: Option<&TarArchiveCovering>,
    tar_snapshot: &SourceSnapshot<'_>,
    checksum_rule: tar::TarChecksumRule,
) -> u64 {
    if let Some(covering) = covering {
        return derived_tar_ratio_numerator(
            decoded_len,
            covering.terminator.offset,
            covering.terminator.len,
            covering.trailing_zeros.offset,
            covering.trailing_zeros.len,
        );
    }
    if let Some(ratio) = tar::verified_ratio_covering_with_rule(tar_snapshot, checksum_rule) {
        return derived_tar_ratio_numerator(
            decoded_len,
            ratio.terminator.offset,
            ratio.terminator.len,
            ratio.trailing_zeros.offset,
            ratio.trailing_zeros.len,
        );
    }
    decoded_len
}

struct DerivedRatioSource<'a> {
    covering: Option<&'a TarArchiveCovering>,
    tar_snapshot: &'a SourceSnapshot<'a>,
    checksum_rule: tar::TarChecksumRule,
}

#[allow(clippy::too_many_arguments)]
fn derived_ratio_stop(
    charge: Result<Option<DerivedTarCharge>, Finding>,
    ratio_source: DerivedRatioSource<'_>,
    max_ratio: Option<u64>,
    snapshots: &SnapshotSet<'_>,
    magic: &'static str,
    policy: &Policy,
    source_digest: &SourceDigest,
    identities_base: &OutcomeIdentities,
    initial_materialization: &MaterializationMeta,
) -> Option<Outcome> {
    let charge = match charge {
        Ok(None) => return None,
        Ok(Some(charge)) => charge,
        Err(finding) => {
            return Some(denied_quota(
                finding,
                snapshots,
                magic,
                policy,
                source_digest,
                identities_base,
                initial_materialization,
            ));
        }
    };
    let max_ratio = max_ratio?;
    let numerator = derived_numerator(
        charge.decoded_len,
        ratio_source.covering,
        ratio_source.tar_snapshot,
        ratio_source.checksum_rule,
    );
    if !ratio_exceeds(numerator, charge.compressed_len, max_ratio) {
        return None;
    }
    let finding = Finding::error(
        FindingCode::QuotaRatio,
        format!(
            "derived {} output {numerator}:{} exceeds {max_ratio}:1",
            charge.codec, charge.compressed_len
        ),
    );
    Some(denied_quota(
        finding,
        snapshots,
        magic,
        policy,
        source_digest,
        identities_base,
        initial_materialization,
    ))
}

fn denied_quota(
    finding: Finding,
    snapshots: &SnapshotSet<'_>,
    magic: &'static str,
    policy: &Policy,
    source_digest: &SourceDigest,
    identities_base: &OutcomeIdentities,
    initial_materialization: &MaterializationMeta,
) -> Outcome {
    finish(
        (
            snapshots.original().path_owned(),
            source_digest.clone(),
            snapshots.original().kind(),
        ),
        magic,
        policy,
        vec![finding.clone()],
        Vec::new(),
        initial_materialization.clone(),
        SemanticAxes::structure_stop(
            InterpretationStatus::Interpreted,
            AdmissionStatus::Denied,
            &finding,
        ),
        identities_base.clone(),
    )
}

fn enrich_container_hint(
    finding: &mut Finding,
    snapshot: &SourceSnapshot<'_>,
    class: TarWrapperClass,
) {
    if finding.code == FindingCode::TarDialect && finding.hint.is_none() {
        finding.hint = tar_dialect_hint(snapshot, class);
    }
    let Some(hint) = finding.hint.as_mut() else {
        return;
    };
    if !hint.formats.is_empty() {
        return;
    }
    if hint.observed != "PAX extended header" && hint.observed != "PAX global header" {
        return;
    }
    let sibling = match class {
        TarWrapperClass::Raw => "tar-pax",
        TarWrapperClass::Gzip => "tar-gzip-pax",
        TarWrapperClass::Zstd | TarWrapperClass::Xz | TarWrapperClass::Bzip2 => return,
    };
    hint.formats.push(sibling.to_owned());
}

fn hint_format_finding(mut finding: Finding, snapshot: &SourceSnapshot<'_>) -> Finding {
    if !matches!(
        finding.code,
        FindingCode::FormatUnsupported | FindingCode::FormatMagic
    ) || finding.hint.is_some()
    {
        return finding;
    }
    let len = usize::try_from(snapshot.len().min(512)).unwrap_or(0);
    let mut prefix = vec![0_u8; len];
    if len == 0 || snapshot.read_exact_at(0, &mut prefix).is_err() {
        return finding;
    }
    finding.hint = hints::hint_from_prefix(&prefix);
    finding
}

fn tar_dialect_hint(
    snapshot: &SourceSnapshot<'_>,
    class: TarWrapperClass,
) -> Option<crate::findings::FindingHint> {
    if snapshot.len() < 265 {
        return None;
    }
    let mut magic = [0_u8; 8];
    snapshot.read_exact_at(257, &mut magic).ok()?;
    hints::hint_for_tar_dialect(class, &magic)
}

struct PreparedTarName {
    name: String,
    actions: Vec<NormalizationAction>,
    archive_root: bool,
}

fn prepare_tar_member_name(name: &str, is_dir: bool) -> PreparedTarName {
    if name.starts_with('/') {
        return PreparedTarName {
            name: name.to_owned(),
            actions: Vec::new(),
            archive_root: false,
        };
    }
    let mut actions = Vec::new();
    let stripped = if is_dir {
        match name.strip_suffix('/') {
            Some(without) => {
                actions.push(NormalizationAction::StripDirectoryTrailingSlash);
                without.to_owned()
            }
            None => name.to_owned(),
        }
    } else {
        name.to_owned()
    };
    let mut rest = stripped.as_str();
    while let Some(next) = rest.strip_prefix("./") {
        rest = next;
    }
    if is_dir && rest == "." {
        return PreparedTarName {
            name: String::new(),
            actions,
            archive_root: true,
        };
    }
    PreparedTarName {
        name: rest.to_owned(),
        actions,
        archive_root: false,
    }
}

fn admit_tar_path(
    name: &str,
    is_dir: bool,
    max_depth: u32,
    dest_seen: &mut BTreeMap<String, bool>,
    fold_seen: &mut BTreeMap<String, bool>,
) -> Result<(Vec<String>, Vec<NormalizationAction>), Finding> {
    let prepared = prepare_tar_member_name(name, is_dir);
    if prepared.archive_root {
        let joined = String::new();
        if dest_seen.contains_key(&joined) {
            return Err(
                Finding::error(FindingCode::PathConflict, "duplicate destination path").on(name),
            );
        }
        if fold_seen.contains_key(&joined) {
            return Err(Finding::error(FindingCode::PathCaseFold, "case-fold collision").on(name));
        }
        dest_seen.insert(joined.clone(), true);
        fold_seen.insert(joined, true);
        return Ok((Vec::new(), prepared.actions));
    }
    let mut actions = prepared.actions;
    let jailed = match jail_name_for_profile(
        &prepared.name,
        max_depth,
        ZipInterpretationProfile::PortableUtf8V1,
    ) {
        Ok(jailed) => jailed,
        Err(mut finding) => {
            finding.member = Some(name.to_owned());
            return Err(finding);
        }
    };
    if let Some(detail) = portable_name_violation(&jailed) {
        return Err(Finding::error(FindingCode::PathInvalidChar, detail).on(name));
    }
    actions.extend(jailed.actions);
    let parts = jailed.components;
    let joined = parts.join("/");
    let fold = profile_case_fold(&joined, ZipInterpretationProfile::PortableUtf8V1);
    if dest_seen.contains_key(&joined) {
        return Err(
            Finding::error(FindingCode::PathConflict, "duplicate destination path").on(name),
        );
    }
    if fold_seen.contains_key(&fold) {
        return Err(Finding::error(FindingCode::PathCaseFold, "case-fold collision").on(name));
    }
    if let Some(conflict) = path_conflict(dest_seen, &joined, is_dir) {
        return Err(Finding::error(
            FindingCode::PathConflict,
            format!("file/directory conflict with {conflict}"),
        )
        .on(name));
    }
    if let Some(conflict) = path_conflict(fold_seen, &fold, is_dir) {
        return Err(Finding::error(
            FindingCode::PathCaseFold,
            format!("case-fold topology conflict with {conflict}"),
        )
        .on(name));
    }
    dest_seen.insert(joined, is_dir);
    fold_seen.insert(fold, is_dir);
    Ok((parts, actions))
}

enum TarPlanProfile {
    Raw(TarInterpretationProfile),
    Gzip(TarGzipInterpretationProfile, Box<GzipWrapperEvidence>),
    Zstd(TarZstdInterpretationProfile, Box<ZstdWrapperEvidence>),
    Xz(TarXzInterpretationProfile, Box<XzWrapperEvidence>),
    Bzip2(TarBzip2InterpretationProfile, Box<Bzip2WrapperEvidence>),
}

enum PaxPlanProfile {
    Raw(TarPaxInterpretationProfile),
    Gzip(TarGzipInterpretationProfile, Box<GzipWrapperEvidence>),
}

enum GnuLongNamePlanProfile {
    Raw(TarGnuLongNameInterpretationProfile),
    Gzip(TarGzipInterpretationProfile, Box<GzipWrapperEvidence>),
}

#[allow(clippy::too_many_arguments)]
fn plan_tar_domains(
    req: &Request<'_>,
    options: &ApplyOptions,
    snapshots: SnapshotSet<'_>,
    transforms: TransformGraph,
    tar_domain: SnapshotDomainId,
    profile: TarPlanProfile,
    controls: CompiledControls,
    tar_metadata_budget: u64,
    source_digest: SourceDigest,
    identities_base: OutcomeIdentities,
    initial_materialization: MaterializationMeta,
) -> Outcome {
    let policy = req.policy;
    let magic = match &profile {
        TarPlanProfile::Raw(_) => "tar",
        TarPlanProfile::Gzip(_, _) => "gz",
        TarPlanProfile::Zstd(_, _) => "zst",
        TarPlanProfile::Xz(_, _) => "xz",
        TarPlanProfile::Bzip2(_, _) => "bz2",
    };
    let tar_snapshot = snapshots
        .domain(tar_domain)
        .expect("selected TAR domain exists before planning");
    let recognized_tar = tar::recognizes_ustar(tar_snapshot);
    let observed_magic = match &profile {
        TarPlanProfile::Gzip(_, _)
        | TarPlanProfile::Zstd(_, _)
        | TarPlanProfile::Xz(_, _)
        | TarPlanProfile::Bzip2(_, _) => magic,
        TarPlanProfile::Raw(_) if recognized_tar => magic,
        TarPlanProfile::Raw(_) => "unknown",
    };
    let use_v2 = matches!(
        &profile,
        TarPlanProfile::Raw(TarInterpretationProfile::UstarPortableV2)
            | TarPlanProfile::Gzip(TarGzipInterpretationProfile::UstarPortableV2, _)
    );
    let checksum_rule = if use_v2 {
        tar::TarChecksumRule::LeadingZeroSevenOctalAlias
    } else {
        tar::TarChecksumRule::CanonicalSixOctalNulSpace
    };
    let parsed_result = if use_v2 {
        tar::parse_ustar_portable_v2(tar_snapshot, controls.budget.max_files, tar_metadata_budget)
    } else {
        tar::parse_ustar_portable_v1(tar_snapshot, controls.budget.max_files, tar_metadata_budget)
    };
    let parsed = match parsed_result {
        Ok(parsed) => parsed,
        Err(mut finding) => {
            if let Some(outcome) = derived_ratio_stop(
                ustar_derived_charge(&profile, snapshots.original().len()),
                DerivedRatioSource {
                    covering: None,
                    tar_snapshot,
                    checksum_rule,
                },
                controls.budget.max_ratio,
                &snapshots,
                magic,
                policy,
                &source_digest,
                &identities_base,
                &initial_materialization,
            ) {
                return outcome;
            }
            enrich_container_hint(&mut finding, tar_snapshot, ustar_wrapper_class(&profile));
            let axes = parse_failure_axes(&finding);
            let original = snapshots.original();
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };

    let budget = controls.budget;
    let covering = TarArchiveCovering {
        member_records: parsed.member_records,
        terminator: parsed.terminator,
        trailing_zeros: parsed.trailing_zeros,
    };
    if let Some(outcome) = derived_ratio_stop(
        ustar_derived_charge(&profile, snapshots.original().len()),
        DerivedRatioSource {
            covering: Some(&covering),
            tar_snapshot,
            checksum_rule,
        },
        budget.max_ratio,
        &snapshots,
        magic,
        policy,
        &source_digest,
        &identities_base,
        &initial_materialization,
    ) {
        return outcome;
    }
    let mut findings = Vec::new();
    let mut planned = Vec::new();
    let mut dest_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut fold_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut declared_total = QuotaState::new(budget.max_total_bytes);

    for member in parsed.members {
        if member.size > budget.max_member_bytes {
            findings.push(
                Finding::error(FindingCode::QuotaMember, "declared member too large")
                    .on(&member.name),
            );
            continue;
        }
        if let Some(max_ratio) = budget.max_ratio
            && ratio_exceeds(member.size, member.size, max_ratio)
        {
            findings.push(
                Finding::error(
                    FindingCode::QuotaRatio,
                    format!(
                        "declared {}:{} exceeds {max_ratio}:1",
                        member.size, member.size
                    ),
                )
                .on(&member.name),
            );
            continue;
        }
        match declared_total.consume(member.size) {
            Ok(_) => {}
            Err(QuotaError::Overflow) => {
                findings.push(Finding::error(
                    FindingCode::QuotaOverflow,
                    "declared uncompressed total overflowed u64",
                ));
                break;
            }
            Err(QuotaError::Exceeded { .. }) => {
                findings.push(Finding::error(
                    FindingCode::QuotaTotal,
                    "declared total too large",
                ));
                break;
            }
        }

        match admit_tar_path(
            &member.name,
            member.is_dir,
            budget.max_path_depth,
            &mut dest_seen,
            &mut fold_seen,
        ) {
            Ok((parts, actions)) => planned.push((member, parts, actions)),
            Err(finding) => findings.push(finding),
        }
    }

    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Error)
    {
        let cause = first_error(&findings);
        return finish(
            (
                snapshots.original().path_owned(),
                source_digest,
                snapshots.original().kind(),
            ),
            magic,
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            SemanticAxes::denied_at_admission(&cause),
            identities_base,
        );
    }

    let wrapped = !matches!(&profile, TarPlanProfile::Raw(_));
    let payloads = planned
        .iter()
        .map(|(member, _, _)| match &profile {
            TarPlanProfile::Raw(_) => PayloadPlan::from_tar(member),
            TarPlanProfile::Gzip(_, _) => PayloadPlan::from_tar_gzip(member),
            TarPlanProfile::Zstd(_, _) => PayloadPlan::from_tar_zstd(member),
            TarPlanProfile::Xz(_, _) => PayloadPlan::from_tar_xz(member),
            TarPlanProfile::Bzip2(_, _) => PayloadPlan::from_tar_bzip2(member),
        })
        .collect();
    let members = planned
        .into_iter()
        .map(|(member, components, actions)| match &profile {
            TarPlanProfile::Raw(_) => IrMember::from_tar_planned(member, components, actions),
            TarPlanProfile::Gzip(_, _) => {
                IrMember::from_tar_gzip_planned(member, components, actions)
            }
            TarPlanProfile::Zstd(_, _) => {
                IrMember::from_tar_zstd_planned(member, components, actions)
            }
            TarPlanProfile::Xz(_, _) => IrMember::from_tar_xz_planned(member, components, actions),
            TarPlanProfile::Bzip2(_, _) => {
                IrMember::from_tar_bzip2_planned(member, components, actions)
            }
        })
        .collect();
    let ir = match profile {
        TarPlanProfile::Raw(profile) => {
            ArchiveIR::with_tar(profile, source_digest.clone(), covering, members)
        }
        TarPlanProfile::Gzip(profile, wrapper) => {
            ArchiveIR::with_tar_gzip(profile, source_digest.clone(), *wrapper, covering, members)
        }
        TarPlanProfile::Zstd(profile, wrapper) => {
            ArchiveIR::with_tar_zstd(profile, source_digest.clone(), *wrapper, covering, members)
        }
        TarPlanProfile::Xz(profile, wrapper) => {
            ArchiveIR::with_tar_xz(profile, source_digest.clone(), *wrapper, covering, members)
        }
        TarPlanProfile::Bzip2(profile, wrapper) => {
            ArchiveIR::with_tar_bzip2(profile, source_digest.clone(), *wrapper, covering, members)
        }
    };
    let tar_snapshot = snapshots
        .domain(tar_domain)
        .expect("selected TAR domain remains retained");
    if let Err(finding) = audit_tar_covering(tar_snapshot, &ir) {
        findings.push(finding);
        let cause = first_error(&findings);
        let axes = tar_covering_failure_axes(wrapped, &cause);
        let outcome = finish(
            (
                snapshots.original().path_owned(),
                source_digest,
                snapshots.original().kind(),
            ),
            magic,
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            axes,
            identities_base,
        );
        return with_ir(outcome, ir);
    }
    let ready = ReadyArchive {
        snapshots,
        transforms,
        ir,
        payloads,
        findings,
        budget,
        ratio_scope: RatioScope::PerMember,
        member_sync: controls.effect.member_sync,
        directory_sync: controls.effect.directory_sync,
        source_digest,
        identities_base,
        magic,
    };
    match execute_ready_archive(req, options, ready, initial_materialization) {
        Ok(outcome) => outcome,
        Err(_) => unreachable!("ready TAR execution does not reacquire the source"),
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_tar_pax(
    req: &Request<'_>,
    options: &ApplyOptions,
    snapshots: SnapshotSet<'_>,
    transforms: TransformGraph,
    tar_domain: SnapshotDomainId,
    profile: PaxPlanProfile,
    controls: CompiledControls,
    tar_metadata_budget: u64,
    source_digest: SourceDigest,
    identities_base: OutcomeIdentities,
    initial_materialization: MaterializationMeta,
) -> Outcome {
    let policy = req.policy;
    let wrapped = matches!(&profile, PaxPlanProfile::Gzip(_, _));
    let magic = if wrapped { "gz" } else { "tar" };
    let tar_snapshot = snapshots
        .domain(tar_domain)
        .expect("selected PAX domain exists before planning");
    let observed_magic = if wrapped || tar::recognizes_ustar(tar_snapshot) {
        magic
    } else {
        "unknown"
    };
    let use_v2 = matches!(
        &profile,
        PaxPlanProfile::Raw(TarPaxInterpretationProfile::PortableV2)
            | PaxPlanProfile::Gzip(TarGzipInterpretationProfile::PaxPortableV2, _)
    );
    let checksum_rule = if use_v2 {
        tar::TarChecksumRule::LeadingZeroSevenOctalAlias
    } else {
        tar::TarChecksumRule::CanonicalSixOctalNulSpace
    };
    let parsed_result = if use_v2 {
        tar_pax::parse_pax_portable_v2(tar_snapshot, controls.budget.max_files, tar_metadata_budget)
    } else {
        tar_pax::parse_pax_portable_v1(tar_snapshot, controls.budget.max_files, tar_metadata_budget)
    };
    let parsed = match parsed_result {
        Ok(parsed) => parsed,
        Err(mut finding) => {
            if let Some(outcome) = derived_ratio_stop(
                Ok(pax_derived_charge(&profile)),
                DerivedRatioSource {
                    covering: None,
                    tar_snapshot,
                    checksum_rule,
                },
                controls.budget.max_ratio,
                &snapshots,
                magic,
                policy,
                &source_digest,
                &identities_base,
                &initial_materialization,
            ) {
                return outcome;
            }
            let class = match &profile {
                PaxPlanProfile::Raw(_) => TarWrapperClass::Raw,
                PaxPlanProfile::Gzip(_, _) => TarWrapperClass::Gzip,
            };
            enrich_container_hint(&mut finding, tar_snapshot, class);
            let axes = parse_failure_axes(&finding);
            let original = snapshots.original();
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };

    let tar_pax::PaxArchive {
        members: parsed_members,
        extensions: parsed_extensions,
        member_records,
        terminator,
        trailing_zeros,
        metadata_bytes: _,
    } = parsed;
    let covering = TarArchiveCovering {
        member_records,
        terminator,
        trailing_zeros,
    };
    if let Some(outcome) = derived_ratio_stop(
        Ok(pax_derived_charge(&profile)),
        DerivedRatioSource {
            covering: Some(&covering),
            tar_snapshot,
            checksum_rule,
        },
        controls.budget.max_ratio,
        &snapshots,
        magic,
        policy,
        &source_digest,
        &identities_base,
        &initial_materialization,
    ) {
        return outcome;
    }
    let extensions = parsed_extensions
        .into_iter()
        .map(|extension| PaxExtensionEvidence {
            raw_name_bytes: extension.raw_name,
            kind: extension.kind,
            header: extension.header,
            payload: extension.payload,
            padding: extension.padding,
            mode: extension.mode,
            mtime: extension.mtime,
            header_checksum: extension.header_checksum,
            header_sha256: extension.header_sha256,
            payload_sha256: extension.payload_sha256,
            records: extension
                .records
                .into_iter()
                .map(|record| PaxRecordEvidence {
                    record: record.record,
                    value: record.value_range,
                    keyword: record.keyword,
                    raw_value_bytes: record.raw_value_bytes,
                    parsed_size: match record.value {
                        tar_pax::PaxRecordValue::Path(_) | tar_pax::PaxRecordValue::Mtime(_) => {
                            None
                        }
                        tar_pax::PaxRecordValue::Size(size) => Some(size),
                    },
                })
                .collect(),
        })
        .collect();

    let budget = controls.budget;
    let mut findings = Vec::new();
    let mut planned = Vec::new();
    let mut dest_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut fold_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut declared_total = QuotaState::new(budget.max_total_bytes);

    for member in parsed_members {
        if member.size > budget.max_member_bytes {
            findings.push(
                Finding::error(FindingCode::QuotaMember, "declared member too large")
                    .on(&member.name),
            );
            continue;
        }
        if let Some(max_ratio) = budget.max_ratio
            && ratio_exceeds(member.size, member.size, max_ratio)
        {
            findings.push(
                Finding::error(
                    FindingCode::QuotaRatio,
                    format!(
                        "declared {}:{} exceeds {max_ratio}:1",
                        member.size, member.size
                    ),
                )
                .on(&member.name),
            );
            continue;
        }
        match declared_total.consume(member.size) {
            Ok(_) => {}
            Err(QuotaError::Overflow) => {
                findings.push(Finding::error(
                    FindingCode::QuotaOverflow,
                    "declared uncompressed total overflowed u64",
                ));
                break;
            }
            Err(QuotaError::Exceeded { .. }) => {
                findings.push(Finding::error(
                    FindingCode::QuotaTotal,
                    "declared total too large",
                ));
                break;
            }
        }

        match admit_tar_path(
            &member.name,
            member.is_dir,
            budget.max_path_depth,
            &mut dest_seen,
            &mut fold_seen,
        ) {
            Ok((parts, actions)) => planned.push((member, parts, actions)),
            Err(finding) => findings.push(finding),
        }
    }

    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Error)
    {
        let cause = first_error(&findings);
        return finish(
            (
                snapshots.original().path_owned(),
                source_digest,
                snapshots.original().kind(),
            ),
            magic,
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            SemanticAxes::denied_at_admission(&cause),
            identities_base,
        );
    }

    let payloads = planned
        .iter()
        .map(|(member, _, _)| {
            if wrapped {
                PayloadPlan::from_tar_gzip_pax(member)
            } else {
                PayloadPlan::from_tar_pax(member)
            }
        })
        .collect();
    let members = planned
        .into_iter()
        .map(|(member, components, actions)| {
            let base_size = member.header_size;
            let effective_raw_name_bytes = member.name.as_bytes().to_vec();
            let effective_name = member.name.clone();
            let path_source = member.sources.path;
            let size_source = member.sources.size;
            let tar_member = tar::TarMember {
                raw_name: member.raw_name,
                name: effective_name.clone(),
                size: member.size,
                mode: member.mode,
                mtime: member.mtime,
                header_checksum: member.header_checksum,
                header_sha256: member.header_sha256,
                header: member.header,
                payload: member.payload,
                padding: member.padding,
                is_dir: member.is_dir,
            };
            if wrapped {
                IrMember::from_tar_gzip_pax_planned(
                    tar_member,
                    base_size,
                    effective_raw_name_bytes,
                    effective_name,
                    components,
                    actions,
                    path_source,
                    size_source,
                )
            } else {
                IrMember::from_tar_pax_planned(
                    tar_member,
                    base_size,
                    effective_raw_name_bytes,
                    effective_name,
                    components,
                    actions,
                    path_source,
                    size_source,
                )
            }
        })
        .collect();
    let ir = match profile {
        PaxPlanProfile::Raw(profile) => ArchiveIR::with_tar_pax(
            profile,
            source_digest.clone(),
            covering,
            extensions,
            members,
        ),
        PaxPlanProfile::Gzip(profile, wrapper) => ArchiveIR::with_tar_gzip_pax(
            profile,
            source_digest.clone(),
            *wrapper,
            covering,
            extensions,
            members,
        ),
    };
    let tar_snapshot = snapshots
        .domain(tar_domain)
        .expect("selected PAX domain remains retained");
    if let Err(finding) = audit_tar_pax_covering(tar_snapshot, &ir) {
        findings.push(finding);
        let cause = first_error(&findings);
        let axes = tar_covering_failure_axes(wrapped, &cause);
        let outcome = finish(
            (
                snapshots.original().path_owned(),
                source_digest,
                snapshots.original().kind(),
            ),
            magic,
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            axes,
            identities_base,
        );
        return with_ir(outcome, ir);
    }
    let ready = ReadyArchive {
        snapshots,
        transforms,
        ir,
        payloads,
        findings,
        budget,
        ratio_scope: RatioScope::PerMember,
        member_sync: controls.effect.member_sync,
        directory_sync: controls.effect.directory_sync,
        source_digest,
        identities_base,
        magic,
    };
    match execute_ready_archive(req, options, ready, initial_materialization) {
        Ok(outcome) => outcome,
        Err(_) => unreachable!("ready PAX execution does not reacquire the source"),
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_tar_gnu_longname(
    req: &Request<'_>,
    options: &ApplyOptions,
    snapshots: SnapshotSet<'_>,
    transforms: TransformGraph,
    tar_domain: SnapshotDomainId,
    profile: GnuLongNamePlanProfile,
    controls: CompiledControls,
    tar_metadata_budget: u64,
    source_digest: SourceDigest,
    identities_base: OutcomeIdentities,
    initial_materialization: MaterializationMeta,
) -> Outcome {
    let policy = req.policy;
    let wrapped = matches!(&profile, GnuLongNamePlanProfile::Gzip(_, _));
    let magic = if wrapped { "gz" } else { "tar" };
    let tar_snapshot = snapshots
        .domain(tar_domain)
        .expect("selected GNU TAR domain exists before planning");
    let observed_magic = if wrapped || tar_gnu::recognizes_oldgnu(tar_snapshot) {
        magic
    } else {
        "unknown"
    };
    let use_v2 = matches!(
        &profile,
        GnuLongNamePlanProfile::Raw(TarGnuLongNameInterpretationProfile::PortableV2)
            | GnuLongNamePlanProfile::Gzip(TarGzipInterpretationProfile::GnuLongNamePortableV2, _)
    );
    let checksum_rule = if use_v2 {
        tar::TarChecksumRule::LeadingZeroSevenOctalAlias
    } else {
        tar::TarChecksumRule::CanonicalSixOctalNulSpace
    };
    let parsed_result = if use_v2 {
        tar_gnu::parse_gnu_longname_portable_v2(
            tar_snapshot,
            controls.budget.max_files,
            tar_metadata_budget,
        )
    } else {
        tar_gnu::parse_gnu_longname_portable_v1(
            tar_snapshot,
            controls.budget.max_files,
            tar_metadata_budget,
        )
    };
    let parsed = match parsed_result {
        Ok(parsed) => parsed,
        Err(mut finding) => {
            if let Some(outcome) = derived_ratio_stop(
                Ok(gnu_derived_charge(&profile)),
                DerivedRatioSource {
                    covering: None,
                    tar_snapshot,
                    checksum_rule,
                },
                controls.budget.max_ratio,
                &snapshots,
                magic,
                policy,
                &source_digest,
                &identities_base,
                &initial_materialization,
            ) {
                return outcome;
            }
            let class = match &profile {
                GnuLongNamePlanProfile::Raw(_) => TarWrapperClass::Raw,
                GnuLongNamePlanProfile::Gzip(_, _) => TarWrapperClass::Gzip,
            };
            enrich_container_hint(&mut finding, tar_snapshot, class);
            let axes = parse_failure_axes(&finding);
            let original = snapshots.original();
            return finish(
                (original.path_owned(), source_digest, original.kind()),
                observed_magic,
                policy,
                vec![finding],
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
        }
    };

    let tar_gnu::GnuLongNameArchive {
        members: parsed_members,
        carriers: parsed_carriers,
        member_records,
        terminator,
        trailing_zeros,
        metadata_bytes: _,
    } = parsed;
    let covering = TarArchiveCovering {
        member_records,
        terminator,
        trailing_zeros,
    };
    if let Some(outcome) = derived_ratio_stop(
        Ok(gnu_derived_charge(&profile)),
        DerivedRatioSource {
            covering: Some(&covering),
            tar_snapshot,
            checksum_rule,
        },
        controls.budget.max_ratio,
        &snapshots,
        magic,
        policy,
        &source_digest,
        &identities_base,
        &initial_materialization,
    ) {
        return outcome;
    }
    let carriers = parsed_carriers
        .into_iter()
        .map(|carrier| GnuLongNameCarrierEvidence {
            raw_name_bytes: carrier.raw_name,
            path_bytes: carrier.path_bytes,
            header: carrier.header,
            payload: carrier.payload,
            path: carrier.path,
            padding: carrier.padding,
            mode: carrier.mode,
            mtime: carrier.mtime,
            header_checksum: carrier.header_checksum,
            header_sha256: carrier.header_sha256,
            payload_sha256: carrier.payload_sha256,
        })
        .collect();

    let budget = controls.budget;
    let mut findings = Vec::new();
    let mut planned = Vec::new();
    let mut dest_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut fold_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut declared_total = QuotaState::new(budget.max_total_bytes);

    for member in parsed_members {
        if member.size > budget.max_member_bytes {
            findings.push(
                Finding::error(FindingCode::QuotaMember, "declared member too large")
                    .on(&member.name),
            );
            continue;
        }
        if let Some(max_ratio) = budget.max_ratio
            && ratio_exceeds(member.size, member.size, max_ratio)
        {
            findings.push(
                Finding::error(
                    FindingCode::QuotaRatio,
                    format!(
                        "declared {}:{} exceeds {max_ratio}:1",
                        member.size, member.size
                    ),
                )
                .on(&member.name),
            );
            continue;
        }
        match declared_total.consume(member.size) {
            Ok(_) => {}
            Err(QuotaError::Overflow) => {
                findings.push(Finding::error(
                    FindingCode::QuotaOverflow,
                    "declared uncompressed total overflowed u64",
                ));
                break;
            }
            Err(QuotaError::Exceeded { .. }) => {
                findings.push(Finding::error(
                    FindingCode::QuotaTotal,
                    "declared total too large",
                ));
                break;
            }
        }

        match admit_tar_path(
            &member.name,
            member.is_dir,
            budget.max_path_depth,
            &mut dest_seen,
            &mut fold_seen,
        ) {
            Ok((parts, actions)) => planned.push((member, parts, actions)),
            Err(finding) => findings.push(finding),
        }
    }

    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Error)
    {
        let cause = first_error(&findings);
        return finish(
            (
                snapshots.original().path_owned(),
                source_digest,
                snapshots.original().kind(),
            ),
            magic,
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            SemanticAxes::denied_at_admission(&cause),
            identities_base,
        );
    }

    let payloads = planned
        .iter()
        .map(|(member, _, _)| {
            if wrapped {
                PayloadPlan::from_tar_gzip_gnu_longname(member)
            } else {
                PayloadPlan::from_tar_gnu_longname(member)
            }
        })
        .collect();
    let members = planned
        .into_iter()
        .map(|(member, components, actions)| {
            if wrapped {
                IrMember::from_tar_gzip_gnu_longname_planned(member, components, actions)
            } else {
                IrMember::from_tar_gnu_longname_planned(member, components, actions)
            }
        })
        .collect();
    let ir = match profile {
        GnuLongNamePlanProfile::Raw(profile) => ArchiveIR::with_tar_gnu_longname(
            profile,
            source_digest.clone(),
            covering,
            carriers,
            members,
        ),
        GnuLongNamePlanProfile::Gzip(profile, wrapper) => ArchiveIR::with_tar_gzip_gnu_longname(
            profile,
            source_digest.clone(),
            *wrapper,
            covering,
            carriers,
            members,
        ),
    };
    let tar_snapshot = snapshots
        .domain(tar_domain)
        .expect("selected GNU TAR domain remains retained");
    if let Err(finding) = audit_tar_gnu_longname_covering(tar_snapshot, &ir) {
        findings.push(finding);
        let cause = first_error(&findings);
        let axes = tar_covering_failure_axes(wrapped, &cause);
        let outcome = finish(
            (
                snapshots.original().path_owned(),
                source_digest,
                snapshots.original().kind(),
            ),
            magic,
            policy,
            findings,
            Vec::new(),
            initial_materialization,
            axes,
            identities_base,
        );
        return with_ir(outcome, ir);
    }
    let ready = ReadyArchive {
        snapshots,
        transforms,
        ir,
        payloads,
        findings,
        budget,
        ratio_scope: RatioScope::PerMember,
        member_sync: controls.effect.member_sync,
        directory_sync: controls.effect.directory_sync,
        source_digest,
        identities_base,
        magic,
    };
    match execute_ready_archive(req, options, ready, initial_materialization) {
        Ok(outcome) => outcome,
        Err(_) => unreachable!("ready GNU TAR execution does not reacquire the source"),
    }
}

fn tar_covering_failure_axes(wrapped: bool, finding: &Finding) -> SemanticAxes {
    if wrapped {
        SemanticAxes::structure_stop(
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
            finding,
        )
    } else {
        SemanticAxes::structure_stop(
            InterpretationStatus::Malformed,
            AdmissionStatus::Denied,
            finding,
        )
    }
}

fn observed_gzip_magic(source: &SourceSnapshot<'_>) -> &'static str {
    if source.len() < 2 {
        return "unknown";
    }
    let mut magic = [0_u8; 2];
    match source.read_exact_at(0, &mut magic) {
        Ok(()) if magic == [0x1f, 0x8b] => "gz",
        _ => "unknown",
    }
}

fn gzip_failure_axes(error: &gzip::GzipError) -> SemanticAxes {
    let finding = error.finding();
    let (interpretation, admission) = match error.kind {
        GzipErrorKind::Source => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        GzipErrorKind::CompressionMethod
        | GzipErrorKind::ReservedFlags
        | GzipErrorKind::ConcatenatedMember => (
            InterpretationStatus::Unsupported,
            AdmissionStatus::NotEvaluated,
        ),
        GzipErrorKind::HeaderLimit | GzipErrorKind::OutputLimit => {
            (InterpretationStatus::Interpreted, AdmissionStatus::Denied)
        }
        GzipErrorKind::TransformAuthority => (
            InterpretationStatus::Indeterminate,
            AdmissionStatus::NotEvaluated,
        ),
        GzipErrorKind::Magic
        | GzipErrorKind::Truncated
        | GzipErrorKind::TrailingInput
        | GzipErrorKind::ExtraField
        | GzipErrorKind::HeaderChecksum
        | GzipErrorKind::DeflateStream
        | GzipErrorKind::DeflateAccounting
        | GzipErrorKind::DataChecksum
        | GzipErrorKind::DeclaredSize => (
            InterpretationStatus::Malformed,
            AdmissionStatus::NotEvaluated,
        ),
    };
    SemanticAxes::structure_stop(interpretation, admission, finding)
}

#[derive(Debug)]
pub(crate) struct SourceFailure {
    pub(crate) path: Option<String>,
    pub(crate) digest: SourceDigest,
    pub(crate) finding: Finding,
    pub(crate) snapshot_kind: SnapshotKind,
}

// The optional finding hint widens SourceFailure past clippy's Result size budget.
#[allow(clippy::result_large_err)]
fn read_source<'a>(
    src: &Source<'a>,
    budget: ResourceBudget,
) -> Result<SourceSnapshot<'a>, SourceFailure> {
    match src {
        Source::Path(p) => {
            let path = Some(p.display().to_string());
            let unavailable = |finding: Finding| SourceFailure {
                path: path.clone(),
                digest: SourceDigest::unavailable(),
                finding,
                snapshot_kind: SnapshotKind::Unavailable,
            };
            SourceSnapshot::private_file_from_path(p, path.clone(), budget.max_archive_bytes)
                .map_err(unavailable)
        }
        Source::Bytes { path, data } => {
            let path = path.map(|s| s.to_string());
            if data.len() as u64 > budget.max_archive_bytes {
                return Err(SourceFailure {
                    path,
                    digest: SourceDigest::available(hex_sha256(data)),
                    finding: Finding::error(
                        FindingCode::QuotaArchive,
                        format!(
                            "archive is {} bytes; cap is {}",
                            data.len(),
                            budget.max_archive_bytes
                        ),
                    ),
                    snapshot_kind: SnapshotKind::MemoryBorrowed,
                });
            }
            Ok(SourceSnapshot::borrowed(path, data))
        }
    }
}

#[derive(Debug)]
pub(crate) struct PlanningContext {
    policy_id: String,
    policy_sha256: String,
    profile: ZipInterpretationProfile,
    controls: CompiledControls,
}

impl PlanningContext {
    pub(crate) fn compile(
        policy: &Policy,
        profile: ZipInterpretationProfile,
    ) -> Result<Self, Finding> {
        let controls = policy.compile_for_format(profile.policy_format())?;
        Ok(Self {
            policy_id: policy.id.clone(),
            policy_sha256: policy.digest_hex(),
            profile,
            controls,
        })
    }

    pub(crate) fn policy_id(&self) -> &str {
        &self.policy_id
    }

    pub(crate) fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }

    pub(crate) fn profile(&self) -> ZipInterpretationProfile {
        self.profile
    }

    pub(crate) fn controls(&self) -> CompiledControls {
        self.controls
    }

    fn matches_policy(&self, policy: &Policy) -> bool {
        self.policy_id() == policy.id && self.policy_sha256() == policy.digest_hex()
    }
}

#[derive(Debug)]
pub(crate) struct ReadyPlan<'a> {
    snapshot: SourceSnapshot<'a>,
    ir: ArchiveIR,
    payloads: Vec<PayloadPlan>,
    findings: Vec<Finding>,
    context: PlanningContext,
}

impl<'a> ReadyPlan<'a> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        SourceSnapshot<'a>,
        ArchiveIR,
        Vec<PayloadPlan>,
        Vec<Finding>,
        PlanningContext,
    ) {
        (
            self.snapshot,
            self.ir,
            self.payloads,
            self.findings,
            self.context,
        )
    }
}

#[derive(Debug)]
pub(crate) struct TerminalPlan<'a> {
    snapshot: SourceSnapshot<'a>,
    magic: &'static str,
    ir: Option<ArchiveIR>,
    findings: Vec<Finding>,
    axes: SemanticAxes,
    context: PlanningContext,
}

impl<'a> TerminalPlan<'a> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        SourceSnapshot<'a>,
        &'static str,
        Option<ArchiveIR>,
        Vec<Finding>,
        SemanticAxes,
        PlanningContext,
    ) {
        (
            self.snapshot,
            self.magic,
            self.ir,
            self.findings,
            self.axes,
            self.context,
        )
    }
}

#[derive(Debug)]
pub(crate) enum PlanDecision<'a> {
    Ready(ReadyPlan<'a>),
    Terminal(TerminalPlan<'a>),
}

fn terminal_plan<'a>(
    snapshot: SourceSnapshot<'a>,
    context: PlanningContext,
    magic: &'static str,
    findings: Vec<Finding>,
    ir: Option<ArchiveIR>,
    axes: SemanticAxes,
) -> PlanDecision<'a> {
    PlanDecision::Terminal(TerminalPlan {
        snapshot,
        magic,
        ir,
        findings,
        axes,
        context,
    })
}

/// Acquire, interpret, and admit one immutable source without verifying
/// payloads or requesting effects. This is the single crate-private planning
/// seam used by the public operation and repository semantic-record evidence.
// The optional finding hint widens SourceFailure past clippy's Result size budget.
#[allow(clippy::result_large_err)]
pub(crate) fn plan_source<'a>(
    source: &Source<'a>,
    context: PlanningContext,
) -> Result<PlanDecision<'a>, SourceFailure> {
    let snapshot = read_source(source, context.controls.budget)?;
    Ok(plan_snapshot(snapshot, context))
}

/// Acquire every supervised input as an owned private file before planning so
/// the exact same read-only object can be delegated to authenticated workers.
#[cfg(target_os = "linux")]
// The optional finding hint widens SourceFailure past clippy's Result size budget.
#[allow(clippy::result_large_err)]
pub(crate) fn plan_supervised_source(
    source: &Source<'_>,
    context: PlanningContext,
) -> Result<PlanDecision<'static>, SourceFailure> {
    let budget = context.controls.budget;
    let snapshot = match source {
        Source::Path(path) => {
            let display = Some(path.display().to_string());
            SourceSnapshot::private_file_from_path(path, display.clone(), budget.max_archive_bytes)
                .map_err(|finding| SourceFailure {
                    path: display,
                    digest: SourceDigest::unavailable(),
                    finding,
                    snapshot_kind: SnapshotKind::Unavailable,
                })?
        }
        Source::Bytes { path, data } => {
            let path = path.map(str::to_owned);
            SourceSnapshot::private_file_from_bytes(path.clone(), data, budget.max_archive_bytes)
                .map_err(|finding| SourceFailure {
                    path,
                    digest: SourceDigest::available(hex_sha256(data)),
                    finding,
                    snapshot_kind: SnapshotKind::Unavailable,
                })?
        }
    };
    Ok(plan_snapshot(snapshot, context))
}

fn plan_snapshot<'a>(snapshot: SourceSnapshot<'a>, context: PlanningContext) -> PlanDecision<'a> {
    let interpretation_profile = context.profile;
    let controls = context.controls;
    let budget = controls.budget;

    let magic = match detect_magic(&snapshot, interpretation_profile) {
        Ok(magic) => magic,
        Err(finding) => {
            let axes = parse_failure_axes_for_profile(&finding, interpretation_profile);
            return terminal_plan(snapshot, context, "unknown", vec![finding], None, axes);
        }
    };
    if magic != "zip" {
        let finding = hint_format_finding(
            Finding::error(FindingCode::FormatUnsupported, format!("magic {magic}")),
            &snapshot,
        );
        let axes = SemanticAxes::structure_stop(
            InterpretationStatus::Unsupported,
            AdmissionStatus::NotEvaluated,
            &finding,
        );
        return terminal_plan(snapshot, context, magic, vec![finding], None, axes);
    }
    let parsed = match zip::parse_zip_with_profile(
        &snapshot,
        budget.max_files,
        budget.max_metadata_bytes,
        interpretation_profile,
    ) {
        Ok(parsed) => parsed,
        Err(finding) => {
            let axes = parse_failure_axes_for_profile(&finding, interpretation_profile);
            return terminal_plan(snapshot, context, "zip", vec![finding], None, axes);
        }
    };

    if parsed.members.len() as u64 > budget.max_files {
        let finding = Finding::error(
            FindingCode::QuotaFiles,
            format!("{} entries", parsed.members.len()),
        );
        let axes = SemanticAxes::structure_stop(
            InterpretationStatus::Interpreted,
            AdmissionStatus::Denied,
            &finding,
        );
        return terminal_plan(snapshot, context, "zip", vec![finding], None, axes);
    }
    if parsed.metadata_bytes > budget.max_metadata_bytes {
        let finding = Finding::error(
            FindingCode::QuotaMetadata,
            format!(
                "ZIP metadata is {} bytes; cap is {}",
                parsed.metadata_bytes, budget.max_metadata_bytes
            ),
        );
        let axes = SemanticAxes::structure_stop(
            InterpretationStatus::Interpreted,
            AdmissionStatus::Denied,
            &finding,
        );
        return terminal_plan(snapshot, context, "zip", vec![finding], None, axes);
    }

    let zip32_covering = (!interpretation_profile.is_zip64()).then(|| parsed.covering());
    let zip64_covering = interpretation_profile
        .is_zip64()
        .then(|| parsed.zip64_covering());
    let mut findings = Vec::new();
    let mut planned: Vec<(ZipMember, Vec<String>, Vec<NormalizationAction>)> = Vec::new();
    let mut dest_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut fold_seen: BTreeMap<String, bool> = BTreeMap::new();
    let mut declared_total = QuotaState::new(budget.max_total_bytes);
    let mut declared_comp_total = 0_u64;
    let ratio_scope = controls.ratio_scope();

    for member in parsed.members {
        if (member.flags & ZIP_ENCRYPTION_FLAGS) != 0 {
            findings.push(
                Finding::error(
                    FindingCode::ZipEncrypted,
                    format!(
                        "encryption-related general-purpose flags 0x{:04x}",
                        member.flags
                    ),
                )
                .on(&member.name),
            );
            continue;
        }
        if member.method != 0 && member.method != 8 {
            findings.push(
                Finding::error(
                    FindingCode::MethodUnsupported,
                    format!("method {}", member.method),
                )
                .on(&member.name),
            );
            continue;
        }
        if member.uncomp_size > budget.max_member_bytes {
            findings.push(
                Finding::error(FindingCode::QuotaMember, "declared member too large")
                    .on(&member.name),
            );
            continue;
        }
        if let Some(max_ratio) = budget.max_ratio {
            match ratio_scope {
                RatioScope::PerMember => {
                    if ratio_exceeds(member.uncomp_size, member.comp_size, max_ratio) {
                        findings.push(
                            Finding::error(
                                FindingCode::QuotaRatio,
                                format!(
                                    "declared {}:{} exceeds {max_ratio}:1",
                                    member.uncomp_size, member.comp_size
                                ),
                            )
                            .on(&member.name),
                        );
                        continue;
                    }
                }
                RatioScope::Archive => {
                    let ceiling = archive_member_sanity_ceiling(max_ratio);
                    if ratio_exceeds(member.uncomp_size, member.comp_size, ceiling) {
                        findings.push(
                            Finding::error(
                                FindingCode::QuotaRatio,
                                format!(
                                    "declared {}:{} exceeds per-member sanity ceiling {ceiling}:1",
                                    member.uncomp_size, member.comp_size
                                ),
                            )
                            .on(&member.name),
                        );
                        continue;
                    }
                }
            }
        }
        match declared_comp_total.checked_add(member.comp_size) {
            Some(total) => declared_comp_total = total,
            None => {
                findings.push(Finding::error(
                    FindingCode::QuotaOverflow,
                    "declared compressed total overflowed u64",
                ));
                break;
            }
        }
        match declared_total.consume(member.uncomp_size) {
            Ok(_) => {}
            Err(QuotaError::Overflow) => {
                findings.push(Finding::error(
                    FindingCode::QuotaOverflow,
                    "declared uncompressed total overflowed u64",
                ));
                break;
            }
            Err(QuotaError::Exceeded { .. }) => {
                findings.push(Finding::error(
                    FindingCode::QuotaTotal,
                    "declared total too large",
                ));
                break;
            }
        }

        let mut actions = Vec::new();
        let jailed_name = if member.is_dir {
            actions.push(NormalizationAction::StripDirectoryTrailingSlash);
            member.name.strip_suffix('/').unwrap_or(&member.name)
        } else {
            &member.name
        };
        match jail_name_for_profile(jailed_name, budget.max_path_depth, interpretation_profile) {
            Ok(jailed) => {
                if interpretation_profile == ZipInterpretationProfile::WheelUtf8V1
                    && !jailed.actions.is_empty()
                {
                    findings.push(
                        Finding::error(
                            FindingCode::PathInvalidChar,
                            "wheel UTF-8 paths may not contain dot components",
                        )
                        .on(&member.name),
                    );
                    continue;
                }
                if interpretation_profile == ZipInterpretationProfile::PortableUtf8V1
                    && let Some(detail) = portable_name_violation(&jailed)
                {
                    findings.push(
                        Finding::error(FindingCode::PathInvalidChar, detail).on(&member.name),
                    );
                    continue;
                }
                actions.extend(jailed.actions);
                let parts = jailed.components;
                let joined = parts.join("/");
                let fold = profile_case_fold(&joined, interpretation_profile);
                if dest_seen.contains_key(&joined) {
                    findings.push(
                        Finding::error(FindingCode::ZipDiffB1Dup, "duplicate dest path")
                            .on(&member.name),
                    );
                    continue;
                }
                if fold_seen.contains_key(&fold) {
                    findings.push(
                        Finding::error(FindingCode::PathCaseFold, "case-fold collision")
                            .on(&member.name),
                    );
                    continue;
                }
                if let Some(conflict) = path_conflict(&dest_seen, &joined, member.is_dir) {
                    findings.push(
                        Finding::error(
                            FindingCode::PathConflict,
                            format!("file/directory conflict with {conflict}"),
                        )
                        .on(&member.name),
                    );
                    continue;
                }
                if let Some(conflict) = path_conflict(&fold_seen, &fold, member.is_dir) {
                    findings.push(
                        Finding::error(
                            FindingCode::PathCaseFold,
                            format!("case-fold topology conflict with {conflict}"),
                        )
                        .on(&member.name),
                    );
                    continue;
                }
                dest_seen.insert(joined, member.is_dir);
                fold_seen.insert(fold, member.is_dir);
                planned.push((member, parts, actions));
            }
            Err(finding) => findings.push(finding),
        }
    }

    if ratio_scope == RatioScope::Archive
        && let Some(max_ratio) = budget.max_ratio
        && !findings
            .iter()
            .any(|finding| finding.severity == Severity::Error)
        && ratio_exceeds(declared_total.used(), declared_comp_total, max_ratio)
    {
        findings.push(Finding::error(
            FindingCode::QuotaRatio,
            format!(
                "declared archive total {}:{} exceeds {max_ratio}:1",
                declared_total.used(),
                declared_comp_total
            ),
        ));
    }

    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Error)
    {
        let cause = first_error(&findings);
        let axes = SemanticAxes::denied_at_admission(&cause);
        return terminal_plan(snapshot, context, "zip", findings, None, axes);
    }

    let payloads = planned
        .iter()
        .map(|(member, _, _)| PayloadPlan::from_zip(member))
        .collect();
    let ir_members = planned
        .into_iter()
        .map(|(zip, components, actions)| {
            if interpretation_profile.is_zip64() {
                IrMember::from_zip64_planned(zip, components, actions)
            } else {
                IrMember::from_planned(zip, components, actions)
            }
        })
        .collect();
    let ir = if interpretation_profile.is_zip64() {
        ArchiveIR::with_zip64(
            interpretation_profile,
            snapshot.digest().clone(),
            zip64_covering.expect("ZIP64 parser supplies ZIP64 covering"),
            ir_members,
        )
    } else {
        ArchiveIR::with_covering(
            interpretation_profile,
            snapshot.digest().clone(),
            zip32_covering.expect("ZIP32 parser supplies ZIP32 covering"),
            ir_members,
        )
    };
    let covering_result = if interpretation_profile.is_zip64() {
        audit_zip64_covering(&snapshot, &ir)
    } else {
        audit_covering(&snapshot, &ir)
    };
    if let Err(finding) = covering_result {
        findings.push(finding);
        let cause = first_error(&findings);
        let axes = SemanticAxes::structure_stop(
            InterpretationStatus::Malformed,
            AdmissionStatus::Denied,
            &cause,
        );
        return terminal_plan(snapshot, context, "zip", findings, Some(ir), axes);
    }

    PlanDecision::Ready(ReadyPlan {
        snapshot,
        ir,
        payloads,
        findings,
        context,
    })
}

// The optional finding hint widens SourceFailure past clippy's Result size budget.
#[allow(clippy::result_large_err)]
fn apply_inner(
    req: &Request<'_>,
    planning_context: PlanningContext,
    options: &ApplyOptions,
) -> Result<Outcome, SourceFailure> {
    let policy = req.policy;
    let initial_materialization =
        MaterializationMeta::not_started(req.dest.is_some(), policy.durability());
    let planning = plan_source(&req.source, planning_context)?;
    let ready = match planning {
        PlanDecision::Ready(ready) => ready,
        PlanDecision::Terminal(terminal) => {
            let (snapshot, magic, ir, findings, axes, context) = terminal.into_parts();
            debug_assert!(context.matches_policy(policy));
            let source_digest = snapshot.digest().clone();
            let identities_base =
                OutcomeIdentities::unavailable_for(source_digest.clone(), context.profile());
            let outcome = finish(
                (snapshot.path_owned(), source_digest, snapshot.kind()),
                magic,
                policy,
                findings,
                Vec::new(),
                initial_materialization,
                axes,
                identities_base,
            );
            return Ok(match ir {
                Some(ir) => with_ir(outcome, ir),
                None => outcome,
            });
        }
    };
    let (snapshot, ir, payloads, findings, context) = ready.into_parts();
    debug_assert!(context.matches_policy(policy));
    let controls = context.controls();
    let budget = controls.budget;
    let member_sync = controls.effect.member_sync;
    let directory_sync = controls.effect.directory_sync;
    let source_digest = snapshot.digest().clone();
    let identities_base =
        OutcomeIdentities::unavailable_for(source_digest.clone(), context.profile());

    let ready = ReadyArchive {
        snapshots: SnapshotSet::from_original(snapshot),
        transforms: TransformGraph::empty(),
        ir,
        payloads,
        findings,
        budget,
        ratio_scope: controls.ratio_scope(),
        member_sync,
        directory_sync,
        source_digest,
        identities_base,
        magic: "zip",
    };
    execute_ready_archive(req, options, ready, initial_materialization)
}

#[derive(Debug)]
struct ReadyArchive<'a> {
    snapshots: SnapshotSet<'a>,
    transforms: TransformGraph,
    ir: ArchiveIR,
    payloads: Vec<PayloadPlan>,
    findings: Vec<Finding>,
    budget: ResourceBudget,
    ratio_scope: RatioScope,
    member_sync: bool,
    directory_sync: bool,
    source_digest: SourceDigest,
    identities_base: OutcomeIdentities,
    magic: &'static str,
}

/// Proof minted only after the ready topology and every completed member have
/// been revalidated immediately before capability construction.
pub(crate) struct VerifiedArchiveAuthority {
    _private: (),
}

#[derive(Debug)]
struct ReadyArchiveAuthority {
    _private: (),
}

fn ready_inconsistent(detail: impl Into<String>) -> Finding {
    Finding::error(FindingCode::CoveringInconsistent, detail)
}

fn validate_ready_source_identity(
    snapshots: &SnapshotSet<'_>,
    ir: &ArchiveIR,
    source_digest: &SourceDigest,
) -> Result<(), Finding> {
    if source_digest != snapshots.original().digest() || source_digest != ir.source_digest() {
        return Err(ready_inconsistent(
            "ready receipt source identity does not match the original snapshot and archive IR",
        ));
    }
    Ok(())
}

fn validate_ready_archive(
    snapshots: &SnapshotSet<'_>,
    transforms: &TransformGraph,
    ir: &ArchiveIR,
    payloads: &[PayloadPlan],
) -> Result<ReadyArchiveAuthority, Finding> {
    if ir.source_digest() != snapshots.original().digest() {
        return Err(ready_inconsistent(
            "archive IR source identity does not match the original snapshot",
        ));
    }
    if payloads.len() != ir.members.len()
        || payloads
            .iter()
            .zip(&ir.members)
            .any(|(payload, member)| !payload.matches_member(member))
    {
        return Err(ready_inconsistent(
            "ready payload plan disagrees with archive evidence",
        ));
    }
    if ir
        .members
        .iter()
        .any(|member| member.format() != ir.format())
    {
        return Err(ready_inconsistent(
            "member evidence variant does not match the archive format",
        ));
    }
    match ir.format() {
        ArchiveFormat::Zip32
        | ArchiveFormat::Zip64
        | ArchiveFormat::TarUstar
        | ArchiveFormat::TarPax
        | ArchiveFormat::TarGnuLongName => {
            if !transforms.validates(snapshots) || snapshots.len() != 1 || !transforms.is_empty() {
                return Err(ready_inconsistent(
                    "raw archive unexpectedly contains a derived transform graph",
                ));
            }
            Ok(ReadyArchiveAuthority { _private: () })
        }
        ArchiveFormat::TarGzipUstar
        | ArchiveFormat::TarGzipPax
        | ArchiveFormat::TarGzipGnuLongName => {
            audit_tar_gzip_composite(snapshots, transforms, ir)?;
            Ok(ReadyArchiveAuthority { _private: () })
        }
        ArchiveFormat::TarZstdUstar => {
            audit_tar_zstd_composite(snapshots, transforms, ir)?;
            Ok(ReadyArchiveAuthority { _private: () })
        }
        ArchiveFormat::TarXzUstar => {
            audit_tar_xz_composite(snapshots, transforms, ir)?;
            Ok(ReadyArchiveAuthority { _private: () })
        }
        ArchiveFormat::TarBzip2Ustar => {
            audit_tar_bzip2_composite(snapshots, transforms, ir)?;
            Ok(ReadyArchiveAuthority { _private: () })
        }
        ArchiveFormat::SevenZCopy => {
            if !transforms.validates(snapshots) || snapshots.len() != 1 || !transforms.is_empty() {
                return Err(ready_inconsistent(
                    "raw archive unexpectedly contains a derived transform graph",
                ));
            }
            audit_sevenz_covering(snapshots.original(), ir)?;
            Ok(ReadyArchiveAuthority { _private: () })
        }
    }
}

const fn format_is_transform_wrapped(format: ArchiveFormat) -> bool {
    matches!(
        format,
        ArchiveFormat::TarGzipUstar
            | ArchiveFormat::TarGzipPax
            | ArchiveFormat::TarGzipGnuLongName
            | ArchiveFormat::TarZstdUstar
            | ArchiveFormat::TarXzUstar
            | ArchiveFormat::TarBzip2Ustar
    )
}

fn audit_tar_gzip_composite(
    snapshots: &SnapshotSet<'_>,
    transforms: &TransformGraph,
    ir: &ArchiveIR,
) -> Result<(), Finding> {
    if snapshots.len() != 2 || transforms.records().len() != 1 || !transforms.validates(snapshots) {
        return Err(ready_inconsistent(
            "gzip-wrapped TAR requires exactly two snapshots and one valid transform",
        ));
    }
    let original = snapshots.original();
    let derived = snapshots
        .domain(SnapshotDomainId::FIRST_DERIVED)
        .ok_or_else(|| ready_inconsistent("gzip-derived TAR snapshot is absent"))?;
    let wrapper = ir
        .gzip_evidence()
        .ok_or_else(|| ready_inconsistent("gzip-wrapped TAR has no wrapper evidence"))?;
    let record = &transforms.records()[0];
    let original_sha256 = original
        .digest()
        .sha256()
        .ok_or_else(|| ready_inconsistent("original gzip snapshot digest is unavailable"))?;
    if record.profile != TransformProfile::GzipRfc1952SingleMemberV1
        || record.input
            != (DomainRange {
                domain: SnapshotDomainId::ORIGINAL,
                range: crate::ir::ByteRange {
                    offset: 0,
                    len: original.len(),
                },
            })
        || record.input_sha256 != original_sha256
        || record.output_domain != SnapshotDomainId::FIRST_DERIVED
        || record.output_len != derived.len()
        || record.output_len != wrapper.derived_output_len
        || derived.digest().sha256() != Some(record.output_sha256.as_str())
        || record.output_sha256 != wrapper.derived_output_sha256
    {
        return Err(ready_inconsistent(
            "gzip transform graph does not exactly bind the outer and derived snapshots",
        ));
    }
    audit_gzip_wrapper_covering(original, wrapper)?;
    match ir.format() {
        ArchiveFormat::TarGzipUstar => audit_tar_covering(derived, ir)?,
        ArchiveFormat::TarGzipPax => audit_tar_pax_covering(derived, ir)?,
        ArchiveFormat::TarGzipGnuLongName => audit_tar_gnu_longname_covering(derived, ir)?,
        ArchiveFormat::Zip32
        | ArchiveFormat::Zip64
        | ArchiveFormat::TarUstar
        | ArchiveFormat::TarPax
        | ArchiveFormat::TarGnuLongName
        | ArchiveFormat::TarZstdUstar
        | ArchiveFormat::TarXzUstar
        | ArchiveFormat::TarBzip2Ustar
        | ArchiveFormat::SevenZCopy => {
            return Err(ready_inconsistent(
                "composite gzip audit received a non-gzip archive format",
            ));
        }
    }

    let mut reader = derived.reader(0, derived.len())?;
    let mut crc = Crc::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer).map_err(|error| {
            crate::snapshot::finding_from_io(&error).unwrap_or_else(|| {
                ready_inconsistent(format!(
                    "could not audit gzip-derived TAR integrity: {error}"
                ))
            })
        })?;
        if read == 0 {
            break;
        }
        crc.update(&buffer[..read]);
    }
    if crc.finalize() != wrapper.declared_crc32
        || wrapper.declared_isize != gzip_isize(derived.len())
    {
        return Err(ready_inconsistent(
            "gzip trailer integrity does not match the terminal derived TAR snapshot",
        ));
    }
    Ok(())
}

fn gzip_isize(len: u64) -> u32 {
    u32::try_from(len % (u64::from(u32::MAX) + 1)).expect("gzip ISIZE modulo always fits u32")
}

fn audit_tar_zstd_composite(
    snapshots: &SnapshotSet<'_>,
    transforms: &TransformGraph,
    ir: &ArchiveIR,
) -> Result<(), Finding> {
    if snapshots.len() != 2 || transforms.records().len() != 1 || !transforms.validates(snapshots) {
        return Err(ready_inconsistent(
            "zstd-wrapped TAR requires exactly two snapshots and one valid transform",
        ));
    }
    let original = snapshots.original();
    let derived = snapshots
        .domain(SnapshotDomainId::FIRST_DERIVED)
        .ok_or_else(|| ready_inconsistent("zstd-derived TAR snapshot is absent"))?;
    let wrapper = ir
        .zstd_evidence()
        .ok_or_else(|| ready_inconsistent("zstd-wrapped TAR has no wrapper evidence"))?;
    let record = &transforms.records()[0];
    let original_sha256 = original
        .digest()
        .sha256()
        .ok_or_else(|| ready_inconsistent("original zstd snapshot digest is unavailable"))?;
    if record.profile != TransformProfile::ZstdRfc8878SingleFrameV1
        || record.input
            != (DomainRange {
                domain: SnapshotDomainId::ORIGINAL,
                range: crate::ir::ByteRange {
                    offset: 0,
                    len: original.len(),
                },
            })
        || record.input_sha256 != original_sha256
        || record.output_domain != SnapshotDomainId::FIRST_DERIVED
        || record.output_len != derived.len()
        || record.output_len != wrapper.derived_output_len
        || derived.digest().sha256() != Some(record.output_sha256.as_str())
        || record.output_sha256 != wrapper.derived_output_sha256
    {
        return Err(ready_inconsistent(
            "zstd transform graph does not exactly bind the outer and derived snapshots",
        ));
    }
    audit_zstd_wrapper_covering(original, wrapper)?;
    audit_tar_covering(derived, ir)?;

    if let Some(declared) = wrapper.frame_content_size
        && declared != derived.len()
    {
        return Err(ready_inconsistent(
            "zstd frame content size does not match the terminal derived TAR snapshot",
        ));
    }
    if let Some(declared) = wrapper.declared_checksum {
        use core::hash::Hasher as _;
        let mut reader = derived.reader(0, derived.len())?;
        let mut hasher = twox_hash::XxHash64::with_seed(0);
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer).map_err(|error| {
                crate::snapshot::finding_from_io(&error).unwrap_or_else(|| {
                    ready_inconsistent(format!(
                        "could not audit zstd-derived TAR integrity: {error}"
                    ))
                })
            })?;
            if read == 0 {
                break;
            }
            hasher.write(&buffer[..read]);
        }
        if (hasher.finish() & 0xFFFF_FFFF) as u32 != declared {
            return Err(ready_inconsistent(
                "zstd content checksum does not match the terminal derived TAR snapshot",
            ));
        }
    } else if wrapper.checksum_flag {
        return Err(ready_inconsistent(
            "zstd checksum flag is set without a declared checksum",
        ));
    }
    Ok(())
}

fn audit_tar_xz_composite(
    snapshots: &SnapshotSet<'_>,
    transforms: &TransformGraph,
    ir: &ArchiveIR,
) -> Result<(), Finding> {
    if snapshots.len() != 2 || transforms.records().len() != 1 || !transforms.validates(snapshots) {
        return Err(ready_inconsistent(
            "xz-wrapped TAR requires exactly two snapshots and one valid transform",
        ));
    }
    let original = snapshots.original();
    let derived = snapshots
        .domain(SnapshotDomainId::FIRST_DERIVED)
        .ok_or_else(|| ready_inconsistent("xz-derived TAR snapshot is absent"))?;
    let wrapper = ir
        .xz_evidence()
        .ok_or_else(|| ready_inconsistent("xz-wrapped TAR has no wrapper evidence"))?;
    let record = &transforms.records()[0];
    let original_sha256 = original
        .digest()
        .sha256()
        .ok_or_else(|| ready_inconsistent("original xz snapshot digest is unavailable"))?;
    if record.profile != TransformProfile::XzSingleStreamV1
        || record.input
            != (DomainRange {
                domain: SnapshotDomainId::ORIGINAL,
                range: crate::ir::ByteRange {
                    offset: 0,
                    len: original.len(),
                },
            })
        || record.input_sha256 != original_sha256
        || record.output_domain != SnapshotDomainId::FIRST_DERIVED
        || record.output_len != derived.len()
        || record.output_len != wrapper.derived_output_len
        || derived.digest().sha256() != Some(record.output_sha256.as_str())
        || record.output_sha256 != wrapper.derived_output_sha256
    {
        return Err(ready_inconsistent(
            "xz transform graph does not exactly bind the outer and derived snapshots",
        ));
    }
    audit_xz_wrapper_covering(original, wrapper)?;
    audit_tar_covering(derived, ir)?;

    let mut cursor = 0_u64;
    for block in &wrapper.blocks {
        if !crate::xz::check_range_matches(
            wrapper.check_id,
            derived,
            cursor,
            block.uncompressed_len,
            &block.check_value,
        )? {
            return Err(ready_inconsistent(
                "an xz block check does not match the terminal derived TAR snapshot",
            ));
        }
        cursor = cursor
            .checked_add(block.uncompressed_len)
            .ok_or_else(|| ready_inconsistent("xz block totals overflowed u64"))?;
    }
    if cursor != derived.len() {
        return Err(ready_inconsistent(
            "xz block totals do not cover the terminal derived TAR snapshot",
        ));
    }
    Ok(())
}

fn audit_tar_bzip2_composite(
    snapshots: &SnapshotSet<'_>,
    transforms: &TransformGraph,
    ir: &ArchiveIR,
) -> Result<(), Finding> {
    if snapshots.len() != 2 || transforms.records().len() != 1 || !transforms.validates(snapshots) {
        return Err(ready_inconsistent(
            "bzip2-wrapped TAR requires exactly two snapshots and one valid transform",
        ));
    }
    let original = snapshots.original();
    let derived = snapshots
        .domain(SnapshotDomainId::FIRST_DERIVED)
        .ok_or_else(|| ready_inconsistent("bzip2-derived TAR snapshot is absent"))?;
    let wrapper = ir
        .bzip2_evidence()
        .ok_or_else(|| ready_inconsistent("bzip2-wrapped TAR has no wrapper evidence"))?;
    let record = &transforms.records()[0];
    let original_sha256 = original
        .digest()
        .sha256()
        .ok_or_else(|| ready_inconsistent("original bzip2 snapshot digest is unavailable"))?;
    if record.profile != TransformProfile::Bzip2SingleStreamV1
        || record.input
            != (DomainRange {
                domain: SnapshotDomainId::ORIGINAL,
                range: crate::ir::ByteRange {
                    offset: 0,
                    len: original.len(),
                },
            })
        || record.input_sha256 != original_sha256
        || record.output_domain != SnapshotDomainId::FIRST_DERIVED
        || record.output_len != derived.len()
        || record.output_len != wrapper.derived_output_len
        || derived.digest().sha256() != Some(record.output_sha256.as_str())
        || record.output_sha256 != wrapper.derived_output_sha256
    {
        return Err(ready_inconsistent(
            "bzip2 transform graph does not exactly bind the outer and derived snapshots",
        ));
    }
    audit_bzip2_wrapper_covering(original, wrapper)?;
    audit_tar_covering(derived, ir)?;

    // Interior block boundaries in the decoded domain are not observable
    // without decoding, so the wrapper covering audit carries the chain-fold
    // replay; a single-block stream is additionally re-hashed end to end with
    // Sealr's own bzip2-variant CRC32 against the terminal derived snapshot.
    if wrapper.block_crcs.len() == 1 {
        let mut hasher = crate::bzip2::Bzip2Crc32::new();
        let mut cursor = 0_u64;
        while cursor < derived.len() {
            let step = (64 * 1024).min(derived.len() - cursor);
            let chunk = derived.read_vec(cursor, step)?;
            hasher.update(&chunk);
            cursor += step;
        }
        if hasher.finalize() != wrapper.combined_crc {
            return Err(ready_inconsistent(
                "the single bzip2 block CRC does not match the terminal derived TAR snapshot",
            ));
        }
    }
    Ok(())
}

fn validate_verified_archive_authority(
    _ready: ReadyArchiveAuthority,
    ir: &ArchiveIR,
) -> Result<VerifiedArchiveAuthority, Finding> {
    if ir
        .members()
        .iter()
        .any(|member| !matches!(member.verification, MemberVerification::Verified))
    {
        return Err(ready_inconsistent(
            "verified archive authority contains an unverified member",
        ));
    }
    let mut members_by_path = BTreeMap::new();
    for (index, member) in ir.members().iter().enumerate() {
        if members_by_path
            .insert(member.canonical_path.as_str(), index)
            .is_some()
        {
            return Err(ready_inconsistent(
                "verified archive authority contains duplicate canonical paths",
            ));
        }
    }
    Ok(VerifiedArchiveAuthority { _private: () })
}

// The optional finding hint widens SourceFailure past clippy's Result size budget.
#[allow(clippy::result_large_err)]
fn execute_ready_archive(
    req: &Request<'_>,
    options: &ApplyOptions,
    ready: ReadyArchive<'_>,
    initial_materialization: MaterializationMeta,
) -> Result<Outcome, SourceFailure> {
    let ReadyArchive {
        snapshots,
        transforms,
        mut ir,
        payloads,
        mut findings,
        budget,
        ratio_scope,
        member_sync,
        directory_sync,
        source_digest,
        identities_base,
        magic,
    } = ready;
    let snapshot = snapshots.original();
    let policy = req.policy;

    let ready_validation = validate_ready_source_identity(&snapshots, &ir, &source_digest)
        .and_then(|()| validate_ready_archive(&snapshots, &transforms, &ir, &payloads));
    let ready_authority = match ready_validation {
        Ok(authority) => authority,
        Err(finding) => {
            let axes = if format_is_transform_wrapped(ir.format()) {
                SemanticAxes::structure_stop(
                    InterpretationStatus::Indeterminate,
                    AdmissionStatus::NotEvaluated,
                    &finding,
                )
            } else {
                SemanticAxes::structure_stop(
                    InterpretationStatus::Malformed,
                    AdmissionStatus::Denied,
                    &finding,
                )
            };
            findings.push(finding.clone());
            return Ok(with_ir(
                finish(
                    (snapshot.path_owned(), source_digest, snapshot.kind()),
                    magic,
                    policy,
                    findings,
                    Vec::new(),
                    initial_materialization,
                    axes,
                    identities_base,
                ),
                ir,
            ));
        }
    };

    #[cfg(test)]
    crate::snapshot::arm_test_read_failure();
    let mut retention = RetentionBuild::plan(options.retention_plan(), &ir);
    let planned_count = ir.members.len() as u64;
    let mut members_view = Vec::new();
    let mut actual_total = QuotaState::new(budget.max_total_bytes);
    let mut materialization = initial_materialization;
    let mut stage = match req.dest {
        None => None,
        Some(dest) => match CapabilityMaterializer::create(dest, policy.atomic) {
            Ok(mut stage) => {
                if directory_sync {
                    stage.enable_directory_sync();
                }
                if let Some(path) = options.stage_retention_path()
                    && let Err(finding) = stage.persist_stage_retention(path)
                {
                    findings.push(finding);
                    materialization =
                        abort_and_report(&mut Some(stage), &mut findings, materialization);
                    let cause = first_error(&findings);
                    return Ok(with_ir(
                        finish(
                            (snapshot.path_owned(), source_digest, snapshot.kind()),
                            magic,
                            policy,
                            findings,
                            members_view,
                            materialization,
                            SemanticAxes::admitted_setup_failed(&cause),
                            identities_base.clone(),
                        ),
                        ir,
                    ));
                }
                materialization = stage.report();
                Some(stage)
            }
            Err(setup_error) => {
                let (setup_findings, cleanup, windows) = setup_error.into_parts();
                findings.extend(setup_findings);
                materialization =
                    MaterializationMeta::setup_failed(policy.durability(), cleanup, windows);
                let cause = first_error(&findings);
                return Ok(with_ir(
                    finish(
                        (snapshot.path_owned(), source_digest, snapshot.kind()),
                        magic,
                        policy,
                        findings,
                        members_view,
                        materialization,
                        SemanticAxes::admitted_setup_failed(&cause),
                        identities_base.clone(),
                    ),
                    ir,
                ));
            }
        },
    };
    let write = stage.is_some();
    let archive_comp_bytes = if ratio_scope == RatioScope::Archive {
        let mut total = 0_u64;
        for payload_spec in &payloads {
            total = match total.checked_add(payload_spec.compressed_size) {
                Some(sum) => sum,
                None => {
                    let finding = Finding::error(
                        FindingCode::QuotaOverflow,
                        "archive compressed total overflowed u64",
                    );
                    findings.push(finding.clone());
                    materialization = abort_and_report(&mut stage, &mut findings, materialization);
                    return Ok(with_ir(
                        finish(
                            (snapshot.path_owned(), source_digest, snapshot.kind()),
                            magic,
                            policy,
                            findings,
                            members_view,
                            materialization,
                            SemanticAxes::admitted_verification_stop(
                                0,
                                planned_count,
                                &finding,
                                write,
                            ),
                            identities_base.clone(),
                        ),
                        ir,
                    ));
                }
            };
        }
        total
    } else {
        0
    };

    for (index, payload_spec) in payloads.iter().copied().enumerate() {
        if matches!(ir.members[index].kind, MemberKind::Directory) {
            if let Some(materializer) = stage.as_ref()
                && let Err(finding) = materializer.create_directory(
                    &ir.members[index].components,
                    &ir.members[index].decoded_name,
                )
            {
                ir.members[index].mark_failed(finding.code.as_str());
                findings.push(finding);
                materialization = abort_and_report(&mut stage, &mut findings, materialization);
                let cause = first_error(&findings);
                let verified = members_view.len() as u64;
                return Ok(with_ir(
                    finish(
                        (snapshot.path_owned(), source_digest, snapshot.kind()),
                        magic,
                        policy,
                        findings,
                        members_view,
                        materialization,
                        SemanticAxes::admitted_verification_stop(
                            verified,
                            planned_count.saturating_sub(verified),
                            &cause,
                            write,
                        ),
                        identities_base.clone(),
                    ),
                    ir,
                ));
            }
            ir.members[index].mark_directory_verified();
            members_view.push(member_view(&ir.members[index]));
            continue;
        }

        let canonical_path = ir.members[index].canonical_path.clone();
        let mut capture = retention.begin_capture(&canonical_path);
        let payload = match planned_payload_reader(
            &snapshots,
            &payload_spec,
            &ir.members[index].decoded_name,
        ) {
            Ok(payload) => payload,
            Err(finding) => {
                ir.members[index].mark_failed(finding.code.as_str());
                findings.push(finding);
                materialization = abort_and_report(&mut stage, &mut findings, materialization);
                let cause = first_error(&findings);
                let verified = members_view.len() as u64;
                return Ok(with_ir(
                    finish(
                        (snapshot.path_owned(), source_digest, snapshot.kind()),
                        magic,
                        policy,
                        findings,
                        members_view,
                        materialization,
                        SemanticAxes::admitted_verification_stop(
                            verified,
                            planned_count.saturating_sub(verified),
                            &cause,
                            write,
                        ),
                        identities_base.clone(),
                    ),
                    ir,
                ));
            }
        };
        let payload = BufReader::with_capacity(64 * 1024, payload);
        let remaining = actual_total.remaining();
        let ratio_policy = PayloadRatioPolicy::from_scope(
            ratio_scope,
            budget.max_ratio,
            archive_comp_bytes,
            actual_total.used(),
        );
        let processed = if let Some(stage) = stage.as_ref() {
            stage
                .create_file(&ir.members[index].components)
                .and_then(|file| {
                    process_member_to_file(
                        payload,
                        payload_spec,
                        budget,
                        ratio_policy,
                        remaining,
                        MemberFileTarget {
                            file,
                            sync: member_sync,
                            capture: capture.as_mut(),
                        },
                    )
                })
        } else {
            match capture.as_mut() {
                Some(bytes) => verify_payload_with_ratio(
                    payload,
                    payload_spec,
                    budget,
                    ratio_policy,
                    remaining,
                    bytes,
                ),
                None => {
                    let mut sink = io::sink();
                    verify_payload_with_ratio(
                        payload,
                        payload_spec,
                        budget,
                        ratio_policy,
                        remaining,
                        &mut sink,
                    )
                }
            }
        };
        let (actual, crc, sha) = match processed {
            Ok(result) => result,
            Err(finding) => {
                let finding = finding.on(&ir.members[index].decoded_name);
                ir.members[index].mark_failed(finding.code.as_str());
                findings.push(finding);
                materialization = abort_and_report(&mut stage, &mut findings, materialization);
                let cause = first_error(&findings);
                let verified = members_view.len() as u64;
                return Ok(with_ir(
                    finish(
                        (snapshot.path_owned(), source_digest, snapshot.kind()),
                        magic,
                        policy,
                        findings,
                        members_view,
                        materialization,
                        SemanticAxes::admitted_verification_stop(
                            verified,
                            planned_count.saturating_sub(verified),
                            &cause,
                            write,
                        ),
                        identities_base.clone(),
                    ),
                    ir,
                ));
            }
        };
        if let Err(error) = actual_total.consume(actual) {
            let finding = match error {
                QuotaError::Overflow => Finding::error(
                    FindingCode::QuotaOverflow,
                    "actual uncompressed total overflowed u64",
                ),
                QuotaError::Exceeded { .. } => Finding::error(
                    FindingCode::QuotaTotal,
                    "actual uncompressed total exceeded the archive cap",
                ),
            }
            .on(&ir.members[index].decoded_name);
            ir.members[index].mark_failed(finding.code.as_str());
            findings.push(finding);
            materialization = abort_and_report(&mut stage, &mut findings, materialization);
            let cause = first_error(&findings);
            let verified = members_view.len() as u64;
            return Ok(with_ir(
                finish(
                    (snapshot.path_owned(), source_digest, snapshot.kind()),
                    magic,
                    policy,
                    findings,
                    members_view,
                    materialization,
                    SemanticAxes::admitted_verification_stop(
                        verified,
                        planned_count.saturating_sub(verified),
                        &cause,
                        write,
                    ),
                    identities_base.clone(),
                ),
                ir,
            ));
        }
        retention.finish_capture(&canonical_path, capture);
        ir.members[index].mark_file_verified(actual, crc, digest_hex(&sha));
        members_view.push(member_view(&ir.members[index]));
    }

    let verified_authority = match validate_verified_archive_authority(ready_authority, &ir) {
        Ok(authority) => authority,
        Err(finding) => {
            findings.push(finding.clone());
            materialization = abort_and_report(&mut stage, &mut findings, materialization);
            let source_meta = (snapshot.path_owned(), source_digest, snapshot.kind());
            return Ok(with_ir(
                finish(
                    source_meta,
                    magic,
                    policy,
                    findings,
                    members_view,
                    materialization,
                    SemanticAxes {
                        interpretation: InterpretationStatus::Indeterminate,
                        admission: AdmissionStatus::Admitted,
                        verification: VerificationStatus::Partial {
                            verified_members: planned_count,
                            pending_members: 0,
                        },
                        effect: if write {
                            EffectStatus::Failed
                        } else {
                            EffectStatus::NotRequested
                        },
                        view_completeness: ViewCompleteness::Partial {
                            phase: StoppingPhase::Verification,
                            cause: finding.code.as_str().to_owned(),
                        },
                    },
                    identities_base.clone(),
                ),
                ir,
            ));
        }
    };

    members_view.sort_by(|a, b| a.path.cmp(&b.path));
    if let Some(materializer) = stage.as_mut() {
        if let Err(finding) = materializer.audit_against(&ir) {
            findings.push(finding);
            materialization = abort_and_report(&mut stage, &mut findings, materialization);
            let cause = first_error(&findings);
            let source_meta = (snapshot.path_owned(), source_digest, snapshot.kind());
            let archive = VerifiedArchive::new(
                verified_authority,
                snapshots,
                ir,
                payloads.clone(),
                budget,
                ratio_scope,
                retention,
            );
            return Ok(with_verified_archive(
                finish(
                    source_meta,
                    magic,
                    policy,
                    findings,
                    members_view,
                    materialization,
                    SemanticAxes::admitted_publication_failed(&cause),
                    identities_base.clone(),
                ),
                archive,
            ));
        }
        if let Err(finding) = materializer.commit() {
            findings.push(finding);
            materialization = abort_and_report(&mut stage, &mut findings, materialization);
            let cause = first_error(&findings);
            let source_meta = (snapshot.path_owned(), source_digest, snapshot.kind());
            let archive = VerifiedArchive::new(
                verified_authority,
                snapshots,
                ir,
                payloads.clone(),
                budget,
                ratio_scope,
                retention,
            );
            return Ok(with_verified_archive(
                finish(
                    source_meta,
                    magic,
                    policy,
                    findings,
                    members_view,
                    materialization,
                    SemanticAxes::admitted_publication_failed(&cause),
                    identities_base.clone(),
                ),
                archive,
            ));
        }
        if let Some(finding) = materializer.take_retention_discard_error() {
            findings.push(finding);
        }
        if let Some(finding) = materializer.take_parent_directory_sync_error() {
            findings.push(finding);
        }
        materialization = materializer.report();
    }
    let source_meta = (snapshot.path_owned(), source_digest, snapshot.kind());
    let archive = VerifiedArchive::new(
        verified_authority,
        snapshots,
        ir,
        payloads,
        budget,
        ratio_scope,
        retention,
    );
    Ok(with_verified_archive(
        finish(
            source_meta,
            magic,
            policy,
            findings,
            members_view,
            materialization,
            if write {
                SemanticAxes::materialize_committed()
            } else {
                SemanticAxes::inspect_complete()
            },
            identities_base.clone(),
        ),
        archive,
    ))
}

fn abort_and_report(
    stage: &mut Option<CapabilityMaterializer>,
    findings: &mut Vec<Finding>,
    fallback: MaterializationMeta,
) -> MaterializationMeta {
    let Some(stage) = stage.as_mut() else {
        return fallback;
    };
    if let Err(first_cleanup) = stage.abort() {
        findings.push(first_cleanup);
        if let Err(final_cleanup) = stage.abort() {
            findings.push(final_cleanup);
        }
    }
    stage.report()
}

fn path_conflict(seen: &BTreeMap<String, bool>, path: &str, is_dir: bool) -> Option<String> {
    for (index, _) in path.match_indices('/') {
        let ancestor = &path[..index];
        if matches!(seen.get(ancestor), Some(false)) {
            return Some(ancestor.to_owned());
        }
    }
    if !is_dir {
        let prefix = format!("{path}/");
        if let Some((candidate, _)) = seen.range(prefix.clone()..).next()
            && candidate.starts_with(&prefix)
        {
            return Some(candidate.clone());
        }
    }
    None
}

fn detect_magic(
    snapshot: &SourceSnapshot<'_>,
    profile: ZipInterpretationProfile,
) -> Result<&'static str, Finding> {
    let prefix_len =
        usize::try_from(snapshot.len().min(4)).expect("a four-byte prefix always fits usize");
    let mut prefix = [0_u8; 4];
    snapshot.read_exact_at(0, &mut prefix[..prefix_len])?;
    let bytes = &prefix[..prefix_len];
    let legacy_zip_magic = bytes.len() >= 4
        && bytes[0] == 0x50
        && bytes[1] == 0x4b
        && (bytes[2] == 0x03 || bytes[2] == 0x05);
    let selected_empty_zip64_magic =
        profile == ZipInterpretationProfile::Zip64StrictAsciiV1 && bytes == ZIP64_EMPTY_PREFIX;
    if legacy_zip_magic || selected_empty_zip64_magic {
        Ok("zip")
    } else if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        Ok("gz")
    } else {
        Ok("unknown")
    }
}

const ZIP64_EMPTY_PREFIX: &[u8] = &[0x50, 0x4b, 0x06, 0x06];

#[allow(clippy::too_many_arguments)]
fn finish(
    (path, source_digest, source_snapshot): (Option<String>, SourceDigest, SnapshotKind),
    magic: &'static str,
    policy: &Policy,
    findings: Vec<Finding>,
    members: Vec<MemberView>,
    materialization: MaterializationMeta,
    axes: SemanticAxes,
    identities: OutcomeIdentities,
) -> Outcome {
    finish_with_jail(
        (path, source_digest, source_snapshot),
        magic,
        policy,
        findings,
        members,
        materialization,
        axes,
        identities,
        "unavailable",
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_with_jail(
    (path, source_digest, source_snapshot): (Option<String>, SourceDigest, SnapshotKind),
    magic: &'static str,
    policy: &Policy,
    findings: Vec<Finding>,
    members: Vec<MemberView>,
    materialization: MaterializationMeta,
    axes: SemanticAxes,
    identities: OutcomeIdentities,
    kernel_jail: &'static str,
) -> Outcome {
    let verdict = compat_verdict(&axes);
    let (verdict_s, wrote) = match &verdict {
        Verdict::Allowed { wrote } => ("allowed", *wrote),
        Verdict::Rejected => ("rejected", false),
    };
    let view = View {
        schema: "sealr.view.v1",
        source: SourceMeta {
            path,
            digest: source_digest.clone(),
            magic,
        },
        policy: PolicyMeta {
            id: policy.id.clone(),
            digest: DigestHex {
                sha256: policy.digest_hex(),
            },
        },
        interpretation: axes.interpretation.clone(),
        admission: axes.admission.clone(),
        verification: axes.verification.clone(),
        effect: axes.effect.clone(),
        view_completeness: axes.view_completeness.clone(),
        verdict: verdict_s,
        wrote,
        findings: findings.clone(),
        members,
    };
    let view_json = serde_json::to_vec(&view).expect("view json");
    let receipt = Receipt {
        schema: "sealr.receipt.v2",
        canonicalization: None,
        view_schema: None,
        verdict: verdict_s,
        wrote,
        interpretation: axes.interpretation.clone(),
        admission: axes.admission.clone(),
        verification: axes.verification.clone(),
        effect: axes.effect.clone(),
        view_completeness: axes.view_completeness.clone(),
        source: source_digest,
        source_snapshot,
        policy: view.policy.clone(),
        identities,
        view_digest: DigestHex {
            sha256: hex_sha256(&view_json),
        },
        tool: ToolMeta {
            name: "sealr",
            version: env!("CARGO_PKG_VERSION"),
        },
        environment: EnvMeta {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            kernel_jail,
        },
        materialization,
        signed: false,
        findings,
    };
    Outcome {
        interpretation: axes.interpretation,
        admission: axes.admission,
        verification: axes.verification,
        effect: axes.effect,
        view_completeness: axes.view_completeness,
        verdict,
        receipt,
        view,
        archive_ir: None,
        verified_archive: None,
    }
}

pub(crate) fn with_ir(mut outcome: Outcome, ir: ArchiveIR) -> Outcome {
    outcome.receipt.identities =
        OutcomeIdentities::from_ir(outcome.receipt.source.clone(), &ir, &outcome.verification);
    outcome.archive_ir = Some(ir);
    outcome
}

pub(crate) fn with_verified_archive(mut outcome: Outcome, archive: VerifiedArchive) -> Outcome {
    outcome.receipt.identities = OutcomeIdentities::from_ir(
        outcome.receipt.source.clone(),
        archive.archive_ir(),
        &outcome.verification,
    );
    outcome.verified_archive = Some(archive);
    outcome
}

pub(crate) fn member_view(member: &IrMember) -> MemberView {
    let (method, declared_comp_size, declared_crc) = match &member.evidence {
        crate::ir::MemberEvidence::Zip(zip) => (
            if zip.method == 0 { "store" } else { "deflate" },
            zip.declared_comp_size,
            zip.declared_crc,
        ),
        crate::ir::MemberEvidence::Zip64(zip64) => (
            if zip64.zip.method == 0 {
                "store"
            } else {
                "deflate"
            },
            zip64.zip.declared_comp_size,
            zip64.zip.declared_crc,
        ),
        crate::ir::MemberEvidence::Tar(tar)
        | crate::ir::MemberEvidence::TarGzip(tar)
        | crate::ir::MemberEvidence::TarZstd(tar)
        | crate::ir::MemberEvidence::TarXz(tar)
        | crate::ir::MemberEvidence::TarBzip2(tar) => ("raw", tar.payload.len, 0),
        crate::ir::MemberEvidence::TarPax(tar) | crate::ir::MemberEvidence::TarGzipPax(tar) => {
            ("raw", tar.tar.payload.len, 0)
        }
        crate::ir::MemberEvidence::TarGnuLongName(tar)
        | crate::ir::MemberEvidence::TarGzipGnuLongName(tar) => ("raw", tar.tar.payload.len, 0),
        crate::ir::MemberEvidence::SevenZ(sevenz) => {
            ("copy", sevenz.payload.len, sevenz.declared_crc.unwrap_or(0))
        }
    };
    MemberView {
        path: member.canonical_path.clone(),
        kind: match member.kind {
            MemberKind::Directory => "dir",
            MemberKind::File => "file",
        },
        comp_bytes: if matches!(member.kind, MemberKind::Directory) {
            0
        } else {
            declared_comp_size
        },
        uncomp_bytes: member.actual_uncomp_size.unwrap_or(0),
        method: if matches!(member.kind, MemberKind::Directory) {
            "store"
        } else {
            method
        },
        crc32: format!("{:08x}", member.actual_crc.unwrap_or(declared_crc)),
        sha256: member.content_sha256.clone().unwrap_or_default(),
    }
}

pub(crate) fn reject_only(
    (path, digest, policy): (Option<String>, SourceDigest, Policy),
    findings: Vec<Finding>,
    magic: Option<&'static str>,
    materialization: MaterializationMeta,
    axes: SemanticAxes,
    source_snapshot: SnapshotKind,
    identities: OutcomeIdentities,
) -> Outcome {
    finish(
        (path, digest, source_snapshot),
        magic.unwrap_or("unknown"),
        &policy,
        findings,
        Vec::new(),
        materialization,
        axes,
        identities,
    )
}

fn compat_verdict(axes: &SemanticAxes) -> Verdict {
    match (&axes.admission, &axes.verification, &axes.effect) {
        (AdmissionStatus::Admitted, VerificationStatus::Complete, EffectStatus::Committed) => {
            Verdict::Allowed { wrote: true }
        }
        (AdmissionStatus::Admitted, VerificationStatus::Complete, EffectStatus::NotRequested) => {
            Verdict::Allowed { wrote: false }
        }
        _ => Verdict::Rejected,
    }
}

fn compat_exit_code(
    admission: &AdmissionStatus,
    verification: &VerificationStatus,
    effect: &EffectStatus,
) -> u8 {
    match (admission, verification, effect) {
        (AdmissionStatus::Admitted, _, EffectStatus::Failed) => 3,
        (
            AdmissionStatus::Admitted,
            VerificationStatus::Complete,
            EffectStatus::Committed | EffectStatus::NotRequested,
        ) => 0,
        _ => 2,
    }
}

pub(crate) fn first_error(findings: &[Finding]) -> Finding {
    findings
        .iter()
        .find(|finding| finding.severity == Severity::Error)
        .cloned()
        .expect("error path records an error finding")
}

fn parse_failure_axes(finding: &Finding) -> SemanticAxes {
    let interpretation = match finding.code {
        FindingCode::SourceIo => InterpretationStatus::Indeterminate,
        FindingCode::FormatUnsupported
        | FindingCode::ZipDiffC5Zip64
        | FindingCode::ZipEncoding
        | FindingCode::TarFeatureUnsupported => InterpretationStatus::Unsupported,
        FindingCode::QuotaFiles | FindingCode::QuotaMetadata | FindingCode::QuotaOverflow => {
            InterpretationStatus::Interpreted
        }
        _ => InterpretationStatus::Malformed,
    };
    let admission = match finding.code {
        FindingCode::QuotaFiles | FindingCode::QuotaMetadata | FindingCode::QuotaOverflow => {
            AdmissionStatus::Denied
        }
        _ => AdmissionStatus::NotEvaluated,
    };
    SemanticAxes::structure_stop(interpretation, admission, finding)
}

fn parse_failure_axes_for_profile(
    finding: &Finding,
    profile: ZipInterpretationProfile,
) -> SemanticAxes {
    if profile.is_zip64() && finding.code == FindingCode::ZipDiffC5Zip64 {
        let interpretation = if finding.detail == "archive contains no ZIP64 construct" {
            InterpretationStatus::Unsupported
        } else {
            InterpretationStatus::Malformed
        };
        return SemanticAxes::structure_stop(
            interpretation,
            AdmissionStatus::NotEvaluated,
            finding,
        );
    }
    parse_failure_axes(finding)
}

#[cfg(test)]
mod tar_gzip_ready_tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    fn write_octal(field: &mut [u8], value: u64) {
        field.fill(b'0');
        let octal = format!("{value:o}");
        let digits = field.len() - 1;
        field[digits - octal.len()..digits].copy_from_slice(octal.as_bytes());
        field[digits] = 0;
    }

    fn tar() -> Vec<u8> {
        let body = b"authority";
        let mut header = [0_u8; 512];
        header[..8].copy_from_slice(b"file.txt");
        write_octal(&mut header[100..108], 0o644);
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], body.len() as u64);
        write_octal(&mut header[136..148], 0);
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
        let mut tar = header.to_vec();
        tar.extend_from_slice(body);
        tar.resize(tar.len().next_multiple_of(512), 0);
        tar.resize(tar.len() + 1024, 0);
        tar
    }

    fn gzip(tar: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(tar).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut source = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
        source.extend_from_slice(&compressed);
        let mut crc = Crc::new();
        crc.update(tar);
        source.extend_from_slice(&crc.finalize().to_le_bytes());
        source.extend_from_slice(&(tar.len() as u32).to_le_bytes());
        source
    }

    fn ready<'a>(
        source: &'a [u8],
    ) -> (SnapshotSet<'a>, TransformGraph, ArchiveIR, Vec<PayloadPlan>) {
        let snapshot = SourceSnapshot::borrowed(None, source);
        let source_digest = snapshot.digest().clone();
        let mut snapshots = SnapshotSet::from_original(snapshot);
        let mut transforms = TransformGraph::empty();
        let transformed = gzip::transform_single_member(
            &mut snapshots,
            &mut transforms,
            gzip::GzipLimits {
                max_metadata_bytes: 1024,
                max_output_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        let wrapper = GzipWrapperEvidence {
            flags: transformed.header.flags,
            modification_time: transformed.header.modification_time,
            extra_flags: transformed.header.extra_flags,
            operating_system: transformed.header.operating_system,
            header: transformed.header.header,
            extra: transformed.header.extra,
            extra_subfield_count: transformed.header.extra_subfield_count,
            original_name: transformed.header.original_name,
            comment: transformed.header.comment,
            header_crc16: transformed.header.header_crc16,
            compressed_payload: transformed.compressed_payload,
            trailer: transformed.trailer,
            declared_crc32: transformed.declared_crc32,
            declared_isize: transformed.declared_isize,
            derived_output_len: transformed.output_len,
            derived_output_sha256: transformed.output_sha256,
        };
        let parsed = tar::parse_ustar_portable_v1(
            snapshots.domain(SnapshotDomainId::FIRST_DERIVED).unwrap(),
            10,
            10_000,
        )
        .unwrap();
        let covering = TarArchiveCovering {
            member_records: parsed.member_records,
            terminator: parsed.terminator,
            trailing_zeros: parsed.trailing_zeros,
        };
        let payloads = parsed
            .members
            .iter()
            .map(PayloadPlan::from_tar_gzip)
            .collect();
        let members = parsed
            .members
            .into_iter()
            .map(|member| {
                IrMember::from_tar_gzip_planned(member, vec!["file.txt".to_owned()], Vec::new())
            })
            .collect();
        let ir = ArchiveIR::with_tar_gzip(
            TarGzipInterpretationProfile::UstarPortableV1,
            source_digest,
            wrapper,
            covering,
            members,
        );
        (snapshots, transforms, ir, payloads)
    }

    #[test]
    fn ready_composite_rejects_graph_domain_evidence_and_member_variant_drift() {
        let tar = tar();
        let source = gzip(&tar);
        let (snapshots, transforms, ir, payloads) = ready(&source);
        validate_ready_archive(&snapshots, &transforms, &ir, &payloads).unwrap();
        assert!(
            validate_ready_source_identity(
                &snapshots,
                &ir,
                &SourceDigest::available("00".repeat(32))
            )
            .is_err()
        );

        let (snapshots, mut transforms, ir, payloads) = ready(&source);
        transforms.records_mut()[0].input.range.offset = 1;
        assert_eq!(
            validate_ready_archive(&snapshots, &transforms, &ir, &payloads)
                .unwrap_err()
                .code,
            FindingCode::CoveringInconsistent
        );

        let (snapshots, transforms, ir, mut payloads) = ready(&source);
        payloads[0].set_test_domain(SnapshotDomainId::ORIGINAL);
        assert!(validate_ready_archive(&snapshots, &transforms, &ir, &payloads).is_err());

        let (snapshots, transforms, mut ir, payloads) = ready(&source);
        let crate::ir::ArchiveEvidence::TarGzip(evidence) = &mut ir.evidence else {
            panic!("expected gzip-wrapped TAR evidence");
        };
        evidence.gzip.derived_output_len += 1;
        assert!(validate_ready_archive(&snapshots, &transforms, &ir, &payloads).is_err());

        let (snapshots, transforms, mut ir, payloads) = ready(&source);
        let crate::ir::MemberEvidence::TarGzip(evidence) = &ir.members[0].evidence else {
            panic!("expected gzip-wrapped TAR member evidence");
        };
        ir.members[0].evidence = crate::ir::MemberEvidence::Tar(evidence.clone());
        assert!(validate_ready_archive(&snapshots, &transforms, &ir, &payloads).is_err());
        assert!(crate::identity::encode_tar_gzip_layout(&ir).is_none());

        let (snapshots, _transforms, ir, payloads) = ready(&source);
        assert!(
            validate_ready_archive(&snapshots, &TransformGraph::empty(), &ir, &payloads).is_err()
        );
    }

    #[test]
    fn post_parser_covering_drift_is_an_integrity_failure_for_wrapped_tar() {
        let finding = Finding::error(
            FindingCode::CoveringInconsistent,
            "injected post-parser covering mismatch",
        );
        let wrapped = tar_covering_failure_axes(true, &finding);
        assert_eq!(wrapped.interpretation, InterpretationStatus::Indeterminate);
        assert_eq!(wrapped.admission, AdmissionStatus::NotEvaluated);

        let raw = tar_covering_failure_axes(false, &finding);
        assert_eq!(raw.interpretation, InterpretationStatus::Malformed);
        assert_eq!(raw.admission, AdmissionStatus::Denied);
    }

    fn pax_record(keyword: &str, value: &str) -> Vec<u8> {
        let body = format!(" {keyword}={value}\n");
        let mut digits = 1_usize;
        loop {
            let len = digits + body.len();
            let next_digits = len.to_string().len();
            if digits == next_digits {
                return format!("{len}{body}").into_bytes();
            }
            digits = next_digits;
        }
    }

    fn dialect_header(name: &[u8], size: u64, typeflag: u8, magic: &[u8; 8]) -> [u8; 512] {
        let mut header = [0_u8; 512];
        header[..name.len()].copy_from_slice(name);
        write_octal(&mut header[100..108], 0o644);
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], size);
        write_octal(&mut header[136..148], 0);
        header[148..156].fill(b' ');
        header[156] = typeflag;
        header[257..265].copy_from_slice(magic);
        if magic == b"ustar\x0000" {
            write_octal(&mut header[329..337], 0);
            write_octal(&mut header[337..345], 0);
        }
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..154].copy_from_slice(format!("{checksum:06o}").as_bytes());
        header[154] = 0;
        header[155] = b' ';
        header
    }

    fn pax_tar() -> Vec<u8> {
        let payload = [
            pax_record("path", "mission/long.txt"),
            pax_record("size", "9"),
        ]
        .concat();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&dialect_header(
            b"carrier",
            payload.len() as u64,
            b'x',
            b"ustar\x0000",
        ));
        bytes.extend_from_slice(&payload);
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        bytes.extend_from_slice(&dialect_header(b"base", 9, b'0', b"ustar\x0000"));
        bytes.extend_from_slice(b"authority");
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        bytes.resize(bytes.len() + 1024, 0);
        bytes
    }

    fn gnu_tar() -> Vec<u8> {
        let mut payload = b"mission/long-gnu.txt".to_vec();
        payload.push(0);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&dialect_header(
            b"././@LongLink",
            payload.len() as u64,
            b'L',
            b"ustar  \0",
        ));
        bytes.extend_from_slice(&payload);
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        bytes.extend_from_slice(&dialect_header(b"base", 9, b'0', b"ustar  \0"));
        bytes.extend_from_slice(b"authority");
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        bytes.resize(bytes.len() + 1024, 0);
        bytes
    }

    fn admitted_composition(
        source: &[u8],
        profile: TarGzipInterpretationProfile,
    ) -> (TransformGraph, ArchiveIR, Vec<PayloadPlan>) {
        let policy = Policy::default_v7();
        let outcome = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("composition.tar.gz"),
                    data: source,
                },
                policy: &policy,
                dest: None,
            },
            &ApplyOptions::new().with_tar_gzip_interpretation_profile(profile),
        );
        assert!(
            matches!(outcome.admission, AdmissionStatus::Admitted),
            "{:?}",
            outcome.view.findings
        );
        let ir = outcome.archive_ir().cloned().expect("admitted IR");
        let payloads = ir.members().iter().map(PayloadPlan::from_ir).collect();
        (TransformGraph::empty(), ir, payloads)
    }

    fn composition_snapshots(source: &[u8]) -> (SnapshotSet<'_>, TransformGraph) {
        let snapshot = SourceSnapshot::borrowed(None, source);
        let mut snapshots = SnapshotSet::from_original(snapshot);
        let mut transforms = TransformGraph::empty();
        gzip::transform_single_member(
            &mut snapshots,
            &mut transforms,
            gzip::GzipLimits {
                max_metadata_bytes: 1024 * 1024,
                max_output_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        (snapshots, transforms)
    }

    fn zstd_single_segment(tar: &[u8]) -> Vec<u8> {
        let mut source = 0xFD2F_B528_u32.to_le_bytes().to_vec();
        source.push(0xA0);
        source.extend_from_slice(&(tar.len() as u32).to_le_bytes());
        let block_header = ((tar.len() as u32) << 3) | 1;
        source.extend_from_slice(&block_header.to_le_bytes()[..3]);
        source.extend_from_slice(tar);
        source
    }

    #[test]
    fn ready_composite_binds_the_zstd_variant_to_its_derived_domain() {
        let tar = tar();
        let source = zstd_single_segment(&tar);
        let policy = Policy::default_v8();
        let outcome = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("composition.tar.zst"),
                    data: &source,
                },
                policy: &policy,
                dest: None,
            },
            &ApplyOptions::new().with_tar_zstd_interpretation_profile(
                TarZstdInterpretationProfile::UstarPortableV1,
            ),
        );
        assert!(
            matches!(outcome.admission, AdmissionStatus::Admitted),
            "{:?}",
            outcome.view.findings
        );
        let ir = outcome.archive_ir().cloned().expect("admitted IR");
        assert_eq!(ir.format(), ArchiveFormat::TarZstdUstar);
        let payloads: Vec<PayloadPlan> = ir.members().iter().map(PayloadPlan::from_ir).collect();

        let snapshot = SourceSnapshot::borrowed(None, &source);
        let mut snapshots = SnapshotSet::from_original(snapshot);
        let mut transforms = TransformGraph::empty();
        zstd::transform_single_frame(
            &mut snapshots,
            &mut transforms,
            zstd::ZstdLimits {
                max_metadata_bytes: 1024 * 1024,
                max_output_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        validate_ready_archive(&snapshots, &transforms, &ir, &payloads).unwrap();

        let mut drifted = ir.clone();
        match &mut drifted.evidence {
            crate::ir::ArchiveEvidence::TarZstd(evidence) => {
                evidence.zstd.derived_output_sha256 = "00".repeat(32);
            }
            _ => panic!("expected zstd-wrapped evidence"),
        }
        assert_eq!(
            validate_ready_archive(&snapshots, &transforms, &drifted, &payloads)
                .unwrap_err()
                .code,
            FindingCode::CoveringInconsistent
        );

        let mut variant_drift = ir.clone();
        let raw_variant = match &variant_drift.members[0].evidence {
            crate::ir::MemberEvidence::TarZstd(evidence) => {
                crate::ir::MemberEvidence::Tar(evidence.clone())
            }
            _ => panic!("expected zstd-wrapped member evidence"),
        };
        variant_drift.members[0].evidence = raw_variant;
        assert!(
            validate_ready_archive(&snapshots, &transforms, &variant_drift, &payloads).is_err()
        );
        assert!(crate::identity::layout_root(&variant_drift).hex().is_none());

        assert!(
            validate_ready_archive(&snapshots, &TransformGraph::empty(), &ir, &payloads).is_err()
        );
    }

    #[test]
    fn ready_composite_binds_the_xz_variant_to_its_derived_domain() {
        let tar = tar();
        let source = crate::xz::test_support::built_stream(&tar, 0x01, false);
        let policy = Policy::default_v9();
        let outcome = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("composition.tar.xz"),
                    data: &source,
                },
                policy: &policy,
                dest: None,
            },
            &ApplyOptions::new()
                .with_tar_xz_interpretation_profile(TarXzInterpretationProfile::UstarPortableV1),
        );
        assert!(
            matches!(outcome.admission, AdmissionStatus::Admitted),
            "{:?}",
            outcome.view.findings
        );
        let ir = outcome.archive_ir().cloned().expect("admitted IR");
        assert_eq!(ir.format(), ArchiveFormat::TarXzUstar);
        let payloads: Vec<PayloadPlan> = ir.members().iter().map(PayloadPlan::from_ir).collect();

        let snapshot = SourceSnapshot::borrowed(None, &source);
        let mut snapshots = SnapshotSet::from_original(snapshot);
        let mut transforms = TransformGraph::empty();
        xz::transform_single_stream(
            &mut snapshots,
            &mut transforms,
            xz::XzLimits {
                max_metadata_bytes: 1024 * 1024,
                max_output_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        validate_ready_archive(&snapshots, &transforms, &ir, &payloads).unwrap();

        let mut drifted = ir.clone();
        match &mut drifted.evidence {
            crate::ir::ArchiveEvidence::TarXz(evidence) => {
                evidence.xz.derived_output_sha256 = "00".repeat(32);
            }
            _ => panic!("expected xz-wrapped evidence"),
        }
        assert_eq!(
            validate_ready_archive(&snapshots, &transforms, &drifted, &payloads)
                .unwrap_err()
                .code,
            FindingCode::CoveringInconsistent
        );

        let mut check_drift = ir.clone();
        match &mut check_drift.evidence {
            crate::ir::ArchiveEvidence::TarXz(evidence) => {
                evidence.xz.blocks[0].check_value[0] ^= 0x01;
            }
            _ => panic!("expected xz-wrapped evidence"),
        }
        assert_eq!(
            validate_ready_archive(&snapshots, &transforms, &check_drift, &payloads)
                .unwrap_err()
                .code,
            FindingCode::CoveringInconsistent
        );

        let mut variant_drift = ir.clone();
        let raw_variant = match &variant_drift.members[0].evidence {
            crate::ir::MemberEvidence::TarXz(evidence) => {
                crate::ir::MemberEvidence::Tar(evidence.clone())
            }
            _ => panic!("expected xz-wrapped member evidence"),
        };
        variant_drift.members[0].evidence = raw_variant;
        assert!(
            validate_ready_archive(&snapshots, &transforms, &variant_drift, &payloads).is_err()
        );
        assert!(crate::identity::layout_root(&variant_drift).hex().is_none());

        assert!(
            validate_ready_archive(&snapshots, &TransformGraph::empty(), &ir, &payloads).is_err()
        );
    }

    #[test]
    fn ready_composite_binds_the_bzip2_variant_to_its_derived_domain() {
        let source =
            crate::bzip2::test_support::decode_hex(crate::bzip2::test_support::BZ2_CLI_LEVEL9_HEX);
        let policy = Policy::default_v10();
        let outcome = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("composition.tar.bz2"),
                    data: &source,
                },
                policy: &policy,
                dest: None,
            },
            &ApplyOptions::new().with_tar_bzip2_interpretation_profile(
                TarBzip2InterpretationProfile::UstarPortableV1,
            ),
        );
        assert!(
            matches!(outcome.admission, AdmissionStatus::Admitted),
            "{:?}",
            outcome.view.findings
        );
        let ir = outcome.archive_ir().cloned().expect("admitted IR");
        assert_eq!(ir.format(), ArchiveFormat::TarBzip2Ustar);
        let payloads: Vec<PayloadPlan> = ir.members().iter().map(PayloadPlan::from_ir).collect();

        let snapshot = SourceSnapshot::borrowed(None, &source);
        let mut snapshots = SnapshotSet::from_original(snapshot);
        let mut transforms = TransformGraph::empty();
        bzip2::transform_single_stream(
            &mut snapshots,
            &mut transforms,
            bzip2::Bzip2Limits {
                max_metadata_bytes: 1024 * 1024,
                max_output_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        validate_ready_archive(&snapshots, &transforms, &ir, &payloads).unwrap();

        let mut drifted = ir.clone();
        match &mut drifted.evidence {
            crate::ir::ArchiveEvidence::TarBzip2(evidence) => {
                evidence.bzip2.derived_output_sha256 = "00".repeat(32);
            }
            _ => panic!("expected bzip2-wrapped evidence"),
        }
        assert_eq!(
            validate_ready_archive(&snapshots, &transforms, &drifted, &payloads)
                .unwrap_err()
                .code,
            FindingCode::CoveringInconsistent
        );

        let mut crc_drift = ir.clone();
        match &mut crc_drift.evidence {
            crate::ir::ArchiveEvidence::TarBzip2(evidence) => {
                evidence.bzip2.block_crcs[0] ^= 0x01;
                evidence.bzip2.combined_crc =
                    crate::bzip2::fold_combined_crc(0, evidence.bzip2.block_crcs[0]);
            }
            _ => panic!("expected bzip2-wrapped evidence"),
        }
        assert_eq!(
            validate_ready_archive(&snapshots, &transforms, &crc_drift, &payloads)
                .unwrap_err()
                .code,
            FindingCode::CoveringInconsistent
        );

        let mut variant_drift = ir.clone();
        let raw_variant = match &variant_drift.members[0].evidence {
            crate::ir::MemberEvidence::TarBzip2(evidence) => {
                crate::ir::MemberEvidence::Tar(evidence.clone())
            }
            _ => panic!("expected bzip2-wrapped member evidence"),
        };
        variant_drift.members[0].evidence = raw_variant;
        assert!(
            validate_ready_archive(&snapshots, &transforms, &variant_drift, &payloads).is_err()
        );
        assert!(crate::identity::layout_root(&variant_drift).hex().is_none());

        assert!(
            validate_ready_archive(&snapshots, &TransformGraph::empty(), &ir, &payloads).is_err()
        );
    }

    #[test]
    fn ready_composite_binds_wrapped_pax_and_gnu_variants_to_their_derived_domains() {
        for (tar, profile) in [
            (pax_tar(), TarGzipInterpretationProfile::PaxPortableV1),
            (
                gnu_tar(),
                TarGzipInterpretationProfile::GnuLongNamePortableV1,
            ),
        ] {
            let source = gzip(&tar);
            let (_, ir, payloads) = admitted_composition(&source, profile);
            let (snapshots, transforms) = composition_snapshots(&source);
            assert_eq!(ir.format(), profile.archive_format());
            validate_ready_archive(&snapshots, &transforms, &ir, &payloads).unwrap();

            let (_, mut drifted, _) = admitted_composition(&source, profile);
            match &mut drifted.evidence {
                crate::ir::ArchiveEvidence::TarGzipPax(evidence) => {
                    evidence.gzip.derived_output_sha256 = "00".repeat(32);
                }
                crate::ir::ArchiveEvidence::TarGzipGnuLongName(evidence) => {
                    evidence.gzip.derived_output_sha256 = "00".repeat(32);
                }
                _ => panic!("expected gzip-wrapped dialect evidence"),
            }
            assert_eq!(
                validate_ready_archive(&snapshots, &transforms, &drifted, &payloads)
                    .unwrap_err()
                    .code,
                FindingCode::CoveringInconsistent
            );

            let (_, mut variant_drift, _) = admitted_composition(&source, profile);
            let raw_variant = match &variant_drift.members[0].evidence {
                crate::ir::MemberEvidence::TarGzipPax(evidence) => {
                    crate::ir::MemberEvidence::TarPax(evidence.clone())
                }
                crate::ir::MemberEvidence::TarGzipGnuLongName(evidence) => {
                    crate::ir::MemberEvidence::TarGnuLongName(evidence.clone())
                }
                _ => panic!("expected gzip-wrapped dialect member evidence"),
            };
            variant_drift.members[0].evidence = raw_variant;
            assert!(
                validate_ready_archive(&snapshots, &transforms, &variant_drift, &payloads).is_err()
            );
            assert!(crate::identity::layout_root(&variant_drift).hex().is_none());

            let (empty_transforms, ir, payloads) = admitted_composition(&source, profile);
            assert!(validate_ready_archive(&snapshots, &empty_transforms, &ir, &payloads).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verification::verify_payload;
    use ::zip::write::SimpleFileOptions;
    use ::zip::{CompressionMethod, ZipWriter};
    use std::io::{Cursor, Read, Write};
    use std::path::PathBuf;

    struct ChunkedReader<R> {
        inner: R,
        max_read: usize,
    }

    impl<R: Read> Read for ChunkedReader<R> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let limit = output.len().min(self.max_read);
            self.inner.read(&mut output[..limit])
        }
    }

    struct FailingSnapshotReader {
        bytes: Vec<u8>,
        position: usize,
        fail_at: usize,
    }

    impl Read for FailingSnapshotReader {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if self.position >= self.fail_at {
                return Err(crate::snapshot::as_io_error(Finding::error(
                    FindingCode::SourceIo,
                    "injected private snapshot read failure",
                )));
            }
            let count = output
                .len()
                .min(7)
                .min(self.fail_at - self.position)
                .min(self.bytes.len() - self.position);
            output[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
            self.position += count;
            Ok(count)
        }
    }

    fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in files {
                w.start_file(*name, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn make_zip_with_directory() -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .add_directory("empty/", SimpleFileOptions::default())
                .unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn apply_strict_ascii_v2(bytes: &[u8]) -> Outcome {
        let policy = Policy::default_v1();
        let options = ApplyOptions::new()
            .with_interpretation_profile(ZipInterpretationProfile::StrictAsciiV2);
        apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("strict-v2.zip"),
                    data: bytes,
                },
                policy: &policy,
                dest: None,
            },
            &options,
        )
    }

    fn apply_wheel_utf8_v1(bytes: &[u8]) -> Outcome {
        let policy = Policy::default_v1();
        let options =
            ApplyOptions::new().with_interpretation_profile(ZipInterpretationProfile::WheelUtf8V1);
        apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("wheel-utf8-v1.zip"),
                    data: bytes,
                },
                policy: &policy,
                dest: None,
            },
            &options,
        )
    }

    fn apply_portable_utf8_v1(bytes: &[u8]) -> Outcome {
        let policy = Policy::default_v1();
        let options = ApplyOptions::new()
            .with_interpretation_profile(ZipInterpretationProfile::PortableUtf8V1);
        apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("portable-utf8-v1.zip"),
                    data: bytes,
                },
                policy: &policy,
                dest: None,
            },
            &options,
        )
    }

    fn temp_dest(label: &str) -> PathBuf {
        let mut random = [0_u8; 12];
        getrandom::fill(&mut random).unwrap();
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        std::env::temp_dir().join(format!("sealr-{label}-{suffix}"))
    }

    fn signature_offsets(bytes: &[u8], signature: [u8; 4]) -> Vec<usize> {
        bytes
            .windows(signature.len())
            .enumerate()
            .filter_map(|(index, window)| (window == signature).then_some(index))
            .collect()
    }

    fn make_crc_mismatch_zip() -> Vec<u8> {
        let mut bytes = make_zip(&[("first.txt", b"first"), ("second.txt", b"second")]);
        let local_headers = signature_offsets(&bytes, [0x50, 0x4b, 0x03, 0x04]);
        let central_headers = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02]);
        assert_eq!(local_headers.len(), 2);
        assert_eq!(central_headers.len(), 2);
        let local_crc = local_headers[1] + 14;
        let central_crc = central_headers[1] + 16;
        let mut wrong_crc =
            u32::from_le_bytes(bytes[central_crc..central_crc + 4].try_into().unwrap());
        wrong_crc ^= 1;
        bytes[local_crc..local_crc + 4].copy_from_slice(&wrong_crc.to_le_bytes());
        bytes[central_crc..central_crc + 4].copy_from_slice(&wrong_crc.to_le_bytes());
        bytes
    }

    fn u16_at(bytes: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
    }

    fn u32_at(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn add_matching_flags(bytes: &mut [u8], flags: u16) {
        let local = signature_offsets(bytes, [0x50, 0x4b, 0x03, 0x04]);
        let central = signature_offsets(bytes, [0x50, 0x4b, 0x01, 0x02]);
        assert_eq!(local.len(), 1);
        assert_eq!(central.len(), 1);
        put_u16(bytes, local[0] + 6, u16_at(bytes, local[0] + 6) | flags);
        put_u16(bytes, central[0] + 8, u16_at(bytes, central[0] + 8) | flags);
    }

    fn extend_declared_deflate_payload(bytes: &mut Vec<u8>, suffix: &[u8]) {
        let local_headers = signature_offsets(bytes, [0x50, 0x4b, 0x03, 0x04]);
        let central_headers = signature_offsets(bytes, [0x50, 0x4b, 0x01, 0x02]);
        let eocd_headers = signature_offsets(bytes, [0x50, 0x4b, 0x05, 0x06]);
        assert_eq!(local_headers.len(), 1);
        assert_eq!(central_headers.len(), 1);
        assert_eq!(eocd_headers.len(), 1);

        let local = local_headers[0];
        let central = central_headers[0];
        let eocd = eocd_headers[0];
        let old_compressed_size = u32_at(bytes, local + 18);
        assert_eq!(u32_at(bytes, central + 20), old_compressed_size);
        let name_len = u16_at(bytes, local + 26) as usize;
        let extra_len = u16_at(bytes, local + 28) as usize;
        let payload_start = local + 30 + name_len + extra_len;
        assert_eq!(
            payload_start + old_compressed_size as usize,
            central,
            "fixture must place the central directory directly after the payload"
        );

        bytes.splice(central..central, suffix.iter().copied());
        let new_compressed_size = old_compressed_size + suffix.len() as u32;
        put_u32(bytes, local + 18, new_compressed_size);
        let shifted_central = central + suffix.len();
        put_u32(bytes, shifted_central + 20, new_compressed_size);
        let shifted_eocd = eocd + suffix.len();
        put_u32(bytes, shifted_eocd + 16, shifted_central as u32);
    }

    fn add_matching_extra_fields(bytes: &mut Vec<u8>, extra: &[u8]) {
        let local = signature_offsets(bytes, [0x50, 0x4b, 0x03, 0x04])[0];
        let central = signature_offsets(bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        let eocd = signature_offsets(bytes, [0x50, 0x4b, 0x05, 0x06])[0];
        let cd_size = u32_at(bytes, eocd + 12);

        let local_name_len = u16_at(bytes, local + 26) as usize;
        let local_extra_len = u16_at(bytes, local + 28) as usize;
        let local_insert = local + 30 + local_name_len + local_extra_len;
        bytes.splice(local_insert..local_insert, extra.iter().copied());
        put_u16(bytes, local + 28, (local_extra_len + extra.len()) as u16);

        let central = central + extra.len();
        let central_name_len = u16_at(bytes, central + 28) as usize;
        let central_extra_len = u16_at(bytes, central + 30) as usize;
        let central_insert = central + 46 + central_name_len + central_extra_len;
        bytes.splice(central_insert..central_insert, extra.iter().copied());
        put_u16(
            bytes,
            central + 30,
            (central_extra_len + extra.len()) as u16,
        );

        let eocd = eocd + extra.len() * 2;
        put_u32(bytes, eocd + 12, cd_size + extra.len() as u32);
        put_u32(bytes, eocd + 16, central as u32);
    }

    fn add_central_comment(bytes: &mut Vec<u8>, comment: &[u8]) {
        let central = signature_offsets(bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        let eocd = signature_offsets(bytes, [0x50, 0x4b, 0x05, 0x06])[0];
        let cd_size = u32_at(bytes, eocd + 12);
        let name_len = u16_at(bytes, central + 28) as usize;
        let extra_len = u16_at(bytes, central + 30) as usize;
        let old_comment_len = u16_at(bytes, central + 32) as usize;
        let insert = central + 46 + name_len + extra_len + old_comment_len;
        bytes.splice(insert..insert, comment.iter().copied());
        put_u16(
            bytes,
            central + 32,
            (old_comment_len + comment.len()) as u16,
        );
        let eocd = eocd + comment.len();
        put_u32(bytes, eocd + 12, cd_size + comment.len() as u32);
    }

    #[test]
    fn inspect_well_formed_zip() {
        let bytes = make_zip(&[("nested/hello.txt", b"hello")]);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("t.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        assert!(!out.rejected(), "{:?}", out.view.findings);
        assert!(!out.wrote());
        assert_eq!(out.view.members.len(), 1);
        assert_eq!(out.view.members[0].path, "nested/hello.txt");
        assert!(out.receipt.source.is_available());
        assert_eq!(out.interpretation, InterpretationStatus::Interpreted);
        assert_eq!(out.admission, AdmissionStatus::Admitted);
        assert_eq!(out.verification, VerificationStatus::Complete);
        assert_eq!(out.effect, EffectStatus::NotRequested);
        assert_eq!(out.receipt.schema, "sealr.receipt.v2");
        assert_eq!(out.receipt.source_snapshot, SnapshotKind::MemoryBorrowed);
        assert!(out.verified_archive().is_some());
        let ir = out.archive_ir().expect("admitted inspect has IR");
        assert_eq!(ir.schema, crate::ir::ARCHIVE_IR_SCHEMA);
        assert_eq!(ir.profile, crate::ir::ZIP_STRICT_ASCII_V1);
        assert_eq!(out.cli_exit_code(), 0);
        assert_eq!(out.view.admission, AdmissionStatus::Admitted);
        assert_eq!(out.view.effect, EffectStatus::NotRequested);
        let covering = ir.covering().expect("ZIP covering");
        assert_eq!(covering.local_records.offset, 0);
        assert_eq!(
            covering.local_records.len,
            covering.central_directory.offset
        );
        assert_eq!(covering.central_directory.end(), covering.eocd.offset);
        assert_eq!(covering.eocd.len, 22);
        assert_eq!(ir.members.len(), 1);
        assert_eq!(ir.members[0].canonical_path, "nested/hello.txt");
        assert_eq!(ir.members[0].raw_name_bytes, b"nested/hello.txt");
        assert_eq!(ir.members[0].kind, MemberKind::File);
        assert_eq!(
            ir.members[0].verification,
            crate::ir::MemberVerification::Verified
        );
        assert_eq!(ir.profile_digest, crate::ir::zip_strict_ascii_v1_digest());
        assert_eq!(
            out.receipt.identities.interpretation.id,
            crate::ir::ZIP_STRICT_ASCII_V1
        );
        assert!(out.receipt.identities.layout.hex().is_some());
        assert!(out.receipt.identities.content.hex().is_some());
        assert_ne!(
            out.receipt.view_digest.sha256,
            out.receipt.identities.layout.hex().unwrap()
        );
        assert_eq!(out.receipt.policy.id, policy.id);
        assert_eq!(
            out.receipt.materialization.schema,
            "sealr.materialization.v2"
        );
        assert!(!out.receipt.materialization.requested);
        assert_eq!(out.receipt.materialization.backend, "none");
        assert_eq!(out.receipt.materialization.stage_creation_primitive, "none");
        assert_eq!(out.receipt.materialization.outcome, "not-requested");
        assert_eq!(out.receipt.materialization.cleanup, "not-applicable");
    }

    #[test]
    fn path_source_uses_a_private_file_snapshot_that_outlives_the_caller_path() {
        let bytes = make_zip(&[("nested/hello.txt", b"hello")]);
        let dir = temp_dest("owned-snap");
        fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("t.zip");
        fs::write(&archive, &bytes).unwrap();
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Path(&archive),
            policy: &policy,
            dest: None,
        });
        let digest = hex_sha256(&bytes);
        assert!(!out.rejected(), "{:?}", out.view.findings);
        assert_eq!(out.receipt.source_snapshot, SnapshotKind::PrivateFile);
        assert_eq!(out.receipt.source.sha256(), Some(digest.as_str()));
        fs::remove_file(&archive).unwrap();
        assert_eq!(
            out.verified_archive()
                .unwrap()
                .read_member("nested/hello.txt", 5)
                .unwrap(),
            b"hello"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn private_file_and_borrowed_snapshot_backends_have_semantic_parity() {
        let bytes = make_zip(&[("nested/hello.txt", b"hello"), ("other.bin", b"bytes")]);
        let dir = temp_dest("snapshot-parity");
        fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("same.zip");
        fs::write(&archive, &bytes).unwrap();
        let displayed_path = archive.to_string_lossy();
        let policy = Policy::default_v1();

        let borrowed = apply(Request {
            source: Source::Bytes {
                path: Some(&displayed_path),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        let private = apply(Request {
            source: Source::Path(&archive),
            policy: &policy,
            dest: None,
        });

        assert_eq!(
            serde_json::to_value(&private.view).unwrap(),
            serde_json::to_value(&borrowed.view).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&private.receipt.identities).unwrap(),
            serde_json::to_value(&borrowed.receipt.identities).unwrap()
        );
        assert_eq!(
            serde_json::to_value(private.archive_ir().unwrap()).unwrap(),
            serde_json::to_value(borrowed.archive_ir().unwrap()).unwrap()
        );
        assert_eq!(
            private
                .verified_archive()
                .unwrap()
                .read_member("nested/hello.txt", 5)
                .unwrap(),
            borrowed
                .verified_archive()
                .unwrap()
                .read_member("nested/hello.txt", 5)
                .unwrap()
        );
        assert_eq!(private.receipt.source_snapshot, SnapshotKind::PrivateFile);
        assert_eq!(
            borrowed.receipt.source_snapshot,
            SnapshotKind::MemoryBorrowed
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_bytes_after_the_single_deflate_stream() {
        let policy = Policy::default_v1();
        let control = make_zip(&[("payload.txt", b"payload")]);
        let control_out = apply(Request {
            source: Source::Bytes {
                path: Some("single-stream-control"),
                data: &control,
            },
            policy: &policy,
            dest: None,
        });
        assert!(!control_out.rejected(), "{:?}", control_out.view.findings);

        for (label, suffix) in [
            ("trailing-data", [0xde, 0xad, 0xbe, 0xef].as_slice()),
            ("concatenated-stream", [0x03, 0x00].as_slice()),
        ] {
            let mut bytes = make_zip(&[("payload.txt", b"payload")]);
            extend_declared_deflate_payload(&mut bytes, suffix);
            let out = apply(Request {
                source: Source::Bytes {
                    path: Some(label),
                    data: &bytes,
                },
                policy: &policy,
                dest: None,
            });

            assert!(out.rejected(), "{label} was accepted: {:?}", out.view);
            assert!(
                out.view
                    .findings
                    .iter()
                    .any(|finding| finding.code == FindingCode::CodecDeflateTrailingInput)
            );
        }
    }

    #[test]
    fn classifies_invalid_deflate_syntax_separately_from_crc_failure() {
        let member = ZipMember {
            raw_name: b"invalid.txt".to_vec(),
            name: "invalid.txt".to_owned(),
            method: 8,
            flags: 0,
            creator_system: 0,
            external_attributes: 0,
            crc: 0,
            comp_size: 1,
            uncomp_size: 0,
            lfh_offset: 0,
            data_offset: 0,
            record_end: 1,
            is_dir: false,
            extra_fields: Vec::new(),
            source_ranges: crate::ir::MemberSourceRanges {
                local_header: crate::ir::ByteRange { offset: 0, len: 0 },
                compressed_payload: crate::ir::ByteRange { offset: 0, len: 1 },
                data_descriptor: None,
                central_header: crate::ir::ByteRange { offset: 0, len: 0 },
            },
            zip64_evidence: None,
        };
        let mut sink = io::sink();
        let budget = Policy::default_v1().compile().unwrap().budget;
        let finding = verify_payload(
            &[0xff][..],
            PayloadPlan::from_zip(&member),
            budget,
            u64::MAX,
            &mut sink,
        )
        .unwrap_err();

        assert_eq!(finding.code, FindingCode::CodecDeflateInvalidStream);
    }

    #[test]
    fn deflate_preserves_private_snapshot_io_failure_identity() {
        let mut state = 0x91e1_0da5_u32;
        let payload: Vec<u8> = std::iter::repeat_with(|| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .take(128 * 1024)
        .collect();
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&payload).unwrap();
        let compressed = encoder.finish().unwrap();
        let member = ZipMember {
            raw_name: b"io-failure.bin".to_vec(),
            name: "io-failure.bin".to_owned(),
            method: 8,
            flags: 0,
            creator_system: 0,
            external_attributes: 0,
            crc: crc32fast::hash(&payload),
            comp_size: compressed.len() as u64,
            uncomp_size: payload.len() as u64,
            lfh_offset: 0,
            data_offset: 0,
            record_end: compressed.len() as u64,
            is_dir: false,
            extra_fields: Vec::new(),
            source_ranges: crate::ir::MemberSourceRanges {
                local_header: crate::ir::ByteRange { offset: 0, len: 0 },
                compressed_payload: crate::ir::ByteRange {
                    offset: 0,
                    len: compressed.len() as u64,
                },
                data_descriptor: None,
                central_header: crate::ir::ByteRange { offset: 0, len: 0 },
            },
            zip64_evidence: None,
        };
        let fail_at = compressed.len() / 2;
        let reader = BufReader::with_capacity(
            13,
            FailingSnapshotReader {
                bytes: compressed,
                position: 0,
                fail_at,
            },
        );
        let budget = Policy::default_v1().compile().unwrap().budget;
        let mut sink = io::sink();

        let finding = verify_payload(
            reader,
            PayloadPlan::from_zip(&member),
            budget,
            u64::MAX,
            &mut sink,
        )
        .unwrap_err();

        assert_eq!(finding.code, FindingCode::SourceIo);
        assert_eq!(finding.detail, "injected private snapshot read failure");
    }

    #[test]
    fn stored_member_verification_handles_repeated_short_reads() {
        let payload: Vec<u8> = (0_u8..=255).cycle().take(200_000).collect();
        let member = ZipMember {
            raw_name: b"stream.bin".to_vec(),
            name: "stream.bin".to_owned(),
            method: 0,
            flags: 0,
            creator_system: 0,
            external_attributes: 0,
            crc: crc32fast::hash(&payload),
            comp_size: payload.len() as u64,
            uncomp_size: payload.len() as u64,
            lfh_offset: 0,
            data_offset: 0,
            record_end: payload.len() as u64,
            is_dir: false,
            extra_fields: Vec::new(),
            source_ranges: crate::ir::MemberSourceRanges {
                local_header: crate::ir::ByteRange { offset: 0, len: 0 },
                compressed_payload: crate::ir::ByteRange {
                    offset: 0,
                    len: payload.len() as u64,
                },
                data_descriptor: None,
                central_header: crate::ir::ByteRange { offset: 0, len: 0 },
            },
            zip64_evidence: None,
        };
        let chunked = ChunkedReader {
            inner: Cursor::new(&payload),
            max_read: 7,
        };
        let reader = BufReader::with_capacity(11, chunked);
        let budget = Policy::default_v1().compile().unwrap().budget;
        let mut output = Vec::new();

        let (actual, _, _) = verify_payload(
            reader,
            PayloadPlan::from_zip(&member),
            budget,
            u64::MAX,
            &mut output,
        )
        .unwrap();

        assert_eq!(actual, payload.len() as u64);
        assert_eq!(output, payload);
    }

    #[test]
    fn deflate_member_verification_handles_repeated_short_reads() {
        let mut state = 0x6d2b_79f5_u32;
        let payload: Vec<u8> = std::iter::repeat_with(|| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .take(200_000)
        .collect();
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&payload).unwrap();
        let compressed = encoder.finish().unwrap();
        let member = ZipMember {
            raw_name: b"stream.deflate".to_vec(),
            name: "stream.deflate".to_owned(),
            method: 8,
            flags: 0,
            creator_system: 0,
            external_attributes: 0,
            crc: crc32fast::hash(&payload),
            comp_size: compressed.len() as u64,
            uncomp_size: payload.len() as u64,
            lfh_offset: 0,
            data_offset: 0,
            record_end: compressed.len() as u64,
            is_dir: false,
            extra_fields: Vec::new(),
            source_ranges: crate::ir::MemberSourceRanges {
                local_header: crate::ir::ByteRange { offset: 0, len: 0 },
                compressed_payload: crate::ir::ByteRange {
                    offset: 0,
                    len: compressed.len() as u64,
                },
                data_descriptor: None,
                central_header: crate::ir::ByteRange { offset: 0, len: 0 },
            },
            zip64_evidence: None,
        };
        let chunked = ChunkedReader {
            inner: Cursor::new(&compressed),
            max_read: 3,
        };
        let reader = BufReader::with_capacity(5, chunked);
        let budget = Policy::default_v1().compile().unwrap().budget;
        let mut output = Vec::new();

        let (actual, _, _) = verify_payload(
            reader,
            PayloadPlan::from_zip(&member),
            budget,
            u64::MAX,
            &mut output,
        )
        .unwrap();

        assert_eq!(actual, payload.len() as u64);
        assert_eq!(output, payload);
    }

    #[test]
    fn materialize_writes_and_matches_inspect_tree() {
        let bytes = make_zip(&[("nested/hello.txt", b"hello")]);
        let policy = Policy::default_v1();
        let inspect = apply(Request {
            source: Source::Bytes {
                path: Some("t.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        let dir = temp_dest("mat");
        let _ = fs::remove_dir_all(&dir);
        let mat = apply(Request {
            source: Source::Bytes {
                path: Some("t.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });
        assert!(mat.wrote(), "{:?}", mat.view.findings);
        let extracted = dir.join("nested").join("hello.txt");
        assert_eq!(fs::read(&extracted).unwrap(), b"hello");
        let i: Vec<_> = inspect
            .view
            .members
            .iter()
            .map(|m| (&m.path, &m.sha256))
            .collect();
        let m: Vec<_> = mat
            .view
            .members
            .iter()
            .map(|m| (&m.path, &m.sha256))
            .collect();
        assert_eq!(i, m, "inspect and materialize must agree on the tree");
        assert_eq!(
            mat.receipt.materialization.backend,
            "cap-std-component-nofollow-v1"
        );
        assert!(mat.receipt.materialization.requested);
        assert_ne!(mat.receipt.materialization.stage_creation_primitive, "none");
        assert_eq!(
            mat.receipt.materialization.member_resolution,
            "component-handles-nofollow"
        );
        assert_eq!(mat.receipt.materialization.outcome, "committed");
        assert_eq!(
            mat.receipt.materialization.cleanup,
            "not-applicable-after-commit"
        );
        assert_eq!(inspect.interpretation, InterpretationStatus::Interpreted);
        assert_eq!(inspect.admission, AdmissionStatus::Admitted);
        assert_eq!(inspect.effect, EffectStatus::NotRequested);
        assert_eq!(mat.interpretation, InterpretationStatus::Interpreted);
        assert_eq!(mat.admission, AdmissionStatus::Admitted);
        assert_eq!(mat.verification, VerificationStatus::Complete);
        assert_eq!(mat.effect, EffectStatus::Committed);
        assert!(matches!(mat.verdict, Verdict::Allowed { wrote: true }));
        let inspect_ir = inspect.archive_ir().expect("inspect IR");
        let mat_ir = mat.archive_ir().expect("materialize IR");
        assert_eq!(inspect_ir.schema, mat_ir.schema);
        assert_eq!(inspect_ir.profile, mat_ir.profile);
        assert_eq!(inspect_ir.source_digest, mat_ir.source_digest);
        let inspect_ids: Vec<_> = inspect_ir
            .members
            .iter()
            .map(|member| {
                (
                    &member.canonical_path,
                    &member.raw_name_bytes,
                    &member.content_sha256,
                    member
                        .zip_evidence()
                        .expect("ZIP member evidence")
                        .source_ranges
                        .compressed_payload
                        .offset,
                )
            })
            .collect();
        let mat_ids: Vec<_> = mat_ir
            .members
            .iter()
            .map(|member| {
                (
                    &member.canonical_path,
                    &member.raw_name_bytes,
                    &member.content_sha256,
                    member
                        .zip_evidence()
                        .expect("ZIP member evidence")
                        .source_ranges
                        .compressed_payload
                        .offset,
                )
            })
            .collect();
        assert_eq!(
            inspect_ids, mat_ids,
            "inspect and materialize must share one IR"
        );
        assert_eq!(
            inspect.receipt.identities.layout.hex(),
            mat.receipt.identities.layout.hex(),
            "inspect and materialize must share the layout root"
        );
        assert_eq!(
            inspect.receipt.identities.content.hex(),
            mat.receipt.identities.content.hex(),
            "inspect and materialize must share the content-tree root"
        );
        assert_ne!(
            inspect.receipt.view_digest.sha256, mat.receipt.view_digest.sha256,
            "view_digest is invocation evidence and must differ when wrote differs"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_path_traversal_and_writes_nothing() {
        let bytes = make_zip(&[("../outside.txt", b"nope")]);
        let policy = Policy::default_v1();
        let dir = temp_dest("trav");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("bad.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|f| f.code == FindingCode::PathDotDot)
        );
        assert!(out.receipt.source.is_available());
        assert_eq!(out.interpretation, InterpretationStatus::Interpreted);
        assert_eq!(out.admission, AdmissionStatus::Denied);
        assert_eq!(out.effect, EffectStatus::NotRequested);
        assert!(
            out.archive_ir().is_none(),
            "denied archives must not publish an admitted IR"
        );
        assert!(
            out.verified_archive().is_none(),
            "denied archives must not expose verified authority"
        );
        assert!(
            out.receipt.identities.layout.hex().is_none(),
            "denied archives have no layout root"
        );
        assert!(out.receipt.identities.content.hex().is_none());
        assert!(!dir.join("outside.txt").exists());
        let parent = dir.parent().unwrap();
        assert!(!parent.join("outside.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_colon_ads() {
        let bytes = make_zip(&[("safe.txt:hidden", b"x")]);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("ads.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|f| f.code == FindingCode::PathAds)
        );
    }

    #[test]
    fn encryption_related_flags_cannot_bypass_the_deny_policy() {
        for (label, flag) in [
            ("traditional", 1 << 0),
            ("strong", 1 << 6),
            ("masked-header", 1 << 13),
        ] {
            let mut bytes = make_zip(&[("secret.txt", b"plaintext")]);
            add_matching_flags(&mut bytes, flag);
            let policy = Policy::default_v1();
            let out = apply(Request {
                source: Source::Bytes {
                    path: Some("encrypted-indicator.zip"),
                    data: &bytes,
                },
                policy: &policy,
                dest: None,
            });

            assert!(out.rejected(), "{label} flag was admitted");
            assert!(
                out.view
                    .findings
                    .iter()
                    .any(|finding| finding.code == FindingCode::ZipEncrypted),
                "{label} flag findings: {:?}",
                out.view.findings
            );
        }
    }

    #[test]
    fn rejects_lfh_cdh_name_mismatch() {
        let mut bytes = make_zip(&[("aaaa.txt", b"hello")]);
        let needle = b"aaaa.txt";
        let mut hits = Vec::new();
        for i in 0..bytes.len().saturating_sub(needle.len()) {
            if &bytes[i..i + needle.len()] == needle {
                hits.push(i);
            }
        }
        assert!(hits.len() >= 2, "expected LFH and CDH names");
        bytes[hits[0]] = b'b';
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("diff.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|f| f.code == FindingCode::ZipDiffA3Name),
            "{:?}",
            out.view.findings
        );
    }

    #[test]
    fn receipt_always_present_on_garbage() {
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("nope.bin"),
                data: b"not a zip",
            },
            policy: &policy,
            dest: None,
        });
        assert!(out.rejected());
        assert!(out.receipt.source.is_available());
        assert_eq!(out.interpretation, InterpretationStatus::Unsupported);
        assert_eq!(out.admission, AdmissionStatus::NotEvaluated);
        assert_eq!(out.view.verdict, "rejected");
    }

    #[test]
    fn snapshot_read_failure_is_indeterminate_not_malformed() {
        let finding = Finding::error(FindingCode::SourceIo, "snapshot read failed");
        let axes = parse_failure_axes(&finding);

        assert_eq!(axes.interpretation, InterpretationStatus::Indeterminate);
        assert_eq!(axes.admission, AdmissionStatus::NotEvaluated);
        assert_eq!(axes.verification, VerificationStatus::StructureOnly);
    }

    #[test]
    fn partial_verification_never_projects_as_compatibility_success() {
        let finding = Finding::error(FindingCode::SourceIo, "snapshot read failed");
        for (dest_requested, expected_exit) in [(false, 2), (true, 3)] {
            let axes = SemanticAxes::admitted_verification_stop(0, 1, &finding, dest_requested);
            assert!(matches!(compat_verdict(&axes), Verdict::Rejected));
            assert_eq!(
                compat_exit_code(&axes.admission, &axes.verification, &axes.effect),
                expected_exit
            );
        }
    }

    #[test]
    fn rejects_existing_destination_without_changing_it() {
        let bytes = make_zip(&[("new.txt", b"new")]);
        let policy = Policy::default_v1();
        let dir = temp_dest("existing");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("keep.txt"), b"keep").unwrap();

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("existing.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::MaterializeExists)
        );
        assert_eq!(fs::read(dir.join("keep.txt")).unwrap(), b"keep");
        assert!(!dir.join("new.txt").exists());
        assert_eq!(out.receipt.materialization.outcome, "setup-failed");
        assert_eq!(out.receipt.materialization.cleanup, "not-created");
        assert_eq!(out.interpretation, InterpretationStatus::Interpreted);
        assert_eq!(out.admission, AdmissionStatus::Admitted);
        assert_eq!(out.verification, VerificationStatus::StructureOnly);
        assert_eq!(out.effect, EffectStatus::Failed);
        assert!(matches!(out.verdict, Verdict::Rejected));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn destination_setup_failure_precedes_hostile_payload_verification() {
        let bytes = make_crc_mismatch_zip();
        let policy = Policy::default_v1();
        let dir = temp_dest("existing-hostile-payload");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("keep.txt"), b"keep").unwrap();
        crate::verification::reset_verify_payload_calls();

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("existing-hostile-payload.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });

        assert_eq!(crate::verification::verify_payload_calls(), 0);
        assert_eq!(out.interpretation, InterpretationStatus::Interpreted);
        assert_eq!(out.admission, AdmissionStatus::Admitted);
        assert_eq!(out.verification, VerificationStatus::StructureOnly);
        assert_eq!(out.effect, EffectStatus::Failed);
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::MaterializeExists)
        );
        assert!(
            !out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::CrcMismatch)
        );
        assert_eq!(fs::read(dir.join("keep.txt")).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_a_missing_destination_parent_without_creating_it() {
        let bytes = make_zip(&[("approved.txt", b"approved")]);
        let policy = Policy::default_v1();
        let parent = temp_dest("missing-parent");
        let dir = parent.join("output");

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("missing-parent.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::MaterializeIo)
        );
        assert!(!parent.exists());
        assert_eq!(out.receipt.materialization.outcome, "setup-failed");
        assert_eq!(out.receipt.materialization.cleanup, "not-created");
        assert_eq!(out.cli_exit_code(), 3);
        assert_eq!(out.view.admission, AdmissionStatus::Admitted);
        assert_eq!(out.view.effect, EffectStatus::Failed);
        assert!(out.archive_ir().is_some());
        assert!(
            out.verified_archive().is_none(),
            "setup failure happens before member verification"
        );
        assert!(
            out.receipt.identities.layout.hex().is_some(),
            "an admitted archive keeps its layout root when the destination fails"
        );
        assert!(
            out.receipt.identities.content.hex().is_none(),
            "content-tree identity requires complete verification"
        );
    }

    #[test]
    fn late_crc_rejection_never_publishes_the_staged_tree() {
        let bytes = make_crc_mismatch_zip();
        let policy = Policy::default_v1();
        let dir = temp_dest("crc");
        let _ = fs::remove_dir_all(&dir);

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("crc.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });

        assert!(out.rejected(), "{:?}", out.view.findings);
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::CrcMismatch)
        );
        assert!(!dir.exists(), "rejected output must not become visible");
        assert_eq!(out.receipt.materialization.outcome, "aborted");
        assert_eq!(out.receipt.materialization.cleanup, "removed");
        assert!(
            out.verified_archive().is_none(),
            "failed content verification must not expose authority"
        );
    }

    #[test]
    fn cleanup_retry_finishes_before_receipt_construction() {
        let bytes = make_crc_mismatch_zip();
        let policy = Policy::default_v1();
        let parent = temp_dest("cleanup-retry-parent");
        fs::create_dir(&parent).unwrap();
        let dir = parent.join("output");
        let _guard = crate::materialize::inject_cleanup_failures_for_current_thread(1);

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("cleanup-retry.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });

        assert!(out.rejected());
        assert_eq!(out.receipt.materialization.outcome, "aborted");
        assert_eq!(out.receipt.materialization.cleanup, "removed");
        assert_eq!(
            out.view
                .findings
                .iter()
                .filter(|finding| finding.code == FindingCode::MaterializeCleanup)
                .count(),
            1
        );
        assert!(out.stage_retention().is_none());
        assert!(fs::read_dir(&parent).unwrap().next().is_none());
        fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn final_cleanup_failure_receipt_matches_remaining_stage() {
        let bytes = make_crc_mismatch_zip();
        let policy = Policy::default_v1();
        let parent = temp_dest("cleanup-failure-parent");
        fs::create_dir(&parent).unwrap();
        let dir = parent.join("output");
        let _guard = crate::materialize::inject_cleanup_failures_for_current_thread(2);

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("cleanup-failure.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });

        assert!(out.rejected());
        assert_eq!(out.receipt.materialization.outcome, "aborted");
        assert_eq!(out.receipt.materialization.cleanup, "failed");
        assert_eq!(
            out.view
                .findings
                .iter()
                .filter(|finding| finding.code == FindingCode::MaterializeCleanup)
                .count(),
            2
        );
        let entries = fs::read_dir(&parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].to_string_lossy().starts_with(".sealr-stage-"));
        assert!(!dir.exists());
        let receipt = serde_json::to_string(&out.receipt).unwrap();
        let canonical = String::from_utf8(out.canonical_evidence().unwrap().receipt_bytes).unwrap();
        assert!(!receipt.contains("stage-retention"));
        assert!(!receipt.contains("stage-witness"));
        assert!(!receipt.contains("windows-file-id"));
        assert!(!canonical.contains("stage-retention"));
        assert!(!canonical.contains("stage-witness"));
        assert!(!canonical.contains("windows-file-id"));
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let retention = out
                .stage_retention()
                .expect("failed cleanup records retention");
            assert!(!receipt.contains(&retention.stage_component));
            assert!(!canonical.contains(&retention.stage_component));
            assert_eq!(retention.stage_component, entries[0].to_string_lossy());
            #[cfg(windows)]
            {
                let crate::StageWitnessRecord::Windows { file_id, .. } = &retention.witness else {
                    panic!("windows failed cleanup records a file identifier");
                };
                assert!(!receipt.contains(file_id));
                assert!(!canonical.contains(file_id));
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        assert!(out.stage_retention().is_none());
        fs::remove_dir_all(parent).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn presented_retention_removes_only_the_matching_stage() {
        let bytes = make_crc_mismatch_zip();
        let policy = Policy::default_v1();
        let parent = temp_dest("retention-recovery-parent");
        fs::create_dir(&parent).unwrap();
        let outside = temp_dest("retention-recovery-outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("sentinel"), b"outside").unwrap();
        let retention = {
            let _guard = crate::materialize::inject_cleanup_failures_for_current_thread(2);
            let out = apply(Request {
                source: Source::Bytes {
                    path: Some("retention-recovery.zip"),
                    data: &bytes,
                },
                policy: &policy,
                dest: Some(&parent.join("output")),
            });
            assert_eq!(out.receipt.materialization.cleanup, "failed");
            out.stage_retention().unwrap().clone()
        };
        let lookalike_name = format!(".sealr-stage-{}", "ab".repeat(16));
        assert_ne!(retention.stage_component, lookalike_name);
        let lookalike = parent.join(&lookalike_name);
        fs::create_dir(&lookalike).unwrap();
        fs::write(lookalike.join("keep"), b"lookalike").unwrap();
        let link_name = format!(".sealr-stage-{}", "cd".repeat(16));
        let link = parent.join(&link_name);
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        fs::write(parent.join("unrelated.txt"), b"unrelated").unwrap();

        let mut mismatched = retention.clone();
        let crate::StageWitnessRecord::Unix { inode, .. } = &mut mismatched.witness else {
            panic!("linux and macos retention uses the unix witness");
        };
        *inode = inode.wrapping_add(1);
        let mismatch = crate::recover_abandoned_stage(&parent, &mismatched).unwrap_err();
        assert_eq!(mismatch.code, FindingCode::MaterializeAudit);
        assert!(parent.join(&retention.stage_component).is_dir());
        assert!(lookalike.join("keep").is_file());
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(outside.join("sentinel").is_file());

        let forged = serde_json::from_str::<crate::StageRetention>(&format!(
            r#"{{"schema":"sealr.stage-retention.v1","stage_component":"{link_name}","witness":{{"schema":"sealr.stage-witness.v1","device":1,"inode":1}}}}"#
        ))
        .unwrap();
        assert!(crate::recover_abandoned_stage(&parent, &forged).is_err());
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(outside.join("sentinel").is_file());

        crate::recover_abandoned_stage(&parent, &retention).unwrap();
        assert!(!parent.join(&retention.stage_component).exists());
        assert!(lookalike.join("keep").is_file());
        assert!(parent.join("unrelated.txt").is_file());
        assert!(!parent.join("output").exists());
        fs::remove_dir_all(&parent).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn caller_retention_file_survives_cleanup_failure_and_not_success() {
        let policy = Policy::default_v1();
        let parent = temp_dest("retention-file-parent");
        fs::create_dir(&parent).unwrap();
        let records = temp_dest("retention-file-records");
        fs::create_dir(&records).unwrap();
        let failed_record = records.join("failed.json");
        let bytes = make_crc_mismatch_zip();
        let failed = {
            let _guard = crate::materialize::inject_cleanup_failures_for_current_thread(2);
            apply_with_options(
                Request {
                    source: Source::Bytes {
                        path: Some("retention-file.zip"),
                        data: &bytes,
                    },
                    policy: &policy,
                    dest: Some(&parent.join("output")),
                },
                &ApplyOptions::new().with_stage_retention_path(failed_record.clone()),
            )
        };
        assert_eq!(failed.receipt.materialization.cleanup, "failed");
        let from_outcome = failed.stage_retention().unwrap().clone();
        let from_file = crate::read_stage_retention(&failed_record).unwrap();
        assert_eq!(from_file, from_outcome);
        let receipt = serde_json::to_string(&failed.receipt).unwrap();
        assert!(!receipt.contains(&from_file.stage_component));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&failed_record).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let kept = records.join("kept.json");
        fs::write(&kept, b"keep").unwrap();
        let occupied = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("retention-occupied.zip"),
                    data: &bytes,
                },
                policy: &policy,
                dest: Some(&parent.join("occupied")),
            },
            &ApplyOptions::new().with_stage_retention_path(kept.clone()),
        );
        assert!(occupied.rejected());
        assert_eq!(fs::read(&kept).unwrap(), b"keep");
        assert!(occupied.stage_retention().is_none());
        assert!(!parent.join("occupied").exists());

        let outside = temp_dest("retention-file-outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("sentinel"), b"outside").unwrap();
        let link = records.join("linked.json");
        std::os::unix::fs::symlink(outside.join("sentinel"), &link).unwrap();
        let linked = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("retention-link.zip"),
                    data: &bytes,
                },
                policy: &policy,
                dest: Some(&parent.join("linked")),
            },
            &ApplyOptions::new().with_stage_retention_path(link),
        );
        assert!(linked.rejected());
        assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"outside");
        assert!(linked.stage_retention().is_none());

        let success_record = records.join("success.json");
        let published = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("retention-success.zip"),
                    data: &make_zip(&[("kept.txt", b"kept")]),
                },
                policy: &policy,
                dest: Some(&parent.join("published")),
            },
            &ApplyOptions::new().with_stage_retention_path(success_record.clone()),
        );
        assert!(published.wrote(), "{:?}", published.view.findings);
        assert!(published.stage_retention().is_none());
        assert!(!success_record.exists());
        assert!(parent.join("published").join("kept.txt").is_file());

        crate::recover_abandoned_stage(&parent, &from_file).unwrap();
        assert!(!parent.join(&from_file.stage_component).exists());
        assert!(failed_record.is_file());
        assert!(crate::recover_abandoned_stage(&parent, &from_file).is_err());
        fs::remove_dir_all(parent).unwrap();
        fs::remove_dir_all(records).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn killed_apply_leaves_the_named_retention_file() {
        if std::env::var_os("SEALR_KILL_AFTER_STAGE_RETENTION").is_some() {
            let parent = PathBuf::from(std::env::var("SEALR_RETENTION_PARENT").unwrap());
            let record = PathBuf::from(std::env::var("SEALR_RETENTION_RECORD").unwrap());
            let policy = Policy::default_v1();
            let bytes = make_crc_mismatch_zip();
            let _ = apply_with_options(
                Request {
                    source: Source::Bytes {
                        path: Some("retention-kill.zip"),
                        data: &bytes,
                    },
                    policy: &policy,
                    dest: Some(&parent.join("output")),
                },
                &ApplyOptions::new().with_stage_retention_path(record),
            );
            std::process::exit(2);
        }

        let parent = temp_dest("retention-kill-parent");
        fs::create_dir(&parent).unwrap();
        let records = temp_dest("retention-kill-records");
        fs::create_dir(&records).unwrap();
        let record = records.join("stage.json");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("apply::tests::killed_apply_leaves_the_named_retention_file")
            .arg("--exact")
            .env("SEALR_KILL_AFTER_STAGE_RETENTION", "1")
            .env("SEALR_RETENTION_PARENT", &parent)
            .env("SEALR_RETENTION_RECORD", &record)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(86),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let retention = crate::read_stage_retention(&record).unwrap();
        assert!(parent.join(&retention.stage_component).is_dir());
        assert!(!parent.join("output").exists());
        let lookalike = parent.join(format!(".sealr-stage-{}", "ab".repeat(16)));
        fs::create_dir(&lookalike).unwrap();
        fs::write(lookalike.join("keep"), b"lookalike").unwrap();
        fs::write(parent.join("unrelated.txt"), b"unrelated").unwrap();
        crate::recover_abandoned_stage(&parent, &retention).unwrap();
        assert!(!parent.join(&retention.stage_component).exists());
        assert_eq!(fs::read(lookalike.join("keep")).unwrap(), b"lookalike");
        assert_eq!(
            fs::read(parent.join("unrelated.txt")).unwrap(),
            b"unrelated"
        );
        assert!(record.is_file());
        fs::remove_dir_all(parent).unwrap();
        fs::remove_dir_all(records).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn publication_crash_zip() -> Vec<u8> {
        make_zip(&[("kept.txt", b"kept"), ("nested/other.txt", b"other")])
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn assert_publication_tree(root: &Path) {
        assert_eq!(fs::read(root.join("kept.txt")).unwrap(), b"kept");
        assert_eq!(
            fs::read(root.join("nested").join("other.txt")).unwrap(),
            b"other"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn plant_publication_neighbors(parent: &Path) -> PathBuf {
        let lookalike = parent.join(format!(".sealr-stage-{}", "ab".repeat(16)));
        fs::create_dir(&lookalike).unwrap();
        fs::write(lookalike.join("keep"), b"lookalike").unwrap();
        fs::write(parent.join("unrelated.txt"), b"unrelated").unwrap();
        lookalike
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn assert_publication_neighbors(parent: &Path, lookalike: &Path) {
        assert_eq!(fs::read(lookalike.join("keep")).unwrap(), b"lookalike");
        assert_eq!(
            fs::read(parent.join("unrelated.txt")).unwrap(),
            b"unrelated"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn publication_crash_child(policy: &Policy, label: &str) {
        let parent = PathBuf::from(std::env::var("SEALR_RETENTION_PARENT").unwrap());
        let record = PathBuf::from(std::env::var("SEALR_RETENTION_RECORD").unwrap());
        let bytes = publication_crash_zip();
        let _ = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some(label),
                    data: &bytes,
                },
                policy,
                dest: Some(&parent.join("output")),
            },
            &ApplyOptions::new().with_stage_retention_path(record),
        );
        std::process::exit(2);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn run_publication_crash(test: &str, kill: &str, code: i32, parent: &Path, record: &Path) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(test)
            .arg("--exact")
            .env(kill, "1")
            .env("SEALR_RETENTION_PARENT", parent)
            .env("SEALR_RETENTION_RECORD", record)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn killed_apply_before_publication_leaves_the_stage_and_not_the_destination() {
        if std::env::var_os("SEALR_KILL_BEFORE_PUBLICATION").is_some() {
            publication_crash_child(&Policy::default_v1(), "publication-crash-before.zip");
        }

        let parent = temp_dest("publication-crash-before-parent");
        fs::create_dir(&parent).unwrap();
        let records = temp_dest("publication-crash-before-records");
        fs::create_dir(&records).unwrap();
        let record = records.join("stage.json");
        run_publication_crash(
            "apply::tests::killed_apply_before_publication_leaves_the_stage_and_not_the_destination",
            "SEALR_KILL_BEFORE_PUBLICATION",
            87,
            &parent,
            &record,
        );
        let retention = crate::read_stage_retention(&record).unwrap();
        let stage = parent.join(&retention.stage_component);
        assert!(stage.is_dir());
        assert_publication_tree(&stage);
        assert!(!parent.join("output").exists());
        let lookalike = plant_publication_neighbors(&parent);
        crate::recover_abandoned_stage(&parent, &retention).unwrap();
        assert!(!stage.exists());
        assert!(!parent.join("output").exists());
        assert_publication_neighbors(&parent, &lookalike);
        assert!(record.is_file());
        fs::remove_dir_all(parent).unwrap();
        fs::remove_dir_all(records).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn killed_apply_after_publication_keeps_the_destination_and_refuses_stage_recovery() {
        if std::env::var_os("SEALR_KILL_AFTER_PUBLICATION").is_some() {
            let policy = Policy::default_v12().with_durability(crate::Durability::DirectorySync);
            publication_crash_child(&policy, "publication-crash-after.zip");
        }

        let parent = temp_dest("publication-crash-after-parent");
        fs::create_dir(&parent).unwrap();
        let records = temp_dest("publication-crash-after-records");
        fs::create_dir(&records).unwrap();
        let record = records.join("stage.json");
        run_publication_crash(
            "apply::tests::killed_apply_after_publication_keeps_the_destination_and_refuses_stage_recovery",
            "SEALR_KILL_AFTER_PUBLICATION",
            88,
            &parent,
            &record,
        );
        let retention = crate::read_stage_retention(&record).unwrap();
        assert!(!parent.join(&retention.stage_component).exists());
        let output = parent.join("output");
        assert_publication_tree(&output);
        let lookalike = plant_publication_neighbors(&parent);
        let error = crate::recover_abandoned_stage(&parent, &retention).unwrap_err();
        assert_eq!(error.code, FindingCode::MaterializeIo);
        assert!(
            error
                .detail
                .starts_with("open abandoned stage without following links: "),
            "{}",
            error.detail
        );
        assert!(!parent.join(&retention.stage_component).exists());
        assert_publication_tree(&output);
        assert_publication_neighbors(&parent, &lookalike);
        let reread = crate::read_stage_retention(&record).unwrap();
        assert_eq!(reread.stage_component, retention.stage_component);
        fs::remove_dir_all(parent).unwrap();
        fs::remove_dir_all(records).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn stage_component(name: &std::ffi::OsStr) -> bool {
        let Some(text) = name.to_str() else {
            return false;
        };
        let Some(suffix) = text.strip_prefix(".sealr-stage-") else {
            return false;
        };
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn later_materialization_preserves_abandoned_stage_lookalike_and_neighbor() {
        let policy = Policy::default_v1();
        let parent = temp_dest("abandoned-stage-parent");
        fs::create_dir(&parent).unwrap();
        let outside = temp_dest("abandoned-stage-outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("sentinel"), b"outside").unwrap();

        let abandoned = {
            let _guard = crate::materialize::inject_cleanup_failures_for_current_thread(2);
            let failed = apply(Request {
                source: Source::Bytes {
                    path: Some("abandoned-stage.zip"),
                    data: &make_crc_mismatch_zip(),
                },
                policy: &policy,
                dest: Some(&parent.join("output")),
            });
            assert!(failed.rejected());
            assert_eq!(failed.receipt.materialization.outcome, "aborted");
            assert_eq!(failed.receipt.materialization.cleanup, "failed");
            assert!(!parent.join("output").exists());
            let mut entries = fs::read_dir(&parent)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();
            assert_eq!(entries.len(), 1);
            assert!(
                stage_component(&entries[0]),
                "abandoned entry was {}",
                entries[0].to_string_lossy()
            );
            entries.pop().unwrap()
        };

        let lookalike_name = format!(".sealr-stage-{}", "ab".repeat(16));
        let link_name = format!(".sealr-stage-{}", "cd".repeat(16));
        assert_ne!(abandoned.to_string_lossy(), lookalike_name);
        assert_ne!(abandoned.to_string_lossy(), link_name);
        let lookalike = parent.join(&lookalike_name);
        fs::create_dir(&lookalike).unwrap();
        fs::write(lookalike.join("keep"), b"lookalike").unwrap();
        let link = parent.join(&link_name);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        #[cfg(windows)]
        {
            let output = std::process::Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&link)
                .arg(&outside)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "create stage-name junction: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        fs::write(parent.join("unrelated.txt"), b"unrelated caller file").unwrap();
        fs::create_dir(parent.join("existing")).unwrap();
        fs::write(parent.join("existing").join("owner.txt"), b"existing").unwrap();

        let published = apply(Request {
            source: Source::Bytes {
                path: Some("published.zip"),
                data: &make_zip(&[("kept.txt", b"kept")]),
            },
            policy: &policy,
            dest: Some(&parent.join("published")),
        });
        assert!(published.wrote(), "{:?}", published.view.findings);
        assert_eq!(published.receipt.materialization.outcome, "committed");
        assert_eq!(
            published.receipt.materialization.cleanup,
            "not-applicable-after-commit"
        );
        assert!(published.stage_retention().is_none());

        let abandoned_path = parent.join(&abandoned);
        let names = fs::read_dir(&parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>();
        let expected = [
            abandoned,
            lookalike_name.into(),
            link_name.into(),
            "unrelated.txt".into(),
            "existing".into(),
            "published".into(),
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(names, expected);
        assert!(abandoned_path.is_dir());
        assert!(parent.join("published").join("kept.txt").is_file());
        assert_eq!(fs::read(lookalike.join("keep")).unwrap(), b"lookalike");
        assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"outside");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            let mode = fs::metadata(&abandoned_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            let metadata = fs::symlink_metadata(&link).unwrap();
            assert_ne!(metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
        }
        assert_eq!(
            fs::read(parent.join("unrelated.txt")).unwrap(),
            b"unrelated caller file"
        );
        assert_eq!(
            fs::read(parent.join("existing").join("owner.txt")).unwrap(),
            b"existing"
        );
        assert!(!parent.join("output").exists());

        #[cfg(unix)]
        fs::remove_file(&link).unwrap();
        #[cfg(windows)]
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(&parent).unwrap();
        assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"outside");
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn rejects_file_directory_topology_conflicts_in_either_order() {
        let policy = Policy::default_v1();
        for files in [
            [("a", b"file".as_slice()), ("a/b", b"child".as_slice())],
            [("a/b", b"child".as_slice()), ("a", b"file".as_slice())],
        ] {
            let bytes = make_zip(&files);
            let out = apply(Request {
                source: Source::Bytes {
                    path: Some("conflict.zip"),
                    data: &bytes,
                },
                policy: &policy,
                dest: None,
            });
            assert!(out.rejected());
            assert!(
                out.view
                    .findings
                    .iter()
                    .any(|finding| finding.code == FindingCode::PathConflict)
            );
        }
    }

    #[test]
    fn materializes_standard_directory_entries() {
        let bytes = make_zip_with_directory();
        let policy = Policy::default_v1();
        let dir = temp_dest("directory");
        let _ = fs::remove_dir_all(&dir);

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("directory.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dir),
        });

        assert!(out.wrote(), "{:?}", out.view.findings);
        assert!(dir.join("empty").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_ambiguous_non_ascii_name_bytes() {
        let mut bytes = make_zip(&[("name.txt", b"data")]);
        let offsets: Vec<_> = bytes
            .windows(b"name.txt".len())
            .enumerate()
            .filter_map(|(index, window)| (window == b"name.txt").then_some(index))
            .collect();
        assert_eq!(offsets.len(), 2);
        for offset in offsets {
            bytes[offset] = 0xff;
        }
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("encoding.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipEncoding)
        );
    }

    #[test]
    fn rejects_archive_over_input_cap_before_parsing() {
        let bytes = make_zip(&[("small.txt", b"small")]);
        let mut policy = Policy::default_v1();
        policy.max_archive_bytes = 8;
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("too-large.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::QuotaArchive)
        );
        assert_eq!(out.receipt.policy.id, policy.id);
        let digest = hex_sha256(&bytes);
        assert_eq!(out.receipt.source.sha256(), Some(digest.as_str()));
        assert_eq!(out.interpretation, InterpretationStatus::Indeterminate);
        assert_eq!(out.admission, AdmissionStatus::Denied);
        assert_eq!(out.receipt.source_snapshot, SnapshotKind::MemoryBorrowed);
    }

    #[test]
    fn missing_source_path_marks_digest_unavailable() {
        let policy = Policy::default_v1();
        let missing = temp_dest("missing-source").join("nope.zip");
        let out = apply(Request {
            source: Source::Path(&missing),
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(!out.receipt.source.is_available());
        assert_eq!(out.receipt.source.sha256(), None);
        assert_eq!(out.interpretation, InterpretationStatus::Indeterminate);
        assert_eq!(out.admission, AdmissionStatus::NotEvaluated);
        assert_eq!(out.effect, EffectStatus::NotRequested);
        assert_eq!(out.receipt.source_snapshot, SnapshotKind::Unavailable);
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::SourceIo)
        );
        let json = serde_json::to_value(&out.receipt.source).unwrap();
        assert_eq!(json, serde_json::json!({"status": "unavailable"}));
        assert_ne!(json, serde_json::json!({"sha256": "00".repeat(32)}));

        let options = ApplyOptions::new()
            .with_interpretation_profile(ZipInterpretationProfile::StrictAsciiV2);
        let strict = apply_with_options(
            Request {
                source: Source::Path(&missing),
                policy: &policy,
                dest: None,
            },
            &options,
        );
        assert_eq!(
            strict.receipt.identities.interpretation.id,
            crate::ir::ZIP_STRICT_ASCII_V2
        );
        assert_eq!(
            strict.receipt.identities.interpretation.digest.sha256,
            crate::ir::zip_strict_ascii_v2_digest()
        );
    }

    #[test]
    fn accepts_a_matching_data_descriptor_as_part_of_the_single_layout() {
        let mut bytes = make_zip(&[("descriptor.txt", b"descriptor")]);
        let local = signature_offsets(&bytes, [0x50, 0x4b, 0x03, 0x04])[0];
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        let crc = u32_at(&bytes, central + 16);
        let comp = u32_at(&bytes, central + 20);
        let uncomp = u32_at(&bytes, central + 24);
        let mut descriptor = Vec::new();
        descriptor.extend_from_slice(&[0x50, 0x4b, 0x07, 0x08]);
        descriptor.extend_from_slice(&crc.to_le_bytes());
        descriptor.extend_from_slice(&comp.to_le_bytes());
        descriptor.extend_from_slice(&uncomp.to_le_bytes());
        bytes.splice(central..central, descriptor);

        let shifted_central = central + 16;
        let eocd = signature_offsets(&bytes, [0x50, 0x4b, 0x05, 0x06])[0];
        let local_flags = u16_at(&bytes, local + 6) | 0x8;
        let central_flags = u16_at(&bytes, shifted_central + 8) | 0x8;
        put_u16(&mut bytes, local + 6, local_flags);
        put_u16(&mut bytes, shifted_central + 8, central_flags);
        put_u32(&mut bytes, eocd + 16, shifted_central as u32);

        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("descriptor.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(!out.rejected(), "{:?}", out.view.findings);
        assert_eq!(out.view.members[0].uncomp_bytes, 10);

        let strict = apply_strict_ascii_v2(&bytes);
        assert!(!strict.rejected(), "{:?}", strict.view.findings);
        assert_eq!(
            strict.receipt.identities.interpretation.id,
            crate::ir::ZIP_STRICT_ASCII_V2
        );
        assert_eq!(
            strict.archive_ir().unwrap().members[0]
                .zip_evidence()
                .unwrap()
                .flags,
            0x0008
        );
    }

    #[test]
    fn strict_ascii_v2_denies_every_non_descriptor_flag_bit() {
        for bit in 0..16 {
            if bit == 3 {
                continue;
            }
            let mut bytes = make_zip(&[("flags.txt", b"content")]);
            add_matching_flags(&mut bytes, 1 << bit);
            let out = apply_strict_ascii_v2(&bytes);
            assert!(out.rejected(), "flag bit {bit} was admitted");
            assert!(
                out.view
                    .findings
                    .iter()
                    .any(|finding| finding.code == FindingCode::ZipFlags),
                "flag bit {bit} findings: {:?}",
                out.view.findings
            );
            assert_eq!(
                out.receipt.identities.interpretation.id,
                crate::ir::ZIP_STRICT_ASCII_V2
            );
            assert!(out.archive_ir().is_none());
        }
    }

    #[test]
    fn strict_ascii_v2_denies_the_full_extra_field_id_domain() {
        for id in [0x0000_u16, 0x0001, 0x7855, 0x7075, 0xffff] {
            let mut bytes = make_zip(&[("extra.txt", b"content")]);
            let [lo, hi] = id.to_le_bytes();
            add_matching_extra_fields(&mut bytes, &[lo, hi, 0x00, 0x00]);
            let out = apply_strict_ascii_v2(&bytes);
            assert!(out.rejected(), "extra field 0x{id:04x} was admitted");
            assert!(
                out.view
                    .findings
                    .iter()
                    .any(|finding| finding.code == FindingCode::ZipExtra),
                "extra field 0x{id:04x} findings: {:?}",
                out.view.findings
            );
            assert!(out.archive_ir().is_none());
        }
    }

    #[test]
    fn strict_ascii_v2_denies_utf8_flag_even_for_ascii_names() {
        let mut bytes = make_zip(&[("ascii.txt", b"content")]);
        add_matching_flags(&mut bytes, 1 << 11);
        let out = apply_strict_ascii_v2(&bytes);
        assert!(out.rejected());
        assert!(out.view.findings.iter().any(|finding| {
            finding.code == FindingCode::ZipFlags && finding.detail.contains("0x0800")
        }));
    }

    #[test]
    fn wheel_utf8_v1_admits_nfc_unicode_and_binds_the_profile() {
        let bytes = make_zip(&[("caf\u{e9}.txt", b"content")]);
        let out = apply_wheel_utf8_v1(&bytes);
        assert!(!out.rejected(), "{:?}", out.view.findings);
        let ir = out.archive_ir().expect("admitted archive IR");
        assert_eq!(ir.members[0].canonical_path, "caf\u{e9}.txt");
        assert_eq!(ir.members[0].zip_evidence().unwrap().flags & 0x0800, 0x0800);
        assert_eq!(
            out.receipt.identities.interpretation.id,
            crate::ir::ZIP_WHEEL_UTF8_V1
        );
        assert_eq!(
            out.receipt.identities.interpretation.digest.sha256,
            crate::ir::zip_wheel_utf8_v1_digest()
        );
    }

    #[test]
    fn portable_utf8_v1_admits_nfc_unicode_and_binds_the_profile() {
        let bytes = make_zip(&[("caf\u{e9}.txt", b"content")]);
        let out = apply_portable_utf8_v1(&bytes);
        assert!(!out.rejected(), "{:?}", out.view.findings);
        let ir = out.archive_ir().expect("admitted archive IR");
        assert_eq!(ir.members[0].canonical_path, "caf\u{e9}.txt");
        assert_eq!(ir.members[0].zip_evidence().unwrap().flags & 0x0800, 0x0800);
        assert_eq!(
            out.receipt.identities.interpretation.id,
            crate::ir::ZIP_PORTABLE_UTF8_V1
        );
        assert_eq!(
            out.receipt.identities.interpretation.digest.sha256,
            crate::ir::zip_portable_utf8_v1_digest()
        );
    }

    #[test]
    fn portable_utf8_v1_denies_noncanonical_and_oversized_components() {
        for name in [
            "cafe\u{301}.txt".to_owned(),
            "./member.txt".to_owned(),
            "a".repeat(crate::jail::PORTABLE_NAME_MAX_COMPONENT_UTF8_BYTES + 1),
        ] {
            let bytes = make_zip(&[(&name, b"content")]);
            let out = apply_portable_utf8_v1(&bytes);
            assert!(out.rejected(), "{name:?} was admitted");
            assert!(out.view.findings.iter().any(|finding| matches!(
                finding.code,
                FindingCode::PathUnicode | FindingCode::PathInvalidChar
            )));
        }

        let sigma_collision = make_zip(&[("\u{3c3}.txt", b"sigma"), ("\u{3c2}.txt", b"final")]);
        let out = apply_portable_utf8_v1(&sigma_collision);
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::PathCaseFold)
        );

        let private_use = make_zip(&[("\u{e000}.txt", b"private")]);
        let out = apply_portable_utf8_v1(&private_use);
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::PathInvalidChar)
        );
    }

    #[test]
    fn portable_utf8_v1_materializes_nfc_unicode_without_path_drift() {
        let canonical_path = "caf\u{e9}/na\u{ef}ve.txt";
        let payload = b"portable unicode materialization";
        let bytes = make_zip(&[(canonical_path, payload)]);
        let policy = Policy::default_v1();
        let options = ApplyOptions::new()
            .with_interpretation_profile(ZipInterpretationProfile::PortableUtf8V1);
        let destination = temp_dest("portable-unicode-mat");
        assert!(!destination.exists());
        let outcome = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("portable-unicode.zip"),
                    data: &bytes,
                },
                policy: &policy,
                dest: Some(&destination),
            },
            &options,
        );
        assert!(outcome.wrote(), "{:?}", outcome.view.findings);
        assert_eq!(outcome.effect, EffectStatus::Committed);
        assert_eq!(
            outcome.archive_ir().unwrap().profile,
            crate::ZIP_PORTABLE_UTF8_V1
        );
        assert_eq!(
            outcome.view.members[0].path, canonical_path,
            "published path must equal the admitted NFC path"
        );
        assert_eq!(
            fs::read(destination.join("caf\u{e9}").join("na\u{ef}ve.txt")).unwrap(),
            payload
        );
        fs::remove_dir_all(&destination).unwrap();
    }

    #[test]
    fn wheel_utf8_v1_denies_non_nfc_names() {
        let bytes = make_zip(&[("cafe\u{301}.txt", b"content")]);
        let out = apply_wheel_utf8_v1(&bytes);
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::PathUnicode)
        );
    }

    #[test]
    fn wheel_utf8_v1_denies_unicode_case_collisions() {
        let bytes = make_zip(&[("\u{c9}.txt", b"one"), ("\u{e9}.txt", b"two")]);
        let out = apply_wheel_utf8_v1(&bytes);
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::PathCaseFold)
        );
    }

    #[test]
    fn wheel_utf8_v1_denies_data_descriptors_and_dot_normalization() {
        let mut descriptor = make_zip(&[("descriptor.txt", b"content")]);
        add_matching_flags(&mut descriptor, 0x0008);
        let descriptor_out = apply_wheel_utf8_v1(&descriptor);
        assert!(descriptor_out.rejected());
        assert!(
            descriptor_out
                .view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipFlags)
        );

        let dot = make_zip(&[("./member.txt", b"content")]);
        let dot_out = apply_wheel_utf8_v1(&dot);
        assert!(dot_out.rejected());
        assert!(
            dot_out
                .view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::PathInvalidChar)
        );
    }

    #[test]
    fn rejects_alternate_unicode_path_extra_fields() {
        let mut bytes = make_zip(&[("original.txt", b"content")]);
        add_matching_extra_fields(&mut bytes, &[0x75, 0x70, 0x01, 0x00, 0x01]);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("unicode-extra.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffA3Name)
        );
    }

    #[test]
    fn rejects_malformed_extra_field_sequences() {
        let mut bytes = make_zip(&[("extra.txt", b"content")]);
        add_matching_extra_fields(&mut bytes, &[0x37, 0x13, 0x02, 0x00, 0x00]);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("malformed-extra.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipExtra)
        );
    }

    #[test]
    fn records_ignored_extra_fields_in_the_ir() {
        let mut bytes = make_zip(&[("extra.txt", b"content")]);
        // Info-ZIP Unix extra field 0x7855 with an empty payload.
        add_matching_extra_fields(&mut bytes, &[0x55, 0x78, 0x00, 0x00]);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("unix-extra.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        assert!(!out.rejected(), "{:?}", out.view.findings);
        let ir = out.archive_ir().expect("admitted IR");
        let extras = &ir.members[0].zip_evidence().unwrap().extra_fields;
        assert!(extras.iter().any(|extra| {
            extra.id == 0x7855 && extra.disposition == crate::ir::ExtraDisposition::Ignored
        }));
        assert!(
            extras
                .iter()
                .any(|extra| extra.site == crate::ir::ExtraSite::Local)
        );
        assert!(
            extras
                .iter()
                .any(|extra| extra.site == crate::ir::ExtraSite::Central)
        );
    }

    #[test]
    fn ignored_extras_change_layout_identity_not_content_identity() {
        let base = make_zip(&[("extra.txt", b"content")]);
        let mut with_extra = base.clone();
        add_matching_extra_fields(&mut with_extra, &[0x55, 0x78, 0x00, 0x00]);
        let policy = Policy::default_v1();
        let inspect = |data: &[u8]| {
            apply(Request {
                source: Source::Bytes {
                    path: Some("extra.zip"),
                    data,
                },
                policy: &policy,
                dest: None,
            })
        };
        let without = inspect(&base);
        let with = inspect(&with_extra);
        assert!(!without.rejected(), "{:?}", without.view.findings);
        assert!(!with.rejected(), "{:?}", with.view.findings);
        assert_eq!(
            without.receipt.identities.content.hex(),
            with.receipt.identities.content.hex()
        );
        assert_ne!(
            without.receipt.identities.layout.hex(),
            with.receipt.identities.layout.hex()
        );
        assert_ne!(
            without.receipt.source.sha256(),
            with.receipt.source.sha256()
        );
    }

    #[test]
    fn unsupported_policy_fails_before_source_ingest() {
        let mut policy = Policy::default_v1();
        policy.encrypted = "allow";
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("x.zip"),
                data: b"not-a-zip",
            },
            policy: &policy,
            dest: None,
        });
        assert!(out.rejected());
        assert_eq!(out.interpretation, InterpretationStatus::Indeterminate);
        assert_eq!(out.admission, AdmissionStatus::Denied);
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::PolicyUnsupported)
        );
        assert_eq!(out.receipt.source_snapshot, SnapshotKind::Unavailable);
        assert!(out.receipt.source.sha256().is_none());
        assert!(out.receipt.identities.layout.hex().is_none());
        assert_eq!(
            out.receipt.identities.interpretation.id,
            crate::ir::ZIP_STRICT_ASCII_V1
        );
        assert_eq!(
            out.receipt.identities.interpretation.digest.sha256.len(),
            64
        );

        let options = ApplyOptions::new()
            .with_interpretation_profile(ZipInterpretationProfile::StrictAsciiV2);
        let strict = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: Some("x.zip"),
                    data: b"not-a-zip",
                },
                policy: &policy,
                dest: None,
            },
            &options,
        );
        assert_eq!(
            strict.receipt.identities.interpretation.id,
            crate::ir::ZIP_STRICT_ASCII_V2
        );
        assert_eq!(
            strict.receipt.identities.interpretation.digest.sha256,
            crate::ir::zip_strict_ascii_v2_digest()
        );
    }

    #[test]
    fn directory_members_record_trailing_slash_normalization() {
        let bytes = make_zip_with_directory();
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("dir.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        assert!(!out.rejected(), "{:?}", out.view.findings);
        let ir = out.archive_ir().expect("admitted IR");
        let directory = ir
            .members
            .iter()
            .find(|member| member.kind == MemberKind::Directory)
            .expect("directory member");
        assert!(
            directory.normalization_actions.iter().any(|action| {
                matches!(action, NormalizationAction::StripDirectoryTrailingSlash)
            })
        );
        assert!(!directory.canonical_path.ends_with('/'));
    }

    #[test]
    fn rejects_external_directory_attribute_on_a_file() {
        let mut bytes = make_zip(&[("file.txt", b"content")]);
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        put_u32(&mut bytes, central + 38, 0x10);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("fake-directory.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffA4Dir)
        );
    }

    #[test]
    fn rejects_unix_symlink_external_attributes_as_zip_symlink() {
        let mut bytes = make_zip(&[("link", b"../../../../etc/passwd")]);
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        put_u16(&mut bytes, central + 4, 0x0314);
        put_u32(&mut bytes, central + 38, 0xa1ed_0000);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("symlink.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        let finding = out
            .view
            .findings
            .iter()
            .find(|finding| finding.code == FindingCode::ZipSymlink)
            .expect("unix symlink");
        assert!(finding.detail.contains("Unix symlink"));
        assert!(finding.detail.contains("0120000"));
        assert_eq!(finding.member.as_deref(), Some("link"));
    }

    #[test]
    fn rejects_other_unix_specials_as_entry_type_disagreement() {
        let mut bytes = make_zip(&[("fifo", b"")]);
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        put_u16(&mut bytes, central + 4, 0x0314);
        put_u32(&mut bytes, central + 38, 0x1000_0000);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("fifo.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffA4Dir)
        );
        assert!(
            out.view
                .findings
                .iter()
                .all(|finding| finding.code != FindingCode::ZipSymlink)
        );
    }

    #[test]
    fn rejects_non_stored_directory_entries() {
        let mut bytes = make_zip_with_directory();
        let local = signature_offsets(&bytes, [0x50, 0x4b, 0x03, 0x04])[0];
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        put_u16(&mut bytes, local + 8, 8);
        put_u16(&mut bytes, central + 10, 8);

        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("deflated-directory.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffA4Dir)
        );
    }

    #[test]
    fn rejects_directory_entries_with_nonzero_crc() {
        let mut bytes = make_zip_with_directory();
        let local = signature_offsets(&bytes, [0x50, 0x4b, 0x03, 0x04])[0];
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        put_u32(&mut bytes, local + 14, 1);
        put_u32(&mut bytes, central + 16, 1);

        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("bad-directory-crc.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffA4Dir)
        );
    }

    #[test]
    fn rejects_hidden_zip64_records_in_central_comments() {
        let mut bytes = make_zip(&[("file.txt", b"content")]);
        add_central_comment(&mut bytes, &[0x50, 0x4b, 0x06, 0x06]);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("hidden-zip64.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffC5Zip64)
        );
    }

    #[test]
    fn rejects_nonzero_central_member_disk_start() {
        let mut bytes = make_zip(&[("file.txt", b"content")]);
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02]);
        assert_eq!(central.len(), 1);
        put_u16(&mut bytes, central[0] + 34, 1);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("spanned-member.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffC3Count)
        );

        put_u16(&mut bytes, central[0] + 34, u16::MAX);
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("zip64-member-disk.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });
        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffC5Zip64)
        );
    }

    #[test]
    fn rejects_stored_descriptor_signature_split_across_reader_buffers() {
        let mut payload = vec![0_u8; 65_538];
        payload[65_534..65_538].copy_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer.start_file("records.bin", options).unwrap();
            writer.write_all(&payload).unwrap();
            writer.finish().unwrap();
        }
        let mut bytes = cursor.into_inner();
        let local = signature_offsets(&bytes, [0x50, 0x4b, 0x03, 0x04])[0];
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        let crc = u32_at(&bytes, central + 16);
        let comp = u32_at(&bytes, central + 20);
        let uncomp = u32_at(&bytes, central + 24);
        let mut descriptor = Vec::new();
        descriptor.extend_from_slice(&[0x50, 0x4b, 0x07, 0x08]);
        descriptor.extend_from_slice(&crc.to_le_bytes());
        descriptor.extend_from_slice(&comp.to_le_bytes());
        descriptor.extend_from_slice(&uncomp.to_le_bytes());
        bytes.splice(central..central, descriptor);

        let shifted_central = central + 16;
        let eocd = signature_offsets(&bytes, [0x50, 0x4b, 0x05, 0x06])[0];
        let local_flags = u16_at(&bytes, local + 6) | 0x8;
        let central_flags = u16_at(&bytes, shifted_central + 8) | 0x8;
        put_u16(&mut bytes, local + 6, local_flags);
        put_u16(&mut bytes, shifted_central + 8, central_flags);
        put_u32(&mut bytes, eocd + 16, shifted_central as u32);

        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("descriptor-record.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffC1Stream)
        );
    }

    #[test]
    fn rejects_unreferenced_bytes_between_local_records_and_cd() {
        let mut bytes = make_zip(&[("gap.txt", b"gap")]);
        let central = signature_offsets(&bytes, [0x50, 0x4b, 0x01, 0x02])[0];
        bytes.insert(central, 0);
        let shifted_central = central + 1;
        let eocd = signature_offsets(&bytes, [0x50, 0x4b, 0x05, 0x06])[0];
        put_u32(&mut bytes, eocd + 16, shifted_central as u32);
        let policy = Policy::default_v1();
        let out = apply(Request {
            source: Source::Bytes {
                path: Some("gap.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: None,
        });

        assert!(out.rejected());
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::ZipDiffC1Stream)
        );
    }

    #[test]
    fn malformed_and_mutated_inputs_never_panic() {
        fn assert_no_panic(bytes: &[u8], label: &str) {
            let policy = Policy::default_v1();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                apply(Request {
                    source: Source::Bytes {
                        path: None,
                        data: bytes,
                    },
                    policy: &policy,
                    dest: None,
                })
            }));
            assert!(result.is_ok(), "apply panicked for {label}");
        }

        let valid = make_zip(&[("nested/payload.txt", b"payload")]);
        for cutoff in 0..=valid.len() {
            assert_no_panic(&valid[..cutoff], &format!("valid prefix {cutoff}"));
        }

        for index in 0..valid.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut mutated = valid.clone();
                mutated[index] ^= mask;
                assert_no_panic(&mutated, &format!("mutation {index} xor {mask:02x}"));
            }
        }

        let mut state = 0x243f_6a88_85a3_08d3_u64;
        for len in 0..=1024 {
            let mut bytes = vec![0_u8; len];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            assert_no_panic(&bytes, &format!("deterministic noise length {len}"));
        }
    }

    #[test]
    fn intra_call_directory_component_replacement_never_publishes() {
        let bytes = make_zip(&[("tree/leaf.txt", b"leaf")]);
        let policy = Policy::default_v1();
        let dest = temp_dest("apply-intra-call");
        let outside = temp_dest("apply-intra-call-outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("sentinel.txt"), b"outside").unwrap();
        let _guard =
            crate::materialize::inject_directory_component_replacement("tree", outside.clone());

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("intra.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dest),
        });

        assert!(out.rejected(), "{:?}", out.view.findings);
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::MaterializeUnsafeComponent)
        );
        assert!(!dest.exists());
        assert!(!outside.join("leaf.txt").exists());
        assert_eq!(fs::read(outside.join("sentinel.txt")).unwrap(), b"outside");
        assert_eq!(out.cli_exit_code(), 3);
        assert_eq!(out.admission, AdmissionStatus::Admitted);
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn mutated_staged_content_never_publishes() {
        let bytes = make_zip(&[("hello.txt", b"hello")]);
        let policy = Policy::default_v1();
        let dest = temp_dest("apply-stage-mutate");
        let _guard =
            crate::materialize::inject_staged_content_overwrite("hello.txt", b"mutated".to_vec());

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("mutate.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dest),
        });

        assert!(out.rejected(), "{:?}", out.view.findings);
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::MaterializeAudit)
        );
        assert!(!dest.exists());
        assert_eq!(out.receipt.materialization.outcome, "aborted");
        assert_eq!(out.receipt.materialization.cleanup, "removed");
        assert_eq!(out.cli_exit_code(), 3);
        assert_eq!(out.admission, AdmissionStatus::Admitted);
        assert_eq!(out.verification, VerificationStatus::Complete);
        assert_eq!(out.effect, EffectStatus::Failed);
        assert!(
            out.receipt.identities.content.hex().is_some(),
            "members were verified; publication failed on the staged-tree audit"
        );
        assert_eq!(
            out.verified_archive()
                .expect("effect failure preserves verified authority")
                .read_member("hello.txt", 5)
                .unwrap(),
            b"hello"
        );
    }

    #[test]
    fn extra_staged_file_never_publishes() {
        let bytes = make_zip(&[("hello.txt", b"hello")]);
        let policy = Policy::default_v1();
        let dest = temp_dest("apply-stage-extra");
        let _guard = crate::materialize::inject_staged_extra_file("extra.txt", b"nope".to_vec());

        let out = apply(Request {
            source: Source::Bytes {
                path: Some("extra.zip"),
                data: &bytes,
            },
            policy: &policy,
            dest: Some(&dest),
        });

        assert!(out.rejected(), "{:?}", out.view.findings);
        assert!(
            out.view
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::MaterializeAudit)
        );
        assert!(!dest.exists());
        assert_eq!(out.cli_exit_code(), 3);
        assert_eq!(out.effect, EffectStatus::Failed);
    }
}
