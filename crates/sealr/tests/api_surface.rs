//! Compile-time pin of the supported public surface.
//!
//! Every supported public item is imported by exact path, and the core
//! operation signatures are pinned through function-pointer coercions, so
//! removing or renaming a supported item — or changing a pinned signature —
//! fails this test at compile time. Additions pass silently: the pre-freeze
//! contract permits additive growth, and an addition lands here in the same
//! change that introduces it. The role-grouped human half of this contract is
//! `docs/api-surface.md`.
#![allow(unused_imports)]
#![allow(clippy::no_effect_underscore_binding)]

use sealr::canonical_json::{
    CanonicalJsonError, CanonicalJsonErrorKind, MAX_CANONICAL_INTEGER, jcs_bytes,
};
use sealr::wheel::{
    ARTIFACT_ENCODING_ID, CONSUMER_PROFILE_ID, CONSUMER_PROFILE_SCHEMA, CoreMetadata, EntryPoint,
    EvaluationStage, ExecutableDisposition, InstallEntry, InstallScheme, InstallTransform,
    PLAN_ENCODING_ID, REALIZATION_ENCODING_ID, RealizationIdentityError, RealizedOutput,
    RecordBinding, SPEC_SNAPSHOT_ID, WheelArtifactIR, WheelEvaluation, WheelFilename, WheelFinding,
    WheelHeaders, WheelIdentities, WheelInfrastructureErrorKind, WheelInstallPlan, WheelLimits,
    WheelMemberFacts, evaluate_wheel, normalize_distribution, normalize_version,
    parse_wheel_filename, realize_identity,
};
use sealr::{
    ARCHIVE_RATIO_MEMBER_CEILING, AdmissionStatus, ApplyOptions, ArchiveFormat, ArchiveIR,
    ArchiveSelection, ByteRange, CanonicalEvidence, CompiledControls, DigestHex, Durability,
    EffectStatus, EnvMeta, Finding, FindingCode, InterpretationStatus, IrMember, JailedName,
    LinuxWorker, MAX_BATCH_READ_MEMBERS, MAX_BATCH_READ_TOTAL_BYTES, MAX_RETENTION_PATH_BYTES,
    MAX_RETENTION_PATHS, MAX_RETENTION_TOTAL_PATH_BYTES, MaterializationMeta, MemberKind,
    MemberReadError, MemberReadErrorKind, MemberView, NormalizationAction, Outcome,
    POLICY_FORMAT_SEVENZ_COPY, POLICY_FORMAT_TAR_BZIP2_USTAR, POLICY_FORMAT_TAR_GNU_LONGNAME,
    POLICY_FORMAT_TAR_GZIP_GNU_LONGNAME, POLICY_FORMAT_TAR_GZIP_PAX, POLICY_FORMAT_TAR_GZIP_USTAR,
    POLICY_FORMAT_TAR_PAX, POLICY_FORMAT_TAR_USTAR, POLICY_FORMAT_TAR_XZ_USTAR,
    POLICY_FORMAT_TAR_ZSTD_USTAR, POLICY_FORMAT_ZIP, POLICY_FORMAT_ZIP64, PaxExtensionEvidence,
    PaxExtensionKind, PaxKeyword, PaxRecordEvidence, PaxValueSource, Policy, PolicyDocument,
    PolicyDocumentV12, PolicyDocumentV13, PolicyMeta, RatioScope, Receipt, Request, ResourceBudget,
    RetentionPlan, RetentionPlanError, RetentionPlanErrorKind, RetentionStatus,
    SEVENZ_COPY_PORTABLE_V1, SOURCE_CHUNK_BYTES, SOURCE_CHUNK_TREE_SCHEMA, STAGE_RETENTION_SCHEMA,
    STAGE_WITNESS_SCHEMA, SevenZInterpretationProfile, Severity, SnapshotKind, Source,
    SourceDigest, SourceMeta, StageRetention, StageWitnessRecord, StoppingPhase, SupervisionError,
    SupervisionErrorKind, TAR_BZIP2_USTAR_PORTABLE_V1, TAR_GNU_LONGNAME_PORTABLE_V1,
    TAR_GNU_LONGNAME_PORTABLE_V2, TAR_GZIP_GNU_LONGNAME_PORTABLE_V1,
    TAR_GZIP_GNU_LONGNAME_PORTABLE_V2, TAR_GZIP_PAX_PORTABLE_V1, TAR_GZIP_PAX_PORTABLE_V2,
    TAR_GZIP_USTAR_PORTABLE_V1, TAR_GZIP_USTAR_PORTABLE_V2, TAR_PAX_PORTABLE_V1,
    TAR_PAX_PORTABLE_V2, TAR_USTAR_PORTABLE_V1, TAR_USTAR_PORTABLE_V2, TAR_XZ_USTAR_PORTABLE_V1,
    TAR_ZSTD_USTAR_PORTABLE_V1, TREE_ENCODING_ID, TREE_ENCODING_V2_ID, TREE_ENCODING_V3_ID,
    TREE_ENCODING_V4_ID, TREE_ENCODING_V5_ID, TREE_ENCODING_V6_ID, TREE_ENCODING_V7_ID,
    TREE_ENCODING_V8_ID, TREE_ENCODING_V9_ID, TREE_ENCODING_V10_ID, TREE_ENCODING_V11_ID,
    TREE_ENCODING_V12_ID, TREE_ENCODING_V13_ID, TREE_ENCODING_V14_ID,
    TarBzip2InterpretationProfile, TarGnuLongNameInterpretationProfile,
    TarGzipInterpretationProfile, TarInterpretationProfile, TarPaxInterpretationProfile,
    TarXzInterpretationProfile, TarZstdInterpretationProfile, ToolMeta, TreeRoot, ValidatedPolicy,
    Verdict, VerificationStatus, VerifiedArchive, View, ViewCompleteness, WINDOWS_FILE_ID_SCHEMA,
    WindowsMaterializationEvidence, ZIP_PORTABLE_UTF8_V1, ZIP_STRICT_ASCII_V1, ZIP_STRICT_ASCII_V2,
    ZIP_WHEEL_UTF8_V1, ZIP64_STRICT_ASCII_V1, ZipInterpretationProfile, apply, apply_supervised,
    apply_with_options, content_root, encode_sevenz_layout, encode_tar_bzip2_layout,
    encode_tar_gnu_longname_layout, encode_tar_gzip_gnu_longname_layout, encode_tar_gzip_layout,
    encode_tar_gzip_pax_layout, encode_tar_gzip_pax_v2_layout, encode_tar_layout,
    encode_tar_pax_layout, encode_tar_pax_v2_layout, encode_tar_xz_layout, encode_tar_zstd_layout,
    encode_zip64_layout, hex_sha256, inspect_supervised, jail_name, jail_relative, join_under_dest,
    layout_root, ratio_exceeds, read_stage_retention, recover_abandoned_stage,
    tar_gnu_longname_portable_v2_canonical_bytes, tar_gnu_longname_portable_v2_digest,
    tar_gzip_gnu_longname_portable_v2_canonical_bytes, tar_gzip_gnu_longname_portable_v2_digest,
    tar_gzip_pax_portable_v2_canonical_bytes, tar_gzip_pax_portable_v2_digest,
    tar_gzip_ustar_portable_v2_canonical_bytes, tar_gzip_ustar_portable_v2_digest,
    tar_pax_portable_v2_canonical_bytes, tar_pax_portable_v2_digest,
    tar_ustar_portable_v2_canonical_bytes, tar_ustar_portable_v2_digest,
};

#[test]
fn the_core_operation_signatures_are_pinned() {
    let _: fn(Request<'_>) -> Outcome = apply;
    let _: fn(Request<'_>, &ApplyOptions) -> Outcome = apply_with_options;
    let _: fn(&str, &VerifiedArchive, WheelLimits) -> WheelEvaluation = evaluate_wheel;
    let _: fn(
        &WheelInstallPlan,
        &str,
        &str,
        &[RealizedOutput],
    ) -> Result<String, RealizationIdentityError> = realize_identity;
    let _: fn(&serde_json::Value) -> Result<Vec<u8>, CanonicalJsonError> =
        jcs_bytes::<serde_json::Value>;
    let _: fn(&[u8]) -> String = hex_sha256;
    let _: fn(&ArchiveIR) -> TreeRoot = content_root;
    let _: fn(&ArchiveIR) -> TreeRoot = layout_root;
    let _: fn(&std::path::Path, &StageRetention) -> Result<(), Finding> = recover_abandoned_stage;
    let _: fn(&std::path::Path) -> Result<StageRetention, Finding> = read_stage_retention;
    let _: fn(ApplyOptions, std::path::PathBuf) -> ApplyOptions =
        ApplyOptions::with_stage_retention_path;
    let _: fn(&Outcome) -> Option<&StageRetention> = Outcome::stage_retention;
    let _ = (
        STAGE_RETENTION_SCHEMA,
        STAGE_WITNESS_SCHEMA,
        WINDOWS_FILE_ID_SCHEMA,
        std::any::type_name::<StageWitnessRecord>(),
    );
    let _: fn(&Policy) -> Durability = Policy::durability;
    let _: fn(&mut Policy, Durability) = Policy::set_durability;
    let _: fn(Policy, Durability) -> Policy = Policy::with_durability;
    let _: fn(&PolicyDocument) -> Durability = PolicyDocument::durability;
    let _: fn(&mut PolicyDocument, Durability) = PolicyDocument::set_durability;
    let _: fn(PolicyDocument, Durability) -> PolicyDocument = PolicyDocument::with_durability;
    let _: fn(&PolicyDocumentV12) -> Durability = PolicyDocumentV12::durability;
    let _: fn(&mut PolicyDocumentV12, Durability) = PolicyDocumentV12::set_durability;
    let _: fn(PolicyDocumentV12, Durability) -> PolicyDocumentV12 =
        PolicyDocumentV12::with_durability;
    let _: fn() -> Policy = Policy::default_v13;
    let _: fn(&Policy) -> RatioScope = Policy::ratio_scope;
    let _: fn(&mut Policy, RatioScope) = Policy::set_ratio_scope;
    let _: fn(Policy, RatioScope) -> Policy = Policy::with_ratio_scope;
    let _: fn(&CompiledControls) -> RatioScope = CompiledControls::ratio_scope;
    let _: fn(&PolicyDocumentV13) -> Durability = PolicyDocumentV13::durability;
    let _: fn(&mut PolicyDocumentV13, Durability) = PolicyDocumentV13::set_durability;
    let _: fn(PolicyDocumentV13, Durability) -> PolicyDocumentV13 =
        PolicyDocumentV13::with_durability;
    let _: fn(&PolicyDocumentV13) -> RatioScope = PolicyDocumentV13::ratio_scope;
    let _: fn(&mut PolicyDocumentV13, RatioScope) = PolicyDocumentV13::set_ratio_scope;
    let _: fn(PolicyDocumentV13, RatioScope) -> PolicyDocumentV13 =
        PolicyDocumentV13::with_ratio_scope;
    let _ = ARCHIVE_RATIO_MEMBER_CEILING;
    let _: fn(&ArchiveIR) -> Option<Vec<u8>> = encode_tar_pax_v2_layout;
    let _: fn(&ArchiveIR) -> Option<Vec<u8>> = encode_tar_gzip_pax_v2_layout;
    let _ = (
        TAR_USTAR_PORTABLE_V2,
        TAR_PAX_PORTABLE_V2,
        TAR_GNU_LONGNAME_PORTABLE_V2,
        TAR_GZIP_USTAR_PORTABLE_V2,
        TAR_GZIP_PAX_PORTABLE_V2,
        TAR_GZIP_GNU_LONGNAME_PORTABLE_V2,
        TREE_ENCODING_V13_ID,
        TREE_ENCODING_V14_ID,
        TarInterpretationProfile::UstarPortableV2,
        TarPaxInterpretationProfile::PortableV2,
        TarGnuLongNameInterpretationProfile::PortableV2,
        TarGzipInterpretationProfile::UstarPortableV2,
        TarGzipInterpretationProfile::PaxPortableV2,
        TarGzipInterpretationProfile::GnuLongNamePortableV2,
        PaxKeyword::Mtime,
        tar_ustar_portable_v2_digest(),
        tar_pax_portable_v2_digest(),
        tar_gnu_longname_portable_v2_digest(),
        tar_gzip_ustar_portable_v2_digest(),
        tar_gzip_pax_portable_v2_digest(),
        tar_gzip_gnu_longname_portable_v2_digest(),
        tar_ustar_portable_v2_canonical_bytes(),
        tar_pax_portable_v2_canonical_bytes(),
        tar_gnu_longname_portable_v2_canonical_bytes(),
        tar_gzip_ustar_portable_v2_canonical_bytes(),
        tar_gzip_pax_portable_v2_canonical_bytes(),
        tar_gzip_gnu_longname_portable_v2_canonical_bytes(),
        SOURCE_CHUNK_BYTES,
        SOURCE_CHUNK_TREE_SCHEMA,
        MAX_BATCH_READ_MEMBERS,
        MAX_BATCH_READ_TOTAL_BYTES,
        MemberReadErrorKind::DuplicatePath,
    );
    type ReadMembersBatchFn =
        fn(&VerifiedArchive, &[&str], u64, u64) -> Result<Vec<Vec<u8>>, MemberReadError>;
    let _: fn(&VerifiedArchive) -> Option<&str> = VerifiedArchive::source_chunk_root;
    let _: ReadMembersBatchFn = VerifiedArchive::read_members_batch;
}

#[test]
fn the_frozen_request_shape_is_literally_constructible() {
    // The pre-freeze contract in docs/api.md: Request stays a permanently
    // exhaustive three-field struct. This literal is the contract.
    fn witness<'a>(source: Source<'a>, policy: &'a Policy) -> Request<'a> {
        Request {
            source,
            policy,
            dest: None,
        }
    }
    let policy = Policy::default_v1();
    let request = witness(
        Source::Bytes {
            path: None,
            data: b"",
        },
        &policy,
    );
    assert!(request.dest.is_none());
}

#[test]
fn member_read_categories_preserve_the_source_baseline() {
    use MemberReadErrorKind::*;
    let categories = [
        NotFound,
        NotFile,
        LimitExceeded,
        PlatformLimit,
        AllocationFailed,
        SourceIo,
        IntegrityMismatch,
        IsolationUnavailable,
        WorkerFailed,
        TimedOut,
        DuplicatePath,
    ];
    for (expected, kind) in categories.into_iter().enumerate() {
        assert_eq!(kind as usize, expected, "{kind:?}");
    }
}

#[test]
fn gzip_profiles_preserve_the_source_baseline() {
    use sealr::TarGzipInterpretationProfile::*;
    let profiles = [
        UstarPortableV1,
        PaxPortableV1,
        GnuLongNamePortableV1,
        UstarPortableV2,
        PaxPortableV2,
        GnuLongNamePortableV2,
    ];
    for (expected, profile) in profiles.into_iter().enumerate() {
        assert_eq!(profile as usize, expected, "{profile:?}");
    }
}
