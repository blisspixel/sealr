//! Generic semantic execution adapter for the authenticated Linux worker.

use std::fs::File;
use std::io::{BufReader, Write};

use super::{
    InvocationBinding, PlanningDisposition, PlanningRecord, RequestedEffect, RetentionBinding,
    ValidatedPlanningRecord, decode_completion, decode_planning_binding,
    decode_planning_for_member_read_len, decode_planning_for_worker, encode_planning, parse_hex_32,
    retained_content,
};
use crate::apply::PlanningContext;
use crate::chunk_merkle;
use crate::findings::Finding;
use crate::ir::{ArchiveIR, MemberVerification};
use crate::materialize::StageWriteRoot;
use crate::outcome::{AdmissionStatus, InterpretationStatus, VerificationStatus, ViewCompleteness};
use crate::snapshot::SourceSnapshot;
use crate::verification::{PayloadPlan, verify_payload};
use crate::verified::{RetentionBuild, RetentionPlan};
use crate::zip as zip_ranges;

/// Operation selected by the authenticated supervisor protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationKind {
    Inspect,
    Materialize,
}

impl OperationKind {
    const fn requested_effect(self) -> RequestedEffect {
        match self {
            Self::Inspect => RequestedEffect::Inspect,
            Self::Materialize => RequestedEffect::Materialize,
        }
    }
}

enum ValidatedOperationInner {
    Inspect {
        planning: ValidatedPlanningRecord,
        snapshot: SourceSnapshot<'static>,
    },
    Materialize {
        planning: ValidatedPlanningRecord,
        snapshot: SourceSnapshot<'static>,
    },
}

/// A canonical supervisor-authored plan bound to the exact worker source.
pub struct ValidatedOperation {
    inner: ValidatedOperationInner,
}

enum ExecutedOperationInner {
    Inspect(super::executor::ExecutedInspectPlan<'static>),
    Materialize(super::executor::ExecutedMaterializePlan<'static>),
}

/// A completed worker execution that retains its plan and exact source until
/// the canonical outputs have been observed.
pub struct ExecutedOperation {
    inner: ExecutedOperationInner,
}

/// Bounded completion state observed inside the worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionEvidence {
    pub complete: bool,
    pub member_count: u64,
    pub verified_members: u64,
}

/// Bounded retained-content state observed inside the worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionEvidence {
    pub requested_paths: u64,
    pub retained_members: u64,
    pub retained_bytes: u64,
}

/// Supervisor-owned authority needed to bind one isolated member read.
#[derive(Clone, Copy, Debug)]
pub struct MemberReadAuthority<'a> {
    operation_id: [u8; 16],
    planning: &'a [u8],
    completion: &'a [u8],
}

impl<'a> MemberReadAuthority<'a> {
    pub fn new(operation_id: [u8; 16], planning: &'a [u8], completion: &'a [u8]) -> Self {
        Self {
            operation_id,
            planning,
            completion,
        }
    }
}

/// A canonical one-shot read bound to an exact source, plan, and completion.
pub struct ValidatedMemberRead {
    planning: ValidatedPlanningRecord,
    snapshot: SourceSnapshot<'static>,
    request: super::member_read::MemberReadRequest,
}

/// A canonical bounded batch read bound to exact touched source chunks, plan,
/// and completion.
pub struct ValidatedMemberBatchRead {
    planning: ValidatedPlanningRecord,
    snapshot: SourceSnapshot<'static>,
    request: super::member_read::MemberBatchReadRequest,
}

/// Exact evidence for one isolated member-read result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberReadEvidence {
    pub member_index: u64,
    pub actual_bytes: u64,
    pub retained_bytes: u64,
    pub actual_crc: u32,
}

/// Source-derived supervisor authority for one exact semantic completion.
pub struct AuthorizedExecution {
    pub(crate) interpretation: InterpretationStatus,
    pub(crate) admission: AdmissionStatus,
    pub(crate) verification: VerificationStatus,
    pub(crate) view_completeness: ViewCompleteness,
    pub(crate) ir: ArchiveIR,
    pub(crate) findings: Vec<Finding>,
    pub(crate) retention: RetentionBuild,
    evidence: CompletionEvidence,
    retention_evidence: RetentionEvidence,
}

impl AuthorizedExecution {
    pub fn archive_ir(&self) -> &ArchiveIR {
        &self.ir
    }

    pub fn completion_evidence(&self) -> CompletionEvidence {
        self.evidence
    }

    pub fn retention_evidence(&self) -> RetentionEvidence {
        self.retention_evidence
    }
}

/// Encode one already admitted, effect-independent plan for the authenticated
/// worker without reparsing or weakening the public planning result.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_ready_plan(
    snapshot: &SourceSnapshot<'_>,
    ir: &ArchiveIR,
    findings: &[Finding],
    context: &PlanningContext,
    operation_id: [u8; 16],
    kind: OperationKind,
    target_sha256: Option<[u8; 32]>,
    retention: Option<&RetentionPlan>,
) -> Result<Vec<u8>, String> {
    let controls = context.controls();
    let source_sha256 = parse_hex_32(
        snapshot
            .digest()
            .sha256()
            .ok_or_else(|| "supervised snapshot digest is unavailable".to_owned())?,
    )
    .ok_or_else(|| "supervised snapshot digest is not SHA-256".to_owned())?;
    let profile_sha256 = parse_hex_32(&context.profile().digest())
        .ok_or_else(|| "supervised profile digest is not SHA-256".to_owned())?;
    let policy_sha256 = parse_hex_32(context.policy_sha256())
        .ok_or_else(|| "supervised policy digest is not SHA-256".to_owned())?;
    let binding = InvocationBinding {
        operation_id,
        source_len: snapshot.len(),
        source_sha256,
        profile: context.profile(),
        profile_sha256,
        policy_id: context.policy_id().to_owned(),
        policy_sha256,
        budget: controls.budget,
        target: controls.target,
        consumer: controls.consumer,
        requested_effect: kind.requested_effect(),
        target_sha256,
        member_sync: controls.effect.member_sync,
        retention: RetentionBinding::from_plan(retention),
    };
    encode_planning(&PlanningRecord {
        binding,
        disposition: PlanningDisposition::ReadyForVerification,
        ir: Some(ir.clone()),
        findings: findings.to_vec(),
    })
    .map_err(debug_error)
}

/// Decode the sealed plan's bounded invocation binding, construct an exact
/// read-only snapshot from the transferred descriptor, and require the
/// protocol-selected operation to match the plan before execution.
pub fn validate_operation(
    source: File,
    source_len: u64,
    operation_id: [u8; 16],
    planning: &[u8],
    kind: OperationKind,
) -> Result<ValidatedOperation, String> {
    let binding = decode_planning_binding(planning).map_err(debug_error)?;
    if binding.source_len != source_len {
        return Err(format!(
            "source descriptor length {source_len} differs from plan length {}",
            binding.source_len
        ));
    }
    let snapshot = SourceSnapshot::from_worker_file(
        source,
        Some("authenticated-worker-source".to_owned()),
        source_len,
        binding.budget.max_archive_bytes,
    )
    .map_err(debug_error)?;
    let planning =
        decode_planning_for_worker(planning, operation_id, kind.requested_effect(), &snapshot)
            .map_err(debug_error)?;
    let inner = match kind {
        OperationKind::Inspect => ValidatedOperationInner::Inspect { planning, snapshot },
        OperationKind::Materialize => ValidatedOperationInner::Materialize { planning, snapshot },
    };
    Ok(ValidatedOperation { inner })
}

/// Replay an accepted plan against the supervisor's exact retained source and
/// require both worker outputs to equal the canonical source-derived bytes.
/// Only this result may shape public semantic state or authorize a stage audit.
pub fn authorize_execution(
    source: File,
    source_len: u64,
    operation_id: [u8; 16],
    planning: &[u8],
    completion: &[u8],
    retained_content_bytes: &[u8],
    kind: OperationKind,
) -> Result<AuthorizedExecution, String> {
    let binding = decode_planning_binding(planning).map_err(debug_error)?;
    if binding.source_len != source_len {
        return Err(format!(
            "source descriptor length {source_len} differs from plan length {}",
            binding.source_len
        ));
    }
    let snapshot = SourceSnapshot::from_worker_file(
        source,
        Some("supervisor-replay-source".to_owned()),
        source_len,
        binding.budget.max_archive_bytes,
    )
    .map_err(debug_error)?;
    let planning =
        decode_planning_for_worker(planning, operation_id, kind.requested_effect(), &snapshot)
            .map_err(debug_error)?;
    let replayed = match kind {
        OperationKind::Inspect => {
            let executed = planning
                .bind_inspect_execution(snapshot)
                .map_err(debug_error)?
                .execute()
                .map_err(debug_error)?;
            ExecutedOperation {
                inner: ExecutedOperationInner::Inspect(executed),
            }
        }
        OperationKind::Materialize => {
            let executed = planning
                .bind_materialize_replay(snapshot)
                .map_err(debug_error)?
                .execute()
                .map_err(debug_error)?;
            ExecutedOperation {
                inner: ExecutedOperationInner::Materialize(executed),
            }
        }
    };
    if replayed.completion() != completion {
        return Err(
            "worker completion differs from the supervisor's source-derived replay".to_owned(),
        );
    }
    if replayed.retained_content() != retained_content_bytes {
        return Err(
            "worker retained content differs from the supervisor's source-derived replay"
                .to_owned(),
        );
    }
    let proposal =
        decode_completion(replayed.completion(), replayed.planning()).map_err(debug_error)?;
    let (retention, retained_evidence) = retained_content::decode(
        replayed.planning(),
        replayed.completion(),
        replayed.retained_content(),
    )
    .map_err(debug_error)?;
    let evidence = completion_evidence(&proposal);
    Ok(AuthorizedExecution {
        interpretation: proposal.interpretation,
        admission: proposal.admission,
        verification: proposal.verification,
        view_completeness: proposal.view_completeness,
        ir: proposal.ir,
        findings: proposal.findings,
        retention,
        evidence,
        retention_evidence: RetentionEvidence {
            requested_paths: retained_evidence.requested_paths,
            retained_members: retained_evidence.retained_members,
            retained_bytes: retained_evidence.retained_bytes,
        },
    })
}

impl ValidatedOperation {
    /// Read the existing authority probe byte through the bound snapshot.
    pub fn source_probe(&self) -> Result<u8, String> {
        let snapshot = match &self.inner {
            ValidatedOperationInner::Inspect { snapshot, .. }
            | ValidatedOperationInner::Materialize { snapshot, .. } => snapshot,
        };
        let mut byte = [0_u8; 1];
        snapshot.read_exact_at(0, &mut byte).map_err(debug_error)?;
        Ok(byte[0])
    }

    /// Execute only the planned payload ranges. Inspect discards any optional
    /// conformance-stage descriptor. Materialization requires one stage root.
    pub fn execute(self, stage: Option<File>) -> Result<ExecutedOperation, String> {
        let inner = match self.inner {
            ValidatedOperationInner::Inspect { planning, snapshot } => {
                drop(stage);
                let executed = planning
                    .bind_inspect_execution(snapshot)
                    .map_err(debug_error)?
                    .execute()
                    .map_err(debug_error)?;
                ExecutedOperationInner::Inspect(executed)
            }
            ValidatedOperationInner::Materialize { planning, snapshot } => {
                let stage = stage.ok_or_else(|| {
                    "validated materialization operation lost its stage authority".to_owned()
                })?;
                let stage = StageWriteRoot::from_worker_file(stage).map_err(debug_error)?;
                let executed = planning
                    .bind_materialize_execution(snapshot, stage)
                    .map_err(debug_error)?
                    .execute()
                    .map_err(debug_error)?;
                ExecutedOperationInner::Materialize(executed)
            }
        };
        Ok(ExecutedOperation { inner })
    }
}

impl ExecutedOperation {
    fn planning(&self) -> &ValidatedPlanningRecord {
        match &self.inner {
            ExecutedOperationInner::Inspect(executed) => executed.planning(),
            ExecutedOperationInner::Materialize(executed) => executed.planning(),
        }
    }

    pub fn completion(&self) -> &[u8] {
        match &self.inner {
            ExecutedOperationInner::Inspect(executed) => executed.completion(),
            ExecutedOperationInner::Materialize(executed) => executed.completion(),
        }
    }

    pub fn retained_content(&self) -> &[u8] {
        match &self.inner {
            ExecutedOperationInner::Inspect(executed) => executed.retained_content(),
            ExecutedOperationInner::Materialize(executed) => executed.retained_content(),
        }
    }

    pub fn completion_evidence(&self) -> Result<CompletionEvidence, String> {
        let (planning, completion) = match &self.inner {
            ExecutedOperationInner::Inspect(executed) => {
                (executed.planning(), executed.completion())
            }
            ExecutedOperationInner::Materialize(executed) => {
                (executed.planning(), executed.completion())
            }
        };
        let proposal = decode_completion(completion, planning).map_err(debug_error)?;
        Ok(completion_evidence(&proposal))
    }

    pub fn retention_evidence(&self) -> Result<RetentionEvidence, String> {
        let (planning, completion, retained) = match &self.inner {
            ExecutedOperationInner::Inspect(executed) => (
                executed.planning(),
                executed.completion(),
                executed.retained_content(),
            ),
            ExecutedOperationInner::Materialize(executed) => (
                executed.planning(),
                executed.completion(),
                executed.retained_content(),
            ),
        };
        let evidence =
            retained_content::validate(planning, completion, retained).map_err(debug_error)?;
        Ok(RetentionEvidence {
            requested_paths: evidence.requested_paths,
            retained_members: evidence.retained_members,
            retained_bytes: evidence.retained_bytes,
        })
    }
}

/// Validate a sealed member-read plan against the worker's regular-file
/// descriptor without reading or hashing the whole archive.
pub fn validate_member_read_plan(
    source: &File,
    source_len: u64,
    operation_id: [u8; 16],
    planning: &[u8],
    kind: OperationKind,
) -> Result<(), String> {
    let metadata = source
        .metadata()
        .map_err(|error| format!("read worker source metadata: {error}"))?;
    if !metadata.is_file() {
        return Err("worker source descriptor is not a regular file".to_owned());
    }
    if metadata.len() != source_len {
        return Err(format!(
            "worker source length is {}; expected {source_len}",
            metadata.len()
        ));
    }
    decode_planning_for_member_read_len(
        planning,
        operation_id,
        Some(kind.requested_effect()),
        source_len,
    )
    .map_err(debug_error)?;
    Ok(())
}

/// Create one canonical caller-bounded chunk-bound request from the supervisor's
/// retained snapshot and verify only the touched 64 KiB chunks.
pub(crate) fn create_chunk_bound_member_read_request(
    snapshot: &SourceSnapshot<'_>,
    authority: MemberReadAuthority<'_>,
    read_operation_id: [u8; 16],
    canonical_path: &str,
    max_bytes: u64,
    prefix: bool,
) -> Result<(Vec<u8>, MemberReadEvidence), String> {
    let chunk_tree = snapshot
        .chunk_tree()
        .ok_or_else(|| "supervisor snapshot lacks a source chunk Merkle tree".to_owned())?;
    let planning = bind_member_read_plan_only(authority, snapshot.len())?;
    let kind = if prefix {
        super::member_read::MemberReadKind::Prefix
    } else {
        super::member_read::MemberReadKind::Full
    };
    let encoded = {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
        super::member_read::encode_chunk_bound(
            &planning,
            authority.completion,
            chunk_tree,
            read_operation_id,
            canonical_path,
            max_bytes,
            kind,
        )
        .map_err(debug_error)?
    };
    let decoded = super::member_read::decode_chunk_bound(
        &planning,
        authority.completion,
        &encoded,
        read_operation_id,
        kind,
    )
    .map_err(debug_error)?;
    {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::SourceHash);
        chunk_merkle::verify_snapshot_chunks(snapshot, &decoded.chunk_commitment.chunks)
            .map_err(debug_error)?;
    }
    Ok((encoded, member_read_evidence(&decoded.base)))
}

/// Validate a streamed chunk-bound member read against the supervisor's retained
/// snapshot chunk root and completion without re-hashing the complete archive.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_chunk_bound_member_read_stream_result(
    snapshot: &SourceSnapshot<'_>,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    prefix: bool,
    actual_bytes: u64,
    actual_crc: u32,
    actual_sha256: [u8; 32],
    retained_bytes: u64,
) -> Result<MemberReadEvidence, String> {
    let chunk_tree = snapshot
        .chunk_tree()
        .ok_or_else(|| "supervisor snapshot lacks a source chunk Merkle tree".to_owned())?;
    let planning = bind_member_read_plan_only(authority, snapshot.len())?;
    let kind = if prefix {
        super::member_read::MemberReadKind::Prefix
    } else {
        super::member_read::MemberReadKind::Full
    };
    let decoded = super::member_read::validate_chunk_bound_stream_result(
        &planning,
        authority.completion,
        request,
        read_operation_id,
        chunk_tree.root(),
        super::member_read::MemberReadStreamEvidence {
            actual_bytes,
            actual_crc,
            actual_sha256,
            retained_bytes,
        },
        kind,
    )
    .map_err(debug_error)?;
    Ok(member_read_evidence(&decoded.base))
}

/// Create one canonical chunk-bound batch read request from the supervisor's
/// retained snapshot and verify only the union of touched 64 KiB chunks.
pub(crate) fn create_member_batch_read_request(
    snapshot: &SourceSnapshot<'_>,
    authority: MemberReadAuthority<'_>,
    read_operation_id: [u8; 16],
    canonical_paths: &[&str],
    max_member_bytes: u64,
    max_total_bytes: u64,
) -> Result<(Vec<u8>, Vec<MemberReadEvidence>), String> {
    let chunk_tree = snapshot
        .chunk_tree()
        .ok_or_else(|| "supervisor snapshot lacks a source chunk Merkle tree".to_owned())?;
    let planning = bind_member_read_plan_only(authority, snapshot.len())?;
    let encoded = {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
        super::member_read::encode_batch(
            &planning,
            authority.completion,
            chunk_tree,
            read_operation_id,
            canonical_paths,
            max_member_bytes,
            max_total_bytes,
        )
        .map_err(debug_error)?
    };
    let decoded = super::member_read::decode_batch(
        &planning,
        authority.completion,
        &encoded,
        read_operation_id,
    )
    .map_err(debug_error)?;
    {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::SourceHash);
        chunk_merkle::verify_snapshot_chunks(snapshot, &decoded.chunk_commitment.chunks)
            .map_err(debug_error)?;
    }
    let evidence = decoded.items.iter().map(batch_item_evidence).collect();
    Ok((encoded, evidence))
}

/// Bind a canonical bounded batch-read request to the worker's exact source
/// descriptor after verifying only the committed touched 64 KiB source chunks.
pub fn validate_member_batch_read(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
) -> Result<ValidatedMemberBatchRead, String> {
    let planning = bind_member_read_plan_only(authority, source_len)?;
    let decoded = {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
        super::member_read::decode_batch(
            &planning,
            authority.completion,
            request,
            read_operation_id,
        )
        .map_err(debug_error)?
    };
    let snapshot = {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::SourceHash);
        SourceSnapshot::from_worker_file_chunks(
            source,
            Some("authenticated-member-read-source".to_owned()),
            source_len,
            planning.record.binding.budget.max_archive_bytes,
            &decoded.chunk_commitment.chunks,
        )
        .map_err(debug_error)?
    };
    Ok(ValidatedMemberBatchRead {
        planning,
        snapshot,
        request: decoded,
    })
}

/// Validate all streamed batch-read outputs against the supervisor's retained
/// snapshot chunk root, request, and completion without re-hashing the archive.
pub(crate) fn validate_member_batch_read_stream_results(
    snapshot: &SourceSnapshot<'_>,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    results: &[(u64, u32, [u8; 32])],
) -> Result<Vec<MemberReadEvidence>, String> {
    let chunk_tree = snapshot
        .chunk_tree()
        .ok_or_else(|| "supervisor snapshot lacks a source chunk Merkle tree".to_owned())?;
    let planning = bind_member_read_plan_only(authority, snapshot.len())?;
    let decoded = super::member_read::validate_batch_stream_results(
        &planning,
        authority.completion,
        request,
        read_operation_id,
        chunk_tree.root(),
        results,
    )
    .map_err(debug_error)?;
    Ok(decoded.items.iter().map(batch_item_evidence).collect())
}

/// Create one canonical caller-bounded request from an already authorized
/// plan and completion. No codec executes during this preflight.
pub fn create_member_read_request(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    read_operation_id: [u8; 16],
    canonical_path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let (planning, _snapshot) = bind_member_read_source(source, source_len, authority)?;
    #[cfg(feature = "__internal-phase-trace")]
    let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
    super::member_read::encode(
        &planning,
        authority.completion,
        read_operation_id,
        canonical_path,
        max_bytes,
    )
    .map_err(debug_error)
}

/// Create one canonical prefix request from an already authorized plan and
/// completion. The worker still emits and verifies the complete member while
/// the supervisor retains at most `prefix_cap` bytes.
pub fn create_member_prefix_read_request(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    read_operation_id: [u8; 16],
    canonical_path: &str,
    prefix_cap: u64,
) -> Result<Vec<u8>, String> {
    let (planning, _snapshot) = bind_member_read_source(source, source_len, authority)?;
    #[cfg(feature = "__internal-phase-trace")]
    let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
    super::member_read::encode_prefix(
        &planning,
        authority.completion,
        read_operation_id,
        canonical_path,
        prefix_cap,
    )
    .map_err(debug_error)
}

/// Bind a canonical request to the worker's exact source descriptor and the
/// supervisor-authorized original execution.
pub fn validate_member_read(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
) -> Result<ValidatedMemberRead, String> {
    validate_member_read_kind(
        source,
        source_len,
        authority,
        request,
        read_operation_id,
        super::member_read::MemberReadKind::Full,
    )
}

/// Bind a canonical prefix request to the worker's exact source descriptor and
/// the supervisor-authorized original execution.
pub fn validate_member_prefix_read(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
) -> Result<ValidatedMemberRead, String> {
    validate_member_read_kind(
        source,
        source_len,
        authority,
        request,
        read_operation_id,
        super::member_read::MemberReadKind::Prefix,
    )
}

fn validate_member_read_kind(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    kind: super::member_read::MemberReadKind,
) -> Result<ValidatedMemberRead, String> {
    if super::member_read::peek_chunk_bound_kind(request).is_some() {
        let planning = bind_member_read_plan_only(authority, source_len)?;
        let decoded = {
            #[cfg(feature = "__internal-phase-trace")]
            let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
            super::member_read::decode_chunk_bound(
                &planning,
                authority.completion,
                request,
                read_operation_id,
                kind,
            )
            .map_err(debug_error)?
        };
        let snapshot = {
            #[cfg(feature = "__internal-phase-trace")]
            let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::SourceHash);
            SourceSnapshot::from_worker_file_chunks(
                source,
                Some("authenticated-member-read-source".to_owned()),
                source_len,
                planning.record.binding.budget.max_archive_bytes,
                &decoded.chunk_commitment.chunks,
            )
            .map_err(debug_error)?
        };
        return Ok(ValidatedMemberRead {
            planning,
            snapshot,
            request: decoded.base,
        });
    }

    let (planning, snapshot) = bind_member_read_source(source, source_len, authority)?;
    #[cfg(feature = "__internal-phase-trace")]
    let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
    let request = match kind {
        super::member_read::MemberReadKind::Full => {
            super::member_read::decode(&planning, authority.completion, request, read_operation_id)
        }
        super::member_read::MemberReadKind::Prefix => super::member_read::decode_prefix(
            &planning,
            authority.completion,
            request,
            read_operation_id,
        ),
    }
    .map_err(debug_error)?;
    Ok(ValidatedMemberRead {
        planning,
        snapshot,
        request,
    })
}

/// Preflight a request before allocating output or spawning a one-shot worker.
pub fn validate_member_read_request(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
) -> Result<MemberReadEvidence, String> {
    validate_member_read_request_kind(
        source,
        source_len,
        authority,
        request,
        read_operation_id,
        super::member_read::MemberReadKind::Full,
    )
}

/// Preflight a prefix request before allocating output or spawning a one-shot
/// worker.
pub fn validate_member_prefix_read_request(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
) -> Result<MemberReadEvidence, String> {
    validate_member_read_request_kind(
        source,
        source_len,
        authority,
        request,
        read_operation_id,
        super::member_read::MemberReadKind::Prefix,
    )
}

fn validate_member_read_request_kind(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    kind: super::member_read::MemberReadKind,
) -> Result<MemberReadEvidence, String> {
    let (planning, _snapshot) = bind_member_read_source(source, source_len, authority)?;
    #[cfg(feature = "__internal-phase-trace")]
    let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
    let request = match kind {
        super::member_read::MemberReadKind::Full => {
            super::member_read::decode(&planning, authority.completion, request, read_operation_id)
        }
        super::member_read::MemberReadKind::Prefix => super::member_read::decode_prefix(
            &planning,
            authority.completion,
            request,
            read_operation_id,
        ),
    }
    .map_err(debug_error)?;
    Ok(member_read_evidence(&request))
}

/// Validate fully buffered worker output without executing a codec or parser.
pub fn validate_member_read_result(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    bytes: &[u8],
) -> Result<MemberReadEvidence, String> {
    let (planning, _snapshot) = bind_member_read_source(source, source_len, authority)?;
    let request = super::member_read::validate_result(
        &planning,
        authority.completion,
        request,
        read_operation_id,
        bytes,
    )
    .map_err(debug_error)?;
    Ok(member_read_evidence(&request))
}

/// Validate a completely streamed worker result without retaining the full
/// member in supervisor memory. The measured size, CRC32, SHA-256, and retained
/// prefix length must all agree with the exact request and completion.
#[allow(clippy::too_many_arguments)]
pub fn validate_member_read_stream_result(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    actual_bytes: u64,
    actual_crc: u32,
    actual_sha256: [u8; 32],
    retained_bytes: u64,
) -> Result<MemberReadEvidence, String> {
    validate_member_read_stream_result_kind(
        source,
        source_len,
        authority,
        request,
        read_operation_id,
        actual_bytes,
        actual_crc,
        actual_sha256,
        retained_bytes,
        super::member_read::MemberReadKind::Full,
    )
}

/// Validate a completely streamed prefix result against its exact prefix
/// request and complete authorized member evidence.
#[allow(clippy::too_many_arguments)]
pub fn validate_member_prefix_read_stream_result(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    actual_bytes: u64,
    actual_crc: u32,
    actual_sha256: [u8; 32],
    retained_bytes: u64,
) -> Result<MemberReadEvidence, String> {
    validate_member_read_stream_result_kind(
        source,
        source_len,
        authority,
        request,
        read_operation_id,
        actual_bytes,
        actual_crc,
        actual_sha256,
        retained_bytes,
        super::member_read::MemberReadKind::Prefix,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_member_read_stream_result_kind(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
    request: &[u8],
    read_operation_id: [u8; 16],
    actual_bytes: u64,
    actual_crc: u32,
    actual_sha256: [u8; 32],
    retained_bytes: u64,
    kind: super::member_read::MemberReadKind,
) -> Result<MemberReadEvidence, String> {
    let (planning, _snapshot) = bind_member_read_source(source, source_len, authority)?;
    let request = super::member_read::validate_stream_result(
        &planning,
        authority.completion,
        request,
        read_operation_id,
        super::member_read::MemberReadStreamEvidence {
            actual_bytes,
            actual_crc,
            actual_sha256,
            retained_bytes,
        },
        kind,
    )
    .map_err(debug_error)?;
    Ok(member_read_evidence(&request))
}

impl ValidatedMemberRead {
    /// Decode only the selected planned payload range into a backpressured
    /// output, then recheck complete authorized size, CRC32, and SHA-256.
    pub fn execute_into(self, output: &mut impl Write) -> Result<MemberReadEvidence, String> {
        execute_verified_member_into(
            &self.planning,
            &self.snapshot,
            self.request.member_index,
            &self.request.path,
            self.request.expected_size,
            self.request.retained_bytes(),
            self.request.expected_crc,
            self.request.expected_sha256,
            output,
        )
    }
}

impl ValidatedMemberBatchRead {
    pub fn len(&self) -> usize {
        self.request.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.request.items.is_empty()
    }

    pub fn member_evidence(&self, batch_index: usize) -> Option<MemberReadEvidence> {
        self.request.items.get(batch_index).map(batch_item_evidence)
    }

    pub fn execute_member_into(
        &self,
        batch_index: usize,
        output: &mut impl Write,
    ) -> Result<MemberReadEvidence, String> {
        let item = self
            .request
            .items
            .get(batch_index)
            .ok_or_else(|| "batch-read item index is out of range".to_owned())?;
        execute_verified_member_into(
            &self.planning,
            &self.snapshot,
            item.member_index,
            &item.path,
            item.expected_size,
            item.expected_size,
            item.expected_crc,
            item.expected_sha256,
            output,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_verified_member_into(
    planning: &ValidatedPlanningRecord,
    snapshot: &SourceSnapshot<'static>,
    member_index: usize,
    path: &str,
    expected_size: u64,
    retained_bytes: u64,
    expected_crc: u32,
    expected_sha256: [u8; 32],
    output: &mut impl Write,
) -> Result<MemberReadEvidence, String> {
    let planned = planning
        .record
        .ir
        .as_ref()
        .and_then(|ir| ir.members().get(member_index))
        .ok_or_else(|| "validated member-read index is absent from its plan".to_owned())?;
    if planned.canonical_path != path {
        return Err("validated member-read path drifted from its plan".to_owned());
    }
    let payload = zip_ranges::planned_payload_reader(snapshot, planned).map_err(debug_error)?;
    let payload = BufReader::with_capacity(64 * 1024, payload);
    let (actual, crc, sha256) = verify_payload(
        payload,
        PayloadPlan::from_ir(planned),
        planning.record.binding.budget,
        expected_size,
        output,
    )
    .map_err(debug_error)?;
    if actual != expected_size || crc != expected_crc || sha256 != expected_sha256 {
        return Err(
            "isolated member read disagrees with authorized completion evidence".to_owned(),
        );
    }
    Ok(MemberReadEvidence {
        member_index: member_index as u64,
        actual_bytes: actual,
        retained_bytes,
        actual_crc: crc,
    })
}

fn bind_member_read_plan_only(
    authority: MemberReadAuthority<'_>,
    source_len: u64,
) -> Result<ValidatedPlanningRecord, String> {
    #[cfg(feature = "__internal-phase-trace")]
    let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
    decode_planning_for_member_read_len(
        authority.planning,
        authority.operation_id,
        None,
        source_len,
    )
    .map_err(debug_error)
}

fn batch_item_evidence(item: &super::member_read::MemberBatchReadItem) -> MemberReadEvidence {
    MemberReadEvidence {
        member_index: item.member_index as u64,
        actual_bytes: item.expected_size,
        retained_bytes: item.expected_size,
        actual_crc: item.expected_crc,
    }
}

fn bind_member_read_source(
    source: File,
    source_len: u64,
    authority: MemberReadAuthority<'_>,
) -> Result<(ValidatedPlanningRecord, SourceSnapshot<'static>), String> {
    let binding = decode_planning_binding(authority.planning).map_err(debug_error)?;
    if binding.operation_id != authority.operation_id || binding.source_len != source_len {
        return Err("member-read authority differs from its planning binding".to_owned());
    }
    let snapshot = {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::SourceHash);
        SourceSnapshot::from_worker_file(
            source,
            Some("authenticated-member-read-source".to_owned()),
            source_len,
            binding.budget.max_archive_bytes,
        )
    }
    .map_err(debug_error)?;
    let planning = {
        #[cfg(feature = "__internal-phase-trace")]
        let _span = crate::phase_trace::Span::start(crate::phase_trace::Phase::PlanValidation);
        super::decode_planning(authority.planning, &binding, &snapshot)
    }
    .map_err(debug_error)?;
    Ok((planning, snapshot))
}

fn member_read_evidence(request: &super::member_read::MemberReadRequest) -> MemberReadEvidence {
    MemberReadEvidence {
        member_index: request.member_index as u64,
        actual_bytes: request.expected_size,
        retained_bytes: request.retained_bytes(),
        actual_crc: request.expected_crc,
    }
}

fn completion_evidence(proposal: &super::BoundCompletionProposal) -> CompletionEvidence {
    let verified_members = proposal
        .ir
        .members
        .iter()
        .filter(|member| matches!(member.verification, MemberVerification::Verified))
        .count() as u64;
    CompletionEvidence {
        complete: proposal.verification == VerificationStatus::Complete,
        member_count: proposal.ir.members.len() as u64,
        verified_members,
    }
}

fn debug_error(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::path::PathBuf;

    use sha2::{Digest, Sha256};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::apply::{PlanDecision, Source, plan_source};
    use crate::ir::ZipInterpretationProfile;
    use crate::policy::Policy;

    struct TempSource {
        path: PathBuf,
    }

    impl TempSource {
        fn create(bytes: &[u8]) -> Self {
            let mut random = [0_u8; 12];
            getrandom::fill(&mut random).unwrap();
            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("sealr-worker-runtime-{suffix}"));
            std::fs::write(&path, bytes).unwrap();
            Self { path }
        }

        fn open(&self) -> File {
            File::open(&self.path).unwrap()
        }
    }

    impl Drop for TempSource {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn source() -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .last_modified_time(zip::DateTime::default());
            writer.start_file("custom.txt", options).unwrap();
            writer.write_all(b"custom policy payload").unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn source_with_bad_crc() -> Vec<u8> {
        let mut bytes = source();
        for (signature, crc_offset) in [
            ([0x50, 0x4b, 0x03, 0x04], 14_usize),
            ([0x50, 0x4b, 0x01, 0x02], 16_usize),
        ] {
            let header = bytes
                .windows(signature.len())
                .position(|window| window == signature)
                .unwrap();
            bytes[header + crc_offset] ^= 1;
        }
        bytes
    }

    #[test]
    fn worker_uses_the_supervisor_plan_policy_profile_budget_and_retention() {
        let source = source();
        let mut policy = Policy::default_v1();
        policy.id = "sealr:test/custom-worker-policy".to_owned();
        policy.max_archive_bytes = source.len() as u64;
        policy.max_files = 1;
        policy.max_member_bytes = 21;
        policy.max_total_bytes = 21;
        policy.max_ratio = None;
        policy.max_path_depth = 1;
        policy.max_metadata_bytes = source.len() as u64;
        let context =
            PlanningContext::compile(&policy, ZipInterpretationProfile::StrictAsciiV1).unwrap();
        let request = Source::Bytes {
            path: Some("custom-worker.zip"),
            data: &source,
        };
        let ready = match plan_source(&request, context).unwrap() {
            PlanDecision::Ready(ready) => ready,
            PlanDecision::Terminal(terminal) => panic!("unexpected terminal plan: {terminal:?}"),
        };
        let (snapshot, ir, _payloads, findings, context) = ready.into_parts();
        let retention = RetentionPlan::new(21, 21).with_path("custom.txt").unwrap();
        let operation_id = [0x5a; 16];
        let planning = prepare_ready_plan(
            &snapshot,
            &ir,
            &findings,
            &context,
            operation_id,
            OperationKind::Inspect,
            None,
            Some(&retention),
        )
        .unwrap();
        let materialize_planning = prepare_ready_plan(
            &snapshot,
            &ir,
            &findings,
            &context,
            operation_id,
            OperationKind::Materialize,
            Some([0x54; 32]),
            Some(&retention),
        )
        .unwrap();
        let temp = TempSource::create(&source);

        let materialize_operation = validate_operation(
            temp.open(),
            source.len() as u64,
            operation_id,
            &materialize_planning,
            OperationKind::Materialize,
        )
        .unwrap();
        assert!(materialize_operation.execute(None).is_err());
        assert!(
            validate_operation(
                temp.open(),
                source.len() as u64,
                operation_id,
                &materialize_planning,
                OperationKind::Inspect,
            )
            .is_err()
        );

        let operation = validate_operation(
            temp.open(),
            source.len() as u64,
            operation_id,
            &planning,
            OperationKind::Inspect,
        )
        .unwrap();
        let executed = operation.execute(None).unwrap();
        assert_eq!(
            executed.completion_evidence().unwrap(),
            CompletionEvidence {
                complete: true,
                member_count: 1,
                verified_members: 1,
            }
        );
        assert_eq!(
            executed.retention_evidence().unwrap(),
            RetentionEvidence {
                requested_paths: 1,
                retained_members: 1,
                retained_bytes: 21,
            }
        );
        let authorized = authorize_execution(
            temp.open(),
            source.len() as u64,
            operation_id,
            &planning,
            executed.completion(),
            executed.retained_content(),
            OperationKind::Inspect,
        )
        .unwrap();
        assert_eq!(authorized.ir.profile(), "sealr.profile.zip.strict-ascii.v1");
        assert_eq!(authorized.completion_evidence().member_count, 1);
        assert_eq!(authorized.retention_evidence().retained_bytes, 21);
        assert!(matches!(
            authorized
                .retention
                .into_entries()
                .get("custom.txt"),
            Some(crate::verified::RetentionEntry::Retained(bytes))
                if bytes == b"custom policy payload"
        ));
        let mut altered_completion = executed.completion().to_vec();
        let last = altered_completion.len() - 1;
        altered_completion[last] ^= 1;
        assert!(
            authorize_execution(
                temp.open(),
                source.len() as u64,
                operation_id,
                &planning,
                &altered_completion,
                executed.retained_content(),
                OperationKind::Inspect,
            )
            .is_err()
        );
        let completion = executed.completion().to_vec();
        let read_operation_id = [0x7c; 16];
        let authority = MemberReadAuthority::new(operation_id, &planning, &completion);
        let request = create_member_read_request(
            temp.open(),
            source.len() as u64,
            authority,
            read_operation_id,
            "custom.txt",
            21,
        )
        .unwrap();
        assert_eq!(
            validate_member_read_request(
                temp.open(),
                source.len() as u64,
                authority,
                &request,
                read_operation_id,
            )
            .unwrap(),
            MemberReadEvidence {
                member_index: 0,
                actual_bytes: 21,
                retained_bytes: 21,
                actual_crc: crc32fast::hash(b"custom policy payload"),
            }
        );
        let read = validate_member_read(
            temp.open(),
            source.len() as u64,
            authority,
            &request,
            read_operation_id,
        )
        .unwrap();
        let mut output = Vec::new();
        let read_evidence = read.execute_into(&mut output).unwrap();
        assert_eq!(output, b"custom policy payload");
        assert_eq!(
            validate_member_read_result(
                temp.open(),
                source.len() as u64,
                authority,
                &request,
                read_operation_id,
                &output,
            )
            .unwrap(),
            read_evidence
        );

        let prefix_operation_id = [0x7d; 16];
        let prefix_request = create_member_prefix_read_request(
            temp.open(),
            source.len() as u64,
            authority,
            prefix_operation_id,
            "custom.txt",
            6,
        )
        .unwrap();
        let prefix_expected = validate_member_prefix_read_request(
            temp.open(),
            source.len() as u64,
            authority,
            &prefix_request,
            prefix_operation_id,
        )
        .unwrap();
        assert_eq!(
            prefix_expected,
            MemberReadEvidence {
                member_index: 0,
                actual_bytes: 21,
                retained_bytes: 6,
                actual_crc: crc32fast::hash(b"custom policy payload"),
            }
        );
        assert!(
            validate_member_read_request(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
            )
            .is_err()
        );
        assert!(
            validate_member_prefix_read_request(
                temp.open(),
                source.len() as u64,
                authority,
                &request,
                read_operation_id,
            )
            .is_err()
        );
        let zero_prefix_request = create_member_prefix_read_request(
            temp.open(),
            source.len() as u64,
            authority,
            [0x7e; 16],
            "custom.txt",
            0,
        )
        .unwrap();
        assert_eq!(
            validate_member_prefix_read_request(
                temp.open(),
                source.len() as u64,
                authority,
                &zero_prefix_request,
                [0x7e; 16],
            )
            .unwrap()
            .retained_bytes,
            0
        );
        let generous_prefix_request = create_member_prefix_read_request(
            temp.open(),
            source.len() as u64,
            authority,
            [0x7f; 16],
            "custom.txt",
            super::super::MAX_ISOLATED_READ_BYTES + 1,
        )
        .unwrap();
        assert_eq!(
            validate_member_prefix_read_request(
                temp.open(),
                source.len() as u64,
                authority,
                &generous_prefix_request,
                [0x7f; 16],
            )
            .unwrap()
            .retained_bytes,
            21
        );
        let mut unknown_prefix_kind = prefix_request.clone();
        unknown_prefix_kind[10] = 0xff;
        assert!(
            validate_member_prefix_read_request(
                temp.open(),
                source.len() as u64,
                authority,
                &unknown_prefix_kind,
                prefix_operation_id,
            )
            .is_err()
        );
        let prefix_read = validate_member_prefix_read(
            temp.open(),
            source.len() as u64,
            authority,
            &prefix_request,
            prefix_operation_id,
        )
        .unwrap();
        let mut prefix_stream = Vec::new();
        let prefix_evidence = prefix_read.execute_into(&mut prefix_stream).unwrap();
        assert_eq!(prefix_stream, b"custom policy payload");
        assert_eq!(prefix_evidence, prefix_expected);
        assert_eq!(
            validate_member_prefix_read_stream_result(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
                prefix_stream.len() as u64,
                crc32fast::hash(&prefix_stream),
                Sha256::digest(&prefix_stream).into(),
                6,
            )
            .unwrap(),
            prefix_evidence
        );
        assert!(
            validate_member_prefix_read_stream_result(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
                prefix_stream.len() as u64,
                crc32fast::hash(&prefix_stream),
                Sha256::digest(&prefix_stream).into(),
                5,
            )
            .is_err()
        );
        let mut corrupted_tail = prefix_stream.clone();
        corrupted_tail[12] ^= 1;
        assert!(
            validate_member_prefix_read_stream_result(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
                corrupted_tail.len() as u64,
                crc32fast::hash(&corrupted_tail),
                Sha256::digest(&corrupted_tail).into(),
                6,
            )
            .is_err()
        );
        assert!(
            validate_member_prefix_read_stream_result(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
                prefix_stream.len() as u64 - 1,
                crc32fast::hash(&prefix_stream),
                Sha256::digest(&prefix_stream).into(),
                6,
            )
            .is_err()
        );
        assert!(
            validate_member_prefix_read_stream_result(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
                prefix_stream.len() as u64,
                crc32fast::hash(&prefix_stream) ^ 1,
                Sha256::digest(&prefix_stream).into(),
                6,
            )
            .is_err()
        );
        let mut wrong_sha256: [u8; 32] = Sha256::digest(&prefix_stream).into();
        wrong_sha256[0] ^= 1;
        assert!(
            validate_member_prefix_read_stream_result(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
                prefix_stream.len() as u64,
                crc32fast::hash(&prefix_stream),
                wrong_sha256,
                6,
            )
            .is_err()
        );
        assert!(
            validate_member_read_result(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_request,
                prefix_operation_id,
                &prefix_stream[..6],
            )
            .is_err()
        );
        assert!(
            validate_operation(
                temp.open(),
                source.len() as u64,
                operation_id,
                &planning,
                OperationKind::Materialize,
            )
            .is_err()
        );
        assert!(
            validate_operation(
                temp.open(),
                source.len() as u64,
                [0x6b; 16],
                &planning,
                OperationKind::Inspect,
            )
            .is_err()
        );
    }

    #[test]
    fn worker_returns_a_source_authorized_stopped_completion() {
        let source = source_with_bad_crc();
        let policy = Policy::default_v1();
        let context =
            PlanningContext::compile(&policy, ZipInterpretationProfile::StrictAsciiV2).unwrap();
        let request = Source::Bytes {
            path: Some("stopped-worker.zip"),
            data: &source,
        };
        let ready = match plan_source(&request, context).unwrap() {
            PlanDecision::Ready(ready) => ready,
            PlanDecision::Terminal(terminal) => panic!("unexpected terminal plan: {terminal:?}"),
        };
        let (snapshot, ir, _payloads, findings, context) = ready.into_parts();
        let operation_id = [0x8d; 16];
        let planning = prepare_ready_plan(
            &snapshot,
            &ir,
            &findings,
            &context,
            operation_id,
            OperationKind::Inspect,
            None,
            None,
        )
        .unwrap();
        let temp = TempSource::create(&source);
        let executed = validate_operation(
            temp.open(),
            source.len() as u64,
            operation_id,
            &planning,
            OperationKind::Inspect,
        )
        .unwrap()
        .execute(None)
        .unwrap();
        assert_eq!(
            executed.completion_evidence().unwrap(),
            CompletionEvidence {
                complete: false,
                member_count: 1,
                verified_members: 0,
            }
        );
        let authorized = authorize_execution(
            temp.open(),
            source.len() as u64,
            operation_id,
            &planning,
            executed.completion(),
            executed.retained_content(),
            OperationKind::Inspect,
        )
        .unwrap();
        assert!(matches!(
            authorized.verification,
            VerificationStatus::Partial {
                verified_members: 0,
                pending_members: 1,
            }
        ));
        assert_eq!(
            authorized.findings.last().map(|finding| finding.code),
            Some(crate::FindingCode::CrcMismatch)
        );
    }

    fn multi_member_wide_zip(member_count: usize, pad_len: usize) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .last_modified_time(zip::DateTime::default());
            for index in 0..member_count {
                writer
                    .start_file(format!("m{index:02}.bin"), options)
                    .unwrap();
                let payload = format!("member-{index}-payload-");
                writer.write_all(payload.as_bytes()).unwrap();
            }
            if pad_len > 0 {
                writer
                    .start_file(
                        "pad.bin",
                        SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                    )
                    .unwrap();
                writer.write_all(&vec![0xA5_u8; pad_len]).unwrap();
            }
            writer.start_file("empty.txt", options).unwrap();
            writer.add_directory("dir/", options).unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn chunk_bound_single_and_prefix_reads_detect_touched_chunk_tampering() {
        let source = multi_member_wide_zip(3, crate::chunk_merkle::SOURCE_CHUNK_BYTES * 3);
        let policy = Policy::default_v1();
        let context =
            PlanningContext::compile(&policy, ZipInterpretationProfile::StrictAsciiV2).unwrap();
        let request = Source::Bytes {
            path: Some("wide.zip"),
            data: &source,
        };
        let ready = match plan_source(&request, context).unwrap() {
            PlanDecision::Ready(ready) => ready,
            PlanDecision::Terminal(terminal) => panic!("unexpected terminal plan: {terminal:?}"),
        };
        let (snapshot, ir, _payloads, findings, context) = ready.into_parts();
        let operation_id = [0x91; 16];
        let planning = prepare_ready_plan(
            &snapshot,
            &ir,
            &findings,
            &context,
            operation_id,
            OperationKind::Inspect,
            None,
            None,
        )
        .unwrap();
        let temp = TempSource::create(&source);
        validate_member_read_plan(
            &temp.open(),
            source.len() as u64,
            operation_id,
            &planning,
            OperationKind::Inspect,
        )
        .unwrap();
        let executed = validate_operation(
            temp.open(),
            source.len() as u64,
            operation_id,
            &planning,
            OperationKind::Inspect,
        )
        .unwrap()
        .execute(None)
        .unwrap();
        let completion = executed.completion().to_vec();
        let authority = MemberReadAuthority::new(operation_id, &planning, &completion);

        let full_id = [0x92; 16];
        let (full_req, full_ev) = create_chunk_bound_member_read_request(
            &snapshot, authority, full_id, "m01.bin", 1024, false,
        )
        .unwrap();
        assert!(
            create_chunk_bound_member_read_request(
                &snapshot,
                authority,
                full_id,
                "m01.bin",
                full_ev.actual_bytes - 1,
                false,
            )
            .is_err()
        );
        let validated_full = validate_member_read(
            temp.open(),
            source.len() as u64,
            authority,
            &full_req,
            full_id,
        )
        .unwrap();
        let mut out = Vec::new();
        let ev = validated_full.execute_into(&mut out).unwrap();
        assert_eq!(out, b"member-1-payload-");
        assert_eq!(ev, full_ev);
        validate_chunk_bound_member_read_stream_result(
            &snapshot,
            authority,
            &full_req,
            full_id,
            false,
            out.len() as u64,
            crc32fast::hash(&out),
            Sha256::digest(&out).into(),
            out.len() as u64,
        )
        .unwrap();

        // Prefix request cross-kind must fail against full validator and succeed against prefix.
        let prefix_id = [0x93; 16];
        let (prefix_req, prefix_ev) = create_chunk_bound_member_read_request(
            &snapshot, authority, prefix_id, "m01.bin", 6, true,
        )
        .unwrap();
        assert_eq!(prefix_ev.retained_bytes, 6);
        assert!(
            validate_member_read(
                temp.open(),
                source.len() as u64,
                authority,
                &prefix_req,
                prefix_id,
            )
            .is_err()
        );
        let validated_prefix = validate_member_prefix_read(
            temp.open(),
            source.len() as u64,
            authority,
            &prefix_req,
            prefix_id,
        )
        .unwrap();
        let mut prefix_stream = Vec::new();
        validated_prefix.execute_into(&mut prefix_stream).unwrap();
        assert!(
            validate_chunk_bound_member_read_stream_result(
                &snapshot,
                authority,
                &prefix_req,
                prefix_id,
                true,
                prefix_stream.len() as u64,
                crc32fast::hash(&prefix_stream),
                Sha256::digest(&prefix_stream).into(),
                5,
            )
            .is_err()
        );

        // Zero-byte member still binds chunk 0 cleanly.
        let empty_id = [0x94; 16];
        let (empty_req, empty_ev) = create_chunk_bound_member_read_request(
            &snapshot,
            authority,
            empty_id,
            "empty.txt",
            0,
            false,
        )
        .unwrap();
        assert_eq!(empty_ev.actual_bytes, 0);
        let mut empty_out = Vec::new();
        validate_member_read(
            temp.open(),
            source.len() as u64,
            authority,
            &empty_req,
            empty_id,
        )
        .unwrap()
        .execute_into(&mut empty_out)
        .unwrap();
        assert!(empty_out.is_empty());

        // Mutating an untouched chunk of pad.bin still permits reading m01.bin.
        let pad_offset = ir
            .members()
            .iter()
            .find(|m| m.canonical_path == "pad.bin")
            .unwrap()
            .zip_evidence()
            .unwrap()
            .source_ranges
            .compressed_payload
            .offset as usize;
        let untouched_chunk_offset =
            ((pad_offset / crate::SOURCE_CHUNK_BYTES) + 2) * crate::SOURCE_CHUNK_BYTES + 13;
        let mut untouched_mut = source.clone();
        untouched_mut[untouched_chunk_offset] ^= 0xff;
        let untouched_file = TempSource::create(&untouched_mut);
        let mut out_untouched = Vec::new();
        validate_member_read(
            untouched_file.open(),
            untouched_mut.len() as u64,
            authority,
            &full_req,
            full_id,
        )
        .unwrap()
        .execute_into(&mut out_untouched)
        .unwrap();
        assert_eq!(out_untouched, b"member-1-payload-");

        // Mutating 1 byte inside m01.bin's touched chunk fails before execution.
        let touched_offset = ir
            .members()
            .iter()
            .find(|m| m.canonical_path == "m01.bin")
            .unwrap()
            .zip_evidence()
            .unwrap()
            .source_ranges
            .compressed_payload
            .offset as usize;
        let mut touched_mut = source.clone();
        touched_mut[touched_offset] ^= 1;
        let touched_file = TempSource::create(&touched_mut);
        assert!(
            validate_member_read(
                touched_file.open(),
                touched_mut.len() as u64,
                authority,
                &full_req,
                full_id,
            )
            .is_err()
        );

        // Wrong snapshot chunk root fails stream validation.
        let mut other_bytes = source;
        other_bytes[0] ^= 1;
        let wrong_snap = SourceSnapshot::owned(None, other_bytes);
        assert!(
            validate_chunk_bound_member_read_stream_result(
                &wrong_snap,
                authority,
                &full_req,
                full_id,
                false,
                out.len() as u64,
                crc32fast::hash(&out),
                Sha256::digest(&out).into(),
                out.len() as u64,
            )
            .is_err()
        );
    }

    #[test]
    fn batch_member_reads_bind_chunks_and_enforce_limits_and_order() {
        let source = multi_member_wide_zip(65, crate::chunk_merkle::SOURCE_CHUNK_BYTES * 2);
        let policy = Policy::default_v1();
        let context =
            PlanningContext::compile(&policy, ZipInterpretationProfile::StrictAsciiV2).unwrap();
        let request = Source::Bytes {
            path: Some("batch65.zip"),
            data: &source,
        };
        let ready = match plan_source(&request, context).unwrap() {
            PlanDecision::Ready(ready) => ready,
            PlanDecision::Terminal(terminal) => panic!("unexpected terminal plan: {terminal:?}"),
        };
        let (snapshot, ir, _payloads, findings, context) = ready.into_parts();
        let operation_id = [0xa1; 16];
        let planning = prepare_ready_plan(
            &snapshot,
            &ir,
            &findings,
            &context,
            operation_id,
            OperationKind::Inspect,
            None,
            None,
        )
        .unwrap();
        let temp = TempSource::create(&source);
        let executed = validate_operation(
            temp.open(),
            source.len() as u64,
            operation_id,
            &planning,
            OperationKind::Inspect,
        )
        .unwrap()
        .execute(None)
        .unwrap();
        let completion = executed.completion().to_vec();
        let authority = MemberReadAuthority::new(operation_id, &planning, &completion);

        let batch_op = [0xa2; 16];
        let owned_paths: Vec<String> = (0..64).rev().map(|i| format!("m{i:02}.bin")).collect();
        let batch_paths: Vec<&str> = owned_paths.iter().map(String::as_str).collect();
        let (batch_req, expected) = create_member_batch_read_request(
            &snapshot,
            authority,
            batch_op,
            &batch_paths,
            1024,
            1024 * 64,
        )
        .unwrap();
        assert_eq!(expected.len(), 64);

        let validated = validate_member_batch_read(
            temp.open(),
            source.len() as u64,
            authority,
            &batch_req,
            batch_op,
        )
        .unwrap();
        assert_eq!(validated.len(), 64);

        let mut results = Vec::with_capacity(64);
        for (pos, path) in batch_paths.iter().enumerate() {
            let mut out = Vec::new();
            let ev = validated.execute_member_into(pos, &mut out).unwrap();
            let expected_idx = 63 - pos;
            assert_eq!(out, format!("member-{expected_idx}-payload-").as_bytes());
            assert_eq!(ev, expected[pos]);
            assert_eq!(path, &owned_paths[pos]);
            results.push((
                out.len() as u64,
                crc32fast::hash(&out),
                Sha256::digest(&out).into(),
            ));
        }
        validate_member_batch_read_stream_results(
            &snapshot, authority, &batch_req, batch_op, &results,
        )
        .unwrap();

        // Tampering any one stream result must fail batch verification.
        let mut tampered_results = results;
        tampered_results[3].1 ^= 1;
        assert!(
            validate_member_batch_read_stream_results(
                &snapshot,
                authority,
                &batch_req,
                batch_op,
                &tampered_results,
            )
            .is_err()
        );

        // Reject 0, 65, duplicate, directory, missing, and over-ceiling requests.
        assert!(
            create_member_batch_read_request(&snapshot, authority, batch_op, &[], 1024, 1024)
                .is_err()
        );
        let too_many_owned: Vec<String> = (0..65).map(|i| format!("m{i:02}.bin")).collect();
        let too_many: Vec<&str> = too_many_owned.iter().map(String::as_str).collect();
        assert!(
            create_member_batch_read_request(
                &snapshot,
                authority,
                batch_op,
                &too_many,
                1024,
                1024 * 65,
            )
            .is_err()
        );
        assert!(
            create_member_batch_read_request(
                &snapshot,
                authority,
                batch_op,
                &["m00.bin", "m00.bin"],
                1024,
                1024,
            )
            .is_err()
        );
        assert!(
            create_member_batch_read_request(
                &snapshot,
                authority,
                batch_op,
                &["m00.bin", "dir"],
                1024,
                1024,
            )
            .is_err()
        );
        assert!(
            create_member_batch_read_request(
                &snapshot,
                authority,
                batch_op,
                &["m00.bin", "missing.bin"],
                1024,
                1024,
            )
            .is_err()
        );
        assert!(
            create_member_batch_read_request(
                &snapshot,
                authority,
                batch_op,
                &["m00.bin", "m01.bin"],
                1024,
                super::super::MAX_ISOLATED_READ_BYTES + 1,
            )
            .is_err()
        );
    }
}
