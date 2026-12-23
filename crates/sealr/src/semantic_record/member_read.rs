//! Canonical isolated member-read and bounded batch-read requests for the
//! supervised worker boundary.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use super::{
    Cursor, Encoder, HEADER_BYTES, KIND_MEMBER_BATCH_READ_REQUEST,
    KIND_MEMBER_PREFIX_READ_CHUNK_BOUND_REQUEST, KIND_MEMBER_PREFIX_READ_REQUEST,
    KIND_MEMBER_READ_CHUNK_BOUND_REQUEST, KIND_MEMBER_READ_REQUEST, MAGIC, MAX_BATCH_READ_MEMBERS,
    MAX_CHUNK_BINDING_CHUNKS, MAX_CHUNK_PROOF_SIBLINGS, MAX_ISOLATED_READ_BYTES, MAX_NAME_BYTES,
    RecordError, RecordErrorKind, ValidatedPlanningRecord, components_equal_path,
    decode_completion, validate_jailed_name,
};
use crate::chunk_merkle::{
    ChunkMerkleProof, SOURCE_CHUNK_BYTES, SourceChunkTree, touched_chunks_for_ranges,
};
use crate::ir::{ArchiveIR, ByteRange, IrMember, MemberKind, MemberVerification};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MemberReadKind {
    Full,
    Prefix,
}

impl MemberReadKind {
    fn record_kind(self) -> u8 {
        match self {
            Self::Full => KIND_MEMBER_READ_REQUEST,
            Self::Prefix => KIND_MEMBER_PREFIX_READ_REQUEST,
        }
    }

    fn chunk_bound_record_kind(self) -> u8 {
        match self {
            Self::Full => KIND_MEMBER_READ_CHUNK_BOUND_REQUEST,
            Self::Prefix => KIND_MEMBER_PREFIX_READ_CHUNK_BOUND_REQUEST,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct MemberReadRequest {
    pub(super) read_operation_id: [u8; 16],
    pub(super) path: String,
    pub(super) max_bytes: u64,
    pub(super) kind: MemberReadKind,
    pub(super) member_index: usize,
    pub(super) expected_size: u64,
    pub(super) expected_crc: u32,
    pub(super) expected_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ChunkCommitment {
    pub(super) source_chunk_root: [u8; 32],
    pub(super) chunks: Vec<(u32, [u8; 32])>,
    pub(super) proof: ChunkMerkleProof,
}

#[derive(Clone, Debug)]
pub(super) struct ChunkBoundMemberReadRequest {
    pub(super) base: MemberReadRequest,
    pub(super) chunk_commitment: ChunkCommitment,
}

#[derive(Clone, Debug)]
pub(super) struct MemberBatchReadItem {
    pub(super) path: String,
    pub(super) member_index: usize,
    pub(super) expected_size: u64,
    pub(super) expected_crc: u32,
    pub(super) expected_sha256: [u8; 32],
}

#[derive(Clone, Debug)]
pub(super) struct MemberBatchReadRequest {
    pub(super) read_operation_id: [u8; 16],
    pub(super) max_member_bytes: u64,
    pub(super) max_total_bytes: u64,
    pub(super) items: Vec<MemberBatchReadItem>,
    pub(super) chunk_commitment: ChunkCommitment,
}

pub(super) struct MemberReadStreamEvidence {
    pub(super) actual_bytes: u64,
    pub(super) actual_crc: u32,
    pub(super) actual_sha256: [u8; 32],
    pub(super) retained_bytes: u64,
}

pub(super) fn peek_chunk_bound_kind(input: &[u8]) -> Option<MemberReadKind> {
    if input.len() < HEADER_BYTES || input[..8] != MAGIC {
        return None;
    }
    match input[10] {
        KIND_MEMBER_READ_CHUNK_BOUND_REQUEST => Some(MemberReadKind::Full),
        KIND_MEMBER_PREFIX_READ_CHUNK_BOUND_REQUEST => Some(MemberReadKind::Prefix),
        _ => None,
    }
}

pub(super) fn encode(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    read_operation_id: [u8; 16],
    path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, RecordError> {
    encode_kind(
        planning,
        completion,
        read_operation_id,
        path,
        max_bytes,
        MemberReadKind::Full,
    )
}

pub(super) fn encode_prefix(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    read_operation_id: [u8; 16],
    path: &str,
    prefix_cap: u64,
) -> Result<Vec<u8>, RecordError> {
    encode_kind(
        planning,
        completion,
        read_operation_id,
        path,
        prefix_cap,
        MemberReadKind::Prefix,
    )
}

pub(super) fn encode_chunk_bound(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    chunk_tree: &SourceChunkTree,
    read_operation_id: [u8; 16],
    path: &str,
    max_bytes: u64,
    kind: MemberReadKind,
) -> Result<Vec<u8>, RecordError> {
    if chunk_tree.source_len() != planning.record.binding.source_len {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "source chunk tree length does not match the accepted plan",
        ));
    }
    let proposal = decode_completion(completion, planning)?;
    let (member_index, member) = selected_member(&proposal.ir, path, max_bytes, kind)?;
    let payload_range = member_payload_range(member)?;
    let commitment = ChunkCommitment::build(chunk_tree, &[payload_range])?;
    let mut encoder = Encoder::new(kind.chunk_bound_record_kind());
    encode_authority_prefix(&mut encoder, planning, completion, read_operation_id)?;
    encode_single_member_fields(&mut encoder, member_index, max_bytes, path)?;
    commitment.encode(&mut encoder)?;
    let encoded = encoder.finish()?;
    decode_chunk_bound(planning, completion, &encoded, read_operation_id, kind)?;
    Ok(encoded)
}

pub(super) fn encode_batch(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    chunk_tree: &SourceChunkTree,
    read_operation_id: [u8; 16],
    paths: &[&str],
    max_member_bytes: u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, RecordError> {
    if chunk_tree.source_len() != planning.record.binding.source_len {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "source chunk tree length does not match the accepted plan",
        ));
    }
    validate_batch_bounds(paths.len(), max_total_bytes)?;
    let proposal = decode_completion(completion, planning)?;
    let mut seen_paths = BTreeSet::new();
    let mut seen_indices = BTreeSet::new();
    let mut selected = Vec::new();
    selected.try_reserve_exact(paths.len()).map_err(|_| {
        RecordError::new(
            RecordErrorKind::AllocationFailed,
            0,
            "bounded batch-read selection allocation failed",
        )
    })?;
    let mut ranges = Vec::new();
    ranges.try_reserve_exact(paths.len()).map_err(|_| {
        RecordError::new(
            RecordErrorKind::AllocationFailed,
            0,
            "bounded batch-read range allocation failed",
        )
    })?;
    let mut total_expected = 0_u64;
    for &path in paths {
        if !seen_paths.insert(path) {
            return Err(RecordError::new(
                RecordErrorKind::NonCanonicalOrder,
                0,
                "batch-read paths contain a duplicate member",
            ));
        }
        let (member_index, member) =
            selected_member(&proposal.ir, path, max_member_bytes, MemberReadKind::Full)?;
        if !seen_indices.insert(member_index) {
            return Err(RecordError::new(
                RecordErrorKind::BindingMismatch,
                0,
                "batch-read indices contain a duplicate member",
            ));
        }
        let expected_size = member.actual_uncomp_size.ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "verified member lacks an actual size",
            )
        })?;
        total_expected = total_expected.checked_add(expected_size).ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::IntegerOverflow,
                0,
                "batch-read byte total overflowed",
            )
        })?;
        if total_expected > max_total_bytes || total_expected > MAX_ISOLATED_READ_BYTES {
            return Err(RecordError::new(
                RecordErrorKind::LimitExceeded,
                0,
                "batch-read total exceeds caller or isolated backend ceiling",
            ));
        }
        ranges.push(member_payload_range(member)?);
        selected.push((member_index, path));
    }

    let commitment = ChunkCommitment::build(chunk_tree, &ranges)?;
    let mut encoder = Encoder::new(KIND_MEMBER_BATCH_READ_REQUEST);
    encode_authority_prefix(&mut encoder, planning, completion, read_operation_id)?;
    encoder.u64(max_member_bytes);
    encoder.u64(max_total_bytes);
    encoder.u32(u32::try_from(selected.len()).map_err(|_| {
        RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "batch-read item count exceeds request integer limit",
        )
    })?);
    encoder.u32(0);
    for (member_index, path) in selected {
        encoder.u32(u32::try_from(member_index).map_err(|_| {
            RecordError::new(
                RecordErrorKind::LimitExceeded,
                0,
                "member-read index exceeds the request integer limit",
            )
        })?);
        encoder.u32(0);
        encoder.string(path)?;
    }
    commitment.encode(&mut encoder)?;
    let encoded = encoder.finish()?;
    decode_batch(planning, completion, &encoded, read_operation_id)?;
    Ok(encoded)
}

fn encode_kind(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    read_operation_id: [u8; 16],
    path: &str,
    max_bytes: u64,
    kind: MemberReadKind,
) -> Result<Vec<u8>, RecordError> {
    let proposal = decode_completion(completion, planning)?;
    let (member_index, _) = selected_member(&proposal.ir, path, max_bytes, kind)?;
    let mut encoder = Encoder::new(kind.record_kind());
    encode_authority_prefix(&mut encoder, planning, completion, read_operation_id)?;
    encode_single_member_fields(&mut encoder, member_index, max_bytes, path)?;
    let encoded = encoder.finish()?;
    decode_kind(planning, completion, &encoded, read_operation_id, kind)?;
    Ok(encoded)
}

fn encode_authority_prefix(
    encoder: &mut Encoder,
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    read_operation_id: [u8; 16],
) -> Result<(), RecordError> {
    if read_operation_id == [0; 16] {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "member-read operation ID is zero",
        ));
    }
    encoder.fixed(&read_operation_id);
    encoder.fixed(&planning.record.binding.operation_id);
    encoder.fixed(&planning.request_id);
    encoder.fixed(&planning.plan_id);
    let completion_sha256: [u8; 32] = Sha256::digest(completion).into();
    encoder.fixed(&completion_sha256);
    Ok(())
}

fn encode_single_member_fields(
    encoder: &mut Encoder,
    member_index: usize,
    max_bytes: u64,
    path: &str,
) -> Result<(), RecordError> {
    encoder.u32(u32::try_from(member_index).map_err(|_| {
        RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "member-read index exceeds the request integer limit",
        )
    })?);
    encoder.u32(0);
    encoder.u64(max_bytes);
    encoder.string(path)?;
    Ok(())
}

pub(super) fn decode(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    input: &[u8],
    expected_read_operation_id: [u8; 16],
) -> Result<MemberReadRequest, RecordError> {
    decode_kind(
        planning,
        completion,
        input,
        expected_read_operation_id,
        MemberReadKind::Full,
    )
}

pub(super) fn decode_prefix(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    input: &[u8],
    expected_read_operation_id: [u8; 16],
) -> Result<MemberReadRequest, RecordError> {
    decode_kind(
        planning,
        completion,
        input,
        expected_read_operation_id,
        MemberReadKind::Prefix,
    )
}

fn decode_kind(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    input: &[u8],
    expected_read_operation_id: [u8; 16],
    kind: MemberReadKind,
) -> Result<MemberReadRequest, RecordError> {
    let proposal = decode_completion(completion, planning)?;
    let mut cursor = Cursor::frame(input, kind.record_kind())?;
    let read_operation_id = decode_authority_prefix(
        &mut cursor,
        planning,
        completion,
        expected_read_operation_id,
    )?;
    let (request, _) =
        decode_single_member_fields(&mut cursor, &proposal.ir, read_operation_id, kind)?;
    cursor.finish()?;
    Ok(request)
}

pub(super) fn decode_chunk_bound(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    input: &[u8],
    expected_read_operation_id: [u8; 16],
    kind: MemberReadKind,
) -> Result<ChunkBoundMemberReadRequest, RecordError> {
    let proposal = decode_completion(completion, planning)?;
    let mut cursor = Cursor::frame(input, kind.chunk_bound_record_kind())?;
    let read_operation_id = decode_authority_prefix(
        &mut cursor,
        planning,
        completion,
        expected_read_operation_id,
    )?;
    let (base, payload_range) =
        decode_single_member_fields(&mut cursor, &proposal.ir, read_operation_id, kind)?;
    let chunk_commitment = ChunkCommitment::decode_and_verify(
        &mut cursor,
        planning.record.binding.source_len,
        &[payload_range],
    )?;
    cursor.finish()?;
    Ok(ChunkBoundMemberReadRequest {
        base,
        chunk_commitment,
    })
}

pub(super) fn decode_batch(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    input: &[u8],
    expected_read_operation_id: [u8; 16],
) -> Result<MemberBatchReadRequest, RecordError> {
    let proposal = decode_completion(completion, planning)?;
    let mut cursor = Cursor::frame(input, KIND_MEMBER_BATCH_READ_REQUEST)?;
    let read_operation_id = decode_authority_prefix(
        &mut cursor,
        planning,
        completion,
        expected_read_operation_id,
    )?;
    let max_member_bytes = cursor.u64()?;
    let max_total_bytes = cursor.u64()?;
    let item_count = cursor.u32()? as usize;
    if cursor.u32()? != 0 {
        return Err(RecordError::new(
            RecordErrorKind::ReservedNonZero,
            cursor.offset().saturating_sub(4),
            "batch-read request reserved field is nonzero",
        ));
    }
    validate_batch_bounds(item_count, max_total_bytes)?;
    // Minimum per-item encoding: u32 index + u32 reserved + u32 str_len + 1 path byte = 13 bytes.
    let min_bytes = item_count.saturating_mul(13);
    if cursor.remaining() < min_bytes {
        return Err(RecordError::new(
            RecordErrorKind::Truncated,
            cursor.offset(),
            "batch-read items are truncated before reservation",
        ));
    }

    let mut items = Vec::new();
    items.try_reserve_exact(item_count).map_err(|_| {
        RecordError::new(
            RecordErrorKind::AllocationFailed,
            cursor.offset(),
            "batch-read item allocation failed",
        )
    })?;
    let mut ranges = Vec::new();
    ranges.try_reserve_exact(item_count).map_err(|_| {
        RecordError::new(
            RecordErrorKind::AllocationFailed,
            cursor.offset(),
            "batch-read range allocation failed",
        )
    })?;
    let mut seen_paths = BTreeSet::new();
    let mut seen_indices = BTreeSet::new();
    let mut total_expected = 0_u64;

    for _ in 0..item_count {
        let member_index = cursor.u32()? as usize;
        if cursor.u32()? != 0 {
            return Err(RecordError::new(
                RecordErrorKind::ReservedNonZero,
                cursor.offset().saturating_sub(4),
                "batch-read item reserved field is nonzero",
            ));
        }
        let path = cursor.string(MAX_NAME_BYTES, "batch-read path exceeds its byte bound")?;
        validate_canonical_member_path(&path)?;
        if !seen_paths.insert(path.clone()) {
            return Err(RecordError::new(
                RecordErrorKind::NonCanonicalOrder,
                0,
                "batch-read paths contain a duplicate member",
            ));
        }
        let (selected_index, member) =
            selected_member(&proposal.ir, &path, max_member_bytes, MemberReadKind::Full)?;
        if member_index != selected_index {
            return Err(RecordError::new(
                RecordErrorKind::BindingMismatch,
                0,
                "batch-read index does not match its canonical path",
            ));
        }
        if !seen_indices.insert(selected_index) {
            return Err(RecordError::new(
                RecordErrorKind::BindingMismatch,
                0,
                "batch-read indices contain a duplicate member",
            ));
        }
        let expected_size = member.actual_uncomp_size.ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "verified member lacks an actual size",
            )
        })?;
        total_expected = total_expected.checked_add(expected_size).ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::IntegerOverflow,
                0,
                "batch-read byte total overflowed",
            )
        })?;
        if total_expected > max_total_bytes || total_expected > MAX_ISOLATED_READ_BYTES {
            return Err(RecordError::new(
                RecordErrorKind::LimitExceeded,
                0,
                "batch-read total exceeds caller or isolated backend ceiling",
            ));
        }
        ranges.push(member_payload_range(member)?);
        items.push(verified_batch_item(
            path,
            selected_index,
            member,
            expected_size,
        )?);
    }

    let chunk_commitment = ChunkCommitment::decode_and_verify(
        &mut cursor,
        planning.record.binding.source_len,
        &ranges,
    )?;
    cursor.finish()?;
    Ok(MemberBatchReadRequest {
        read_operation_id,
        max_member_bytes,
        max_total_bytes,
        items,
        chunk_commitment,
    })
}

fn decode_authority_prefix(
    cursor: &mut Cursor<'_>,
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    expected_read_operation_id: [u8; 16],
) -> Result<[u8; 16], RecordError> {
    let read_operation_id = cursor.fixed::<16>()?;
    if read_operation_id == [0; 16] || read_operation_id != expected_read_operation_id {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "member-read operation does not match the process boundary",
        ));
    }
    if cursor.fixed::<16>()? != planning.record.binding.operation_id
        || cursor.fixed::<32>()? != planning.request_id
        || cursor.fixed::<32>()? != planning.plan_id
    {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "member-read request does not match the accepted operation and plan",
        ));
    }
    let completion_sha256: [u8; 32] = Sha256::digest(completion).into();
    if cursor.fixed::<32>()? != completion_sha256 {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "member-read request does not match the accepted completion",
        ));
    }
    Ok(read_operation_id)
}

fn decode_single_member_fields(
    cursor: &mut Cursor<'_>,
    ir: &ArchiveIR,
    read_operation_id: [u8; 16],
    kind: MemberReadKind,
) -> Result<(MemberReadRequest, ByteRange), RecordError> {
    let member_index = cursor.u32()? as usize;
    if cursor.u32()? != 0 {
        return Err(RecordError::new(
            RecordErrorKind::ReservedNonZero,
            cursor.offset().saturating_sub(4),
            "member-read request reserved field is nonzero",
        ));
    }
    let max_bytes = cursor.u64()?;
    if kind == MemberReadKind::Full && max_bytes > MAX_ISOLATED_READ_BYTES {
        return Err(RecordError::new(
            RecordErrorKind::LimitExceeded,
            cursor.offset().saturating_sub(8),
            "member-read caller limit exceeds the isolated backend ceiling",
        ));
    }
    let path = cursor.string(MAX_NAME_BYTES, "member-read path exceeds its byte bound")?;
    validate_canonical_member_path(&path)?;
    let (selected_index, member) = selected_member(ir, &path, max_bytes, kind)?;
    let expected_size = member.actual_uncomp_size.ok_or_else(|| {
        RecordError::new(
            RecordErrorKind::InvalidSemanticState,
            0,
            "verified member lacks an actual size",
        )
    })?;
    let retained_bytes = match kind {
        MemberReadKind::Full => expected_size,
        MemberReadKind::Prefix => expected_size.min(max_bytes),
    };
    if retained_bytes > MAX_ISOLATED_READ_BYTES {
        return Err(RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "retained member-read bytes exceed the isolated backend ceiling",
        ));
    }
    if member_index != selected_index {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "member-read index does not match its canonical path",
        ));
    }
    let payload_range = member_payload_range(member)?;
    Ok((
        MemberReadRequest {
            read_operation_id,
            path,
            max_bytes,
            kind,
            member_index,
            expected_size,
            expected_crc: verified_crc(member)?,
            expected_sha256: verified_sha256(member)?,
        },
        payload_range,
    ))
}

impl ChunkCommitment {
    fn build(tree: &SourceChunkTree, ranges: &[ByteRange]) -> Result<Self, RecordError> {
        let indices = touched_chunks_for_ranges(tree.source_len(), ranges).map_err(|_| {
            RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "touched chunk ranges disagree with source length",
            )
        })?;
        let proof = tree.prove_chunks(&indices).map_err(|_| {
            RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "could not build touched-chunk Merkle proof",
            )
        })?;
        let mut chunks = Vec::new();
        chunks.try_reserve_exact(indices.len()).map_err(|_| {
            RecordError::new(
                RecordErrorKind::AllocationFailed,
                0,
                "chunk commitment entry allocation failed",
            )
        })?;
        for idx in indices {
            let leaf = tree.leaf(idx as usize).ok_or_else(|| {
                RecordError::new(
                    RecordErrorKind::InvalidSemanticState,
                    0,
                    "touched chunk index missing from source chunk tree",
                )
            })?;
            chunks.push((idx, leaf));
        }
        Ok(Self {
            source_chunk_root: tree.root(),
            chunks,
            proof,
        })
    }

    fn encode(&self, encoder: &mut Encoder) -> Result<(), RecordError> {
        if self.chunks.len() > MAX_CHUNK_BINDING_CHUNKS
            || self.proof.siblings.len() > MAX_CHUNK_PROOF_SIBLINGS
        {
            return Err(RecordError::new(
                RecordErrorKind::LimitExceeded,
                0,
                "chunk commitment exceeds bounded request capacity",
            ));
        }
        encoder.fixed(&self.source_chunk_root);
        encoder.u32(SOURCE_CHUNK_BYTES as u32);
        encoder.u32(u32::try_from(self.chunks.len()).map_err(|_| {
            RecordError::new(
                RecordErrorKind::LimitExceeded,
                0,
                "chunk commitment chunk count exceeds u32",
            )
        })?);
        for &(chunk_index, leaf_hash) in &self.chunks {
            encoder.u32(chunk_index);
            encoder.fixed(&leaf_hash);
        }
        encoder.u32(u32::try_from(self.proof.siblings.len()).map_err(|_| {
            RecordError::new(
                RecordErrorKind::LimitExceeded,
                0,
                "chunk commitment sibling count exceeds u32",
            )
        })?);
        for sibling in &self.proof.siblings {
            encoder.fixed(sibling);
        }
        Ok(())
    }

    fn decode_and_verify(
        cursor: &mut Cursor<'_>,
        source_len: u64,
        expected_ranges: &[ByteRange],
    ) -> Result<Self, RecordError> {
        let source_chunk_root = cursor.fixed::<32>()?;
        let chunk_size = cursor.u32()?;
        if chunk_size != SOURCE_CHUNK_BYTES as u32 {
            return Err(RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                cursor.offset().saturating_sub(4),
                "chunk commitment chunk size is unsupported",
            ));
        }
        let chunk_count = cursor.u32()? as usize;
        if chunk_count > MAX_CHUNK_BINDING_CHUNKS {
            return Err(RecordError::new(
                RecordErrorKind::LimitExceeded,
                cursor.offset().saturating_sub(4),
                "chunk commitment exceeds bounded chunk cap",
            ));
        }
        let chunk_bytes = chunk_count.checked_mul(36).ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::IntegerOverflow,
                cursor.offset(),
                "chunk commitment byte length overflowed",
            )
        })?;
        if cursor.remaining() < chunk_bytes {
            return Err(RecordError::new(
                RecordErrorKind::Truncated,
                cursor.offset(),
                "chunk commitment entries are truncated before reservation",
            ));
        }
        let mut chunks = Vec::new();
        chunks.try_reserve_exact(chunk_count).map_err(|_| {
            RecordError::new(
                RecordErrorKind::AllocationFailed,
                cursor.offset(),
                "chunk commitment entry allocation failed",
            )
        })?;
        let mut previous = None;
        for _ in 0..chunk_count {
            let index = cursor.u32()?;
            if previous.is_some_and(|prev| index <= prev) {
                return Err(RecordError::new(
                    RecordErrorKind::NonCanonicalOrder,
                    cursor.offset().saturating_sub(4),
                    "chunk commitment indices are not strictly increasing",
                ));
            }
            let leaf = cursor.fixed::<32>()?;
            previous = Some(index);
            chunks.push((index, leaf));
        }

        let sibling_count = cursor.u32()? as usize;
        if sibling_count > MAX_CHUNK_PROOF_SIBLINGS {
            return Err(RecordError::new(
                RecordErrorKind::LimitExceeded,
                cursor.offset().saturating_sub(4),
                "chunk proof exceeds bounded sibling cap",
            ));
        }
        let sibling_bytes = sibling_count.checked_mul(32).ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::IntegerOverflow,
                cursor.offset(),
                "chunk proof byte length overflowed",
            )
        })?;
        if cursor.remaining() < sibling_bytes {
            return Err(RecordError::new(
                RecordErrorKind::Truncated,
                cursor.offset(),
                "chunk proof siblings are truncated before reservation",
            ));
        }
        let mut siblings = Vec::new();
        siblings.try_reserve_exact(sibling_count).map_err(|_| {
            RecordError::new(
                RecordErrorKind::AllocationFailed,
                cursor.offset(),
                "chunk proof sibling allocation failed",
            )
        })?;
        for _ in 0..sibling_count {
            siblings.push(cursor.fixed::<32>()?);
        }

        let expected_touched =
            touched_chunks_for_ranges(source_len, expected_ranges).map_err(|_| {
                RecordError::new(
                    RecordErrorKind::InvalidSemanticState,
                    0,
                    "touched chunk ranges disagree with source length",
                )
            })?;
        if chunks.len() != expected_touched.len()
            || !chunks
                .iter()
                .zip(&expected_touched)
                .all(|(&(actual, _), &expected)| actual == expected)
        {
            return Err(RecordError::new(
                RecordErrorKind::BindingMismatch,
                0,
                "chunk commitment indices do not match selected member payloads",
            ));
        }

        let proof = ChunkMerkleProof { siblings };
        if !proof.verify(source_len, source_chunk_root, &chunks) {
            return Err(RecordError::new(
                RecordErrorKind::BindingMismatch,
                0,
                "chunk commitment Merkle proof verification failed",
            ));
        }

        Ok(Self {
            source_chunk_root,
            chunks,
            proof,
        })
    }
}

pub(super) fn validate_result(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    request: &[u8],
    read_operation_id: [u8; 16],
    bytes: &[u8],
) -> Result<MemberReadRequest, RecordError> {
    let request = decode(planning, completion, request, read_operation_id)?;
    if request.kind != MemberReadKind::Full
        || bytes.len() as u64 != request.expected_size
        || crc32fast::hash(bytes) != request.expected_crc
        || <[u8; 32]>::from(Sha256::digest(bytes)) != request.expected_sha256
    {
        return Err(RecordError::new(
            RecordErrorKind::InvalidSemanticState,
            0,
            "isolated member-read bytes disagree with authorized completion evidence",
        ));
    }
    Ok(request)
}

pub(super) fn validate_stream_result(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    request: &[u8],
    read_operation_id: [u8; 16],
    evidence: MemberReadStreamEvidence,
    kind: MemberReadKind,
) -> Result<MemberReadRequest, RecordError> {
    let request = decode_kind(planning, completion, request, read_operation_id, kind)?;
    check_stream_evidence(&request, &evidence)?;
    Ok(request)
}

pub(super) fn validate_chunk_bound_stream_result(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    request: &[u8],
    read_operation_id: [u8; 16],
    expected_chunk_root: [u8; 32],
    evidence: MemberReadStreamEvidence,
    kind: MemberReadKind,
) -> Result<ChunkBoundMemberReadRequest, RecordError> {
    let request = decode_chunk_bound(planning, completion, request, read_operation_id, kind)?;
    if request.chunk_commitment.source_chunk_root != expected_chunk_root {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "chunk-bound member-read root differs from retained snapshot chunk root",
        ));
    }
    check_stream_evidence(&request.base, &evidence)?;
    Ok(request)
}

pub(super) fn validate_batch_stream_results(
    planning: &ValidatedPlanningRecord,
    completion: &[u8],
    request: &[u8],
    read_operation_id: [u8; 16],
    expected_chunk_root: [u8; 32],
    results: &[(u64, u32, [u8; 32])],
) -> Result<MemberBatchReadRequest, RecordError> {
    let request = decode_batch(planning, completion, request, read_operation_id)?;
    if request.chunk_commitment.source_chunk_root != expected_chunk_root {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "batch-read chunk root differs from retained snapshot chunk root",
        ));
    }
    if results.len() != request.items.len() {
        return Err(RecordError::new(
            RecordErrorKind::BindingMismatch,
            0,
            "batch-read stream result count differs from request",
        ));
    }
    for (item, &(actual_bytes, actual_crc, actual_sha256)) in request.items.iter().zip(results) {
        if actual_bytes != item.expected_size
            || actual_crc != item.expected_crc
            || actual_sha256 != item.expected_sha256
        {
            return Err(RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "batch member-read stream disagrees with authorized completion evidence",
            ));
        }
    }
    Ok(request)
}

fn check_stream_evidence(
    request: &MemberReadRequest,
    evidence: &MemberReadStreamEvidence,
) -> Result<(), RecordError> {
    if evidence.actual_bytes != request.expected_size
        || evidence.actual_crc != request.expected_crc
        || evidence.actual_sha256 != request.expected_sha256
        || evidence.retained_bytes != request.retained_bytes()
    {
        return Err(RecordError::new(
            RecordErrorKind::InvalidSemanticState,
            0,
            "isolated member-read stream disagrees with authorized completion evidence",
        ));
    }
    Ok(())
}

impl MemberReadRequest {
    pub(super) fn retained_bytes(&self) -> u64 {
        match self.kind {
            MemberReadKind::Full => self.expected_size,
            MemberReadKind::Prefix => self.expected_size.min(self.max_bytes),
        }
    }
}

fn validate_batch_bounds(count: usize, max_total_bytes: u64) -> Result<(), RecordError> {
    if count == 0 || count > MAX_BATCH_READ_MEMBERS {
        return Err(RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "batch-read count is outside 1..=MAX_BATCH_READ_MEMBERS",
        ));
    }
    if max_total_bytes > MAX_ISOLATED_READ_BYTES {
        return Err(RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "batch-read byte cap exceeds the isolated backend ceiling",
        ));
    }
    Ok(())
}

fn validate_canonical_member_path(path: &str) -> Result<(), RecordError> {
    let jailed = validate_jailed_name(path, u32::MAX, "member-read path is not canonical")?;
    if !jailed.actions.is_empty() || !components_equal_path(&jailed.components, path) {
        return Err(RecordError::new(
            RecordErrorKind::InvalidString,
            0,
            "member-read path is not canonical",
        ));
    }
    Ok(())
}

fn member_payload_range(member: &IrMember) -> Result<ByteRange, RecordError> {
    member
        .zip_evidence()
        .map(|zip| zip.source_ranges.compressed_payload)
        .ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "verified member lacks ZIP payload range evidence",
            )
        })
}

fn verified_crc(member: &IrMember) -> Result<u32, RecordError> {
    member.actual_crc.ok_or_else(|| {
        RecordError::new(
            RecordErrorKind::InvalidSemanticState,
            0,
            "verified member lacks an actual CRC32",
        )
    })
}

fn verified_sha256(member: &IrMember) -> Result<[u8; 32], RecordError> {
    member
        .content_sha256
        .as_deref()
        .and_then(super::parse_hex_32)
        .ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "verified member lacks a canonical SHA-256",
            )
        })
}

fn verified_batch_item(
    path: String,
    member_index: usize,
    member: &IrMember,
    expected_size: u64,
) -> Result<MemberBatchReadItem, RecordError> {
    Ok(MemberBatchReadItem {
        path,
        member_index,
        expected_size,
        expected_crc: verified_crc(member)?,
        expected_sha256: verified_sha256(member)?,
    })
}

fn selected_member<'a>(
    ir: &'a ArchiveIR,
    path: &str,
    max_bytes: u64,
    kind: MemberReadKind,
) -> Result<(usize, &'a IrMember), RecordError> {
    let (index, member) = ir
        .members()
        .iter()
        .enumerate()
        .find(|(_, member)| member.canonical_path == path)
        .ok_or_else(|| {
            RecordError::new(
                RecordErrorKind::InvalidSemanticState,
                0,
                "member-read path is absent from the authorized archive",
            )
        })?;
    if matches!(member.kind, MemberKind::Directory) {
        return Err(RecordError::new(
            RecordErrorKind::InvalidSemanticState,
            0,
            "member-read path names a directory",
        ));
    }
    if !matches!(member.verification, MemberVerification::Verified) {
        return Err(RecordError::new(
            RecordErrorKind::InvalidSemanticState,
            0,
            "member-read path is not completely verified",
        ));
    }
    let actual = member.actual_uncomp_size.ok_or_else(|| {
        RecordError::new(
            RecordErrorKind::InvalidSemanticState,
            0,
            "verified member lacks an actual size",
        )
    })?;
    if kind == MemberReadKind::Full && actual > max_bytes {
        return Err(RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "verified member exceeds the caller's byte limit",
        ));
    }
    if kind == MemberReadKind::Full && actual > MAX_ISOLATED_READ_BYTES {
        return Err(RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "verified member exceeds the isolated backend ceiling",
        ));
    }
    let retained = match kind {
        MemberReadKind::Full => actual,
        MemberReadKind::Prefix => actual.min(max_bytes),
    };
    usize::try_from(retained).map_err(|_| {
        RecordError::new(
            RecordErrorKind::LimitExceeded,
            0,
            "retained member-read size does not fit this platform",
        )
    })?;
    Ok((index, member))
}
