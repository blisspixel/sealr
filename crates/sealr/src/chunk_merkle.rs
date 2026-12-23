//! Fixed-chunk SHA-256 Merkle commitments over immutable source snapshots.
//!
//! Domain-separated leaves (`H(0x00 || chunk)`) and interior nodes
//! (`H(0x01 || left || right)`) let an unretained supervised member read bind
//! strictly to the 64 KiB source chunks covering its planned payload ranges
//! instead of re-hashing the complete source archive. Empty sources use
//! `H(0x00)` with zero leaves; odd trailing nodes are promoted unchanged.

#[cfg(any(target_os = "linux", feature = "__internal-worker-lab", test))]
use std::fs::File;

use sha2::{Digest, Sha256};

use crate::findings::{Finding, FindingCode};
use crate::ir::ByteRange;
use crate::policy::hex_sha256;
#[cfg(any(target_os = "linux", feature = "__internal-worker-lab", test))]
use crate::snapshot::{SourceSnapshot, read_file_exact_at};

/// Fixed chunk size in bytes used by [`SOURCE_CHUNK_TREE_SCHEMA`].
pub const SOURCE_CHUNK_BYTES: usize = 65_536;
/// Identifier for Sealr's domain-separated 64 KiB source-chunk Merkle tree.
pub const SOURCE_CHUNK_TREE_SCHEMA: &str = "sealr.source-chunk-merkle.v1";

const LEAF_DOMAIN: u8 = 0x00;
const INTERIOR_DOMAIN: u8 = 0x01;

/// Deterministic 64 KiB chunk Merkle tree computed in one streaming pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceChunkTree {
    source_len: u64,
    root: [u8; 32],
    root_hex: String,
    leaves: Vec<[u8; 32]>,
}

/// Minimal sibling-hash multi-proof authenticating a strictly increasing chunk set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChunkMerkleProof {
    pub(crate) siblings: Vec<[u8; 32]>,
}

/// Incremental single-pass builder for [`SourceChunkTree`].
pub(crate) struct ChunkMerkleBuilder {
    total_len: u64,
    pending: Vec<u8>,
    leaves: Vec<[u8; 32]>,
}

impl ChunkMerkleBuilder {
    pub(crate) fn new() -> Self {
        Self {
            total_len: 0,
            pending: Vec::new(),
            leaves: Vec::new(),
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) -> Result<(), Finding> {
        let add_len = u64::try_from(bytes.len()).map_err(|_| {
            Finding::error(
                FindingCode::QuotaArchive,
                "source slice length overflowed u64",
            )
        })?;
        self.total_len = self.total_len.checked_add(add_len).ok_or_else(|| {
            Finding::error(FindingCode::QuotaArchive, "archive length overflowed u64")
        })?;
        if chunk_count_for_len(self.total_len).is_err() {
            return Err(Finding::error(
                FindingCode::QuotaArchive,
                "archive exceeds maximum chunk-index range",
            ));
        }

        if !self.pending.is_empty() {
            let need = SOURCE_CHUNK_BYTES - self.pending.len();
            let take = need.min(bytes.len());
            self.pending.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.pending.len() == SOURCE_CHUNK_BYTES {
                self.leaves.push(hash_chunk_leaf(&self.pending));
                self.pending.clear();
            }
        }

        while bytes.len() >= SOURCE_CHUNK_BYTES {
            let (chunk, rest) = bytes.split_at(SOURCE_CHUNK_BYTES);
            self.leaves.push(hash_chunk_leaf(chunk));
            bytes = rest;
        }

        if !bytes.is_empty() {
            self.pending.extend_from_slice(bytes);
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> SourceChunkTree {
        if !self.pending.is_empty() {
            self.leaves.push(hash_chunk_leaf(&self.pending));
            self.pending.clear();
        }
        let root = compute_root(&self.leaves);
        let root_hex = format_hex_32(&root);
        SourceChunkTree {
            source_len: self.total_len,
            root,
            root_hex,
            leaves: self.leaves,
        }
    }
}

impl SourceChunkTree {
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let mut builder = ChunkMerkleBuilder::new();
        builder
            .update(bytes)
            .expect("in-memory slice fits chunk-index bounds");
        builder.finish()
    }

    pub(crate) fn source_len(&self) -> u64 {
        self.source_len
    }

    pub(crate) fn root(&self) -> [u8; 32] {
        self.root
    }

    pub(crate) fn root_hex(&self) -> &str {
        &self.root_hex
    }

    #[cfg(test)]
    pub(crate) fn chunk_count(&self) -> usize {
        self.leaves.len()
    }

    pub(crate) fn leaf(&self, index: usize) -> Option<[u8; 32]> {
        self.leaves.get(index).copied()
    }

    /// Produce the minimal sibling-hash multi-proof for strictly increasing
    /// chunk indices. Non-empty sources require at least one chunk index.
    pub(crate) fn prove_chunks(
        &self,
        chunk_indices: &[u32],
    ) -> Result<ChunkMerkleProof, &'static str> {
        let chunk_count = self.leaves.len();
        if self.source_len == 0 {
            if !chunk_indices.is_empty() {
                return Err("empty source has no chunks to prove");
            }
            return Ok(ChunkMerkleProof {
                siblings: Vec::new(),
            });
        }
        if chunk_indices.is_empty() {
            return Err("non-empty source chunk proof requires at least one chunk");
        }
        let mut known_indices = Vec::with_capacity(chunk_indices.len());
        let mut previous = None;
        for &raw in chunk_indices {
            if previous.is_some_and(|prev| raw <= prev) {
                return Err("chunk indices must be strictly increasing");
            }
            let index = usize::try_from(raw).map_err(|_| "chunk index does not fit usize")?;
            if index >= chunk_count {
                return Err("chunk index is out of range");
            }
            previous = Some(raw);
            known_indices.push(index);
        }

        let mut siblings = Vec::new();
        let mut level = self.leaves.clone();
        while level.len() > 1 {
            let level_len = level.len();
            let mut next_known = Vec::with_capacity(known_indices.len());
            let mut cursor = 0;
            while cursor < known_indices.len() {
                let idx = known_indices[cursor];
                let parent = idx / 2;
                if idx.is_multiple_of(2) {
                    if cursor + 1 < known_indices.len() && known_indices[cursor + 1] == idx + 1 {
                        next_known.push(parent);
                        cursor += 2;
                    } else if idx + 1 < level_len {
                        siblings.push(level[idx + 1]);
                        next_known.push(parent);
                        cursor += 1;
                    } else {
                        next_known.push(parent);
                        cursor += 1;
                    }
                } else {
                    siblings.push(level[idx - 1]);
                    next_known.push(parent);
                    cursor += 1;
                }
            }
            known_indices = next_known;
            level = next_merkle_level(&level);
        }

        Ok(ChunkMerkleProof { siblings })
    }
}

impl ChunkMerkleProof {
    /// Verify `leaves` against `expected_root` for a `sealr.source-chunk-merkle.v1`
    /// tree.
    ///
    /// Note: v1 intentionally does not mix `source_len` or `chunk_count` into
    /// leaf or root hashes, so `source_len` must be authenticated out of band
    /// (as done by the supervisor-sealed planning binding) before relying on a
    /// proof.
    pub(crate) fn verify(
        &self,
        source_len: u64,
        expected_root: [u8; 32],
        leaves: &[(u32, [u8; 32])],
    ) -> bool {
        let Ok(chunk_count) = chunk_count_for_len(source_len) else {
            return false;
        };
        if source_len == 0 {
            return leaves.is_empty() && self.siblings.is_empty() && expected_root == empty_root();
        }
        if leaves.is_empty() {
            return false;
        }
        let Ok(mut level_len) = usize::try_from(chunk_count) else {
            return false;
        };

        let mut known = Vec::new();
        if known.try_reserve_exact(leaves.len()).is_err() {
            return false;
        }
        let mut previous = None;
        for &(raw_index, leaf_hash) in leaves {
            if previous.is_some_and(|prev| raw_index <= prev) {
                return false;
            }
            if raw_index >= chunk_count {
                return false;
            }
            let Ok(index) = usize::try_from(raw_index) else {
                return false;
            };
            previous = Some(raw_index);
            known.push((index, leaf_hash));
        }

        let mut sibling_iter = self.siblings.iter().copied();
        while level_len > 1 {
            let mut next_known = Vec::new();
            if next_known.try_reserve_exact(known.len()).is_err() {
                return false;
            }
            let mut cursor = 0;
            while cursor < known.len() {
                let (idx, node_hash) = known[cursor];
                let parent = idx / 2;
                if idx.is_multiple_of(2) {
                    if cursor + 1 < known.len() && known[cursor + 1].0 == idx + 1 {
                        let right_hash = known[cursor + 1].1;
                        next_known.push((parent, hash_interior_node(node_hash, right_hash)));
                        cursor += 2;
                    } else if idx + 1 < level_len {
                        let Some(right_hash) = sibling_iter.next() else {
                            return false;
                        };
                        next_known.push((parent, hash_interior_node(node_hash, right_hash)));
                        cursor += 1;
                    } else {
                        next_known.push((parent, node_hash));
                        cursor += 1;
                    }
                } else {
                    let Some(left_hash) = sibling_iter.next() else {
                        return false;
                    };
                    next_known.push((parent, hash_interior_node(left_hash, node_hash)));
                    cursor += 1;
                }
            }
            known = next_known;
            level_len = level_len.div_ceil(2);
        }

        sibling_iter.next().is_none()
            && known.len() == 1
            && known[0].0 == 0
            && known[0].1 == expected_root
    }
}

pub(crate) fn empty_root() -> [u8; 32] {
    Sha256::digest([LEAF_DOMAIN]).into()
}

pub(crate) fn hash_chunk_leaf(bytes: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update([LEAF_DOMAIN]);
    digest.update(bytes);
    digest.finalize().into()
}

pub(crate) fn hash_interior_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update([INTERIOR_DOMAIN]);
    digest.update(left);
    digest.update(right);
    digest.finalize().into()
}

pub(crate) fn chunk_count_for_len(source_len: u64) -> Result<u32, &'static str> {
    if source_len == 0 {
        return Ok(0);
    }
    let chunk_size = SOURCE_CHUNK_BYTES as u64;
    let count = source_len.div_ceil(chunk_size);
    u32::try_from(count).map_err(|_| "source length exceeds u32 chunk-index capacity")
}

#[cfg(any(target_os = "linux", feature = "__internal-worker-lab", test))]
pub(crate) fn chunk_byte_range(source_len: u64, chunk_index: u32) -> Option<(u64, usize)> {
    let chunk_count = chunk_count_for_len(source_len).ok()?;
    if chunk_index >= chunk_count {
        return None;
    }
    let chunk_size = SOURCE_CHUNK_BYTES as u64;
    let offset = u64::from(chunk_index).checked_mul(chunk_size)?;
    let remaining = source_len.checked_sub(offset)?;
    let len = usize::try_from(remaining.min(chunk_size)).ok()?;
    if len == 0 {
        return None;
    }
    Some((offset, len))
}

/// Compute strictly increasing 64 KiB chunk indices covering every supplied
/// non-empty payload range, inserting chunk `0` when `source_len > 0` and all
/// ranges are zero-length so proofs still bind the source descriptor to its root.
pub(crate) fn touched_chunks_for_ranges(
    source_len: u64,
    ranges: &[ByteRange],
) -> Result<Vec<u32>, Finding> {
    let chunk_count = chunk_count_for_len(source_len)
        .map_err(|detail| Finding::error(FindingCode::QuotaArchive, detail))?;
    let chunk_size = SOURCE_CHUNK_BYTES as u64;
    let mut spans = Vec::new();
    for range in ranges {
        let end = range
            .offset
            .checked_add(range.len)
            .ok_or_else(|| Finding::error(FindingCode::ZipDiffC4Offset, "range end overflows"))?;
        if end > source_len {
            return Err(Finding::error(
                FindingCode::ZipDiffC4Offset,
                "range extends past snapshot",
            ));
        }
        if range.len == 0 {
            continue;
        }
        let first = u32::try_from(range.offset / chunk_size)
            .map_err(|_| Finding::error(FindingCode::QuotaArchive, "chunk index overflows u32"))?;
        let last = u32::try_from((end - 1) / chunk_size)
            .map_err(|_| Finding::error(FindingCode::QuotaArchive, "chunk index overflows u32"))?;
        spans.push((first, last));
    }

    if spans.is_empty() {
        if source_len == 0 {
            return Ok(Vec::new());
        }
        return if chunk_count > 0 {
            Ok(vec![0])
        } else {
            Ok(Vec::new())
        };
    }

    spans.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    let mut total_chunks = 0_usize;
    for (start, end) in spans {
        if let Some((_, prev_end)) = merged.last_mut()
            && start <= prev_end.saturating_add(1)
        {
            *prev_end = (*prev_end).max(end);
            continue;
        }
        merged.push((start, end));
    }
    for &(start, end) in &merged {
        let span_len = usize::try_from(u64::from(end) - u64::from(start) + 1).map_err(|_| {
            Finding::error(FindingCode::QuotaArchive, "touched chunk count overflow")
        })?;
        total_chunks = total_chunks.checked_add(span_len).ok_or_else(|| {
            Finding::error(FindingCode::QuotaArchive, "touched chunk count overflow")
        })?;
    }

    let mut chunks = Vec::new();
    chunks.try_reserve_exact(total_chunks).map_err(|error| {
        Finding::error(
            FindingCode::SourceIo,
            format!("chunk reserve failed: {error}"),
        )
    })?;
    for (start, end) in merged {
        chunks.extend(start..=end);
    }
    Ok(chunks)
}

/// Re-read only `expected_chunks` from `snapshot` and verify their leaves.
#[cfg(any(target_os = "linux", feature = "__internal-worker-lab", test))]
pub(crate) fn verify_snapshot_chunks(
    snapshot: &SourceSnapshot<'_>,
    expected_chunks: &[(u32, [u8; 32])],
) -> Result<(), Finding> {
    verify_chunks_with(snapshot.len(), expected_chunks, |offset, output| {
        snapshot.read_exact_at(offset, output)
    })
}

/// Read only `expected_chunks` from an OS file handle and verify their leaves.
#[cfg(any(target_os = "linux", feature = "__internal-worker-lab", test))]
pub(crate) fn verify_file_chunks(
    file: &File,
    source_len: u64,
    expected_chunks: &[(u32, [u8; 32])],
) -> Result<(), Finding> {
    verify_chunks_with(source_len, expected_chunks, |offset, output| {
        read_file_exact_at(file, offset, output)
    })
}

#[cfg(any(target_os = "linux", feature = "__internal-worker-lab", test))]
fn verify_chunks_with(
    source_len: u64,
    expected_chunks: &[(u32, [u8; 32])],
    mut read_exact: impl FnMut(u64, &mut [u8]) -> Result<(), Finding>,
) -> Result<(), Finding> {
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(SOURCE_CHUNK_BYTES)
        .map_err(|error| {
            Finding::error(
                FindingCode::SourceIo,
                format!("chunk buffer reserve: {error}"),
            )
        })?;
    scratch.resize(SOURCE_CHUNK_BYTES, 0);

    let mut previous = None;
    for &(chunk_index, expected_leaf) in expected_chunks {
        if previous.is_some_and(|prev| chunk_index <= prev) {
            return Err(Finding::error(
                FindingCode::SourceIo,
                "expected source chunk indices are not strictly increasing",
            ));
        }
        let (offset, len) = chunk_byte_range(source_len, chunk_index).ok_or_else(|| {
            Finding::error(
                FindingCode::SourceIo,
                format!("chunk index {chunk_index} is out of bounds for length {source_len}"),
            )
        })?;
        read_exact(offset, &mut scratch[..len])?;
        if hash_chunk_leaf(&scratch[..len]) != expected_leaf {
            return Err(Finding::error(
                FindingCode::SourceIo,
                format!("source chunk {chunk_index} leaf hash disagrees with bound commitment"),
            ));
        }
        previous = Some(chunk_index);
    }
    Ok(())
}

fn compute_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return empty_root();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = next_merkle_level(&level);
    }
    level[0]
}

fn next_merkle_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut next = Vec::with_capacity(level.len().div_ceil(2));
    let (pairs, remainder) = level.as_chunks::<2>();
    for &[left, right] in pairs {
        next.push(hash_interior_node(left, right));
    }
    if let Some(&odd) = remainder.first() {
        next.push(odd);
    }
    next
}

fn format_hex_32(bytes: &[u8; 32]) -> String {
    hex_sha256_slice(bytes)
}

fn hex_sha256_slice(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    let _ = hex_sha256;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| u8::try_from((index * 31 + 17) % 251).unwrap())
            .collect()
    }

    #[test]
    fn empty_and_boundary_chunk_trees_match_streaming_splits() {
        let empty_tree = SourceChunkTree::from_bytes(b"");
        assert_eq!(empty_tree.source_len(), 0);
        assert_eq!(empty_tree.chunk_count(), 0);
        assert_eq!(empty_tree.root(), empty_root());
        let empty_proof = empty_tree.prove_chunks(&[]).unwrap();
        assert!(empty_proof.siblings.is_empty());
        assert!(empty_proof.verify(0, empty_root(), &[]));
        assert!(!empty_proof.verify(1, empty_root(), &[]));

        for total_len in [
            1,
            SOURCE_CHUNK_BYTES - 1,
            SOURCE_CHUNK_BYTES,
            SOURCE_CHUNK_BYTES + 1,
            SOURCE_CHUNK_BYTES * 2,
            SOURCE_CHUNK_BYTES * 3 + 7,
            SOURCE_CHUNK_BYTES * 5 + 99,
        ] {
            let data = pattern_bytes(total_len);
            let direct = SourceChunkTree::from_bytes(&data);

            let mut streamed = ChunkMerkleBuilder::new();
            let mut offset = 0;
            let mut step = 137;
            while offset < data.len() {
                let end = (offset + step).min(data.len());
                streamed.update(&data[offset..end]).unwrap();
                offset = end;
                step = (step * 3 + 11) % 70_000 + 1;
            }
            let streamed = streamed.finish();
            assert_eq!(direct, streamed, "len={total_len}");
            assert_eq!(direct.chunk_count(), total_len.div_ceil(SOURCE_CHUNK_BYTES));
        }
    }

    #[test]
    fn multi_proofs_verify_odd_even_and_disjoint_sets_and_reject_tampering() {
        for chunk_count in 1_u32..=10 {
            let len = usize::try_from(chunk_count).unwrap() * SOURCE_CHUNK_BYTES - 123;
            let data = pattern_bytes(len);
            let tree = SourceChunkTree::from_bytes(&data);
            assert_eq!(tree.chunk_count(), usize::try_from(chunk_count).unwrap());

            let subsets: Vec<Vec<u32>> = vec![
                vec![0],
                vec![chunk_count - 1],
                (0..chunk_count).step_by(2).collect(),
                (1..chunk_count).step_by(2).collect(),
                (0..chunk_count).collect(),
            ];
            for subset in subsets {
                if subset.is_empty() {
                    continue;
                }
                let proof = tree.prove_chunks(&subset).unwrap();
                let leaves: Vec<(u32, [u8; 32])> = subset
                    .iter()
                    .map(|&idx| (idx, tree.leaf(idx as usize).unwrap()))
                    .collect();
                assert!(
                    proof.verify(tree.source_len(), tree.root(), &leaves),
                    "chunk_count={chunk_count} subset={subset:?}"
                );

                // Flip root bit.
                let mut bad_root = tree.root();
                bad_root[0] ^= 1;
                assert!(!proof.verify(tree.source_len(), bad_root, &leaves));

                // Flip a leaf bit.
                let mut bad_leaves = leaves.clone();
                bad_leaves[0].1[31] ^= 1;
                assert!(!proof.verify(tree.source_len(), tree.root(), &bad_leaves));

                // Append unexpected trailing sibling.
                let mut extra_proof = proof.clone();
                extra_proof.siblings.push([0xaa; 32]);
                assert!(!extra_proof.verify(tree.source_len(), tree.root(), &leaves));

                // Flip or drop an existing sibling when present.
                if !proof.siblings.is_empty() {
                    let mut bad_sibling = proof.clone();
                    bad_sibling.siblings[0][0] ^= 1;
                    assert!(!bad_sibling.verify(tree.source_len(), tree.root(), &leaves));

                    let mut short_proof = proof.clone();
                    short_proof.siblings.pop();
                    assert!(!short_proof.verify(tree.source_len(), tree.root(), &leaves));
                }

                // Changing tree height or appending past a subset that touches the end fails verification.
                let next_pow2 = usize::try_from(chunk_count).unwrap().next_power_of_two() as u64;
                assert!(!proof.verify(
                    tree.source_len() + next_pow2 * SOURCE_CHUNK_BYTES as u64,
                    tree.root(),
                    &leaves
                ));
                if subset.contains(&(chunk_count - 1)) {
                    assert!(!proof.verify(
                        tree.source_len() + SOURCE_CHUNK_BYTES as u64,
                        tree.root(),
                        &leaves
                    ));
                }
                if chunk_count > 1 && leaves.len() >= 2 {
                    let mut swapped = leaves.clone();
                    swapped.swap(0, 1);
                    assert!(!proof.verify(tree.source_len(), tree.root(), &swapped));
                }
            }

            assert!(tree.prove_chunks(&[]).is_err());
            assert!(tree.prove_chunks(&[chunk_count]).is_err());
            if chunk_count >= 2 {
                assert!(tree.prove_chunks(&[1, 0]).is_err());
                assert!(tree.prove_chunks(&[0, 0]).is_err());
            }
        }
    }

    #[test]
    fn touched_chunks_handles_boundaries_overlaps_and_empty_payloads() {
        let len = (SOURCE_CHUNK_BYTES as u64) * 5;
        let zero_only = touched_chunks_for_ranges(
            len,
            &[ByteRange {
                offset: 120_000,
                len: 0,
            }],
        )
        .unwrap();
        assert_eq!(zero_only, vec![0]);

        assert_eq!(
            touched_chunks_for_ranges(0, &[]).unwrap(),
            Vec::<u32>::new()
        );

        let boundary = touched_chunks_for_ranges(
            len,
            &[
                ByteRange {
                    offset: (SOURCE_CHUNK_BYTES as u64) * 2 - 4,
                    len: 8,
                },
                ByteRange {
                    offset: (SOURCE_CHUNK_BYTES as u64) * 2 - 1,
                    len: 2,
                },
                ByteRange {
                    offset: 10,
                    len: 20,
                },
            ],
        )
        .unwrap();
        assert_eq!(boundary, vec![0, 1, 2]);

        let out_of_bounds = touched_chunks_for_ranges(
            len,
            &[ByteRange {
                offset: len,
                len: 1,
            }],
        );
        assert!(out_of_bounds.is_err());

        let sample = pattern_bytes(SOURCE_CHUNK_BYTES * 2 + 19);
        let snap = SourceSnapshot::owned(None, sample);
        let tree = snap.chunk_tree().unwrap();
        let valid_chunks = vec![(0, tree.leaf(0).unwrap()), (2, tree.leaf(2).unwrap())];
        verify_snapshot_chunks(&snap, &valid_chunks).unwrap();
        let mut wrong = valid_chunks;
        wrong[1].1[0] ^= 1;
        assert!(verify_snapshot_chunks(&snap, &wrong).is_err());
    }
}
