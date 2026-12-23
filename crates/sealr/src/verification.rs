//! Shared bounded member-payload verification.

use std::io::{BufRead, Read, Write};

use crc32fast::Hasher as Crc;
use sha2::{Digest, Sha256};

use crate::deflate::DeflateDecoder;

use crate::findings::{Finding, FindingCode};
use crate::ir::{IrMember, MemberEvidence};
use crate::policy::{RatioScope, ResourceBudget};
use crate::quota::{QuotaError, QuotaState};
use crate::ratio::{archive_member_sanity_ceiling, archive_ratio_exceeds, ratio_exceeds};
use crate::snapshot::finding_from_io;
use crate::snapshot::{DomainRange, SnapshotDomainId, SnapshotSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PayloadPlan {
    source: DomainRange,
    codec: PayloadCodec,
    pub(crate) compressed_size: u64,
    uncompressed_size: u64,
    integrity: PayloadIntegrity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PayloadCodec {
    Raw,
    Deflate,
    Unsupported(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PayloadIntegrity {
    None,
    Crc32(u32),
}

pub(crate) fn planned_payload_reader<'s, 'a>(
    snapshots: &'s SnapshotSet<'a>,
    plan: &PayloadPlan,
    member_name: &str,
) -> Result<crate::snapshot::SnapshotRangeReader<'s, 'a>, Finding> {
    snapshots
        .reader(plan.source)
        .map_err(|finding| finding.on(member_name))
}

impl PayloadPlan {
    pub(crate) fn from_ir(member: &IrMember) -> Self {
        match &member.evidence {
            MemberEvidence::Zip(zip) => Self {
                source: DomainRange::original(zip.source_ranges.compressed_payload),
                codec: payload_codec_from_zip_method(zip.method),
                compressed_size: zip.declared_comp_size,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::Crc32(zip.declared_crc),
            },
            MemberEvidence::Zip64(zip64) => Self {
                source: DomainRange::original(zip64.zip.source_ranges.compressed_payload),
                codec: payload_codec_from_zip_method(zip64.zip.method),
                compressed_size: zip64.zip.declared_comp_size,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::Crc32(zip64.zip.declared_crc),
            },
            MemberEvidence::Tar(tar) => Self {
                source: DomainRange::original(tar.payload),
                codec: PayloadCodec::Raw,
                compressed_size: tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarGzip(tar) => Self {
                source: DomainRange {
                    domain: SnapshotDomainId::FIRST_DERIVED,
                    range: tar.payload,
                },
                codec: PayloadCodec::Raw,
                compressed_size: tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarPax(tar_pax) => Self {
                source: DomainRange::original(tar_pax.tar.payload),
                codec: PayloadCodec::Raw,
                compressed_size: tar_pax.tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarGnuLongName(tar_gnu) => Self {
                source: DomainRange::original(tar_gnu.tar.payload),
                codec: PayloadCodec::Raw,
                compressed_size: tar_gnu.tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarGzipPax(tar_pax) => Self {
                source: DomainRange {
                    domain: SnapshotDomainId::FIRST_DERIVED,
                    range: tar_pax.tar.payload,
                },
                codec: PayloadCodec::Raw,
                compressed_size: tar_pax.tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarGzipGnuLongName(tar_gnu) => Self {
                source: DomainRange {
                    domain: SnapshotDomainId::FIRST_DERIVED,
                    range: tar_gnu.tar.payload,
                },
                codec: PayloadCodec::Raw,
                compressed_size: tar_gnu.tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarZstd(tar) => Self {
                source: DomainRange {
                    domain: SnapshotDomainId::FIRST_DERIVED,
                    range: tar.payload,
                },
                codec: PayloadCodec::Raw,
                compressed_size: tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarXz(tar) => Self {
                source: DomainRange {
                    domain: SnapshotDomainId::FIRST_DERIVED,
                    range: tar.payload,
                },
                codec: PayloadCodec::Raw,
                compressed_size: tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::TarBzip2(tar) => Self {
                source: DomainRange {
                    domain: SnapshotDomainId::FIRST_DERIVED,
                    range: tar.payload,
                },
                codec: PayloadCodec::Raw,
                compressed_size: tar.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: PayloadIntegrity::None,
            },
            MemberEvidence::SevenZ(sevenz) => Self {
                source: DomainRange::original(sevenz.payload),
                codec: PayloadCodec::Raw,
                compressed_size: sevenz.payload.len,
                uncompressed_size: member.declared_uncomp_size,
                integrity: match sevenz.declared_crc {
                    Some(crc) => PayloadIntegrity::Crc32(crc),
                    None => PayloadIntegrity::None,
                },
            },
        }
    }

    pub(crate) fn from_zip(member: &crate::zip::ZipMember) -> Self {
        Self {
            source: DomainRange::original(member.source_ranges.compressed_payload),
            codec: payload_codec_from_zip_method(member.method),
            compressed_size: member.comp_size,
            uncompressed_size: member.uncomp_size,
            integrity: PayloadIntegrity::Crc32(member.crc),
        }
    }

    pub(crate) fn from_tar(member: &crate::tar::TarMember) -> Self {
        Self {
            source: DomainRange::original(member.payload),
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_gzip(member: &crate::tar::TarMember) -> Self {
        Self {
            source: DomainRange {
                domain: SnapshotDomainId::FIRST_DERIVED,
                range: member.payload,
            },
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_bzip2(member: &crate::tar::TarMember) -> Self {
        Self {
            source: DomainRange {
                domain: SnapshotDomainId::FIRST_DERIVED,
                range: member.payload,
            },
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_zstd(member: &crate::tar::TarMember) -> Self {
        Self {
            source: DomainRange {
                domain: SnapshotDomainId::FIRST_DERIVED,
                range: member.payload,
            },
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_xz(member: &crate::tar::TarMember) -> Self {
        Self {
            source: DomainRange {
                domain: SnapshotDomainId::FIRST_DERIVED,
                range: member.payload,
            },
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_pax(member: &crate::tar_pax::PaxMember) -> Self {
        Self {
            source: DomainRange::original(member.payload),
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_gnu_longname(member: &crate::tar_gnu::GnuLongNameMember) -> Self {
        Self {
            source: DomainRange::original(member.payload),
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_gzip_pax(member: &crate::tar_pax::PaxMember) -> Self {
        Self {
            source: DomainRange {
                domain: SnapshotDomainId::FIRST_DERIVED,
                range: member.payload,
            },
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn from_tar_gzip_gnu_longname(member: &crate::tar_gnu::GnuLongNameMember) -> Self {
        Self {
            source: DomainRange {
                domain: SnapshotDomainId::FIRST_DERIVED,
                range: member.payload,
            },
            codec: PayloadCodec::Raw,
            compressed_size: member.payload.len,
            uncompressed_size: member.size,
            integrity: PayloadIntegrity::None,
        }
    }

    pub(crate) fn matches_member(self, member: &IrMember) -> bool {
        self == Self::from_ir(member)
    }

    #[cfg(test)]
    pub(crate) fn set_test_domain(&mut self, domain: SnapshotDomainId) {
        self.source.domain = domain;
    }
}

fn payload_codec_from_zip_method(method: u16) -> PayloadCodec {
    match method {
        0 => PayloadCodec::Raw,
        8 => PayloadCodec::Deflate,
        method => PayloadCodec::Unsupported(method),
    }
}

#[cfg(test)]
thread_local! {
    static VERIFY_PAYLOAD_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_verify_payload_calls() {
    VERIFY_PAYLOAD_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(crate) fn verify_payload_calls() -> u64 {
    VERIFY_PAYLOAD_CALLS.with(std::cell::Cell::get)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ArchiveRatioBudget {
    pub(crate) max_ratio: u64,
    pub(crate) archive_comp_bytes: u64,
    pub(crate) prior_uncomp_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PayloadRatioPolicy {
    pub(crate) member_max_ratio: Option<u64>,
    pub(crate) archive_budget: Option<ArchiveRatioBudget>,
}

impl PayloadRatioPolicy {
    pub(crate) const fn per_member(max_ratio: Option<u64>) -> Self {
        Self {
            member_max_ratio: max_ratio,
            archive_budget: None,
        }
    }

    pub(crate) const fn from_scope(
        scope: RatioScope,
        max_ratio: Option<u64>,
        archive_comp_bytes: u64,
        prior_uncomp_bytes: u64,
    ) -> Self {
        match scope {
            RatioScope::PerMember => Self::per_member(max_ratio),
            RatioScope::Archive => match max_ratio {
                Some(max_ratio) => Self {
                    member_max_ratio: Some(archive_member_sanity_ceiling(max_ratio)),
                    archive_budget: Some(ArchiveRatioBudget {
                        max_ratio,
                        archive_comp_bytes,
                        prior_uncomp_bytes,
                    }),
                },
                None => Self::per_member(None),
            },
        }
    }
}

pub(crate) fn verify_payload(
    payload: impl BufRead,
    member: PayloadPlan,
    budget: ResourceBudget,
    remaining_total: u64,
    writer: &mut impl Write,
) -> Result<(u64, u32, [u8; 32]), Finding> {
    verify_payload_with_ratio(
        payload,
        member,
        budget,
        PayloadRatioPolicy::per_member(budget.max_ratio),
        remaining_total,
        writer,
    )
}

pub(crate) fn verify_payload_with_ratio(
    mut payload: impl BufRead,
    member: PayloadPlan,
    budget: ResourceBudget,
    ratio_policy: PayloadRatioPolicy,
    remaining_total: u64,
    writer: &mut impl Write,
) -> Result<(u64, u32, [u8; 32]), Finding> {
    #[cfg(test)]
    VERIFY_PAYLOAD_CALLS.with(|calls| calls.set(calls.get() + 1));

    let mut actual = QuotaState::new(u64::MAX);
    let mut crc = Crc::new();
    let mut sha = Sha256::new();
    let mut consume = |chunk: &[u8]| -> Result<(), Finding> {
        let actual_bytes = actual
            .consume(chunk.len() as u64)
            .map_err(|error| match error {
                QuotaError::Overflow => Finding::error(
                    FindingCode::QuotaOverflow,
                    "actual member size overflowed u64",
                ),
                QuotaError::Exceeded { .. } => {
                    unreachable!("u64::MAX quota cannot be exceeded without overflow")
                }
            })?;
        if actual_bytes > member.uncompressed_size {
            return Err(Finding::error(
                FindingCode::QuotaDeclaredLie,
                "actual bytes exceeded the declared uncompressed size",
            ));
        }
        if actual_bytes > budget.max_member_bytes {
            return Err(Finding::error(
                FindingCode::QuotaMember,
                "actual bytes exceeded the member cap",
            ));
        }
        if actual_bytes > remaining_total {
            return Err(Finding::error(
                FindingCode::QuotaTotal,
                "actual bytes exceeded the remaining archive cap",
            ));
        }
        if let Some(max_ratio) = ratio_policy.member_max_ratio
            && ratio_exceeds(actual_bytes, member.compressed_size, max_ratio)
        {
            let detail = if ratio_policy.archive_budget.is_some() {
                format!(
                    "actual {}:{} exceeded per-member sanity ceiling {max_ratio}:1",
                    actual_bytes, member.compressed_size
                )
            } else {
                format!(
                    "actual {}:{} exceeded {max_ratio}:1",
                    actual_bytes, member.compressed_size
                )
            };
            return Err(Finding::error(FindingCode::QuotaRatio, detail));
        }
        if let Some(archive_budget) = ratio_policy.archive_budget
            && archive_ratio_exceeds(
                archive_budget.prior_uncomp_bytes,
                actual_bytes,
                archive_budget.archive_comp_bytes,
                archive_budget.max_ratio,
            )
        {
            return Err(Finding::error(
                FindingCode::QuotaRatio,
                format!(
                    "actual archive total {}:{} exceeded {}:1",
                    u128::from(archive_budget.prior_uncomp_bytes) + u128::from(actual_bytes),
                    archive_budget.archive_comp_bytes,
                    archive_budget.max_ratio
                ),
            ));
        }
        writer.write_all(chunk).map_err(|error| {
            Finding::error(FindingCode::MaterializeIo, format!("write member: {error}"))
        })?;
        crc.update(chunk);
        sha.update(chunk);
        Ok(())
    };

    match member.codec {
        PayloadCodec::Raw => {
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let read = payload.read(&mut buffer).map_err(|error| {
                    finding_from_io(&error).unwrap_or_else(|| {
                        Finding::error(
                            FindingCode::SourceIo,
                            format!("read stored member payload: {error}"),
                        )
                    })
                })?;
                if read == 0 {
                    break;
                }
                consume(&buffer[..read])?;
            }
        }
        PayloadCodec::Deflate => {
            let mut decoder = DeflateDecoder::new(payload);
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let read = decoder.read(&mut buffer).map_err(|error| {
                    finding_from_io(&error).unwrap_or_else(|| {
                        Finding::error(
                            FindingCode::CodecDeflateInvalidStream,
                            format!("deflate: {error}"),
                        )
                    })
                })?;
                if read == 0 {
                    break;
                }
                consume(&buffer[..read])?;
            }
            let consumed = decoder.total_in();
            if consumed != member.compressed_size {
                return Err(Finding::error(
                    FindingCode::CodecDeflateTrailingInput,
                    format!(
                        "deflate consumed {consumed} of {} declared compressed bytes",
                        member.compressed_size
                    ),
                ));
            }
            if decoder.total_out() != actual.used() {
                return Err(Finding::error(
                    FindingCode::CodecDeflateInvalidStream,
                    "deflate output accounting disagreed with the verified byte count",
                ));
            }
        }
        PayloadCodec::Unsupported(method) => {
            return Err(Finding::error(
                FindingCode::MethodUnsupported,
                format!("method {method}"),
            ));
        }
    }
    let actual = actual.used();
    if actual != member.uncompressed_size {
        return Err(Finding::error(
            FindingCode::QuotaDeclaredLie,
            format!(
                "actual size {actual} != declared size {}",
                member.uncompressed_size
            ),
        ));
    }
    let crc = crc.finalize();
    if let PayloadIntegrity::Crc32(expected) = member.integrity
        && crc != expected
    {
        return Err(Finding::error(
            FindingCode::CrcMismatch,
            format!("got {crc:08x} want {expected:08x}"),
        ));
    }
    Ok((actual, crc, sha.finalize().into()))
}

pub(crate) fn digest_hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
