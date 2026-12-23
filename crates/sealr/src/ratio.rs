//! Pure compression-ratio comparison.

/// Theoretical maximum expansion ceiling for raw Deflate streams (1032:1).
///
/// Used as the per-member sanity ceiling when [`crate::RatioScope::Archive`] is
/// selected on `sealr.policy.v13`.
pub const ARCHIVE_RATIO_MEMBER_CEILING: u64 = 1_032;

/// Per-member sanity ceiling paired with an archive-level ratio budget.
///
/// `max_ratio == 0` stays `0` so any positive uncompressed byte is still
/// refused. Positive budgets enforce at least [`ARCHIVE_RATIO_MEMBER_CEILING`],
/// or `max_ratio` itself when configured higher.
pub(crate) const fn archive_member_sanity_ceiling(max_ratio: u64) -> u64 {
    if max_ratio == 0 {
        0
    } else if max_ratio > ARCHIVE_RATIO_MEMBER_CEILING {
        max_ratio
    } else {
        ARCHIVE_RATIO_MEMBER_CEILING
    }
}

/// Strict greater-than comparison of uncompressed/compressed against `max_ratio`.
///
/// `uncomp == max_ratio * comp` passes. `comp == 0` is infinite when `uncomp > 0`
/// and passes only when both sides are zero. `max_ratio == 0` is not "off";
/// disable the check with `None`.
pub fn ratio_exceeds(uncomp: u64, comp: u64, max_ratio: u64) -> bool {
    if comp == 0 {
        return uncomp > 0;
    }
    // The product of two u64 values always fits in u128 exactly.
    let product = u128::from(max_ratio) * u128::from(comp);
    u128::from(uncomp) > product
}

/// Strict greater-than comparison of cumulative archive uncompressed bytes
/// (`prior_uncomp + member_uncomp`) divided by total compressed bytes
/// (`archive_comp`) against `max_ratio`.
///
/// Performed in widened `u128` arithmetic so neither sum nor product overflows.
pub(crate) fn archive_ratio_exceeds(
    prior_uncomp: u64,
    member_uncomp: u64,
    archive_comp: u64,
    max_ratio: u64,
) -> bool {
    let total_uncomp = u128::from(prior_uncomp) + u128::from(member_uncomp);
    if archive_comp == 0 {
        return total_uncomp > 0;
    }
    let product = u128::from(max_ratio) * u128::from(archive_comp);
    total_uncomp > product
}

/// POSIX/GNU tar write records. GNU tar's default blocking factor is 20.
pub(crate) const TAR_RECORD_LEN: u64 = 10_240;
pub(crate) const TAR_TERMINATOR_LEN: u64 = 1_024;
/// Maximum mandatory TAR framing bytes excluded by `derived_tar_ratio_numerator`:
/// the 1,024-byte two-zero-block terminator plus at most 10,239 bytes finishing
/// the 10,240-byte record that contains the end of that terminator (at most
/// 10,752 bytes for 512-byte-aligned TAR when the terminator straddles a record
/// boundary).
pub(crate) const MAX_EXCLUDED_TAR_FRAMING: u64 = TAR_TERMINATOR_LEN + TAR_RECORD_LEN - 1;

/// Effective pre-decode byte limit for a compressed TAR wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DerivedDecodeCap {
    /// Maximum decoded bytes allowed before the wrapper stops decoding.
    pub(crate) limit: u64,
    /// Present when `max_ratio` tightened `limit` strictly below
    /// `max_derived_archive_bytes`.
    pub(crate) ratio_bound: Option<u64>,
}

/// Bound decoded TAR bytes before decompression using `max_ratio` and the
/// compressed source size.
///
/// Any archive admitted by `derived_ratio_stop` satisfies:
/// `decoded_len <= numerator + MAX_EXCLUDED_TAR_FRAMING <= max_ratio * comp + MAX_EXCLUDED_TAR_FRAMING <= max_ratio * source_len + MAX_EXCLUDED_TAR_FRAMING`.
/// Stopping the decoder once output exceeds this bound refuses nothing that
/// would otherwise be admitted while preventing small bombs from spooling up to
/// `max_derived_archive_bytes`.
pub(crate) fn derived_tar_decode_cap(
    max_derived_archive_bytes: u64,
    source_len: u64,
    max_ratio: Option<u64>,
) -> DerivedDecodeCap {
    let Some(max_ratio) = max_ratio else {
        return DerivedDecodeCap {
            limit: max_derived_archive_bytes,
            ratio_bound: None,
        };
    };
    let ratio_cap = max_ratio
        .saturating_mul(source_len)
        .saturating_add(MAX_EXCLUDED_TAR_FRAMING);
    if ratio_cap < max_derived_archive_bytes {
        DerivedDecodeCap {
            limit: ratio_cap,
            ratio_bound: Some(max_ratio),
        }
    } else {
        DerivedDecodeCap {
            limit: max_derived_archive_bytes,
            ratio_bound: None,
        }
    }
}

/// Bytes charged to a derived TAR compression ratio.
///
/// The verified 1024-byte terminator and the verified all-zero bytes that
/// finish the 10240-byte record containing the end of that terminator are
/// mandatory framing, not payload expansion (at most 10,752 bytes for
/// 512-byte-aligned TAR when the terminator straddles a record boundary). Every
/// other decoded byte stays in the numerator, including member headers, member
/// payloads, per-member block padding, and trailing zeros past that record. A
/// terminator that is not exactly 1024 bytes or is not adjacent to the
/// trailing-zero range charges the full decoded length.
pub(crate) fn derived_tar_ratio_numerator(
    decoded_len: u64,
    terminator_offset: u64,
    terminator_len: u64,
    trailing_offset: u64,
    trailing_len: u64,
) -> u64 {
    if terminator_len != TAR_TERMINATOR_LEN {
        return decoded_len;
    }
    let Some(terminator_end) = terminator_offset.checked_add(terminator_len) else {
        return decoded_len;
    };
    if trailing_offset != terminator_end || terminator_end > decoded_len {
        return decoded_len;
    }
    let records = terminator_end.div_ceil(TAR_RECORD_LEN);
    let Some(record_end) = records.checked_mul(TAR_RECORD_LEN) else {
        return decoded_len;
    };
    let mandatory_pad = record_end.saturating_sub(terminator_end);
    let excluded_pad = mandatory_pad.min(trailing_len);
    let Some(excluded) = TAR_TERMINATOR_LEN.checked_add(excluded_pad) else {
        return decoded_len;
    };
    decoded_len.saturating_sub(excluded.min(decoded_len))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(kissat)]
    fn ratio_exceeds_matches_checked_product_oracle() {
        let uncomp: u64 = kani::any();
        let comp: u64 = kani::any();
        let max_ratio: u64 = kani::any();
        let expected = max_ratio
            .checked_mul(comp)
            .is_some_and(|threshold| uncomp > threshold);

        assert_eq!(ratio_exceeds(uncomp, comp, max_ratio), expected);
    }

    #[kani::proof]
    fn derived_tar_ratio_numerator_bounds_excluded_framing() {
        let decoded_len: u64 = kani::any();
        let terminator_offset: u64 = kani::any();
        let terminator_len: u64 = kani::any();
        let trailing_offset: u64 = kani::any();
        let trailing_len: u64 = kani::any();

        let numerator = derived_tar_ratio_numerator(
            decoded_len,
            terminator_offset,
            terminator_len,
            trailing_offset,
            trailing_len,
        );
        assert!(numerator <= decoded_len);
        assert!(decoded_len - numerator <= MAX_EXCLUDED_TAR_FRAMING);

        let valid_terminator = terminator_len == TAR_TERMINATOR_LEN
            && terminator_offset
                .checked_add(terminator_len)
                .is_some_and(|end| trailing_offset == end && end <= decoded_len);
        if !valid_terminator {
            assert_eq!(numerator, decoded_len);
        }
    }

    #[kani::proof]
    #[kani::solver(kissat)]
    fn derived_tar_decode_cap_matches_wide_oracle_and_admits_ratio() {
        let decoded_len: u64 = kani::any();
        let numerator: u64 = kani::any();
        let compressed_len: u64 = kani::any();
        let max_ratio: u64 = kani::any();
        let max_derived: u64 = kani::any();
        kani::assume(numerator <= decoded_len);
        kani::assume(decoded_len - numerator <= MAX_EXCLUDED_TAR_FRAMING);
        kani::assume(decoded_len <= max_derived);

        let uncapped = derived_tar_decode_cap(max_derived, compressed_len, None);
        assert_eq!(
            uncapped,
            DerivedDecodeCap {
                limit: max_derived,
                ratio_bound: None,
            }
        );

        let cap = derived_tar_decode_cap(max_derived, compressed_len, Some(max_ratio));
        let wide_cap = u128::from(max_ratio) * u128::from(compressed_len)
            + u128::from(MAX_EXCLUDED_TAR_FRAMING);
        if wide_cap < u128::from(max_derived) {
            assert_eq!(
                cap,
                DerivedDecodeCap {
                    limit: wide_cap as u64,
                    ratio_bound: Some(max_ratio),
                }
            );
        } else {
            assert_eq!(
                cap,
                DerivedDecodeCap {
                    limit: max_derived,
                    ratio_bound: None,
                }
            );
        }

        if !ratio_exceeds(numerator, compressed_len, max_ratio) {
            assert!(decoded_len <= cap.limit);
        }
    }

    #[kani::proof]
    #[kani::solver(kissat)]
    fn archive_ratio_exceeds_matches_wide_oracle() {
        let prior_uncomp: u64 = kani::any();
        let member_uncomp: u64 = kani::any();
        let archive_comp: u64 = kani::any();
        let max_ratio: u64 = kani::any();

        let total_uncomp = u128::from(prior_uncomp) + u128::from(member_uncomp);
        let expected = if archive_comp == 0 {
            total_uncomp > 0
        } else {
            let max_allowed = max_ratio
                .checked_mul(archive_comp)
                .map(u128::from)
                .unwrap_or_else(|| u128::from(max_ratio) * u128::from(archive_comp));
            total_uncomp > max_allowed
        };
        assert_eq!(
            archive_ratio_exceeds(prior_uncomp, member_uncomp, archive_comp, max_ratio),
            expected
        );

        let ceiling = archive_member_sanity_ceiling(max_ratio);
        if max_ratio == 0 {
            assert_eq!(ceiling, 0);
        } else {
            assert!(ceiling >= ARCHIVE_RATIO_MEMBER_CEILING);
            assert!(ceiling >= max_ratio);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratio_exceeds_table() {
        assert!(!ratio_exceeds(1000, 10, 100));
        assert!(ratio_exceeds(1001, 10, 100));
        assert!(!ratio_exceeds(100, 1, 100));
        assert!(ratio_exceeds(101, 1, 100));
        assert!(!ratio_exceeds(50, 50, 100));
        assert!(ratio_exceeds(51, 50, 1));
        assert!(!ratio_exceeds(0, 0, 100));
        assert!(!ratio_exceeds(0, 1, 100));
        assert!(ratio_exceeds(1, 0, 100));
        assert!(!ratio_exceeds(1, 1, 1));
        assert!(ratio_exceeds(2, 1, 1));
        assert!(!ratio_exceeds(u64::MAX, u64::MAX, 100));
        assert!(ratio_exceeds(u64::MAX, 1, 100));
        let exact_comp = u64::MAX / 100;
        assert!(!ratio_exceeds(
            exact_comp.saturating_mul(100),
            exact_comp,
            100
        ));
        assert!(ratio_exceeds(
            exact_comp.saturating_mul(100).saturating_add(1),
            exact_comp,
            100
        ));
        let mantissa = (1_u64 << 53) + 1;
        assert!(ratio_exceeds(mantissa, 1, 1_u64 << 53));
    }

    #[test]
    fn derived_tar_numerator_excludes_only_terminator_record_framing() {
        // One small ustar member: header and payload end at 1024, the
        // terminator occupies 1024..2048, and the rest of that record is pad.
        assert_eq!(
            derived_tar_ratio_numerator(10_240, 1_024, 1_024, 2_048, 8_192),
            1_024
        );
        // Empty member: the header ends at 512 and the terminator at 1536.
        assert_eq!(
            derived_tar_ratio_numerator(10_240, 512, 1_024, 1_536, 8_704),
            512
        );
        // Hand-built archives with no record padding still drop the terminator.
        assert_eq!(
            derived_tar_ratio_numerator(2_048, 1_024, 1_024, 2_048, 0),
            1_024
        );
        // A terminator that straddles a 10,240-byte record boundary excludes
        // both the 1,024-byte terminator and the remaining 9,728 zero bytes
        // finishing the second record (10,752 bytes total).
        assert_eq!(
            derived_tar_ratio_numerator(20_480, 9_728, 1_024, 10_752, 9_728),
            9_728
        );
        // A terminator that already ends on a record boundary has no mandatory
        // pad. Zeros in the following record stay charged.
        assert_eq!(
            derived_tar_ratio_numerator(20_480, 9_216, 1_024, 10_240, 10_240),
            19_456
        );
        // Zeros past the record that contains the terminator stay charged.
        assert_eq!(
            derived_tar_ratio_numerator(20_480, 1_024, 1_024, 2_048, 18_432),
            1_024 + 10_240
        );
        // A 2 MiB member is not framing.
        let decoded = 2 * 1024 * 1024;
        let numerator =
            derived_tar_ratio_numerator(decoded, decoded - 9_216, 1_024, decoded - 8_192, 8_192);
        assert!(numerator > 2 * 1024 * 1024 - 10_240);
        assert_eq!(derived_tar_ratio_numerator(10_240, 0, 512, 512, 0), 10_240);
        assert_eq!(
            derived_tar_ratio_numerator(10_240, 2_048, 1_024, 4_000, 8_192),
            10_240
        );
    }

    #[test]
    fn ratio_exceeds_matches_an_independent_small_domain_oracle() {
        fn oracle(uncomp: u64, comp: u64, max_ratio: u64) -> bool {
            if comp == 0 {
                return uncomp > 0;
            }
            let quotient = uncomp / comp;
            let remainder = uncomp % comp;
            quotient > max_ratio || (quotient == max_ratio && remainder > 0)
        }

        for uncomp in 0..=255 {
            for comp in 0..=64 {
                for max_ratio in 0..=64 {
                    assert_eq!(
                        ratio_exceeds(uncomp, comp, max_ratio),
                        oracle(uncomp, comp, max_ratio),
                        "uncomp={uncomp}, comp={comp}, max_ratio={max_ratio}"
                    );
                }
            }
        }
    }

    #[test]
    fn derived_tar_decode_cap_bounds_small_inputs_and_respects_derived_ceiling() {
        // Without max_ratio, the derived ceiling stands unchanged.
        assert_eq!(
            derived_tar_decode_cap(512 * 1024 * 1024, 490, None),
            DerivedDecodeCap {
                limit: 512 * 1024 * 1024,
                ratio_bound: None,
            }
        );
        // Small 490-byte bomb with 100:1 ratio caps at 490 * 100 + 11,263 = 60,263 bytes.
        assert_eq!(
            derived_tar_decode_cap(512 * 1024 * 1024, 490, Some(100)),
            DerivedDecodeCap {
                limit: 49_000 + MAX_EXCLUDED_TAR_FRAMING,
                ratio_bound: Some(100),
            }
        );
        // When max_derived_archive_bytes is already tighter, keep it with ratio_bound = None.
        assert_eq!(
            derived_tar_decode_cap(20_000, 490, Some(100)),
            DerivedDecodeCap {
                limit: 20_000,
                ratio_bound: None,
            }
        );
        // Overflow saturates safely and falls back to max_derived_archive_bytes.
        assert_eq!(
            derived_tar_decode_cap(512 * 1024 * 1024, u64::MAX, Some(100)),
            DerivedDecodeCap {
                limit: 512 * 1024 * 1024,
                ratio_bound: None,
            }
        );
    }

    #[test]
    fn archive_ratio_exceeds_and_member_sanity_ceiling_boundaries() {
        assert_eq!(archive_member_sanity_ceiling(0), 0);
        assert_eq!(
            archive_member_sanity_ceiling(1),
            ARCHIVE_RATIO_MEMBER_CEILING
        );
        assert_eq!(archive_member_sanity_ceiling(100), 1_032);
        assert_eq!(archive_member_sanity_ceiling(1_032), 1_032);
        assert_eq!(archive_member_sanity_ceiling(2_000), 2_000);

        assert!(!archive_ratio_exceeds(0, 0, 0, 100));
        assert!(archive_ratio_exceeds(0, 1, 0, 100));
        assert!(archive_ratio_exceeds(1, 0, 0, 0));
        assert!(!archive_ratio_exceeds(400, 600, 10, 100));
        assert!(archive_ratio_exceeds(400, 601, 10, 100));
        assert!(!archive_ratio_exceeds(u64::MAX, u64::MAX, u64::MAX, 2));
        assert!(archive_ratio_exceeds(u64::MAX, u64::MAX, u64::MAX, 1));
    }
}
