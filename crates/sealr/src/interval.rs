//! Pure checked half-open intervals and exact partition validation.
//!
//! ZIP discovery and the codec-free covering audit share this arithmetic so
//! overflow, containment, gaps, and overlap have one production definition.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CheckedInterval {
    start: u64,
    end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntervalError {
    EndOverflow,
    Reversed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PartitionError {
    EmptyPart { index: usize },
    PartOutside { index: usize },
    MissingParts,
    GapBeforeFirst { index: usize },
    Overlap { index: usize },
    Gap { index: usize },
    GapAfterLast { index: usize },
}

impl CheckedInterval {
    pub(crate) fn from_offset_len(offset: u64, len: u64) -> Result<Self, IntervalError> {
        let end = offset.checked_add(len).ok_or(IntervalError::EndOverflow)?;
        Ok(Self { start: offset, end })
    }

    pub(crate) fn from_bounds(start: u64, end: u64) -> Result<Self, IntervalError> {
        if end < start {
            return Err(IntervalError::Reversed);
        }
        Ok(Self { start, end })
    }

    pub(crate) fn start(self) -> u64 {
        self.start
    }

    pub(crate) fn end(self) -> u64 {
        self.end
    }

    pub(crate) fn is_empty(self) -> bool {
        self.start == self.end
    }

    pub(crate) fn contains(self, inner: Self) -> bool {
        inner.start >= self.start && inner.end <= self.end
    }
}

/// Validate that nonempty `parts`, in any input order, cover `outer` exactly
/// once. The returned index always refers to the original `parts` slice.
pub(crate) fn exact_partition(
    outer: CheckedInterval,
    parts: &[CheckedInterval],
) -> Result<(), PartitionError> {
    if parts.is_empty() {
        return if outer.is_empty() {
            Ok(())
        } else {
            Err(PartitionError::MissingParts)
        };
    }

    let mut ordered: Vec<(usize, CheckedInterval)> = parts.iter().copied().enumerate().collect();
    ordered.sort_by_key(|(_, interval)| interval.start);

    for (index, interval) in &ordered {
        if interval.is_empty() {
            return Err(PartitionError::EmptyPart { index: *index });
        }
        if !outer.contains(*interval) {
            return Err(PartitionError::PartOutside { index: *index });
        }
    }

    let (first_index, first) = ordered[0];
    if first.start != outer.start {
        return Err(PartitionError::GapBeforeFirst { index: first_index });
    }

    for window in ordered.windows(2) {
        let previous = window[0].1;
        let (index, next) = window[1];
        if previous.end > next.start {
            return Err(PartitionError::Overlap { index });
        }
        if previous.end < next.start {
            return Err(PartitionError::Gap { index });
        }
    }

    let (last_index, last) = ordered[ordered.len() - 1];
    if last.end != outer.end {
        return Err(PartitionError::GapAfterLast { index: last_index });
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn interval_offset_len_matches_wide_oracle() {
        let offset: u64 = kani::any();
        let len: u64 = kani::any();
        let wide_end = u128::from(offset) + u128::from(len);
        let actual = CheckedInterval::from_offset_len(offset, len);

        if wide_end <= u128::from(u64::MAX) {
            let interval = actual.expect("representable end must be accepted");
            assert_eq!(interval.start(), offset);
            assert_eq!(interval.end(), wide_end as u64);
        } else {
            assert_eq!(actual, Err(IntervalError::EndOverflow));
        }
    }

    fn any_interval() -> CheckedInterval {
        let start: u64 = kani::any();
        let end: u64 = kani::any();
        kani::assume(start <= end);
        CheckedInterval { start, end }
    }

    fn count_covering(parts: &[CheckedInterval], point: u64) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < parts.len() {
            let part = parts[i];
            if part.start() <= point && point < part.end() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    fn endpoint_coverage_oracle(outer: CheckedInterval, parts: &[CheckedInterval]) -> bool {
        if parts.is_empty() {
            return outer.is_empty();
        }
        if outer.is_empty() {
            return false;
        }
        let mut i = 0;
        while i < parts.len() {
            let part = parts[i];
            if part.is_empty() || !outer.contains(part) {
                return false;
            }
            i += 1;
        }
        if count_covering(parts, outer.start()) != 1 {
            return false;
        }
        let mut j = 0;
        while j < parts.len() {
            let part = parts[j];
            if count_covering(parts, part.start()) != 1 {
                return false;
            }
            if part.end() < outer.end() && count_covering(parts, part.end()) != 1 {
                return false;
            }
            j += 1;
        }
        true
    }

    fn check_pointwise_sound_result(
        outer: CheckedInterval,
        slice: &[CheckedInterval],
        point: u64,
        result: Result<(), PartitionError>,
    ) {
        match result {
            Ok(()) => {
                assert_eq!(outer.is_empty(), slice.is_empty());
                let mut i = 0;
                while i < slice.len() {
                    assert!(!slice[i].is_empty());
                    i += 1;
                }
                let in_outer = outer.start() <= point && point < outer.end();
                assert_eq!(count_covering(slice, point), usize::from(in_outer));
            }
            Err(PartitionError::MissingParts) => {
                assert!(slice.is_empty() && !outer.is_empty());
            }
            Err(PartitionError::EmptyPart { index }) => {
                assert!(index < slice.len() && slice[index].is_empty());
            }
            Err(PartitionError::PartOutside { index }) => {
                assert!(index < slice.len() && !outer.contains(slice[index]));
            }
            Err(
                PartitionError::GapBeforeFirst { index }
                | PartitionError::Overlap { index }
                | PartitionError::Gap { index }
                | PartitionError::GapAfterLast { index },
            ) => {
                assert!(index < slice.len());
            }
        }
    }

    fn check_pointwise_sound(outer: CheckedInterval, slice: &[CheckedInterval], point: u64) {
        let result = exact_partition(outer, slice);
        check_pointwise_sound_result(outer, slice, point, result);
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn exact_partition_zero_and_one_part_sound_and_complete() {
        let outer = any_interval();
        let point: u64 = kani::any();
        let non_empty_list: bool = kani::any();

        if !non_empty_list {
            let result = exact_partition(outer, &[]);
            check_pointwise_sound_result(outer, &[], point, result);
            assert_eq!(result.is_ok(), outer.is_empty());
        } else {
            let parts = [any_interval()];
            let result = exact_partition(outer, &parts);
            check_pointwise_sound_result(outer, &parts, point, result);
            assert_eq!(result.is_ok(), endpoint_coverage_oracle(outer, &parts));
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn exact_partition_two_parts_sound_and_complete() {
        let outer = any_interval();
        let parts = [any_interval(), any_interval()];
        let point: u64 = kani::any();
        let result = exact_partition(outer, &parts);
        check_pointwise_sound_result(outer, &parts, point, result);
        assert_eq!(result.is_ok(), endpoint_coverage_oracle(outer, &parts));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(kissat)]
    fn exact_partition_three_parts_sound_and_complete() {
        let outer = any_interval();
        let parts = [any_interval(), any_interval(), any_interval()];
        let point: u64 = kani::any();
        let result = exact_partition(outer, &parts);
        check_pointwise_sound_result(outer, &parts, point, result);
        assert_eq!(result.is_ok(), endpoint_coverage_oracle(outer, &parts));
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn exact_partition_four_parts_accepted_covers_every_point_once() {
        let outer = any_interval();
        let parts = [
            any_interval(),
            any_interval(),
            any_interval(),
            any_interval(),
        ];
        let point: u64 = kani::any();
        check_pointwise_sound(outer, &parts, point);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn exact_partition_four_parts_matches_endpoint_coverage_oracle() {
        let outer = any_interval();
        let parts = [
            any_interval(),
            any_interval(),
            any_interval(),
            any_interval(),
        ];
        assert_eq!(
            exact_partition(outer, &parts).is_ok(),
            endpoint_coverage_oracle(outer, &parts)
        );
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(kissat)]
    fn exact_partition_five_parts_accepted_covers_every_point_once() {
        let outer = any_interval();
        let parts = [
            any_interval(),
            any_interval(),
            any_interval(),
            any_interval(),
            any_interval(),
        ];
        let point: u64 = kani::any();
        check_pointwise_sound(outer, &parts, point);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn exact_partition_five_parts_accepts_permuted_contiguous_partitions() {
        let c0: u64 = kani::any();
        let c1: u64 = kani::any();
        let c2: u64 = kani::any();
        let c3: u64 = kani::any();
        let c4: u64 = kani::any();
        let c5: u64 = kani::any();
        kani::assume(c0 < c1 && c1 < c2 && c2 < c3 && c3 < c4 && c4 < c5);
        let outer = CheckedInterval { start: c0, end: c5 };
        let canon = [
            CheckedInterval { start: c0, end: c1 },
            CheckedInterval { start: c1, end: c2 },
            CheckedInterval { start: c2, end: c3 },
            CheckedInterval { start: c3, end: c4 },
            CheckedInterval { start: c4, end: c5 },
        ];
        let p0: usize = kani::any();
        let p1: usize = kani::any();
        let p2: usize = kani::any();
        let p3: usize = kani::any();
        let p4: usize = kani::any();
        kani::assume(p0 < 5 && p1 < 5 && p2 < 5 && p3 < 5 && p4 < 5);
        kani::assume(
            p0 != p1
                && p0 != p2
                && p0 != p3
                && p0 != p4
                && p1 != p2
                && p1 != p3
                && p1 != p4
                && p2 != p3
                && p2 != p4
                && p3 != p4,
        );
        let parts = [canon[p0], canon[p1], canon[p2], canon[p3], canon[p4]];
        assert!(exact_partition(outer, &parts).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_offset_length_matches_wide_integer_oracle() {
        let mut values: Vec<u64> = (0..=64).collect();
        values.extend([u64::MAX - 2, u64::MAX - 1, u64::MAX]);

        for &offset in &values {
            for &len in &values {
                let wide_end = u128::from(offset) + u128::from(len);
                let expected = (wide_end <= u128::from(u64::MAX)).then_some(wide_end as u64);
                let actual = CheckedInterval::from_offset_len(offset, len).map(|range| range.end());
                match expected {
                    Some(end) => assert_eq!(actual, Ok(end), "offset={offset}, len={len}"),
                    None => assert_eq!(
                        actual,
                        Err(IntervalError::EndOverflow),
                        "offset={offset}, len={len}"
                    ),
                }
            }
        }
    }

    #[test]
    fn exact_partition_matches_bounded_bitmap_oracle() {
        let candidates: Vec<CheckedInterval> = (0..=7)
            .flat_map(|start| {
                (start..=7).map(move |end| CheckedInterval::from_bounds(start, end).unwrap())
            })
            .collect();

        for outer_start in 0..=3 {
            for outer_end in outer_start..=6 {
                let outer = CheckedInterval::from_bounds(outer_start, outer_end).unwrap();
                let mut parts = Vec::new();
                compare_all_part_lists(outer, &candidates, &mut parts, 0);
                compare_all_part_lists(outer, &candidates, &mut parts, 1);
                compare_all_part_lists(outer, &candidates, &mut parts, 2);
                compare_all_part_lists(outer, &candidates, &mut parts, 3);
            }
        }
    }

    fn compare_all_part_lists(
        outer: CheckedInterval,
        candidates: &[CheckedInterval],
        parts: &mut Vec<CheckedInterval>,
        remaining: usize,
    ) {
        if remaining == 0 {
            let expected = bitmap_partition_oracle(outer, parts);
            assert_eq!(
                exact_partition(outer, parts).is_ok(),
                expected,
                "outer={outer:?}, parts={parts:?}"
            );
            return;
        }

        for &candidate in candidates {
            parts.push(candidate);
            compare_all_part_lists(outer, candidates, parts, remaining - 1);
            parts.pop();
        }
    }

    fn bitmap_partition_oracle(outer: CheckedInterval, parts: &[CheckedInterval]) -> bool {
        if outer.is_empty() {
            return parts.is_empty();
        }
        if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
            return false;
        }

        let mut counts = vec![0_u8; (outer.end() - outer.start()) as usize];
        for part in parts {
            if part.start() < outer.start() || part.end() > outer.end() {
                return false;
            }
            for position in part.start()..part.end() {
                let index = (position - outer.start()) as usize;
                counts[index] = counts[index].saturating_add(1);
            }
        }
        counts.into_iter().all(|count| count == 1)
    }
}
