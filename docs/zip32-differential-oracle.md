# ZIP32 fuzzing and admitted-set differential oracle

`zip32_strict_ascii_v1` and `zip32_portable_utf8_v1` extend Sealr's bounded fuzz suite to the default ZIP32 interpretation profile (`sealr.profile.zip.strict-ascii.v1`, SHA-256 `da3a2145d48decf8f8995ea01f1ddd0adb587f7f3544d4642bb8bb07b8f039f5`) and the supported Unicode ZIP32 profile (`sealr.profile.zip.portable-utf8.v1`, SHA-256 `acee86158d481adff96da0277a470ba753d6208ede74bc48586bb0134db5152e`).

## Public fuzz targets and batch retention

- **Public inspect-only targets**: [`fuzz/fuzz_targets/zip32_strict_ascii_v1.rs`](../fuzz/fuzz_targets/zip32_strict_ascii_v1.rs) (`13` deterministic seeds, `512`-byte dictionary) and [`fuzz/fuzz_targets/zip32_portable_utf8_v1.rs`](../fuzz/fuzz_targets/zip32_portable_utf8_v1.rs) (`12` deterministic seeds, `594`-byte dictionary) run under `Policy::default_v1()` (`max_archive_bytes = 1,048,576`, `max_files = 256`, `max_member_bytes = 65,536`, `max_total_bytes = 262,144`, `max_metadata_bytes = 262,144`, `dest = None`) in [`fuzz.yml`](../.github/workflows/fuzz.yml) and [`cflite-pr.yml`](../.github/workflows/cflite-pr.yml).
- **Scheduled corpus accumulation**: [`cflite-batch.yml`](../.github/workflows/cflite-batch.yml) runs `3600` seconds every 6 hours (`28` hours per week across all `16` public targets in [`.clusterfuzzlite/build.sh`](../.clusterfuzzlite/build.sh)), paired with daily pruning in [`cflite-prune.yml`](../.github/workflows/cflite-prune.yml). Neither ClusterFuzzLite workflow builds or runs the differential oracle, keeping all discovery corpora strictly bounded to public targets and preserving [`fuzz.yml`](../.github/workflows/fuzz.yml) as the sole pinned-toolchain fuzz promotion lane.

## Admitted-set differential oracle (`sealr-zip32-differential-oracle`)

[`tools/zip32-differential-oracle`](../tools/zip32-differential-oracle/src/bin/zip32_differential_oracle.rs) tests the Unique-Parse Admission conjecture from [theory](theory.md) offline without entering the `sealr` runtime crate, release binaries, or public fuzz artifacts:

1. Sealr inspects the input bytes under `StrictAsciiV1` or `PortableUtf8V1` with the bounded ZIP32 fuzz policy (`dest: None`). Inputs that Sealr denies are ignored by the oracle.
2. Whenever Sealr admits the input, the oracle reads every member from `VerifiedArchive::read_member` and independently decodes the exact same input bytes using pinned `zip` `9.2.2`.
3. Both maps are required to match exactly on canonical member path sets, file-versus-directory kinds, and payload bytes. Any mismatch must either reproduce an explicit entry in [`tests/differential/zip32-oracle-ledger.json`](../tests/differential/zip32-oracle-ledger.json) (checked by `verify-ledger`) or halt as an unledgered disagreement. No oracle reproducer is ever uploaded to public CI artifacts.

## Local differential baseline (`2026-12-23`)

Measured locally on `x86_64-pc-windows-msvc` against pinned `zip 9.2.2` before merge:

- **Ledger verification**: `0` pinned disagreement entries (`sealr.zip32-differential-ledger.v1`).
- **Committed seed replay** (`25` seed files across both ZIP32 corpora): `11` `StrictAsciiV1` admissions + `11` `PortableUtf8V1` admissions = `22` comparisons, `22` agreements, `0` unledgered disagreements.
- **200,000-iteration structure-aware mutation run** (`--iterations 200000 --seed 20261223`):
  - Elapsed time: `5,704 ms` (`35,063` execs/sec).
  - Admissions reached: `1,588` under `StrictAsciiV1` and `1,677` under `PortableUtf8V1` (`943` distinct admitted SHA-256 byte strings).
  - Outcome: `3,265` / `3,265` agreed with `zip 9.2.2`; `0` unledgered disagreements.

See [Parser differentials and polyglots](differentials.md) and [Assurance](assurance.md) for how this offline discovery tool relates to the `ZipDiff` gate and scheduled fuzz promotion rules.
