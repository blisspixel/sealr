# TAR compatibility pilot v1

> Status: deterministic seeded pilot measuring Sealr v1 and v2 gzip-TAR profile admission over 1,000 PyPI source distributions and 500 crates.io crates pinned from the tar-minefield sample lists (`d56b76fa5081b0776e44484d2bef76ac9e279f12`). This is a bounded reproducibility baseline, not a population-prevalence claim.

- Analyzer: `sealr-tar-inventory.v1`
- Manifest SHA-256: `36289533944f37aff79f059bdd1c860caea80898852a44244e0b3e3f7204a3ca`
- Query date: `2026-12-23`
- Selection seed: `sealr.tar-census-pilot.v1`
- Upstream corpus: `https://github.com/haampie/tar-minefield` commit `d56b76fa5081b0776e44484d2bef76ac9e279f12` (parent DOI `10.5281/zenodo.23617964` / version DOI `10.5281/zenodo.23732241`)
- Policy: `sealr:policy/default/v7` (`sealr.policy.v7`, digest `92d576984b718e8a02bc6044090f8e2b335dbd1abd136d53e5b02d0ffbd978ef`)
- Artifacts: `1500`
- Source bytes: `880128998`

## Measured profiles

| Selection key | Profile ID | Profile SHA-256 |
|---|---|---|
| `ustar_v1` | `sealr.profile.tar-gzip.ustar-portable.v1` | `914acdc0eab541483309a6838716fe837488ca80a1b7758383f28e47470925e1` |
| `pax_v1` | `sealr.profile.tar-gzip.pax-portable.v1` | `6cc91b2b8563b5b070b44bf357a5c62e5d9dda0aedc374d7a08cd80da9c5434f` |
| `gnu_v1` | `sealr.profile.tar-gzip.gnu-longname-portable.v1` | `622943e9629c4acc7cfeb446eb9f2d16bb245db589c1a200e885a9d69a02295a` |
| `ustar_v2` | `sealr.profile.tar-gzip.ustar-portable.v2` | `8fc12fc57d5296d5241cde73275823a96f29fd9325ba5b42a86c696d673f0519` |
| `pax_v2` | `sealr.profile.tar-gzip.pax-portable.v2` | `8bcba62667d99bb94df0eb8794cdd466414f217174acf8b300d8ae6d74a40fd7` |
| `gnu_v2` | `sealr.profile.tar-gzip.gnu-longname-portable.v2` | `50fb9abea9be132d351c922a6bb71e050f1d7dcadb381720ba217620958408f4` |

## Admission matrix (v1 vs v2)

| Sample | Artifacts | Selection | v1 admitted | v2 admitted | Marginal gain |
|---|---:|---|---:|---:|---:|
| PyPI sdists | 1000 | `tar-gzip-ustar` | 155 (15.5%) | 156 (15.6%) | +1 |
| PyPI sdists | 1000 | `tar-gzip-pax` | 166 (16.6%) | 737 (73.7%) | +571 |
| PyPI sdists | 1000 | `tar-gzip-gnu-longname` | 229 (22.9%) | 229 (22.9%) | +0 |
| PyPI sdists | 1000 | any gzip-TAR profile | 395 (39.5%) | 966 (96.6%) | +571 |
| crates.io crates | 500 | `tar-gzip-ustar` | 0 (0.0%) | 9 (1.8%) | +9 |
| crates.io crates | 500 | `tar-gzip-pax` | 0 (0.0%) | 9 (1.8%) | +9 |
| crates.io crates | 500 | `tar-gzip-gnu-longname` | 0 (0.0%) | 0 (0.0%) | +0 |
| crates.io crates | 500 | any gzip-TAR profile | 0 (0.0%) | 9 (1.8%) | +9 |
| Combined total | 1500 | `tar-gzip-ustar` | 155 (10.3%) | 165 (11.0%) | +10 |
| Combined total | 1500 | `tar-gzip-pax` | 166 (11.1%) | 746 (49.7%) | +580 |
| Combined total | 1500 | `tar-gzip-gnu-longname` | 229 (15.3%) | 229 (15.3%) | +0 |
| Combined total | 1500 | any gzip-TAR profile | 395 (26.3%) | 975 (65.0%) | +580 |

## Marginal gain attribution (#37 and #42)

- `#37` (7-digit leading-zero TAR header checksum): measured directly by `ustar_v2 - ustar_v1` and `gnu_v2 - gnu_v1`, plus the checksum-only and combined flips inside `pax_v2`.
- `#42` (recorded-only PAX `mtime` + 16,384-extension cap): measured inside `pax_v2 - pax_v1` (`mtime`-only flips, combined checksum+`mtime` flips, and extension-cap flips).

| Sample | ustar gain (#37) | gnu-longname gain (#37) | pax gain (#37+#42) | pax `mtime`-only flips | pax checksum-only flips | pax both (#37+#42) | pax other flips |
|---|---:|---:|---:|---:|---:|---:|---:|
| PyPI sdists | +1 | +0 | +571 | 570 | 1 | 0 | 0 |
| crates.io crates | +9 | +0 | +9 | 0 | 9 | 0 | 0 |
| Combined total | +10 | +0 | +580 | 570 | 10 | 0 | 0 |

## Primary finding clusters by selection

### Selection `ustar_v1`

| Finding code | PyPI denied | crates.io denied | Total denied |
|---|---:|---:|---:|
| `tar.checksum` | 1 | 43 | 44 |
| `tar.dialect` | 250 | 457 | 707 |
| `tar.feature_unsupported` | 594 | 0 | 594 |

### Selection `pax_v1`

| Finding code | PyPI denied | crates.io denied | Total denied |
|---|---:|---:|---:|
| `path.conflict` | 1 | 0 | 1 |
| `tar.checksum` | 1 | 43 | 44 |
| `tar.dialect` | 250 | 457 | 707 |
| `tar.feature_unsupported` | 582 | 0 | 582 |

### Selection `gnu_v1`

| Finding code | PyPI denied | crates.io denied | Total denied |
|---|---:|---:|---:|
| `tar.checksum` | 12 | 457 | 469 |
| `tar.dialect` | 751 | 43 | 794 |
| `tar.feature_unsupported` | 8 | 0 | 8 |

### Selection `ustar_v2`

| Finding code | PyPI denied | crates.io denied | Total denied |
|---|---:|---:|---:|
| `tar.dialect` | 250 | 457 | 707 |
| `tar.feature_unsupported` | 594 | 0 | 594 |
| `tar.numeric` | 0 | 34 | 34 |

### Selection `pax_v2`

| Finding code | PyPI denied | crates.io denied | Total denied |
|---|---:|---:|---:|
| `path.ads` | 1 | 0 | 1 |
| `path.case_fold` | 1 | 0 | 1 |
| `path.conflict` | 1 | 0 | 1 |
| `quota.metadata` | 2 | 0 | 2 |
| `tar.dialect` | 250 | 457 | 707 |
| `tar.feature_unsupported` | 8 | 0 | 8 |
| `tar.numeric` | 0 | 34 | 34 |

### Selection `gnu_v2`

| Finding code | PyPI denied | crates.io denied | Total denied |
|---|---:|---:|---:|
| `tar.dialect` | 751 | 43 | 794 |
| `tar.feature_unsupported` | 8 | 0 | 8 |
| `tar.numeric` | 12 | 457 | 469 |

## Observed coarse checksum shapes

| Value | PyPI | crates.io | Total |
|---|---:|---:|---:|
| `dn` | 13 | 490 | 503 |
| `dns` | 987 | 0 | 987 |
| `ds` | 0 | 10 | 10 |

## Observed fine checksum shapes

| Value | PyPI | crates.io | Total |
|---|---:|---:|---:|
| `d6ns` | 987 | 0 | 987 |
| `d7n` | 13 | 490 | 503 |
| `d7s` | 0 | 10 | 10 |

## Observed header magics

| Value | PyPI | crates.io | Total |
|---|---:|---:|---:|
| `ustar  \0` | 250 | 457 | 707 |
| `ustar\000` | 751 | 43 | 794 |

## Observed header typeflags

| Value | PyPI | crates.io | Total |
|---|---:|---:|---:|
| `0` | 998 | 500 | 1498 |
| `0x00` | 2 | 0 | 2 |
| `1` | 3 | 0 | 3 |
| `2` | 4 | 0 | 4 |
| `5` | 753 | 0 | 753 |
| `L` | 20 | 4 | 24 |
| `x` | 593 | 0 | 593 |

## Observed PAX keywords

| Value | PyPI | crates.io | Total |
|---|---:|---:|---:|
| `gid` | 3 | 0 | 3 |
| `mtime` | 580 | 0 | 580 |
| `path` | 61 | 0 | 61 |
| `size` | 1 | 0 | 1 |
| `uid` | 4 | 0 | 4 |

## Rejection-cluster investigation

Every denial cluster reaching at least 1% of either sample (>= 10 PyPI sdists or >= 5 crates.io crates) across any measured selection is accounted for below, alongside sub-1% residual findings observed on `pax_v2` and `gnu_v2`.

- **`tar.dialect` across POSIX vs. old-GNU profiles (`250` PyPI and `457` crates on ustar/PAX; `751` PyPI and `43` crates on gnu-longname)**: Sealr separates `ustar\000` (POSIX ustar/PAX) and `ustar  \0` (old-GNU `gnu-longname`) into mutually disjoint profiles rather than auto-detecting dialect across headers. One PyPI sdist (`libevt-python 20181129`) mixes both magics across different member headers (`ustar\000` and `ustar  \0`) and therefore denies under every single-dialect profile.
- **`tar.feature_unsupported` on PyPI `ustar_v1`/`ustar_v2` (`594`) and `pax_v1` (`582`) dropping to `8` on `pax_v2` (#42)**: Under `ustar`, `592` sdists carry PAX `typeflag 0x78` extended headers and `2` carry symlinks without PAX headers (`pex 2.13.0`, `pupil-labs-video 1.0.1`). Under `pax_v1`, `576` sdists fail on PAX keyword `mtime`, `4` fail on `uid`/`gid` (`blue-brain-atlas-pipeline 1.3.0`), and `2` fail on symlinks. Moving to `pax_v2` admits `570` `mtime`-carrying sdists directly (such as `AFKer 0.1.1`) plus `catboost-webgpu 0.1.0` (`d7n`), leaving `8` sub-1% feature denials on `pax_v2` (`4` PAX `uid`/`gid` keys, `4` symlinks `0x32` including `entari-plugin-llm 0.4.0`). Another `6` sdists that had PAX `mtime` under `pax_v1` reveal downstream `path.*` or `quota.metadata` findings once `mtime` is admitted (`path.ads` on `SetAnubis 1.0.0`, `path.case_fold` on `pytosql 0.1.0`, `quota.metadata` at the 4 MiB default cap on `axiom-agent-sdk 24.0` and `claret-assistant-frontend 20210526.0`, plus `apache-airflow-core 3.3.0` denying identically on `path.conflict` in both `pax_v1` and `pax_v2`).
- **`tar.checksum` cleared by v2 (#37) across `43` crates and `1` PyPI sdist on ustar/PAX, plus `457` crates and `12` PyPI sdists on gnu-longname**: Zero crates in the 500-crate sample use the 6-digit `d6ns` checksum shape (`490` use `d7n`, `10` use `d7s`); on PyPI `987` use `d6ns` and `13` use `d7n`. Enabling `LeadingZeroSevenOctalAlias` removes `100%` of `tar.checksum` denials in all three v2 profiles (`1` PyPI + `43` crates on ustar/PAX; `12` PyPI + `457` crates on gnu-longname), admitting `catboost-webgpu 0.1.0` on PyPI and `9` crates (`klphash 0.1.4`, `jmap 0.0.2`, `rehashinghashmap 0.1.2`, `rust-netmap 0.0.1`, `scoped_threadpool 0.1.2` with `d7n`; `intrusive-collections 0.2.0`, `rispcrt 0.1.0`, `ruby-sys 0.2.10`, `safe-builder-derive 0.1.1` with `d7s`).
- **`tar.numeric` exposed once v2 clears `tar.checksum` (`457` crates and `12` PyPI on `gnu_v2`; `34` crates on `ustar_v2`/`pax_v2`)**: This is the central empirical finding of the pilot, refuting the pre-census estimate that `#37` alone would admit most old-GNU crates under `gnu-longname`. Once 7-digit checksums pass verification, archives emitted by Cargo (`tar-rs`) and older tar builders hit two independent numeric-field rules:
  1. **All-NUL `uid`/`gid` fields (`457` crates and `12` PyPI on `gnu_v2` such as `phasexave 1.5.9` and `asyncio-advanced-semaphores 0.0.5`; `8` crates on `ustar_v2`/`pax_v2` such as `azul-css-parser 0.0.1` and `wstr 0.2.0`)**: these headers write `\x00` across all 8 bytes of `uid` and `gid`, whereas Sealr's octal parser requires at least one ASCII octal digit in `uid` and `gid`.
  2. **File-type bits in `mode` (`26` crates on `ustar_v2`/`pax_v2` such as `actix-sled-cache 0.1.0` with `0100664` and `anycat 0.1.0` with `0100644`)**: older archives set `S_IFREG` (`0o100000`) inside the header `mode` field, exceeding Sealr's `0o7777` permission-bit ceiling.
- **Sub-1% `tar.feature_unsupported` on PyPI `gnu_v1`/`gnu_v2` (`8`)**: Five PyPI old-GNU sdists encode negative or large `uid` values via base-256 (`abritamr 1.0.3`, `clx 0.0.1`, `metriks 0.0.1`, `pyfew 0.0.4`, `stompy 0.1.6`) and three encode hard links (`typeflag 0x31`, `Ax_FuzzyTourney 0.8.1`, `firebase-token-generator 1.0`). None were admitted under v1 or v2.

