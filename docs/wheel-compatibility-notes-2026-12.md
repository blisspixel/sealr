# Wheel compatibility notes (2026-12)

> Status: dated refusal-evidence note recorded on 2026-12-15 against commit `d58f1b7c321e13ecef84a85f2c9078ab3accdb36` (`sealr 0.1.0-alpha.19`). This note documents one pinned wheel outside the immutable [300-artifact v5 inventory](wheel-compatibility-v5.md); it is not a corpus rerun, a PyPI prevalence estimate, or a policy change.

This note closes [issue #38](https://github.com/blisspixel/sealr/issues/38) by recording reproducible `quota.ratio` refusal evidence and ELF segment analysis for `pillow 13.0.0` on Linux x86-64. The immutable [v5 inventory](wheel-compatibility-v5.md) measured `pillow 12.3.0` as admitted before `pillow 13.0.0` was published.

## Pinned artifact

- Project and release: `pillow 13.0.0`
- Filename: `pillow-13.0.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl`
- PyPI metadata endpoint: `https://pypi.org/pypi/pillow/13.0.0/json`
- Upload timestamp (PyPI): `2026-10-16T22:15:50.093577Z`
- Byte length: `7,144,542` bytes (`7144542`)
- SHA-256: `42d63be3af4f9b951b199b0a9d23365d37ab14687e6d77b74940432c8515c4ca`
- ZIP central directory summary: `144` entries (`5` empty directory entries and `139` files), methods `0` (Store) and `8` (Deflate), general-purpose flags `0x0000`, no extra fields, pure ASCII member paths, Unix creator system `3`
- Wheel metadata in archive: `Metadata-Version: 2.4`, `Generator: setuptools (84.0.0)`
- Sum of declared uncompressed member bytes (`U`): `20,409,333`
- Sum of declared compressed member bytes (`C`): `7,126,690`
- Whole-archive ratio (`U / C`): `2.8638` (`2.86:1`)

## Reproduced `sealr` CLI refusal

Evaluated from a local build of `sealr-cli` at commit `d58f1b7c321e13ecef84a85f2c9078ab3accdb36` (`sealr 0.1.0-alpha.19`, default `zip` format):

```text
sealr inspect --machine pillow-13.0.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl
```

Exit code: `2` (`semantic_exit: 2`). Exact `sealr.command-result.v1` output:

```json
{
  "schema": "sealr.command-result.v1",
  "category": "semantic",
  "evaluated": true,
  "exit": 2,
  "semantic_exit": 2,
  "output": {
    "status": "delivered"
  },
  "semantic": {
    "interpretation": {
      "status": "interpreted"
    },
    "admission": {
      "status": "denied"
    },
    "verification": {
      "status": "structure-only"
    },
    "effect": {
      "status": "not-requested"
    },
    "view_completeness": {
      "status": "partial",
      "phase": "admission",
      "cause": "quota.ratio"
    },
    "wrote": false,
    "findings": [
      {
        "code": "quota.ratio",
        "severity": "error",
        "member": "pillow.libs/libXau-154567c4.so.6.0.0",
        "detail": "declared 2100545:9389 exceeds 100:1"
      }
    ]
  }
}
```

Inspecting the same pinned bytes with `sealr inspect --canonical --view <view> --receipt <receipt> <wheel>` exits `2` with the same finding and records the exact policy and profile digests in `sealr.receipt.v3` / `sealr.view.v2` (`canonicalization: "rfc8785"`):

| Field | Value |
|---|---|
| Policy ID | `sealr:policy/default/v1` |
| Policy SHA-256 | `8298b205c981ed140a52ba555c0499712436969faf4ebc28d88d8d9e7024c340` |
| Policy ratio limit | `max_ratio: 100` (strictly greater than `100:1` per member) |
| CLI default profile ID | `sealr.profile.zip.strict-ascii.v1` |
| CLI default profile SHA-256 | `da3a2145d48decf8f8995ea01f1ddd0adb587f7f3544d4642bb8bb07b8f039f5` |
| Source SHA-256 | `42d63be3af4f9b951b199b0a9d23365d37ab14687e6d77b74940432c8515c4ca` |
| Finding code | [`quota.ratio`](findings.md) |
| Refused member | `pillow.libs/libXau-154567c4.so.6.0.0` |
| Member uncompressed bytes | `2,100,545` |
| Member compressed bytes | `9,389` (Deflate, method `8`) |
| Per-member ratio | `223.7240:1` (`223.7:1`) |
| Whole-archive ratio (`U / C`) | `2.8638:1` (`2.86:1`) |

No other finding is emitted on this wheel. The next highest declared compression ratio among the remaining 143 entries is `PIL/JpegPresets.py` at `12,371:1,895` (`6.53:1`).

The CLI invocation above directly evaluates `sealr.profile.zip.strict-ascii.v1` under `sealr:policy/default/v1`. In [`crates/sealr/src/apply.rs`](../crates/sealr/src/apply.rs), the `plan_snapshot` declared-ratio check (and the streaming check in [`crates/sealr/src/verification.rs`](../crates/sealr/src/verification.rs)) enforces the same `max_ratio: 100` rule from [the default policy](policy.md) identically across ZIP32 profiles, including `sealr.profile.zip.portable-utf8.v1` (`acee86158d481adff96da0277a470ba753d6208ede74bc48586bb0134db5152e`) used by the [v5 inventory](wheel-compatibility-v5.md). Because all 144 entries have flag word `0x0000`, empty extra fields, Store or Deflate methods, and pure ASCII paths, this refusal occurs at the container admission phase before payload decoding or wheel evaluation under either profile.

## ELF segment alignment cause (`libXau-154567c4.so.6.0.0`)

Inspecting the extracted `pillow.libs/libXau-154567c4.so.6.0.0` member (`2,100,545` bytes, `0x200d41`) with `readelf -h`, `readelf -lW`, `readelf -SW`, and `readelf -d` confirms that the `223.72:1` Deflate ratio comes from a 2 MiB ELF `PT_LOAD` alignment gap filled with zero bytes:

- File class and type: ELF64, little-endian, x86-64, `ET_DYN` shared object.
- Zero-byte content: `2,091,013` of `2,100,545` bytes (`99.55%`, exact `99.5462%`) are `0x00`.
- Loadable segments (`readelf -lW`): all three `PT_LOAD` program headers declare `Align = 0x200000` (`2,097,152` bytes, 2 MiB):

| Segment | Type | Offset | VirtAddr | FileSiz | MemSiz | Flags | Align | Mapped sections |
|---|---|---:|---:|---:|---:|---|---:|---|
| `00` | `LOAD` | `0x000000` | `0x000000` | `0x0020d0` | `0x0020d0` | `R E` | `0x200000` | `.gnu.version`, `.gnu.version_r`, `.rela.dyn`, `.rela.plt`, `.init`, `.plt`, `.plt.sec`, `.text`, `.fini`, `.rodata`, `.eh_frame_hdr`, `.eh_frame`, `.note.gnu.property` |
| `04` | `LOAD` | `0x002cd8` | `0x202cd8` | `0x000328` | `0x000348` | `RW` | `0x200000` | `.init_array`, `.fini_array`, `.data.rel.ro`, `.dynamic`, `.got`, `.bss` |
| `07` | `LOAD` | `0x200000` | `0x400000` | `0x000d40` | `0x000d40` | `RW` | `0x200000` | `.note.gnu.build-id`, `.gnu.hash`, `.dynsym`, `.dynstr` |

- Dynamic section (`readelf -d` at file offset `0x002cf0`): carries rewritten `SONAME` `[libXau-154567c4.so.6.0.0]` and points `GNU_HASH` (`0x400728`), `SYMTAB` (`0x400778`), and `STRTAB` (`0x400b50`, `496` bytes) into segment `07`.
- Section header table (`readelf -h` and `readelf -SW`): `28` section headers of `64` bytes (`1,792` bytes, `0x700`) start at `e_shoff = 0x200000` (`2,097,152` bytes into the file), immediately followed at `0x200700` by `.note.gnu.build-id` (`0x24`), `.gnu.hash` (`0x50`), `.dynsym` (`0x3d8`), and `.dynstr` (`0x1f0`, ending at `0x200d40`, followed by one trailing `0x00` byte at `0x200d40`).
- Un-relocated content ends early in the file: `.shstrtab` occupies `0x0037f8..0x00391a`, and the superseded section-header bytes end at `0x004010` (within `0x003920..0x004020`).
- Because ELF requires `p_offset mod p_align == p_vaddr mod p_align`, appending segment `07` on a `0x200000` alignment boundary leaves a contiguous all-zero span of `2,080,815` bytes (`0x1fc02f`, file offsets `0x004011..0x20003f`, running from the tail of the superseded section header region through the 64-byte `SHT_NULL` entry at `0x200000..0x20003f`; strictly between `0x004020` and `0x200000` there are `2,080,736` zero bytes).

Deflate compresses that ~2 MiB zero run heavily while keeping the ~16 KiB of actual ELF code, data, and relocated dynamic metadata intact, yielding `9,389` compressed bytes and a declared expansion ratio of `223.72:1`.

## Comparison with the `scipy 1.18.1` cluster in v5

The immutable [v5 inventory](wheel-compatibility-v5.md) remains unmodified and continues to record:

- `pillow 12.3.0` (`pillow-12.3.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl`, `6,940,830` bytes, SHA-256 `78cb2c6865a35ab8ff8b75fd122f6033b92a62c82801110e48ddd6c936a45d91`) as `admitted`.
- `scipy 1.18.1` (`scipy-1.18.1-cp312-cp312-macosx_12_0_arm64.whl`, `28,733,332` bytes, SHA-256 `e708533e8b2ae2497d65346538a7dcc92814410b25b81432eac66de0f2af8265`) as the sole `quota.ratio` denial among 300 pinned artifacts, with three container-stage `quota.ratio` findings recorded in [wheel-compatibility-pilot.md](wheel-compatibility-pilot.md) and [`tests/corpus/wheels/report-v5.json`](../tests/corpus/wheels/report-v5.json).

| Artifact | Scope | Refused members | Declared sizes (uncompressed:compressed) | Per-member ratios | Observed cause |
|---|---|---|---|---|---|
| `scipy-1.18.1-cp312-cp312-macosx_12_0_arm64.whl` | Immutable [v5 inventory](wheel-compatibility-v5.md) (`macos-arm64`) | 3 (`scipy/stats/tests/data/nist_anova/SmLs03.dat`, `SmLs06.dat`, `SmLs09.dat`) | `451566:2098`, `523605:2310`, `577633:2463` | `215.2:1`, `226.7:1`, `234.5:1` | Repetitive ASCII NIST ANOVA test-data tables |
| `pillow-13.0.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl` | Follow-up note ([issue #38](https://github.com/blisspixel/sealr/issues/38)) | 1 (`pillow.libs/libXau-154567c4.so.6.0.0`) | `2100545:9389` | `223.7:1` (archive `U / C` is `2.86:1`) | Bundled ELF64 shared object with `0x200000` (2 MiB) `PT_LOAD` alignment zero padding |

Both artifacts fail at the container admission boundary (`phase: "admission"`, `verification: "structure-only"`) before payload decoding or wheel evaluation under the `100:1` per-member limit. `pillow 13.0.0` demonstrates a second benign mechanism behind `>100:1` per-member compression in published wheels: ELF alignment padding in a vendored Linux shared library rather than repetitive scientific text data.

## Nonclaims

- No policy limit, interpretation profile admission rule, wheel consumer profile, or historical inventory report changed. `max_ratio` remains `100` in `sealr:policy/default/v1`, and `docs/wheel-compatibility-pilot.md` through `docs/wheel-compatibility-v5.md` and `tests/corpus/wheels/*` remain untouched and hash-verified.
- This note records one exact reproduced artifact from [issue #38](https://github.com/blisspixel/sealr/issues/38). It does not add `pillow 13.0.0` to the immutable v5 corpus, does not establish PyPI-wide prevalence of `quota.ratio` refusals, and does not claim that `sealr` should relax per-member expansion bounds.
- Any proposal to introduce an archive-level expansion ratio budget or a new versioned policy schema is tracked separately in [issue #39](https://github.com/blisspixel/sealr/issues/39) and remains open.
