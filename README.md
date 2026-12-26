<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/sealr-wordmark-dark.svg">
  <img alt="Sealr" src="docs/assets/brand/sealr-wordmark-light.svg" width="240">
</picture>

[![CI](https://github.com/blisspixel/sealr/actions/workflows/ci.yml/badge.svg)](https://github.com/blisspixel/sealr/actions/workflows/ci.yml)

**One archive. One meaning. One verified tree.**

Sealr replaces ad-hoc archive extraction with a fail-closed admission boundary. It evaluates an untrusted archive under one explicit interpretation profile and policy, streams and verifies every member against bounded quotas, and emits either an in-memory/capability-backed `VerifiedArchive` or an atomic no-replace directory tree alongside an unsigned evidence receipt.

Once an archive is admitted, downstream code consumes the `VerifiedArchive` capability or materialized directory and can delete the original archive bytes immediately, preventing a second parser from giving the same bytes a different meaning.

[Get started](docs/getting-started.md) · [Documentation](docs/index.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md) · [Releases](https://github.com/blisspixel/sealr/releases)

## Why Sealr

Archives encode both content and filesystem topology, and ordinary extractors fail across well-known differential and OS-namespace gaps:

```text
Untrusted archive bytes
   -> Immutable source snapshot (bounded reads, reread SHA-256 check)
   -> Single explicit interpretation profile + compiled Policy (no auto-detect or fallback)
   -> Streaming member verification (exact byte counting, CRC32/SHA-256, StreamEnd)
   -> Outcome:
        VerifiedArchive capability (read_member / read_members_batch / delete source)
        OR atomic no-replace materialization (--dest)
        + unsigned receipt & inspectable view (checkable via sealr-identity-verifier)
```

| Failure class | How Sealr enforces the boundary |
|---|---|
| Parser differentials (same SHA-256, different trees) | No format sniffing or fallback. CD-first ZIP geometry audit, single explicit profile selection, and a 5,927-case / 14-class [ZipDiff gate](docs/differentials.md) in required CI. |
| Path traversal, symlinks, Windows reparse points | Pure lexical [path jail](docs/safety.md) (`..`, absolute paths, ADS colons, reserved Windows names, trailing dots/spaces, NFC & case-fold collisions) and no-follow handle writes. Symlinks, hardlinks, and special files are denied. |
| Compression bombs and lying headers | Declared sizes never authorize allocation or output. Streaming verification counts decoded bytes under policy caps (default `max_ratio = 100`, opt-in `sealr.policy.v13` archive ratio budget) and requires explicit Deflate `StreamEnd`. |
| Partial writes, overwrites, and staging races | Stages inside a random 128-bit same-volume directory (`0700` on Unix; protected TokenUser-only `NtCreateFile` DACL on Windows), audits before publish, and commits only via `renameat2(RENAME_NOREPLACE)`, `renameatx_np(RENAME_EXCL)`, or `NtSetInformationFile`. |
| Post-admission archive reparsing | Downstream tools read `VerifiedArchive` (with optional bounded one-pass retention or batch reads) instead of reopening raw `.zip`/`.tar` files. See the [PyPA `WheelSource` handoff](crates/sealr/examples/pypa_installer_handoff/README.md). |

## See it work

Inspecting a two-member ZIP verifies both members with no filesystem writes:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-walkthrough/sealr-inspect-allowed-terminal-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/readme-walkthrough/sealr-inspect-allowed-terminal-light.png">
  <img alt="Linux terminal summary verifying two ZIP members with no destination written." src="docs/assets/readme-walkthrough/sealr-inspect-allowed-terminal-light.png" width="1000">
</picture>

<details>
<summary>See a hostile parent-traversal refusal (exit 2, zero filesystem writes)</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-walkthrough/sealr-reject-parent-path-terminal-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/readme-walkthrough/sealr-reject-parent-path-terminal-light.png">
  <img alt="Linux terminal summary rejecting ../outside.txt with path.dotdot and confirming no destination or outside file exists." src="docs/assets/readme-walkthrough/sealr-reject-parent-path-terminal-light.png" width="1000">
</picture>

</details>

Captures are rendered from verified CLI outputs for this source tree (`0.1.0-alpha.21`). The [walkthrough guide](docs/walkthrough.md) includes materialization, light/dark themes, and asset reproduction commands.

## Quick start

### Native CLI

Download the published Linux, macOS, or Windows archive from
[`v0.1.0-alpha.21`](https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.21)
and run [release verification](docs/release-verification.md) (`SHA256SUMS` and GitHub build provenance) before running either executable.

```sh
# Inspect without writing. Terminals show a one-line summary; pipes or --json emit full JSON.
./sealr path/to/archive.zip

# Admit and publish atomically into a new destination beneath an existing parent:
./sealr path/to/archive.zip --format zip --dest ./out

# Emit RFC 8785 canonical evidence and check it with the standalone zero-dependency companion:
./sealr path/to/archive.zip --view view.json --receipt receipt.json --canonical
./sealr-identity-verifier evidence --view view.json --receipt receipt.json --source path/to/archive.zip

# Check for or install an authenticated native update (user-initiated only; requires signed-in `gh`):
./sealr update --check
./sealr update
```

Exit codes: `0` admitted and verified (and published if `--dest` was requested), `2` archive or path rejected, `3` admitted archive whose destination effect failed, `1` operational error.

#### Can I reuse a receipt when a file changes?

Try this offline with the verified alpha.21 tools on your PATH in a fresh
directory. Create two small ZIPs with the same member name and size using
Python 3. Neither inspection extracts or runs the member.

```python
from zipfile import ZipFile, ZipInfo

for name, data in [("a.zip", b"one"), ("b.zip", b"two")]:
    with ZipFile(name, "x") as archive:
        archive.writestr(ZipInfo("note.txt"), data)
```

```sh
sealr inspect a.zip --format zip --canonical --view a.view --receipt a.receipt
sealr inspect b.zip --format zip --canonical --view b.view --receipt b.receipt
sealr-identity-verifier evidence --view a.view --receipt a.receipt --source a.zip
sealr-identity-verifier evidence --view b.view --receipt b.receipt --source b.zip

# Deliberate mismatch. Expect verifier exit 1 for a different source digest.
sealr-identity-verifier evidence --view a.view --receipt a.receipt --source b.zip
```

Both inspections exit 0. In each `sealr.receipt.v3` receipt, check
`policy.id` (`sealr:policy/default/v1`), the policy digest against your
expected policy, and `identities.interpretation.id`
(`sealr.profile.zip.strict-ascii.v1`). Both say `verdict: allowed`,
`verification.status: complete` and `wrote: false`. Compare
`source.sha256` and `identities.content.sealrTreeV1`. Both values change.

Before relying on evidence from another process, check the matching
`sealr.view.v2`, receipt and original bytes together. The verifier checks
the source digest and recomputes the content root from the view. The layout
root remains a producer claim. Receipts are unsigned. A mismatch leaves the
new input unverified by that evidence. Inspect it separately. Even an allowed
archive can contain harmful files.

### Build from source

The repository pins `Rust 1.100.1` (`rust-version = "1.100"` in `Cargo.toml`):

```sh
git clone https://github.com/blisspixel/sealr.git
cd sealr
cargo test --locked --workspace --all-features
cargo run --locked -p sealr-cli -- path/to/archive.zip
```

### Use the Rust capability

Admit once, delete the untrusted archive immediately, and read verified bytes (or up to `64` members in one bounded batch) without touching raw archive bytes again:

```rust
use sealr::{
    ApplyOptions, Policy, Request, Source, ZipInterpretationProfile, apply_with_options,
};

let policy = Policy::default_v1();
let options = ApplyOptions::new()
    .with_interpretation_profile(ZipInterpretationProfile::PortableUtf8V1);
let outcome = apply_with_options(
    Request { source: Source::Path("bundle.whl".as_ref()), policy: &policy, dest: None },
    &options,
);

let verified = outcome.verified_archive().expect("archive must be admitted").clone();
std::fs::remove_file("bundle.whl").expect("source is no longer needed");

// Read one member or a bounded multi-member batch with per-member & total byte caps:
let config = verified.read_member("demo/config.json", 1024 * 1024)
    .expect("verified member bytes");
let batch = verified.read_members_batch(&["demo/a.py", "demo/b.py"], 1024 * 1024, 4 * 1024 * 1024)
    .expect("verified batch bytes");
```

See [getting started](docs/getting-started.md), the [Rust API contract](docs/api.md), and the copyable public-API [PyPA `WheelSource` handoff](crates/sealr/examples/pypa_installer_handoff/README.md).

## Supported formats and platforms

Every container and codec profile must be selected explicitly. Sealr never sniffs magic bytes to auto-select or retry an archive format.

| Category | Explicit selections | Notes |
|---|---|---|
| ZIP32 | `zip` (`strict-ascii.v1`, default), `zip-strict-ascii-v2`, `zip-portable-utf8-v1` | Stored and Deflate only. Rejects ZIP64 markers, encryption, overlapping records, and ambiguous extra fields. |
| ZIP64 | `zip64` (`strict-ascii.v1`) | Explicit in-process selection under `sealr.policy.v3`+. No fallback to or from ZIP32. |
| Portable TAR (v1) | `tar-ustar`, `tar-pax`, `tar-gnu-longname` | Zero new dependencies. Closed metadata rules (PAX accepts only `path` and `size`; GNU long-name uses `L` carriers only). |
| Opt-in TAR (v2) | `tar-ustar-v2`, `tar-pax-v2`, `tar-gnu-longname-v2` (plus `tar-gzip-*-v2`) | Adds 7-digit leading-zero checksums (`git archive`, `npm pack`, `maturin`) and recorded-only PAX `mtime` (never applied). |
| Compressed TAR wrappers | `tar-gzip-*`, `tar-zstd-ustar`, `tar-xz-ustar`, `tar-bzip2-ustar` | Two-domain evidence binding exact compressed wrapper to bounded decoded TAR (`derived_tar_decode_cap` streaming cap). |
| 7z | `7z-copy` | Restricted Copy-only 7z (`sealr.policy.v11`+), zero new dependencies, plain uncompressed headers. |
| Python wheel domain | `sealr::wheel::evaluate_wheel` | Evaluates PEP/PyPA wheel structure and `RECORD` digests strictly over `VerifiedArchive`. |

| Platform target | Required floor | Materialization & boundary |
|---|---|---|
| `x86_64-unknown-linux-gnu` | Ubuntu 24.04, glibc 2.39, Linux 6.8+ | `openat` no-follow staging + `renameat2(RENAME_NOREPLACE)`. Optional reduced-authority Linux worker (`Landlock ABI 3 + seccomp`) for supported ZIP32 operations via `--worker-manifest` or `apply_supervised`. |
| `aarch64-apple-darwin` | macOS 26 (Darwin 25), arm64 | `acl_get_fd_np` parent/stage ACL rejection, `openat` no-follow staging, `renameatx_np(RENAME_EXCL)`, `F_FULLFSYNC` directory/member sync paths. |
| `x86_64-pc-windows-msvc` | Windows Server 2025 x64 | Local writable NTFS with persistent ACLs, `NtCreateFile` stage with verified TokenUser-only protected DACL, `FileIdInfo` re-verification, `NtSetInformationFile` no-replace publication. |

## Verification and assurance at a glance

| Surface | Current measured evidence |
|---|---|
| Trusted computing base | Zero `unsafe` lines in parsers, identity codecs, path jail, or verifiers; all `57` runtime `unsafe` sites confined to 4 platform FFI modules ([TCB report](docs/tcb-report.md)). |
| Parser differentials | `5,927`-file / 14-class ZipDiff construction corpus enforced in required CI ([differentials](docs/differentials.md)). |
| Formal verification | `13` bounded [Kani 0.67.0](docs/assurance-promotion.md) harnesses exhaustively verifying `interval`, `quota`, and `ratio` arithmetic. |
| Fuzzing & differential oracle | `16` bounded libFuzzer targets, scheduled ClusterFuzzLite batch/prune lanes, and offline `zip 9.2.2` [differential oracle](docs/zip32-differential-oracle.md) (`3,265 / 3,265` admitted agreements, `0` unledgered disagreements). |
| Real-kernel QEMU gates | Pinned Debian `6.1.0-15-amd64` [Landlock ABI 2 fail-closed gate](tests/kernel-floor/README.md) in required CI plus rootless QEMU `blklogwrites` `ext4` [crash-state replay](docs/power-loss-replay.md) (`partial == 0`, `fsck-error == 0`). |
| Real-world compatibility | Measured 300-wheel [v5 wheel inventory](docs/wheel-compatibility-v5.md), 1,500-artifact [TAR v2 pilot](docs/tar-compatibility-pilot.md) (`96.6%` PyPI sdists admitted on `tar-gzip-pax-v2`), end-to-end [PyPA installer](tests/pypa-installer-consumer/README.md) + [Poetry 2.4.2](tests/poetry-consumer/README.md) fixtures, and [sealr-validation](https://github.com/blisspixel/sealr-validation). |

## Current status and explicit non-claims

Source targets **`v0.1.0-alpha.21`** (`Rust 1.100`). Published native archives are [`v0.1.0-alpha.21`](https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.21). See the [Alpha.21 release notes](docs/releases/v0.1.0-alpha.21.md), [release verification](docs/release-verification.md), and [distribution history](docs/distribution-history.md) (Alpha.1 through Alpha.16 remote releases/tags are retired).

This GitHub-only prerelease does not publish a crate to crates.io.

Explicit limitations:

- **Development preview only**: no independent third-party security audit, external adoption claim (see the optional [adopter pilot contract](docs/adopter-pilot.md)), or stable 1.0 API freeze exists yet. Scheduled assurance qualification histories (`Required CI` promotion) remain under the ten-distinct-commit accumulation rule ([near-term plan](docs/near-term.md)).
- **Admission is not malware scanning**: a `VerifiedArchive` proves structural compliance with the selected format and policy, not that contained executables or scripts are safe to run.
- **Unsigned receipts**: default and canonical receipts/roots (`sealr.receipt.v3`, `sealrTreeV1`) are unsigned integrity structures rather than cryptographic signatures ([attestation guide](docs/attestation.md)).
- **Linux worker scope**: `Landlock ABI 3 + seccomp` supervision currently covers supported ZIP32 operations only (with 64 KiB touched-chunk Merkle binding `sealr.source-chunk-merkle.v1` and `read_members_batch`); ZIP64, TAR, and 7z refuse worker selection fail-closed, and same-user containment remains outside the in-process threat model.
- **Power-loss replay scope**: `blklogwrites` crash-state evidence currently covers Linux `ext4` (`data=ordered` and `data=writeback`); `xfs`, `btrfs`, APFS, NTFS, and repeated hostile filesystem race stress remain open work ([roadmap](ROADMAP.md)).

## Go deeper

- [Usage and CLI reference](docs/usage.md) · [Rust API and evidence schemas](docs/api.md) · [Getting started](docs/getting-started.md)
- [Implementation & security boundary](docs/implementation.md) · [Security policy](SECURITY.md) · [Threat model](docs/threat-model.md) · [Invariants](docs/invariants.md)
- [Abandoned-stage recovery](docs/abandoned-stage.md) · [Publication crash](docs/publication-crash.md) · [Ext4 block-log replay](docs/power-loss-replay.md)
- [TAR v2 profiles](docs/profiles/tar-v2-profiles.md) · [TAR compatibility pilot](docs/tar-compatibility-pilot.md) · [Wheel compatibility v5](docs/wheel-compatibility-v5.md)
- [Roadmap](ROADMAP.md) · [Milestones](docs/milestones.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Documentation index](docs/index.md)

[Apache-2.0](LICENSE). Native archives include third-party dependency license notices.
