# Getting started

Sealr verifies one archive under an explicitly selected interpretation. After admission, consume the materialized tree or the library capability.

## Install and run

The repository pins Rust 1.101.0 in `rust-toolchain.toml`; rustup selects it automatically.

The crate's current minimum supported Rust version is 1.100, declared through `rust-version`. CI resolves the exact pin from `rust-toolchain.toml` (currently 1.101.0). Preview releases may raise this minimum only as a documented compatibility change; patch releases within a stable 1.x line will not.

Download the published native preview archives, `SHA256SUMS`, and provenance from the [`v0.1.0-alpha.21` release](https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.21). Runnable checksum and provenance commands are in [release verification](https://github.com/blisspixel/sealr/blob/main/docs/release-verification.md). Every archive extracts the `sealr` CLI and independent `sealr-identity-verifier` companion.

```text
# After checksumming and extracting the native archive:
./sealr path/to/archive.zip
# On a terminal, one summary line goes to stderr. A pipe or --json keeps JSON.
# Exit 0 means admitted.

# Materialize into a new destination below an existing parent.
./sealr path/to/archive.zip --dest ./out

# Alpha.17 can emit and independently check exact evidence.
./sealr path/to/archive.zip --view view.json --receipt receipt.json --canonical
./sealr-identity-verifier evidence \
  --view view.json --receipt receipt.json --source path/to/archive.zip
```

Authenticate the downloaded native archive before trusting either executable. Verifier exit `0` means the unsigned evidence is internally coherent and, when `--source` is present, bound to those observed source bytes. Coherent rejection evidence also verifies successfully. The companion does not reinterpret the archive, execute codecs, reconstruct the live layout root, authenticate a signer, or authenticate the release archive that contains it.

An extracted native release directory can check for or install newer authenticated releases on demand:

```text
# Check for a newer published immutable release without modifying files:
./sealr update --check

# Confirm, verify SHA256SUMS and GitHub build provenance, and update in place:
./sealr update
```

`sealr update` contacts GitHub only when invoked, writes no telemetry or log files, labels preview/alpha prereleases explicitly, and enforces the same immutable-release, `SHA256SUMS`, and `gh attestation verify` trust bar as [release verification](release-verification.md). If checksums match but provenance verification is unavailable or fails, installation is refused and the existing binaries remain untouched. When run from a source checkout, `sealr update` prints `git` and `cargo` rebuild instructions instead of mutating the checkout.

**After admission, do not reopen the archive.** Consume the materialized `--dest` tree, or a `VerifiedArchive` from the library, and never parse the original bytes again. The original archive is not an authority; a second parser is exactly where two tools' interpretations of the same bytes can diverge, which is the failure this project exists to prevent. Materializing to `--dest` and then reading that tree is the contract; materializing and continuing to trust the original ZIP is just unzip with extra steps.

To build from source instead of using the native binary:

```text
git clone https://github.com/blisspixel/sealr.git
cd sealr
cargo test --locked --workspace

# Inspect only. A terminal prints a one-line summary; a pipe keeps JSON.
cargo run --locked -p sealr-cli -- path/to/archive.zip

# Materialize into a new destination below an existing parent.
cargo run --locked -p sealr-cli -- path/to/archive.zip --dest ./out
```

The library and shipped CLI are Rust. CI runs native tests and release builds on Ubuntu, macOS, and Windows; the platform-specific materializers are release gates, not secondary ports. Some repository maintenance and release scripts are currently PowerShell because the same scripts run on all three GitHub-hosted runner families and the local release operator uses Windows. PowerShell is not a runtime dependency of `sealr`, but this is more scripting surface than the project should keep. Shared deterministic repository tasks are scheduled to move into a small Rust `xtask`, leaving only thin host-specific wrappers where an operating-system or operator boundary requires one.

The CLI exits `0` only when the archive is admitted and completely verified without an effect failure, `2` when admission or verification does not complete successfully, and `3` when admission succeeds but a requested destination effect fails. The inspectable view includes the same interpretation, admission, verification, effect, and completeness axes as the receipt. The compatibility `verdict` maps incomplete verification and an admitted archive with a failed destination to `rejected`. The summary uses the exit class: exit 3 says `not written`, not `rejected`. Operational failures exit `1`. Clap syntax errors exit `2` and do not emit a machine envelope.

A leading `./` on a TAR member, including the archive-root directory from `tar -C dir .`, is normalized away. Absolute paths, `..`, embedded dot components, and links are still rejected. When stderr is a terminal and neither `--json` nor `--receipt` is set, sealr prints a one-line summary on stderr even if stdout is piped, and the view JSON still goes to stdout. Both terminals print only the summary. `--json` forces the view and receipt JSON on a terminal. `--color always` forces the colored summary when stderr is redirected. JSON is never colored. After a written admitted tree, a terminal adds one dim line with the first 16 hex characters of the unsigned `sealrTreeV1` content identity. A refusal names the member when the header has one, and it names another `--format` only from bytes already read. The hint is not a selection.

## Choose `--format`

The file name does not select a format. Pass the profile that matches how the bytes were produced. The [restricted PAX profile](profiles/tar-pax-portable-v1.md) is the closed path and size recipe named below.

| Bytes | `--format` |
|---|---|
| Ordinary ZIP | `zip` (the default) |
| ZIP64 | `zip64` |
| GNU tar `--format=ustar`, uncompressed | `tar-ustar`, or `tar-ustar-v2` (also admits leading-zero 7-digit checksums) |
| That ustar stream inside gzip, zstd, xz, or bzip2 | `tar-gzip-ustar` (`tar-gzip-ustar-v2`), `tar-zstd-ustar`, `tar-xz-ustar`, or `tar-bzip2-ustar` |
| GNU tar `--format=pax` or `--format=posix` after `atime`, `ctime`, and `mtime` are deleted, leaving only `path` and `size` | `tar-pax`, or `tar-gzip-pax` when gzip-wrapped |
| Python sdist or PAX tar with `mtime` (recorded, never applied) and optional 7-digit checksum | `tar-pax-v2`, or `tar-gzip-pax-v2` when gzip-wrapped |
| Python `tarfile` or `shutil.make_archive(..., "gztar")` (default PAX since Python 3.8 includes `mtime`) | Use `tar-pax-v2` / `tar-gzip-pax-v2` when only `path`, `size`, and `mtime` are present, or omit timestamps for v1 |
| A GNU long name inside the portable long-name profile | `tar-gnu-longname` (`tar-gnu-longname-v2`), or `tar-gzip-gnu-longname` (`tar-gzip-gnu-longname-v2`) when gzip-wrapped |
| `git archive`, `npm pack`, and `maturin` | Refused on v1 profiles because their checksum is seven octal digits; admitted by the matching `*-v2` selection when the rest of the header satisfies the closed portable rules |
| bsdtar | Only ustar output, closed PAX (`v1`), or `mtime`-only PAX (`v2`), is in scope. |
| Copy-only 7z | `7z-copy` |

Executable permission bits are not restored. The exact Poetry 2.4.2 fixture stays on CPython 3.12 because its wheelhouse is `cp312`. New work treats CPython 3.11 through 3.15 as maintained.

## Use the Rust capability

This example evaluates a wheel from the capability alone. The source file is gone before evaluation begins:

```rust
use sealr::wheel::{evaluate_wheel, WheelEvaluation, WheelLimits};
use sealr::{apply_with_options, ApplyOptions, Policy, Request, Source, ZipInterpretationProfile};

fn main() {
    let policy = Policy::default_v1();
    let options = ApplyOptions::new()
        .with_interpretation_profile(ZipInterpretationProfile::PortableUtf8V1);
    let request = Request {
        source: Source::Path("demo-1.0-py3-none-any.whl".as_ref()),
        policy: &policy,
        dest: None,
    };
    let outcome = apply_with_options(request, &options);
    let archive = outcome.verified_archive().expect("admitted").clone();
    std::fs::remove_file("demo-1.0-py3-none-any.whl").expect("capability outlives the file");
    match evaluate_wheel("demo-1.0-py3-none-any.whl", &archive, WheelLimits::default()) {
        WheelEvaluation::Admitted { plan, identities, .. } => {
            println!("{} planned entries, artifact {}", plan.entries().len(), identities.artifact_sha256);
        }
        other => println!("refused: {other:?}"),
    }
}
```

The complete runnable version, including a hostile `..` container refused before any capability exists and an admitted container whose lying `RECORD` is denied with an exact finding, is `cargo run --locked -p sealr --example wheel_admission`. A second example, `cargo run --locked -p sealr --example same_digest_different_tree`, turns the archive-confusion research into a capability-path artifact: one archive digest, an identical archive tree under two filenames, distinct filename-bound identities, and a typed refusal for a third. [The write-up](same-digest-different-tree.md) explains why same digest is not same tree. The packaged [copyable PyPA `WheelSource` handoff](../crates/sealr/examples/pypa_installer_handoff/README.md) shows the complete supervised installer boundary using only public Sealr APIs.

## Check publisher contents without installing

The [wheel-content gate](wheel-content-gate.md) shows a real publisher decision after supervised admission, independent evidence verification, and deletion of a private source copy. It checks Deepr dashboard and runtime assets through the verified inventory and installs no files. Exact metadata retention can keep the evaluation working set local while every archive member still receives full verification.

## Choose a format

ZIP32 is the compatibility default. ZIP64 requires `--format zip64`; there is no automatic fallback. The [usage guide](usage.md) lists every explicit selection and its current limitations.

Continue with the [illustrated walkthrough](walkthrough.md), [API contract](api.md), or [complete wheel handoff](../crates/sealr/examples/pypa_installer_handoff/README.md).
