# Verify a published release

Published native archives are Alpha.19. This source tree targets
`v0.1.0-alpha.20`, which has no release artifacts yet. Alpha.1 through Alpha.16
remote tags and releases are retired and are not acquisition fallbacks.
Historical notes and measurements keep their original meaning; see
[distribution history](distribution-history.md).

This page gives runnable commands for the published Alpha.19 prerelease.
Historical release notes remain versioned snapshots. Do not point these
commands at an Alpha.20 tag that has not been published, and do not invent
checksums for artifacts that do not exist.

This source tree targets `v0.1.0-alpha.20`. Until that annotated tag and its
archives exist, verify the published release below. Its publication state is
verified from GitHub rather than inferred from these commands:

- tag: `v0.1.0-alpha.19`;
- release: <https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.19>;
- required state after promotion: prerelease, published, immutable.

## Linux

Download `SHA256SUMS` and `sealr-0.1.0-alpha.19-x86_64-unknown-linux-gnu.tar.gz` into one directory, then run:

```sh
archive='sealr-0.1.0-alpha.19-x86_64-unknown-linux-gnu.tar.gz'
tag='v0.1.0-alpha.19'
commit="$(gh api "repos/blisspixel/sealr/commits/${tag}" --jq .sha)"
if [ "${#commit}" -ne 40 ]; then echo 'could not resolve release tag commit' >&2; exit 1; fi
case "${commit}" in *[!0-9a-f]*) echo 'could not resolve release tag commit' >&2; exit 1;; esac
grep "  ${archive}$" SHA256SUMS | sha256sum --check - || exit 1
gh attestation verify "${archive}" \
  --repo blisspixel/sealr \
  --signer-workflow github.com/blisspixel/sealr/.github/workflows/release.yml \
  --source-digest "${commit}" \
  --source-ref "refs/tags/${tag}" \
  --signer-digest "${commit}" \
  --deny-self-hosted-runners
```

## macOS

Download `SHA256SUMS` and `sealr-0.1.0-alpha.19-aarch64-apple-darwin.tar.gz` into one directory, then run:

```sh
archive='sealr-0.1.0-alpha.19-aarch64-apple-darwin.tar.gz'
tag='v0.1.0-alpha.19'
commit="$(gh api "repos/blisspixel/sealr/commits/${tag}" --jq .sha)"
if [ "${#commit}" -ne 40 ]; then echo 'could not resolve release tag commit' >&2; exit 1; fi
case "${commit}" in *[!0-9a-f]*) echo 'could not resolve release tag commit' >&2; exit 1;; esac
expected="$(awk -v name="${archive}" '$2 == name { print $1 }' SHA256SUMS)"
actual="$(shasum --algorithm 256 "${archive}" | awk '{ print $1 }')"
if [ -z "${expected}" ] || [ "${actual}" != "${expected}" ]; then
  echo 'SHA-256 verification failed' >&2
  exit 1
fi
gh attestation verify "${archive}" \
  --repo blisspixel/sealr \
  --signer-workflow github.com/blisspixel/sealr/.github/workflows/release.yml \
  --source-digest "${commit}" \
  --source-ref "refs/tags/${tag}" \
  --signer-digest "${commit}" \
  --deny-self-hosted-runners
```

## Windows PowerShell

Download `SHA256SUMS` and `sealr-0.1.0-alpha.19-x86_64-pc-windows-msvc.zip` into one directory, then run:

```powershell
$archive = 'sealr-0.1.0-alpha.19-x86_64-pc-windows-msvc.zip'
$tag = 'v0.1.0-alpha.19'
$commit = gh api "repos/blisspixel/sealr/commits/$tag" --jq .sha
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') { throw 'could not resolve release tag commit' }
$line = (Get-Content -LiteralPath SHA256SUMS) | Where-Object { $_ -match "  $([regex]::Escape($archive))$" }
if (@($line).Count -ne 1) { throw 'expected exactly one checksum entry' }
$expected = ($line -split '  ', 2)[0]
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw 'SHA-256 verification failed' }
gh attestation verify $archive `
  --repo blisspixel/sealr `
  --signer-workflow github.com/blisspixel/sealr/.github/workflows/release.yml `
  --source-digest $commit `
  --source-ref "refs/tags/$tag" `
  --signer-digest $commit `
  --deny-self-hosted-runners
if ($LASTEXITCODE -ne 0) { throw 'build provenance verification failed' }
```

## Release identity

With a current GitHub CLI, verify the immutable release record:

```sh
gh release verify v0.1.0-alpha.19 --repo blisspixel/sealr
```

Build provenance binds each native archive to the tagged GitHub Actions workflow and source commit. It is not a vulnerability-free claim, an archive-decision attestation, or a substitute for reviewing the security limitations.

## CLI update path

An extracted native installation can run the same verification bar on demand:

```sh
./sealr update --check
./sealr update
```

`sealr update` contacts GitHub only when run by the user, skips draft releases, requires an `immutable` release, confirms before installing (unless `--yes` is passed; non-TTY or `--no-input` without `--yes` fails closed), verifies the host archive digest against `SHA256SUMS`, and verifies build provenance with the exact `gh attestation verify` flags above (including `--signer-workflow`, `--source-digest`, `--source-ref`, `--signer-digest`, and `--deny-self-hosted-runners`).

If the SHA-256 checksum matches but `gh attestation verify` is unavailable, finds no attestation, or rejects the artifact, `sealr update` refuses installation, states that a checksum match alone is not equivalent to an authenticated release, keeps the existing installation unchanged, and directs you to the manual commands on this page. A check-only version lookup is not an authenticated install, and neither result is an archive-admission receipt.

## Canonical evidence after archive authentication

The published Alpha.19 archives include `sealr-identity-verifier` or `sealr-identity-verifier.exe` beside the `sealr` CLI, with no additional release asset. After the checksum and provenance steps above succeed, the extracted pair can produce and check byte-exact evidence without a source checkout or Rust toolchain:

```sh
./sealr path/to/archive.zip \
  --view view.json --receipt receipt.json --canonical
./sealr-identity-verifier evidence \
  --view view.json --receipt receipt.json --source path/to/archive.zip
```

Verifier exit `0` means the unsigned view and receipt are internally coherent and bound to the supplied source bytes. A coherent rejection receipt also verifies with exit `0`; inspect the evidence verdict separately. The companion is built and attested inside the same archive as the producer, so it cannot authenticate that archive or establish supply-chain independence. It does not execute codecs, reinterpret the source, reconstruct the live layout root, authenticate a signer, or turn the evidence into an attestation.
