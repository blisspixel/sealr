# Verify a published release

Published native archives are Alpha.21. Alpha.1 through Alpha.16
remote tags and releases are retired and are not acquisition fallbacks.
Historical notes and measurements keep their original meaning; see
[distribution history](distribution-history.md).

This page gives runnable commands for the published Alpha.21 prerelease.
Historical release notes remain versioned snapshots. Its publication state is
verified from GitHub rather than inferred from these commands:

- tag: `v0.1.0-alpha.21`;
- commit: `603239ebc91e18abb96d753f6ab08c2e6550eeba`;
- release: <https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.21>;
- required state after promotion: prerelease, published, immutable.

## Linux

Download `SHA256SUMS` and `sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz` into one directory, then run:

```sh
archive='sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz'
tag='v0.1.0-alpha.21'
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

Download `SHA256SUMS` and `sealr-0.1.0-alpha.21-aarch64-apple-darwin.tar.gz` into one directory, then run:

```sh
archive='sealr-0.1.0-alpha.21-aarch64-apple-darwin.tar.gz'
tag='v0.1.0-alpha.21'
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

Download `SHA256SUMS` and `sealr-0.1.0-alpha.21-x86_64-pc-windows-msvc.zip` into one directory, then run:

```powershell
$archive = 'sealr-0.1.0-alpha.21-x86_64-pc-windows-msvc.zip'
$tag = 'v0.1.0-alpha.21'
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
gh release verify v0.1.0-alpha.21 --repo blisspixel/sealr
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

The published Alpha.21 archives include `sealr-identity-verifier` or `sealr-identity-verifier.exe` beside the `sealr` CLI, with no additional release asset. After the checksum and provenance steps above succeed, the extracted pair can produce and check byte-exact evidence without a source checkout or Rust toolchain:

```sh
./sealr path/to/archive.zip \
  --view view.json --receipt receipt.json --canonical
./sealr-identity-verifier evidence \
  --view view.json --receipt receipt.json --source path/to/archive.zip
```

Verifier exit `0` means the unsigned view and receipt are internally coherent and bound to the supplied source bytes. A coherent rejection receipt also verifies with exit `0`; inspect the evidence verdict separately. The companion is built and attested inside the same archive as the producer, so it cannot authenticate that archive or establish supply-chain independence. It does not execute codecs, reinterpret the source, reconstruct the live layout root, authenticate a signer, or turn the evidence into an attestation.

## Opt-in independently anchored PQ release authenticity (#73)

The Alpha.21 release gate above (immutable GitHub release + `SHA256SUMS` + `gh attestation verify`) remains the required baseline and is not weakened or bypassed. As an opt-in evaluation layer for CNSA 2.0 / FIPS 204 readiness, `sealr-identity-verifier` adds an offline release-manifest verifier (`release-manifest` subcommand and `sealr_identity_verifier::release_auth` library API) that separates independent root-key authenticity from GitHub-hosted provenance without changing archive semantics.

### Schemas and algorithm agility

- **Release manifest (`sealr.release-manifest.v1`)**: JSON document (bounded at 256 KiB, duplicate keys and unknown fields rejected) canonically binding `schema`, `repository` (`blisspixel/sealr`), `version` (strict SemVer including prerelease ordering), `tag` (`v<version>`), `source_commit` (40 lowercase hex), `target` (`x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, or `x86_64-pc-windows-msvc`), `archive_name`, `archive_size`, algorithm-agile `digests` (`sha256`, `sha384`, `sha512`), `issued_at` / `expires_at` (RFC 3339 UTC), monotonic `manifest_epoch`, and `attestation_required: true`.
- **Trust root set (`sealr.trust-roots.v1`)**: Independently provisioned offline root-key policy declaring `min_version` and `min_manifest_epoch` rollback floors, active root keys (`key_id`, `algorithm` in `ed25519` or `ml-dsa-87`, `public_key_hex` with exact 32-byte Ed25519 or FIPS 204 2,592-byte ML-DSA-87 length, `not_before`, `not_after`), and `revoked_key_ids`.
- **Wire-size and key-separation discipline**: Every signature entry enforces exact decoded byte lengths (`64` bytes for `ed25519`, `4,627` bytes for FIPS 204 `ml-dsa-87`) and rejects unknown algorithm suites, truncated/oversized signatures, duplicate signature bytes, key substitution, revoked keys, expired manifests or keys, version rollbacks, and manifest-epoch rollbacks. Following RFC 10073 section 9.3, trust-root sets reject duplicate raw public key bytes across key identifiers and reject shared 32-byte key material across Ed25519 and ML-DSA-87 slots, and `dual-anchor-hybrid` requires distinct classical and post-quantum keys.

### Verification profiles and cryptographic backends

| Profile | Required digests | Required GitHub attestation | Required independent root signatures | `independent_root_authenticated` |
|---|---|---|---|---|
| `legacy-attested` | `SHA-256` (plus `SHA-384`/`SHA-512` if supplied) | Required (`immutable` + `gh attestation verify` evidence) | None | `false` |
| `dual-anchor-hybrid` | `SHA-256` + `SHA-384` + `SHA-512` | Required | Valid `ed25519` AND valid FIPS 204 `ml-dsa-87` (distinct keys) | `true` |
| `post-quantum-strict` | `SHA-256` + `SHA-384` + `SHA-512` | Required | Valid FIPS 204 `ml-dsa-87` | `true` |

`sealr-identity-verifier release-manifest` defaults to `NativeCryptoVerifier` (`--backend native`), which performs offline pure-Rust FIPS 204 `ML-DSA-87` (`fips204`) and RFC 8032 `Ed25519` (`ed25519-compact`) signature verification with zero C/FFI or network calls inside `tools/identity-verifier` while leaving `crates/sealr/` and `crates/sealr-cli/` completely untouched. `OpenSslCliVerifier` (`--backend openssl`, probing host `openssl` 3.5+) and `UnavailableCryptoBackend` (`--backend unavailable`, always failing closed on signed profiles) remain available for interoperability and fail-closed testing.

```sh
sealr-identity-verifier release-manifest \
  --manifest release-manifest.json \
  --archive sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz \
  --attestation github-attestation.json \
  --trust-roots trust-roots.json \
  --profile dual-anchor-hybrid \
  --backend native \
  --json
```

### Offline custody, rotation, and trust-boundary separation

- **Offline custody**: Root keys for `sealr.trust-roots.v1` must be generated, stored, and used offline outside GitHub Actions, and provisioned to verifiers independently of the release archive being checked.
- **Rotation and revocation**: Operators rotate keys by overlapping validity windows (`not_before` / `not_after`) across old and new `key_id` entries, advancing `min_version` / `min_manifest_epoch` to block rollback to older manifests, and listing retired or compromised identifiers in `revoked_key_ids` (which overrides presence in `roots`).
- **Distinct trust domains**: `ReleaseVerificationReceipt` (`sealr.release-verification-receipt.v1`) explicitly separates `unsigned_local_evidence` (`false`), `github_attestation_verified`, and `independent_root_authenticated`, alongside `verified_digests`, `verified_algorithms`, and `fips_validation_claimed: false`. Unsigned local archive evidence (`sealr.receipt.v3` and `sealrTreeV1`) remains strictly local integrity evidence and is never upgraded into a release signature or build attestation.
- **Downstream reuse**: Downstream harnesses such as `sealr-validation` can call `sealr_identity_verifier::verify_release_manifest` / `verify_release_manifest_json` or invoke `sealr-identity-verifier release-manifest --json` to evaluate release authenticity with the exact same parser, rollback policy, and receipt schema.

### Explicit non-claims

- No production Ed25519 or ML-DSA-87 release signing keys have been generated or published.
- No FIPS 140-3 or FIPS 204 module validation is claimed (`fips_validation_claimed` is always `false`).
- Release packaging, CI workflows, `sealr update`, and `crates/sealr/` archive admission/extraction semantics are unchanged.
