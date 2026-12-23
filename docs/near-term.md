# Near-term execution plan

Updated 2026-12-23.

This source tree targets Alpha.21. The completed publisher, artifact replay,
migration, TAR v2 compatibility, archive ratio budget, batch chunk-read, and
ext4 block-log replay increments are recorded below. The remaining execution
work is cross-filesystem power-loss evidence beyond Linux `ext4`, repeated
hostile race testing, genuine scheduled assurance accumulation under the
ten-distinct-commit rule, and a scoped 1.0 freeze proposal. Technical
acceptance criteria govern progress; external maintainer participation and
independent human review are not dependencies.

Earlier remote tags, releases, and run identities are retired. Historical
reports do not establish current artifact availability or qualification; all
six active assurance histories restart at zero. New downstream acquisition
must use Alpha.21 source. Published native archives remain Alpha.20 until Alpha.21 artifacts exist. See [distribution history](distribution-history.md).

## Completed consumer and automation increments

- The [Deepr gate](wheel-content-gate.md) now emits typed, versioned failure
  reports while preserving its success schema and exit codes. Two accepted
  variants and ten Linux process refusals cover the consumer boundary.
- The owner-maintained [validation project](https://github.com/blisspixel/sealr-validation)
  previously acquired immutable Alpha.15 source and authenticated matching native artifacts.
  That replay checked source contracts before transfer and observed wheel pathname opens
  in a bounded process tree after private-source deletion. Its reports establish
  technical conformance, not independent adoption or a deployed publisher gate.
- Five packaged evidence cases refuse legacy and mixed lineages without
  fallback and leave coherent canonical rejection evidence consumer-denied.
- Real examples and six extracted-package outcome cases use `VerifiedArchive`
  and separate requested-effect checks. Named `Durability` controls replace
  direct Rust `atomic` writes while retaining historical policy and worker bytes.
  All four [candidate replacements](candidate-surface.md) have tested migration
  rules; the candidate is still an inventory rather than a freeze.
- Bounded read-only assurance collection and deterministic ledger replay have
  47 behavioral tests and a saved September 13 observation. Its eight historical
  category/run entries cannot qualify the new repository; every active history
  restarts empty, ineligible, and unpromoted.

The [iteration record](autonomous-improvement.md) preserves exact validation
scope, source-built versus released artifacts, and historical Alpha.15 pins.
Neither local tests nor an older release's CI establish Alpha.21 remote results.

## 1. Repeated-read phases, chunk Merkle binding, and batch reads

The [controlled repeated-read observation](capability-reuse-experiment.md#controlled-repeated-read-observation)
and [phase observation](repeated-read-phases.md) identified full-file hashing and
worker process setup as the dominant unretained costs. Alpha.21 ships 64 KiB
touched-chunk SHA-256 Merkle binding (`sealr.source-chunk-merkle.v1`) and
`VerifiedArchive::read_members_batch` (bounded to 64 members / 63 MiB) to
amortize both costs on unretained Linux supervised reads while keeping every
semantic identity, complete member verification, byte cap, and mutation check.

## 2. Lifecycle, compatibility, and assurance evidence shipped in Alpha.21

`FlushOnly`, `MemberSync`, and `sealr.policy.v12` `DirectorySync` keep their
exact policy encodings and semantics. [Abandoned-stage ownership](abandoned-stage.md)
and [publication-crash.md](publication-crash.md) are joined by rootless QEMU
`blklogwrites` `ext4` [crash-state replay](power-loss-replay.md)
(`sealr.power-loss-replay.v1`), proving zero partial states across abrupt
power-cut boundaries under `directory-sync` `data=ordered`. Six opt-in
[TAR v2 profiles](profiles/tar-v2-profiles.md) and a pinned 1,500-artifact
[census pilot](tar-compatibility-pilot.md) raise real package compatibility,
`sealr.policy.v13` adds opt-in `archive_ratio_budget` with a 13th Kani proof,
and 16 bounded fuzz jobs pair with the offline
[ZIP32 differential oracle](zip32-differential-oracle.md).

Remaining lifecycle work: extend block-level crash-state replay beyond Linux
`ext4` (`xfs`, `btrfs`, macOS APFS `F_FULLFSYNC`, Windows NTFS storage flush)
and add repeated hostile concurrent filesystem race stress. Do not alter existing
named durability modes.

## 3. Coordinate dependency maintenance and assurance history

The open Dependabot alerts are closed without changing the runtime closure.
`zip` 9.2.2 is locked in the workspace and both downstream consumers, and the
Poetry 2.4.2 fixture uses patched certifi, filelock, msgpack, urllib3, and
virtualenv wheels. Poetry, Poetry Core, installer, and pip stay pinned.

The partial maintenance updates represented by PRs 121 and 122 are closed by
one lockfile update. Root, fuzz, and both extracted-package consumers resolve
`flate2` 1.1.10, exact `lzma-rust2` 0.25.0, and `crc32fast` 1.5.4.
`verification/kani` does not resolve those crates, so its proof lock is
unchanged. The dependency contract, third-party license bundles, and TCB
report were regenerated from that graph. The runtime package counts did not
change: `adler2` and `miniz_oxide` were lockfile residue, not runtime-root
packages. A later codec still has to justify any new package against the
resolved graph. The ceiling stays two new runtime packages.

Use the [assurance collector and replay contract](assurance-promotion.md) for
genuine scheduled history. Preserve exact jobs, attempts, commits, evidence
domains, complete pagination, and observation times. Saved reports cannot grant
promotion. Keep the ten-distinct-commit rule and discovery-only mutation and
coverage status. Never create empty commits or reruns to manufacture history.

## 4. Maintain release and candidate evidence

Replay new releases from authenticated artifacts and record new observations.
Historical Alpha.14 retention and Alpha.15 publisher/repeated-read reports keep
their original bytes and claims. GitHub-only source acquisition may use an exact
Git revision; a future registry release needs truthful new tagged documentation
and registry readback. Do not retroactively upload a GitHub-only release.

Keep the candidate inventory, golden identities, public API checks, native
package cases, and downstream migrations aligned. A scoped freeze requires
complete evidence for the advertised surfaces, not an adopter interview or a
green API comparison alone. The [external pilot](adopter-pilot.md) remains an
optional independent-adoption contract.

## Execution and spending

Section 1 now ships chunk Merkle binding and `read_members_batch`. This tree is
Alpha.21. `ext4` block-log crash-state replay is in
[power-loss-replay.md](power-loss-replay.md). Remaining work is cross-filesystem
power-loss evidence, repeated hostile race testing, scheduled assurance
history accumulation, and a scoped 1.0 freeze proposal. No additional parser,
hosted UI, binding, or backend is part of that increment.

Use local computation, cached artifacts, free public documentation, and ordinary
public CI. External purchases stay at $0 by default and never exceed the $5
aggregate ceiling. No paid runner, subscription, hosted service, or commissioned
audit is required. See the [cost record](autonomous-improvement.md#cost-policy).
