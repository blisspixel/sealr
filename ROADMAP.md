# Roadmap

Updated 2026-12-23.

Sealr's product is the boundary:

```text
Archive bytes -> versioned interpretation -> verified admitted tree
                                           -> requested effect outcome
All stages                                 -> evidence
```

This source tree targets `v0.1.0-alpha.21`, built with Rust 1.100. Published native archives remain on the [Alpha.20 release page](https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.20) until Alpha.21 artifacts exist. Alpha.21 adds six opt-in [TAR v2 compatibility profiles](docs/profiles/tar-v2-profiles.md) with a [1,500-artifact census pilot](docs/tar-compatibility-pilot.md), opt-in archive-level ZIP ratio budgets in `sealr.policy.v13` paired with a thirteenth bounded Kani proof, 64 KiB touched-chunk Merkle binding and `VerifiedArchive::read_members_batch`, ZIP32 libFuzzer targets with an offline [differential oracle](docs/zip32-differential-oracle.md), rootless QEMU `blklogwrites` `ext4` [crash-state replay](docs/power-loss-replay.md), and hardening across 7z/ZIP32/XZ parsing, worker seccomp filtering, stage recovery, and `sealr update`. Alpha.20 adds abandoned-stage ownership and recovery, explicit policy v12 directory sync, the [publication-crash contract](docs/publication-crash.md), bounded compressed TAR decode caps and streaming XZ/7z integrity checks, twelve bounded Kani harnesses, verified on-demand `sealr update`, and the Rust 1.100.1 / `macos-26` toolchain refresh. Alpha.19 explains a refusal on the terminal and pins finding-code discriminants. Alpha.18 admits minimal GNU tar records and keeps `max_ratio` at 100. Alpha.17 contains typed publisher outcomes, tested evidence and Rust consumer migrations, named durability controls, and reproducible assurance bookkeeping. The owner-maintained [validation project](https://github.com/blisspixel/sealr-validation) consumes real release artifacts. Independent adoption and an independent security audit remain unproven. Repeated-read phases are measured, unretained supervised batch reads are shipped, and Linux `ext4` block-log crash states are verified (`xfs`/`btrfs`/APFS/NTFS remain open). The flate2 1.1.10, lzma-rust2 0.25.0, and crc32fast 1.5.4 closure is current.

Progress and release readiness use executable evidence. Human approval, adopter recruitment, and paid review are not prerequisites. Automation cannot manufacture independent adoption or audit claims. Existing fail-closed CI, artifact authentication, semantic identities, and security limits still apply.

The [optional external pilot](docs/adopter-pilot.md) retains its independent
ownership and evidence requirements without gating technical progress.

Alpha.17 starts a new owner-controlled distribution history. Earlier remote
releases and runs are retired; all six active assurance histories restart at
zero. The observations below remain historical evidence. See
[distribution history](docs/distribution-history.md).

## Why this order

The publisher and migration gaps now have executable consumer evidence. The [phase observation](docs/repeated-read-phases.md) separated source hashing, plan validation, worker setup, and payload verification, motivating 64 KiB touched-chunk Merkle binding (`sealr.source-chunk-merkle.v1`) and bounded batch reads (`VerifiedArchive::read_members_batch`) for unretained Linux supervised reads. Lifecycle evidence now includes [abandoned-stage ownership](docs/abandoned-stage.md), opt-in policy v12 directory sync, the [publication-crash contract](docs/publication-crash.md), and rootless QEMU `blklogwrites` `ext4` [crash-state replay](docs/power-loss-replay.md). Cross-filesystem power-loss harnesses (`xfs`, `btrfs`, APFS, NTFS) and hostile race stress remain open. Opt-in `sealr.policy.v13` archive ratio budgets, six opt-in TAR v2 profiles, a 1,500-artifact census pilot, and 16 bounded fuzz jobs with an offline `zip 9.2.2` differential oracle extend compatibility and assurance without inflating the default TCB.

```text
typed outcomes and tested consumer migrations
    -> measured time spent in each repeated-read phase
    -> justified implementation changes and lifecycle closure
    -> accumulated assurance and complete compatibility scope
    -> scoped stable-release decision
```

The [near-term plan](docs/near-term.md) defines deliverables and exit criteria. The [execution record](docs/autonomous-improvement.md) preserves reasoning, measurements, artifact provenance, and costs.

## Completed increments

| Increment | Executable evidence |
|---|---|
| Typed publisher outcomes | Versioned failure reports, preserved success reports, two accepted Linux variants and ten refusals |
| Ordinary artifact replay | Immutable Alpha.15 Git source, authenticated matching native release, and bounded process-tree source-open observations |
| Evidence migration | Five packaged cases refuse legacy and mixed lineages and keep verified rejection evidence consumer-denied |
| Rust consumer migrations | Six real outcome cases separate `VerifiedArchive` authority from requested effects; named `Durability` selections preserve historical policy and worker bytes |
| Assurance bookkeeping | Bounded read-only collection, deterministic ledger replay, 47 behavioral tests, and a preserved eight-entry September 13 observation |

These close the named increments, not a stable API freeze or lifecycle qualification. All four planned replacements now have tested migration rules in the [candidate inventory](docs/candidate-surface.md). Exact local validation scope remains in the execution record.

## Active execution queue

### 1. Amortize unretained supervised reads without breaking verification

The [controlled downstream observation](docs/capability-reuse-experiment.md#controlled-repeated-read-observation) and the [phase observation](docs/repeated-read-phases.md) showed that unretained reads spent most of their time in full-source re-hashing and worker setup. Alpha.21 addresses both without relaxing semantics: `sealr.source-chunk-merkle.v1` authenticates only the 64 KiB source chunks covering planned member payload ranges, and `VerifiedArchive::read_members_batch` reads up to 64 members (`63 MiB`) per supervised worker spawn. Semantic identities, complete verification, mutation detection, byte limits, and reap are preserved.

### 2. Extend crash-state replay beyond Linux `ext4`

`Durability::FlushOnly`, `Durability::MemberSync`, and `Durability::DirectorySync` keep their exact policy encodings and semantics. [Block-level crash-state replay](docs/power-loss-replay.md) now exercises QEMU `blklogwrites` on Linux `ext4` across `directory-sync`, `member-sync`, and `flush-only` modes (`partial == 0`, `fsck-error == 0`, and `final == complete` under `directory-sync` `data=ordered`), complementing [abandoned-stage ownership](docs/abandoned-stage.md) and [publication-crash.md](docs/publication-crash.md). Extending block-log replay to `xfs`, `btrfs`, macOS APFS `F_FULLFSYNC`, and Windows NTFS flushes, plus repeated hostile filesystem race stress, remains open before any cross-platform power-loss claim.

### 3. Keep compatibility, assurance, and dependencies current

Accumulate genuine scheduled history using the [promotion contract](docs/assurance-promotion.md) and replay tools. The September 13 snapshot leaves every category ineligible and unpromoted under the unchanged ten-distinct-commit rule. Coverage and mutation remain discovery-only. A saved report cannot itself authorize promotion.

The dependency baseline includes `zip` 9.2.2 in the workspace and both downstream consumer lockfiles, with the cargo-deny ignores for the extract-only advisories removed, and the Poetry 2.4.2 fixture refreshed to certifi 2026.10.23, filelock 4.3.0, msgpack 1.2.4, urllib3 2.8.0, and virtualenv 21.15.2. Poetry itself, Poetry Core, installer, and pip stay pinned. The Serde 1.0.230 refresh changes graph digests but keeps the same package counts on all three targets.

The flate2, lzma, and CRC changes exposed by partial maintenance PRs 121 and 122 are one coordinated update. Root, fuzz, and both extracted-package consumer lockfiles resolve `flate2` 1.1.10, exact `lzma-rust2` 0.25.0 (`std` and `xz` only), and `crc32fast` 1.5.4. `verification/kani` does not resolve those crates, so its lock is unchanged. Dependency, license, and TCB evidence match the resolved graph. Runtime package counts stay 54, 60, and 56: `adler2` and `miniz_oxide` left the lockfile and were not reachable from the Sealr runtime root. A split lockfile update still fails the contract gates.

Keep compatibility vectors and tested migration rules current, then write a scoped freeze proposal when all advertised surfaces have evidence. External feedback may add concrete cases whenever it arrives; a maintainer interview is not an exit condition.

### 4. Replay each new release without rewriting historical evidence

Preserve exact-commit CI, provenance, immutable tags, checksums, matching companions, and release readback. The downstream Alpha.15 observations retain their original source and artifact pins. Adopting Alpha.17 or Alpha.18 requires a new explicit acquisition and replay record; old reports do not become later results by relabeling them.

GitHub-only distribution remains supported. A future crates.io version requires truthful tagged documentation and registry readback; existing GitHub-only releases must not be uploaded retroactively.

## Stable 1.0 gates

Every applicable technical gate must pass before the corresponding stable claim. No gate requires a person to respond or approve.

| Gate | Required executable evidence |
|---|---|
| Usefulness | An isolated artifact-consuming workflow completes through the capability after source removal, with a no-reopen check and typed outcomes |
| Semantic stability | Versioned profiles, policy identities, tree encodings, and canonical schemas have cross-version vectors and migration rules |
| API stability | Rust API, CLI machine output, MSRV, package layout, and SemVer policy pass pinned downstream compatibility checks |
| Cross-platform boundary | Each advertised platform preserves interpretation, identity, path, quota, rollback, and no-replace publication invariants |
| Worker boundary | Every reduced-authority operation has explicit scope, fail-closed setup, authenticated packaging, lifecycle tests, and no fallback |
| Lifecycle and durability | Recovery, cleanup, sync, publication durability, and power-loss limitations are explicit and tested |
| Assurance | Required CI is green, qualifying scheduled histories are captured, reproducible defects have regressions, and the TCB report is current |
| Distribution | Exact source and native artifacts satisfy the [distribution contract](docs/distribution-contract.md) without repository-only patches |
| Honesty | README, security policy, API docs, and release notes match tested behavior and explicitly state independent adoption and audit status |

Independent review is a separate assurance observation. A stable version must not imply an audit, safety to execute admitted code, or guarantees beyond the tested scope. Current releases remain development previews.

## Later roadmap

After publisher, stability, and lifecycle increments have executable proof, consider semantic locks, verified content-addressed blobs, read-only projection, and materialization from verified content. See [reusable admitted trees](docs/bigger.md).

Format breadth remains lower priority. Each new codec or container needs a consumer reason, versioned language, exact input consumption, dependency analysis, hostile and benign evidence, and identity vectors. Parked 7z and additional ZIP methods retain the [codec gates](docs/codec-dependency-gates.md).

Agent workspaces and hermetic build inputs are the next consumer candidates. Bindings, signatures, parallel verification, alternate backends, and a hosted service follow measured demand and stable claims. See the [vision](docs/vision.md) and [backend strategy](docs/backends.md).

## Decision rules

- Increase justified trust and useful downstream work per unit of trusted code.
- Keep one interpretation, bounded resources, and no-replace publication.
- Preserve historical profile identities and published measurement reports.
- Keep runtime dependencies small and document each capability and audit boundary.
- Treat fuzzing, model checking, mutation, systems stress, and independent review as distinct evidence with distinct limits.
- Select the next bounded increment from observed failures and measurements, implement it, run the relevant checks, update the evidence, and repeat.
- Keep external purchases at $0 by default and never exceed the $5 aggregate cap. See the [cost policy](docs/autonomous-improvement.md#cost-policy).

## Documentation map

| Question | Source |
|---|---|
| What works now? | [README](README.md), [API](docs/api.md), [security policy](SECURITY.md) |
| What changed? | [Milestones](docs/milestones.md), [changelog](CHANGELOG.md), [Alpha.21 notes](docs/releases/v0.1.0-alpha.21.md) |
| What is the next bounded plan? | [Near-term execution](docs/near-term.md) and [iteration record](docs/autonomous-improvement.md) |
| What may a consumer pin? | [Candidate inventory](docs/candidate-surface.md) |
| What proves usefulness? | [Usefulness test](docs/usefulness.md) |
| What assurance exists? | [Assurance](docs/assurance.md) and [promotion contract](docs/assurance-promotion.md) |
| What remains a limitation? | [Implementation](docs/implementation.md#security-limitations) and [threat model](docs/threat-model.md) |
