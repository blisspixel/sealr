# API contract

This page distinguishes the implemented preview contract from the target semantic API. This page describes the Alpha.18 preview surface. Its explicit selections include portable ustar, strict ZIP64 under policy v3, strict gzip-wrapped portable ustar under policy v4, restricted raw POSIX PAX under policy v5, restricted raw GNU long-name TAR under policy v6, the gzip-wrapped restricted PAX and GNU compositions under policy v7, zstd-, xz-, and bzip2-wrapped portable ustar under policies v8 through v10, and the Copy-only 7z container under policy v11. None changes the compatibility `apply()` behavior or ZIP32 default. Current callers must pin to the implemented section. The target is specified further in [semantic-model.md](semantic-model.md).

## Implemented surface

```
UntrustedArchive x Policy
  -> Outcome axes x optional VerifiedArchive x Receipt x View
```

### Pre-freeze shape decisions

Three decisions recorded ahead of the public API freeze:

- `Request` is deliberately an exhaustive three-field struct — `source`, `policy`, `dest` — and stays that shape permanently. Every future operation input arrives through `ApplyOptions`, which grows additively behind builder methods. Freezing the literal-constructible request is the contract; callers may rely on `Request { source, policy, dest }` construction forever.
- `Policy` is non-exhaustive. The supported construction pattern is the versioned default constructors plus field mutation (or a validated `PolicyDocument`, `PolicyDocumentV12`, or `PolicyDocumentV13`); the reserved-fields discipline anticipates additive fields, and a literal `Policy` construction outside the crate was never the supported pattern. `PolicyDocument` stays exhaustively constructible with its baseline fields. `PolicyDocumentV12` is non-exhaustive and adds `directory_sync`. `PolicyDocumentV13` is non-exhaustive and adds `directory_sync` and `archive_ratio_budget`.
- `hex_sha256` and `ratio_exceeds` remain deliberate root-level utilities: external evidence tooling (including the frozen research laboratory) consumes them, and they are stable, dependency-free, and semantically frozen alongside the digests they reproduce.

Error types expose accessors, not public fields; `RealizationIdentityError` now matches `MemberReadError` and `RetentionPlanError` with `code()`, `detail()`, and `path()`.

Policy: [policy.md](policy.md). Findings: [findings.md](findings.md). Evidence: [attestations.md](attestations.md). Usage: [usage.md](usage.md).

---

### Rust

```rust
/// One function. Do not add inspect/extract that return different trees.
pub fn apply(req: Request<'_>) -> Outcome { ... }

pub struct Request<'a> {
    pub source: Source<'a>,          // file path or borrowed bytes
    pub policy: &'a Policy,          // sealr.policy.v1 through sealr.policy.v13
    pub dest: Option<&'a Path>,      // Some => request Materialization
}

pub struct Outcome {
    pub interpretation: InterpretationStatus,
    pub admission: AdmissionStatus,
    pub verification: VerificationStatus,
    pub effect: EffectStatus,
    pub view_completeness: ViewCompleteness,
    pub verdict: Verdict,            // alpha.2 compatibility adapter
    pub receipt: Receipt,            // always; schema sealr.receipt.v2
    pub view: View,                  // always; schema sealr.view.v1
}

impl Outcome {
    /// Read-only interpretation evidence when structure planning completed.
    pub fn archive_ir(&self) -> Option<&ArchiveIR>;

    /// Verified member-read authority, independent of destination publication.
    pub fn verified_archive(&self) -> Option<&VerifiedArchive>;
    pub fn into_verified_archive(self) -> Option<VerifiedArchive>;

    /// Exact RFC 8785 view v2 and receipt v3 bytes plus their SHA-256 values.
    pub fn canonical_evidence(&self) -> Result<CanonicalEvidence, Finding>;
}

pub enum Verdict {
    /// Policy passed. `wrote` is true only after a requested destination commits.
    Allowed { wrote: bool },
    /// Compatibility reject: admission denied, not evaluated, or effect failed.
    Rejected,
}
```

Invariants:

- `apply` with `dest: None` never creates member files. Inspect-only success is `Allowed { wrote: false }`.
- `wrote == true` only if `dest.is_some()` and the complete staged member tree committed at the requested destination.
- Every outcome contains both a view and a receipt, including source, parse, policy, quota, and materialization failures.
- `verdict` is derived: `Admitted + Complete + Committed` → `Allowed { wrote: true }`; `Admitted + Complete + NotRequested` → `Allowed { wrote: false }`; every other combination, including `Admitted + Failed`, → `Rejected`. The receipt axes are the precise record.

- Default-lineage `receipt.view_digest` is SHA-256 of the frozen declaration-order JSON bytes for view v1. `Outcome::canonical_evidence()` emits RFC 8785 view v2 and receipt v3 bytes; hashing the emitted view reproduces its `view_digest`, and hashing the emitted receipt produces its externally nameable digest.
- `receipt.policy.digest` uses the same current deterministic struct serialization. It is not yet a cross-encoder canonical JSON promise.
- After the complete source bytes are available, `receipt.source` is `{ "sha256": "..." }`. A source open, metadata, copy, stability-check, or cap failure before exact EOF uses `{ "status": "unavailable" }` and omits `sha256`. An over-cap `Source::Bytes` input is complete caller-owned data, so it is hashed. The inspectable view keeps the same digest object so `receipt.source` equals `view.source.digest`.
- `receipt.source_snapshot` is `private-file` for successful path ingest and `memory-borrowed` for caller byte slices, including an over-cap slice rejected before parsing. It is `unavailable` when no complete snapshot was retained. `memory-owned` remains a stable variant for process-owned in-memory snapshots. Parse and payload reads use the recorded snapshot; they do not reopen the caller path.
- The same source bytes, source metadata, and policy produce the same interpreted member tree and findings. Materialization may add an I/O finding, but it must not reinterpret archive bytes. **This is the LibreOffice bug we refuse:** inspect and materialize cannot disagree about the archive tree.

`ArchiveIR` is constructed only by Sealr. Its fields cannot be mutated outside the crate, and evolving IR records and enums are non-exhaustive. `Outcome::archive_ir()` provides a read-only serializable evidence view after planning. It does not retain verified member bytes; only `VerifiedArchive` grants bounded member-read authority. A consumer cannot use the evidence view as permission to reopen the source through another ZIP parser.

New consumers use `AdmissionStatus`, `VerificationStatus`, and `EffectStatus`
for decisions and obtain member-read authority from `verified_archive()` or
`into_verified_archive()`. `Verdict`, `rejected()`, and `wrote()` remain frozen
compatibility projections. An admitted archive can fail destination setup
before verification, yielding `StructureOnly + Failed` without a capability.
A publication failure after complete verification can retain a readable
capability with `Complete + Failed`; it still does not satisfy a requested write.
Consumers requiring materialization must independently require `Committed`.
An inspection-only contract requires `NotRequested`. Unknown or incomplete
states do not authorize consumption, and a status field alone does not grant
member-read authority.

Alpha.17 also adds [named durability controls](policy.md#named-durability-controls)
on `Policy` and `PolicyDocument`, preserving the historical `atomic` encoding
and its existing member-sync behavior. `Durability::DirectorySync` is separate:
its JSON and document representation is `PolicyDocumentV12` or
`PolicyDocumentV13`. It is valid on policy v12 and v13, syncs staged directories
and the destination parent, and does not add a crash-recovery mode or
power-loss guarantees. Policy v13 also adds opt-in archive-level ratio
budgeting (`RatioScope::Archive`) through `Policy::default_v13()`,
`PolicyDocumentV13`, and `ARCHIVE_RATIO_MEMBER_CEILING` for ZIP32 and ZIP64,
leaving per-member enforcement unchanged on v1 through v12 and by default on
v13.
`FlushOnly` and `MemberSync` do not sync directories. A failed cleanup can return
`Outcome::stage_retention`, a separate `sealr.stage-retention.v1` record.
`recover_abandoned_stage` removes one opened directory only when that record
matches. `ApplyOptions::with_stage_retention_path` writes the same record to a
caller-chosen file after the stage exists and removes that file when the stage
is removed or published. `read_stage_retention` reads it back without following
the final link. The record is not part of the receipt. A process killed before
the file is written does not produce one. `StageWitnessRecord` is a
non-exhaustive enum. `sealr.stage-witness.v1` carries a device and inode.
`sealr.windows-file-id.v1` carries a volume serial and 32 lowercase
hexadecimal digits. Unix JSON for the device and inode object is unchanged.
A witness from another platform fails closed before recovery opens a directory.
A record presented after publication still names the stage component. Recovery
opens that component and does not remove the published destination. That
behavior is [publication-crash.md](publication-crash.md).

The supported [PyPA handoff](../crates/sealr/examples/pypa_installer_handoff/README.md)
and Deepr gate use these checks. The extracted-package
[consumer matrix](../tests/packaged-consumer/src/outcome_migration.rs) binds six
real operations to `sealr.verdict-consumer-migration.v1`. The core test
`mutated_staged_content_never_publishes` separately covers preserved capability
after an actual staged-content audit failure. This migration leaves published
identities, evidence schemas, default encoding, and CLI exit classes unchanged.

`ApplyOptions` carries one explicit `ArchiveSelection`. The current variants are `Zip(ZipInterpretationProfile)`, `TarUstar(TarInterpretationProfile)`, `TarGzipUstar(TarGzipInterpretationProfile)`, `TarPax(TarPaxInterpretationProfile)`, `TarGnuLongName(TarGnuLongNameInterpretationProfile)`, `TarZstdUstar(TarZstdInterpretationProfile)`, `TarXzUstar(TarXzInterpretationProfile)`, `TarBzip2Ustar(TarBzip2InterpretationProfile)`, and `SevenZCopy(SevenZInterpretationProfile)`. The gzip selection's profile names the exact inner dialect: `TarGzipInterpretationProfile::UstarPortableV1`, `UstarPortableV2`, `PaxPortableV1`, `PaxPortableV2`, `GnuLongNamePortableV1`, or `GnuLongNamePortableV2`, mapping to `ArchiveFormat::TarGzipUstar`, `TarGzipPax`, or `TarGzipGnuLongName`. `archive_selection()` and `archive_format()` expose the exact choice; the compatibility `interpretation_profile()` accessor remains ZIP-shaped for existing callers, so new multi-format code should use the format-specific accessors. Filename suffixes never select or retry a parser. A selected format must also be authorized by the policy before source ingestion. `Policy::default_v1()` authorizes ZIP32 only; `Policy::default_v2()` adds portable ustar; `Policy::default_v3()` adds ZIP64; `Policy::default_v4()` adds gzip-wrapped portable ustar with a mandatory derived-archive cap; `Policy::default_v5()` adds restricted raw PAX while preserving that cap; `Policy::default_v6()` adds the restricted GNU long-name dialect; `Policy::default_v7()` adds the `tar-gzip-pax` and `tar-gzip-gnu-longname` compositions; `Policy::default_v8()` adds `tar-zstd-ustar`; `Policy::default_v9()` adds `tar-xz-ustar`; `Policy::default_v10()` adds `tar-bzip2-ustar`; and `Policy::default_v11()` adds `7z-copy`. `apply()` remains strict ASCII ZIP32 v1 and does not alias any newer profile.

Evolving output enums and records are non-exhaustive so the preview API can add evidence without forcing downstream exhaustive matches or permitting caller-constructed receipts. Every public field type in `View` and `Receipt`, including `SourceMeta`, `PolicyMeta`, `ToolMeta`, `EnvMeta`, and `SnapshotKind`, is exported from the crate root and exercised by an external-crate compile fixture. `Request` remains directly constructible for the current compatibility facade.

`ZipInterpretationProfile::PortableUtf8V1` is the supported preview Unicode profile. It admits strict UTF-8 NFC paths under its [closed flag, extra-field, component, and collision contract](profiles/zip-portable-utf8-v1.md). `ZipInterpretationProfile::WheelUtf8V1` remains the immutable Alpha.7 research language and is not accepted by the supported wheel evaluator (its legacy lowercase collision key does not fold multi-case classes such as `ſ`/`s` or `ς`/`σ` that `PortableUtf8V1` folds). `ZipInterpretationProfile::Zip64StrictAsciiV1` selects the [strict ZIP64 preview](profiles/zip64-strict-ascii-v1.md) and requires policy v3. None changes the `apply()` ZIP32 compatibility default. `IrMember::container_facts()` returns immutable creator-system and external-attribute evidence. Those facts are deliberately excluded from content identities, which bind paths, kinds, methods, sizes, and verified content rather than consumer-specific mode interpretation.

`TarInterpretationProfile::UstarPortableV1` selects `sealr.profile.tar.ustar-portable.v1`. TAR IR uses `sealr.archive-ir.tar-ustar.v1`, `ArchiveFormat::TarUstar`, `TarArchiveCovering`, and `TarMemberEvidence`. Its public JSON contains `tar_covering` and per-member `tar` evidence while omitting inapplicable ZIP method, flag, extra-field, descriptor, and central-directory fields. TAR layout identity is `sealrTreeV2`; the verified content identity remains `sealrTreeV1`. Exact profile and layout vectors are reconstructed by the independent identity verifier.

`TarGzipInterpretationProfile::UstarPortableV1` selects `sealr.profile.tar-gzip.ustar-portable.v1`. Its IR uses `sealr.archive-ir.tar-gzip-ustar.v1` and `ArchiveFormat::TarGzipUstar`. The source digest always names the original compressed bytes. Public wrapper evidence records the exact header, optional fields, compressed payload, trailer, CRC32, ISIZE, decoded length, and decoded SHA-256; TAR member ranges refer only to retained derived domain 1. The ready boundary requires exactly two snapshots and one full-source gzip transform from domain 0 to domain 1. Layout identity is `sealrTreeV4`; identical verified files retain the format-neutral `sealrTreeV1` content identity. The authenticated worker refuses this selection without fallback until a later semantic record binds both domains.

`TarPaxInterpretationProfile::PortableV1` selects `sealr.profile.tar.pax-portable.v1`, whose canonical profile digest is `db951f620acf54e67845144e138f9f16994439847a97601e20a424dfea7f4445`. Its IR uses `sealr.archive-ir.tar-pax.v1` and `ArchiveFormat::TarPax`, serialized as `tar-pax`. `ApplyOptions::with_tar_pax_interpretation_profile` selects it and `tar_pax_interpretation_profile()` exposes that selection. Public evidence records ordered global or local extensions, exact carrier header and payload geometry, canonical `path` or `size` records and raw values, the underlying ustar member name and size, the effective values, and exact ustar, global, or local provenance. An independent audit reparses the complete covering and replays the fixed precedence state before readiness. Layout identity is `sealrTreeV5` under label `sealr.tree.layout.tar-pax.v1`; verified files retain the format-neutral `sealrTreeV1` content identity. Policy v5 with digest `d1268c72f284f8f1b7ce5e06ada17ef7cbbbc5768a876ee93d103ad21e77d019` authorizes the selection. The authenticated worker refuses it before source access and without fallback.

`TarGnuLongNameInterpretationProfile::PortableV1` selects `sealr.profile.tar.gnu-longname-portable.v1`, whose canonical profile digest is `08fe2698806da997bc42e7e13a45cbf412a4a7056dec39c62456202680b91fa4`. Its IR uses `sealr.archive-ir.tar-gnu-longname.v1` and `ArchiveFormat::TarGnuLongName`, serialized as `tar-gnu-longname`. Public evidence records ordered `L` carriers, carrier path bytes and payload identity, the underlying header name, and exact header-or-carrier provenance for every member. Layout identity is `sealrTreeV6` under label `sealr.tree.layout.tar-gnu-longname.v1`. Policy v6 with digest `aefc8a1baa113d7face30857ef64fe8f47c647fae863a72810b80380f8fd4178` authorizes the selection. The authenticated worker refuses it before source access and without fallback.

`TarGzipInterpretationProfile::PaxPortableV1` and `TarGzipInterpretationProfile::GnuLongNamePortableV1` select the composed profiles `sealr.profile.tar-gzip.pax-portable.v1` (digest `6cc91b2b8563b5b070b44bf357a5c62e5d9dda0aedc374d7a08cd80da9c5434f`) and `sealr.profile.tar-gzip.gnu-longname-portable.v1` (digest `622943e9629c4acc7cfeb446eb9f2d16bb245db589c1a200e885a9d69a02295a`). Their IRs use `sealr.archive-ir.tar-gzip-pax.v1` with `ArchiveFormat::TarGzipPax` and `sealr.archive-ir.tar-gzip-gnu-longname.v1` with `ArchiveFormat::TarGzipGnuLongName`, nesting the exact gzip wrapper evidence beside the complete inner dialect evidence. Wrapper semantics, the two-domain model, and the transform binding are identical to the gzip-ustar profile; the inner language is the frozen raw dialect unchanged. Layout identities are `sealrTreeV7` and `sealrTreeV8`; verified files retain the format-neutral `sealrTreeV1` content identity. Policy v7 with digest `92d576984b718e8a02bc6044090f8e2b335dbd1abd136d53e5b02d0ffbd978ef` authorizes each composition through its own format string. The authenticated worker refuses both selections without fallback.

The six TAR v2 compatibility profiles (`TarInterpretationProfile::UstarPortableV2`, `TarPaxInterpretationProfile::PortableV2`, `TarGnuLongNameInterpretationProfile::PortableV2`, and `TarGzipInterpretationProfile::{UstarPortableV2, PaxPortableV2, GnuLongNamePortableV2}`) extend those languages explicitly while leaving every v1 profile unchanged. Every v2 profile accepts unambiguous leading-zero 7-digit TAR header checksums (`0[0-7]{6}(\0| )`), and the PAX v2 profiles additionally admit bounded `mtime` records (`1..=32` ASCII bytes matching `[0-9]+(\.[0-9]+)?`, up to `16_384` extensions and `3` records per extension) recorded as `PaxKeyword::Mtime` and never applied to files or directories. `tar.pax-portable.v2` and `tar-gzip.pax-portable.v2` use layout identities `sealrTreeV13` (`sealr.tree.layout.tar-pax.v2`) and `sealrTreeV14` (`sealr.tree.layout.tar-gzip-pax.v2`). See [TAR v2 compatibility profiles](profiles/tar-v2-profiles.md).

`TarZstdInterpretationProfile::UstarPortableV1` selects `sealr.profile.tar-zstd.ustar-portable.v1`, whose canonical profile digest is `c7d2e708f2f5258eddfb99fbf13661bd2f671a2daa4a45bc1d9603d30d472ae7`. Its IR uses `sealr.archive-ir.tar-zstd-ustar.v1` and `ArchiveFormat::TarZstdUstar`, serialized as `tar-zstd-ustar`. Wrapper evidence records the exact descriptor and decoded flags, window descriptor and effective window size, optional frame content size, header, block-payload, and trailer ranges, the declared XXH64 checksum when present, and derived length and SHA-256; member payload ranges refer only to the derived domain. Sealr's independent header parse is cross-checked against the decoder, and the ready boundary re-hashes the derived snapshot with XXH64 when a checksum is declared. Layout identity is `sealrTreeV9`; verified files retain the format-neutral `sealrTreeV1` content identity. Policy v8 with digest `d0cfdf4d40e3a88c8e80170494b23e91761802304265e41ce19cb616fa8a1c42` authorizes the selection. The authenticated worker refuses it without fallback.

`TarXzInterpretationProfile::UstarPortableV1` selects `sealr.profile.tar-xz.ustar-portable.v1`, whose canonical profile digest is `16ec815ab3b2c3c5f877ec04e592d1dd1a6ec41f2c7d843dd7aa2bc6b50cfd05`. Its IR uses `sealr.archive-ir.tar-xz-ustar.v1` and `ArchiveFormat::TarXzUstar`, serialized as `tar-xz-ustar`. Wrapper evidence records the check identifier, stream-header range, every block's header, compressed-payload, padding, and check ranges with dictionary size, optional declared sizes, uncompressed length, and exact check value, the index and footer ranges, and derived length and SHA-256; member payload ranges refer only to the derived domain. Sealr's independent footer-first container parse is cross-checked against the decoder, and the ready boundary re-verifies every block check against the derived snapshot with its own CRC32, CRC64, and SHA-256 implementations. Layout identity is `sealrTreeV10`; verified files retain the format-neutral `sealrTreeV1` content identity. Policy v9 with digest `c512895c09453f16c07ebeae94712099191b197ba9edaae384dba0fe7bb8b39e` authorizes the selection. The authenticated worker refuses it without fallback.

`TarBzip2InterpretationProfile::UstarPortableV1` selects `sealr.profile.tar-bzip2.ustar-portable.v1`, whose canonical profile digest is `f6711c0c98cff6e3a2c6b266d159413ef891c202b4898b4e1665081dce0f29ee`. Its IR uses `sealr.archive-ir.tar-bzip2-ustar.v1` and `ArchiveFormat::TarBzip2Ustar`, serialized as `tar-bzip2-ustar`. Wrapper evidence records the level, header range, total payload and padding bits, every scan-verified block bit offset and CRC, the combined CRC, and derived length and SHA-256 — bit offsets rather than byte ranges, because the container is bit-aligned; member payload ranges refer only to the derived domain. Sealr's independent bit-level container replay — footer shift-scan, block-magic scan, and combined-CRC chain fold — is cross-checked against the decoder, and the ready boundary re-hashes single-block derived snapshots with Sealr's own bzip2-variant CRC32. Layout identity is `sealrTreeV11`; verified files retain the format-neutral `sealrTreeV1` content identity. Policy v10 with digest `eada8150e14c0f05dcb25b6c9a90b87d3821fbb5f754192aceaea6d942e9f374` authorizes the selection. The authenticated worker refuses it without fallback.

`SevenZInterpretationProfile::CopyPortableV1` selects `sealr.profile.7z.copy-portable.v1`, whose canonical profile digest is `7b6604ad59b5aecf9ebdfa42d7d48d3df663813798992741dd6d74ea56f60b75`. Its IR uses `sealr.archive-ir.7z-copy.v1` and `ArchiveFormat::SevenZCopy`, serialized as `7z-copy`. This is a single-domain container profile: no transform, member payloads at exact original-source ranges, container evidence recording the dense covering, every folder and substream with declared CRCs, and evidence-only attributes and times; every container CRC32 is verified by Sealr itself, and member CRC lies are caught at member verification with precise attribution. Layout identity is `sealrTreeV12`; content identity remains the format-neutral `sealrTreeV1` — shared with the TAR family over the same member set, the first cross-container parity. Policy v11 with digest `afa0aeb04ceca00706b31dfd250216a87f2af0ada6e98d3815873de0d15172fc` authorizes the selection. The authenticated worker refuses it without fallback.

The public `sealr::wheel` module is a pure supported-preview consumer. `evaluate_wheel(outer_filename, verified_archive, limits)` accepts only `PortableUtf8V1`, validates the exact outer filename, `WHEEL`, `METADATA`, `RECORD`, entry points, relocations, generated targets, and bounded plan inspection, then returns one non-exhaustive `WheelEvaluation`: `Admitted`, `Denied`, `Unsupported`, or `InfrastructureFailure`. It receives no source path and uses only `VerifiedArchive` member reads. Infrastructure failures preserve a typed `WheelInfrastructureErrorKind`. `WheelArtifactIR`, `WheelIdentities`, and nested evidence are non-exhaustive prerelease records. `WheelInstallPlan` is evaluator-owned and externally read-only through accessors. `realize_identity` validates its caller-supplied target model, installer policy, canonical output records, complete plan coverage, and unchanged copy bytes before binding them, but does not perform or independently observe installation. It does not replace the caller's duty to reject filesystem outputs outside the plan or validate executable modes. Callers construct each realized-file claim through `RealizedOutput::new`, the struct's only external constructor. The runnable `wheel_admission` example demonstrates the complete consumer loop against a deleted source.

### Copyable PyPA `WheelSource` handoff

The packaged [PyPA handoff example](../crates/sealr/examples/pypa_installer_handoff/README.md) demonstrates the supported public sequence without adding another Sealr API:

1. `LinuxWorker::load_from_manifest` authenticates the helper from the native Linux package.
2. `apply_supervised` admits a file-backed wheel under `ZipInterpretationProfile::PortableUtf8V1` with no fallback.
3. `Outcome::canonical_evidence` emits exact view v2 and receipt v3 bytes, which the separately packaged verifier checks against the live source.
4. `evaluate_wheel` consumes the worker-backed `VerifiedArchive`; Rust retains the returned `WheelInstallPlan` and identities.
5. `VerifiedArchive::read_member` supplies capped member bytes for staging before the explicitly consumed source is deleted.
6. Python receives only a reduced SHA-256-bound manifest and opaque staged blobs. The manifest and canonical receipt digests are separate command arguments, not values trusted solely because they appear inside the manifest. Python never receives the source wheel path or bytes.
7. Rust enumerates the installed roots, rejects links, requires the exact plan target set plus the generated final `RECORD`, validates executable modes, constructs `RealizedOutput` values, and then calls `realize_identity`.

The reduced manifest carries only the bridge and installer policy identifiers, canonical receipt, artifact, and install-plan identities, distribution and wheel-directory names, target information, and bounded member records. It does not serialize the full `WheelArtifactIR` or `WheelInstallPlan` into Python. The first target model is Linux POSIX with `/usr/bin/python3`, five separate scheme roots, no bytecode, no overwrite, a 16 MiB per-member cap, and a 64 MiB aggregate staging cap.

Required CI packages the example, builds it inside Cargo's extracted `.crate`, copies it into an isolated project that still resolves `sealr` to the same extraction, rejects internal features, and runs both supervised inspect and materialize origins against the helper manifest and verifier extracted from the Linux native package. This proves a repository-owned handoff shape, not external adoption or production filesystem safety.

The same packaged bridge has a repository-only target mode for the exact Poetry 2.4.2 fixture. It adds no Sealr API. Poetry performs its own lock-hash validation before invoking the injected executor. The executor emits PREPARED only after admission, independent evidence verification, evaluation, bounded staging, private-source deletion, exact CPython 3.12 target validation, and target-read-only preflight, and before update uninstall or target writes. Installation resumes only after a digest-bound permit. The final record echoes that context, and Rust audits exact outputs and modes before accepting the realization identity.

This private target mode is evidence for one exact Poetry version and platform seam. It is not a public Poetry extension API, general Poetry support, an sdist or build path, rollback, transactionality, concurrency safety, external adoption, or production readiness.

No second function that “recovers” a broken zip.

---

### InspectableView JSON

One document. The default CLI lineage emits pretty view v1 JSON and its digest covers the frozen compact declaration-order bytes. `--canonical`, valid with `--view` and `--receipt`, emits exact RFC 8785 view v2 and receipt v3 bytes with no trailing newline.

```json
{
  "schema": "sealr.view.v1",
  "source": { "path": "foo.zip", "digest": { "sha256": "..." }, "magic": "zip" },
  "policy": { "id": "sealr:policy/default/v1", "digest": { "sha256": "..." } },
  "interpretation": { "status": "interpreted" },
  "admission": { "status": "admitted" },
  "verification": { "status": "complete" },
  "effect": { "status": "not-requested" },
  "view_completeness": { "status": "complete" },
  "verdict": "allowed",
  "wrote": false,
  "findings": [],
  "members": [
    {
      "path": "bundle/hello.txt",
      "kind": "file",
      "comp_bytes": 17,
      "uncomp_bytes": 17,
      "method": "store",
      "crc32": "21e8836b",
      "sha256": "a02804962d3beb2db9929fa6b128329795c7c076d96bb51f63d6afe626bd691e"
    }
  ]
}
```

`verdict`: `allowed` or `rejected` compatibility adapter. `wrote` is Boolean. The axes are the precise record: an admitted archive whose destination fails is `admission: admitted`, `effect: failed`, and still `verdict: rejected`. A rejection before member processing has an empty member list. A later payload or materialization rejection retains every member completed before the failure. The finding that caused rejection is always present. Callers must use `view_completeness` plus the axes rather than assuming a rejected view is a complete member inventory.

Projection and hydration on read are target surfaces. They are not part of Alpha.6.

---

### Receipt

The current receipt is versioned unsigned JSON (`signed: false`). The repository statement builder can place an independently verified canonical receipt v3 in an unsigned in-toto Statement v1 for an external DSSE signer. Sealr itself does not sign or authenticate it.

```json
{
  "schema": "sealr.receipt.v2",
  "verdict": "allowed",
  "wrote": false,
  "interpretation": { "status": "interpreted" },
  "admission": { "status": "admitted" },
  "verification": { "status": "complete" },
  "effect": { "status": "not-requested" },
  "view_completeness": { "status": "complete" },
  "source": { "sha256": "..." },
  "source_snapshot": "private-file",
  "policy": { "id": "sealr:policy/default/v1", "digest": { "sha256": "..." } },
  "identities": {
    "source": { "sha256": "..." },
    "interpretation": {
      "id": "sealr.profile.zip.strict-ascii.v1",
      "digest": { "sha256": "..." }
    },
    "layout": { "sealrTreeV1": "..." },
    "content": { "sealrTreeV1": "..." }
  },
  "view_digest": { "sha256": "..." },
  "tool": { "name": "sealr", "version": "0.1.0-alpha.21" },
  "environment": { "os": "windows", "arch": "x86_64", "kernel_jail": "unavailable" },
  "materialization": {
    "schema": "sealr.materialization.v2",
    "requested": false,
    "backend": "none",
    "stage_mode": "none",
    "stage_creation_primitive": "none",
    "member_resolution": "none",
    "durability": "none",
    "publication_primitive": "none",
    "outcome": "not-requested",
    "cleanup": "not-applicable"
  },
  "signed": false,
  "findings": []
}
```

When materialization is requested, the materialization object reports the component-bound backend, stage protection, exact stage-creation primitive, durability mode, exact platform publication primitive, lifecycle outcome, and cleanup result. Windows reports `ntcreatefile-parent-handle-create-directory-explicit-dacl-nofollow` for creation and `ntsetinformationfile-retained-source-parent-noreplace` for publication. Its optional `windows` object records the `windows-local-ntfs-v1` storage policy, observed filesystem and device scope, persistent-ACL and read-only flags, the `windows-protected-token-user-v1` ACL policy, and whether both the stage object owner and exact protected DACL were verified. No SID, volume serial, label, or path is serialized.

On reject, `members` in the view may be partial; `view_digest` still covers exactly that invocation-specific view. It is not a canonical tree identity.

`receipt.identities` is separate from `view_digest`:

- `source` is the archive SHA-256, or `{ "status": "unavailable" }`.
- `interpretation` binds the selected profile identifier and the SHA-256 of its canonical container, encoding, metadata, and name rules. `apply()` selects `sealr.profile.zip.strict-ascii.v1`; `StrictAsciiV2` selects the [closed ASCII v2 contract](profiles/zip-strict-ascii-v2.md); `PortableUtf8V1` selects the [supported Unicode contract](profiles/zip-portable-utf8-v1.md); `WheelUtf8V1` preserves the separately named Alpha.7 research language; `Zip64StrictAsciiV1` selects the [strict ZIP64 contract](profiles/zip64-strict-ascii-v1.md); `TarInterpretationProfile::UstarPortableV1` selects the [portable ustar contract](profiles/tar-ustar-portable-v1.md); `TarGzipInterpretationProfile::UstarPortableV1` selects the [gzip-wrapped ustar contract](profiles/tar-gzip-ustar-portable-v1.md); `TarPaxInterpretationProfile::PortableV1` selects the [restricted PAX contract](profiles/tar-pax-portable-v1.md); `TarGnuLongNameInterpretationProfile::PortableV1` selects the [restricted GNU long-name contract](profiles/tar-gnu-longname-portable-v1.md); `TarGzipInterpretationProfile::PaxPortableV1` and `GnuLongNamePortableV1` select the [gzip-wrapped PAX](profiles/tar-gzip-pax-portable-v1.md) and [gzip-wrapped GNU long-name](profiles/tar-gzip-gnu-longname-portable-v1.md) composition contracts; `TarZstdInterpretationProfile::UstarPortableV1` selects the [zstd-wrapped ustar contract](profiles/tar-zstd-ustar-portable-v1.md); `TarXzInterpretationProfile::UstarPortableV1` selects the [xz-wrapped ustar contract](profiles/tar-xz-ustar-portable-v1.md); `TarBzip2InterpretationProfile::UstarPortableV1` selects the [bzip2-wrapped ustar contract](profiles/tar-bzip2-ustar-portable-v1.md); and `SevenZInterpretationProfile::CopyPortableV1` selects the [Copy-only 7z container contract](profiles/7z-copy-portable-v1.md). Profile selection affects admission and interpretation identity and must be authorized by policy.
- `layout` is `sealrTreeV1` for ZIP32, `sealrTreeV2` for portable ustar, `sealrTreeV3` for ZIP64, `sealrTreeV4` for gzip-wrapped ustar, `sealrTreeV5` for restricted raw PAX, `sealrTreeV6` for restricted raw GNU long-name TAR, `sealrTreeV7` and `sealrTreeV8` for the gzip-wrapped PAX and GNU compositions, `sealrTreeV9` through `sealrTreeV11` for the zstd, XZ, and bzip2 ustar compositions, and `sealrTreeV12` for Copy-only 7z. Each encoding binds canonical paths, kinds, raw names, declared sizes, complete source covering, format-specific member evidence, and normalization actions. Stateful TAR profiles additionally bind ordered extension records or carriers, effective values, and provenance. It is present once an `ArchiveIR` exists. It is `{ "status": "unavailable" }` when planning never produced a tree.
- `content` is `sealrTreeV1` over canonical paths, kinds, actual sizes, and member SHA-256 digests. It is present only when verification is complete. An admitted archive whose destination fails keeps its layout root and does not claim a content root until members are verified.
- Layout and content encodings are Git-style domain-separated preimages over little-endian length-prefixed covering ranges and member records. They do not use JSON, so they are independent of `view_digest` and of later RFC 8785 work. The interpretation profile is a sibling identity, not mixed into the tree bytes. The production golden tests and a standalone no-Sealr-dependency verifier consume the same [identity-conformance bundle](identity-conformance.md), independently reproducing the published profile, layout, and content roots. Layout identity includes the complete format-specific source covering. Content identity does not. The standalone checker and internal codec-free audits follow claimed ranges without searching or inflating; materialization audits the staged tree against the same IR before publication.

## Target semantic API

The long-term API separates interpretation, admission, verification, filesystem effects, and view completeness:

```rust
pub struct SemanticOutcome {
    pub interpretation: InterpretationStatus,
    pub admission: AdmissionStatus,
    pub verification: VerificationStatus,
    pub effect: EffectStatus,
    pub view_completeness: ViewCompleteness,
    pub evidence: EvidenceRecord,
}
```

This target decomposition supports results that the current `Verdict` cannot express precisely:

- source I/O failure is `Indeterminate`, not a policy denial;
- a safe archive with a failed destination commit remains admitted and records an effect failure;
- a structure-only result does not claim content verification;
- a future read-only projection reports a partial verification frontier;
- a partial rejected view names the phase and cause at which construction stopped.

These axes now exist as Rust types on `Outcome` and as JSON fields on `sealr.receipt.v2`. The inspectable `View` and CLI exit codes still use the compatibility `Verdict`. `SourceSnapshot` exists internally and `ArchiveIR` is available as a read-only evidence view on the library outcome. A completely verified admitted outcome also exposes `VerifiedArchive`; the broader type-state methods remain design notation.

### Verified member capability

`Outcome::verified_archive()` returns `Some(&VerifiedArchive)` only when admission succeeded and every member was verified. Structure-only and partially verified outcomes never receive the capability. `Outcome::into_verified_archive()` lets a consumer discard the larger outcome after it has persisted whatever evidence it needs.

The capability is opaque and cheap to clone. Clones share one immutable snapshot and IR. Its public operations are intentionally narrow:

- `archive_ir()`, `members()`, and `member(path)` inspect Sealr-produced evidence;
- `source_digest()` binds the capability to the exact ingested bytes;
- `source_chunk_root()` exposes the 64-character lowercase hex SHA-256 root of the domain-separated 64 KiB source-chunk Merkle tree (`sealr.source-chunk-merkle.v1`) computed during snapshot ingestion;
- `retention_status(path)` reports the result of an exact-path retention request;
- `retained_member(path)` borrows bytes captured during the original verification pass without reopening, parsing, inflating, allocating, or hashing;
- `retained_bytes()` reports the logical aggregate successfully retained content;
- `read_member(canonical_path, max_bytes)` reads only regular files and checks the caller's limit before reserving memory;
- `read_member_prefix(canonical_path, max_prefix_bytes)` returns at most the requested leading bytes only after the complete member size, CRC32, and SHA-256 have been verified;
- `read_members_batch(canonical_paths, max_member_bytes, max_total_bytes)` reads up to `MAX_BATCH_READ_MEMBERS` (64) distinct verified regular files in caller-requested order, checking duplicates (`DuplicatePath`), non-files, per-member caps, total caps, and the 63 MiB (`MAX_BATCH_READ_TOTAL_BYTES`) unretained supervised cap before spawning a worker, serving all unretained members together through one restricted worker on Linux, and releasing all outputs atomically only after every member verifies;
- the supervised backend caps returned full or prefix bytes (and unretained batch output totals) at 63 MiB, so a large verified member can still be classified through a small prefix while a request that would retain more reports `LimitExceeded` before worker spawn;
- on the supervised Linux backend, unretained `read_member`, `read_member_prefix`, and `read_members_batch` bind to the touched 64 KiB chunks authenticated by `source_chunk_root()` rather than re-hashing the complete archive on every read;
- a non-retained read streams only the IR's recorded compressed payload range and rechecks actual size, CRC32, and SHA-256 before returning bytes;
- a retained read through `read_member` still checks the caller limit, validates the retained length, and returns an owned copy;
- absent paths, directories, duplicate paths in a batch, caller-limit failures, platform or allocation limits, later snapshot I/O failure, and internal integrity disagreement have distinct `MemberReadErrorKind` values.

```rust
let outcome = sealr::apply(request);
let archive = outcome
    .verified_archive()
    .ok_or("archive was not completely verified")?;
let metadata = archive.read_member("package.dist-info/METADATA", 256 * 1024)?;
```

This path does not reopen the caller path or parse ZIP structure again. Without an explicit retention request, the current implementation opens a range-limited reader over the recorded payload, re-inflates a selected Deflate member, and revalidates it for each call. On the supervised Linux backend, a prefix request uses a distinct sealed semantic record and worker frame flag. The worker streams the complete member through a write-only pipe while the supervisor retains only the prefix, independently measures the complete size, CRC32, and SHA-256, and waits for clean exit and reap before release. There is no in-process fallback. A path outcome reads from its retained private file; a byte outcome reads from the process-owned copy created when the capability outlives the caller borrow. The next section describes the opt-in path that avoids this repeated work for a small, known member set.

The first worker integration preserves these observable contracts through explicit Linux-only entry points. `LinuxWorker::load` authenticates one exact helper artifact from an absolute path, length, and SHA-256. `LinuxWorker::load_from_manifest` applies the fixed package manifest contract and then uses that same authenticator. `apply_supervised` accepts the ordinary `Request` and supports both inspect and materialize; `inspect_supervised` is the inspect-only convenience. They use the same planner, policy controls, outcome axes, retention plan, materialization core, and `VerifiedArchive` surface as supported in-process ZIP32 execution while returning typed infrastructure errors when they cannot establish or complete isolation. They never fall back to in-process verification. Every ZIP64, TAR, and 7z selection is refused before source transfer or worker execution until a later semantic record represents that format and its snapshot domains. The semantic worker consumes the actual supported ZIP32 plan profile, policy, budget, target, consumer, effect, target identity, and retention and does not structurally reparse the ZIP. The supervisor reconstructs complete or stopped outcome state only after worker exit, reap, and exact source-derived agreement. For materialization, it also retains the destination parent and final name, audits the exact stage after reap, and alone publishes with no replacement. The CLI, structural wheel-laboratory command, and extracted-package fixture select this same boundary through the manifest-backed loader.

### Explicit supervised Linux execution

```rust,no_run
use std::path::Path;
use sealr::{apply_supervised, ApplyOptions, LinuxWorker, Policy, Request, Source};

let worker = LinuxWorker::load_from_manifest(Path::new(
    "/opt/sealr/libexec/sealr/sealr-worker.manifest",
))?;
let bytes = std::fs::read("input.zip")?;
let policy = Policy::default_v1();
let destination = Path::new("verified-tree");
let outcome = apply_supervised(
    Request {
        source: Source::Bytes { path: Some("input.zip"), data: &bytes },
        policy: &policy,
        dest: Some(destination),
    },
    &ApplyOptions::new(),
    &worker,
)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The helper path is never discovered through `PATH`. Manifest loading requires an absolute path named `sealr-worker.manifest`, reads at most 4 KiB, rejects a BOM, CR line endings, a missing final LF, unknown JSON fields, release, target, ABI, length, or digest drift, and selects only `sealr-worker` beside that manifest. Callers that already possess separately authenticated identity metadata may use `LinuxWorker::load` directly. Successful worker execution records `kernel_jail: landlock-abi3+seccomp-v1`. Structural rejection or destination setup failure before worker entry records `not-entered`. On non-Linux targets, worker loading and supervised execution return `IsolationUnavailable`.

Archive denial, malformed input, quota stops, destination setup or publication failure, and canonically stopped payload verification remain ordinary `Outcome` values. `SupervisionErrorKind` is reserved for helper identity, spawn, authentication, restriction, protocol, timeout, worker-exit, reap, final cleanup, source-authority, integrity-boundary, and internal failures. This separation prevents an isolation failure from being mistaken for an archive finding or compatibility verdict.

A complete supervised outcome holds the exact private-file snapshot, accepted plan, authorized completion, and authenticated helper inside its opaque `VerifiedArchive`. Retained bytes are borrowed locally. A non-retained `read_member` call uses a new restricted process, returns no partial output, and succeeds only after exact output length, CRC and SHA-256 agreement, clean exit, reap, and source-derived validation. Clones share one serialized read authority, so dropping the original does not invalidate the clone.

For a materialize request, planning completes before destination setup. A setup failure therefore returns an admitted, effect-failed outcome with pending `ArchiveIR`, no `VerifiedArchive`, and no worker entry. After setup, the worker receives a read-only descriptor for only the private stage root. It cannot name the destination parent or final component. A complete worker result is still insufficient to publish: the supervisor requires clean exit and reap, reproduces completion and retained content from its exact source, audits every staged object against the authorized IR, and performs native no-replace publication through its retained parent capability. Audit or publication failure preserves a complete `VerifiedArchive` while reporting a failed effect.

### Bounded one-pass retention

Callers that know the small semantic members they will need can request them before verification:

```rust
use sealr::{
    apply_with_options, ApplyOptions, RetentionPlan, RetentionStatus,
    ZipInterpretationProfile,
};

let retention = RetentionPlan::new(256 * 1024, 1024 * 1024)
    .with_path("package.dist-info/WHEEL")?
    .with_path("package.dist-info/METADATA")?
    .with_path("package.dist-info/RECORD")?;
let options = ApplyOptions::new()
    .with_interpretation_profile(ZipInterpretationProfile::StrictAsciiV2)
    .with_retention(retention);
let outcome = apply_with_options(request, &options);
let archive = outcome
    .verified_archive()
    .ok_or("archive was not completely verified")?;

if archive.retention_status("package.dist-info/METADATA")
    != RetentionStatus::Retained
{
    return Err("required metadata was not retained".into());
}
let metadata = archive
    .retained_member("package.dist-info/METADATA")
    .ok_or("required metadata is unavailable")?;
```

`RetentionPlan` is deliberately not a general cache:

- paths are exact, already-canonical archive paths, with no glob or fallback normalization;
- the plan accepts at most 64 paths, each path is at most 4,096 bytes, and all path strings together are at most 16,384 bytes;
- the caller sets both a maximum retained size for one member and a maximum aggregate retained size;
- aggregate selection is deterministic in canonical-path order, independent of archive record order;
- a duplicate request is idempotent and does not consume another path slot;
- only regular files can be retained;
- content storage is reserved fallibly before inflation and never grows beyond the verified declared size;
- `NotFound`, `NotFile`, `MemberLimitExceeded`, `TotalLimitExceeded`, `PlatformLimit`, `AllocationFailed`, and defensive `IntegrityMismatch` results are observable without changing the archive verdict;
- bytes become available only on a `VerifiedArchive`, after every archive member has passed verification.

The retention limits are operation capabilities, not archive-admission policy. They do not change policy identity, receipt bytes, view bytes, tree identities, or the allow or reject result. Interpretation-profile selection is different: it changes the accepted container language and the recorded interpretation identity while remaining separate from resource-policy identity. A consumer that requires a retained member must inspect its `RetentionStatus` and fail its own higher-level evaluation when the status is not `Retained`. `apply(request)` is exactly the v1, no-retention compatibility path.

During inspect-only verification, selected bytes are the verification writer. During materialization, a bounded tee sends the same checked chunks to the staged file and selected buffer. There is no second codec invocation. Unselected or unsuccessfully retained members still support the ordinary caller-bounded `read_member` fallback, which re-inflates and revalidates from the immutable snapshot.

### Type-state flow

The target flow is:

```rust
let snapshot = sealr::ingest(source)?;
let interpreted = snapshot.interpret(ZipStrictV1)?;
let admitted = interpreted.evaluate(policy, consumer_profile)?;
let verified = admitted.verify_all()?;

verified.materialize(destination)?;
verified.write_evidence(output)?;
```

`SourceSnapshot` and `ArchiveIR` landed in Alpha.3 as the ingest object and the inspect/materialize member plan. Alpha.4 added `VerifiedArchive` as the first concrete verified type-state result. Alpha.5 moves path input to a private file-backed snapshot while preserving `apply()` as the compatibility facade. The split-phase semantic record remains crate-private, but the supported Linux `apply_supervised` path now uses it to isolate inspect, materialize, and later non-retained reads. Worker protocol v1 remains a separate public codec contract, and the record's hidden unsupported fuzz driver exists only under the nondefault fuzz feature. `AdmittedArchive` and the earlier transition methods remain design notation. Their required property is that every operation consumes one immutable interpretation and no operation reparses the original archive through another parser.

### Rust compatibility

The current MSRV is Rust 1.100, declared by the package `rust-version`. CI exercises the exact `rust-toolchain.toml` pin (currently 1.101.0). Preview releases may raise the MSRV only with a changelog entry and corresponding metadata update. Once a stable 1.x line exists, patch releases will not raise the MSRV.

### Semantic identities

Receipts now return separate source, interpretation, layout, and content-tree identities. `view_digest` remains invocation evidence. The first independent identity verifier and vectors have landed, but a future `sealr.lock` still waits for the profile and encodings to freeze and for the broader evidence verifier and consumer identity to exist.

---

## C ABI sketch, future

```c
typedef struct sealr_outcome sealr_outcome;
sealr_outcome *sealr_apply(const char *archive, const char *policy_json,
                           const char *dest /* nullable */);
const char *sealr_view_json(const sealr_outcome *);
const char *sealr_receipt_json(const sealr_outcome *);
int sealr_wrote(const sealr_outcome *);
int sealr_rejected(const sealr_outcome *);
void sealr_outcome_free(sealr_outcome *);
```

Same tree as Rust. No separate “list” API that uses a different parser.

---

## Python sketch, future

```python
outcome = sealr.apply("foo.zip", policy=sealr.Policy.default())
outcome.rejected      # bool
outcome.wrote
outcome.view          # dict
outcome.receipt       # dict
```

Not Mojo. Not `extract_all()` that returns `None`.

---

## Compatibility

Current `schema` fields are versioned. Adding a finding code is compatible. Numeric discriminants of existing `FindingCode` variants stay pinned, strings from `as_str()` are the wire format, and `ZipSymlink` is discriminant 79. New variants append. Semantic-record tags are a separate encoding. Changing default policy bytes requires a new policy `id`. Changing view member fields requires a new `sealr.view.vN`.

Future interpretation profiles are semantic versions, not loose presets. A stable profile must not silently change the meaning of accepted bytes. A security correction that changes interpretation requires a new profile version or explicit revocation of the affected profile.
