# Public API surface contract

> Status: the role-grouped inventory of the supported `sealr` crate surface, paired with its machine half: `crates/sealr/tests/api_surface.rs` imports every supported item by exact path and pins the core operation signatures through function-pointer coercions, so a removal, rename, or pinned-signature change fails compilation. Additions are permitted pre-freeze and land in both halves in the same change. The shape decisions behind this surface are recorded in the [API contract](api.md). Classification of that surface for the first external pilot is the [candidate surface inventory](candidate-surface.md); that inventory is not a freeze.

Everything supported flows through the crate root's re-exports plus the two public modules, `sealr::wheel` and `sealr::canonical_json`. Internal laboratories and fuzz bridges are `#[doc(hidden)]` behind private features and are not part of this contract.

| Group | Items |
|---|---|
| Operation | `apply`, `apply_with_options`, `Request` (permanently exhaustive: `source`, `policy`, `dest`), `Source`, `ApplyOptions`, `ArchiveSelection`, `Outcome`, `Verdict` |
| Stage retention | `StageRetention`, `StageWitnessRecord`, `STAGE_RETENTION_SCHEMA`, `STAGE_WITNESS_SCHEMA`, `WINDOWS_FILE_ID_SCHEMA`, `Outcome::stage_retention`, `recover_abandoned_stage`, `read_stage_retention`, `ApplyOptions::with_stage_retention_path` |
| Evidence output | `View`, `Receipt`, `MemberView`, `SourceMeta`, `PolicyMeta`, `ToolMeta`, `EnvMeta`, `MaterializationMeta`, `WindowsMaterializationEvidence`, and the outcome axes: `AdmissionStatus`, `InterpretationStatus`, `VerificationStatus`, `EffectStatus`, `ViewCompleteness`, `StoppingPhase`, `SourceDigest`, `DigestHex` |
| Canonical lineage | `Outcome::canonical_evidence`, `CanonicalEvidence`, `sealr::canonical_json` (`jcs_bytes`, `CanonicalJsonError`, `CanonicalJsonErrorKind`, `MAX_CANONICAL_INTEGER`) |
| Findings | `Finding`, `FindingCode`, `Severity` |
| IR and per-format evidence | `ArchiveIR`, `IrMember`, `ByteRange`, the per-format `*Evidence`/`*Covering` records, the eight `*InterpretationProfile` selections, the per-profile `*_canonical_bytes`/`*_digest` function pairs, and the `*_SCHEMA` and profile-id constants |
| Identity | `content_root`, `layout_root`, the thirteen `encode_*_layout` functions, `OutcomeIdentities`, `TreeRoot`, and the `TREE_ENCODING_*` ids |
| Policy | `Policy` (non-exhaustive; constructed through the versioned defaults or a validated document), `PolicyDocument` (exhaustive baseline fields), `PolicyDocumentV12` (non-exhaustive; accepts `directory_sync`), `PolicyDocumentV13` (non-exhaustive; accepts `directory_sync` and `archive_ratio_budget`), their `durability`, `set_durability`, and `with_durability` methods, `PolicyDocumentV13` and `Policy` `ratio_scope`, `set_ratio_scope`, and `with_ratio_scope` methods, `Durability` (`FlushOnly`, `MemberSync`, `DirectorySync`), `RatioScope` (`PerMember`, `Archive`), `ARCHIVE_RATIO_MEMBER_CEILING`, `ValidatedPolicy`, `CompiledControls` (`ratio_scope`), `ResourceBudget`, the `POLICY_FORMAT_*` constants, and the stable utilities `hex_sha256` and `ratio_exceeds` |
| Path jail | `jail_name`, `jail_relative`, `join_under_dest`, `JailedName`, and the two portable-name bound constants |
| Capability | `VerifiedArchive` (including `source_chunk_root`, `read_member`, `read_member_prefix`, and `read_members_batch`), `RetentionPlan`, `RetentionStatus`, `MemberReadError` and kind (`DuplicatePath` included), `RetentionPlanError` and kind, and the five retention/chunk/batch bound constants (`MAX_RETENTION_*`, `SOURCE_CHUNK_BYTES`, `SOURCE_CHUNK_TREE_SCHEMA`, `MAX_BATCH_READ_MEMBERS`, `MAX_BATCH_READ_TOTAL_BYTES`) |
| Supervision | `apply_supervised`, `inspect_supervised`, `LinuxWorker`, `SupervisionError` and kind |
| Wheel consumer | `evaluate_wheel`, `realize_identity`, `WheelEvaluation`, `WheelLimits`, `WheelArtifactIR`, `WheelInstallPlan`, `InstallEntry`, `WheelIdentities`, `RealizedOutput`, `RealizationIdentityError` (accessors), `WheelFinding`, the filename and metadata records, the parse helpers, and the `CONSUMER_PROFILE_*`/encoding-id constants |
| Miscellaneous | `SnapshotKind` |

Discipline this surface already holds and the freeze will keep: non-exhaustive markers on output records; output records readable but not constructible where they carry authority (`WheelInstallPlan`, `VerifiedArchive` use private fields and accessors and block caller construction); input types built through constructors and builders; error types exposing accessors rather than public fields.

`StageWitnessRecord` is a non-exhaustive enum. `sealr.stage-witness.v1` carries
a device and inode. `sealr.windows-file-id.v1` carries a volume serial and a
32-digit lowercase file identifier. Neither value is part of a receipt.

`FlushOnly` and `MemberSync` select the existing policy behavior through the
historical `atomic` field. Their policy JSON, worker encoding, and existing
policy digests remain compatible. `DirectorySync` is a v12 selection. It adds
an omitted-when-false `directory_sync` field, syncs directories in the
supervisor, and leaves the worker's one member-sync byte unchanged. None of
the modes is a crash-recovery selection or a power-loss guarantee. Process
death at the rename is [publication-crash.md](publication-crash.md) and does
not change these modes. `ValidatedPolicy` remains
immutable, so changing a selection after validation requires taking its policy
and validating the changed value again. See [policy durability](policy.md#named-durability-controls).

The extracted-package PyPA installer conformance proves one substantial downstream use of the supported surface without an internal feature or another workspace crate. The scheduled assurance lane now adds a compiler-accurate diff through SHA-256-authenticated `cargo-semver-checks` 0.51.0 against the self-contained package produced from the exact source-only baseline commit. It augments these source and consumer contracts rather than replacing them. The baseline has zero expected warnings, making the category promotable while its fresh ten-run history starts at zero.

Alpha.17 includes executable consumer migrations for the compatibility `Verdict`
projection and historical `Policy.atomic` selection. Real examples consume
`VerifiedArchive` and check requested effects separately; named durability
controls preserve the existing serialized policy language. The
[migration manifest](../tests/package-contract/consumer-migrations.json) binds
the exact public cases. These tests close those replacement rows without
declaring an API freeze or stronger lifecycle guarantees.

`PolicyDocument` keeps the public fields from source-baseline-20260913, so
existing exhaustive Rust literals still compile. `directory_sync` is a field of
the non-exhaustive `PolicyDocumentV12`, which deserializes v1 through v12 JSON.
`archive_ratio_budget` is a field of the non-exhaustive `PolicyDocumentV13`,
which deserializes v1 through v13 JSON. Convert a legacy document with
`PolicyDocumentV12::from` or `PolicyDocumentV13::from` before selecting
`DirectorySync`, or with `PolicyDocumentV13::from` before selecting
`RatioScope::Archive`. The legacy durability setters accept `FlushOnly` and
`MemberSync` and panic for `DirectorySync` rather than storing member sync
alone. The CLI `--policy` path deserializes `PolicyDocumentV13`.
