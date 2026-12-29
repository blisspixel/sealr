use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

const EVIDENCE_MANIFEST: &str =
    include_str!("../../../crates/sealr/tests/conformance/evidence-v1.json");
const MAX_EVIDENCE_BYTES: u64 = 16 * 1024 * 1024;
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new() -> Self {
        let sequence = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sealr-identity-verifier-cli-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create verifier CLI test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove verifier CLI test directory");
    }
}

struct EvidenceFiles {
    _temporary: TemporaryDirectory,
    view: PathBuf,
    receipt: PathBuf,
    source: PathBuf,
}

impl EvidenceFiles {
    fn admitted_inspect() -> Self {
        let manifest: Value =
            serde_json::from_str(EVIDENCE_MANIFEST).expect("parse evidence fixture");
        let case = manifest["cases"]
            .as_array()
            .expect("evidence cases")
            .iter()
            .find(|case| case["id"] == "admitted-inspect")
            .expect("admitted inspect fixture");
        let temporary = TemporaryDirectory::new();
        let view = temporary.path().join("view.json");
        let receipt = temporary.path().join("receipt.json");
        let source = temporary.path().join("source.zip");
        fs::write(
            &view,
            decode_hex(case["view_bytes_hex"].as_str().expect("view hex")),
        )
        .expect("write view");
        fs::write(
            &receipt,
            decode_hex(case["receipt_bytes_hex"].as_str().expect("receipt hex")),
        )
        .expect("write receipt");
        fs::write(
            &source,
            decode_hex(case["source_bytes_hex"].as_str().expect("source hex")),
        )
        .expect("write source");
        Self {
            _temporary: temporary,
            view,
            receipt,
            source,
        }
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty(), "hex input must contain byte pairs");
    pairs
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex is ASCII");
            u8::from_str_radix(text, 16).expect("valid hex byte")
        })
        .collect()
}

fn verifier(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sealr-identity-verifier"))
        .args(arguments)
        .output()
        .expect("run identity verifier")
}

fn path_text(path: &Path) -> &str {
    path.to_str().expect("test path is Unicode")
}

fn assert_exit(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn help_and_version_are_successful_command_surfaces() {
    for flag in ["--help", "-h"] {
        let output = verifier(&[flag]);
        assert_exit(&output, 0);
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .starts_with("usage: sealr-identity-verifier")
        );
        assert!(output.stderr.is_empty());
    }

    for flag in ["--version", "-V"] {
        let output = verifier(&[flag]);
        assert_exit(&output, 0);
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("sealr-identity-verifier {}\n", env!("CARGO_PKG_VERSION"))
        );
        assert!(output.stderr.is_empty());
    }

    let output = verifier(&["evidence", "--help"]);
    assert_exit(&output, 0);
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("evidence --view <view.json>")
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn malformed_invocations_are_usage_errors() {
    for arguments in [
        vec![],
        vec!["--unknown"],
        vec!["evidence"],
        vec!["evidence", "--unknown"],
        vec!["evidence", "--view", "only-view.json"],
        vec![
            "evidence",
            "--view",
            "a.json",
            "--view",
            "b.json",
            "--receipt",
            "r.json",
        ],
        vec!["evidence", "--help", "extra"],
    ] {
        let output = verifier(&arguments);
        assert_exit(&output, 2);
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .starts_with("usage: ")
        );
    }
}

#[test]
fn canonical_evidence_success_is_quiet_on_stderr_and_source_is_optional() {
    let files = EvidenceFiles::admitted_inspect();
    let base = [
        "evidence",
        "--view",
        path_text(&files.view),
        "--receipt",
        path_text(&files.receipt),
    ];
    let output = verifier(&base);
    assert_exit(&output, 0);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("content root independently verified, source not supplied"));
    assert!(stdout.ends_with("layout root remains a producer claim\n"));
    assert!(output.stderr.is_empty());

    let mut with_source = base.to_vec();
    with_source.extend(["--source", path_text(&files.source)]);
    let output = verifier(&with_source);
    assert_exit(&output, 0);
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("content root independently verified, source digest checked")
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn view_receipt_and_source_mutations_fail_closed() {
    let files = EvidenceFiles::admitted_inspect();
    for path in [&files.view, &files.receipt, &files.source] {
        let original = fs::read(path).expect("read fixture");
        let mut mutated = original.clone();
        mutated.push(b'\n');
        fs::write(path, mutated).expect("mutate fixture");
        let output = verifier(&[
            "evidence",
            "--view",
            path_text(&files.view),
            "--receipt",
            path_text(&files.receipt),
            "--source",
            path_text(&files.source),
        ]);
        assert_exit(&output, 1);
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .starts_with("canonical evidence rejected: ")
        );
        fs::write(path, original).expect("restore fixture");
    }
}

#[test]
fn evidence_reads_enforce_the_limit_before_parsing() {
    let files = EvidenceFiles::admitted_inspect();
    let oversized = files._temporary.path().join("oversized.json");
    File::create(&oversized)
        .expect("create oversized evidence")
        .set_len(MAX_EVIDENCE_BYTES + 1)
        .expect("size oversized evidence");
    let output = verifier(&[
        "evidence",
        "--view",
        path_text(&oversized),
        "--receipt",
        path_text(&files.receipt),
    ]);
    assert_exit(&output, 1);
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "canonical evidence rejected: view exceeds the 16777216-byte verifier limit\n"
    );
}

#[test]
fn release_manifest_help_and_malformed_invocations_match_cli_contract() {
    let output = verifier(&["release-manifest", "--help"]);
    assert_exit(&output, 0);
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("release-manifest --manifest <release-manifest.json>")
    );
    assert!(output.stderr.is_empty());

    for arguments in [
        vec!["release-manifest"],
        vec!["release-manifest", "--unknown"],
        vec!["release-manifest", "--manifest", "only-manifest.json"],
        vec![
            "release-manifest",
            "--manifest",
            "m.json",
            "--archive",
            "a.tar.gz",
            "--attestation",
            "att.json",
            "--json",
            "--json",
        ],
    ] {
        let output = verifier(&arguments);
        assert_exit(&output, 2);
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .starts_with("usage: ")
        );
    }
}

#[test]
fn release_manifest_cli_fails_closed_without_native_backend_and_supports_legacy_attested() {
    use sealr_identity_verifier::{
        ED25519_PUBLIC_KEY_BYTES, ED25519_SIGNATURE_BYTES, EXPECTED_REPOSITORY,
        EXPECTED_SIGNER_WORKFLOW, GitHubAttestationEvidence, ML_DSA_87_PUBLIC_KEY_BYTES,
        ML_DSA_87_SIGNATURE_BYTES, RELEASE_MANIFEST_SCHEMA, ReleaseDigests, ReleaseManifest,
        ReleaseSignature, TRUST_ROOTS_SCHEMA, TrustRootKey, TrustRootSet,
        compute_archive_digests_bytes,
    };

    let temp = TemporaryDirectory::new();
    let archive_path = temp
        .path()
        .join("sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz");
    let archive_bytes = b"sealr release cli contract test archive";
    fs::write(&archive_path, archive_bytes).expect("write archive fixture");
    let digests = compute_archive_digests_bytes(archive_bytes);

    let commit = "603239ebc91e18abb96d753f6ab08c2e6550eeba".to_owned();
    let manifest = ReleaseManifest {
        schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
        repository: EXPECTED_REPOSITORY.to_owned(),
        version: "0.1.0-alpha.21".to_owned(),
        tag: "v0.1.0-alpha.21".to_owned(),
        source_commit: commit.clone(),
        target: "x86_64-unknown-linux-gnu".to_owned(),
        archive_name: "sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
        archive_size: digests.size,
        digests: ReleaseDigests {
            sha256: digests.sha256,
            sha384: digests.sha384.unwrap(),
            sha512: digests.sha512.unwrap(),
        },
        issued_at: "2026-12-20T00:00:00Z".to_owned(),
        expires_at: "2027-03-20T00:00:00Z".to_owned(),
        manifest_epoch: 12,
        attestation_required: true,
        signatures: vec![
            ReleaseSignature {
                key_id: "root-ed25519-2026".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature_hex: "aa".repeat(ED25519_SIGNATURE_BYTES),
            },
            ReleaseSignature {
                key_id: "root-mldsa87-2026".to_owned(),
                algorithm: "ml-dsa-87".to_owned(),
                signature_hex: "bb".repeat(ML_DSA_87_SIGNATURE_BYTES),
            },
        ],
    };
    let roots = TrustRootSet {
        schema: TRUST_ROOTS_SCHEMA.to_owned(),
        repository: EXPECTED_REPOSITORY.to_owned(),
        min_version: "0.1.0-alpha.21".to_owned(),
        min_manifest_epoch: 10,
        roots: vec![
            TrustRootKey {
                key_id: "root-ed25519-2026".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: "11".repeat(ED25519_PUBLIC_KEY_BYTES),
                not_before: "2026-01-01T00:00:00Z".to_owned(),
                not_after: "2027-06-30T23:59:59Z".to_owned(),
            },
            TrustRootKey {
                key_id: "root-mldsa87-2026".to_owned(),
                algorithm: "ml-dsa-87".to_owned(),
                public_key_hex: "22".repeat(ML_DSA_87_PUBLIC_KEY_BYTES),
                not_before: "2026-01-01T00:00:00Z".to_owned(),
                not_after: "2027-06-30T23:59:59Z".to_owned(),
            },
        ],
        revoked_key_ids: Vec::new(),
    };
    let attestation = GitHubAttestationEvidence {
        verified: true,
        immutable_release_verified: true,
        repository: EXPECTED_REPOSITORY.to_owned(),
        signer_workflow: EXPECTED_SIGNER_WORKFLOW.to_owned(),
        source_digest: commit.clone(),
        source_ref: "refs/tags/v0.1.0-alpha.21".to_owned(),
        signer_digest: commit,
        deny_self_hosted_runners: true,
    };

    let manifest_path = temp.path().join("release-manifest.json");
    let roots_path = temp.path().join("trust-roots.json");
    let attestation_path = temp.path().join("attestation.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    fs::write(
        &roots_path,
        serde_json::to_vec(&roots).expect("serialize roots"),
    )
    .expect("write roots");
    fs::write(
        &attestation_path,
        serde_json::to_vec(&attestation).expect("serialize attestation"),
    )
    .expect("write attestation");

    // Explicit unavailable backend fails closed on dual-anchor-hybrid.
    let hybrid = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&roots_path),
        "--backend",
        "unavailable",
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&hybrid, 1);
    assert!(hybrid.stdout.is_empty());
    let stderr = String::from_utf8(hybrid.stderr).unwrap();
    assert!(stderr.starts_with("release manifest rejected: "));
    assert!(stderr.contains("failing closed"));

    // Post-quantum-strict also fails closed with explicit unavailable backend.
    let pq = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&roots_path),
        "--profile",
        "post-quantum-strict",
        "--backend",
        "unavailable",
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&pq, 1);
    assert!(pq.stdout.is_empty());

    // Default native backend rejects bogus placeholder signature bytes cleanly.
    let native_bogus = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&roots_path),
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&native_bogus, 1);
    assert!(native_bogus.stdout.is_empty());

    // Explicit legacy-attested succeeds and emits structured JSON receipt marking
    // independent_root_authenticated=false and fips_validation_claimed=false.
    let legacy = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--profile",
        "legacy-attested",
        "--now",
        "2026-12-29T00:00:00Z",
        "--json",
    ]);
    assert_exit(&legacy, 0);
    assert!(legacy.stderr.is_empty());
    let receipt: Value =
        serde_json::from_slice(&legacy.stdout).expect("legacy receipt is valid JSON");
    assert_eq!(receipt["schema"], "sealr.release-verification-receipt.v1");
    assert_eq!(receipt["profile"], "legacy-attested");
    assert_eq!(receipt["unsigned_local_evidence"], false);
    assert_eq!(receipt["github_attestation_verified"], true);
    assert_eq!(receipt["independent_root_authenticated"], false);
    assert_eq!(receipt["fips_validation_claimed"], false);
}

#[test]
fn release_manifest_cli_verifies_real_fips204_mldsa87_and_rejects_tampering() {
    use ed25519_compact::{KeyPair, Seed};
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    use sealr_identity_verifier::{
        EXPECTED_REPOSITORY, EXPECTED_SIGNER_WORKFLOW, GitHubAttestationEvidence,
        RELEASE_MANIFEST_SCHEMA, ReleaseDigests, ReleaseManifest, ReleaseSignature,
        TRUST_ROOTS_SCHEMA, TrustRootKey, TrustRootSet, canonical_signed_payload,
        compute_archive_digests_bytes,
    };

    fn encode_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            write!(&mut out, "{byte:02x}").expect("hex write");
        }
        out
    }

    let temp = TemporaryDirectory::new();
    let archive_path = temp
        .path()
        .join("sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz");
    let archive_bytes = b"sealr real FIPS 204 ML-DSA-87 CLI contract test archive";
    fs::write(&archive_path, archive_bytes).expect("write archive");
    let digests = compute_archive_digests_bytes(archive_bytes);

    let ed_kp = KeyPair::from_seed(Seed::new([0x51_u8; 32]));
    let (pq_pk, pq_sk) = ml_dsa_87::KG::keygen_from_seed(&[0x62_u8; 32]);
    let (wrong_pq_pk, _) = ml_dsa_87::KG::keygen_from_seed(&[0x73_u8; 32]);

    let commit = "603239ebc91e18abb96d753f6ab08c2e6550eeba".to_owned();
    let mut manifest = ReleaseManifest {
        schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
        repository: EXPECTED_REPOSITORY.to_owned(),
        version: "0.1.0-alpha.21".to_owned(),
        tag: "v0.1.0-alpha.21".to_owned(),
        source_commit: commit.clone(),
        target: "x86_64-unknown-linux-gnu".to_owned(),
        archive_name: "sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
        archive_size: digests.size,
        digests: ReleaseDigests {
            sha256: digests.sha256,
            sha384: digests.sha384.unwrap(),
            sha512: digests.sha512.unwrap(),
        },
        issued_at: "2026-12-20T00:00:00Z".to_owned(),
        expires_at: "2027-03-20T00:00:00Z".to_owned(),
        manifest_epoch: 18,
        attestation_required: true,
        signatures: Vec::new(),
    };

    let payload = canonical_signed_payload(&manifest).expect("canonical payload");
    let ed_sig = ed_kp.sk.sign(&payload, None);
    let pq_sig = pq_sk
        .try_sign_with_seed(&[0x84_u8; 32], &payload, &[])
        .expect("real ML-DSA-87 sign");

    manifest.signatures = vec![
        ReleaseSignature {
            key_id: "root-ed25519-cli-2026".to_owned(),
            algorithm: "ed25519".to_owned(),
            signature_hex: encode_hex(ed_sig.as_ref()),
        },
        ReleaseSignature {
            key_id: "root-mldsa87-cli-2026".to_owned(),
            algorithm: "ml-dsa-87".to_owned(),
            signature_hex: encode_hex(&pq_sig),
        },
    ];

    let roots = TrustRootSet {
        schema: TRUST_ROOTS_SCHEMA.to_owned(),
        repository: EXPECTED_REPOSITORY.to_owned(),
        min_version: "0.1.0-alpha.21".to_owned(),
        min_manifest_epoch: 10,
        roots: vec![
            TrustRootKey {
                key_id: "root-ed25519-cli-2026".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: encode_hex(ed_kp.pk.as_ref()),
                not_before: "2026-01-01T00:00:00Z".to_owned(),
                not_after: "2028-01-01T00:00:00Z".to_owned(),
            },
            TrustRootKey {
                key_id: "root-mldsa87-cli-2026".to_owned(),
                algorithm: "ml-dsa-87".to_owned(),
                public_key_hex: encode_hex(&pq_pk.into_bytes()),
                not_before: "2026-01-01T00:00:00Z".to_owned(),
                not_after: "2028-01-01T00:00:00Z".to_owned(),
            },
        ],
        revoked_key_ids: Vec::new(),
    };
    let attestation = GitHubAttestationEvidence {
        verified: true,
        immutable_release_verified: true,
        repository: EXPECTED_REPOSITORY.to_owned(),
        signer_workflow: EXPECTED_SIGNER_WORKFLOW.to_owned(),
        source_digest: commit.clone(),
        source_ref: "refs/tags/v0.1.0-alpha.21".to_owned(),
        signer_digest: commit,
        deny_self_hosted_runners: true,
    };

    let manifest_path = temp.path().join("release-manifest.json");
    let roots_path = temp.path().join("trust-roots.json");
    let attestation_path = temp.path().join("attestation.json");
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::write(&roots_path, serde_json::to_vec(&roots).unwrap()).unwrap();
    fs::write(&attestation_path, serde_json::to_vec(&attestation).unwrap()).unwrap();

    // 1. Default native backend verifies real dual-anchor-hybrid (Ed25519 + ML-DSA-87).
    let hybrid = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&roots_path),
        "--now",
        "2026-12-29T00:00:00Z",
        "--json",
    ]);
    assert_exit(&hybrid, 0);
    assert!(hybrid.stderr.is_empty());
    let hybrid_receipt: Value = serde_json::from_slice(&hybrid.stdout).unwrap();
    assert_eq!(hybrid_receipt["profile"], "dual-anchor-hybrid");
    assert_eq!(hybrid_receipt["github_attestation_verified"], true);
    assert_eq!(hybrid_receipt["independent_root_authenticated"], true);
    assert_eq!(hybrid_receipt["crypto_backend"], "native-fips204-ed25519");
    assert_eq!(hybrid_receipt["fips_validation_claimed"], false);
    assert_eq!(
        hybrid_receipt["verified_algorithms"],
        serde_json::json!(["ed25519", "ml-dsa-87"])
    );

    // 2. Post-quantum-strict succeeds with real ML-DSA-87 signature.
    let mut pq_only = manifest.clone();
    pq_only.signatures.retain(|s| s.algorithm == "ml-dsa-87");
    let pq_manifest_path = temp.path().join("pq-manifest.json");
    fs::write(&pq_manifest_path, serde_json::to_vec(&pq_only).unwrap()).unwrap();
    let pq_ok = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&pq_manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&roots_path),
        "--profile",
        "post-quantum-strict",
        "--now",
        "2026-12-29T00:00:00Z",
        "--json",
    ]);
    assert_exit(&pq_ok, 0);
    let pq_receipt: Value = serde_json::from_slice(&pq_ok.stdout).unwrap();
    assert_eq!(pq_receipt["independent_root_authenticated"], true);
    assert_eq!(
        pq_receipt["verified_algorithms"],
        serde_json::json!(["ml-dsa-87"])
    );

    // 3. Single-bit flip in the 4,627-byte ML-DSA-87 signature fails closed.
    let mut flipped = manifest.clone();
    let mut bad_sig = pq_sig;
    bad_sig[1024] ^= 0x01;
    flipped.signatures[1].signature_hex = encode_hex(&bad_sig);
    let flipped_path = temp.path().join("flipped-sig-manifest.json");
    fs::write(&flipped_path, serde_json::to_vec(&flipped).unwrap()).unwrap();
    let flipped_out = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&flipped_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&roots_path),
        "--profile",
        "post-quantum-strict",
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&flipped_out, 1);

    // 4. Wrong public key fails closed.
    let mut wrong_roots = roots.clone();
    wrong_roots.roots[1].public_key_hex = encode_hex(&wrong_pq_pk.into_bytes());
    let wrong_roots_path = temp.path().join("wrong-roots.json");
    fs::write(&wrong_roots_path, serde_json::to_vec(&wrong_roots).unwrap()).unwrap();
    let wrong_out = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&wrong_roots_path),
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&wrong_out, 1);

    // 5. Revoked key fails closed.
    let mut revoked_roots = roots.clone();
    revoked_roots
        .revoked_key_ids
        .push("root-mldsa87-cli-2026".to_owned());
    let revoked_path = temp.path().join("revoked-roots.json");
    fs::write(&revoked_path, serde_json::to_vec(&revoked_roots).unwrap()).unwrap();
    let revoked_out = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&revoked_path),
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&revoked_out, 1);

    // 6. RFC 10073 section 9.3 key reuse fails closed.
    let mut reused_roots = roots;
    reused_roots.roots.push(TrustRootKey {
        key_id: "root-mldsa87-reused".to_owned(),
        algorithm: "ml-dsa-87".to_owned(),
        public_key_hex: reused_roots.roots[1].public_key_hex.clone(),
        not_before: "2026-01-01T00:00:00Z".to_owned(),
        not_after: "2028-01-01T00:00:00Z".to_owned(),
    });
    let reused_path = temp.path().join("reused-roots.json");
    fs::write(&reused_path, serde_json::to_vec(&reused_roots).unwrap()).unwrap();
    let reused_out = verifier(&[
        "release-manifest",
        "--manifest",
        path_text(&manifest_path),
        "--archive",
        path_text(&archive_path),
        "--attestation",
        path_text(&attestation_path),
        "--trust-roots",
        path_text(&reused_path),
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&reused_out, 1);
    assert!(
        String::from_utf8(reused_out.stderr)
            .unwrap()
            .contains("RFC 10073 section 9.3")
    );
}
