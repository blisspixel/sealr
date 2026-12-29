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

    // Default dual-anchor-hybrid profile fails closed with default unavailable backend.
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
    ]);
    assert_exit(&hybrid, 1);
    assert!(hybrid.stdout.is_empty());
    let stderr = String::from_utf8(hybrid.stderr).unwrap();
    assert!(stderr.starts_with("release manifest rejected: "));
    assert!(stderr.contains("failing closed"));

    // Post-quantum-strict also fails closed with default unavailable backend.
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
        "--now",
        "2026-12-29T00:00:00Z",
    ]);
    assert_exit(&pq, 1);
    assert!(pq.stdout.is_empty());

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
