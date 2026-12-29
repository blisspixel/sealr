use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use sealr_identity_verifier::{
    MAX_ATTESTATION_EVIDENCE_BYTES, MAX_EVIDENCE_BYTES, MAX_MANIFEST_BYTES,
    MAX_RELEASE_MANIFEST_BYTES, MAX_TRUST_ROOTS_BYTES, NativeCryptoVerifier, OpenSslCliVerifier,
    ReleaseVerificationProfile, SignatureVerifier, UnavailableCryptoBackend, UtcTimestamp,
    compute_archive_digests_path, parse_github_attestation_json, verify_canonical_evidence,
    verify_manifest_json, verify_release_manifest_json,
};
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let mut arguments = env::args_os();
    let program = arguments
        .next()
        .and_then(|value| Path::new(&value).file_name().map(|name| name.to_owned()))
        .unwrap_or_else(|| "sealr-identity-verifier".into());
    let arguments: Vec<_> = arguments.collect();
    if matches!(arguments.as_slice(), [argument] if argument == "--help" || argument == "-h") {
        println!("{}", usage(&program));
        return ExitCode::SUCCESS;
    }
    if matches!(arguments.as_slice(), [argument] if argument == "--version" || argument == "-V") {
        println!("sealr-identity-verifier {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if arguments.first().is_some_and(|value| value == "evidence") {
        if matches!(&arguments[1..], [argument] if argument == "--help" || argument == "-h") {
            println!("{}", evidence_usage(&program));
            return ExitCode::SUCCESS;
        }
        return run_evidence(&program, &arguments[1..]);
    }
    if arguments
        .first()
        .is_some_and(|value| value == "release-manifest")
    {
        if matches!(&arguments[1..], [argument] if argument == "--help" || argument == "-h") {
            println!("{}", release_manifest_usage(&program));
            return ExitCode::SUCCESS;
        }
        return run_release_manifest(&program, &arguments[1..]);
    }
    run_manifest(&program, &arguments)
}

fn usage(program: &OsStr) -> String {
    format!(
        "usage: {} <identity-conformance.json>\n       {} evidence --view <view.json> --receipt <receipt.json> [--source <archive>]\n       {} release-manifest --manifest <release-manifest.json> --archive <archive> --attestation <attestation.json> [--trust-roots <trust-roots.json>] [--profile legacy-attested|dual-anchor-hybrid|post-quantum-strict] [--backend native|openssl|unavailable] [--now <rfc3339-utc>] [--json]",
        Path::new(program).display(),
        Path::new(program).display(),
        Path::new(program).display()
    )
}

fn evidence_usage(program: &OsStr) -> String {
    format!(
        "usage: {} evidence --view <view.json> --receipt <receipt.json> [--source <archive>]",
        Path::new(program).display()
    )
}

fn release_manifest_usage(program: &OsStr) -> String {
    format!(
        "usage: {} release-manifest --manifest <release-manifest.json> --archive <archive> --attestation <attestation.json> [--trust-roots <trust-roots.json>] [--profile legacy-attested|dual-anchor-hybrid|post-quantum-strict] [--backend native|openssl|unavailable] [--now <rfc3339-utc>] [--json]",
        Path::new(program).display()
    )
}

fn run_manifest(program: &OsStr, arguments: &[OsString]) -> ExitCode {
    let [path] = arguments else {
        eprintln!("{}", usage(program));
        return ExitCode::from(2);
    };
    if path.to_string_lossy().starts_with('-') {
        eprintln!("{}", usage(program));
        return ExitCode::from(2);
    }

    let path = Path::new(path);
    let bytes = match read_limited(path, "identity manifest", MAX_MANIFEST_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };

    match verify_manifest_json(&bytes) {
        Ok(summary) => {
            println!(
                "verified {} profile vector(s), {} case(s), {} layout root(s), and {} content root(s)",
                summary.profiles, summary.cases, summary.layout_roots, summary.content_roots
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("identity manifest rejected: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_evidence(program: &OsStr, arguments: &[OsString]) -> ExitCode {
    let mut view = None;
    let mut receipt = None;
    let mut source = None;
    let mut index = 0;
    while index < arguments.len() {
        let flag = &arguments[index];
        let slot = match flag.to_str() {
            Some("--view") => &mut view,
            Some("--receipt") => &mut receipt,
            Some("--source") => &mut source,
            _ => {
                eprintln!("{}", usage(program));
                return ExitCode::from(2);
            }
        };
        if slot.is_some() || index + 1 >= arguments.len() {
            eprintln!("{}", usage(program));
            return ExitCode::from(2);
        }
        *slot = Some(arguments[index + 1].clone());
        index += 2;
    }
    let (Some(view), Some(receipt)) = (view, receipt) else {
        eprintln!("{}", usage(program));
        return ExitCode::from(2);
    };

    let view = match read_bounded(Path::new(&view), "view") {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("canonical evidence rejected: {error}");
            return ExitCode::FAILURE;
        }
    };
    let receipt = match read_bounded(Path::new(&receipt), "receipt") {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("canonical evidence rejected: {error}");
            return ExitCode::FAILURE;
        }
    };
    let source_digest = match source {
        Some(path) => match hash_source(Path::new(&path)) {
            Ok(digest) => Some(digest),
            Err(error) => {
                eprintln!("canonical evidence rejected: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    match verify_canonical_evidence(&view, &receipt, source_digest.as_deref()) {
        Ok(summary) => {
            let content = if summary.content_root_verified {
                "content root independently verified"
            } else {
                "content root unavailable"
            };
            let source = if summary.source_checked {
                "source digest checked"
            } else {
                "source not supplied"
            };
            println!(
                "verified canonical evidence: view sha256 {}, receipt sha256 {}, {} member(s), {content}, {source}; layout root remains a producer claim",
                summary.view_digest, summary.receipt_digest, summary.members
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("canonical evidence rejected: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_release_manifest(program: &OsStr, arguments: &[OsString]) -> ExitCode {
    let mut manifest = None;
    let mut archive = None;
    let mut attestation = None;
    let mut trust_roots = None;
    let mut profile_raw = None;
    let mut backend_raw = None;
    let mut now_raw = None;
    let mut json_output = false;

    let mut index = 0;
    while index < arguments.len() {
        let flag = &arguments[index];
        match flag.to_str() {
            Some("--json") => {
                if json_output {
                    eprintln!("{}", release_manifest_usage(program));
                    return ExitCode::from(2);
                }
                json_output = true;
                index += 1;
            }
            Some(name) => {
                let slot = match name {
                    "--manifest" => &mut manifest,
                    "--archive" => &mut archive,
                    "--attestation" => &mut attestation,
                    "--trust-roots" => &mut trust_roots,
                    "--profile" => &mut profile_raw,
                    "--backend" => &mut backend_raw,
                    "--now" => &mut now_raw,
                    _ => {
                        eprintln!("{}", release_manifest_usage(program));
                        return ExitCode::from(2);
                    }
                };
                if slot.is_some() || index + 1 >= arguments.len() {
                    eprintln!("{}", release_manifest_usage(program));
                    return ExitCode::from(2);
                }
                *slot = Some(arguments[index + 1].clone());
                index += 2;
            }
            None => {
                eprintln!("{}", release_manifest_usage(program));
                return ExitCode::from(2);
            }
        }
    }

    let (Some(manifest_path), Some(archive_path), Some(attestation_path)) =
        (manifest, archive, attestation)
    else {
        eprintln!("{}", release_manifest_usage(program));
        return ExitCode::from(2);
    };

    let profile = match profile_raw {
        Some(raw) => match raw
            .to_str()
            .ok_or_else(|| "profile argument is not valid UTF-8".to_owned())
            .and_then(|value| {
                ReleaseVerificationProfile::parse(value).map_err(|error| error.to_string())
            }) {
            Ok(profile) => profile,
            Err(error) => {
                eprintln!("release manifest rejected: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => ReleaseVerificationProfile::DualAnchorHybrid,
    };

    let backend_choice = match backend_raw {
        Some(raw) => match raw.to_str() {
            Some("native") => "native",
            Some("openssl") => "openssl",
            Some("unavailable") => "unavailable",
            _ => {
                eprintln!(
                    "release manifest rejected: unsupported backend {:?}; expected \"native\", \"openssl\", or \"unavailable\"",
                    raw.to_string_lossy()
                );
                return ExitCode::FAILURE;
            }
        },
        None => "native",
    };

    let verification_time = match now_raw {
        Some(raw) => match raw
            .to_str()
            .ok_or_else(|| "timestamp argument is not valid UTF-8".to_owned())
            .and_then(|value| {
                UtcTimestamp::parse_rfc3339_utc(value).map_err(|error| error.to_string())
            }) {
            Ok(timestamp) => timestamp,
            Err(error) => {
                eprintln!("release manifest rejected: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => match UtcTimestamp::now_system() {
            Ok(timestamp) => timestamp,
            Err(error) => {
                eprintln!("release manifest rejected: {error}");
                return ExitCode::FAILURE;
            }
        },
    };

    let manifest_bytes = match read_limited(
        Path::new(&manifest_path),
        "release manifest",
        MAX_RELEASE_MANIFEST_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("release manifest rejected: {error}");
            return ExitCode::FAILURE;
        }
    };

    let trust_roots_bytes = match trust_roots {
        Some(path) => match read_limited(Path::new(&path), "trust root set", MAX_TRUST_ROOTS_BYTES)
        {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                eprintln!("release manifest rejected: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let attestation_bytes = match read_limited(
        Path::new(&attestation_path),
        "GitHub attestation evidence",
        MAX_ATTESTATION_EVIDENCE_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("release manifest rejected: {error}");
            return ExitCode::FAILURE;
        }
    };
    let attestation = match parse_github_attestation_json(&attestation_bytes) {
        Ok(evidence) => evidence,
        Err(error) => {
            eprintln!("release manifest rejected: {error}");
            return ExitCode::FAILURE;
        }
    };

    let observed_archive = match compute_archive_digests_path(Path::new(&archive_path)) {
        Ok(digests) => digests,
        Err(error) => {
            eprintln!("release manifest rejected: {error}");
            return ExitCode::FAILURE;
        }
    };

    let native = NativeCryptoVerifier;
    let unavailable = UnavailableCryptoBackend;
    let openssl = OpenSslCliVerifier::new();
    let verifier: &dyn SignatureVerifier = match backend_choice {
        "native" => &native,
        "openssl" => &openssl,
        _ => &unavailable,
    };

    match verify_release_manifest_json(
        &manifest_bytes,
        trust_roots_bytes.as_deref(),
        &observed_archive,
        Some(&attestation),
        profile,
        verification_time,
        verifier,
    ) {
        Ok(receipt) => {
            if json_output {
                match serde_json::to_string_pretty(&receipt) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(error) => {
                        eprintln!("release manifest rejected: serialize receipt: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "verified release manifest {}: profile {}, archive {} ({} bytes), github_attestation_verified={}, independent_root_authenticated={}, fips_validation_claimed={}",
                    receipt.tag,
                    receipt.profile,
                    receipt.archive_name,
                    receipt.archive_size,
                    receipt.github_attestation_verified,
                    receipt.independent_root_authenticated,
                    receipt.fips_validation_claimed
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("release manifest rejected: {error}");
            ExitCode::FAILURE
        }
    }
}

fn read_bounded(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    read_limited(path, label, MAX_EVIDENCE_BYTES)
}

fn read_limited(path: &Path, label: &str, limit: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| format!("{label} open: {error}"))?;
    let initial_length = file
        .metadata()
        .map_err(|error| format!("{label} metadata: {error}"))?
        .len();
    if initial_length > limit as u64 {
        return Err(format!("{label} exceeds the {limit}-byte verifier limit"));
    }

    let initial_capacity = usize::try_from(initial_length).unwrap_or(limit).min(limit);
    let mut bytes = Vec::with_capacity(initial_capacity);
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{label} read: {error}"))?;
    if bytes.len() > limit {
        return Err(format!("{label} exceeds the {limit}-byte verifier limit"));
    }
    Ok(bytes)
}

fn hash_source(path: &Path) -> Result<String, String> {
    let mut source = File::open(path).map_err(|error| format!("source open: {error}"))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = source
            .read(&mut buffer)
            .map_err(|error| format!("source read: {error}"))?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    let mut output = String::with_capacity(64);
    for byte in digest.finalize() {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("writing to a string cannot fail");
    }
    Ok(output)
}
