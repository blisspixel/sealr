//! Updates on hosts with a published archive. The unit tests in `update.rs`
//! cover the refusal on every other host.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"),
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"),
))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

#[allow(dead_code)]
#[path = "../../../scripts/walkthrough_fixtures.rs"]
mod walkthrough_fixtures;

const VALID_COMMIT: &str = "3eefa1b02ffe30960c33075b5a95a591b71576a2";

static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static FAKE_GH_BIN_DIR: OnceLock<PathBuf> = OnceLock::new();

struct RunDirectory {
    path: PathBuf,
}

impl RunDirectory {
    fn create(label: &str) -> Self {
        let target_tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&target_tmp).expect("Cargo target temp directory should be creatable");
        let sequence = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = target_tmp.join(format!(
            "sealr-update-{label}-{}-{sequence}",
            std::process::id()
        ));
        assert!(!path.exists(), "unique test directory already exists");
        fs::create_dir(&path).expect("test directory should be creatable");
        Self { path }
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        let target_tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        assert!(self.path.starts_with(&target_tmp));
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fake_gh_dir() -> &'static Path {
    FAKE_GH_BIN_DIR.get_or_init(|| {
        let target_tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&target_tmp).expect("target tmpdir");
        let dir = target_tmp.join(format!("sealr-fake-gh-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("fake gh dir");
        let src = dir.join("fake_gh.rs");
        let exe_name = if cfg!(windows) { "gh.exe" } else { "gh" };
        let exe = dir.join(exe_name);
        fs::write(&src, FAKE_GH_SOURCE).expect("write fake gh source");
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
        let status = Command::new(&rustc)
            .args(["--edition=2024", "-O"])
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .expect("rustc should compile fake gh test helper");
        assert!(status.success(), "rustc failed to build fake gh helper");
        let _ = fs::remove_file(&src);
        dir
    })
}

const FAKE_GH_SOURCE: &str = r##"
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let scenario = match env::var("SEALR_TEST_GH_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => {
            eprintln!("SEALR_TEST_GH_DIR not set");
            return ExitCode::from(2);
        }
    };
    if let Ok(mut log) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(scenario.join("gh-calls.log"))
    {
        let _ = writeln!(log, "{}", args.join(" "));
    }

    match args.first().map(String::as_str) {
        Some("api") if fs::read_to_string(scenario.join("api.mode")).ok().as_deref().map(str::trim) == Some("auth-exit-4") => {
            eprintln!("To get started with GitHub CLI, please run:  gh auth login");
            eprintln!("Alternatively, populate the GH_TOKEN environment variable with a GitHub API authentication token.");
            ExitCode::from(4)
        }
        Some("api") if fs::read_to_string(scenario.join("api.mode")).ok().as_deref().map(str::trim) == Some("http-502") => {
            eprintln!("HTTP 502: Bad Gateway");
            ExitCode::from(1)
        }
        Some("api") => {
            let endpoint = args.last().map(String::as_str).unwrap_or("");
            if endpoint.contains("/releases") {
                match fs::read(scenario.join("releases.json")) {
                    Ok(bytes) => {
                        let _ = std::io::stdout().write_all(&bytes);
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("missing releases fixture: {error}");
                        ExitCode::FAILURE
                    }
                }
            } else if endpoint.contains("/commits/") {
                match fs::read(scenario.join("commit.json")) {
                    Ok(bytes) => {
                        let _ = std::io::stdout().write_all(&bytes);
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("missing commit fixture: {error}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                eprintln!("unexpected gh api endpoint: {endpoint}");
                ExitCode::FAILURE
            }
        }
        Some("release") if args.get(1).map(String::as_str) == Some("download") => {
            let mut dir = None;
            let mut pattern = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" => {
                        dir = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--pattern" => {
                        pattern = args.get(i + 1).cloned();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let (Some(dir), Some(pattern)) = (dir, pattern) else {
                eprintln!("missing --dir or --pattern");
                return ExitCode::FAILURE;
            };
            let src = scenario.join("assets").join(&pattern);
            let dst = PathBuf::from(&dir).join(&pattern);
            match fs::copy(&src, &dst) {
                Ok(_) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("mock download failed for {pattern}: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("attestation") if args.get(1).map(String::as_str) == Some("verify") => {
            let mode = fs::read_to_string(scenario.join("attestation.mode"))
                .unwrap_or_else(|_| "invalid".to_owned());
            match mode.trim() {
                "ok" => {
                    println!(r#"[{{"verificationResult":{{"verified":true}}}}]"#);
                    ExitCode::SUCCESS
                }
                "unavailable" => {
                    eprintln!("unknown command \"attestation\" for \"gh\"");
                    ExitCode::FAILURE
                }
                "missing" => {
                    eprintln!("no attestations found for subject");
                    ExitCode::FAILURE
                }
                "empty" => {
                    println!("[]");
                    ExitCode::SUCCESS
                }
                _ => {
                    eprintln!("verification failed: signer workflow mismatch");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("unexpected gh invocation: {args:?}");
            ExitCode::FAILURE
        }
    }
}
"##;

fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
    {
        "x86_64-pc-windows-msvc"
    }
}

fn current_archive_ext() -> &'static str {
    if cfg!(windows) { "zip" } else { "tar.gz" }
}

fn cli_exe_name() -> &'static str {
    if cfg!(windows) { "sealr.exe" } else { "sealr" }
}

fn verifier_exe_name() -> &'static str {
    if cfg!(windows) {
        "sealr-identity-verifier.exe"
    } else {
        "sealr-identity-verifier"
    }
}

fn is_linux_target() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu"
    ))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0_u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn write_octal(field: &mut [u8], value: u64) {
    field.fill(b'0');
    let octal = format!("{value:o}");
    let digits = field.len() - 1;
    field[digits - octal.len()..digits].copy_from_slice(octal.as_bytes());
    field[digits] = 0;
}

fn make_tar_header(name: &str, size: u64, gnu_magic: bool) -> [u8; 512] {
    let mut header = [0_u8; 512];
    let name_bytes = name.as_bytes();
    assert!(name_bytes.len() <= 100);
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], 0);
    header[148..156].fill(b' ');
    header[156] = b'0';
    if gnu_magic {
        header[257..265].copy_from_slice(b"ustar  \0");
    } else {
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        write_octal(&mut header[329..337], 0);
        write_octal(&mut header[337..345], 0);
    }
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..154].copy_from_slice(format!("{checksum:06o}").as_bytes());
    header[154] = 0;
    header[155] = b' ';
    header
}

fn build_stored_gzip(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut offset = 0;
    loop {
        let remaining = payload.len() - offset;
        let chunk_len = remaining.min(65535);
        let is_final = offset + chunk_len == payload.len();
        out.push(u8::from(is_final));
        let len16 = chunk_len as u16;
        out.extend_from_slice(&len16.to_le_bytes());
        out.extend_from_slice(&(!len16).to_le_bytes());
        out.extend_from_slice(&payload[offset..offset + chunk_len]);
        offset += chunk_len;
        if is_final {
            break;
        }
    }
    out.extend_from_slice(&crc32(payload).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let local_offset = archive.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;

        archive.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        archive.extend_from_slice(&20_u16.to_le_bytes());
        archive.extend_from_slice(&0_u16.to_le_bytes());
        archive.extend_from_slice(&0_u16.to_le_bytes());
        archive.extend_from_slice(&0_u16.to_le_bytes());
        archive.extend_from_slice(&0_u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&len.to_le_bytes());
        archive.extend_from_slice(&len.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0_u16.to_le_bytes());
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = archive.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    archive.extend_from_slice(&central);

    archive.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    archive.extend_from_slice(&0_u16.to_le_bytes());
    archive.extend_from_slice(&0_u16.to_le_bytes());
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&cd_size.to_le_bytes());
    archive.extend_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&0_u16.to_le_bytes());
    archive
}

fn build_host_release_archive(version: &str, marker: &str) -> (String, Vec<u8>) {
    let triple = current_target_triple();
    let root = format!("sealr-{version}-{triple}");
    let archive_name = format!("{root}.{}", current_archive_ext());
    let cli_bytes = format!("NEW-SEALR-{marker}").into_bytes();
    let verifier_bytes = format!("NEW-VERIFIER-{marker}").into_bytes();
    let worker_bytes = format!("NEW-WORKER-{marker}").into_bytes();
    let manifest_bytes = (serde_json::json!({
        "schema": "sealr.worker-artifact.v1",
        "release_version": version,
        "target": "x86_64-unknown-linux-musl",
        "bootstrap_abi": 1,
        "byte_len": worker_bytes.len(),
        "sha256": sealr::hex_sha256(&worker_bytes),
    })
    .to_string()
        + "\n")
        .into_bytes();

    let mut files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{root}/CHANGELOG.md"),
            format!("changelog {marker}\n").into_bytes(),
        ),
        (format!("{root}/LICENSE"), b"Apache-2.0\n".to_vec()),
        (
            format!("{root}/README.md"),
            format!("readme {marker}\n").into_bytes(),
        ),
        (
            format!("{root}/THIRD_PARTY_LICENSES.txt"),
            b"licenses\n".to_vec(),
        ),
        (format!("{root}/{}", cli_exe_name()), cli_bytes),
        (format!("{root}/{}", verifier_exe_name()), verifier_bytes),
    ];
    if is_linux_target() {
        files.push((format!("{root}/libexec/sealr/sealr-worker"), worker_bytes));
        files.push((
            format!("{root}/libexec/sealr/sealr-worker.manifest"),
            manifest_bytes,
        ));
    }

    let bytes = if cfg!(windows) {
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(path, data)| (path.as_str(), data.as_slice()))
            .collect();
        build_stored_zip(&refs)
    } else {
        let mut tar = Vec::new();
        for (path, data) in &files {
            let header = make_tar_header(path, data.len() as u64, is_linux_target());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(data);
            tar.resize(tar.len().next_multiple_of(512), 0);
        }
        tar.resize(tar.len() + 1024, 0);
        build_stored_gzip(&tar)
    };
    (archive_name, bytes)
}

/// Create a disposable packaged native bundle containing a real copy of the
/// compiled `sealr` binary plus sentinel companion files.
fn create_disposable_bundle(root: &Path) -> (PathBuf, String) {
    fs::create_dir_all(root).expect("bundle dir");
    let exe_dst = root.join(cli_exe_name());
    fs::copy(env!("CARGO_BIN_EXE_sealr"), &exe_dst).expect("copy sealr binary into bundle");
    let exe_sha = sealr::hex_sha256(&fs::read(&exe_dst).expect("read copied sealr"));
    fs::write(root.join(verifier_exe_name()), b"SENTINEL-VERIFIER").unwrap();
    fs::write(root.join("README.md"), b"SENTINEL-README\n").unwrap();
    fs::write(root.join("CHANGELOG.md"), b"SENTINEL-CHANGELOG\n").unwrap();
    fs::write(root.join("LICENSE"), b"SENTINEL-LICENSE\n").unwrap();
    fs::write(
        root.join("THIRD_PARTY_LICENSES.txt"),
        b"SENTINEL-LICENSES\n",
    )
    .unwrap();
    if is_linux_target() {
        let helper_dir = root.join("libexec/sealr");
        fs::create_dir_all(&helper_dir).unwrap();
        fs::write(helper_dir.join("sealr-worker"), b"SENTINEL-WORKER").unwrap();
        fs::write(
            helper_dir.join("sealr-worker.manifest"),
            b"SENTINEL-MANIFEST",
        )
        .unwrap();
    }
    (exe_dst, exe_sha)
}

fn assert_bundle_untouched(root: &Path, expected_exe_sha: &str) {
    let exe_sha = sealr::hex_sha256(&fs::read(root.join(cli_exe_name())).unwrap());
    assert_eq!(
        exe_sha, expected_exe_sha,
        "sealr binary must remain untouched"
    );
    assert_eq!(
        fs::read(root.join(verifier_exe_name())).unwrap(),
        b"SENTINEL-VERIFIER"
    );
    assert_eq!(
        fs::read(root.join("README.md")).unwrap(),
        b"SENTINEL-README\n"
    );
    assert_eq!(
        fs::read(root.join("CHANGELOG.md")).unwrap(),
        b"SENTINEL-CHANGELOG\n"
    );
    assert_eq!(
        fs::read(root.join("LICENSE")).unwrap(),
        b"SENTINEL-LICENSE\n"
    );
    assert_eq!(
        fs::read(root.join("THIRD_PARTY_LICENSES.txt")).unwrap(),
        b"SENTINEL-LICENSES\n"
    );
    if is_linux_target() {
        assert_eq!(
            fs::read(root.join("libexec/sealr/sealr-worker")).unwrap(),
            b"SENTINEL-WORKER"
        );
        assert_eq!(
            fs::read(root.join("libexec/sealr/sealr-worker.manifest")).unwrap(),
            b"SENTINEL-MANIFEST"
        );
    }
    for entry in fs::read_dir(root).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".sealr-update-")
                && !name.ends_with(".log")
                && !name.ends_with(".old"),
            "unexpected leftover file in untouched bundle: {name}"
        );
    }
}

struct MockScenario {
    dir: PathBuf,
}

impl MockScenario {
    fn create(parent: &Path, releases: Value, attestation_mode: &str) -> Self {
        let dir = parent.join("gh-scenario");
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::write(
            dir.join("releases.json"),
            serde_json::to_vec(&releases).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("commit.json"),
            serde_json::to_vec(&serde_json::json!({ "sha": VALID_COMMIT })).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("attestation.mode"), attestation_mode).unwrap();
        Self { dir }
    }

    fn put_asset(&self, name: &str, bytes: &[u8]) {
        fs::write(self.dir.join("assets").join(name), bytes).unwrap();
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.dir.join("gh-calls.log")).unwrap_or_default()
    }
}

fn release_json(
    tag: &str,
    draft: bool,
    prerelease: bool,
    immutable: bool,
    archive_name: &str,
    archive_bytes: &[u8],
    sums_bytes: &[u8],
) -> Value {
    serde_json::json!({
        "tag_name": tag,
        "name": format!("sealr {tag}"),
        "draft": draft,
        "prerelease": prerelease,
        "immutable": immutable,
        "html_url": format!("https://github.com/blisspixel/sealr/releases/tag/{tag}"),
        "published_at": if draft { Value::Null } else { Value::String("2026-12-01T00:00:00Z".to_owned()) },
        "assets": [
            {
                "name": archive_name,
                "size": archive_bytes.len(),
                "state": "uploaded",
                "digest": format!("sha256:{}", sealr::hex_sha256(archive_bytes))
            },
            {
                "name": "SHA256SUMS",
                "size": sums_bytes.len(),
                "state": "uploaded",
                "digest": format!("sha256:{}", sealr::hex_sha256(sums_bytes))
            }
        ]
    })
}

fn run_sealr_with_mock_gh(
    exe: &Path,
    cwd: &Path,
    args: &[&str],
    scenario: &MockScenario,
) -> Output {
    let fake_bin = fake_gh_dir();
    Command::new(exe)
        .current_dir(cwd)
        .args(args)
        .env("PATH", fake_bin)
        .env("SEALR_TEST_GH_DIR", &scenario.dir)
        .stdin(Stdio::null())
        .output()
        .expect("sealr should run")
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|error| {
        panic!(
            "expected valid JSON: {error}\n{}",
            String::from_utf8_lossy(bytes)
        )
    })
}

#[test]
fn help_lists_update_and_ordinary_commands_never_invoke_gh_or_write_logs() {
    let run = RunDirectory::create("no-phone-home");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let scenario = MockScenario::create(&run.path, serde_json::json!([]), "ok");

    let help = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &["--help"],
        &scenario,
    );
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8(help.stdout).unwrap();
    assert!(help_text.contains("update"));

    let update_help = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &["update", "--help"],
        &scenario,
    );
    assert_eq!(update_help.status.code(), Some(0));
    let update_help_text = String::from_utf8(update_help.stdout).unwrap();
    assert!(update_help_text.contains("--check"));
    assert!(update_help_text.contains("--yes"));
    assert!(update_help_text.contains("--no-input"));
    assert!(update_help_text.contains("--json"));

    let fixtures = walkthrough_fixtures::generate(&run.path.join("fixtures")).unwrap();
    let inspect = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &[fixtures.allowed.to_str().unwrap()],
        &scenario,
    );
    assert_eq!(inspect.status.code(), Some(0));
    let rejected = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &[fixtures.rejected.to_str().unwrap()],
        &scenario,
    );
    assert_eq!(rejected.status.code(), Some(2));
    assert!(
        scenario.calls().is_empty(),
        "ordinary commands must never invoke gh: {}",
        scenario.calls()
    );
    assert_eq!(
        fs::read_dir(&work).unwrap().count(),
        0,
        "ordinary commands must not create log or state files"
    );
}

#[test]
fn already_current_release_exits_zero_and_leaves_bundle_untouched() {
    let run = RunDirectory::create("already-current");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.21", "v21");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    let releases = serde_json::json!([[release_json(
        "v0.1.0-alpha.21",
        false,
        true,
        true,
        &archive_name,
        &archive_bytes,
        &sums
    )]]);
    let scenario = MockScenario::create(&run.path, releases, "ok");

    let out = run_sealr_with_mock_gh(&exe, &work, &["update", "--check", "--json"], &scenario);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_json(&out.stdout);
    assert_eq!(doc["schema"], "sealr.update-result.v1");
    assert_eq!(doc["status"], "up-to-date");
    assert_eq!(doc["authenticated_install"], false);
    assert_eq!(doc["archive_admission_receipt"], false);
    assert!(!scenario.calls().contains("release download"));
    assert_bundle_untouched(&bundle, &exe_sha);
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0);
}

#[test]
fn check_only_reports_prerelease_and_url_without_modifying_files() {
    let run = RunDirectory::create("check-only");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.22", "v22");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    // Include a higher draft release that must be skipped.
    let releases = serde_json::json!([[
        release_json(
            "v0.1.0-alpha.23",
            true,
            true,
            false,
            &archive_name,
            &archive_bytes,
            &sums
        ),
        release_json(
            "v0.1.0-alpha.22",
            false,
            true,
            true,
            &archive_name,
            &archive_bytes,
            &sums
        )
    ]]);
    let scenario = MockScenario::create(&run.path, releases, "ok");

    let human = run_sealr_with_mock_gh(&exe, &work, &["update", "--check"], &scenario);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&human.stderr)
    );
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.contains("0.1.0-alpha.21"), "{stdout}");
    assert!(stdout.contains("v0.1.0-alpha.22"), "{stdout}");
    assert!(stdout.contains("prerelease (preview"), "{stdout}");
    assert!(
        stdout.contains("https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.22"),
        "{stdout}"
    );
    assert!(
        stdout.contains("not an archive-admission receipt"),
        "{stdout}"
    );
    assert!(!scenario.calls().contains("release download"));
    assert_bundle_untouched(&bundle, &exe_sha);
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0);
}

#[test]
fn non_immutable_draft_only_and_downgrade_are_refused_with_untouched_sentinel() {
    let run = RunDirectory::create("policy-refusals");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.21", "v21");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();

    // Non-immutable published release.
    let non_imm_dir = run.path.join("case-non-imm");
    fs::create_dir_all(&non_imm_dir).unwrap();
    let non_imm = MockScenario::create(
        &non_imm_dir,
        serde_json::json!([[release_json(
            "v0.1.0-alpha.22",
            false,
            true,
            false,
            &archive_name,
            &archive_bytes,
            &sums
        )]]),
        "ok",
    );
    let out = run_sealr_with_mock_gh(&exe, &work, &["update", "--yes"], &non_imm);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not marked immutable"));
    assert!(!non_imm.calls().contains("release download"));
    assert_bundle_untouched(&bundle, &exe_sha);

    // Draft-only releases.
    let draft_dir = run.path.join("case-draft");
    fs::create_dir_all(&draft_dir).unwrap();
    let draft = MockScenario::create(
        &draft_dir,
        serde_json::json!([[release_json(
            "v0.1.0-alpha.22",
            true,
            true,
            false,
            &archive_name,
            &archive_bytes,
            &sums
        )]]),
        "ok",
    );
    let out_draft = run_sealr_with_mock_gh(&exe, &work, &["update", "--check"], &draft);
    assert_eq!(out_draft.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_draft.stderr).contains("no published immutable release"));
    assert_bundle_untouched(&bundle, &exe_sha);

    // Downgrade (older release v0.1.0-alpha.17 < running 0.1.0-alpha.21).
    let (old_name, old_bytes) = build_host_release_archive("0.1.0-alpha.17", "v17");
    let old_sums = format!("{}  {old_name}\n", sealr::hex_sha256(&old_bytes)).into_bytes();
    let downgrade_dir = run.path.join("case-downgrade");
    fs::create_dir_all(&downgrade_dir).unwrap();
    let downgrade = MockScenario::create(
        &downgrade_dir,
        serde_json::json!([[release_json(
            "v0.1.0-alpha.17",
            false,
            true,
            true,
            &old_name,
            &old_bytes,
            &old_sums
        )]]),
        "ok",
    );
    let out_down = run_sealr_with_mock_gh(&exe, &work, &["update", "--yes"], &downgrade);
    assert_eq!(out_down.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_down.stderr).contains("refusing downgrade"));
    assert!(!downgrade.calls().contains("release download"));
    assert_bundle_untouched(&bundle, &exe_sha);
}

#[test]
fn verified_release_with_matching_checksum_and_attestation_installs_in_place() {
    let run = RunDirectory::create("verified-install");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, _exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.22", "v22");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    let releases = serde_json::json!([[release_json(
        "v0.1.0-alpha.22",
        false,
        true,
        true,
        &archive_name,
        &archive_bytes,
        &sums
    )]]);
    let scenario = MockScenario::create(&run.path, releases, "ok");
    scenario.put_asset(&archive_name, &archive_bytes);
    scenario.put_asset("SHA256SUMS", &sums);

    let out = run_sealr_with_mock_gh(&exe, &work, &["update", "--yes", "--json"], &scenario);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_json(&out.stdout);
    assert_eq!(doc["schema"], "sealr.update-result.v1");
    assert_eq!(doc["status"], "installed");
    assert_eq!(doc["authenticated_install"], true);
    assert_eq!(doc["archive_admission_receipt"], false);
    assert_eq!(doc["verification"]["immutable_release"], true);
    assert_eq!(doc["verification"]["checksum_sha256"], "verified");
    assert_eq!(doc["verification"]["build_provenance"], "verified");
    assert_eq!(doc["verification"]["tag_commit"], VALID_COMMIT);

    // Confirm exact gh attestation verify flags were used.
    let calls = scenario.calls();
    assert!(calls.contains("attestation verify "), "{calls}");
    assert!(calls.contains("--repo blisspixel/sealr"), "{calls}");
    assert!(
        calls.contains(
            "--signer-workflow github.com/blisspixel/sealr/.github/workflows/release.yml"
        ),
        "{calls}"
    );
    assert!(
        calls.contains(&format!("--source-digest {VALID_COMMIT}")),
        "{calls}"
    );
    assert!(
        calls.contains("--source-ref refs/tags/v0.1.0-alpha.22"),
        "{calls}"
    );
    assert!(
        calls.contains(&format!("--signer-digest {VALID_COMMIT}")),
        "{calls}"
    );
    assert!(calls.contains("--deny-self-hosted-runners"), "{calls}");
    assert!(calls.contains("--format json"), "{calls}");

    // Confirm the bundle files were replaced with the verified v22 payload.
    assert_eq!(
        fs::read(bundle.join(cli_exe_name())).unwrap(),
        b"NEW-SEALR-v22"
    );
    assert_eq!(
        fs::read(bundle.join(verifier_exe_name())).unwrap(),
        b"NEW-VERIFIER-v22"
    );
    assert_eq!(fs::read(bundle.join("README.md")).unwrap(), b"readme v22\n");
    if is_linux_target() {
        assert_eq!(
            fs::read(bundle.join("libexec/sealr/sealr-worker")).unwrap(),
            b"NEW-WORKER-v22"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(bundle.join(cli_exe_name()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
            let worker_mode = fs::metadata(bundle.join("libexec/sealr/sealr-worker"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(worker_mode, 0o755);
        }
    }

    // Confirm no log, state, stage, or backup directories remain.
    for entry in fs::read_dir(&bundle).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".sealr-update-") && !name.ends_with(".log"),
            "unexpected leftover entry in updated bundle: {name}"
        );
    }
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0);
}

#[test]
fn matching_checksum_with_unavailable_or_invalid_provenance_refuses_and_keeps_sentinel() {
    let run = RunDirectory::create("provenance-gate");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.22", "v22");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    let releases = serde_json::json!([[release_json(
        "v0.1.0-alpha.22",
        false,
        true,
        true,
        &archive_name,
        &archive_bytes,
        &sums
    )]]);

    for (mode, expected_prov_status, expected_human_phrase) in [
        (
            "unavailable",
            "unavailable",
            "SHA-256 checksum verified, but build provenance verification is unavailable",
        ),
        (
            "missing",
            "missing",
            "SHA-256 checksum verified, but build provenance attestation is missing",
        ),
        (
            "empty",
            "missing",
            "SHA-256 checksum verified, but build provenance attestation is missing",
        ),
        (
            "invalid",
            "invalid",
            "SHA-256 checksum verified, but build provenance verification failed",
        ),
    ] {
        let case_dir = run.path.join(format!("case-{mode}"));
        fs::create_dir_all(&case_dir).unwrap();
        let scenario = MockScenario::create(&case_dir, releases.clone(), mode);
        scenario.put_asset(&archive_name, &archive_bytes);
        scenario.put_asset("SHA256SUMS", &sums);

        let human = run_sealr_with_mock_gh(&exe, &work, &["update", "--yes"], &scenario);
        assert_eq!(human.status.code(), Some(1), "{mode}");
        let stderr = String::from_utf8(human.stderr).unwrap();
        assert!(stderr.contains(expected_human_phrase), "{mode}: {stderr}");
        assert!(
            stderr.contains("docs/release-verification.md"),
            "{mode}: {stderr}"
        );
        assert!(stderr.contains("gh attestation verify"), "{mode}: {stderr}");
        assert_bundle_untouched(&bundle, &exe_sha);

        let json_out =
            run_sealr_with_mock_gh(&exe, &work, &["update", "--yes", "--json"], &scenario);
        assert_eq!(json_out.status.code(), Some(1), "{mode}");
        let doc = parse_json(&json_out.stdout);
        assert_eq!(doc["status"], "refused", "{mode}");
        assert_eq!(doc["authenticated_install"], false, "{mode}");
        assert_eq!(doc["verification"]["checksum_sha256"], "verified", "{mode}");
        assert_eq!(
            doc["verification"]["build_provenance"], expected_prov_status,
            "{mode}"
        );
        assert_bundle_untouched(&bundle, &exe_sha);
    }
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0);
}

#[test]
fn mismatched_sha256_refuses_before_provenance_and_keeps_sentinel() {
    let run = RunDirectory::create("checksum-mismatch");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.22", "v22");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    let releases = serde_json::json!([[release_json(
        "v0.1.0-alpha.22",
        false,
        true,
        true,
        &archive_name,
        &archive_bytes,
        &sums
    )]]);
    let mut tampered = archive_bytes.clone();
    tampered[0] ^= 0xff;

    let scenario = MockScenario::create(&run.path, releases, "ok");
    scenario.put_asset(&archive_name, &tampered);
    scenario.put_asset("SHA256SUMS", &sums);

    let out = run_sealr_with_mock_gh(&exe, &work, &["update", "--yes", "--json"], &scenario);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json(&out.stdout);
    assert_eq!(doc["status"], "refused");
    assert_eq!(doc["authenticated_install"], false);
    assert_eq!(doc["verification"]["checksum_sha256"], "failed");
    assert_eq!(doc["verification"]["build_provenance"], "not-run");
    assert!(!scenario.calls().contains("attestation verify"));
    assert_bundle_untouched(&bundle, &exe_sha);
}

#[test]
fn non_tty_and_no_input_without_yes_cancel_before_download_and_keep_sentinel() {
    let run = RunDirectory::create("non-interactive");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.22", "v22");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    let releases = serde_json::json!([[release_json(
        "v0.1.0-alpha.22",
        false,
        true,
        true,
        &archive_name,
        &archive_bytes,
        &sums
    )]]);
    let scenario = MockScenario::create(&run.path, releases, "ok");

    // Non-TTY stdin without --yes must fail closed.
    let non_tty = run_sealr_with_mock_gh(&exe, &work, &["update", "--json"], &scenario);
    assert_eq!(non_tty.status.code(), Some(1));
    let doc = parse_json(&non_tty.stdout);
    assert_eq!(doc["status"], "cancelled");
    assert!(!scenario.calls().contains("release download"));
    assert_bundle_untouched(&bundle, &exe_sha);

    // Explicit --no-input without --yes must fail closed.
    let no_input = run_sealr_with_mock_gh(&exe, &work, &["update", "--no-input"], &scenario);
    assert_eq!(no_input.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_input.stderr).contains("--no-input"));
    assert!(!scenario.calls().contains("release download"));
    assert_bundle_untouched(&bundle, &exe_sha);
}

#[test]
fn source_checkout_reports_cargo_rebuild_instructions_and_never_mutates() {
    let run = RunDirectory::create("source-checkout");
    let repo = run.path.join("repo");
    let debug_dir = repo.join("target/debug");
    fs::create_dir_all(&debug_dir).unwrap();
    fs::write(repo.join("Cargo.toml"), "[workspace]\n").unwrap();
    let exe = debug_dir.join(cli_exe_name());
    fs::copy(env!("CARGO_BIN_EXE_sealr"), &exe).unwrap();
    let exe_sha = sealr::hex_sha256(&fs::read(&exe).unwrap());

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.22", "v22");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    let releases = serde_json::json!([[release_json(
        "v0.1.0-alpha.22",
        false,
        true,
        true,
        &archive_name,
        &archive_bytes,
        &sums
    )]]);
    let scenario = MockScenario::create(&run.path, releases, "ok");

    let check = run_sealr_with_mock_gh(&exe, &repo, &["update", "--check"], &scenario);
    assert_eq!(check.status.code(), Some(0));
    let check_out = String::from_utf8(check.stdout).unwrap();
    assert!(check_out.contains("source-checkout"), "{check_out}");
    assert!(
        check_out.contains("cargo build --locked --release -p sealr-cli"),
        "{check_out}"
    );

    let install = run_sealr_with_mock_gh(&exe, &repo, &["update", "--yes"], &scenario);
    assert_eq!(install.status.code(), Some(1));
    let install_err = String::from_utf8(install.stderr).unwrap();
    assert!(install_err.contains("source checkout"), "{install_err}");
    assert!(
        install_err.contains("cargo build --locked --release -p sealr-cli"),
        "{install_err}"
    );
    assert!(!scenario.calls().contains("release download"));
    assert_eq!(sealr::hex_sha256(&fs::read(&exe).unwrap()), exe_sha);
}

#[test]
fn missing_gh_binary_fails_cleanly_with_manual_verification_guidance() {
    let run = RunDirectory::create("missing-gh");
    let empty_bin = run.path.join("empty-bin");
    fs::create_dir_all(&empty_bin).unwrap();
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sealr"))
        .current_dir(&work)
        .args(["update", "--check"])
        .env("PATH", &empty_bin)
        .stdin(Stdio::null())
        .output()
        .expect("sealr should run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("gh"), "{stderr}");
    assert!(stderr.contains("docs/release-verification.md"), "{stderr}");
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0);
}

#[test]
fn unsigned_in_gh_exit_4_reports_clear_auth_guidance_without_option_debug_or_raw_banner() {
    let run = RunDirectory::create("gh-auth-exit-4");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let scenario = MockScenario::create(&run.path, serde_json::json!([]), "ok");
    fs::write(scenario.dir.join("api.mode"), "auth-exit-4").unwrap();

    let human = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &["update", "--check"],
        &scenario,
    );
    assert_eq!(human.status.code(), Some(1));
    assert!(human.stdout.is_empty());
    let stderr = String::from_utf8(human.stderr).unwrap();
    assert!(stderr.contains("needs a signed-in GitHub CLI"), "{stderr}");
    assert!(stderr.contains("gh auth login"), "{stderr}");
    assert!(stderr.contains("GH_TOKEN"), "{stderr}");
    assert!(stderr.contains("docs/release-verification.md"), "{stderr}");
    assert!(!stderr.contains("Some("), "{stderr}");
    assert!(
        !stderr.contains("To get started with GitHub CLI"),
        "{stderr}"
    );

    let json_out = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &["update", "--check", "--json"],
        &scenario,
    );
    assert_eq!(json_out.status.code(), Some(1));
    let doc = parse_json(&json_out.stdout);
    assert_eq!(doc["status"], "failed");
    let detail = doc["detail"].as_str().unwrap();
    assert!(detail.contains("needs a signed-in GitHub CLI"), "{detail}");
    assert!(!detail.contains("Some("), "{detail}");

    fs::write(scenario.dir.join("api.mode"), "http-502").unwrap();
    let http_err = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &["update", "--check"],
        &scenario,
    );
    assert_eq!(http_err.status.code(), Some(1));
    let http_stderr = String::from_utf8(http_err.stderr).unwrap();
    assert!(
        http_stderr.contains("(exit 1): HTTP 502: Bad Gateway"),
        "{http_stderr}"
    );
    assert!(!http_stderr.contains("Some("), "{http_stderr}");
}

#[test]
fn update_help_documents_signed_in_gh_prerequisite() {
    let run = RunDirectory::create("update-help-auth");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let scenario = MockScenario::create(&run.path, serde_json::json!([]), "ok");
    let out = run_sealr_with_mock_gh(
        Path::new(env!("CARGO_BIN_EXE_sealr")),
        &work,
        &["update", "--help"],
        &scenario,
    );
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("gh auth login"), "{stdout}");
    assert!(stdout.contains("GH_TOKEN"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn interactive_tty_confirmation_declines_without_changes_and_accepts_verified_install() {
    use std::io::{Read, Write};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::thread;

    fn run_on_pty(
        exe: &Path,
        cwd: &Path,
        args: &[&str],
        scenario: &MockScenario,
        reply: &str,
    ) -> Output {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        let slave_in = unsafe { libc::dup(slave) };
        assert!(slave_in >= 0, "dup slave");
        let slave_err = unsafe { libc::dup(slave) };
        assert!(slave_err >= 0, "dup slave stderr");
        let master_fd = unsafe { OwnedFd::from_raw_fd(master) };
        let slave_in_fd = unsafe { OwnedFd::from_raw_fd(slave_in) };
        let slave_err_fd = unsafe { OwnedFd::from_raw_fd(slave_err) };
        let _slave_orig = unsafe { OwnedFd::from_raw_fd(slave) };

        let mut command = Command::new(exe);
        command
            .current_dir(cwd)
            .args(args)
            .env("PATH", fake_gh_dir())
            .env("SEALR_TEST_GH_DIR", &scenario.dir)
            .env("NO_COLOR", "1")
            .stdin(Stdio::from(slave_in_fd))
            .stdout(Stdio::piped())
            .stderr(Stdio::from(slave_err_fd));
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                libc::signal(libc::SIGTTOU, libc::SIG_IGN);
                libc::signal(libc::SIGTTIN, libc::SIG_IGN);
                Ok(())
            });
        }
        let mut child = command.spawn().expect("sealr should spawn on pty");
        drop(command);
        drop(_slave_orig);

        let mut master_file = fs::File::from(master_fd);
        master_file
            .write_all(reply.as_bytes())
            .expect("write interactive reply");
        master_file.flush().expect("flush interactive reply");

        let mut stdout_pipe = child.stdout.take().expect("stdout pipe");
        let stdout_thread = thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout_pipe.read_to_end(&mut bytes).expect("read stdout");
            bytes
        });
        let stderr_thread = thread::spawn(move || {
            let mut bytes = Vec::new();
            let mut buf = [0_u8; 4096];
            loop {
                match master_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(count) => bytes.extend_from_slice(&buf[..count]),
                    Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => panic!("pty read failed: {error}"),
                }
            }
            bytes
        });

        let status = child.wait().expect("child should exit");
        Output {
            status,
            stdout: stdout_thread.join().expect("stdout thread"),
            stderr: stderr_thread.join().expect("stderr thread"),
        }
    }

    let run = RunDirectory::create("interactive-pty");
    let work = run.path.join("work");
    fs::create_dir_all(&work).unwrap();
    let bundle = run.path.join("bundle");
    let (exe, exe_sha) = create_disposable_bundle(&bundle);

    let (archive_name, archive_bytes) = build_host_release_archive("0.1.0-alpha.22", "v22");
    let sums = format!("{}  {archive_name}\n", sealr::hex_sha256(&archive_bytes)).into_bytes();
    let releases = serde_json::json!([[release_json(
        "v0.1.0-alpha.22",
        false,
        true,
        true,
        &archive_name,
        &archive_bytes,
        &sums
    )]]);
    let scenario = MockScenario::create(&run.path, releases, "ok");
    scenario.put_asset(&archive_name, &archive_bytes);
    scenario.put_asset("SHA256SUMS", &sums);

    // Declining at the interactive prompt cancels before download and keeps sentinel untouched.
    let declined = run_on_pty(&exe, &work, &["update"], &scenario, "n\n");
    assert_eq!(declined.status.code(), Some(1));
    let declined_err = String::from_utf8_lossy(&declined.stderr);
    assert!(
        declined_err.contains("Proceed with verified update?"),
        "{declined_err}"
    );
    assert!(declined_err.contains("cancelled"), "{declined_err}");
    assert!(!scenario.calls().contains("release download"));
    assert_bundle_untouched(&bundle, &exe_sha);

    // Accepting at the interactive prompt runs verification and installs.
    let accepted = run_on_pty(&exe, &work, &["update"], &scenario, "y\n");
    assert!(
        accepted.status.code() == Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&accepted.stdout),
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert_eq!(
        fs::read(bundle.join(cli_exe_name())).unwrap(),
        b"NEW-SEALR-v22"
    );
}
