use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, ColorChoice};
use sealr::{
    ApplyOptions, Policy, Request, Source, TarGzipInterpretationProfile, apply_with_options,
    hex_sha256,
};
use serde::{Deserialize, Serialize};

use crate::{color_env, paint_span, summary_color, terminal_text};

pub const REPOSITORY: &str = "blisspixel/sealr";
pub const SIGNER_WORKFLOW: &str = "github.com/blisspixel/sealr/.github/workflows/release.yml";
pub const GITHUB_API_VERSION: &str = "2026-03-10";
pub const RELEASES_URL: &str = "https://github.com/blisspixel/sealr/releases";
pub const RELEASE_VERIFICATION_URL: &str =
    "https://github.com/blisspixel/sealr/blob/main/docs/release-verification.md";
pub const UPDATE_RESULT_SCHEMA: &str = "sealr.update-result.v1";

const MAX_API_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const LINUX_HELPER_TARGET: &str = "x86_64-unknown-linux-musl";
const LINUX_HELPER_BOOTSTRAP_ABI: u64 = 1;
const MAX_HELPER_BYTES: u64 = 64 * 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Args, Debug, Clone)]
#[command(
    long_about = "Check for or install an authenticated GitHub release.\n\nRequires GitHub CLI (gh) installed and signed in (run \"gh auth login\" or set GH_TOKEN) for both --check and install.",
    after_help = "Prerequisite:\n  GitHub CLI (gh) must be installed and signed in via\n  \"gh auth login\" or GH_TOKEN for both --check and install.\n  Manual verification: docs/release-verification.md"
)]
pub struct UpdateArgs {
    /// Check for a newer published release without modifying any files
    #[arg(long)]
    pub check: bool,
    /// Skip the interactive confirmation prompt before installing
    #[arg(long)]
    pub yes: bool,
    /// Refuse interactive prompting (fails closed unless --yes is passed)
    #[arg(long)]
    pub no_input: bool,
    /// Print one sealr.update-result.v1 JSON document on stdout
    #[arg(long)]
    pub json: bool,
    /// Color terminal output. auto follows the terminal and NO_COLOR
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetPlatform {
    LinuxX86_64Gnu,
    MacosAarch64,
    WindowsX86_64Msvc,
}

impl TargetPlatform {
    pub fn current() -> Option<Self> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        {
            Some(Self::LinuxX86_64Gnu)
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Some(Self::MacosAarch64)
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
        {
            Some(Self::WindowsX86_64Msvc)
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")
        )))]
        {
            None
        }
    }

    pub const fn triple(self) -> &'static str {
        match self {
            Self::LinuxX86_64Gnu => "x86_64-unknown-linux-gnu",
            Self::MacosAarch64 => "aarch64-apple-darwin",
            Self::WindowsX86_64Msvc => "x86_64-pc-windows-msvc",
        }
    }

    pub const fn archive_ext(self) -> &'static str {
        match self {
            Self::LinuxX86_64Gnu | Self::MacosAarch64 => "tar.gz",
            Self::WindowsX86_64Msvc => "zip",
        }
    }

    pub const fn cli_binary_name(self) -> &'static str {
        match self {
            Self::LinuxX86_64Gnu | Self::MacosAarch64 => "sealr",
            Self::WindowsX86_64Msvc => "sealr.exe",
        }
    }

    pub const fn verifier_binary_name(self) -> &'static str {
        match self {
            Self::LinuxX86_64Gnu | Self::MacosAarch64 => "sealr-identity-verifier",
            Self::WindowsX86_64Msvc => "sealr-identity-verifier.exe",
        }
    }

    pub const fn has_linux_worker(self) -> bool {
        matches!(self, Self::LinuxX86_64Gnu)
    }

    pub fn archive_base(self, version: &SemVer) -> String {
        format!("sealr-{version}-{}", self.triple())
    }

    pub fn archive_name(self, version: &SemVer) -> String {
        format!("{}.{}", self.archive_base(version), self.archive_ext())
    }

    pub fn expected_bundle_files(self) -> Vec<&'static str> {
        let mut files = vec![
            "CHANGELOG.md",
            "LICENSE",
            "README.md",
            "THIRD_PARTY_LICENSES.txt",
            self.verifier_binary_name(),
        ];
        if self.has_linux_worker() {
            files.push("libexec/sealr/sealr-worker");
            files.push("libexec/sealr/sealr-worker.manifest");
        }
        // Keep the CLI binary last so swap replaces it only after all companion
        // files have moved into place cleanly.
        files.push(self.cli_binary_name());
        files
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrereleaseIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(left), Self::Numeric(right)) => left.cmp(right),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(left), Self::AlphaNumeric(right)) => left.cmp(right),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseIdent>,
    raw: String,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() || !raw.is_ascii() || raw.bytes().any(|b| b.is_ascii_control()) {
            return Err(format!("invalid semantic version: {raw:?}"));
        }
        // Reject build metadata on release tags/versions or strip? Release tags
        // never carry '+' build metadata; reject anything outside strict SemVer.
        if raw.contains('+') {
            return Err(format!(
                "version {raw:?} contains unsupported build metadata"
            ));
        }
        let (core, pre_str) = match raw.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (raw, None),
        };
        let mut parts = core.split('.');
        let major = parse_semver_number(parts.next(), raw)?;
        let minor = parse_semver_number(parts.next(), raw)?;
        let patch = parse_semver_number(parts.next(), raw)?;
        if parts.next().is_some() {
            return Err(format!("invalid semantic version: {raw:?}"));
        }
        let mut prerelease = Vec::new();
        if let Some(pre) = pre_str {
            if pre.is_empty() {
                return Err(format!("empty prerelease suffix in {raw:?}"));
            }
            for ident in pre.split('.') {
                if ident.is_empty()
                    || !ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(format!("invalid prerelease identifier in {raw:?}"));
                }
                if ident.bytes().all(|b| b.is_ascii_digit()) {
                    if ident.len() > 1 && ident.starts_with('0') {
                        return Err(format!("leading zero in numeric prerelease in {raw:?}"));
                    }
                    let number = ident
                        .parse::<u64>()
                        .map_err(|_| format!("prerelease number overflow in {raw:?}"))?;
                    prerelease.push(PrereleaseIdent::Numeric(number));
                } else {
                    prerelease.push(PrereleaseIdent::AlphaNumeric(ident.to_owned()));
                }
            }
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
            raw: raw.to_owned(),
        })
    }

    pub fn parse_tag(tag: &str) -> Result<Self, String> {
        let Some(rest) = tag.strip_prefix('v') else {
            return Err(format!("release tag {tag:?} must start with 'v'"));
        };
        Self::parse(rest)
    }

    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    pub fn tag(&self) -> String {
        format!("v{}", self.raw)
    }
}

fn parse_semver_number(part: Option<&str>, raw: &str) -> Result<u64, String> {
    let Some(part) = part else {
        return Err(format!("invalid semantic version: {raw:?}"));
    };
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid semantic version: {raw:?}"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!("leading zero in semantic version: {raw:?}"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("version component overflow in {raw:?}"))
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallLayout {
    NativeBundle {
        root: PathBuf,
    },
    SourceCheckout {
        workspace_root: PathBuf,
        exe_path: PathBuf,
    },
    StandaloneOrCargo {
        exe_path: PathBuf,
    },
}

impl InstallLayout {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::NativeBundle { .. } => "native-bundle",
            Self::SourceCheckout { .. } => "source-checkout",
            Self::StandaloneOrCargo { .. } => "standalone-or-cargo",
        }
    }

    pub fn display_path(&self) -> PathBuf {
        match self {
            Self::NativeBundle { root } => root.clone(),
            Self::SourceCheckout { workspace_root, .. } => workspace_root.clone(),
            Self::StandaloneOrCargo { exe_path } => exe_path.clone(),
        }
    }
}

pub fn detect_install_layout(exe_path: &Path, target: Option<TargetPlatform>) -> InstallLayout {
    let exe_dir = exe_path.parent().unwrap_or_else(|| Path::new("."));
    if is_native_bundle_dir(exe_dir, target) {
        return InstallLayout::NativeBundle {
            root: exe_dir.to_path_buf(),
        };
    }
    if let Some(workspace_root) = detect_source_checkout_root(exe_dir) {
        return InstallLayout::SourceCheckout {
            workspace_root,
            exe_path: exe_path.to_path_buf(),
        };
    }
    if is_cargo_profile_dir(exe_dir)
        && let Ok(cwd) = std::env::current_dir()
        && let Some(workspace_root) = detect_sealr_repo_ancestor(&cwd)
    {
        return InstallLayout::SourceCheckout {
            workspace_root,
            exe_path: exe_path.to_path_buf(),
        };
    }
    InstallLayout::StandaloneOrCargo {
        exe_path: exe_path.to_path_buf(),
    }
}

fn is_cargo_profile_dir(dir: &Path) -> bool {
    matches!(
        dir.file_name().and_then(|name| name.to_str()),
        Some("debug" | "release")
    )
}

fn detect_sealr_repo_ancestor(start: &Path) -> Option<PathBuf> {
    let mut cursor = Some(start);
    for _ in 0..8 {
        let dir = cursor?;
        if dir.join("Cargo.toml").is_file() && dir.join("crates/sealr-cli/Cargo.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        cursor = dir.parent();
    }
    None
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

fn is_native_bundle_dir(dir: &Path, target: Option<TargetPlatform>) -> bool {
    // Never classify a repository checkout root as a replaceable native bundle.
    if dir.join("Cargo.toml").exists() || dir.join(".git").exists() {
        return false;
    }
    let verifier_name = match target {
        Some(platform) => platform.verifier_binary_name(),
        None => {
            if cfg!(windows) {
                "sealr-identity-verifier.exe"
            } else {
                "sealr-identity-verifier"
            }
        }
    };
    let has_common_markers = is_regular_non_symlink_file(&dir.join(verifier_name))
        && is_regular_non_symlink_file(&dir.join("THIRD_PARTY_LICENSES.txt"))
        && is_regular_non_symlink_file(&dir.join("LICENSE"));
    if !has_common_markers {
        return false;
    }
    if target.is_some_and(TargetPlatform::has_linux_worker) {
        is_regular_non_symlink_file(&dir.join("libexec/sealr/sealr-worker.manifest"))
            && is_regular_non_symlink_file(&dir.join("libexec/sealr/sealr-worker"))
    } else {
        true
    }
}

fn detect_source_checkout_root(exe_dir: &Path) -> Option<PathBuf> {
    let mut cursor = Some(exe_dir);
    let mut saw_target_dir = false;
    for _ in 0..8 {
        let dir = cursor?;
        if dir.file_name().and_then(|name| name.to_str()) == Some("target") {
            saw_target_dir = true;
            if let Some(parent) = dir.parent()
                && parent.join("Cargo.toml").is_file()
            {
                return Some(parent.to_path_buf());
            }
        }
        if !saw_target_dir
            && dir.join("Cargo.toml").is_file()
            && (dir.join(".git").exists() || dir.join("crates/sealr-cli/Cargo.toml").is_file())
        {
            return Some(dir.to_path_buf());
        }
        cursor = dir.parent();
    }
    None
}

#[derive(Clone, Debug, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub immutable: bool,
    #[serde(default)]
    pub assets: Vec<GitHubAsset>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GitHubAsset {
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SelectedRelease {
    pub version: SemVer,
    pub tag: String,
    pub prerelease: bool,
    pub immutable: bool,
    pub release_url: String,
    pub assets: Vec<GitHubAsset>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvenanceError {
    Unavailable(String),
    Missing(String),
    Invalid(String),
}

impl ProvenanceError {
    pub const fn status_str(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "unavailable",
            Self::Missing(_) => "missing",
            Self::Invalid(_) => "invalid",
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            Self::Unavailable(detail) | Self::Missing(detail) | Self::Invalid(detail) => detail,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmDecision {
    Confirmed,
    Declined,
    NonInteractive,
}

pub trait UpdateBackend {
    fn list_releases(&self) -> Result<Vec<GitHubRelease>, String>;
    fn resolve_tag_commit(&self, tag: &str) -> Result<String, String>;
    fn download_asset(&self, tag: &str, asset_name: &str, dest_dir: &Path) -> Result<(), String>;
    fn verify_provenance(
        &self,
        archive_path: &Path,
        tag: &str,
        commit_sha: &str,
    ) -> Result<(), ProvenanceError>;
}

pub trait Prompter {
    fn confirm(&mut self, prompt_text: &str) -> io::Result<ConfirmDecision>;
}

struct TerminalPrompter;

impl Prompter for TerminalPrompter {
    fn confirm(&mut self, prompt_text: &str) -> io::Result<ConfirmDecision> {
        if !io::stdin().is_terminal() {
            return Ok(ConfirmDecision::NonInteractive);
        }
        let mut stderr = io::stderr().lock();
        write!(stderr, "{prompt_text}")?;
        stderr.flush()?;
        drop(stderr);
        let mut line = String::new();
        let bytes = io::stdin().lock().read_line(&mut line)?;
        if bytes == 0 {
            return Ok(ConfirmDecision::Declined);
        }
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
            Ok(ConfirmDecision::Confirmed)
        } else {
            Ok(ConfirmDecision::Declined)
        }
    }
}

pub struct GhBackend;

impl GhBackend {
    fn run_gh(
        &self,
        args: &[&str],
        extra_path_arg: Option<&Path>,
    ) -> Result<GhOutput, GhExecError> {
        let mut command = Command::new("gh");
        if let Some(path) = extra_path_arg {
            // Only used for `gh attestation verify <path> <rest...>`
            let (head, tail) = args.split_at(2);
            command.args(head).arg(path).args(tail);
        } else {
            command.args(args);
        }
        command
            .env("GH_PROMPT_DISABLED", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = command.output().map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                GhExecError::NotFound
            } else {
                GhExecError::Spawn(error.to_string())
            }
        })?;
        if output.stdout.len() > MAX_API_RESPONSE_BYTES {
            return Err(GhExecError::Spawn(format!(
                "gh output exceeded {MAX_API_RESPONSE_BYTES}-byte limit"
            )));
        }
        Ok(GhOutput {
            success: output.status.success(),
            code: output.status.code(),
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

struct GhOutput {
    success: bool,
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

enum GhExecError {
    NotFound,
    Spawn(String),
}

fn format_exit_status(code: Option<i32>) -> String {
    match code {
        Some(value) => format!("exit {value}"),
        None => "terminated by signal".to_owned(),
    }
}

fn is_gh_auth_required(output: &GhOutput) -> bool {
    if output.code == Some(4) {
        return true;
    }
    let lower = output.stderr.to_ascii_lowercase();
    lower.contains("gh auth login")
        || lower.contains("not logged into")
        || lower.contains("authentication required")
}

fn format_gh_command_failure(operation: &str, auth_subject: &str, output: &GhOutput) -> String {
    if is_gh_auth_required(output) {
        return format!(
            "{auth_subject} needs a signed-in GitHub CLI: run \"gh auth login\" or set GH_TOKEN"
        );
    }
    let stderr_clean = sanitize_diagnostic(&output.stderr);
    let detail = if stderr_clean.is_empty() {
        sanitize_diagnostic(&String::from_utf8_lossy(&output.stdout))
    } else {
        stderr_clean
    };
    let status = format_exit_status(output.code);
    if detail.is_empty() {
        format!("{operation} failed ({status})")
    } else {
        format!("{operation} failed ({status}): {detail}")
    }
}

impl UpdateBackend for GhBackend {
    fn list_releases(&self) -> Result<Vec<GitHubRelease>, String> {
        let endpoint = format!("repos/{REPOSITORY}/releases?per_page=100");
        let api_version_header = format!("X-GitHub-Api-Version: {GITHUB_API_VERSION}");
        let output = self
            .run_gh(
                &[
                    "api",
                    "-H",
                    "Accept: application/vnd.github+json",
                    "-H",
                    &api_version_header,
                    "--method",
                    "GET",
                    "--paginate",
                    "--slurp",
                    &endpoint,
                ],
                None,
            )
            .map_err(|error| match error {
                GhExecError::NotFound => format!(
                    "GitHub CLI (gh) was not found in PATH; install gh or follow manual verification at {RELEASE_VERIFICATION_URL}"
                ),
                GhExecError::Spawn(detail) => format!("failed to invoke gh api: {detail}"),
            })?;
        if !output.success {
            return Err(format_gh_command_failure(
                "gh api release lookup",
                "release lookup",
                &output,
            ));
        }
        parse_releases_json(&output.stdout)
    }

    fn resolve_tag_commit(&self, tag: &str) -> Result<String, String> {
        // Revalidate tag before placing it in an API path.
        let parsed = SemVer::parse_tag(tag)?;
        let canonical_tag = parsed.tag();
        let endpoint = format!("repos/{REPOSITORY}/commits/{canonical_tag}");
        let api_version_header = format!("X-GitHub-Api-Version: {GITHUB_API_VERSION}");
        let output = self
            .run_gh(
                &[
                    "api",
                    "-H",
                    "Accept: application/vnd.github+json",
                    "-H",
                    &api_version_header,
                    "--method",
                    "GET",
                    &endpoint,
                ],
                None,
            )
            .map_err(|error| match error {
                GhExecError::NotFound => "GitHub CLI (gh) was not found in PATH".to_owned(),
                GhExecError::Spawn(detail) => format!("failed to invoke gh api: {detail}"),
            })?;
        if !output.success {
            return Err(format_gh_command_failure(
                &format!("could not resolve release tag commit for {canonical_tag}"),
                &format!("release tag commit lookup for {canonical_tag}"),
                &output,
            ));
        }
        #[derive(Deserialize)]
        struct CommitResponse {
            sha: String,
        }
        let parsed_commit: CommitResponse = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("invalid commit JSON from GitHub API: {error}"))?;
        validate_commit_sha(&parsed_commit.sha)
    }

    fn download_asset(&self, tag: &str, asset_name: &str, dest_dir: &Path) -> Result<(), String> {
        let parsed = SemVer::parse_tag(tag)?;
        let canonical_tag = parsed.tag();
        validate_asset_filename(asset_name)?;
        let dir_str = dest_dir
            .to_str()
            .ok_or_else(|| "temporary download path is not valid UTF-8".to_owned())?;
        let output = self
            .run_gh(
                &[
                    "release",
                    "download",
                    &canonical_tag,
                    "--repo",
                    REPOSITORY,
                    "--dir",
                    dir_str,
                    "--pattern",
                    asset_name,
                ],
                None,
            )
            .map_err(|error| match error {
                GhExecError::NotFound => "GitHub CLI (gh) was not found in PATH".to_owned(),
                GhExecError::Spawn(detail) => {
                    format!("failed to invoke gh release download: {detail}")
                }
            })?;
        if !output.success {
            return Err(format_gh_command_failure(
                &format!("gh release download for {asset_name}"),
                &format!("downloading {asset_name}"),
                &output,
            ));
        }
        Ok(())
    }

    fn verify_provenance(
        &self,
        archive_path: &Path,
        tag: &str,
        commit_sha: &str,
    ) -> Result<(), ProvenanceError> {
        let parsed = SemVer::parse_tag(tag)
            .map_err(|error| ProvenanceError::Invalid(format!("invalid release tag: {error}")))?;
        let canonical_tag = parsed.tag();
        let commit = validate_commit_sha(commit_sha).map_err(ProvenanceError::Invalid)?;
        let source_ref = format!("refs/tags/{canonical_tag}");
        let output = self
            .run_gh(
                &[
                    "attestation",
                    "verify",
                    "--repo",
                    REPOSITORY,
                    "--signer-workflow",
                    SIGNER_WORKFLOW,
                    "--source-digest",
                    &commit,
                    "--source-ref",
                    &source_ref,
                    "--signer-digest",
                    &commit,
                    "--deny-self-hosted-runners",
                    "--format",
                    "json",
                ],
                Some(archive_path),
            )
            .map_err(|error| match error {
                GhExecError::NotFound => {
                    ProvenanceError::Unavailable("GitHub CLI (gh) was not found in PATH".to_owned())
                }
                GhExecError::Spawn(detail) => ProvenanceError::Unavailable(format!(
                    "could not execute gh attestation verify: {detail}"
                )),
            })?;
        if !output.success {
            let stdout_text = String::from_utf8_lossy(&output.stdout);
            let combined = if output.stderr.trim().is_empty() {
                stdout_text.into_owned()
            } else {
                output.stderr.clone()
            };
            return Err(classify_gh_attestation_error(&combined));
        }
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|error| {
            ProvenanceError::Invalid(format!(
                "gh attestation verify returned non-JSON output: {error}"
            ))
        })?;
        match value.as_array() {
            Some(records) if !records.is_empty() => Ok(()),
            _ => Err(ProvenanceError::Missing(
                "gh attestation verify returned zero verified provenance records".to_owned(),
            )),
        }
    }
}

fn classify_gh_attestation_error(raw: &str) -> ProvenanceError {
    let clean = sanitize_diagnostic(raw);
    let lower = clean.to_ascii_lowercase();
    let unavailable_markers = [
        "unknown command",
        "not logged into",
        "gh auth login",
        "authentication required",
        "requires authentication",
        "no such host",
        "could not resolve",
        "connection refused",
        "connection reset",
        "network is unreachable",
        "temporary failure in name resolution",
        "timed out",
        "i/o timeout",
        "tls",
        "x509",
        "rate limit",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
        "offline",
        "unavailable",
    ];
    if unavailable_markers
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return ProvenanceError::Unavailable(if clean.is_empty() {
            "gh attestation verify is unavailable".to_owned()
        } else {
            clean
        });
    }
    let missing_markers = ["no attestations", "not found", "404"];
    if missing_markers.iter().any(|marker| lower.contains(marker)) {
        return ProvenanceError::Missing(if clean.is_empty() {
            "no matching build provenance attestation was found".to_owned()
        } else {
            clean
        });
    }
    ProvenanceError::Invalid(if clean.is_empty() {
        "build provenance verification failed".to_owned()
    } else {
        clean
    })
}

fn sanitize_diagnostic(text: &str) -> String {
    let flattened = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    let clean = terminal_text(&flattened);
    if clean.chars().count() <= 320 {
        clean
    } else {
        let mut truncated: String = clean.chars().take(317).collect();
        truncated.push_str("...");
        truncated
    }
}

pub fn parse_releases_json(bytes: &[u8]) -> Result<Vec<GitHubRelease>, String> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid GitHub releases JSON: {error}"))?;
    let Some(outer) = value.as_array() else {
        return Err("GitHub releases response must be a JSON array".to_owned());
    };
    if outer.is_empty() {
        return Ok(Vec::new());
    }
    if outer[0].is_array() {
        let mut flattened = Vec::new();
        for page in outer {
            let Some(items) = page.as_array() else {
                return Err("paginated GitHub releases response contains non-array page".to_owned());
            };
            for item in items {
                let release: GitHubRelease = serde_json::from_value(item.clone())
                    .map_err(|error| format!("malformed release record: {error}"))?;
                flattened.push(release);
            }
        }
        Ok(flattened)
    } else {
        let mut releases = Vec::with_capacity(outer.len());
        for item in outer {
            let release: GitHubRelease = serde_json::from_value(item.clone())
                .map_err(|error| format!("malformed release record: {error}"))?;
            releases.push(release);
        }
        Ok(releases)
    }
}

pub fn select_latest_published_release(
    releases: &[GitHubRelease],
) -> Result<SelectedRelease, String> {
    let mut best: Option<(SemVer, &GitHubRelease)> = None;
    for release in releases {
        if release.draft {
            continue;
        }
        let Ok(version) = SemVer::parse_tag(&release.tag_name) else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some((best_ver, _)) => version > *best_ver,
        };
        if replace {
            best = Some((version, release));
        }
    }
    let Some((version, release)) = best else {
        return Err(format!(
            "no published immutable release found for {REPOSITORY} (draft releases are skipped)"
        ));
    };
    if !release.immutable {
        return Err(format!(
            "release {} is not marked immutable by GitHub; refusing non-immutable release",
            version.tag()
        ));
    }
    let canonical_tag = version.tag();
    let release_url = format!("{RELEASES_URL}/tag/{canonical_tag}");
    Ok(SelectedRelease {
        prerelease: release.prerelease || version.is_prerelease(),
        immutable: release.immutable,
        version,
        tag: canonical_tag,
        release_url,
        assets: release.assets.clone(),
    })
}

pub fn validate_commit_sha(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 40
        || !trimmed
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "invalid release tag commit digest (expected 40 lowercase hex characters): {}",
            sanitize_diagnostic(trimmed)
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_asset_filename(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(format!(
            "unsafe release asset filename: {}",
            sanitize_diagnostic(name)
        ));
    }
    Ok(())
}

fn parse_api_sha256_digest(raw: &str) -> Result<&str, String> {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return Err(format!(
            "unsupported GitHub asset digest format: {}",
            sanitize_diagnostic(raw)
        ));
    };
    if !is_sha256_hex(hex) {
        return Err(format!(
            "malformed GitHub asset SHA-256 digest: {}",
            sanitize_diagnostic(raw)
        ));
    }
    Ok(hex)
}

fn is_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_sha256sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut entries = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let Some((digest, filename)) = line.split_once("  ") else {
            return Err(format!(
                "SHA256SUMS contains a malformed line: {}",
                sanitize_diagnostic(line)
            ));
        };
        if !is_sha256_hex(digest) {
            return Err(format!(
                "SHA256SUMS contains an invalid SHA-256 digest for {}",
                sanitize_diagnostic(filename)
            ));
        }
        validate_asset_filename(filename)?;
        if entries
            .insert(filename.to_owned(), digest.to_owned())
            .is_some()
        {
            return Err(format!(
                "SHA256SUMS contains duplicate entry for {filename}"
            ));
        }
    }
    if entries.is_empty() {
        return Err("SHA256SUMS is empty".to_owned());
    }
    Ok(entries)
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| format!("{label} could not be accessed: {error}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    if meta.len() == 0 {
        return Err(format!("{label} is empty"));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} of {} bytes exceeds the {max_bytes}-byte limit",
            meta.len()
        ));
    }
    let file = File::open(path).map_err(|error| format!("{label} could not be opened: {error}"))?;
    let mut bytes = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{label} could not be read: {error}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds the {max_bytes}-byte limit"));
    }
    Ok(bytes)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerArtifactManifest {
    schema: String,
    release_version: String,
    target: String,
    bootstrap_abi: u64,
    byte_len: u64,
    sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerificationReport {
    pub immutable_release: bool,
    pub checksum_sha256: &'static str,
    pub build_provenance: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_commit: Option<String>,
}

impl Default for VerificationReport {
    fn default() -> Self {
        Self {
            immutable_release: false,
            checksum_sha256: "not-run",
            build_provenance: "not-run",
            archive_sha256: None,
            tag_commit: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateResult {
    pub schema: &'static str,
    pub archive_admission_receipt: bool,
    pub mode: &'static str,
    pub status: &'static str,
    pub authenticated_install: bool,
    pub current_version: String,
    pub current_prerelease: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_platform: Option<&'static str>,
    pub install_layout: &'static str,
    pub install_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_prerelease: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_immutable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    pub verification: VerificationReport,
    pub detail: String,
    pub manual_verification_url: &'static str,
}

pub struct UpdateContext {
    pub current_version: SemVer,
    pub target: Option<TargetPlatform>,
    pub layout: InstallLayout,
    pub temp_parent: PathBuf,
}

pub struct UpdateExecution {
    pub exit_code: u8,
    pub result: UpdateResult,
    pub human_stdout: String,
    pub human_stderr: String,
}

pub fn run(args: UpdateArgs) -> ExitCode {
    let current_version = match SemVer::parse(env!("CARGO_PKG_VERSION")) {
        Ok(version) => version,
        Err(error) => {
            eprintln!("sealr update: invalid compiled package version: {error}");
            return ExitCode::FAILURE;
        }
    };
    let exe_path = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("sealr update: could not determine executable path: {error}");
            return ExitCode::FAILURE;
        }
    };
    let target = TargetPlatform::current();
    let layout = detect_install_layout(&exe_path, target);
    let context = UpdateContext {
        current_version,
        target,
        layout,
        temp_parent: std::env::temp_dir(),
    };
    let backend = GhBackend;
    let mut prompter = TerminalPrompter;
    let color = summary_color(args.color, io::stderr().is_terminal(), &color_env());
    let execution = execute_update(&args, &context, &backend, &mut prompter, color);

    if args.json {
        let mut stdout = io::stdout().lock();
        if serde_json::to_writer_pretty(&mut stdout, &execution.result).is_err()
            || stdout.write_all(b"\n").is_err()
        {
            eprintln!("sealr update: failed to write JSON output to stdout");
            return ExitCode::FAILURE;
        }
        return ExitCode::from(execution.exit_code);
    }

    if !execution.human_stdout.is_empty()
        && io::stdout()
            .lock()
            .write_all(execution.human_stdout.as_bytes())
            .is_err()
    {
        return ExitCode::FAILURE;
    }
    if !execution.human_stderr.is_empty()
        && io::stderr()
            .lock()
            .write_all(execution.human_stderr.as_bytes())
            .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::from(execution.exit_code)
}

pub fn execute_update(
    args: &UpdateArgs,
    ctx: &UpdateContext,
    backend: &dyn UpdateBackend,
    prompter: &mut dyn Prompter,
    color: bool,
) -> UpdateExecution {
    let mode = if args.check { "check" } else { "install" };
    let mut result = UpdateResult {
        schema: UPDATE_RESULT_SCHEMA,
        archive_admission_receipt: false,
        mode,
        status: "failed",
        authenticated_install: false,
        current_version: ctx.current_version.to_string(),
        current_prerelease: ctx.current_version.is_prerelease(),
        target_platform: ctx.target.map(TargetPlatform::triple),
        install_layout: ctx.layout.kind_str(),
        install_path: ctx.layout.display_path().display().to_string(),
        latest_tag: None,
        latest_version: None,
        latest_prerelease: None,
        latest_immutable: None,
        release_url: None,
        verification: VerificationReport::default(),
        detail: String::new(),
        manual_verification_url: RELEASE_VERIFICATION_URL,
    };

    let releases = match backend.list_releases() {
        Ok(releases) => releases,
        Err(error) => {
            result.status = "failed";
            result.detail = error.clone();
            let human_stderr = format!(
                "{}: {error}\nManual verification guide: {RELEASE_VERIFICATION_URL}\n",
                paint_span(color, "31", "update check failed")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr,
            };
        }
    };

    let selected = match select_latest_published_release(&releases) {
        Ok(selected) => selected,
        Err(error) => {
            result.status = "refused";
            result.detail = error.clone();
            let human_stderr = format!(
                "{}: {error}\nExisting installation was left unchanged.\nReleases: {RELEASES_URL}\n",
                paint_span(color, "31", "update refused")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr,
            };
        }
    };

    result.latest_tag = Some(selected.tag.clone());
    result.latest_version = Some(selected.version.to_string());
    result.latest_prerelease = Some(selected.prerelease);
    result.latest_immutable = Some(selected.immutable);
    result.release_url = Some(selected.release_url.clone());
    result.verification.immutable_release = selected.immutable;

    match selected.version.cmp(&ctx.current_version) {
        Ordering::Equal => {
            result.status = "up-to-date";
            result.detail = format!(
                "sealr {} is already up to date with {}",
                ctx.current_version, selected.tag
            );
            let mut out = String::new();
            out.push_str(&format!(
                "{}: sealr {} matches latest published immutable release {}\n",
                paint_span(color, "32", "up to date"),
                ctx.current_version,
                selected.tag
            ));
            out.push_str(&format_release_metadata_lines(&selected, ctx));
            out.push_str(
                "Note: this version lookup is not an authenticated install or an archive-admission receipt.\n",
            );
            return UpdateExecution {
                exit_code: 0,
                result,
                human_stdout: out,
                human_stderr: String::new(),
            };
        }
        Ordering::Less => {
            let detail = format!(
                "refusing downgrade: running sealr {} is newer than latest published immutable release {}",
                ctx.current_version, selected.tag
            );
            result.status = "refused";
            result.detail = detail.clone();
            let human_stderr = format!(
                "{}: {detail}\nRelease notes: {}\nExisting installation was left unchanged.\n",
                paint_span(color, "33", "update refused"),
                selected.release_url
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr,
            };
        }
        Ordering::Greater => {}
    }

    if args.check {
        result.status = "update-available";
        result.detail = format!(
            "newer published immutable release available: {} -> {}",
            ctx.current_version, selected.tag
        );
        let mut out = String::new();
        out.push_str(&format!(
            "{}: {} -> {}\n",
            paint_span(color, "33", "update available"),
            ctx.current_version,
            selected.tag
        ));
        out.push_str(&format_release_metadata_lines(&selected, ctx));
        match &ctx.layout {
            InstallLayout::NativeBundle { .. } => {
                if let Some(target) = ctx.target {
                    out.push_str(&format!(
                        "Official asset: {}\n",
                        target.archive_name(&selected.version)
                    ));
                    out.push_str(
                        "Next step: run 'sealr update' to confirm, verify SHA256SUMS and GitHub build provenance, and install.\n",
                    );
                } else {
                    out.push_str(&format!(
                        "No official native archive is published for this target; build from source or inspect {RELEASES_URL}.\n"
                    ));
                }
            }
            InstallLayout::SourceCheckout { workspace_root, .. } => {
                out.push_str(&format_source_rebuild_instructions(
                    Some(workspace_root),
                    &selected,
                ));
            }
            InstallLayout::StandaloneOrCargo { .. } => {
                out.push_str(&format_standalone_guidance(&selected));
            }
        }
        out.push_str(
            "Note: check-only lookup did not download, authenticate, or install release artifacts and is not an archive-admission receipt.\n",
        );
        return UpdateExecution {
            exit_code: 0,
            result,
            human_stdout: out,
            human_stderr: String::new(),
        };
    }

    // Install mode: refuse unsupported layouts before any network download or mutation.
    let bundle_root = match &ctx.layout {
        InstallLayout::NativeBundle { root } => root.clone(),
        InstallLayout::SourceCheckout { workspace_root, .. } => {
            let detail = format!(
                "refusing to overwrite a source checkout at {}; rebuild with git and cargo instead",
                workspace_root.display()
            );
            result.status = "refused";
            result.detail = detail.clone();
            let mut err = format!(
                "{}: {detail}\n",
                paint_span(color, "33", "source checkout detected")
            );
            err.push_str(&format_release_metadata_lines(&selected, ctx));
            err.push_str(&format_source_rebuild_instructions(
                Some(workspace_root),
                &selected,
            ));
            err.push_str("Existing files were left unchanged.\n");
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
        InstallLayout::StandaloneOrCargo { exe_path } => {
            let detail = format!(
                "refusing in-place update outside a packaged native bundle ({})",
                exe_path.display()
            );
            result.status = "refused";
            result.detail = detail.clone();
            let mut err = format!("{}: {detail}\n", paint_span(color, "33", "update refused"));
            err.push_str(&format_release_metadata_lines(&selected, ctx));
            err.push_str(&format_standalone_guidance(&selected));
            err.push_str("Existing installation was left unchanged.\n");
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
    };

    let Some(target) = ctx.target else {
        let detail = "no official native release archive is published for this host platform (supported targets: x86_64-unknown-linux-gnu, aarch64-apple-darwin, x86_64-pc-windows-msvc)".to_owned();
        result.status = "refused";
        result.detail = detail.clone();
        let err = format!(
            "{}: {detail}\nExisting installation was left unchanged.\n",
            paint_span(color, "31", "update refused")
        );
        return UpdateExecution {
            exit_code: 1,
            result,
            human_stdout: String::new(),
            human_stderr: err,
        };
    };

    let archive_name = target.archive_name(&selected.version);
    let (archive_asset, checksums_asset) =
        match find_required_assets(&selected.assets, &archive_name) {
            Ok(pair) => pair,
            Err(error) => {
                result.status = "refused";
                result.detail = error.clone();
                let err = format!(
                    "{}: {error}\nRelease notes: {}\nExisting installation was left unchanged.\n",
                    paint_span(color, "31", "update refused"),
                    selected.release_url
                );
                return UpdateExecution {
                    exit_code: 1,
                    result,
                    human_stdout: String::new(),
                    human_stderr: err,
                };
            }
        };

    // Require interactive confirmation before downloading or mutating anything,
    // unless --yes is passed. Non-TTY or --no-input without --yes fails closed.
    if !args.yes {
        if args.no_input {
            let detail =
                "interactive confirmation required; --no-input was set without --yes".to_owned();
            result.status = "cancelled";
            result.detail = detail.clone();
            let err = format!(
                "{}: {detail}\nRe-run interactively or pass --yes to proceed after verification.\nExisting installation was left unchanged.\n",
                paint_span(color, "33", "update cancelled")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
        let prompt =
            build_confirmation_prompt(&selected, &ctx.current_version, &archive_name, &bundle_root);
        match prompter.confirm(&prompt) {
            Ok(ConfirmDecision::Confirmed) => {}
            Ok(ConfirmDecision::Declined) => {
                let detail = "update cancelled by user".to_owned();
                result.status = "cancelled";
                result.detail = detail.clone();
                let err = format!(
                    "{}: {detail}. Existing installation was left unchanged.\n",
                    paint_span(color, "33", "update cancelled")
                );
                return UpdateExecution {
                    exit_code: 1,
                    result,
                    human_stdout: String::new(),
                    human_stderr: err,
                };
            }
            Ok(ConfirmDecision::NonInteractive) => {
                let detail =
                    "interactive confirmation requires a terminal; pass --yes in non-interactive sessions"
                        .to_owned();
                result.status = "cancelled";
                result.detail = detail.clone();
                let err = format!(
                    "{}: {detail}\nExisting installation was left unchanged.\n",
                    paint_span(color, "33", "update cancelled")
                );
                return UpdateExecution {
                    exit_code: 1,
                    result,
                    human_stdout: String::new(),
                    human_stderr: err,
                };
            }
            Err(error) => {
                let detail = format!("could not read confirmation response: {error}");
                result.status = "failed";
                result.detail = detail.clone();
                let err = format!(
                    "{}: {detail}\nExisting installation was left unchanged.\n",
                    paint_span(color, "31", "update failed")
                );
                return UpdateExecution {
                    exit_code: 1,
                    result,
                    human_stdout: String::new(),
                    human_stderr: err,
                };
            }
        }
    }

    // Resolve the release tag commit before downloading or verifying provenance.
    let commit_sha = match backend.resolve_tag_commit(&selected.tag) {
        Ok(raw) => match validate_commit_sha(&raw) {
            Ok(sha) => sha,
            Err(error) => {
                result.status = "refused";
                result.detail = error.clone();
                let err = format!(
                    "{}: {error}\nExisting installation was left unchanged.\nManual verification guide: {RELEASE_VERIFICATION_URL}\n",
                    paint_span(color, "31", "update refused")
                );
                return UpdateExecution {
                    exit_code: 1,
                    result,
                    human_stdout: String::new(),
                    human_stderr: err,
                };
            }
        },
        Err(error) => {
            result.status = "failed";
            result.detail = error.clone();
            let err = format!(
                "{}: {error}\nExisting installation was left unchanged.\nManual verification guide: {RELEASE_VERIFICATION_URL}\n",
                paint_span(color, "31", "update failed")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
    };
    result.verification.tag_commit = Some(commit_sha.clone());

    // Download into a fresh private temporary workspace cleaned up on drop.
    let download_dir = match TempDirGuard::create(&ctx.temp_parent, "sealr-update") {
        Ok(dir) => dir,
        Err(error) => {
            let detail = format!("could not create temporary download directory: {error}");
            result.status = "failed";
            result.detail = detail.clone();
            let err = format!(
                "{}: {detail}\nExisting installation was left unchanged.\n",
                paint_span(color, "31", "update failed")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
    };

    if let Err(error) = backend.download_asset(&selected.tag, "SHA256SUMS", download_dir.path()) {
        result.status = "failed";
        result.detail = error.clone();
        let err = format!(
            "{}: {error}\nExisting installation was left unchanged.\nManual verification guide: {RELEASE_VERIFICATION_URL}\n",
            paint_span(color, "31", "download failed")
        );
        return UpdateExecution {
            exit_code: 1,
            result,
            human_stdout: String::new(),
            human_stderr: err,
        };
    }
    if let Err(error) = backend.download_asset(&selected.tag, &archive_name, download_dir.path()) {
        result.status = "failed";
        result.detail = error.clone();
        let err = format!(
            "{}: {error}\nExisting installation was left unchanged.\nManual verification guide: {RELEASE_VERIFICATION_URL}\n",
            paint_span(color, "31", "download failed")
        );
        return UpdateExecution {
            exit_code: 1,
            result,
            human_stdout: String::new(),
            human_stderr: err,
        };
    }

    // Verify SHA256SUMS and archive digest before running attestation verification.
    let checksums_path = download_dir.path().join("SHA256SUMS");
    let archive_path = download_dir.path().join(&archive_name);
    let actual_sha256 = match verify_downloaded_checksums(
        &checksums_path,
        &archive_path,
        &archive_name,
        checksums_asset,
        archive_asset,
    ) {
        Ok(sha) => sha,
        Err(error) => {
            result.status = "refused";
            result.verification.checksum_sha256 = "failed";
            result.detail = error.clone();
            let err = format!(
                "{}: {error}\nExisting installation was left unchanged.\nManual verification guide: {RELEASE_VERIFICATION_URL}\n",
                paint_span(color, "31", "checksum verification failed")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
    };
    result.verification.checksum_sha256 = "verified";
    result.verification.archive_sha256 = Some(actual_sha256.clone());

    // Verify GitHub build provenance attestation using the exact manual contract.
    if let Err(prov_error) = backend.verify_provenance(&archive_path, &selected.tag, &commit_sha) {
        result.status = "refused";
        result.verification.build_provenance = prov_error.status_str();
        let headline = match &prov_error {
            ProvenanceError::Unavailable(_) => {
                "SHA-256 checksum verified, but build provenance verification is unavailable"
            }
            ProvenanceError::Missing(_) => {
                "SHA-256 checksum verified, but build provenance attestation is missing"
            }
            ProvenanceError::Invalid(_) => {
                "SHA-256 checksum verified, but build provenance verification failed"
            }
        };
        let detail = format!("{headline}: {}", prov_error.detail());
        result.detail = detail.clone();
        let mut err = format!("{}: {detail}\n", paint_span(color, "31", "update refused"));
        err.push_str(&format!(
            "Checksum status: verified (sha256 {actual_sha256})\n"
        ));
        err.push_str(&format!("Provenance status: {}\n", prov_error.status_str()));
        err.push_str(
            "A matching checksum alone is not equivalent to an authenticated release. Existing installation was left unchanged.\n",
        );
        err.push_str(&format_manual_verification_steps(
            &selected.tag,
            &archive_name,
            &commit_sha,
        ));
        return UpdateExecution {
            exit_code: 1,
            result,
            human_stdout: String::new(),
            human_stderr: err,
        };
    }
    result.verification.build_provenance = "verified";

    // Extract the authenticated archive with sealr itself into a private dir,
    // verify the exact native bundle contract, and install safely with rollback.
    let extracted_parent = download_dir.path().join("extracted");
    let extracted_bundle = match extract_and_validate_bundle(
        &archive_path,
        &extracted_parent,
        target,
        &selected.version,
        &actual_sha256,
    ) {
        Ok(bundle_dir) => bundle_dir,
        Err(error) => {
            result.status = "refused";
            result.detail = error.clone();
            let err = format!(
                "{}: {error}\nExisting installation was left unchanged.\n",
                paint_span(color, "31", "archive validation failed")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
    };

    let install_note = match replace_bundle_safely(&extracted_bundle, &bundle_root, target) {
        Ok(note) => note,
        Err(error) => {
            result.status = "failed";
            result.detail = error.clone();
            let err = format!(
                "{}: {error}\n",
                paint_span(color, "31", "installation failed")
            );
            return UpdateExecution {
                exit_code: 1,
                result,
                human_stdout: String::new(),
                human_stderr: err,
            };
        }
    };

    result.status = "installed";
    result.authenticated_install = true;
    result.detail = format!(
        "installed verified release {} into {}",
        selected.tag,
        bundle_root.display()
    );
    let mut out = String::new();
    out.push_str(&format!(
        "{}: sealr {} -> {} ({})\n",
        paint_span(color, "32", "updated"),
        ctx.current_version,
        selected.tag,
        bundle_root.display()
    ));
    if selected.prerelease {
        out.push_str("Channel: prerelease (preview; not a stable 1.0 release)\n");
    }
    out.push_str(&format!("Release notes: {}\n", selected.release_url));
    out.push_str(&format!(
        "Verified: immutable release, SHA256SUMS ({actual_sha256}), GitHub build provenance (commit {commit_sha})\n"
    ));
    if let Some(note) = install_note {
        out.push_str(&format!("Note: {note}\n"));
    }
    out.push_str("Note: this update output is not an archive-admission receipt.\n");

    UpdateExecution {
        exit_code: 0,
        result,
        human_stdout: out,
        human_stderr: String::new(),
    }
}

fn find_required_assets<'a>(
    assets: &'a [GitHubAsset],
    archive_name: &str,
) -> Result<(&'a GitHubAsset, &'a GitHubAsset), String> {
    let mut archive = None;
    let mut checksums = None;
    for asset in assets {
        if asset.name == archive_name {
            if archive.is_some() {
                return Err(format!(
                    "duplicate release asset metadata for {archive_name}"
                ));
            }
            archive = Some(asset);
        } else if asset.name == "SHA256SUMS" {
            if checksums.is_some() {
                return Err("duplicate release asset metadata for SHA256SUMS".to_owned());
            }
            checksums = Some(asset);
        }
    }
    let archive_asset = archive.ok_or_else(|| {
        format!("release does not contain expected platform archive {archive_name}")
    })?;
    let checksums_asset =
        checksums.ok_or_else(|| "release does not contain required SHA256SUMS asset".to_owned())?;
    for (asset, max_bytes) in [
        (archive_asset, MAX_ARCHIVE_BYTES),
        (checksums_asset, MAX_CHECKSUMS_BYTES),
    ] {
        if let Some(state) = asset.state.as_deref()
            && state != "uploaded"
        {
            return Err(format!(
                "release asset {} is not in uploaded state ({})",
                asset.name,
                sanitize_diagnostic(state)
            ));
        }
        if asset.size == 0 || asset.size > max_bytes {
            return Err(format!(
                "release asset {} size {} is outside 1..={max_bytes} bytes",
                asset.name, asset.size
            ));
        }
        if let Some(digest) = asset.digest.as_deref() {
            parse_api_sha256_digest(digest)?;
        }
    }
    Ok((archive_asset, checksums_asset))
}

fn verify_downloaded_checksums(
    checksums_path: &Path,
    archive_path: &Path,
    archive_name: &str,
    checksums_asset: &GitHubAsset,
    archive_asset: &GitHubAsset,
) -> Result<String, String> {
    let checksums_bytes =
        read_bounded_regular_file(checksums_path, MAX_CHECKSUMS_BYTES, "downloaded SHA256SUMS")?;
    if let Some(api_digest) = checksums_asset.digest.as_deref() {
        let expected_api = parse_api_sha256_digest(api_digest)?;
        let actual_sums_sha = hex_sha256(&checksums_bytes);
        if actual_sums_sha != expected_api {
            return Err(format!(
                "SHA256SUMS digest mismatch against GitHub release metadata: expected {expected_api}, got {actual_sums_sha}"
            ));
        }
    }
    let checksums_text = std::str::from_utf8(&checksums_bytes)
        .map_err(|_| "downloaded SHA256SUMS is not valid UTF-8".to_owned())?;
    let map = parse_sha256sums(checksums_text)?;
    let expected_sha = map
        .get(archive_name)
        .ok_or_else(|| format!("SHA256SUMS does not contain an entry for {archive_name}"))?;

    let archive_bytes = read_bounded_regular_file(
        archive_path,
        MAX_ARCHIVE_BYTES,
        "downloaded release archive",
    )?;
    let actual_sha = hex_sha256(&archive_bytes);
    if &actual_sha != expected_sha {
        return Err(format!(
            "SHA-256 mismatch for {archive_name}: expected {expected_sha} from SHA256SUMS, got {actual_sha}"
        ));
    }
    if let Some(api_digest) = archive_asset.digest.as_deref() {
        let expected_api = parse_api_sha256_digest(api_digest)?;
        if actual_sha != expected_api {
            return Err(format!(
                "SHA-256 mismatch for {archive_name} against GitHub release metadata: expected {expected_api}, got {actual_sha}"
            ));
        }
    }
    Ok(actual_sha)
}

fn extract_and_validate_bundle(
    archive_path: &Path,
    extracted_dir: &Path,
    target: TargetPlatform,
    version: &SemVer,
    expected_sha256: &str,
) -> Result<PathBuf, String> {
    let (policy, options) = match target {
        TargetPlatform::WindowsX86_64Msvc => (Policy::default_v1(), ApplyOptions::new()),
        TargetPlatform::LinuxX86_64Gnu => (
            Policy::default_v7(),
            ApplyOptions::new().with_tar_gzip_interpretation_profile(
                TarGzipInterpretationProfile::GnuLongNamePortableV1,
            ),
        ),
        TargetPlatform::MacosAarch64 => (
            Policy::default_v7(),
            ApplyOptions::new()
                .with_tar_gzip_interpretation_profile(TarGzipInterpretationProfile::PaxPortableV1),
        ),
    };
    let outcome = apply_with_options(
        Request {
            source: Source::Path(archive_path),
            policy: &policy,
            dest: Some(extracted_dir),
        },
        &options,
    );
    if outcome.cli_exit_code() != 0 || !outcome.view.wrote {
        let first_finding = outcome
            .view
            .findings
            .first()
            .map(|finding| format!("{}: {}", finding.code.as_str(), finding.detail))
            .unwrap_or_else(|| "materialization did not commit".to_owned());
        return Err(format!(
            "verified release archive failed safe extraction: {first_finding}"
        ));
    }
    if outcome.receipt.source.sha256() != Some(expected_sha256) {
        return Err(format!(
            "extracted release archive source digest {:?} does not match authenticated SHA-256 {expected_sha256}",
            outcome.receipt.source.sha256()
        ));
    }

    let archive_base = target.archive_base(version);
    let top_entries: Vec<PathBuf> = fs::read_dir(extracted_dir)
        .map_err(|error| format!("could not inspect extracted archive root: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("could not read extracted archive root: {error}"))?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    if top_entries.len() != 1
        || top_entries[0].file_name().and_then(|name| name.to_str()) != Some(archive_base.as_str())
    {
        return Err(format!(
            "extracted archive did not contain the single expected root directory {archive_base}"
        ));
    }
    let bundle_root = top_entries[0].clone();
    let root_meta = fs::symlink_metadata(&bundle_root)
        .map_err(|error| format!("could not inspect extracted bundle root: {error}"))?;
    if !root_meta.file_type().is_dir() {
        return Err(format!(
            "extracted bundle root {archive_base} is not a directory"
        ));
    }

    let mut actual_files = BTreeSet::new();
    collect_relative_files(&bundle_root, &bundle_root, &mut actual_files)?;
    let expected_files: BTreeSet<String> = target
        .expected_bundle_files()
        .into_iter()
        .map(str::to_owned)
        .collect();
    if actual_files != expected_files {
        return Err(format!(
            "extracted release bundle files do not match the expected contract (expected {:?}, found {:?})",
            expected_files, actual_files
        ));
    }

    for required_non_empty in [target.cli_binary_name(), target.verifier_binary_name()] {
        let path = bundle_root.join(required_non_empty);
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| format!("missing extracted binary {required_non_empty}: {error}"))?;
        if !meta.file_type().is_file() || meta.len() == 0 {
            return Err(format!("extracted binary {required_non_empty} is empty"));
        }
    }

    if target.has_linux_worker() {
        validate_linux_worker_bundle(&bundle_root, version)?;
    }

    #[cfg(unix)]
    apply_unix_bundle_permissions(&bundle_root, target)?;

    Ok(bundle_root)
}

fn collect_relative_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    for entry in fs::read_dir(dir)
        .map_err(|error| format!("could not inspect extracted directory: {error}"))?
    {
        let entry =
            entry.map_err(|error| format!("could not read extracted directory entry: {error}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| format!("could not stat extracted path: {error}"))?;
        if meta.file_type().is_symlink() {
            return Err("extracted release archive contains a symlink".to_owned());
        }
        if meta.file_type().is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| "extracted path escaped bundle root".to_owned())?;
            let mut normalized = Vec::new();
            for component in rel.components() {
                let text = component
                    .as_os_str()
                    .to_str()
                    .ok_or_else(|| "extracted path is not valid UTF-8".to_owned())?;
                normalized.push(text);
            }
            out.insert(normalized.join("/"));
        } else {
            return Err("extracted release archive contains an unsupported file type".to_owned());
        }
    }
    Ok(())
}

fn validate_linux_worker_bundle(bundle_root: &Path, version: &SemVer) -> Result<(), String> {
    let manifest_path = bundle_root.join("libexec/sealr/sealr-worker.manifest");
    let worker_path = bundle_root.join("libexec/sealr/sealr-worker");
    let manifest_bytes = read_bounded_regular_file(
        &manifest_path,
        MAX_MANIFEST_BYTES,
        "extracted sealr-worker.manifest",
    )?;
    let manifest: WorkerArtifactManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| format!("invalid sealr-worker.manifest JSON: {error}"))?;
    if manifest.schema != "sealr.worker-artifact.v1" {
        return Err(format!(
            "unexpected sealr-worker.manifest schema: {}",
            sanitize_diagnostic(&manifest.schema)
        ));
    }
    if manifest.release_version != version.to_string() {
        return Err(format!(
            "sealr-worker.manifest version {} does not match release {}",
            sanitize_diagnostic(&manifest.release_version),
            version
        ));
    }
    if manifest.target != LINUX_HELPER_TARGET {
        return Err(format!(
            "unexpected sealr-worker.manifest target: {}",
            sanitize_diagnostic(&manifest.target)
        ));
    }
    if manifest.bootstrap_abi != LINUX_HELPER_BOOTSTRAP_ABI {
        return Err(format!(
            "unexpected sealr-worker.manifest bootstrap_abi: {}",
            manifest.bootstrap_abi
        ));
    }
    if !is_sha256_hex(&manifest.sha256) {
        return Err("sealr-worker.manifest sha256 is malformed".to_owned());
    }
    let worker_bytes =
        read_bounded_regular_file(&worker_path, MAX_HELPER_BYTES, "extracted sealr-worker")?;
    if worker_bytes.len() as u64 != manifest.byte_len {
        return Err(format!(
            "sealr-worker byte length {} disagrees with manifest {}",
            worker_bytes.len(),
            manifest.byte_len
        ));
    }
    let actual_worker_sha = hex_sha256(&worker_bytes);
    if actual_worker_sha != manifest.sha256 {
        return Err(format!(
            "sealr-worker SHA-256 mismatch against sealr-worker.manifest: expected {}, got {actual_worker_sha}",
            manifest.sha256
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn apply_unix_bundle_permissions(bundle_root: &Path, target: TargetPlatform) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let set_mode = |path: &Path, mode: u32| -> Result<(), String> {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("could not set mode {mode:o} on {}: {error}", path.display()))
    };

    for rel in target.expected_bundle_files() {
        let mode = if rel == target.cli_binary_name()
            || rel == target.verifier_binary_name()
            || rel == "libexec/sealr/sealr-worker"
        {
            0o755
        } else {
            0o644
        };
        set_mode(&bundle_root.join(rel), mode)?;
    }
    if target.has_linux_worker() {
        set_mode(&bundle_root.join("libexec"), 0o755)?;
        set_mode(&bundle_root.join("libexec/sealr"), 0o755)?;
    }
    Ok(())
}

/// Replace all files in `bundle_root` from `extracted_bundle` using same-volume
/// staging and rollback if any swap step fails.
pub fn replace_bundle_safely(
    extracted_bundle: &Path,
    bundle_root: &Path,
    target: TargetPlatform,
) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        // Best-effort cleanup of a stale previous Windows self-update artifact.
        let stale_old = bundle_root.join("sealr.exe.old");
        if stale_old.exists() {
            let _ = fs::remove_file(&stale_old);
        }
    }

    let stage_dir = TempDirGuard::create(bundle_root, ".sealr-update-stage").map_err(|error| {
        format!(
            "could not create same-volume staging directory in {}: {error}",
            bundle_root.display()
        )
    })?;
    let backup_dir =
        TempDirGuard::create(bundle_root, ".sealr-update-backup").map_err(|error| {
            format!(
                "could not create same-volume backup directory in {}: {error}",
                bundle_root.display()
            )
        })?;

    let expected_files = target.expected_bundle_files();
    for rel in &expected_files {
        let src = extracted_bundle.join(rel);
        let dst = stage_dir.path().join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("could not create staging parent directory: {error}"))?;
        }
        fs::copy(&src, &dst)
            .map_err(|error| format!("could not stage {rel} for installation: {error}"))?;
        #[cfg(unix)]
        {
            let perms = fs::metadata(&src)
                .map_err(|error| format!("could not read permissions for {rel}: {error}"))?
                .permissions();
            fs::set_permissions(&dst, perms)
                .map_err(|error| format!("could not apply permissions to staged {rel}: {error}"))?;
        }
    }

    let mut swapped: Vec<(&str, bool)> = Vec::with_capacity(expected_files.len());
    for rel in &expected_files {
        let live_path = bundle_root.join(rel);
        let staged_path = stage_dir.path().join(rel);
        let backup_path = backup_dir.path().join(rel);

        if let Some(parent) = live_path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            rollback_swapped(bundle_root, backup_dir.path(), &swapped);
            return Err(format!(
                "could not prepare target directory for {rel} (rolled back): {error}"
            ));
        }
        if let Some(parent) = backup_path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            rollback_swapped(bundle_root, backup_dir.path(), &swapped);
            return Err(format!(
                "could not prepare backup directory for {rel} (rolled back): {error}"
            ));
        }

        let had_original = fs::symlink_metadata(&live_path).is_ok();
        if had_original && let Err(error) = fs::rename(&live_path, &backup_path) {
            rollback_swapped(bundle_root, backup_dir.path(), &swapped);
            return Err(format!(
                "could not move existing {rel} to backup (rolled back): {error}"
            ));
        }

        if let Err(error) = fs::rename(&staged_path, &live_path) {
            if had_original {
                let _ = fs::rename(&backup_path, &live_path);
            }
            rollback_swapped(bundle_root, backup_dir.path(), &swapped);
            return Err(format!(
                "could not move new {rel} into place (rolled back): {error}"
            ));
        }
        swapped.push((rel, had_original));
    }

    #[cfg(unix)]
    if target.has_linux_worker() {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(
            bundle_root.join("libexec"),
            fs::Permissions::from_mode(0o755),
        );
        let _ = fs::set_permissions(
            bundle_root.join("libexec/sealr"),
            fs::Permissions::from_mode(0o755),
        );
    }

    // Remove staging directory first; it is now empty except for subdirs.
    drop(stage_dir);

    // Clean up backup directory. On Windows, if the running sealr.exe is locked
    // while this process exits, move only the locked binary to sealr.exe.old so
    // the backup directory itself is removed cleanly.
    #[cfg(windows)]
    let windows_old_note = {
        let backup_exe = backup_dir.path().join(target.cli_binary_name());
        if backup_exe.exists() && fs::remove_file(&backup_exe).is_err() {
            let old_path = bundle_root.join("sealr.exe.old");
            let _ = fs::remove_file(&old_path);
            if fs::rename(&backup_exe, &old_path).is_ok() {
                Some(
                    "previous Windows executable was moved to sealr.exe.old while this process exits; it can be removed once exit completes"
                        .to_owned(),
                )
            } else {
                None
            }
        } else {
            None
        }
    };
    #[cfg(not(windows))]
    let windows_old_note: Option<String> = None;
    let _ = fs::remove_dir_all(backup_dir.path());
    drop(backup_dir);

    Ok(windows_old_note)
}

fn rollback_swapped(bundle_root: &Path, backup_dir: &Path, swapped: &[(&str, bool)]) {
    for &(rel, had_original) in swapped.iter().rev() {
        let live_path = bundle_root.join(rel);
        let backup_path = backup_dir.join(rel);
        let _ = fs::remove_file(&live_path);
        if had_original {
            let _ = fs::rename(&backup_path, &live_path);
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(parent: &Path, prefix: &str) -> io::Result<Self> {
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let candidate = parent.join(format!("{prefix}-{pid}-{nanos:x}-{seq}"));
            #[cfg(unix)]
            let created = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&candidate)
            };
            #[cfg(not(unix))]
            let created = fs::create_dir(&candidate);
            match created {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique temporary directory",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn format_release_metadata_lines(selected: &SelectedRelease, ctx: &UpdateContext) -> String {
    let channel = if selected.prerelease {
        "prerelease (preview; not a stable 1.0 release)"
    } else {
        "stable"
    };
    format!(
        "Current version: {}{}\nLatest published immutable release: {}\nChannel: {channel}\nInstall layout: {} ({})\nRelease notes: {}\n",
        ctx.current_version,
        if ctx.current_version.is_prerelease() {
            " (prerelease)"
        } else {
            ""
        },
        selected.tag,
        ctx.layout.kind_str(),
        ctx.layout.display_path().display(),
        selected.release_url,
    )
}

fn format_source_rebuild_instructions(
    workspace_root: Option<&Path>,
    selected: &SelectedRelease,
) -> String {
    let dir_line = workspace_root
        .map(|root| format!("  cd {}\n", root.display()))
        .unwrap_or_default();
    format!(
        "Rebuild from source instead of running in-place native update:\n{dir_line}  git fetch --tags origin\n  git checkout {}\n  cargo build --locked --release -p sealr-cli\n",
        selected.tag
    )
}

fn format_standalone_guidance(selected: &SelectedRelease) -> String {
    format!(
        "This copy of sealr is not inside a packaged native release directory.\nDownload and verify {} manually using {RELEASE_VERIFICATION_URL},\nor rebuild from source with cargo build --locked --release -p sealr-cli.\n",
        selected.tag
    )
}

fn build_confirmation_prompt(
    selected: &SelectedRelease,
    current: &SemVer,
    archive_name: &str,
    bundle_root: &Path,
) -> String {
    let channel_notice = if selected.prerelease {
        "Channel: prerelease (preview; not a stable 1.0 release)\n"
    } else {
        "Channel: stable\n"
    };
    format!(
        "Update summary:\n  Current version: {current}\n  Target release:  {}\n  {channel_notice}  Release notes:   {}\n  Official asset:  {archive_name}\n  Install path:    {}\n  Trust checks:    immutable release, SHA256SUMS, GitHub build provenance\nProceed with verified update? [y/N]: ",
        selected.tag,
        selected.release_url,
        bundle_root.display()
    )
}

fn format_manual_verification_steps(tag: &str, archive_name: &str, commit_sha: &str) -> String {
    format!(
        "Manual verification path ({RELEASE_VERIFICATION_URL}):\n  1. Download SHA256SUMS and {archive_name} from {RELEASES_URL}/tag/{tag}\n  2. Verify the SHA-256 digest against SHA256SUMS\n  3. Verify build provenance with GitHub CLI:\n     gh attestation verify {archive_name} \\\n       --repo {REPOSITORY} \\\n       --signer-workflow {SIGNER_WORKFLOW} \\\n       --source-digest {commit_sha} \\\n       --source-ref refs/tags/{tag} \\\n       --signer-digest {commit_sha} \\\n       --deny-self-hosted-runners\n  4. Verify the immutable release record:\n     gh release verify {tag} --repo {REPOSITORY}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_COMMIT: &str = "3eefa1b02ffe30960c33075b5a95a591b71576a2";

    fn temp_test_dir(label: &str) -> TempDirGuard {
        let base = std::env::temp_dir();
        TempDirGuard::create(&base, &format!("sealr-upd-unit-{label}"))
            .expect("unit test temp dir should be creatable")
    }

    fn test_target() -> TargetPlatform {
        TargetPlatform::current().unwrap_or(TargetPlatform::LinuxX86_64Gnu)
    }

    fn write_octal(field: &mut [u8], value: u64) {
        field.fill(b'0');
        let octal = format!("{value:o}");
        let digits = field.len() - 1;
        field[digits - octal.len()..digits].copy_from_slice(octal.as_bytes());
        field[digits] = 0;
    }

    fn make_tar_header(name: &str, size: u64, typeflag: u8, gnu_magic: bool) -> [u8; 512] {
        let mut header = [0_u8; 512];
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() <= 100);
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        write_octal(
            &mut header[100..108],
            if typeflag == b'5' { 0o755 } else { 0o644 },
        );
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], size);
        write_octal(&mut header[136..148], 0);
        header[148..156].fill(b' ');
        header[156] = typeflag;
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

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut archive = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let local_offset = archive.len() as u32;
            let crc = crc32(data);
            let len = data.len() as u32;
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len() as u16;

            // Local file header
            archive.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
            archive.extend_from_slice(&20_u16.to_le_bytes());
            archive.extend_from_slice(&0_u16.to_le_bytes());
            archive.extend_from_slice(&0_u16.to_le_bytes()); // store
            archive.extend_from_slice(&0_u16.to_le_bytes());
            archive.extend_from_slice(&0_u16.to_le_bytes());
            archive.extend_from_slice(&crc.to_le_bytes());
            archive.extend_from_slice(&len.to_le_bytes());
            archive.extend_from_slice(&len.to_le_bytes());
            archive.extend_from_slice(&name_len.to_le_bytes());
            archive.extend_from_slice(&0_u16.to_le_bytes());
            archive.extend_from_slice(name_bytes);
            archive.extend_from_slice(data);

            // Central directory header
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

        // End of central directory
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

    fn build_release_archive(target: TargetPlatform, version: &SemVer, marker: &str) -> Vec<u8> {
        let root = target.archive_base(version);
        let cli_bytes = format!("sealr-bin-{marker}").into_bytes();
        let verifier_bytes = format!("verifier-bin-{marker}").into_bytes();
        let worker_bytes = format!("worker-bin-{marker}").into_bytes();
        let manifest_json = serde_json::json!({
            "schema": "sealr.worker-artifact.v1",
            "release_version": version.to_string(),
            "target": LINUX_HELPER_TARGET,
            "bootstrap_abi": LINUX_HELPER_BOOTSTRAP_ABI,
            "byte_len": worker_bytes.len(),
            "sha256": hex_sha256(&worker_bytes),
        })
        .to_string()
            + "\n";
        let manifest_bytes = manifest_json.into_bytes();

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
            (format!("{root}/{}", target.cli_binary_name()), cli_bytes),
            (
                format!("{root}/{}", target.verifier_binary_name()),
                verifier_bytes,
            ),
        ];
        if target.has_linux_worker() {
            files.push((format!("{root}/libexec/sealr/sealr-worker"), worker_bytes));
            files.push((
                format!("{root}/libexec/sealr/sealr-worker.manifest"),
                manifest_bytes,
            ));
        }

        match target {
            TargetPlatform::WindowsX86_64Msvc => {
                let refs: Vec<(&str, &[u8])> = files
                    .iter()
                    .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
                    .collect();
                build_stored_zip(&refs)
            }
            TargetPlatform::LinuxX86_64Gnu | TargetPlatform::MacosAarch64 => {
                let gnu_magic = target == TargetPlatform::LinuxX86_64Gnu;
                let mut tar = Vec::new();
                for (path, data) in &files {
                    let header = make_tar_header(path, data.len() as u64, b'0', gnu_magic);
                    tar.extend_from_slice(&header);
                    tar.extend_from_slice(data);
                    tar.resize(tar.len().next_multiple_of(512), 0);
                }
                tar.resize(tar.len() + 1024, 0);
                build_stored_gzip(&tar)
            }
        }
    }

    fn seed_native_bundle(dir: &Path, target: TargetPlatform, marker: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join(target.cli_binary_name()),
            format!("sentinel-cli-{marker}"),
        )
        .unwrap();
        fs::write(
            dir.join(target.verifier_binary_name()),
            format!("sentinel-verifier-{marker}"),
        )
        .unwrap();
        fs::write(dir.join("README.md"), format!("sentinel-readme-{marker}")).unwrap();
        fs::write(
            dir.join("CHANGELOG.md"),
            format!("sentinel-changelog-{marker}"),
        )
        .unwrap();
        fs::write(dir.join("LICENSE"), "sentinel-license").unwrap();
        fs::write(dir.join("THIRD_PARTY_LICENSES.txt"), "sentinel-third-party").unwrap();
        if target.has_linux_worker() {
            let helper_dir = dir.join("libexec/sealr");
            fs::create_dir_all(&helper_dir).unwrap();
            fs::write(
                helper_dir.join("sealr-worker"),
                format!("sentinel-worker-{marker}"),
            )
            .unwrap();
            fs::write(
                helper_dir.join("sealr-worker.manifest"),
                "sentinel-manifest",
            )
            .unwrap();
        }
    }

    struct MockBackend {
        releases: Result<Vec<GitHubRelease>, String>,
        commit: Result<String, String>,
        downloads: BTreeMap<String, Vec<u8>>,
        provenance: Result<(), ProvenanceError>,
        download_calls: AtomicU64,
        provenance_calls: AtomicU64,
    }

    impl MockBackend {
        fn new(
            releases: Vec<GitHubRelease>,
            downloads: BTreeMap<String, Vec<u8>>,
            provenance: Result<(), ProvenanceError>,
        ) -> Self {
            Self {
                releases: Ok(releases),
                commit: Ok(VALID_COMMIT.to_owned()),
                downloads,
                provenance,
                download_calls: AtomicU64::new(0),
                provenance_calls: AtomicU64::new(0),
            }
        }
    }

    impl UpdateBackend for MockBackend {
        fn list_releases(&self) -> Result<Vec<GitHubRelease>, String> {
            self.releases.clone()
        }

        fn resolve_tag_commit(&self, _tag: &str) -> Result<String, String> {
            self.commit.clone()
        }

        fn download_asset(
            &self,
            _tag: &str,
            asset_name: &str,
            dest_dir: &Path,
        ) -> Result<(), String> {
            self.download_calls.fetch_add(1, AtomicOrdering::Relaxed);
            let bytes = self
                .downloads
                .get(asset_name)
                .ok_or_else(|| format!("missing mock asset {asset_name}"))?;
            fs::write(dest_dir.join(asset_name), bytes)
                .map_err(|error| format!("mock write failed: {error}"))
        }

        fn verify_provenance(
            &self,
            _archive_path: &Path,
            _tag: &str,
            _commit_sha: &str,
        ) -> Result<(), ProvenanceError> {
            self.provenance_calls.fetch_add(1, AtomicOrdering::Relaxed);
            self.provenance.clone()
        }
    }

    struct FixedPrompter(ConfirmDecision, u32);

    impl Prompter for FixedPrompter {
        fn confirm(&mut self, _prompt_text: &str) -> io::Result<ConfirmDecision> {
            self.1 += 1;
            Ok(self.0)
        }
    }

    fn make_release(
        tag: &str,
        draft: bool,
        prerelease: bool,
        immutable: bool,
        archive_name: &str,
        archive_bytes: &[u8],
        checksums_bytes: &[u8],
    ) -> GitHubRelease {
        GitHubRelease {
            tag_name: tag.to_owned(),
            draft,
            prerelease,
            immutable,
            assets: vec![
                GitHubAsset {
                    name: archive_name.to_owned(),
                    size: archive_bytes.len() as u64,
                    state: Some("uploaded".to_owned()),
                    digest: Some(format!("sha256:{}", hex_sha256(archive_bytes))),
                },
                GitHubAsset {
                    name: "SHA256SUMS".to_owned(),
                    size: checksums_bytes.len() as u64,
                    state: Some("uploaded".to_owned()),
                    digest: Some(format!("sha256:{}", hex_sha256(checksums_bytes))),
                },
            ],
        }
    }

    fn default_args(check: bool, yes: bool, no_input: bool) -> UpdateArgs {
        UpdateArgs {
            check,
            yes,
            no_input,
            json: false,
            color: ColorChoice::Never,
        }
    }

    #[test]
    fn semver_ordering_handles_numeric_prereleases_and_stable() {
        let a2 = SemVer::parse("0.1.0-alpha.2").unwrap();
        let a10 = SemVer::parse("0.1.0-alpha.10").unwrap();
        let a19 = SemVer::parse("0.1.0-alpha.19").unwrap();
        let a20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let stable01 = SemVer::parse("0.1.0").unwrap();
        let stable10 = SemVer::parse("1.0.0").unwrap();
        assert!(a2 < a10);
        assert!(a10 < a19);
        assert!(a19 < a20);
        assert!(a20 < stable01);
        assert!(stable01 < stable10);
        assert!(a19.is_prerelease());
        assert!(!stable01.is_prerelease());
        assert!(SemVer::parse_tag("0.1.0").is_err());
        assert!(SemVer::parse_tag("v01.0.0").is_err());
        assert!(SemVer::parse_tag("v0.1.0-alpha.01").is_err());
        assert!(SemVer::parse_tag("v0.1.0/../evil").is_err());
    }

    #[test]
    fn sha256sums_parser_rejects_malformed_and_duplicate_entries() {
        let valid_hash = "a".repeat(64);
        let parsed = parse_sha256sums(&format!(
            "{valid_hash}  sealr-0.1.0-alpha.20-x86_64-pc-windows-msvc.zip\n"
        ))
        .unwrap();
        assert_eq!(
            parsed
                .get("sealr-0.1.0-alpha.20-x86_64-pc-windows-msvc.zip")
                .map(String::as_str),
            Some(valid_hash.as_str())
        );
        assert!(parse_sha256sums("").is_err());
        assert!(parse_sha256sums(&format!("{valid_hash} single-space.zip\n")).is_err());
        assert!(parse_sha256sums(&format!("{valid_hash}  ../escape.zip\n")).is_err());
        assert!(
            parse_sha256sums(&format!("{valid_hash}  dup.zip\n{valid_hash}  dup.zip\n")).is_err()
        );
    }

    #[test]
    fn already_current_exits_zero_and_touches_nothing() {
        let temp = temp_test_dir("current");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let v19 = SemVer::parse("0.1.0-alpha.19").unwrap();
        let archive_name = target.archive_name(&v19);
        let archive = build_release_archive(target, &v19, "v19");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.19",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: v19,
            target: Some(target),
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };
        let mut prompter = FixedPrompter(ConfirmDecision::Declined, 0);
        let exec = execute_update(
            &default_args(false, false, false),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(exec.exit_code, 0);
        assert_eq!(exec.result.status, "up-to-date");
        assert!(!exec.result.authenticated_install);
        assert!(!exec.result.archive_admission_receipt);
        assert_eq!(backend.download_calls.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(prompter.1, 0);
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );
    }

    #[test]
    fn check_only_reports_prerelease_and_url_without_downloading() {
        let temp = temp_test_dir("check-only");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
            target: Some(target),
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };
        let mut prompter = FixedPrompter(ConfirmDecision::Declined, 0);
        let exec = execute_update(
            &default_args(true, false, true),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(exec.exit_code, 0);
        assert_eq!(exec.result.status, "update-available");
        assert!(!exec.result.authenticated_install);
        assert!(exec.human_stdout.contains("0.1.0-alpha.19"));
        assert!(exec.human_stdout.contains("v0.1.0-alpha.20"));
        assert!(exec.human_stdout.contains("prerelease (preview"));
        assert!(
            exec.human_stdout
                .contains("https://github.com/blisspixel/sealr/releases/tag/v0.1.0-alpha.20")
        );
        assert!(
            exec.human_stdout
                .contains("not an archive-admission receipt")
        );
        assert_eq!(backend.download_calls.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );
    }

    #[test]
    fn host_without_a_published_archive_is_refused_unchanged() {
        let temp = temp_test_dir("no-archive");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
            target: None,
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };
        let mut prompter = FixedPrompter(ConfirmDecision::Declined, 0);
        let exec = execute_update(
            &default_args(false, true, true),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(exec.exit_code, 1);
        assert_eq!(exec.result.status, "refused");
        assert!(
            exec.result
                .detail
                .contains("no official native release archive")
        );
        assert_eq!(backend.download_calls.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );
    }

    #[test]
    fn non_immutable_and_draft_only_releases_are_refused() {
        let temp = temp_test_dir("non-immutable");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();

        // Non-immutable published release must be refused.
        let non_immutable = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                false,
                true,
                false,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
            target: Some(target),
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };
        let mut prompter = FixedPrompter(ConfirmDecision::Confirmed, 0);
        let exec = execute_update(
            &default_args(false, true, false),
            &ctx,
            &non_immutable,
            &mut prompter,
            false,
        );
        assert_eq!(exec.exit_code, 1);
        assert_eq!(exec.result.status, "refused");
        assert!(exec.human_stderr.contains("not marked immutable"));
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );

        // Draft-only releases must be refused.
        let draft_only = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                true,
                true,
                false,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let exec_draft = execute_update(
            &default_args(true, false, false),
            &ctx,
            &draft_only,
            &mut prompter,
            false,
        );
        assert_eq!(exec_draft.exit_code, 1);
        assert_eq!(exec_draft.result.status, "refused");
        assert!(
            exec_draft
                .human_stderr
                .contains("no published immutable release")
        );
    }

    #[test]
    fn downgrade_is_refused_and_leaves_install_untouched() {
        let temp = temp_test_dir("downgrade");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v20");

        let v19 = SemVer::parse("0.1.0-alpha.19").unwrap();
        let archive_name = target.archive_name(&v19);
        let archive = build_release_archive(target, &v19, "v19");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.19",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.20").unwrap(),
            target: Some(target),
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };
        let mut prompter = FixedPrompter(ConfirmDecision::Confirmed, 0);
        let exec = execute_update(
            &default_args(false, true, false),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(exec.exit_code, 1);
        assert_eq!(exec.result.status, "refused");
        assert!(exec.human_stderr.contains("refusing downgrade"));
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v20"
        );
    }

    #[test]
    fn verified_release_installs_cleanly_into_bundle() {
        let temp = temp_test_dir("install-ok");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let mut downloads = BTreeMap::new();
        downloads.insert(archive_name.clone(), archive.clone());
        downloads.insert("SHA256SUMS".to_owned(), sums.clone());
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            downloads,
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
            target: Some(target),
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };
        let mut prompter = FixedPrompter(ConfirmDecision::Confirmed, 0);
        let exec = execute_update(
            &default_args(false, false, false),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(exec.exit_code, 0, "stderr={}", exec.human_stderr);
        assert_eq!(exec.result.status, "installed");
        assert!(exec.result.authenticated_install);
        assert!(!exec.result.archive_admission_receipt);
        assert_eq!(exec.result.verification.checksum_sha256, "verified");
        assert_eq!(exec.result.verification.build_provenance, "verified");
        assert_eq!(prompter.1, 1);
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sealr-bin-v20"
        );
        assert_eq!(
            fs::read_to_string(bundle.join(target.verifier_binary_name())).unwrap(),
            "verifier-bin-v20"
        );
        assert_eq!(
            fs::read_to_string(bundle.join("README.md")).unwrap(),
            "readme v20\n"
        );
        if target.has_linux_worker() {
            assert_eq!(
                fs::read_to_string(bundle.join("libexec/sealr/sealr-worker")).unwrap(),
                "worker-bin-v20"
            );
        }
        // Verify no stray staging, backup, or log files remain.
        let entries: Vec<String> = fs::read_dir(&bundle)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries
                .iter()
                .all(|name| !name.starts_with(".sealr-update-") && !name.ends_with(".log")),
            "unexpected leftover files in bundle: {entries:?}"
        );
    }

    #[test]
    fn checksum_match_with_unavailable_or_invalid_provenance_refuses_and_keeps_sentinel() {
        let temp = temp_test_dir("provenance-refusal");
        let target = test_target();
        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();

        for (label, prov_err, expected_status, expected_phrase) in [
            (
                "unavailable",
                ProvenanceError::Unavailable("gh CLI is unavailable offline".to_owned()),
                "unavailable",
                "SHA-256 checksum verified, but build provenance verification is unavailable",
            ),
            (
                "invalid",
                ProvenanceError::Invalid("signer workflow mismatch".to_owned()),
                "invalid",
                "SHA-256 checksum verified, but build provenance verification failed",
            ),
        ] {
            let bundle = temp.path().join(format!("bundle-{label}"));
            seed_native_bundle(&bundle, target, "v19");
            let mut downloads = BTreeMap::new();
            downloads.insert(archive_name.clone(), archive.clone());
            downloads.insert("SHA256SUMS".to_owned(), sums.clone());
            let backend = MockBackend::new(
                vec![make_release(
                    "v0.1.0-alpha.20",
                    false,
                    true,
                    true,
                    &archive_name,
                    &archive,
                    &sums,
                )],
                downloads,
                Err(prov_err),
            );
            let ctx = UpdateContext {
                current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
                target: Some(target),
                layout: InstallLayout::NativeBundle {
                    root: bundle.clone(),
                },
                temp_parent: temp.path().to_path_buf(),
            };
            let mut prompter = FixedPrompter(ConfirmDecision::Confirmed, 0);
            let exec = execute_update(
                &default_args(false, true, false),
                &ctx,
                &backend,
                &mut prompter,
                false,
            );
            assert_eq!(exec.exit_code, 1, "{label}");
            assert_eq!(exec.result.status, "refused", "{label}");
            assert!(!exec.result.authenticated_install, "{label}");
            assert_eq!(
                exec.result.verification.checksum_sha256, "verified",
                "{label}"
            );
            assert_eq!(
                exec.result.verification.build_provenance, expected_status,
                "{label}"
            );
            assert!(
                exec.human_stderr.contains(expected_phrase),
                "{label}: {}",
                exec.human_stderr
            );
            assert!(
                exec.human_stderr.contains("docs/release-verification.md"),
                "{label}: {}",
                exec.human_stderr
            );
            assert!(
                exec.human_stderr.contains("gh attestation verify"),
                "{label}: {}",
                exec.human_stderr
            );
            assert_eq!(
                fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
                "sentinel-cli-v19",
                "{label}: sentinel binary must remain untouched"
            );
        }
    }

    #[test]
    fn checksum_mismatch_refuses_before_provenance_and_keeps_sentinel() {
        let temp = temp_test_dir("checksum-mismatch");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let mut tampered = archive.clone();
        tampered[0] ^= 0xff;
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let mut downloads = BTreeMap::new();
        downloads.insert(archive_name.clone(), tampered);
        downloads.insert("SHA256SUMS".to_owned(), sums.clone());
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            downloads,
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
            target: Some(target),
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };
        let mut prompter = FixedPrompter(ConfirmDecision::Confirmed, 0);
        let exec = execute_update(
            &default_args(false, true, false),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(exec.exit_code, 1);
        assert_eq!(exec.result.status, "refused");
        assert_eq!(exec.result.verification.checksum_sha256, "failed");
        assert_eq!(exec.result.verification.build_provenance, "not-run");
        assert_eq!(backend.provenance_calls.load(AtomicOrdering::Relaxed), 0);
        assert!(exec.human_stderr.contains("SHA-256 mismatch"));
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );
    }

    #[test]
    fn cancelled_and_no_input_refuse_before_download_and_keep_sentinel() {
        let temp = temp_test_dir("cancel");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
            target: Some(target),
            layout: InstallLayout::NativeBundle {
                root: bundle.clone(),
            },
            temp_parent: temp.path().to_path_buf(),
        };

        let mut declined = FixedPrompter(ConfirmDecision::Declined, 0);
        let exec_declined = execute_update(
            &default_args(false, false, false),
            &ctx,
            &backend,
            &mut declined,
            false,
        );
        assert_eq!(exec_declined.exit_code, 1);
        assert_eq!(exec_declined.result.status, "cancelled");
        assert_eq!(backend.download_calls.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );

        let mut unused = FixedPrompter(ConfirmDecision::Confirmed, 0);
        let exec_no_input = execute_update(
            &default_args(false, false, true),
            &ctx,
            &backend,
            &mut unused,
            false,
        );
        assert_eq!(exec_no_input.exit_code, 1);
        assert_eq!(exec_no_input.result.status, "cancelled");
        assert_eq!(unused.1, 0);
        assert_eq!(backend.download_calls.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );
    }

    #[test]
    fn source_checkout_reports_rebuild_instructions_without_mutating() {
        let temp = temp_test_dir("source-checkout");
        let target = test_target();
        let repo = temp.path().join("repo");
        fs::create_dir_all(repo.join("target/debug")).unwrap();
        fs::write(repo.join("Cargo.toml"), "[workspace]\n").unwrap();
        let exe = repo.join("target/debug").join(target.cli_binary_name());
        fs::write(&exe, "source-binary").unwrap();

        let detected = detect_install_layout(&exe, Some(target));
        assert!(matches!(detected, InstallLayout::SourceCheckout { .. }));

        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let archive_name = target.archive_name(&v20);
        let archive = build_release_archive(target, &v20, "v20");
        let sums = format!("{}  {archive_name}\n", hex_sha256(&archive)).into_bytes();
        let backend = MockBackend::new(
            vec![make_release(
                "v0.1.0-alpha.20",
                false,
                true,
                true,
                &archive_name,
                &archive,
                &sums,
            )],
            BTreeMap::new(),
            Ok(()),
        );
        let ctx = UpdateContext {
            current_version: SemVer::parse("0.1.0-alpha.19").unwrap(),
            target: Some(target),
            layout: detected,
            temp_parent: temp.path().to_path_buf(),
        };

        let mut prompter = FixedPrompter(ConfirmDecision::Confirmed, 0);
        let check = execute_update(
            &default_args(true, false, false),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(check.exit_code, 0);
        assert!(
            check
                .human_stdout
                .contains("cargo build --locked --release -p sealr-cli")
        );
        assert!(check.human_stdout.contains("source-checkout"));

        let install = execute_update(
            &default_args(false, true, false),
            &ctx,
            &backend,
            &mut prompter,
            false,
        );
        assert_eq!(install.exit_code, 1);
        assert_eq!(install.result.status, "refused");
        assert!(
            install
                .human_stderr
                .contains("cargo build --locked --release -p sealr-cli")
        );
        assert_eq!(backend.download_calls.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(fs::read_to_string(&exe).unwrap(), "source-binary");
    }

    #[test]
    fn all_three_platform_release_archives_extract_and_validate() {
        let temp = temp_test_dir("all-platforms");
        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        for target in [
            TargetPlatform::LinuxX86_64Gnu,
            TargetPlatform::MacosAarch64,
            TargetPlatform::WindowsX86_64Msvc,
        ] {
            let archive_bytes = build_release_archive(target, &v20, target.triple());
            let expected_sha = hex_sha256(&archive_bytes);
            let archive_path = temp.path().join(target.archive_name(&v20));
            fs::write(&archive_path, &archive_bytes).unwrap();
            let extracted_dir = temp.path().join(format!("extracted-{}", target.triple()));
            let bundle_dir = extract_and_validate_bundle(
                &archive_path,
                &extracted_dir,
                target,
                &v20,
                &expected_sha,
            )
            .unwrap_or_else(|error| panic!("{} failed: {error}", target.triple()));
            assert_eq!(
                fs::read_to_string(bundle_dir.join(target.cli_binary_name())).unwrap(),
                format!("sealr-bin-{}", target.triple())
            );
            if target.has_linux_worker() {
                assert_eq!(
                    fs::read_to_string(bundle_dir.join("libexec/sealr/sealr-worker")).unwrap(),
                    format!("worker-bin-{}", target.triple())
                );
            }
        }
    }

    #[test]
    fn linux_worker_manifest_tampering_is_refused() {
        let temp = temp_test_dir("worker-tamper");
        let v20 = SemVer::parse("0.1.0-alpha.20").unwrap();
        let target = TargetPlatform::LinuxX86_64Gnu;
        let root = target.archive_base(&v20);
        let worker_bytes = b"worker-bytes".to_vec();
        let bad_manifest = serde_json::json!({
            "schema": "sealr.worker-artifact.v1",
            "release_version": v20.to_string(),
            "target": LINUX_HELPER_TARGET,
            "bootstrap_abi": LINUX_HELPER_BOOTSTRAP_ABI,
            "byte_len": worker_bytes.len(),
            "sha256": "0".repeat(64),
        })
        .to_string()
            + "\n";
        let files: Vec<(String, Vec<u8>)> = vec![
            (format!("{root}/CHANGELOG.md"), b"c\n".to_vec()),
            (format!("{root}/LICENSE"), b"l\n".to_vec()),
            (format!("{root}/README.md"), b"r\n".to_vec()),
            (format!("{root}/THIRD_PARTY_LICENSES.txt"), b"t\n".to_vec()),
            (format!("{root}/sealr"), b"cli".to_vec()),
            (format!("{root}/sealr-identity-verifier"), b"ver".to_vec()),
            (format!("{root}/libexec/sealr/sealr-worker"), worker_bytes),
            (
                format!("{root}/libexec/sealr/sealr-worker.manifest"),
                bad_manifest.into_bytes(),
            ),
        ];
        let mut tar = Vec::new();
        for (path, data) in &files {
            let header = make_tar_header(path, data.len() as u64, b'0', true);
            tar.extend_from_slice(&header);
            tar.extend_from_slice(data);
            tar.resize(tar.len().next_multiple_of(512), 0);
        }
        tar.resize(tar.len() + 1024, 0);
        let archive_bytes = build_stored_gzip(&tar);
        let archive_sha = hex_sha256(&archive_bytes);
        let archive_path = temp.path().join(target.archive_name(&v20));
        fs::write(&archive_path, &archive_bytes).unwrap();
        let err = extract_and_validate_bundle(
            &archive_path,
            &temp.path().join("extracted"),
            target,
            &v20,
            &archive_sha,
        )
        .unwrap_err();
        assert!(err.contains("sealr-worker SHA-256 mismatch"), "{err}");

        // Source-swap detection: even a structurally valid bundle is rejected if its
        // authenticated SHA-256 differs from what extract_and_validate_bundle reads.
        let valid_target = test_target();
        let valid_bytes = build_release_archive(valid_target, &v20, "swap-test");
        let valid_path = temp.path().join("swap-test-bundle.archive");
        fs::write(&valid_path, &valid_bytes).unwrap();
        let swap_err = extract_and_validate_bundle(
            &valid_path,
            &temp.path().join("extracted-swap"),
            valid_target,
            &v20,
            &"f".repeat(64),
        )
        .unwrap_err();
        assert!(
            swap_err.contains("does not match authenticated SHA-256"),
            "{swap_err}"
        );
    }

    #[test]
    fn swap_failure_rolls_back_all_previously_moved_files() {
        let temp = temp_test_dir("rollback");
        let target = test_target();
        let bundle = temp.path().join("bundle");
        seed_native_bundle(&bundle, target, "v19");

        let backup_dir = temp.path().join("sim-backup");
        fs::create_dir_all(&backup_dir).unwrap();
        fs::rename(bundle.join("CHANGELOG.md"), backup_dir.join("CHANGELOG.md")).unwrap();
        fs::write(bundle.join("CHANGELOG.md"), "new-v20-changelog").unwrap();
        fs::rename(bundle.join("README.md"), backup_dir.join("README.md")).unwrap();
        fs::write(bundle.join("README.md"), "new-v20-readme").unwrap();

        rollback_swapped(
            &bundle,
            &backup_dir,
            &[("CHANGELOG.md", true), ("README.md", true)],
        );
        assert_eq!(
            fs::read_to_string(bundle.join("CHANGELOG.md")).unwrap(),
            "sentinel-changelog-v19"
        );
        assert_eq!(
            fs::read_to_string(bundle.join("README.md")).unwrap(),
            "sentinel-readme-v19"
        );
        assert_eq!(
            fs::read_to_string(bundle.join(target.cli_binary_name())).unwrap(),
            "sentinel-cli-v19"
        );
    }

    #[test]
    fn paginated_releases_and_draft_skipping_work_together() {
        let json_pages = serde_json::json!([
            [
                {
                    "tag_name": "v0.1.0-alpha.21",
                    "draft": true,
                    "prerelease": true,
                    "immutable": false,
                    "assets": []
                },
                {
                    "tag_name": "v0.1.0-alpha.19",
                    "draft": false,
                    "prerelease": true,
                    "immutable": true,
                    "assets": []
                }
            ],
            [
                {
                    "tag_name": "v0.1.0-alpha.20",
                    "draft": false,
                    "prerelease": true,
                    "immutable": true,
                    "assets": []
                }
            ]
        ]);
        let bytes = serde_json::to_vec(&json_pages).unwrap();
        let parsed = parse_releases_json(&bytes).unwrap();
        assert_eq!(parsed.len(), 3);
        let selected = select_latest_published_release(&parsed).unwrap();
        assert_eq!(selected.tag, "v0.1.0-alpha.20");
        assert!(selected.prerelease);
        assert!(selected.immutable);
    }

    #[test]
    fn attestation_error_classification_separates_unavailable_missing_and_invalid() {
        assert!(matches!(
            classify_gh_attestation_error("unknown command \"attestation\" for \"gh\""),
            ProvenanceError::Unavailable(_)
        ));
        assert!(matches!(
            classify_gh_attestation_error(
                "To get started with GitHub CLI, please run: gh auth login"
            ),
            ProvenanceError::Unavailable(_)
        ));
        assert!(matches!(
            classify_gh_attestation_error("no attestations found for subject"),
            ProvenanceError::Missing(_)
        ));
        assert!(matches!(
            classify_gh_attestation_error("verification failed: signer workflow mismatch"),
            ProvenanceError::Invalid(_)
        ));
    }

    #[test]
    fn exit_status_and_gh_auth_failures_format_without_debug_option_or_raw_banner() {
        assert_eq!(format_exit_status(Some(4)), "exit 4");
        assert_eq!(format_exit_status(Some(1)), "exit 1");
        assert_eq!(format_exit_status(None), "terminated by signal");

        let auth_output = GhOutput {
            success: false,
            code: Some(4),
            stdout: Vec::new(),
            stderr: "To get started with GitHub CLI, please run:  gh auth login\nAlternatively, populate the GH_TOKEN environment variable with a GitHub API authentication token.\n".to_owned(),
        };
        let auth_msg =
            format_gh_command_failure("gh api release lookup", "release lookup", &auth_output);
        assert!(
            auth_msg.contains("needs a signed-in GitHub CLI"),
            "{auth_msg}"
        );
        assert!(auth_msg.contains("gh auth login"), "{auth_msg}");
        assert!(auth_msg.contains("GH_TOKEN"), "{auth_msg}");
        assert!(!auth_msg.contains("Some("), "{auth_msg}");
        assert!(
            !auth_msg.contains("To get started with GitHub CLI"),
            "{auth_msg}"
        );

        let auth_banner_exit1 = GhOutput {
            success: false,
            code: Some(1),
            stdout: Vec::new(),
            stderr: "You are not logged into any GitHub hosts. To log in, run: gh auth login"
                .to_owned(),
        };
        let banner_msg = format_gh_command_failure(
            "gh api release lookup",
            "release lookup",
            &auth_banner_exit1,
        );
        assert!(
            banner_msg.contains("needs a signed-in GitHub CLI"),
            "{banner_msg}"
        );
        assert!(!banner_msg.contains("Some("), "{banner_msg}");

        let err_output = GhOutput {
            success: false,
            code: Some(1),
            stdout: Vec::new(),
            stderr: "HTTP 502: Bad Gateway".to_owned(),
        };
        let err_msg =
            format_gh_command_failure("gh api release lookup", "release lookup", &err_output);
        assert_eq!(
            err_msg,
            "gh api release lookup failed (exit 1): HTTP 502: Bad Gateway"
        );
        assert!(!err_msg.contains("Some("), "{err_msg}");

        let signal_output = GhOutput {
            success: false,
            code: None,
            stdout: Vec::new(),
            stderr: String::new(),
        };
        let signal_msg =
            format_gh_command_failure("gh api release lookup", "release lookup", &signal_output);
        assert_eq!(
            signal_msg,
            "gh api release lookup failed (terminated by signal)"
        );
        assert!(!signal_msg.contains("None"), "{signal_msg}");
    }
}
