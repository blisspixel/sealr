//! Crash-state verification for ext4 snapshots recovered via `e2fsck` and `debugfs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scenario::ExpectedManifest;

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn unique_scratch_path(label: &str) -> PathBuf {
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("sealr-plr-{label}-{pid}-{seq}-{nanos}"))
}

pub const REPORT_SCHEMA: &str = "sealr.power-loss-replay.v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateClass {
    Absent,
    Complete,
    Partial { detail: String },
    FsckError { detail: String },
}

impl StateClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Complete => "complete",
            Self::Partial { .. } => "partial",
            Self::FsckError { .. } => "fsck-error",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Partial { detail } | Self::FsckError { detail } => Some(detail),
            Self::Absent | Self::Complete => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeOutcome {
    Absent,
    Complete,
    Partial(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateObservation {
    pub entry_index: u64,
    pub trigger: String,
    pub state_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub abandoned_stages: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub schema: String,
    pub scenario: String,
    pub durability: String,
    pub reported_durability: String,
    pub filesystem: String,
    pub mount_options: String,
    pub halt_mode: String,
    pub log_entries: u64,
    pub flush_boundaries_checked: u64,
    pub states_checked: u64,
    pub absent_states: u64,
    pub complete_states: u64,
    pub partial_states: u64,
    pub fsck_error_states: u64,
    pub abandoned_stage_states: u64,
    pub final_state_class: String,
    pub observations: Vec<StateObservation>,
}

pub fn verify_directory_tree(
    root: &Path,
    expected: &ExpectedManifest,
) -> Result<TreeOutcome, String> {
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(TreeOutcome::Absent),
        Err(error) => return Err(format!("stat destination root {}: {error}", root.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(TreeOutcome::Partial(
            "destination root is not a real directory".to_owned(),
        ));
    }

    let mut observed_files = BTreeMap::new();
    let mut observed_dirs = BTreeSet::new();
    collect_files(root, "", &mut observed_files, &mut observed_dirs)?;
    if let Some((path, problem)) = compare_files(&observed_files, &observed_dirs, expected) {
        return Ok(TreeOutcome::Partial(format!("{path}: {problem}")));
    }
    Ok(TreeOutcome::Complete)
}

#[derive(Debug)]
enum ObservedFile {
    Invalid(String),
    Regular { size: u64, sha256: String },
}

fn collect_files(
    dir: &Path,
    prefix: &str,
    out_files: &mut BTreeMap<String, ObservedFile>,
    out_dirs: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut names = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|error| format!("read recovered directory {}: {error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("read directory entry: {error}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "recovered directory entry is not valid UTF-8".to_owned())?;
        if name == "." || name == ".." {
            continue;
        }
        names.push(name);
    }
    names.sort();

    for name in names {
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let path = dir.join(&name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| format!("stat recovered entry {rel}: {error}"))?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            out_files.insert(
                rel,
                ObservedFile::Invalid("recovered symlink in destination tree".to_owned()),
            );
            continue;
        }
        if file_type.is_dir() {
            out_dirs.insert(rel.clone());
            collect_files(&path, &rel, out_files, out_dirs)?;
        } else if file_type.is_file() {
            let mut file =
                File::open(&path).map_err(|error| format!("open recovered file {rel}: {error}"))?;
            let (size, sha256) = hash_file(&mut file)?;
            out_files.insert(rel, ObservedFile::Regular { size, sha256 });
        } else {
            out_files.insert(
                rel,
                ObservedFile::Invalid("recovered special file in destination tree".to_owned()),
            );
        }
    }
    Ok(())
}

fn expected_directories(expected: &ExpectedManifest) -> BTreeSet<String> {
    let mut expected_dirs = BTreeSet::new();
    for path in expected.members.keys() {
        let mut cursor = path.as_str();
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            if !expected_dirs.insert(parent.to_owned()) {
                break;
            }
            cursor = parent;
        }
    }
    expected_dirs
}

fn compare_files(
    observed: &BTreeMap<String, ObservedFile>,
    observed_dirs: &BTreeSet<String>,
    expected: &ExpectedManifest,
) -> Option<(String, String)> {
    for (path, entry) in observed {
        match entry {
            ObservedFile::Invalid(detail) => return Some((path.clone(), detail.clone())),
            ObservedFile::Regular { size, sha256 } => {
                let Some(exp) = expected.members.get(path) else {
                    return Some((
                        path.clone(),
                        "unexpected file in destination tree".to_owned(),
                    ));
                };
                if *size != exp.size {
                    return Some((
                        path.clone(),
                        format!("size {size} differs from expected {}", exp.size),
                    ));
                }
                if sha256 != &exp.sha256 {
                    return Some((
                        path.clone(),
                        format!("sha256 {sha256} differs from expected {}", exp.sha256),
                    ));
                }
            }
        }
    }
    for path in expected.members.keys() {
        if !observed.contains_key(path) {
            return Some((
                path.clone(),
                "missing expected file from destination".to_owned(),
            ));
        }
    }
    let expected_dirs = expected_directories(expected);
    for dir in observed_dirs {
        if !expected_dirs.contains(dir) {
            return Some((
                dir.clone(),
                "unexpected directory in destination tree".to_owned(),
            ));
        }
    }
    for dir in &expected_dirs {
        if !observed_dirs.contains(dir) {
            return Some((
                dir.clone(),
                "missing expected directory in destination tree".to_owned(),
            ));
        }
    }
    None
}

fn hash_file(file: &mut File) -> Result<(u64, String), String> {
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|error| format!("read recovered file bytes: {error}"))?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| "recovered file size overflowed u64".to_owned())?;
        hasher.update(&buf[..read]);
    }
    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((total, hex))
}

struct ScratchDir(PathBuf);
impl ScratchDir {
    fn create(label: &str) -> Result<Self, String> {
        let path = unique_scratch_path(label);
        fs::create_dir_all(&path)
            .map_err(|error| format!("create scratch dir {}: {error}", path.display()))?;
        Ok(Self(path))
    }
}
impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn validate_debugfs_dest_name(dest_name: &str) -> Result<(), String> {
    if dest_name.is_empty() || dest_name == "." || dest_name == ".." {
        return Err(format!(
            "invalid destination directory component '{dest_name}'"
        ));
    }
    if dest_name
        .bytes()
        .any(|b| !b.is_ascii_graphic() || matches!(b, b'/' | b'\\' | b'"' | b'\'' | b';'))
    {
        return Err(format!(
            "destination directory component '{dest_name}' contains unsafe characters"
        ));
    }
    Ok(())
}

fn validate_debugfs_host_path(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| "scratch directory path is not valid UTF-8".to_owned())?;
    if text.bytes().any(|b| {
        b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'"' | b'\'' | b';')
    }) {
        return Err(format!(
            "scratch directory path '{text}' contains unsafe characters for debugfs"
        ));
    }
    Ok(text.to_owned())
}

pub fn inspect_ext4_image(
    image_path: &Path,
    dest_name: &str,
    expected: &ExpectedManifest,
) -> Result<(StateClass, usize), String> {
    validate_debugfs_dest_name(dest_name)?;
    let scratch = ScratchDir::create("ext4")?;
    let work_img = scratch.0.join("crash-copy.img");
    fs::copy(image_path, &work_img)
        .map_err(|error| format!("copy ext4 crash image {}: {error}", image_path.display()))?;

    let fsck = Command::new("e2fsck")
        .arg("-p")
        .arg("-f")
        .arg(&work_img)
        .output()
        .map_err(|error| format!("run e2fsck on {}: {error}", work_img.display()))?;
    let code = fsck.status.code().unwrap_or(255);
    // `e2fsck -p` exit codes: 0 (no errors), 1 (journal replayed/errors corrected).
    // Bit 2 (4) or higher indicates uncorrected corruption or operational failure.
    if code >= 4 {
        let stderr = String::from_utf8_lossy(&fsck.stderr);
        return Ok((
            StateClass::FsckError {
                detail: format!("e2fsck exited {code}: {}", stderr.trim()),
            },
            0,
        ));
    }

    let ls = Command::new("debugfs")
        .arg("-R")
        .arg("ls -p /")
        .arg(&work_img)
        .output()
        .map_err(|error| format!("run debugfs ls on {}: {error}", work_img.display()))?;
    if !ls.status.success() {
        return Ok((
            StateClass::FsckError {
                detail: format!(
                    "debugfs ls failed ({}): {}",
                    ls.status,
                    String::from_utf8_lossy(&ls.stderr).trim()
                ),
            },
            0,
        ));
    }

    let listing = String::from_utf8_lossy(&ls.stdout);
    let mut has_dest = false;
    let mut abandoned_stages = 0_usize;
    for line in listing.lines() {
        // `debugfs -R "ls -p /"` emits lines like: `/2/040755/.../dest/`
        let parts: Vec<&str> = line.split('/').collect();
        if parts.len() >= 7 {
            let name = parts[5];
            if name == dest_name {
                has_dest = true;
            } else if name.starts_with(".sealr-stage-") {
                abandoned_stages += 1;
            }
        }
    }

    if !has_dest {
        return Ok((StateClass::Absent, abandoned_stages));
    }

    let extracted_root = scratch.0.join("extracted");
    fs::create_dir_all(&extracted_root)
        .map_err(|error| format!("create extracted dir: {error}"))?;
    let safe_root = validate_debugfs_host_path(&extracted_root)?;
    let rdump_cmd = format!("rdump /{dest_name} {safe_root}");
    let rdump = Command::new("debugfs")
        .arg("-R")
        .arg(&rdump_cmd)
        .arg(&work_img)
        .output()
        .map_err(|error| format!("run debugfs rdump: {error}"))?;
    if !rdump.status.success() {
        return Ok((
            StateClass::FsckError {
                detail: format!(
                    "debugfs rdump failed ({}): {}",
                    rdump.status,
                    String::from_utf8_lossy(&rdump.stderr).trim()
                ),
            },
            abandoned_stages,
        ));
    }

    let recovered_dest = extracted_root.join(dest_name);
    let outcome = verify_directory_tree(&recovered_dest, expected)?;
    let state = match outcome {
        TreeOutcome::Absent => StateClass::Partial {
            detail: "destination listed in root inode but absent after rdump".to_owned(),
        },
        TreeOutcome::Complete => StateClass::Complete,
        TreeOutcome::Partial(detail) => StateClass::Partial { detail },
    };
    Ok((state, abandoned_stages))
}

pub fn verify_contract(reports: &[ReplayReport]) -> Result<(), String> {
    if reports.is_empty() {
        return Err("contract verification requires at least one replay report".to_owned());
    }
    let mut saw_directory_sync = false;
    let mut saw_flush_control_vulnerability = false;

    for report in reports {
        if report.schema != REPORT_SCHEMA {
            return Err(format!(
                "report for {} / {} has wrong schema '{}'",
                report.durability, report.scenario, report.schema
            ));
        }
        if report.states_checked < 2 {
            return Err(format!(
                "report for {} / {} checked only {} state(s)",
                report.durability, report.scenario, report.states_checked
            ));
        }
        let sum_classes = report
            .absent_states
            .saturating_add(report.complete_states)
            .saturating_add(report.partial_states)
            .saturating_add(report.fsck_error_states);
        if sum_classes != report.states_checked {
            return Err(format!(
                "report for {} / {} state class counts sum to {sum_classes}, expected {}",
                report.durability, report.scenario, report.states_checked
            ));
        }

        if report.durability == "directory-sync" && report.filesystem == "ext4" {
            saw_directory_sync = true;
            if report.flush_boundaries_checked == 0 {
                return Err(format!(
                    "directory-sync report ({}) recorded zero flush boundaries",
                    report.scenario
                ));
            }
            if report.partial_states != 0 || report.fsck_error_states != 0 {
                return Err(format!(
                    "directory-sync report ({}) observed {} partial and {} fsck-error crash states",
                    report.scenario, report.partial_states, report.fsck_error_states
                ));
            }
            if report.final_state_class != "complete" {
                return Err(format!(
                    "directory-sync report ({}) final state was '{}', expected 'complete'",
                    report.scenario, report.final_state_class
                ));
            }
        }

        if report.durability == "flush-only"
            && ((report.halt_mode == "hard-cut" && report.final_state_class == "absent")
                || report.partial_states > 0)
        {
            saw_flush_control_vulnerability = true;
        }
    }

    if !saw_directory_sync {
        return Err("missing required directory-sync ext4 report".to_owned());
    }
    if !saw_flush_control_vulnerability {
        return Err(
            "flush-only positive control did not exhibit an unsynced loss or partial state"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::{DurabilitySelection, ScenarioKind, run_guest};

    #[test]
    fn tree_checker_detects_missing_truncated_corrupted_extra_and_complete() {
        let scratch = ScratchDir::create("tree").unwrap();
        let manifest = run_guest(
            &scratch.0,
            "pub",
            DurabilitySelection::FlushOnly,
            ScenarioKind::Deep32,
        )
        .unwrap();
        let root = scratch.0.join("pub");
        assert_eq!(
            verify_directory_tree(&root, &manifest).unwrap(),
            TreeOutcome::Complete
        );
        assert_eq!(
            verify_directory_tree(&scratch.0.join("missing"), &manifest).unwrap(),
            TreeOutcome::Absent
        );

        let first_rel = manifest.members.keys().next().unwrap().clone();
        let first_path = root.join(&first_rel);
        let original = fs::read(&first_path).unwrap();

        // Single byte corruption
        let mut flipped = original.clone();
        flipped[0] ^= 1;
        fs::write(&first_path, &flipped).unwrap();
        assert!(matches!(
            verify_directory_tree(&root, &manifest).unwrap(),
            TreeOutcome::Partial(_)
        ));

        // Truncated member
        fs::write(&first_path, &original[..10]).unwrap();
        assert!(matches!(
            verify_directory_tree(&root, &manifest).unwrap(),
            TreeOutcome::Partial(_)
        ));

        // Restored then extra unexpected file
        fs::write(&first_path, &original).unwrap();
        let extra = root.join("extra.txt");
        fs::write(&extra, b"unexpected").unwrap();
        assert!(matches!(
            verify_directory_tree(&root, &manifest).unwrap(),
            TreeOutcome::Partial(_)
        ));
        fs::remove_file(&extra).unwrap();

        // Missing member
        fs::remove_file(&first_path).unwrap();
        assert!(matches!(
            verify_directory_tree(&root, &manifest).unwrap(),
            TreeOutcome::Partial(_)
        ));

        // Restored member, then extra unexpected empty directory
        fs::write(&first_path, &original).unwrap();
        let extra_dir = root.join("extra-empty-dir");
        fs::create_dir(&extra_dir).unwrap();
        assert!(matches!(
            verify_directory_tree(&root, &manifest).unwrap(),
            TreeOutcome::Partial(_)
        ));
        fs::remove_dir(&extra_dir).unwrap();
        assert_eq!(
            verify_directory_tree(&root, &manifest).unwrap(),
            TreeOutcome::Complete
        );

        assert!(validate_debugfs_dest_name("published").is_ok());
        assert!(validate_debugfs_dest_name("foo; rm").is_err());
        assert!(validate_debugfs_dest_name("../etc").is_err());
        assert!(validate_debugfs_dest_name("a/b").is_err());
        assert!(validate_debugfs_dest_name("").is_err());
    }

    #[test]
    fn contract_verifier_enforces_directory_sync_and_positive_control() {
        let good_dir_sync = ReplayReport {
            schema: REPORT_SCHEMA.to_owned(),
            scenario: "deep-32".to_owned(),
            durability: "directory-sync".to_owned(),
            reported_durability: "directory-sync".to_owned(),
            filesystem: "ext4".to_owned(),
            mount_options: "data=ordered".to_owned(),
            halt_mode: "hard-cut".to_owned(),
            log_entries: 120,
            flush_boundaries_checked: 42,
            states_checked: 44,
            absent_states: 42,
            complete_states: 2,
            partial_states: 0,
            fsck_error_states: 0,
            abandoned_stage_states: 40,
            final_state_class: "complete".to_owned(),
            observations: Vec::new(),
        };
        let control = ReplayReport {
            durability: "flush-only".to_owned(),
            reported_durability: "flush-only".to_owned(),
            flush_boundaries_checked: 0,
            states_checked: 2,
            absent_states: 2,
            complete_states: 0,
            final_state_class: "absent".to_owned(),
            ..good_dir_sync.clone()
        };
        verify_contract(&[good_dir_sync.clone(), control.clone()]).unwrap();

        // Reject missing positive control.
        assert!(verify_contract(std::slice::from_ref(&good_dir_sync)).is_err());

        // Reject partial state under directory-sync.
        let mut partial_dir_sync = good_dir_sync;
        partial_dir_sync.partial_states = 1;
        partial_dir_sync.complete_states = 1;
        assert!(verify_contract(&[partial_dir_sync, control]).is_err());
    }
}
