//! Guest runner, block-write log replayer, and contract verifier for
//! block-level power-loss fault evidence.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use crate::checker::{
    REPORT_SCHEMA, ReplayReport, StateObservation, inspect_ext4_image, verify_contract,
};
use crate::log_format::{apply_entry_to_image, parse_log};
use crate::scenario::{DurabilitySelection, ExpectedManifest, ScenarioKind, run_guest};

mod checker;
mod log_format;
mod scenario;

#[derive(Parser)]
#[command(name = "sealr-power-loss-replay")]
#[command(about = "Block-level crash-state replay harness for Sealr durability modes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a deterministic Sealr materialization inside a logged guest mount.
    GuestRun {
        #[arg(long)]
        mount: PathBuf,
        #[arg(long)]
        dest_name: String,
        #[arg(long, value_enum)]
        durability: DurabilitySelection,
        #[arg(long, value_enum)]
        scenario: ScenarioKind,
    },
    /// Replay every flush boundary of a blklogwrites log onto copies of a base ext4 image.
    Replay {
        #[arg(long)]
        base_image: PathBuf,
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        dest_name: String,
        #[arg(long)]
        scenario: String,
        #[arg(long)]
        durability: String,
        #[arg(long)]
        filesystem: String,
        #[arg(long)]
        mount_options: String,
        #[arg(long)]
        halt_mode: String,
        #[arg(long)]
        report_out: PathBuf,
    },
    /// Inspect one ext4 disk image against an expected manifest.
    CheckImage {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        dest_name: String,
    },
    /// Assert the power-loss contract across a set of replay reports.
    VerifyContract {
        #[arg(long = "report", required = true)]
        reports: Vec<PathBuf>,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::GuestRun {
            mount,
            dest_name,
            durability,
            scenario,
        } => {
            let manifest = run_guest(&mount, &dest_name, durability, scenario)?;
            println!("SEALR_MANIFEST_BEGIN");
            println!("{}", serde_json::to_string(&manifest)?);
            println!("SEALR_MANIFEST_END");
        }
        Command::Replay {
            base_image,
            log,
            manifest,
            dest_name,
            scenario,
            durability,
            filesystem,
            mount_options,
            halt_mode,
            report_out,
        } => {
            let manifest_bytes = fs::read_to_string(&manifest)?;
            let manifest: ExpectedManifest = serde_json::from_str(&manifest_bytes)?;
            let report = run_replay(
                &base_image,
                &log,
                &manifest,
                &dest_name,
                &scenario,
                &durability,
                &filesystem,
                &mount_options,
                &halt_mode,
            )?;
            let json = serde_json::to_string_pretty(&report)?;
            fs::write(&report_out, format!("{json}\n"))?;
            println!(
                "{} | {} | {} | {} | entries={} flushes={} states={} (absent={}, complete={}, partial={}, fsck_err={}, abandoned_stage_states={}) final={}",
                report.durability,
                report.scenario,
                report.mount_options,
                report.halt_mode,
                report.log_entries,
                report.flush_boundaries_checked,
                report.states_checked,
                report.absent_states,
                report.complete_states,
                report.partial_states,
                report.fsck_error_states,
                report.abandoned_stage_states,
                report.final_state_class
            );
        }
        Command::CheckImage {
            image,
            manifest,
            dest_name,
        } => {
            let manifest_bytes = fs::read_to_string(&manifest)?;
            let manifest: ExpectedManifest = serde_json::from_str(&manifest_bytes)?;
            let (state, abandoned_stages) = inspect_ext4_image(&image, &dest_name, &manifest)?;
            let obs = StateObservation {
                entry_index: 0,
                trigger: "single-image".to_owned(),
                state_class: state.as_str().to_owned(),
                detail: state.detail().map(str::to_owned),
                abandoned_stages,
            };
            println!("{}", serde_json::to_string_pretty(&obs)?);
        }
        Command::VerifyContract { reports } => {
            let mut decoded = Vec::with_capacity(reports.len());
            for path in reports {
                let raw = fs::read_to_string(&path)?;
                let report: ReplayReport = serde_json::from_str(&raw)?;
                decoded.push(report);
            }
            verify_contract(&decoded)?;
            println!(
                "Verified {REPORT_SCHEMA} power-loss replay contract across {} scenario reports.",
                decoded.len()
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_replay(
    base_image: &Path,
    log_path: &Path,
    manifest: &ExpectedManifest,
    dest_name: &str,
    scenario: &str,
    durability: &str,
    filesystem: &str,
    mount_options: &str,
    halt_mode: &str,
) -> Result<ReplayReport, String> {
    let scratch_img = checker::unique_scratch_path("replay.img");
    fs::copy(base_image, &scratch_img)
        .map_err(|error| format!("copy base image {}: {error}", base_image.display()))?;
    let result = replay_into(
        &scratch_img,
        log_path,
        manifest,
        dest_name,
        scenario,
        durability,
        filesystem,
        mount_options,
        halt_mode,
    );
    let _ = fs::remove_file(&scratch_img);
    result
}

#[allow(clippy::too_many_arguments)]
fn replay_into(
    working_image: &Path,
    log_path: &Path,
    manifest: &ExpectedManifest,
    dest_name: &str,
    scenario: &str,
    durability: &str,
    filesystem: &str,
    mount_options: &str,
    halt_mode: &str,
) -> Result<ReplayReport, String> {
    let disk_len = fs::metadata(working_image)
        .map_err(|error| format!("stat working image: {error}"))?
        .len();
    let mut log_file = File::open(log_path)
        .map_err(|error| format!("open write log {}: {error}", log_path.display()))?;
    let parsed = parse_log(&mut log_file, disk_len)?;
    let mut image_file = File::options()
        .read(true)
        .write(true)
        .open(working_image)
        .map_err(|error| format!("open working image for replay: {error}"))?;

    let mut observations = Vec::new();
    let mut counts = ClassCounts::default();
    let mut flush_boundaries_checked = 0_u64;

    record_state(
        working_image,
        dest_name,
        manifest,
        0,
        "initial",
        &mut observations,
        &mut counts,
    )?;

    let last_index = parsed.entries.len().checked_sub(1);
    for (pos, entry) in parsed.entries.iter().enumerate() {
        apply_entry_to_image(
            &mut log_file,
            &mut image_file,
            disk_len,
            parsed.superblock.sectorsize,
            entry,
        )?;
        let is_flush = entry.is_flush_boundary();
        let is_last = Some(pos) == last_index;
        if is_flush || is_last {
            image_file
                .sync_data()
                .map_err(|error| format!("sync scratch replay image: {error}"))?;
            if is_flush {
                flush_boundaries_checked += 1;
            }
            let trigger = if is_flush && is_last {
                "flush+final"
            } else if is_flush {
                "flush"
            } else {
                "final"
            };
            record_state(
                working_image,
                dest_name,
                manifest,
                entry.index + 1,
                trigger,
                &mut observations,
                &mut counts,
            )?;
        }
    }

    let final_state_class = observations
        .last()
        .map(|obs| obs.state_class.clone())
        .unwrap_or_else(|| "absent".to_owned());

    Ok(ReplayReport {
        schema: REPORT_SCHEMA.to_owned(),
        scenario: scenario.to_owned(),
        durability: durability.to_owned(),
        reported_durability: manifest.reported_durability.clone(),
        filesystem: filesystem.to_owned(),
        mount_options: mount_options.to_owned(),
        halt_mode: halt_mode.to_owned(),
        log_entries: parsed.superblock.nr_entries,
        flush_boundaries_checked,
        states_checked: observations.len() as u64,
        absent_states: counts.absent,
        complete_states: counts.complete,
        partial_states: counts.partial,
        fsck_error_states: counts.fsck_error,
        abandoned_stage_states: counts.abandoned_stage_states,
        final_state_class,
        observations,
    })
}

#[derive(Default)]
struct ClassCounts {
    absent: u64,
    complete: u64,
    partial: u64,
    fsck_error: u64,
    abandoned_stage_states: u64,
}

fn record_state(
    working_image: &Path,
    dest_name: &str,
    manifest: &ExpectedManifest,
    entry_index: u64,
    trigger: &str,
    observations: &mut Vec<StateObservation>,
    counts: &mut ClassCounts,
) -> Result<(), String> {
    let (state, abandoned_stages) = inspect_ext4_image(working_image, dest_name, manifest)?;
    if abandoned_stages > 0 {
        counts.abandoned_stage_states += 1;
    }
    match &state {
        crate::checker::StateClass::Absent => counts.absent += 1,
        crate::checker::StateClass::Complete => counts.complete += 1,
        crate::checker::StateClass::Partial { .. } => counts.partial += 1,
        crate::checker::StateClass::FsckError { .. } => counts.fsck_error += 1,
    }
    observations.push(StateObservation {
        entry_index,
        trigger: trigger.to_owned(),
        state_class: state.as_str().to_owned(),
        detail: state.detail().map(str::to_owned),
        abandoned_stages,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_accepts_every_guest_and_script_value() {
        for durability in ["flush-only", "member-sync", "directory-sync"] {
            for scenario in ["deep-32", "single-file"] {
                let parsed = Cli::try_parse_from([
                    "sealr-power-loss-replay",
                    "guest-run",
                    "--mount",
                    "/mnt",
                    "--dest-name",
                    "published",
                    "--durability",
                    durability,
                    "--scenario",
                    scenario,
                ]);
                assert!(
                    parsed.is_ok(),
                    "failed to parse durability={durability} scenario={scenario}: {:?}",
                    parsed.err()
                );
            }
        }
    }
}
