//! Deterministic Sealr materialization workloads and expected-tree manifests.

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::path::Path;

use clap::ValueEnum;
use sealr::{
    AdmissionStatus, ApplyOptions, Durability, EffectStatus, Policy, Request, Source,
    VerificationStatus, ZipInterpretationProfile, apply_with_options, hex_sha256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

pub const MANIFEST_SCHEMA: &str = "sealr.power-loss-manifest.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum DurabilitySelection {
    FlushOnly,
    MemberSync,
    DirectorySync,
}

impl DurabilitySelection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FlushOnly => "flush-only",
            Self::MemberSync => "member-sync",
            Self::DirectorySync => "directory-sync",
        }
    }

    fn into_durability(self) -> Durability {
        match self {
            Self::FlushOnly => Durability::FlushOnly,
            Self::MemberSync => Durability::MemberSync,
            Self::DirectorySync => Durability::DirectorySync,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ScenarioKind {
    #[value(name = "deep-32")]
    Deep32,
    #[value(name = "single-file")]
    SingleFile,
}

impl ScenarioKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deep32 => "deep-32",
            Self::SingleFile => "single-file",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedMember {
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedManifest {
    pub schema: String,
    pub scenario: String,
    pub durability: String,
    pub reported_durability: String,
    pub dest_name: String,
    pub members: BTreeMap<String, ExpectedMember>,
}

pub fn build_scenario_archive(
    scenario: ScenarioKind,
) -> (Vec<u8>, BTreeMap<String, ExpectedMember>) {
    let mut cursor = Cursor::new(Vec::new());
    let mut expected = BTreeMap::new();
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let stored = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .last_modified_time(zip::DateTime::default());
        let deflated = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(zip::DateTime::default());

        match scenario {
            ScenarioKind::Deep32 => {
                for idx in 0..32_usize {
                    let group = idx / 8;
                    let sub = (idx / 2) % 4;
                    let path = format!("l0_{group}/l1_{sub}/l2/member_{idx:02}.bin");
                    let payload_len = 512 + idx * 37;
                    let payload: Vec<u8> = (0..payload_len)
                        .map(|offset| u8::try_from((idx * 19 + offset * 7) % 251).unwrap())
                        .collect();
                    let options = if idx.is_multiple_of(2) {
                        stored
                    } else {
                        deflated
                    };
                    writer.start_file(&path, options).unwrap();
                    writer.write_all(&payload).unwrap();
                    let sha256 = hex_digest(&payload);
                    expected.insert(
                        path,
                        ExpectedMember {
                            size: payload_len as u64,
                            sha256,
                        },
                    );
                }
            }
            ScenarioKind::SingleFile => {
                let path = "solo.txt".to_owned();
                let payload: Vec<u8> = (0..4096_usize)
                    .map(|offset| u8::try_from((offset * 13 + 5) % 251).unwrap())
                    .collect();
                writer.start_file(&path, stored).unwrap();
                writer.write_all(&payload).unwrap();
                let sha256 = hex_digest(&payload);
                expected.insert(
                    path,
                    ExpectedMember {
                        size: payload.len() as u64,
                        sha256,
                    },
                );
            }
        }
        writer.finish().unwrap();
    }
    (cursor.into_inner(), expected)
}

pub fn run_guest(
    mount: &Path,
    dest_name: &str,
    durability: DurabilitySelection,
    scenario: ScenarioKind,
) -> Result<ExpectedManifest, String> {
    let (archive_bytes, expected_members) = build_scenario_archive(scenario);
    let policy = Policy::default_v12().with_durability(durability.into_durability());
    let dest = mount.join(dest_name);
    let options =
        ApplyOptions::new().with_interpretation_profile(ZipInterpretationProfile::StrictAsciiV2);

    let outcome = apply_with_options(
        Request {
            source: Source::Bytes {
                path: Some("power-loss-scenario.zip"),
                data: &archive_bytes,
            },
            policy: &policy,
            dest: Some(&dest),
        },
        &options,
    );

    if outcome.admission != AdmissionStatus::Admitted {
        return Err(format!(
            "scenario archive was not admitted: {:?}",
            outcome.view.findings
        ));
    }
    if outcome.verification != VerificationStatus::Complete {
        return Err(format!(
            "scenario archive verification did not complete: {:?}",
            outcome.view.findings
        ));
    }
    if outcome.effect != EffectStatus::Committed {
        return Err(format!(
            "scenario materialization did not commit: {:?}",
            outcome.view.findings
        ));
    }

    let archive = outcome
        .verified_archive()
        .ok_or_else(|| "committed scenario lacks VerifiedArchive".to_owned())?;
    if archive.members().len() != expected_members.len() {
        return Err(format!(
            "verified member count {} disagrees with scenario count {}",
            archive.members().len(),
            expected_members.len()
        ));
    }
    for (path, expected) in &expected_members {
        let ir_member = archive
            .member(path)
            .ok_or_else(|| format!("verified archive lacks {path}"))?;
        if ir_member.actual_uncomp_size != Some(expected.size)
            || ir_member.content_sha256.as_deref() != Some(expected.sha256.as_str())
        {
            return Err(format!("verified member metadata mismatch on {path}"));
        }
    }

    let reported_durability = outcome.receipt.materialization.durability.to_owned();
    if reported_durability != durability.as_str() {
        return Err(format!(
            "reported durability '{reported_durability}' differs from requested '{}'",
            durability.as_str()
        ));
    }

    Ok(ExpectedManifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        scenario: scenario.as_str().to_owned(),
        durability: durability.as_str().to_owned(),
        reported_durability,
        dest_name: dest_name.to_owned(),
        members: expected_members,
    })
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    let _ = hex_sha256;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenarios_build_and_materialize_with_expected_manifests() {
        let tmp = crate::checker::unique_scratch_path("scen");
        std::fs::create_dir_all(&tmp).unwrap();

        let m_single = run_guest(
            &tmp,
            "pub-single",
            DurabilitySelection::FlushOnly,
            ScenarioKind::SingleFile,
        )
        .unwrap();
        assert_eq!(m_single.members.len(), 1);
        assert_eq!(m_single.reported_durability, "flush-only");

        let m_deep = run_guest(
            &tmp,
            "pub-deep",
            DurabilitySelection::DirectorySync,
            ScenarioKind::Deep32,
        )
        .unwrap();
        assert_eq!(m_deep.members.len(), 32);
        assert_eq!(m_deep.reported_durability, "directory-sync");

        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
