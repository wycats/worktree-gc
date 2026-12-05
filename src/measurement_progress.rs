//! Scheduling hints only. Measurements and cleanup authority are always fresh.
use crate::{CleanupMode, GeneratedDirIdentity, MANIFEST_VERSION};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct GeneratedMeasurementProgress {
    pub candidates: BTreeMap<PathBuf, CandidateProgress>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CandidateProgress {
    pub identity: GeneratedDirIdentity,
    pub completion_attempts: u64,
}

impl GeneratedMeasurementProgress {
    pub(crate) fn attempts(&self, identity: &GeneratedDirIdentity) -> u64 {
        self.candidates
            .get(&identity.canonical_path)
            .filter(|prior| same_root_for_ordering(&prior.identity, identity))
            .map_or(0, |prior| prior.completion_attempts)
    }
}

/// Whether a recorded root is the one being ordered now.
///
/// Device and filesystem numbers are reassigned when a volume is mounted, so
/// they differ after a reboot for a directory nobody touched. Comparing them
/// would restart the rotation at every boot. Path, inode and modification time
/// still reset the count when the directory is replaced or rewritten.
///
/// This relaxation applies to ordering alone. Deletion authority compares the
/// whole [`GeneratedDirIdentity`] against a fresh one.
fn same_root_for_ordering(prior: &GeneratedDirIdentity, current: &GeneratedDirIdentity) -> bool {
    prior.canonical_path == current.canonical_path
        && prior.inode == current.inode
        && prior.modified_unix == current.modified_unix
        && prior.modified_nanos == current.modified_nanos
}

#[derive(Debug, Deserialize)]
struct ResumeManifest {
    manifest_version: u64,
    mode: CleanupMode,
    roots: Vec<PathBuf>,
    #[serde(default)]
    generated_measurement_progress: Option<GeneratedMeasurementProgress>,
}

/// Reuse the latest matching aggregate manifest, never saved measurement bytes.
/// Dry runs have a separate rotation so diagnosis cannot consume the live turn.
pub(crate) fn resume_progress(
    paths: &[PathBuf],
    roots: &[PathBuf],
    mode: CleanupMode,
) -> Result<GeneratedMeasurementProgress> {
    let mut paths = paths.to_vec();
    paths.sort_by(|a, b| b.cmp(a));
    for path in paths {
        let document = match read_resume(&path) {
            Ok(document) => document,
            Err(error) => {
                eprintln!(
                    "ignoring measurement scheduling hints {}: {error:#}",
                    path.display()
                );
                continue;
            }
        };
        if document.manifest_version == MANIFEST_VERSION
            && document.mode == mode
            && document.roots == roots
        {
            // An intervening ad hoc cleanup has no rotation checkpoint. It
            // must not reset the schedule. An explicit empty checkpoint does.
            if let Some(progress) = document.generated_measurement_progress {
                return Ok(progress);
            }
        }
    }
    Ok(GeneratedMeasurementProgress::default())
}

fn read_resume(path: &Path) -> Result<ResumeManifest> {
    let metadata = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "resume manifest must be a regular non-symlink file"
    );
    let mut file = fs::File::open(path)?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "opened manifest is not a regular file"
    );
    let bytes = crate::generated::read_bounded(&mut file, 64 * 1024 * 1024)?;
    serde_json::from_slice(&bytes).context("parse measurement scheduling hints")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_is_scoped_to_roots_mode_and_version() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root");
        fs::create_dir(&root)?;
        let identity = crate::generated_dir_identity(&root)?;
        let roots = vec![identity.canonical_path.clone()];
        let mut progress = GeneratedMeasurementProgress::default();
        progress.candidates.insert(
            identity.canonical_path.clone(),
            CandidateProgress {
                identity: identity.clone(),
                completion_attempts: 7,
            },
        );
        let matching = temp.path().join("01-roots-execute.json");
        let write = |path: &Path, mode: &str, roots: &[PathBuf], version: u64| -> Result<()> {
            fs::write(
                path,
                serde_json::to_vec(&serde_json::json!({
                    "manifest_version": version, "mode": mode, "roots": roots,
                    "generated_measurement_progress": progress,
                }))?,
            )?;
            Ok(())
        };
        write(&matching, "execute", &roots, MANIFEST_VERSION)?;
        let wrong_roots = temp.path().join("02-roots-execute.json");
        write(&wrong_roots, "execute", &[], MANIFEST_VERSION)?;
        let dry_run = temp.path().join("03-roots-dry-run.json");
        write(&dry_run, "dry_run", &roots, MANIFEST_VERSION)?;
        let wrong_version = temp.path().join("04-roots-execute.json");
        write(&wrong_version, "execute", &roots, MANIFEST_VERSION + 1)?;
        let bad = temp.path().join("05-roots-execute.json");
        fs::write(&bad, "partial JSON")?;
        let paths = vec![matching, wrong_roots, dry_run, wrong_version, bad];
        assert_eq!(
            resume_progress(&paths, &roots, CleanupMode::Execute)?.attempts(&identity),
            7
        );
        assert!(resume_progress(&paths, &[], CleanupMode::DryRun)?
            .candidates
            .is_empty());

        let manual = temp.path().join("06-roots-execute.json");
        fs::write(
            &manual,
            serde_json::to_vec(&serde_json::json!({
                "manifest_version": MANIFEST_VERSION, "mode": "execute", "roots": roots,
            }))?,
        )?;
        let mut paths = paths;
        paths.push(manual);
        assert_eq!(
            resume_progress(&paths, &roots, CleanupMode::Execute)?.attempts(&identity),
            7
        );
        let empty = temp.path().join("07-roots-execute.json");
        fs::write(
            &empty,
            serde_json::to_vec(&serde_json::json!({
                "manifest_version": MANIFEST_VERSION, "mode": "execute", "roots": roots,
                "generated_measurement_progress": {"candidates": {}},
            }))?,
        )?;
        paths.push(empty);
        assert!(resume_progress(&paths, &roots, CleanupMode::Execute)?
            .candidates
            .is_empty());
        Ok(())
    }

    #[test]
    fn attempts_follow_a_root_across_boots_until_it_is_replaced() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root");
        fs::create_dir(&root)?;
        let current = crate::generated_dir_identity(&root)?;
        let attempts_recorded_as = |recorded: GeneratedDirIdentity| {
            let mut progress = GeneratedMeasurementProgress::default();
            progress.candidates.insert(
                recorded.canonical_path.clone(),
                CandidateProgress {
                    identity: recorded,
                    completion_attempts: 3,
                },
            );
            progress.attempts(&current)
        };

        // A reboot renumbers the volume and nothing else.
        assert_eq!(
            attempts_recorded_as(GeneratedDirIdentity {
                filesystem: "device:renumbered".to_string(),
                device: current.device.map(|device| device.wrapping_add(1)),
                ..current.clone()
            }),
            3
        );

        // Each of these describes a different directory, which starts over.
        if let Some(inode) = current.inode {
            assert_eq!(
                attempts_recorded_as(GeneratedDirIdentity {
                    inode: Some(inode.wrapping_add(1)),
                    ..current.clone()
                }),
                0,
                "replaced directory"
            );
        }
        assert_eq!(
            attempts_recorded_as(GeneratedDirIdentity {
                modified_unix: current.modified_unix.map(|seconds| seconds - 1),
                ..current.clone()
            }),
            0,
            "rewritten directory"
        );
        assert_eq!(
            attempts_recorded_as(GeneratedDirIdentity {
                modified_nanos: current.modified_nanos.map(|nanos| nanos ^ 1),
                ..current.clone()
            }),
            0,
            "rewritten within the same second"
        );
        assert_eq!(
            attempts_recorded_as(GeneratedDirIdentity {
                canonical_path: temp.path().join("elsewhere"),
                ..current.clone()
            }),
            0,
            "a root recorded under another path"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resume_rejects_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let original = temp.path().join("original");
        fs::write(&original, "{}")?;
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(original, &link)?;
        assert!(read_resume(&link)
            .unwrap_err()
            .to_string()
            .contains("non-symlink"));
        Ok(())
    }
}
