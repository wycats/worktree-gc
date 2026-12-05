//! Scheduled, advisory view of existing owner records. Config enrolls a record,
//! never its members. The cleanup executor does not consume this report.
use super::*;
use crate::{InventoryOptions, RootCleanupRun};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_SOURCES: usize = 16;
const MAX_TRIAL_PATHS: usize = 128;
const MAX_ENTRIES: u64 = 20_000;
const MAX_ENTRIES_PER_PATH: u64 = 5_000;

#[derive(Debug, Serialize)]
pub struct RetentionReport {
    report_version: u64,
    authority: &'static str,
    observed_at_unix: u64,
    sources: Vec<SourceObservation>,
    families: Vec<FamilyAssessment>,
    /// Fresh bounded metadata, not payload reads or another restore rehearsal.
    inventories: Vec<InventoryReport>,
    issues: Vec<String>,
    limits: [&'static str; 4],
}

#[derive(Debug, Serialize)]
struct SourceObservation {
    path: PathBuf,
    sha256: Option<String>,
    modified_at_unix: Option<u64>,
    record: Option<MaintainerRetention>,
    retained_dependencies: Vec<RetainedDependency>,
    issues: Vec<String>,
}

/// This adapter recognizes the currentFullGuestSets owner-record contract.
/// Other Maintainer record shapes must be added explicitly, never guessed from
/// words such as "stopped", "passed", "released", or an elapsed review date.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct MaintainerRetention {
    owner: String,
    state: String,
    current_full_guest_sets: Vec<GuestSet>,
    cache: PathBuf,
    preserved_baseline: PathBuf,
    #[serde(default)]
    additional_preserved_guest_set: Option<PathBuf>,
    previous_guest_release_authorized_by_this_record: bool,
    review_at: String,
    next_closeout: String,
    #[serde(default)]
    compact_exports: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct GuestSet {
    path: PathBuf,
    reason: String,
    review_at: String,
}

#[derive(Debug, Serialize)]
struct RetainedDependency {
    role: &'static str,
    path: PathBuf,
    observation: String,
}

fn load_source(path: &Path, byte_budget: &mut u64) -> SourceObservation {
    let mut source = SourceObservation {
        path: path.to_owned(),
        sha256: None,
        modified_at_unix: None,
        record: None,
        retained_dependencies: Vec::new(),
        issues: Vec::new(),
    };
    let result = (|| -> Result<()> {
        ensure!(
            normalized_absolute(path),
            "retention source must be an absolute normalized non-root path"
        );
        let bytes = read_bounded(path, MAX_RECORD_BYTES.min(*byte_budget))?;
        *byte_budget -= bytes.len() as u64;
        source.sha256 = Some(digest(&bytes));
        source.modified_at_unix = std::fs::metadata(path)?
            .modified()?
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
        let record: MaintainerRetention = serde_json::from_slice(&bytes)
            .context("unsupported or invalid Maintainer currentFullGuestSets retention record")?;
        ensure!(
            !record.owner.trim().is_empty(),
            "retention owner is missing"
        );
        ensure!(
            record.current_full_guest_sets.len() <= MAX_TRIAL_PATHS,
            "expected at most {MAX_TRIAL_PATHS} current guest sets"
        );
        for guest in &record.current_full_guest_sets {
            ensure!(
                normalized_absolute(&guest.path),
                "invalid guest path: {}",
                guest.path.display()
            );
        }
        let mut dependencies = vec![
            ("shared cache", &record.cache),
            ("preserved baseline", &record.preserved_baseline),
        ];
        if let Some(path) = &record.additional_preserved_guest_set {
            dependencies.push(("additional preserved guest set", path));
        }
        for (role, path) in dependencies {
            ensure!(
                normalized_absolute(path),
                "invalid {role} path: {}",
                path.display()
            );
            // Retained references may pin shared extents outside the enumerated
            // family. Observe their existence, but don't scan/count them again.
            let observation = match std::fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_symlink() => "symlink; target not followed".into(),
                Ok(_) => "present; retained, not measured".into(),
                Err(e) => format!("unavailable: {e}"),
            };
            source.retained_dependencies.push(RetainedDependency {
                role,
                path: path.clone(),
                observation,
            });
        }
        source.record = Some(record);
        Ok(())
    })();
    if let Err(error) = result {
        source.issues.push(format!("{error:#}"));
    }
    source
}

fn collect_retention(sources: &[PathBuf], max_entries: u64) -> RetentionReport {
    let mut report = RetentionReport {
        report_version: 1, authority: "advisory_only_retirement_requires_separate_approval",
        observed_at_unix: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        sources: Vec::new(), families: Vec::new(), inventories: Vec::new(), issues: Vec::new(),
        limits: [
            "Membership is read afresh from the owner's currentFullGuestSets record; no separate family index is maintained.",
            "All imported guest sets and referenced caches/baselines remain retained. Stopped work, compact exports, review dates and source flags do not authorize retirement.",
            "Exact-path metadata is bounded to 20000 entries total and 5000 per path; after three seconds no further path scans start. Incomplete observations have no family reclaim floor.",
            "Private bytes are only a floor, nonprivate allocation only a review signal. Retained dependencies and external clones can keep shared blocks alive; totals are not additive. No payload hashing, restore, liveness check or cleanup authority is implied.",
        ],
    };
    if sources.len() > MAX_SOURCES {
        report.issues.push(format!(
            "Only the first {MAX_SOURCES} configured retention sources were read; {} omitted",
            sources.len() - MAX_SOURCES
        ));
    }
    let mut bytes = MAX_INPUT_BYTES;
    let mut seen = BTreeSet::new();
    for path in sources.iter().take(MAX_SOURCES) {
        if seen.insert(path) {
            report.sources.push(load_source(path, &mut bytes));
        }
    }
    let paths: BTreeSet<_> = report
        .sources
        .iter()
        .filter_map(|s| s.record.as_ref())
        .flat_map(|r| r.current_full_guest_sets.iter().map(|g| g.path.clone()))
        .collect();
    let mut measurements = BTreeMap::new();
    let started = Instant::now();
    let allowance = (max_entries / paths.len().max(1) as u64).min(MAX_ENTRIES_PER_PATH);
    for (index, path) in paths.iter().enumerate() {
        let issue = if index >= MAX_TRIAL_PATHS || allowance == 0 {
            Some("Retention report path/entry budget exhausted".to_string())
        } else if started.elapsed() >= Duration::from_secs(3) {
            Some("Retention report scan-start time budget exhausted".to_string())
        } else {
            match crate::inventory(
                std::slice::from_ref(path),
                InventoryOptions {
                    display_depth: 0,
                    top: 1,
                    max_entries: allowance,
                    one_filesystem: true,
                },
            ) {
                Ok(inventory) => {
                    measurements.extend(measurement_index(&inventory));
                    if !measurements.contains_key(path) {
                        measurements.insert(
                            path.clone(),
                            unavailable_measurement(
                                path,
                                "Root resolves to a different path; no exact-path measurement",
                            ),
                        );
                    }
                    report.inventories.push(inventory);
                    None
                }
                Err(e) => Some(format!("{e:#}")),
            }
        };
        if let Some(issue) = issue {
            measurements.insert(path.clone(), unavailable_measurement(path, &issue));
        }
    }
    let mut evidence = EvidenceReader {
        cached: BTreeMap::new(),
        remaining: MAX_INPUT_BYTES,
    };
    for source in &mut report.sources {
        let (Some(record), Some(hash)) = (&source.record, &source.sha256) else {
            continue;
        };
        let lineage = EvidenceRef {
            path: source.path.clone(),
            sha256: hash.clone(),
        };
        if let Err(e) = evidence.check(&lineage) {
            source.issues.push(format!(
                "Retention record changed or became unavailable during reporting: {e}"
            ));
        }
        // A normal owner closeout can remove the last member. Keep its source
        // and retained dependencies visible without inventing a completed family.
        if record.current_full_guest_sets.is_empty() {
            continue;
        }
        let mut family = assess(
            Family {
                id: format!("{} — {}", record.owner, source.path.display()),
                owner: record.owner.clone(),
                observed_at_unix: source.modified_at_unix.unwrap_or(0),
                membership_complete: true,
                lineage,
                members: record
                    .current_full_guest_sets
                    .iter()
                    .map(|g| Member {
                        path: g.path.clone(),
                        disposition: Disposition::Retained,
                        release: None,
                        verification: None,
                        recovery: None,
                    })
                    .collect(),
                retirement: None,
            },
            &measurements,
            &mut evidence,
        );
        family.reasons.extend(source.issues.clone());
        report.families.push(family);
    }
    order_assessments(&mut report.families);
    report
}

/// Append after cleanup finishes: advisory membership never enters planning,
/// pressure ranking, or execution. Persist in the same aggregate manifest.
pub fn append_retention_report(run: &mut RootCleanupRun, sources: &[PathBuf]) -> Result<()> {
    if !sources.is_empty() {
        run.manifest.retention_review = Some(collect_retention(sources, MAX_ENTRIES));
        run.manifest_path = crate::write_root_manifest(&run.manifest)?;
    }
    Ok(())
}

impl RetentionReport {
    pub(crate) fn print(&self) {
        println!("\nArtifact families from owner retention records — advisory only, retirement approval separate");
        for issue in &self.issues {
            println!("  {issue}");
        }
        for source in &self.sources {
            println!("  source: {}", source.path.display());
            for issue in &source.issues {
                println!("    {issue}");
            }
            if let Some(record) = &source.record {
                println!(
                    "    owner: {} | recorded state: {} | review: {}",
                    record.owner, record.state, record.review_at
                );
                println!("    next closeout: {}", record.next_closeout);
                if record.current_full_guest_sets.is_empty() {
                    println!("    no current full guest sets recorded");
                }
                for guest in &record.current_full_guest_sets {
                    println!(
                        "    retained {}: {} (review: {})",
                        guest.path.display(),
                        guest.reason,
                        guest.review_at
                    );
                }
                for dependency in &source.retained_dependencies {
                    println!(
                        "    {}: {} — {}",
                        dependency.role,
                        dependency.path.display(),
                        dependency.observation
                    );
                }
            }
        }
        print_assessments(&self.families);
        for family in &self.families {
            for member in &family.members {
                if !member.complete {
                    println!(
                        "    incomplete measurement {}: {}",
                        member.path.display(),
                        member
                            .issue
                            .as_deref()
                            .unwrap_or("see bounded inventory evidence in manifest")
                    );
                }
            }
        }
        for limit in self.limits {
            println!("{limit}");
        }
    }
}

#[cfg(test)]
mod tests;
