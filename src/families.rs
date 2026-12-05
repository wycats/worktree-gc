//! Report-only family correlation. Saved measurements and owner declarations
//! are evidence for review, never an executable deletion plan or live liveness.
use crate::{InventoryMetrics, InventoryReport, InventoryTraversalStatus, INVENTORY_VERSION};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

mod retention;
pub use retention::{append_retention_report, RetentionReport};

const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECORD_BYTES: u64 = 8 * 1024 * 1024;
const MAX_MEMBERS: usize = 4096;
const MAX_FAMILIES: usize = 256;

pub struct FamilyCollectOptions {
    pub inventory_manifest: PathBuf,
    pub family_manifests: Vec<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FamilyManifest {
    family_version: u64,
    families: Vec<Family>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRef {
    path: PathBuf,
    sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Family {
    id: String,
    owner: String,
    observed_at_unix: u64,
    /// The owner has enumerated the related set, including retained members.
    /// This is not proof that every shared extent has no references elsewhere.
    membership_complete: bool,
    lineage: EvidenceRef,
    members: Vec<Member>,
    #[serde(default)]
    retirement: Option<EvidenceRef>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: PathBuf,
    disposition: Disposition,
    #[serde(default)]
    release: Option<EvidenceRef>,
    #[serde(default)]
    verification: Option<EvidenceRef>,
    #[serde(default)]
    recovery: Option<EvidenceRef>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    Active,
    Retained,
    Unknown,
    Regenerable,
    Archived,
}

#[derive(Debug, Serialize)]
pub struct FamilyReport {
    report_version: u64,
    authority: &'static str,
    inventory_manifest: PathBuf,
    inventory_sha256: String,
    inventory_observed_at_unix: u64,
    family_manifest_sha256: BTreeMap<PathBuf, String>,
    /// No totals across families: their members or clone extents can overlap.
    families: Vec<FamilyAssessment>,
    limits: [&'static str; 4],
}

#[derive(Debug, Serialize)]
struct FamilyAssessment {
    declaration: Family,
    state: ReviewState,
    reasons: Vec<String>,
    members: Vec<MemberMeasurement>,
    /// Only complete, disjoint, same-filesystem observations can be added.
    private_floor_bytes: Option<u64>,
    largest_member_allocated_bytes: u64,
    /// A review signal, NOT a reclaim estimate or an upper/lower bound on it.
    largest_member_nonprivate_bytes: Option<u64>,
    shared_extent_review: bool,
    overlaps_other_families: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ReviewState {
    RecordedCompleted,
    RetainedOrUnresolved,
    RecordedRetired,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct MemberMeasurement {
    path: PathBuf,
    filesystem: Option<String>,
    complete: bool,
    metrics: Option<InventoryMetrics>,
    issue: Option<String>,
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "not a regular record: {}",
        path.display()
    );
    ensure!(
        meta.len() <= limit,
        "record exceeds byte budget: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "record grew beyond byte budget"
    );
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn normalized_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|c| {
            matches!(
                c,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        })
        && path.components().collect::<PathBuf>() == path
        && path.parent().is_some()
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

// Proof records are small existing receipts, not multi-GiB archives. Hash each
// distinct record once per report. A digest match does not upgrade its contract.
struct EvidenceReader {
    cached: BTreeMap<PathBuf, std::result::Result<String, String>>,
    remaining: u64,
}
impl EvidenceReader {
    fn check(&mut self, reference: &EvidenceRef) -> std::result::Result<(), String> {
        if !normalized_absolute(&reference.path)
            || reference.sha256.len() != 64
            || !reference.sha256.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(format!(
                "invalid evidence reference: {}",
                reference.path.display()
            ));
        }
        let actual = self
            .cached
            .entry(reference.path.clone())
            .or_insert_with(|| {
                let bytes = read_bounded(&reference.path, MAX_RECORD_BYTES.min(self.remaining))
                    .map_err(|e| format!("{e:#}"))?;
                self.remaining -= bytes.len() as u64;
                Ok(digest(&bytes))
            });
        match actual {
            Ok(hash) if hash.eq_ignore_ascii_case(&reference.sha256) => Ok(()),
            Ok(_) => Err(format!(
                "evidence digest changed: {}",
                reference.path.display()
            )),
            Err(e) => Err(e.clone()),
        }
    }
}

// Index the saved inventory once; do not rescan all roots for every member.
fn measurement_index(inventory: &InventoryReport) -> BTreeMap<PathBuf, MemberMeasurement> {
    let mut index: BTreeMap<PathBuf, MemberMeasurement> = BTreeMap::new();
    let mut insert = |observation: MemberMeasurement| {
        let path = observation.path.clone();
        if let Some(prior) = index.get_mut(&path) {
            if prior != &observation {
                *prior = unavailable_measurement(
                    &path,
                    "Conflicting exact saved inventory observations",
                );
            }
        } else {
            index.insert(path, observation);
        }
    };
    for root in &inventory.roots {
        insert(MemberMeasurement {
            path: root.path.clone(),
            filesystem: Some(root.filesystem.clone()),
            complete: root.complete
                && root.traversal.status == InventoryTraversalStatus::Complete
                && root.traversal.incomplete_reasons.is_empty()
                && root.traversal.scan_error_count == 0
                && root.errors.is_empty()
                && root.metrics.errors == 0
                && root.metrics.private_reclaimable_complete,
            metrics: Some(root.metrics.clone()),
            issue: None,
        });
        for entry in &root.entries {
            insert(MemberMeasurement {
                path: entry.path.clone(),
                filesystem: Some(root.filesystem.clone()),
                complete: entry.traversal == InventoryTraversalStatus::Complete
                    && entry.traversal_incomplete_reasons.is_empty()
                    && entry.metrics.errors == 0
                    && entry.metrics.private_reclaimable_complete,
                metrics: Some(entry.metrics.clone()),
                issue: None,
            });
        }
    }
    index
}

fn unavailable_measurement(path: &Path, issue: &str) -> MemberMeasurement {
    MemberMeasurement {
        path: path.to_owned(),
        filesystem: None,
        complete: false,
        metrics: None,
        issue: Some(issue.into()),
    }
}

fn measurement(index: &BTreeMap<PathBuf, MemberMeasurement>, path: &Path) -> MemberMeasurement {
    index.get(path).cloned().unwrap_or_else(|| {
        unavailable_measurement(
            path,
            "No exact saved inventory observation; ancestor totals are not member measurements",
        )
    })
}

fn assess(
    family: Family,
    inventory: &BTreeMap<PathBuf, MemberMeasurement>,
    evidence: &mut EvidenceReader,
) -> FamilyAssessment {
    let mut reasons = Vec::new();
    if !family.membership_complete {
        reasons.push("Owner has not recorded complete family membership".into());
    }
    if let Err(e) = evidence.check(&family.lineage) {
        reasons.push(e);
    }
    for member in &family.members {
        match member.disposition {
            Disposition::Active | Disposition::Retained | Disposition::Unknown => reasons.push(
                format!("{} is {:?}", member.path.display(), member.disposition),
            ),
            Disposition::Regenerable | Disposition::Archived => {
                let mut required = vec![("owner release", &member.release)];
                if member.disposition == Disposition::Archived {
                    required.extend([
                        ("verification contract", &member.verification),
                        ("recovery instructions", &member.recovery),
                    ]);
                }
                for (kind, reference) in required {
                    match reference {
                        Some(reference) => {
                            if let Err(e) = evidence.check(reference) {
                                reasons.push(e);
                            }
                        }
                        None => reasons.push(format!("{} lacks {kind}", member.path.display())),
                    }
                }
            }
        }
    }
    let mut state = if reasons.is_empty() {
        ReviewState::RecordedCompleted
    } else {
        ReviewState::RetainedOrUnresolved
    };
    if let Some(retirement) = &family.retirement {
        // A retired declaration must never re-enter the candidate queue, even
        // when its receipt is unavailable. Report the unresolved record instead.
        state = match evidence.check(retirement) {
            Ok(()) => ReviewState::RecordedRetired,
            Err(e) => {
                reasons.push(e);
                ReviewState::RetainedOrUnresolved
            }
        };
    }
    let members: Vec<_> = family
        .members
        .iter()
        .map(|m| measurement(inventory, &m.path))
        .collect();
    let filesystems: BTreeSet<_> = members
        .iter()
        .filter_map(|m| m.filesystem.as_ref())
        .collect();
    let disjoint = family.members.iter().enumerate().all(|(i, member)| {
        family.members[..i]
            .iter()
            .all(|m| !overlaps(&member.path, &m.path))
    });
    let complete = disjoint && members.iter().all(|m| m.complete) && filesystems.len() == 1;
    if !complete {
        reasons.push("Measurements incomplete, overlapping, conflicting, or on different filesystems; no family reclaim floor".into());
    }
    let private_floor_bytes = complete
        .then(|| {
            members.iter().try_fold(0u64, |sum, m| {
                sum.checked_add(m.metrics.as_ref()?.private_reclaimable_bytes)
            })
        })
        .flatten();
    let largest_member_allocated_bytes = members
        .iter()
        .filter_map(|m| m.metrics.as_ref().map(|m| m.allocated_bytes))
        .max()
        .unwrap_or(0);
    let largest_member_nonprivate_bytes = complete.then(|| {
        members
            .iter()
            .filter_map(|m| m.metrics.as_ref())
            .map(|m| {
                m.allocated_bytes
                    .saturating_sub(m.private_reclaimable_bytes)
            })
            .max()
            .unwrap_or(0)
    });
    let shared_extent_review =
        family.members.len() > 1 && largest_member_nonprivate_bytes.is_some_and(|n| n > 0);
    FamilyAssessment {
        declaration: family,
        state,
        reasons,
        members,
        private_floor_bytes,
        largest_member_allocated_bytes,
        largest_member_nonprivate_bytes,
        shared_extent_review,
        overlaps_other_families: Vec::new(),
    }
}

pub fn collect_families(options: FamilyCollectOptions) -> Result<FamilyReport> {
    ensure!(
        !options.family_manifests.is_empty() && options.family_manifests.len() <= MAX_FAMILIES,
        "expected 1..={MAX_FAMILIES} family manifests"
    );
    let inventory_bytes = read_bounded(&options.inventory_manifest, MAX_INPUT_BYTES)?;
    let inventory: InventoryReport =
        serde_json::from_slice(&inventory_bytes).context("invalid inventory manifest")?;
    ensure!(
        inventory.inventory_version == INVENTORY_VERSION,
        "unsupported inventory version"
    );
    ensure!(
        inventory.options.one_filesystem,
        "family review requires one-filesystem inventory observations"
    );
    let measurements = measurement_index(&inventory);
    let mut families = Vec::new();
    let mut ids = BTreeSet::new();
    let mut member_count = 0;
    let mut hashes = BTreeMap::new();
    let mut input_budget = MAX_INPUT_BYTES;
    let mut evidence = EvidenceReader {
        cached: BTreeMap::new(),
        remaining: MAX_INPUT_BYTES,
    };
    for source in &options.family_manifests {
        let bytes = read_bounded(source, MAX_RECORD_BYTES.min(input_budget))?;
        input_budget -= bytes.len() as u64;
        let manifest: FamilyManifest =
            serde_json::from_slice(&bytes).context("invalid family manifest")?;
        ensure!(manifest.family_version == 1, "unsupported family version");
        hashes.insert(source.clone(), digest(&bytes));
        for family in manifest.families {
            ensure!(
                !family.id.trim().is_empty()
                    && !family.owner.trim().is_empty()
                    && family.observed_at_unix > 0,
                "family identity/owner/observation required"
            );
            ensure!(
                ids.insert(family.id.clone()),
                "duplicate family id: {}",
                family.id
            );
            ensure!(ids.len() <= MAX_FAMILIES, "too many families");
            member_count += family.members.len();
            ensure!(
                !family.members.is_empty() && member_count <= MAX_MEMBERS,
                "invalid family member count"
            );
            for (i, member) in family.members.iter().enumerate() {
                ensure!(
                    normalized_absolute(&member.path),
                    "member must be an absolute normalized non-root path: {}",
                    member.path.display()
                );
                ensure!(
                    family.members[..i]
                        .iter()
                        .all(|m| !overlaps(&member.path, &m.path)),
                    "duplicate or overlapping family members: {}",
                    family.id
                );
            }
            families.push(assess(family, &measurements, &mut evidence));
        }
    }
    order_assessments(&mut families);
    Ok(FamilyReport {report_version:1,authority:"report_only_owner_record_correlation",inventory_manifest:options.inventory_manifest,
        inventory_sha256:digest(&inventory_bytes),inventory_observed_at_unix:inventory.generated_at_unix,
        family_manifest_sha256:hashes,families,limits:[
            "Saved observations only: no current liveness, path identity, protection, or deletion approval is established.",
            "Evidence digests bind existing owner assertions and verification contracts; archive bytes are not rehashed or restored.",
            "Nonprivate allocation is a review signal, not guaranteed family reclaim; other references may survive outside the family. Family totals are non-additive.",
            "Use the existing exact-batch workflow and fresh safety checks for retirement. Measure volume free space afterward; sparse-image backing capacity and compaction are separate.",
        ]})
}

fn order_assessments(families: &mut [FamilyAssessment]) {
    for i in 0..families.len() {
        for j in i + 1..families.len() {
            if families[i].declaration.members.iter().any(|a| {
                families[j]
                    .declaration
                    .members
                    .iter()
                    .any(|b| overlaps(&a.path, &b.path))
            }) {
                let left = families[i].declaration.id.clone();
                let right = families[j].declaration.id.clone();
                families[i].overlaps_other_families.push(right);
                families[j].overlaps_other_families.push(left);
            }
        }
    }
    // Give completed families with substantial nonprivate allocation their own
    // front-of-report review lane. Never sum allocated clone sizes or feed this
    // review ordering into cleanup's private-byte execution ranking.
    families.sort_by_key(|f| {
        (
            match f.state {
                ReviewState::RecordedCompleted => 0,
                ReviewState::RetainedOrUnresolved => 1,
                ReviewState::RecordedRetired => 2,
            },
            !f.shared_extent_review,
            std::cmp::Reverse(f.largest_member_nonprivate_bytes.unwrap_or(0)),
            std::cmp::Reverse(f.private_floor_bytes.unwrap_or(0)),
            f.declaration.id.clone(),
        )
    });
}

pub fn print_family_report(report: &FamilyReport) {
    println!("Artifact families — saved-record review, no execution authority");
    println!(
        "Inventory observed at Unix {} | {}",
        report.inventory_observed_at_unix,
        report.inventory_manifest.display()
    );
    print_assessments(&report.families);
    for limit in report.limits {
        println!("{limit}");
    }
}

fn print_assessments(families: &[FamilyAssessment]) {
    for (state, title) in [
        (
            ReviewState::RecordedCompleted,
            "Recorded completed families",
        ),
        (
            ReviewState::RetainedOrUnresolved,
            "Retained or unresolved families",
        ),
        (ReviewState::RecordedRetired, "Recorded retired families"),
    ] {
        println!("\n{title}:");
        for family in families.iter().filter(|f| f.state == state) {
            let size = |n: Option<u64>| {
                n.map(crate::format_bytes)
                    .unwrap_or_else(|| "unavailable".into())
            };
            println!("  {} | {} members | private floor {} | largest member allocation {} | largest nonprivate allocation {} (review signal only)",
                family.declaration.id,family.members.len(),size(family.private_floor_bytes),crate::format_bytes(family.largest_member_allocated_bytes),size(family.largest_member_nonprivate_bytes));
            println!(
                "    owner {} | retention observed at Unix {}",
                family.declaration.owner, family.declaration.observed_at_unix
            );
            if family.shared_extent_review {
                println!("    Review the family together: shared blocks can make individual private floors misleading.");
            }
            for reason in &family.reasons {
                println!("    {reason}");
            }
            if !family.overlaps_other_families.is_empty() {
                println!(
                    "    Non-additive overlap: {}",
                    family.overlaps_other_families.join(", ")
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
