use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const INVENTORY_VERSION: u64 = 1;
const MAX_OPEN_DIRECTORY_READERS: usize = 64;

#[derive(Debug, Clone)]
pub struct InventoryOptions {
    /// Number of directory levels to retain in the report. The scanner still
    /// visits deeper descendants so each retained directory has a recursive
    /// total.
    pub display_depth: usize,
    /// Maximum number of children retained beneath each displayed directory.
    pub top: usize,
    /// Hard bound on directory entries visited across all roots.
    pub max_entries: u64,
    /// Stay on the root's filesystem. This is the safe default for both
    /// accounting and traversal cost.
    pub one_filesystem: bool,
}

impl Default for InventoryOptions {
    fn default() -> Self {
        Self {
            display_depth: 2,
            top: 20,
            max_entries: 2_000_000,
            one_filesystem: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InventoryReport {
    pub inventory_version: u64,
    pub generated_at_unix: u64,
    pub options: InventoryReportOptions,
    pub roots: Vec<InventoryRoot>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InventoryReportOptions {
    pub display_depth: usize,
    pub top: usize,
    pub max_entries: u64,
    pub one_filesystem: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InventoryRoot {
    pub path: PathBuf,
    pub filesystem: String,
    /// Legacy traversal-completeness bit retained in inventory v1. New
    /// reports also carry structured `traversal` evidence; old v1 reports
    /// deserialize it as `unknown`.
    pub complete: bool,
    #[serde(default)]
    pub traversal: InventoryTraversalEvidence,
    pub visited_entries: u64,
    pub metrics: InventoryMetrics,
    pub entries: Vec<InventoryEntry>,
    pub errors: Vec<InventoryScanError>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InventoryEntry {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    pub parent: PathBuf,
    pub depth: usize,
    /// Whether the recursive totals observed beneath this retained entry are
    /// complete. Old inventory v1 reports deserialize this as `unknown`
    /// rather than silently upgrading unproven evidence.
    #[serde(default)]
    pub traversal: InventoryTraversalStatus,
    /// Entry-local causes that made this retained aggregate incomplete. Old
    /// inventory v1 reports omit this additive evidence and deserialize it as
    /// empty, which keeps their measurement qualifier conservative.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traversal_incomplete_reasons: Vec<InventoryTraversalIncompleteReason>,
    pub metrics: InventoryMetrics,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct InventoryTraversalEvidence {
    #[serde(default)]
    pub status: InventoryTraversalStatus,
    #[serde(default)]
    pub incomplete_reasons: Vec<InventoryTraversalIncompleteReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_budget_exhaustion: Option<InventoryEntryBudgetExhaustion>,
    #[serde(default)]
    pub scan_error_count: u64,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InventoryTraversalStatus {
    /// The report predates structured traversal evidence.
    #[default]
    Unknown,
    Complete,
    Incomplete,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum InventoryTraversalIncompleteReason {
    EntryBudgetExhausted,
    ScanErrors,
    UnresolvedHardlinkAttribution,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct InventoryEntryBudgetExhaustion {
    pub configured_entries: u64,
    pub consumed_entries: u64,
    pub pending_directories: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct InventoryMetrics {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    /// Conservative bytes private to the files visited beneath this path.
    /// On APFS this comes from ATTR_CMNEXT_PRIVATESIZE and is the immediately
    /// reclaimable floor. Shared clone extents can make whole-tree reclaim
    /// larger than this value.
    pub private_reclaimable_bytes: u64,
    pub private_reclaimable_complete: bool,
    pub files: u64,
    pub directories: u64,
    pub hardlink_duplicates: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InventoryScanError {
    pub path: PathBuf,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
struct MetricsAccumulator {
    logical_bytes: u64,
    allocated_bytes: u64,
    private_reclaimable_bytes: u64,
    private_unknown_files: u64,
    files: u64,
    directories: u64,
    hardlink_duplicates: u64,
    errors: u64,
}

impl MetricsAccumulator {
    fn finish(&self) -> InventoryMetrics {
        InventoryMetrics {
            logical_bytes: self.logical_bytes,
            allocated_bytes: self.allocated_bytes,
            private_reclaimable_bytes: self.private_reclaimable_bytes,
            private_reclaimable_complete: self.private_unknown_files == 0,
            files: self.files,
            directories: self.directories,
            hardlink_duplicates: self.hardlink_duplicates,
            errors: self.errors,
        }
    }
}

#[derive(Debug)]
struct FileMeasurement {
    logical_bytes: u64,
    allocated_bytes: u64,
    private_reclaimable_bytes: Option<u64>,
}

#[derive(Debug)]
struct DirectoryEntryMeasurement {
    name: std::ffi::OsString,
    kind: EntryKind,
    file_id: Option<u64>,
    link_count: Option<u64>,
    file: Option<FileMeasurement>,
}

#[derive(Debug)]
struct PendingHardlink {
    expected_links: u64,
    observed_links: u64,
    common_parent: PathBuf,
    file: FileMeasurement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Directory,
    Other,
}

#[derive(Debug)]
struct DirectoryVisit {
    visited_entries: u64,
    exhausted: bool,
}

#[derive(Debug)]
struct PendingDirectory {
    path: PathBuf,
    reader: Option<DirectoryReader>,
    device: Option<u64>,
}

impl PendingDirectory {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            reader: None,
            device: None,
        }
    }
}

#[derive(Debug)]
enum DirectoryReader {
    Portable(portable::DirectoryReader),
    #[cfg(target_os = "macos")]
    Macos(macos::DirectoryReader),
}

impl DirectoryReader {
    fn open(path: &Path) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        {
            macos::DirectoryReader::open(path).map(Self::Macos)
        }
        #[cfg(not(target_os = "macos"))]
        {
            portable::DirectoryReader::open(path).map(Self::Portable)
        }
    }

    fn visit<F>(
        &mut self,
        _path: &Path,
        max_entries: u64,
        visitor: &mut F,
    ) -> io::Result<DirectoryVisit>
    where
        F: FnMut(io::Result<DirectoryEntryMeasurement>),
    {
        match self {
            Self::Portable(reader) => reader.visit(max_entries, visitor),
            #[cfg(target_os = "macos")]
            Self::Macos(reader) => match reader.visit(max_entries, visitor) {
                Ok(visit) => Ok(visit),
                // EINVAL, ENOTSUP, and ENOSYS cover filesystems or older
                // kernels that cannot vend the extended common attributes.
                // Fall back only before the APFS reader has yielded entries,
                // avoiding duplicate accounting after a mid-scan failure.
                Err(error)
                    if !reader.has_yielded_entries()
                        && matches!(error.raw_os_error(), Some(22 | 45 | 78)) =>
                {
                    let mut fallback = portable::DirectoryReader::open(_path)?;
                    let visit = fallback.visit(max_entries, visitor)?;
                    *self = Self::Portable(fallback);
                    Ok(visit)
                }
                Err(error) => Err(error),
            },
        }
    }
}

pub fn inventory(paths: &[PathBuf], options: InventoryOptions) -> Result<InventoryReport> {
    inventory_with_root_limit(paths, options, None)
}

/// Completion passes spend a bounded allowance on one root at a time; ordinary
/// inventory retains equal sharing. Used by the generated collector and schedule.
pub(crate) fn measurement_budget(
    remaining: u64,
    roots: u64,
    per_root: u64,
    prefer_completion: bool,
) -> u64 {
    if prefer_completion {
        remaining.min(per_root)
    } else {
        per_root.min(remaining.saturating_add(roots.saturating_sub(1)) / roots)
    }
}

pub(crate) fn inventory_with_root_limit(
    paths: &[PathBuf],
    options: InventoryOptions,
    max_entries_per_root: Option<u64>,
) -> Result<InventoryReport> {
    anyhow::ensure!(!paths.is_empty(), "inventory requires at least one path");
    anyhow::ensure!(options.top > 0, "inventory top must be at least 1");
    anyhow::ensure!(
        options.max_entries > 0,
        "inventory max_entries must be at least 1"
    );

    let generated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let report_options = InventoryReportOptions {
        display_depth: options.display_depth,
        top: options.top,
        max_entries: options.max_entries,
        one_filesystem: options.one_filesystem,
    };
    let mut remaining_entries = options.max_entries;
    let mut roots = Vec::with_capacity(paths.len());
    for (index, path) in paths.iter().enumerate() {
        let remaining_roots = u64::try_from(paths.len() - index).unwrap_or(u64::MAX);
        let fair_share =
            remaining_entries.saturating_add(remaining_roots.saturating_sub(1)) / remaining_roots;
        let root_budget = max_entries_per_root
            .map(|limit| limit.min(fair_share))
            .unwrap_or(fair_share);
        let mut root_remaining = root_budget;
        roots.push(scan_root(path, &options, &mut root_remaining)?);
        remaining_entries = remaining_entries.saturating_sub(root_budget - root_remaining);
    }

    Ok(InventoryReport {
        inventory_version: INVENTORY_VERSION,
        generated_at_unix,
        options: report_options,
        roots,
    })
}

fn scan_root(
    requested: &Path,
    options: &InventoryOptions,
    remaining_entries: &mut u64,
) -> Result<InventoryRoot> {
    let configured_entry_budget = *remaining_entries;
    let requested_metadata = fs::symlink_metadata(requested)
        .with_context(|| format!("read inventory root metadata for {}", requested.display()))?;
    anyhow::ensure!(
        !requested_metadata.file_type().is_symlink(),
        "inventory root is a symlink: {}",
        requested.display()
    );
    let root = requested
        .canonicalize()
        .with_context(|| format!("canonicalize inventory root {}", requested.display()))?;
    let metadata = fs::metadata(&root)
        .with_context(|| format!("read inventory root metadata for {}", root.display()))?;
    anyhow::ensure!(
        metadata.is_dir() || metadata.is_file(),
        "inventory root is not a regular file or directory: {}",
        root.display()
    );

    let root_device = metadata_device(&metadata);
    let filesystem = root_device
        .map(|device| format!("device:{device}"))
        .unwrap_or_else(|| "unknown".to_string());
    if metadata.is_file() {
        return scan_file_root(root, filesystem, &metadata, remaining_entries);
    }

    let mut unopened_directories = VecDeque::from([PendingDirectory::new(root.clone())]);
    let mut open_directory_readers = VecDeque::new();
    let mut seen_files = HashSet::new();
    let mut pending_hardlinks: HashMap<(u64, u64), PendingHardlink> = HashMap::new();
    let mut aggregates = BTreeMap::new();
    aggregates.insert(root.clone(), MetricsAccumulator::default());
    let mut incomplete_aggregates: BTreeMap<PathBuf, BTreeSet<InventoryTraversalIncompleteReason>> =
        BTreeMap::new();
    add_directory(&mut aggregates, &root);
    let mut visited_entries = 0u64;
    let mut complete = true;
    let mut entry_budget_exhaustion = None;
    let mut errors = Vec::new();
    loop {
        if *remaining_entries == 0 {
            let pending_directories = unopened_directories
                .len()
                .saturating_add(open_directory_readers.len());
            if pending_directories > 0 {
                complete = false;
                for pending in unopened_directories
                    .iter()
                    .chain(open_directory_readers.iter())
                {
                    mark_traversal_incomplete(
                        &aggregates,
                        &mut incomplete_aggregates,
                        &pending.path,
                        InventoryTraversalIncompleteReason::EntryBudgetExhausted,
                    );
                }
                entry_budget_exhaustion = Some(InventoryEntryBudgetExhaustion {
                    configured_entries: configured_entry_budget,
                    consumed_entries: visited_entries,
                    pending_directories: u64::try_from(pending_directories).unwrap_or(u64::MAX),
                });
            }
            break;
        }

        while open_directory_readers.len() < MAX_OPEN_DIRECTORY_READERS {
            let Some(mut pending) = unopened_directories.pop_front() else {
                break;
            };
            let directory = &pending.path;
            let directory_metadata = match fs::symlink_metadata(directory) {
                Ok(metadata) => metadata,
                Err(error) => {
                    record_error(&mut aggregates, directory, &error.to_string());
                    mark_traversal_incomplete(
                        &aggregates,
                        &mut incomplete_aggregates,
                        directory,
                        InventoryTraversalIncompleteReason::ScanErrors,
                    );
                    push_error(&mut errors, directory, error.to_string());
                    complete = false;
                    continue;
                }
            };
            if !directory_metadata.is_dir() {
                let message = "queued inventory directory is no longer a directory";
                record_error(&mut aggregates, directory, message);
                mark_traversal_incomplete(
                    &aggregates,
                    &mut incomplete_aggregates,
                    directory,
                    InventoryTraversalIncompleteReason::ScanErrors,
                );
                push_error(&mut errors, directory, message.to_string());
                complete = false;
                continue;
            }
            pending.device = metadata_device(&directory_metadata);
            if options.one_filesystem && pending.device != root_device {
                continue;
            }
            pending.reader = match DirectoryReader::open(directory) {
                Ok(reader) => Some(reader),
                Err(error) => {
                    record_error(&mut aggregates, directory, &error.to_string());
                    mark_traversal_incomplete(
                        &aggregates,
                        &mut incomplete_aggregates,
                        directory,
                        InventoryTraversalIncompleteReason::ScanErrors,
                    );
                    push_error(&mut errors, directory, error.to_string());
                    complete = false;
                    continue;
                }
            };
            open_directory_readers.push_back(pending);
            debug_assert!(open_directory_readers.len() <= MAX_OPEN_DIRECTORY_READERS);
        }

        let Some(mut pending) = open_directory_readers.pop_front() else {
            break;
        };
        let directory = &pending.path;
        let queued_directories = u64::try_from(
            unopened_directories
                .len()
                .saturating_add(open_directory_readers.len())
                .saturating_add(1),
        )
        .unwrap_or(u64::MAX);
        let directory_budget = directory_visit_budget(*remaining_entries, queued_directories);
        let directory_device = pending.device;
        let mut yielded_entries = 0u64;
        let visit = pending
            .reader
            .as_mut()
            .expect("directory reader was initialized")
            .visit(directory, directory_budget, &mut |result: io::Result<
                DirectoryEntryMeasurement,
            >| {
                yielded_entries = yielded_entries.saturating_add(1);
                let entry = match result {
                    Ok(entry) => entry,
                    Err(error) => {
                        record_error(&mut aggregates, directory, &error.to_string());
                        mark_traversal_incomplete(
                            &aggregates,
                            &mut incomplete_aggregates,
                            directory,
                            InventoryTraversalIncompleteReason::ScanErrors,
                        );
                        push_error(&mut errors, directory, error.to_string());
                        complete = false;
                        return;
                    }
                };
                let path = directory.join(&entry.name);
                match entry.kind {
                    EntryKind::Directory => {
                        let depth = relative_depth(&root, &path);
                        if depth <= options.display_depth {
                            aggregates.entry(path.clone()).or_default();
                        }
                        add_directory(&mut aggregates, &path);
                        unopened_directories.push_back(PendingDirectory::new(path));
                    }
                    EntryKind::File => {
                        let file_key = entry
                            .file_id
                            .map(|file_id| (directory_device.unwrap_or(0), file_id));
                        let duplicate = file_key
                            .map(|file_key| !seen_files.insert(file_key))
                            .unwrap_or(false);
                        if duplicate {
                            add_hardlink_duplicate(&mut aggregates, &path);
                            if let Some(pending) =
                                file_key.and_then(|key| pending_hardlinks.get_mut(&key))
                            {
                                pending.observed_links += 1;
                                narrow_common_parent(&mut pending.common_parent, &path);
                            }
                        } else if let Some(file) = entry.file {
                            if entry.link_count.unwrap_or(1) > 1 {
                                if let Some(file_key) = file_key {
                                    pending_hardlinks.insert(
                                        file_key,
                                        PendingHardlink {
                                            expected_links: entry.link_count.unwrap_or(1),
                                            observed_links: 1,
                                            common_parent: path
                                                .parent()
                                                .expect("file has a parent")
                                                .to_path_buf(),
                                            file,
                                        },
                                    );
                                } else {
                                    add_file(
                                        &mut aggregates,
                                        &path,
                                        &FileMeasurement {
                                            private_reclaimable_bytes: file
                                                .private_reclaimable_bytes
                                                .map(|_| 0),
                                            ..file
                                        },
                                    );
                                }
                            } else {
                                add_file(&mut aggregates, &path, &file);
                            }
                        } else {
                            let message = "file attributes were unavailable";
                            record_error(&mut aggregates, &path, message);
                            mark_traversal_incomplete(
                                &aggregates,
                                &mut incomplete_aggregates,
                                &path,
                                InventoryTraversalIncompleteReason::ScanErrors,
                            );
                            push_error(&mut errors, &path, message.to_string());
                            complete = false;
                        }
                    }
                    EntryKind::Other => {}
                }
            });
        let visit = charge_directory_visit(
            visit,
            yielded_entries,
            &mut visited_entries,
            remaining_entries,
        );
        let visit = match visit {
            Ok(visit) => visit,
            Err(error) => {
                record_error(&mut aggregates, directory, &error.to_string());
                mark_traversal_incomplete(
                    &aggregates,
                    &mut incomplete_aggregates,
                    directory,
                    InventoryTraversalIncompleteReason::ScanErrors,
                );
                push_error(&mut errors, directory, error.to_string());
                complete = false;
                continue;
            }
        };
        if !visit.exhausted {
            open_directory_readers.push_back(pending);
        }
    }

    for pending in pending_hardlinks.into_values() {
        if !complete && pending.observed_links < pending.expected_links {
            mark_traversal_incomplete(
                &aggregates,
                &mut incomplete_aggregates,
                &pending.common_parent,
                InventoryTraversalIncompleteReason::UnresolvedHardlinkAttribution,
            );
        }
        let private_reclaimable_bytes = if pending.observed_links >= pending.expected_links {
            pending.file.private_reclaimable_bytes
        } else {
            pending.file.private_reclaimable_bytes.map(|_| 0)
        };
        add_file(
            &mut aggregates,
            &pending.common_parent,
            &FileMeasurement {
                private_reclaimable_bytes,
                ..pending.file
            },
        );
    }

    let root_metrics = aggregates
        .get(&root)
        .expect("root aggregate exists")
        .finish();
    let traversal = traversal_evidence(complete, entry_budget_exhaustion, root_metrics.errors);
    let entries = retained_entries(&root, aggregates, &incomplete_aggregates, options.top);
    Ok(InventoryRoot {
        path: root,
        filesystem,
        complete,
        traversal,
        visited_entries,
        metrics: root_metrics,
        entries,
        errors,
    })
}

fn charge_directory_visit(
    visit: io::Result<DirectoryVisit>,
    yielded_entries: u64,
    visited_entries: &mut u64,
    remaining_entries: &mut u64,
) -> io::Result<DirectoryVisit> {
    if let Ok(completed) = &visit {
        debug_assert_eq!(completed.visited_entries, yielded_entries);
    }
    *visited_entries = visited_entries.saturating_add(yielded_entries);
    *remaining_entries = remaining_entries.saturating_sub(yielded_entries);
    visit
}

fn directory_visit_budget(remaining_entries: u64, queued_directories: u64) -> u64 {
    remaining_entries.saturating_add(queued_directories.saturating_sub(1))
        / queued_directories.max(1)
}

fn scan_file_root(
    root: PathBuf,
    filesystem: String,
    metadata: &fs::Metadata,
    remaining_entries: &mut u64,
) -> Result<InventoryRoot> {
    if *remaining_entries == 0 {
        return Ok(InventoryRoot {
            path: root,
            filesystem,
            complete: false,
            traversal: traversal_evidence(
                false,
                Some(InventoryEntryBudgetExhaustion {
                    configured_entries: 0,
                    consumed_entries: 0,
                    pending_directories: 0,
                }),
                0,
            ),
            visited_entries: 0,
            metrics: MetricsAccumulator::default().finish(),
            entries: Vec::new(),
            errors: Vec::new(),
        });
    }

    let mut metrics = MetricsAccumulator::default();
    let link_count = metadata_link_count(metadata).unwrap_or(1);
    let private_reclaimable_bytes = if link_count > 1 {
        // An exact file root cannot prove that removing this one directory
        // entry will release the inode's extents.
        Some(0)
    } else {
        private_reclaimable_bytes(&root)?
    };
    metrics.logical_bytes = metadata.len();
    metrics.allocated_bytes = metadata_allocated_bytes(metadata);
    metrics.files = 1;
    if let Some(private) = private_reclaimable_bytes {
        metrics.private_reclaimable_bytes = private;
    } else {
        metrics.private_unknown_files = 1;
    }
    *remaining_entries -= 1;

    Ok(InventoryRoot {
        path: root,
        filesystem,
        complete: true,
        traversal: traversal_evidence(true, None, 0),
        visited_entries: 1,
        metrics: metrics.finish(),
        entries: Vec::new(),
        errors: Vec::new(),
    })
}

fn add_directory(aggregates: &mut BTreeMap<PathBuf, MetricsAccumulator>, path: &Path) {
    for key in aggregate_keys(aggregates, path) {
        aggregates
            .get_mut(&key)
            .expect("aggregate key exists")
            .directories += 1;
    }
}

fn add_file(
    aggregates: &mut BTreeMap<PathBuf, MetricsAccumulator>,
    path: &Path,
    file: &FileMeasurement,
) {
    for key in aggregate_keys(aggregates, path) {
        let metrics = aggregates.get_mut(&key).expect("aggregate key exists");
        metrics.logical_bytes = metrics.logical_bytes.saturating_add(file.logical_bytes);
        metrics.allocated_bytes = metrics.allocated_bytes.saturating_add(file.allocated_bytes);
        metrics.files += 1;
        if let Some(private) = file.private_reclaimable_bytes {
            metrics.private_reclaimable_bytes =
                metrics.private_reclaimable_bytes.saturating_add(private);
        } else {
            metrics.private_unknown_files += 1;
        }
    }
}

fn narrow_common_parent(common: &mut PathBuf, path: &Path) {
    while !path.starts_with(&*common) {
        if !common.pop() {
            break;
        }
    }
}

fn add_hardlink_duplicate(aggregates: &mut BTreeMap<PathBuf, MetricsAccumulator>, path: &Path) {
    for key in aggregate_keys(aggregates, path) {
        aggregates
            .get_mut(&key)
            .expect("aggregate key exists")
            .hardlink_duplicates += 1;
    }
}

fn record_error(
    aggregates: &mut BTreeMap<PathBuf, MetricsAccumulator>,
    path: &Path,
    _message: &str,
) {
    for key in aggregate_keys(aggregates, path) {
        aggregates
            .get_mut(&key)
            .expect("aggregate key exists")
            .errors += 1;
    }
}

fn mark_traversal_incomplete(
    aggregates: &BTreeMap<PathBuf, MetricsAccumulator>,
    incomplete_aggregates: &mut BTreeMap<PathBuf, BTreeSet<InventoryTraversalIncompleteReason>>,
    path: &Path,
    reason: InventoryTraversalIncompleteReason,
) {
    for key in aggregate_keys(aggregates, path) {
        incomplete_aggregates.entry(key).or_default().insert(reason);
    }
}

fn traversal_evidence(
    complete: bool,
    entry_budget_exhaustion: Option<InventoryEntryBudgetExhaustion>,
    scan_error_count: u64,
) -> InventoryTraversalEvidence {
    let mut incomplete_reasons = Vec::new();
    if entry_budget_exhaustion.is_some() {
        incomplete_reasons.push(InventoryTraversalIncompleteReason::EntryBudgetExhausted);
    }
    if scan_error_count > 0 {
        incomplete_reasons.push(InventoryTraversalIncompleteReason::ScanErrors);
    }
    InventoryTraversalEvidence {
        status: if complete {
            InventoryTraversalStatus::Complete
        } else {
            InventoryTraversalStatus::Incomplete
        },
        incomplete_reasons,
        entry_budget_exhaustion,
        scan_error_count,
    }
}

fn aggregate_keys(aggregates: &BTreeMap<PathBuf, MetricsAccumulator>, path: &Path) -> Vec<PathBuf> {
    path.ancestors()
        .filter(|ancestor| aggregates.contains_key(*ancestor))
        .map(Path::to_path_buf)
        .collect()
}

fn push_error(errors: &mut Vec<InventoryScanError>, path: &Path, message: String) {
    const MAX_RECORDED_ERRORS: usize = 100;
    if errors.len() < MAX_RECORDED_ERRORS {
        errors.push(InventoryScanError {
            path: path.to_path_buf(),
            message,
        });
    }
}

fn retained_entries(
    root: &Path,
    aggregates: BTreeMap<PathBuf, MetricsAccumulator>,
    incomplete_aggregates: &BTreeMap<PathBuf, BTreeSet<InventoryTraversalIncompleteReason>>,
    top: usize,
) -> Vec<InventoryEntry> {
    let mut by_parent: BTreeMap<PathBuf, Vec<InventoryEntry>> = BTreeMap::new();
    for (path, metrics) in aggregates {
        if path == root {
            continue;
        }
        let Some(parent) = path.parent().map(Path::to_path_buf) else {
            continue;
        };
        let traversal_incomplete_reasons: Vec<InventoryTraversalIncompleteReason> =
            incomplete_aggregates
                .get(&path)
                .map(|reasons| reasons.iter().copied().collect())
                .unwrap_or_default();
        by_parent
            .entry(parent.clone())
            .or_default()
            .push(InventoryEntry {
                relative_path: path.strip_prefix(root).unwrap_or(&path).to_path_buf(),
                depth: relative_depth(root, &path),
                traversal: if traversal_incomplete_reasons.is_empty() {
                    InventoryTraversalStatus::Complete
                } else {
                    InventoryTraversalStatus::Incomplete
                },
                traversal_incomplete_reasons,
                path,
                parent,
                metrics: metrics.finish(),
            });
    }
    for entries in by_parent.values_mut() {
        entries.sort_by_key(|entry| {
            let preferred_bytes = if entry.metrics.private_reclaimable_complete {
                entry.metrics.private_reclaimable_bytes
            } else {
                entry.metrics.allocated_bytes
            };
            (
                Reverse(preferred_bytes),
                Reverse(entry.metrics.allocated_bytes),
                entry.path.clone(),
            )
        });
        entries.truncate(top);
    }

    let mut retained = Vec::new();
    let mut parents = VecDeque::from([root.to_path_buf()]);
    while let Some(parent) = parents.pop_front() {
        if let Some(children) = by_parent.remove(&parent) {
            for child in children {
                parents.push_back(child.path.clone());
                retained.push(child);
            }
        }
    }
    retained
}

fn relative_depth(root: &Path, path: &Path) -> usize {
    path.strip_prefix(root)
        .map(|relative| relative.components().count())
        .unwrap_or(0)
}

pub fn print_inventory(report: &InventoryReport) {
    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    write_inventory(&mut stdout, report).expect("write inventory report");
}

fn write_inventory(writer: &mut impl Write, report: &InventoryReport) -> io::Result<()> {
    for root in &report.roots {
        writeln!(writer, "{}", root.path.display())?;
        writeln!(
            writer,
            "  private {}{} | allocated {}{} | logical {}{} | {} files | {} dirs | {} entries scanned{}",
            format_bytes(root.metrics.private_reclaimable_bytes),
            private_measurement_qualifier(
                root.traversal.status,
                traversal_is_lower_bound(&root.traversal),
                root.metrics.private_reclaimable_complete,
            ),
            format_bytes(root.metrics.allocated_bytes),
            traversal_measurement_qualifier(
                root.traversal.status,
                traversal_is_lower_bound(&root.traversal),
            ),
            format_bytes(root.metrics.logical_bytes),
            traversal_measurement_qualifier(
                root.traversal.status,
                traversal_is_lower_bound(&root.traversal),
            ),
            root.metrics.files,
            root.metrics.directories,
            root.visited_entries,
            traversal_status_qualifier(root.traversal.status),
        )?;
        if let Some(budget) = &root.traversal.entry_budget_exhaustion {
            writeln!(
                writer,
                "  entry budget exhausted: {} of {} entries consumed | {} directories pending",
                budget.consumed_entries, budget.configured_entries, budget.pending_directories,
            )?;
        }
        for entry in &root.entries {
            let traversal_lower_bound = entry_traversal_is_lower_bound(entry);
            writeln!(
                writer,
                "  {:indent$}{} private{} | {} allocated{} | {} logical{} | {}",
                "",
                format_bytes(entry.metrics.private_reclaimable_bytes),
                private_measurement_qualifier(
                    entry.traversal,
                    traversal_lower_bound,
                    entry.metrics.private_reclaimable_complete,
                ),
                format_bytes(entry.metrics.allocated_bytes),
                traversal_measurement_qualifier(entry.traversal, traversal_lower_bound,),
                format_bytes(entry.metrics.logical_bytes),
                traversal_measurement_qualifier(entry.traversal, traversal_lower_bound,),
                entry.relative_path.display(),
                indent = entry.depth.saturating_sub(1) * 2
            )?;
        }
        if !root.errors.is_empty() {
            writeln!(writer, "  {} scan errors recorded", root.metrics.errors)?;
        }
    }
    Ok(())
}

fn entry_traversal_is_lower_bound(entry: &InventoryEntry) -> bool {
    entry.traversal == InventoryTraversalStatus::Incomplete
        && entry.metrics.errors == 0
        && !entry.traversal_incomplete_reasons.is_empty()
        && entry
            .traversal_incomplete_reasons
            .iter()
            .all(|reason| *reason == InventoryTraversalIncompleteReason::EntryBudgetExhausted)
}

fn traversal_is_lower_bound(traversal: &InventoryTraversalEvidence) -> bool {
    traversal.status == InventoryTraversalStatus::Incomplete
        && traversal.scan_error_count == 0
        && traversal
            .incomplete_reasons
            .contains(&InventoryTraversalIncompleteReason::EntryBudgetExhausted)
}

fn traversal_measurement_qualifier(
    status: InventoryTraversalStatus,
    lower_bound: bool,
) -> &'static str {
    match (status, lower_bound) {
        (InventoryTraversalStatus::Complete, _) => "",
        (InventoryTraversalStatus::Incomplete, true) => " (observed lower bound)",
        (InventoryTraversalStatus::Incomplete, false) => " (incomplete observation)",
        (InventoryTraversalStatus::Unknown, _) => " (traversal completeness unknown)",
    }
}

fn private_measurement_qualifier(
    traversal: InventoryTraversalStatus,
    traversal_lower_bound: bool,
    private_complete: bool,
) -> &'static str {
    match (traversal, traversal_lower_bound, private_complete) {
        (InventoryTraversalStatus::Complete, _, true) => "",
        (InventoryTraversalStatus::Complete, _, false) => " (private measurement lower bound)",
        (InventoryTraversalStatus::Incomplete, true, true) => " (observed lower bound)",
        (InventoryTraversalStatus::Incomplete, true, false) => {
            " (observed lower bound; private measurement incomplete)"
        }
        (InventoryTraversalStatus::Incomplete, false, true) => " (incomplete observation)",
        (InventoryTraversalStatus::Incomplete, false, false) => {
            " (incomplete observation; private measurement incomplete)"
        }
        (InventoryTraversalStatus::Unknown, _, true) => " (traversal completeness unknown)",
        (InventoryTraversalStatus::Unknown, _, false) => {
            " (traversal completeness unknown; private measurement incomplete)"
        }
    }
}

fn traversal_status_qualifier(status: InventoryTraversalStatus) -> &'static str {
    match status {
        InventoryTraversalStatus::Complete => "",
        InventoryTraversalStatus::Incomplete => " | traversal incomplete",
        InventoryTraversalStatus::Unknown => " | traversal completeness unknown",
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let bytes = bytes as f64;
    if bytes >= TIB {
        format!("{:.2} TiB", bytes / TIB)
    } else if bytes >= GIB {
        format!("{:.2} GiB", bytes / GIB)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes / KIB)
    } else {
        format!("{} B", bytes as u64)
    }
}

#[cfg(unix)]
fn metadata_link_count(metadata: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(metadata.nlink())
}

#[cfg(not(unix))]
fn metadata_link_count(_metadata: &fs::Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
fn metadata_allocated_bytes(metadata: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn metadata_allocated_bytes(metadata: &fs::Metadata) -> u64 {
    metadata.len()
}

#[cfg(target_os = "macos")]
fn private_reclaimable_bytes(path: &Path) -> io::Result<Option<u64>> {
    macos::private_reclaimable_bytes(path)
}

#[cfg(not(target_os = "macos"))]
fn private_reclaimable_bytes(_path: &Path) -> io::Result<Option<u64>> {
    Ok(None)
}

#[cfg(unix)]
fn metadata_device(metadata: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(metadata.dev())
}

#[cfg(not(unix))]
fn metadata_device(_metadata: &fs::Metadata) -> Option<u64> {
    None
}

mod portable {
    use super::*;

    #[derive(Debug)]
    pub(super) struct DirectoryReader {
        entries: fs::ReadDir,
        pending: Option<io::Result<Box<fs::DirEntry>>>,
        exhausted: bool,
    }

    impl DirectoryReader {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            Ok(Self {
                entries: fs::read_dir(path)?,
                pending: None,
                exhausted: false,
            })
        }

        pub(super) fn visit<F>(
            &mut self,
            max_entries: u64,
            visitor: &mut F,
        ) -> io::Result<DirectoryVisit>
        where
            F: FnMut(io::Result<DirectoryEntryMeasurement>),
        {
            let mut visited_entries = 0;
            while visited_entries < max_entries {
                let Some(result) = self
                    .pending
                    .take()
                    .map(|result| result.map(|entry| *entry))
                    .or_else(|| self.entries.next())
                else {
                    self.exhausted = true;
                    break;
                };
                visited_entries += 1;
                let entry = match result {
                    Ok(entry) => entry,
                    Err(error) => {
                        visitor(Err(error));
                        continue;
                    }
                };
                let metadata = match fs::symlink_metadata(entry.path()) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        visitor(Err(io::Error::new(
                            error.kind(),
                            format!("{}: {error}", entry.path().display()),
                        )));
                        continue;
                    }
                };
                let kind = if metadata.is_dir() {
                    EntryKind::Directory
                } else if metadata.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                };
                visitor(Ok(DirectoryEntryMeasurement {
                    name: entry.file_name(),
                    kind,
                    file_id: metadata_file_id(&metadata),
                    link_count: metadata_link_count(&metadata),
                    file: (kind == EntryKind::File).then(|| FileMeasurement {
                        logical_bytes: metadata.len(),
                        allocated_bytes: metadata_allocated_bytes(&metadata),
                        private_reclaimable_bytes: None,
                    }),
                }));
            }
            if visited_entries == max_entries && self.pending.is_none() && !self.exhausted {
                match self.entries.next() {
                    Some(result) => self.pending = Some(result.map(Box::new)),
                    None => self.exhausted = true,
                }
            }
            Ok(DirectoryVisit {
                visited_entries,
                exhausted: self.exhausted,
            })
        }
    }

    #[cfg(unix)]
    fn metadata_file_id(metadata: &fs::Metadata) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        Some(metadata.ino())
    }

    #[cfg(not(unix))]
    fn metadata_file_id(_metadata: &fs::Metadata) -> Option<u64> {
        None
    }

    #[cfg(unix)]
    fn metadata_link_count(metadata: &fs::Metadata) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        Some(metadata.nlink())
    }

    #[cfg(not(unix))]
    fn metadata_link_count(_metadata: &fs::Metadata) -> Option<u64> {
        None
    }

    #[cfg(unix)]
    fn metadata_allocated_bytes(metadata: &fs::Metadata) -> u64 {
        use std::os::unix::fs::MetadataExt;
        metadata.blocks().saturating_mul(512)
    }

    #[cfg(not(unix))]
    fn metadata_allocated_bytes(metadata: &fs::Metadata) -> u64 {
        metadata.len()
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::ffi::{CString, OsString};
    use std::fs::File;
    use std::mem::size_of;
    use std::os::fd::AsRawFd;
    use std::os::raw::{c_char, c_int, c_void};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    #[repr(C)]
    #[derive(Debug, Default)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AttributeSet {
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrReference {
        data_offset: i32,
        length: u32,
    }

    unsafe extern "C" {
        fn getattrlist(
            path: *const c_char,
            attr_list: *mut AttrList,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: u64,
        ) -> c_int;
        fn getattrlistbulk(
            dirfd: c_int,
            attr_list: *mut AttrList,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: u64,
        ) -> c_int;
    }

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_ERROR: u32 = 0x2000_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
    const ATTR_FILE_TOTALSIZE: u32 = 0x0000_0002;
    const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
    const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x0000_0008;
    const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;
    const VREG: u32 = 1;
    const VDIR: u32 = 2;

    pub(super) fn private_reclaimable_bytes(path: &Path) -> io::Result<Option<u64>> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "inventory path contains an interior NUL byte",
            )
        })?;
        let mut attrs = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            commonattr: ATTR_CMN_RETURNED_ATTRS,
            forkattr: ATTR_CMNEXT_PRIVATESIZE,
            ..AttrList::default()
        };
        let mut buffer = [0u8; 128];
        let result = unsafe {
            getattrlist(
                path.as_ptr(),
                &mut attrs,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                FSOPT_ATTR_CMN_EXTENDED,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(22 | 45 | 78)) {
                return Ok(None);
            }
            return Err(error);
        }

        let mut offset = 0usize;
        let length = read_value::<u32>(&buffer, &mut offset)? as usize;
        if length > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated getattrlist result",
            ));
        }
        let returned = read_value::<AttributeSet>(&buffer[..length], &mut offset)?;
        if returned.forkattr & ATTR_CMNEXT_PRIVATESIZE == 0 {
            return Ok(None);
        }
        Ok(Some(
            read_value::<i64>(&buffer[..length], &mut offset)?.max(0) as u64,
        ))
    }

    #[derive(Debug)]
    pub(super) struct DirectoryReader {
        directory: File,
        attrs: AttrList,
        pending: VecDeque<io::Result<DirectoryEntryMeasurement>>,
        exhausted: bool,
        yielded_entries: bool,
    }

    impl DirectoryReader {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            Ok(Self {
                directory: File::open(path)?,
                attrs: AttrList {
                    bitmapcount: ATTR_BIT_MAP_COUNT,
                    commonattr: ATTR_CMN_NAME
                        | ATTR_CMN_OBJTYPE
                        | ATTR_CMN_FILEID
                        | ATTR_CMN_ERROR
                        | ATTR_CMN_RETURNED_ATTRS,
                    fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE,
                    forkattr: ATTR_CMNEXT_PRIVATESIZE,
                    ..AttrList::default()
                },
                pending: VecDeque::new(),
                exhausted: false,
                yielded_entries: false,
            })
        }

        pub(super) fn has_yielded_entries(&self) -> bool {
            self.yielded_entries
        }

        pub(super) fn visit<F>(
            &mut self,
            max_entries: u64,
            visitor: &mut F,
        ) -> io::Result<DirectoryVisit>
        where
            F: FnMut(io::Result<DirectoryEntryMeasurement>),
        {
            let mut visited_entries = 0u64;
            while visited_entries < max_entries {
                if let Some(result) = self.pending.pop_front() {
                    visited_entries += 1;
                    self.yielded_entries = true;
                    visitor(result);
                    continue;
                }
                if self.exhausted {
                    break;
                }
                self.fill_pending()?;
            }
            if visited_entries == max_entries && self.pending.is_empty() && !self.exhausted {
                self.fill_pending()?;
            }
            Ok(DirectoryVisit {
                visited_entries,
                exhausted: self.exhausted && self.pending.is_empty(),
            })
        }

        fn fill_pending(&mut self) -> io::Result<()> {
            // The buffer is only scratch space for one kernel call. Keeping a
            // 64 KiB allocation in every resumable directory cursor makes a
            // wide bounded scan consume memory in proportion to the number of
            // partially visited siblings.
            let mut buffer = vec![0u8; 64 * 1024];
            let count = unsafe {
                getattrlistbulk(
                    self.directory.as_raw_fd(),
                    &mut self.attrs,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    FSOPT_ATTR_CMN_EXTENDED,
                )
            };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            if count == 0 {
                self.exhausted = true;
                return Ok(());
            }

            let mut entry_offset = 0usize;
            for _ in 0..count {
                let length = read_value::<u32>(&buffer, &mut entry_offset)? as usize;
                if length < size_of::<u32>()
                    || entry_offset - size_of::<u32>() + length > buffer.len()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid getattrlistbulk entry length",
                    ));
                }
                let start = entry_offset - size_of::<u32>();
                let end = start + length;
                self.pending.push_back(parse_entry(&buffer[start..end]));
                entry_offset = end;
            }
            Ok(())
        }
    }

    fn parse_entry(buffer: &[u8]) -> io::Result<DirectoryEntryMeasurement> {
        let mut offset = size_of::<u32>();
        let returned = read_value::<AttributeSet>(buffer, &mut offset)?;
        let entry_error = if returned.commonattr & ATTR_CMN_ERROR != 0 {
            read_value::<u32>(buffer, &mut offset)?
        } else {
            0
        };
        let name = if returned.commonattr & ATTR_CMN_NAME != 0 {
            let reference_position = offset;
            let reference = read_value::<AttrReference>(buffer, &mut offset)?;
            let start = reference_position
                .checked_add_signed(reference.data_offset as isize)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid name offset"))?;
            let end = start
                .checked_add(reference.length as usize)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid name length"))?;
            let bytes = buffer.get(start..end).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "name lies outside attribute buffer",
                )
            })?;
            OsString::from_vec(bytes.strip_suffix(&[0]).unwrap_or(bytes).to_vec())
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "getattrlistbulk omitted required name",
            ));
        };
        if entry_error != 0 {
            return Err(io::Error::from_raw_os_error(entry_error as i32));
        }

        let object_type = if returned.commonattr & ATTR_CMN_OBJTYPE != 0 {
            read_value::<u32>(buffer, &mut offset)?
        } else {
            0
        };
        let file_id = if returned.commonattr & ATTR_CMN_FILEID != 0 {
            Some(read_value::<u64>(buffer, &mut offset)?)
        } else {
            None
        };
        let link_count = if returned.fileattr & ATTR_FILE_LINKCOUNT != 0 {
            Some(read_value::<u32>(buffer, &mut offset)? as u64)
        } else {
            None
        };
        let has_logical_bytes = returned.fileattr & ATTR_FILE_TOTALSIZE != 0;
        let logical_bytes = if has_logical_bytes {
            read_value::<i64>(buffer, &mut offset)?.max(0) as u64
        } else {
            0
        };
        let has_allocated_bytes = returned.fileattr & ATTR_FILE_ALLOCSIZE != 0;
        let allocated_bytes = if has_allocated_bytes {
            read_value::<i64>(buffer, &mut offset)?.max(0) as u64
        } else {
            0
        };
        let private_reclaimable_bytes = if returned.forkattr & ATTR_CMNEXT_PRIVATESIZE != 0 {
            Some(read_value::<i64>(buffer, &mut offset)?.max(0) as u64)
        } else {
            None
        };
        let kind = match object_type {
            VREG => EntryKind::File,
            VDIR => EntryKind::Directory,
            _ => EntryKind::Other,
        };
        validate_file_size_attrs(kind, has_logical_bytes, has_allocated_bytes)?;
        Ok(DirectoryEntryMeasurement {
            name,
            kind,
            file_id,
            link_count,
            file: (kind == EntryKind::File).then_some(FileMeasurement {
                logical_bytes,
                allocated_bytes,
                private_reclaimable_bytes,
            }),
        })
    }

    fn validate_file_size_attrs(
        kind: EntryKind,
        has_logical_bytes: bool,
        has_allocated_bytes: bool,
    ) -> io::Result<()> {
        if kind == EntryKind::File && (!has_logical_bytes || !has_allocated_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "getattrlistbulk omitted required file size attributes",
            ));
        }
        Ok(())
    }

    fn read_value<T: Copy>(buffer: &[u8], offset: &mut usize) -> io::Result<T> {
        let end = offset.checked_add(size_of::<T>()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "attribute offset overflow")
        })?;
        if end > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated attribute buffer",
            ));
        }
        let value = unsafe { (buffer.as_ptr().add(*offset) as *const T).read_unaligned() };
        *offset = end;
        Ok(value)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn regular_files_require_both_size_attributes() {
            assert!(validate_file_size_attrs(EntryKind::File, true, true).is_ok());
            assert!(validate_file_size_attrs(EntryKind::File, false, true).is_err());
            assert!(validate_file_size_attrs(EntryKind::File, true, false).is_err());
            assert!(validate_file_size_attrs(EntryKind::Directory, false, false).is_ok());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn directory_budget_preserves_fair_slices() {
        assert_eq!(directory_visit_budget(1_000, 100), 10);
        assert_eq!(directory_visit_budget(1_000, 1), 1_000);
    }

    #[test]
    fn failed_directory_visits_still_consume_yielded_entry_budget() {
        let mut visited_entries = 7;
        let mut remaining_entries = 5;
        let error = charge_directory_visit(
            Err(io::Error::other("reader failed after yielding entries")),
            3,
            &mut visited_entries,
            &mut remaining_entries,
        )
        .unwrap_err();

        assert_eq!(error.to_string(), "reader failed after yielding entries");
        assert_eq!(visited_entries, 10);
        assert_eq!(remaining_entries, 2);
    }

    #[test]
    fn inventory_completes_a_tree_wider_than_the_reader_cap() {
        let temp = tempfile::tempdir().unwrap();
        for index in 0..MAX_OPEN_DIRECTORY_READERS * 2 {
            let child = temp.path().join(format!("child-{index:03}"));
            fs::create_dir(&child).unwrap();
            write_bytes(&child.join("data"), 16);
        }

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                display_depth: 1,
                top: MAX_OPEN_DIRECTORY_READERS * 2,
                max_entries: 1_000,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        assert!(report.roots[0].complete);
        assert_eq!(
            report.roots[0].metrics.files,
            (MAX_OPEN_DIRECTORY_READERS * 2) as u64
        );
        assert_eq!(
            report.roots[0].entries.len(),
            MAX_OPEN_DIRECTORY_READERS * 2
        );
    }

    #[test]
    fn inventory_aggregates_and_ranks_shallow_directories() {
        let temp = tempfile::tempdir().unwrap();
        let large = temp.path().join("large");
        let small = temp.path().join("small");
        fs::create_dir_all(large.join("nested")).unwrap();
        fs::create_dir_all(&small).unwrap();
        write_bytes(&large.join("nested/data"), 32 * 1024);
        write_bytes(&small.join("data"), 4 * 1024);

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                display_depth: 2,
                top: 1,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        let root = &report.roots[0];
        assert!(root.complete);
        assert_eq!(root.metrics.files, 2);
        assert_eq!(root.metrics.directories, 4);
        assert_eq!(root.entries.len(), 2);
        assert_eq!(root.entries[0].relative_path, Path::new("large"));
        assert_eq!(root.entries[1].relative_path, Path::new("large/nested"));
    }

    #[test]
    fn inventory_stops_at_the_entry_budget() {
        let temp = tempfile::tempdir().unwrap();
        for index in 0..10 {
            write_bytes(&temp.path().join(format!("file-{index}")), 1);
        }
        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                max_entries: 3,
                ..InventoryOptions::default()
            },
        )
        .unwrap();
        let root = &report.roots[0];
        assert!(!root.complete);
        assert_eq!(root.visited_entries, 3);
        assert_eq!(root.traversal.status, InventoryTraversalStatus::Incomplete);
        assert_eq!(
            root.traversal.incomplete_reasons,
            vec![InventoryTraversalIncompleteReason::EntryBudgetExhausted]
        );
        assert_eq!(
            root.traversal.entry_budget_exhaustion,
            Some(InventoryEntryBudgetExhaustion {
                configured_entries: 3,
                consumed_entries: 3,
                pending_directories: 1,
            })
        );
    }

    #[test]
    fn inventory_completes_when_the_entry_count_exactly_matches_the_budget() {
        let temp = tempfile::tempdir().unwrap();
        for index in 0..3 {
            write_bytes(&temp.path().join(format!("file-{index}")), 1);
        }

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                max_entries: 3,
                ..InventoryOptions::default()
            },
        )
        .unwrap();
        let root = &report.roots[0];

        assert!(root.complete);
        assert_eq!(root.visited_entries, 3);
        assert_eq!(root.metrics.files, 3);
        assert_eq!(root.traversal.status, InventoryTraversalStatus::Complete);
        assert!(root.traversal.entry_budget_exhaustion.is_none());
    }

    #[test]
    fn capped_inventory_marks_only_affected_retained_branches_incomplete() {
        let temp = tempfile::tempdir().unwrap();
        let wide = temp.path().join("wide");
        let completed = temp.path().join("completed");
        fs::create_dir(&wide).unwrap();
        fs::create_dir(&completed).unwrap();
        for index in 0..4 {
            write_bytes(&wide.join(format!("file-{index}")), 1);
        }

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                display_depth: 1,
                max_entries: 4,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        let root = &report.roots[0];
        assert_eq!(root.traversal.status, InventoryTraversalStatus::Incomplete);
        let wide = root
            .entries
            .iter()
            .find(|entry| entry.relative_path == Path::new("wide"))
            .unwrap();
        let completed = root
            .entries
            .iter()
            .find(|entry| entry.relative_path == Path::new("completed"))
            .unwrap();
        assert_eq!(wide.traversal, InventoryTraversalStatus::Incomplete);
        assert_eq!(completed.traversal, InventoryTraversalStatus::Complete);
    }

    #[test]
    fn legacy_v1_json_defaults_structured_traversal_evidence_to_unknown() {
        let temp = tempfile::tempdir().unwrap();
        let child = temp.path().join("child");
        fs::create_dir(&child).unwrap();
        write_bytes(&child.join("data"), 1);
        let report = inventory(&[temp.path().to_path_buf()], InventoryOptions::default()).unwrap();
        let mut legacy = serde_json::to_value(report).unwrap();
        let root = legacy["roots"][0].as_object_mut().unwrap();
        root.remove("traversal");
        for entry in root["entries"].as_array_mut().unwrap() {
            let entry = entry.as_object_mut().unwrap();
            entry.remove("traversal");
            entry.remove("traversal_incomplete_reasons");
        }

        let report: InventoryReport = serde_json::from_value(legacy).unwrap();
        assert_eq!(
            report.roots[0].traversal.status,
            InventoryTraversalStatus::Unknown
        );
        assert!(report.roots[0]
            .entries
            .iter()
            .all(|entry| entry.traversal == InventoryTraversalStatus::Unknown
                && entry.traversal_incomplete_reasons.is_empty()));
    }

    #[test]
    fn human_output_labels_every_partial_currency_and_private_measurement() {
        let report = InventoryReport {
            inventory_version: INVENTORY_VERSION,
            generated_at_unix: 0,
            options: InventoryReportOptions {
                display_depth: 0,
                top: 1,
                max_entries: 3,
                one_filesystem: true,
            },
            roots: vec![InventoryRoot {
                path: PathBuf::from("/partial"),
                filesystem: "device:1".to_string(),
                complete: false,
                traversal: traversal_evidence(
                    false,
                    Some(InventoryEntryBudgetExhaustion {
                        configured_entries: 3,
                        consumed_entries: 3,
                        pending_directories: 2,
                    }),
                    0,
                ),
                visited_entries: 3,
                metrics: InventoryMetrics {
                    logical_bytes: 1,
                    allocated_bytes: 2,
                    private_reclaimable_bytes: 3,
                    private_reclaimable_complete: false,
                    ..InventoryMetrics::default()
                },
                entries: Vec::new(),
                errors: Vec::new(),
            }],
        };
        let mut output = Vec::new();
        write_inventory(&mut output, &report).unwrap();
        let output = String::from_utf8(output).unwrap();

        assert!(
            output.contains("private 3 B (observed lower bound; private measurement incomplete)")
        );
        assert!(output.contains("allocated 2 B (observed lower bound)"));
        assert!(output.contains("logical 1 B (observed lower bound)"));
        assert!(output
            .contains("entry budget exhausted: 3 of 3 entries consumed | 2 directories pending"));
    }

    #[test]
    fn scan_errors_have_a_distinct_structured_reason() {
        let traversal = traversal_evidence(false, None, 2);
        assert_eq!(
            traversal.incomplete_reasons,
            vec![InventoryTraversalIncompleteReason::ScanErrors]
        );
        assert_eq!(traversal.scan_error_count, 2);
        assert!(traversal.entry_budget_exhaustion.is_none());
        assert_eq!(
            traversal_measurement_qualifier(traversal.status, traversal_is_lower_bound(&traversal),),
            " (incomplete observation)"
        );
    }

    #[test]
    fn retained_entry_qualifiers_use_entry_local_incomplete_causes() {
        let report = InventoryReport {
            inventory_version: INVENTORY_VERSION,
            generated_at_unix: 0,
            options: InventoryReportOptions {
                display_depth: 1,
                top: 2,
                max_entries: 3,
                one_filesystem: true,
            },
            roots: vec![InventoryRoot {
                path: PathBuf::from("/mixed"),
                filesystem: "device:1".to_string(),
                complete: false,
                traversal: traversal_evidence(
                    false,
                    Some(InventoryEntryBudgetExhaustion {
                        configured_entries: 3,
                        consumed_entries: 3,
                        pending_directories: 1,
                    }),
                    1,
                ),
                visited_entries: 3,
                metrics: InventoryMetrics {
                    errors: 1,
                    ..InventoryMetrics::default()
                },
                entries: vec![
                    InventoryEntry {
                        path: PathBuf::from("/mixed/budget-only"),
                        relative_path: PathBuf::from("budget-only"),
                        parent: PathBuf::from("/mixed"),
                        depth: 1,
                        traversal: InventoryTraversalStatus::Incomplete,
                        traversal_incomplete_reasons: vec![
                            InventoryTraversalIncompleteReason::EntryBudgetExhausted,
                        ],
                        metrics: InventoryMetrics::default(),
                    },
                    InventoryEntry {
                        path: PathBuf::from("/mixed/scan-error"),
                        relative_path: PathBuf::from("scan-error"),
                        parent: PathBuf::from("/mixed"),
                        depth: 1,
                        traversal: InventoryTraversalStatus::Incomplete,
                        traversal_incomplete_reasons: vec![
                            InventoryTraversalIncompleteReason::ScanErrors,
                        ],
                        metrics: InventoryMetrics {
                            errors: 1,
                            ..InventoryMetrics::default()
                        },
                    },
                ],
                errors: Vec::new(),
            }],
        };
        let mut output = Vec::new();
        write_inventory(&mut output, &report).unwrap();
        let output = String::from_utf8(output).unwrap();
        let budget = output
            .lines()
            .find(|line| line.ends_with("budget-only"))
            .unwrap();
        let scan_error = output
            .lines()
            .find(|line| line.ends_with("scan-error"))
            .unwrap();

        assert!(budget.contains("allocated (observed lower bound)"));
        assert!(scan_error.contains("allocated (incomplete observation)"));
    }

    #[test]
    fn inventory_measures_an_exact_file_without_scanning_its_parent() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("selected");
        write_bytes(&file, 4096);
        write_bytes(&temp.path().join("unselected"), 8192);

        let report = inventory(std::slice::from_ref(&file), InventoryOptions::default()).unwrap();
        let root = &report.roots[0];
        assert_eq!(root.path, file.canonicalize().unwrap());
        assert!(root.complete);
        assert_eq!(root.visited_entries, 1);
        assert_eq!(root.metrics.files, 1);
        assert_eq!(root.metrics.directories, 0);
        assert_eq!(root.metrics.logical_bytes, 4096);
        assert!(root.entries.is_empty());
    }

    #[test]
    fn exact_file_roots_share_the_global_entry_budget() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        write_bytes(&first, 1);
        write_bytes(&second, 1);

        let report = inventory(
            &[first, second],
            InventoryOptions {
                max_entries: 1,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        assert_eq!(report.roots[0].visited_entries, 1);
        assert!(report.roots[0].complete);
        assert_eq!(report.roots[1].visited_entries, 0);
        assert!(!report.roots[1].complete);
        assert_eq!(
            report.roots[1].traversal.status,
            InventoryTraversalStatus::Incomplete
        );
        assert_eq!(
            report.roots[1].traversal.incomplete_reasons,
            vec![InventoryTraversalIncompleteReason::EntryBudgetExhausted]
        );
        assert_eq!(
            report.roots[1].traversal.entry_budget_exhaustion,
            Some(InventoryEntryBudgetExhaustion {
                configured_entries: 0,
                consumed_entries: 0,
                pending_directories: 0,
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn inventory_rejects_a_symlink_file_root() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("file");
        let link = temp.path().join("link");
        write_bytes(&file, 1);
        symlink(file, &link).unwrap();

        let error = inventory(&[link], InventoryOptions::default()).unwrap_err();
        assert!(error.to_string().contains("inventory root is a symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn inventory_does_not_follow_a_nested_directory_symlink() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let external = temp.path().join("external");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&external).unwrap();
        write_bytes(&external.join("data"), 4096);
        symlink(&external, root.join("external-link")).unwrap();

        let report = inventory(&[root], InventoryOptions::default()).unwrap();

        assert!(report.roots[0].complete);
        assert_eq!(report.roots[0].metrics.files, 0);
        assert_eq!(report.roots[0].metrics.logical_bytes, 0);
        assert_eq!(report.roots[0].metrics.directories, 1);
    }

    #[test]
    fn inventory_shares_the_global_budget_across_roots() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        for root in [&first, &second] {
            for index in 0..4 {
                write_bytes(&root.join(format!("file-{index}")), 1);
            }
        }

        let report = inventory(
            &[first, second],
            InventoryOptions {
                max_entries: 4,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        assert_eq!(report.roots[0].visited_entries, 2);
        assert_eq!(report.roots[1].visited_entries, 2);
        assert!(report.roots.iter().all(|root| !root.complete));
    }

    #[test]
    fn inventory_reallocates_unused_root_budget() {
        let temp = tempfile::tempdir().unwrap();
        let small = temp.path().join("small");
        let large = temp.path().join("large");
        fs::create_dir_all(&small).unwrap();
        fs::create_dir_all(&large).unwrap();
        write_bytes(&small.join("only"), 1);
        for index in 0..6 {
            write_bytes(&large.join(format!("file-{index}")), 1);
        }

        let report = inventory(
            &[small, large],
            InventoryOptions {
                max_entries: 6,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        assert_eq!(report.roots[0].visited_entries, 1);
        assert!(report.roots[0].complete);
        assert_eq!(report.roots[1].visited_entries, 5);
        assert!(!report.roots[1].complete);
    }

    #[test]
    fn inventory_shares_a_root_budget_across_queued_siblings() {
        let temp = tempfile::tempdir().unwrap();
        let wide = temp.path().join("a-wide");
        let small = temp.path().join("z-small");
        fs::create_dir_all(&wide).unwrap();
        fs::create_dir_all(&small).unwrap();
        for index in 0..4 {
            write_bytes(&wide.join(format!("file-{index}")), 1);
        }
        write_bytes(&small.join("only"), 1);

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                max_entries: 5,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        let root = &report.roots[0];
        assert!(!root.complete);
        assert_eq!(root.visited_entries, 5);
        let small = root
            .entries
            .iter()
            .find(|entry| entry.relative_path == Path::new("z-small"))
            .expect("later sibling is still sampled");
        assert_eq!(small.metrics.files, 1);
    }

    #[test]
    fn inventory_resumes_wide_siblings_until_the_root_is_complete() {
        let temp = tempfile::tempdir().unwrap();
        let wide = temp.path().join("a-wide");
        let small = temp.path().join("z-small");
        fs::create_dir_all(&wide).unwrap();
        fs::create_dir_all(&small).unwrap();
        for index in 0..4 {
            write_bytes(&wide.join(format!("file-{index}")), 1);
        }
        write_bytes(&small.join("only"), 1);

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                max_entries: 8,
                ..InventoryOptions::default()
            },
        )
        .unwrap();

        let root = &report.roots[0];
        assert!(root.complete);
        assert_eq!(root.visited_entries, 7);
        assert_eq!(root.metrics.files, 5);
    }

    #[cfg(unix)]
    #[test]
    fn inventory_deduplicates_hardlinks() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        write_bytes(&first, 4096);
        fs::hard_link(&first, &second).unwrap();

        let report = inventory(&[temp.path().to_path_buf()], InventoryOptions::default()).unwrap();
        let metrics = &report.roots[0].metrics;
        assert_eq!(metrics.files, 1);
        assert_eq!(metrics.hardlink_duplicates, 1);
        #[cfg(target_os = "macos")]
        assert_eq!(metrics.private_reclaimable_bytes, metrics.allocated_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn inventory_attributes_hardlinked_bytes_to_their_common_parent() {
        let temp = tempfile::tempdir().unwrap();
        let first_dir = temp.path().join("first-dir");
        let second_dir = temp.path().join("second-dir");
        fs::create_dir(&first_dir).unwrap();
        fs::create_dir(&second_dir).unwrap();
        let first = first_dir.join("blob");
        write_bytes(&first, 4096);
        fs::hard_link(&first, second_dir.join("blob")).unwrap();

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                display_depth: 1,
                ..InventoryOptions::default()
            },
        )
        .unwrap();
        let root = &report.roots[0];
        assert_eq!(root.metrics.files, 1);
        assert!(root.metrics.allocated_bytes >= 4096);
        for child in &root.entries {
            assert_eq!(child.metrics.files, 0);
            assert_eq!(child.metrics.logical_bytes, 0);
            assert_eq!(child.metrics.allocated_bytes, 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn incomplete_scan_marks_unresolved_hardlink_attribution_incomplete() {
        let temp = tempfile::tempdir().unwrap();
        let first_dir = temp.path().join("first-dir");
        let second_dir = temp.path().join("second-dir");
        fs::create_dir(&first_dir).unwrap();
        fs::create_dir(&second_dir).unwrap();
        let first = first_dir.join("blob");
        write_bytes(&first, 4096);
        fs::hard_link(&first, second_dir.join("blob")).unwrap();

        let report = inventory(
            &[temp.path().to_path_buf()],
            InventoryOptions {
                display_depth: 1,
                top: 2,
                max_entries: 3,
                ..InventoryOptions::default()
            },
        )
        .unwrap();
        let root = &report.roots[0];
        let measured = root
            .entries
            .iter()
            .find(|entry| entry.metrics.files == 1)
            .expect("one sibling contains the observed hardlink");

        assert_eq!(root.traversal.status, InventoryTraversalStatus::Incomplete);
        assert_eq!(measured.traversal, InventoryTraversalStatus::Incomplete);
        assert!(measured
            .traversal_incomplete_reasons
            .contains(&InventoryTraversalIncompleteReason::UnresolvedHardlinkAttribution));
        assert!(!entry_traversal_is_lower_bound(measured));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inventory_does_not_claim_private_bytes_for_an_external_hardlink() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let inside = root.join("inside");
        write_bytes(&inside, 4096);
        fs::hard_link(&inside, temp.path().join("outside")).unwrap();

        let report = inventory(&[root], InventoryOptions::default()).unwrap();
        let metrics = &report.roots[0].metrics;
        assert!(metrics.allocated_bytes >= 4096);
        assert_eq!(metrics.private_reclaimable_bytes, 0);
        assert!(metrics.private_reclaimable_complete);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inventory_reports_apfs_private_bytes_for_an_ordinary_file() {
        let temp = tempfile::tempdir().unwrap();
        write_bytes(&temp.path().join("data"), 4096);

        let report = inventory(&[temp.path().to_path_buf()], InventoryOptions::default()).unwrap();
        let metrics = &report.roots[0].metrics;
        assert!(metrics.private_reclaimable_complete);
        assert!(metrics.private_reclaimable_bytes >= 4096);
        assert_eq!(metrics.private_reclaimable_bytes, metrics.allocated_bytes);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn exact_file_root_reports_apfs_private_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("data");
        write_bytes(&file, 4096);

        let report = inventory(&[file], InventoryOptions::default()).unwrap();
        let metrics = &report.roots[0].metrics;
        assert!(metrics.private_reclaimable_complete);
        assert!(metrics.private_reclaimable_bytes >= 4096);
        assert_eq!(metrics.private_reclaimable_bytes, metrics.allocated_bytes);
    }

    fn write_bytes(path: &Path, length: usize) {
        let mut file = File::create(path).unwrap();
        file.write_all(&vec![b'x'; length]).unwrap();
        file.sync_all().unwrap();
    }
}
