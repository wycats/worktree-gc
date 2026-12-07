mod cargo_incremental;
mod cargo_profiles;
#[cfg(unix)]
pub mod codex_migration;
mod codex_sessions;
mod exact_generated;
mod executable_identity;
mod families;
mod gateway_storage;
mod generated;
mod github_pr;
mod inventory;
#[cfg(target_os = "macos")]
mod macos_open_handles;
mod measurement_progress;
pub mod ownership_helper;
pub mod ownership_protocol;
mod pnpm_prune;
mod protection;
mod worktree_archive;

use anyhow::{bail, Context, Result};
use cargo_incremental::{
    cargo_profile_locks_present, cargo_project_dir, execute_incremental_sweep_with_timeout,
    is_cargo_lock_timeout, is_cargo_target_mismatch, plan_incremental_sweep,
    with_cargo_profile_locks_timeout,
};
use cargo_profiles::{execute_cargo_profile_reset, plan_cargo_profile_sweep};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read, Seek, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use walkdir::WalkDir;

pub use cargo_incremental::{SweepCandidateAction, SweepCandidateDecision};
pub use cargo_profiles::CargoProfileCandidateDecision;
pub use codex_sessions::{
    collect_codex_sessions, print_codex_sessions_collect, CodexSessionCollectManifest,
    CodexSessionCollectOptions, CodexSessionCollectRun, DEFAULT_CODEX_SESSION_MAX_ENTRIES,
};
pub use exact_generated::{
    execute_approved_generated, execute_approved_generated_with_ownership_policy,
    ApprovedGeneratedExecutionRefusal, ApprovedGeneratedExecutionResult,
    ApprovedGeneratedExecutionRun,
};
pub use executable_identity::ExecutableIdentity;
pub use families::{
    append_retention_report, collect_families, print_family_report, FamilyCollectOptions,
    FamilyReport, RetentionReport,
};
pub use gateway_storage::{
    gateway_storage_report, print_gateway_storage_report, GatewayStorageOptions,
    GatewayStorageReport, DEFAULT_GATEWAY_EXACT_MAX_ENTRIES,
    DEFAULT_GATEWAY_EXACT_MAX_ENTRIES_PER_UNIT,
};
pub use generated::{
    collect_generated, print_generated_collect, GeneratedArtifactMeasurement,
    GeneratedArtifactObservation, GeneratedArtifactSummary, GeneratedCollectAction,
    GeneratedCollectManifest, GeneratedCollectOptions, GeneratedCollectPlan,
    GeneratedCollectPolicy, GeneratedCollectRun, GeneratedMeasurementSource, GeneratedRebuildCost,
    GeneratedRebuildCostSummary, GeneratedResumeSource, GeneratedRootCoverage,
    DEFAULT_GENERATED_DISCOVERY_MAX_ENTRIES, DEFAULT_GENERATED_MAX_ENTRIES_PER_ARTIFACT,
    DEFAULT_GENERATED_OPPORTUNITY_TOP,
};
pub use github_pr::{
    PullRequestEvidence, PullRequestLifecycle, PullRequestPolicy, PullRequestRecord,
    PullRequestState,
};
pub use inventory::{
    inventory, print_inventory, InventoryEntry, InventoryEntryBudgetExhaustion, InventoryMetrics,
    InventoryOptions, InventoryReport, InventoryReportOptions, InventoryRoot, InventoryScanError,
    InventoryTraversalEvidence, InventoryTraversalIncompleteReason, InventoryTraversalStatus,
    INVENTORY_VERSION,
};
use measurement_progress::CandidateProgress;
pub use measurement_progress::GeneratedMeasurementProgress;
pub use pnpm_prune::{PnpmStorePruneReport, PnpmStorePruneStatus};
pub use protection::{
    active_protections, add_protection, list_protections, protection_for_path,
    protection_registry_path, remove_protection, renew_protection, with_protection_guard,
    with_protection_guard_for_paths, ProtectionGuardOutcome, ProtectionLease, ProtectionMatch,
    DEFAULT_PROTECTION_TTL_DAYS, MAX_PROTECTION_TTL_DAYS,
};
pub use worktree_archive::{
    ArchiveSnapshotKind, PreservedWorktreeRecord, WorktreeArchivePolicy,
    DEFAULT_ARCHIVE_REF_RETENTION_DAYS, DEFAULT_MAX_UNTRACKED_FILE_BYTES,
};

pub const DEFAULT_STALE_DAYS: u64 = 30;
pub const DEFAULT_GENERATED_DAYS: u64 = 7;
pub const DEFAULT_GENERATED_DELETE_NAMES: &[&str] = &["node_modules", ".next", ".turbo", "target"];
pub const DEFAULT_GENERATED_REPORT_NAMES: &[&str] = &["dist"];
pub const DEFAULT_INCREMENTAL_SWEEP_DAYS: u64 = 14;
pub const DEFAULT_CARGO_PROFILE_SWEEP_DAYS: u64 = 7;
pub const MANIFEST_VERSION: u64 = 7;

// Build caches are cheap to regenerate compared to dependency installs, so
// they default to a tighter window than --generated-days.
pub const DEFAULT_BUILD_CACHE_DAYS: u64 = 3;
pub const DEFAULT_BUILD_CACHE_NAMES: &[&str] = &[".next", ".turbo", "target"];

// A generated directory's own mtime only reflects direct-child changes, so
// activity is sampled to this depth to catch churn in nested subtrees.
// Depth 6 is grounded in observed live traffic: an active Next.js dev
// session rewrites files like .next/cache/webpack/client-development/N.pack
// (depth 4-5 below the candidate), and rewriting an existing file updates
// no ancestor directory mtime at all. Sampling shallower than the real
// write depth makes a live cache look idle.
const GENERATED_MTIME_SAMPLE_DEPTH: usize = 6;

// Cleanup planning may encounter hundreds of generated directories across a
// discovery root. Measure them in one sequential inventory pass with a single
// global budget so physical-reclaim ranking cannot turn into an unbounded set
// of concurrent filesystem walks.
const GENERATED_MEASUREMENT_MAX_ENTRIES: u64 = 4_000_000;
const GENERATED_MEASUREMENT_MAX_ENTRIES_PER_CANDIDATE: u64 = 1_000_000;
const PRESSURE_EPOCH_MAX_CANDIDATES: usize = 25;
const PRESSURE_EPOCH_MAX_DURATION: Duration = Duration::from_secs(30);
#[cfg(unix)]
const LSOF_CAPTURE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(unix)]
const MAX_LSOF_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TriageOptions {
    pub stale_days: u64,
    pub generated_days: u64,
    pub generated_activity_only: bool,
    pub check_in_use: bool,
    pub generated_config: GeneratedDirConfig,
    pub now: SystemTime,
}

#[derive(Debug, Clone)]
pub struct CleanupOptions {
    pub execute: bool,
    pub stale_days: u64,
    pub generated_days: u64,
    pub generated_activity_only: bool,
    pub check_in_use: bool,
    pub generated_config: GeneratedDirConfig,
    pub cargo_lock_timeout: Option<Duration>,
    pub defer_lock_timeouts: bool,
    pub pressure: Option<PressurePolicy>,
    pub pull_requests: Option<PullRequestPolicy>,
    pub worktree_archive: Option<WorktreeArchivePolicy>,
    pub prune_pnpm_store: bool,
    pub now: SystemTime,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MacosOwnershipBackend {
    #[default]
    Auto,
    PrivilegedHelper,
    GlobalLsof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipPolicy {
    pub macos_backend: MacosOwnershipBackend,
    pub helper_socket: PathBuf,
}

impl Default for OwnershipPolicy {
    fn default() -> Self {
        Self {
            macos_backend: MacosOwnershipBackend::Auto,
            helper_socket: PathBuf::from(ownership_helper::DEFAULT_HELPER_SOCKET),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PressurePolicy {
    pub enter_bytes: u64,
    pub target_bytes: u64,
    pub generated_days: u64,
    pub stale_days: u64,
    pub owner_free_generated: bool,
    pub active: bool,
    pub entered_filesystems: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PressureObservation {
    pub path: PathBuf,
    pub filesystem: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PressureRunDecision {
    pub policy: PressurePolicy,
    pub observations: Vec<PressureObservation>,
    pub final_observations: Option<Vec<PressureObservation>>,
}

#[derive(Debug, Serialize)]
pub struct TriageReport {
    pub repo_root: PathBuf,
    pub current_worktree: PathBuf,
    pub git_common_dir: PathBuf,
    pub stale_days: u64,
    pub generated_days: u64,
    pub generated_activity_only: bool,
    pub check_in_use: bool,
    pub generated_delete_names: Vec<String>,
    pub generated_report_only_names: Vec<String>,
    pub generated_sweep_paths: Vec<PathBuf>,
    pub protections: Vec<ProtectionLease>,
    pub worktrees: Vec<WorktreeInfo>,
    pub worktree_decisions: Vec<WorktreeDecision>,
    pub generated_dirs: Vec<GeneratedDirInfo>,
}

pub type AuditReport = TriageReport;

#[derive(Debug, Serialize)]
pub struct CleanupRun {
    pub manifest_path: PathBuf,
    pub manifest: CleanupManifest,
}

#[derive(Debug, Serialize)]
pub struct RootTriageReport {
    pub roots: Vec<PathBuf>,
    pub repositories: Vec<TriageReport>,
}

#[derive(Debug, Serialize)]
pub struct RootCleanupRun {
    pub manifest_path: PathBuf,
    pub manifest: RootCleanupManifest,
}

#[derive(Debug, Serialize)]
pub struct RootCleanupManifest {
    pub manifest_version: u64,
    pub mode: CleanupMode,
    pub generated_at: String,
    /// The program that wrote this record. Absent from records written before
    /// the field existed, and when the executable could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<ExecutableIdentity>,
    pub roots: Vec<PathBuf>,
    pub pressure: Option<PressureRunDecision>,
    pub repositories: Vec<CleanupRun>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_measurement_progress: Option<GeneratedMeasurementProgress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_metrics: Option<ExecutionMetrics>,
    /// Advisory post-cleanup correlation; never input to an execution plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_review: Option<RetentionReport>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExecutionMetrics {
    pub preparation_millis: u64,
    pub planning_millis: u64,
    pub measurement_millis: u64,
    pub ownership_snapshots: u64,
    pub ownership_snapshot_millis: u64,
    pub ownership_backends: BTreeMap<String, u64>,
    pub ownership_epochs: Vec<OwnershipEpochEvidence>,
    pub ownership_incomplete_epochs: u64,
    pub mount_snapshot_millis: u64,
    /// Planned actions that execution declined. The plan keeps its decisions,
    /// `generated_deletions` and `realized_reclaim_bytes` count what happened,
    /// and this list accounts for the difference.
    pub candidate_refusals: Vec<CandidateExecutionRefusal>,
    pub repository_refreshes: u64,
    pub repository_refresh_millis: u64,
    pub pressure_epochs: u64,
    pub candidate_revalidations: u64,
    pub candidate_revalidation_millis: u64,
    pub generated_deletions: u64,
    pub deletion_millis: u64,
    pub realized_reclaim_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pressure_stopped_reason: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub worktree_removals: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_unpushed_work: Vec<PreservedWorktreeRecord>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub expired_archive_refs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pnpm_store_prune: Option<PnpmStorePruneReport>,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnershipEpochEvidence {
    pub phase: String,
    pub observed_at_unix: u64,
    pub backend: String,
    pub requested_roots: u64,
    pub observation_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper_build_sha256: Option<String>,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub observations: Vec<ProcessOwnershipObservation>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CandidateExecutionRefusal {
    pub candidate: PathBuf,
    pub worktree: PathBuf,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct CleanupManifest {
    pub manifest_version: u64,
    pub mode: CleanupMode,
    pub generated_at: String,
    pub repo_root: PathBuf,
    pub current_worktree: PathBuf,
    pub git_common_dir: PathBuf,
    pub stale_days: u64,
    pub generated_days: u64,
    pub generated_activity_only: bool,
    pub check_in_use: bool,
    pub cargo_lock_timeout_secs: Option<u64>,
    pub defer_lock_timeouts: bool,
    pub pressure: Option<PressurePolicy>,
    pub pull_requests: Option<PullRequestPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_archive: Option<WorktreeArchivePolicy>,
    pub generated_delete_names: Vec<String>,
    pub generated_report_only_names: Vec<String>,
    pub generated_sweep_paths: Vec<PathBuf>,
    pub protections: Vec<ProtectionLease>,
    pub metadata_prune_enabled: bool,
    pub prune_output: String,
    pub worktrees: Vec<WorktreeDecision>,
    pub generated_dirs: Vec<GeneratedDirDecision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_unpushed_work: Vec<PreservedWorktreeRecord>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub expired_archive_refs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pnpm_store_prune: Option<PnpmStorePruneReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupMode {
    DryRun,
    Execute,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorktreeInfo {
    pub path: PathBuf,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub prunable: Option<String>,
    pub exists: bool,
    pub is_current: bool,
    pub dirty_count: Option<usize>,
    pub status_sha256: Option<String>,
    pub upstream: Option<String>,
    pub ahead: Option<u64>,
    pub behind: Option<u64>,
    pub last_commit_unix: Option<i64>,
    pub last_commit: Option<String>,
    pub activity_unix: Option<i64>,
    pub activity_age_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedDirInfo {
    pub path: PathBuf,
    pub worktree_path: PathBuf,
    pub name: String,
    pub ignored: bool,
    pub has_tracked_files: bool,
    pub mtime_unix: Option<i64>,
    pub mtime_nanos: Option<u32>,
    pub mtime: Option<String>,
    pub effective_days: u64,
    pub in_use: bool,
    pub ownership_evidence_complete: bool,
    pub worktree_in_use: bool,
    pub owner_free_pressure: bool,
    pub protection: Option<ProtectionMatch>,
    pub cleanup_class: CleanupClass,
    pub sweeps: Vec<SweepDecision>,
    pub action: GeneratedDirAction,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneratedDirAction {
    Delete,
    Sweep,
    ReportOnly,
    Skip,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorktreeDecision {
    pub path: PathBuf,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub metadata_prunable: bool,
    pub action: WorktreeAction,
    pub cleanup_class: CleanupClass,
    pub removal_trigger: Option<WorktreeRemovalTrigger>,
    pub reason: String,
    pub protection: Option<ProtectionMatch>,
    pub dirty_count: Option<usize>,
    pub status_sha256: Option<String>,
    pub last_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_unix: Option<i64>,
    pub activity_age_days: Option<u64>,
    pub pull_request: Option<PullRequestEvidence>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archive_before_remove: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force_remove_dirty: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeRemovalTrigger {
    Age,
    MergedPullRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeAction {
    Remove,
    Keep,
    PruneMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupClass {
    Routine,
    Pressure,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedDirDecision {
    pub path: PathBuf,
    pub worktree_path: PathBuf,
    pub name: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_tracked_files: bool,
    pub mtime: Option<String>,
    pub mtime_unix: Option<i64>,
    pub mtime_nanos: Option<u32>,
    pub effective_days: u64,
    pub in_use: bool,
    pub ownership_evidence_complete: bool,
    pub worktree_in_use: bool,
    pub owner_free_pressure: bool,
    pub protection: Option<ProtectionMatch>,
    pub cleanup_class: CleanupClass,
    pub identity: Option<GeneratedDirIdentity>,
    pub measurement: Option<GeneratedDirMeasurement>,
    pub source_dirty_count_without_candidate: Option<usize>,
    pub source_status_sha256_without_candidate: Option<String>,
    pub sweeps: Vec<SweepDecision>,
    pub action: GeneratedDirAction,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct GeneratedDirIdentity {
    pub canonical_path: PathBuf,
    pub filesystem: String,
    pub device: Option<u64>,
    pub inode: Option<u64>,
    pub modified_unix: Option<i64>,
    pub modified_nanos: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct GeneratedDirMeasurement {
    pub measured_at_unix: u64,
    pub filesystem: String,
    pub complete: bool,
    pub visited_entries: u64,
    pub metrics: InventoryMetrics,
}

#[derive(Debug)]
struct GeneratedMeasurementTarget {
    priority: (u8, u8),
    identity: GeneratedDirIdentity,
    locations: Vec<(usize, usize, PathBuf)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedDirConfig {
    pub delete_names: Vec<String>,
    pub report_only_names: Vec<String>,
    pub window_overrides: Vec<GeneratedWindowOverride>,
    pub sweep_strategies: Vec<SweepStrategy>,
    pub sweep_paths: Vec<PathBuf>,
}

// An in-place pruning strategy for generated dirs that are too active to
// delete wholesale but accumulate stale artifacts internally (e.g. Cargo
// fingerprint-associated build outputs in `target/`). Each sweep tool defines
// which artifacts it can identify and remove.
#[derive(Debug, Clone, Serialize)]
pub struct SweepStrategy {
    pub name: String,
    pub tool: SweepTool,
    pub limit: SweepLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SweepTool {
    RustcIncremental,
    CargoProfileReset,
    CargoSweep,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SweepLimit {
    AgeDays { days: u64 },
    MaxSize { bytes: u64 },
}

impl SweepLimit {
    fn age_days(&self) -> Option<u64> {
        match self {
            Self::AgeDays { days } => Some(*days),
            Self::MaxSize { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SweepDecision {
    pub tool: SweepTool,
    pub limit: SweepLimit,
    pub delegated: bool,
    pub project_dir: Option<PathBuf>,
    pub reason: String,
    pub candidates: Vec<SweepCandidateDecision>,
    pub profile_candidates: Vec<CargoProfileCandidateDecision>,
}

impl SweepDecision {
    fn has_work(&self) -> bool {
        self.delegated
            || self.candidates.iter().any(|candidate| {
                matches!(
                    candidate.action,
                    SweepCandidateAction::Delete | SweepCandidateAction::RecoverTrash
                )
            })
            || self.profile_candidates.iter().any(|candidate| {
                matches!(
                    candidate.action,
                    SweepCandidateAction::Delete | SweepCandidateAction::RecoverTrash
                )
            })
    }

    fn has_refused_candidate(&self) -> bool {
        self.candidates
            .iter()
            .any(|candidate| candidate.action == SweepCandidateAction::Skip)
            || self
                .profile_candidates
                .iter()
                .any(|candidate| candidate.action == SweepCandidateAction::Skip)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedWindowOverride {
    pub name: String,
    pub days: u64,
}

impl Default for GeneratedDirConfig {
    fn default() -> Self {
        Self::from_names_with_default_sweeps(
            true,
            true,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }
}

impl GeneratedDirConfig {
    pub fn from_names(
        include_defaults: bool,
        delete_names: Vec<String>,
        report_only_names: Vec<String>,
        window_overrides: Vec<(String, u64)>,
        sweep_strategies: Vec<SweepStrategy>,
    ) -> Self {
        Self::from_names_with_default_sweeps(
            include_defaults,
            include_defaults,
            delete_names,
            report_only_names,
            window_overrides,
            sweep_strategies,
        )
    }

    pub fn from_names_with_default_sweeps(
        include_defaults: bool,
        include_default_sweeps: bool,
        delete_names: Vec<String>,
        report_only_names: Vec<String>,
        window_overrides: Vec<(String, u64)>,
        sweep_strategies: Vec<SweepStrategy>,
    ) -> Self {
        let mut delete = Vec::new();
        let mut report_only = Vec::new();
        let mut windows = Vec::new();
        let mut sweeps = Vec::new();

        if include_defaults {
            delete.extend(
                DEFAULT_GENERATED_DELETE_NAMES
                    .iter()
                    .map(|name| name.to_string()),
            );
            report_only.extend(
                DEFAULT_GENERATED_REPORT_NAMES
                    .iter()
                    .map(|name| name.to_string()),
            );
            windows.extend(
                DEFAULT_BUILD_CACHE_NAMES
                    .iter()
                    .map(|name| GeneratedWindowOverride {
                        name: name.to_string(),
                        days: DEFAULT_BUILD_CACHE_DAYS,
                    }),
            );
        }

        if include_defaults && include_default_sweeps {
            sweeps.push(SweepStrategy {
                name: "target".to_string(),
                tool: SweepTool::RustcIncremental,
                limit: SweepLimit::AgeDays {
                    days: DEFAULT_INCREMENTAL_SWEEP_DAYS,
                },
            });
            sweeps.push(SweepStrategy {
                name: "target".to_string(),
                tool: SweepTool::CargoProfileReset,
                limit: SweepLimit::AgeDays {
                    days: DEFAULT_CARGO_PROFILE_SWEEP_DAYS,
                },
            });
        }

        delete.extend(delete_names);
        report_only.extend(report_only_names);
        windows.extend(
            window_overrides
                .into_iter()
                .map(|(name, days)| GeneratedWindowOverride { name, days }),
        );
        sweeps.extend(sweep_strategies);

        Self {
            delete_names: normalize_names(delete),
            report_only_names: normalize_names(report_only),
            window_overrides: windows,
            sweep_strategies: normalize_sweep_strategies(sweeps),
            sweep_paths: Vec::new(),
        }
    }

    pub fn with_sweep_paths(mut self, sweep_paths: Vec<PathBuf>) -> Self {
        // Existing generated roots must use the same physical spelling as
        // candidates discovered from canonical worktree paths. Keep missing
        // paths unchanged so an unmatched exact filter remains a safe no-op.
        self.sweep_paths = sweep_paths
            .into_iter()
            .map(|path| fs::canonicalize(&path).unwrap_or(path))
            .collect();
        self.sweep_paths.sort();
        self.sweep_paths.dedup();
        self
    }

    // Later entries win so custom overrides shadow the build-cache defaults.
    pub fn effective_days(&self, name: &str, generated_days: u64) -> u64 {
        self.window_overrides
            .iter()
            .rev()
            .find(|override_| override_.name == name)
            .map(|override_| override_.days)
            .unwrap_or(generated_days)
    }

    pub fn sweep_strategies(&self, name: &str) -> Vec<&SweepStrategy> {
        self.sweep_strategies
            .iter()
            .filter(|strategy| strategy.name == name)
            .collect()
    }

    fn sweep_strategies_for(&self, path: &Path, name: &str) -> Vec<&SweepStrategy> {
        if !self.sweep_paths.is_empty()
            && !self.sweep_paths.iter().any(|candidate| candidate == path)
        {
            return Vec::new();
        }
        self.sweep_strategies(name)
    }

    fn recognizes_name(&self, name: &str) -> bool {
        self.delete_names.iter().any(|candidate| candidate == name)
            || self
                .report_only_names
                .iter()
                .any(|candidate| candidate == name)
            || self
                .sweep_strategies
                .iter()
                .any(|strategy| strategy.name == name)
    }

    fn candidate_action(&self, path: &Path, name: &str) -> Option<GeneratedCandidateAction> {
        if self
            .report_only_names
            .iter()
            .any(|candidate| candidate == name)
        {
            Some(GeneratedCandidateAction::ReportOnly)
        } else if self.delete_names.iter().any(|candidate| candidate == name) {
            Some(GeneratedCandidateAction::Delete)
        } else if !self.sweep_strategies_for(path, name).is_empty() {
            Some(GeneratedCandidateAction::SweepOnly)
        } else {
            None
        }
    }
}

#[derive(Debug)]
struct RepoContext {
    current_worktree: PathBuf,
    git_common_dir: PathBuf,
}

#[derive(Debug, Default)]
struct RawWorktree {
    path: PathBuf,
    head: Option<String>,
    branch: Option<String>,
    bare: bool,
    detached: bool,
    prunable: Option<String>,
}

#[derive(Debug)]
struct GeneratedCandidate {
    path: PathBuf,
    relative: PathBuf,
    name: String,
    action: GeneratedCandidateAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeneratedCandidateAction {
    Delete,
    ReportOnly,
    SweepOnly,
}

#[derive(Debug, Clone, Copy)]
struct GeneratedScanPolicy<'a> {
    generated_days: u64,
    generated_activity_only: bool,
    check_in_use: bool,
    check_worktree_in_use: bool,
    open_handle_snapshot: Option<&'a OpenHandleSnapshot>,
    now: SystemTime,
    pressure: Option<&'a PressurePolicy>,
}

#[derive(Debug)]
pub(crate) enum OpenHandleSnapshot {
    Available(HashSet<PathBuf>),
    #[cfg(any(not(unix), test))]
    Unavailable,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessOwnershipEvidenceKind {
    ProcessCwd,
    ProcessRoot,
    MappedFile,
    OpenFile,
    LsofPath,
    TestOverride,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessOwnershipObservation {
    pub pid: Option<u32>,
    pub command: Option<String>,
    pub evidence_kind: ProcessOwnershipEvidenceKind,
    pub observed_path: PathBuf,
    pub matched_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessOwnershipEvidence {
    pub observed_at_unix: u64,
    pub backend: String,
    pub protocol_version: Option<u64>,
    pub helper_build_sha256: Option<String>,
    pub complete: bool,
    pub error: Option<String>,
    pub observations: Vec<ProcessOwnershipObservation>,
}

pub fn triage(repo: Option<&Path>, options: TriageOptions) -> Result<TriageReport> {
    let protections = active_protections(options.now)?;
    let open_handles = options.check_in_use.then(capture_open_handle_snapshot);
    triage_with_protections(repo, options, &protections, open_handles.as_ref())
}

fn triage_with_protections(
    repo: Option<&Path>,
    options: TriageOptions,
    protections: &[ProtectionLease],
    open_handles: Option<&OpenHandleSnapshot>,
) -> Result<TriageReport> {
    let check_worktree_in_use = options.check_in_use;
    triage_with_protections_in_roots(
        repo,
        options,
        protections,
        open_handles,
        None,
        check_worktree_in_use,
    )
}

fn triage_with_protections_in_roots(
    repo: Option<&Path>,
    options: TriageOptions,
    protections: &[ProtectionLease],
    open_handles: Option<&OpenHandleSnapshot>,
    roots: Option<&[PathBuf]>,
    check_worktree_in_use: bool,
) -> Result<TriageReport> {
    let context = repo_context(repo)?;
    let worktrees = inspect_worktrees_in_roots(&context, roots, options.now)?;
    let worktree_decisions = plan_worktree_cleanup(
        &worktrees,
        options.stale_days,
        options.now,
        protections,
        None,
    )?;
    let generated_dirs = scan_generated_dirs(
        &worktrees,
        &options.generated_config,
        protections,
        GeneratedScanPolicy {
            generated_days: options.generated_days,
            generated_activity_only: options.generated_activity_only,
            check_in_use: options.check_in_use,
            check_worktree_in_use,
            open_handle_snapshot: open_handles,
            now: options.now,
            pressure: None,
        },
    )?;

    Ok(TriageReport {
        repo_root: context.current_worktree.clone(),
        current_worktree: context.current_worktree,
        git_common_dir: context.git_common_dir,
        stale_days: options.stale_days,
        generated_days: options.generated_days,
        generated_activity_only: options.generated_activity_only,
        check_in_use: options.check_in_use,
        generated_delete_names: options.generated_config.delete_names,
        generated_report_only_names: options.generated_config.report_only_names,
        generated_sweep_paths: options.generated_config.sweep_paths,
        protections: protections.to_vec(),
        worktrees,
        worktree_decisions,
        generated_dirs,
    })
}

pub fn audit(repo: Option<&Path>, generated_days: u64, now: SystemTime) -> Result<AuditReport> {
    triage(
        repo,
        TriageOptions {
            stale_days: DEFAULT_STALE_DAYS,
            generated_days,
            generated_activity_only: false,
            check_in_use: false,
            generated_config: GeneratedDirConfig::default(),
            now,
        },
    )
}

pub fn cleanup(repo: Option<&Path>, options: CleanupOptions) -> Result<CleanupRun> {
    let execute = options.execute;
    let worktree_archive = options.worktree_archive.clone();
    let prune_pnpm_store = options.prune_pnpm_store;
    let protections = active_protections(options.now)?;
    let open_handles = options.check_in_use.then(capture_open_handle_snapshot);
    let mut run =
        plan_cleanup_with_protections(repo, options, &protections, open_handles.as_ref())?;
    measure_cleanup_runs(
        std::slice::from_mut(&mut run),
        GENERATED_MEASUREMENT_MAX_ENTRIES,
    )?;
    if execute {
        execute_single_repo_cleanup(&mut run, worktree_archive.as_ref(), prune_pnpm_store, None)?;
    }
    Ok(run)
}

fn execute_single_repo_cleanup(
    run: &mut CleanupRun,
    worktree_archive: Option<&WorktreeArchivePolicy>,
    prune_pnpm_store: bool,
    open_handles: Option<&OpenHandleSnapshot>,
) -> Result<()> {
    let planned_node_modules = run
        .manifest
        .generated_dirs
        .iter()
        .filter(|decision| {
            decision.action == GeneratedDirAction::Delete
                && decision.name == "node_modules"
                && decision.path.exists()
        })
        .map(|decision| decision.path.clone())
        .collect::<Vec<_>>();
    let mut summary = WorktreeExecutionSummary::default();
    execute_cleanup_manifest_with_snapshot_and_summary(
        &run.manifest,
        ExecutionPass::Routine,
        open_handles,
        &OwnershipPolicy::default(),
        Some(&mut summary),
    )?;
    if run
        .manifest
        .pressure
        .as_ref()
        .is_some_and(|pressure| pressure.active)
    {
        for rank in 0..=4 {
            execute_cleanup_manifest_matching_with_snapshot(
                &run.manifest,
                ExecutionPass::PressureGenerated(rank),
                None,
                open_handles,
                None,
                None,
                &OwnershipPolicy::default(),
            )?;
        }
        execute_cleanup_manifest_with_snapshot_and_summary(
            &run.manifest,
            ExecutionPass::PressureWorktrees,
            open_handles,
            &OwnershipPolicy::default(),
            Some(&mut summary),
        )?;
    }
    let mut expired_archive_refs = 0_u64;
    if let Some(archive_policy) = worktree_archive {
        match worktree_archive::prune_expired_archive_refs(
            &run.manifest.repo_root,
            archive_policy.retention_days,
            SystemTime::now(),
        ) {
            Ok(pruned) => {
                expired_archive_refs = u64::try_from(pruned).unwrap_or(u64::MAX);
            }
            Err(error) => {
                eprintln!(
                    "warning: failed to prune expired archive refs in {}: {error:#}",
                    run.manifest.repo_root.display()
                );
            }
        }
    }
    let deleted_node_modules = planned_node_modules.iter().any(|path| !path.exists());
    let pnpm_store_prune =
        if prune_pnpm_store && (summary.worktree_removals > 0 || deleted_node_modules) {
            let report = pnpm_prune::prune_pnpm_store_if_idle(&run.manifest.repo_root);
            if let Some(error) = &report.error {
                eprintln!("warning: pnpm store prune failed: {error}");
            }
            Some(report)
        } else {
            None
        };
    if !summary.preserved_unpushed_work.is_empty()
        || expired_archive_refs > 0
        || pnpm_store_prune.is_some()
    {
        run.manifest.preserved_unpushed_work = summary.preserved_unpushed_work;
        run.manifest.expired_archive_refs = expired_archive_refs;
        run.manifest.pnpm_store_prune = pnpm_store_prune;
        let json = serde_json::to_vec_pretty(&run.manifest)?;
        fs::write(&run.manifest_path, json)
            .context("failed to update cleanup manifest with archive summary")?;
    }
    Ok(())
}

fn plan_cleanup_with_protections(
    repo: Option<&Path>,
    options: CleanupOptions,
    protections: &[ProtectionLease],
    open_handles: Option<&OpenHandleSnapshot>,
) -> Result<CleanupRun> {
    plan_cleanup_with_protections_in_roots(repo, options, protections, open_handles, None)
}

fn plan_cleanup_with_protections_in_roots(
    repo: Option<&Path>,
    options: CleanupOptions,
    protections: &[ProtectionLease],
    open_handles: Option<&OpenHandleSnapshot>,
    roots: Option<&[PathBuf]>,
) -> Result<CleanupRun> {
    let context = repo_context(repo)?;
    let worktrees = inspect_worktrees_in_roots(&context, roots, options.now)?;
    if options.pull_requests.is_some() {
        anyhow::ensure!(
            options.check_in_use,
            "pull-request lifecycle cleanup requires check_in_use = true"
        );
        anyhow::ensure!(
            options
                .pull_requests
                .as_ref()
                .is_some_and(|policy| policy.merged_grace_days > 0),
            "pull-request merged_grace_days must be at least 1"
        );
    }
    if let Some(archive) = &options.worktree_archive {
        anyhow::ensure!(
            options.check_in_use,
            "worktree archive retirement requires check_in_use = true"
        );
        anyhow::ensure!(
            archive.retention_days > 0,
            "worktree archive retention_days must be at least 1"
        );
        anyhow::ensure!(
            archive.max_untracked_file_bytes > 0,
            "worktree archive max_untracked_file_bytes must be at least 1"
        );
    }
    let pull_request_evidence = options
        .pull_requests
        .as_ref()
        .map(|_| {
            github_pr::observe_pull_requests(&context.current_worktree, &worktrees, options.now)
        })
        .unwrap_or_default();
    let worktree_ownership_complete =
        !options.check_in_use || matches!(open_handles, Some(OpenHandleSnapshot::Available(_)));
    let owned_worktrees = if options.check_in_use {
        dirs_with_open_handles(
            worktrees
                .iter()
                .filter(|worktree| worktree.exists && worktree.prunable.is_none())
                .map(|worktree| worktree.path.as_path()),
            open_handles,
        )
    } else {
        HashSet::new()
    };
    let generated_dirs = scan_generated_dirs(
        &worktrees,
        &options.generated_config,
        protections,
        GeneratedScanPolicy {
            generated_days: options.generated_days,
            generated_activity_only: options.generated_activity_only,
            check_in_use: options.check_in_use,
            check_worktree_in_use: options.check_in_use,
            open_handle_snapshot: open_handles,
            now: options.now,
            pressure: options.pressure.as_ref(),
        },
    )?;
    let mut worktree_decisions = plan_worktree_cleanup_with_policies(
        &worktrees,
        options.stale_days,
        options.now,
        protections,
        options.pressure.as_ref(),
        options.pull_requests.as_ref(),
        &pull_request_evidence,
        worktree_ownership_complete,
        &owned_worktrees,
        options.worktree_archive.as_ref(),
    )?;
    if roots.is_some() {
        for decision in &mut worktree_decisions {
            if decision.action == WorktreeAction::PruneMetadata {
                decision.action = WorktreeAction::Keep;
                decision.reason =
                    "root-scoped cleanup does not run repository-global metadata pruning"
                        .to_string();
            }
        }
    }
    let metadata_prune_enabled = roots.is_none();
    let prune_output = if metadata_prune_enabled {
        run_worktree_prune(&context.current_worktree, false)?
    } else {
        String::new()
    };
    let generated_decisions = generated_dirs
        .iter()
        .map(|dir| GeneratedDirDecision {
            path: dir.path.clone(),
            worktree_path: dir.worktree_path.clone(),
            name: dir.name.clone(),
            has_tracked_files: dir.has_tracked_files,
            mtime: dir.mtime.clone(),
            mtime_unix: dir.mtime_unix,
            mtime_nanos: dir.mtime_nanos,
            effective_days: dir.effective_days,
            in_use: dir.in_use,
            ownership_evidence_complete: dir.ownership_evidence_complete,
            worktree_in_use: dir.worktree_in_use,
            owner_free_pressure: dir.owner_free_pressure,
            protection: dir.protection.clone(),
            cleanup_class: dir.cleanup_class,
            identity: None,
            measurement: None,
            source_dirty_count_without_candidate: None,
            source_status_sha256_without_candidate: None,
            sweeps: dir.sweeps.clone(),
            action: dir.action.clone(),
            reason: dir.reason.clone(),
        })
        .collect::<Vec<_>>();

    let mut manifest = CleanupManifest {
        manifest_version: MANIFEST_VERSION,
        mode: if options.execute {
            CleanupMode::Execute
        } else {
            CleanupMode::DryRun
        },
        generated_at: format_system_time(options.now),
        repo_root: context.current_worktree.clone(),
        current_worktree: context.current_worktree.clone(),
        git_common_dir: context.git_common_dir.clone(),
        stale_days: options.stale_days,
        generated_days: options.generated_days,
        generated_activity_only: options.generated_activity_only,
        check_in_use: options.check_in_use,
        cargo_lock_timeout_secs: options.cargo_lock_timeout.map(|timeout| timeout.as_secs()),
        defer_lock_timeouts: options.defer_lock_timeouts,
        pressure: options.pressure,
        pull_requests: options.pull_requests,
        worktree_archive: options.worktree_archive,
        generated_delete_names: options.generated_config.delete_names,
        generated_report_only_names: options.generated_config.report_only_names,
        generated_sweep_paths: options.generated_config.sweep_paths,
        protections: protections.to_vec(),
        metadata_prune_enabled,
        prune_output,
        worktrees: worktree_decisions,
        generated_dirs: generated_decisions,
        preserved_unpushed_work: Vec::new(),
        expired_archive_refs: 0,
        pnpm_store_prune: None,
    };

    report_uncoordinated_targets(&mut manifest)?;
    reconcile_structural_cleanup_authority(&mut manifest);

    let manifest_path = write_manifest(&context.git_common_dir, &manifest)?;

    Ok(CleanupRun {
        manifest_path,
        manifest,
    })
}

fn measure_cleanup_runs(runs: &mut [CleanupRun], max_entries: u64) -> Result<()> {
    measure_cleanup_runs_matching(runs, max_entries, None)
}

fn measure_cleanup_runs_matching(
    runs: &mut [CleanupRun],
    max_entries: u64,
    only_path: Option<&Path>,
) -> Result<()> {
    let only_paths = only_path.map(|path| HashSet::from([path.to_path_buf()]));
    measure_cleanup_runs_matching_paths(runs, max_entries, only_paths.as_ref())
}

fn measure_cleanup_runs_matching_paths(
    runs: &mut [CleanupRun],
    max_entries: u64,
    only_paths: Option<&HashSet<PathBuf>>,
) -> Result<()> {
    measure_cleanup_runs_with_progress(runs, max_entries, only_paths, None)
}

fn measure_cleanup_runs_with_progress(
    runs: &mut [CleanupRun],
    max_entries: u64,
    only_paths: Option<&HashSet<PathBuf>>,
    mut progress: Option<&mut GeneratedMeasurementProgress>,
) -> Result<()> {
    if let Some(paths) = only_paths {
        for run in runs.iter_mut() {
            for decision in &mut run.manifest.generated_dirs {
                if paths.contains(&decision.path)
                    || fs::canonicalize(&decision.path)
                        .is_ok_and(|candidate| paths.contains(&candidate))
                {
                    decision.identity = None;
                    decision.measurement = None;
                    decision.source_dirty_count_without_candidate = None;
                    decision.source_status_sha256_without_candidate = None;
                }
            }
        }
    }

    let mut targets: BTreeMap<PathBuf, GeneratedMeasurementTarget> = BTreeMap::new();

    for (run_index, run) in runs.iter().enumerate() {
        let routine_worktree_removals = run
            .manifest
            .worktrees
            .iter()
            .filter(|decision| {
                decision.action == WorktreeAction::Remove
                    && decision.cleanup_class == CleanupClass::Routine
            })
            .map(|decision| decision.path.as_path())
            .collect::<Vec<_>>();

        for (decision_index, decision) in run.manifest.generated_dirs.iter().enumerate() {
            if decision.action != GeneratedDirAction::Delete
                || routine_worktree_removals
                    .iter()
                    .any(|worktree| decision.path.starts_with(worktree))
            {
                continue;
            }
            // A build may finish and remove its temporary output between
            // classification and measurement. Execution already treats a
            // vanished candidate as reclaimed, so it should not abort the
            // read-only evidence pass either.
            let metadata = match fs::symlink_metadata(&decision.path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "failed to inspect generated measurement candidate {}",
                            decision.path.display()
                        )
                    });
                }
            };
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                continue;
            }
            let canonical = match fs::canonicalize(&decision.path) {
                Ok(path) => path,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "failed to resolve generated measurement candidate {}",
                            decision.path.display()
                        )
                    });
                }
            };
            if only_paths.is_some_and(|paths| !paths.contains(&canonical)) {
                continue;
            }
            let canonical_worktree =
                fs::canonicalize(&decision.worktree_path).with_context(|| {
                    format!(
                        "failed to resolve generated candidate worktree {}",
                        decision.worktree_path.display()
                    )
                })?;
            anyhow::ensure!(
                canonical.starts_with(&canonical_worktree),
                "generated measurement candidate {} escaped worktree {}",
                canonical.display(),
                canonical_worktree.display()
            );
            let identity = generated_dir_identity(&decision.path)?;
            let priority = (
                u8::from(decision.cleanup_class != CleanupClass::Pressure),
                generated_rebuild_rank(&decision.name),
            );
            let target = targets
                .entry(canonical)
                .or_insert_with(|| GeneratedMeasurementTarget {
                    priority,
                    identity: identity.clone(),
                    locations: Vec::new(),
                });
            anyhow::ensure!(
                target.identity == identity,
                "generated candidate identity changed during measurement planning: {}",
                decision.path.display()
            );
            target.priority = target.priority.min(priority);
            target
                .locations
                .push((run_index, decision_index, canonical_worktree));
        }
    }

    if targets.is_empty() {
        if let Some(progress) = progress.as_mut() {
            progress.candidates.clear();
        }
        for run in runs {
            reconcile_measured_cleanup_authority(&mut run.manifest)?;
            run.manifest_path = write_manifest(&run.manifest.git_common_dir, &run.manifest)?;
        }
        return Ok(());
    }

    let mut paths = targets
        .iter()
        .map(|(path, target)| {
            (
                progress
                    .as_ref()
                    .map_or(0, |progress| progress.attempts(&target.identity)),
                target.priority,
                path.clone(),
            )
        })
        .collect::<Vec<_>>();
    paths.sort();
    let paths = paths
        .into_iter()
        .map(|(_, _, path)| path)
        .collect::<Vec<_>>();
    let options = InventoryOptions {
        display_depth: 0,
        top: 1,
        max_entries,
        one_filesystem: true,
    };
    let measurements = if let Some(progress) = progress.as_mut() {
        // Reuse the generated collector's completion budgeting and rotation.
        // Counts are hints only: no inventory bytes survive from a prior run.
        let mut next = BTreeMap::new();
        let mut measurements = Vec::new();
        let mut remaining = max_entries;
        let per_candidate = scheduled_measurement_entry_limit(max_entries);
        for path in &paths {
            let target = &targets[path];
            let mut attempts = progress.attempts(&target.identity);
            let budget = inventory::measurement_budget(remaining, 1, per_candidate, true);
            if budget > 0 {
                let report = inventory(
                    std::slice::from_ref(path),
                    InventoryOptions {
                        max_entries: budget,
                        ..options.clone()
                    },
                )?;
                for root in report.roots {
                    remaining = remaining.saturating_sub(root.visited_entries);
                    // A small leftover allowance must not send a large root to
                    // the back of the queue before it gets a full attempt.
                    if root.complete || budget == per_candidate {
                        attempts = attempts.saturating_add(1);
                    }
                    measurements.push((report.generated_at_unix, root));
                }
            }
            next.insert(
                path.clone(),
                CandidateProgress {
                    identity: target.identity.clone(),
                    completion_attempts: attempts,
                },
            );
        }
        progress.candidates = next;
        measurements
    } else {
        let report = inventory::inventory_with_root_limit(
            &paths,
            options,
            Some(GENERATED_MEASUREMENT_MAX_ENTRIES_PER_CANDIDATE),
        )?;
        report
            .roots
            .into_iter()
            .map(|root| (report.generated_at_unix, root))
            .collect()
    };

    for (measured_at_unix, root) in measurements {
        let Some(target) = targets.get(&root.path) else {
            continue;
        };
        let measurement = GeneratedDirMeasurement {
            measured_at_unix,
            filesystem: root.filesystem,
            complete: root.complete,
            visited_entries: root.visited_entries,
            metrics: root.metrics,
        };
        for (run_index, decision_index, canonical_worktree) in &target.locations {
            let (source_dirty_count, source_status_sha256) = source_status_excluding_candidate(
                canonical_worktree,
                &target.identity.canonical_path,
            )?;
            let manifest = &mut runs[*run_index].manifest;
            let previous_worktree = {
                let decision = &mut manifest.generated_dirs[*decision_index];
                let previous_worktree = decision.worktree_path.clone();
                decision.path = target.identity.canonical_path.clone();
                decision.worktree_path = canonical_worktree.clone();
                decision.identity = Some(target.identity.clone());
                decision.measurement = Some(measurement.clone());
                decision.source_dirty_count_without_candidate = Some(source_dirty_count);
                decision.source_status_sha256_without_candidate =
                    Some(source_status_sha256.clone());
                previous_worktree
            };
            for worktree in &mut manifest.worktrees {
                if worktree.path == previous_worktree {
                    worktree.path = canonical_worktree.clone();
                }
            }
            if manifest.current_worktree == previous_worktree {
                manifest.current_worktree = canonical_worktree.clone();
            }
            if manifest.repo_root == previous_worktree {
                manifest.repo_root = canonical_worktree.clone();
            }
        }
    }

    for run in runs {
        reconcile_measured_cleanup_authority(&mut run.manifest)?;
        run.manifest_path = write_manifest(&run.manifest.git_common_dir, &run.manifest)?;
    }
    Ok(())
}

fn scheduled_measurement_entry_limit(max_entries: u64) -> u64 {
    // Match the existing execution revalidation ceiling. Completion changes
    // budget distribution, not the size of a root we can authorize.
    max_entries.min(GENERATED_MEASUREMENT_MAX_ENTRIES_PER_CANDIDATE)
}

/// Whether a run that coordinates with Cargo is unable to delete this directory.
///
/// Such a run deletes a `target` directory only while holding Cargo's profile
/// locks, so it cannot remove outputs a build is writing. A `target` without
/// those locks gives it nothing to hold. A missing lock says nothing about
/// whether the directory is in use, so the directory stays.
fn target_lacks_cargo_lock_coordination(
    name: &str,
    path: &Path,
    cargo_lock_timeout: Option<Duration>,
) -> Result<bool> {
    Ok(name == "target" && cargo_lock_timeout.is_some() && !cargo_profile_locks_present(path)?)
}

/// Classify `target` roots this run cannot delete before they are measured.
///
/// Execution applies the same rule and would refuse them, so planning them as
/// `Delete` spends measurement budget and a repository refresh on an outcome
/// that is already known. They become report-only instead of `Skip`: a `Skip`
/// keeps the worktree that contains it, and removing a worktree has never
/// depended on Cargo's locks.
fn report_uncoordinated_targets(manifest: &mut CleanupManifest) -> Result<()> {
    let cargo_lock_timeout = manifest.cargo_lock_timeout_secs.map(Duration::from_secs);
    for decision in &mut manifest.generated_dirs {
        if decision.action != GeneratedDirAction::Delete {
            continue;
        }
        let uncoordinated = match target_lacks_cargo_lock_coordination(
            &decision.name,
            &decision.path,
            cargo_lock_timeout,
        ) {
            Ok(uncoordinated) => uncoordinated,
            // A build may remove its output between classification and this
            // check. Measurement and execution treat that as already reclaimed.
            Err(error) if error_is_not_found(&error) => false,
            Err(error) => return Err(error),
        };
        if uncoordinated {
            decision.action = GeneratedDirAction::ReportOnly;
            decision.reason =
                "target has no Cargo profile locks to coordinate its deletion".to_string();
        }
    }
    Ok(())
}

fn error_is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .or_else(|| {
                cause
                    .downcast_ref::<walkdir::Error>()
                    .and_then(walkdir::Error::io_error)
            })
            .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
    })
}

fn reconcile_structural_cleanup_authority(manifest: &mut CleanupManifest) {
    for decision in &mut manifest.generated_dirs {
        if decision.action == GeneratedDirAction::Delete
            && decision
                .sweeps
                .iter()
                .any(SweepDecision::has_refused_candidate)
        {
            decision.action = GeneratedDirAction::Skip;
            decision.reason = "generated directory contains a refused sweep candidate".to_string();
        }
    }

    loop {
        let retained_paths = manifest
            .generated_dirs
            .iter()
            .filter(|decision| {
                matches!(
                    decision.action,
                    GeneratedDirAction::Skip | GeneratedDirAction::Sweep
                )
            })
            .map(|decision| decision.path.clone())
            .collect::<Vec<_>>();
        let mut changed = false;
        for decision in &mut manifest.generated_dirs {
            if decision.action == GeneratedDirAction::Delete
                && retained_paths.iter().any(|retained| {
                    retained != &decision.path && retained.starts_with(&decision.path)
                })
            {
                decision.action = GeneratedDirAction::Skip;
                decision.reason =
                    "generated directory contains a nested candidate that must be retained"
                        .to_string();
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let retained_generated_paths = manifest
        .generated_dirs
        .iter()
        .filter(|decision| {
            matches!(
                decision.action,
                GeneratedDirAction::Skip | GeneratedDirAction::Sweep
            )
        })
        .map(|decision| decision.path.clone())
        .collect::<Vec<_>>();
    let safety_retained_generated_paths = manifest
        .generated_dirs
        .iter()
        .filter(|decision| generated_candidate_must_veto_merged_pr_worktree(decision))
        .map(|decision| decision.path.clone())
        .collect::<Vec<_>>();
    for decision in &mut manifest.worktrees {
        let veto_paths = if manifest.worktree_archive.is_some()
            && decision.removal_trigger == Some(WorktreeRemovalTrigger::MergedPullRequest)
        {
            &safety_retained_generated_paths
        } else {
            &retained_generated_paths
        };
        if decision.action == WorktreeAction::Remove
            && veto_paths
                .iter()
                .any(|path| path.starts_with(&decision.path))
        {
            decision.action = WorktreeAction::Keep;
            decision.removal_trigger = None;
            decision.archive_before_remove = false;
            decision.force_remove_dirty = false;
            decision.reason =
                "worktree contains a generated candidate that must be retained".to_string();
        }
    }
}

fn generated_candidate_must_veto_merged_pr_worktree(decision: &GeneratedDirDecision) -> bool {
    if !matches!(
        decision.action,
        GeneratedDirAction::Skip | GeneratedDirAction::Sweep
    ) {
        return false;
    }
    decision.protection.is_some()
        || decision.in_use
        || decision.worktree_in_use
        || !decision.ownership_evidence_complete
        || decision.has_tracked_files
        || decision
            .sweeps
            .iter()
            .any(SweepDecision::has_refused_candidate)
        || decision.reason.contains("tracked files")
}

fn generated_measurement_has_execution_authority(measurement: &GeneratedDirMeasurement) -> bool {
    measurement.complete
        && measurement.metrics.errors == 0
        && private_reclaimable_measurement_has_execution_authority(&measurement.metrics)
}

#[cfg(target_os = "macos")]
fn private_reclaimable_measurement_has_execution_authority(metrics: &InventoryMetrics) -> bool {
    metrics.private_reclaimable_complete
}

#[cfg(not(target_os = "macos"))]
fn private_reclaimable_measurement_has_execution_authority(_metrics: &InventoryMetrics) -> bool {
    true
}

fn reconcile_measured_cleanup_authority(manifest: &mut CleanupManifest) -> Result<()> {
    let routine_worktree_removals = manifest
        .worktrees
        .iter()
        .filter(|decision| {
            decision.action == WorktreeAction::Remove
                && decision.cleanup_class == CleanupClass::Routine
        })
        .map(|decision| decision.path.clone())
        .collect::<Vec<_>>();
    for decision in &mut manifest.generated_dirs {
        if decision.action != GeneratedDirAction::Delete
            || routine_worktree_removals
                .iter()
                .any(|worktree| decision.path.starts_with(worktree))
        {
            continue;
        }
        let present = match fs::symlink_metadata(&decision.path) {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to recheck generated measurement candidate {}",
                        decision.path.display()
                    )
                });
            }
        };
        if !present {
            continue;
        }
        let complete = decision
            .measurement
            .as_ref()
            .is_some_and(generated_measurement_has_execution_authority);
        if !complete {
            decision.action = GeneratedDirAction::Skip;
            decision.reason =
                "generated directory has no complete error-free measurement".to_string();
        }
    }
    reconcile_structural_cleanup_authority(manifest);
    Ok(())
}

fn refresh_generated_candidates_after_sweeps(
    repository: &mut CleanupRun,
    paths: &HashSet<PathBuf>,
) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    measure_cleanup_runs_matching_paths(
        std::slice::from_mut(repository),
        GENERATED_MEASUREMENT_MAX_ENTRIES,
        Some(paths),
    )?;
    for decision in &mut repository.manifest.generated_dirs {
        if paths.contains(&decision.path) && decision.path.exists() {
            let (mtime_unix, mtime_nanos) =
                exact_sampled_mtime(&decision.path, GENERATED_MTIME_SAMPLE_DEPTH)?;
            decision.mtime_unix = Some(mtime_unix);
            decision.mtime_nanos = Some(mtime_nanos);
            decision.mtime = Some(format_unix_time(mtime_unix));
        }
    }
    repository.manifest_path =
        write_manifest(&repository.manifest.git_common_dir, &repository.manifest)?;
    Ok(())
}

pub fn triage_roots(roots: &[PathBuf], options: TriageOptions) -> Result<RootTriageReport> {
    let roots = canonicalize_roots(roots)?;
    let repositories = discover_repositories(&roots)?;
    triage_repositories(&roots, &repositories, options)
}

pub(crate) fn triage_repositories(
    roots: &[PathBuf],
    repositories: &[PathBuf],
    options: TriageOptions,
) -> Result<RootTriageReport> {
    let protections = active_protections(options.now)?;
    let open_handles = options.check_in_use.then(capture_open_handle_snapshot);
    let repositories = repositories
        .par_iter()
        .map(|repo| {
            triage_with_protections(
                Some(repo),
                options.clone(),
                &protections,
                open_handles.as_ref(),
            )
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(RootTriageReport {
        roots: roots.to_vec(),
        repositories,
    })
}

pub(crate) fn triage_repositories_serial_with_errors(
    roots: &[PathBuf],
    repositories: &[PathBuf],
    options: TriageOptions,
) -> Result<(RootTriageReport, Vec<(PathBuf, String)>)> {
    let protections = active_protections(options.now)?;
    let open_handles = options.check_in_use.then(capture_open_handle_snapshot);
    let mut reports = Vec::new();
    let mut errors = Vec::new();
    for repository in repositories {
        match triage_with_protections_in_roots(
            Some(repository),
            options.clone(),
            &protections,
            open_handles.as_ref(),
            Some(roots),
            true,
        ) {
            Ok(report) => reports.push(report),
            Err(error) => errors.push((repository.clone(), format!("{error:#}"))),
        }
    }

    Ok((
        RootTriageReport {
            roots: roots.to_vec(),
            repositories: reports,
        },
        errors,
    ))
}

pub fn cleanup_roots(roots: &[PathBuf], options: CleanupOptions) -> Result<RootCleanupRun> {
    let roots = canonicalize_roots(roots)?;
    let repositories = discover_repositories(&roots)?;
    cleanup_repositories(&roots, &repositories, options)
}

#[derive(Debug)]
struct ExecutionOwnershipSnapshot {
    handles: OpenHandleSnapshot,
    evidence: ProcessOwnershipEvidence,
}

fn capture_execution_open_handles_with_policy(
    paths: &[PathBuf],
    phase: &str,
    metrics: &mut ExecutionMetrics,
    policy: &OwnershipPolicy,
) -> ExecutionOwnershipSnapshot {
    let started = Instant::now();
    let (requested_roots, evidence) = match existing_ownership_roots(paths) {
        Ok(paths) => {
            let requested_roots = paths.len();
            (
                requested_roots,
                process_ownership_evidence_for_paths_with_policy(&paths, policy),
            )
        }
        Err(error) => (
            0,
            ProcessOwnershipEvidence {
                observed_at_unix: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                backend: "ownership_root_preflight".to_string(),
                protocol_version: None,
                helper_build_sha256: None,
                complete: false,
                error: Some(format!(
                    "failed to classify ownership request roots: {error:#}"
                )),
                observations: Vec::new(),
            },
        ),
    };
    record_execution_ownership(phase, requested_roots, evidence, started.elapsed(), metrics)
}

fn existing_ownership_roots(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    existing_ownership_roots_with(paths, |path| match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    })
}

fn existing_ownership_roots_with(
    paths: &[PathBuf],
    inspect: impl Fn(&Path) -> io::Result<bool>,
) -> Result<Vec<PathBuf>> {
    let mut paths =
        paths
            .iter()
            .filter_map(|path| match inspect(path) {
                Ok(true) => Some(Ok(path.clone())),
                Ok(false) => None,
                Err(error) => Some(Err(error).with_context(|| {
                    format!("failed to inspect ownership root {}", path.display())
                })),
            })
            .collect::<Result<Vec<_>>>()?;
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn record_execution_ownership(
    phase: &str,
    requested_roots: usize,
    evidence: ProcessOwnershipEvidence,
    elapsed: Duration,
    metrics: &mut ExecutionMetrics,
) -> ExecutionOwnershipSnapshot {
    metrics.ownership_snapshots = metrics.ownership_snapshots.saturating_add(1);
    metrics.ownership_snapshot_millis = metrics
        .ownership_snapshot_millis
        .saturating_add(duration_millis(elapsed));
    *metrics
        .ownership_backends
        .entry(evidence.backend.clone())
        .or_default() += 1;
    metrics.ownership_epochs.push(OwnershipEpochEvidence {
        phase: phase.to_string(),
        observed_at_unix: evidence.observed_at_unix,
        backend: evidence.backend.clone(),
        requested_roots: u64::try_from(requested_roots).unwrap_or(u64::MAX),
        observation_count: u64::try_from(evidence.observations.len()).unwrap_or(u64::MAX),
        protocol_version: evidence.protocol_version,
        helper_build_sha256: evidence.helper_build_sha256.clone(),
        complete: evidence.complete,
        error: evidence.error.clone(),
        observations: evidence.observations.clone(),
    });
    let handles = if evidence.complete {
        OpenHandleSnapshot::Available(
            evidence
                .observations
                .iter()
                .map(|observation| observation.observed_path.clone())
                .collect(),
        )
    } else {
        OpenHandleSnapshot::Indeterminate
    };
    ExecutionOwnershipSnapshot { handles, evidence }
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn repository_has_routine_actions(repository: &CleanupRun) -> bool {
    let manifest = &repository.manifest;
    (manifest.metadata_prune_enabled && !manifest.prune_output.trim().is_empty())
        || manifest.worktrees.iter().any(|decision| {
            decision.action == WorktreeAction::Remove
                && decision.cleanup_class == CleanupClass::Routine
        })
        || manifest.generated_dirs.iter().any(|decision| {
            (decision.action == GeneratedDirAction::Delete
                && decision.cleanup_class == CleanupClass::Routine)
                || decision.sweeps.iter().any(SweepDecision::has_work)
        })
}

fn repository_routine_ownership_paths(repository: &CleanupRun) -> Vec<PathBuf> {
    let manifest = &repository.manifest;
    let mut paths = Vec::new();
    if manifest.metadata_prune_enabled {
        paths.push(manifest.current_worktree.clone());
    }
    paths.extend(
        manifest
            .worktrees
            .iter()
            .filter(|decision| {
                decision.action == WorktreeAction::Remove
                    && decision.cleanup_class == CleanupClass::Routine
            })
            .map(|decision| decision.path.clone()),
    );
    paths.extend(
        manifest
            .generated_dirs
            .iter()
            .filter(|decision| {
                (decision.action == GeneratedDirAction::Delete
                    && decision.cleanup_class == CleanupClass::Routine)
                    || decision.sweeps.iter().any(SweepDecision::has_work)
            })
            .map(|decision| decision.worktree_path.clone()),
    );
    paths.sort();
    paths.dedup();
    paths
}

fn repository_worktree_ownership_paths(repository: &CleanupRun) -> Vec<PathBuf> {
    let mut paths = repository
        .manifest
        .worktrees
        .iter()
        .filter(|decision| {
            decision.action == WorktreeAction::Remove
                && decision.cleanup_class == CleanupClass::Pressure
        })
        .map(|decision| decision.path.clone())
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    paths
}

pub fn cleanup_repositories(
    roots: &[PathBuf],
    repositories: &[PathBuf],
    options: CleanupOptions,
) -> Result<RootCleanupRun> {
    cleanup_repositories_with_ownership(roots, repositories, options, OwnershipPolicy::default())
}

pub fn cleanup_repositories_with_ownership(
    roots: &[PathBuf],
    repositories: &[PathBuf],
    options: CleanupOptions,
    ownership: OwnershipPolicy,
) -> Result<RootCleanupRun> {
    let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
        capture_execution_open_handles_with_policy(paths, phase, metrics, &ownership)
    };
    cleanup_repositories_with_progress(
        roots,
        repositories,
        options,
        &ExecutionOwnershipSource {
            policy: &ownership,
            capture: &capture,
        },
        &write_root_manifest,
        None,
    )
}

/// Scheduled cleanup resumes measurement ordering from existing run manifests.
/// The retained state can change ordering, never eligibility or byte accounting.
pub fn cleanup_repositories_resuming_measurements(
    roots: &[PathBuf],
    repositories: &[PathBuf],
    options: CleanupOptions,
    ownership: OwnershipPolicy,
    prior_manifests: &[PathBuf],
) -> Result<RootCleanupRun> {
    let roots = canonicalize_roots(roots)?;
    let mode = if options.execute {
        CleanupMode::Execute
    } else {
        CleanupMode::DryRun
    };
    let progress = measurement_progress::resume_progress(prior_manifests, &roots, mode)?;
    let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
        capture_execution_open_handles_with_policy(paths, phase, metrics, &ownership)
    };
    cleanup_repositories_with_progress(
        &roots,
        repositories,
        options,
        &ExecutionOwnershipSource {
            policy: &ownership,
            capture: &capture,
        },
        &write_root_manifest,
        Some(progress),
    )
}

type OwnershipEpochCapture<'a> =
    dyn Fn(&[PathBuf], &str, &mut ExecutionMetrics) -> ExecutionOwnershipSnapshot + 'a;

/// How one run obtains process-ownership evidence.
///
/// Both members describe the same configured backend. A run that planned with
/// complete evidence from one backend must not judge a later check by another.
struct ExecutionOwnershipSource<'a> {
    /// Backend for fresh probes taken while a mutation holds its own locks.
    policy: &'a OwnershipPolicy,
    /// Shared epoch snapshots, recorded in the run's metrics.
    capture: &'a OwnershipEpochCapture<'a>,
}

#[cfg(test)]
fn cleanup_repositories_with_capture(
    roots: &[PathBuf],
    repositories: &[PathBuf],
    options: CleanupOptions,
    capture_open_handles: &OwnershipEpochCapture<'_>,
    write_root: &dyn Fn(&RootCleanupManifest) -> Result<PathBuf>,
) -> Result<RootCleanupRun> {
    cleanup_repositories_with_progress(
        roots,
        repositories,
        options,
        &ExecutionOwnershipSource {
            policy: &OwnershipPolicy::default(),
            capture: capture_open_handles,
        },
        write_root,
        None,
    )
}

fn cleanup_repositories_with_progress(
    roots: &[PathBuf],
    repositories: &[PathBuf],
    mut options: CleanupOptions,
    ownership: &ExecutionOwnershipSource<'_>,
    write_root: &dyn Fn(&RootCleanupManifest) -> Result<PathBuf>,
    mut generated_measurement_progress: Option<GeneratedMeasurementProgress>,
) -> Result<RootCleanupRun> {
    // Hash the file observed at the executable path before planning.
    // Deployment must replace that path only while the job is idle.
    let executable = executable_identity::current_executable();
    let capture_open_handles = ownership.capture;
    let preparation_started = Instant::now();
    let scheduled = generated_measurement_progress.is_some();
    let roots = canonicalize_roots(roots)?;
    let mut pressure_observations = if let Some(policy) = options.pressure.as_mut() {
        if scheduled {
            eprintln!(
                "scheduled cleanup: observing filesystems for {} repositories",
                repositories.len()
            );
        }
        let observations = observe_free_space(&pressure_preflight_paths(&roots, repositories)?)?;
        activate_pressure_policy(policy, &observations)?;
        Some(observations)
    } else {
        None
    };
    let preparation_millis = duration_millis(preparation_started.elapsed());
    let generated_at = format_system_time(options.now);
    let mode = if options.execute {
        CleanupMode::Execute
    } else {
        CleanupMode::DryRun
    };
    let protections = active_protections(options.now)?;
    let mut execution_metrics = options.execute.then(|| ExecutionMetrics {
        preparation_millis,
        ..ExecutionMetrics::default()
    });
    let initial_ownership_paths = roots.clone();
    let mut dry_run_metrics = ExecutionMetrics::default();
    let initial_execution_snapshot = options.check_in_use.then(|| {
        let metrics = execution_metrics.as_mut().unwrap_or(&mut dry_run_metrics);
        capture_open_handles(&initial_ownership_paths, "initial_plan", metrics)
    });
    let open_handles = initial_execution_snapshot
        .as_ref()
        .map(|snapshot| &snapshot.handles);
    let planning_started = Instant::now();
    if scheduled {
        eprintln!(
            "scheduled cleanup: classifying candidates after {:.1}s",
            preparation_started.elapsed().as_secs_f64()
        );
    }
    let plan = |options: &CleanupOptions| {
        repositories
            .par_iter()
            .map(|repo| {
                plan_cleanup_with_protections_in_roots(
                    Some(repo),
                    options.clone(),
                    &protections,
                    open_handles,
                    Some(&roots),
                )
            })
            .collect::<Result<Vec<_>>>()
    };
    let mut repositories = plan(&options)?;
    if let (Some(policy), Some(observations)) =
        (options.pressure.as_mut(), pressure_observations.as_mut())
    {
        if cover_planned_pressure_filesystems(
            policy,
            observations,
            &repositories,
            observe_free_space,
        )? {
            eprintln!(
                "cleanup: planning found a filesystem under pressure that the preflight did not observe; classifying candidates again"
            );
            repositories = plan(&options)?;
        }
    }
    let pressure =
        options
            .pressure
            .clone()
            .zip(pressure_observations)
            .map(|(policy, observations)| PressureRunDecision {
                policy,
                observations,
                final_observations: None,
            });
    if let Some(metrics) = execution_metrics.as_mut() {
        metrics.planning_millis = duration_millis(planning_started.elapsed());
    }
    let measurement_started = Instant::now();
    if scheduled {
        eprintln!(
            "scheduled cleanup: measuring candidates after {:.1}s",
            preparation_started.elapsed().as_secs_f64()
        );
    }
    measure_cleanup_runs_with_progress(
        &mut repositories,
        GENERATED_MEASUREMENT_MAX_ENTRIES,
        None,
        generated_measurement_progress.as_mut(),
    )?;
    if let Some(metrics) = execution_metrics.as_mut() {
        metrics.measurement_millis = duration_millis(measurement_started.elapsed());
    }
    let mut manifest = RootCleanupManifest {
        manifest_version: MANIFEST_VERSION,
        mode,
        generated_at,
        executable,
        roots: roots.clone(),
        pressure,
        repositories,
        generated_measurement_progress,
        execution_metrics: execution_metrics.clone(),
        retention_review: None,
    };
    let manifest_path = write_root(&manifest)?;

    if scheduled {
        eprintln!(
            "scheduled cleanup: plan recorded at {} after {:.1}s; execute={}",
            manifest_path.display(),
            preparation_started.elapsed().as_secs_f64(),
            options.execute
        );
    }

    if options.execute {
        let mut deleted_node_modules = false;
        for index in 0..manifest.repositories.len() {
            if !repository_has_routine_actions(&manifest.repositories[index]) {
                continue;
            }
            let repo_root = manifest.repositories[index].manifest.repo_root.clone();
            let mut refreshed_options = options.clone();
            refreshed_options.now = SystemTime::now();
            let refreshed_protections = active_protections(refreshed_options.now)?;
            let refreshed_open_handles = open_handles;
            execution_metrics
                .as_mut()
                .context("execute mode has no execution metrics")?
                .repository_refreshes += 1;
            let refresh_started = Instant::now();
            let mut refreshed = plan_cleanup_with_protections_in_roots(
                Some(&repo_root),
                refreshed_options,
                &refreshed_protections,
                refreshed_open_handles,
                Some(&roots),
            )?;
            carry_generated_measurements(&manifest.repositories[index], &mut refreshed)?;
            let refresh_millis = duration_millis(refresh_started.elapsed());
            let metrics = execution_metrics
                .as_mut()
                .context("execute mode has no execution metrics")?;
            metrics.repository_refresh_millis = metrics
                .repository_refresh_millis
                .saturating_add(refresh_millis);
            refreshed.manifest_path =
                write_manifest(&refreshed.manifest.git_common_dir, &refreshed.manifest)?;
            manifest.repositories[index] = refreshed;
            manifest.execution_metrics = execution_metrics.clone();
            write_root(&manifest)?;
            let routine_generated_paths = manifest.repositories[index]
                .manifest
                .generated_dirs
                .iter()
                .filter(|decision| {
                    decision.action == GeneratedDirAction::Delete
                        && decision.cleanup_class == CleanupClass::Routine
                        && decision.path.exists()
                })
                .map(|decision| {
                    (
                        decision.worktree_path.clone(),
                        decision.path.clone(),
                        decision.name.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let pressure_sweep_paths = manifest.repositories[index]
                .manifest
                .generated_dirs
                .iter()
                .filter(|decision| {
                    decision.action == GeneratedDirAction::Delete
                        && decision.cleanup_class == CleanupClass::Pressure
                        && decision.path.exists()
                        && decision.sweeps.iter().any(SweepDecision::has_work)
                })
                .map(|decision| decision.path.clone())
                .collect::<HashSet<_>>();
            let routine_observation_paths =
                routine_execution_observation_paths(&manifest.repositories[index].manifest)?;
            let available_before = observe_free_space(&routine_observation_paths)?;
            let execution_ownership = if options.check_in_use {
                Some(capture_open_handles(
                    &repository_routine_ownership_paths(&manifest.repositories[index]),
                    &format!("routine_execute:{}", repo_root.display()),
                    execution_metrics
                        .as_mut()
                        .context("execute mode has no execution metrics")?,
                ))
            } else {
                None
            };
            let execution_open_handles = execution_ownership
                .as_ref()
                .map(|snapshot| &snapshot.handles);
            manifest.execution_metrics = execution_metrics.clone();
            write_root(&manifest)?;
            if execution_ownership
                .as_ref()
                .is_some_and(|snapshot| !snapshot.evidence.complete)
            {
                record_incomplete_routine_epoch(
                    &manifest.repositories[index],
                    execution_metrics
                        .as_mut()
                        .context("execute mode has no execution metrics")?,
                );
                manifest.execution_metrics = execution_metrics.clone();
                write_root(&manifest)?;
                continue;
            }
            let execution_started = Instant::now();
            let mut worktree_summary = WorktreeExecutionSummary::default();
            let refusals = execute_cleanup_manifest_with_snapshot_and_summary(
                &manifest.repositories[index].manifest,
                ExecutionPass::Routine,
                execution_open_handles,
                ownership.policy,
                Some(&mut worktree_summary),
            )?;
            refresh_generated_candidates_after_sweeps(
                &mut manifest.repositories[index],
                &pressure_sweep_paths,
            )?;
            let available_after = observe_free_space(&routine_observation_paths)?;
            for worktree in routine_generated_paths
                .iter()
                .filter(|(_, path, _)| !path.exists())
                .map(|(worktree, _, _)| worktree)
                .collect::<HashSet<_>>()
            {
                if worktree.exists() {
                    refresh_planned_worktree_source(
                        &mut manifest.repositories[index].manifest,
                        worktree,
                    )?;
                }
            }
            if routine_generated_paths
                .iter()
                .any(|(_, path, name)| name == "node_modules" && !path.exists())
            {
                deleted_node_modules = true;
            }
            let metrics = execution_metrics
                .as_mut()
                .context("execute mode has no execution metrics")?;
            metrics.deletion_millis = metrics
                .deletion_millis
                .saturating_add(duration_millis(execution_started.elapsed()));
            metrics.generated_deletions = metrics.generated_deletions.saturating_add(
                u64::try_from(
                    routine_generated_paths
                        .iter()
                        .filter(|(_, path, _)| !path.exists())
                        .count(),
                )
                .unwrap_or(u64::MAX),
            );
            metrics.worktree_removals = metrics
                .worktree_removals
                .saturating_add(worktree_summary.worktree_removals);
            metrics
                .preserved_unpushed_work
                .extend(worktree_summary.preserved_unpushed_work);
            metrics.realized_reclaim_bytes = metrics
                .realized_reclaim_bytes
                .saturating_add(realized_reclaim(&available_before, &available_after));
            metrics.candidate_refusals.extend(refusals);
            manifest.execution_metrics = execution_metrics.clone();
            write_root(&manifest)?;
        }

        if options
            .pressure
            .as_ref()
            .is_some_and(|pressure| pressure.active)
        {
            let mut satisfied_filesystems = HashSet::new();
            'pressure: for rank in 0..=4 {
                let mut candidates =
                    VecDeque::from(pressure_generated_candidate_order(&manifest, rank));
                while !candidates.is_empty() {
                    if let Err(failure) = filter_pressure_candidates(
                        &mut candidates,
                        &satisfied_filesystems,
                        filesystem_key,
                    ) {
                        let reason = format!(
                            "pressure candidate filesystem lookup failed for {}: {:#}",
                            failure.path.display(),
                            failure.error
                        );
                        let worktree = manifest.repositories[failure.repository_index]
                            .manifest
                            .generated_dirs
                            .iter()
                            .find(|decision| decision.path == failure.path)
                            .map(|decision| decision.worktree_path.clone())
                            .unwrap_or_else(|| failure.path.clone());
                        let metrics = execution_metrics
                            .as_mut()
                            .context("execute mode has no execution metrics")?;
                        metrics.candidate_refusals.push(CandidateExecutionRefusal {
                            candidate: failure.path,
                            worktree,
                            reason: reason.clone(),
                        });
                        metrics.pressure_stopped_reason = Some(reason.clone());
                        manifest.execution_metrics = execution_metrics.clone();
                        write_root(&manifest)?;
                        bail!("{reason}");
                    }
                    if candidates.is_empty() {
                        break;
                    }
                    let epoch = next_pressure_epoch(&candidates);
                    // Expensive source-state preparation happens before the
                    // ownership freshness clock starts. The complete candidate
                    // boundary, ownership, protection, mount, and Cargo-lock
                    // guards are still revalidated under the bounded epoch
                    // immediately before deletion.
                    let worktree_revalidation_started = Instant::now();
                    let refusal_count_before = execution_metrics
                        .as_ref()
                        .context("execute mode has no execution metrics")?
                        .candidate_refusals
                        .len();
                    let valid_worktrees = revalidate_pressure_epoch_worktrees(
                        &manifest,
                        &epoch,
                        execution_metrics
                            .as_mut()
                            .context("execute mode has no execution metrics")?,
                    );
                    let source_exclusions_by_worktree =
                        pressure_epoch_candidate_groups(&manifest, &epoch);
                    let mut source_before_by_worktree = BTreeMap::new();
                    for ((index, worktree), exclusions) in &source_exclusions_by_worktree {
                        if !valid_worktrees.contains(&(*index, worktree.clone()))
                            || !exclusions.iter().any(|path| path.exists())
                        {
                            continue;
                        }
                        let source_before =
                            pressure_worktree_source_baseline(worktree, exclusions)?;
                        source_before_by_worktree.insert((*index, worktree.clone()), source_before);
                    }
                    let worktree_revalidation_millis =
                        duration_millis(worktree_revalidation_started.elapsed());
                    let worktree_refusal_added = {
                        let metrics = execution_metrics
                            .as_mut()
                            .context("execute mode has no execution metrics")?;
                        metrics.candidate_revalidation_millis = metrics
                            .candidate_revalidation_millis
                            .saturating_add(worktree_revalidation_millis);
                        metrics.candidate_refusals.len() > refusal_count_before
                    };
                    if worktree_refusal_added {
                        manifest.execution_metrics = execution_metrics.clone();
                        write_root(&manifest)?;
                    }

                    let metrics = execution_metrics
                        .as_mut()
                        .context("execute mode has no execution metrics")?;
                    metrics.pressure_epochs = metrics.pressure_epochs.saturating_add(1);
                    let (
                        (
                            mut valid_worktrees,
                            source_exclusions_by_worktree,
                            source_before_by_worktree,
                        ),
                        epoch_started,
                        epoch_deadline,
                    ) = start_pressure_epoch_after_preparation((
                        valid_worktrees,
                        source_exclusions_by_worktree,
                        source_before_by_worktree,
                    ))?;
                    let epoch_ownership_paths = pressure_epoch_ownership_paths(&manifest, &epoch);
                    let epoch_snapshot = if options.check_in_use {
                        Some(capture_open_handles(
                            &epoch_ownership_paths,
                            &format!("pressure_epoch:{}", metrics.pressure_epochs),
                            metrics,
                        ))
                    } else {
                        None
                    };
                    if epoch_snapshot
                        .as_ref()
                        .is_some_and(|snapshot| !snapshot.evidence.complete)
                    {
                        record_incomplete_pressure_epoch(&manifest, &epoch, metrics);
                        manifest.execution_metrics = execution_metrics.clone();
                        write_root(&manifest)?;
                        break 'pressure;
                    }
                    let mount_snapshot_started = Instant::now();
                    let epoch_mount_points = match system_mount_points() {
                        Ok(mount_points) => mount_points,
                        Err(error) => {
                            metrics.mount_snapshot_millis = metrics
                                .mount_snapshot_millis
                                .saturating_add(duration_millis(mount_snapshot_started.elapsed()));
                            let reason = format!(
                                "pressure mount-boundary snapshot was incomplete: {error:#}"
                            );
                            metrics.pressure_stopped_reason = Some(reason.clone());
                            for (index, path) in &epoch {
                                let worktree = manifest.repositories[*index]
                                    .manifest
                                    .generated_dirs
                                    .iter()
                                    .find(|decision| decision.path == *path)
                                    .map(|decision| decision.worktree_path.clone())
                                    .unwrap_or_else(|| path.clone());
                                metrics.candidate_refusals.push(CandidateExecutionRefusal {
                                    candidate: path.clone(),
                                    worktree,
                                    reason: reason.clone(),
                                });
                            }
                            manifest.execution_metrics = execution_metrics.clone();
                            write_root(&manifest)?;
                            break 'pressure;
                        }
                    };
                    metrics.mount_snapshot_millis = metrics
                        .mount_snapshot_millis
                        .saturating_add(duration_millis(mount_snapshot_started.elapsed()));
                    let worktree_revalidation_started = Instant::now();
                    let refusal_count_before = execution_metrics
                        .as_ref()
                        .context("execute mode has no execution metrics")?
                        .candidate_refusals
                        .len();
                    valid_worktrees = revalidate_prepared_pressure_epoch_worktrees(
                        &manifest,
                        &valid_worktrees,
                        &source_before_by_worktree,
                        execution_metrics
                            .as_mut()
                            .context("execute mode has no execution metrics")?,
                    );
                    let worktree_revalidation_millis =
                        duration_millis(worktree_revalidation_started.elapsed());
                    let worktree_refusal_added = {
                        let metrics = execution_metrics
                            .as_mut()
                            .context("execute mode has no execution metrics")?;
                        metrics.candidate_revalidation_millis = metrics
                            .candidate_revalidation_millis
                            .saturating_add(worktree_revalidation_millis);
                        metrics.candidate_refusals.len() > refusal_count_before
                    };
                    if worktree_refusal_added {
                        manifest.execution_metrics = execution_metrics.clone();
                        write_root(&manifest)?;
                    }
                    if pressure_epoch_expired(epoch_started) {
                        let metrics = execution_metrics
                            .as_mut()
                            .context("execute mode has no execution metrics")?;
                        metrics.pressure_stopped_reason = Some(
                            "pressure ownership epoch expired before candidate execution"
                                .to_string(),
                        );
                        manifest.execution_metrics = execution_metrics.clone();
                        write_root(&manifest)?;
                        break 'pressure;
                    }

                    for (attempted, (index, path)) in epoch.into_iter().enumerate() {
                        if attempted > 0 && pressure_epoch_expired(epoch_started) {
                            break;
                        }
                        let Some((front_index, front_path)) = candidates.front() else {
                            break;
                        };
                        if *front_index != index || *front_path != path {
                            bail!("pressure execution queue lost deterministic ordering");
                        }
                        candidates.pop_front();
                        if !path.exists()
                            || !root_pressure_should_continue(
                                &manifest,
                                &path,
                                &mut satisfied_filesystems,
                            )?
                        {
                            continue;
                        }
                        let Some(decision) = manifest.repositories[index]
                            .manifest
                            .generated_dirs
                            .iter()
                            .find(|decision| decision.path == path)
                            .cloned()
                        else {
                            continue;
                        };
                        if !valid_worktrees.contains(&(index, decision.worktree_path.clone())) {
                            continue;
                        }
                        {
                            let metrics = execution_metrics
                                .as_mut()
                                .context("execute mode has no execution metrics")?;
                            metrics.candidate_revalidations =
                                metrics.candidate_revalidations.saturating_add(1);
                        }
                        let existed_before = path.exists();
                        let observation_path = decision.worktree_path.clone();
                        let available_before = fs4::available_space(&observation_path)?;
                        let worktree_key = (index, decision.worktree_path.clone());
                        let source_before = source_before_by_worktree
                            .get(&worktree_key)
                            .cloned()
                            .with_context(|| {
                            format!(
                                "pressure epoch has no prepared source baseline for {}",
                                path.display()
                            )
                        })?;
                        let candidate_timing = CandidateExecutionTiming::default();
                        let execution_result = execute_cleanup_manifest_matching_with_snapshot(
                            &manifest.repositories[index].manifest,
                            ExecutionPass::PressureGenerated(rank),
                            Some(&path),
                            epoch_snapshot.as_ref().map(|snapshot| &snapshot.handles),
                            Some(epoch_deadline),
                            Some(&candidate_timing),
                            ownership.policy,
                        );
                        {
                            let metrics = execution_metrics
                                .as_mut()
                                .context("execute mode has no execution metrics")?;
                            metrics.candidate_revalidation_millis = metrics
                                .candidate_revalidation_millis
                                .saturating_add(candidate_timing.revalidation_millis.get());
                            metrics.deletion_millis = metrics
                                .deletion_millis
                                .saturating_add(candidate_timing.deletion_millis.get());
                        }
                        let refusals = execution_result?;
                        if existed_before && !path.exists() {
                            if decision.name == "node_modules" {
                                deleted_node_modules = true;
                            }
                            let metrics = execution_metrics
                                .as_mut()
                                .context("execute mode has no execution metrics")?;
                            metrics.generated_deletions =
                                metrics.generated_deletions.saturating_add(1);
                            let available_after = fs4::available_space(&observation_path)?;
                            metrics.realized_reclaim_bytes = metrics
                                .realized_reclaim_bytes
                                .saturating_add(available_after.saturating_sub(available_before));
                            let source_exclusions = source_exclusions_by_worktree
                                .get(&worktree_key)
                                .with_context(|| {
                                    format!(
                                        "pressure epoch has no source exclusions for {}",
                                        decision.worktree_path.display()
                                    )
                                })?;
                            let source_after = pressure_worktree_source_baseline(
                                &decision.worktree_path,
                                source_exclusions,
                            )?;
                            anyhow::ensure!(
                                source_after == source_before,
                                "worktree head or source changed while deleting {}",
                                decision.path.display()
                            );
                            refresh_planned_worktree_source(
                                &mut manifest.repositories[index].manifest,
                                &decision.worktree_path,
                            )?;
                            let _ = root_pressure_should_continue(
                                &manifest,
                                &observation_path,
                                &mut satisfied_filesystems,
                            )?;
                        } else if existed_before {
                            // Prefer the reason the attempt itself gave. A
                            // candidate that was passed over without one is
                            // explained by checking it again.
                            let refusals = if refusals.is_empty() {
                                let reason = if Instant::now() >= epoch_deadline {
                                    "ownership epoch expired before deletion".to_string()
                                } else {
                                    revalidate_generated_candidate(
                                        &decision,
                                        epoch_snapshot.as_ref().map(|snapshot| &snapshot.handles),
                                        Some(&epoch_mount_points),
                                    )
                                    .err()
                                    .map(|error| format!("{error:#}"))
                                    .unwrap_or_else(|| {
                                        "candidate remained after guarded deletion".to_string()
                                    })
                                };
                                vec![CandidateExecutionRefusal {
                                    candidate: decision.path.clone(),
                                    worktree: decision.worktree_path.clone(),
                                    reason,
                                }]
                            } else {
                                refusals
                            };
                            for refusal in refusals {
                                persist_candidate_refusal(
                                    &mut manifest,
                                    &mut execution_metrics,
                                    refusal,
                                    write_root,
                                )?;
                            }
                        }
                    }
                    manifest.execution_metrics = execution_metrics.clone();
                    write_root(&manifest)?;
                }
            }
            for index in pressure_worktree_repository_order(&manifest) {
                if !root_pressure_worktrees_should_continue(
                    &manifest,
                    &manifest.repositories[index],
                    &mut satisfied_filesystems,
                )? {
                    continue;
                }
                let pressure_worktree_paths =
                    repository_worktree_ownership_paths(&manifest.repositories[index]);
                let worktree_snapshot = if options.check_in_use {
                    let metrics = execution_metrics
                        .as_mut()
                        .context("execute mode has no execution metrics")?;
                    Some(capture_open_handles(
                        &pressure_worktree_paths,
                        &format!(
                            "pressure_worktrees:{}",
                            manifest.repositories[index].manifest.repo_root.display()
                        ),
                        metrics,
                    ))
                } else {
                    None
                };
                if worktree_snapshot
                    .as_ref()
                    .is_some_and(|snapshot| !snapshot.evidence.complete)
                {
                    let metrics = execution_metrics
                        .as_mut()
                        .context("execute mode has no execution metrics")?;
                    metrics.ownership_incomplete_epochs =
                        metrics.ownership_incomplete_epochs.saturating_add(1);
                    metrics.pressure_stopped_reason =
                        Some("pressure worktree ownership evidence was incomplete".to_string());
                    break;
                }
                refresh_and_execute_repository(
                    &mut manifest,
                    index,
                    &options,
                    ExecutionPass::PressureWorktrees,
                    worktree_snapshot.as_ref().map(|snapshot| &snapshot.handles),
                    ownership.policy,
                    execution_metrics
                        .as_mut()
                        .context("execute mode has no execution metrics")?,
                )?;
            }
        }
        if let Some(archive_policy) = &options.worktree_archive {
            let mut pruned_repos = HashSet::new();
            let mut expired_total = 0_u64;
            for repository in &manifest.repositories {
                let repo_root = &repository.manifest.repo_root;
                if !pruned_repos.insert(repo_root.clone()) {
                    continue;
                }
                match worktree_archive::prune_expired_archive_refs(
                    repo_root,
                    archive_policy.retention_days,
                    SystemTime::now(),
                ) {
                    Ok(pruned) => {
                        expired_total =
                            expired_total.saturating_add(u64::try_from(pruned).unwrap_or(u64::MAX));
                    }
                    Err(error) => {
                        eprintln!(
                            "warning: failed to prune expired archive refs in {}: {error:#}",
                            repo_root.display()
                        );
                    }
                }
            }
            let metrics = execution_metrics
                .as_mut()
                .context("execute mode has no execution metrics")?;
            metrics.expired_archive_refs =
                metrics.expired_archive_refs.saturating_add(expired_total);
        }
        let worktrees_removed_any = execution_metrics
            .as_ref()
            .is_some_and(|metrics| metrics.worktree_removals > 0);
        if options.prune_pnpm_store && (worktrees_removed_any || deleted_node_modules) {
            let observation_path = manifest
                .roots
                .first()
                .cloned()
                .unwrap_or_else(|| PathBuf::from("."));
            let report = pnpm_prune::prune_pnpm_store_if_idle(&observation_path);
            let metrics = execution_metrics
                .as_mut()
                .context("execute mode has no execution metrics")?;
            metrics.realized_reclaim_bytes = metrics
                .realized_reclaim_bytes
                .saturating_add(report.realized_reclaim_bytes);
            metrics.pnpm_store_prune = Some(report);
        }
        let final_paths = manifest
            .pressure
            .as_ref()
            .map(|pressure| {
                pressure
                    .observations
                    .iter()
                    .map(|observation| observation.path.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| manifest.roots.clone());
        let final_observations = observe_free_space(&final_paths)?;
        if let Some(pressure) = &mut manifest.pressure {
            pressure.final_observations = Some(final_observations);
        }
        manifest.execution_metrics = execution_metrics.clone();
        write_root(&manifest)?;
    }

    Ok(RootCleanupRun {
        manifest_path,
        manifest,
    })
}

fn activate_pressure_policy(
    policy: &mut PressurePolicy,
    observations: &[PressureObservation],
) -> Result<()> {
    policy.entered_filesystems = observations
        .iter()
        .filter(|observation| observation.available_bytes < policy.enter_bytes)
        .map(|observation| observation.filesystem.clone())
        .collect();
    for observation in observations.iter().filter(|observation| {
        policy
            .entered_filesystems
            .iter()
            .any(|filesystem| filesystem == &observation.filesystem)
    }) {
        if policy.target_bytes > observation.total_bytes {
            bail!(
                "pressure target {} exceeds total filesystem capacity {} at {}",
                format_bytes(policy.target_bytes),
                format_bytes(observation.total_bytes),
                observation.path.display()
            );
        }
    }
    policy.active = !policy.entered_filesystems.is_empty();
    Ok(())
}

fn observe_free_space(paths: &[PathBuf]) -> Result<Vec<PressureObservation>> {
    let mut seen_filesystems = HashSet::new();
    let mut observations = Vec::new();
    for path in paths {
        if !path.exists() {
            continue;
        }
        let filesystem = filesystem_key(path)?;
        if !seen_filesystems.insert(filesystem.clone()) {
            continue;
        }
        observations.push(PressureObservation {
            path: path.clone(),
            filesystem,
            available_bytes: fs4::available_space(path)
                .with_context(|| format!("failed to read free space for {}", path.display()))?,
            total_bytes: fs4::total_space(path).with_context(|| {
                format!("failed to read filesystem capacity for {}", path.display())
            })?,
        });
    }
    Ok(observations)
}

fn routine_execution_observation_paths(manifest: &CleanupManifest) -> Result<Vec<PathBuf>> {
    let mut action_paths = Vec::new();
    if manifest.metadata_prune_enabled
        || manifest
            .generated_dirs
            .iter()
            .any(|decision| decision.sweeps.iter().any(SweepDecision::has_work))
    {
        action_paths.push(manifest.current_worktree.clone());
    }
    action_paths.extend(
        manifest
            .generated_dirs
            .iter()
            .filter(|decision| {
                decision.action == GeneratedDirAction::Delete
                    && decision.cleanup_class == CleanupClass::Routine
            })
            .map(|decision| decision.worktree_path.clone()),
    );
    action_paths.extend(
        manifest
            .worktrees
            .iter()
            .filter(|decision| {
                decision.action == WorktreeAction::Remove
                    && decision.cleanup_class == CleanupClass::Routine
            })
            .map(|decision| {
                decision
                    .path
                    .parent()
                    .unwrap_or(&decision.path)
                    .to_path_buf()
            }),
    );
    let mut observation_paths = action_paths
        .into_iter()
        .filter(|path| path.exists())
        .collect::<Vec<_>>();
    observation_paths.sort();
    observation_paths.dedup();
    Ok(observation_paths)
}

fn realized_reclaim(before: &[PressureObservation], after: &[PressureObservation]) -> u64 {
    let before = before
        .iter()
        .map(|observation| (&observation.filesystem, observation.available_bytes))
        .collect::<BTreeMap<_, _>>();
    after
        .iter()
        .filter_map(|observation| {
            before.get(&observation.filesystem).map(|available_before| {
                observation
                    .available_bytes
                    .saturating_sub(*available_before)
            })
        })
        .fold(0, u64::saturating_add)
}

/// Locations whose filesystems decide pressure before planning starts: the
/// configured roots and every live worktree inside them.
///
/// Listing worktrees costs one Git command per repository. Generated
/// candidates are left out because finding them is the expensive half of
/// planning. [`cover_planned_pressure_filesystems`] accounts for them once
/// planning has found them.
fn pressure_preflight_paths(roots: &[PathBuf], repositories: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let worktrees = repositories
        .par_iter()
        .map(|repository| {
            Ok(listed_worktrees_in_roots(repository, Some(roots))?
                .into_iter()
                .filter(|entry| entry.prunable.is_none() && entry.path.exists())
                .map(|entry| fs::canonicalize(&entry.path).unwrap_or(entry.path))
                .collect::<Vec<_>>())
        })
        .collect::<Result<Vec<_>>>()?;
    let mut paths = roots.to_vec();
    paths.extend(worktrees.into_iter().flatten());
    Ok(paths)
}

/// Extend pressure coverage to filesystems that only planning could find.
///
/// A generated candidate usually shares its worktree's filesystem, which the
/// preflight observed. A candidate behind a nested mount does not, and one
/// root may span several devices. The plan lists every candidate, so observing
/// its paths establishes the same coverage as discovering candidates up front
/// without discovering them twice.
///
/// Returns whether the newly observed filesystems changed which ones are under
/// pressure. The plan was then classified with an incomplete policy and has to
/// be made again; that second pass is the bounded cost of the uncommon case.
fn cover_planned_pressure_filesystems(
    policy: &mut PressurePolicy,
    observations: &mut Vec<PressureObservation>,
    planned: &[CleanupRun],
    observe: impl Fn(&[PathBuf]) -> Result<Vec<PressureObservation>>,
) -> Result<bool> {
    let planned_paths = planned
        .iter()
        .flat_map(|run| {
            run.manifest
                .worktrees
                .iter()
                .filter(|decision| !decision.metadata_prunable)
                .map(|decision| decision.path.clone())
                .chain(
                    run.manifest
                        .generated_dirs
                        .iter()
                        .map(|decision| decision.path.clone()),
                )
        })
        .collect::<Vec<_>>();
    let observed = observations
        .iter()
        .map(|observation| observation.filesystem.clone())
        .collect::<HashSet<_>>();
    let unobserved = observe(&planned_paths)?
        .into_iter()
        .filter(|observation| !observed.contains(&observation.filesystem))
        .collect::<Vec<_>>();
    if unobserved.is_empty() {
        return Ok(false);
    }
    observations.extend(unobserved);
    let entered_before = policy.entered_filesystems.clone();
    activate_pressure_policy(policy, observations)?;
    Ok(policy.entered_filesystems != entered_before)
}

fn refresh_and_execute_repository(
    manifest: &mut RootCleanupManifest,
    index: usize,
    options: &CleanupOptions,
    pass: ExecutionPass,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership: &OwnershipPolicy,
    metrics: &mut ExecutionMetrics,
) -> Result<()> {
    let repo_root = manifest.repositories[index].manifest.repo_root.clone();
    let mut refreshed_options = options.clone();
    refreshed_options.now = SystemTime::now();
    let refreshed_protections = active_protections(refreshed_options.now)?;
    anyhow::ensure!(
        !refreshed_options.check_in_use || open_handles.is_some(),
        "execution refresh requires a supplied ownership snapshot"
    );
    metrics.repository_refreshes = metrics.repository_refreshes.saturating_add(1);
    let refresh_started = Instant::now();
    let roots = manifest.roots.clone();
    let mut refreshed = plan_cleanup_with_protections_in_roots(
        Some(&repo_root),
        refreshed_options,
        &refreshed_protections,
        open_handles,
        Some(&roots),
    )?;
    carry_generated_measurements(&manifest.repositories[index], &mut refreshed)?;
    metrics.repository_refresh_millis = metrics
        .repository_refresh_millis
        .saturating_add(duration_millis(refresh_started.elapsed()));
    refreshed.manifest_path =
        write_manifest(&refreshed.manifest.git_common_dir, &refreshed.manifest)?;
    manifest.repositories[index] = refreshed;
    write_root_manifest(manifest)?;
    let mut worktree_summary = WorktreeExecutionSummary::default();
    let refusals = execute_cleanup_manifest_matching_with_snapshot_and_summary(
        &manifest.repositories[index].manifest,
        pass,
        None,
        open_handles,
        None,
        None,
        ownership,
        Some(&mut worktree_summary),
    )?;
    metrics.worktree_removals = metrics
        .worktree_removals
        .saturating_add(worktree_summary.worktree_removals);
    metrics
        .preserved_unpushed_work
        .extend(worktree_summary.preserved_unpushed_work);
    metrics.candidate_refusals.extend(refusals);
    Ok(())
}

fn pressure_epoch_ownership_paths(
    manifest: &RootCleanupManifest,
    epoch: &[(usize, PathBuf)],
) -> Vec<PathBuf> {
    let mut paths = epoch
        .iter()
        .filter_map(|(index, path)| {
            manifest.repositories[*index]
                .manifest
                .generated_dirs
                .iter()
                .find(|decision| decision.path == *path)
                .map(|decision| decision.worktree_path.clone())
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    paths
}

fn next_pressure_epoch(candidates: &VecDeque<(usize, PathBuf)>) -> Vec<(usize, PathBuf)> {
    candidates
        .iter()
        .take(PRESSURE_EPOCH_MAX_CANDIDATES)
        .cloned()
        .collect()
}

#[derive(Debug)]
struct PressureQueueFilesystemFailure {
    repository_index: usize,
    path: PathBuf,
    error: anyhow::Error,
}

fn filter_pressure_candidates(
    candidates: &mut VecDeque<(usize, PathBuf)>,
    satisfied_filesystems: &HashSet<String>,
    filesystem_for: impl Fn(&Path) -> Result<String>,
) -> std::result::Result<(), PressureQueueFilesystemFailure> {
    let mut retained = VecDeque::with_capacity(candidates.len());
    while let Some((repository_index, path)) = candidates.pop_front() {
        if !path.exists() {
            continue;
        }
        let filesystem = filesystem_for(&path).map_err(|error| PressureQueueFilesystemFailure {
            repository_index,
            path: path.clone(),
            error,
        })?;
        if !satisfied_filesystems.contains(&filesystem) {
            retained.push_back((repository_index, path));
        }
    }
    *candidates = retained;
    Ok(())
}

fn pressure_epoch_expired(started: Instant) -> bool {
    started.elapsed() >= PRESSURE_EPOCH_MAX_DURATION
}

fn start_pressure_epoch_after_preparation<T>(prepared: T) -> Result<(T, Instant, Instant)> {
    let started = Instant::now();
    let deadline = started
        .checked_add(PRESSURE_EPOCH_MAX_DURATION)
        .context("pressure ownership epoch deadline overflowed")?;
    Ok((prepared, started, deadline))
}

fn revalidate_before_ownership_deadline(
    deadline: Option<Instant>,
    revalidate: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Ok(false);
    }
    revalidate()?;
    Ok(deadline.is_none_or(|deadline| Instant::now() < deadline))
}

fn record_incomplete_pressure_epoch(
    manifest: &RootCleanupManifest,
    epoch: &[(usize, PathBuf)],
    metrics: &mut ExecutionMetrics,
) {
    metrics.ownership_incomplete_epochs = metrics.ownership_incomplete_epochs.saturating_add(1);
    for (index, path) in epoch {
        let worktree = manifest.repositories[*index]
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == *path)
            .map(|decision| decision.worktree_path.clone())
            .unwrap_or_else(|| path.clone());
        metrics.candidate_refusals.push(CandidateExecutionRefusal {
            candidate: path.clone(),
            worktree,
            reason: "pressure ownership epoch was incomplete".to_string(),
        });
    }
    metrics.pressure_stopped_reason = Some("pressure ownership epoch was incomplete".to_string());
}

fn record_incomplete_routine_epoch(repository: &CleanupRun, metrics: &mut ExecutionMetrics) {
    metrics.ownership_incomplete_epochs = metrics.ownership_incomplete_epochs.saturating_add(1);
    let manifest = &repository.manifest;
    metrics.candidate_refusals.extend(
        manifest
            .generated_dirs
            .iter()
            .filter(|decision| {
                (decision.action == GeneratedDirAction::Delete
                    && decision.cleanup_class == CleanupClass::Routine)
                    || decision.sweeps.iter().any(SweepDecision::has_work)
            })
            .map(|decision| CandidateExecutionRefusal {
                candidate: decision.path.clone(),
                worktree: decision.worktree_path.clone(),
                reason: "routine ownership epoch was incomplete".to_string(),
            }),
    );
    metrics.candidate_refusals.extend(
        manifest
            .worktrees
            .iter()
            .filter(|decision| {
                decision.action == WorktreeAction::Remove
                    && decision.cleanup_class == CleanupClass::Routine
            })
            .map(|decision| CandidateExecutionRefusal {
                candidate: decision.path.clone(),
                worktree: decision.path.clone(),
                reason: "routine ownership epoch was incomplete".to_string(),
            }),
    );
}

fn persist_candidate_refusal(
    manifest: &mut RootCleanupManifest,
    execution_metrics: &mut Option<ExecutionMetrics>,
    refusal: CandidateExecutionRefusal,
    write_root: &dyn Fn(&RootCleanupManifest) -> Result<PathBuf>,
) -> Result<()> {
    execution_metrics
        .as_mut()
        .context("execute mode has no execution metrics")?
        .candidate_refusals
        .push(refusal);
    manifest.execution_metrics = execution_metrics.clone();
    write_root(manifest)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PressureWorktreeSourceBaseline {
    head: Option<String>,
    tracked_status_sha256: String,
    source_status: (usize, String),
}

fn pressure_worktree_source_baseline(
    worktree: &Path,
    exclusions: &[PathBuf],
) -> Result<PressureWorktreeSourceBaseline> {
    let head_before = live_worktree_head(worktree)?;
    let tracked_status_before = pressure_worktree_tracked_status_sha256(worktree)?;
    let source_status = source_status_excluding_candidates(worktree, exclusions)?;
    let tracked_status_after = pressure_worktree_tracked_status_sha256(worktree)?;
    let head_after = live_worktree_head(worktree)?;
    anyhow::ensure!(
        head_after == head_before,
        "worktree head changed while capturing its pressure source baseline"
    );
    anyhow::ensure!(
        tracked_status_after == tracked_status_before,
        "worktree tracked status changed while capturing its pressure source baseline"
    );
    Ok(PressureWorktreeSourceBaseline {
        head: head_after,
        tracked_status_sha256: tracked_status_after,
        source_status,
    })
}

fn revalidate_prepared_pressure_worktree_identity(
    manifest: &CleanupManifest,
    worktree: &Path,
    prepared: &PressureWorktreeSourceBaseline,
) -> Result<()> {
    let canonical_worktree = fs::canonicalize(worktree)
        .with_context(|| format!("failed to resolve worktree {}", worktree.display()))?;
    anyhow::ensure!(
        canonical_worktree == worktree,
        "worktree canonical identity changed"
    );
    let git_common_dir = git_common_dir_hint(worktree)
        .context("worktree Git common-directory hint is unavailable")?;
    anyhow::ensure!(
        git_common_dir == manifest.git_common_dir,
        "Git common-directory identity changed"
    );
    let current_head = pressure_worktree_head(worktree)?;
    anyhow::ensure!(
        pressure_worktree_heads_match(&current_head, &prepared.head),
        "worktree head changed after pressure source preparation"
    );
    let tracked_status_sha256 = pressure_worktree_tracked_status_sha256(worktree)?;
    anyhow::ensure!(
        tracked_status_sha256 == prepared.tracked_status_sha256,
        "worktree tracked status changed after pressure source preparation"
    );
    Ok(())
}

fn pressure_worktree_heads_match(current: &Option<String>, prepared: &Option<String>) -> bool {
    current == prepared
        || (pressure_worktree_head_is_unborn(current) && pressure_worktree_head_is_unborn(prepared))
}

fn pressure_worktree_head_is_unborn(head: &Option<String>) -> bool {
    head.as_deref()
        .is_none_or(|head| !head.is_empty() && head.bytes().all(|byte| byte == b'0'))
}

fn revalidate_prepared_pressure_epoch_worktrees(
    manifest: &RootCleanupManifest,
    prepared_worktrees: &HashSet<(usize, PathBuf)>,
    prepared_sources: &BTreeMap<(usize, PathBuf), PressureWorktreeSourceBaseline>,
    metrics: &mut ExecutionMetrics,
) -> HashSet<(usize, PathBuf)> {
    let mut revalidated = HashSet::new();
    for key @ (index, worktree) in prepared_worktrees {
        let result = (|| {
            let repository = &manifest.repositories[*index].manifest;
            let prepared = prepared_sources.get(key).with_context(|| {
                format!(
                    "pressure epoch has no prepared source baseline for {}",
                    worktree.display()
                )
            })?;
            revalidate_prepared_pressure_worktree_identity(repository, worktree, prepared)
        })();
        match result {
            Ok(()) => {
                revalidated.insert((*key).clone());
            }
            Err(error) => metrics.candidate_refusals.push(CandidateExecutionRefusal {
                candidate: worktree.clone(),
                worktree: worktree.clone(),
                reason: format!("bounded worktree revalidation failed: {error:#}"),
            }),
        }
    }
    revalidated
}

fn pressure_worktree_head(worktree: &Path) -> Result<Option<String>> {
    let output = Command::new("git")
        .args(["rev-parse", "--verify", "HEAD"])
        .current_dir(worktree)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to read worktree head in {}", worktree.display()))?;
    if output.status.success() {
        let head = String::from_utf8(output.stdout).context("worktree head is not valid UTF-8")?;
        let head = head.trim();
        anyhow::ensure!(!head.is_empty(), "worktree head is empty");
        return Ok(Some(head.to_string()));
    }
    let symbolic = Command::new("git")
        .args(["symbolic-ref", "-q", "HEAD"])
        .current_dir(worktree)
        .stdin(Stdio::null())
        .output()
        .with_context(|| {
            format!(
                "failed to determine whether {} has an unborn head",
                worktree.display()
            )
        })?;
    anyhow::ensure!(
        symbolic.status.success(),
        "failed to resolve worktree head in {}: {}",
        worktree.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(None)
}

fn pressure_worktree_tracked_status_sha256(worktree: &Path) -> Result<String> {
    // The complete grouped baseline above includes untracked files and can be
    // expensive in large worktrees. This bounded epoch probe intentionally
    // asks Git only for tracked/index state; exact candidate containment and
    // tracked-content guards separately protect the deletion boundary.
    let output = git_bytes(
        worktree,
        ["status", "--porcelain=v1", "-z", "--untracked-files=no"],
    )?;
    Ok(format!("{:x}", Sha256::digest(output)))
}

fn revalidate_pressure_epoch_worktrees(
    manifest: &RootCleanupManifest,
    epoch: &[(usize, PathBuf)],
    metrics: &mut ExecutionMetrics,
) -> HashSet<(usize, PathBuf)> {
    pressure_epoch_worktree_groups(manifest, epoch)
        .into_iter()
        .filter(|(index, worktree)| {
            let repository = &manifest.repositories[*index].manifest;
            match revalidate_pressure_worktree(repository, worktree) {
                Ok(()) => true,
                Err(error) => {
                    metrics.candidate_refusals.push(CandidateExecutionRefusal {
                        candidate: worktree.clone(),
                        worktree: worktree.clone(),
                        reason: format!("worktree epoch revalidation failed: {error:#}"),
                    });
                    false
                }
            }
        })
        .collect()
}

fn pressure_epoch_worktree_groups(
    manifest: &RootCleanupManifest,
    epoch: &[(usize, PathBuf)],
) -> HashSet<(usize, PathBuf)> {
    pressure_epoch_candidate_groups(manifest, epoch)
        .into_keys()
        .collect()
}

fn pressure_epoch_candidate_groups(
    manifest: &RootCleanupManifest,
    epoch: &[(usize, PathBuf)],
) -> BTreeMap<(usize, PathBuf), Vec<PathBuf>> {
    epoch
        .iter()
        .filter_map(|(index, path)| {
            manifest.repositories[*index]
                .manifest
                .generated_dirs
                .iter()
                .find(|decision| decision.path == *path)
                .map(|decision| ((*index, decision.worktree_path.clone()), path.clone()))
        })
        .fold(BTreeMap::new(), |mut groups, (worktree, candidate)| {
            groups.entry(worktree).or_default().push(candidate);
            groups
        })
}

fn revalidate_pressure_worktree_identity(
    manifest: &CleanupManifest,
    worktree: &Path,
) -> Result<Option<String>> {
    let canonical_worktree = fs::canonicalize(worktree)
        .with_context(|| format!("failed to resolve worktree {}", worktree.display()))?;
    anyhow::ensure!(
        canonical_worktree == worktree,
        "worktree canonical identity changed"
    );
    let context = repo_context(Some(worktree))?;
    anyhow::ensure!(
        context.git_common_dir == manifest.git_common_dir,
        "Git common-directory identity changed"
    );
    let planned = manifest
        .worktrees
        .iter()
        .find(|decision| decision.path == worktree)
        .with_context(|| {
            format!(
                "manifest has no worktree identity for {}",
                worktree.display()
            )
        })?;
    let head = live_worktree_head(worktree)?;
    anyhow::ensure!(planned.head == head, "worktree head changed");
    Ok(head)
}

fn revalidate_pressure_worktree(manifest: &CleanupManifest, worktree: &Path) -> Result<()> {
    revalidate_pressure_worktree_identity(manifest, worktree)?;
    let planned = manifest
        .worktrees
        .iter()
        .find(|decision| decision.path == worktree)
        .with_context(|| {
            format!(
                "manifest has no worktree identity for {}",
                worktree.display()
            )
        })?;
    let source = dirty_status(worktree)?;
    anyhow::ensure!(
        planned.dirty_count == Some(source.dirty_count)
            && planned.status_sha256.as_deref() == Some(source.status_sha256.as_str()),
        "worktree source status changed"
    );
    Ok(())
}

fn refresh_planned_worktree_source(manifest: &mut CleanupManifest, worktree: &Path) -> Result<()> {
    let head = live_worktree_head(worktree)?;
    let source = dirty_status(worktree)?;
    let planned = manifest
        .worktrees
        .iter_mut()
        .find(|decision| decision.path == worktree)
        .with_context(|| {
            format!(
                "manifest has no worktree identity for {}",
                worktree.display()
            )
        })?;
    planned.head = head;
    planned.dirty_count = Some(source.dirty_count);
    planned.status_sha256 = Some(source.status_sha256);
    Ok(())
}

fn live_worktree_head(worktree: &Path) -> Result<Option<String>> {
    let canonical = fs::canonicalize(worktree)
        .with_context(|| format!("failed to resolve worktree {}", worktree.display()))?;
    parse_worktree_list(&git_output(
        &canonical,
        ["worktree", "list", "--porcelain"],
    )?)
    .into_iter()
    .find_map(|entry| {
        let entry_path = fs::canonicalize(&entry.path).ok()?;
        (entry_path == canonical).then_some(entry.head)
    })
    .with_context(|| {
        format!(
            "live worktree list no longer contains {}",
            canonical.display()
        )
    })
}

fn carry_generated_measurements(previous: &CleanupRun, refreshed: &mut CleanupRun) -> Result<()> {
    let measurements = previous
        .manifest
        .generated_dirs
        .iter()
        .filter_map(|decision| {
            decision.measurement.clone().map(|measurement| {
                (
                    decision.path.clone(),
                    (
                        decision.identity.clone(),
                        measurement,
                        decision.source_dirty_count_without_candidate,
                        decision.source_status_sha256_without_candidate.clone(),
                    ),
                )
            })
        })
        .collect::<BTreeMap<_, _>>();
    for decision in &mut refreshed.manifest.generated_dirs {
        if let Some((identity, measurement, source_dirty_count, source_status_sha256)) =
            measurements.get(&decision.path)
        {
            let live_identity = match generated_dir_identity(&decision.path) {
                Ok(identity) => identity,
                Err(error)
                    if error.chain().any(|cause| {
                        cause
                            .downcast_ref::<io::Error>()
                            .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
                    }) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if identity.as_ref() == Some(&live_identity) {
                decision.identity = Some(live_identity);
                decision.measurement = Some(measurement.clone());
                decision.source_dirty_count_without_candidate = *source_dirty_count;
                decision.source_status_sha256_without_candidate = source_status_sha256.clone();
            }
        }
    }
    reconcile_measured_cleanup_authority(&mut refreshed.manifest)?;
    Ok(())
}

fn pressure_generated_candidate_order(
    manifest: &RootCleanupManifest,
    rank: u8,
) -> Vec<(usize, PathBuf)> {
    let mut candidates = manifest
        .repositories
        .iter()
        .enumerate()
        .flat_map(|(index, repository)| {
            repository
                .manifest
                .generated_dirs
                .iter()
                .filter(move |decision| {
                    decision.action == GeneratedDirAction::Delete
                        && decision.cleanup_class == CleanupClass::Pressure
                        && generated_rebuild_rank(&decision.name) == rank
                })
                .map(move |decision| (index, decision))
        })
        .collect::<Vec<_>>();
    candidates.sort_by_key(|(_, decision)| {
        let measurement = decision.measurement.as_ref();
        let measurement_complete =
            measurement.is_some_and(generated_measurement_has_execution_authority);
        let private_per_entry = measurement
            .map(|measurement| {
                measurement
                    .metrics
                    .private_reclaimable_bytes
                    .checked_div(measurement.visited_entries.max(1))
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        (
            u8::from(!measurement_complete),
            std::cmp::Reverse(private_per_entry),
            std::cmp::Reverse(
                measurement
                    .map(|measurement| measurement.metrics.private_reclaimable_bytes)
                    .unwrap_or_default(),
            ),
            decision.mtime_unix.unwrap_or(i64::MAX),
            decision.path.clone(),
        )
    });
    candidates
        .into_iter()
        .map(|(index, decision)| (index, decision.path.clone()))
        .collect()
}

fn pressure_worktree_repository_order(manifest: &RootCleanupManifest) -> Vec<usize> {
    let mut order = (0..manifest.repositories.len())
        .filter(|index| {
            let repository = &manifest.repositories[*index].manifest;
            repository.worktrees.iter().any(|decision| {
                decision.action == WorktreeAction::Remove
                    && decision.cleanup_class == CleanupClass::Pressure
            })
        })
        .collect::<Vec<_>>();
    order.sort_by_key(|index| {
        let manifest = &manifest.repositories[*index].manifest;
        let oldest_worktree = manifest
            .worktrees
            .iter()
            .filter(|decision| decision.cleanup_class == CleanupClass::Pressure)
            .filter_map(|decision| decision.activity_age_days)
            .max()
            .unwrap_or_default();
        (
            std::cmp::Reverse(oldest_worktree),
            manifest.repo_root.clone(),
        )
    });
    order
}

fn root_pressure_should_continue(
    manifest: &RootCleanupManifest,
    path: &Path,
    satisfied_filesystems: &mut HashSet<String>,
) -> Result<bool> {
    let policy = &manifest
        .pressure
        .as_ref()
        .context("pressure candidate has no pressure policy")?
        .policy;
    pressure_policy_should_continue(policy, path, satisfied_filesystems)
}

fn root_pressure_worktrees_should_continue(
    manifest: &RootCleanupManifest,
    repository: &CleanupRun,
    satisfied_filesystems: &mut HashSet<String>,
) -> Result<bool> {
    for path in repository
        .manifest
        .worktrees
        .iter()
        .filter(|decision| {
            decision.path.exists()
                && decision.action == WorktreeAction::Remove
                && decision.cleanup_class == CleanupClass::Pressure
        })
        .map(|decision| decision.path.as_path())
    {
        if root_pressure_should_continue(manifest, path, satisfied_filesystems)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutionPass {
    Routine,
    PressureGenerated(u8),
    PressureWorktrees,
}

#[derive(Debug, Default)]
struct CandidateExecutionTiming {
    revalidation_millis: std::cell::Cell<u64>,
    deletion_millis: std::cell::Cell<u64>,
}

impl CandidateExecutionTiming {
    fn record_revalidation(&self, elapsed: Duration) {
        self.revalidation_millis.set(
            self.revalidation_millis
                .get()
                .saturating_add(duration_millis(elapsed)),
        );
    }

    fn record_deletion(&self, elapsed: Duration) {
        self.deletion_millis.set(
            self.deletion_millis
                .get()
                .saturating_add(duration_millis(elapsed)),
        );
    }
}

/// Planned actions one execution pass declined, each with the reason given
/// when it was declined.
type ExecutionRefusals = Vec<CandidateExecutionRefusal>;

#[derive(Debug, Default)]
struct WorktreeExecutionSummary {
    worktree_removals: u64,
    preserved_unpushed_work: Vec<PreservedWorktreeRecord>,
}

/// Report a planned action that execution is declining, and keep the reason
/// for the run record.
fn refuse_execution(
    refusals: &mut ExecutionRefusals,
    candidate: &Path,
    worktree: &Path,
    reason: impl Into<String>,
) {
    let reason = reason.into();
    eprintln!("  keeping {} because {reason}", candidate.display());
    refusals.push(CandidateExecutionRefusal {
        candidate: candidate.to_path_buf(),
        worktree: worktree.to_path_buf(),
        reason,
    });
}

#[cfg(test)]
fn execute_cleanup_manifest(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
) -> Result<ExecutionRefusals> {
    execute_cleanup_manifest_matching(manifest, pass, None)
}

#[cfg(test)]
fn execute_cleanup_manifest_with_summary(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    summary: Option<&mut WorktreeExecutionSummary>,
) -> Result<ExecutionRefusals> {
    execute_cleanup_manifest_matching_with_snapshot_and_summary(
        manifest,
        pass,
        None,
        None,
        None,
        None,
        &OwnershipPolicy::default(),
        summary,
    )
}

fn execute_cleanup_manifest_with_snapshot_and_summary(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership: &OwnershipPolicy,
    summary: Option<&mut WorktreeExecutionSummary>,
) -> Result<ExecutionRefusals> {
    execute_cleanup_manifest_matching_with_snapshot_and_summary(
        manifest,
        pass,
        None,
        open_handles,
        None,
        None,
        ownership,
        summary,
    )
}

#[cfg(test)]
fn execute_cleanup_manifest_matching(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    only_generated_path: Option<&Path>,
) -> Result<ExecutionRefusals> {
    execute_cleanup_manifest_matching_with_snapshot(
        manifest,
        pass,
        only_generated_path,
        None,
        None,
        None,
        &OwnershipPolicy::default(),
    )
}

fn execute_cleanup_manifest_matching_with_snapshot(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    only_generated_path: Option<&Path>,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership_deadline: Option<Instant>,
    timing: Option<&CandidateExecutionTiming>,
    ownership: &OwnershipPolicy,
) -> Result<ExecutionRefusals> {
    execute_cleanup_manifest_matching_with_snapshot_and_summary(
        manifest,
        pass,
        only_generated_path,
        open_handles,
        ownership_deadline,
        timing,
        ownership,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_cleanup_manifest_matching_with_snapshot_and_summary(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    only_generated_path: Option<&Path>,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership_deadline: Option<Instant>,
    timing: Option<&CandidateExecutionTiming>,
    ownership: &OwnershipPolicy,
    summary: Option<&mut WorktreeExecutionSummary>,
) -> Result<ExecutionRefusals> {
    if pass == ExecutionPass::Routine {
        execute_planned_metadata_prune(manifest)?;
    }
    execute_cleanup(
        manifest,
        pass,
        only_generated_path,
        open_handles,
        ownership_deadline,
        timing,
        ownership,
        summary,
    )
}

fn execute_planned_metadata_prune(manifest: &CleanupManifest) -> Result<()> {
    if !manifest.metadata_prune_enabled {
        return Ok(());
    }

    let current_output = run_worktree_prune(&manifest.current_worktree, false)?;
    if current_output != manifest.prune_output {
        eprintln!(
            "skipping worktree metadata prune because prunable metadata changed after planning"
        );
        return Ok(());
    }
    if current_output.trim().is_empty() {
        return Ok(());
    }

    let mut guarded_paths = prunable_worktree_paths(&manifest.worktrees);
    guarded_paths.push(manifest.git_common_dir.clone());
    match with_protection_guard_for_paths(&guarded_paths, SystemTime::now(), || {
        run_worktree_prune(&manifest.current_worktree, true)
    })? {
        ProtectionGuardOutcome::Protected(lease) => {
            eprintln!(
                "skipping worktree metadata prune because protection {} is active until {} for {}: {}",
                lease.id,
                format_unix_seconds(lease.expires_at_unix),
                lease.path.display(),
                lease.reason
            );
        }
        ProtectionGuardOutcome::Executed(result) => {
            result?;
        }
    }
    Ok(())
}

fn prunable_worktree_paths(worktrees: &[WorktreeDecision]) -> Vec<PathBuf> {
    worktrees
        .iter()
        .filter(|worktree| worktree.metadata_prunable)
        .map(|worktree| worktree.path.clone())
        .collect()
}

#[cfg(test)]
fn current_prunable_worktree_paths(repo: &Path) -> Result<Vec<PathBuf>> {
    Ok(
        parse_worktree_list(&git_output(repo, ["worktree", "list", "--porcelain"])?)
            .into_iter()
            .filter(|worktree| worktree.prunable.is_some() || !worktree.path.exists())
            .map(|worktree| worktree.path)
            .collect(),
    )
}

pub fn discover_repositories(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let roots = canonicalize_roots(roots)?;
    let mut candidates: Vec<(PathBuf, bool)> = Vec::new();

    for root in roots {
        if root.join(".git").exists() {
            candidates.push((root, true));
            continue;
        }

        if let Some(discovered) = discover_repositories_with_ripgrep(&root)? {
            candidates.extend(discovered.into_iter().map(|path| (path, false)));
            continue;
        }

        let mut walker = WalkDir::new(&root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter();
        while let Some(entry) = walker.next() {
            let entry = entry.with_context(|| {
                format!("failed to discover repositories under {}", root.display())
            })?;
            if !entry.file_type().is_dir() {
                continue;
            }
            if entry.depth() > 0 && skip_repository_discovery_dir(entry.path()) {
                walker.skip_current_dir();
                continue;
            }
            if entry.path().join(".git").exists() {
                candidates.push((entry.path().to_path_buf(), false));
                walker.skip_current_dir();
            }
        }
    }

    let mut hinted_repositories = BTreeMap::new();
    for (candidate, explicit) in candidates {
        let key = git_common_dir_hint(&candidate).unwrap_or_else(|| candidate.clone());
        hinted_repositories
            .entry(key)
            .and_modify(|(_, existing_explicit): &mut (PathBuf, bool)| {
                *existing_explicit |= explicit;
            })
            .or_insert((candidate, explicit));
    }

    let mut repositories = BTreeMap::new();
    for (candidate, explicit) in hinted_repositories.into_values() {
        let common_dir = match git_output(
            &candidate,
            ["rev-parse", "--path-format=absolute", "--git-common-dir"],
        ) {
            Ok(common_dir) => common_dir,
            Err(error) if !explicit && is_invalid_git_candidate(&candidate, &error) => {
                eprintln!(
                    "warning: skipping non-repository .git entry at {}: {error:#}",
                    candidate.display()
                );
                continue;
            }
            Err(error) => return Err(error),
        };
        let common_dir = fs::canonicalize(common_dir.trim()).with_context(|| {
            format!(
                "failed to resolve Git common directory for {}",
                candidate.display()
            )
        })?;
        if repositories.contains_key(&common_dir) {
            continue;
        }
        let worktrees = parse_worktree_list(&git_output(
            &candidate,
            ["worktree", "list", "--porcelain"],
        )?);
        let primary = worktrees
            .iter()
            .find(|worktree| {
                !worktree.bare && worktree.prunable.is_none() && worktree.path.exists()
            })
            .map(|worktree| worktree.path.as_path())
            .unwrap_or(candidate.as_path());
        let primary = fs::canonicalize(primary)
            .with_context(|| format!("failed to resolve primary worktree {}", primary.display()))?;
        repositories.insert(common_dir, primary);
    }

    let mut repositories = repositories.into_values().collect::<Vec<_>>();
    repositories.sort();
    Ok(repositories)
}

fn is_invalid_git_candidate(worktree: &Path, error: &anyhow::Error) -> bool {
    if is_dangling_git_pointer(worktree) {
        return true;
    }
    let message = format!("{error:#}");
    if !message.contains("not a git repository") {
        return false;
    }
    let dot_git = worktree.join(".git");
    dot_git.is_dir() && (!dot_git.join("objects").is_dir() || !dot_git.join("HEAD").is_file())
}

fn is_dangling_git_pointer(worktree: &Path) -> bool {
    let dot_git = worktree.join(".git");
    if !dot_git.is_file() {
        return false;
    }
    let Ok(contents) = fs::read_to_string(&dot_git) else {
        return false;
    };
    let Some(git_dir) = contents.trim().strip_prefix("gitdir:") else {
        return false;
    };
    let target = resolve_relative(worktree, Path::new(git_dir.trim()));
    !target.exists()
}

fn git_common_dir_hint(worktree: &Path) -> Option<PathBuf> {
    let dot_git = worktree.join(".git");
    if dot_git.is_dir() {
        return fs::canonicalize(dot_git).ok();
    }
    let contents = fs::read_to_string(&dot_git).ok()?;
    let git_dir = contents.trim().strip_prefix("gitdir: ")?;
    let git_dir = fs::canonicalize(resolve_relative(worktree, Path::new(git_dir))).ok()?;
    let parent = git_dir.parent()?;
    if parent.file_name() == Some(OsStr::new("worktrees")) {
        parent.parent().map(Path::to_path_buf)
    } else {
        Some(git_dir)
    }
}

fn discover_repositories_with_ripgrep(root: &Path) -> Result<Option<Vec<PathBuf>>> {
    let sibling_rg = std::env::current_exe()
        .ok()
        .and_then(|executable| executable.parent().map(|parent| parent.join("rg")))
        .filter(|path| path.is_file());
    let output = match Command::new(sibling_rg.as_deref().unwrap_or_else(|| Path::new("rg")))
        .args([
            "--files",
            "--hidden",
            "--no-ignore",
            "-g",
            "**/.git",
            "-g",
            "**/.git/HEAD",
            "-g",
            "!**/node_modules/**",
            "-g",
            "!**/target/**",
            "-g",
            "!**/.next/**",
            "-g",
            "!**/.turbo/**",
            "-g",
            "!**/dist/**",
        ])
        .arg(root)
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("failed to run ripgrep repository discovery"),
    };
    if !output.status.success() && output.status.code() != Some(1) {
        bail!(
            "ripgrep repository discovery failed under {}: {}",
            root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let mut repositories = split_nul_or_line_paths(&output.stdout)
        .into_iter()
        .filter_map(|path| {
            if path.file_name() == Some(OsStr::new("HEAD"))
                && path.parent()?.file_name() == Some(OsStr::new(".git"))
            {
                path.parent()?.parent().map(Path::to_path_buf)
            } else if path.file_name() == Some(OsStr::new(".git")) {
                path.parent().map(Path::to_path_buf)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    repositories.sort();
    repositories.dedup();
    let mut top_level = Vec::<PathBuf>::new();
    for repository in repositories {
        let excluded = repository
            .ancestors()
            .take_while(|ancestor| *ancestor != root)
            .any(skip_repository_discovery_dir);
        if excluded {
            continue;
        }
        if !top_level
            .iter()
            .any(|parent| repository.starts_with(parent))
        {
            top_level.push(repository);
        }
    }
    Ok(Some(top_level))
}

fn split_nul_or_line_paths(output: &[u8]) -> Vec<PathBuf> {
    output
        .split(|byte| *byte == b'\0' || *byte == b'\n')
        .filter(|path| !path.is_empty())
        .map(|path| PathBuf::from(String::from_utf8_lossy(path).into_owned()))
        .collect()
}

fn canonicalize_roots(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if roots.is_empty() {
        bail!("at least one discovery root is required");
    }
    let mut canonical = roots
        .iter()
        .map(|root| {
            fs::canonicalize(root)
                .with_context(|| format!("failed to resolve discovery root {}", root.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    canonical.sort();
    canonical.dedup();
    Ok(canonical)
}

fn skip_repository_discovery_dir(path: &Path) -> bool {
    let name = path.file_name().and_then(OsStr::to_str).unwrap_or_default();
    matches!(
        name,
        ".git" | "node_modules" | "target" | ".next" | ".turbo" | "dist" | ".worktree-gc-trash"
    ) || name.contains(".materialized-backup-")
}

pub fn print_triage(report: &TriageReport) {
    let live = report
        .worktrees
        .iter()
        .filter(|w| w.prunable.is_none())
        .count();
    let prunable = report
        .worktrees
        .iter()
        .filter(|w| w.prunable.is_some())
        .count();
    let dirty = report
        .worktrees
        .iter()
        .filter(|w| w.dirty_count.unwrap_or_default() > 0)
        .count();
    let removable = report
        .worktree_decisions
        .iter()
        .filter(|d| d.action == WorktreeAction::Remove)
        .count();
    let generated_delete = report
        .generated_dirs
        .iter()
        .filter(|d| d.action == GeneratedDirAction::Delete)
        .count();
    let generated_sweep = report
        .generated_dirs
        .iter()
        .filter(|d| d.action == GeneratedDirAction::Sweep)
        .count();
    let dist_report = report
        .generated_dirs
        .iter()
        .filter(|d| d.action == GeneratedDirAction::ReportOnly)
        .count();

    println!("repo: {}", report.repo_root.display());
    println!(
        "worktrees: {} live, {} prunable metadata, {} dirty, {} stale clean removal candidates",
        live, prunable, dirty, removable
    );
    println!(
        "generated dirs: {} delete candidates, {} sweep candidates, {} report-only",
        generated_delete, generated_sweep, dist_report
    );
    print_protections(&report.protections);

    print_prunable(&report.worktrees);
    print_worktree_removals(&report.worktree_decisions);
    print_dirty(&report.worktrees);
    print_generated(&report.generated_dirs);
}

pub fn print_audit(report: &AuditReport) {
    print_triage(report);
}

pub fn print_cleanup(run: &CleanupRun) {
    let remove = run
        .manifest
        .worktrees
        .iter()
        .filter(|d| d.action == WorktreeAction::Remove)
        .count();
    let prune = run
        .manifest
        .worktrees
        .iter()
        .filter(|d| d.action == WorktreeAction::PruneMetadata)
        .count();
    let generated_delete = run
        .manifest
        .generated_dirs
        .iter()
        .filter(|d| d.action == GeneratedDirAction::Delete)
        .count();
    let generated_sweep = run
        .manifest
        .generated_dirs
        .iter()
        .filter(|d| d.action == GeneratedDirAction::Sweep)
        .count();

    match run.manifest.mode {
        CleanupMode::DryRun => println!("mode: dry-run"),
        CleanupMode::Execute => println!("mode: execute"),
    }
    println!("manifest: {}", run.manifest_path.display());
    println!("prunable metadata records: {}", prune);
    println!("stale clean worktrees to remove: {}", remove);
    println!("generated dirs to delete: {}", generated_delete);
    println!("generated dirs to sweep in place: {}", generated_sweep);
    print_protections(&run.manifest.protections);

    if !run.manifest.prune_output.trim().is_empty() {
        println!();
        println!("git worktree prune:");
        print!("{}", run.manifest.prune_output);
    }

    let removals = run
        .manifest
        .worktrees
        .iter()
        .filter(|d| d.action == WorktreeAction::Remove)
        .collect::<Vec<_>>();
    if !removals.is_empty() {
        println!();
        println!("worktree removals:");
        for decision in removals {
            println!(
                "- {} ({})",
                decision.path.display(),
                decision.branch.as_deref().unwrap_or("detached")
            );
        }
    }

    print_generated_measurements(&run.manifest.generated_dirs);

    print_sweep_candidates(
        run.manifest
            .generated_dirs
            .iter()
            .map(|dir| (dir.path.as_path(), dir.sweeps.as_slice())),
    );

    if !run.manifest.preserved_unpushed_work.is_empty() {
        println!();
        println!(
            "preserved unpushed work: {} retired worktree(s) saved in expiring Git archive refs",
            run.manifest.preserved_unpushed_work.len()
        );
        for record in run.manifest.preserved_unpushed_work.iter().take(25) {
            println!(
                "- {} ({}, {} file(s)) -> {} | restore: {}",
                record.worktree.display(),
                record.branch.as_deref().unwrap_or("detached"),
                record.captured_files,
                record.ref_name,
                record.restore_command
            );
        }
        if run.manifest.preserved_unpushed_work.len() > 25 {
            println!(
                "- ... and {} more (see manifest)",
                run.manifest.preserved_unpushed_work.len() - 25
            );
        }
    }
    if run.manifest.expired_archive_refs > 0 {
        println!(
            "expired archive refs pruned: {}",
            run.manifest.expired_archive_refs
        );
    }
    if let Some(pnpm) = &run.manifest.pnpm_store_prune {
        println!(
            "pnpm store prune: {:?} ({} realized, {} ms){}",
            pnpm.status,
            format_bytes(pnpm.realized_reclaim_bytes),
            pnpm.duration_millis,
            pnpm.summary
                .as_deref()
                .or(pnpm.error.as_deref())
                .map(|detail| format!(" — {detail}"))
                .unwrap_or_default()
        );
    }
}

fn print_generated_measurements(generated_dirs: &[GeneratedDirDecision]) {
    let measured = generated_dirs
        .iter()
        .filter(|decision| decision.action == GeneratedDirAction::Delete)
        .filter_map(|decision| {
            decision
                .measurement
                .as_ref()
                .map(|measurement| (decision, measurement))
        })
        .collect::<Vec<_>>();
    if measured.is_empty() {
        return;
    }

    let private = measured
        .iter()
        .map(|(_, measurement)| measurement.metrics.private_reclaimable_bytes)
        .sum::<u64>();
    let allocated = measured
        .iter()
        .map(|(_, measurement)| measurement.metrics.allocated_bytes)
        .sum::<u64>();
    println!();
    println!(
        "generated delete measurements: {} candidates, {} private, {} allocated observed",
        measured.len(),
        format_bytes(private),
        format_bytes(allocated)
    );
    for (decision, measurement) in measured.iter().take(25) {
        let completeness = if measurement.complete {
            "complete"
        } else {
            "partial"
        };
        println!(
            "- {} ({} private, {} allocated, {completeness}, {} entries)",
            decision.path.display(),
            format_bytes(measurement.metrics.private_reclaimable_bytes),
            format_bytes(measurement.metrics.allocated_bytes),
            measurement.visited_entries
        );
    }
    if measured.len() > 25 {
        println!("- ... and {} more (see manifest)", measured.len() - 25);
    }
}

pub fn print_root_triage(report: &RootTriageReport) {
    println!(
        "discovery roots: {}, repositories: {}",
        report.roots.len(),
        report.repositories.len()
    );
    for repository in &report.repositories {
        println!();
        println!("=== {} ===", repository.repo_root.display());
        print_triage(repository);
    }
}

pub fn print_root_cleanup(run: &RootCleanupRun) {
    if let Some(report) = &run.manifest.retention_review {
        report.print();
    }
    let removed_worktrees = run
        .manifest
        .repositories
        .iter()
        .flat_map(|run| &run.manifest.worktrees)
        .filter(|decision| decision.action == WorktreeAction::Remove)
        .count();
    let deleted_dirs = run
        .manifest
        .repositories
        .iter()
        .flat_map(|run| &run.manifest.generated_dirs)
        .filter(|decision| decision.action == GeneratedDirAction::Delete)
        .count();
    let swept_dirs = run
        .manifest
        .repositories
        .iter()
        .flat_map(|run| &run.manifest.generated_dirs)
        .filter(|decision| decision.action == GeneratedDirAction::Sweep)
        .count();

    println!("aggregate manifest: {}", run.manifest_path.display());
    if let Some(executable) = &run.manifest.executable {
        println!(
            "executable: {} (sha256 {})",
            executable.path.display(),
            executable.sha256
        );
    }
    println!(
        "discovery roots: {}, repositories: {}",
        run.manifest.roots.len(),
        run.manifest.repositories.len()
    );
    println!(
        "aggregate plan: {} worktrees, {} generated dirs, {} in-place sweeps",
        removed_worktrees, deleted_dirs, swept_dirs
    );
    if let Some(pressure) = &run.manifest.pressure {
        println!(
            "pressure: {} (enter below {}, reclaim toward {})",
            if pressure.policy.active {
                "active"
            } else {
                "inactive"
            },
            format_bytes(pressure.policy.enter_bytes),
            format_bytes(pressure.policy.target_bytes)
        );
        for observation in &pressure.observations {
            println!(
                "- initial {} available at {}",
                format_bytes(observation.available_bytes),
                observation.path.display()
            );
        }
        if let Some(final_observations) = &pressure.final_observations {
            for observation in final_observations {
                println!(
                    "- final {} available at {}",
                    format_bytes(observation.available_bytes),
                    observation.path.display()
                );
            }
        }
    }
    if let Some(metrics) = &run.manifest.execution_metrics {
        let control_plane_millis = metrics
            .preparation_millis
            .saturating_add(metrics.planning_millis)
            .saturating_add(metrics.measurement_millis)
            .saturating_add(metrics.ownership_snapshot_millis)
            .saturating_add(metrics.mount_snapshot_millis)
            .saturating_add(metrics.repository_refresh_millis)
            .saturating_add(metrics.candidate_revalidation_millis);
        println!(
            "execution metrics: {} ownership snapshots across {} pressure epochs; {} repository refreshes; {} candidate revalidations; {} generated deletions; {} control-plane ms; {} deletion ms; {} realized",
            metrics.ownership_snapshots,
            metrics.pressure_epochs,
            metrics.repository_refreshes,
            metrics.candidate_revalidations,
            metrics.generated_deletions,
            control_plane_millis,
            metrics.deletion_millis,
            format_bytes(metrics.realized_reclaim_bytes)
        );
        if !metrics.candidate_refusals.is_empty() {
            println!(
                "execution refusals: {} planned actions were kept",
                metrics.candidate_refusals.len()
            );
            for refusal in metrics.candidate_refusals.iter().take(25) {
                println!("- {}: {}", refusal.candidate.display(), refusal.reason);
            }
            if metrics.candidate_refusals.len() > 25 {
                println!(
                    "- ... and {} more (see manifest)",
                    metrics.candidate_refusals.len() - 25
                );
            }
        }
        if !metrics.preserved_unpushed_work.is_empty() {
            println!(
                "preserved unpushed work: {} retired worktree(s) saved in expiring Git archive refs",
                metrics.preserved_unpushed_work.len()
            );
            for record in metrics.preserved_unpushed_work.iter().take(25) {
                println!(
                    "- {} ({}, {} file(s)) -> {} | restore: {}",
                    record.worktree.display(),
                    record.branch.as_deref().unwrap_or("detached"),
                    record.captured_files,
                    record.ref_name,
                    record.restore_command
                );
            }
            if metrics.preserved_unpushed_work.len() > 25 {
                println!(
                    "- ... and {} more (see manifest)",
                    metrics.preserved_unpushed_work.len() - 25
                );
            }
        }
        if metrics.expired_archive_refs > 0 {
            println!(
                "expired archive refs pruned: {}",
                metrics.expired_archive_refs
            );
        }
        if let Some(pnpm) = &metrics.pnpm_store_prune {
            println!(
                "pnpm store prune: {:?} ({} realized, {} ms){}",
                pnpm.status,
                format_bytes(pnpm.realized_reclaim_bytes),
                pnpm.duration_millis,
                pnpm.summary
                    .as_deref()
                    .or(pnpm.error.as_deref())
                    .map(|detail| format!(" — {detail}"))
                    .unwrap_or_default()
            );
        }
    }
    for repository in &run.manifest.repositories {
        println!();
        println!("=== {} ===", repository.manifest.repo_root.display());
        print_cleanup(repository);
    }
}

fn repo_context(repo: Option<&Path>) -> Result<RepoContext> {
    let cwd = repo.unwrap_or_else(|| Path::new("."));
    let current_worktree = git_output(cwd, ["rev-parse", "--show-toplevel"])?
        .trim()
        .to_string();
    let current_worktree =
        fs::canonicalize(current_worktree).context("failed to canonicalize current worktree")?;

    let git_common_dir = git_output(&current_worktree, ["rev-parse", "--git-common-dir"])?
        .trim()
        .to_string();
    let git_common_dir = fs::canonicalize(resolve_relative(
        &current_worktree,
        Path::new(&git_common_dir),
    ))
    .context("failed to canonicalize Git common directory")?;

    Ok(RepoContext {
        current_worktree,
        git_common_dir,
    })
}

#[cfg(test)]
fn inspect_worktrees(context: &RepoContext, now: SystemTime) -> Result<Vec<WorktreeInfo>> {
    inspect_worktrees_in_roots(context, None, now)
}

fn inspect_worktrees_in_roots(
    context: &RepoContext,
    roots: Option<&[PathBuf]>,
    now: SystemTime,
) -> Result<Vec<WorktreeInfo>> {
    let raw = listed_worktrees_in_roots(&context.current_worktree, roots)?;
    let current_canonical = fs::canonicalize(&context.current_worktree)?;

    raw.into_par_iter()
        .map(|entry| inspect_worktree(entry, &current_canonical, now))
        .collect()
}

/// The repository's non-bare worktrees as Git lists them, without inspecting
/// their contents.
fn listed_worktrees_in_roots(
    repository: &Path,
    roots: Option<&[PathBuf]>,
) -> Result<Vec<RawWorktree>> {
    let mut raw = parse_worktree_list(&git_output(
        repository,
        ["worktree", "list", "--porcelain"],
    )?);
    raw.retain(|entry| {
        !entry.bare && roots.is_none_or(|roots| path_is_within_roots(&entry.path, roots))
    });
    Ok(raw)
}

fn path_is_within_roots(path: &Path, roots: &[PathBuf]) -> bool {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    roots.iter().any(|root| resolved.starts_with(root))
}

fn inspect_worktree(
    entry: RawWorktree,
    current_canonical: &Path,
    now: SystemTime,
) -> Result<WorktreeInfo> {
    let exists = entry.path.exists();
    let canonical = if exists {
        fs::canonicalize(&entry.path).ok()
    } else {
        None
    };
    let is_current = canonical.as_deref() == Some(current_canonical);
    let path = canonical.unwrap_or_else(|| entry.path.clone());

    if entry.prunable.is_some() || !exists {
        return Ok(WorktreeInfo {
            path,
            head: entry.head,
            branch: entry.branch,
            detached: entry.detached,
            prunable: entry.prunable,
            exists,
            is_current,
            dirty_count: None,
            status_sha256: None,
            upstream: None,
            ahead: None,
            behind: None,
            last_commit_unix: None,
            last_commit: None,
            activity_unix: None,
            activity_age_days: None,
        });
    }

    let status = dirty_status(&path)?;
    let upstream = git_output_allow_failure(&path, ["rev-parse", "--abbrev-ref", "@{u}"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let (behind, ahead) = upstream
        .as_deref()
        .and_then(|upstream| ahead_behind(&path, upstream).ok())
        .unwrap_or((None, None));
    let last_commit_unix = git_output(&path, ["log", "-1", "--format=%ct"])
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok());
    let activity_unix = max_time(last_commit_unix, status.newest_dirty_mtime_unix);

    Ok(WorktreeInfo {
        path,
        head: entry.head,
        branch: entry.branch,
        detached: entry.detached,
        prunable: None,
        exists,
        is_current,
        dirty_count: Some(status.dirty_count),
        status_sha256: Some(status.status_sha256),
        upstream,
        ahead,
        behind,
        last_commit_unix,
        last_commit: last_commit_unix.map(format_unix_time),
        activity_unix,
        activity_age_days: activity_unix.and_then(|unix| age_days(now, unix)),
    })
}

fn parse_worktree_list(output: &str) -> Vec<RawWorktree> {
    let mut entries = Vec::new();
    let mut current: Option<RawWorktree> = None;

    for line in output.lines() {
        if line.is_empty() {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            continue;
        }

        if let Some(path) = line.strip_prefix("worktree ") {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            current = Some(RawWorktree {
                path: PathBuf::from(path),
                ..RawWorktree::default()
            });
            continue;
        }

        let Some(entry) = current.as_mut() else {
            continue;
        };

        if let Some(head) = line.strip_prefix("HEAD ") {
            entry.head = Some(head.to_string());
        } else if let Some(branch) = line.strip_prefix("branch ") {
            entry.branch = Some(
                branch
                    .strip_prefix("refs/heads/")
                    .unwrap_or(branch)
                    .to_string(),
            );
        } else if line == "detached" {
            entry.detached = true;
        } else if line == "bare" {
            entry.bare = true;
        } else if let Some(reason) = line.strip_prefix("prunable ") {
            entry.prunable = Some(reason.to_string());
        }
    }

    if let Some(entry) = current {
        entries.push(entry);
    }

    entries
}

fn dirty_status(path: &Path) -> Result<DirtyStatus> {
    let output = git_bytes(path, ["status", "--porcelain=v1", "-z"])?;
    let status_sha256 = format!("{:x}", Sha256::digest(&output));
    let mut dirty_count = 0;
    let mut newest_dirty_mtime_unix = None;
    let mut parts = output.split(|byte| *byte == 0);

    while let Some(entry) = parts.next() {
        if entry.is_empty() || entry.len() < 4 {
            continue;
        }

        dirty_count += 1;
        let status = &entry[0..2];
        let relative = String::from_utf8_lossy(&entry[3..]).to_string();
        let dirty_path = path.join(relative);
        if let Ok(metadata) = fs::symlink_metadata(dirty_path) {
            if let Ok(modified) = metadata.modified() {
                newest_dirty_mtime_unix =
                    max_time(newest_dirty_mtime_unix, system_time_to_unix(modified));
            }
        }

        if status[0] == b'R' || status[0] == b'C' || status[1] == b'R' || status[1] == b'C' {
            let _ = parts.next();
        }
    }

    Ok(DirtyStatus {
        dirty_count,
        status_sha256,
        newest_dirty_mtime_unix,
    })
}

fn source_status_excluding_candidate(worktree: &Path, candidate: &Path) -> Result<(usize, String)> {
    source_status_excluding_candidates(worktree, &[candidate.to_path_buf()])
}

fn source_status_excluding_candidates(
    worktree: &Path,
    candidates: &[PathBuf],
) -> Result<(usize, String)> {
    let mut command = Command::new("git");
    command
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--",
            ".",
        ])
        .current_dir(worktree)
        .stdin(Stdio::null());
    for candidate in candidates {
        let relative = candidate.strip_prefix(worktree).with_context(|| {
            format!(
                "generated candidate {} is outside worktree {}",
                candidate.display(),
                worktree.display()
            )
        })?;
        let relative = relative
            .to_str()
            .context("generated candidate relative path is not valid UTF-8")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        let mut exclude = OsString::from(":(top,exclude,literal)");
        exclude.push(relative);
        command.arg(exclude);
    }
    let output = command
        .output()
        .with_context(|| format!("failed to run git status in {}", worktree.display()))?;
    anyhow::ensure!(
        output.status.success(),
        "git status failed in {}: {}",
        worktree.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let mut dirty_count = 0;
    let mut parts = output.stdout.split(|byte| *byte == 0);
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        dirty_count += 1;
        if matches!(entry.first(), Some(b'R' | b'C')) || matches!(entry.get(1), Some(b'R' | b'C')) {
            let _ = parts.next();
        }
    }
    Ok((dirty_count, format!("{:x}", Sha256::digest(&output.stdout))))
}

#[derive(Debug)]
struct DirtyStatus {
    dirty_count: usize,
    status_sha256: String,
    newest_dirty_mtime_unix: Option<i64>,
}

fn ahead_behind(path: &Path, upstream: &str) -> Result<(Option<u64>, Option<u64>)> {
    let range = format!("{upstream}...HEAD");
    let output = git_output(path, ["rev-list", "--left-right", "--count", &range])?;
    let mut parts = output.split_whitespace();
    let behind = parts.next().and_then(|s| s.parse::<u64>().ok());
    let ahead = parts.next().and_then(|s| s.parse::<u64>().ok());

    Ok((behind, ahead))
}

fn scan_generated_dirs(
    worktrees: &[WorktreeInfo],
    config: &GeneratedDirConfig,
    protections: &[ProtectionLease],
    policy: GeneratedScanPolicy<'_>,
) -> Result<Vec<GeneratedDirInfo>> {
    scan_generated_dirs_with_snapshot_capture(
        worktrees,
        config,
        protections,
        policy,
        capture_open_handle_snapshot,
    )
}

fn scan_generated_dirs_with_snapshot_capture(
    worktrees: &[WorktreeInfo],
    config: &GeneratedDirConfig,
    protections: &[ProtectionLease],
    policy: GeneratedScanPolicy<'_>,
    capture: impl FnOnce() -> OpenHandleSnapshot,
) -> Result<Vec<GeneratedDirInfo>> {
    let captured_profile_snapshot = (policy.open_handle_snapshot.is_none()
        && config
            .sweep_strategies
            .iter()
            .any(|strategy| strategy.tool == SweepTool::CargoProfileReset))
    .then(capture);
    let policy = GeneratedScanPolicy {
        open_handle_snapshot: policy
            .open_handle_snapshot
            .or(captured_profile_snapshot.as_ref()),
        ..policy
    };
    let mut dirs: Vec<GeneratedDirInfo> = worktrees
        .par_iter()
        .map(|worktree| scan_generated_dirs_for_worktree(worktree, config, protections, policy))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();

    dirs.sort_by(|left, right| left.path.cmp(&right.path));
    let mut seen = HashSet::new();
    for dir in &mut dirs {
        for sweep in &mut dir.sweeps {
            let roots = sweep
                .candidates
                .iter()
                .map(|candidate| candidate.incremental_dir.clone())
                .collect::<HashSet<_>>();
            let owned_roots = roots
                .into_iter()
                .filter(|root| seen.insert((sweep.tool.clone(), root.clone())))
                .collect::<HashSet<_>>();
            sweep
                .candidates
                .retain(|candidate| owned_roots.contains(&candidate.incremental_dir));
        }
        if dir.action == GeneratedDirAction::Sweep
            && !dir.sweeps.iter().any(SweepDecision::has_work)
        {
            dir.action = GeneratedDirAction::Skip;
            dir.reason = "no stale sweep candidates remain after deduplication".to_string();
        }
    }

    Ok(dirs)
}

fn pressure_applies(path: &Path, pressure: Option<&PressurePolicy>) -> Result<bool> {
    let Some(pressure) = pressure.filter(|pressure| pressure.active) else {
        return Ok(false);
    };
    let filesystem = filesystem_key(path)?;
    if !pressure_filesystem_entered(pressure, &filesystem) {
        return Ok(false);
    }
    let available = fs4::available_space(path)
        .with_context(|| format!("failed to read free space for {}", path.display()))?;
    Ok(available < pressure.target_bytes)
}

fn scan_generated_dirs_for_worktree(
    worktree: &WorktreeInfo,
    config: &GeneratedDirConfig,
    protections: &[ProtectionLease],
    policy: GeneratedScanPolicy<'_>,
) -> Result<Vec<GeneratedDirInfo>> {
    let mut dirs = Vec::new();

    if worktree.prunable.is_some() || !worktree.exists {
        return Ok(dirs);
    }

    let candidates = generated_candidates(worktree, config)?;
    let ignored_paths = git_ignored_paths(&worktree.path, &candidates)?;
    let tracked_paths = git_tracked_paths(&worktree.path, &candidates)?;
    let ownership_evidence_complete = policy.check_in_use
        && matches!(
            policy.open_handle_snapshot,
            Some(OpenHandleSnapshot::Available(_))
        );
    let mut worktree_in_use = None;
    let open_generated_dirs = if policy.check_in_use {
        dirs_with_open_handles(
            candidates.iter().map(|candidate| candidate.path.as_path()),
            policy.open_handle_snapshot,
        )
    } else {
        HashSet::new()
    };

    for candidate in candidates {
        let protection = protection_for_path(&candidate.path, protections);
        let routine_days = config.effective_days(&candidate.name, policy.generated_days);
        let pressure_applies = pressure_applies(&candidate.path, policy.pressure)?;
        let owner_free_pressure_mode = pressure_applies
            && policy
                .pressure
                .is_some_and(|pressure| pressure.owner_free_generated);
        let effective_days = if pressure_applies {
            routine_days.min(
                policy
                    .pressure
                    .expect("pressure applies only with a policy")
                    .generated_days,
            )
        } else {
            routine_days
        };
        let worktree_recent = !policy.generated_activity_only
            && (worktree.is_current
                || worktree
                    .activity_age_days
                    .is_some_and(|days| days < effective_days));
        let relative_key = path_key(&candidate.relative);
        let ignored = ignored_paths.contains(&relative_key);
        let has_tracked_files = tracked_paths
            .iter()
            .any(|tracked| path_is_under(tracked, &relative_key));
        let sampled_mtime = sampled_mtime(&candidate.path, GENERATED_MTIME_SAMPLE_DEPTH);
        let mtime_unix = sampled_mtime.and_then(system_time_to_unix);
        let mtime_nanos = sampled_mtime.and_then(|modified| {
            modified
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|duration| duration.subsec_nanos())
        });
        let dir_recent = mtime_unix
            .and_then(|unix| age_days(policy.now, unix))
            .is_some_and(|days| days < effective_days);
        let routine_worktree_recent = !policy.generated_activity_only
            && (worktree.is_current
                || worktree
                    .activity_age_days
                    .is_some_and(|days| days < routine_days));
        let routine_dir_recent = mtime_unix
            .and_then(|unix| age_days(policy.now, unix))
            .is_some_and(|days| days < routine_days);
        let routine_active = routine_worktree_recent || routine_dir_recent;
        let candidate_in_use = open_generated_dirs.contains(&candidate.path);
        let active = worktree_recent || dir_recent;
        let owner_free_pressure_candidate = owner_free_pressure_mode && routine_active;
        let owner_free_age_bypass = owner_free_pressure_candidate && active;
        let worktree_in_use = if owner_free_pressure_candidate || policy.check_worktree_in_use {
            *worktree_in_use.get_or_insert_with(|| {
                policy.check_in_use
                    && dirs_with_open_handles(
                        std::iter::once(worktree.path.as_path()),
                        policy.open_handle_snapshot,
                    )
                    .contains(&worktree.path)
            })
        } else {
            false
        };

        // Only pay for the open-handle probe when the directory would
        // otherwise be deleted, except in owner-free pressure mode where
        // complete ownership evidence is the eligibility boundary.
        let deletable_so_far = candidate.action == GeneratedCandidateAction::Delete
            && !worktree_recent
            && !dir_recent
            && !has_tracked_files;
        let in_use = candidate_in_use
            && (deletable_so_far || owner_free_pressure_candidate || policy.check_worktree_in_use);
        let owner_free_pressure = owner_free_pressure_candidate
            && ownership_evidence_complete
            && !worktree_in_use
            && !candidate_in_use
            && protection.is_none()
            && candidate.action == GeneratedCandidateAction::Delete
            && !has_tracked_files;
        let sweep_strategies = config.sweep_strategies_for(&candidate.path, &candidate.name);
        let fallback_sweep_only = policy.check_worktree_in_use
            && !routine_active
            && candidate.action != GeneratedCandidateAction::SweepOnly;
        let sweeps = if candidate.action != GeneratedCandidateAction::ReportOnly
            && protection.is_none()
            && (routine_active
                || candidate.action == GeneratedCandidateAction::SweepOnly
                || fallback_sweep_only)
            && !has_tracked_files
            && !sweep_strategies.is_empty()
        {
            match plan_sweep_decisions(
                &candidate.path,
                &worktree.path,
                sweep_strategies,
                policy.now,
                policy.open_handle_snapshot,
            ) {
                Ok(sweeps) => sweeps,
                Err(error) if fallback_sweep_only => {
                    eprintln!(
                        "warning: could not prepare an optional execution-time sweep fallback for {}: {error:#}",
                        candidate.path.display()
                    );
                    Vec::new()
                }
                Err(error) => return Err(error),
            }
        } else {
            Vec::new()
        };
        let has_sweep_work = sweeps.iter().any(SweepDecision::has_work);

        let (action, reason) = if candidate.action == GeneratedCandidateAction::ReportOnly {
            (
                GeneratedDirAction::ReportOnly,
                format!("{} is configured as report-only", candidate.name),
            )
        } else if let Some(lease) = &protection {
            (
                GeneratedDirAction::Skip,
                format!(
                    "protected by {} until {}: {}",
                    lease.id,
                    format_unix_seconds(lease.expires_at_unix),
                    lease.reason
                ),
            )
        } else if owner_free_pressure_candidate && !ownership_evidence_complete {
            (
                GeneratedDirAction::Skip,
                "owner-free pressure cleanup requires complete ownership evidence".to_string(),
            )
        } else if policy.check_worktree_in_use && !ownership_evidence_complete {
            (
                GeneratedDirAction::Skip,
                "routine generated cleanup requires complete worktree ownership evidence"
                    .to_string(),
            )
        } else if in_use {
            (
                GeneratedDirAction::Skip,
                "a running process has open files in this directory".to_string(),
            )
        } else if worktree_in_use {
            if has_sweep_work {
                let descriptions = sweeps
                    .iter()
                    .filter(|sweep| sweep.has_work())
                    .map(|sweep| format!("{}: {}", sweep_tool_name(&sweep.tool), sweep.reason))
                    .collect::<Vec<_>>()
                    .join("; ");
                (
                    GeneratedDirAction::Sweep,
                    format!("owned worktree with sweep work: {descriptions}"),
                )
            } else {
                (
                    GeneratedDirAction::Skip,
                    "worktree has current process ownership evidence".to_string(),
                )
            }
        } else if candidate.action == GeneratedCandidateAction::SweepOnly {
            if has_tracked_files {
                (
                    GeneratedDirAction::Skip,
                    "directory contains tracked files".to_string(),
                )
            } else if has_sweep_work {
                let descriptions = sweeps
                    .iter()
                    .filter(|sweep| sweep.has_work())
                    .map(|sweep| format!("{}: {}", sweep_tool_name(&sweep.tool), sweep.reason))
                    .collect::<Vec<_>>()
                    .join("; ");
                (
                    GeneratedDirAction::Sweep,
                    format!("explicit in-place sweep: {descriptions}"),
                )
            } else {
                let planned_reason = sweeps
                    .iter()
                    .map(|sweep| sweep.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                (
                    GeneratedDirAction::Skip,
                    if planned_reason.is_empty() {
                        "explicit sweep found no eligible artifacts".to_string()
                    } else {
                        planned_reason
                    },
                )
            }
        } else if active && !owner_free_pressure {
            if has_sweep_work {
                let descriptions = sweeps
                    .iter()
                    .filter(|sweep| sweep.has_work())
                    .map(|sweep| format!("{}: {}", sweep_tool_name(&sweep.tool), sweep.reason))
                    .collect::<Vec<_>>()
                    .join("; ");
                (
                    GeneratedDirAction::Sweep,
                    format!("active directory with sweep work: {descriptions}"),
                )
            } else {
                let planned_reason = sweeps
                    .iter()
                    .map(|sweep| sweep.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                (
                    GeneratedDirAction::Skip,
                    if !planned_reason.is_empty() {
                        planned_reason
                    } else if policy.generated_activity_only {
                        format!("generated directory activity is newer than {effective_days} days")
                    } else {
                        format!(
                            "worktree or generated directory activity is newer than {effective_days} days"
                        )
                    },
                )
            }
        } else if has_tracked_files {
            (
                GeneratedDirAction::Skip,
                "directory contains tracked files".to_string(),
            )
        } else if ignored {
            (
                GeneratedDirAction::Delete,
                if owner_free_pressure {
                    "owner-free ignored generated directory".to_string()
                } else {
                    "ignored generated directory".to_string()
                },
            )
        } else {
            (
                GeneratedDirAction::Delete,
                if owner_free_pressure {
                    "owner-free untracked generated directory".to_string()
                } else {
                    "untracked generated directory".to_string()
                },
            )
        };
        let cleanup_class = if action == GeneratedDirAction::Delete
            && pressure_applies
            && (owner_free_pressure || (effective_days < routine_days && routine_active))
        {
            CleanupClass::Pressure
        } else {
            CleanupClass::Routine
        };
        let reason = if owner_free_pressure && owner_free_age_bypass {
            format!("pressure cleanup bypasses artifact age: {reason}")
        } else if owner_free_pressure {
            format!("owner-free pressure cleanup: {reason}")
        } else if cleanup_class == CleanupClass::Pressure {
            format!("pressure cleanup below the {routine_days}-day routine window: {reason}")
        } else {
            reason
        };

        dirs.push(GeneratedDirInfo {
            path: candidate.path,
            worktree_path: worktree.path.clone(),
            name: candidate.name,
            ignored,
            has_tracked_files,
            mtime_unix,
            mtime_nanos,
            mtime: mtime_unix.map(format_unix_time),
            effective_days,
            in_use,
            ownership_evidence_complete,
            worktree_in_use,
            owner_free_pressure,
            protection,
            cleanup_class,
            sweeps,
            action,
            reason,
        });
    }

    Ok(dirs)
}

fn plan_sweep_decisions(
    target_dir: &Path,
    worktree: &Path,
    mut strategies: Vec<&SweepStrategy>,
    now: SystemTime,
    open_handle_snapshot: Option<&OpenHandleSnapshot>,
) -> Result<Vec<SweepDecision>> {
    strategies.sort_by_key(|strategy| strategy.tool.clone());
    strategies
        .into_iter()
        .map(|strategy| match strategy.tool {
            SweepTool::RustcIncremental => {
                let days = strategy
                    .limit
                    .age_days()
                    .context("rustc-incremental requires an age-days limit")?;
                let plan = plan_incremental_sweep(target_dir, worktree, days, now)?;
                Ok(SweepDecision {
                    tool: SweepTool::RustcIncremental,
                    limit: strategy.limit.clone(),
                    delegated: false,
                    project_dir: cargo_project_dir(target_dir, worktree),
                    reason: plan.reason,
                    candidates: plan.candidates,
                    profile_candidates: Vec::new(),
                })
            }
            SweepTool::CargoProfileReset => {
                let days = strategy
                    .limit
                    .age_days()
                    .context("cargo-profile-reset requires an age-days limit")?;
                let mut plan = plan_cargo_profile_sweep(target_dir, worktree, days, now)?;
                let open_profiles = dirs_with_open_handles(
                    plan.candidates
                        .iter()
                        .filter(|candidate| candidate.action == SweepCandidateAction::Delete)
                        .map(|candidate| candidate.path.as_path()),
                    open_handle_snapshot,
                );
                for candidate in &mut plan.candidates {
                    if candidate.action == SweepCandidateAction::Delete
                        && open_profiles.contains(&candidate.path)
                    {
                        candidate.action = SweepCandidateAction::Keep;
                        candidate.reason =
                            "Cargo profile has current or incomplete ownership evidence"
                                .to_string();
                    }
                }
                let delete_count = plan
                    .candidates
                    .iter()
                    .filter(|candidate| candidate.action == SweepCandidateAction::Delete)
                    .count();
                plan.reason = format!(
                    "inspected {} Cargo profiles; {delete_count} stale owner-free profiles",
                    plan.candidates.len()
                );
                Ok(SweepDecision {
                    tool: SweepTool::CargoProfileReset,
                    limit: strategy.limit.clone(),
                    delegated: false,
                    project_dir: cargo_project_dir(target_dir, worktree),
                    reason: plan.reason,
                    candidates: Vec::new(),
                    profile_candidates: plan.candidates,
                })
            }
            SweepTool::CargoSweep => Ok(SweepDecision {
                tool: SweepTool::CargoSweep,
                limit: strategy.limit.clone(),
                delegated: true,
                project_dir: cargo_project_dir(target_dir, worktree),
                reason: match strategy.limit {
                    SweepLimit::AgeDays { days } => {
                        format!("delegate fingerprint-associated outputs older than {days} days")
                    }
                    SweepLimit::MaxSize { bytes } => format!(
                        "delegate oldest fingerprint-associated outputs above {}",
                        format_bytes(bytes)
                    ),
                },
                candidates: Vec::new(),
                profile_candidates: Vec::new(),
            }),
        })
        .collect()
}

// Newest mtime among the directory itself and its descendants up to
// `depth` levels below it. A directory's own mtime only changes when a
// direct child is added or removed, so an actively-written build cache
// (e.g. .next/server/app during a dev session) can look stale from the
// top-level stat alone.
fn sampled_mtime(path: &Path, depth: usize) -> Option<SystemTime> {
    let mut newest: Option<SystemTime> = None;

    for entry in WalkDir::new(path)
        .follow_links(false)
        .max_depth(depth)
        .into_iter()
        .flatten()
    {
        let modified = entry
            .metadata()
            .ok()
            .and_then(|metadata| metadata.modified().ok());
        newest = match (newest, modified) {
            (Some(current), Some(modified)) => Some(current.max(modified)),
            (None, modified) => modified,
            (current, None) => current,
        };
    }

    newest
}

fn exact_sampled_mtime(path: &Path, depth: usize) -> Result<(i64, u32)> {
    let mut newest = None;
    for entry in WalkDir::new(path).follow_links(false).max_depth(depth) {
        let entry = entry
            .with_context(|| format!("failed to inspect activity beneath {}", path.display()))?;
        let modified = entry
            .metadata()
            .with_context(|| format!("failed to read metadata for {}", entry.path().display()))?
            .modified()
            .with_context(|| format!("failed to read mtime for {}", entry.path().display()))?;
        newest = Some(newest.map_or(modified, |current: SystemTime| current.max(modified)));
    }
    let modified = newest.context("generated candidate activity scan returned no entries")?;
    let duration = modified
        .duration_since(UNIX_EPOCH)
        .context("generated candidate activity predates the Unix epoch")?;
    Ok((
        i64::try_from(duration.as_secs()).context("generated candidate mtime exceeds i64")?,
        duration.subsec_nanos(),
    ))
}

// Best-effort open-handle probe. On macOS, planning captures process cwd/root
// vnode paths, file-backed memory mappings, and vnode descriptors through one
// bounded native `libproc` snapshot. Successful native observations survive
// process-specific permission failures; one targeted `lsof` query completes
// only those exact PIDs. Other Unix platforms, malformed native responses, or
// incomplete targeted evidence use one global `lsof` snapshot. Native resource
// budget exhaustion fails closed without cascading into a second global scan.
// Every generated candidate is matched against the captured paths in memory,
// avoiding repeated directory walks while observing ownership at any depth
// beneath a candidate. Root execution supplies one fresh snapshot per routine
// repository or bounded pressure epoch, while exact candidate guards are still
// revalidated immediately before mutation. If no shared snapshot is supplied,
// callers capture one fresh recursive snapshot rather than falling back to a
// descendant-blind path-scoped probe. If the ownership backend is unavailable,
// an explicitly requested check keeps every candidate rather than degrading to
// mtime-only deletion authority.
#[cfg(target_os = "macos")]
pub(crate) fn capture_open_handle_snapshot() -> OpenHandleSnapshot {
    capture_open_handle_snapshot_with_backend().0
}

#[cfg(target_os = "macos")]
fn capture_open_handle_snapshot_with_backend() -> (OpenHandleSnapshot, &'static str) {
    let capture = capture_macos_raw_ownership();
    if !capture.complete {
        eprintln!(
            "warning: {} ownership snapshot was incomplete ({}); keeping all generated paths protected",
            capture.backend,
            capture.error.as_deref().unwrap_or("unknown error")
        );
        return (OpenHandleSnapshot::Indeterminate, capture.backend);
    }
    if capture.backend == "lsof_global" {
        eprintln!(
            "warning: native macOS ownership snapshot failed ({}); used one complete global lsof fallback",
            capture.error.as_deref().unwrap_or("unknown error")
        );
    }
    (
        OpenHandleSnapshot::Available(
            capture
                .observations
                .into_iter()
                .map(|observation| observation.observed_path)
                .collect(),
        ),
        capture.backend,
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn capture_open_handle_snapshot() -> OpenHandleSnapshot {
    capture_open_handle_snapshot_with_backend().0
}

#[cfg(all(unix, not(target_os = "macos")))]
fn capture_open_handle_snapshot_with_backend() -> (OpenHandleSnapshot, &'static str) {
    (capture_lsof_open_handle_snapshot(), "lsof_global")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn capture_lsof_open_handle_snapshot() -> OpenHandleSnapshot {
    let capture = capture_global_lsof_raw(None);
    if !capture.complete {
        eprintln!(
            "warning: global lsof snapshot failed ({}); keeping all generated paths protected",
            capture.error.as_deref().unwrap_or("unknown error")
        );
        return OpenHandleSnapshot::Indeterminate;
    }
    OpenHandleSnapshot::Available(
        capture
            .observations
            .into_iter()
            .map(|observation| observation.observed_path)
            .collect(),
    )
}

#[cfg(all(test, unix))]
fn parse_lsof_snapshot_paths(output: &[u8]) -> HashSet<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    output
        .split(|byte| *byte == b'\0')
        .map(|field| field.strip_prefix(b"\n").unwrap_or(field))
        .filter_map(|field| field.strip_prefix(b"n"))
        .map(|line| PathBuf::from(std::ffi::OsString::from_vec(line.to_vec())))
        .filter(|path| path.is_absolute())
        .collect()
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RawProcessOwnershipObservation {
    pid: u32,
    command: Option<String>,
    evidence_kind: ProcessOwnershipEvidenceKind,
    observed_path: PathBuf,
}

#[cfg(unix)]
#[derive(Debug)]
struct RawOwnershipCapture {
    backend: &'static str,
    protocol_version: Option<u64>,
    helper_build_sha256: Option<String>,
    complete: bool,
    error: Option<String>,
    observations: Vec<RawProcessOwnershipObservation>,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
enum MacosNativeCapture {
    Complete(macos_open_handles::Capture),
    ResourceLimit(String),
    Failed(String),
}

#[cfg(target_os = "macos")]
fn capture_macos_raw_ownership() -> RawOwnershipCapture {
    let native = match macos_open_handles::capture_with_evidence() {
        Ok(capture) => MacosNativeCapture::Complete(capture),
        Err(error) if macos_open_handles::is_resource_limit(&error) => {
            MacosNativeCapture::ResourceLimit(error.to_string())
        }
        Err(error) => MacosNativeCapture::Failed(error.to_string()),
    };
    resolve_macos_ownership_capture(native, capture_targeted_lsof_raw, |prior| {
        capture_global_lsof_raw(Some(prior))
    })
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn resolve_macos_backend(
    backend: MacosOwnershipBackend,
    automatic: impl FnOnce() -> RawOwnershipCapture,
    privileged_helper: impl FnOnce() -> RawOwnershipCapture,
    global_lsof: impl FnOnce() -> RawOwnershipCapture,
) -> RawOwnershipCapture {
    match backend {
        MacosOwnershipBackend::Auto => automatic(),
        MacosOwnershipBackend::PrivilegedHelper => privileged_helper(),
        MacosOwnershipBackend::GlobalLsof => global_lsof(),
    }
}

#[cfg(target_os = "macos")]
fn capture_privileged_helper_raw(socket: &Path, roots: &[PathBuf]) -> RawOwnershipCapture {
    capture_privileged_helper_raw_with(socket, roots, ownership_helper::capture_from_helper)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn capture_privileged_helper_raw_with(
    socket: &Path,
    roots: &[PathBuf],
    capture: impl Fn(&Path, &[PathBuf]) -> Result<ownership_protocol::OwnershipResponse>,
) -> RawOwnershipCapture {
    let mut protocol_version = None;
    let mut helper_build_sha256 = None;
    let mut observations = Vec::new();
    let mut seen_observations = HashSet::new();
    let batch_count = roots.len().div_ceil(ownership_protocol::MAX_REQUEST_ROOTS);

    for (batch_index, batch) in roots
        .chunks(ownership_protocol::MAX_REQUEST_ROOTS)
        .enumerate()
    {
        let response = match capture(socket, batch) {
            Ok(response) => response,
            Err(error) => {
                return incomplete_privileged_helper_capture(format!(
                    "privileged ownership helper batch {}/{} failed: {error:#}",
                    batch_index + 1,
                    batch_count
                ));
            }
        };
        let batch_capture = privileged_helper_response_to_raw(response);
        if !batch_capture.complete {
            return incomplete_privileged_helper_capture(format!(
                "privileged ownership helper batch {}/{} was incomplete: {}",
                batch_index + 1,
                batch_count,
                batch_capture.error.as_deref().unwrap_or("unknown error")
            ));
        }
        if protocol_version.is_some_and(|version| {
            batch_capture
                .protocol_version
                .is_none_or(|current| current != version)
        }) {
            return incomplete_privileged_helper_capture(
                "privileged ownership helper protocol changed between batches".to_string(),
            );
        }
        if helper_build_sha256.as_ref().is_some_and(|build| {
            batch_capture
                .helper_build_sha256
                .as_ref()
                .is_none_or(|current| current != build)
        }) {
            return incomplete_privileged_helper_capture(
                "privileged ownership helper executable changed between batches".to_string(),
            );
        }
        protocol_version = batch_capture.protocol_version;
        helper_build_sha256 = batch_capture.helper_build_sha256;
        for observation in batch_capture.observations {
            if seen_observations.insert(observation.clone()) {
                if observations.len() >= ownership_helper::MAX_MATCHED_OBSERVATIONS {
                    return incomplete_privileged_helper_capture(format!(
                        "privileged ownership helper batches exceeded {} unique observations",
                        ownership_helper::MAX_MATCHED_OBSERVATIONS
                    ));
                }
                observations.push(observation);
            }
        }
    }

    RawOwnershipCapture {
        backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND,
        protocol_version,
        helper_build_sha256,
        complete: true,
        error: None,
        observations,
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn privileged_helper_response_to_raw(
    response: ownership_protocol::OwnershipResponse,
) -> RawOwnershipCapture {
    if response.backend != ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND {
        return incomplete_privileged_helper_capture(format!(
            "privileged ownership helper returned unexpected backend {:?}",
            response.backend
        ));
    }
    let observations = if response.complete {
        match helper_observations_to_raw(&response.observations) {
            Ok(observations) => observations,
            Err(error) => {
                return incomplete_privileged_helper_capture(format!(
                    "privileged ownership helper returned invalid evidence: {error:#}"
                ));
            }
        }
    } else {
        Vec::new()
    };
    RawOwnershipCapture {
        backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND,
        protocol_version: Some(response.protocol_version),
        helper_build_sha256: response.helper_build_sha256,
        complete: response.complete,
        error: response.error,
        observations,
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn incomplete_privileged_helper_capture(error: String) -> RawOwnershipCapture {
    RawOwnershipCapture {
        backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND,
        protocol_version: Some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION),
        helper_build_sha256: None,
        complete: false,
        error: Some(error),
        observations: Vec::new(),
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn helper_observations_to_raw(
    observations: &[ownership_protocol::OwnershipObservation],
) -> Result<Vec<RawProcessOwnershipObservation>> {
    observations
        .iter()
        .map(|observation| {
            Ok(RawProcessOwnershipObservation {
                pid: observation.pid,
                command: None,
                evidence_kind: match observation.kind {
                    ownership_protocol::OwnershipPathKind::Cwd => {
                        ProcessOwnershipEvidenceKind::ProcessCwd
                    }
                    ownership_protocol::OwnershipPathKind::Root => {
                        ProcessOwnershipEvidenceKind::ProcessRoot
                    }
                    ownership_protocol::OwnershipPathKind::MappedFile => {
                        ProcessOwnershipEvidenceKind::MappedFile
                    }
                    ownership_protocol::OwnershipPathKind::OpenFile => {
                        ProcessOwnershipEvidenceKind::OpenFile
                    }
                },
                observed_path: observation.observed_path.to_path_buf()?,
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn resolve_macos_ownership_capture(
    native: MacosNativeCapture,
    targeted_lsof: impl FnOnce(&[u32]) -> io::Result<Vec<RawProcessOwnershipObservation>>,
    global_lsof: impl FnOnce(String) -> RawOwnershipCapture,
) -> RawOwnershipCapture {
    let MacosNativeCapture::Complete(capture) = native else {
        return match native {
            MacosNativeCapture::ResourceLimit(error) => RawOwnershipCapture {
                backend: "macos_libproc",
                protocol_version: None,
                helper_build_sha256: None,
                complete: false,
                error: Some(error),
                observations: Vec::new(),
            },
            MacosNativeCapture::Failed(error) => {
                global_lsof(format!("native snapshot failed ({error})"))
            }
            MacosNativeCapture::Complete(_) => unreachable!(),
        };
    };
    let mut observations = capture
        .observations
        .into_iter()
        .map(raw_native_process_observation)
        .collect::<Vec<_>>();
    if capture.permission_denied_pids.is_empty() {
        return RawOwnershipCapture {
            backend: "macos_libproc",
            protocol_version: None,
            helper_build_sha256: None,
            complete: true,
            error: None,
            observations,
        };
    }
    match targeted_lsof(&capture.permission_denied_pids) {
        Ok(targeted) => {
            observations.extend(targeted);
            RawOwnershipCapture {
                backend: "macos_libproc+lsof_pid",
                protocol_version: None,
                helper_build_sha256: None,
                complete: true,
                error: None,
                observations,
            }
        }
        Err(error) => global_lsof(format!(
            "targeted lsof failed for PIDs {:?} ({error})",
            capture.permission_denied_pids
        )),
    }
}

#[cfg(target_os = "macos")]
fn raw_native_process_observation(
    observation: macos_open_handles::ProcessPathEvidence,
) -> RawProcessOwnershipObservation {
    RawProcessOwnershipObservation {
        pid: observation.pid,
        command: None,
        evidence_kind: match observation.kind {
            macos_open_handles::ProcessPathKind::Cwd => ProcessOwnershipEvidenceKind::ProcessCwd,
            macos_open_handles::ProcessPathKind::Root => ProcessOwnershipEvidenceKind::ProcessRoot,
            macos_open_handles::ProcessPathKind::MappedFile => {
                ProcessOwnershipEvidenceKind::MappedFile
            }
            macos_open_handles::ProcessPathKind::OpenFile => ProcessOwnershipEvidenceKind::OpenFile,
        },
        observed_path: observation.path,
    }
}

#[cfg(target_os = "macos")]
fn capture_targeted_lsof_raw(pids: &[u32]) -> io::Result<Vec<RawProcessOwnershipObservation>> {
    let pid_list = pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    run_lsof_raw(&["-nP", "-a", "-p", &pid_list, "-F0pcfn"])
}

#[cfg(unix)]
fn capture_global_lsof_raw(prior_error: Option<String>) -> RawOwnershipCapture {
    match run_lsof_raw(&["-nP", "-F0pcfn"]) {
        Ok(observations) => RawOwnershipCapture {
            backend: "lsof_global",
            protocol_version: None,
            helper_build_sha256: None,
            complete: true,
            error: prior_error,
            observations,
        },
        Err(error) => RawOwnershipCapture {
            backend: "lsof_global",
            protocol_version: None,
            helper_build_sha256: None,
            complete: false,
            error: Some(match prior_error {
                Some(prior) => format!("{prior}; global lsof failed ({error})"),
                None => format!("global lsof failed ({error})"),
            }),
            observations: Vec::new(),
        },
    }
}

#[cfg(unix)]
fn run_lsof_raw(args: &[&str]) -> io::Result<Vec<RawProcessOwnershipObservation>> {
    #[cfg(target_os = "macos")]
    let executable = "/usr/sbin/lsof";
    #[cfg(not(target_os = "macos"))]
    let executable = "lsof";
    let (status, stdout, stderr) = run_bounded_command_capture(
        executable,
        args,
        LSOF_CAPTURE_TIMEOUT,
        MAX_LSOF_CAPTURE_BYTES,
    )?;
    if let Some(error) = lsof_probe_error(status.success(), status.code(), &stderr) {
        return Err(error);
    }
    Ok(parse_lsof_process_ownership(&stdout))
}

#[cfg(unix)]
fn run_bounded_command_capture(
    executable: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: u64,
) -> io::Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut stdout = anonymous_command_capture_file()?;
    let mut stderr = anonymous_command_capture_file()?;
    let mut child = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let started = Instant::now();
    let status = loop {
        if let Some((stream, length)) = oversized_command_capture(&stdout, &stderr, max_bytes)? {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other(format!(
                "command {stream} was {length} bytes; limit is {max_bytes}"
            )));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{executable} exceeded its {timeout:?} time limit"),
            ));
        }
        std::thread::sleep((timeout - elapsed).min(Duration::from_millis(10)));
    };
    let stdout = read_bounded_command_file(&mut stdout, "stdout", max_bytes)?;
    let stderr = read_bounded_command_file(&mut stderr, "stderr", max_bytes)?;
    Ok((status, stdout, stderr))
}

#[cfg(unix)]
fn oversized_command_capture(
    stdout: &fs::File,
    stderr: &fs::File,
    max_bytes: u64,
) -> io::Result<Option<(&'static str, u64)>> {
    let stdout_length = stdout.metadata()?.len();
    if stdout_length > max_bytes {
        return Ok(Some(("stdout", stdout_length)));
    }
    let stderr_length = stderr.metadata()?.len();
    if stderr_length > max_bytes {
        return Ok(Some(("stderr", stderr_length)));
    }
    Ok(None)
}

#[cfg(unix)]
fn anonymous_command_capture_file() -> io::Result<fs::File> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0..128 {
        let path = std::env::temp_dir().join(format!(
            ".worktree-gc-command-{}-{nonce}-{attempt}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                fs::remove_file(path)?;
                return Ok(file);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create a unique anonymous command capture file",
    ))
}

#[cfg(unix)]
fn read_bounded_command_file(
    file: &mut fs::File,
    stream: &str,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    let length = file.metadata()?.len();
    if length > max_bytes {
        return Err(io::Error::other(format!(
            "command {stream} was {length} bytes; limit is {max_bytes}"
        )));
    }
    file.rewind()?;
    let capacity = usize::try_from(length)
        .map_err(|_| io::Error::other("command output length exceeds usize"))?;
    let mut contents = Vec::with_capacity(capacity);
    file.read_to_end(&mut contents)?;
    Ok(contents)
}

#[cfg(unix)]
fn parse_lsof_process_ownership(output: &[u8]) -> Vec<RawProcessOwnershipObservation> {
    use std::os::unix::ffi::OsStringExt;

    let mut pid = None;
    let mut command = None;
    let mut evidence_kind = ProcessOwnershipEvidenceKind::LsofPath;
    let mut observations = Vec::new();
    for field in output
        .split(|byte| *byte == b'\0')
        .map(|field| field.strip_prefix(b"\n").unwrap_or(field))
    {
        let Some((&kind, value)) = field.split_first() else {
            continue;
        };
        match kind {
            b'p' => {
                pid = std::str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse().ok());
                command = None;
                evidence_kind = ProcessOwnershipEvidenceKind::LsofPath;
            }
            b'c' => command = Some(String::from_utf8_lossy(value).into_owned()),
            b'f' => {
                evidence_kind = match value {
                    b"cwd" => ProcessOwnershipEvidenceKind::ProcessCwd,
                    b"rtd" => ProcessOwnershipEvidenceKind::ProcessRoot,
                    b"txt" | b"mem" => ProcessOwnershipEvidenceKind::MappedFile,
                    _ => ProcessOwnershipEvidenceKind::OpenFile,
                };
            }
            b'n' => {
                let Some(pid) = pid else {
                    continue;
                };
                let path = PathBuf::from(OsString::from_vec(value.to_vec()));
                if path.is_absolute() {
                    observations.push(RawProcessOwnershipObservation {
                        pid,
                        command: command.clone(),
                        evidence_kind: evidence_kind.clone(),
                        observed_path: path,
                    });
                }
            }
            _ => {}
        }
    }
    observations
}

#[cfg(unix)]
fn match_process_ownership(
    candidates: &[PathBuf],
    observations: impl IntoIterator<Item = RawProcessOwnershipObservation>,
) -> Vec<ProcessOwnershipObservation> {
    let candidates = candidates.iter().cloned().collect::<HashSet<_>>();
    let mut matches = observations
        .into_iter()
        .flat_map(|observation| {
            observation
                .observed_path
                .ancestors()
                .filter(|ancestor| candidates.contains(*ancestor))
                .map(|matched_path| ProcessOwnershipObservation {
                    pid: Some(observation.pid),
                    command: observation.command.clone(),
                    evidence_kind: observation.evidence_kind.clone(),
                    observed_path: observation.observed_path.clone(),
                    matched_path: matched_path.to_path_buf(),
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    matches.sort_by(|left, right| {
        (
            left.matched_path.as_os_str(),
            left.pid,
            left.observed_path.as_os_str(),
        )
            .cmp(&(
                right.matched_path.as_os_str(),
                right.pid,
                right.observed_path.as_os_str(),
            ))
    });
    matches.dedup();
    matches
}

#[cfg(target_os = "macos")]
pub(crate) fn process_ownership_evidence_for_paths_with_policy(
    paths: &[PathBuf],
    policy: &OwnershipPolicy,
) -> ProcessOwnershipEvidence {
    let observed_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if paths.is_empty() {
        return ProcessOwnershipEvidence {
            observed_at_unix,
            backend: match policy.macos_backend {
                MacosOwnershipBackend::Auto => "macos_libproc",
                MacosOwnershipBackend::PrivilegedHelper => {
                    ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND
                }
                MacosOwnershipBackend::GlobalLsof => "lsof_global",
            }
            .to_string(),
            protocol_version: (policy.macos_backend == MacosOwnershipBackend::PrivilegedHelper)
                .then_some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION),
            helper_build_sha256: None,
            complete: true,
            error: None,
            observations: Vec::new(),
        };
    }
    let capture = resolve_macos_backend(
        policy.macos_backend,
        capture_macos_raw_ownership,
        || capture_privileged_helper_raw(&policy.helper_socket, paths),
        || capture_global_lsof_raw(None),
    );
    process_ownership_evidence_from_raw(paths, observed_at_unix, capture)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn process_ownership_evidence_for_paths_with_policy(
    paths: &[PathBuf],
    policy: &OwnershipPolicy,
) -> ProcessOwnershipEvidence {
    let observed_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let capture = match policy.macos_backend {
        MacosOwnershipBackend::PrivilegedHelper => RawOwnershipCapture {
            backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND,
            protocol_version: Some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION),
            helper_build_sha256: None,
            complete: false,
            error: Some("the privileged ownership helper requires macOS".to_string()),
            observations: Vec::new(),
        },
        MacosOwnershipBackend::Auto | MacosOwnershipBackend::GlobalLsof => {
            capture_global_lsof_raw(None)
        }
    };
    process_ownership_evidence_from_raw(paths, observed_at_unix, capture)
}

#[cfg(unix)]
fn process_ownership_evidence_from_raw(
    paths: &[PathBuf],
    observed_at_unix: u64,
    capture: RawOwnershipCapture,
) -> ProcessOwnershipEvidence {
    let observations = if capture.complete {
        match_process_ownership(paths, capture.observations)
    } else {
        Vec::new()
    };
    ProcessOwnershipEvidence {
        observed_at_unix,
        backend: capture.backend.to_string(),
        protocol_version: capture.protocol_version,
        helper_build_sha256: capture.helper_build_sha256,
        complete: capture.complete,
        error: capture.error,
        observations,
    }
}

#[cfg(not(unix))]
pub(crate) fn process_ownership_evidence_for_paths_with_policy(
    paths: &[PathBuf],
    policy: &OwnershipPolicy,
) -> ProcessOwnershipEvidence {
    ProcessOwnershipEvidence {
        observed_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        backend: match policy.macos_backend {
            MacosOwnershipBackend::PrivilegedHelper => {
                ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND
            }
            MacosOwnershipBackend::Auto | MacosOwnershipBackend::GlobalLsof => "unsupported",
        }
        .to_string(),
        protocol_version: (policy.macos_backend == MacosOwnershipBackend::PrivilegedHelper)
            .then_some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION),
        helper_build_sha256: None,
        complete: paths.is_empty(),
        error: (!paths.is_empty()).then(|| "no supported process ownership backend".to_string()),
        observations: Vec::new(),
    }
}

#[cfg(unix)]
/// Capture one bounded ownership snapshot and match it against every candidate
/// root. The boolean is false whenever ownership evidence is unavailable or
/// incomplete; callers must then retain every candidate rather than infer
/// safety from an empty path set.
pub fn open_handle_evidence_for_paths(paths: &[PathBuf]) -> (HashSet<PathBuf>, bool) {
    if paths.is_empty() {
        return (HashSet::new(), true);
    }
    let snapshot = capture_open_handle_snapshot();
    let complete = matches!(snapshot, OpenHandleSnapshot::Available(_));
    let open = dirs_with_open_handles(paths.iter().map(PathBuf::as_path), Some(&snapshot));
    (open, complete)
}

#[cfg(not(unix))]
/// Return fail-closed ownership evidence on platforms without a supported
/// open-handle snapshot backend.
pub fn open_handle_evidence_for_paths(paths: &[PathBuf]) -> (HashSet<PathBuf>, bool) {
    if paths.is_empty() {
        return (HashSet::new(), true);
    }
    (paths.iter().cloned().collect(), false)
}

#[cfg(unix)]
fn dirs_with_open_handles<'a>(
    paths: impl Iterator<Item = &'a Path>,
    snapshot: Option<&OpenHandleSnapshot>,
) -> HashSet<PathBuf> {
    dirs_with_open_handles_using(paths, snapshot, capture_open_handle_snapshot)
}

#[cfg(unix)]
fn dirs_with_open_handles_using<'a>(
    paths: impl Iterator<Item = &'a Path>,
    snapshot: Option<&OpenHandleSnapshot>,
    capture: impl FnOnce() -> OpenHandleSnapshot,
) -> HashSet<PathBuf> {
    let paths = paths.map(Path::to_path_buf).collect::<Vec<_>>();
    if paths.is_empty() {
        return HashSet::new();
    }
    let captured;
    let snapshot = match snapshot {
        Some(snapshot) => snapshot,
        None => {
            captured = capture();
            &captured
        }
    };
    match snapshot {
        OpenHandleSnapshot::Available(open_paths) => match_open_handle_paths(&paths, open_paths),
        #[cfg(any(not(unix), test))]
        OpenHandleSnapshot::Unavailable => paths.into_iter().collect(),
        OpenHandleSnapshot::Indeterminate => paths.into_iter().collect(),
    }
}

#[cfg(unix)]
fn match_open_handle_paths(
    candidates: &[PathBuf],
    open_paths: &HashSet<PathBuf>,
) -> HashSet<PathBuf> {
    let candidates = candidates.iter().cloned().collect::<HashSet<_>>();
    open_paths
        .iter()
        .flat_map(|open_path| open_path.ancestors())
        .filter(|ancestor| candidates.contains(*ancestor))
        .map(Path::to_path_buf)
        .collect()
}

#[cfg(unix)]
fn lsof_probe_error(success: bool, status_code: Option<i32>, stderr: &[u8]) -> Option<io::Error> {
    let stderr = String::from_utf8_lossy(stderr);
    if !stderr.trim().is_empty() {
        return Some(io::Error::other(format!(
            "global lsof snapshot reported incomplete output: {}",
            stderr.trim()
        )));
    }
    if success {
        return None;
    }

    Some(io::Error::other(format!(
        "lsof exited with {status_code:?}: {}",
        stderr.trim()
    )))
}

#[cfg(not(unix))]
pub(crate) fn capture_open_handle_snapshot() -> OpenHandleSnapshot {
    capture_open_handle_snapshot_with_backend().0
}

#[cfg(not(unix))]
fn capture_open_handle_snapshot_with_backend() -> (OpenHandleSnapshot, &'static str) {
    (OpenHandleSnapshot::Unavailable, "unsupported")
}

#[cfg(not(unix))]
fn dirs_with_open_handles<'a>(
    paths: impl Iterator<Item = &'a Path>,
    _snapshot: Option<&OpenHandleSnapshot>,
) -> HashSet<PathBuf> {
    paths.map(Path::to_path_buf).collect()
}

fn generated_candidates(
    worktree: &WorktreeInfo,
    config: &GeneratedDirConfig,
) -> Result<Vec<GeneratedCandidate>> {
    if config.delete_names.is_empty()
        && config.report_only_names.is_empty()
        && config.sweep_strategies.is_empty()
    {
        return Ok(Vec::new());
    }

    let mut paths = Vec::new();
    paths.extend(git_generated_path_listing(
        &worktree.path,
        &["ls-files", "-z", "--cached"],
        config,
    )?);
    paths.extend(git_generated_path_listing(
        &worktree.path,
        &[
            "ls-files",
            "-z",
            "--others",
            "--exclude-standard",
            "--directory",
            "--no-empty-directory",
        ],
        config,
    )?);
    paths.extend(git_generated_path_listing(
        &worktree.path,
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "--no-empty-directory",
        ],
        config,
    )?);

    let mut candidates = BTreeMap::new();
    for listed in paths {
        let listed = Path::new(&listed);
        let mut relative = PathBuf::new();
        let mut matched = false;
        for component in listed.components() {
            relative.push(component.as_os_str());
            let name = component.as_os_str().to_string_lossy();
            let path = worktree.path.join(&relative);
            if is_macos_app_bundle_boundary(&path)? {
                matched = true;
                break;
            }
            let Some(action) = config.candidate_action(&path, &name) else {
                if config.recognizes_name(&name) {
                    matched = true;
                    break;
                }
                continue;
            };
            let is_real_dir = fs::symlink_metadata(&path)
                .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                .unwrap_or(false);
            if is_real_dir && !is_repository_boundary(&path)? {
                candidates
                    .entry(relative.clone())
                    .or_insert_with(|| GeneratedCandidate {
                        path,
                        relative: relative.clone(),
                        name: name.into_owned(),
                        action,
                    });
            }
            matched = true;
            break;
        }
        if !matched {
            discover_generated_descendants(&worktree.path, listed, config, &mut candidates)?;
        }
    }

    Ok(candidates.into_values().collect())
}

fn discover_generated_descendants(
    worktree: &Path,
    listed: &Path,
    config: &GeneratedDirConfig,
    candidates: &mut BTreeMap<PathBuf, GeneratedCandidate>,
) -> Result<()> {
    let root = worktree.join(listed);
    let metadata = match fs::symlink_metadata(&root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(());
    }

    let mut stack = vec![(root, listed.to_path_buf())];
    while let Some((directory, relative)) = stack.pop() {
        if is_repository_boundary(&directory)? || is_macos_app_bundle_boundary(&directory)? {
            continue;
        }

        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to inspect ignored directory {}",
                        directory.display()
                    )
                });
            }
        };
        for entry in entries {
            let entry = entry?;
            let metadata = match fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                continue;
            }
            if is_repository_boundary(&entry.path())?
                || is_macos_app_bundle_boundary(&entry.path())?
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" {
                continue;
            }
            let child_relative = relative.join(entry.file_name());
            if let Some(action) = config.candidate_action(&entry.path(), &name) {
                candidates
                    .entry(child_relative.clone())
                    .or_insert_with(|| GeneratedCandidate {
                        path: entry.path(),
                        relative: child_relative,
                        name,
                        action,
                    });
            } else if !config.recognizes_name(&name) {
                stack.push((entry.path(), child_relative));
            }
        }
    }
    Ok(())
}

fn is_repository_boundary(directory: &Path) -> Result<bool> {
    match fs::symlink_metadata(directory.join(".git")) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to inspect repository boundary in {}",
                directory.display()
            )
        }),
    }
}

/// Treat macOS `.app` bundles containing `Info.plist` as opaque so generated-dir
/// cleanup never deletes `out/` or `build/` directories embedded inside cached app bundles.
fn is_macos_app_bundle_boundary(directory: &Path) -> Result<bool> {
    let is_app_name = directory
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.len() > ".app".len() && name.ends_with(".app"));
    if !is_app_name {
        return Ok(false);
    }
    for marker in [
        directory.join("Contents").join("Info.plist"),
        directory.join("Info.plist"),
    ] {
        match fs::symlink_metadata(&marker) {
            Ok(metadata) if metadata.is_file() => return Ok(true),
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to inspect macOS app bundle boundary in {}",
                        directory.display()
                    )
                });
            }
        }
    }
    Ok(false)
}

fn git_generated_path_listing(
    worktree: &Path,
    args: &[&str],
    config: &GeneratedDirConfig,
) -> Result<Vec<String>> {
    let mut command = Command::new("git");
    command.args(args).arg("--");
    for name in config
        .delete_names
        .iter()
        .chain(&config.report_only_names)
        .chain(
            config
                .sweep_strategies
                .iter()
                .map(|strategy| &strategy.name),
        )
    {
        command.arg(format!(":(glob)**/{}/**", git_glob_escape(name)));
    }
    let output = command
        .current_dir(worktree)
        .output()
        .with_context(|| format!("failed to list Git paths in {}", worktree.display()))?;
    if !output.status.success() {
        bail!(
            "git path listing failed in {}: {}",
            worktree.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(split_nul_strings(&output.stdout))
}

fn git_glob_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '\\' | '*' | '?' | '[' | ']') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn plan_worktree_cleanup(
    worktrees: &[WorktreeInfo],
    stale_days: u64,
    now: SystemTime,
    protections: &[ProtectionLease],
    pressure: Option<&PressurePolicy>,
) -> Result<Vec<WorktreeDecision>> {
    plan_worktree_cleanup_with_pull_requests(
        worktrees,
        stale_days,
        now,
        protections,
        pressure,
        None,
        &BTreeMap::new(),
        true,
        &HashSet::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_worktree_cleanup_with_pull_requests(
    worktrees: &[WorktreeInfo],
    stale_days: u64,
    now: SystemTime,
    protections: &[ProtectionLease],
    pressure: Option<&PressurePolicy>,
    pull_request_policy: Option<&PullRequestPolicy>,
    pull_request_evidence: &BTreeMap<(String, String), PullRequestEvidence>,
    ownership_evidence_complete: bool,
    owned_worktrees: &HashSet<PathBuf>,
) -> Result<Vec<WorktreeDecision>> {
    plan_worktree_cleanup_with_policies(
        worktrees,
        stale_days,
        now,
        protections,
        pressure,
        pull_request_policy,
        pull_request_evidence,
        ownership_evidence_complete,
        owned_worktrees,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_worktree_cleanup_with_policies(
    worktrees: &[WorktreeInfo],
    stale_days: u64,
    now: SystemTime,
    protections: &[ProtectionLease],
    pressure: Option<&PressurePolicy>,
    pull_request_policy: Option<&PullRequestPolicy>,
    pull_request_evidence: &BTreeMap<(String, String), PullRequestEvidence>,
    ownership_evidence_complete: bool,
    owned_worktrees: &HashSet<PathBuf>,
    worktree_archive: Option<&WorktreeArchivePolicy>,
) -> Result<Vec<WorktreeDecision>> {
    worktrees
        .iter()
        .map(|worktree| -> Result<WorktreeDecision> {
            let protection = protection_for_path(&worktree.path, protections);
            let pressure_applies = worktree.exists && pressure_applies(&worktree.path, pressure)?;
            let effective_days = if pressure_applies {
                stale_days.min(
                    pressure
                        .expect("pressure applies only with a policy")
                        .stale_days,
                )
            } else {
                stale_days
            };
            let age = worktree
                .last_commit_unix
                .and_then(|unix| age_days(now, unix));
            let mut effective_activity_unix = worktree.activity_unix;
            let mut inactivity_age = worktree.activity_age_days.or(age);
            let pull_request = pull_request_policy.and_then(|_| {
                let key = (worktree.branch.clone()?, worktree.head.clone()?);
                pull_request_evidence.get(&key).cloned()
            });
            let (action, reason, removal_trigger, archive_before_remove, force_remove_dirty) =
                if let Some(lease) = &protection {
                    (
                        WorktreeAction::Keep,
                        format!(
                            "protected by {} until {}: {}",
                            lease.id,
                            format_unix_seconds(lease.expires_at_unix),
                            lease.reason
                        ),
                        None,
                        false,
                        false,
                    )
                } else if worktree.prunable.is_some() || !worktree.exists {
                    (
                        WorktreeAction::PruneMetadata,
                        worktree
                            .prunable
                            .clone()
                            .unwrap_or_else(|| "worktree path does not exist".to_string()),
                        None,
                        false,
                        false,
                    )
                } else if worktree.is_current {
                    (
                        WorktreeAction::Keep,
                        "current worktree is never removed".to_string(),
                        None,
                        false,
                        false,
                    )
                } else if let Some(archive_policy) = worktree_archive {
                    let dirty_cls = worktree_archive::classify_dirty_worktree(
                        &worktree.path,
                        archive_policy.max_untracked_file_bytes,
                    );
                    if let Ok(cls) = &dirty_cls {
                        effective_activity_unix =
                            max_time(effective_activity_unix, cls.newest_non_excluded_mtime_unix);
                        inactivity_age = effective_activity_unix
                            .and_then(|unix| age_days(now, unix))
                            .or(age);
                    }
                    let dirty_count = worktree.dirty_count.unwrap_or_default();
                    let pr_applies = pull_request_policy.is_some()
                        && !worktree.detached
                        && worktree.branch.is_some();
                    if pr_applies && pull_request.is_none() {
                        (
                            WorktreeAction::Keep,
                            "GitHub pull-request evidence is missing for the exact worktree branch and head"
                                .to_string(),
                            None,
                            false,
                            false,
                        )
                    } else if pr_applies
                        && pull_request
                            .as_ref()
                            .is_some_and(|evidence| !evidence.complete)
                    {
                        (
                            WorktreeAction::Keep,
                            format!(
                                "GitHub pull-request evidence is incomplete: {}",
                                pull_request
                                    .as_ref()
                                    .and_then(|evidence| evidence.error.as_deref())
                                    .unwrap_or("owner query did not complete")
                            ),
                            None,
                            false,
                            false,
                        )
                    } else if pr_applies
                        && pull_request
                            .as_ref()
                            .is_some_and(|evidence| evidence.lifecycle == PullRequestLifecycle::Open)
                    {
                        (
                            WorktreeAction::Keep,
                            "exact worktree head has an open GitHub pull request".to_string(),
                            None,
                            false,
                            false,
                        )
                    } else if let Some((record, merged_age_days)) = pr_applies
                        .then_some(pull_request.as_ref())
                        .flatten()
                        .filter(|evidence| evidence.lifecycle == PullRequestLifecycle::Merged)
                        .and_then(|evidence| most_recent_merged_pull_request(evidence, now))
                    {
                        let policy =
                            pull_request_policy.expect("merged PR evidence requires policy");
                        if merged_age_days < policy.merged_grace_days {
                            (
                                WorktreeAction::Keep,
                                format!(
                                    "GitHub PR #{} merged {} days ago; waiting for the {}-day grace period",
                                    record.number, merged_age_days, policy.merged_grace_days
                                ),
                                None,
                                false,
                                false,
                            )
                        } else if !ownership_evidence_complete {
                            (
                                WorktreeAction::Keep,
                                "merged-PR cleanup requires complete process ownership evidence"
                                    .to_string(),
                                None,
                                false,
                                false,
                            )
                        } else if owned_worktrees.contains(&worktree.path) {
                            (
                                WorktreeAction::Keep,
                                "merged-PR worktree is currently owned by a running process"
                                    .to_string(),
                                None,
                                false,
                                false,
                            )
                        } else {
                            match dirty_cls {
                                Err(error) => (
                                    WorktreeAction::Keep,
                                    format!(
                                        "failed to classify dirty files in merged-PR worktree: {error:#}"
                                    ),
                                    None,
                                    false,
                                    false,
                                ),
                                Ok(cls) => {
                                    if let Some(refusal) =
                                        cls.refusal_reason(archive_policy.max_untracked_file_bytes)
                                    {
                                        (WorktreeAction::Keep, refusal, None, false, false)
                                    } else if dirty_count == 0 && cls.total_entries == 0 {
                                        (
                                            WorktreeAction::Remove,
                                            format!(
                                                "exact head of GitHub PR #{} merged at least {} days ago ({})",
                                                record.number,
                                                policy.merged_grace_days,
                                                record.url
                                            ),
                                            Some(WorktreeRemovalTrigger::MergedPullRequest),
                                            false,
                                            false,
                                        )
                                    } else if cls.has_real_source_edits() {
                                        (
                                            WorktreeAction::Remove,
                                            format!(
                                                "exact head of GitHub PR #{} merged at least {} days ago ({}); archiving {} post-merge source edit(s) before removal",
                                                record.number,
                                                policy.merged_grace_days,
                                                record.url,
                                                cls.real_source_entries
                                            ),
                                            Some(WorktreeRemovalTrigger::MergedPullRequest),
                                            true,
                                            true,
                                        )
                                    } else {
                                        (
                                            WorktreeAction::Remove,
                                            format!(
                                                "exact head of GitHub PR #{} merged at least {} days ago ({}); discarding noise-only local files",
                                                record.number,
                                                policy.merged_grace_days,
                                                record.url
                                            ),
                                            Some(WorktreeRemovalTrigger::MergedPullRequest),
                                            false,
                                            true,
                                        )
                                    }
                                }
                            }
                        }
                    } else if pr_applies
                        && pull_request.as_ref().is_some_and(|evidence| {
                            evidence.lifecycle == PullRequestLifecycle::Merged
                        })
                    {
                        (
                            WorktreeAction::Keep,
                            "merged GitHub PR evidence has no valid non-future merge timestamp"
                                .to_string(),
                            None,
                            false,
                            false,
                        )
                    } else if inactivity_age.is_some_and(|days| days >= effective_days) {
                        if !ownership_evidence_complete {
                            (
                                WorktreeAction::Keep,
                                "age-based cleanup requires complete process ownership evidence"
                                    .to_string(),
                                None,
                                false,
                                false,
                            )
                        } else if owned_worktrees.contains(&worktree.path) {
                            (
                                WorktreeAction::Keep,
                                "age-based worktree is currently owned by a running process"
                                    .to_string(),
                                None,
                                false,
                                false,
                            )
                        } else if let Some(head) = worktree.head.as_deref() {
                            match worktree_archive::head_reachable_from_remote(
                                &worktree.path,
                                head,
                            ) {
                                Err(error) => (
                                    WorktreeAction::Keep,
                                    format!("failed to check remote reachability of HEAD: {error:#}"),
                                    None,
                                    false,
                                    false,
                                ),
                                Ok(in_remote) => match dirty_cls {
                                    Err(error) => (
                                        WorktreeAction::Keep,
                                        format!("failed to classify dirty files: {error:#}"),
                                        None,
                                        false,
                                        false,
                                    ),
                                    Ok(cls) => {
                                        let is_dirty = dirty_count > 0 || cls.total_entries > 0;
                                        if let Some(refusal) = cls
                                            .refusal_reason(archive_policy.max_untracked_file_bytes)
                                        {
                                            (WorktreeAction::Keep, refusal, None, false, false)
                                        } else if !in_remote || cls.has_real_source_edits() {
                                            let detail = match (!in_remote, cls.has_real_source_edits())
                                            {
                                                (true, true) => format!(
                                                    "archiving unpushed HEAD and {} source edit(s)",
                                                    cls.real_source_entries
                                                ),
                                                (true, false) => {
                                                    "archiving unpushed HEAD".to_string()
                                                }
                                                (false, true) => format!(
                                                    "archiving {} source edit(s)",
                                                    cls.real_source_entries
                                                ),
                                                (false, false) => unreachable!(),
                                            };
                                            (
                                                WorktreeAction::Remove,
                                                format!(
                                                    "inactive worktree older than {effective_days} days; {detail} before removal"
                                                ),
                                                Some(WorktreeRemovalTrigger::Age),
                                                true,
                                                is_dirty,
                                            )
                                        } else {
                                            (
                                                WorktreeAction::Remove,
                                                if is_dirty {
                                                    format!(
                                                        "inactive worktree older than {effective_days} days with pushed HEAD and noise-only local files"
                                                    )
                                                } else {
                                                    format!(
                                                        "inactive worktree older than {effective_days} days with pushed HEAD"
                                                    )
                                                },
                                                Some(WorktreeRemovalTrigger::Age),
                                                false,
                                                is_dirty,
                                            )
                                        }
                                    }
                                },
                            }
                        } else {
                            (
                                WorktreeAction::Keep,
                                "worktree has no resolved HEAD commit".to_string(),
                                None,
                                false,
                                false,
                            )
                        }
                    } else {
                        (
                            WorktreeAction::Keep,
                            format!("not older than {effective_days} days"),
                            None,
                            false,
                            false,
                        )
                    }
                } else if worktree.dirty_count.unwrap_or_default() > 0 {
                    (
                        WorktreeAction::Keep,
                        "dirty worktree is reserved for a second pass".to_string(),
                        None,
                        false,
                        false,
                    )
                } else if worktree.detached || worktree.branch.is_none() {
                    (
                        WorktreeAction::Keep,
                        "detached worktree is kept to preserve commit reachability".to_string(),
                        None,
                        false,
                        false,
                    )
                } else if pull_request_policy.is_some() && pull_request.is_none() {
                    (
                        WorktreeAction::Keep,
                        "GitHub pull-request evidence is missing for the exact worktree branch and head"
                            .to_string(),
                        None,
                        false,
                        false,
                    )
                } else if pull_request
                    .as_ref()
                    .is_some_and(|evidence| !evidence.complete)
                {
                    (
                        WorktreeAction::Keep,
                        format!(
                            "GitHub pull-request evidence is incomplete: {}",
                            pull_request
                                .as_ref()
                                .and_then(|evidence| evidence.error.as_deref())
                                .unwrap_or("owner query did not complete")
                        ),
                        None,
                        false,
                        false,
                    )
                } else if pull_request
                    .as_ref()
                    .is_some_and(|evidence| evidence.lifecycle == PullRequestLifecycle::Open)
                {
                    (
                        WorktreeAction::Keep,
                        "exact worktree head has an open GitHub pull request".to_string(),
                        None,
                        false,
                        false,
                    )
                } else if let Some((record, merged_age_days)) = pull_request
                    .as_ref()
                    .filter(|evidence| evidence.lifecycle == PullRequestLifecycle::Merged)
                    .and_then(|evidence| most_recent_merged_pull_request(evidence, now))
                {
                    let policy = pull_request_policy.expect("merged PR evidence requires policy");
                    if merged_age_days < policy.merged_grace_days {
                        (
                            WorktreeAction::Keep,
                            format!(
                                "GitHub PR #{} merged {} days ago; waiting for the {}-day grace period",
                                record.number, merged_age_days, policy.merged_grace_days
                            ),
                            None,
                            false,
                            false,
                        )
                    } else if !ownership_evidence_complete {
                        (
                            WorktreeAction::Keep,
                            "merged-PR cleanup requires complete process ownership evidence"
                                .to_string(),
                            None,
                            false,
                            false,
                        )
                    } else if owned_worktrees.contains(&worktree.path) {
                        (
                            WorktreeAction::Keep,
                            "merged-PR worktree is currently owned by a running process"
                                .to_string(),
                            None,
                            false,
                            false,
                        )
                    } else {
                        (
                            WorktreeAction::Remove,
                            format!(
                                "exact head of GitHub PR #{} merged at least {} days ago ({})",
                                record.number, policy.merged_grace_days, record.url
                            ),
                            Some(WorktreeRemovalTrigger::MergedPullRequest),
                            false,
                            false,
                        )
                    }
                } else if pull_request
                    .as_ref()
                    .is_some_and(|evidence| evidence.lifecycle == PullRequestLifecycle::Merged)
                {
                    (
                        WorktreeAction::Keep,
                        "merged GitHub PR evidence has no valid non-future merge timestamp"
                            .to_string(),
                        None,
                        false,
                        false,
                    )
                } else if age.is_some_and(|days| days >= effective_days) {
                    if !ownership_evidence_complete {
                        (
                            WorktreeAction::Keep,
                            "age-based cleanup requires complete process ownership evidence"
                                .to_string(),
                            None,
                            false,
                            false,
                        )
                    } else if owned_worktrees.contains(&worktree.path) {
                        (
                            WorktreeAction::Keep,
                            "age-based worktree is currently owned by a running process"
                                .to_string(),
                            None,
                            false,
                            false,
                        )
                    } else {
                        (
                            WorktreeAction::Remove,
                            format!("clean worktree last committed at least {effective_days} days ago"),
                            Some(WorktreeRemovalTrigger::Age),
                            false,
                            false,
                        )
                    }
                } else {
                    (
                        WorktreeAction::Keep,
                        format!("not older than {effective_days} days"),
                        None,
                        false,
                        false,
                    )
                };
            let effective_age = if worktree_archive.is_some() {
                inactivity_age
            } else {
                age
            };
            let cleanup_class = if action == WorktreeAction::Remove
                && removal_trigger == Some(WorktreeRemovalTrigger::Age)
                && pressure_applies
                && effective_days < stale_days
                && effective_age.is_some_and(|days| days < stale_days)
            {
                CleanupClass::Pressure
            } else {
                CleanupClass::Routine
            };
            let reason = if cleanup_class == CleanupClass::Pressure {
                format!("pressure cleanup below the {stale_days}-day routine window: {reason}")
            } else {
                reason
            };

            Ok(WorktreeDecision {
                path: worktree.path.clone(),
                head: worktree.head.clone(),
                branch: worktree.branch.clone(),
                metadata_prunable: worktree.prunable.is_some() || !worktree.exists,
                action,
                cleanup_class,
                removal_trigger,
                reason,
                protection,
                dirty_count: worktree.dirty_count,
                status_sha256: worktree.status_sha256.clone(),
                last_commit: worktree.last_commit.clone(),
                activity_unix: effective_activity_unix,
                activity_age_days: if worktree_archive.is_some() {
                    effective_activity_unix.and_then(|unix| age_days(now, unix))
                } else {
                    worktree.activity_age_days
                },
                pull_request,
                archive_before_remove,
                force_remove_dirty,
            })
        })
        .collect()
}

fn most_recent_merged_pull_request(
    evidence: &PullRequestEvidence,
    now: SystemTime,
) -> Option<(&PullRequestRecord, u64)> {
    evidence
        .pull_requests
        .iter()
        .filter(|record| record.state == PullRequestState::Merged)
        .filter_map(|record| {
            record
                .merged_at_unix
                .and_then(|merged_at| age_days(now, merged_at))
                .map(|age| (record, age))
        })
        .min_by_key(|(_, age)| *age)
}

fn sort_generated_deletions(
    generated_deletions: &mut Vec<&GeneratedDirDecision>,
    pass: ExecutionPass,
) {
    generated_deletions.sort_by_key(|decision| {
        let measurement = decision.measurement.as_ref();
        let measurement_incomplete = pass != ExecutionPass::Routine
            && !measurement.is_some_and(generated_measurement_has_execution_authority);
        let pressure_private_per_entry = if pass == ExecutionPass::Routine {
            0
        } else {
            measurement
                .map(|measurement| {
                    measurement
                        .metrics
                        .private_reclaimable_bytes
                        .checked_div(measurement.visited_entries.max(1))
                        .unwrap_or_default()
                })
                .unwrap_or_default()
        };
        let pressure_private = if pass == ExecutionPass::Routine {
            0
        } else {
            measurement
                .map(|measurement| measurement.metrics.private_reclaimable_bytes)
                .unwrap_or_default()
        };
        (
            generated_rebuild_rank(&decision.name),
            u8::from(measurement_incomplete),
            std::cmp::Reverse(pressure_private_per_entry),
            std::cmp::Reverse(pressure_private),
            decision.mtime_unix.unwrap_or(i64::MAX),
            decision.path.clone(),
        )
    });
}

/// Carry out one pass of a plan.
///
/// `ownership` is the run's configured backend. Checks that need evidence
/// fresher than `open_handles`, because they run while a mutation holds its own
/// locks, must probe with it. Probing with a different backend can refuse work
/// that the plan's complete evidence allowed.
#[allow(clippy::too_many_arguments)]
fn execute_cleanup(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    only_generated_path: Option<&Path>,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership_deadline: Option<Instant>,
    timing: Option<&CandidateExecutionTiming>,
    ownership: &OwnershipPolicy,
    summary: Option<&mut WorktreeExecutionSummary>,
) -> Result<ExecutionRefusals> {
    let mut refusals = ExecutionRefusals::new();
    let mut worktree_removals = manifest
        .worktrees
        .iter()
        .filter(|decision| {
            decision.action == WorktreeAction::Remove
                && execution_matches(decision.cleanup_class, pass)
                && matches!(
                    pass,
                    ExecutionPass::Routine | ExecutionPass::PressureWorktrees
                )
        })
        .collect::<Vec<_>>();
    worktree_removals.sort_by_key(|decision| {
        (
            std::cmp::Reverse(decision.activity_age_days.unwrap_or_default()),
            decision.path.clone(),
        )
    });
    let mut generated_deletions = manifest
        .generated_dirs
        .iter()
        .filter(|decision| {
            decision.action == GeneratedDirAction::Delete
                && execution_matches(decision.cleanup_class, pass)
                && only_generated_path.is_none_or(|path| decision.path == path)
                && match pass {
                    ExecutionPass::Routine => true,
                    ExecutionPass::PressureGenerated(rank) => {
                        generated_rebuild_rank(&decision.name) == rank
                    }
                    ExecutionPass::PressureWorktrees => false,
                }
        })
        .collect::<Vec<_>>();
    sort_generated_deletions(&mut generated_deletions, pass);
    let routine_sweep_candidates = if pass == ExecutionPass::Routine {
        manifest
            .generated_dirs
            .iter()
            .filter(|decision| {
                decision.sweeps.iter().any(SweepDecision::has_work)
                    && (decision.action == GeneratedDirAction::Sweep
                        || (decision.action == GeneratedDirAction::Delete
                            && decision.cleanup_class == CleanupClass::Pressure))
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let run_id = format!(
        "{}-{}",
        manifest.generated_at.replace([':', '.'], "-"),
        std::process::id()
    );
    let captured_open_handles;
    let execution_open_handles = if open_handles.is_some() {
        open_handles
    } else if manifest.check_in_use {
        captured_open_handles = capture_open_handle_snapshot();
        Some(&captured_open_handles)
    } else {
        None
    };
    let execution_generated_paths = generated_deletions
        .iter()
        .map(|decision| decision.path.clone())
        .chain(
            routine_sweep_candidates
                .iter()
                .map(|decision| decision.path.clone()),
        )
        .collect::<HashSet<_>>();
    let execution_open_generated_dirs = if manifest.check_in_use {
        dirs_with_open_handles(
            execution_generated_paths.iter().map(PathBuf::as_path),
            execution_open_handles,
        )
    } else {
        HashSet::new()
    };
    let generated_worktrees = generated_deletions
        .iter()
        .map(|decision| decision.worktree_path.clone())
        .collect::<HashSet<_>>();
    let execution_owned_worktrees = if manifest.check_in_use {
        dirs_with_open_handles(
            generated_worktrees.iter().map(PathBuf::as_path),
            execution_open_handles,
        )
    } else {
        generated_deletions
            .iter()
            .filter(|decision| decision.owner_free_pressure)
            .map(|decision| decision.worktree_path.clone())
            .collect()
    };
    let generated_sweeps = if pass == ExecutionPass::Routine {
        manifest
            .generated_dirs
            .iter()
            .filter(|decision| {
                decision.sweeps.iter().any(SweepDecision::has_work)
                    && !execution_open_generated_dirs.contains(&decision.path)
                    && (decision.action == GeneratedDirAction::Sweep
                        || (decision.action == GeneratedDirAction::Delete
                            && (decision.cleanup_class == CleanupClass::Pressure
                                || (execution_owned_worktrees.contains(&decision.worktree_path)
                                    && !execution_open_generated_dirs.contains(&decision.path)))))
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    eprintln!(
        "executing {pass:?} cleanup: {} worktrees, {} generated dirs, {} sweeps",
        worktree_removals.len(),
        generated_deletions.len(),
        generated_sweeps.len()
    );

    let nested_in_planned_removal = |path: &Path| {
        pass == ExecutionPass::Routine
            && worktree_removals
                .iter()
                .any(|worktree| path.starts_with(&worktree.path))
    };
    let mut satisfied_filesystems = HashSet::new();

    for (index, decision) in generated_deletions.iter().enumerate() {
        if nested_in_planned_removal(&decision.path) {
            continue;
        }
        if !decision.path.exists() {
            continue;
        }
        if pass != ExecutionPass::Routine
            && !pressure_should_continue(manifest, &decision.path, &mut satisfied_filesystems)?
        {
            continue;
        }
        if index == 0 || index % 25 == 0 {
            eprintln!(
                "[generated {}/{}] deleting {}",
                index + 1,
                generated_deletions.len(),
                decision.path.display()
            );
            flush_stderr();
        }

        if decision.action != GeneratedDirAction::Delete {
            continue;
        }
        let mut refuse = |reason: String| {
            refuse_execution(
                &mut refusals,
                &decision.path,
                &decision.worktree_path,
                reason,
            );
        };
        if execution_owned_worktrees.contains(&decision.worktree_path) {
            refuse("its worktree has current or incomplete ownership evidence".to_string());
            continue;
        }
        if execution_open_generated_dirs.contains(&decision.path) {
            refuse("a running process has open files inside it".to_string());
            continue;
        }
        let result = match with_protection_guard(&decision.path, SystemTime::now(), || {
            remove_generated_directory_with_timing(
                decision,
                manifest.cargo_lock_timeout_secs.map(Duration::from_secs),
                timing,
                || {
                    if pass != ExecutionPass::Routine {
                        return Ok(
                            match revalidate_before_ownership_deadline(ownership_deadline, || {
                                revalidate_generated_candidate(
                                    decision,
                                    execution_open_handles,
                                    None,
                                )
                            }) {
                                Ok(true) => None,
                                Ok(false) => Some(
                                    "its ownership epoch expired while waiting for or revalidating deletion authority"
                                        .to_string(),
                                ),
                                Err(error) => Some(format!(
                                    "immediate candidate revalidation failed: {error:#}"
                                )),
                            },
                        );
                    }
                    Ok(ownership_deadline
                        .is_some_and(|deadline| Instant::now() >= deadline)
                        .then(|| {
                            "its ownership epoch expired while waiting for deletion authority"
                                .to_string()
                        }))
                },
            )
        })? {
            ProtectionGuardOutcome::Protected(lease) => {
                refuse(protection_refusal_reason(&lease));
                continue;
            }
            ProtectionGuardOutcome::Executed(result) => result,
        };
        match result {
            Ok(GeneratedRemoval::Kept(reason)) => refuse(reason),
            Ok(GeneratedRemoval::Removed | GeneratedRemoval::Absent) => {}
            Err(error) if is_cargo_target_mismatch(&error) => {
                refuse(format!("its Cargo layout cannot be coordinated: {error:#}"));
            }
            Err(error) if manifest.defer_lock_timeouts && is_cargo_lock_timeout(&error) => {
                write_deferred_cargo_action(decision, &run_id, &error)?;
                refuse(format!(
                    "its Cargo lock wait was deferred to a later run: {error:#}"
                ));
            }
            Err(error) => return Err(error),
        }
    }

    for (index, decision) in generated_sweeps.iter().enumerate() {
        if !decision.path.exists() || nested_in_planned_removal(&decision.path) {
            continue;
        }
        eprintln!(
            "[sweep {}/{}] sweeping {}",
            index + 1,
            generated_sweeps.len(),
            decision.path.display()
        );
        flush_stderr();
        let result = match with_protection_guard(&decision.path, SystemTime::now(), || {
            run_sweeps(
                decision,
                &run_id,
                manifest.cargo_lock_timeout_secs.map(Duration::from_secs),
                ownership,
            )
        })? {
            ProtectionGuardOutcome::Protected(lease) => {
                refuse_execution(
                    &mut refusals,
                    &decision.path,
                    &decision.worktree_path,
                    protection_refusal_reason(&lease),
                );
                continue;
            }
            ProtectionGuardOutcome::Executed(result) => result,
        };
        match result {
            Ok(kept) => {
                for (path, reason) in kept {
                    refuse_execution(&mut refusals, &path, &decision.worktree_path, reason);
                }
            }
            Err(error) if is_cargo_target_mismatch(&error) => {
                refuse_execution(
                    &mut refusals,
                    &decision.path,
                    &decision.worktree_path,
                    format!("its Cargo layout cannot be coordinated: {error:#}"),
                );
            }
            Err(error) if manifest.defer_lock_timeouts && is_cargo_lock_timeout(&error) => {
                write_deferred_cargo_action(decision, &run_id, &error)?;
                refuse_execution(
                    &mut refusals,
                    &decision.path,
                    &decision.worktree_path,
                    format!("its Cargo lock wait was deferred to a later run: {error:#}"),
                );
            }
            Err(error) => return Err(error),
        }
    }

    execute_worktree_removals_with_summary(
        manifest,
        pass,
        &worktree_removals,
        &mut satisfied_filesystems,
        execution_open_handles,
        ownership,
        &mut refusals,
        summary,
    )?;

    Ok(refusals)
}

fn revalidate_generated_candidate(
    decision: &GeneratedDirDecision,
    open_handles: Option<&OpenHandleSnapshot>,
    mount_points: Option<&[PathBuf]>,
) -> Result<()> {
    anyhow::ensure!(
        decision.action == GeneratedDirAction::Delete
            && decision.cleanup_class == CleanupClass::Pressure,
        "candidate is no longer an actionable pressure deletion"
    );
    anyhow::ensure!(
        decision.protection.is_none(),
        "candidate had an applicable protection at planning time"
    );
    if decision.owner_free_pressure {
        anyhow::ensure!(
            decision.ownership_evidence_complete,
            "owner-free candidate lacks complete planned ownership evidence"
        );
        anyhow::ensure!(
            open_handles.is_some(),
            "owner-free pressure execution requires a supplied ownership epoch snapshot"
        );
    }
    let identity = decision
        .identity
        .as_ref()
        .context("candidate has no planned identity")?;
    let measurement = decision
        .measurement
        .as_ref()
        .context("candidate has no planned measurement")?;
    revalidate_generated_candidate_boundary(GeneratedCandidateBoundary {
        worktree: &decision.worktree_path,
        active_path: &decision.path,
        approved_candidate: &decision.path,
        candidate_name: &decision.name,
        identity,
        measurement,
        quarantined: false,
        mount_points,
    })?;
    let planned_activity = decision
        .mtime_unix
        .zip(decision.mtime_nanos)
        .context("candidate has no complete planned activity sample")?;
    let current_activity = exact_sampled_mtime(&decision.path, GENERATED_MTIME_SAMPLE_DEPTH)?;
    anyhow::ensure!(
        current_activity == planned_activity,
        "generated directory activity changed after planning"
    );
    let worktree = decision.worktree_path.clone();
    let candidate = decision.path.clone();
    let ownership_paths = if decision.owner_free_pressure {
        vec![worktree.clone(), candidate.clone()]
    } else {
        vec![candidate.clone()]
    };
    if open_handles.is_some() {
        let owned =
            dirs_with_open_handles(ownership_paths.iter().map(PathBuf::as_path), open_handles);
        anyhow::ensure!(
            owned.is_empty(),
            "ownership epoch matched candidate or worktree: {}",
            owned
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(())
}

pub(crate) struct GeneratedCandidateBoundary<'a> {
    pub(crate) worktree: &'a Path,
    pub(crate) active_path: &'a Path,
    pub(crate) approved_candidate: &'a Path,
    pub(crate) candidate_name: &'a str,
    pub(crate) identity: &'a GeneratedDirIdentity,
    pub(crate) measurement: &'a GeneratedDirMeasurement,
    pub(crate) quarantined: bool,
    pub(crate) mount_points: Option<&'a [PathBuf]>,
}

pub(crate) fn revalidate_generated_candidate_boundary(
    boundary: GeneratedCandidateBoundary<'_>,
) -> Result<()> {
    let GeneratedCandidateBoundary {
        worktree,
        active_path,
        approved_candidate,
        candidate_name,
        identity,
        measurement,
        quarantined,
        mount_points,
    } = boundary;
    let canonical_worktree = fs::canonicalize(worktree).with_context(|| {
        format!(
            "failed to resolve candidate worktree {}",
            worktree.display()
        )
    })?;
    anyhow::ensure!(
        canonical_worktree == worktree,
        "candidate worktree canonical identity changed"
    );
    let canonical_active = fs::canonicalize(active_path)
        .with_context(|| format!("failed to resolve candidate {}", active_path.display()))?;
    if !quarantined {
        anyhow::ensure!(
            active_path == approved_candidate
                && canonical_active == identity.canonical_path
                && canonical_active.starts_with(&canonical_worktree),
            "candidate canonical containment changed"
        );
        anyhow::ensure!(
            canonical_active.file_name() == Some(OsStr::new(candidate_name)),
            "candidate name no longer matches its path"
        );
        validate_git_generated_boundary(&canonical_worktree, &canonical_active)?;
    }
    anyhow::ensure!(
        generated_measurement_has_execution_authority(measurement)
            && measurement.visited_entries <= GENERATED_MEASUREMENT_MAX_ENTRIES_PER_CANDIDATE
            && measurement.filesystem == identity.filesystem,
        "candidate has no complete physical measurement"
    );
    #[cfg(unix)]
    anyhow::ensure!(
        identity.device.is_some() && identity.inode.is_some(),
        "approved Unix candidate identity lacks device/inode"
    );
    let live_identity = generated_dir_identity(active_path)?;
    anyhow::ensure!(
        identity.filesystem == live_identity.filesystem
            && identity.device == live_identity.device
            && identity.inode == live_identity.inode
            && identity.modified_unix == live_identity.modified_unix
            && identity.modified_nanos == live_identity.modified_nanos
            && (quarantined || identity.canonical_path == live_identity.canonical_path),
        "candidate filesystem identity changed"
    );
    ensure_single_filesystem_tree(active_path, &identity.filesystem, mount_points)?;
    Ok(())
}

pub(crate) fn validate_git_generated_boundary(worktree: &Path, candidate: &Path) -> Result<()> {
    let relative = candidate.strip_prefix(worktree).with_context(|| {
        format!(
            "candidate {} is outside worktree {}",
            candidate.display(),
            worktree.display()
        )
    })?;
    anyhow::ensure!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_))),
        "candidate path is not a normal worktree descendant"
    );
    let relative = relative
        .to_str()
        .context("candidate relative path is not valid UTF-8")?
        .replace(std::path::MAIN_SEPARATOR, "/");
    let mut literal_pathspec = OsString::from(":(top,literal)");
    literal_pathspec.push(relative);
    let tracked = Command::new("git")
        .args(["ls-files", "-z", "--"])
        .arg(literal_pathspec)
        .current_dir(worktree)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to run git ls-files in {}", worktree.display()))?;
    anyhow::ensure!(
        tracked.status.success(),
        "git ls-files failed in {}: {}",
        worktree.display(),
        String::from_utf8_lossy(&tracked.stderr).trim()
    );
    anyhow::ensure!(
        tracked.stdout.is_empty(),
        "candidate now contains tracked content"
    );
    Ok(())
}

pub(crate) fn ensure_single_filesystem_tree(
    path: &Path,
    expected_filesystem: &str,
    mount_points: Option<&[PathBuf]>,
) -> Result<()> {
    let captured_mount_points;
    let mount_points = match mount_points {
        Some(mount_points) => mount_points,
        None => {
            captured_mount_points = system_mount_points()?;
            &captured_mount_points
        }
    };
    ensure_no_nested_mount_points(path, mount_points)?;
    let actual_filesystem = filesystem_key(path)?;
    anyhow::ensure!(
        actual_filesystem == expected_filesystem,
        "candidate filesystem changed: expected {}, found {}",
        expected_filesystem,
        actual_filesystem
    );
    Ok(())
}

fn ensure_no_nested_mount_points(path: &Path, mount_points: &[PathBuf]) -> Result<()> {
    let path = fs::canonicalize(path)
        .with_context(|| format!("failed to canonicalize candidate {}", path.display()))?;
    for mount_point in mount_points {
        if mount_point == &path {
            bail!(
                "candidate root is a mount point at {}",
                mount_point.display()
            );
        }
        if mount_point.starts_with(&path) {
            bail!(
                "candidate contains a nested mount point at {}",
                mount_point.display()
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn system_mount_points() -> Result<Vec<PathBuf>> {
    use std::os::unix::ffi::OsStrExt;

    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    anyhow::ensure!(count >= 0, "failed to enumerate mounted filesystems");
    let capacity = usize::try_from(count)?.saturating_add(16);
    let mut mounts = (0..capacity)
        .map(|_| unsafe { std::mem::zeroed::<libc::statfs>() })
        .collect::<Vec<_>>();
    let buffer_size = i32::try_from(
        mounts
            .len()
            .saturating_mul(std::mem::size_of::<libc::statfs>()),
    )?;
    let written = unsafe { libc::getfsstat(mounts.as_mut_ptr(), buffer_size, libc::MNT_NOWAIT) };
    anyhow::ensure!(written >= 0, "failed to read mounted filesystems");
    let written = usize::try_from(written)?;
    anyhow::ensure!(
        written < mounts.len(),
        "mounted filesystem table changed during enumeration"
    );
    mounts.truncate(written);
    mounts
        .into_iter()
        .map(|mount| {
            let raw = unsafe {
                std::slice::from_raw_parts(
                    mount.f_mntonname.as_ptr().cast::<u8>(),
                    mount.f_mntonname.len(),
                )
            };
            let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
            let path = PathBuf::from(std::ffi::OsStr::from_bytes(&raw[..end]));
            fs::canonicalize(&path)
                .with_context(|| format!("failed to canonicalize mount point {}", path.display()))
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn system_mount_points() -> Result<Vec<PathBuf>> {
    use std::os::unix::ffi::OsStringExt;

    let mountinfo = fs::read("/proc/self/mountinfo").context("failed to read Linux mount table")?;
    mountinfo
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let field = line
                .split(|byte| *byte == b' ')
                .nth(4)
                .context("invalid Linux mount table entry")?;
            let mut decoded = Vec::with_capacity(field.len());
            let mut index = 0;
            while index < field.len() {
                if field[index] == b'\\' && index + 3 < field.len() {
                    let octal = &field[index + 1..index + 4];
                    if octal.iter().all(|byte| matches!(byte, b'0'..=b'7')) {
                        decoded.push(
                            (octal[0] - b'0') * 64 + (octal[1] - b'0') * 8 + (octal[2] - b'0'),
                        );
                        index += 4;
                        continue;
                    }
                }
                decoded.push(field[index]);
                index += 1;
            }
            let path = PathBuf::from(std::ffi::OsString::from_vec(decoded));
            fs::canonicalize(&path)
                .with_context(|| format!("failed to canonicalize mount point {}", path.display()))
        })
        .collect()
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub(crate) fn system_mount_points() -> Result<Vec<PathBuf>> {
    bail!("generated execution cannot verify mount boundaries on this Unix platform")
}

#[cfg(not(unix))]
pub(crate) fn system_mount_points() -> Result<Vec<PathBuf>> {
    Ok(Vec::new())
}

#[cfg_attr(not(test), allow(dead_code))]
fn execute_worktree_removals(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    worktree_removals: &[&WorktreeDecision],
    satisfied_filesystems: &mut HashSet<String>,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership: &OwnershipPolicy,
    refusals: &mut ExecutionRefusals,
) -> Result<()> {
    execute_worktree_removals_with_summary(
        manifest,
        pass,
        worktree_removals,
        satisfied_filesystems,
        open_handles,
        ownership,
        refusals,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_worktree_removals_with_summary(
    manifest: &CleanupManifest,
    pass: ExecutionPass,
    worktree_removals: &[&WorktreeDecision],
    satisfied_filesystems: &mut HashSet<String>,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership: &OwnershipPolicy,
    refusals: &mut ExecutionRefusals,
    mut summary: Option<&mut WorktreeExecutionSummary>,
) -> Result<()> {
    for (index, decision) in worktree_removals.iter().enumerate() {
        let mut refuse = |reason: String| {
            refuse_execution(refusals, &decision.path, &decision.path, reason);
        };
        if !decision.path.exists() {
            continue;
        }
        if pass != ExecutionPass::Routine
            && !pressure_should_continue(manifest, &decision.path, satisfied_filesystems)?
        {
            continue;
        }
        if manifest.check_in_use
            && !execution_snapshot_allows_worktree_removal(decision, open_handles)
        {
            refuse(
                "the shared execution snapshot is incomplete or has active ownership".to_string(),
            );
            continue;
        }
        if decision.branch.is_some()
            && pull_request_revalidation_required(
                manifest.pull_requests.as_ref(),
                decision.removal_trigger,
            )
        {
            if let Some(reason) = pull_request_removal_refusal(manifest, decision, ownership)? {
                refuse(reason);
                continue;
            }
        } else if decision.archive_before_remove || decision.force_remove_dirty {
            if let Some(reason) =
                worktree_archive_removal_refusal(manifest, decision, open_handles, ownership)?
            {
                refuse(reason);
                continue;
            }
        }
        eprintln!(
            "[worktree {}/{}] removing {}",
            index + 1,
            worktree_removals.len(),
            decision.path.display()
        );
        flush_stderr();
        match with_protection_guard(&decision.path, SystemTime::now(), || {
            let preserved = if decision.archive_before_remove {
                let archive_policy = manifest.worktree_archive.as_ref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "archive_before_remove requested without manifest worktree_archive policy"
                    )
                })?;
                let head = decision.head.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("cannot archive worktree without a resolved HEAD commit")
                })?;
                let trigger_label = match decision.removal_trigger {
                    Some(WorktreeRemovalTrigger::MergedPullRequest) => "merged_pull_request",
                    Some(WorktreeRemovalTrigger::Age) => "age",
                    None => "unknown",
                };
                let unpushed_head =
                    !worktree_archive::head_reachable_from_remote(&decision.path, head)
                        .unwrap_or(false);
                Some(worktree_archive::snapshot_worktree_to_archive_ref(
                    &manifest.current_worktree,
                    &decision.path,
                    decision.branch.as_deref(),
                    head,
                    trigger_label,
                    unpushed_head,
                    archive_policy,
                    SystemTime::now(),
                )?)
            } else {
                None
            };
            if decision.force_remove_dirty {
                git_status_command(
                    &manifest.current_worktree,
                    [
                        "worktree".as_ref(),
                        "remove".as_ref(),
                        "--force".as_ref(),
                        decision.path.as_os_str(),
                    ],
                )
            } else {
                git_status_command(
                    &manifest.current_worktree,
                    [
                        "worktree".as_ref(),
                        "remove".as_ref(),
                        decision.path.as_os_str(),
                    ],
                )
            }
            .with_context(|| format!("failed to remove {}", decision.path.display()))?;
            Ok::<Option<PreservedWorktreeRecord>, anyhow::Error>(preserved)
        })? {
            ProtectionGuardOutcome::Protected(lease) => {
                refuse(protection_refusal_reason(&lease));
            }
            ProtectionGuardOutcome::Executed(Ok(preserved)) => {
                if let Some(summary) = summary.as_deref_mut() {
                    summary.worktree_removals = summary.worktree_removals.saturating_add(1);
                    if let Some(record) = preserved {
                        summary.preserved_unpushed_work.push(record);
                    }
                }
            }
            ProtectionGuardOutcome::Executed(Err(error)) => {
                // Git or pre-removal archival can refuse one checkout (or remove
                // only part of it). Record that failure without skipping
                // independent cleanup. Protection-registry errors propagate above.
                refuse(format!(
                    "Git worktree removal failed (checkout may be partially removed); no force retry: {error:#}"
                ));
            }
        }
    }

    Ok(())
}

fn execution_snapshot_allows_worktree_removal(
    decision: &WorktreeDecision,
    open_handles: Option<&OpenHandleSnapshot>,
) -> bool {
    dirs_with_open_handles(std::iter::once(decision.path.as_path()), open_handles).is_empty()
}

fn pull_request_revalidation_required(
    policy: Option<&PullRequestPolicy>,
    trigger: Option<WorktreeRemovalTrigger>,
) -> bool {
    policy.is_some() && trigger.is_some()
}

fn worktree_archive_removal_refusal(
    manifest: &CleanupManifest,
    decision: &WorktreeDecision,
    open_handles: Option<&OpenHandleSnapshot>,
    ownership: &OwnershipPolicy,
) -> Result<Option<String>> {
    let context = repo_context(Some(&manifest.current_worktree))?;
    if context.git_common_dir != manifest.git_common_dir {
        return Ok(Some(
            "the Git common-directory identity changed".to_string(),
        ));
    }
    let now = SystemTime::now();
    let live_worktree = inspect_worktrees_in_roots(&context, None, now)?
        .into_iter()
        .find(|worktree| worktree.path == decision.path);
    let Some(live_worktree) = live_worktree else {
        return Ok(Some("its live worktree identity is absent".to_string()));
    };
    let mut live_activity_unix = live_worktree.activity_unix;
    if let Some(archive_policy) = manifest.worktree_archive.as_ref() {
        let live_cls = worktree_archive::classify_dirty_worktree(
            &decision.path,
            archive_policy.max_untracked_file_bytes,
        )?;
        if let Some(refusal) = live_cls.refusal_reason(archive_policy.max_untracked_file_bytes) {
            return Ok(Some(refusal));
        }
        live_activity_unix = max_time(live_activity_unix, live_cls.newest_non_excluded_mtime_unix);
    }
    if live_worktree.is_current
        || live_worktree.head != decision.head
        || live_worktree.branch != decision.branch
        || live_worktree.dirty_count != decision.dirty_count
        || live_worktree.status_sha256 != decision.status_sha256
        || (decision.activity_unix.is_some() && live_activity_unix != decision.activity_unix)
    {
        return Ok(Some(
            "its head, branch, current-worktree, or source status changed".to_string(),
        ));
    }
    if manifest.check_in_use && open_handles.is_none() {
        let fresh_ownership = process_ownership_evidence_for_paths_with_policy(
            std::slice::from_ref(&decision.path),
            ownership,
        );
        if !fresh_ownership_allows_removal(&fresh_ownership) {
            return Ok(Some(
                "ownership evidence captured before archive removal is incomplete or active"
                    .to_string(),
            ));
        }
    }
    Ok(None)
}

/// Why a pull-request removal that was planned must not happen now, if it must
/// not.
fn pull_request_removal_refusal(
    manifest: &CleanupManifest,
    decision: &WorktreeDecision,
    ownership: &OwnershipPolicy,
) -> Result<Option<String>> {
    let Some(policy) = manifest.pull_requests.as_ref() else {
        return Ok(Some("PR-policy removal has no manifest policy".to_string()));
    };
    let Some(planned_evidence) = decision.pull_request.as_ref() else {
        return Ok(Some(
            "PR-policy removal has no planned pull-request evidence".to_string(),
        ));
    };

    let context = repo_context(Some(&manifest.current_worktree))?;
    if context.git_common_dir != manifest.git_common_dir {
        return Ok(Some(
            "the Git common-directory identity changed".to_string(),
        ));
    }
    let now = SystemTime::now();
    let live_worktree = inspect_worktrees_in_roots(&context, None, now)?
        .into_iter()
        .find(|worktree| worktree.path == decision.path);
    let Some(live_worktree) = live_worktree else {
        return Ok(Some("its live worktree identity is absent".to_string()));
    };
    let mut live_activity_unix = live_worktree.activity_unix;
    if decision.archive_before_remove || decision.force_remove_dirty {
        if let Some(archive_policy) = manifest.worktree_archive.as_ref() {
            let live_cls = worktree_archive::classify_dirty_worktree(
                &decision.path,
                archive_policy.max_untracked_file_bytes,
            )?;
            if let Some(refusal) = live_cls.refusal_reason(archive_policy.max_untracked_file_bytes)
            {
                return Ok(Some(refusal));
            }
            live_activity_unix =
                max_time(live_activity_unix, live_cls.newest_non_excluded_mtime_unix);
        }
    }
    if live_worktree.is_current
        || live_worktree.detached
        || live_worktree.head != decision.head
        || live_worktree.branch != decision.branch
        || live_worktree.dirty_count != decision.dirty_count
        || live_worktree.status_sha256 != decision.status_sha256
        || ((decision.archive_before_remove || decision.force_remove_dirty)
            && decision.activity_unix.is_some()
            && live_activity_unix != decision.activity_unix)
    {
        return Ok(Some(
            "its head, branch, current-worktree, or source status changed".to_string(),
        ));
    }

    let fresh = github_pr::observe_pull_requests(
        &manifest.current_worktree,
        std::slice::from_ref(&live_worktree),
        now,
    );
    let fresh_evidence = live_worktree.branch.as_ref().and_then(|branch| {
        live_worktree
            .head
            .as_ref()
            .and_then(|head| fresh.get(&(branch.clone(), head.clone())))
    });
    let evidence_matches = fresh_evidence.is_some_and(|evidence| match decision.removal_trigger {
        Some(WorktreeRemovalTrigger::MergedPullRequest) => {
            merged_pull_request_evidence_matches(planned_evidence, evidence, policy, now)
        }
        Some(WorktreeRemovalTrigger::Age) => {
            age_pull_request_evidence_matches(planned_evidence, evidence)
        }
        None => false,
    });
    if !evidence_matches {
        return Ok(Some(
            "exact-head merged-PR evidence is incomplete, changed, or inside the grace period"
                .to_string(),
        ));
    }

    let fresh_ownership = process_ownership_evidence_for_paths_with_policy(
        std::slice::from_ref(&decision.path),
        ownership,
    );
    if !fresh_ownership_allows_removal(&fresh_ownership) {
        return Ok(Some(
            "ownership evidence captured after PR revalidation is incomplete or active".to_string(),
        ));
    }
    Ok(None)
}

fn fresh_ownership_allows_removal(evidence: &ProcessOwnershipEvidence) -> bool {
    evidence.complete && evidence.observations.is_empty()
}

fn age_pull_request_evidence_matches(
    planned: &PullRequestEvidence,
    fresh: &PullRequestEvidence,
) -> bool {
    planned.complete
        && fresh.complete
        && planned.provider == fresh.provider
        && planned.repositories == fresh.repositories
        && planned.lifecycle == fresh.lifecycle
        && matches!(
            fresh.lifecycle,
            PullRequestLifecycle::NotApplicable
                | PullRequestLifecycle::None
                | PullRequestLifecycle::Closed
        )
        && planned.pull_requests == fresh.pull_requests
}

fn merged_pull_request_evidence_matches(
    planned: &PullRequestEvidence,
    fresh: &PullRequestEvidence,
    policy: &PullRequestPolicy,
    now: SystemTime,
) -> bool {
    if !fresh.complete || fresh.lifecycle != PullRequestLifecycle::Merged {
        return false;
    }
    let Some((fresh_record, age)) = most_recent_merged_pull_request(fresh, now) else {
        return false;
    };
    age >= policy.merged_grace_days
        && planned.pull_requests.iter().any(|planned_record| {
            planned_record.repository == fresh_record.repository
                && planned_record.number == fresh_record.number
                && planned_record.state == PullRequestState::Merged
                && planned_record.head_oid == fresh_record.head_oid
                && planned_record.merged_at_unix == fresh_record.merged_at_unix
        })
}

fn execution_matches(class: CleanupClass, pass: ExecutionPass) -> bool {
    matches!(
        (class, pass),
        (CleanupClass::Routine, ExecutionPass::Routine)
            | (CleanupClass::Pressure, ExecutionPass::PressureGenerated(_))
            | (CleanupClass::Pressure, ExecutionPass::PressureWorktrees)
    )
}

fn pressure_should_continue(
    manifest: &CleanupManifest,
    path: &Path,
    satisfied_filesystems: &mut HashSet<String>,
) -> Result<bool> {
    let policy = manifest
        .pressure
        .as_ref()
        .context("pressure candidate has no pressure policy")?;
    pressure_policy_should_continue(policy, path, satisfied_filesystems)
}

fn pressure_policy_should_continue(
    policy: &PressurePolicy,
    path: &Path,
    satisfied_filesystems: &mut HashSet<String>,
) -> Result<bool> {
    let filesystem = filesystem_key(path)?;
    if !pressure_filesystem_entered(policy, &filesystem) {
        return Ok(false);
    }
    if satisfied_filesystems.contains(&filesystem) {
        return Ok(false);
    }
    let available = fs4::available_space(path)
        .with_context(|| format!("failed to read free space for {}", path.display()))?;
    if available >= policy.target_bytes {
        eprintln!(
            "  pressure target reached on {}: {} available; keeping remaining pressure candidates",
            path.display(),
            format_bytes(available)
        );
        satisfied_filesystems.insert(filesystem);
        return Ok(false);
    }
    Ok(true)
}

fn pressure_filesystem_entered(policy: &PressurePolicy, filesystem: &str) -> bool {
    if policy.entered_filesystems.is_empty() {
        return policy.active;
    }
    policy
        .entered_filesystems
        .iter()
        .any(|entered| entered == filesystem)
}

fn filesystem_key(path: &Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(path)
            .with_context(|| format!("failed to inspect filesystem for {}", path.display()))?;
        Ok(format!("device:{}", metadata.dev()))
    }
    #[cfg(not(unix))]
    {
        let root = path
            .canonicalize()
            .with_context(|| format!("failed to resolve filesystem for {}", path.display()))?
            .components()
            .next()
            .context("path has no filesystem component")?;
        Ok(format!("root:{root:?}"))
    }
}

pub(crate) fn generated_dir_identity(path: &Path) -> Result<GeneratedDirIdentity> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect generated directory {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "generated path is not a real directory: {}",
        path.display()
    );
    let canonical_path = fs::canonicalize(path)
        .with_context(|| format!("failed to resolve generated directory {}", path.display()))?;
    let filesystem = filesystem_key(&canonical_path)?;
    let (modified_unix, modified_nanos) = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|duration| {
            (
                i64::try_from(duration.as_secs()).ok(),
                Some(duration.subsec_nanos()),
            )
        })
        .unwrap_or((None, None));
    #[cfg(unix)]
    let (device, inode) = {
        use std::os::unix::fs::MetadataExt;
        (Some(metadata.dev()), Some(metadata.ino()))
    };
    #[cfg(not(unix))]
    let (device, inode) = (None, None);

    Ok(GeneratedDirIdentity {
        canonical_path,
        filesystem,
        device,
        inode,
        modified_unix,
        modified_nanos,
    })
}

fn generated_rebuild_rank(name: &str) -> u8 {
    match name {
        ".turbo" => 0,
        ".next" => 1,
        "target" => 2,
        "node_modules" => 3,
        _ => 4,
    }
}

fn protection_refusal_reason(lease: &ProtectionMatch) -> String {
    format!(
        "protection {} is active until {}: {}",
        lease.id,
        format_unix_seconds(lease.expires_at_unix),
        lease.reason
    )
}

/// What a guarded attempt to delete one generated directory did.
#[derive(Debug, PartialEq, Eq)]
enum GeneratedRemoval {
    Removed,
    /// Already gone when the attempt began, so nothing was kept.
    Absent,
    /// Still present, for this reason.
    Kept(String),
}

/// Delete one generated directory, holding Cargo's profile locks when the run
/// coordinates with Cargo.
///
/// `refusal` runs immediately before deletion, under those locks, and returns
/// a reason when the directory must be kept after all.
fn remove_generated_directory_with_timing(
    decision: &GeneratedDirDecision,
    cargo_lock_timeout: Option<Duration>,
    timing: Option<&CandidateExecutionTiming>,
    refusal: impl Fn() -> Result<Option<String>>,
) -> Result<GeneratedRemoval> {
    if !decision.path.exists() {
        return Ok(GeneratedRemoval::Absent);
    }

    let remove = || {
        let revalidation_started = Instant::now();
        let refusal = refusal();
        if let Some(timing) = timing {
            timing.record_revalidation(revalidation_started.elapsed());
        }
        if let Some(reason) = refusal? {
            return Ok(GeneratedRemoval::Kept(reason));
        }
        let deletion_started = Instant::now();
        let result = classify_generated_removal_result(fs::remove_dir_all(&decision.path));
        if let Some(timing) = timing {
            timing.record_deletion(deletion_started.elapsed());
        }
        result
    };
    if target_lacks_cargo_lock_coordination(&decision.name, &decision.path, cargo_lock_timeout)? {
        return Ok(GeneratedRemoval::Kept(
            "it has no Cargo profile locks to coordinate".to_string(),
        ));
    }
    if decision.name == "target" && cargo_lock_timeout.is_some() {
        return with_cargo_profile_locks_timeout(
            &decision.path,
            &decision.worktree_path,
            cargo_lock_timeout,
            |_| remove(),
        )?;
    }
    remove()
}

fn classify_generated_removal_result(result: io::Result<()>) -> Result<GeneratedRemoval> {
    match result {
        Ok(()) => Ok(GeneratedRemoval::Removed),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(GeneratedRemoval::Absent),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            Ok(GeneratedRemoval::Kept(format!(
                "generated directory removal was refused by permissions (directory may be partially removed); no chmod retry: {error}"
            )))
        }
        Err(error) => Err(error.into()),
    }
}

fn write_deferred_cargo_action(
    decision: &GeneratedDirDecision,
    run_id: &str,
    error: &anyhow::Error,
) -> Result<()> {
    let state_home = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .context("neither XDG_STATE_HOME nor HOME is set")?;
    let inbox = state_home.join("worktree-gc/inbox");
    fs::create_dir_all(&inbox)?;
    let mut hasher = DefaultHasher::new();
    decision.path.hash(&mut hasher);
    let path = inbox.join(format!("{run_id}-{:016x}.json", hasher.finish()));
    let event = serde_json::json!({
        "manifest_version": MANIFEST_VERSION,
        "kind": "cargo_lock_timeout",
        "deferred_at": run_id,
        "path": decision.path,
        "worktree_path": decision.worktree_path,
        "reason": format!("{error:#}"),
    });
    fs::write(&path, serde_json::to_vec_pretty(&event)?)?;
    Ok(())
}

/// Run a directory's planned in-place sweeps. Returns the planned sweep
/// candidates that were kept, each with its reason.
fn run_sweeps(
    decision: &GeneratedDirDecision,
    run_id: &str,
    cargo_lock_timeout: Option<Duration>,
    ownership: &OwnershipPolicy,
) -> Result<Vec<(PathBuf, String)>> {
    let mut kept = Vec::new();
    for sweep in &decision.sweeps {
        match sweep.tool {
            SweepTool::RustcIncremental => {
                let days = sweep
                    .limit
                    .age_days()
                    .context("rustc-incremental requires an age-days limit")?;
                execute_incremental_sweep_with_timeout(
                    &sweep.candidates,
                    days,
                    run_id,
                    cargo_lock_timeout,
                )?;
            }
            SweepTool::CargoProfileReset => {
                let days = sweep
                    .limit
                    .age_days()
                    .context("cargo-profile-reset requires an age-days limit")?;
                kept.extend(
                    execute_cargo_profile_reset(
                        &decision.path,
                        &decision.worktree_path,
                        &sweep.profile_candidates,
                        days,
                        run_id,
                        cargo_lock_timeout,
                        ownership,
                    )?
                    .into_iter()
                    .map(|retention| (retention.path, retention.reason)),
                );
            }
            // External cargo-sweep failures remain non-fatal so the rest of
            // the planned cleanup can continue.
            SweepTool::CargoSweep => {
                // Pass the project directory containing the matched target dir
                // explicitly: the scan can match nested `target/` dirs
                // (workspace members, vendored crates), and without a path
                // cargo-sweep defaults to the project it happens to run in,
                // which could silently sweep the wrong target.
                let project_dir = sweep
                    .project_dir
                    .as_deref()
                    .unwrap_or(&decision.worktree_path);
                let result = with_cargo_profile_locks_timeout(
                    &decision.path,
                    &decision.worktree_path,
                    cargo_lock_timeout,
                    |_| {
                        let mut command = Command::new("cargo");
                        command.arg("sweep");
                        match sweep.limit {
                            SweepLimit::AgeDays { days } => {
                                command.arg("--time").arg(days.to_string());
                            }
                            SweepLimit::MaxSize { bytes } => {
                                command.arg("--maxsize").arg(format!("{bytes}B"));
                            }
                        }
                        command
                            .arg(project_dir)
                            .current_dir(&decision.worktree_path)
                            .stdin(Stdio::null())
                            .output()
                    },
                );
                match result {
                    Ok(Ok(output)) if output.status.success() => {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        if let Some(line) = stderr
                            .lines()
                            .rev()
                            .find(|line| line.contains("Cleaned"))
                            .or_else(|| stdout.lines().rev().find(|line| line.contains("Cleaned")))
                        {
                            eprintln!("  {}", line.trim_start_matches("[INFO] "));
                        }
                    }
                    Ok(Ok(output)) => {
                        eprintln!(
                            "  sweep failed (exit {:?}); is cargo-sweep installed? (cargo install cargo-sweep)",
                            output.status.code()
                        );
                    }
                    Ok(Err(error)) => {
                        eprintln!("  sweep failed to launch: {error}");
                    }
                    Err(error)
                        if is_cargo_lock_timeout(&error) || is_cargo_target_mismatch(&error) =>
                    {
                        return Err(error)
                    }
                    Err(error) => eprintln!("  sweep skipped: {error:#}"),
                }
            }
        }
    }
    Ok(kept)
}

fn flush_stderr() {
    let _ = io::stderr().flush();
}

fn write_manifest(git_common_dir: &Path, manifest: &CleanupManifest) -> Result<PathBuf> {
    let manifest_dir = git_common_dir.join("worktree-gc");
    fs::create_dir_all(&manifest_dir).context("failed to create manifest directory")?;

    let mode = match manifest.mode {
        CleanupMode::DryRun => "dry-run",
        CleanupMode::Execute => "execute",
    };
    let filename = format!(
        "{}-{mode}.json",
        manifest.generated_at.replace([':', '.'], "-")
    );
    let path = manifest_dir.join(filename);
    let json = serde_json::to_vec_pretty(manifest)?;
    fs::write(&path, json).context("failed to write cleanup manifest")?;

    Ok(path)
}

fn write_root_manifest(manifest: &RootCleanupManifest) -> Result<PathBuf> {
    let state_home = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|home| home.join(".local/state"))
        })
        .context("neither XDG_STATE_HOME nor HOME is set")?;
    let manifest_dir = state_home.join("worktree-gc");
    fs::create_dir_all(&manifest_dir)
        .with_context(|| format!("failed to create {}", manifest_dir.display()))?;
    let mode = match manifest.mode {
        CleanupMode::DryRun => "dry-run",
        CleanupMode::Execute => "execute",
    };
    let path = manifest_dir.join(format!(
        "{}-roots-{mode}.json",
        manifest.generated_at.replace([':', '.'], "-")
    ));
    let json = serde_json::to_vec_pretty(manifest)?;
    fs::write(&path, json)
        .with_context(|| format!("failed to write aggregate manifest {}", path.display()))?;
    Ok(path)
}

fn run_worktree_prune(repo: &Path, execute: bool) -> Result<String> {
    let args: &[&str] = if execute {
        &["worktree", "prune", "--verbose"]
    } else {
        &["worktree", "prune", "--dry-run", "--verbose"]
    };
    let output = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .with_context(|| format!("failed to run git worktree prune in {}", repo.display()))?;

    if !output.status.success() {
        bail!(
            "git worktree prune failed in {}: {}",
            repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let mut combined = String::new();
    combined.push_str(&String::from_utf8_lossy(&output.stdout));
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(combined)
}

fn print_prunable(worktrees: &[WorktreeInfo]) {
    let prunable = worktrees
        .iter()
        .filter(|w| w.prunable.is_some())
        .collect::<Vec<_>>();
    if prunable.is_empty() {
        return;
    }

    println!();
    println!("prunable metadata:");
    for worktree in prunable {
        println!(
            "- {} ({})",
            worktree.path.display(),
            worktree.prunable.as_deref().unwrap_or("prunable")
        );
    }
}

fn print_protections(protections: &[ProtectionLease]) {
    if protections.is_empty() {
        return;
    }
    println!();
    println!("active protections:");
    for lease in protections {
        println!(
            "- {} {} until {} ({})",
            lease.id,
            lease.path.display(),
            format_unix_seconds(lease.expires_at_unix),
            lease.reason
        );
    }
}

fn print_worktree_removals(decisions: &[WorktreeDecision]) {
    let removals = decisions
        .iter()
        .filter(|d| d.action == WorktreeAction::Remove)
        .take(25)
        .collect::<Vec<_>>();
    if removals.is_empty() {
        return;
    }

    println!();
    println!("stale clean worktree removal candidates (first 25):");
    for decision in removals {
        println!(
            "- {} {} ({})",
            decision.branch.as_deref().unwrap_or("detached"),
            decision.path.display(),
            decision.reason
        );
    }
}

fn print_dirty(worktrees: &[WorktreeInfo]) {
    let dirty = worktrees
        .iter()
        .filter(|w| w.dirty_count.unwrap_or_default() > 0)
        .collect::<Vec<_>>();
    if dirty.is_empty() {
        return;
    }

    println!();
    println!("dirty worktrees kept:");
    for worktree in dirty {
        println!(
            "- dirty={} {} {}",
            worktree.dirty_count.unwrap_or_default(),
            worktree.branch.as_deref().unwrap_or("detached"),
            worktree.path.display()
        );
    }
}

fn print_generated(generated_dirs: &[GeneratedDirInfo]) {
    let delete = generated_dirs
        .iter()
        .filter(|d| d.action == GeneratedDirAction::Delete)
        .take(25)
        .collect::<Vec<_>>();
    if !delete.is_empty() {
        println!();
        println!("generated delete candidates (first 25):");
        for dir in delete {
            println!("- {} ({})", dir.path.display(), dir.reason);
        }
    }

    print_sweep_candidates(
        generated_dirs
            .iter()
            .map(|dir| (dir.path.as_path(), dir.sweeps.as_slice())),
    );
}

fn print_sweep_candidates<'a>(dirs: impl IntoIterator<Item = (&'a Path, &'a [SweepDecision])>) {
    let dirs = dirs.into_iter().collect::<Vec<_>>();
    let candidates = dirs
        .iter()
        .copied()
        .flat_map(|(target, sweeps)| {
            sweeps.iter().flat_map(move |sweep| {
                sweep
                    .candidates
                    .iter()
                    .filter(|candidate| {
                        matches!(
                            candidate.action,
                            SweepCandidateAction::Delete | SweepCandidateAction::RecoverTrash
                        )
                    })
                    .map(move |candidate| (target, sweep, candidate))
            })
        })
        .collect::<Vec<_>>();
    if !candidates.is_empty() {
        let bytes = candidates
            .iter()
            .map(|(_, _, candidate)| candidate.logical_bytes)
            .sum::<u64>();
        println!();
        println!(
            "generated sweep artifacts: {} entries, {} logical",
            candidates.len(),
            format_bytes(bytes)
        );
        for (target, sweep, candidate) in candidates.iter().take(50) {
            let activity = candidate
                .activity_age_days
                .map(|days| format!("{days}d old"))
                .unwrap_or_else(|| "interrupted-run quarantine".to_string());
            println!(
                "- {} [{} in {}; {}, {}]",
                candidate.path.display(),
                sweep_tool_name(&sweep.tool),
                target.display(),
                activity,
                format_bytes(candidate.logical_bytes)
            );
        }
        if candidates.len() > 50 {
            println!("- ... and {} more (see manifest)", candidates.len() - 50);
        }
    }

    let profiles = dirs
        .iter()
        .copied()
        .flat_map(|(target, sweeps)| {
            sweeps.iter().flat_map(move |sweep| {
                sweep
                    .profile_candidates
                    .iter()
                    .filter(|candidate| candidate.action == SweepCandidateAction::Delete)
                    .map(move |candidate| (target, sweep, candidate))
            })
        })
        .collect::<Vec<_>>();
    if profiles.is_empty() {
        return;
    }
    println!();
    println!("Cargo profile reset candidates: {}", profiles.len());
    for (target, sweep, candidate) in profiles.iter().take(50) {
        let activity = candidate
            .activity_age_days
            .map(|days| format!("{days}d old"))
            .unwrap_or_else(|| "unknown activity".to_string());
        println!(
            "- {} [{} in {}; {}]",
            candidate.path.display(),
            sweep_tool_name(&sweep.tool),
            target.display(),
            activity
        );
    }
    if profiles.len() > 50 {
        println!("- ... and {} more (see manifest)", profiles.len() - 50);
    }
}

fn sweep_tool_name(tool: &SweepTool) -> &'static str {
    match tool {
        SweepTool::RustcIncremental => "rustc-incremental",
        SweepTool::CargoProfileReset => "cargo-profile-reset",
        SweepTool::CargoSweep => "cargo-sweep",
    }
}

fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}

fn git_output<const N: usize>(cwd: &Path, args: [&str; N]) -> Result<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .with_context(|| format!("failed to run git in {}", cwd.display()))?;

    if !output.status.success() {
        bail!(
            "git failed in {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn git_output_allow_failure<const N: usize>(cwd: &Path, args: [&str; N]) -> Option<String> {
    git_output(cwd, args).ok()
}

fn git_bytes<const N: usize>(cwd: &Path, args: [&str; N]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .with_context(|| format!("failed to run git in {}", cwd.display()))?;

    if !output.status.success() {
        bail!(
            "git failed in {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(output.stdout)
}

fn git_status_command<const N: usize>(cwd: &Path, args: [&OsStr; N]) -> Result<()> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .with_context(|| format!("failed to run git in {}", cwd.display()))?;

    if !output.status.success() {
        bail!(
            "git command failed in {} ({}): {}",
            cwd.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(())
}

fn git_ignored_paths(
    worktree: &Path,
    candidates: &[GeneratedCandidate],
) -> Result<HashSet<String>> {
    if candidates.is_empty() {
        return Ok(HashSet::new());
    }

    let mut child = Command::new("git")
        .args(["check-ignore", "-z", "--stdin"])
        .current_dir(worktree)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to run git check-ignore in {}", worktree.display()))?;

    let mut stdin = child
        .stdin
        .take()
        .context("failed to open git check-ignore stdin")?;
    let (output, writer_result) = std::thread::scope(|scope| -> Result<_> {
        let writer = scope.spawn(move || -> Result<()> {
            for candidate in candidates {
                stdin.write_all(path_key(&candidate.relative).as_bytes())?;
                stdin.write_all(&[0])?;
            }
            Ok(())
        });
        let output = child.wait_with_output();
        let writer_result = writer
            .join()
            .map_err(|_| anyhow::anyhow!("git check-ignore input writer panicked"))?;
        Ok((output?, writer_result))
    })?;
    if !output.status.success() && output.status.code() != Some(1) {
        bail!(
            "git check-ignore failed in {}: {}",
            worktree.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    writer_result?;

    Ok(split_nul_strings(&output.stdout).into_iter().collect())
}

fn git_tracked_paths(
    worktree: &Path,
    candidates: &[GeneratedCandidate],
) -> Result<HashSet<String>> {
    if candidates.is_empty() {
        return Ok(HashSet::new());
    }

    let mut command = Command::new("git");
    command
        .arg("ls-files")
        .arg("-z")
        .arg("--")
        .current_dir(worktree);
    for candidate in candidates {
        command.arg(&candidate.relative);
    }

    let output = command
        .output()
        .with_context(|| format!("failed to run git ls-files in {}", worktree.display()))?;

    if !output.status.success() {
        bail!(
            "git ls-files failed in {}: {}",
            worktree.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(split_nul_strings(&output.stdout).into_iter().collect())
}

fn split_nul_strings(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).to_string())
        .collect()
}

fn normalize_names(names: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();

    for name in names {
        let name = name.trim().to_string();
        if name.is_empty() {
            continue;
        }

        if seen.insert(name.clone()) {
            normalized.push(name);
        }
    }

    normalized
}

fn normalize_sweep_strategies(strategies: Vec<SweepStrategy>) -> Vec<SweepStrategy> {
    let mut normalized: Vec<SweepStrategy> = Vec::new();
    for strategy in strategies {
        if let Some(existing) = normalized
            .iter_mut()
            .find(|existing| existing.name == strategy.name && existing.tool == strategy.tool)
        {
            *existing = strategy;
        } else {
            normalized.push(strategy);
        }
    }
    normalized
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn path_is_under(path: &str, directory: &str) -> bool {
    path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn resolve_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn max_time(left: Option<i64>, right: Option<i64>) -> Option<i64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}

fn age_days(now: SystemTime, unix: i64) -> Option<u64> {
    let then = UNIX_EPOCH.checked_add(Duration::from_secs(unix.try_into().ok()?))?;
    // A file written while the scan is running (or under clock skew) can
    // carry an mtime newer than the captured `now`. That is the most
    // recent activity possible, not an error: treat it as age zero rather
    // than letting duration_since fail and the entry read as "no activity".
    let duration = now.duration_since(then).unwrap_or(Duration::ZERO);
    Some(duration.as_secs() / 86_400)
}

fn format_unix_time(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| unix.to_string())
}

fn format_unix_seconds(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .map(format_unix_time)
        .unwrap_or_else(|| unix.to_string())
}

fn format_system_time(time: SystemTime) -> String {
    system_time_to_unix(time)
        .map(format_unix_time)
        .unwrap_or_else(|| "unknown-time".to_string())
}

fn system_time_to_unix(time: SystemTime) -> Option<i64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| duration.as_secs().try_into().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use tempfile::TempDir;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn init_repo() -> Result<(TempDir, PathBuf)> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        fs::create_dir(&repo)?;
        git_output(&repo, ["init"])?;
        git_output(&repo, ["config", "user.email", "test@example.com"])?;
        git_output(&repo, ["config", "user.name", "Test User"])?;
        fs::write(
            repo.join(".gitignore"),
            "node_modules\n.next\n.turbo\ntarget\n",
        )?;
        fs::write(repo.join("README.md"), "hello\n")?;
        git_output(&repo, ["add", "."])?;
        commit_with_date(&repo, "initial", "2025-01-01T00:00:00Z")?;
        Ok((temp, repo))
    }

    #[test]
    fn serial_repository_triage_preserves_good_reports_when_one_repository_fails() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let missing = repo
            .parent()
            .context("fixture repo has no parent")?
            .join("missing");
        let roots = vec![repo.clone(), missing.clone()];

        let (report, errors) = triage_repositories_serial_with_errors(
            &roots,
            &[repo.clone(), missing.clone()],
            TriageOptions {
                stale_days: DEFAULT_STALE_DAYS,
                generated_days: DEFAULT_GENERATED_DAYS,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;

        assert_eq!(report.roots, roots);
        assert_eq!(report.repositories.len(), 1);
        assert_eq!(report.repositories[0].repo_root, repo.canonicalize()?);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, missing);
        assert!(!errors[0].1.is_empty());
        Ok(())
    }

    #[test]
    fn scoped_repository_triage_keeps_only_worktrees_under_requested_roots() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let linked = temp.path().join("requested/linked");
        fs::create_dir_all(linked.parent().context("linked fixture has no parent")?)?;
        add_worktree(&repo, &linked, "scoped-linked")?;
        fs::create_dir_all(repo.join("target"))?;
        fs::create_dir_all(linked.join("target"))?;
        fs::write(repo.join("target/primary-artifact"), "fixture")?;
        fs::write(linked.join("target/linked-artifact"), "fixture")?;
        let canonical_linked = fs::canonicalize(&linked)?;
        let roots = vec![canonical_linked.clone()];

        let report = triage_with_protections_in_roots(
            Some(&repo),
            TriageOptions {
                stale_days: DEFAULT_STALE_DAYS,
                generated_days: DEFAULT_GENERATED_DAYS,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
            Some(&roots),
            true,
        )?;

        assert_eq!(report.worktrees.len(), 1);
        assert_eq!(report.worktrees[0].path, canonical_linked);
        assert!(report
            .generated_dirs
            .iter()
            .all(|generated| generated.worktree_path == canonical_linked));
        assert!(report
            .generated_dirs
            .iter()
            .any(|generated| generated.name == "target"));
        Ok(())
    }

    #[test]
    fn collector_ownership_probe_marks_generated_root_when_worktree_is_owned() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("target"))?;
        fs::write(repo.join("target/artifact"), "fixture")?;
        let context = repo_context(Some(&repo))?;
        let worktrees = inspect_worktrees(&context, now())?;
        let snapshot = OpenHandleSnapshot::Available(HashSet::from([context
            .current_worktree
            .join("README.md")]));

        let generated = scan_generated_dirs(
            &worktrees,
            &GeneratedDirConfig::default(),
            &[],
            GeneratedScanPolicy {
                generated_days: DEFAULT_GENERATED_DAYS,
                generated_activity_only: true,
                check_in_use: true,
                check_worktree_in_use: true,
                open_handle_snapshot: Some(&snapshot),
                now: now(),
                pressure: None,
            },
        )?;
        let target = generated
            .iter()
            .find(|generated| generated.name == "target")
            .context("missing target decision")?;

        assert!(!target.in_use);
        assert!(target.worktree_in_use);
        assert!(target.ownership_evidence_complete);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn repo_context_canonicalizes_a_symlinked_git_common_dir() -> Result<()> {
        use std::os::unix::fs::symlink;

        let (temp, repo) = init_repo()?;
        let common = temp.path().join("git-common");
        fs::rename(repo.join(".git"), &common)?;
        symlink(&common, repo.join(".git"))?;

        let context = repo_context(Some(&repo))?;

        assert_eq!(context.git_common_dir, fs::canonicalize(common)?);
        Ok(())
    }

    #[test]
    fn ignored_path_probe_streams_output_larger_than_a_pipe() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::write(repo.join(".gitignore"), "ignored-*\n")?;
        let candidates = (0..20_000)
            .map(|index| {
                let relative = PathBuf::from(format!("ignored-{index:05}"));
                GeneratedCandidate {
                    path: repo.join(&relative),
                    relative,
                    name: "node_modules".to_string(),
                    action: GeneratedCandidateAction::Delete,
                }
            })
            .collect::<Vec<_>>();

        let ignored = git_ignored_paths(&repo, &candidates)?;

        assert_eq!(ignored.len(), candidates.len());
        assert!(ignored.contains("ignored-00000"));
        assert!(ignored.contains("ignored-19999"));
        Ok(())
    }

    fn commit_with_date(repo: &Path, message: &str, date: &str) -> Result<()> {
        let output = Command::new("git")
            .args(["commit", "-m", message])
            .env("GIT_AUTHOR_DATE", date)
            .env("GIT_COMMITTER_DATE", date)
            .current_dir(repo)
            .output()?;
        if !output.status.success() {
            bail!(
                "commit failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    fn add_worktree(repo: &Path, path: &Path, branch: &str) -> Result<()> {
        git_output(
            repo,
            [
                "worktree",
                "add",
                "-b",
                branch,
                path.to_str().context("non-utf8 path")?,
                "HEAD",
            ],
        )?;
        Ok(())
    }

    fn set_mtime(path: &Path, unix: i64) -> Result<()> {
        let time = UNIX_EPOCH + Duration::from_secs(u64::try_from(unix)?);
        let file = fs::File::options().read(true).open(path)?;
        file.set_modified(time)?;
        Ok(())
    }

    fn unix_days_before_now(days: u64) -> i64 {
        system_time_to_unix(now()).expect("test now fits in unix time") - (days * 86_400) as i64
    }

    fn create_stale_incremental_target(repo: &Path) -> Result<(PathBuf, PathBuf)> {
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"pressure-sweep-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        let target = repo.join("target");
        let profile = target.join("debug");
        let root = profile.join("incremental/fixture-old");
        let session = root.join("s-session-hash");
        fs::create_dir_all(&session)?;
        fs::write(profile.join(".cargo-lock"), "")?;
        let dep_graph = session.join("dep-graph.bin");
        fs::write(&dep_graph, "old")?;
        let stale = unix_days_before_now(20);
        for path in [&dep_graph, &session, &root] {
            set_mtime(path, stale)?;
        }
        let pressure_only = unix_days_before_now(0);
        for path in [
            profile.join("incremental"),
            profile.join(".cargo-lock"),
            profile,
            target.clone(),
        ] {
            set_mtime(&path, pressure_only)?;
        }
        Ok((target, dep_graph))
    }

    #[test]
    fn effective_days_prefers_later_overrides() {
        let config = GeneratedDirConfig::from_names(
            true,
            Vec::new(),
            Vec::new(),
            vec![(".next".to_string(), 10)],
            Vec::new(),
        );

        // Custom override shadows the build-cache default for .next.
        assert_eq!(config.effective_days(".next", 7), 10);
        // Build-cache defaults still apply to the other cache names.
        assert_eq!(config.effective_days(".turbo", 7), DEFAULT_BUILD_CACHE_DAYS);
        assert_eq!(config.effective_days("target", 7), DEFAULT_BUILD_CACHE_DAYS);
        // Installs fall through to the generic window.
        assert_eq!(config.effective_days("node_modules", 7), 7);
    }

    #[test]
    fn default_and_explicit_sweep_strategies_compose_by_tool() {
        let config = GeneratedDirConfig::from_names_with_default_sweeps(
            true,
            true,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![
                SweepStrategy {
                    name: "target".to_string(),
                    tool: SweepTool::RustcIncremental,
                    limit: SweepLimit::AgeDays { days: 7 },
                },
                SweepStrategy {
                    name: "target".to_string(),
                    tool: SweepTool::CargoSweep,
                    limit: SweepLimit::AgeDays { days: 30 },
                },
            ],
        );

        let target_sweeps = config.sweep_strategies("target");
        assert_eq!(target_sweeps.len(), 3);
        assert_eq!(
            target_sweeps
                .iter()
                .find(|strategy| strategy.tool == SweepTool::CargoProfileReset)
                .map(|strategy| &strategy.limit),
            Some(&SweepLimit::AgeDays {
                days: DEFAULT_CARGO_PROFILE_SWEEP_DAYS
            })
        );
        assert_eq!(
            target_sweeps
                .iter()
                .find(|strategy| strategy.tool == SweepTool::RustcIncremental)
                .map(|strategy| &strategy.limit),
            Some(&SweepLimit::AgeDays { days: 7 })
        );
        assert_eq!(
            target_sweeps
                .iter()
                .find(|strategy| strategy.tool == SweepTool::CargoSweep)
                .map(|strategy| &strategy.limit),
            Some(&SweepLimit::AgeDays { days: 30 })
        );

        let without_sweeps = GeneratedDirConfig::from_names_with_default_sweeps(
            true,
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert!(without_sweeps.sweep_strategies("target").is_empty());
        assert!(without_sweeps
            .delete_names
            .iter()
            .any(|name| name == "target"));

        let without_generated_defaults = GeneratedDirConfig::from_names_with_default_sweeps(
            false,
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert!(without_generated_defaults.delete_names.is_empty());
        assert!(without_generated_defaults.sweep_strategies.is_empty());
    }

    #[test]
    fn exact_sweep_paths_exclude_other_matching_generated_trees() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let selected = repo.join("target");
        let unrelated = repo.join("nested/target");
        fs::create_dir_all(selected.join("debug"))?;
        fs::create_dir_all(unrelated.join("debug"))?;
        fs::write(selected.join("debug/selected"), "selected")?;
        fs::write(unrelated.join("debug/unrelated"), "unrelated")?;

        let context = repo_context(Some(&repo))?;
        let worktree = inspect_worktrees(&context, now())?
            .into_iter()
            .find(|worktree| worktree.is_current)
            .context("missing current worktree")?;
        let selected = fs::canonicalize(selected)?;
        let config = GeneratedDirConfig::from_names_with_default_sweeps(
            false,
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![SweepStrategy {
                name: "target".to_string(),
                tool: SweepTool::RustcIncremental,
                limit: SweepLimit::AgeDays { days: 14 },
            }],
        )
        .with_sweep_paths(vec![selected.clone()]);

        let candidates = generated_candidates(&worktree, &config)?;
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| candidate.path.clone())
                .collect::<Vec<_>>(),
            vec![selected]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn exact_sweep_paths_match_symlinked_worktree_aliases() -> Result<()> {
        use std::os::unix::fs::symlink;

        let (temp, repo) = init_repo()?;
        let alias = temp.path().join("repo-alias");
        symlink(&repo, &alias)?;
        fs::create_dir_all(repo.join("target/debug"))?;
        fs::write(repo.join("target/debug/selected"), "selected")?;

        let canonical_repo = fs::canonicalize(&repo)?;
        let worktree = inspect_worktree(
            RawWorktree {
                path: alias.clone(),
                ..RawWorktree::default()
            },
            &canonical_repo,
            now(),
        )?;
        assert_eq!(worktree.path, canonical_repo);

        let selected_alias = alias.join("target");
        let selected = fs::canonicalize(repo.join("target"))?;
        let config = GeneratedDirConfig::from_names_with_default_sweeps(
            false,
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![SweepStrategy {
                name: "target".to_string(),
                tool: SweepTool::RustcIncremental,
                limit: SweepLimit::AgeDays { days: 14 },
            }],
        )
        .with_sweep_paths(vec![selected_alias]);

        assert_eq!(config.sweep_paths, vec![selected.clone()]);
        let candidates = generated_candidates(&worktree, &config)?;
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| candidate.path.clone())
                .collect::<Vec<_>>(),
            vec![selected]
        );
        Ok(())
    }

    #[test]
    fn exact_sweep_paths_do_not_narrow_whole_tree_deletion_policy() {
        let selected = PathBuf::from("/repo/selected/target");
        let unrelated = PathBuf::from("/repo/unrelated/target");
        let config = GeneratedDirConfig::default().with_sweep_paths(vec![selected.clone()]);

        assert_eq!(
            config.candidate_action(&unrelated, "target"),
            Some(GeneratedCandidateAction::Delete)
        );
        assert!(config.sweep_strategies_for(&selected, "target").len() >= 2);
        assert!(config.sweep_strategies_for(&unrelated, "target").is_empty());
    }

    #[test]
    fn generated_candidates_skip_macos_app_bundle_internals() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::write(repo.join(".gitignore"), ".vscode-test/\nout/\ndemo.app/\n")?;
        git_output(&repo, ["add", ".gitignore"])?;
        git_output(&repo, ["commit", "-m", "Add gitignore rules"])?;

        // Ignored `.app` bundle with Info.plist must be skipped as an opaque boundary.
        fs::create_dir_all(repo.join(".vscode-test/TestApp.app/Contents/Resources/app/out"))?;
        fs::write(
            repo.join(".vscode-test/TestApp.app/Contents/Info.plist"),
            "<plist/>",
        )?;
        fs::write(
            repo.join(".vscode-test/TestApp.app/Contents/Resources/app/out/index.js"),
            "console.log('app');",
        )?;
        fs::create_dir_all(
            repo.join(".vscode-test/TestApp.app/Contents/Resources/app/node_modules/pkg/build"),
        )?;
        fs::write(
            repo.join(
                ".vscode-test/TestApp.app/Contents/Resources/app/node_modules/pkg/build/binding.node",
            ),
            "binary",
        )?;

        // Normal ignored `out/` and a `.app`-named dir without `Info.plist` — even when
        // `Contents` is a regular file — are still discovered rather than aborting traversal.
        fs::create_dir_all(repo.join("out"))?;
        fs::write(repo.join("out/bundle.js"), "console.log('out');")?;
        fs::create_dir_all(repo.join("demo.app/out"))?;
        fs::write(repo.join("demo.app/Contents"), "not a bundle directory")?;
        fs::write(repo.join("demo.app/out/file.js"), "console.log('demo');")?;

        // Untracked `.app` bundle with a direct `git ls-files` path inside it must also be skipped.
        fs::create_dir_all(repo.join("Embedded.app/Contents/Resources/app/out"))?;
        fs::write(repo.join("Embedded.app/Contents/Info.plist"), "<plist/>")?;
        fs::write(
            repo.join("Embedded.app/Contents/Resources/app/out/index.js"),
            "console.log('embedded');",
        )?;

        let canonical_repo = fs::canonicalize(&repo)?;
        let worktree = inspect_worktree(
            RawWorktree {
                path: canonical_repo.clone(),
                ..RawWorktree::default()
            },
            &canonical_repo,
            now(),
        )?;

        let config = GeneratedDirConfig::from_names(
            false,
            vec![
                "out".to_string(),
                "build".to_string(),
                "node_modules".to_string(),
            ],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        let candidates = generated_candidates(&worktree, &config)?;
        let relatives = candidates
            .iter()
            .map(|candidate| candidate.relative.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            relatives,
            vec![PathBuf::from("demo.app/out"), PathBuf::from("out")]
        );
        Ok(())
    }

    #[test]
    fn repository_discovery_stops_at_repo_boundaries_and_deduplicates_worktrees() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let worktrees_dir = temp.path().join("repo.worktrees");
        fs::create_dir(&worktrees_dir)?;
        let linked = worktrees_dir.join("feature");
        add_worktree(&repo, &linked, "discovery-feature")?;

        let nested = repo.join("vendor/nested-repository");
        fs::create_dir_all(&nested)?;
        git_output(&nested, ["init"])?;

        let other = temp.path().join("other");
        fs::create_dir(&other)?;
        git_output(&other, ["init"])?;

        let backup = temp.path().join("old.materialized-backup-20260709");
        fs::create_dir(&backup)?;
        git_output(&backup, ["init"])?;

        let repositories = discover_repositories(&[temp.path().to_path_buf()])?;
        assert_eq!(
            repositories,
            vec![fs::canonicalize(&other)?, fs::canonicalize(&repo)?]
        );

        let linked_only = discover_repositories(&[linked])?;
        assert_eq!(linked_only, vec![fs::canonicalize(repo)?]);
        Ok(())
    }

    #[test]
    fn repository_discovery_uses_a_worktree_for_bare_common_repositories() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let bare = temp.path().join("repo.git");
        let stale = temp.path().join("aaa-stale-worktree");
        let linked = temp.path().join("zzz-valid-worktree");
        let clone = Command::new("git")
            .arg("clone")
            .arg("--bare")
            .arg(&repo)
            .arg(&bare)
            .output()?;
        if !clone.status.success() {
            bail!(
                "bare clone failed: {}",
                String::from_utf8_lossy(&clone.stderr).trim()
            );
        }
        git_output(
            &bare,
            [
                "worktree",
                "add",
                stale.to_str().context("non-utf8 stale worktree path")?,
            ],
        )?;
        fs::remove_dir_all(&stale)?;
        git_output(
            &bare,
            [
                "worktree",
                "add",
                linked.to_str().context("non-utf8 worktree path")?,
            ],
        )?;

        let repositories = discover_repositories(std::slice::from_ref(&linked))?;
        assert_eq!(repositories, vec![fs::canonicalize(&linked)?]);

        let report = triage(
            Some(&linked),
            TriageOptions {
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;
        assert!(report.worktrees.iter().any(|worktree| worktree.is_current));
        assert!(report
            .worktrees
            .iter()
            .any(|worktree| worktree.prunable.is_some()));
        Ok(())
    }

    #[test]
    fn default_incremental_and_profile_sweeps_activate_in_manifest() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        let profile = repo.join("target/debug");
        let root = profile.join("incremental/fixture-old");
        let session = root.join("s-session-hash");
        fs::create_dir_all(&session)?;
        let profile_lock = profile.join(".cargo-lock");
        fs::write(&profile_lock, "")?;
        let dep_graph = session.join("dep-graph.bin");
        fs::write(&dep_graph, "old")?;
        let old = unix_days_before_now(20);
        set_mtime(&dep_graph, old)?;
        set_mtime(&session, old)?;
        set_mtime(&root, old)?;
        set_mtime(&profile_lock, old)?;
        set_mtime(&profile.join("incremental"), old)?;
        set_mtime(&profile, old)?;

        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;

        let expected_target = fs::canonicalize(repo.join("target"))?;
        let target = run
            .manifest
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_target)
            .context("missing target decision")?;
        assert_eq!(target.action, GeneratedDirAction::Sweep);
        let sweep = target
            .sweeps
            .iter()
            .find(|sweep| sweep.tool == SweepTool::RustcIncremental)
            .context("missing default incremental sweep")?;
        assert_eq!(
            sweep.limit,
            SweepLimit::AgeDays {
                days: DEFAULT_INCREMENTAL_SWEEP_DAYS
            }
        );
        assert!(sweep
            .candidates
            .iter()
            .any(|candidate| candidate.action == SweepCandidateAction::Delete));
        let profile_sweep = target
            .sweeps
            .iter()
            .find(|sweep| sweep.tool == SweepTool::CargoProfileReset)
            .context("missing default Cargo profile sweep")?;
        assert_eq!(
            profile_sweep.limit,
            SweepLimit::AgeDays {
                days: DEFAULT_CARGO_PROFILE_SWEEP_DAYS
            }
        );
        assert!(profile_sweep
            .profile_candidates
            .iter()
            .any(|candidate| candidate.action == SweepCandidateAction::Delete));

        let json = serde_json::to_value(&run.manifest)?;
        assert_eq!(json["manifest_version"], MANIFEST_VERSION);
        assert!(json["generated_dirs"][0].get("sweeps").is_some());
        assert!(json["generated_dirs"][0].get("sweep_tool").is_none());
        assert!(json["generated_dirs"][0].get("sweep_days").is_none());

        let explicit_only = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::from_names_with_default_sweeps(
                    false,
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    vec![SweepStrategy {
                        name: "target".to_string(),
                        tool: SweepTool::RustcIncremental,
                        limit: SweepLimit::AgeDays { days: 14 },
                    }],
                ),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let target = explicit_only
            .manifest
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_target)
            .context("explicit sweep did not discover target")?;
        assert_eq!(target.action, GeneratedDirAction::Sweep);
        assert!(explicit_only.manifest.generated_delete_names.is_empty());
        Ok(())
    }

    #[test]
    fn profile_sweep_planning_preserves_owned_cross_target_profiles() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        let target = repo.join("target");
        let profile = target.join("aarch64-unknown-linux-musl/debug");
        fs::create_dir_all(profile.join("deps"))?;
        let lock = profile.join(".cargo-lock");
        let artifact = profile.join("deps/libfixture.rlib");
        fs::write(&lock, "")?;
        fs::write(&artifact, "old")?;
        let old = unix_days_before_now(20);
        set_mtime(&artifact, old)?;
        set_mtime(profile.join("deps").as_path(), old)?;
        set_mtime(&lock, old)?;
        set_mtime(&profile, old)?;
        let strategy = SweepStrategy {
            name: "target".to_string(),
            tool: SweepTool::CargoProfileReset,
            limit: SweepLimit::AgeDays { days: 7 },
        };
        let snapshot = OpenHandleSnapshot::Available(HashSet::from([fs::canonicalize(&artifact)?]));

        let sweeps = plan_sweep_decisions(&target, &repo, vec![&strategy], now(), Some(&snapshot))?;
        let candidate = sweeps[0]
            .profile_candidates
            .iter()
            .find(|candidate| candidate.path == fs::canonicalize(&profile).unwrap())
            .context("missing cross-target profile")?;
        assert_eq!(candidate.action, SweepCandidateAction::Keep);
        assert!(candidate.reason.contains("ownership evidence"));
        assert!(sweeps[0].reason.contains("0 stale owner-free profiles"));
        Ok(())
    }

    #[test]
    fn profile_sweep_planning_shares_one_ownership_snapshot_across_worktrees() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        git_output(&repo, ["add", "."])?;
        commit_with_date(&repo, "add Cargo fixture", "2025-01-02T00:00:00Z")?;
        let linked = repo.with_file_name("linked-profile-fixture");
        add_worktree(&repo, &linked, "linked-profile-fixture")?;
        for worktree in [&repo, &linked] {
            let profile = worktree.join("target/debug");
            fs::create_dir_all(profile.join("deps"))?;
            fs::write(profile.join(".cargo-lock"), "")?;
            let artifact = profile.join("deps/libfixture.rlib");
            fs::write(&artifact, "active")?;
            set_mtime(&artifact, 1_800_000_000)?;
        }
        let context = repo_context(Some(&repo))?;
        let worktrees = inspect_worktrees(&context, now())?;
        let capture_calls = Cell::new(0);

        let generated = scan_generated_dirs_with_snapshot_capture(
            &worktrees,
            &GeneratedDirConfig::default(),
            &[],
            GeneratedScanPolicy {
                generated_days: DEFAULT_GENERATED_DAYS,
                generated_activity_only: true,
                check_in_use: false,
                check_worktree_in_use: false,
                open_handle_snapshot: None,
                now: now(),
                pressure: None,
            },
            || {
                capture_calls.set(capture_calls.get() + 1);
                OpenHandleSnapshot::Available(HashSet::new())
            },
        )?;

        assert_eq!(capture_calls.get(), 1);
        assert_eq!(
            generated
                .iter()
                .flat_map(|decision| &decision.sweeps)
                .filter(|sweep| sweep.tool == SweepTool::CargoProfileReset)
                .count(),
            2
        );
        Ok(())
    }

    #[test]
    fn deep_activity_in_generated_dir_prevents_deletion() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("deep-activity");
        add_worktree(&repo, &worktree, "deep-activity-branch")?;
        fs::create_dir_all(worktree.join("node_modules/pkg/dist/chunks/deep"))?;
        fs::write(
            worktree.join("node_modules/pkg/dist/chunks/deep/index.js"),
            "module.exports = 1\n",
        )?;
        let expected = fs::canonicalize(worktree.join("node_modules"))?;

        // The directory itself looks ancient, but a deeply nested file
        // (five levels below the candidate, like webpack's
        // .next/cache/webpack/client-development/N.pack rewrites) was
        // written recently — as during a live build. Rewriting an existing
        // file updates no ancestor mtimes, so only deep sampling sees it.
        // Age every ancestor explicitly to prove the deep file alone keeps
        // the directory alive.
        set_mtime(&worktree.join("node_modules"), unix_days_before_now(400))?;
        set_mtime(
            &worktree.join("node_modules/pkg"),
            unix_days_before_now(400),
        )?;
        set_mtime(
            &worktree.join("node_modules/pkg/dist"),
            unix_days_before_now(400),
        )?;
        set_mtime(
            &worktree.join("node_modules/pkg/dist/chunks"),
            unix_days_before_now(400),
        )?;
        set_mtime(
            &worktree.join("node_modules/pkg/dist/chunks/deep"),
            unix_days_before_now(400),
        )?;
        set_mtime(
            &worktree.join("node_modules/pkg/dist/chunks/deep/index.js"),
            unix_days_before_now(1),
        )?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::from_names(
                    false,
                    vec!["node_modules".to_string()],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                now: now(),
            },
        )?;

        let dir = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected)
            .context("missing node_modules entry")?;

        assert_eq!(dir.action, GeneratedDirAction::Skip);
        Ok(())
    }

    #[test]
    fn active_dirs_with_sweep_strategy_are_swept_not_skipped() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("sweepable");
        add_worktree(&repo, &worktree, "sweepable-branch")?;
        fs::create_dir_all(worktree.join("target/debug"))?;
        fs::write(worktree.join("target/debug/binary"), "bits\n")?;
        let expected = fs::canonicalize(worktree.join("target"))?;

        // Recent activity: without a sweep strategy this would be a skip.
        set_mtime(
            &worktree.join("target/debug/binary"),
            unix_days_before_now(1),
        )?;

        let strategy = SweepStrategy {
            name: "target".to_string(),
            tool: SweepTool::CargoSweep,
            limit: SweepLimit::AgeDays { days: 3 },
        };

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::from_names(
                    false,
                    vec!["target".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec![strategy],
                ),
                now: now(),
            },
        )?;

        let dir = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected)
            .context("missing target entry")?;

        assert_eq!(dir.action, GeneratedDirAction::Sweep);
        let sweep = dir
            .sweeps
            .iter()
            .find(|sweep| sweep.tool == SweepTool::CargoSweep)
            .context("missing cargo-sweep plan")?;
        assert_eq!(sweep.limit, SweepLimit::AgeDays { days: 3 });

        // Stale dirs with a sweep strategy still prefer wholesale deletion.
        set_mtime(
            &worktree.join("target/debug/binary"),
            unix_days_before_now(400),
        )?;
        set_mtime(&worktree.join("target/debug"), unix_days_before_now(400))?;
        set_mtime(&worktree.join("target"), unix_days_before_now(400))?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::from_names(
                    false,
                    vec!["target".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec![SweepStrategy {
                        name: "target".to_string(),
                        tool: SweepTool::CargoSweep,
                        limit: SweepLimit::AgeDays { days: 3 },
                    }],
                ),
                now: now(),
            },
        )?;

        let dir = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected)
            .context("missing target entry")?;

        assert_eq!(dir.action, GeneratedDirAction::Delete);
        Ok(())
    }

    #[test]
    fn cargo_sweep_uses_the_manifest_owner_for_nested_target_directories() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        fs::create_dir_all(repo.join(".cargo"))?;
        fs::write(
            repo.join(".cargo/config.toml"),
            "[build]\ntarget-dir = \"build/target\"\n",
        )?;
        fs::create_dir_all(repo.join("build/target/debug"))?;
        fs::write(repo.join("build/target/debug/binary"), "bits\n")?;
        set_mtime(
            &repo.join("build/target/debug/binary"),
            unix_days_before_now(1),
        )?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::from_names(
                    false,
                    vec!["target".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec![SweepStrategy {
                        name: "target".to_string(),
                        tool: SweepTool::CargoSweep,
                        limit: SweepLimit::AgeDays { days: 3 },
                    }],
                ),
                now: now(),
            },
        )?;

        let target = fs::canonicalize(repo.join("build/target"))?;
        let decision = report
            .generated_dirs
            .iter()
            .find(|decision| decision.path == target)
            .context("missing nested target decision")?;
        let sweep = decision
            .sweeps
            .iter()
            .find(|sweep| sweep.tool == SweepTool::CargoSweep)
            .context("missing cargo-sweep decision")?;
        assert_eq!(sweep.project_dir, Some(fs::canonicalize(repo)?));
        Ok(())
    }

    #[test]
    fn generated_dirs_under_collapsed_ignored_ancestors_are_discovered() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::write(repo.join(".gitignore"), "build/\n")?;
        fs::create_dir_all(repo.join("build/node_modules/pkg"))?;
        fs::write(
            repo.join("build/node_modules/pkg/index.js"),
            "module.exports = 1\n",
        )?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;

        let expected = fs::canonicalize(repo.join("build/node_modules"))?;
        let decision = report
            .generated_dirs
            .iter()
            .find(|decision| decision.path == expected)
            .context("missing node_modules below ignored build ancestor")?;
        assert_eq!(decision.action, GeneratedDirAction::Delete);
        Ok(())
    }

    #[test]
    fn empty_generated_policy_does_not_inspect_the_worktree() -> Result<()> {
        let temp = TempDir::new()?;
        let missing_worktree = temp.path().join("missing-worktree");
        let worktree = WorktreeInfo {
            path: missing_worktree,
            head: None,
            branch: None,
            detached: false,
            prunable: None,
            exists: false,
            is_current: false,
            dirty_count: None,
            status_sha256: None,
            upstream: None,
            ahead: None,
            behind: None,
            last_commit_unix: None,
            last_commit: None,
            activity_unix: None,
            activity_age_days: None,
        };
        let config = GeneratedDirConfig::from_names_with_default_sweeps(
            false,
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );

        assert!(generated_candidates(&worktree, &config)?.is_empty());
        Ok(())
    }

    #[test]
    fn generated_discovery_stops_at_nested_repository_boundaries() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::write(repo.join(".gitignore"), "build/\n")?;

        fs::create_dir_all(repo.join("build/node_modules/pkg"))?;
        fs::write(repo.join("build/node_modules/pkg/index.js"), "outer\n")?;

        let nested = repo.join("build/inner");
        fs::create_dir_all(nested.join("node_modules/pkg"))?;
        git_output(&nested, ["init"])?;
        fs::write(nested.join("node_modules/pkg/index.js"), "inner\n")?;

        let generated_repository = repo.join("build/vendor/node_modules");
        fs::create_dir_all(&generated_repository)?;
        git_output(&generated_repository, ["init"])?;
        fs::write(
            generated_repository.join("README.md"),
            "nested repository\n",
        )?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;

        let outer = fs::canonicalize(repo.join("build/node_modules"))?;
        let nested = fs::canonicalize(nested)?;
        let generated_repository = fs::canonicalize(generated_repository)?;
        assert!(report
            .generated_dirs
            .iter()
            .any(|decision| decision.path == outer));
        assert!(report
            .generated_dirs
            .iter()
            .all(|decision| !decision.path.starts_with(&nested)));
        assert!(report
            .generated_dirs
            .iter()
            .all(|decision| !decision.path.starts_with(&generated_repository)));
        Ok(())
    }

    #[test]
    fn direct_generated_matches_skip_nested_repository_roots() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::write(repo.join(".gitignore"), "node_modules/\n")?;
        let nested = repo.join("node_modules");
        fs::create_dir_all(&nested)?;
        git_output(&nested, ["init"])?;
        fs::write(nested.join("README.md"), "nested repository\n")?;
        let nested = fs::canonicalize(nested)?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;

        assert!(report
            .generated_dirs
            .iter()
            .all(|decision| !decision.path.starts_with(&nested)));
        Ok(())
    }

    #[test]
    fn scheduled_target_deletion_waits_for_cargo_profile_locks() -> Result<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        let profile = repo.join("target/debug");
        fs::create_dir_all(&profile)?;
        fs::write(profile.join("artifact"), "stale")?;
        let lock_path = profile.join(".cargo-lock");
        fs::write(&lock_path, "")?;
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)?;
        held.lock()?;

        let decision = GeneratedDirDecision {
            path: fs::canonicalize(repo.join("target"))?,
            worktree_path: fs::canonicalize(&repo)?,
            name: "target".to_string(),
            has_tracked_files: false,
            mtime: None,
            mtime_unix: None,
            mtime_nanos: None,
            effective_days: 3,
            in_use: false,
            ownership_evidence_complete: false,
            worktree_in_use: false,
            owner_free_pressure: false,
            protection: None,
            cleanup_class: CleanupClass::Routine,
            identity: None,
            measurement: None,
            source_dirty_count_without_candidate: None,
            source_status_sha256_without_candidate: None,
            sweeps: Vec::new(),
            action: GeneratedDirAction::Delete,
            reason: "stale target".to_string(),
        };

        let error = remove_generated_directory_with_timing(
            &decision,
            Some(Duration::from_millis(20)),
            None,
            || Ok(None),
        )
        .expect_err("contended target deletion should time out");
        assert!(is_cargo_lock_timeout(&error));
        assert!(decision.path.exists());

        held.unlock()?;
        assert_eq!(
            remove_generated_directory_with_timing(
                &decision,
                Some(Duration::from_secs(1)),
                None,
                || Ok(None),
            )?,
            GeneratedRemoval::Removed
        );
        assert!(!decision.path.exists());
        Ok(())
    }

    #[test]
    fn scheduled_target_deletion_keeps_uncoordinated_targets() -> Result<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        let target = repo.join("target");
        fs::create_dir_all(&target)?;
        fs::write(target.join("artifact"), "stale")?;
        let decision = GeneratedDirDecision {
            path: fs::canonicalize(target)?,
            worktree_path: fs::canonicalize(repo)?,
            name: "target".to_string(),
            has_tracked_files: false,
            mtime: None,
            mtime_unix: None,
            mtime_nanos: None,
            effective_days: 3,
            in_use: false,
            ownership_evidence_complete: false,
            worktree_in_use: false,
            owner_free_pressure: false,
            protection: None,
            cleanup_class: CleanupClass::Routine,
            identity: None,
            measurement: None,
            source_dirty_count_without_candidate: None,
            source_status_sha256_without_candidate: None,
            sweeps: Vec::new(),
            action: GeneratedDirAction::Delete,
            reason: "stale target".to_string(),
        };

        assert_eq!(
            remove_generated_directory_with_timing(
                &decision,
                Some(Duration::from_millis(20)),
                None,
                || Ok(None),
            )?,
            GeneratedRemoval::Kept("it has no Cargo profile locks to coordinate".to_string())
        );
        assert!(decision.path.exists());

        // The same directory is deletable by a run that does not coordinate
        // with Cargo; only the coordinating run needs the locks.
        assert_eq!(
            remove_generated_directory_with_timing(&decision, None, None, || Ok(None))?,
            GeneratedRemoval::Removed
        );
        assert_eq!(
            remove_generated_directory_with_timing(&decision, None, None, || Ok(None))?,
            GeneratedRemoval::Absent
        );
        Ok(())
    }

    #[test]
    fn candidate_timing_keeps_failed_revalidation_out_of_deletion_time() -> Result<()> {
        let temp = TempDir::new()?;
        let worktree = temp.path().join("repo");
        let generated = worktree.join("node_modules");
        fs::create_dir_all(&generated)?;
        fs::write(generated.join("artifact"), "stale")?;
        let decision = GeneratedDirDecision {
            path: fs::canonicalize(generated)?,
            worktree_path: fs::canonicalize(worktree)?,
            name: "node_modules".to_string(),
            has_tracked_files: false,
            mtime: None,
            mtime_unix: None,
            mtime_nanos: None,
            effective_days: 1,
            in_use: false,
            ownership_evidence_complete: true,
            worktree_in_use: false,
            owner_free_pressure: true,
            protection: None,
            cleanup_class: CleanupClass::Pressure,
            identity: None,
            measurement: None,
            source_dirty_count_without_candidate: None,
            source_status_sha256_without_candidate: None,
            sweeps: Vec::new(),
            action: GeneratedDirAction::Delete,
            reason: "pressure fixture".to_string(),
        };
        let timing = CandidateExecutionTiming::default();
        let removal =
            remove_generated_directory_with_timing(&decision, None, Some(&timing), || {
                std::thread::sleep(Duration::from_millis(5));
                Ok(Some("fixture revalidation failed".to_string()))
            })?;
        assert_eq!(
            removal,
            GeneratedRemoval::Kept("fixture revalidation failed".to_string())
        );
        assert!(decision.path.exists());
        assert!(timing.revalidation_millis.get() >= 5);
        assert_eq!(timing.deletion_millis.get(), 0);
        Ok(())
    }

    #[test]
    fn build_caches_use_tighter_default_window() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("class-windows");
        add_worktree(&repo, &worktree, "class-windows-branch")?;
        fs::create_dir_all(worktree.join(".next/cache"))?;
        fs::write(worktree.join(".next/cache/entry"), "cache\n")?;
        fs::create_dir_all(worktree.join("node_modules/pkg"))?;
        fs::write(
            worktree.join("node_modules/pkg/index.js"),
            "module.exports = 1\n",
        )?;
        let expected_next = fs::canonicalize(worktree.join(".next"))?;
        let expected_node_modules = fs::canonicalize(worktree.join("node_modules"))?;

        // Both trees were last touched 5 days ago: outside the 3-day
        // build-cache window, inside the 7-day install window.
        let five_days_ago = unix_days_before_now(5);
        for relative in [
            ".next/cache/entry",
            ".next/cache",
            ".next",
            "node_modules/pkg/index.js",
            "node_modules/pkg",
            "node_modules",
        ] {
            set_mtime(&worktree.join(relative), five_days_ago)?;
        }

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;

        let next = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_next)
            .context("missing .next entry")?;
        let node_modules = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_node_modules)
            .context("missing node_modules entry")?;

        assert_eq!(next.action, GeneratedDirAction::Delete);
        assert_eq!(next.effective_days, DEFAULT_BUILD_CACHE_DAYS);
        assert_eq!(node_modules.action, GeneratedDirAction::Skip);
        assert_eq!(node_modules.effective_days, 7);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn global_lsof_snapshot_preserves_non_utf8_paths() {
        use std::os::unix::ffi::OsStringExt;

        let mut output = b"p1\0n/tmp/cache-".to_vec();
        output.push(0xff);
        output.extend_from_slice(b"/held\0");
        let expected = PathBuf::from(std::ffi::OsString::from_vec(
            b"/tmp/cache-\xff/held".to_vec(),
        ));

        assert_eq!(
            parse_lsof_snapshot_paths(&output),
            HashSet::from([expected])
        );
    }

    #[cfg(unix)]
    #[test]
    fn global_lsof_snapshot_preserves_newlines_inside_paths() {
        let output = b"p1\0n/tmp/cache\nwith-newline/held\0\np2\0n/tmp/other\0";

        assert_eq!(
            parse_lsof_snapshot_paths(output),
            HashSet::from([
                PathBuf::from("/tmp/cache\nwith-newline/held"),
                PathBuf::from("/tmp/other")
            ])
        );
    }

    #[cfg(unix)]
    #[test]
    fn detailed_lsof_snapshot_preserves_process_and_evidence_kind() {
        let output = b"p42\0ccargo\0fcwd\0n/tmp/worktree\0fmem\0n/tmp/worktree/target/debug/tool\0";
        let observations = match_process_ownership(
            &[PathBuf::from("/tmp/worktree/target")],
            parse_lsof_process_ownership(output),
        );

        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].pid, Some(42));
        assert_eq!(observations[0].command.as_deref(), Some("cargo"));
        assert_eq!(
            observations[0].evidence_kind,
            ProcessOwnershipEvidenceKind::MappedFile
        );
        assert_eq!(
            observations[0].observed_path,
            PathBuf::from("/tmp/worktree/target/debug/tool")
        );
        assert_eq!(
            observations[0].matched_path,
            PathBuf::from("/tmp/worktree/target")
        );
    }

    #[cfg(unix)]
    #[test]
    fn required_helper_backend_never_falls_back() {
        let automatic_calls = Cell::new(0);
        let helper_calls = Cell::new(0);
        let global_calls = Cell::new(0);
        let capture = resolve_macos_backend(
            MacosOwnershipBackend::PrivilegedHelper,
            || {
                automatic_calls.set(automatic_calls.get() + 1);
                unreachable!("required helper mode must not use automatic ownership")
            },
            || {
                helper_calls.set(helper_calls.get() + 1);
                RawOwnershipCapture {
                    backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND,
                    protocol_version: Some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION),
                    helper_build_sha256: None,
                    complete: false,
                    error: Some("helper unavailable".to_string()),
                    observations: Vec::new(),
                }
            },
            || {
                global_calls.set(global_calls.get() + 1);
                unreachable!("required helper mode must not use global lsof")
            },
        );

        assert_eq!(
            capture.backend,
            ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND
        );
        assert!(!capture.complete);
        assert_eq!(automatic_calls.get(), 0);
        assert_eq!(helper_calls.get(), 1);
        assert_eq!(global_calls.get(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn helper_observations_preserve_paths_and_evidence_kinds() -> Result<()> {
        use ownership_protocol::{OwnershipObservation, OwnershipPathKind, WirePath};

        let root = PathBuf::from("/tmp/repo/target");
        let observed = root.join("debug/deps/libfixture.dylib");
        let raw = helper_observations_to_raw(&[OwnershipObservation {
            pid: 42,
            kind: OwnershipPathKind::MappedFile,
            observed_path: WirePath::from_path(&observed),
            matched_root: WirePath::from_path(&root),
        }])?;

        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].pid, 42);
        assert_eq!(
            raw[0].evidence_kind,
            ProcessOwnershipEvidenceKind::MappedFile
        );
        assert_eq!(raw[0].observed_path, observed);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn helper_requests_are_batched_without_losing_complete_evidence() {
        use ownership_protocol::{
            OwnershipObservation, OwnershipPathKind, OwnershipResponse, WirePath,
        };

        let roots = (0..=ownership_protocol::MAX_REQUEST_ROOTS)
            .map(|index| PathBuf::from(format!("/allowed/root-{index}")))
            .collect::<Vec<_>>();
        let batch_sizes = RefCell::new(Vec::new());
        let calls = Cell::new(0);
        let capture = capture_privileged_helper_raw_with(
            Path::new("/unused/helper.sock"),
            &roots,
            |_, batch| {
                calls.set(calls.get() + 1);
                batch_sizes.borrow_mut().push(batch.len());
                let observed = batch[0].join("artifact");
                Ok(OwnershipResponse {
                    protocol_version: ownership_protocol::OWNERSHIP_PROTOCOL_VERSION,
                    request_id: calls.get(),
                    backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND.to_string(),
                    helper_build_sha256: Some(
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                            .to_string(),
                    ),
                    complete: true,
                    error: None,
                    observations: vec![OwnershipObservation {
                        pid: u32::try_from(calls.get()).unwrap(),
                        kind: OwnershipPathKind::OpenFile,
                        observed_path: WirePath::from_path(&observed),
                        matched_root: WirePath::from_path(&batch[0]),
                    }],
                    service: None,
                })
            },
        );

        assert!(capture.complete);
        assert_eq!(
            *batch_sizes.borrow(),
            vec![ownership_protocol::MAX_REQUEST_ROOTS, 1]
        );
        assert_eq!(
            capture.protocol_version,
            Some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION)
        );
        assert_eq!(
            capture
                .observations
                .iter()
                .map(|observation| observation.observed_path.clone())
                .collect::<Vec<_>>(),
            vec![roots[0].join("artifact"), roots[2048].join("artifact")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn one_incomplete_helper_batch_rejects_the_whole_epoch() {
        use ownership_protocol::OwnershipResponse;

        let roots = (0..=ownership_protocol::MAX_REQUEST_ROOTS)
            .map(|index| PathBuf::from(format!("/allowed/root-{index}")))
            .collect::<Vec<_>>();
        let calls = Cell::new(0);
        let capture =
            capture_privileged_helper_raw_with(Path::new("/unused/helper.sock"), &roots, |_, _| {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    return Ok(OwnershipResponse::refusal(2, "fixture incomplete"));
                }
                Ok(OwnershipResponse {
                    protocol_version: ownership_protocol::OWNERSHIP_PROTOCOL_VERSION,
                    request_id: 1,
                    backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND.to_string(),
                    helper_build_sha256: Some(
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                            .to_string(),
                    ),
                    complete: true,
                    error: None,
                    observations: Vec::new(),
                    service: None,
                })
            });

        assert_eq!(calls.get(), 2);
        assert!(!capture.complete);
        assert!(capture.observations.is_empty());
        assert!(capture.error.as_deref().is_some_and(|error| {
            error.contains("batch 2/2") && error.contains("fixture incomplete")
        }));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn targeted_pid_fallback_merges_complete_native_evidence() {
        let targeted_calls = Cell::new(0);
        let global_calls = Cell::new(0);
        let capture = resolve_macos_ownership_capture(
            MacosNativeCapture::Complete(macos_open_handles::Capture {
                observations: vec![macos_open_handles::ProcessPathEvidence {
                    pid: 41,
                    path: PathBuf::from("/native/held"),
                    kind: macos_open_handles::ProcessPathKind::OpenFile,
                }],
                permission_denied_pids: vec![42],
            }),
            |pids| {
                targeted_calls.set(targeted_calls.get() + 1);
                assert_eq!(pids, &[42]);
                Ok(vec![RawProcessOwnershipObservation {
                    pid: 42,
                    command: Some("restricted".to_string()),
                    evidence_kind: ProcessOwnershipEvidenceKind::MappedFile,
                    observed_path: PathBuf::from("/targeted/mapped"),
                }])
            },
            |_| {
                global_calls.set(global_calls.get() + 1);
                unreachable!("complete targeted evidence must avoid global lsof")
            },
        );

        assert_eq!(capture.backend, "macos_libproc+lsof_pid");
        assert!(capture.complete);
        assert_eq!(capture.error, None);
        assert_eq!(capture.observations.len(), 2);
        assert_eq!(targeted_calls.get(), 1);
        assert_eq!(global_calls.get(), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn targeted_pid_failure_uses_one_global_fallback() {
        let global_calls = Cell::new(0);
        let capture = resolve_macos_ownership_capture(
            MacosNativeCapture::Complete(macos_open_handles::Capture {
                observations: vec![macos_open_handles::ProcessPathEvidence {
                    pid: 41,
                    path: PathBuf::from("/native/held"),
                    kind: macos_open_handles::ProcessPathKind::OpenFile,
                }],
                permission_denied_pids: vec![42, 43],
            }),
            |pids| {
                assert_eq!(pids, &[42, 43]);
                Err(io::Error::other("targeted output was incomplete"))
            },
            |prior| {
                global_calls.set(global_calls.get() + 1);
                assert!(prior.contains("targeted output was incomplete"));
                RawOwnershipCapture {
                    backend: "lsof_global",
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: Some(prior),
                    observations: vec![RawProcessOwnershipObservation {
                        pid: 43,
                        command: Some("global".to_string()),
                        evidence_kind: ProcessOwnershipEvidenceKind::ProcessCwd,
                        observed_path: PathBuf::from("/global/cwd"),
                    }],
                }
            },
        );

        assert_eq!(capture.backend, "lsof_global");
        assert!(capture.complete);
        assert_eq!(capture.observations.len(), 1);
        assert_eq!(global_calls.get(), 1);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn incomplete_global_fallback_rejects_the_snapshot() {
        let capture = resolve_macos_ownership_capture(
            MacosNativeCapture::Complete(macos_open_handles::Capture {
                observations: Vec::new(),
                permission_denied_pids: vec![42],
            }),
            |_| Err(io::Error::other("targeted output was incomplete")),
            |prior| RawOwnershipCapture {
                backend: "lsof_global",
                protocol_version: None,
                helper_build_sha256: None,
                complete: false,
                error: Some(format!("{prior}; global output was incomplete")),
                observations: Vec::new(),
            },
        );

        assert_eq!(capture.backend, "lsof_global");
        assert!(!capture.complete);
        assert!(capture
            .error
            .as_deref()
            .is_some_and(|error| error.contains("global output was incomplete")));
        assert!(capture.observations.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_resource_limit_fails_closed_without_lsof() {
        let targeted_calls = Cell::new(0);
        let global_calls = Cell::new(0);
        let capture = resolve_macos_ownership_capture(
            MacosNativeCapture::ResourceLimit("native budget exhausted".to_string()),
            |_| {
                targeted_calls.set(targeted_calls.get() + 1);
                Ok(Vec::new())
            },
            |_| {
                global_calls.set(global_calls.get() + 1);
                unreachable!("resource exhaustion must not cascade into another scan")
            },
        );

        assert_eq!(capture.backend, "macos_libproc");
        assert!(!capture.complete);
        assert_eq!(targeted_calls.get(), 0);
        assert_eq!(global_calls.get(), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn malformed_native_capture_preserves_global_fallback() {
        let targeted_calls = Cell::new(0);
        let global_calls = Cell::new(0);
        let capture = resolve_macos_ownership_capture(
            MacosNativeCapture::Failed("malformed native payload".to_string()),
            |_| {
                targeted_calls.set(targeted_calls.get() + 1);
                Ok(Vec::new())
            },
            |prior| {
                global_calls.set(global_calls.get() + 1);
                assert!(prior.contains("malformed native payload"));
                RawOwnershipCapture {
                    backend: "lsof_global",
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: Some(prior),
                    observations: Vec::new(),
                }
            },
        );

        assert_eq!(capture.backend, "lsof_global");
        assert!(capture.complete);
        assert_eq!(targeted_calls.get(), 0);
        assert_eq!(global_calls.get(), 1);
    }

    #[test]
    fn empty_open_handle_candidate_set_is_complete_without_a_snapshot() {
        let (open, complete) = open_handle_evidence_for_paths(&[]);

        assert!(open.is_empty());
        assert!(complete);
    }

    #[cfg(unix)]
    #[test]
    fn open_handle_snapshot_matches_descendants_without_string_prefix_aliases() {
        let candidate = PathBuf::from("/tmp/worktree-gc-cache");
        let sibling = PathBuf::from("/tmp/worktree-gc-cache-other");
        let snapshot = OpenHandleSnapshot::Available(HashSet::from([
            candidate.join("deep/held.lock"),
            PathBuf::from("/tmp/worktree-gc-cache-otherish/file"),
        ]));
        let candidates = [candidate.clone(), sibling.clone()];

        let open = dirs_with_open_handles(candidates.iter().map(PathBuf::as_path), Some(&snapshot));

        assert_eq!(open, HashSet::from([candidate]));
    }

    #[cfg(unix)]
    #[test]
    fn missing_shared_snapshot_captures_recursive_descendant_evidence() {
        let candidate = PathBuf::from("/tmp/worktree-gc-profile");
        let descendant = candidate.join("deps/libactive.rlib");
        let capture_calls = Cell::new(0);

        let open = dirs_with_open_handles_using(std::iter::once(candidate.as_path()), None, || {
            capture_calls.set(capture_calls.get() + 1);
            OpenHandleSnapshot::Available(HashSet::from([descendant]))
        });

        assert_eq!(capture_calls.get(), 1);
        assert_eq!(open, HashSet::from([candidate]));
    }

    #[cfg(unix)]
    #[test]
    fn indeterminate_open_handle_snapshot_protects_every_candidate() {
        let candidates = [
            PathBuf::from("/tmp/worktree-gc-first"),
            PathBuf::from("/tmp/worktree-gc-second"),
        ];
        let snapshot = OpenHandleSnapshot::Indeterminate;

        let open = dirs_with_open_handles(candidates.iter().map(PathBuf::as_path), Some(&snapshot));

        assert_eq!(open, candidates.into_iter().collect());
    }

    #[cfg(unix)]
    #[test]
    fn unavailable_open_handle_snapshot_protects_every_candidate() {
        let candidates = [
            PathBuf::from("/tmp/worktree-gc-first"),
            PathBuf::from("/tmp/worktree-gc-second"),
        ];
        let snapshot = OpenHandleSnapshot::Unavailable;

        let open = dirs_with_open_handles(candidates.iter().map(PathBuf::as_path), Some(&snapshot));

        assert_eq!(open, candidates.into_iter().collect());
    }

    #[cfg(unix)]
    #[test]
    fn open_handles_prevent_deletion() -> Result<()> {
        if Command::new("lsof")
            .arg("-v")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping: lsof unavailable");
            return Ok(());
        }

        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("in-use");
        add_worktree(&repo, &worktree, "in-use-branch")?;
        fs::create_dir_all(worktree.join("node_modules"))?;
        fs::write(worktree.join("node_modules/.lock"), "held\n")?;
        fs::create_dir_all(worktree.join(".next"))?;
        fs::write(worktree.join(".next/cache"), "idle\n")?;
        let expected = fs::canonicalize(worktree.join("node_modules"))?;
        let idle = fs::canonicalize(worktree.join(".next"))?;

        // Simulate a package manager holding its lockfile: real mtimes are
        // far older than the fixed test clock, so without the handle probe
        // this directory would be deleted.
        let _held = fs::File::open(worktree.join("node_modules/.lock"))?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;

        let dir = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected)
            .context("missing node_modules entry")?;

        assert_eq!(dir.action, GeneratedDirAction::Skip);
        assert!(dir.in_use);
        let idle = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == idle)
            .context("missing idle .next entry")?;
        if !idle.ownership_evidence_complete {
            assert_eq!(idle.action, GeneratedDirAction::Skip);
            assert!(idle.in_use);
            return Ok(());
        }
        assert_eq!(idle.action, GeneratedDirAction::Skip);
        assert!(!idle.in_use);
        assert!(idle.worktree_in_use);
        assert!(idle
            .reason
            .contains("worktree has current process ownership"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn execution_rechecks_open_handles_after_planning() -> Result<()> {
        if Command::new("lsof")
            .arg("-v")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping: lsof unavailable");
            return Ok(());
        }

        let (_temp, repo) = init_repo()?;
        let generated = repo.join("node_modules");
        let idle = repo.join(".next");
        fs::create_dir(&generated)?;
        fs::create_dir(&idle)?;
        fs::write(generated.join("held.lock"), "held")?;
        fs::write(idle.join("cache"), "idle")?;
        let expected = fs::canonicalize(&generated)?;
        let idle = fs::canonicalize(&idle)?;
        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 10_000,
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            None,
        )?;
        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == expected)
            .context("missing generated delete decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Delete);

        let _held = fs::File::open(generated.join("held.lock"))?;
        run.manifest.check_in_use = true;
        execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine)?;

        assert!(generated.exists());
        assert!(
            idle.exists(),
            "routine cleanup must retain every whole-directory candidate in an owned worktree"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn global_lsof_status_one_is_incomplete_even_without_a_path_specific_error() {
        assert!(lsof_probe_error(
            false,
            Some(1),
            b"lsof: WARNING: can't stat() fuse mount /unrelated\n"
        )
        .is_some());
    }

    #[cfg(unix)]
    #[test]
    fn global_lsof_success_with_a_warning_is_still_incomplete() {
        assert!(lsof_probe_error(
            true,
            Some(0),
            b"lsof: WARNING: output information may be incomplete\n"
        )
        .is_some());
        assert!(lsof_probe_error(true, Some(0), b"").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn bounded_ownership_command_kills_and_reaps_a_timeout() {
        let error = run_bounded_command_capture(
            "/bin/sh",
            &["-c", "sleep 1"],
            Duration::from_millis(10),
            1024,
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_ownership_command_rejects_oversized_output() {
        let error = run_bounded_command_capture(
            "/bin/sh",
            &["-c", "printf 12345; while :; do :; done"],
            Duration::from_secs(1),
            4,
        )
        .unwrap_err();

        assert!(error.to_string().contains("stdout was 5 bytes; limit is 4"));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_ownership_command_rejects_oversized_stderr_while_running() {
        let error = run_bounded_command_capture(
            "/bin/sh",
            &["-c", "printf 12345 >&2; while :; do :; done"],
            Duration::from_secs(1),
            4,
        )
        .unwrap_err();

        assert!(error.to_string().contains("stderr was 5 bytes; limit is 4"));
    }

    #[test]
    fn cargo_sweep_lock_timeouts_propagate_for_scheduled_deferral() -> Result<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        let profile = repo.join("target/debug");
        fs::create_dir_all(profile.join("incremental"))?;
        let lock_path = profile.join(".cargo-lock");
        fs::write(&lock_path, "")?;
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)?;
        held.lock()?;

        let target = fs::canonicalize(repo.join("target"))?;
        let repo = fs::canonicalize(repo)?;
        let decision = GeneratedDirDecision {
            path: target,
            worktree_path: repo.clone(),
            name: "target".to_string(),
            has_tracked_files: false,
            mtime: None,
            mtime_unix: None,
            mtime_nanos: None,
            effective_days: 3,
            in_use: false,
            ownership_evidence_complete: false,
            worktree_in_use: false,
            owner_free_pressure: false,
            protection: None,
            cleanup_class: CleanupClass::Routine,
            identity: None,
            measurement: None,
            source_dirty_count_without_candidate: None,
            source_status_sha256_without_candidate: None,
            sweeps: vec![SweepDecision {
                tool: SweepTool::CargoSweep,
                limit: SweepLimit::MaxSize { bytes: 1_000_000 },
                delegated: true,
                project_dir: Some(repo),
                reason: "test delegated sweep".to_string(),
                candidates: Vec::new(),
                profile_candidates: Vec::new(),
            }],
            action: GeneratedDirAction::Sweep,
            reason: "test sweep".to_string(),
        };

        let error = run_sweeps(
            &decision,
            "cargo-sweep-timeout-test",
            Some(Duration::from_millis(20)),
            &OwnershipPolicy::default(),
        )
        .expect_err("cargo-sweep coordination timeout should propagate");
        assert!(is_cargo_lock_timeout(&error));
        held.unlock()?;
        Ok(())
    }

    #[test]
    fn dry_run_does_not_mutate() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("stale");
        add_worktree(&repo, &worktree, "stale-branch")?;

        let options = CleanupOptions {
            execute: false,
            stale_days: 30,
            generated_days: 7,
            generated_activity_only: false,
            check_in_use: false,
            generated_config: GeneratedDirConfig::default(),
            cargo_lock_timeout: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            prune_pnpm_store: false,
            now: now(),
        };
        let run = cleanup(Some(&repo), options)?;
        let expected_worktree = fs::canonicalize(&worktree)?;

        assert!(worktree.exists());
        assert!(run
            .manifest
            .worktrees
            .iter()
            .any(|d| d.path == expected_worktree && d.action == WorktreeAction::Remove));
        assert!(run.manifest.metadata_prune_enabled);
        assert!(run.manifest.prune_output.is_empty());
        Ok(())
    }

    #[test]
    fn dry_run_enables_metadata_prune_only_for_observed_prunable_paths() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("missing-worktree");
        add_worktree(&repo, &worktree, "missing-worktree-branch")?;
        fs::remove_dir_all(&worktree)?;

        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;

        assert!(run.manifest.metadata_prune_enabled);
        assert!(run.manifest.worktrees.iter().any(|decision| {
            decision.metadata_prunable && decision.action == WorktreeAction::PruneMetadata
        }));
        Ok(())
    }

    #[test]
    fn metadata_prune_includes_orphan_admin_dirs_missing_from_worktree_list() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        git_output(&repo, ["config", "gc.worktreePruneExpire", "now"])?;
        let orphan = repo.join(".git/worktrees/orphan-admin");
        fs::create_dir_all(&orphan)?;
        set_mtime(&orphan, unix_days_before_now(120))?;

        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;

        assert!(run.manifest.metadata_prune_enabled);
        assert!(run.manifest.prune_output.contains("orphan-admin"));
        assert!(run
            .manifest
            .worktrees
            .iter()
            .all(|decision| !decision.metadata_prunable));

        execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine)?;
        assert!(!orphan.exists());
        Ok(())
    }

    #[test]
    fn routine_execution_does_not_prune_metadata_created_after_planning() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        assert!(run.manifest.metadata_prune_enabled);

        let worktree = repo.with_file_name("missing-after-plan");
        add_worktree(&repo, &worktree, "missing-after-plan-branch")?;
        fs::remove_dir_all(&worktree)?;

        execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine)?;

        assert_eq!(current_prunable_worktree_paths(&repo)?.len(), 1);
        Ok(())
    }

    #[test]
    fn routine_execution_fails_closed_when_prunable_metadata_changes_after_planning() -> Result<()>
    {
        let (_temp, repo) = init_repo()?;
        let planned = repo.with_file_name("missing-before-plan");
        add_worktree(&repo, &planned, "missing-before-plan-branch")?;
        fs::remove_dir_all(&planned)?;

        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        assert!(run.manifest.metadata_prune_enabled);

        let unplanned = repo.with_file_name("missing-after-plan");
        add_worktree(&repo, &unplanned, "missing-after-plan-branch")?;
        fs::remove_dir_all(&unplanned)?;

        execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine)?;

        assert_eq!(current_prunable_worktree_paths(&repo)?.len(), 2);
        Ok(())
    }

    #[test]
    fn dirty_worktrees_are_preserved() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("dirty");
        add_worktree(&repo, &worktree, "dirty-branch")?;
        fs::write(worktree.join("README.md"), "changed\n")?;
        let expected_worktree = fs::canonicalize(&worktree)?;

        let report = audit(Some(&repo), 7, now())?;
        let decisions = plan_worktree_cleanup(&report.worktrees, 30, now(), &[], None)?;
        let decision = decisions
            .iter()
            .find(|decision| decision.path == expected_worktree)
            .context("missing dirty worktree decision")?;

        assert_eq!(decision.action, WorktreeAction::Keep);
        assert!(decision.reason.contains("dirty"));
        Ok(())
    }

    fn pull_request_evidence(
        head: &str,
        state: PullRequestState,
        merged_at_unix: Option<i64>,
    ) -> PullRequestEvidence {
        let lifecycle = match state {
            PullRequestState::Open => PullRequestLifecycle::Open,
            PullRequestState::Merged => PullRequestLifecycle::Merged,
            PullRequestState::Closed => PullRequestLifecycle::Closed,
        };
        PullRequestEvidence {
            provider: "github".to_string(),
            observed_at_unix: 1_800_000_000,
            complete: true,
            lifecycle,
            repositories: vec!["acme/repo".to_string()],
            pull_requests: vec![PullRequestRecord {
                repository: "acme/repo".to_string(),
                number: 42,
                url: "https://github.com/acme/repo/pull/42".to_string(),
                state,
                head_ref_name: "fixture-branch".to_string(),
                head_oid: head.to_string(),
                merged_at_unix,
            }],
            error: None,
        }
    }

    fn plan_with_pull_request(
        worktree: &WorktreeInfo,
        evidence: PullRequestEvidence,
        grace_days: u64,
        ownership_complete: bool,
        owned: bool,
    ) -> Result<WorktreeDecision> {
        let head = worktree
            .head
            .clone()
            .context("fixture worktree has no head")?;
        let branch = worktree
            .branch
            .clone()
            .context("fixture worktree has no branch")?;
        let evidence = BTreeMap::from([((branch, head), evidence)]);
        let owned_worktrees = owned
            .then(|| worktree.path.clone())
            .into_iter()
            .collect::<HashSet<_>>();
        plan_worktree_cleanup_with_pull_requests(
            std::slice::from_ref(worktree),
            10_000,
            now(),
            &[],
            None,
            Some(&PullRequestPolicy {
                merged_grace_days: grace_days,
            }),
            &evidence,
            ownership_complete,
            &owned_worktrees,
        )?
        .into_iter()
        .next()
        .context("missing worktree decision")
    }

    #[test]
    fn exact_head_merged_pull_request_accelerates_clean_worktree_removal() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("merged-pr");
        add_worktree(&repo, &worktree_path, "merged-pr-branch")?;
        let report = audit(Some(&repo), 7, now())?;
        let worktree = report
            .worktrees
            .iter()
            .find(|worktree| worktree.path == fs::canonicalize(&worktree_path).unwrap())
            .context("missing merged-PR worktree")?;
        let evidence = pull_request_evidence(
            worktree.head.as_deref().context("missing head")?,
            PullRequestState::Merged,
            Some(1_800_000_000 - 2 * 86_400),
        );

        let decision = plan_with_pull_request(worktree, evidence, 1, true, false)?;
        assert_eq!(decision.action, WorktreeAction::Remove);
        assert_eq!(
            decision.removal_trigger,
            Some(WorktreeRemovalTrigger::MergedPullRequest)
        );
        assert_eq!(decision.cleanup_class, CleanupClass::Routine);
        assert!(decision.reason.contains("PR #42"));
        Ok(())
    }

    #[test]
    fn age_based_worktree_removal_requires_complete_owner_free_evidence() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("stale-owned-worktree");
        add_worktree(&repo, &worktree_path, "stale-owned-worktree")?;
        let report = audit(Some(&repo), 7, now())?;
        let worktree = report
            .worktrees
            .iter()
            .find(|worktree| worktree.path == fs::canonicalize(&worktree_path).unwrap())
            .context("missing stale worktree")?;

        let plan = |ownership_complete, owned: bool| {
            let owned_worktrees = owned
                .then(|| worktree.path.clone())
                .into_iter()
                .collect::<HashSet<_>>();
            plan_worktree_cleanup_with_pull_requests(
                std::slice::from_ref(worktree),
                0,
                now(),
                &[],
                None,
                None,
                &BTreeMap::new(),
                ownership_complete,
                &owned_worktrees,
            )
            .map(|decisions| decisions.into_iter().next().unwrap())
        };

        let incomplete = plan(false, false)?;
        assert_eq!(incomplete.action, WorktreeAction::Keep);
        assert!(incomplete
            .reason
            .contains("complete process ownership evidence"));

        let owned = plan(true, true)?;
        assert_eq!(owned.action, WorktreeAction::Keep);
        assert!(owned
            .reason
            .contains("currently owned by a running process"));

        let owner_free = plan(true, false)?;
        assert_eq!(owner_free.action, WorktreeAction::Remove);
        assert_eq!(
            owner_free.removal_trigger,
            Some(WorktreeRemovalTrigger::Age)
        );
        Ok(())
    }

    #[test]
    fn age_based_worktree_removal_rechecks_the_execution_ownership_snapshot() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("stale-owned-at-execution");
        add_worktree(&repo, &worktree_path, "stale-owned-at-execution")?;
        let worktree_path = fs::canonicalize(worktree_path)?;
        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
        )?;
        let decision = run
            .manifest
            .worktrees
            .iter()
            .find(|decision| decision.path == worktree_path)
            .context("missing stale worktree decision")?;
        assert_eq!(decision.action, WorktreeAction::Remove);
        assert_eq!(decision.removal_trigger, Some(WorktreeRemovalTrigger::Age));
        assert!(run.manifest.pull_requests.is_none());

        let mut refusals = ExecutionRefusals::new();
        execute_worktree_removals(
            &run.manifest,
            ExecutionPass::Routine,
            &[decision],
            &mut HashSet::new(),
            Some(&OpenHandleSnapshot::Available(HashSet::from([
                worktree_path.join("src/held.rs"),
            ]))),
            &OwnershipPolicy::default(),
            &mut refusals,
        )?;

        assert!(worktree_path.exists());
        assert_eq!(refusals.len(), 1);
        assert_eq!(refusals[0].candidate, worktree_path);
        assert_eq!(
            refusals[0].reason,
            "the shared execution snapshot is incomplete or has active ownership"
        );
        Ok(())
    }

    #[test]
    fn merged_pr_evidence_does_not_cross_between_branches_at_the_same_head() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let merged_path = repo.with_file_name("merged-pr-branch-a");
        let unrelated_path = repo.with_file_name("merged-pr-branch-b");
        add_worktree(&repo, &merged_path, "merged-pr-branch-a")?;
        add_worktree(&repo, &unrelated_path, "merged-pr-branch-b")?;
        let report = audit(Some(&repo), 7, now())?;
        let merged = report
            .worktrees
            .iter()
            .find(|worktree| worktree.path == fs::canonicalize(&merged_path).unwrap())
            .context("missing merged branch worktree")?;
        let unrelated = report
            .worktrees
            .iter()
            .find(|worktree| worktree.path == fs::canonicalize(&unrelated_path).unwrap())
            .context("missing unrelated branch worktree")?;
        assert_eq!(merged.head, unrelated.head);

        let head = merged.head.clone().context("missing head")?;
        let branch = merged.branch.clone().context("missing branch")?;
        let mut evidence = pull_request_evidence(
            &head,
            PullRequestState::Merged,
            Some(1_800_000_000 - 2 * 86_400),
        );
        evidence.pull_requests[0].head_ref_name = branch.clone();
        let decisions = plan_worktree_cleanup_with_pull_requests(
            &[merged.clone(), unrelated.clone()],
            10_000,
            now(),
            &[],
            None,
            Some(&PullRequestPolicy {
                merged_grace_days: 1,
            }),
            &BTreeMap::from([((branch, head), evidence)]),
            true,
            &HashSet::new(),
        )?;

        let merged_decision = decisions
            .iter()
            .find(|decision| decision.path == merged.path)
            .context("missing merged branch decision")?;
        assert_eq!(merged_decision.action, WorktreeAction::Remove);
        let unrelated_decision = decisions
            .iter()
            .find(|decision| decision.path == unrelated.path)
            .context("missing unrelated branch decision")?;
        assert_eq!(unrelated_decision.action, WorktreeAction::Keep);
        assert!(unrelated_decision
            .reason
            .contains("evidence is missing for the exact worktree branch and head"));
        Ok(())
    }

    #[test]
    fn open_pull_request_overrides_ordinary_stale_removal() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("open-pr");
        add_worktree(&repo, &worktree_path, "open-pr-branch")?;
        let report = audit(Some(&repo), 7, now())?;
        let worktree = report
            .worktrees
            .iter()
            .find(|worktree| worktree.path == fs::canonicalize(&worktree_path).unwrap())
            .context("missing open-PR worktree")?;
        let evidence = pull_request_evidence(
            worktree.head.as_deref().context("missing head")?,
            PullRequestState::Open,
            None,
        );
        let head = worktree.head.clone().context("missing head")?;
        let branch = worktree.branch.clone().context("missing branch")?;
        let decisions = plan_worktree_cleanup_with_pull_requests(
            std::slice::from_ref(worktree),
            0,
            now(),
            &[],
            None,
            Some(&PullRequestPolicy {
                merged_grace_days: 1,
            }),
            &BTreeMap::from([((branch, head), evidence)]),
            true,
            &HashSet::new(),
        )?;
        assert_eq!(decisions[0].action, WorktreeAction::Keep);
        assert!(decisions[0].reason.contains("open GitHub pull request"));
        Ok(())
    }

    #[test]
    fn merged_pull_request_respects_grace_ownership_and_complete_evidence() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("merged-pr-guards");
        add_worktree(&repo, &worktree_path, "merged-pr-guards-branch")?;
        let report = audit(Some(&repo), 7, now())?;
        let worktree = report
            .worktrees
            .iter()
            .find(|worktree| worktree.path == fs::canonicalize(&worktree_path).unwrap())
            .context("missing merged-PR worktree")?;
        let head = worktree.head.as_deref().context("missing head")?;
        let recent =
            pull_request_evidence(head, PullRequestState::Merged, Some(1_800_000_000 - 3_600));
        assert_eq!(
            plan_with_pull_request(worktree, recent, 1, true, false)?.action,
            WorktreeAction::Keep
        );

        let old = || {
            pull_request_evidence(
                head,
                PullRequestState::Merged,
                Some(1_800_000_000 - 2 * 86_400),
            )
        };
        let incomplete = plan_with_pull_request(worktree, old(), 1, false, false)?;
        assert_eq!(incomplete.action, WorktreeAction::Keep);
        assert!(incomplete.reason.contains("complete process ownership"));
        let owned = plan_with_pull_request(worktree, old(), 1, true, true)?;
        assert_eq!(owned.action, WorktreeAction::Keep);
        assert!(owned.reason.contains("running process"));
        Ok(())
    }

    #[test]
    fn incomplete_pull_request_evidence_fails_closed() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("incomplete-pr");
        add_worktree(&repo, &worktree_path, "incomplete-pr-branch")?;
        let report = audit(Some(&repo), 7, now())?;
        let worktree = report
            .worktrees
            .iter()
            .find(|worktree| worktree.path == fs::canonicalize(&worktree_path).unwrap())
            .context("missing incomplete-PR worktree")?;
        let head = worktree.head.as_deref().context("missing head")?;
        let mut evidence = pull_request_evidence(head, PullRequestState::Closed, None);
        evidence.complete = false;
        evidence.lifecycle = PullRequestLifecycle::Incomplete;
        evidence.error = Some("GitHub unavailable".to_string());
        let decision = plan_with_pull_request(worktree, evidence, 1, true, false)?;
        assert_eq!(decision.action, WorktreeAction::Keep);
        assert!(decision.reason.contains("GitHub unavailable"));
        Ok(())
    }

    #[test]
    fn fresh_merged_pull_request_must_match_the_planned_exact_pr() {
        let head = "a".repeat(40);
        let planned = pull_request_evidence(
            &head,
            PullRequestState::Merged,
            Some(1_800_000_000 - 2 * 86_400),
        );
        let mut fresh = planned.clone();
        assert!(merged_pull_request_evidence_matches(
            &planned,
            &fresh,
            &PullRequestPolicy {
                merged_grace_days: 1,
            },
            now(),
        ));
        fresh.pull_requests[0].number = 43;
        assert!(!merged_pull_request_evidence_matches(
            &planned,
            &fresh,
            &PullRequestPolicy {
                merged_grace_days: 1,
            },
            now(),
        ));
        fresh = planned.clone();
        let mut newer = fresh.pull_requests[0].clone();
        newer.number = 44;
        newer.merged_at_unix = Some(1_800_000_000 - 3_600);
        fresh.pull_requests.push(newer);
        assert!(!merged_pull_request_evidence_matches(
            &planned,
            &fresh,
            &PullRequestPolicy {
                merged_grace_days: 1,
            },
            now(),
        ));
        fresh.lifecycle = PullRequestLifecycle::Open;
        assert!(!merged_pull_request_evidence_matches(
            &planned,
            &fresh,
            &PullRequestPolicy {
                merged_grace_days: 1,
            },
            now(),
        ));
    }

    #[test]
    fn ordinary_age_removal_requires_unchanged_non_open_pull_request_evidence() {
        let head = "a".repeat(40);
        let planned = pull_request_evidence(&head, PullRequestState::Closed, None);
        assert!(age_pull_request_evidence_matches(&planned, &planned));

        let open = pull_request_evidence(&head, PullRequestState::Open, None);
        assert!(!age_pull_request_evidence_matches(&planned, &open));

        let mut different_repository = planned.clone();
        different_repository.repositories = vec!["acme/renamed".to_string()];
        assert!(!age_pull_request_evidence_matches(
            &planned,
            &different_repository
        ));

        let mut incomplete = planned.clone();
        incomplete.complete = false;
        incomplete.lifecycle = PullRequestLifecycle::Incomplete;
        assert!(!age_pull_request_evidence_matches(&planned, &incomplete));
    }

    #[test]
    fn pr_policy_revalidation_does_not_capture_untriggered_removals() {
        let policy = PullRequestPolicy {
            merged_grace_days: 1,
        };
        assert!(!pull_request_revalidation_required(Some(&policy), None));
        assert!(!pull_request_revalidation_required(
            None,
            Some(WorktreeRemovalTrigger::Age)
        ));
        assert!(pull_request_revalidation_required(
            Some(&policy),
            Some(WorktreeRemovalTrigger::Age)
        ));
        assert!(pull_request_revalidation_required(
            Some(&policy),
            Some(WorktreeRemovalTrigger::MergedPullRequest)
        ));
    }

    #[test]
    fn post_pr_revalidation_ownership_must_be_complete_and_clear() {
        let clear = ProcessOwnershipEvidence {
            observed_at_unix: 1_800_000_000,
            backend: "fixture".to_string(),
            protocol_version: None,
            helper_build_sha256: None,
            complete: true,
            error: None,
            observations: Vec::new(),
        };
        assert!(fresh_ownership_allows_removal(&clear));

        let mut incomplete = clear.clone();
        incomplete.complete = false;
        incomplete.error = Some("fixture incomplete".to_string());
        assert!(!fresh_ownership_allows_removal(&incomplete));

        let mut active = clear;
        active.observations.push(ProcessOwnershipObservation {
            pid: Some(42),
            command: Some("fixture".to_string()),
            evidence_kind: ProcessOwnershipEvidenceKind::ProcessCwd,
            observed_path: PathBuf::from("/worktree"),
            matched_path: PathBuf::from("/worktree"),
        });
        assert!(!fresh_ownership_allows_removal(&active));
    }

    #[test]
    fn explicit_protection_keeps_a_clean_stale_worktree() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("protected-stale");
        add_worktree(&repo, &worktree, "protected-stale-branch")?;
        let report = audit(Some(&repo), 7, now())?;
        let protected_path = fs::canonicalize(&worktree)?;
        let lease = ProtectionLease {
            id: "p-fixture".to_string(),
            path: protected_path.clone(),
            reason: "packaging in progress".to_string(),
            created_at_unix: 1,
            expires_at_unix: u64::MAX,
        };

        let decisions = plan_worktree_cleanup(&report.worktrees, 0, now(), &[lease], None)?;
        let decision = decisions
            .iter()
            .find(|decision| decision.path == protected_path)
            .context("missing protected worktree decision")?;
        assert_eq!(decision.action, WorktreeAction::Keep);
        assert_eq!(
            decision.protection.as_ref().map(|item| item.id.as_str()),
            Some("p-fixture")
        );
        assert!(decision.reason.contains("packaging in progress"));
        Ok(())
    }

    #[test]
    fn metadata_prune_guard_only_covers_prunable_worktrees() {
        let decision = |path: &str, action, metadata_prunable| WorktreeDecision {
            path: PathBuf::from(path),
            head: None,
            branch: None,
            metadata_prunable,
            action,
            cleanup_class: CleanupClass::Routine,
            removal_trigger: None,
            reason: "fixture".to_string(),
            protection: None,
            dirty_count: None,
            status_sha256: None,
            last_commit: None,
            activity_unix: None,
            activity_age_days: None,
            pull_request: None,
            archive_before_remove: false,
            force_remove_dirty: false,
        };
        let worktrees = vec![
            decision("/worktrees/current", WorktreeAction::Keep, false),
            decision("/worktrees/stale", WorktreeAction::PruneMetadata, true),
            decision("/worktrees/protected-stale", WorktreeAction::Keep, true),
            decision("/worktrees/remove", WorktreeAction::Remove, false),
        ];

        assert_eq!(
            prunable_worktree_paths(&worktrees),
            vec![
                PathBuf::from("/worktrees/stale"),
                PathBuf::from("/worktrees/protected-stale")
            ]
        );
    }

    #[test]
    fn pressure_order_enforces_rebuild_classes_across_repositories() {
        let generated = |repo: &str,
                         name: &str,
                         mtime_unix: i64,
                         private_reclaimable_bytes: u64,
                         visited_entries: u64| {
            GeneratedDirDecision {
                path: PathBuf::from(repo).join(name),
                worktree_path: PathBuf::from(repo),
                name: name.to_string(),
                has_tracked_files: false,
                mtime: None,
                mtime_unix: Some(mtime_unix),
                mtime_nanos: Some(0),
                effective_days: 1,
                in_use: false,
                ownership_evidence_complete: false,
                worktree_in_use: false,
                owner_free_pressure: false,
                protection: None,
                cleanup_class: CleanupClass::Pressure,
                identity: None,
                measurement: Some(GeneratedDirMeasurement {
                    measured_at_unix: 1,
                    filesystem: "fixture".to_string(),
                    complete: true,
                    visited_entries,
                    metrics: InventoryMetrics {
                        allocated_bytes: private_reclaimable_bytes,
                        private_reclaimable_bytes,
                        private_reclaimable_complete: true,
                        ..InventoryMetrics::default()
                    },
                }),
                source_dirty_count_without_candidate: None,
                source_status_sha256_without_candidate: None,
                sweeps: Vec::new(),
                action: GeneratedDirAction::Delete,
                reason: "pressure fixture".to_string(),
            }
        };
        let repository = |repo: &str, generated_dirs: Vec<GeneratedDirDecision>| CleanupRun {
            manifest_path: PathBuf::from(repo).join("manifest.json"),
            manifest: CleanupManifest {
                manifest_version: MANIFEST_VERSION,
                mode: CleanupMode::DryRun,
                generated_at: "fixture".to_string(),
                repo_root: PathBuf::from(repo),
                current_worktree: PathBuf::from(repo),
                git_common_dir: PathBuf::from(repo).join(".git"),
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                cargo_lock_timeout_secs: Some(1800),
                defer_lock_timeouts: true,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                generated_delete_names: Vec::new(),
                generated_report_only_names: Vec::new(),
                generated_sweep_paths: Vec::new(),
                protections: Vec::new(),
                metadata_prune_enabled: true,
                prune_output: String::new(),
                worktrees: Vec::new(),
                generated_dirs,
                preserved_unpushed_work: Vec::new(),
                expired_archive_refs: 0,
                pnpm_store_prune: None,
            },
        };
        let manifest = RootCleanupManifest {
            manifest_version: MANIFEST_VERSION,
            retention_review: None,
            executable: None,
            generated_measurement_progress: None,
            mode: CleanupMode::DryRun,
            generated_at: "fixture".to_string(),
            roots: vec![PathBuf::from("/code")],
            pressure: None,
            repositories: vec![
                repository(
                    "/code/a",
                    vec![
                        generated("/code/a", "node_modules", 10, 50, 1),
                        generated("/code/a", ".turbo", 20, 1_000, 100),
                    ],
                ),
                repository(
                    "/code/b",
                    vec![
                        generated("/code/b", ".next", 5, 500, 1),
                        generated("/code/b", ".turbo", 10, 100, 1),
                    ],
                ),
            ],
            execution_metrics: None,
        };

        let turbo_candidates = || {
            manifest
                .repositories
                .iter()
                .flat_map(|repository| &repository.manifest.generated_dirs)
                .filter(|decision| decision.name == ".turbo")
                .collect::<Vec<_>>()
        };
        let mut pressure_candidates = turbo_candidates();
        sort_generated_deletions(
            &mut pressure_candidates,
            ExecutionPass::PressureGenerated(0),
        );
        assert_eq!(pressure_candidates[0].path, PathBuf::from("/code/b/.turbo"));
        let mut routine_candidates = turbo_candidates();
        sort_generated_deletions(&mut routine_candidates, ExecutionPass::Routine);
        assert_eq!(routine_candidates[0].path, PathBuf::from("/code/b/.turbo"));

        assert_eq!(
            pressure_generated_candidate_order(&manifest, 0),
            vec![
                (1, PathBuf::from("/code/b/.turbo")),
                (0, PathBuf::from("/code/a/.turbo"))
            ]
        );
        assert_eq!(
            pressure_generated_candidate_order(&manifest, 1),
            vec![(1, PathBuf::from("/code/b/.next"))]
        );
        assert_eq!(
            pressure_generated_candidate_order(&manifest, 3),
            vec![(0, PathBuf::from("/code/a/node_modules"))]
        );
        let groups = pressure_epoch_worktree_groups(
            &manifest,
            &[
                (0, PathBuf::from("/code/a/.turbo")),
                (1, PathBuf::from("/code/b/.turbo")),
            ],
        );
        assert_eq!(groups.len(), 2);
        assert!(groups.contains(&(0, PathBuf::from("/code/a"))));
        assert!(groups.contains(&(1, PathBuf::from("/code/b"))));
        let candidate_groups = pressure_epoch_candidate_groups(
            &manifest,
            &[
                (0, PathBuf::from("/code/a/.turbo")),
                (0, PathBuf::from("/code/a/node_modules")),
            ],
        );
        assert_eq!(
            candidate_groups
                .get(&(0, PathBuf::from("/code/a")))
                .cloned(),
            Some(vec![
                PathBuf::from("/code/a/.turbo"),
                PathBuf::from("/code/a/node_modules")
            ])
        );

        let epoch = [
            (0, PathBuf::from("/code/a/.turbo")),
            (1, PathBuf::from("/code/b/.turbo")),
        ];
        let mut metrics = ExecutionMetrics::default();
        record_incomplete_pressure_epoch(&manifest, &epoch, &mut metrics);
        assert_eq!(metrics.ownership_incomplete_epochs, 1);
        assert_eq!(metrics.candidate_refusals.len(), 2);
        assert_eq!(
            metrics.pressure_stopped_reason.as_deref(),
            Some("pressure ownership epoch was incomplete")
        );
    }

    #[test]
    fn pressure_queue_batches_more_than_one_hundred_candidates_by_epoch_limit() {
        let mut candidates = (0..103)
            .map(|index| (index, PathBuf::from(format!("/candidate/{index}"))))
            .collect::<VecDeque<_>>();
        let mut epochs = Vec::new();
        while !candidates.is_empty() {
            let epoch = next_pressure_epoch(&candidates);
            assert!(!epoch.is_empty());
            assert!(epoch.len() <= PRESSURE_EPOCH_MAX_CANDIDATES);
            for expected in &epoch {
                assert_eq!(candidates.pop_front().as_ref(), Some(expected));
            }
            epochs.push(epoch.len());
        }
        assert_eq!(epochs, vec![25, 25, 25, 25, 3]);
        assert!(!pressure_epoch_expired(Instant::now()));
        assert!(pressure_epoch_expired(
            Instant::now() - PRESSURE_EPOCH_MAX_DURATION
        ));
    }

    #[test]
    fn pressure_ownership_clock_starts_after_expensive_preparation() -> Result<()> {
        std::thread::sleep(Duration::from_millis(5));
        let (prepared, started, deadline) =
            start_pressure_epoch_after_preparation("prepared source baseline")?;
        assert_eq!(prepared, "prepared source baseline");
        assert!(!pressure_epoch_expired(started));
        assert_eq!(
            deadline.duration_since(started),
            PRESSURE_EPOCH_MAX_DURATION
        );
        Ok(())
    }

    #[test]
    fn pressure_source_preparation_excludes_every_candidate_in_one_worktree() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let first = repo.join("generated-one");
        let second = repo.join("generated-two");
        fs::create_dir_all(&first)?;
        fs::create_dir_all(&second)?;
        fs::write(first.join("artifact"), "first")?;
        fs::write(second.join("artifact"), "second")?;

        let all_excluded =
            source_status_excluding_candidates(&repo, &[first.clone(), second.clone()])?;
        assert_eq!(all_excluded.0, 0);
        let one_excluded = source_status_excluding_candidates(&repo, &[first])?;
        assert_eq!(one_excluded.0, 1);
        Ok(())
    }

    #[test]
    fn candidate_revalidation_must_finish_before_the_ownership_deadline() -> Result<()> {
        let deadline = Instant::now() + Duration::from_millis(1);
        let allowed = revalidate_before_ownership_deadline(Some(deadline), || {
            std::thread::sleep(Duration::from_millis(5));
            Ok(())
        })?;
        assert!(!allowed);
        Ok(())
    }

    #[test]
    fn candidate_refusal_is_written_before_the_epoch_continues() -> Result<()> {
        let temp = TempDir::new()?;
        let path = temp.path().join("aggregate.json");
        let mut manifest = RootCleanupManifest {
            manifest_version: MANIFEST_VERSION,
            retention_review: None,
            executable: None,
            generated_measurement_progress: None,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            roots: Vec::new(),
            pressure: None,
            repositories: Vec::new(),
            execution_metrics: None,
        };
        let mut metrics = Some(ExecutionMetrics::default());
        persist_candidate_refusal(
            &mut manifest,
            &mut metrics,
            CandidateExecutionRefusal {
                candidate: PathBuf::from("/candidate"),
                worktree: PathBuf::from("/worktree"),
                reason: "fixture refusal".to_string(),
            },
            &|manifest| {
                fs::write(&path, serde_json::to_vec_pretty(manifest)?)?;
                Ok(path.clone())
            },
        )?;
        let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
        assert_eq!(
            persisted["execution_metrics"]["candidate_refusals"][0]["reason"],
            "fixture refusal"
        );
        Ok(())
    }

    #[test]
    fn pressure_queue_propagates_filesystem_lookup_failures() -> Result<()> {
        let temp = TempDir::new()?;
        let candidate = temp.path().join("candidate");
        fs::create_dir(&candidate)?;
        let mut candidates = VecDeque::from([(3, candidate.clone())]);
        let error = filter_pressure_candidates(&mut candidates, &HashSet::new(), |_| {
            bail!("fixture filesystem lookup failure")
        })
        .expect_err("filesystem lookup failures must not silently drop candidates");
        assert_eq!(error.repository_index, 3);
        assert_eq!(error.path, candidate);
        assert!(error.error.to_string().contains("fixture filesystem"));
        Ok(())
    }

    #[test]
    fn pressure_candidate_observes_processes_that_appear_between_epochs() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join("node_modules");
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("artifact"), "fixture")?;
        let candidate = fs::canonicalize(candidate)?;
        let worktree = fs::canonicalize(repo)?;
        let identity = generated_dir_identity(&candidate)?;
        let (mtime_unix, mtime_nanos) =
            exact_sampled_mtime(&candidate, GENERATED_MTIME_SAMPLE_DEPTH)?;
        let mut decision = GeneratedDirDecision {
            path: candidate.clone(),
            worktree_path: worktree,
            name: "node_modules".to_string(),
            has_tracked_files: false,
            mtime: None,
            mtime_unix: Some(mtime_unix),
            mtime_nanos: Some(mtime_nanos),
            effective_days: 1,
            in_use: false,
            ownership_evidence_complete: true,
            worktree_in_use: false,
            owner_free_pressure: true,
            protection: None,
            cleanup_class: CleanupClass::Pressure,
            identity: Some(identity.clone()),
            measurement: Some(GeneratedDirMeasurement {
                measured_at_unix: 1,
                filesystem: identity.filesystem,
                complete: true,
                visited_entries: 1,
                metrics: InventoryMetrics {
                    private_reclaimable_complete: true,
                    ..InventoryMetrics::default()
                },
            }),
            source_dirty_count_without_candidate: Some(0),
            source_status_sha256_without_candidate: Some("fixture".to_string()),
            sweeps: Vec::new(),
            action: GeneratedDirAction::Delete,
            reason: "pressure fixture".to_string(),
        };
        let first_epoch = OpenHandleSnapshot::Available(HashSet::new());
        revalidate_generated_candidate(&decision, Some(&first_epoch), Some(&[]))?;

        let second_epoch =
            OpenHandleSnapshot::Available(HashSet::from([candidate.join("artifact")]));
        let error = revalidate_generated_candidate(&decision, Some(&second_epoch), Some(&[]))
            .expect_err("a process appearing in the next epoch must retain the candidate");
        assert!(error.to_string().contains("ownership epoch matched"));

        git_output(
            &decision.worktree_path,
            ["add", "-f", "node_modules/artifact"],
        )?;
        let error = revalidate_generated_candidate(&decision, Some(&first_epoch), Some(&[]))
            .expect_err("tracked-content drift must retain the candidate");
        assert!(error.to_string().contains("tracked content"));
        git_output(
            &decision.worktree_path,
            ["reset", "--", "node_modules/artifact"],
        )?;

        decision
            .measurement
            .as_mut()
            .context("fixture measurement is absent")?
            .complete = false;
        let error = revalidate_generated_candidate(&decision, Some(&first_epoch), Some(&[]))
            .expect_err("measurement-completeness drift must retain the candidate");
        assert!(error.to_string().contains("complete physical measurement"));
        decision
            .measurement
            .as_mut()
            .context("fixture measurement is absent")?
            .complete = true;

        decision
            .measurement
            .as_mut()
            .context("fixture measurement is absent")?
            .metrics
            .private_reclaimable_complete = false;
        #[cfg(target_os = "macos")]
        {
            let error = revalidate_generated_candidate(&decision, Some(&first_epoch), Some(&[]))
                .expect_err("incomplete APFS-private evidence must retain the candidate");
            assert!(error.to_string().contains("complete physical measurement"));
        }
        #[cfg(not(target_os = "macos"))]
        revalidate_generated_candidate(&decision, Some(&first_epoch), Some(&[]))?;
        decision
            .measurement
            .as_mut()
            .context("fixture measurement is absent")?
            .metrics
            .private_reclaimable_complete = true;

        fs::remove_dir_all(&candidate)?;
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("artifact"), "replacement")?;
        let error = revalidate_generated_candidate(&decision, Some(&first_epoch), Some(&[]))
            .expect_err("filesystem-identity drift must retain the candidate");
        assert!(error.to_string().contains("filesystem identity changed"));
        Ok(())
    }

    #[test]
    fn pressure_candidate_revalidation_rejects_new_recursive_activity() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join("node_modules");
        fs::create_dir(&candidate)?;
        let artifact = candidate.join("artifact");
        fs::write(&artifact, "planned")?;
        let candidate = fs::canonicalize(candidate)?;
        let (mtime_unix, mtime_nanos) =
            exact_sampled_mtime(&candidate, GENERATED_MTIME_SAMPLE_DEPTH)?;
        let identity = generated_dir_identity(&candidate)?;
        let decision = GeneratedDirDecision {
            path: candidate.clone(),
            worktree_path: fs::canonicalize(repo)?,
            name: "node_modules".to_string(),
            has_tracked_files: false,
            mtime: None,
            mtime_unix: Some(mtime_unix),
            mtime_nanos: Some(mtime_nanos),
            effective_days: 1,
            in_use: false,
            ownership_evidence_complete: true,
            worktree_in_use: false,
            owner_free_pressure: true,
            protection: None,
            cleanup_class: CleanupClass::Pressure,
            identity: Some(identity.clone()),
            measurement: Some(GeneratedDirMeasurement {
                measured_at_unix: 1,
                filesystem: identity.filesystem,
                complete: true,
                visited_entries: 1,
                metrics: InventoryMetrics {
                    private_reclaimable_complete: true,
                    ..InventoryMetrics::default()
                },
            }),
            source_dirty_count_without_candidate: Some(0),
            source_status_sha256_without_candidate: Some("fixture".to_string()),
            sweeps: Vec::new(),
            action: GeneratedDirAction::Delete,
            reason: "pressure fixture".to_string(),
        };
        set_mtime(&artifact, mtime_unix.saturating_add(1))?;
        let error = revalidate_generated_candidate(
            &decision,
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
            Some(&[]),
        )
        .expect_err("new recursive activity must retain a pressure candidate");
        assert!(error
            .to_string()
            .contains("generated directory activity changed"));
        Ok(())
    }

    #[test]
    fn pressure_worktree_group_revalidation_fails_closed_on_source_drift() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        revalidate_pressure_worktree(&run.manifest, &repo)?;
        fs::write(repo.join("README.md"), "source drift\n")?;
        let error = revalidate_pressure_worktree(&run.manifest, &repo)
            .expect_err("source drift must invalidate the whole worktree group");
        assert!(error.to_string().contains("source status changed"));
        Ok(())
    }

    #[test]
    fn bounded_pressure_worktree_revalidation_rejects_clean_head_drift() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let candidate = repo.join("target");
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("artifact"), "generated\n")?;
        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        revalidate_pressure_worktree(&run.manifest, &repo)?;
        let exclusions = vec![candidate];
        let prepared = pressure_worktree_source_baseline(&repo, &exclusions)?;

        fs::write(repo.join("README.md"), "new clean revision\n")?;
        git_output(&repo, ["add", "README.md"])?;
        commit_with_date(&repo, "new clean revision", "2025-01-02T00:00:00Z")?;
        let changed = pressure_worktree_source_baseline(&repo, &exclusions)?;
        assert_eq!(changed.source_status, prepared.source_status);
        assert_ne!(changed.head, prepared.head);

        let error = revalidate_prepared_pressure_worktree_identity(&run.manifest, &repo, &prepared)
            .expect_err("a clean checkout to another revision must invalidate the epoch");
        assert!(error.to_string().contains("worktree head changed"));
        Ok(())
    }

    #[test]
    fn bounded_pressure_worktree_revalidation_rejects_tracked_status_drift() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let candidate = repo.join("target");
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("artifact"), "generated\n")?;
        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let prepared = pressure_worktree_source_baseline(&repo, &[candidate])?;

        fs::write(repo.join("README.md"), "tracked drift\n")?;
        let error = revalidate_prepared_pressure_worktree_identity(&run.manifest, &repo, &prepared)
            .expect_err("tracked source drift must invalidate the epoch");
        assert!(error.to_string().contains("tracked status changed"));
        Ok(())
    }

    #[test]
    fn pressure_worktree_baseline_advances_only_after_its_own_deletion() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let first = repo.join("first-generated");
        let second = repo.join("second-generated");
        fs::create_dir(&first)?;
        fs::create_dir(&second)?;
        fs::write(first.join("artifact"), "first")?;
        fs::write(second.join("artifact"), "second")?;
        let repo = fs::canonicalize(repo)?;
        let mut run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        revalidate_pressure_worktree(&run.manifest, &repo)?;

        fs::remove_dir_all(&first)?;
        let stale = revalidate_pressure_worktree(&run.manifest, &repo)
            .expect_err("the old worktree baseline must observe the deleted candidate");
        assert!(stale.to_string().contains("source status changed"));
        refresh_planned_worktree_source(&mut run.manifest, &repo)?;
        revalidate_pressure_worktree(&run.manifest, &repo)?;

        fs::write(repo.join("external-source-change"), "external")?;
        let external = revalidate_pressure_worktree(&run.manifest, &repo)
            .expect_err("external source drift must remain fail-closed");
        assert!(external.to_string().contains("source status changed"));
        assert!(second.is_dir());
        Ok(())
    }

    #[test]
    fn incomplete_epoch_evidence_is_durable_in_execution_metrics() {
        let mut metrics = ExecutionMetrics::default();
        let snapshot = record_execution_ownership(
            "pressure_epoch:1",
            2,
            ProcessOwnershipEvidence {
                observed_at_unix: 1_800_000_000,
                backend: "fixture".to_string(),
                protocol_version: None,
                helper_build_sha256: None,
                complete: false,
                error: Some("fixture incomplete".to_string()),
                observations: Vec::new(),
            },
            Duration::from_millis(17),
            &mut metrics,
        );
        assert!(matches!(
            snapshot.handles,
            OpenHandleSnapshot::Indeterminate
        ));
        assert!(!snapshot.evidence.complete);
        assert_eq!(metrics.ownership_snapshots, 1);
        assert_eq!(metrics.ownership_snapshot_millis, 17);
        assert_eq!(metrics.ownership_backends["fixture"], 1);
        assert_eq!(metrics.ownership_epochs.len(), 1);
        assert_eq!(metrics.ownership_epochs[0].requested_roots, 2);
        assert_eq!(metrics.ownership_epochs[0].observation_count, 0);
        assert!(!metrics.ownership_epochs[0].complete);
        assert_eq!(
            metrics.ownership_epochs[0].error.as_deref(),
            Some("fixture incomplete")
        );
    }

    #[test]
    fn helper_identity_is_durable_in_execution_metrics() {
        let helper_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut metrics = ExecutionMetrics::default();
        record_execution_ownership(
            "pressure_epoch:1",
            25,
            ProcessOwnershipEvidence {
                observed_at_unix: 1_800_000_000,
                backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND.to_string(),
                protocol_version: Some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION),
                helper_build_sha256: Some(helper_hash.to_string()),
                complete: true,
                error: None,
                observations: vec![ProcessOwnershipObservation {
                    pid: Some(42),
                    command: None,
                    evidence_kind: ProcessOwnershipEvidenceKind::MappedFile,
                    observed_path: PathBuf::from("/tmp/repo/target/debug/tool"),
                    matched_path: PathBuf::from("/tmp/repo/target"),
                }],
            },
            Duration::from_millis(3),
            &mut metrics,
        );

        let epoch = &metrics.ownership_epochs[0];
        assert_eq!(epoch.requested_roots, 25);
        assert_eq!(epoch.observation_count, 1);
        assert_eq!(
            epoch.protocol_version,
            Some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION)
        );
        assert_eq!(epoch.helper_build_sha256.as_deref(), Some(helper_hash));
    }

    #[test]
    fn ownership_requests_omit_missing_tombstone_paths() -> Result<()> {
        let temp = TempDir::new()?;
        let existing = temp.path().join("existing");
        let missing = temp.path().join("missing");
        fs::create_dir(&existing)?;

        assert_eq!(
            existing_ownership_roots(&[missing, existing.clone(), existing.clone()])?,
            vec![existing]
        );
        Ok(())
    }

    #[test]
    fn ownership_root_metadata_errors_are_not_treated_as_tombstones() {
        let root = PathBuf::from("/unreadable/root");
        let error = existing_ownership_roots_with(std::slice::from_ref(&root), |_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture denied",
            ))
        })
        .expect_err("metadata errors must make ownership evidence incomplete");

        let message = format!("{error:#}");
        assert!(message.contains(root.to_string_lossy().as_ref()));
        assert!(message.contains("fixture denied"));
    }

    #[test]
    fn routine_execution_captures_fresh_ownership_and_skips_idle_repositories() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let aggregate_manifest = temp.path().join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate_manifest, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate_manifest.clone())
        };
        let phases = RefCell::new(Vec::new());
        let capture = |_: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            phases.borrow_mut().push(phase.to_string());
            record_execution_ownership(
                phase,
                1,
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations: Vec::new(),
                },
                Duration::from_millis(1),
                metrics,
            )
        };
        let options = CleanupOptions {
            execute: true,
            stale_days: 14,
            generated_days: 0,
            generated_activity_only: true,
            check_in_use: true,
            generated_config: GeneratedDirConfig::default(),
            cargo_lock_timeout: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            prune_pnpm_store: false,
            now: now(),
        };

        let idle = cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            options.clone(),
            &capture,
            &write_root,
        )?;
        assert_eq!(phases.borrow().as_slice(), ["initial_plan"]);
        assert_eq!(
            idle.manifest
                .execution_metrics
                .as_ref()
                .context("execution metrics are absent")?
                .repository_refreshes,
            0
        );

        phases.borrow_mut().clear();
        let candidate = repo.join(".turbo");
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("artifact"), "fixture")?;
        let stale = system_time_to_unix(SystemTime::now())
            .context("system time does not fit in Unix time")?
            - 30 * 86_400;
        set_mtime(&candidate.join("artifact"), stale)?;
        set_mtime(&candidate, stale)?;
        let executed = cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            options,
            &capture,
            &write_root,
        )?;
        assert_eq!(phases.borrow().len(), 2);
        assert_eq!(phases.borrow()[0], "initial_plan");
        assert!(phases.borrow()[1].starts_with("routine_execute:"));
        assert!(
            !candidate.exists(),
            "routine candidate was retained: {:#?}",
            executed.manifest.repositories[0].manifest.generated_dirs
        );
        let metrics = executed
            .manifest
            .execution_metrics
            .as_ref()
            .context("execution metrics are absent")?;
        assert_eq!(metrics.ownership_snapshots, 2);
        assert_eq!(metrics.repository_refreshes, 1);
        assert_eq!(metrics.generated_deletions, 1);
        revalidate_pressure_worktree(&executed.manifest.repositories[0].manifest, &repo)?;
        Ok(())
    }

    #[test]
    fn refused_git_removal_does_not_abort_later_routine_or_pressure_cleanup() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let blocked = temp.path().join("a-blocked");
        let removable = temp.path().join("b-removable");
        add_worktree(&repo, &blocked, "blocked-branch")?;
        add_worktree(&repo, &removable, "removable-branch")?;
        let blocked = fs::canonicalize(blocked)?;
        let removable = fs::canonicalize(removable)?;
        let (_later_temp, later_repo) = init_repo()?;
        let later_repo = fs::canonicalize(later_repo)?;
        let routine_cache = later_repo.join(".turbo");
        let pressure_cache = repo.join(".turbo");
        for (cache, age_days) in [(&routine_cache, 40), (&pressure_cache, 2)] {
            fs::create_dir(cache)?;
            fs::write(cache.join("artifact"), "regenerable fixture")?;
            let modified = system_time_to_unix(SystemTime::now())
                .context("invalid fixture time")?
                - age_days * 86_400;
            set_mtime(&cache.join("artifact"), modified)?;
            set_mtime(cache, modified)?;
        }
        let aggregate_path = temp.path().join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate_path, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate_path.clone())
        };
        let locked = Cell::new(false);
        let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            if phase == format!("routine_execute:{}", repo.display()) && !locked.replace(true) {
                // Refuse the planned removal in Git itself, after fresh planning.
                // No permission dependence or process-global command mock.
                git_output(&repo, ["worktree", "lock", blocked.to_str().unwrap()]).unwrap();
            }
            record_execution_ownership(
                phase,
                paths.len(),
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations: Vec::new(),
                },
                Duration::from_millis(1),
                metrics,
            )
        };
        let run = cleanup_repositories_with_capture(
            &[fs::canonicalize(temp.path())?, later_repo.clone()],
            &[repo.clone(), later_repo],
            CleanupOptions {
                execute: true,
                stale_days: 30,
                generated_days: 30,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(fixture_pressure_policy(
                    fs4::total_space(&repo)?,
                    fs4::total_space(&repo)?,
                )),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: SystemTime::now(),
            },
            &capture,
            &write_root,
        )?;

        assert!(blocked.join("README.md").exists(), "no forced removal");
        assert!(!removable.exists(), "later worktree must still be removed");
        assert!(
            !routine_cache.exists(),
            "later repository must still run: {:#?}",
            run.manifest
        );
        assert!(
            !pressure_cache.exists(),
            "pressure cleanup must still run: {:#?}",
            run.manifest
        );
        let metrics = run.manifest.execution_metrics.as_ref().unwrap();
        assert!(metrics.pressure_epochs > 0);
        let refusals = &metrics.candidate_refusals;
        assert_eq!(refusals.len(), 1, "{refusals:#?}");
        assert_eq!(refusals[0].candidate, blocked);
        assert!(refusals[0].reason.contains("locked"), "{refusals:#?}");
        assert!(refusals[0].reason.contains("no force retry"));
        let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&aggregate_path)?)?;
        assert_eq!(
            persisted["execution_metrics"]["candidate_refusals"][0]["reason"],
            refusals[0].reason
        );
        assert!(persisted["pressure"]["final_observations"].is_array());
        git_output(&repo, ["worktree", "unlock", blocked.to_str().unwrap()])?;
        Ok(())
    }

    #[test]
    fn classify_generated_removal_result_handles_permission_denied() -> Result<()> {
        assert_eq!(
            classify_generated_removal_result(Ok(()))?,
            GeneratedRemoval::Removed
        );
        assert_eq!(
            classify_generated_removal_result(Err(io::Error::from(io::ErrorKind::NotFound)))?,
            GeneratedRemoval::Absent
        );
        match classify_generated_removal_result(Err(io::Error::from(
            io::ErrorKind::PermissionDenied,
        )))? {
            GeneratedRemoval::Kept(reason) => {
                assert!(
                    reason.contains("refused by permissions") && reason.contains("no chmod retry"),
                    "{reason}"
                );
            }
            other => panic!("expected Kept refusal, got {other:?}"),
        }
        assert!(classify_generated_removal_result(Err(io::Error::other("io failure"))).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn permission_denied_generated_removal_records_refusal_and_continues() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreWritable(PathBuf);
        impl Drop for RestoreWritable {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }

        let (temp, repo) = init_repo()?;
        // Privileged users (e.g. root with CAP_DAC_OVERRIDE in containers) can
        // delete entries inside 0o555 directories; skip the OS-enforced assertion
        // if the current process bypasses read-only directory permissions.
        let probe = temp.path().join("dac-probe");
        fs::create_dir_all(&probe)?;
        fs::write(probe.join("artifact"), "probe")?;
        {
            let _restore_probe = RestoreWritable(probe.clone());
            fs::set_permissions(&probe, fs::Permissions::from_mode(0o555))?;
            match fs::remove_dir_all(&probe) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
                Err(error) => return Err(error.into()),
            }
        }
        fs::remove_dir_all(&probe)?;

        let repo = fs::canonicalize(repo)?;
        fs::write(repo.join(".gitignore"), "out/\n")?;
        git_output(&repo, ["add", ".gitignore"])?;
        git_output(&repo, ["commit", "-m", "Ignore generated out"])?;

        let blocked = repo.join("a-blocked/out");
        let removable = repo.join("b-removable/out");
        let old =
            system_time_to_unix(SystemTime::now()).context("invalid fixture time")? - 40 * 86_400;
        for dir in [&blocked, &removable] {
            fs::create_dir_all(dir)?;
            let file = dir.join("artifact");
            fs::write(&file, "regenerable fixture")?;
            set_mtime(&file, old)?;
            set_mtime(dir, old)?;
        }
        let _restore = RestoreWritable(blocked.clone());
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o555))?;
        set_mtime(&blocked, old)?;

        let aggregate_path = temp.path().join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate_path, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate_path.clone())
        };
        let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            record_execution_ownership(
                phase,
                paths.len(),
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations: Vec::new(),
                },
                Duration::from_millis(1),
                metrics,
            )
        };

        let run = cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 30,
                generated_days: 30,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::from_names(
                    false,
                    vec!["out".to_string()],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: SystemTime::now(),
            },
            &capture,
            &write_root,
        )?;

        assert!(blocked.exists(), "read-only generated dir must remain");
        assert!(
            !removable.exists(),
            "later writable generated dir must still be deleted"
        );
        let refusals = &run
            .manifest
            .execution_metrics
            .as_ref()
            .unwrap()
            .candidate_refusals;
        assert_eq!(refusals.len(), 1, "{refusals:#?}");
        assert_eq!(refusals[0].candidate, blocked);
        assert!(
            refusals[0].reason.contains("refused by permissions")
                && refusals[0].reason.contains("no chmod retry"),
            "{refusals:#?}"
        );
        Ok(())
    }

    #[test]
    fn incomplete_routine_helper_epoch_refuses_the_repository() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let candidate = repo.join(".turbo");
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("artifact"), "fixture")?;
        let stale = system_time_to_unix(SystemTime::now())
            .context("system time does not fit in Unix time")?
            - 30 * 86_400;
        set_mtime(&candidate.join("artifact"), stale)?;
        set_mtime(&candidate, stale)?;
        let aggregate_manifest = temp.path().join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate_manifest, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate_manifest.clone())
        };
        let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            let complete = phase == "initial_plan";
            record_execution_ownership(
                phase,
                paths.len(),
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND.to_string(),
                    protocol_version: Some(ownership_protocol::OWNERSHIP_PROTOCOL_VERSION),
                    helper_build_sha256: complete.then(|| {
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                            .to_string()
                    }),
                    complete,
                    error: (!complete).then(|| "helper unavailable".to_string()),
                    observations: Vec::new(),
                },
                Duration::from_millis(1),
                metrics,
            )
        };
        let run = cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 14,
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &capture,
            &write_root,
        )?;

        assert!(candidate.exists());
        let metrics = run
            .manifest
            .execution_metrics
            .context("execution metrics are absent")?;
        assert_eq!(metrics.ownership_incomplete_epochs, 1);
        assert!(metrics.candidate_refusals.iter().any(|refusal| {
            refusal.candidate == candidate
                && refusal.reason == "routine ownership epoch was incomplete"
        }));
        Ok(())
    }

    #[test]
    fn routine_execution_retains_a_candidate_when_its_worktree_becomes_owned() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let (candidate, dep_graph) = create_stale_incremental_target(&repo)?;
        let incremental_session = dep_graph
            .parent()
            .context("incremental fixture has no session directory")?
            .to_path_buf();
        let incremental_root = incremental_session
            .parent()
            .context("incremental fixture has no root directory")?
            .to_path_buf();
        let stale = system_time_to_unix(SystemTime::now())
            .context("system time does not fit in Unix time")?
            - 30 * 86_400;
        for path in [
            dep_graph,
            incremental_session,
            incremental_root.clone(),
            candidate.join("debug/incremental"),
            candidate.join("debug/.cargo-lock"),
            candidate.join("debug"),
            candidate.clone(),
        ] {
            set_mtime(&path, stale)?;
        }
        let candidate = fs::canonicalize(candidate)?;
        let incremental_root = fs::canonicalize(incremental_root)?;
        let aggregate_manifest = temp.path().join("aggregate.json");
        let owned_path = repo.join("src/held.rs");
        let owned_worktree = repo.clone();
        let capture = |_: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            let observations = if phase.starts_with("routine_execute:") {
                vec![ProcessOwnershipObservation {
                    pid: Some(42),
                    command: Some("fixture".to_string()),
                    evidence_kind: ProcessOwnershipEvidenceKind::ProcessCwd,
                    observed_path: owned_path.clone(),
                    matched_path: owned_worktree.clone(),
                }]
            } else {
                Vec::new()
            };
            record_execution_ownership(
                phase,
                1,
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations,
                },
                Duration::from_millis(1),
                metrics,
            )
        };
        let run = cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 14,
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::from_names_with_default_sweeps(
                    false,
                    false,
                    vec!["target".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec![SweepStrategy {
                        name: "target".to_string(),
                        tool: SweepTool::RustcIncremental,
                        limit: SweepLimit::AgeDays { days: 7 },
                    }],
                ),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &capture,
            &|manifest| {
                fs::write(&aggregate_manifest, serde_json::to_vec_pretty(manifest)?)?;
                Ok(aggregate_manifest.clone())
            },
        )?;
        assert!(candidate.exists());
        assert!(
            !incremental_root.exists(),
            "execution-time ownership should retain target and run its granular fallback sweep"
        );
        let metrics = run
            .manifest
            .execution_metrics
            .as_ref()
            .context("execution metrics are absent")?;
        assert_eq!(metrics.ownership_snapshots, 2);
        assert_eq!(
            planned(&run.manifest.repositories[0], &candidate)?.action,
            GeneratedDirAction::Delete,
            "the plan still records what was planned"
        );
        assert_eq!(metrics.generated_deletions, 0);
        let refusal = metrics
            .candidate_refusals
            .iter()
            .find(|refusal| refusal.candidate == candidate)
            .context("the kept deletion was not recorded as a refusal")?;
        assert_eq!(refusal.worktree, repo);
        assert_eq!(
            refusal.reason,
            "its worktree has current or incomplete ownership evidence"
        );
        let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&aggregate_manifest)?)?;
        assert_eq!(
            persisted["execution_metrics"]["candidate_refusals"][0]["reason"],
            refusal.reason
        );
        Ok(())
    }

    #[test]
    fn routine_execution_does_not_sweep_a_directly_owned_candidate() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let (candidate, dep_graph) = create_stale_incremental_target(&repo)?;
        let incremental_session = dep_graph
            .parent()
            .context("incremental fixture has no session directory")?
            .to_path_buf();
        let incremental_root = incremental_session
            .parent()
            .context("incremental fixture has no root directory")?
            .to_path_buf();
        let stale = system_time_to_unix(SystemTime::now())
            .context("system time does not fit in Unix time")?
            - 30 * 86_400;
        for path in [
            dep_graph.clone(),
            incremental_session,
            incremental_root.clone(),
            candidate.join("debug/incremental"),
            candidate.join("debug/.cargo-lock"),
            candidate.join("debug"),
            candidate.clone(),
        ] {
            set_mtime(&path, stale)?;
        }
        let candidate = fs::canonicalize(candidate)?;
        let incremental_root = fs::canonicalize(incremental_root)?;
        let aggregate_manifest = temp.path().join("aggregate.json");
        let owned_candidate = candidate.clone();
        let capture = |_: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            let observations = if phase.starts_with("routine_execute:") {
                vec![ProcessOwnershipObservation {
                    pid: Some(42),
                    command: Some("fixture".to_string()),
                    evidence_kind: ProcessOwnershipEvidenceKind::OpenFile,
                    observed_path: dep_graph.clone(),
                    matched_path: owned_candidate.clone(),
                }]
            } else {
                Vec::new()
            };
            record_execution_ownership(
                phase,
                1,
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations,
                },
                Duration::from_millis(1),
                metrics,
            )
        };
        cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 14,
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::from_names_with_default_sweeps(
                    false,
                    false,
                    vec!["target".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec![SweepStrategy {
                        name: "target".to_string(),
                        tool: SweepTool::RustcIncremental,
                        limit: SweepLimit::AgeDays { days: 7 },
                    }],
                ),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &capture,
            &|manifest| {
                fs::write(&aggregate_manifest, serde_json::to_vec_pretty(manifest)?)?;
                Ok(aggregate_manifest.clone())
            },
        )?;

        assert!(candidate.exists());
        assert!(
            incremental_root.exists(),
            "direct candidate ownership must suppress both wholesale deletion and fallback sweeps"
        );
        Ok(())
    }

    #[test]
    fn routine_execution_suppresses_a_planned_sweep_that_becomes_owned() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let (candidate, dep_graph) = create_stale_incremental_target(&repo)?;
        let incremental_root = dep_graph
            .parent()
            .and_then(Path::parent)
            .context("incremental fixture has no root directory")?
            .to_path_buf();
        let candidate = fs::canonicalize(candidate)?;
        let incremental_root = fs::canonicalize(incremental_root)?;
        let aggregate_manifest = temp.path().join("aggregate.json");
        let owned_candidate = candidate.clone();
        let capture = |_: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            let observations = if phase.starts_with("routine_execute:") {
                vec![ProcessOwnershipObservation {
                    pid: Some(42),
                    command: Some("fixture".to_string()),
                    evidence_kind: ProcessOwnershipEvidenceKind::OpenFile,
                    observed_path: dep_graph.clone(),
                    matched_path: owned_candidate.clone(),
                }]
            } else {
                Vec::new()
            };
            record_execution_ownership(
                phase,
                1,
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations,
                },
                Duration::from_millis(1),
                metrics,
            )
        };
        let run = cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::from_names_with_default_sweeps(
                    false,
                    false,
                    vec!["target".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec![SweepStrategy {
                        name: "target".to_string(),
                        tool: SweepTool::RustcIncremental,
                        limit: SweepLimit::AgeDays { days: 7 },
                    }],
                ),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &capture,
            &|manifest| {
                fs::write(&aggregate_manifest, serde_json::to_vec_pretty(manifest)?)?;
                Ok(aggregate_manifest.clone())
            },
        )?;

        assert!(candidate.exists());
        assert!(
            incremental_root.exists(),
            "a planned sweep must be suppressed when its candidate becomes directly owned"
        );
        assert_eq!(
            run.manifest
                .execution_metrics
                .as_ref()
                .context("execution metrics are absent")?
                .ownership_snapshots,
            2
        );
        Ok(())
    }

    #[test]
    fn owner_free_execution_fails_closed_when_ownership_checks_are_disabled() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join("node_modules/pkg");
        fs::create_dir_all(&candidate)?;
        fs::write(candidate.join("index.js"), "fixture")?;
        let stale = unix_days_before_now(30);
        for path in [
            candidate.join("index.js"),
            candidate,
            repo.join("node_modules"),
        ] {
            set_mtime(&path, stale)?;
        }
        let repo = fs::canonicalize(repo)?;
        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 14,
                    owner_free_generated: false,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            None,
        )?;
        let decision = run
            .manifest
            .generated_dirs
            .iter_mut()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Delete);
        decision.cleanup_class = CleanupClass::Pressure;
        decision.owner_free_pressure = true;
        run.manifest
            .pressure
            .as_mut()
            .context("missing pressure policy")?
            .owner_free_generated = true;

        execute_cleanup_manifest(
            &run.manifest,
            ExecutionPass::PressureGenerated(generated_rebuild_rank("node_modules")),
        )?;

        assert!(repo.join("node_modules").exists());
        Ok(())
    }

    #[test]
    fn optional_fallback_sweep_failure_does_not_block_stale_deletion() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::write(repo.join("Cargo.toml"), "not valid TOML")?;
        let target = repo.join("target/debug");
        fs::create_dir_all(&target)?;
        fs::write(target.join("artifact"), "fixture")?;
        let stale = unix_days_before_now(30);
        for path in [target.join("artifact"), target.clone(), repo.join("target")] {
            set_mtime(&path, stale)?;
        }
        let repo = fs::canonicalize(repo)?;
        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::from_names_with_default_sweeps(
                    false,
                    false,
                    vec!["target".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec![SweepStrategy {
                        name: "target".to_string(),
                        tool: SweepTool::RustcIncremental,
                        limit: SweepLimit::AgeDays { days: 7 },
                    }],
                ),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
        )?;
        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "target")
            .context("missing target decision")?;

        assert_eq!(decision.action, GeneratedDirAction::Delete);
        assert!(decision.sweeps.is_empty());
        Ok(())
    }

    #[test]
    fn triage_check_in_use_keeps_generated_dirs_in_owned_worktrees() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let generated = repo.join("node_modules/pkg");
        fs::create_dir_all(&generated)?;
        fs::write(generated.join("index.js"), "fixture")?;
        let stale = unix_days_before_now(30);
        for path in [
            generated.join("index.js"),
            generated,
            repo.join("node_modules"),
        ] {
            set_mtime(&path, stale)?;
        }
        let repo = fs::canonicalize(repo)?;
        let report = triage_with_protections(
            Some(&repo),
            TriageOptions {
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::from([
                repo.join("src/held.rs")
            ]))),
        )?;
        let decision = report
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;

        assert_eq!(decision.action, GeneratedDirAction::Skip);
        assert!(decision.worktree_in_use);
        assert!(decision
            .reason
            .contains("worktree has current process ownership"));
        Ok(())
    }

    #[test]
    fn routine_ownership_requests_only_actionable_worktrees() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join(".turbo");
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("artifact"), "stale")?;
        let stale = system_time_to_unix(SystemTime::now())
            .context("system time does not fit in Unix time")?
            - 30 * 86_400;
        set_mtime(&candidate.join("artifact"), stale)?;
        set_mtime(&candidate, stale)?;
        let repo = fs::canonicalize(repo)?;
        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let repository = CleanupRun {
            manifest_path: PathBuf::from("/fixture"),
            manifest: run.manifest,
        };
        let paths = repository_routine_ownership_paths(&repository);
        assert_eq!(paths, vec![repo]);
        Ok(())
    }

    #[test]
    fn pressure_worktree_ownership_requests_only_actionable_worktrees() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let linked = temp.path().join("linked");
        add_worktree(&repo, &linked, "linked-branch")?;
        let repo = fs::canonicalize(repo)?;
        let linked = fs::canonicalize(linked)?;
        let mut run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let linked_decision = run
            .manifest
            .worktrees
            .iter_mut()
            .find(|decision| decision.path == linked)
            .context("linked worktree decision is absent")?;
        linked_decision.action = WorktreeAction::Remove;
        linked_decision.cleanup_class = CleanupClass::Pressure;
        let paths = repository_worktree_ownership_paths(&CleanupRun {
            manifest_path: PathBuf::from("/fixture"),
            manifest: run.manifest,
        });
        assert_eq!(paths, vec![linked]);
        assert!(!paths.contains(&repo));
        Ok(())
    }

    #[test]
    fn pressure_worktree_revalidation_supports_an_unborn_head() -> Result<()> {
        let temp = TempDir::new()?;
        let repo = temp.path().join("repo");
        fs::create_dir(&repo)?;
        git_output(&repo, ["init"])?;
        let repo = fs::canonicalize(repo)?;
        let mut run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        revalidate_pressure_worktree(&run.manifest, &repo)?;
        assert_eq!(pressure_worktree_head(&repo)?, None);
        let prepared = pressure_worktree_source_baseline(&repo, &[])?;
        revalidate_prepared_pressure_worktree_identity(&run.manifest, &repo, &prepared)?;
        refresh_planned_worktree_source(&mut run.manifest, &repo)?;
        Ok(())
    }

    #[test]
    fn realized_reclaim_sums_each_observed_filesystem() {
        let observation = |filesystem: &str, available_bytes| PressureObservation {
            path: PathBuf::from(format!("/{filesystem}")),
            filesystem: filesystem.to_string(),
            available_bytes,
            total_bytes: 1_000,
        };
        let before = [observation("first", 100), observation("second", 200)];
        let after = [observation("first", 150), observation("second", 280)];
        assert_eq!(realized_reclaim(&before, &after), 130);
    }

    #[test]
    fn routine_reclaim_metrics_observe_a_surviving_worktree_parent() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let linked = temp.path().join("routine-removal");
        add_worktree(&repo, &linked, "routine-removal-branch")?;
        let linked = fs::canonicalize(linked)?;
        let mut run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 0,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let decision = run
            .manifest
            .worktrees
            .iter_mut()
            .find(|decision| decision.path == linked)
            .context("missing linked worktree decision")?;
        decision.action = WorktreeAction::Remove;
        decision.cleanup_class = CleanupClass::Routine;

        let paths = routine_execution_observation_paths(&run.manifest)?;
        let parent = linked
            .parent()
            .context("linked worktree has no surviving parent")?
            .to_path_buf();
        assert!(paths.contains(&parent));
        assert!(!paths.contains(&linked));
        Ok(())
    }

    #[test]
    fn pressure_execution_deletes_only_the_selected_generated_candidate() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let linked = repo.with_file_name("linked");
        add_worktree(&repo, &linked, "linked-branch")?;
        let first = repo.join(".turbo");
        let second = linked.join(".turbo");
        fs::create_dir_all(&first)?;
        fs::create_dir_all(&second)?;
        fs::write(first.join("artifact"), "first")?;
        fs::write(second.join("artifact"), "second")?;
        let first = fs::canonicalize(first)?;
        let second = fs::canonicalize(second)?;
        let decision = |path: PathBuf| -> Result<GeneratedDirDecision> {
            let identity = generated_dir_identity(&path)?;
            let (mtime_unix, mtime_nanos) =
                exact_sampled_mtime(&path, GENERATED_MTIME_SAMPLE_DEPTH)?;
            Ok(GeneratedDirDecision {
                worktree_path: path
                    .parent()
                    .context("candidate has no worktree")?
                    .to_path_buf(),
                path: path.clone(),
                name: ".turbo".to_string(),
                has_tracked_files: false,
                mtime: None,
                mtime_unix: Some(mtime_unix),
                mtime_nanos: Some(mtime_nanos),
                effective_days: 1,
                in_use: false,
                ownership_evidence_complete: true,
                worktree_in_use: false,
                owner_free_pressure: false,
                protection: None,
                cleanup_class: CleanupClass::Pressure,
                identity: Some(identity.clone()),
                measurement: Some(GeneratedDirMeasurement {
                    measured_at_unix: 1,
                    filesystem: identity.filesystem,
                    complete: true,
                    visited_entries: 1,
                    metrics: InventoryMetrics {
                        private_reclaimable_complete: true,
                        ..InventoryMetrics::default()
                    },
                }),
                source_dirty_count_without_candidate: Some(0),
                source_status_sha256_without_candidate: Some("fixture".to_string()),
                sweeps: Vec::new(),
                action: GeneratedDirAction::Delete,
                reason: "pressure fixture".to_string(),
            })
        };
        let repo = fs::canonicalize(repo)?;
        let manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            repo_root: repo.clone(),
            current_worktree: repo.clone(),
            git_common_dir: fs::canonicalize(repo.join(".git"))?,
            stale_days: 14,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: true,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: Some(PressurePolicy {
                enter_bytes: u64::MAX - 1,
                target_bytes: u64::MAX,
                generated_days: 1,
                stale_days: 7,
                owner_free_generated: false,
                active: true,
                entered_filesystems: vec![filesystem_key(&repo)?],
            }),
            pull_requests: None,
            worktree_archive: None,
            generated_delete_names: Vec::new(),
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: true,
            prune_output: String::new(),
            worktrees: Vec::new(),
            generated_dirs: vec![decision(first.clone())?, decision(second.clone())?],
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };

        let snapshot = OpenHandleSnapshot::Available(HashSet::new());
        execute_cleanup_manifest_matching_with_snapshot(
            &manifest,
            ExecutionPass::PressureGenerated(0),
            Some(&first),
            Some(&snapshot),
            None,
            None,
            &OwnershipPolicy::default(),
        )?;
        assert!(!first.exists());
        assert!(second.exists());
        Ok(())
    }

    fn cleanup_repositories_in_temp(
        temp: &TempDir,
        roots: &[PathBuf],
        repositories: &[PathBuf],
        options: CleanupOptions,
    ) -> Result<RootCleanupRun> {
        let aggregate_path = temp.path().join("aggregate.json");
        let ownership = OwnershipPolicy::default();
        let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            capture_execution_open_handles_with_policy(paths, phase, metrics, &ownership)
        };
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate_path, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate_path.clone())
        };
        cleanup_repositories_with_capture(roots, repositories, options, &capture, &write_root)
    }

    #[test]
    fn pressure_target_must_fit_the_configured_filesystem() -> Result<()> {
        let temp = TempDir::new()?;
        let error = cleanup_repositories_in_temp(
            &temp,
            &[temp.path().to_path_buf()],
            &[],
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: false,
                    active: false,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )
        .expect_err("impossible pressure target should fail before planning");
        assert!(error
            .to_string()
            .contains("exceeds total filesystem capacity"));
        Ok(())
    }

    #[test]
    fn pressure_capacity_validation_ignores_filesystems_that_did_not_enter() -> Result<()> {
        let mut policy = PressurePolicy {
            enter_bytes: 100,
            target_bytes: 150,
            generated_days: 1,
            stale_days: 7,
            owner_free_generated: false,
            active: false,
            entered_filesystems: Vec::new(),
        };
        let observations = vec![
            PressureObservation {
                path: PathBuf::from("/pressured"),
                filesystem: "pressured".to_string(),
                available_bytes: 50,
                total_bytes: 200,
            },
            PressureObservation {
                path: PathBuf::from("/healthy-small"),
                filesystem: "healthy-small".to_string(),
                available_bytes: 120,
                total_bytes: 120,
            },
        ];

        activate_pressure_policy(&mut policy, &observations)?;
        assert_eq!(policy.entered_filesystems, vec!["pressured"]);
        assert!(policy.active);
        Ok(())
    }

    #[test]
    fn root_pressure_scheduler_shares_satisfied_filesystems_across_candidates() -> Result<()> {
        let temp = TempDir::new()?;
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir_all(&first)?;
        fs::create_dir_all(&second)?;
        let filesystem = filesystem_key(&first)?;
        let manifest = RootCleanupManifest {
            manifest_version: MANIFEST_VERSION,
            retention_review: None,
            executable: None,
            generated_measurement_progress: None,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            roots: vec![temp.path().to_path_buf()],
            pressure: Some(PressureRunDecision {
                policy: PressurePolicy {
                    enter_bytes: u64::MAX,
                    target_bytes: 0,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: false,
                    active: true,
                    entered_filesystems: vec![filesystem.clone()],
                },
                observations: Vec::new(),
                final_observations: None,
            }),
            repositories: Vec::new(),
            execution_metrics: None,
        };
        let mut satisfied_filesystems = HashSet::new();

        assert!(!root_pressure_should_continue(
            &manifest,
            &first,
            &mut satisfied_filesystems,
        )?);
        assert!(satisfied_filesystems.contains(&filesystem));
        assert!(!root_pressure_should_continue(
            &manifest,
            &second,
            &mut satisfied_filesystems,
        )?);

        Ok(())
    }

    #[test]
    fn pressure_preflight_observes_roots_and_live_worktrees_without_discovering_candidates(
    ) -> Result<()> {
        let (temp, repo) = init_repo()?;
        let linked = temp.path().join("pressure-linked");
        add_worktree(&repo, &linked, "pressure-linked-branch")?;
        fs::create_dir_all(linked.join("target/debug"))?;
        fs::write(linked.join("target/debug/.cargo-lock"), "")?;
        let removed = temp.path().join("pressure-removed");
        add_worktree(&repo, &removed, "pressure-removed-branch")?;
        fs::remove_dir_all(&removed)?;
        let root = fs::canonicalize(temp.path())?;

        let paths =
            pressure_preflight_paths(std::slice::from_ref(&root), std::slice::from_ref(&repo))?;

        let linked = fs::canonicalize(linked)?;
        assert_eq!(
            paths.iter().collect::<HashSet<_>>(),
            HashSet::from([&root, &fs::canonicalize(&repo)?, &linked]),
            "only the root and worktrees that still exist are observed up front"
        );

        // The plan lists the candidate the preflight left out. On one
        // filesystem its coverage is already complete, so nothing is added.
        let run = completion_fixture_run(&linked)?;
        assert!(run
            .manifest
            .generated_dirs
            .iter()
            .any(|decision| decision.path == linked.join("target")));
        let mut policy = fixture_pressure_policy(0, 0);
        let mut observations = observe_free_space(&paths)?;
        activate_pressure_policy(&mut policy, &observations)?;
        let observed_before = observations.len();
        assert!(!cover_planned_pressure_filesystems(
            &mut policy,
            &mut observations,
            std::slice::from_ref(&run),
            observe_free_space,
        )?);
        assert_eq!(observations.len(), observed_before);
        Ok(())
    }

    fn fixture_pressure_policy(enter_bytes: u64, target_bytes: u64) -> PressurePolicy {
        PressurePolicy {
            enter_bytes,
            target_bytes,
            generated_days: 1,
            stale_days: 7,
            owner_free_generated: false,
            active: false,
            entered_filesystems: Vec::new(),
        }
    }

    /// A candidate behind a nested mount is on a filesystem that neither its
    /// root nor its worktree reveals. The fixture stands in for that mount by
    /// reporting the candidate on a device of its own.
    #[test]
    fn planned_candidates_extend_pressure_coverage_to_nested_filesystems() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let candidate = completion_fixture_root(&repo, "node_modules", 1)?;
        let run = completion_fixture_run(&repo)?;
        let nested = |available_bytes: u64, total_bytes: u64| {
            let candidate = candidate.clone();
            move |paths: &[PathBuf]| {
                assert!(
                    paths.contains(&candidate),
                    "every planned candidate must be offered for observation"
                );
                Ok(vec![PressureObservation {
                    path: candidate.clone(),
                    filesystem: "device:nested".to_string(),
                    available_bytes,
                    total_bytes,
                }])
            }
        };
        let preflight = || -> Result<_> {
            let mut policy = fixture_pressure_policy(100, 500);
            let observations = vec![PressureObservation {
                path: repo.clone(),
                filesystem: "device:root".to_string(),
                available_bytes: 1_000,
                total_bytes: 10_000,
            }];
            activate_pressure_policy(&mut policy, &observations)?;
            assert!(!policy.active);
            Ok((policy, observations))
        };

        // Under its entry threshold: the plan was classified without it.
        let (mut policy, mut observations) = preflight()?;
        assert!(cover_planned_pressure_filesystems(
            &mut policy,
            &mut observations,
            std::slice::from_ref(&run),
            nested(10, 1_000),
        )?);
        assert!(policy.active);
        assert_eq!(policy.entered_filesystems, ["device:nested"]);
        assert_eq!(observations.len(), 2);

        // Ample space: it is recorded, and the plan already stands.
        let (mut policy, mut observations) = preflight()?;
        assert!(!cover_planned_pressure_filesystems(
            &mut policy,
            &mut observations,
            std::slice::from_ref(&run),
            nested(900, 1_000),
        )?);
        assert!(!policy.active);
        assert_eq!(observations.len(), 2);

        // Activation rules still apply to a filesystem found this way.
        let (mut policy, mut observations) = preflight()?;
        let error = cover_planned_pressure_filesystems(
            &mut policy,
            &mut observations,
            std::slice::from_ref(&run),
            nested(10, 400),
        )
        .expect_err("a reclaim target above the nested filesystem's capacity is refused");
        assert!(error
            .to_string()
            .contains("exceeds total filesystem capacity"));
        Ok(())
    }

    #[test]
    fn root_cleanup_plans_only_worktrees_within_configured_roots() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let selected = temp.path().join("selected-linked");
        let sibling = temp.path().join("sibling-linked");
        add_worktree(&repo, &selected, "selected-linked-branch")?;
        add_worktree(&repo, &sibling, "sibling-linked-branch")?;
        fs::create_dir_all(selected.join(".next/cache"))?;
        fs::create_dir_all(sibling.join(".next/cache"))?;
        fs::write(selected.join(".next/cache/selected"), "selected")?;
        fs::write(sibling.join(".next/cache/sibling"), "sibling")?;

        let selected = fs::canonicalize(selected)?;
        let run = cleanup_repositories_in_temp(
            &temp,
            std::slice::from_ref(&selected),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;

        let repository = &run.manifest.repositories[0].manifest;
        assert_eq!(repository.worktrees.len(), 1);
        assert_eq!(repository.worktrees[0].path, selected);
        assert_eq!(repository.generated_dirs.len(), 1);
        assert_eq!(repository.generated_dirs[0].path, selected.join(".next"));
        assert!(!repository.metadata_prune_enabled);
        assert!(repository.prune_output.is_empty());
        Ok(())
    }

    #[test]
    fn root_cleanup_retains_prunable_metadata_it_cannot_execute() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let scope = temp.path().join("scope");
        fs::create_dir_all(&scope)?;
        let missing = scope.join("missing-linked");
        add_worktree(&repo, &missing, "missing-linked-branch")?;
        fs::remove_dir_all(&missing)?;
        let scope = fs::canonicalize(scope)?;

        let run = cleanup_repositories_in_temp(
            &temp,
            std::slice::from_ref(&scope),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;

        let repository = &run.manifest.repositories[0].manifest;
        let decision = repository
            .worktrees
            .iter()
            .find(|decision| decision.metadata_prunable)
            .context("missing root-scoped prunable metadata decision")?;
        assert_eq!(decision.action, WorktreeAction::Keep);
        assert!(decision.reason.contains("root-scoped cleanup"));
        assert!(!repository.metadata_prune_enabled);
        assert!(repository.prune_output.is_empty());
        Ok(())
    }

    #[test]
    fn pressure_candidates_are_gated_by_entered_filesystem() -> Result<()> {
        let temp = TempDir::new()?;
        let filesystem = filesystem_key(temp.path())?;
        let mut policy = PressurePolicy {
            enter_bytes: u64::MAX - 1,
            target_bytes: u64::MAX,
            generated_days: 1,
            stale_days: 7,
            owner_free_generated: false,
            active: true,
            entered_filesystems: vec!["different-filesystem".to_string()],
        };
        assert!(!pressure_applies(temp.path(), Some(&policy))?);
        policy.entered_filesystems = vec![filesystem];
        assert!(pressure_applies(temp.path(), Some(&policy))?);
        Ok(())
    }

    #[test]
    fn vanished_pressure_candidate_is_already_reclaimed() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let cache = repo.join("node_modules/pkg");
        fs::create_dir_all(&cache)?;
        fs::write(cache.join("index.js"), "fixture")?;
        let old = unix_days_before_now(3);
        set_mtime(&cache.join("index.js"), old)?;
        set_mtime(&cache, old)?;
        set_mtime(&repo.join("node_modules"), old)?;
        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: false,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        fs::remove_dir_all(repo.join("node_modules"))?;
        execute_cleanup_manifest(&run.manifest, ExecutionPass::PressureGenerated(3))?;
        Ok(())
    }

    #[test]
    fn explicit_worktree_protection_suppresses_generated_deletes_and_sweeps() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("target/debug"))?;
        fs::write(repo.join("target/debug/.cargo-lock"), "")?;
        fs::write(repo.join("target/debug/artifact"), "fixture")?;
        let context = repo_context(Some(&repo))?;
        let worktrees = inspect_worktrees(&context, now())?;
        let protected_path = fs::canonicalize(&repo)?;
        let lease = ProtectionLease {
            id: "p-generated-fixture".to_string(),
            path: protected_path,
            reason: "focused tests".to_string(),
            created_at_unix: 1,
            expires_at_unix: u64::MAX,
        };

        let generated = scan_generated_dirs(
            &worktrees,
            &GeneratedDirConfig::default(),
            &[lease],
            GeneratedScanPolicy {
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: false,
                check_worktree_in_use: false,
                open_handle_snapshot: None,
                now: now(),
                pressure: None,
            },
        )?;
        let target = generated
            .iter()
            .find(|decision| decision.name == "target")
            .context("missing target decision")?;
        assert_eq!(target.action, GeneratedDirAction::Skip);
        assert!(target.sweeps.is_empty());
        assert_eq!(
            target.protection.as_ref().map(|item| item.id.as_str()),
            Some("p-generated-fixture")
        );
        Ok(())
    }

    #[test]
    fn branch_ref_survives_worktree_removal() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("remove-me");
        add_worktree(&repo, &worktree, "remove-me-branch")?;

        let options = CleanupOptions {
            execute: true,
            stale_days: 30,
            generated_days: 7,
            generated_activity_only: false,
            check_in_use: false,
            generated_config: GeneratedDirConfig::default(),
            cargo_lock_timeout: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            prune_pnpm_store: false,
            now: now(),
        };
        cleanup(Some(&repo), options)?;

        assert!(!worktree.exists());
        let refs = git_output(&repo, ["show-ref", "--heads", "remove-me-branch"])?;
        assert!(refs.contains("refs/heads/remove-me-branch"));
        Ok(())
    }

    #[test]
    fn routine_worktree_removal_precedes_nested_cargo_cleanup() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("remove-before-target");
        add_worktree(&repo, &worktree, "remove-before-target-branch")?;
        let profile = worktree.join("target/debug");
        fs::create_dir_all(&profile)?;
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(profile.join(".cargo-lock"))?;
        lock.lock()?;

        cleanup(
            Some(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 0,
                generated_days: 0,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: Some(Duration::from_millis(20)),
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;

        assert!(!worktree.exists());
        lock.unlock()?;
        Ok(())
    }

    #[test]
    fn generated_dirs_are_removed_only_when_untracked() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("generated");
        add_worktree(&repo, &worktree, "generated-branch")?;
        fs::create_dir_all(worktree.join("node_modules/pkg"))?;
        fs::write(
            worktree.join("node_modules/pkg/index.js"),
            "module.exports = 1\n",
        )?;

        fs::create_dir_all(worktree.join("tracked-target"))?;
        fs::write(worktree.join("tracked-target/file.txt"), "tracked\n")?;
        git_output(&worktree, ["add", "tracked-target/file.txt"])?;
        commit_with_date(&worktree, "tracked target", "2025-01-02T00:00:00Z")?;
        fs::create_dir_all(worktree.join("target"))?;
        fs::write(worktree.join("target/cache"), "cache\n")?;

        let options = CleanupOptions {
            execute: true,
            stale_days: 10_000,
            generated_days: 7,
            generated_activity_only: false,
            check_in_use: false,
            generated_config: GeneratedDirConfig::default(),
            cargo_lock_timeout: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            prune_pnpm_store: false,
            now: now(),
        };
        cleanup(Some(&repo), options)?;

        assert!(!worktree.join("node_modules").exists());
        assert!(!worktree.join("target").exists());
        assert!(worktree.join("tracked-target/file.txt").exists());
        Ok(())
    }

    #[test]
    fn cleanup_manifest_measures_generated_delete_candidates() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let canonical_repo = fs::canonicalize(&repo)?;
        let package = repo.join("node_modules/pkg");
        fs::create_dir_all(&package)?;
        fs::write(package.join("index.js"), vec![b'x'; 16 * 1024])?;
        let old = unix_days_before_now(10);
        set_mtime(&package.join("index.js"), old)?;
        set_mtime(&package, old)?;
        set_mtime(&repo.join("node_modules"), old)?;

        let run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Delete);
        let measurement = decision
            .measurement
            .as_ref()
            .context("missing generated directory measurement")?;
        assert!(measurement.complete);
        assert!(measurement.visited_entries >= 2);
        assert!(measurement.metrics.logical_bytes >= 16 * 1024);
        assert!(measurement.metrics.allocated_bytes > 0);
        let identity = decision
            .identity
            .as_ref()
            .context("missing generated directory identity")?;
        assert_eq!(identity.canonical_path, canonical_repo.join("node_modules"));
        #[cfg(unix)]
        assert!(identity.device.is_some() && identity.inode.is_some());
        let worktree = run
            .manifest
            .worktrees
            .iter()
            .find(|worktree| worktree.path == canonical_repo)
            .context("missing current worktree decision")?;
        assert!(worktree.head.is_some());
        assert!(worktree.status_sha256.is_some());
        assert!(decision.source_dirty_count_without_candidate.is_some());
        assert!(decision
            .source_status_sha256_without_candidate
            .as_ref()
            .is_some_and(|digest| digest.len() == 64));

        let json: serde_json::Value = serde_json::from_slice(&fs::read(&run.manifest_path)?)?;
        let serialized = json["generated_dirs"]
            .as_array()
            .context("generated_dirs is not an array")?
            .iter()
            .find(|entry| entry["name"] == "node_modules")
            .context("serialized node_modules decision is missing")?;
        assert!(serialized["measurement"]["metrics"]["allocated_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0));
        assert_eq!(
            serialized["identity"]["canonical_path"],
            canonical_repo.join("node_modules").display().to_string()
        );
        assert!(serialized["source_dirty_count_without_candidate"]
            .as_u64()
            .is_some());
        assert!(serialized["source_status_sha256_without_candidate"]
            .as_str()
            .is_some_and(|digest| digest.len() == 64));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn generated_measurement_canonicalizes_manifest_paths() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join("node_modules");
        fs::create_dir_all(candidate.join("pkg"))?;
        fs::write(candidate.join("pkg/index.js"), "fixture\n")?;
        let old = unix_days_before_now(10);
        set_mtime(&candidate.join("pkg/index.js"), old)?;
        set_mtime(&candidate.join("pkg"), old)?;
        set_mtime(&candidate, old)?;

        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            None,
        )?;
        let alias = repo
            .parent()
            .context("repository has no parent")?
            .join("repo-alias");
        std::os::unix::fs::symlink(&repo, &alias)?;
        let previous_worktree = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?
            .worktree_path
            .clone();
        let decision = run
            .manifest
            .generated_dirs
            .iter_mut()
            .find(|decision| decision.name == "node_modules")
            .context("missing mutable node_modules decision")?;
        decision.path = alias.join("node_modules");
        decision.worktree_path = alias.clone();
        for worktree in &mut run.manifest.worktrees {
            if worktree.path == previous_worktree {
                worktree.path = alias.clone();
            }
        }
        if run.manifest.current_worktree == previous_worktree {
            run.manifest.current_worktree = alias.clone();
        }
        if run.manifest.repo_root == previous_worktree {
            run.manifest.repo_root = alias;
        }

        let canonical_repo = fs::canonicalize(&repo)?;
        measure_cleanup_runs_matching(
            std::slice::from_mut(&mut run),
            100,
            Some(&canonical_repo.join("node_modules")),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing measured node_modules decision")?;
        assert_eq!(decision.path, canonical_repo.join("node_modules"));
        assert_eq!(decision.worktree_path, canonical_repo);
        assert!(run
            .manifest
            .worktrees
            .iter()
            .any(|worktree| worktree.path == canonical_repo));
        assert_eq!(run.manifest.current_worktree, canonical_repo);
        assert_eq!(run.manifest.repo_root, canonical_repo);
        Ok(())
    }

    #[test]
    fn carrying_generated_measurements_skips_a_vanished_candidate() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join("node_modules");
        fs::create_dir_all(candidate.join("pkg"))?;
        fs::write(candidate.join("pkg/index.js"), "fixture\n")?;
        let old = unix_days_before_now(10);
        set_mtime(&candidate.join("pkg/index.js"), old)?;
        set_mtime(&candidate.join("pkg"), old)?;
        set_mtime(&candidate, old)?;
        let options = CleanupOptions {
            execute: false,
            stale_days: 30,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: false,
            generated_config: GeneratedDirConfig::default(),
            cargo_lock_timeout: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            prune_pnpm_store: false,
            now: now(),
        };
        let mut previous = plan_cleanup_with_protections(Some(&repo), options.clone(), &[], None)?;
        measure_cleanup_runs(std::slice::from_mut(&mut previous), 100)?;
        let mut refreshed = plan_cleanup_with_protections(Some(&repo), options, &[], None)?;
        fs::remove_dir_all(&candidate)?;

        carry_generated_measurements(&previous, &mut refreshed)?;

        let decision = refreshed
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing refreshed node_modules decision")?;
        assert!(decision.identity.is_none());
        assert!(decision.measurement.is_none());
        assert!(decision.source_dirty_count_without_candidate.is_none());
        assert!(decision.source_status_sha256_without_candidate.is_none());
        Ok(())
    }

    #[test]
    fn generated_measurements_share_one_global_entry_budget() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let roots = [repo.join(".next/cache"), repo.join("node_modules/pkg")];
        let old = unix_days_before_now(10);
        for root in &roots {
            fs::create_dir_all(root)?;
            fs::write(root.join("artifact"), "fixture")?;
            set_mtime(&root.join("artifact"), old)?;
            set_mtime(root, old)?;
            set_mtime(root.parent().context("generated root has no parent")?, old)?;
        }

        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            None,
        )?;
        assert!(run
            .manifest
            .generated_dirs
            .iter()
            .filter(|decision| decision.action == GeneratedDirAction::Delete)
            .all(|decision| decision.measurement.is_none()));

        measure_cleanup_runs(std::slice::from_mut(&mut run), 1)?;
        let decisions = run
            .manifest
            .generated_dirs
            .iter()
            .filter(|decision| matches!(decision.name.as_str(), ".next" | "node_modules"))
            .collect::<Vec<_>>();
        let measurements = decisions
            .iter()
            .map(|decision| decision.measurement.as_ref())
            .collect::<Option<Vec<_>>>()
            .context("delete candidate was not measured")?;
        assert_eq!(
            measurements
                .iter()
                .map(|measurement| measurement.visited_entries)
                .sum::<u64>(),
            1
        );
        assert!(measurements.iter().any(|measurement| !measurement.complete));
        assert!(decisions.iter().any(|decision| {
            decision.action == GeneratedDirAction::Skip
                && decision
                    .reason
                    .contains("no complete error-free measurement")
        }));
        assert!(decisions.iter().all(|decision| {
            decision.action != GeneratedDirAction::Delete
                || decision.measurement.as_ref().is_some_and(|measurement| {
                    measurement.complete && measurement.metrics.errors == 0
                })
        }));
        Ok(())
    }

    fn completion_fixture_run(repo: &Path) -> Result<CleanupRun> {
        plan_cleanup_with_protections(
            Some(repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            None,
        )
    }

    #[test]
    fn scheduled_measurement_preserves_the_execution_entry_ceiling() {
        assert_eq!(scheduled_measurement_entry_limit(4_000_000), 1_000_000);
        assert_eq!(scheduled_measurement_entry_limit(u64::MAX), 1_000_000);
        assert_eq!(scheduled_measurement_entry_limit(8), 8);
    }

    fn completion_fixture_root(repo: &Path, name: &str, files: usize) -> Result<PathBuf> {
        let path = repo.join(name);
        fs::create_dir_all(&path)?;
        let old = unix_days_before_now(10);
        for index in 0..files {
            let file = path.join(format!("file-{index}"));
            fs::write(&file, "fixture")?;
            set_mtime(&file, old)?;
        }
        set_mtime(&path, old)?;
        Ok(path)
    }

    #[test]
    fn scheduled_measurement_completes_large_roots_over_bounded_runs() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let first = completion_fixture_root(&repo, ".next", 6)?;
        let second = completion_fixture_root(&repo, "node_modules", 6)?;
        let mut progress = GeneratedMeasurementProgress::default();
        let mut completed = HashSet::new();
        for iteration in 0..2 {
            let mut run = completion_fixture_run(&repo)?;
            measure_cleanup_runs_with_progress(
                std::slice::from_mut(&mut run),
                8,
                None,
                Some(&mut progress),
            )?;
            assert!(
                run.manifest
                    .generated_dirs
                    .iter()
                    .filter_map(|d| d.measurement.as_ref())
                    .map(|m| m.visited_entries)
                    .sum::<u64>()
                    <= 8
            );
            for decision in &run.manifest.generated_dirs {
                if decision.measurement.as_ref().is_some_and(|m| m.complete) {
                    completed.insert(decision.name.clone());
                } else {
                    assert_ne!(decision.action, GeneratedDirAction::Delete);
                }
            }
            if iteration == 0 {
                // Neither fits the old equal-share allowance of four entries.
                assert_eq!(completed, HashSet::from([".next".to_string()]));
                assert_eq!(progress.attempts(&generated_dir_identity(&second)?), 0);
            }
            // Exercise the persisted representation used by the next run.
            progress = serde_json::from_slice(&serde_json::to_vec(&progress)?)?;
        }
        assert_eq!(completed.len(), 2);
        assert!(first.exists() && second.exists());
        Ok(())
    }

    #[test]
    fn scheduled_measurement_rotates_oversize_roots_and_remeasures_fresh() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let huge = completion_fixture_root(&repo, ".next", 12)?;
        let later = completion_fixture_root(&repo, "node_modules", 6)?;
        let mut progress = GeneratedMeasurementProgress::default();
        let mut first = completion_fixture_run(&repo)?;
        measure_cleanup_runs_with_progress(
            std::slice::from_mut(&mut first),
            8,
            None,
            Some(&mut progress),
        )?;
        assert_eq!(progress.attempts(&generated_dir_identity(&huge)?), 1);
        assert_eq!(progress.attempts(&generated_dir_identity(&later)?), 0);
        assert!(first
            .manifest
            .generated_dirs
            .iter()
            .all(|d| d.action != GeneratedDirAction::Delete));
        let mut second = completion_fixture_run(&repo)?;
        measure_cleanup_runs_with_progress(
            std::slice::from_mut(&mut second),
            8,
            None,
            Some(&mut progress),
        )?;
        assert!(second.manifest.generated_dirs.iter().any(
            |d| d.name == "node_modules" && d.measurement.as_ref().is_some_and(|m| m.complete)
        ));

        // Changed content cannot inherit the previous complete byte census,
        // even when root identity and sampled activity are unchanged.
        let old_identity = generated_dir_identity(&later)?;
        fs::write(later.join("file-0"), vec![0u8; 8192])?;
        set_mtime(&later.join("file-0"), unix_days_before_now(10))?;
        assert_eq!(old_identity, generated_dir_identity(&later)?);
        let mut third = completion_fixture_run(&repo)?;
        measure_cleanup_runs_with_progress(
            std::slice::from_mut(&mut third),
            32,
            None,
            Some(&mut progress),
        )?;
        let current = third
            .manifest
            .generated_dirs
            .iter()
            .find(|d| d.name == "node_modules")
            .unwrap();
        assert!(current.measurement.as_ref().unwrap().metrics.logical_bytes >= 8192);

        // A replacement directory starts its own ordering history.
        fs::rename(&later, repo.join("saved-node-modules"))?;
        completion_fixture_root(&repo, "node_modules", 1)?;
        assert_eq!(progress.attempts(&generated_dir_identity(&later)?), 0);
        assert!(huge.exists() && later.exists());
        Ok(())
    }

    /// Device and filesystem numbers are reassigned at every boot. The first
    /// run gives the oversize root its turn; after a simulated reboot the
    /// smaller root must still go first, or the rotation would restart and
    /// re-sample the same root every time the machine restarts.
    #[test]
    fn rotation_hints_survive_device_renumbering_without_carrying_measurements() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let huge = completion_fixture_root(&repo, ".next", 12)?;
        let later = completion_fixture_root(&repo, "node_modules", 6)?;
        let mut progress = GeneratedMeasurementProgress::default();
        let mut first = completion_fixture_run(&repo)?;
        measure_cleanup_runs_with_progress(
            std::slice::from_mut(&mut first),
            8,
            None,
            Some(&mut progress),
        )?;
        assert_eq!(progress.attempts(&generated_dir_identity(&huge)?), 1);

        for candidate in progress.candidates.values_mut() {
            candidate.identity.device = candidate.identity.device.map(|device| device + 1);
            candidate.identity.filesystem = "device:renumbered".to_string();
        }
        let persisted = serde_json::to_value(&progress)?;
        for candidate in persisted["candidates"]
            .as_object()
            .context("progress has no candidate map")?
            .values()
        {
            assert_eq!(
                candidate
                    .as_object()
                    .context("candidate progress is not an object")?
                    .keys()
                    .map(String::as_str)
                    .collect::<HashSet<_>>(),
                HashSet::from(["completion_attempts", "identity"]),
                "hints must not carry measurement bytes into the next run"
            );
        }
        let mut progress: GeneratedMeasurementProgress = serde_json::from_value(persisted)?;
        assert_eq!(progress.attempts(&generated_dir_identity(&huge)?), 1);

        let mut second = completion_fixture_run(&repo)?;
        measure_cleanup_runs_with_progress(
            std::slice::from_mut(&mut second),
            8,
            None,
            Some(&mut progress),
        )?;
        let measured = second
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert!(
            measured
                .measurement
                .as_ref()
                .is_some_and(|measurement| measurement.complete),
            "the root that has not had a turn goes first after a reboot"
        );
        // Authority comes from this run's own observation of the directory.
        let live = generated_dir_identity(&later)?;
        assert_eq!(measured.identity.as_ref(), Some(&live));
        assert_eq!(
            progress.candidates[&live.canonical_path].identity, live,
            "the next checkpoint records the identity observed now"
        );
        assert!(huge.exists() && later.exists());
        Ok(())
    }

    fn coordinating_cleanup_options(execute: bool) -> CleanupOptions {
        CleanupOptions {
            execute,
            stale_days: 14,
            generated_days: 0,
            generated_activity_only: true,
            check_in_use: false,
            generated_config: GeneratedDirConfig::from_names_with_default_sweeps(
                false,
                false,
                vec!["target".to_string(), "node_modules".to_string()],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            cargo_lock_timeout: Some(Duration::from_secs(10)),
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            prune_pnpm_store: false,
            now: now(),
        }
    }

    fn cargo_fixture_with_locked_target(directory: &Path) -> Result<PathBuf> {
        fs::create_dir_all(directory.join("src"))?;
        fs::write(
            directory.join("Cargo.toml"),
            "[package]\nname = \"coordination-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(directory.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        let profile = directory.join("target/debug");
        fs::create_dir_all(profile.join("deps"))?;
        fs::write(profile.join(".cargo-lock"), "")?;
        fs::write(profile.join("deps/libfixture.rlib"), "artifact")?;
        Ok(directory.join("target"))
    }

    #[test]
    fn cargo_layout_mismatch_is_retained_and_later_targets_are_cleaned() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let stale = cargo_fixture_with_locked_target(&repo.join("a-old"))?;
        let valid = cargo_fixture_with_locked_target(&repo.join("z-valid"))?;
        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            coordinating_cleanup_options(true),
            &[],
            None,
        )?;
        measure_cleanup_runs(
            std::slice::from_mut(&mut run),
            GENERATED_MEASUREMENT_MAX_ENTRIES,
        )?;
        assert_eq!(planned(&run, &stale)?.action, GeneratedDirAction::Delete);
        assert_eq!(planned(&run, &valid)?.action, GeneratedDirAction::Delete);

        // The build moves after planning. The old directory still has real
        // Cargo locks, but locking them no longer coordinates the current build.
        fs::create_dir_all(repo.join("a-old/.cargo"))?;
        fs::write(
            repo.join("a-old/.cargo/config.toml"),
            "[build]\ntarget-dir = 'current-target'\n",
        )?;
        let refusals = execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine)?;
        assert!(stale.join("debug/deps/libfixture.rlib").is_file());
        assert!(
            !valid.exists(),
            "a refusal must not abort the later valid target"
        );
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert_eq!(refusals[0].candidate, stale);
        assert!(refusals[0]
            .reason
            .contains("does not match Cargo's reported target/build directory"));
        Ok(())
    }

    #[test]
    fn cargo_layout_metadata_errors_still_fail_the_run() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let target = cargo_fixture_with_locked_target(&repo)?;
        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            coordinating_cleanup_options(true),
            &[],
            None,
        )?;
        measure_cleanup_runs(
            std::slice::from_mut(&mut run),
            GENERATED_MEASUREMENT_MAX_ENTRIES,
        )?;
        fs::write(repo.join("Cargo.toml"), "[invalid manifest")?;
        let error = execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine).unwrap_err();
        assert!(!is_cargo_target_mismatch(&error));
        assert!(format!("{error:#}").contains("cargo metadata failed"));
        assert!(target.join("debug/deps/libfixture.rlib").is_file());
        Ok(())
    }

    fn planned<'a>(run: &'a CleanupRun, path: &Path) -> Result<&'a GeneratedDirDecision> {
        run.manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == path)
            .with_context(|| format!("no decision for {}", path.display()))
    }

    /// The December 1 nightly planned six lockless `target` roots as
    /// deletions, measured them ahead of `node_modules`, and then refused each
    /// one at execution without recording it.
    #[test]
    fn coordinating_plan_reports_lockless_targets_before_measuring_them() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let lockless = repo.join("dbt/target");
        fs::create_dir_all(&lockless)?;
        fs::write(lockless.join("manifest.json"), "{}")?;
        let locked = cargo_fixture_with_locked_target(&repo.join("crate"))?;
        let node_modules = completion_fixture_root(&repo, "node_modules", 2)?;
        let stale_worktree = temp.path().join("stale-linked");
        add_worktree(&repo, &stale_worktree, "stale-linked-branch")?;
        let stale_worktree = fs::canonicalize(stale_worktree)?;
        fs::create_dir_all(stale_worktree.join("target"))?;
        fs::write(stale_worktree.join("target/output"), "stale")?;
        let root = fs::canonicalize(temp.path())?;
        let aggregate = temp.path().join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate.clone())
        };
        let capture =
            |_: &[PathBuf], _: &str, _: &mut ExecutionMetrics| -> ExecutionOwnershipSnapshot {
                unreachable!("check_in_use is disabled for this fixture")
            };

        let run = cleanup_repositories_with_progress(
            std::slice::from_ref(&root),
            std::slice::from_ref(&repo),
            coordinating_cleanup_options(false),
            &ExecutionOwnershipSource {
                policy: &OwnershipPolicy::default(),
                capture: &capture,
            },
            &write_root,
            Some(GeneratedMeasurementProgress::default()),
        )?;
        let plan = &run.manifest.repositories[0];

        for path in [&lockless, &stale_worktree.join("target")] {
            let decision = planned(plan, path)?;
            assert_eq!(decision.action, GeneratedDirAction::ReportOnly);
            assert_eq!(
                decision.reason,
                "target has no Cargo profile locks to coordinate its deletion"
            );
            assert!(decision.measurement.is_none() && decision.identity.is_none());
        }
        for path in [&locked, &node_modules] {
            let decision = planned(plan, path)?;
            assert_eq!(decision.action, GeneratedDirAction::Delete);
            assert!(decision
                .measurement
                .as_ref()
                .is_some_and(|measurement| measurement.complete));
        }
        assert_eq!(
            run.manifest
                .generated_measurement_progress
                .as_ref()
                .context("scheduled run has no measurement checkpoint")?
                .candidates
                .keys()
                .collect::<Vec<_>>(),
            [&locked, &node_modules],
            "only candidates the run can delete take a measurement turn"
        );
        // Removing a worktree never depended on Cargo's locks, so a lockless
        // target inside a stale worktree leaves that removal planned.
        assert_eq!(
            plan.manifest
                .worktrees
                .iter()
                .find(|decision| decision.path == stale_worktree)
                .context("missing stale worktree decision")?
                .action,
            WorktreeAction::Remove
        );
        // A run that does not coordinate with Cargo keeps its existing plan.
        let uncoordinated = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                cargo_lock_timeout: None,
                ..coordinating_cleanup_options(false)
            },
            &[],
            None,
        )?;
        assert_eq!(
            planned(&uncoordinated, &lockless)?.action,
            GeneratedDirAction::Delete
        );
        Ok(())
    }

    /// On December 1 each lockless target also cost a repository refresh and a
    /// privileged ownership snapshot before execution refused it.
    #[test]
    fn lockless_target_costs_no_refresh_or_ownership_snapshot() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let lockless = repo.join("target");
        fs::create_dir_all(&lockless)?;
        fs::write(lockless.join("manifest.json"), "{}")?;
        let aggregate = temp.path().join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate.clone())
        };
        let phases = RefCell::new(Vec::new());
        let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            phases.borrow_mut().push(phase.to_string());
            record_execution_ownership(
                phase,
                paths.len(),
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations: Vec::new(),
                },
                Duration::from_millis(1),
                metrics,
            )
        };

        let run = cleanup_repositories_with_capture(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            CleanupOptions {
                check_in_use: true,
                ..coordinating_cleanup_options(true)
            },
            &capture,
            &write_root,
        )?;

        assert!(lockless.join("manifest.json").is_file());
        assert_eq!(
            planned(&run.manifest.repositories[0], &lockless)?.action,
            GeneratedDirAction::ReportOnly
        );
        assert_eq!(*phases.borrow(), ["initial_plan"]);
        let metrics = run
            .manifest
            .execution_metrics
            .context("execution metrics are absent")?;
        assert_eq!(metrics.repository_refreshes, 0);
        assert_eq!(metrics.generated_deletions, 0);
        assert!(
            metrics.candidate_refusals.is_empty(),
            "nothing was attempted, so nothing was refused: {:?}",
            metrics.candidate_refusals
        );
        Ok(())
    }

    /// Planning and execution apply the same lock rule at different times. A
    /// target whose locks disappear in between is kept, and the run says why.
    #[test]
    fn target_that_loses_its_locks_after_planning_is_refused_with_a_reason() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let target = cargo_fixture_with_locked_target(&repo)?;
        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            coordinating_cleanup_options(true),
            &[],
            None,
        )?;
        measure_cleanup_runs(
            std::slice::from_mut(&mut run),
            GENERATED_MEASUREMENT_MAX_ENTRIES,
        )?;
        assert_eq!(planned(&run, &target)?.action, GeneratedDirAction::Delete);

        fs::remove_file(target.join("debug/.cargo-lock"))?;
        let refusals = execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine)?;

        assert!(target.join("debug/deps/libfixture.rlib").is_file());
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert_eq!(refusals[0].candidate, target);
        assert_eq!(refusals[0].worktree, repo);
        assert_eq!(
            refusals[0].reason,
            "it has no Cargo profile locks to coordinate"
        );
        assert_eq!(
            planned(&run, &target)?.action,
            GeneratedDirAction::Delete,
            "the plan stays what was planned; the refusal is recorded beside it"
        );
        Ok(())
    }

    /// The whole scheduled path for one stale Cargo profile: planned with
    /// complete epoch evidence, then judged under the profile locks by a fresh
    /// probe. That probe must use the configured backend. Here the configured
    /// helper cannot be reached, so the profile is kept and the run record
    /// names the helper as the reason. The default backend never produces that
    /// record: it either resets the profile or names itself.
    #[test]
    fn scheduled_profile_reset_is_judged_by_the_configured_ownership_backend() -> Result<()> {
        let judged_by =
            |policy: &OwnershipPolicy| -> Result<(bool, Vec<CandidateExecutionRefusal>)> {
                let (temp, repo) = init_repo()?;
                let repo = fs::canonicalize(repo)?;
                let target = cargo_fixture_with_locked_target(&repo)?;
                let profile = target.join("debug");
                let stale = system_time_to_unix(SystemTime::now())
                    .context("system time does not fit in Unix time")?
                    - 30 * 86_400;
                for path in [
                    profile.join("deps/libfixture.rlib"),
                    profile.join("deps"),
                    profile.join(".cargo-lock"),
                    profile.clone(),
                ] {
                    set_mtime(&path, stale)?;
                }
                let aggregate = temp.path().join("aggregate.json");
                let write_root = |manifest: &RootCleanupManifest| {
                    fs::write(&aggregate, serde_json::to_vec_pretty(manifest)?)?;
                    Ok(aggregate.clone())
                };
                let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
                    record_execution_ownership(
                        phase,
                        paths.len(),
                        ProcessOwnershipEvidence {
                            observed_at_unix: 1_800_000_000,
                            backend: "fixture".to_string(),
                            protocol_version: None,
                            helper_build_sha256: None,
                            complete: true,
                            error: None,
                            observations: Vec::new(),
                        },
                        Duration::from_millis(1),
                        metrics,
                    )
                };
                let run = cleanup_repositories_with_progress(
                    std::slice::from_ref(&repo),
                    std::slice::from_ref(&repo),
                    CleanupOptions {
                        execute: true,
                        stale_days: 10_000,
                        generated_days: 7,
                        generated_activity_only: false,
                        check_in_use: true,
                        generated_config: GeneratedDirConfig::from_names_with_default_sweeps(
                            false,
                            false,
                            vec!["target".to_string()],
                            Vec::new(),
                            Vec::new(),
                            vec![SweepStrategy {
                                name: "target".to_string(),
                                tool: SweepTool::CargoProfileReset,
                                limit: SweepLimit::AgeDays { days: 7 },
                            }],
                        ),
                        cargo_lock_timeout: Some(Duration::from_secs(10)),
                        defer_lock_timeouts: false,
                        pressure: None,
                        pull_requests: None,
                        worktree_archive: None,
                        prune_pnpm_store: false,
                        now: now(),
                    },
                    &ExecutionOwnershipSource {
                        policy,
                        capture: &capture,
                    },
                    &write_root,
                    Some(GeneratedMeasurementProgress::default()),
                )?;
                let planned_reset = planned(&run.manifest.repositories[0], &target)?
                    .sweeps
                    .iter()
                    .flat_map(|sweep| &sweep.profile_candidates)
                    .any(|candidate| {
                        candidate.path == profile
                            && candidate.action == SweepCandidateAction::Delete
                    });
                assert!(
                    planned_reset,
                    "the fixture profile was not planned for reset"
                );
                let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&aggregate)?)?;
                let refusals = run
                    .manifest
                    .execution_metrics
                    .context("execution metrics are absent")?
                    .candidate_refusals;
                assert_eq!(
                    persisted["execution_metrics"]["candidate_refusals"]
                        .as_array()
                        .map(Vec::len),
                    Some(refusals.len()),
                    "the written run record carries every refusal"
                );
                Ok((profile.exists(), refusals))
            };
        let helper = ownership_protocol::PRIVILEGED_OWNERSHIP_BACKEND;

        let unreachable_helper = TempDir::new()?;
        let (kept, refusals) = judged_by(&OwnershipPolicy {
            macos_backend: MacosOwnershipBackend::PrivilegedHelper,
            helper_socket: unreachable_helper
                .path()
                .join("no-helper-is-listening.sock"),
        })?;
        assert!(kept, "an unreachable configured helper must fail closed");
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert!(
            refusals[0].candidate.ends_with("target/debug")
                && refusals[0]
                    .reason
                    .contains(&format!("incomplete ownership evidence: {helper} reported")),
            "{refusals:?}"
        );

        let (kept, refusals) = judged_by(&OwnershipPolicy::default())?;
        assert!(
            refusals
                .iter()
                .all(|refusal| !refusal.reason.contains(helper)),
            "the default backend must not be reported as the helper: {refusals:?}"
        );
        assert_eq!(
            kept,
            !refusals.is_empty(),
            "a kept profile is always explained by a recorded refusal: {refusals:?}"
        );
        Ok(())
    }

    #[test]
    fn run_records_name_the_executable_that_wrote_them() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let repo = fs::canonicalize(repo)?;
        let measured = completion_fixture_root(&repo, "node_modules", 2)?;
        let aggregate = temp.path().join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&aggregate, serde_json::to_vec_pretty(manifest)?)?;
            Ok(aggregate.clone())
        };
        let capture =
            |_: &[PathBuf], _: &str, _: &mut ExecutionMetrics| -> ExecutionOwnershipSnapshot {
                unreachable!("check_in_use is disabled for this fixture")
            };
        let mut run = cleanup_repositories_with_progress(
            std::slice::from_ref(&repo),
            std::slice::from_ref(&repo),
            coordinating_cleanup_options(false),
            &ExecutionOwnershipSource {
                policy: &OwnershipPolicy::default(),
                capture: &capture,
            },
            &write_root,
            Some(GeneratedMeasurementProgress::default()),
        )?;

        let identity = run
            .manifest
            .executable
            .clone()
            .context("the run did not identify its executable")?;
        assert_eq!(identity.path, std::env::current_exe()?);
        assert_eq!(
            identity.sha256,
            format!("{:x}", Sha256::digest(fs::read(std::env::current_exe()?)?))
        );
        let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&aggregate)?)?;
        assert_eq!(persisted["executable"]["sha256"], identity.sha256);
        // The record with the added field is still the next run's ordering
        // checkpoint; the manifest version did not have to change.
        assert_eq!(
            measurement_progress::resume_progress(
                std::slice::from_ref(&aggregate),
                std::slice::from_ref(&repo),
                CleanupMode::DryRun,
            )?
            .attempts(&generated_dir_identity(&measured)?),
            1
        );

        // A record that cannot vouch for its executable says nothing about it.
        run.manifest.executable = None;
        assert!(serde_json::to_value(&run.manifest)?
            .get("executable")
            .is_none());
        Ok(())
    }

    #[test]
    fn incomplete_generated_measurement_blocks_ancestor_and_worktree_removal() -> Result<()> {
        let temp = TempDir::new()?;
        let worktree = temp.path().join("worktree");
        let target = worktree.join("target");
        let retained = target.join("custom-profile");
        fs::create_dir_all(&retained)?;

        let generated =
            |path: PathBuf, action: GeneratedDirAction, measurement| GeneratedDirDecision {
                path,
                worktree_path: worktree.clone(),
                name: "target".to_string(),
                has_tracked_files: false,
                mtime: None,
                mtime_unix: None,
                mtime_nanos: None,
                effective_days: 7,
                in_use: false,
                ownership_evidence_complete: true,
                worktree_in_use: false,
                owner_free_pressure: false,
                protection: None,
                cleanup_class: CleanupClass::Routine,
                identity: None,
                measurement,
                source_dirty_count_without_candidate: None,
                source_status_sha256_without_candidate: None,
                sweeps: Vec::new(),
                action,
                reason: "fixture".to_string(),
            };
        let mut manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::DryRun,
            generated_at: "fixture".to_string(),
            repo_root: worktree.clone(),
            current_worktree: worktree.clone(),
            git_common_dir: worktree.join(".git"),
            stale_days: 14,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: true,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            generated_delete_names: vec!["target".to_string()],
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: false,
            prune_output: String::new(),
            worktrees: vec![WorktreeDecision {
                path: worktree.clone(),
                head: Some("fixture".to_string()),
                branch: Some("fixture".to_string()),
                metadata_prunable: false,
                action: WorktreeAction::Keep,
                cleanup_class: CleanupClass::Routine,
                removal_trigger: Some(WorktreeRemovalTrigger::Age),
                reason: "fixture".to_string(),
                protection: None,
                dirty_count: Some(0),
                status_sha256: Some("fixture".to_string()),
                last_commit: None,
                activity_unix: None,
                activity_age_days: Some(30),
                pull_request: None,
                archive_before_remove: false,
                force_remove_dirty: false,
            }],
            generated_dirs: vec![
                generated(target.clone(), GeneratedDirAction::Delete, None),
                generated(retained, GeneratedDirAction::Skip, None),
            ],
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };

        reconcile_measured_cleanup_authority(&mut manifest)?;

        assert_eq!(manifest.generated_dirs[0].action, GeneratedDirAction::Skip);
        assert!(manifest.generated_dirs[0]
            .reason
            .contains("no complete error-free measurement"));
        manifest.worktrees[0].action = WorktreeAction::Remove;
        reconcile_structural_cleanup_authority(&mut manifest);
        assert_eq!(manifest.worktrees[0].action, WorktreeAction::Keep);
        assert!(manifest.worktrees[0]
            .reason
            .contains("generated candidate that must be retained"));

        manifest.generated_dirs.truncate(1);
        manifest.generated_dirs[0].action = GeneratedDirAction::Delete;
        manifest.generated_dirs[0].reason = "fixture".to_string();
        manifest.generated_dirs[0].measurement = Some(GeneratedDirMeasurement {
            measured_at_unix: 1_800_000_000,
            filesystem: "fixture".to_string(),
            complete: true,
            visited_entries: 1,
            metrics: InventoryMetrics {
                errors: 0,
                private_reclaimable_complete: false,
                ..InventoryMetrics::default()
            },
        });

        reconcile_measured_cleanup_authority(&mut manifest)?;

        #[cfg(target_os = "macos")]
        assert_eq!(manifest.generated_dirs[0].action, GeneratedDirAction::Skip);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            manifest.generated_dirs[0].action,
            GeneratedDirAction::Delete
        );

        manifest.generated_dirs[0].action = GeneratedDirAction::Delete;
        manifest.generated_dirs[0].reason = "fixture".to_string();
        manifest.generated_dirs[0]
            .measurement
            .as_mut()
            .context("fixture measurement is absent")?
            .metrics
            .private_reclaimable_complete = true;
        manifest.generated_dirs[0].sweeps = vec![SweepDecision {
            tool: SweepTool::CargoProfileReset,
            limit: SweepLimit::AgeDays { days: 7 },
            delegated: false,
            project_dir: None,
            reason: "fixture".to_string(),
            candidates: Vec::new(),
            profile_candidates: vec![CargoProfileCandidateDecision {
                path: target.join("custom-profile"),
                lock_path: target.join("custom-profile/.cargo-lock"),
                cargo_profile: None,
                cargo_target: None,
                last_activity_unix: None,
                last_activity: None,
                activity_age_days: None,
                action: SweepCandidateAction::Skip,
                reason: "custom profile is unsupported".to_string(),
            }],
        }];

        reconcile_structural_cleanup_authority(&mut manifest);

        assert_eq!(manifest.generated_dirs[0].action, GeneratedDirAction::Skip);
        assert!(manifest.generated_dirs[0]
            .reason
            .contains("refused sweep candidate"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn generated_measurement_does_not_follow_a_replaced_candidate_symlink() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join("node_modules");
        fs::create_dir_all(&candidate)?;
        fs::write(candidate.join("artifact"), "fixture")?;
        let old = unix_days_before_now(10);
        set_mtime(&candidate.join("artifact"), old)?;
        set_mtime(&candidate, old)?;

        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            None,
        )?;
        let external = repo
            .parent()
            .context("repository has no parent")?
            .join("external");
        fs::create_dir_all(&external)?;
        fs::write(external.join("durable"), "keep")?;
        fs::remove_dir_all(&candidate)?;
        std::os::unix::fs::symlink(&external, &candidate)?;

        measure_cleanup_runs(std::slice::from_mut(&mut run), 100)?;
        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert!(decision.measurement.is_none());
        assert!(external.join("durable").exists());
        Ok(())
    }

    #[test]
    fn exact_measurement_refresh_clears_vanished_candidate_evidence() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let candidate = repo.join("node_modules");
        fs::create_dir_all(&candidate)?;
        fs::write(candidate.join("artifact"), "fixture")?;
        let old = unix_days_before_now(10);
        set_mtime(&candidate.join("artifact"), old)?;
        set_mtime(&candidate, old)?;

        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 30,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            None,
        )?;
        let candidate = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?
            .path
            .clone();

        measure_cleanup_runs(std::slice::from_mut(&mut run), 100)?;
        assert!(run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == candidate)
            .and_then(|decision| decision.measurement.as_ref())
            .is_some());
        fs::remove_dir_all(&candidate)?;

        measure_cleanup_runs_matching(std::slice::from_mut(&mut run), 100, Some(&candidate))?;
        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == candidate)
            .context("missing node_modules decision after refresh")?;
        assert!(decision.measurement.is_none());
        Ok(())
    }

    #[test]
    fn current_worktree_generated_dirs_are_preserved_by_default() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("node_modules/pkg"))?;
        fs::write(
            repo.join("node_modules/pkg/index.js"),
            "module.exports = 1\n",
        )?;
        let expected_node_modules = fs::canonicalize(repo.join("node_modules"))?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 3,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                now: now(),
            },
        )?;

        let node_modules = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_node_modules)
            .context("missing node_modules entry")?;

        assert_eq!(node_modules.action, GeneratedDirAction::Skip);
        assert!(node_modules.reason.contains("worktree"));
        Ok(())
    }

    #[test]
    fn generated_activity_only_allows_current_worktree_generated_cleanup() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("node_modules/pkg"))?;
        fs::write(
            repo.join("node_modules/pkg/index.js"),
            "module.exports = 1\n",
        )?;

        let options = CleanupOptions {
            execute: true,
            stale_days: 10_000,
            generated_days: 3,
            generated_activity_only: true,
            check_in_use: false,
            generated_config: GeneratedDirConfig::default(),
            cargo_lock_timeout: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: None,
            prune_pnpm_store: false,
            now: now(),
        };
        cleanup(Some(&repo), options)?;

        assert!(!repo.join("node_modules").exists());
        Ok(())
    }

    #[test]
    fn pressure_cleanup_uses_shorter_window_and_stops_at_target() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let package = repo.join("node_modules/pkg");
        fs::create_dir_all(&package)?;
        let artifact = package.join("index.js");
        fs::write(&artifact, "module.exports = 1\n")?;
        let old = unix_days_before_now(3);
        set_mtime(&artifact, old)?;
        set_mtime(&package, old)?;
        set_mtime(&repo.join("node_modules"), old)?;

        let satisfied = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: 0,
                    target_bytes: 1,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: false,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let satisfied_candidate = satisfied
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing satisfied pressure candidate")?;
        assert_eq!(satisfied_candidate.action, GeneratedDirAction::Skip);

        let policy = PressurePolicy {
            enter_bytes: u64::MAX - 1,
            target_bytes: u64::MAX,
            generated_days: 1,
            stale_days: 7,
            owner_free_generated: false,
            active: true,
            entered_filesystems: Vec::new(),
        };
        let dry_run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(policy.clone()),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let candidate = dry_run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules pressure candidate")?;
        assert_eq!(candidate.action, GeneratedDirAction::Delete);
        assert_eq!(candidate.cleanup_class, CleanupClass::Pressure);
        assert_eq!(candidate.effective_days, 1);
        let measurement_has_execution_authority = candidate
            .measurement
            .as_ref()
            .is_some_and(generated_measurement_has_execution_authority);
        assert!(repo.join("node_modules").is_dir());

        cleanup(
            Some(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(policy),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        assert_eq!(
            repo.join("node_modules").exists(),
            !measurement_has_execution_authority,
            "pressure deletion must require complete platform measurement authority"
        );
        Ok(())
    }

    #[test]
    fn owner_free_pressure_bypasses_generated_age_with_complete_evidence() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("node_modules/pkg"))?;
        fs::write(repo.join("node_modules/pkg/index.js"), "recent\n")?;

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Delete);
        assert_eq!(decision.cleanup_class, CleanupClass::Pressure);
        assert!(decision.ownership_evidence_complete);
        assert!(!decision.worktree_in_use);
        assert!(decision.owner_free_pressure);
        assert!(decision.reason.contains("bypasses artifact age"));
        Ok(())
    }

    #[test]
    fn routine_cleanup_keeps_generated_dirs_in_owned_worktrees() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("node_modules/pkg"))?;
        fs::write(repo.join("node_modules/pkg/index.js"), "recent\n")?;
        let recent = unix_days_before_now(0);
        for path in [
            repo.join("node_modules/pkg/index.js"),
            repo.join("node_modules/pkg"),
            repo.join("node_modules"),
        ] {
            set_mtime(&path, recent)?;
        }
        let repo = fs::canonicalize(repo)?;

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: false,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::from([
                repo.join("src/held.rs")
            ]))),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Skip);
        assert!(decision.worktree_in_use);
        assert!(!decision.owner_free_pressure);
        assert!(decision
            .reason
            .contains("worktree has current process ownership"));
        Ok(())
    }

    #[test]
    fn owner_free_pressure_keeps_expired_generated_dirs_in_routine_pass() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let package = repo.join("node_modules/pkg");
        fs::create_dir_all(&package)?;
        let module = package.join("index.js");
        fs::write(&module, "old\n")?;
        let stale = unix_days_before_now(20);
        for path in [&module, &package, &repo.join("node_modules")] {
            set_mtime(path, stale)?;
        }

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Delete);
        assert_eq!(decision.cleanup_class, CleanupClass::Routine);
        assert!(!decision.owner_free_pressure);
        assert!(!decision.worktree_in_use);
        Ok(())
    }

    #[test]
    fn routine_cleanup_does_not_delete_expired_generated_dirs_from_owned_worktrees() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let package = repo.join("node_modules/pkg");
        fs::create_dir_all(&package)?;
        let module = package.join("index.js");
        fs::write(&module, "old\n")?;
        let stale = unix_days_before_now(20);
        for path in [&module, &package, &repo.join("node_modules")] {
            set_mtime(path, stale)?;
        }
        let repo = fs::canonicalize(repo)?;

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::from([
                repo.join("src/held.rs")
            ]))),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Skip);
        assert_eq!(decision.cleanup_class, CleanupClass::Routine);
        assert!(decision.worktree_in_use);
        assert!(!decision.owner_free_pressure);
        execute_cleanup_manifest(&run.manifest, ExecutionPass::Routine)?;
        assert!(repo.join("node_modules").exists());
        Ok(())
    }

    #[test]
    fn owner_free_pressure_does_not_sweep_an_owned_generated_dir() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let (target, dep_graph) = create_stale_incremental_target(&repo)?;
        let repo = fs::canonicalize(repo)?;
        let target = fs::canonicalize(target)?;
        let dep_graph = fs::canonicalize(dep_graph)?;

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::from([dep_graph]))),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == target)
            .context("missing target decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Skip);
        assert!(decision.in_use);
        assert!(
            decision.sweeps.iter().any(SweepDecision::has_work),
            "expected stale sweep work: {decision:#?}"
        );
        assert!(decision.reason.contains("open files in this directory"));
        Ok(())
    }

    #[test]
    fn owner_free_pressure_preserves_routine_sweeps() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let (target, _dep_graph) = create_stale_incremental_target(&repo)?;
        let repo = fs::canonicalize(repo)?;
        let target = fs::canonicalize(target)?;

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == target)
            .context("missing target decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Delete);
        assert_eq!(decision.cleanup_class, CleanupClass::Pressure);
        assert!(decision.owner_free_pressure);
        assert!(decision.sweeps.iter().any(SweepDecision::has_work));
        Ok(())
    }

    #[test]
    fn owner_free_pressure_keeps_worktrees_with_current_ownership() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("node_modules/pkg"))?;
        fs::write(repo.join("node_modules/pkg/index.js"), "recent\n")?;
        let recent = unix_days_before_now(0);
        for path in [
            repo.join("node_modules/pkg/index.js"),
            repo.join("node_modules/pkg"),
            repo.join("node_modules"),
        ] {
            set_mtime(&path, recent)?;
        }
        let repo = fs::canonicalize(repo)?;

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::from([
                repo.join("src/held.rs")
            ]))),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Skip);
        assert!(decision.ownership_evidence_complete);
        assert!(decision.worktree_in_use);
        assert!(!decision.owner_free_pressure);
        assert!(decision
            .reason
            .contains("worktree has current process ownership"));
        Ok(())
    }

    #[test]
    fn owner_free_pressure_fails_closed_on_incomplete_ownership_evidence() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("node_modules/pkg"))?;
        fs::write(repo.join("node_modules/pkg/index.js"), "recent\n")?;
        let recent = unix_days_before_now(0);
        for path in [
            repo.join("node_modules/pkg/index.js"),
            repo.join("node_modules/pkg"),
            repo.join("node_modules"),
        ] {
            set_mtime(&path, recent)?;
        }

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Indeterminate),
        )?;

        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert_eq!(decision.action, GeneratedDirAction::Skip);
        assert!(!decision.ownership_evidence_complete);
        assert!(!decision.owner_free_pressure);
        assert!(decision
            .reason
            .contains("requires complete ownership evidence"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_free_pressure_rechecks_worktree_ownership_before_deletion() -> Result<()> {
        if !cfg!(target_os = "macos")
            && Command::new("lsof")
                .arg("-v")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_err()
        {
            eprintln!("skipping: lsof unavailable");
            return Ok(());
        }

        let (_temp, repo) = init_repo()?;
        fs::write(repo.join("held-source.txt"), "held\n")?;
        fs::create_dir_all(repo.join("node_modules/pkg"))?;
        fs::write(repo.join("node_modules/pkg/index.js"), "recent\n")?;
        let recent = unix_days_before_now(0);
        for path in [
            repo.join("node_modules/pkg/index.js"),
            repo.join("node_modules/pkg"),
            repo.join("node_modules"),
        ] {
            set_mtime(&path, recent)?;
        }

        let run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: true,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&OpenHandleSnapshot::Available(HashSet::new())),
        )?;
        let decision = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "node_modules")
            .context("missing node_modules decision")?;
        assert!(decision.owner_free_pressure);

        let _held = fs::File::open(repo.join("held-source.txt"))?;
        execute_cleanup_manifest(&run.manifest, ExecutionPass::PressureGenerated(3))?;

        assert!(repo.join("node_modules").exists());
        Ok(())
    }

    #[test]
    fn pressure_only_target_retains_routine_sweep_work() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        fs::create_dir_all(repo.join("src"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"pressure-sweep-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n")?;
        let target = repo.join("target");
        let profile = target.join("debug");
        let root = profile.join("incremental/fixture-old");
        let session = root.join("s-session-hash");
        fs::create_dir_all(&session)?;
        fs::write(profile.join(".cargo-lock"), "")?;
        let dep_graph = session.join("dep-graph.bin");
        fs::write(&dep_graph, "old")?;
        let stale = unix_days_before_now(20);
        for path in [&dep_graph, &session, &root] {
            set_mtime(path, stale)?;
        }
        let pressure_only = unix_days_before_now(2);
        for path in [
            profile.join("incremental"),
            profile.join(".cargo-lock"),
            profile.clone(),
            target.clone(),
        ] {
            set_mtime(&path, pressure_only)?;
        }

        let mut run = cleanup(
            Some(&repo),
            CleanupOptions {
                execute: false,
                stale_days: 14,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: false,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: Some(PressurePolicy {
                    enter_bytes: u64::MAX - 1,
                    target_bytes: u64::MAX,
                    generated_days: 1,
                    stale_days: 7,
                    owner_free_generated: false,
                    active: true,
                    entered_filesystems: Vec::new(),
                }),
                pull_requests: None,
                worktree_archive: None,
                prune_pnpm_store: false,
                now: now(),
            },
        )?;
        let target = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.name == "target")
            .context("missing target pressure candidate")?;
        assert_eq!(target.action, GeneratedDirAction::Delete);
        assert_eq!(target.cleanup_class, CleanupClass::Pressure);
        assert!(target.sweeps.iter().any(|sweep| {
            sweep.tool == SweepTool::RustcIncremental
                && sweep
                    .candidates
                    .iter()
                    .any(|candidate| candidate.action == SweepCandidateAction::Delete)
        }));

        let target_path = target.path.clone();
        let original_identity = target.identity.clone();
        let original_entries = target
            .measurement
            .as_ref()
            .context("missing target measurement")?
            .visited_entries;
        fs::remove_dir_all(&root)?;
        set_mtime(&target_path, unix_days_before_now(0))?;
        refresh_generated_candidates_after_sweeps(&mut run, &HashSet::from([target_path.clone()]))?;
        let refreshed = run
            .manifest
            .generated_dirs
            .iter()
            .find(|decision| decision.path == target_path)
            .context("missing refreshed target pressure candidate")?;
        assert_ne!(refreshed.identity, original_identity);
        assert!(
            refreshed
                .measurement
                .as_ref()
                .context("missing refreshed target measurement")?
                .visited_entries
                < original_entries
        );
        assert_eq!(
            refreshed
                .mtime_unix
                .zip(refreshed.mtime_nanos)
                .context("missing refreshed activity sample")?,
            exact_sampled_mtime(&target_path, GENERATED_MTIME_SAMPLE_DEPTH)?
        );
        let measurement = refreshed
            .measurement
            .as_ref()
            .context("missing refreshed target measurement")?;
        if generated_measurement_has_execution_authority(measurement) {
            revalidate_generated_candidate(refreshed, None, Some(&system_mount_points()?))?;
        } else {
            let error =
                revalidate_generated_candidate(refreshed, None, Some(&system_mount_points()?))
                    .expect_err("incomplete platform measurement must remain fail-closed");
            assert!(error.to_string().contains("complete physical measurement"));
        }
        Ok(())
    }

    #[test]
    fn dist_is_report_only() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("dist-report");
        add_worktree(&repo, &worktree, "dist-report-branch")?;
        fs::create_dir_all(worktree.join("dist"))?;
        fs::write(worktree.join("dist/bundle.js"), "console.log(1)\n")?;
        let expected_dist = fs::canonicalize(worktree.join("dist"))?;

        let report = audit(Some(&repo), 7, now())?;
        let dist = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_dist)
            .context("missing dist entry")?;

        assert_eq!(dist.action, GeneratedDirAction::ReportOnly);
        Ok(())
    }

    #[test]
    fn custom_generated_names_are_supported() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("custom-generated");
        add_worktree(&repo, &worktree, "custom-generated-branch")?;
        fs::create_dir_all(worktree.join("coverage"))?;
        fs::write(worktree.join("coverage/index.html"), "coverage\n")?;
        fs::create_dir_all(worktree.join("logs"))?;
        fs::write(worktree.join("logs/run.log"), "log\n")?;
        let expected_coverage = fs::canonicalize(worktree.join("coverage"))?;
        let expected_logs = fs::canonicalize(worktree.join("logs"))?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::from_names(
                    false,
                    vec!["coverage".to_string()],
                    vec!["logs".to_string()],
                    Vec::new(),
                    Vec::new(),
                ),
                now: now(),
            },
        )?;

        let coverage = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_coverage)
            .context("missing coverage entry")?;
        let logs = report
            .generated_dirs
            .iter()
            .find(|dir| dir.path == expected_logs)
            .context("missing logs entry")?;

        assert_eq!(coverage.action, GeneratedDirAction::Delete);
        assert_eq!(logs.action, GeneratedDirAction::ReportOnly);
        Ok(())
    }

    #[test]
    fn custom_generated_parent_collapses_nested_default_candidates() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree = repo.with_file_name("partial-install");
        add_worktree(&repo, &worktree, "partial-install-branch")?;
        let partial = worktree.join("node_modules.partial-install");
        fs::create_dir_all(partial.join(".pnpm/pkg/node_modules"))?;
        fs::write(partial.join(".pnpm/pkg/node_modules/module.js"), "module\n")?;
        fs::write(
            worktree.join(".gitignore"),
            "node_modules\n.next\n.turbo\ntarget\nnode_modules.partial-install\n",
        )?;

        let report = triage(
            Some(&repo),
            TriageOptions {
                stale_days: 10_000,
                generated_days: 7,
                generated_activity_only: false,
                check_in_use: false,
                generated_config: GeneratedDirConfig::from_names(
                    true,
                    vec!["node_modules.partial-install".to_string()],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                now: now(),
            },
        )?;

        assert_eq!(report.generated_dirs.len(), 1);
        assert_eq!(report.generated_dirs[0].path, fs::canonicalize(partial)?);
        assert_eq!(
            report.generated_dirs[0].name,
            "node_modules.partial-install"
        );
        Ok(())
    }

    #[test]
    fn merged_pr_noise_only_dirty_worktree_is_removed_outright_without_archive() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("merged-noise-only");
        add_worktree(&repo, &worktree_path, "merged-noise-only")?;
        fs::create_dir_all(worktree_path.join(".local"))?;
        fs::write(worktree_path.join(".local/debug.log"), "ephemeral\n")?;
        fs::write(worktree_path.join(".DS_Store"), "finder\n")?;
        // A recent generated dir inside a merged PR worktree must not veto
        // merged-PR retirement when worktree_archive is enabled.
        fs::create_dir_all(worktree_path.join("node_modules/pkg"))?;
        fs::write(worktree_path.join("node_modules/pkg/index.js"), "ok\n")?;
        let recent = unix_days_before_now(2);
        for p in [
            worktree_path.join("node_modules/pkg/index.js"),
            worktree_path.join("node_modules/pkg"),
            worktree_path.join("node_modules"),
        ] {
            set_mtime(&p, recent)?;
        }

        let canonical_wt = fs::canonicalize(&worktree_path)?;
        let report = audit(Some(&repo), 7, now())?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing merged-noise-only worktree")?;
        assert!(wt.dirty_count.unwrap_or_default() > 0);
        let head = wt.head.clone().context("missing head")?;
        let branch = wt.branch.clone().context("missing branch")?;
        let evidence = pull_request_evidence(
            &head,
            PullRequestState::Merged,
            Some(1_800_000_000 - 2 * 86_400),
        );
        let policy = WorktreeArchivePolicy::default();
        let pr_policy = PullRequestPolicy {
            merged_grace_days: 1,
        };
        let decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt),
            10_000,
            now(),
            &[],
            None,
            Some(&pr_policy),
            &BTreeMap::from([((branch, head), evidence)]),
            true,
            &HashSet::new(),
            Some(&policy),
        )?;
        let decision = &decisions[0];
        assert_eq!(decision.action, WorktreeAction::Remove);
        assert_eq!(
            decision.removal_trigger,
            Some(WorktreeRemovalTrigger::MergedPullRequest)
        );
        assert!(!decision.archive_before_remove);
        assert!(decision.force_remove_dirty);

        // Verify structural reconciliation keeps the merged-PR removal even when
        // a recent node_modules dir inside it is age-skipped.
        let mut manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            repo_root: fs::canonicalize(&repo)?,
            current_worktree: fs::canonicalize(&repo)?,
            git_common_dir: fs::canonicalize(repo.join(".git"))?,
            stale_days: 10_000,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: false,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: Some(policy),
            generated_delete_names: vec!["node_modules".to_string()],
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: false,
            prune_output: String::new(),
            worktrees: vec![decision.clone()],
            generated_dirs: vec![GeneratedDirDecision {
                path: canonical_wt.join("node_modules"),
                worktree_path: canonical_wt.clone(),
                name: "node_modules".to_string(),
                has_tracked_files: false,
                mtime: None,
                mtime_unix: Some(recent),
                mtime_nanos: Some(0),
                effective_days: 7,
                in_use: false,
                ownership_evidence_complete: true,
                worktree_in_use: false,
                owner_free_pressure: false,
                protection: None,
                cleanup_class: CleanupClass::Routine,
                identity: None,
                measurement: None,
                source_dirty_count_without_candidate: None,
                source_status_sha256_without_candidate: None,
                sweeps: Vec::new(),
                action: GeneratedDirAction::Skip,
                reason: "generated directory activity is newer than 7 days".to_string(),
            }],
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };
        reconcile_structural_cleanup_authority(&mut manifest);
        assert_eq!(manifest.worktrees[0].action, WorktreeAction::Remove);

        let mut summary = WorktreeExecutionSummary::default();
        let refusals = execute_cleanup_manifest_with_summary(
            &manifest,
            ExecutionPass::Routine,
            Some(&mut summary),
        )?;
        assert!(refusals.is_empty(), "unexpected refusals: {refusals:?}");
        assert!(!worktree_path.exists());
        assert_eq!(summary.worktree_removals, 1);
        assert!(summary.preserved_unpushed_work.is_empty());
        let archive_refs = git_output(
            &repo,
            ["for-each-ref", "--format=%(refname)", "refs/archive/"],
        )?;
        assert!(archive_refs.trim().is_empty());
        Ok(())
    }

    #[test]
    fn merged_pr_real_source_edit_is_archived_before_removal_excluding_local_noise() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("merged-post-edit");
        add_worktree(&repo, &worktree_path, "merged-post-edit")?;
        fs::create_dir_all(worktree_path.join("src"))?;
        fs::write(
            worktree_path.join("src/post_merge.rs"),
            "pub fn keep() {}\n",
        )?;
        fs::create_dir_all(worktree_path.join(".local"))?;
        fs::write(worktree_path.join(".local/trace.log"), "skip me\n")?;

        let canonical_wt = fs::canonicalize(&worktree_path)?;
        let report = audit(Some(&repo), 7, now())?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing merged-post-edit worktree")?;
        let head = wt.head.clone().context("missing head")?;
        let branch = wt.branch.clone().context("missing branch")?;
        let evidence = pull_request_evidence(
            &head,
            PullRequestState::Merged,
            Some(1_800_000_000 - 2 * 86_400),
        );
        let policy = WorktreeArchivePolicy::default();
        let pr_policy = PullRequestPolicy {
            merged_grace_days: 1,
        };
        let decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt),
            10_000,
            now(),
            &[],
            None,
            Some(&pr_policy),
            &BTreeMap::from([((branch, head), evidence)]),
            true,
            &HashSet::new(),
            Some(&policy),
        )?;
        let decision = &decisions[0];
        assert_eq!(decision.action, WorktreeAction::Remove);
        assert!(decision.archive_before_remove);
        assert!(decision.force_remove_dirty);

        let manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            repo_root: fs::canonicalize(&repo)?,
            current_worktree: fs::canonicalize(&repo)?,
            git_common_dir: fs::canonicalize(repo.join(".git"))?,
            stale_days: 10_000,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: false,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: Some(policy),
            generated_delete_names: Vec::new(),
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: false,
            prune_output: String::new(),
            worktrees: vec![decision.clone()],
            generated_dirs: Vec::new(),
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };
        let mut summary = WorktreeExecutionSummary::default();
        let refusals = execute_cleanup_manifest_with_summary(
            &manifest,
            ExecutionPass::Routine,
            Some(&mut summary),
        )?;
        assert!(refusals.is_empty(), "unexpected refusals: {refusals:?}");
        assert!(!worktree_path.exists());
        assert_eq!(summary.worktree_removals, 1);
        assert_eq!(summary.preserved_unpushed_work.len(), 1);

        let record = &summary.preserved_unpushed_work[0];
        assert_eq!(record.snapshot_kind, ArchiveSnapshotKind::SnapshotCommit);
        assert_eq!(record.captured_files, 1);
        let captured = git_output(
            &repo,
            ["show", &format!("{}:src/post_merge.rs", record.ref_name)],
        )?;
        assert_eq!(captured, "pub fn keep() {}\n");
        let files = git_output(&repo, ["ls-tree", "-r", "--name-only", &record.ref_name])?;
        assert!(!files.contains(".local/trace.log"));
        Ok(())
    }

    #[test]
    fn worktree_archive_keeps_worktree_with_oversized_untracked_file() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let worktree_path = repo.with_file_name("oversized-binary");
        add_worktree(&repo, &worktree_path, "oversized-binary")?;
        fs::write(worktree_path.join("recording.bin"), vec![0_u8; 2048])?;

        let canonical_wt = fs::canonicalize(&worktree_path)?;
        let report = audit(Some(&repo), 7, now())?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing oversized-binary worktree")?;
        let policy = WorktreeArchivePolicy {
            retention_days: 30,
            max_untracked_file_bytes: 512,
        };
        let decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt),
            0,
            now(),
            &[],
            None,
            None,
            &BTreeMap::new(),
            true,
            &HashSet::new(),
            Some(&policy),
        )?;
        assert_eq!(decisions[0].action, WorktreeAction::Keep);
        assert!(decisions[0].reason.contains("recording.bin"));
        assert!(decisions[0].reason.contains("archive limit"));
        Ok(())
    }

    #[test]
    fn inactive_detached_unpushed_worktree_is_archived_and_expired_refs_pruned() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let detached_path = repo.with_file_name("detached-wip");
        git_status_command(
            &repo,
            [
                "worktree".as_ref(),
                "add".as_ref(),
                "--detach".as_ref(),
                detached_path.as_os_str(),
                "HEAD".as_ref(),
            ],
        )?;
        fs::write(detached_path.join("unpushed.txt"), "local work\n")?;
        git_status_command(&detached_path, ["add".as_ref(), "unpushed.txt".as_ref()])?;
        let ten_days_ago = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_sub(10 * 86_400);
        let commit_date = format!("{ten_days_ago} +0000");
        let commit_status = Command::new("git")
            .arg("-C")
            .arg(&detached_path)
            .args(["commit", "-m", "unpushed detached commit"])
            .env("GIT_AUTHOR_DATE", &commit_date)
            .env("GIT_COMMITTER_DATE", &commit_date)
            .status()?;
        anyhow::ensure!(
            commit_status.success(),
            "failed to commit old detached worktree"
        );
        fs::write(detached_path.join("draft.rs"), "pub fn draft() {}\n")?;
        let old = i64::try_from(ten_days_ago).unwrap_or(0);
        set_mtime(&detached_path.join("draft.rs"), old)?;

        // Seed one expired archive ref and one manual archive ref to verify expiry scoping.
        let head = git_output(&repo, ["rev-parse", "HEAD"])?.trim().to_string();
        git_status_command(
            &repo,
            [
                "update-ref".as_ref(),
                "refs/archive/worktrees/20200101/ancient".as_ref(),
                head.as_ref(),
            ],
        )?;
        git_status_command(
            &repo,
            [
                "update-ref".as_ref(),
                "refs/archive/manual-keep".as_ref(),
                head.as_ref(),
            ],
        )?;

        let run_root = repo.parent().context("missing repo parent")?.to_path_buf();
        let root_manifest_path = run_root.join("aggregate.json");
        let write_root = |manifest: &RootCleanupManifest| {
            fs::write(&root_manifest_path, serde_json::to_vec_pretty(manifest)?)?;
            Ok(root_manifest_path.clone())
        };
        let capture = |paths: &[PathBuf], phase: &str, metrics: &mut ExecutionMetrics| {
            record_execution_ownership(
                phase,
                paths.len(),
                ProcessOwnershipEvidence {
                    observed_at_unix: 1_800_000_000,
                    backend: "fixture".to_string(),
                    protocol_version: None,
                    helper_build_sha256: None,
                    complete: true,
                    error: None,
                    observations: Vec::new(),
                },
                Duration::from_millis(1),
                metrics,
            )
        };
        let run = cleanup_repositories_with_capture(
            std::slice::from_ref(&run_root),
            std::slice::from_ref(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 7,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: Some(WorktreeArchivePolicy::default()),
                prune_pnpm_store: false,
                now: SystemTime::now(),
            },
            &capture,
            &write_root,
        )?;

        assert!(!detached_path.exists());
        let metrics = run
            .manifest
            .execution_metrics
            .as_ref()
            .context("missing execution metrics")?;
        assert_eq!(metrics.worktree_removals, 1);
        assert_eq!(metrics.preserved_unpushed_work.len(), 1);
        assert_eq!(metrics.expired_archive_refs, 1);
        let record = &metrics.preserved_unpushed_work[0];
        assert!(record.unpushed_head);
        assert_eq!(record.branch, None);
        let restored = git_output(&repo, ["show", &format!("{}:draft.rs", record.ref_name)])?;
        assert_eq!(restored, "pub fn draft() {}\n");
        let remaining_refs = git_output(
            &repo,
            ["for-each-ref", "--format=%(refname)", "refs/archive/"],
        )?;
        assert!(!remaining_refs.contains("refs/archive/worktrees/20200101/ancient"));
        assert!(remaining_refs.contains("refs/archive/manual-keep"));
        assert!(remaining_refs.contains(&record.ref_name));
        Ok(())
    }

    #[test]
    fn inactive_pushed_noise_only_worktree_is_deleted_outright_without_archive() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let bare = temp.path().join("origin.git");
        fs::create_dir_all(&bare)?;
        git_status_command(&bare, ["init".as_ref(), "--bare".as_ref()])?;

        let repo = temp.path().join("repo");
        fs::create_dir_all(&repo)?;
        git_status_command(&repo, ["init".as_ref(), "-b".as_ref(), "main".as_ref()])?;
        git_status_command(
            &repo,
            ["config".as_ref(), "user.name".as_ref(), "Test".as_ref()],
        )?;
        git_status_command(
            &repo,
            [
                "config".as_ref(),
                "user.email".as_ref(),
                "test@example.com".as_ref(),
            ],
        )?;
        fs::write(repo.join("README.md"), "hello\n")?;
        git_status_command(&repo, ["add".as_ref(), "README.md".as_ref()])?;
        git_status_command(&repo, ["commit".as_ref(), "-m".as_ref(), "init".as_ref()])?;
        git_status_command(
            &repo,
            [
                "remote".as_ref(),
                "add".as_ref(),
                "origin".as_ref(),
                bare.as_os_str(),
            ],
        )?;
        git_status_command(
            &repo,
            [
                "push".as_ref(),
                "-u".as_ref(),
                "origin".as_ref(),
                "main".as_ref(),
            ],
        )?;

        let wt_path = temp.path().join("pushed-noise");
        add_worktree(&repo, &wt_path, "pushed-noise")?;
        git_status_command(
            &wt_path,
            [
                "push".as_ref(),
                "-u".as_ref(),
                "origin".as_ref(),
                "pushed-noise".as_ref(),
            ],
        )?;
        fs::create_dir_all(wt_path.join(".local"))?;
        fs::write(wt_path.join(".local/run.log"), "noise\n")?;

        let canonical_wt = fs::canonicalize(&wt_path)?;
        let report = audit(Some(&repo), 7, now())?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing pushed-noise worktree")?;
        let decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt),
            0,
            now(),
            &[],
            None,
            None,
            &BTreeMap::new(),
            true,
            &HashSet::new(),
            Some(&WorktreeArchivePolicy::default()),
        )?;
        assert_eq!(decisions[0].action, WorktreeAction::Remove);
        assert_eq!(
            decisions[0].removal_trigger,
            Some(WorktreeRemovalTrigger::Age)
        );
        assert!(!decisions[0].archive_before_remove);
        assert!(decisions[0].force_remove_dirty);

        let manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            repo_root: fs::canonicalize(&repo)?,
            current_worktree: fs::canonicalize(&repo)?,
            git_common_dir: fs::canonicalize(repo.join(".git"))?,
            stale_days: 0,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: false,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: Some(WorktreeArchivePolicy::default()),
            generated_delete_names: Vec::new(),
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: false,
            prune_output: String::new(),
            worktrees: decisions,
            generated_dirs: Vec::new(),
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };
        let mut summary = WorktreeExecutionSummary::default();
        let refusals = execute_cleanup_manifest_with_summary(
            &manifest,
            ExecutionPass::Routine,
            Some(&mut summary),
        )?;
        assert!(refusals.is_empty(), "unexpected refusals: {refusals:?}");
        assert!(!wt_path.exists());
        assert_eq!(summary.worktree_removals, 1);
        assert!(summary.preserved_unpushed_work.is_empty());
        let refs = git_output(
            &repo,
            ["for-each-ref", "--format=%(refname)", "refs/archive/"],
        )?;
        assert!(refs.trim().is_empty());
        Ok(())
    }

    #[test]
    fn worktree_archive_refuses_removal_if_source_changes_after_planning() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let wt_path = repo.with_file_name("changed-after-plan");
        add_worktree(&repo, &wt_path, "changed-after-plan")?;
        fs::write(wt_path.join("notes.rs"), "v1\n")?;
        set_mtime(&wt_path.join("notes.rs"), unix_days_before_now(10))?;

        let canonical_wt = fs::canonicalize(&wt_path)?;
        let report = audit(Some(&repo), 7, now())?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing changed-after-plan worktree")?;
        let decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt),
            0,
            now(),
            &[],
            None,
            None,
            &BTreeMap::new(),
            true,
            &HashSet::new(),
            Some(&WorktreeArchivePolicy::default()),
        )?;
        assert_eq!(decisions[0].action, WorktreeAction::Remove);
        assert!(decisions[0].archive_before_remove);

        // Mutate the existing dirty file in place after planning and verify TOCTOU refuses.
        fs::write(wt_path.join("notes.rs"), "v2 edited live\n")?;
        set_mtime(&wt_path.join("notes.rs"), unix_days_before_now(0))?;

        let manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            repo_root: fs::canonicalize(&repo)?,
            current_worktree: fs::canonicalize(&repo)?,
            git_common_dir: fs::canonicalize(repo.join(".git"))?,
            stale_days: 0,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: false,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: Some(WorktreeArchivePolicy::default()),
            generated_delete_names: Vec::new(),
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: false,
            prune_output: String::new(),
            worktrees: decisions,
            generated_dirs: Vec::new(),
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };
        let mut summary = WorktreeExecutionSummary::default();
        let refusals = execute_cleanup_manifest_with_summary(
            &manifest,
            ExecutionPass::Routine,
            Some(&mut summary),
        )?;
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].reason.contains("source status changed"));
        assert!(wt_path.exists());
        assert_eq!(summary.worktree_removals, 0);
        assert!(summary.preserved_unpushed_work.is_empty());
        Ok(())
    }

    #[test]
    fn merged_pr_tracked_file_in_recent_generated_dir_still_vetoes_worktree_removal() -> Result<()>
    {
        let (_temp, repo) = init_repo()?;
        let wt_path = repo.with_file_name("merged-tracked-next");
        add_worktree(&repo, &wt_path, "merged-tracked-next")?;
        fs::create_dir_all(wt_path.join(".next"))?;
        fs::write(wt_path.join(".next/source.js"), "export const v = 1;\n")?;
        git_status_command(
            &wt_path,
            ["add".as_ref(), "-f".as_ref(), ".next/source.js".as_ref()],
        )?;
        git_status_command(
            &wt_path,
            [
                "commit".as_ref(),
                "-m".as_ref(),
                "commit tracked .next file".as_ref(),
            ],
        )?;
        let recent = unix_days_before_now(0);
        set_mtime(&wt_path.join(".next/source.js"), recent)?;
        set_mtime(&wt_path.join(".next"), recent)?;

        let canonical_wt = fs::canonicalize(&wt_path)?;
        let report = audit(Some(&repo), 7, now())?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing merged-tracked-next worktree")?;
        let next_dir = report
            .generated_dirs
            .iter()
            .find(|d| d.path == canonical_wt.join(".next"))
            .context("missing .next generated dir")?;
        assert!(next_dir.has_tracked_files);
        assert_eq!(next_dir.action, GeneratedDirAction::Skip);
        assert!(
            !next_dir.reason.contains("tracked files"),
            "fixture must exercise activity skip reason: {}",
            next_dir.reason
        );

        let head = wt.head.clone().context("missing head")?;
        let branch = wt.branch.clone().context("missing branch")?;
        let evidence = pull_request_evidence(
            &head,
            PullRequestState::Merged,
            Some(1_800_000_000 - 2 * 86_400),
        );
        let policy = WorktreeArchivePolicy::default();
        let pr_policy = PullRequestPolicy {
            merged_grace_days: 1,
        };
        let decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt),
            10_000,
            now(),
            &[],
            None,
            Some(&pr_policy),
            &BTreeMap::from([((branch, head), evidence)]),
            true,
            &HashSet::new(),
            Some(&policy),
        )?;
        assert_eq!(decisions[0].action, WorktreeAction::Remove);

        let mut manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::DryRun,
            generated_at: "fixture".to_string(),
            repo_root: fs::canonicalize(&repo)?,
            current_worktree: fs::canonicalize(&repo)?,
            git_common_dir: fs::canonicalize(repo.join(".git"))?,
            stale_days: 10_000,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: false,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: Some(pr_policy),
            worktree_archive: Some(policy),
            generated_delete_names: vec![".next".to_string()],
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: false,
            prune_output: String::new(),
            worktrees: decisions,
            generated_dirs: vec![GeneratedDirDecision {
                path: next_dir.path.clone(),
                worktree_path: next_dir.worktree_path.clone(),
                name: next_dir.name.clone(),
                has_tracked_files: next_dir.has_tracked_files,
                mtime: next_dir.mtime.clone(),
                mtime_unix: next_dir.mtime_unix,
                mtime_nanos: next_dir.mtime_nanos,
                effective_days: next_dir.effective_days,
                in_use: false,
                ownership_evidence_complete: true,
                worktree_in_use: false,
                owner_free_pressure: false,
                protection: None,
                cleanup_class: CleanupClass::Routine,
                identity: None,
                measurement: None,
                source_dirty_count_without_candidate: None,
                source_status_sha256_without_candidate: None,
                sweeps: Vec::new(),
                action: GeneratedDirAction::Skip,
                reason: next_dir.reason.clone(),
            }],
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };
        reconcile_structural_cleanup_authority(&mut manifest);
        assert_eq!(manifest.worktrees[0].action, WorktreeAction::Keep);
        assert!(manifest.worktrees[0]
            .reason
            .contains("generated candidate that must be retained"));
        Ok(())
    }

    #[test]
    fn single_repo_cleanup_persists_preserved_unpushed_work_in_manifest() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let wt_path = repo.with_file_name("single-repo-wip");
        add_worktree(&repo, &wt_path, "single-repo-wip")?;
        fs::write(wt_path.join("idea.rs"), "pub fn idea() {}\n")?;
        let old = unix_days_before_now(20);
        set_mtime(&wt_path.join("idea.rs"), old)?;

        let head = git_output(&repo, ["rev-parse", "HEAD"])?.trim().to_string();
        git_status_command(
            &repo,
            [
                "update-ref".as_ref(),
                "refs/archive/worktrees/20200101/old-single".as_ref(),
                head.as_ref(),
            ],
        )?;

        let policy = WorktreeArchivePolicy::default();
        let open_handles = OpenHandleSnapshot::Available(HashSet::new());
        let mut run = plan_cleanup_with_protections(
            Some(&repo),
            CleanupOptions {
                execute: true,
                stale_days: 0,
                generated_days: 7,
                generated_activity_only: true,
                check_in_use: true,
                generated_config: GeneratedDirConfig::default(),
                cargo_lock_timeout: None,
                defer_lock_timeouts: false,
                pressure: None,
                pull_requests: None,
                worktree_archive: Some(policy.clone()),
                prune_pnpm_store: false,
                now: now(),
            },
            &[],
            Some(&open_handles),
        )?;
        execute_single_repo_cleanup(&mut run, Some(&policy), false, Some(&open_handles))?;

        assert!(!wt_path.exists());
        assert_eq!(run.manifest.preserved_unpushed_work.len(), 1);
        assert_eq!(run.manifest.expired_archive_refs, 1);

        let raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&run.manifest_path)?)?;
        let preserved = raw["preserved_unpushed_work"]
            .as_array()
            .context("missing preserved_unpushed_work in persisted single-repo manifest")?;
        assert_eq!(preserved.len(), 1);
        assert!(preserved[0]["ref_name"]
            .as_str()
            .is_some_and(|r| r.starts_with("refs/archive/worktrees/")));
        assert!(preserved[0]["restore_command"]
            .as_str()
            .is_some_and(|cmd| cmd.contains("worktree add")));
        assert_eq!(raw["expired_archive_refs"].as_u64(), Some(1));
        Ok(())
    }

    #[test]
    fn archive_inactivity_observes_file_edits_inside_untracked_directories() -> Result<()> {
        let (_temp, repo) = init_repo()?;
        let wt_path = repo.with_file_name("untracked-dir-active");
        add_worktree(&repo, &wt_path, "untracked-dir-active")?;
        let draft_dir = wt_path.join("draft");
        fs::create_dir_all(&draft_dir)?;
        let draft_file = draft_dir.join("source.rs");
        fs::write(&draft_file, "v1\n")?;
        let old = unix_days_before_now(60);
        set_mtime(&draft_file, old)?;
        set_mtime(&draft_dir, old)?;

        // Edit the file inside the old untracked directory while keeping the
        // parent directory's mtime stale (60 days old).
        fs::write(&draft_file, "v2 freshly edited\n")?;
        let recent = unix_days_before_now(0);
        set_mtime(&draft_file, recent)?;
        set_mtime(&draft_dir, old)?;

        let canonical_wt = fs::canonicalize(&wt_path)?;
        let report = audit(Some(&repo), 7, now())?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing untracked-dir-active worktree")?;

        let decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt),
            7,
            now(),
            &[],
            None,
            None,
            &BTreeMap::new(),
            true,
            &HashSet::new(),
            Some(&WorktreeArchivePolicy::default()),
        )?;
        assert_eq!(
            decisions[0].action,
            WorktreeAction::Keep,
            "fresh edit inside old untracked dir must keep the worktree active"
        );
        assert_eq!(decisions[0].activity_age_days, Some(0));

        // Now set the nested file to 60 days old so planning schedules archival,
        // then mutate the nested file in place after planning (keeping the
        // parent directory mtime stale) and confirm TOCTOU refuses removal.
        set_mtime(&draft_file, old)?;
        set_mtime(&draft_dir, old)?;
        let report_old = audit(Some(&repo), 7, now())?;
        let wt_old = report_old
            .worktrees
            .iter()
            .find(|w| w.path == canonical_wt)
            .context("missing old untracked-dir-active worktree")?;
        let old_decisions = plan_worktree_cleanup_with_policies(
            std::slice::from_ref(wt_old),
            7,
            now(),
            &[],
            None,
            None,
            &BTreeMap::new(),
            true,
            &HashSet::new(),
            Some(&WorktreeArchivePolicy::default()),
        )?;
        assert_eq!(old_decisions[0].action, WorktreeAction::Remove);
        assert!(old_decisions[0].archive_before_remove);

        fs::write(&draft_file, "v3 edited after planning\n")?;
        set_mtime(&draft_file, recent)?;
        set_mtime(&draft_dir, old)?;

        let manifest = CleanupManifest {
            manifest_version: MANIFEST_VERSION,
            mode: CleanupMode::Execute,
            generated_at: "fixture".to_string(),
            repo_root: fs::canonicalize(&repo)?,
            current_worktree: fs::canonicalize(&repo)?,
            git_common_dir: fs::canonicalize(repo.join(".git"))?,
            stale_days: 7,
            generated_days: 7,
            generated_activity_only: true,
            check_in_use: false,
            cargo_lock_timeout_secs: None,
            defer_lock_timeouts: false,
            pressure: None,
            pull_requests: None,
            worktree_archive: Some(WorktreeArchivePolicy::default()),
            generated_delete_names: Vec::new(),
            generated_report_only_names: Vec::new(),
            generated_sweep_paths: Vec::new(),
            protections: Vec::new(),
            metadata_prune_enabled: false,
            prune_output: String::new(),
            worktrees: old_decisions,
            generated_dirs: Vec::new(),
            preserved_unpushed_work: Vec::new(),
            expired_archive_refs: 0,
            pnpm_store_prune: None,
        };
        let mut summary = WorktreeExecutionSummary::default();
        let refusals = execute_cleanup_manifest_with_summary(
            &manifest,
            ExecutionPass::Routine,
            Some(&mut summary),
        )?;
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].reason.contains("source status changed"));
        assert!(wt_path.exists());
        Ok(())
    }

    #[test]
    fn discover_repositories_skips_orphaned_worktrees_with_dangling_git_pointers() -> Result<()> {
        let (temp, repo) = init_repo()?;
        let orphan = temp.path().join("orphaned-worktree");
        fs::create_dir_all(&orphan)?;
        fs::write(
            orphan.join(".git"),
            format!(
                "gitdir: {}\n",
                repo.join(".git/worktrees/already-pruned").display()
            ),
        )?;

        let stub = temp.path().join("stub-readback");
        fs::create_dir_all(stub.join(".git"))?;
        fs::write(stub.join(".git/HEAD"), "ref: refs/heads/main\n")?;

        let discovered = discover_repositories(&[temp.path().to_path_buf()])?;
        assert_eq!(discovered, vec![fs::canonicalize(&repo)?]);
        Ok(())
    }
}
