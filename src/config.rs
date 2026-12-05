use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use worktree_gc::{
    MacosOwnershipBackend, OwnershipPolicy, DEFAULT_ARCHIVE_REF_RETENTION_DAYS,
    DEFAULT_MAX_UNTRACKED_FILE_BYTES,
};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    pub roots: Vec<PathBuf>,
    pub cleanup: CleanupConfig,
    pub ownership: OwnershipConfig,
    pub pressure: PressureConfig,
    pub history: HistoryConfig,
    pub reports: ReportConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ReportConfig {
    /// Existing owner records, not a second list of artifact members.
    pub maintainer_retention: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct OwnershipConfig {
    pub macos_backend: MacosOwnershipBackend,
    pub helper_socket: PathBuf,
}

impl Default for OwnershipConfig {
    fn default() -> Self {
        let policy = OwnershipPolicy::default();
        Self {
            macos_backend: policy.macos_backend,
            helper_socket: policy.helper_socket,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct CleanupConfig {
    pub stale_days: u64,
    pub generated_days: u64,
    pub no_default_generated: bool,
    pub delete_generated: Vec<String>,
    pub generated_windows: BTreeMap<String, u64>,
    pub generated_activity_only: bool,
    pub check_in_use: bool,
    pub cargo_lock_timeout_minutes: u64,
    pub cargo_sweep_max_size: Option<String>,
    pub pull_requests: PullRequestConfig,
    pub worktree_archive: WorktreeArchiveConfig,
    pub prune_pnpm_store: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WorktreeArchiveConfig {
    pub enabled: bool,
    pub retention_days: u64,
    pub max_untracked_file_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct PullRequestConfig {
    pub provider: Option<PullRequestProvider>,
    pub merged_grace_days: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PullRequestProvider {
    Github,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct HistoryConfig {
    pub retention_days: u64,
    pub repository_refresh_days: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct PressureConfig {
    pub enter_free_space: Option<String>,
    pub target_free_space: Option<String>,
    pub generated_days: u64,
    pub stale_days: u64,
    pub owner_free_generated: bool,
}

impl PressureConfig {
    pub(crate) fn enabled(&self) -> bool {
        self.enter_free_space.is_some() || self.target_free_space.is_some()
    }
}

impl Default for PressureConfig {
    fn default() -> Self {
        Self {
            enter_free_space: None,
            target_free_space: None,
            generated_days: 1,
            stale_days: 7,
            owner_free_generated: false,
        }
    }
}

impl Default for CleanupConfig {
    fn default() -> Self {
        Self {
            stale_days: 14,
            generated_days: 7,
            no_default_generated: false,
            delete_generated: Vec::new(),
            generated_windows: BTreeMap::new(),
            generated_activity_only: true,
            check_in_use: true,
            cargo_lock_timeout_minutes: 30,
            cargo_sweep_max_size: None,
            pull_requests: PullRequestConfig::default(),
            worktree_archive: WorktreeArchiveConfig::default(),
            prune_pnpm_store: false,
        }
    }
}

impl Default for WorktreeArchiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_days: DEFAULT_ARCHIVE_REF_RETENTION_DAYS,
            max_untracked_file_bytes: DEFAULT_MAX_UNTRACKED_FILE_BYTES,
        }
    }
}

impl Default for PullRequestConfig {
    fn default() -> Self {
        Self {
            provider: None,
            merged_grace_days: 1,
        }
    }
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            retention_days: 90,
            repository_refresh_days: 7,
        }
    }
}

pub(crate) fn default_config_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(path).join("worktree-gc/config.toml"));
    }
    let home = std::env::var_os("HOME").context("neither XDG_CONFIG_HOME nor HOME is set")?;
    Ok(PathBuf::from(home).join(".config/worktree-gc/config.toml"))
}

pub(crate) fn load(path: Option<&Path>) -> Result<(PathBuf, Config)> {
    let path = path
        .map(Path::to_path_buf)
        .map_or_else(default_config_path, Ok)?;
    let contents = fs::read_to_string(&path)
        .with_context(|| format!("failed to read configuration {}", path.display()))?;
    let config = toml::from_str(&contents)
        .with_context(|| format!("failed to parse configuration {}", path.display()))?;
    Ok((path, config))
}

pub(crate) fn state_dir() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
        return Ok(PathBuf::from(path).join("worktree-gc"));
    }
    let home = std::env::var_os("HOME").context("neither XDG_STATE_HOME nor HOME is set")?;
    Ok(PathBuf::from(home).join(".local/state/worktree-gc"))
}

pub(crate) fn history_files() -> Result<Vec<PathBuf>> {
    let state = state_dir()?;
    if !state.exists() {
        return Ok(Vec::new());
    }
    let mut files = fs::read_dir(&state)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".json") && name.contains("-roots-"))
        })
        .collect::<Vec<_>>();
    files.sort_by(|left, right| right.cmp(left));
    Ok(files)
}

pub(crate) fn inbox_files() -> Result<Vec<PathBuf>> {
    let inbox = state_dir()?.join("inbox");
    if !inbox.exists() {
        return Ok(Vec::new());
    }
    let mut files = fs::read_dir(inbox)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    files.sort_by(|left, right| right.cmp(left));
    Ok(files)
}

pub(crate) fn prune_history(retention_days: u64, now: SystemTime) -> Result<usize> {
    let cutoff = now
        .checked_sub(Duration::from_secs(retention_days.saturating_mul(86_400)))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut removed = 0;
    for path in history_files()? {
        let modified = fs::metadata(&path)?.modified()?;
        if modified < cutoff {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    for path in inbox_files()? {
        let modified = fs::metadata(&path)?.modified()?;
        if modified < cutoff {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_roots_and_scheduled_policy() -> Result<()> {
        let config: Config = toml::from_str(
            r#"
roots = ["/code", "/plugins"]

[cleanup]
stale_days = 12
generated_days = 9
no_default_generated = true
delete_generated = [".next", ".turbo", "target", "node_modules", "node_modules.partial-install"]
generated_windows = { ".next" = 7, ".turbo" = 8, target = 9, node_modules = 10 }
cargo_lock_timeout_minutes = 45
cargo_sweep_max_size = "50GB"
prune_pnpm_store = true

[cleanup.pull_requests]
provider = "github"
merged_grace_days = 1

[cleanup.worktree_archive]
enabled = true
retention_days = 30
max_untracked_file_bytes = 5242880

[ownership]
macos_backend = "privileged_helper"
helper_socket = "/Library/Application Support/worktree-gc/run/ownership.sock"

[pressure]
enter_free_space = "100GiB"
target_free_space = "150GiB"
generated_days = 1
stale_days = 7
owner_free_generated = true

[history]
retention_days = 120
"#,
        )?;

        assert_eq!(config.roots.len(), 2);
        assert_eq!(config.cleanup.stale_days, 12);
        assert_eq!(config.cleanup.generated_days, 9);
        assert!(config.cleanup.no_default_generated);
        assert_eq!(
            config.cleanup.delete_generated,
            [
                ".next",
                ".turbo",
                "target",
                "node_modules",
                "node_modules.partial-install"
            ]
        );
        assert_eq!(config.cleanup.generated_windows[".next"], 7);
        assert_eq!(config.cleanup.generated_windows[".turbo"], 8);
        assert_eq!(config.cleanup.generated_windows["target"], 9);
        assert_eq!(config.cleanup.generated_windows["node_modules"], 10);
        assert_eq!(config.cleanup.cargo_lock_timeout_minutes, 45);
        assert_eq!(
            config.cleanup.pull_requests.provider,
            Some(PullRequestProvider::Github)
        );
        assert_eq!(config.cleanup.pull_requests.merged_grace_days, 1);
        assert!(config.cleanup.prune_pnpm_store);
        assert!(config.cleanup.worktree_archive.enabled);
        assert_eq!(config.cleanup.worktree_archive.retention_days, 30);
        assert_eq!(
            config.cleanup.worktree_archive.max_untracked_file_bytes,
            5_242_880
        );
        assert_eq!(
            config.ownership.macos_backend,
            MacosOwnershipBackend::PrivilegedHelper
        );
        assert_eq!(
            config.ownership.helper_socket,
            PathBuf::from("/Library/Application Support/worktree-gc/run/ownership.sock")
        );
        let pressure = config.pressure;
        assert_eq!(pressure.enter_free_space.as_deref(), Some("100GiB"));
        assert_eq!(pressure.target_free_space.as_deref(), Some("150GiB"));
        assert_eq!(pressure.generated_days, 1);
        assert_eq!(pressure.stale_days, 7);
        assert!(pressure.owner_free_generated);
        assert_eq!(config.history.retention_days, 120);
        assert_eq!(config.history.repository_refresh_days, 7);
        Ok(())
    }

    #[test]
    fn rejects_unknown_configuration() {
        assert!(toml::from_str::<Config>("root = ['/code']").is_err());
    }

    #[test]
    fn ownership_configuration_defaults_to_auto() -> Result<()> {
        let config: Config = toml::from_str("roots = ['/code']")?;
        assert_eq!(config.ownership.macos_backend, MacosOwnershipBackend::Auto);
        assert_eq!(
            config.ownership.helper_socket,
            PathBuf::from(worktree_gc::ownership_helper::DEFAULT_HELPER_SOCKET)
        );
        Ok(())
    }
}
