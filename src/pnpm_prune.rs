use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PnpmStorePruneStatus {
    Pruned,
    SkippedActivePnpm,
    SkippedNotInstalled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PnpmStorePruneReport {
    pub status: PnpmStorePruneStatus,
    pub duration_millis: u64,
    pub realized_reclaim_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn active_pnpm_process_running() -> bool {
    #[cfg(unix)]
    {
        Command::new("pgrep")
            .args(["-x", "pnpm"])
            .output()
            .is_ok_and(|out| out.status.success() && !out.stdout.is_empty())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn summarize_pnpm_output(stdout: &str) -> Option<String> {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("; "))
    }
}

/// Runs `pnpm store prune` once after worktree or `node_modules` deletions
/// provided no active `pnpm` process is running. Never aborts the outer
/// cleanup run if `pnpm` is missing, busy, or returns an error.
pub(crate) fn prune_pnpm_store_if_idle(observation_path: &Path) -> PnpmStorePruneReport {
    prune_pnpm_store_with(
        active_pnpm_process_running,
        || fs4::available_space(observation_path).unwrap_or(0),
        || {
            Command::new("pnpm")
                .args(["store", "prune"])
                .output()
                .map(|out| {
                    (
                        out.status.success(),
                        String::from_utf8_lossy(&out.stdout).into_owned(),
                        String::from_utf8_lossy(&out.stderr).into_owned(),
                    )
                })
        },
    )
}

fn prune_pnpm_store_with<FActive, FSpace, FRun>(
    is_active: FActive,
    mut available_space: FSpace,
    run_prune: FRun,
) -> PnpmStorePruneReport
where
    FActive: FnOnce() -> bool,
    FSpace: FnMut() -> u64,
    FRun: FnOnce() -> std::io::Result<(bool, String, String)>,
{
    let started = Instant::now();
    if is_active() {
        return PnpmStorePruneReport {
            status: PnpmStorePruneStatus::SkippedActivePnpm,
            duration_millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            realized_reclaim_bytes: 0,
            summary: Some(
                "skipped pnpm store prune while an active pnpm process is running".to_string(),
            ),
            error: None,
        };
    }

    let before = available_space();
    match run_prune() {
        Ok((true, stdout, _stderr)) => {
            let after = available_space();
            PnpmStorePruneReport {
                status: PnpmStorePruneStatus::Pruned,
                duration_millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                realized_reclaim_bytes: after.saturating_sub(before),
                summary: summarize_pnpm_output(&stdout),
                error: None,
            }
        }
        Ok((false, stdout, stderr)) => {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            PnpmStorePruneReport {
                status: PnpmStorePruneStatus::Failed,
                duration_millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                realized_reclaim_bytes: 0,
                summary: summarize_pnpm_output(&stdout),
                error: Some(if detail.is_empty() {
                    "pnpm store prune exited unsuccessfully".to_string()
                } else {
                    detail
                }),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => PnpmStorePruneReport {
            status: PnpmStorePruneStatus::SkippedNotInstalled,
            duration_millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            realized_reclaim_bytes: 0,
            summary: Some("pnpm executable not found on PATH".to_string()),
            error: None,
        },
        Err(err) => PnpmStorePruneReport {
            status: PnpmStorePruneStatus::Failed,
            duration_millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            realized_reclaim_bytes: 0,
            summary: None,
            error: Some(err.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn skips_when_pnpm_process_is_active() {
        let called = Cell::new(false);
        let report = prune_pnpm_store_with(
            || true,
            || 1000,
            || {
                called.set(true);
                Ok((true, String::new(), String::new()))
            },
        );
        assert!(!called.get());
        assert_eq!(report.status, PnpmStorePruneStatus::SkippedActivePnpm);
        assert_eq!(report.realized_reclaim_bytes, 0);
    }

    #[test]
    fn records_reclaim_and_summary_on_success() {
        let space = Cell::new(100u64);
        let report = prune_pnpm_store_with(
            || false,
            || {
                let current = space.get();
                space.set(current + 5_000);
                current
            },
            || {
                Ok((
                    true,
                    "Removed 100 files\nRemoved 10 packages\n".to_string(),
                    String::new(),
                ))
            },
        );
        assert_eq!(report.status, PnpmStorePruneStatus::Pruned);
        assert_eq!(report.realized_reclaim_bytes, 5_000);
        assert_eq!(
            report.summary.as_deref(),
            Some("Removed 100 files; Removed 10 packages")
        );
    }

    #[test]
    fn skips_cleanly_when_pnpm_missing() {
        let report = prune_pnpm_store_with(
            || false,
            || 100,
            || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "not found",
                ))
            },
        );
        assert_eq!(report.status, PnpmStorePruneStatus::SkippedNotInstalled);
        assert!(report.error.is_none());
    }
}
