use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PnpmStorePruneStatus {
    Pruned,
    SkippedActivePnpm,
    SkippedIndeterminate,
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PnpmActivityProbe {
    Idle,
    Active(String),
    ProbeFailed(String),
}

fn token_basename(token: &str) -> &str {
    token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .trim_matches(|c| matches!(c, '\'' | '"'))
}

fn command_line_is_pnpm(args: &str) -> bool {
    let mut tokens = args.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    let first_base = token_basename(first);
    if matches!(first_base, "worktree-gc" | "ps" | "pgrep") {
        return false;
    }
    if matches!(first_base, "pnpm" | "pnpm.cjs" | "pnpm.mjs" | "pnpm.js") {
        return true;
    }
    // Node-hosted, Corepack, or MainThread-named pnpm invocations carry the
    // pnpm script or binary in their argv tokens (e.g. `node .../pnpm.cjs`,
    // `corepack pnpm ...`, or `/path/to/pnpm exec ...`).
    for token in tokens.take(6) {
        if token.starts_with('-') {
            continue;
        }
        let base = token_basename(token);
        if matches!(base, "pnpm" | "pnpm.cjs" | "pnpm.mjs" | "pnpm.js") {
            return true;
        }
    }
    false
}

fn parse_ps_output_for_pnpm(stdout: &str, self_pid: u32) -> PnpmActivityProbe {
    for line in stdout.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pid_str, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let args = rest.trim_start();
        if command_line_is_pnpm(args) {
            return PnpmActivityProbe::Active(format!("pid {pid}: {args}"));
        }
    }
    PnpmActivityProbe::Idle
}

fn probe_pnpm_activity() -> PnpmActivityProbe {
    #[cfg(unix)]
    {
        match Command::new("ps").args(["-axo", "pid=,args="]).output() {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                parse_ps_output_for_pnpm(&stdout, std::process::id())
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                PnpmActivityProbe::ProbeFailed(if stderr.is_empty() {
                    format!("ps exited with status {}", out.status)
                } else {
                    format!("ps failed: {stderr}")
                })
            }
            Err(err) => PnpmActivityProbe::ProbeFailed(format!("failed to invoke ps: {err}")),
        }
    }
    #[cfg(not(unix))]
    {
        PnpmActivityProbe::ProbeFailed(
            "process activity probe is not supported on this platform".to_string(),
        )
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
        probe_pnpm_activity,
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

fn prune_pnpm_store_with<FProbe, FSpace, FRun>(
    probe_activity: FProbe,
    mut available_space: FSpace,
    run_prune: FRun,
) -> PnpmStorePruneReport
where
    FProbe: FnOnce() -> PnpmActivityProbe,
    FSpace: FnMut() -> u64,
    FRun: FnOnce() -> std::io::Result<(bool, String, String)>,
{
    let started = Instant::now();
    match probe_activity() {
        PnpmActivityProbe::Idle => {}
        PnpmActivityProbe::Active(_) => {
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
        PnpmActivityProbe::ProbeFailed(reason) => {
            return PnpmStorePruneReport {
                status: PnpmStorePruneStatus::SkippedIndeterminate,
                duration_millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                realized_reclaim_bytes: 0,
                summary: Some(format!(
                    "skipped pnpm store prune because process activity could not be verified: {reason}"
                )),
                error: None,
            };
        }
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
            || PnpmActivityProbe::Active("pid 42: node /usr/lib/pnpm/dist/pnpm.cjs install".into()),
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
    fn skips_fail_closed_when_process_probe_fails() {
        let called = Cell::new(false);
        let report = prune_pnpm_store_with(
            || PnpmActivityProbe::ProbeFailed("ps unavailable".into()),
            || 1000,
            || {
                called.set(true);
                Ok((true, String::new(), String::new()))
            },
        );
        assert!(!called.get());
        assert_eq!(report.status, PnpmStorePruneStatus::SkippedIndeterminate);
        assert!(report
            .summary
            .as_deref()
            .is_some_and(|s| s.contains("ps unavailable")));
    }

    #[test]
    fn detects_node_hosted_and_corepack_pnpm_while_ignoring_self() {
        let idle_ps =
            "  100 /usr/local/bin/worktree-gc cleanup --prune-pnpm-store\n  200 node server.js\n";
        assert_eq!(
            parse_ps_output_for_pnpm(idle_ps, 100),
            PnpmActivityProbe::Idle
        );

        let node_pnpm = "  100 /usr/local/bin/worktree-gc cleanup\n  205 node /opt/corepack/pnpm/dist/pnpm.cjs install --frozen-lockfile\n";
        assert!(matches!(
            parse_ps_output_for_pnpm(node_pnpm, 100),
            PnpmActivityProbe::Active(s) if s.contains("205")
        ));

        let corepack_pnpm = "  312 /usr/bin/env corepack pnpm exec vitest\n";
        assert!(matches!(
            parse_ps_output_for_pnpm(corepack_pnpm, 100),
            PnpmActivityProbe::Active(s) if s.contains("312")
        ));

        let mainthread_pnpm = "  410 /opt/homebrew/bin/pnpm exec node script.js\n";
        assert!(matches!(
            parse_ps_output_for_pnpm(mainthread_pnpm, 100),
            PnpmActivityProbe::Active(s) if s.contains("410")
        ));
    }

    #[test]
    fn records_reclaim_and_summary_on_success() {
        let space = Cell::new(100u64);
        let report = prune_pnpm_store_with(
            || PnpmActivityProbe::Idle,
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
            || PnpmActivityProbe::Idle,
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
