use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::{Date, OffsetDateTime};

pub const DEFAULT_ARCHIVE_REF_RETENTION_DAYS: u64 = 30;
pub const DEFAULT_MAX_UNTRACKED_FILE_BYTES: u64 = 5 * 1024 * 1024;
const ARCHIVE_REF_PREFIX: &str = "refs/archive/worktrees/";

/// Policy controlling PR-first and inactive worktree retirement with lightweight
/// Git archive refs for genuinely unpushed commits or source edits.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct WorktreeArchivePolicy {
    pub retention_days: u64,
    pub max_untracked_file_bytes: u64,
}

impl Default for WorktreeArchivePolicy {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_ARCHIVE_REF_RETENTION_DAYS,
            max_untracked_file_bytes: DEFAULT_MAX_UNTRACKED_FILE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveSnapshotKind {
    HeadRef,
    SnapshotCommit,
}

/// Concise summary entry for a retired worktree whose genuinely unpushed
/// commits or source edits were preserved in a local Git archive ref.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PreservedWorktreeRecord {
    pub worktree: PathBuf,
    pub repo_root: PathBuf,
    pub branch: Option<String>,
    pub head: String,
    pub trigger: String,
    pub ref_name: String,
    pub commit_sha: String,
    pub snapshot_kind: ArchiveSnapshotKind,
    pub unpushed_head: bool,
    pub captured_files: usize,
    pub restore_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusEntry {
    pub path: String,
    pub orig_path: Option<String>,
    pub excluded_from_snapshot: bool,
    pub is_noise: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirtyWorktreeClassification {
    pub total_entries: usize,
    pub real_source_entries: usize,
    pub noise_only_entries: usize,
    pub oversized_untracked: Vec<(String, u64)>,
    pub divergent_staged_entries: Vec<String>,
    pub dirty_submodules: Vec<String>,
    pub non_utf8_paths: Vec<String>,
    pub newest_non_excluded_mtime_unix: Option<i64>,
    pub entries: Vec<StatusEntry>,
}

impl DirtyWorktreeClassification {
    pub(crate) fn has_real_source_edits(&self) -> bool {
        self.real_source_entries > 0
    }

    pub(crate) fn refusal_reason(&self, max_untracked_file_bytes: u64) -> Option<String> {
        if !self.non_utf8_paths.is_empty() {
            let sample = self
                .non_utf8_paths
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            return Some(format!(
                "worktree contains non-UTF-8 dirty path(s) that cannot be archived losslessly: {sample}"
            ));
        }
        if !self.divergent_staged_entries.is_empty() {
            let sample = self
                .divergent_staged_entries
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            return Some(format!(
                "worktree has staged changes that diverge from the working tree (or merge conflicts): {sample}"
            ));
        }
        if !self.dirty_submodules.is_empty() {
            let sample = self
                .dirty_submodules
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            return Some(format!(
                "worktree contains dirty submodule(s) or nested Git repository whose contents are not archived: {sample}"
            ));
        }
        if !self.oversized_untracked.is_empty() {
            let sample = self
                .oversized_untracked
                .iter()
                .take(3)
                .map(|(p, sz)| format!("{p} ({sz} bytes)"))
                .collect::<Vec<_>>()
                .join(", ");
            return Some(format!(
                "untracked file(s) exceed the {max_untracked_file_bytes}-byte archive limit: {sample}"
            ));
        }
        None
    }
}

fn git_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    // Strip inherited GIT_CONFIG_* variables that can break nested git invocations.
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_CONFIG") {
            cmd.env_remove(key);
        }
    }
    cmd.arg("-C").arg(cwd);
    cmd
}

fn run_git_bytes<I, S>(cwd: &Path, args: I) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = git_cmd(cwd)
        .args(args)
        .output()
        .with_context(|| format!("failed to invoke git in {}", cwd.display()))?;
    if !output.status.success() {
        bail!(
            "git failed in {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

fn run_git_text<I, S>(cwd: &Path, args: I) -> Result<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let stdout = run_git_bytes(cwd, args)?;
    String::from_utf8(stdout)
        .with_context(|| format!("git output in {} was not valid UTF-8", cwd.display()))
}

fn run_git_with_stdin<I, S>(
    cwd: &Path,
    args: I,
    extra_env: &[(&str, &OsStr)],
    stdin_bytes: &[u8],
) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = git_cmd(cwd);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn git in {}", cwd.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "git failed in {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

/// Paths that are ephemeral local scratch, build output, or caches and are
/// never placed into a lightweight Git archive ref.
pub(crate) fn is_excluded_snapshot_path(rel: &str) -> bool {
    let path = Path::new(rel);
    let mut first = true;
    for component in path.components() {
        let Component::Normal(part) = component else {
            continue;
        };
        let name = part.to_string_lossy();
        if matches!(
            name.as_ref(),
            ".local" | ".review" | ".swc" | "node_modules" | ".DS_Store"
        ) {
            return true;
        }
        if first && matches!(name.as_ref(), "target" | ".next" | "output") {
            return true;
        }
        first = false;
    }
    false
}

/// Lockfiles, logs, and scratch paths that do not represent unpushed source
/// edits on a merged PR or already-pushed worktree.
fn is_tracked_noise_path(rel: &str) -> bool {
    let file_name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if matches!(
        file_name,
        "pnpm-lock.yaml"
            | "Cargo.lock"
            | "package-lock.json"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb"
            | ".DS_Store"
    ) {
        return true;
    }
    file_name.ends_with(".log")
}

pub(crate) fn is_noise_path(rel: &str) -> bool {
    is_excluded_snapshot_path(rel) || is_tracked_noise_path(rel)
}

fn tracked_gitlink_paths(worktree: &Path) -> Result<HashSet<String>> {
    let raw = run_git_bytes(worktree, ["ls-files", "--stage", "-z"])?;
    let mut gitlinks = HashSet::new();
    for entry in raw.split(|&b| b == 0) {
        if !entry.starts_with(b"160000 ") {
            continue;
        }
        if let Some(tab) = entry.iter().position(|&b| b == b'\t') {
            if let Ok(path) = std::str::from_utf8(&entry[tab + 1..]) {
                gitlinks.insert(path.trim_end_matches('/').to_string());
            }
        }
    }
    Ok(gitlinks)
}

fn entry_matches_gitlink(rel: &str, gitlinks: &HashSet<String>) -> bool {
    let trimmed = rel.trim_end_matches('/');
    gitlinks.iter().any(|link| {
        trimmed == link
            || trimmed
                .strip_prefix(link.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn entry_is_or_inside_nested_git_repo(worktree: &Path, rel: &str) -> bool {
    let trimmed = rel.trim_end_matches('/');
    let mut current = worktree.join(trimmed);
    // Check if the path itself is a directory containing `.git`, or if any
    // ancestor inside `worktree` is a nested Git repository.
    loop {
        if current == worktree {
            break;
        }
        if current.join(".git").symlink_metadata().is_ok() {
            return true;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent.to_path_buf();
    }
    false
}

fn status_has_divergent_staged_changes(x: char, y: char) -> bool {
    // Unmerged conflict states (DD, AU, UD, UA, DU, AA, UU) or entries where
    // both the index (X) and working tree (Y) differ from each other (MM, MD,
    // AM, AD, RM, RD, CM, CD). Purely staged changes (y == ' ') match the
    // working tree (or deletion) so reading the on-disk state preserves them.
    matches!(x, 'U')
        || matches!(y, 'U')
        || (x == 'D' && y == 'D')
        || (x == 'A' && y == 'A')
        || (x != ' ' && x != '?' && x != '!' && y != ' ')
}

pub(crate) fn classify_dirty_worktree(
    worktree: &Path,
    max_untracked_file_bytes: u64,
) -> Result<DirtyWorktreeClassification> {
    let raw = run_git_bytes(
        worktree,
        [
            "status",
            "--porcelain=v1",
            "-uall",
            "--ignore-submodules=none",
            "-z",
        ],
    )?;
    let gitlinks = tracked_gitlink_paths(worktree)?;
    let mut parts = raw.split(|&b| b == 0);
    let mut entries = Vec::new();
    let mut real_source_entries = 0usize;
    let mut noise_only_entries = 0usize;
    let mut oversized_untracked = Vec::new();
    let mut divergent_staged_entries = Vec::new();
    let mut dirty_submodules = Vec::new();
    let mut non_utf8_paths = Vec::new();
    let mut newest_non_excluded_mtime_unix: Option<i64> = None;

    while let Some(part) = parts.next() {
        if part.is_empty() || part.len() < 4 {
            continue;
        }
        let x = part[0] as char;
        let y = part[1] as char;
        let path_bytes = &part[3..];
        let orig_bytes = if matches!(x, 'R' | 'C') || matches!(y, 'R' | 'C') {
            parts.next().filter(|p| !p.is_empty())
        } else {
            None
        };

        let Ok(rel_str) = std::str::from_utf8(path_bytes) else {
            non_utf8_paths.push(String::from_utf8_lossy(path_bytes).into_owned());
            real_source_entries += 1;
            continue;
        };
        let orig_path = match orig_bytes {
            Some(bytes) => match std::str::from_utf8(bytes) {
                Ok(s) => Some(s.to_string()),
                Err(_) => {
                    non_utf8_paths.push(String::from_utf8_lossy(bytes).into_owned());
                    real_source_entries += 1;
                    continue;
                }
            },
            None => None,
        };
        let rel = rel_str.to_string();

        if status_has_divergent_staged_changes(x, y) {
            divergent_staged_entries.push(rel.clone());
        }

        if entry_matches_gitlink(&rel, &gitlinks)
            || entry_is_or_inside_nested_git_repo(worktree, &rel)
        {
            dirty_submodules.push(rel.clone());
        }

        let untracked = x == '?' && y == '?';
        // Tracked files under directories like `.next/` or `target/` are real
        // version-controlled source files and must never be excluded as noise.
        let excluded = untracked && is_excluded_snapshot_path(&rel);
        let noise = if untracked {
            is_noise_path(&rel)
        } else {
            is_tracked_noise_path(&rel)
        };
        if noise {
            noise_only_entries += 1;
        } else {
            real_source_entries += 1;
        }

        if !excluded {
            let full = worktree.join(&rel);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if let Ok(modified) = meta.modified() {
                    if let Ok(dur) = modified.duration_since(UNIX_EPOCH) {
                        if let Ok(secs) = i64::try_from(dur.as_secs()) {
                            newest_non_excluded_mtime_unix = Some(
                                newest_non_excluded_mtime_unix.map_or(secs, |prev| prev.max(secs)),
                            );
                        }
                    }
                }
                // Guard against unexpected large untracked files outside excluded
                // scratch/cache paths so automated archival neither silently drops
                // them nor bloats .git/objects.
                if untracked && meta.is_file() && meta.len() > max_untracked_file_bytes {
                    oversized_untracked.push((rel.clone(), meta.len()));
                }
            }
        }

        entries.push(StatusEntry {
            path: rel,
            orig_path,
            excluded_from_snapshot: excluded,
            is_noise: noise,
        });
    }

    Ok(DirtyWorktreeClassification {
        total_entries: entries.len(),
        real_source_entries,
        noise_only_entries,
        oversized_untracked,
        divergent_staged_entries,
        dirty_submodules,
        non_utf8_paths,
        newest_non_excluded_mtime_unix,
        entries,
    })
}

/// Returns true if `head` is reachable from at least one remote-tracking branch.
pub(crate) fn head_reachable_from_remote(worktree: &Path, head: &str) -> Result<bool> {
    let out = run_git_text(worktree, ["branch", "-r", "--contains", head])?;
    Ok(out.lines().any(|line| !line.trim().is_empty()))
}

fn format_utc_yyyymmdd(now: SystemTime) -> String {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64;
    let dt = OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!("{:04}{:02}{:02}", dt.year(), u8::from(dt.month()), dt.day())
}

fn sanitize_slug(worktree: &Path, branch: Option<&str>) -> String {
    let raw = worktree
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .or(branch)
        .unwrap_or("worktree");
    let mut slug = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches(|c| c == '-' || c == '.').to_string();
    if trimmed.is_empty() {
        "worktree".to_string()
    } else {
        trimmed
    }
}

/// Atomically creates a new unique archive ref pointing at `commit_sha` using
/// `git update-ref <ref> <sha> ""` (empty `<oldvalue>` requires the ref not to
/// exist), so concurrent or back-to-back retirements never overwrite an
/// existing snapshot ref.
fn create_unique_archive_ref(
    primary_repo: &Path,
    date_tag: &str,
    slug: &str,
    head: &str,
    commit_sha: &str,
) -> Result<String> {
    let short_head = &head[..head.len().min(8)];
    let mut candidates = Vec::with_capacity(1026);
    candidates.push(format!("{ARCHIVE_REF_PREFIX}{date_tag}/{slug}"));
    candidates.push(format!(
        "{ARCHIVE_REF_PREFIX}{date_tag}/{slug}-{short_head}"
    ));
    for seq in 2_u32..=1024 {
        candidates.push(format!(
            "{ARCHIVE_REF_PREFIX}{date_tag}/{slug}-{short_head}-{seq}"
        ));
    }

    for candidate in &candidates {
        if run_git_text(primary_repo, ["check-ref-format", candidate]).is_err() {
            continue;
        }
        let output = git_cmd(primary_repo)
            .args(["update-ref", candidate, commit_sha, ""])
            .output()
            .with_context(|| {
                format!(
                    "failed to invoke git update-ref in {}",
                    primary_repo.display()
                )
            })?;
        if output.status.success() {
            return Ok(candidate.clone());
        }
        // Only retry on ref collision; surface other update-ref failures immediately.
        let exists = git_cmd(primary_repo)
            .args(["rev-parse", "--verify", "--quiet", candidate])
            .output()
            .is_ok_and(|out| out.status.success());
        if exists {
            continue;
        }
        bail!(
            "git update-ref failed for {candidate} in {}: {}",
            primary_repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    bail!("exhausted unique archive ref candidates for {ARCHIVE_REF_PREFIX}{date_tag}/{slug}");
}

struct TempIndexDir {
    dir: PathBuf,
}

impl TempIndexDir {
    fn create() -> Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for _ in 0..64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("worktree-gc-archive-idx-{pid}-{nanos}-{seq}"));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self { dir }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to create temp dir for snapshot index {}",
                            dir.display()
                        )
                    });
                }
            }
        }
        bail!("failed to allocate unique temp dir for snapshot index");
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("index")
    }
}

impl Drop for TempIndexDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Captures a worktree's unpushed commits and non-excluded working-tree edits
/// into a lightweight local Git archive ref in `primary_repo`, verifying the
/// resulting commit and tree in `primary_repo` before returning.
#[allow(clippy::too_many_arguments)]
pub(crate) fn snapshot_worktree_to_archive_ref(
    primary_repo: &Path,
    worktree: &Path,
    branch: Option<&str>,
    head: &str,
    trigger: &str,
    unpushed_head: bool,
    policy: &WorktreeArchivePolicy,
    now: SystemTime,
) -> Result<PreservedWorktreeRecord> {
    let classification = classify_dirty_worktree(worktree, policy.max_untracked_file_bytes)?;
    if let Some(reason) = classification.refusal_reason(policy.max_untracked_file_bytes) {
        bail!(
            "refusing archive snapshot of {}: {reason}",
            worktree.display()
        );
    }

    let head_sha = run_git_text(worktree, ["rev-parse", "HEAD"])?
        .trim()
        .to_string();
    let head_tree = run_git_text(worktree, ["rev-parse", "HEAD^{tree}"])?
        .trim()
        .to_string();

    let temp_dir = TempIndexDir::create()?;
    let temp_idx = temp_dir.index_path();
    let idx_env = [("GIT_INDEX_FILE", temp_idx.as_os_str())];

    let _ = run_git_with_stdin(worktree, ["read-tree", "HEAD"], &idx_env, &[])?;

    let mut existing_paths: Vec<String> = Vec::new();
    let mut deleted_paths: Vec<String> = Vec::new();
    for entry in &classification.entries {
        if entry.excluded_from_snapshot {
            continue;
        }
        if worktree.join(&entry.path).symlink_metadata().is_ok() {
            existing_paths.push(entry.path.clone());
        } else {
            deleted_paths.push(entry.path.clone());
        }
        if let Some(orig) = &entry.orig_path {
            if orig != &entry.path && worktree.join(orig).symlink_metadata().is_err() {
                deleted_paths.push(orig.clone());
            }
        }
    }

    if !existing_paths.is_empty() {
        let mut payload = Vec::new();
        for p in &existing_paths {
            payload.extend_from_slice(p.as_bytes());
            payload.push(0);
        }
        let _ = run_git_with_stdin(
            worktree,
            ["add", "--pathspec-from-file=-", "--pathspec-file-nul"],
            &idx_env,
            &payload,
        )?;
    }

    if !deleted_paths.is_empty() {
        let mut payload = Vec::new();
        for p in &deleted_paths {
            payload.extend_from_slice(p.as_bytes());
            payload.push(0);
        }
        let _ = run_git_with_stdin(
            worktree,
            [
                "rm",
                "--cached",
                "--ignore-unmatch",
                "--quiet",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ],
            &idx_env,
            &payload,
        )?;
    }

    let tree_sha = String::from_utf8(run_git_with_stdin(worktree, ["write-tree"], &idx_env, &[])?)?
        .trim()
        .to_string();

    let (commit_sha, snapshot_kind) = if tree_sha == head_tree {
        (head_sha.clone(), ArchiveSnapshotKind::HeadRef)
    } else {
        let slug = sanitize_slug(worktree, branch);
        let msg = format!(
            "Archive snapshot of retired worktree {slug}\n\n\
             Original-Path: {}\n\
             Original-Branch: {}\n\
             Original-HEAD: {head_sha}\n\
             Trigger: {trigger}\n\
             Unpushed-HEAD: {unpushed_head}\n\
             Captured-Files: {}\n\
             Captured-Deletions: {}\n",
            worktree.display(),
            branch.unwrap_or("HEAD (detached)"),
            existing_paths.len(),
            deleted_paths.len(),
        );
        let author_name = run_git_text(primary_repo, ["config", "user.name"])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "worktree-gc".to_string());
        let author_email = run_git_text(primary_repo, ["config", "user.email"])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "worktree-gc@local".to_string());
        let commit_env = [
            ("GIT_AUTHOR_NAME", OsStr::new(&author_name)),
            ("GIT_AUTHOR_EMAIL", OsStr::new(&author_email)),
            ("GIT_COMMITTER_NAME", OsStr::new(&author_name)),
            ("GIT_COMMITTER_EMAIL", OsStr::new(&author_email)),
        ];
        let created = String::from_utf8(run_git_with_stdin(
            worktree,
            ["commit-tree", &tree_sha, "-p", &head_sha],
            &commit_env,
            msg.as_bytes(),
        )?)?
        .trim()
        .to_string();
        (created, ArchiveSnapshotKind::SnapshotCommit)
    };

    let date_tag = format_utc_yyyymmdd(now);
    let slug = sanitize_slug(worktree, branch);
    let ref_name =
        create_unique_archive_ref(primary_repo, &date_tag, &slug, &head_sha, &commit_sha)?;

    // Verify the archived commit, tree, and captured paths in primary_repo
    // before allowing the caller to remove the worktree.
    let verified_commit = run_git_text(
        primary_repo,
        ["rev-parse", "--verify", &format!("{ref_name}^{{commit}}")],
    )?
    .trim()
    .to_string();
    anyhow::ensure!(
        verified_commit == commit_sha,
        "archived ref {ref_name} resolved to {verified_commit}, expected {commit_sha}"
    );
    let verified_tree = run_git_text(
        primary_repo,
        ["rev-parse", &format!("{verified_commit}^{{tree}}")],
    )?
    .trim()
    .to_string();
    anyhow::ensure!(
        verified_tree == tree_sha,
        "archived tree for {ref_name} resolved to {verified_tree}, expected {tree_sha}"
    );

    if !existing_paths.is_empty() || !deleted_paths.is_empty() {
        let ls_raw = run_git_bytes(
            primary_repo,
            ["ls-tree", "-r", "--name-only", "-z", &verified_commit],
        )?;
        let present: HashSet<String> = ls_raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        for p in &existing_paths {
            anyhow::ensure!(
                present.contains(p),
                "captured file {p} missing from archived commit {verified_commit}"
            );
        }
        for p in &deleted_paths {
            anyhow::ensure!(
                !present.contains(p),
                "deleted file {p} still present in archived commit {verified_commit}"
            );
        }
    }

    let restore_command = format!(
        "git -C {} worktree add /tmp/restore-{} {}",
        primary_repo.display(),
        slug,
        ref_name
    );

    Ok(PreservedWorktreeRecord {
        worktree: worktree.to_path_buf(),
        repo_root: primary_repo.to_path_buf(),
        branch: branch.map(str::to_string),
        head: head.to_string(),
        trigger: trigger.to_string(),
        ref_name,
        commit_sha: verified_commit,
        snapshot_kind,
        unpushed_head,
        captured_files: existing_paths.len() + deleted_paths.len(),
        restore_command,
    })
}

fn parse_yyyymmdd_tag(tag: &str) -> Option<Date> {
    if tag.len() != 8 || !tag.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i32 = tag[0..4].parse().ok()?;
    let month: u8 = tag[4..6].parse().ok()?;
    let day: u8 = tag[6..8].parse().ok()?;
    let month = time::Month::try_from(month).ok()?;
    Date::from_calendar_date(year, month, day).ok()
}

/// Deletes `refs/archive/worktrees/<YYYYMMDD>/*` refs strictly older than
/// `retention_days` relative to `now`. Manual refs outside that dated prefix
/// are never touched.
pub(crate) fn prune_expired_archive_refs(
    repo: &Path,
    retention_days: u64,
    now: SystemTime,
) -> Result<usize> {
    if retention_days == 0 {
        return Ok(0);
    }
    let cutoff = now
        .checked_sub(Duration::from_secs(retention_days.saturating_mul(86_400)))
        .unwrap_or(UNIX_EPOCH);
    let cutoff_secs = cutoff
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64;
    let cutoff_date = OffsetDateTime::from_unix_timestamp(cutoff_secs)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .date();

    let output = run_git_text(
        repo,
        ["for-each-ref", "--format=%(refname)", ARCHIVE_REF_PREFIX],
    )?;
    let mut removed = 0usize;
    for line in output.lines() {
        let ref_name = line.trim();
        let Some(rest) = ref_name.strip_prefix(ARCHIVE_REF_PREFIX) else {
            continue;
        };
        let Some((date_segment, _slug)) = rest.split_once('/') else {
            continue;
        };
        let Some(ref_date) = parse_yyyymmdd_tag(date_segment) else {
            continue;
        };
        if ref_date < cutoff_date {
            run_git_text(repo, ["update-ref", "-d", ref_name])?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_repo_with_worktree() -> Result<(tempfile::TempDir, PathBuf, PathBuf)> {
        let dir = tempfile::tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo)?;
        run_git_text(&repo, ["init", "-b", "main"])?;
        run_git_text(&repo, ["config", "user.name", "Test User"])?;
        run_git_text(&repo, ["config", "user.email", "test@example.com"])?;
        fs::write(repo.join("README.md"), "hello\n")?;
        fs::write(repo.join("keep.txt"), "keep\n")?;
        fs::write(repo.join("pnpm-lock.yaml"), "lock: 1\n")?;
        run_git_text(&repo, ["add", "."])?;
        run_git_text(&repo, ["commit", "-m", "initial"])?;

        let wt = dir.path().join("wt-feature");
        run_git_text(
            &repo,
            [
                "worktree",
                "add",
                "-b",
                "feature/test",
                &wt.to_string_lossy(),
            ],
        )?;
        Ok((dir, repo, wt))
    }

    #[test]
    fn classifies_noise_vs_real_source_and_flags_oversized_untracked() -> Result<()> {
        let (_dir, _repo, wt) = init_repo_with_worktree()?;
        fs::write(wt.join("pnpm-lock.yaml"), "lock: 2\n")?;
        fs::create_dir_all(wt.join(".local"))?;
        fs::write(wt.join(".local/test.log"), "noisy log\n")?;
        fs::create_dir_all(wt.join(".review"))?;
        fs::write(wt.join(".review/trace.zip"), vec![0u8; 64])?;
        fs::write(wt.join("debug.log"), "more noise\n")?;

        let noise_only = classify_dirty_worktree(&wt, DEFAULT_MAX_UNTRACKED_FILE_BYTES)?;
        assert!(!noise_only.has_real_source_edits());
        assert!(noise_only.noise_only_entries >= 3);
        assert!(noise_only.oversized_untracked.is_empty());

        fs::write(wt.join("src.rs"), "fn main() {}\n")?;
        let with_source = classify_dirty_worktree(&wt, DEFAULT_MAX_UNTRACKED_FILE_BYTES)?;
        assert!(with_source.has_real_source_edits());
        assert_eq!(with_source.real_source_entries, 1);

        // Enforce oversized untracked guard outside excluded paths.
        fs::write(wt.join("big.bin"), vec![1u8; 2048])?;
        let oversized = classify_dirty_worktree(&wt, 1024)?;
        assert_eq!(oversized.oversized_untracked.len(), 1);
        assert_eq!(oversized.oversized_untracked[0].0, "big.bin");
        Ok(())
    }

    #[test]
    fn snapshot_captures_source_edits_excludes_local_and_restores_cleanly() -> Result<()> {
        let (dir, repo, wt) = init_repo_with_worktree()?;
        fs::write(wt.join("README.md"), "updated\n")?;
        fs::write(wt.join("new_note.md"), "unpushed idea\n")?;
        fs::remove_file(wt.join("keep.txt"))?;
        fs::create_dir_all(wt.join(".local"))?;
        fs::write(wt.join(".local/lint.log"), "should not archive\n")?;

        let head = run_git_text(&wt, ["rev-parse", "HEAD"])?.trim().to_string();
        let now = UNIX_EPOCH + Duration::from_secs(1_796_400_000); // 2026-12-04
        let record = snapshot_worktree_to_archive_ref(
            &repo,
            &wt,
            Some("feature/test"),
            &head,
            "age",
            true,
            &WorktreeArchivePolicy::default(),
            now,
        )?;
        assert_eq!(record.snapshot_kind, ArchiveSnapshotKind::SnapshotCommit);
        assert_eq!(record.captured_files, 3);
        assert!(record
            .ref_name
            .starts_with("refs/archive/worktrees/20261204/"));

        // Restore into a fresh worktree and confirm exact source state & .local exclusion.
        let restored = dir.path().join("restored");
        run_git_text(
            &repo,
            [
                "worktree",
                "add",
                &restored.to_string_lossy(),
                &record.ref_name,
            ],
        )?;
        assert_eq!(fs::read_to_string(restored.join("README.md"))?, "updated\n");
        assert_eq!(
            fs::read_to_string(restored.join("new_note.md"))?,
            "unpushed idea\n"
        );
        assert!(!restored.join("keep.txt").exists());
        assert!(!restored.join(".local").exists());
        Ok(())
    }

    #[test]
    fn clean_unpushed_worktree_uses_head_ref_and_expiry_prunes_old_dates_only() -> Result<()> {
        let (_dir, repo, wt) = init_repo_with_worktree()?;
        fs::write(wt.join("committed.txt"), "unpushed commit\n")?;
        run_git_text(&wt, ["add", "committed.txt"])?;
        run_git_text(&wt, ["commit", "-m", "unpushed"])?;

        let head = run_git_text(&wt, ["rev-parse", "HEAD"])?.trim().to_string();
        let now = UNIX_EPOCH + Duration::from_secs(1_796_400_000); // 2026-12-04
        let record = snapshot_worktree_to_archive_ref(
            &repo,
            &wt,
            Some("feature/test"),
            &head,
            "age",
            true,
            &WorktreeArchivePolicy::default(),
            now,
        )?;
        assert_eq!(record.snapshot_kind, ArchiveSnapshotKind::HeadRef);
        assert_eq!(record.commit_sha, head);

        // Seed an expired dated ref (45 days old) and a manual non-dated ref.
        run_git_text(
            &repo,
            [
                "update-ref",
                "refs/archive/worktrees/20261015/expired-wt",
                &head,
            ],
        )?;
        run_git_text(&repo, ["update-ref", "refs/archive/manual-keep", &head])?;

        let pruned = prune_expired_archive_refs(&repo, 30, now)?;
        assert_eq!(pruned, 1);

        // Expired ref is gone; fresh ref and manual ref remain.
        assert!(run_git_text(
            &repo,
            [
                "rev-parse",
                "--verify",
                "refs/archive/worktrees/20261015/expired-wt"
            ]
        )
        .is_err());
        assert!(run_git_text(&repo, ["rev-parse", "--verify", &record.ref_name]).is_ok());
        assert!(run_git_text(&repo, ["rev-parse", "--verify", "refs/archive/manual-keep"]).is_ok());
        Ok(())
    }

    #[test]
    fn refuses_divergent_staged_changes_without_losing_index() -> Result<()> {
        let (_dir, repo, wt) = init_repo_with_worktree()?;
        // Modify, stage, then revert working copy to HEAD -> produces `MM` entry.
        fs::write(wt.join("README.md"), "staged only version\n")?;
        run_git_text(&wt, ["add", "README.md"])?;
        fs::write(wt.join("README.md"), "hello\n")?;

        let cls = classify_dirty_worktree(&wt, DEFAULT_MAX_UNTRACKED_FILE_BYTES)?;
        assert_eq!(cls.divergent_staged_entries, vec!["README.md".to_string()]);
        assert!(cls
            .refusal_reason(DEFAULT_MAX_UNTRACKED_FILE_BYTES)
            .is_some_and(|r| r.contains("staged changes")));

        let head = run_git_text(&wt, ["rev-parse", "HEAD"])?.trim().to_string();
        let err = snapshot_worktree_to_archive_ref(
            &repo,
            &wt,
            Some("feature/test"),
            &head,
            "age",
            true,
            &WorktreeArchivePolicy::default(),
            SystemTime::now(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("staged changes"));
        Ok(())
    }

    #[test]
    fn refuses_dirty_submodule_rather_than_dropping_uncommitted_files() -> Result<()> {
        let (dir, repo, _wt) = init_repo_with_worktree()?;
        let sub_origin = dir.path().join("sub-origin");
        fs::create_dir_all(&sub_origin)?;
        run_git_text(&sub_origin, ["init", "-b", "main"])?;
        run_git_text(&sub_origin, ["config", "user.name", "Test"])?;
        run_git_text(&sub_origin, ["config", "user.email", "test@example.com"])?;
        fs::write(sub_origin.join("lib.rs"), "pub fn v1() {}\n")?;
        run_git_text(&sub_origin, ["add", "."])?;
        run_git_text(&sub_origin, ["commit", "-m", "sub init"])?;

        run_git_text(
            &repo,
            [
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                &sub_origin.to_string_lossy(),
                "vendor/sub",
            ],
        )?;
        run_git_text(&repo, ["commit", "-m", "add submodule"])?;

        let wt_sub = dir.path().join("wt-sub");
        run_git_text(
            &repo,
            [
                "worktree",
                "add",
                "-b",
                "feature/sub",
                &wt_sub.to_string_lossy(),
            ],
        )?;
        run_git_text(
            &wt_sub,
            [
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "update",
                "--init",
            ],
        )?;
        fs::write(
            wt_sub.join("vendor/sub/lib.rs"),
            "pub fn uncommitted() {}\n",
        )?;

        let cls = classify_dirty_worktree(&wt_sub, DEFAULT_MAX_UNTRACKED_FILE_BYTES)?;
        assert!(
            !cls.dirty_submodules.is_empty(),
            "expected dirty submodule detection"
        );
        assert!(cls
            .refusal_reason(DEFAULT_MAX_UNTRACKED_FILE_BYTES)
            .is_some_and(|r| r.contains("submodule")));

        let head = run_git_text(&wt_sub, ["rev-parse", "HEAD"])?
            .trim()
            .to_string();
        let err = snapshot_worktree_to_archive_ref(
            &repo,
            &wt_sub,
            Some("feature/sub"),
            &head,
            "age",
            true,
            &WorktreeArchivePolicy::default(),
            SystemTime::now(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("submodule"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_non_utf8_filename_instead_of_silently_omitting_it() -> Result<()> {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let (_dir, repo, wt) = init_repo_with_worktree()?;
        let bad_name = OsString::from_vec(b"source-\xff.rs".to_vec());
        if fs::write(wt.join(&bad_name), "raw bytes\n").is_err() {
            // APFS rejects invalid UTF-8 filenames at the filesystem layer;
            // exercise the UTF-8 check cleanly on filesystems that allow them.
            return Ok(());
        }

        let cls = classify_dirty_worktree(&wt, DEFAULT_MAX_UNTRACKED_FILE_BYTES)?;
        assert_eq!(cls.non_utf8_paths.len(), 1);
        assert!(cls
            .refusal_reason(DEFAULT_MAX_UNTRACKED_FILE_BYTES)
            .is_some_and(|r| r.contains("non-UTF-8")));

        let head = run_git_text(&wt, ["rev-parse", "HEAD"])?.trim().to_string();
        assert!(snapshot_worktree_to_archive_ref(
            &repo,
            &wt,
            Some("feature/test"),
            &head,
            "age",
            true,
            &WorktreeArchivePolicy::default(),
            SystemTime::now(),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn atomic_archive_refs_never_overwrite_existing_snapshots_in_same_second() -> Result<()> {
        let (_dir, repo, wt) = init_repo_with_worktree()?;
        let head = run_git_text(&wt, ["rev-parse", "HEAD"])?.trim().to_string();
        let now = UNIX_EPOCH + Duration::from_secs(1_796_400_000);

        let mut records = Vec::new();
        for idx in 1..=4 {
            fs::write(wt.join("note.rs"), format!("version {idx}\n"))?;
            let rec = snapshot_worktree_to_archive_ref(
                &repo,
                &wt,
                Some("feature/test"),
                &head,
                "age",
                true,
                &WorktreeArchivePolicy::default(),
                now,
            )?;
            records.push(rec);
        }

        let unique_refs: HashSet<&str> = records.iter().map(|r| r.ref_name.as_str()).collect();
        assert_eq!(unique_refs.len(), 4);
        for (idx, rec) in records.iter().enumerate() {
            let content = run_git_text(&repo, ["show", &format!("{}:note.rs", rec.ref_name)])?;
            assert_eq!(content, format!("version {}\n", idx + 1));
        }
        Ok(())
    }

    #[test]
    fn tracked_file_under_generated_dir_remains_real_source_and_nested_untracked_mtime_is_tracked(
    ) -> Result<()> {
        let (_dir, _repo, wt) = init_repo_with_worktree()?;
        fs::create_dir_all(wt.join(".next"))?;
        fs::write(wt.join(".next/source.js"), "export const a = 1;\n")?;
        run_git_text(&wt, ["add", "-f", ".next/source.js"])?;
        run_git_text(&wt, ["commit", "-m", "track .next/source.js"])?;
        fs::write(wt.join(".next/source.js"), "export const a = 2;\n")?;

        fs::create_dir_all(wt.join("draft"))?;
        fs::write(wt.join("draft/wip.rs"), "pub fn wip() {}\n")?;

        let cls = classify_dirty_worktree(&wt, DEFAULT_MAX_UNTRACKED_FILE_BYTES)?;
        assert_eq!(cls.real_source_entries, 2);
        assert!(cls.newest_non_excluded_mtime_unix.is_some());
        assert!(cls
            .entries
            .iter()
            .any(|e| e.path == ".next/source.js" && !e.excluded_from_snapshot && !e.is_noise));
        Ok(())
    }
}
