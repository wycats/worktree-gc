#[path = "../../deployment.rs"]
mod deployment;
use crate::deployment::settings;
mod coverage;
mod mount;

use serde_json::{Value, json};
use std::ffi::CString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use wait_timeout::ChildExt;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const GIB: u64 = 1024 * 1024 * 1024;

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or_default()
}

fn truncate(text: &str, len: usize) -> String {
    text.chars().take(len).collect()
}

fn suffix(path: &Path, end: &str) -> PathBuf {
    let mut text = path.as_os_str().to_owned();
    text.push(end);
    text.into()
}

fn optional_metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn load(path: &Path) -> Result<Value> {
    match File::open(path) {
        Ok(file) => Ok(serde_json::from_reader(io::BufReader::new(file))?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(json!({})),
        Err(error) => Err(error.into()),
    }
}

fn save(path: &Path, value: &Value) -> Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("Missing status directory")?)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

fn timestamp() -> Result<String> {
    let iso = OffsetDateTime::now_utc().format(&Rfc3339)?;
    Ok(format!("{}+00:00", iso.trim_end_matches('Z')))
}

fn bounded(cmd: &mut Command, seconds: u64, input: Option<&[u8]>) -> Result<Output> {
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    cmd.stdout(stdout.try_clone()?).stderr(stderr.try_clone()?);
    if let Some(bytes) = input {
        let mut data = tempfile::tempfile()?;
        data.write_all(bytes)?;
        data.rewind()?;
        cmd.stdin(data);
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    let status = match child.wait_timeout(Duration::from_secs(seconds)) {
        Ok(Some(status)) => status,
        result => {
            let _ = child.kill();
            let _ = child.wait();
            result?;
            return Err(format!(
                "{} timed out after {seconds}s",
                cmd.get_program().to_string_lossy()
            )
            .into());
        }
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    stdout.seek(SeekFrom::Start(0))?;
    stdout.read_to_end(&mut out)?;
    stderr.seek(SeekFrom::Start(0))?;
    stderr.read_to_end(&mut err)?;
    Ok(Output {
        status,
        stdout: out,
        stderr: err,
    })
}

fn lock_cycle(root: &Path) -> Result<Option<File>> {
    let lock = OpenOptions::new()
        .append(true)
        .create(true)
        .open(root.join("runner.lock"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(lock));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock {
        Ok(None)
    } else {
        Err(error.into())
    }
}

fn clear_dead_claim(recovery: &Path) -> Result<bool> {
    let lock = recovery.join("capture-archive-job.lock");
    if optional_metadata(&lock)?.is_none() {
        return Ok(true);
    }
    let owner_path = lock.join("owner.json");
    let owner = load(&owner_path)?;
    let Some(pid) = owner["pid"]
        .as_i64()
        .and_then(|v| i32::try_from(v).ok())
        .filter(|p| *p > 0)
    else {
        return Ok(false);
    };
    if unsafe { libc::kill(pid, 0) } == 0 {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ESRCH) {
        return Err(error.into());
    }
    let mut entries = fs::read_dir(&lock)?;
    let sole_owner = entries
        .next()
        .transpose()?
        .is_some_and(|e| e.file_name() == "owner.json")
        && entries.next().transpose()?.is_none();
    if !sole_owner || load(&owner_path)? != owner {
        return Ok(false);
    }
    fs::remove_file(&owner_path)?;
    fs::remove_dir(lock)?;
    Ok(true)
}

fn planning_maintenance(root: &Path, recovery: &Path, status: &mut Value) -> Result<()> {
    let checkpoint = root.join("checkpoint.json");
    if load(&checkpoint)?["status"] == "uncertain" {
        status["state"] = json!("needs-inspection");
        return Ok(());
    }
    if !clear_dead_claim(recovery)? {
        status["state"] = json!("archive-worker-busy");
        return Ok(());
    }
    let head = Command::new("/usr/bin/git")
        .args(["-C", settings().source.as_str(), "rev-parse", "HEAD"])
        .output()?;
    if !head.status.success()
        || String::from_utf8(head.stdout)?.trim() != settings().source_head.as_str()
    {
        return Err("Qualified source changed; requalify before resuming".into());
    }
    let diff = Command::new("/usr/bin/git")
        .args([
            "-C",
            settings().source.as_str(),
            "diff",
            "--quiet",
            "HEAD",
            "--",
            "src/storage",
            "packages/profile-lock",
        ])
        .status()?;
    if !diff.success() {
        return Err("Qualified storage or lock source changed; requalify before resuming".into());
    }
    let log = File::create(root.join("last-cycle.log"))?;
    let worker = Command::new(settings().planning_runtime.as_str())
        .arg("--experimental-transform-types")
        .arg(recovery.join("capture-archive-driver.mjs"))
        .arg("maintain")
        .env("ELECTRON_RUN_AS_NODE", "1")
        .env("FS_GC_DEPLOYMENT_FILE", deployment::path()?)
        .stdout(log.try_clone()?)
        .stderr(log)
        // The qualified driver owns its per-cycle budget and drains in-flight work.
        .status()?;
    let checkpoint = load(&checkpoint)?;
    status["state"] = json!(worker_state(worker.success(), &checkpoint));
    status["workerExitCode"] = json!(
        worker
            .code()
            .or_else(|| worker.signal().map(|signal| -signal))
    );
    status["workingBytes"] = checkpoint["latestCapacity"]["allocatedBytes"].clone();
    status["archivedRequests"] = json!(number(&checkpoint["archived"]));
    status["pendingRequests"] = json!(
        checkpoint["pendingIds"]
            .as_array()
            .map_or(0, |ids| ids.len())
    );
    status["cycleStopReason"] = checkpoint["stopReason"].clone();
    status["errorCode"] = checkpoint["errorCode"].clone();
    status["maintenanceWave"] = checkpoint["maintenanceWave"].clone();
    reclamation_status(status, &checkpoint);
    Ok(())
}

fn everyday_maintenance(
    root: &Path,
    recovery: &Path,
    mount_state: &str,
    status: &mut Value,
) -> Result<()> {
    let profile = root.join("everyday-code");
    let config_path = profile.join("profile.json");
    if optional_metadata(&config_path)?.is_none() {
        status["state"] = json!("not-configured");
        return Ok(());
    }
    let config = load(&config_path)?;
    status["storeId"] = config["storeId"].clone();
    status["schemaFingerprint"] = config["schemaFingerprint"].clone();
    status["workingTargetGiB"] = json!(4);
    status["captureCeilingGiB"] = Value::Null;
    status["archiveCeilingGiB"] = config["archiveGiB"].clone();
    status["cycleBudgetSeconds"] = json!(config["cycleSeconds"].as_u64().unwrap_or(180));
    let checkpoint_path = profile.join("checkpoint.json");
    let prior = load(&checkpoint_path)?;
    status["pendingRequests"] = json!(prior["pendingIds"].as_array().map_or(0, |ids| ids.len()));
    if mount_state != "ready" {
        status["state"] = json!(mount_state);
        return Ok(());
    }
    if prior["status"] == "uncertain" {
        status["state"] = json!("needs-inspection");
        return Ok(());
    }
    if !clear_dead_claim(&profile)? {
        status["state"] = json!("archive-worker-busy");
        return Ok(());
    }

    let events = profile.join("events.jsonl");
    if optional_metadata(&events)?.is_some_and(|m| m.len() > 1024 * 1024) {
        fs::rename(&events, profile.join("events.previous.jsonl"))?;
    }
    let log = File::create(profile.join("last-cycle.log"))?;
    let worker = Command::new(settings().everyday_runtime.as_str())
        .arg("--experimental-transform-types")
        .arg(recovery.join("capture-archive-driver.mjs"))
        .arg("maintain")
        .arg(&config_path)
        .env("ELECTRON_RUN_AS_NODE", "1")
        .env("FS_GC_DEPLOYMENT_FILE", deployment::path()?)
        .stdout(log.try_clone()?)
        .stderr(log)
        .status()?;
    let checkpoint = load(&checkpoint_path)?;
    status["state"] = json!(worker_state(worker.success(), &checkpoint));
    status["workerExitCode"] = json!(
        worker
            .code()
            .or_else(|| worker.signal().map(|signal| -signal))
    );
    status["workingBytes"] = checkpoint["latestCapacity"]["allocatedBytes"].clone();
    if let Some(bytes) = checkpoint["latestCapacity"]["archives"]
        .as_array()
        .and_then(|archives| archives.first())
        .and_then(|archive| archive["allocatedBytes"].as_u64())
    {
        status["archiveBytes"] = json!(bytes);
    }
    status["archivedRequests"] = json!(number(&checkpoint["archived"]));
    status["pendingRequests"] = json!(
        checkpoint["pendingIds"]
            .as_array()
            .map_or(0, |ids| ids.len())
    );
    status["cycleStopReason"] = checkpoint["stopReason"].clone();
    status["errorCode"] = checkpoint["errorCode"].clone();
    status["maintenanceWave"] = checkpoint["maintenanceWave"].clone();
    reclamation_status(status, &checkpoint);
    Ok(())
}

fn worker_state(success: bool, checkpoint: &Value) -> &'static str {
    if !success || checkpoint["status"] != "maintenance-checkpointed" {
        "worker-failed"
    } else if matches!(
        checkpoint["stopReason"].as_str(),
        None | Some("cycle-budget")
    ) {
        "healthy"
    } else {
        "paused"
    }
}

fn reclamation_status(status: &mut Value, checkpoint: &Value) {
    // Report the actual bounded cycle selected from the fresh working footprint.
    // Older checkpoints have no field and keep the configured default.
    if let Some(seconds) = checkpoint["cycleBudgetSeconds"].as_u64() {
        status["cycleBudgetSeconds"] = json!(seconds);
    }
    for field in [
        "collectedBytes",
        "reclaimedPages",
        "collectionPages",
        "waveStartedAt",
        "measurementRetries",
        "errorOperation",
        "lastCycle",
    ] {
        status[field] = checkpoint[field].clone();
    }
    status["capacityMeasuredAt"] = checkpoint["latestCapacity"]["measuredAt"].clone();
}

fn aggregate_status(status: &mut Value, previous: &Value) {
    // Existing top-level byte counters still describe planning. Preserve its
    // outcome explicitly before reporting the outcome of both maintained stores.
    let planning = status["state"].as_str().unwrap_or("failed").to_owned();
    status["planningState"] = json!(planning);
    let everyday = status["everydayCode"]["state"].as_str().unwrap_or("failed");
    let deferred = |state: &str| {
        matches!(
            state,
            "waiting-for-ssd" | "mount-in-progress" | "archive-worker-busy" | "paused"
        )
    };
    let mut failed = Vec::new();
    if planning != "healthy" && !deferred(&planning) {
        failed.push("planning");
    }
    if !matches!(everyday, "healthy" | "not-configured") && !deferred(everyday) {
        failed.push("everyday-code");
    }
    let outcome = if !failed.is_empty() {
        "failed"
    } else if deferred(&planning) {
        &planning
    } else if deferred(everyday) {
        everyday
    } else {
        "healthy"
    };
    let count = if !failed.is_empty() {
        number(&previous["consecutiveFailures"]) + 1
    } else if outcome == "healthy" {
        0
    } else {
        number(&previous["consecutiveFailures"])
    };
    status["state"] = json!(outcome);
    status["failedProfiles"] = json!(failed);
    status["consecutiveFailures"] = json!(count);
}

fn archive_cycle(root: &Path, status: &mut Value) -> Result<()> {
    let recovery = PathBuf::from(&settings().recovery_root);
    let config: mount::Config =
        serde_json::from_value(load(&recovery.join("capture-archive-volume.json"))?)?;
    let state = mount::ensure_mount(&config, root)?;
    status["state"] = json!(state);
    let planning = if state == "ready" {
        planning_maintenance(root, &recovery, status)
    } else {
        Ok(())
    };
    let mut everyday = json!({});
    if let Err(error) = everyday_maintenance(root, &recovery, state, &mut everyday) {
        everyday["state"] = json!("failed");
        everyday["error"] = json!(truncate(&error.to_string(), 500));
    }
    status["everydayCode"] = everyday;
    planning?;
    if state == "ready" {
        let archive = config
            .archive_directory
            .join(format!("{}.vvhistory", settings().planning_store));
        let mut allocated = 0;
        for path in [
            archive.clone(),
            suffix(&archive, "-wal"),
            suffix(&archive, "-shm"),
        ] {
            if let Some(meta) = optional_metadata(&path)? {
                allocated += meta.blocks() * 512;
            }
        }
        status["archiveBytes"] = json!(allocated);
    }
    Ok(())
}

fn build_storage(root: &Path, previous: &Value) -> Value {
    let result = (|| {
        let recovery = PathBuf::from(&settings().recovery_root);
        let config: mount::Config =
            serde_json::from_value(load(&recovery.join("capture-archive-volume.json"))?)?;
        mount::ensure_build_mount(&config, root)
    })();
    build_storage_status(result, previous)
}

fn build_storage_status(result: Result<&str>, previous: &Value) -> Value {
    let mut status = match result {
        Ok(state) => json!({"state": state}),
        Err(error) => json!({"state": "failed", "error": truncate(&error.to_string(), 500)}),
    };
    status["consecutiveFailures"] = json!(match status["state"].as_str() {
        Some("ready") => 0,
        Some("waiting-for-ssd" | "mount-in-progress") => number(&previous["consecutiveFailures"]),
        _ => number(&previous["consecutiveFailures"]) + 1,
    });
    status
}

fn internal_free() -> Result<u64> {
    let path = CString::new("/System/Volumes/Data")?;
    let mut result = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), result.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let usage = unsafe { result.assume_init() };
    Ok(u64::from(usage.f_bavail) * usage.f_frsize)
}

fn alert_reason(status: &Value) -> Option<String> {
    if number(&status["freeInternalBytes"]) < 15 * GIB {
        return Some(
            "Internal disk has less than 15 GiB free. Check history maintenance status.".into(),
        );
    }
    if number(&status["archiveBytes"]) >= 86 * GIB {
        return Some(
            "History archive is nearing its 96 GiB allowance. No history was deleted.".into(),
        );
    }
    if number(&status["overTargetCycles"]) >= 3 {
        return Some(
            "History maintenance is falling behind: working history remains above 8 GiB.".into(),
        );
    }
    if number(&status["everydayCode"]["overTargetCycles"]) >= 3 {
        return Some(
            "Everyday VS Code history maintenance is falling behind: working history remains above 8 GiB.".into(),
        );
    }
    let profiles: Vec<_> = status["attentionProfiles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !profiles.is_empty() {
        return Some(format!(
            "History growth needs attention in: {}",
            profiles.join(", ")
        ));
    }
    if number(&status["consecutiveFailures"]) >= 3 {
        return Some("History maintenance needs attention. Saved history is preserved.".into());
    }
    if number(&status["buildStorage"]["consecutiveFailures"]) >= 3 {
        return Some(
            "External build storage needs attention. History maintenance runs independently."
                .into(),
        );
    }
    None
}

fn over_target_cycles(profile: &Value, previous: &Value) -> u64 {
    match profile["workingBytes"].as_u64() {
        Some(bytes) if bytes > 8 * GIB => number(&previous["overTargetCycles"]) + 1,
        Some(_) => 0,
        // A missing measurement neither establishes recovery nor another over-target cycle.
        None => number(&previous["overTargetCycles"]),
    }
}

fn notify(status: &mut Value, previous: &Value, today: &str) {
    status["lastNotificationDay"] = previous["lastNotificationDay"].clone();
    if previous["lastNotificationDay"] == today {
        return;
    }
    if let Some(reason) = alert_reason(status) {
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.arg("-e").arg("on run argv\ndisplay notification (item 1 of argv) with title \"History maintenance\"\nend run").arg(reason);
        match bounded(&mut cmd, 10, None) {
            Ok(output) if output.status.success() => status["lastNotificationDay"] = json!(today),
            Err(_) => status["notificationFailed"] = json!(true),
            _ => {}
        }
    }
}

fn run(root: &Path) -> Result<()> {
    let Some(_lock) = lock_cycle(root)? else {
        return Ok(());
    };
    let status_path = root.join("status.json");
    let previous = load(&status_path)?;
    let started = timestamp()?;
    let mut status = json!({
        "checkedAt": started, "adapter": "rust", "adapterPid": std::process::id(),
        "intervalSeconds": 900, "cycleBudgetSeconds": 180, "workingTargetGiB": 4,
        "captureCeilingGiB": 64, "archiveCeilingGiB": 96,
        "state": "running", "consecutiveFailures": previous["consecutiveFailures"],
        "overTargetCycles": previous["overTargetCycles"],
        "lastNotificationDay": previous["lastNotificationDay"],
        "everydayCode": {"state": "checking-mount", "overTargetCycles": previous["everydayCode"]["overTargetCycles"]},
    });
    let events = root.join("events.jsonl");
    if optional_metadata(&events)?.is_some_and(|m| m.len() > 1024 * 1024) {
        fs::rename(&events, root.join("events.previous.jsonl"))?;
    }
    // Check builds before a potentially long history publication, but never
    // use the build result to gate or replace either archive worker's outcome.
    status["buildStorage"] = build_storage(root, &previous["buildStorage"]);
    save(&status_path, &status)?;
    if let Err(error) = archive_cycle(root, &mut status) {
        status["state"] = json!("failed");
        status["error"] = json!(truncate(&error.to_string(), 500));
    }
    aggregate_status(&mut status, &previous);
    let coverage_path = root.join("profile-coverage.json");
    let coverage = coverage::collect(
        root,
        &load(&coverage_path)?,
        OffsetDateTime::now_utc().unix_timestamp(),
        &status["everydayCode"],
    );
    save(&coverage_path, &coverage)?;
    let unmeasured = coverage::unmeasured(&coverage);
    status["attentionProfiles"] = coverage["attentionProfiles"].clone();
    status["coverageState"] = json!(if unmeasured.is_empty() {
        "measured"
    } else {
        "partial"
    });
    status["unmeasuredProfiles"] = json!(unmeasured);
    status["profileCoverageFile"] = json!(coverage_path);
    status["freeInternalBytes"] = json!(internal_free()?);
    status["overTargetCycles"] = json!(over_target_cycles(&status, &previous));
    status["everydayCode"]["overTargetCycles"] = json!(over_target_cycles(
        &status["everydayCode"],
        &previous["everydayCode"],
    ));
    notify(&mut status, &previous, &started[..10]);
    status["completedAt"] = json!(timestamp()?);
    save(&status_path, &status)?;
    println!("{status}");
    Ok(())
}

fn main() -> Result<()> {
    deployment::initialize()?;
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => {}
        [command] if command == "check-deployment" => {
            println!("Deployment configuration is valid; no maintenance performed.");
            return Ok(());
        }
        _ => return Err("Usage: history-maintenance [check-deployment]".into()),
    }
    unsafe {
        libc::umask(0o077);
    }
    run(Path::new(settings().history_root.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn either_profile_failure_is_visible_and_counted() {
        for (planning, everyday, expected) in [
            ("healthy", "worker-failed", vec!["everyday-code"]),
            ("worker-failed", "healthy", vec!["planning"]),
            (
                "failed",
                "needs-inspection",
                vec!["planning", "everyday-code"],
            ),
        ] {
            let mut status = json!({"state": planning, "everydayCode": {"state": everyday}});
            aggregate_status(&mut status, &json!({"consecutiveFailures": 2}));
            assert_eq!(status["state"], "failed");
            assert_eq!(status["planningState"], planning);
            assert_eq!(status["failedProfiles"], json!(expected));
            assert_eq!(status["consecutiveFailures"], 3);
        }
    }

    #[test]
    fn build_mount_failure_does_not_replace_history_outcomes() {
        let build = build_storage_status(
            Err("attach refused".into()),
            &json!({"consecutiveFailures": 2}),
        );
        assert_eq!(build["state"], "failed");
        assert_eq!(build["consecutiveFailures"], 3);
        for (planning, everyday, expected) in [
            ("healthy", "healthy", "healthy"),
            ("healthy", "worker-failed", "failed"),
        ] {
            let mut status = json!({"state": planning, "everydayCode": {"state": everyday}, "buildStorage": build});
            aggregate_status(&mut status, &json!({}));
            assert_eq!(status["state"], expected);
            assert_eq!(status["buildStorage"]["state"], "failed");
        }
        assert_eq!(
            build_storage_status(Ok("mount-in-progress"), &build)["consecutiveFailures"],
            3
        );
        assert_eq!(
            build_storage_status(Ok("ready"), &build)["consecutiveFailures"],
            0
        );
    }

    #[test]
    fn reclamation_status_carries_existing_cycle_evidence_without_remeasurement() {
        let checkpoint = json!({
            "cycleBudgetSeconds": 600,
            "lastCycle": {"indexedBefore": 1300, "indexedAfter": 1316, "netBytes": -70000000, "durationMs": 65000},
            "latestCapacity": {"measuredAt": 1234}
        });
        let mut status = json!({});
        reclamation_status(&mut status, &checkpoint);
        assert_eq!(status["lastCycle"], checkpoint["lastCycle"]);
        assert_eq!(status["cycleBudgetSeconds"], 600);
        assert_eq!(status["capacityMeasuredAt"], 1234);
        reclamation_status(&mut status, &json!({}));
        assert!(status["lastCycle"].is_null());
    }

    #[test]
    fn only_completed_recovery_clears_failure_count() {
        for state in [
            "waiting-for-ssd",
            "mount-in-progress",
            "archive-worker-busy",
            "paused",
        ] {
            let mut status = json!({"state": "healthy", "everydayCode": {"state": state}});
            aggregate_status(&mut status, &json!({"consecutiveFailures": 2}));
            assert_eq!(status["state"], state);
            assert_eq!(status["consecutiveFailures"], 2);
        }
        for state in ["healthy", "not-configured"] {
            let mut status = json!({"state": "healthy", "everydayCode": {"state": state}});
            aggregate_status(&mut status, &json!({"consecutiveFailures": 2}));
            assert_eq!(status["state"], "healthy");
            assert_eq!(status["consecutiveFailures"], 0);
        }
    }

    #[test]
    fn guarded_success_is_a_pause_for_both_workers() {
        assert_eq!(
            worker_state(
                true,
                &json!({"status":"maintenance-checkpointed", "stopReason":"internal-free-space"})
            ),
            "paused"
        );
        assert_eq!(
            worker_state(
                true,
                &json!({"status":"maintenance-checkpointed", "stopReason":"cycle-budget"})
            ),
            "healthy"
        );
        assert_eq!(
            worker_state(false, &json!({"status":"maintenance-checkpointed"})),
            "worker-failed"
        );
    }

    #[test]
    fn flock_serializes_old_and_new_adapter_instances() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let lock = lock_cycle(dir.path())?.expect("first claim");
        assert!(lock_cycle(dir.path())?.is_none());
        drop(lock);
        assert!(lock_cycle(dir.path())?.is_some());
        Ok(())
    }

    #[test]
    fn live_and_unrecognized_claims_are_preserved() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let claim = dir.path().join("capture-archive-job.lock");
        fs::create_dir(&claim)?;
        assert!(!clear_dead_claim(dir.path())?);
        let owner = claim.join("owner.json");
        save(&owner, &json!({"pid": std::process::id()}))?;
        assert!(!clear_dead_claim(dir.path())?);
        assert!(owner.exists());
        let mut child = Command::new("/usr/bin/true").spawn()?;
        child.wait()?;
        save(&owner, &json!({"pid": child.id()}))?;
        assert!(clear_dead_claim(dir.path())?);
        assert!(!claim.exists());
        Ok(())
    }

    #[test]
    fn alerts_keep_existing_priorities_and_thresholds() {
        let mut status = json!({"freeInternalBytes": 50 * GIB});
        assert!(alert_reason(&status).is_none());
        status["consecutiveFailures"] = json!(3);
        assert!(alert_reason(&status).unwrap().contains("needs attention"));
        status["archiveBytes"] = json!(86 * GIB);
        assert!(alert_reason(&status).unwrap().contains("96 GiB"));
        status["freeInternalBytes"] = json!(14 * GIB);
        assert!(alert_reason(&status).unwrap().contains("15 GiB free"));
    }

    #[test]
    fn everyday_backlog_is_visible_while_planning_stays_small() {
        let mut previous = json!({});
        for cycle in 1..=3 {
            let mut status = json!({
                "freeInternalBytes": 40 * GIB,
                "workingBytes": 2 * GIB,
                "everydayCode": {"workingBytes": 12 * GIB}
            });
            status["overTargetCycles"] = json!(over_target_cycles(&status, &previous));
            status["everydayCode"]["overTargetCycles"] = json!(over_target_cycles(
                &status["everydayCode"],
                &previous["everydayCode"]
            ));
            assert_eq!(status["overTargetCycles"], 0);
            assert_eq!(status["everydayCode"]["overTargetCycles"], cycle);
            assert_eq!(alert_reason(&status).is_some(), cycle == 3);
            previous = status;
        }
        assert!(
            alert_reason(&previous)
                .unwrap()
                .contains("Everyday VS Code")
        );
        previous["everydayCode"]["overTargetCycles"] = json!(over_target_cycles(
            &json!({"workingBytes": 4 * GIB}),
            &previous["everydayCode"]
        ));
        assert!(alert_reason(&previous).is_none());
    }

    #[test]
    fn missing_measurement_preserves_the_last_backlog_observation() {
        let previous = json!({"overTargetCycles": 2});
        assert_eq!(
            over_target_cycles(&json!({"state": "waiting-for-ssd"}), &previous),
            2
        );
        assert_eq!(
            over_target_cycles(&json!({"workingBytes": 8 * GIB}), &previous),
            0
        );
    }
}
