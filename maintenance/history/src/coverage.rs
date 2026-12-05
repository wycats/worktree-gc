use super::{GIB, Result, load, number, optional_metadata, suffix, truncate};
use crate::deployment::settings;
use rusqlite::{Connection, ErrorCode, OpenFlags};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Copy)]
enum ProfileType {
    Codex,
    GatewayReport,
    VsCode,
}

fn profiles() -> impl Iterator<Item = (&'static str, PathBuf, ProfileType)> {
    settings().profiles.iter().map(|(name, home, kind)| {
        let kind = match kind.as_str() {
            "codex" => ProfileType::Codex,
            "gateway-report" => ProfileType::GatewayReport,
            "vscode" => ProfileType::VsCode,
            _ => unreachable!("deployment profile kind was validated"),
        };
        (name.as_str(), PathBuf::from(home), kind)
    })
}

fn sqlite_immutable_uri(path: &Path) -> Result<String> {
    let raw = path
        .to_str()
        .ok_or("SQLite path contains non-UTF-8 bytes")?;
    let mut encoded = String::with_capacity(raw.len() + 24);
    encoded.push_str("file:");
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            _ => encoded.push(ch),
        }
    }
    encoded.push_str("?immutable=1");
    Ok(encoded)
}

fn open_read_only(path: &Path) -> std::result::Result<Connection, rusqlite::Error> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::from_secs(1))?;
    db.pragma_update(None, "query_only", true)?;
    // Probe page 1 immediately so WAL-mode databases that cannot create a -shm
    // index under SQLITE_OPEN_READ_ONLY surface CannotOpen here.
    let _: i64 = db.pragma_query_value(None, "schema_version", |row| row.get(0))?;
    Ok(db)
}

fn is_wal_mode_header(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut header = [0_u8; 20];
    if file.read_exact(&mut header).is_err() {
        return Ok(false);
    }
    // SQLite file format: bytes 0..16 are the header string, bytes 18..20 are
    // write/read format versions (1 = legacy rollback journal, 2 = WAL).
    Ok(&header[..16] == b"SQLite format 3\0" && header[18] == 2 && header[19] == 2)
}

fn allow_immutable_closed_wal_fallback(path: &Path, error: &rusqlite::Error) -> Result<bool> {
    let rusqlite::Error::SqliteFailure(ffi_err, _) = error else {
        return Ok(false);
    };
    if !matches!(ffi_err.code, ErrorCode::CannotOpen | ErrorCode::ReadOnly) {
        return Ok(false);
    }
    if matches!(
        ffi_err.extended_code,
        rusqlite::ffi::SQLITE_READONLY_ROLLBACK | rusqlite::ffi::SQLITE_READONLY_RECOVERY
    ) {
        return Ok(false);
    }
    if optional_metadata(&suffix(path, "-wal"))?.is_some()
        || optional_metadata(&suffix(path, "-shm"))?.is_some()
        || optional_metadata(&suffix(path, "-journal"))?.is_some()
    {
        return Ok(false);
    }
    is_wal_mode_header(path)
}

fn open_immutable_read_only(path: &Path) -> Result<Connection> {
    let uri = sqlite_immutable_uri(path)?;
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.busy_timeout(Duration::from_secs(1))?;
    db.pragma_update(None, "query_only", true)?;
    let _: i64 = db.pragma_query_value(None, "schema_version", |row| row.get(0))?;
    Ok(db)
}

fn database_with_opener(
    path: &Path,
    open_ro: impl FnOnce(&Path) -> std::result::Result<Connection, rusqlite::Error>,
) -> Result<Connection> {
    match open_ro(path) {
        Ok(db) => Ok(db),
        Err(error) => {
            // Only fall back to immutable=1 for a cleanly closed WAL database
            // (header format 2/2, no -wal/-shm/-journal sidecars, and not a
            // rollback/WAL recovery refusal).
            if !allow_immutable_closed_wal_fallback(path, &error)? {
                return Err(error.into());
            }
            open_immutable_read_only(path)
        }
    }
}

fn database(path: &Path) -> Result<Connection> {
    database_with_opener(path, open_read_only)
}

fn allocated(paths: impl IntoIterator<Item = PathBuf>) -> Result<u64> {
    let mut seen = HashSet::new();
    let mut total = 0;
    for path in paths {
        if let Some(meta) = optional_metadata(&path)?
            && seen.insert((meta.dev(), meta.ino()))
        {
            total += meta.blocks() * 512;
        }
    }
    Ok(total)
}

fn gateway_usage(home: &Path, root: &Path, now: i64) -> Result<Value> {
    // Gateway's launcher supplies these counters outside Documents.
    let report = load(&root.join("gateway-history-size.json"))?;
    let checked = report["checkedAtUnix"]
        .as_i64()
        .ok_or("Invalid Gateway disk-usage report")?;
    let rollouts = report["rolloutBytes"]
        .as_u64()
        .ok_or("Invalid Gateway disk-usage report")?;
    let sqlite = report["sqliteBytes"]
        .as_u64()
        .ok_or("Invalid Gateway disk-usage report")?;
    if checked < 0 || !(-60..=45 * 60).contains(&now.saturating_sub(checked)) {
        return Err("Gateway disk-usage report is stale or has an invalid timestamp".into());
    }
    let total = rollouts
        .checked_add(sqlite)
        .ok_or("Invalid Gateway disk-usage total")?;
    Ok(json!({
        "kind": "codex", "home": home, "mode": "launcher-reported-growth-watch",
        "measuredAtUnix": checked, "rolloutBytes": rollouts, "sqliteBytes": sqlite,
        "totalBytes": total, "externalOffloadEnabled": false,
    }))
}

fn compression_enabled(config: &str) -> bool {
    let mut features = false;
    for line in config.lines() {
        if line.starts_with('[') {
            if features {
                return false;
            }
            features = line.trim_end() == "[features]";
        }
        if features && let Some((key, value)) = line.split_once('=') {
            let value = value.split('#').next().unwrap_or_default();
            if key.trim_end() == "local_thread_store_compression" && value.trim() == "true" {
                return true;
            }
        }
    }
    false
}

fn codex(home: &Path, now: i64) -> Result<Value> {
    let db = database(&home.join("state_5.sqlite"))?;
    let mut stmt = db.prepare("SELECT archived, rollout_path FROM threads")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, bool>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut sizes = [0u64; 4];
    let mut missing = 0;
    let mut raw_cold = 0;
    let mut seen = HashSet::new();
    for row in rows {
        let (archived, plain) = row?;
        let plain = PathBuf::from(plain);
        let mut found = false;
        for file in [plain.clone(), suffix(&plain, ".zst")] {
            let Some(meta) = optional_metadata(&file)?.filter(|m| m.is_file()) else {
                continue;
            };
            found = true;
            if !seen.insert((meta.dev(), meta.ino())) {
                continue;
            }
            let compressed = file.extension().is_some_and(|s| s == "zst");
            let bytes = meta.blocks() * 512;
            sizes[usize::from(archived) * 2 + usize::from(compressed)] += bytes;
            if !compressed && now.saturating_sub(meta.mtime()) >= 7 * 86_400 {
                raw_cold += bytes;
            }
        }
        if !found {
            missing += 1;
        }
    }
    let mut sqlite = Vec::new();
    for entry in fs::read_dir(home)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().contains(".sqlite") {
            sqlite.push(entry.path());
        }
    }
    let sqlite_bytes = allocated(sqlite)?;
    let config = match fs::read_to_string(home.join("config.toml")) {
        Ok(text) => compression_enabled(&text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let rollouts = sizes.into_iter().sum::<u64>();
    let marker = optional_metadata(&home.join(".tmp/rollout-compression.lock"))?
        .map(|m| m.mtime() as f64 + m.mtime_nsec() as f64 / 1_000_000_000.0);
    Ok(json!({
        "kind": "codex", "home": home, "mode": "native-compression-and-growth-watch",
        "nativeCompressionEnabled": config, "rolloutBytes": rollouts, "sqliteBytes": sqlite_bytes,
        "totalBytes": rollouts + sqlite_bytes,
        "rollouts": {"activeRaw": sizes[0], "activeCompressed": sizes[1], "archivedRaw": sizes[2], "archivedCompressed": sizes[3]},
        "rawRolloutsOlderThanSevenDaysBytes": raw_cold, "nonlocalRolloutCount": missing,
        "compressionMarkerMtime": marker, "externalOffloadEnabled": false,
    }))
}

fn vscode(home: &Path, planning: bool, everyday: Option<&Value>) -> Result<Value> {
    let path = home.join(settings().capture_relative_path.as_str());
    if optional_metadata(&path)?.is_none() {
        return Ok(
            json!({"kind": "vscode", "home": home, "mode": "no-capture-store", "totalBytes": 0}),
        );
    }
    let db = database(&path)?;
    let (schema, store): (i64, String) = db.query_row(
        "SELECT schema_version, store_id FROM history_store_meta",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let size = allocated([path.clone(), suffix(&path, "-wal"), suffix(&path, "-shm")])?;
    let everyday_compatible = if let Some(cycle) = everyday
        && schema == 16
        && store == settings().everyday_store.as_str()
        && cycle["storeId"] == settings().everyday_store.as_str()
    {
        let fingerprint: String = db.query_row(
            "SELECT schema_fingerprint FROM history_store_meta",
            [],
            |row| row.get(0),
        )?;
        cycle["schemaFingerprint"] == fingerprint
    } else {
        false
    };
    let qualified = (planning && schema == 16 && store == settings().planning_store.as_str())
        || (everyday_compatible && everyday.is_some_and(|cycle| cycle["state"] == "healthy"));
    let mode = if qualified {
        "automatic-archival"
    } else if everyday_compatible {
        "archival-paused"
    } else {
        "compatibility-required"
    };
    Ok(json!({
        "kind": "vscode", "home": home, "schema": schema, "storeId": store, "totalBytes": size,
        "mode": mode, "externalOffloadEnabled": qualified,
    }))
}

fn apply_baseline(item: &mut Value, prior: &Value) {
    let total = number(&item["totalBytes"]);
    let baseline = prior["baselineBytes"].as_u64().unwrap_or(total);
    let growth = i64::try_from(i128::from(total) - i128::from(baseline))
        .unwrap_or(if total < baseline { i64::MIN } else { i64::MAX });
    let mut reasons = Vec::new();
    if growth >= (4 * GIB) as i64 {
        reasons.push("grew-at-least-4-GiB-since-baseline");
    }
    if item["mode"] == "compatibility-required" && total > 4 * GIB {
        reasons.push("over-working-target-needs-compatible-worker");
    }
    if item["mode"] == "archival-paused" && total > 4 * GIB {
        reasons.push("over-working-target-archival-paused");
    }
    if item["kind"] == "codex"
        && item["nativeCompressionEnabled"].as_bool() == Some(false)
        && total > GIB
    {
        reasons.push("native-compression-disabled");
    }
    let consecutive = if reasons.is_empty() {
        0
    } else {
        number(&prior["consecutiveAttentionCycles"]) + 1
    };
    item["baselineBytes"] = json!(baseline);
    item["growthBytes"] = json!(growth);
    item["attention"] = json!(reasons);
    item["consecutiveAttentionCycles"] = json!(consecutive);
}

fn collect_profile(
    name: &str,
    home: &Path,
    kind: ProfileType,
    root: &Path,
    now: i64,
    everyday: &Value,
) -> Result<Option<Value>> {
    if !matches!(kind, ProfileType::GatewayReport) && optional_metadata(home)?.is_none() {
        return Ok(None);
    }
    let item = match kind {
        ProfileType::GatewayReport => gateway_usage(home, root, now)?,
        ProfileType::Codex => codex(home, now)?,
        ProfileType::VsCode => vscode(
            home,
            name == "planning",
            (name == "everyday-code").then_some(everyday),
        )?,
    };
    Ok(Some(item))
}

pub fn unmeasured(coverage: &Value) -> Vec<&'static str> {
    profiles()
        .filter_map(|(name, _, _)| {
            (coverage["profiles"][name]["mode"] == "measurement-failed").then_some(name)
        })
        .collect()
}

pub fn collect(root: &Path, previous: &Value, now: i64, everyday: &Value) -> Value {
    let mut measured = Map::new();
    let mut warnings = Vec::new();
    for (name, home, kind) in profiles() {
        let prior = &previous["profiles"][name];
        let item = match collect_profile(name, &home, kind, root, now, everyday) {
            Ok(None) => continue,
            Ok(Some(mut item)) => {
                apply_baseline(&mut item, prior);
                if number(&item["consecutiveAttentionCycles"]) >= 3 {
                    warnings.push(name);
                }
                item
            }
            Err(error) => {
                let count = number(&prior["consecutiveFailures"]) + 1;
                let mut item = if prior.is_object() {
                    prior.clone()
                } else {
                    json!({})
                };
                let detail = truncate(&error.to_string(), 240);
                let class = if error.is::<rusqlite::Error>() {
                    if detail.contains("authorization denied") {
                        "DatabaseError"
                    } else {
                        "OperationalError"
                    }
                } else if error.is::<std::io::Error>() {
                    "OSError"
                } else {
                    "ValueError"
                };
                item["home"] = json!(home);
                item["mode"] = json!("measurement-failed");
                item["error"] = json!(class);
                item["detail"] = json!(detail);
                item["consecutiveFailures"] = json!(count);
                if count >= 3 {
                    warnings.push(name);
                }
                item
            }
        };
        measured.insert(name.into(), item);
    }
    json!({"checkedAtUnix": now, "profiles": measured, "attentionProfiles": warnings})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_report_needs_no_profile_access_and_expires() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let missing_home = dir.path().join("unavailable");
        fs::write(
            dir.path().join("gateway-history-size.json"),
            r#"{"checkedAtUnix":1000,"rolloutBytes":400,"sqliteBytes":100}"#,
        )?;
        let result = gateway_usage(&missing_home, dir.path(), 1200)?;
        assert_eq!(result["mode"], "launcher-reported-growth-watch");
        assert_eq!(result["totalBytes"], 500);
        assert!(gateway_usage(&missing_home, dir.path(), 3701).is_err());
        Ok(())
    }

    #[test]
    fn automatic_archival_requires_the_qualified_store_and_everyday_cycle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join(settings().capture_relative_path.as_str());
        fs::create_dir_all(db.parent().expect("fixture parent"))?;
        let fixture = Connection::open(db)?;
        fixture.execute_batch(
            "CREATE TABLE history_store_meta (schema_version INTEGER, store_id TEXT, schema_fingerprint TEXT);",
        )?;
        fixture.execute(
            "INSERT INTO history_store_meta VALUES (13, ?1, 'fingerprint')",
            [settings().planning_store.as_str()],
        )?;
        assert_eq!(
            vscode(dir.path(), true, None)?["mode"],
            "compatibility-required"
        );
        fixture.execute("UPDATE history_store_meta SET schema_version=16", [])?;
        assert_eq!(
            vscode(dir.path(), true, None)?["mode"],
            "automatic-archival"
        );
        assert_eq!(
            vscode(dir.path(), false, None)?["mode"],
            "compatibility-required"
        );
        fixture.execute(
            "UPDATE history_store_meta SET store_id=?1",
            [settings().everyday_store.as_str()],
        )?;
        let mut cycle = json!({"state": "healthy", "storeId": settings().everyday_store.as_str(), "schemaFingerprint": "fingerprint"});
        assert_eq!(
            vscode(dir.path(), false, Some(&cycle))?["mode"],
            "automatic-archival"
        );
        cycle["state"] = json!("paused");
        assert_eq!(
            vscode(dir.path(), false, Some(&cycle))?["mode"],
            "archival-paused"
        );
        cycle["schemaFingerprint"] = json!("wrong");
        assert_eq!(
            vscode(dir.path(), false, Some(&cycle))?["mode"],
            "compatibility-required"
        );
        Ok(())
    }

    #[test]
    fn main_codex_counts_compressed_rollouts_and_preserves_baseline() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("rollout.jsonl");
        let compressed = suffix(&plain, ".zst");
        fs::write(&compressed, "archive bytes")?;
        fs::write(
            dir.path().join("config.toml"),
            "[features]\nlocal_thread_store_compression = true\n",
        )?;
        let fixture = Connection::open(dir.path().join("state_5.sqlite"))?;
        fixture.execute_batch(
            "CREATE TABLE threads (id TEXT, archived INTEGER, rollout_path TEXT);",
        )?;
        fixture.execute(
            "INSERT INTO threads VALUES ('a', 1, ?1)",
            [plain.to_string_lossy().as_ref()],
        )?;
        let mut item = codex(dir.path(), 1000)?;
        assert_eq!(item["nativeCompressionEnabled"], true);
        assert_eq!(
            item["rollouts"]["archivedCompressed"],
            compressed.metadata()?.blocks() * 512
        );
        assert_eq!(item["nonlocalRolloutCount"], 0);
        item["totalBytes"] = json!(6 * GIB);
        apply_baseline(
            &mut item,
            &json!({"baselineBytes": GIB, "consecutiveAttentionCycles": 2}),
        );
        assert_eq!(item["baselineBytes"], GIB);
        assert_eq!(item["consecutiveAttentionCycles"], 3);
        Ok(())
    }

    #[test]
    fn cleanly_closed_wal_database_opens_via_immutable_fallback_only_without_sidecars() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store_dir = dir.path().join("profile #1?v=2");
        fs::create_dir_all(&store_dir)?;
        let db_path = store_dir.join("history.sqlite");
        {
            let fixture = Connection::open(&db_path)?;
            fixture.pragma_update(None, "journal_mode", "WAL")?;
            fixture.execute_batch(
                "CREATE TABLE history_store_meta (schema_version INTEGER, store_id TEXT, schema_fingerprint TEXT);
                 INSERT INTO history_store_meta VALUES (13, 'store-closed-wal', 'fp');
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )?;
            fixture.close().map_err(|(_, err)| err)?;
        }
        // Remove any lingering empty -wal/-shm if the SQLite build persisted them
        // after clean close; header bytes 18..20 remain 2 (WAL format).
        let _ = fs::remove_file(suffix(&db_path, "-wal"));
        let _ = fs::remove_file(suffix(&db_path, "-shm"));
        assert!(optional_metadata(&suffix(&db_path, "-wal"))?.is_none());
        assert!(optional_metadata(&suffix(&db_path, "-shm"))?.is_none());

        // Deterministic fallback tests (independent of container root DAC-override).
        let cannot_open = || {
            Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
                None,
            ))
        };
        {
            let db = database_with_opener(&db_path, |_| cannot_open())?;
            let row: (i64, String) = db.query_row(
                "SELECT schema_version, store_id FROM history_store_meta",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            assert_eq!(row, (13, "store-closed-wal".to_string()));
        }
        // Reject rollback/WAL recovery errors even if no sidecar is present.
        let rollback_err = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY_ROLLBACK),
            None,
        );
        assert!(database_with_opener(&db_path, |_| Err(rollback_err)).is_err());

        // Reject existing -wal, -shm, or -journal sidecars unconditionally.
        for sidecar in ["-wal", "-shm", "-journal"] {
            let p = suffix(&db_path, sidecar);
            fs::write(&p, b"sidecar bytes")?;
            let res = database_with_opener(&db_path, |_| cannot_open());
            fs::remove_file(&p)?;
            assert!(
                res.is_err(),
                "immutable fallback must not bypass an existing {sidecar} file"
            );
        }

        // Reject non-WAL (rollback-journal) databases even with no sidecar file.
        let legacy_path = store_dir.join("legacy-rollback.sqlite");
        {
            let fixture = Connection::open(&legacy_path)?;
            fixture.pragma_update(None, "journal_mode", "DELETE")?;
            fixture.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);")?;
            fixture.close().map_err(|(_, err)| err)?;
        }
        assert!(
            database_with_opener(&legacy_path, |_| cannot_open()).is_err(),
            "immutable fallback must only apply to WAL-mode databases"
        );

        // Also exercise the real read-only directory path when directory writes
        // are actually enforced (skip permission-gated assertions under root
        // DAC-override containers).
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o555))?;
        let probe_path = store_dir.join(".ro-probe");
        let dir_write_blocked = match fs::write(&probe_path, b"") {
            Ok(()) => {
                let _ = fs::remove_file(&probe_path);
                false
            }
            Err(_) => true,
        };
        let direct_err = open_read_only(&db_path).is_err();
        let read_result = (|| -> Result<(i64, String)> {
            let db = database(&db_path)?;
            let row: (i64, String) = db.query_row(
                "SELECT schema_version, store_id FROM history_store_meta",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok(row)
        })();
        fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o755))?;
        if dir_write_blocked {
            assert!(
                direct_err,
                "plain SQLITE_OPEN_READ_ONLY should fail on WAL DB without -shm in read-only dir"
            );
        }
        assert_eq!(read_result?, (13, "store-closed-wal".to_string()));
        Ok(())
    }
}
