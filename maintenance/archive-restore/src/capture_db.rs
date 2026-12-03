use super::{Result, checksum, rename_exclusive};
use serde::Deserialize;
use std::fmt::Write;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Deserialize)]
struct Capture {
    id: String,
    source: PathBuf,
    archive: PathBuf,
    bytes: u64,
    mode: u32,
    sha256: String,
}

fn verify(path: &Path, item: &Capture) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.len() != item.bytes
        || meta.mode() & 0o7777 != item.mode
        || checksum(path)? != item.sha256
    {
        return Err(format!("Capture checksum or metadata differs: {}", path.display()).into());
    }
    Ok(())
}

fn install_copy(source: &Path, item: &Capture) -> Result<()> {
    let target = &item.source;
    let parent = target.parent().ok_or("Missing restore parent")?;
    if parent.canonicalize()? != parent {
        return Err("Unexpected capture restore destination".into());
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut candidate = target.as_os_str().to_owned();
        candidate.push(suffix);
        if let Err(error) = fs::symlink_metadata(&candidate) {
            if error.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(error.into());
        }
        return Err(format!(
            "Restore would collide with {}",
            Path::new(&candidate).display()
        )
        .into());
    }
    let temporary = tempfile::Builder::new()
        .prefix(".capture-restore-")
        .tempdir_in(parent)?;
    let copy = temporary.path().join("history.sqlite");
    let rc = Command::new("/usr/bin/ditto")
        .args(["--rsrc", "--extattr", "--acl"])
        .arg(source)
        .arg(&copy)
        .status()?;
    if !rc.success() {
        return Err("Capture copy failed".into());
    }
    File::open(&copy)?.sync_all()?;
    verify(&copy, item)?;
    check_database(&copy)?;
    rename_exclusive(&copy, target)
}

fn check_database(path: &Path) -> Result<()> {
    // This is an isolated restore copy with no SQLite sidecars.
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-_.~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}")?;
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    let result = Command::new("/usr/bin/sqlite3")
        .arg("-readonly")
        .arg(uri)
        .arg("PRAGMA quick_check;")
        .output()?;
    if !result.status.success() || result.stdout != b"ok\n" {
        return Err("SQLite quick_check did not pass".into());
    }
    Ok(())
}

pub fn restore(dir: &Path, id: &str) -> Result<()> {
    let items: Vec<Capture> = serde_json::from_reader(File::open(dir.join("restore-index.json"))?)?;
    let item = items
        .iter()
        .find(|i| i.id == id)
        .ok_or("Unknown database ID")?;
    if !item
        .source
        .starts_with(crate::deployment::settings().capture_restore_root.as_str())
    {
        return Err("Unexpected capture restore destination".into());
    }
    if item.archive.components().count() != 1
        || !matches!(item.archive.components().next(), Some(Component::Normal(_)))
    {
        return Err("Invalid capture archive path".into());
    }
    let archive = dir.join(&item.archive);
    verify(&archive, item)?;
    install_copy(&archive, item)?;
    println!("Restored {}", item.source.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_copies_and_verifies_a_database_without_overwriting() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let file = root.join("fixture.sqlite");
        let status = Command::new("/usr/bin/sqlite3").arg(&file)
            .arg("PRAGMA journal_mode=WAL; CREATE TABLE fixture (id INTEGER); INSERT INTO fixture VALUES (1);")
            .output()?;
        assert!(status.status.success());
        let metadata = file.metadata()?;
        let capture = Capture {
            id: "fixture".into(),
            source: root.join("restored.sqlite"),
            archive: "fixture.sqlite".into(),
            bytes: metadata.len(),
            mode: metadata.mode() & 0o7777,
            sha256: checksum(&file)?,
        };
        verify(&file, &capture)?;
        install_copy(&file, &capture)?;
        verify(&capture.source, &capture)?;
        assert!(install_copy(&file, &capture).is_err());
        Ok(())
    }
}
