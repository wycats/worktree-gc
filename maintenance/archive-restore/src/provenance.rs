//! Explicit reporting of macOS provenance identities that change on restoration.
//! These opaque values are evidence, never instructions to alter OS trust state.
use crate::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use tempfile::NamedTempFile;

pub(crate) const ATTRIBUTE: &[u8] = b"com.apple.provenance";
pub(crate) const MAX_VALUE_BYTES: usize = 4096;
const MAX_REPORT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_REPORT_ENTRIES: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Policy {
    #[default]
    Strict,
    ReportChangedOrAdded,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Kind {
    Changed,
    AddedOnRestore,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Value {
    present: bool,
    bytes: usize,
    sha256: Option<String>,
    hex: Option<String>,
}

impl Value {
    pub(crate) fn observed(bytes: Option<&[u8]>) -> Self {
        match bytes {
            None => Self {
                present: false,
                bytes: 0,
                sha256: None,
                hex: None,
            },
            Some(bytes) => Self {
                present: true,
                bytes: bytes.len(),
                sha256: Some(format!("{:x}", Sha256::digest(bytes))),
                hex: Some(bytes.iter().map(|b| format!("{b:02x}")).collect()),
            },
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Difference {
    pub(crate) kind: Kind,
    pub(crate) source: Value,
    pub(crate) restored: Value,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReportReference {
    file: String,
    sha256: String,
    bytes: u64,
    entries: u64,
}

fn report_name(id: &str, sha256: &str) -> String {
    format!("{id}.provenance-{sha256}.jsonl")
}

impl ReportReference {
    pub(crate) fn validate_shape(&self, id: &str) -> Result<()> {
        if self.sha256.len() != 64
            || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || self.file != report_name(id, &self.sha256)
            || self.bytes > MAX_REPORT_BYTES
            || self.entries > MAX_REPORT_ENTRIES
            || Path::new(&self.file).components().count() != 1
            || !matches!(
                Path::new(&self.file).components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            return Err("Invalid provenance report reference".into());
        }
        Ok(())
    }

    pub(crate) fn validate_file(&self, dir: &Path, id: &str) -> Result<()> {
        self.validate_shape(id)?;
        let file = OpenOptions::new()
            .read(true)
            // Inspect the opened descriptor before reading. A substituted FIFO
            // must not block waiting for a writer before that type check runs.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(&self.file))?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() != self.bytes {
            return Err("Provenance report identity check failed".into());
        }
        let (sha256, bytes, entries) = report_identity(file)?;
        if (sha256.as_str(), bytes, entries) != (self.sha256.as_str(), self.bytes, self.entries) {
            return Err("Provenance report identity check failed".into());
        }
        Ok(())
    }
}

fn report_identity(mut file: File) -> Result<(String, u64, u64)> {
    let mut sha = Sha256::new();
    let (mut bytes, mut entries) = (0, 0);
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        entries += buffer[..n].iter().filter(|&&b| b == b'\n').count() as u64;
        if bytes > MAX_REPORT_BYTES || entries > MAX_REPORT_ENTRIES {
            return Err("Provenance report exceeds verification limits".into());
        }
        sha.update(&buffer[..n]);
    }
    Ok((format!("{:x}", sha.finalize()), bytes, entries))
}

/// Stream every discrepancy. A limit refuses verification; it never truncates
/// an exception list. The proof names the complete, immutable report by hash.
pub(crate) struct ReportWriter {
    temporary: NamedTempFile,
    writer: BufWriter<File>,
    entries: u64,
    bytes: u64,
}

impl ReportWriter {
    pub(crate) fn new(dir: &Path) -> Result<Self> {
        let temporary = NamedTempFile::new_in(dir)?;
        let writer = BufWriter::with_capacity(1024 * 1024, temporary.as_file().try_clone()?);
        Ok(Self {
            temporary,
            writer,
            entries: 0,
            bytes: 0,
        })
    }

    pub(crate) fn record(&mut self, path: &Path, difference: Difference) -> Result<()> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Entry<'a> {
            relative_path: Option<&'a str>,
            relative_path_hex: String,
            #[serde(flatten)]
            difference: Difference,
        }
        let mut bytes = serde_json::to_vec(&Entry {
            relative_path: path.to_str(),
            relative_path_hex: path
                .as_os_str()
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            difference,
        })?;
        bytes.push(b'\n');
        if self.entries >= MAX_REPORT_ENTRIES || self.bytes + bytes.len() as u64 > MAX_REPORT_BYTES
        {
            return Err("Provenance report limit reached; no complete proof can be issued".into());
        }
        self.writer.write_all(&bytes)?;
        self.entries += 1;
        self.bytes += bytes.len() as u64;
        Ok(())
    }

    pub(crate) fn finish(mut self, dir: &Path, id: &str) -> Result<ReportReference> {
        self.writer.flush()?;
        self.temporary.as_file().sync_all()?;
        let (sha256, bytes, entries) = report_identity(File::open(self.temporary.path())?)?;
        if (bytes, entries) != (self.bytes, self.entries) {
            return Err("Provenance report write verification failed".into());
        }
        let reference = ReportReference {
            file: report_name(id, &sha256),
            sha256,
            bytes: self.bytes,
            entries: self.entries,
        };
        let path = dir.join(&reference.file);
        if fs::symlink_metadata(&path).is_ok() {
            reference.validate_file(dir, id)?;
        } else {
            self.temporary.persist_noclobber(path)?;
        }
        Ok(reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn difference() -> Difference {
        Difference {
            kind: Kind::Changed,
            source: Value::observed(Some(b"original\0\xff")),
            restored: Value::observed(Some(b"restored\0\xfe")),
        }
    }

    #[test]
    fn report_preserves_raw_values_and_is_checked_by_hash() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut writer = ReportWriter::new(dir.path())?;
        writer.record(Path::new("payload/link"), difference())?;
        let mut reference = writer.finish(dir.path(), "fixture")?;
        reference.validate_file(dir.path(), "fixture")?;
        reference.entries += 1;
        assert!(reference.validate_file(dir.path(), "fixture").is_err());
        reference.entries -= 1;
        let row: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join(&reference.file))?)?;
        assert_eq!(row["relativePath"], "payload/link");
        assert_eq!(row["source"]["hex"], "6f726967696e616c00ff");
        assert_eq!(row["restored"]["hex"], "726573746f72656400fe");
        fs::write(dir.path().join(&reference.file), b"tampered")?;
        assert!(reference.validate_file(dir.path(), "fixture").is_err());
        Ok(())
    }

    #[test]
    fn report_bounds_refuse_instead_of_truncating() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut writer = ReportWriter::new(dir.path())?;
        writer.entries = MAX_REPORT_ENTRIES;
        assert!(writer.record(Path::new("entry"), difference()).is_err());
        writer.entries = 0;
        writer.bytes = MAX_REPORT_BYTES;
        assert!(writer.record(Path::new("entry"), difference()).is_err());
        assert_eq!(writer.entries, 0);
        assert_eq!(writer.temporary.as_file().metadata()?.len(), 0);
        Ok(())
    }

    #[test]
    fn report_validation_refuses_fifo_without_waiting_for_a_writer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let reference = ReportWriter::new(dir.path())?.finish(dir.path(), "fifo")?;
        let path = dir.path().join(&reference.file);
        fs::remove_file(&path)?;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        if unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        std::thread::scope(|scope| {
            let (sender, receiver) = std::sync::mpsc::channel();
            let reference = &reference;
            let dir_path = dir.path();
            let worker = scope.spawn(move || {
                sender
                    .send(
                        reference
                            .validate_file(dir_path, "fifo")
                            .map_err(|e| e.to_string()),
                    )
                    .unwrap();
            });
            let result = receiver.recv_timeout(std::time::Duration::from_secs(2));
            // If the regression returns, unblock only this fixture so a failed
            // test reports promptly instead of leaving a blocked test worker.
            let unblock = if result.is_err() {
                Some(
                    OpenOptions::new()
                        .read(true)
                        .write(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(&path)
                        .unwrap(),
                )
            } else {
                None
            };
            worker.join().unwrap();
            drop(unblock);
            assert!(
                result
                    .expect("FIFO validation waited for a writer")
                    .is_err()
            );
        });
        Ok(())
    }
}
