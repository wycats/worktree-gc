//! Which program wrote a run record.
//!
//! An install receipt names a binary by its SHA-256. A run record that carries
//! the same hash identifies the file observed at the executable path.
//! The value has the form of the ownership helper's `helper_build_sha256`.
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::OnceLock,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecutableIdentity {
    pub path: PathBuf,
    pub sha256: String,
}

/// Hash the file at this process's executable path, reading it at most once.
///
/// The file is hashed when a run first asks, before any planning, so the hash
/// describes that observed file, not a loaded inode replaced before this read.
/// Deployment must replace the installed program only while its job is idle.
/// When the executable cannot be read, the reason goes to
/// stderr and the record carries no identity.
pub(crate) fn current_executable() -> Option<ExecutableIdentity> {
    static CURRENT: OnceLock<Option<ExecutableIdentity>> = OnceLock::new();
    CURRENT
        .get_or_init(
            || match std::env::current_exe().and_then(|path| identify(&path)) {
                Ok(identity) => Some(identity),
                Err(error) => {
                    eprintln!("run records will not name their executable: {error}");
                    None
                }
            },
        )
        .clone()
}

fn identify(path: &Path) -> io::Result<ExecutableIdentity> {
    let mut digest = Sha256::new();
    io::copy(&mut fs::File::open(path)?, &mut digest)?;
    Ok(ExecutableIdentity {
        path: path.to_path_buf(),
        sha256: format!("{:x}", digest.finalize()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_the_sha256_of_the_file_contents() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("program");
        fs::write(&path, "abc")?;
        assert_eq!(
            identify(&path)?,
            ExecutableIdentity {
                path: path.clone(),
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    .to_string(),
            }
        );
        Ok(())
    }

    #[test]
    fn an_unreadable_executable_has_no_identity() {
        let temp = tempfile::tempdir().unwrap();
        assert!(identify(&temp.path().join("missing")).is_err());
    }

    #[test]
    fn the_running_executable_is_identified_from_its_own_file() -> io::Result<()> {
        let identity = current_executable().expect("the test executable is readable");
        assert_eq!(identity, identify(&std::env::current_exe()?)?);
        assert_eq!(identity.sha256.len(), 64);
        Ok(())
    }
}
