// Shared deployment schema. Values stay beside installed helpers, outside source control.
use serde::Deserialize;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
static SETTINGS: OnceLock<Settings> = OnceLock::new();

// Both adapters and the SDK driver share this schema; each uses only its fields.
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub version: u32,
    pub enabled: bool,
    pub history_root: String,
    pub source: String,
    pub source_head: String,
    pub capture_source_head: String,
    pub planning_runtime: String,
    pub everyday_runtime: String,
    pub physical_ssd: String,
    pub build_image: String,
    pub build_mount: String,
    pub build_uuid: String,
    pub gateway_root: String,
    pub capture_relative_path: String,
    pub planning_store: String,
    pub everyday_store: String,
    pub archive_mount: String,
    pub recovery_root: String,
    pub everyday_global: String,
    pub everyday_registry: String,
    pub planning_installed: String,
    pub planning_global: String,
    pub planning_archive: String,
    pub archive_uuid: String,
    pub physical_uuid: String,
    pub candidate_hash: String,
    pub planning_data: String,
    pub allowed_home: String,
    pub capture_restore_root: String,
    pub candidate_count: usize,
    pub profiles: Vec<(String, String, String)>,
}

impl Settings {
    fn validate(&self) -> Result<()> {
        if self.version != 1 || !self.enabled {
            return Err("Deployment is disabled or has an unsupported version".into());
        }
        for path in [
            self.history_root.as_str(),
            self.source.as_str(),
            self.planning_runtime.as_str(),
            self.everyday_runtime.as_str(),
            self.physical_ssd.as_str(),
            self.build_image.as_str(),
            self.build_mount.as_str(),
            self.gateway_root.as_str(),
            self.archive_mount.as_str(),
            self.recovery_root.as_str(),
            self.everyday_global.as_str(),
            self.everyday_registry.as_str(),
            self.planning_installed.as_str(),
            self.planning_global.as_str(),
            self.planning_archive.as_str(),
            self.planning_data.as_str(),
            self.allowed_home.as_str(),
            self.capture_restore_root.as_str(),
        ] {
            let path = Path::new(path);
            if !path.is_absolute()
                || path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            {
                return Err("Deployment paths must be absolute and normalized".into());
            }
        }
        let relative = Path::new(&self.capture_relative_path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err("Capture store path must be relative and normalized".into());
        }
        let mut names = std::collections::HashSet::new();
        for (name, home, kind) in &self.profiles {
            if name.is_empty()
                || !names.insert(name)
                || !Path::new(home).is_absolute()
                || !matches!(kind.as_str(), "codex" | "gateway-report" | "vscode")
            {
                return Err("Invalid deployment coverage profile".into());
            }
        }
        for value in [
            &self.build_uuid,
            &self.physical_uuid,
            &self.archive_uuid,
            &self.planning_store,
            &self.everyday_store,
        ] {
            let lengths = [8, 4, 4, 4, 12];
            let parts = value.split('-').collect::<Vec<_>>();
            if parts.len() != lengths.len()
                || parts.iter().zip(lengths).any(|(part, length)| {
                    part.len() != length || !part.bytes().all(|c| c.is_ascii_hexdigit())
                })
            {
                return Err("Invalid deployment volume or store identity".into());
            }
        }
        for (value, len) in [
            (&self.source_head, 40),
            (&self.capture_source_head, 40),
            (&self.candidate_hash, 64),
        ] {
            if value.len() != len || !value.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("Invalid qualified source digest".into());
            }
        }
        if self.candidate_count == 0 {
            return Err("Frozen candidate count must be positive".into());
        }
        Ok(())
    }
}

fn read_private(path: &Path) -> Result<Settings> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err("Deployment file must be canonical".into());
    }
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.len() > 65536
    {
        return Err("Deployment file must be a small private file owned by this user".into());
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("Deployment file is too large".into());
    }
    let settings: Settings = serde_json::from_slice(&bytes)?;
    settings.validate()?;
    Ok(settings)
}

pub fn path() -> Result<PathBuf> {
    Ok(std::env::current_exe()?
        .parent()
        .ok_or("Missing executable directory")?
        .join("deployment.json"))
}

pub fn initialize() -> Result<()> {
    SETTINGS
        .set(read_private(&path()?)?)
        .map_err(|_| "Deployment already initialized".into())
}

pub fn settings() -> &'static Settings {
    #[cfg(test)]
    {
        SETTINGS.get_or_init(|| {
            serde_json::from_str(include_str!("deployment.example.json"))
                .expect("valid test deployment")
        })
    }
    #[cfg(not(test))]
    {
        SETTINGS
            .get()
            .expect("initialize deployment before using helpers")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_config_is_required_and_disabled_example_cannot_run() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("deployment.json");
        let mut value: serde_json::Value =
            serde_json::from_str(include_str!("deployment.example.json"))?;
        std::fs::write(&path, serde_json::to_vec(&value)?)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert!(read_private(&path).is_err());
        value["enabled"] = true.into();
        std::fs::write(&path, serde_json::to_vec(&value)?)?;
        assert!(read_private(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(read_private(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let link = path.with_file_name("linked.json");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(read_private(&link).is_err());
        let valid_uuid = value["archive_uuid"].clone();
        value["archive_uuid"] = "------------------------------------".into();
        std::fs::write(&path, serde_json::to_vec(&value)?)?;
        assert!(read_private(&path).is_err());
        value["archive_uuid"] = valid_uuid;
        value["profiles"] =
            serde_json::json!([["same", "/example", "codex"], ["same", "/example", "codex"]]);
        std::fs::write(&path, serde_json::to_vec(&value)?)?;
        assert!(read_private(&path).is_err());
        Ok(())
    }
}
