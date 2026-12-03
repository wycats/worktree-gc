use super::{Result, bounded, save, truncate};
use crate::deployment::settings;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{Read, Seek};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    physical_ssd_uuid: String,
    pub image: PathBuf,
    pub mount: PathBuf,
    volume_uuid: String,
    pub archive_directory: PathBuf,
}

#[derive(Debug, PartialEq)]
enum MountAction {
    Attach { image: PathBuf, mount: PathBuf },
    MountDevice { device: PathBuf, mount: PathBuf },
}

fn passive_command(program: &str, args: &[&str]) -> Command {
    let mut command = Command::new("/usr/sbin/taskpolicy");
    command.args(["-a", "-d", "passive", program]).args(args);
    command
}

fn mount_command(action: MountAction) -> Command {
    let (program, args, target, mount): (_, &[_], _, _) = match action {
        MountAction::Attach { image, mount } => (
            "/usr/bin/hdiutil",
            &["attach", "-nobrowse", "-noautoopen", "-owners", "on"],
            image,
            mount,
        ),
        MountAction::MountDevice { device, mount } => {
            ("/usr/sbin/diskutil", &["mount", "nobrowse"], device, mount)
        }
    };
    // The image helper outlives this low-priority maintenance cycle and serves
    // other clients too. Give only the mount child application resource policy
    // and passive backing I/O; leave the adapter and archive workers unchanged.
    let mut cmd = passive_command(program, args);
    cmd.arg(if program.ends_with("hdiutil") {
        "-mountpoint"
    } else {
        "-mountPoint"
    })
    .arg(mount)
    .arg(target);
    cmd
}

trait MountSystem {
    fn mounted(&self, path: &Path) -> Result<bool>;
    fn uuid(&self, path: &Path) -> Result<String>;
    fn image_exists_on(&self, image: &Path, physical: &Path) -> Result<bool>;
    fn mount_path_available(&self, path: &Path) -> Result<bool>;
    fn operation_pending(&self) -> Result<bool>;
    fn attached_device(&self, image: &Path, uuid: &str) -> Result<Option<PathBuf>>;
    /// False means the same owned operation is still running, not a failed mount.
    fn apply(&self, action: MountAction) -> Result<bool>;
}

struct Mac {
    pending: PathBuf,
}

struct Volume<'a> {
    image: &'a Path,
    mount: &'a Path,
    uuid: &'a str,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    pid: Option<u32>,
    started: Option<String>,
}

fn process_start(pid: u32) -> Result<Option<String>> {
    let mut cmd = Command::new("/bin/ps");
    cmd.args(["-p", &pid.to_string(), "-o", "lstart="])
        .env("LC_ALL", "C");
    let output = bounded(&mut cmd, 15, None)?;
    if output.status.code() == Some(1) && output.stdout.is_empty() {
        return Ok(None);
    }
    if !output.status.success() {
        return Err("Cannot inspect pending mount operation".into());
    }
    let started = String::from_utf8(output.stdout)?.trim().to_owned();
    if started.is_empty() {
        return Err("Pending mount process identity is unavailable".into());
    }
    Ok(Some(started))
}

fn pending_with(
    path: &Path,
    mut lookup: impl FnMut(u32) -> Result<Option<String>>,
) -> Result<bool> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let pending: Pending = serde_json::from_reader(file)?;
    let Some(pid) = pending.pid.filter(|pid| *pid > 0) else {
        return Err(
            "Previous mount operation has unresolved ownership; refusing duplicate attach".into(),
        );
    };
    if let Some(started) = lookup(pid)?
        && pending
            .started
            .as_ref()
            .is_none_or(|previous| *previous == started)
    {
        return Ok(true);
    }
    // The exact prior process has exited (or the PID has been reused). The
    // adapter's cycle flock protects this small receipt from concurrent writers.
    fs::remove_file(path)?;
    Ok(false)
}

fn plist(bytes: &[u8]) -> Result<Value> {
    let mut cmd = Command::new("/usr/bin/plutil");
    cmd.args(["-convert", "json", "-o", "-", "-"]);
    let output = bounded(&mut cmd, 15, Some(bytes))?;
    if !output.status.success() {
        return Err("Cannot decode storage metadata".into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn disk_info_command(path: &Path) -> Command {
    // A background-throttled metadata query can time out even for an already
    // mounted healthy image. Reuse the mount child's policy only for this
    // read; the maintenance adapter and archive workers remain background jobs.
    let mut cmd = passive_command("/usr/sbin/diskutil", &["info", "-plist"]);
    cmd.arg(path);
    cmd
}

fn disk_info(path: &Path) -> Result<Value> {
    let output = bounded(&mut disk_info_command(path), 15, None)
        .map_err(|error| format!("disk metadata for {}: {error}", path.display()))?;
    if output.status.success() {
        plist(&output.stdout)
    } else {
        Err(format!(
            "disk metadata for {} failed ({}): {}",
            path.display(),
            output.status,
            truncate(String::from_utf8_lossy(&output.stderr).trim(), 300)
        )
        .into())
    }
}

fn attached_device(
    info: &Value,
    image: &Path,
    uuid: &str,
    mut disk: impl FnMut(&Path) -> Result<Value>,
) -> Result<Option<PathBuf>> {
    let images = info["images"]
        .as_array()
        .ok_or("Missing attached disk-image list")?;
    let image_path = image.to_str().ok_or("Invalid disk-image path")?;
    let mut matches = images.iter().filter(|row| row["image-path"] == image_path);
    let Some(row) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_none()
        && let Some(entities) = row["system-entities"].as_array()
    {
        for entity in entities {
            if let Some(device) = entity["dev-entry"].as_str() {
                let device = PathBuf::from(device);
                let volume = disk(&device)?;
                if volume["VolumeUUID"]
                    .as_str()
                    .is_some_and(|id| id.eq_ignore_ascii_case(uuid))
                {
                    if let Some(mount) = volume["MountPoint"].as_str().filter(|s| !s.is_empty()) {
                        return Err(format!(
                            "Expected image is already mounted elsewhere: {mount}"
                        )
                        .into());
                    }
                    return Ok(Some(device));
                }
            }
        }
    }
    Err("Image is attached but its expected volume is unavailable".into())
}

impl MountSystem for Mac {
    fn mounted(&self, path: &Path) -> Result<bool> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let Some(parent) = path.parent() else {
            return Ok(false);
        };
        let parent = fs::metadata(parent)?;
        Ok(!metadata.file_type().is_symlink() && metadata.dev() != parent.dev())
    }

    fn uuid(&self, path: &Path) -> Result<String> {
        Ok(disk_info(path)?["VolumeUUID"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    fn image_exists_on(&self, image: &Path, physical: &Path) -> Result<bool> {
        let image = match image.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        Ok(image.starts_with(physical.canonicalize()?))
    }

    fn mount_path_available(&self, path: &Path) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error.into()),
        }
    }

    fn operation_pending(&self) -> Result<bool> {
        pending_with(&self.pending, process_start)
    }

    fn attached_device(&self, image: &Path, uuid: &str) -> Result<Option<PathBuf>> {
        let mut cmd = passive_command("/usr/bin/hdiutil", &["info", "-plist"]);
        let output = bounded(&mut cmd, 15, None)?;
        if !output.status.success() {
            return Err("hdiutil could not list attached images".into());
        }
        attached_device(&plist(&output.stdout)?, image, uuid, disk_info)
    }

    fn apply(&self, action: MountAction) -> Result<bool> {
        let mut cmd = mount_command(action);
        let mut stdout = tempfile::tempfile()?;
        let mut stderr = tempfile::tempfile()?;
        cmd.stdin(Stdio::null())
            .stdout(stdout.try_clone()?)
            .stderr(stderr.try_clone()?);
        // Publish intent before spawning. Even a crash between spawn and PID
        // publication leaves a refusal marker, not permission to attach twice.
        save(
            &self.pending,
            &serde_json::to_value(Pending {
                pid: None,
                started: None,
            })?,
        )?;
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                fs::remove_file(&self.pending)?;
                return Err(error.into());
            }
        };
        let pending = Pending {
            pid: Some(child.id()),
            // If identity lookup fails, keep the PID conservatively pending
            // until it exits. Never issue another mount on uncertain evidence.
            started: process_start(child.id()).ok().flatten(),
        };
        save(&self.pending, &serde_json::to_value(pending)?)?;
        let Some(status) = child.wait_timeout(Duration::from_secs(60))? else {
            // hdiutil may still be checking the existing image. Leave it alone;
            // the next ordinary cycle observes this exact process first.
            return Ok(false);
        };
        fs::remove_file(&self.pending)?;
        if !status.success() {
            let mut out = String::new();
            let mut err = String::new();
            stdout.rewind()?;
            stderr.rewind()?;
            stdout.read_to_string(&mut out)?;
            stderr.read_to_string(&mut err)?;
            let stderr = err;
            let stdout = out;
            let detail = [stderr.trim(), stdout.trim(), "no diagnostic"]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default();
            return Err(format!("Storage mount command failed: {}", truncate(detail, 300)).into());
        }
        Ok(true)
    }
}

fn ensure_with(config: &Config, system: &impl MountSystem) -> Result<&'static str> {
    ensure_volume(
        &config.physical_ssd_uuid,
        Volume {
            image: &config.image,
            mount: &config.mount,
            uuid: &config.volume_uuid,
        },
        system,
    )
}

fn ensure_volume(
    physical_uuid: &str,
    volume: Volume<'_>,
    system: &impl MountSystem,
) -> Result<&'static str> {
    let physical = Path::new(settings().physical_ssd.as_str());
    if !system.mounted(physical)? {
        return Ok("waiting-for-ssd");
    }
    if !system.uuid(physical)?.eq_ignore_ascii_case(physical_uuid) {
        return Ok("wrong-ssd");
    }
    if !system.mounted(volume.mount)? {
        if system.operation_pending()? {
            return Ok("mount-in-progress");
        }
        if !system.mount_path_available(volume.mount)? {
            return Ok("mount-path-occupied");
        }
        if !system.image_exists_on(volume.image, physical)? {
            return Ok("archive-image-missing");
        }
        let action = match system.attached_device(volume.image, volume.uuid)? {
            Some(device) => MountAction::MountDevice {
                device,
                mount: volume.mount.to_owned(),
            },
            None => MountAction::Attach {
                image: volume.image.to_owned(),
                mount: volume.mount.to_owned(),
            },
        };
        if !system.apply(action)? {
            return Ok("mount-in-progress");
        }
        if !system.mounted(volume.mount)? {
            return Ok("mount-not-ready");
        }
    }
    if !system.uuid(volume.mount)?.eq_ignore_ascii_case(volume.uuid) {
        return Ok("wrong-archive-volume");
    }
    Ok("ready")
}

pub fn ensure_mount(config: &Config, root: &Path) -> Result<&'static str> {
    ensure_with(
        config,
        &Mac {
            pending: root.join("archive-mount-operation.json"),
        },
    )
}

pub fn ensure_build_mount(config: &Config, root: &Path) -> Result<&'static str> {
    let state = ensure_volume(
        &config.physical_ssd_uuid,
        Volume {
            image: Path::new(settings().build_image.as_str()),
            mount: Path::new(settings().build_mount.as_str()),
            uuid: settings().build_uuid.as_str(),
        },
        &Mac {
            pending: root.join("build-mount-operation.json"),
        },
    )?;
    Ok(match state {
        "archive-image-missing" => "build-image-missing",
        "wrong-archive-volume" => "wrong-build-volume",
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::{Cell, RefCell};

    #[test]
    fn mounted_volume_metadata_uses_only_a_passive_read_child() {
        let command = disk_info_command(Path::new("/Volumes/fixture"));
        assert_eq!(command.get_program(), "/usr/sbin/taskpolicy");
        assert_eq!(
            command
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "-a",
                "-d",
                "passive",
                "/usr/sbin/diskutil",
                "info",
                "-plist",
                "/Volumes/fixture"
            ]
        );
        let images = passive_command("/usr/bin/hdiutil", &["info", "-plist"]);
        assert_eq!(images.get_program(), "/usr/sbin/taskpolicy");
        assert_eq!(
            images.get_args().collect::<Vec<_>>(),
            ["-a", "-d", "passive", "/usr/bin/hdiutil", "info", "-plist"]
        );
    }

    #[test]
    fn mount_children_use_passive_io_without_changing_exact_targets() {
        for (action, expected) in [
            (
                MountAction::Attach {
                    image: "/Volumes/External SSD/existing.sparsebundle".into(),
                    mount: "/Volumes/Expected.noindex".into(),
                },
                vec![
                    "-a",
                    "-d",
                    "passive",
                    "/usr/bin/hdiutil",
                    "attach",
                    "-nobrowse",
                    "-noautoopen",
                    "-owners",
                    "on",
                    "-mountpoint",
                    "/Volumes/Expected.noindex",
                    "/Volumes/External SSD/existing.sparsebundle",
                ],
            ),
            (
                MountAction::MountDevice {
                    device: "/dev/disk99s1".into(),
                    mount: "/Volumes/Expected.noindex".into(),
                },
                vec![
                    "-a",
                    "-d",
                    "passive",
                    "/usr/sbin/diskutil",
                    "mount",
                    "nobrowse",
                    "-mountPoint",
                    "/Volumes/Expected.noindex",
                    "/dev/disk99s1",
                ],
            ),
        ] {
            let command = mount_command(action);
            assert_eq!(command.get_program(), "/usr/sbin/taskpolicy");
            assert_eq!(command.get_args().collect::<Vec<_>>(), expected);
        }
    }

    struct Fixture {
        ssd: Option<&'static str>,
        archive: &'static str,
        device: Option<PathBuf>,
        actions: RefCell<Vec<MountAction>>,
        mounted: Cell<bool>,
        available: bool,
        present: bool,
        pending: Cell<bool>,
        finish: bool,
    }

    impl MountSystem for Fixture {
        fn mounted(&self, path: &Path) -> Result<bool> {
            Ok(if path == Path::new(settings().physical_ssd.as_str()) {
                self.ssd.is_some()
            } else {
                self.mounted.get()
            })
        }
        fn uuid(&self, path: &Path) -> Result<String> {
            Ok(if path == Path::new(settings().physical_ssd.as_str()) {
                self.ssd.unwrap_or_default()
            } else {
                self.archive
            }
            .into())
        }
        fn image_exists_on(&self, _: &Path, _: &Path) -> Result<bool> {
            Ok(self.present)
        }
        fn mount_path_available(&self, _: &Path) -> Result<bool> {
            Ok(self.available)
        }
        fn operation_pending(&self) -> Result<bool> {
            Ok(self.pending.get())
        }
        fn attached_device(&self, _: &Path, _: &str) -> Result<Option<PathBuf>> {
            Ok(self.device.clone())
        }
        fn apply(&self, action: MountAction) -> Result<bool> {
            self.actions.borrow_mut().push(action);
            self.mounted.set(self.finish);
            self.pending.set(!self.finish);
            Ok(self.finish)
        }
    }

    fn config() -> Config {
        Config {
            physical_ssd_uuid: "ssd".into(),
            image: "/Volumes/External SSD/test.sparsebundle".into(),
            mount: "/Volumes/Test".into(),
            volume_uuid: "archive".into(),
            archive_directory: "/Volumes/Test/history".into(),
        }
    }

    fn fixture() -> Fixture {
        Fixture {
            ssd: Some("SSD"),
            archive: "archive",
            device: None,
            actions: RefCell::new(vec![]),
            mounted: Cell::new(false),
            available: true,
            present: true,
            pending: Cell::new(false),
            finish: true,
        }
    }

    #[test]
    fn missing_or_wrong_ssd_cannot_attach_anything() -> Result<()> {
        for (ssd, result) in [(None, "waiting-for-ssd"), (Some("other"), "wrong-ssd")] {
            let system = Fixture { ssd, ..fixture() };
            assert_eq!(ensure_with(&config(), &system)?, result);
            assert!(system.actions.borrow().is_empty());
        }
        Ok(())
    }

    #[test]
    fn reattach_uses_existing_device_or_image_and_checks_mounted_uuid() -> Result<()> {
        let cfg = config();
        let mut system = fixture();
        assert_eq!(ensure_with(&cfg, &system)?, "ready");
        assert_eq!(
            system.actions.borrow().as_slice(),
            &[MountAction::Attach {
                image: cfg.image.clone(),
                mount: cfg.mount.clone()
            }]
        );
        system.actions.borrow_mut().clear();
        system.mounted.set(false);
        system.device = Some("/dev/disk9s1".into());
        system.archive = "wrong";
        assert_eq!(ensure_with(&cfg, &system)?, "wrong-archive-volume");
        assert_eq!(
            system.actions.borrow().as_slice(),
            &[MountAction::MountDevice {
                device: "/dev/disk9s1".into(),
                mount: cfg.mount.clone()
            }]
        );
        Ok(())
    }

    #[test]
    fn healthy_or_wrong_mounted_volumes_are_left_alone() -> Result<()> {
        for (uuid, expected) in [("archive", "ready"), ("other", "wrong-archive-volume")] {
            let system = Fixture {
                archive: uuid,
                mounted: Cell::new(true),
                present: false,
                ..fixture()
            };
            assert_eq!(ensure_with(&config(), &system)?, expected);
            assert!(system.actions.borrow().is_empty());
        }
        Ok(())
    }

    #[test]
    fn absent_image_and_occupied_mountpoint_cannot_create_fallbacks() -> Result<()> {
        for (present, available, expected) in [
            (false, true, "archive-image-missing"),
            (true, false, "mount-path-occupied"),
        ] {
            let system = Fixture {
                present,
                available,
                ..fixture()
            };
            assert_eq!(ensure_with(&config(), &system)?, expected);
            assert!(system.actions.borrow().is_empty());
        }
        Ok(())
    }

    #[test]
    fn slow_operation_is_observed_without_duplicate_attach() -> Result<()> {
        let system = Fixture {
            finish: false,
            ..fixture()
        };
        assert_eq!(ensure_with(&config(), &system)?, "mount-in-progress");
        assert_eq!(ensure_with(&config(), &system)?, "mount-in-progress");
        assert_eq!(system.actions.borrow().len(), 1);
        system.mounted.set(true);
        assert_eq!(ensure_with(&config(), &system)?, "ready");
        assert_eq!(system.actions.borrow().len(), 1);
        Ok(())
    }

    #[test]
    fn build_image_uses_same_guards_and_exact_mount_identity() -> Result<()> {
        let system = Fixture {
            archive: settings().build_uuid.as_str(),
            ..fixture()
        };
        assert_eq!(
            ensure_volume(
                "ssd",
                Volume {
                    image: Path::new(settings().build_image.as_str()),
                    mount: Path::new(settings().build_mount.as_str()),
                    uuid: settings().build_uuid.as_str()
                },
                &system
            )?,
            "ready"
        );
        assert_eq!(
            system.actions.borrow().as_slice(),
            &[MountAction::Attach {
                image: settings().build_image.as_str().into(),
                mount: settings().build_mount.as_str().into()
            }]
        );
        Ok(())
    }

    #[test]
    fn pending_receipt_preserves_live_and_uncertain_operations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pending.json");
        save(
            &path,
            &serde_json::json!({"pid": 123, "started": "original"}),
        )?;
        assert!(pending_with(&path, |_| Ok(Some("original".into())))?);
        assert!(path.exists());
        assert!(pending_with(&path, |_| Err("unavailable".into())).is_err());
        assert!(path.exists());
        assert!(!pending_with(&path, |_| Ok(Some("reused".into())))?);
        assert!(!path.exists());
        save(&path, &serde_json::json!({"pid": 123, "started": null}))?;
        assert!(pending_with(&path, |_| Ok(Some("unknown-start".into())))?);
        assert!(!pending_with(&path, |_| Ok(None))?);
        save(&path, &serde_json::json!({"pid": null, "started": null}))?;
        assert!(pending_with(&path, |_| Ok(None)).is_err());
        assert!(path.exists());
        Ok(())
    }

    #[test]
    fn existing_image_with_wrong_uuid_or_mount_is_never_remounted() -> Result<()> {
        let cfg = config();
        let info = json!({"images": [{"image-path": cfg.image, "system-entities": [{"dev-entry": "/dev/disk9s1"}]}]});
        assert!(
            attached_device(&info, &cfg.image, "archive", |_| Ok(
                json!({"VolumeUUID": "wrong"})
            ))
            .is_err()
        );
        assert!(
            attached_device(&info, &cfg.image, "archive", |_| Ok(
                json!({"VolumeUUID": "archive", "MountPoint": "/Volumes/Other"})
            ))
            .is_err()
        );
        assert_eq!(
            attached_device(&info, &cfg.image, "archive", |_| Ok(
                json!({"VolumeUUID": "archive"})
            ))?,
            Some("/dev/disk9s1".into())
        );
        Ok(())
    }
}
