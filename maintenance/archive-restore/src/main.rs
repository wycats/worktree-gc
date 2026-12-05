#[path = "../../deployment.rs"]
mod deployment;
use crate::deployment::settings;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, Metadata};
use std::io::{self, BufRead, BufReader, Read, Seek};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::{Builder, NamedTempFile};

mod capture_db;
mod metadata;
mod provenance;

#[cfg(test)]
mod metadata_tests;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// Use Homebrew's standard prefix for this macOS architecture, never a caller's PATH.
#[cfg(target_arch = "aarch64")]
const ZSTD: &str = "/opt/homebrew/bin/zstd";
#[cfg(not(target_arch = "aarch64"))]
const ZSTD: &str = "/usr/local/bin/zstd";

#[derive(Deserialize)]
struct Plan {
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    id: String,
    root: PathBuf,
    members: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Proof {
    id: String,
    archive_sha256: String,
    source_stamp: String,
    entries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restored_sample_entries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restoration: Option<Restoration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ExtractionMetadata {
    AppleDouble,
    Pax,
}

impl ExtractionMetadata {
    fn verification_command(command: &str) -> Option<Self> {
        match command {
            "verify" => Some(Self::AppleDouble),
            "verify-pax" => Some(Self::Pax),
            _ => None,
        }
    }

    fn tar_option(self) -> &'static str {
        match self {
            Self::AppleDouble => "--mac-metadata",
            Self::Pax => "--no-mac-metadata",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Restoration {
    version: u32,
    metadata: ExtractionMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provenance: Option<provenance::Policy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provenance_report: Option<provenance::ReportReference>,
}

impl Proof {
    fn require_retirement_contract(&self) -> Result<()> {
        if self.restoration.is_none() {
            return Err("Legacy archive proof: reverify with this helper before retirement, or use the archive's bundled legacy helper under its original approval".into());
        }
        self.extraction_metadata()?;
        Ok(())
    }

    fn extraction_metadata(&self) -> Result<ExtractionMetadata> {
        let Some(contract) = &self.restoration else {
            // Historical packages retain the extraction semantics they verified.
            return Ok(ExtractionMetadata::AppleDouble);
        };
        match (
            contract.version,
            contract.provenance,
            contract.provenance_report.as_ref(),
        ) {
            (1, None, None) => (),
            (2, Some(provenance::Policy::ReportChangedOrAdded), Some(report))
                if self.restored_sample_entries.is_none() =>
            {
                report.validate_shape(&self.id)?
            }
            _ => return Err("Unsupported or incomplete archive restoration contract".into()),
        }
        if contract.metadata == ExtractionMetadata::Pax && self.restored_sample_entries.is_some() {
            return Err("PAX metadata restoration requires a full restore proof".into());
        }
        Ok(contract.metadata)
    }

    fn validate_provenance_report(&self, dir: &Path) -> Result<()> {
        self.extraction_metadata()?;
        if let Some(report) = self
            .restoration
            .as_ref()
            .and_then(|r| r.provenance_report.as_ref())
        {
            report.validate_file(dir, &self.id)?;
        }
        Ok(())
    }
}

fn require_volume(dir: &Path) -> Result<()> {
    for (mount, uuid) in [
        (
            settings().physical_ssd.as_str(),
            settings().physical_uuid.as_str(),
        ),
        (
            settings().archive_mount.as_str(),
            settings().archive_uuid.as_str(),
        ),
    ] {
        let info = Command::new("/usr/sbin/diskutil")
            .args(["info", mount])
            .output()?;
        let text = String::from_utf8(info.stdout)?;
        let value = |field: &str| {
            text.lines()
                .filter_map(|line| line.trim().split_once(':'))
                .find(|(key, _)| *key == field)
                .map(|(_, value)| value.trim())
        };
        if !info.status.success()
            || !value("Volume UUID").is_some_and(|value| value.eq_ignore_ascii_case(uuid))
            || value("Mount Point") != Some(mount)
        {
            return Err(format!("Expected SSD volume is unavailable at {mount}").into());
        }
    }
    if dir.canonicalize()?.parent() != Some(Path::new(settings().archive_mount.as_str())) {
        return Err("Use a batch directory on the history SSD volume".into());
    }
    Ok(())
}

fn read_plan(dir: &Path) -> Result<Plan> {
    let plan: Plan = serde_json::from_reader(File::open(dir.join("manifest.json"))?)?;
    for (i, group) in plan.groups.iter().enumerate() {
        if group.id.is_empty()
            || !group
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || plan.groups[..i].iter().any(|other| other.id == group.id)
            || !group.root.starts_with(settings().allowed_home.as_str())
            || group.root.canonicalize()? != group.root
            || group.members.is_empty()
        {
            return Err("Invalid archive group".into());
        }
        for (i, member) in group.members.iter().enumerate() {
            if member.as_os_str().is_empty()
                || !member
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                || group.members[..i]
                    .iter()
                    .any(|other| member.starts_with(other) || other.starts_with(member))
            {
                return Err(format!("Invalid or overlapping member: {}", member.display()).into());
            }
            let target = group.root.join(member);
            let parent = target.parent().ok_or("Missing member parent")?;
            if parent.canonicalize()? != parent {
                return Err(format!("Unexpected member parent: {}", parent.display()).into());
            }
        }
    }
    Ok(plan)
}

fn archive(dir: &Path, group: &Group) -> PathBuf {
    dir.join(format!("{}.tar.zst", group.id))
}

fn archive_stream(group: &Group) -> Command {
    let mut tar = Command::new("/usr/bin/tar");
    tar.args([
        "-c",
        "--format",
        "pax",
        "--acls",
        "--xattrs",
        "--mac-metadata",
        "--fflags",
        "-f",
        "-",
        "-C",
    ])
    .arg(&group.root)
    .arg("--")
    .args(&group.members)
    .stdout(Stdio::piped());
    tar
}

fn create_all(dir: &Path, plan: &Plan) -> Result<()> {
    for group in &plan.groups {
        let destination = archive(dir, group);
        if fs::symlink_metadata(&destination).is_ok() {
            return Err(format!("Archive already exists: {}", destination.display()).into());
        }
        let temporary = NamedTempFile::new_in(dir)?;
        let output = temporary.as_file().try_clone()?;
        let mut tar = archive_stream(group).spawn()?;
        let input = tar.stdout.take().expect("tar stdout is piped");
        let compressed = Command::new(ZSTD)
            .args(["-3", "-T1", "-q", "-c"])
            .stdin(input)
            .stdout(output)
            .status();
        let tar_status = tar.wait()?;
        if !compressed?.success() || !tar_status.success() {
            return Err(format!("Archive creation failed for {}", group.id).into());
        }
        temporary.as_file().sync_all()?;
        temporary.persist_noclobber(destination)?;
        println!("Created archive for {}", group.id);
    }
    Ok(())
}

fn checksum(path: &Path) -> Result<String> {
    checksum_from(File::open(path)?)
}

fn checksum_from(file: impl Read) -> Result<String> {
    let mut sha = Sha256::new();
    io::copy(&mut BufReader::with_capacity(1024 * 1024, file), &mut sha)?;
    Ok(format!("{:x}", sha.finalize()))
}

fn publish_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let temporary = NamedTempFile::new_in(path.parent().ok_or("Missing receipt directory")?)?;
    serde_json::to_writer_pretty(temporary.as_file(), value)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

#[cfg(test)]
fn extract(archive: &Path, into: &Path) -> Result<()> {
    extract_with_metadata(archive, into, ExtractionMetadata::AppleDouble)
}

fn extract_with_metadata(archive: &Path, into: &Path, metadata: ExtractionMetadata) -> Result<()> {
    // Non-root tar otherwise discards saved owner/group IDs even with -p.
    // Match the numeric identities checked by restore verification; if these
    // cannot be restored with current permissions, extraction must fail.
    let rc = Command::new("/usr/bin/tar")
        .args([
            "-x",
            "-p",
            "--same-owner",
            "--numeric-owner",
            "--acls",
            "--xattrs",
            metadata.tar_option(),
            "--fflags",
            "-f",
        ])
        .arg(archive)
        .arg("-C")
        .arg(into)
        .status()?;
    if !rc.success() {
        return Err(format!("Restore extraction failed for {}", archive.display()).into());
    }
    Ok(())
}

fn children(path: &Path) -> io::Result<Vec<PathBuf>> {
    let mut entries: Vec<_> = fs::read_dir(path)?
        .map(|entry| entry.map(|e| e.file_name().into()))
        .collect::<io::Result<_>>()?;
    entries.sort();
    Ok(entries)
}

fn compare_bytes(a: &Path, b: &Path, mut size: u64) -> Result<bool> {
    let mut a = File::open(a)?;
    let mut b = File::open(b)?;
    let (mut left, mut right) = ([0u8; 64 * 1024], [0u8; 64 * 1024]);
    while size != 0 {
        let n = size.min(left.len() as u64) as usize;
        a.read_exact(&mut left[..n])?;
        b.read_exact(&mut right[..n])?;
        if left[..n] != right[..n] {
            return Ok(false);
        }
        size -= n as u64;
    }
    Ok(true)
}

type Inode = (u64, u64);
#[derive(Default)]
struct Check<'a> {
    sha: Sha256,
    entries: u64,
    restored_links: HashMap<Inode, Inode>,
    source_links: HashMap<Inode, Inode>,
    provenance_policy: provenance::Policy,
    provenance_report: Option<&'a mut provenance::ReportWriter>,
}

impl Check<'_> {
    fn visit(
        &mut self,
        path: &Path,
        other: Option<&Path>,
        relative: &Path,
        top: bool,
    ) -> Result<()> {
        let a = fs::symlink_metadata(path)?;
        let metadata = metadata::PreservedMetadata::read(path, &a)?;
        self.entries += 1;
        self.stamp(relative, &a, top);
        // Renaming a top-level member into retirement quarantine via renamex_np can
        // mutate both ctime and macOS's kernel-assigned com.apple.provenance xattr.
        // Restore verification still compares com.apple.provenance on top-level
        // members via metadata.compare(...); source stamps exclude it on top-level
        // members only, matching ctime.
        metadata.stamp(&mut self.sha, !top);
        let a_kind = a.mode() & libc::S_IFMT as u32;
        if let Some(target) = other {
            let b = fs::symlink_metadata(target)?;
            let fail = |what: &str| format!("{what} mismatch at {}", path.display());
            if a.mode() != b.mode() || a.uid() != b.uid() || a.gid() != b.gid() {
                return Err(fail("Permissions, file type or ownership").into());
            }
            if (a.mtime(), a.mtime_nsec()) != (b.mtime(), b.mtime_nsec()) {
                return Err(fail("Modification time").into());
            }
            if let Some(difference) = metadata
                .compare(
                    &metadata::PreservedMetadata::read(target, &b)?,
                    self.provenance_policy,
                )
                .map_err(|field| fail(&field))?
            {
                self.provenance_report
                    .as_mut()
                    .ok_or("Missing provenance report writer")?
                    .record(relative, difference)?;
            }
            if a.is_file() {
                if a.len() != b.len() || !compare_bytes(path, target, a.len())? {
                    return Err(fail("File content").into());
                }
                let source = (a.dev(), a.ino());
                let restored = (b.dev(), b.ino());
                if (a.nlink() > 1 || b.nlink() > 1)
                    && (*self.restored_links.entry(source).or_insert(restored) != restored
                        || *self.source_links.entry(restored).or_insert(source) != source)
                {
                    return Err(fail("Hard link").into());
                }
            } else if a.file_type().is_symlink() && fs::read_link(path)? != fs::read_link(target)? {
                return Err(fail("Symbolic link").into());
            }
        }
        if a.is_dir() {
            let names = children(path)?;
            if let Some(there) = other
                && names != children(there)?
            {
                return Err(format!("Directory entries differ at {}", path.display()).into());
            }
            for name in names {
                let there = other.map(|p| p.join(&name));
                self.visit(
                    &path.join(&name),
                    there.as_deref(),
                    &relative.join(&name),
                    false,
                )?;
            }
        } else if a.file_type().is_symlink() {
            self.sha.update(fs::read_link(path)?.as_os_str().as_bytes());
        } else if !a.is_file() && a_kind != libc::S_IFIFO as u32 {
            return Err(format!("Unsupported file type at {}", path.display()).into());
        }
        Ok(())
    }

    fn stamp(&mut self, relative: &Path, m: &Metadata, top: bool) {
        let bytes = relative.as_os_str().as_bytes();
        self.sha.update(bytes.len().to_le_bytes());
        self.sha.update(bytes);
        for value in [
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime() as u64,
            m.mtime_nsec() as u64,
            u64::from(m.mode()),
            u64::from(m.uid()),
            u64::from(m.gid()),
        ] {
            self.sha.update(value.to_le_bytes());
        }
        if !top {
            self.sha.update(m.ctime().to_le_bytes());
            self.sha.update(m.ctime_nsec().to_le_bytes());
        }
    }

    fn finish(self) -> (String, u64) {
        (format!("{:x}", self.sha.finalize()), self.entries)
    }
}

fn check_group(group: &Group, source: &Path, restored: Option<&Path>) -> Result<(String, u64)> {
    check_group_with_provenance(group, source, restored, provenance::Policy::Strict, None)
}

fn check_group_with_provenance(
    group: &Group,
    source: &Path,
    restored: Option<&Path>,
    policy: provenance::Policy,
    report: Option<&mut provenance::ReportWriter>,
) -> Result<(String, u64)> {
    let mut check = Check {
        provenance_policy: policy,
        provenance_report: report,
        ..Check::default()
    };
    check.sha.update(b"archive-restore-source-metadata-v3\0");
    for member in &group.members {
        let other = restored.map(|r| r.join(member));
        check.visit(&source.join(member), other.as_deref(), member, true)?;
    }
    Ok(check.finish())
}

fn make_disposable_tree_removable(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    metadata::clear_disposable_flags(path, &meta)?;
    if !meta.is_dir() {
        return Ok(());
    }
    if meta.mode() & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(meta.mode() | 0o700))?;
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        make_disposable_tree_removable(&entry.path())?;
    }
    Ok(())
}

fn no_handles(paths: &[PathBuf]) -> Result<()> {
    let output = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-w", "-Fn"])
        .output()?;
    if !output.status.success() {
        return Err("Unable to check for open files".into());
    }
    for line in output.stdout.split(|&c| c == b'\n') {
        if let Some(raw) = line.strip_prefix(b"n/") {
            let raw = std::ffi::OsStr::from_bytes(raw);
            let path = Path::new("/").join(raw);
            if paths.iter().any(|root| path.starts_with(root)) {
                return Err(format!("Open handle under {}", path.display()).into());
            }
        }
    }
    Ok(())
}

fn rename_exclusive(source: &Path, target: &Path) -> Result<()> {
    let from = CString::new(source.as_os_str().as_bytes())?;
    let to = CString::new(target.as_os_str().as_bytes())?;
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if rc != 0 {
        return Err(format!(
            "Cannot move {} to {}: {}",
            source.display(),
            target.display(),
            io::Error::last_os_error()
        )
        .into());
    }
    Ok(())
}

fn retire_group(dir: &Path, group: &Group, proof: &Proof) -> Result<()> {
    let paths: Vec<_> = group.members.iter().map(|p| group.root.join(p)).collect();
    no_handles(&paths)?;
    let quarantine = Builder::new()
        .prefix(".archive-retirement-")
        .tempdir_in(&group.root)?
        .keep();
    let mut moved = Vec::new();
    let removal = (|| -> Result<()> {
        for member in &group.members {
            let target = quarantine.join(member);
            fs::create_dir_all(target.parent().ok_or("Missing staging directory")?)?;
            rename_exclusive(&group.root.join(member), &target)?;
            moved.push(member);
        }
        no_handles(std::slice::from_ref(&quarantine))?;
        let (stamp, entries) = check_group(group, &quarantine, None)?;
        if stamp != proof.source_stamp || entries != proof.entries {
            return Err("Source changed since restore verification".into());
        }
        require_volume(dir)?;
        if !archive(dir, group).is_file() {
            return Err("Verified archive disappeared before removal".into());
        }
        Ok(())
    })();
    if let Err(error) = removal {
        for member in moved.into_iter().rev() {
            rename_exclusive(&quarantine.join(member), &group.root.join(member)).map_err(|e| {
                format!(
                    "{error}; automatic rollback stopped: {e}. See {}",
                    quarantine.display()
                )
            })?;
        }
        fs::remove_dir_all(&quarantine)?;
        return Err(error);
    }
    make_disposable_tree_removable(&quarantine)?;
    fs::remove_dir_all(&quarantine)?;
    Ok(())
}

#[cfg(test)]
fn verify_all(dir: &Path, plan: &Plan, scratch: &Path) -> Result<()> {
    verify_all_with_metadata(dir, plan, scratch, ExtractionMetadata::AppleDouble)
}

fn verify_all_with_metadata(
    dir: &Path,
    plan: &Plan,
    scratch: &Path,
    metadata: ExtractionMetadata,
) -> Result<()> {
    verify_all_with_policy(dir, plan, scratch, metadata, provenance::Policy::Strict)
}

fn verify_all_with_policy(
    dir: &Path,
    plan: &Plan,
    scratch: &Path,
    metadata: ExtractionMetadata,
    provenance_policy: provenance::Policy,
) -> Result<()> {
    let mut proofs = Vec::new();
    for group in &plan.groups {
        let archive = archive(dir, group);
        File::open(&archive)?.sync_all()?;
        let archive_sha256 = checksum(&archive)?;
        println!("Rehearsing restore for {}", group.id);
        let extracted = Builder::new()
            .prefix(".archive-restore-check-")
            .tempdir_in(scratch)?;
        let mut provenance_report = if provenance_policy == provenance::Policy::ReportChangedOrAdded
        {
            Some(provenance::ReportWriter::new(dir)?)
        } else {
            None
        };
        let verification =
            extract_with_metadata(&archive, extracted.path(), metadata).and_then(|()| {
                check_group_with_provenance(
                    group,
                    &group.root,
                    Some(extracted.path()),
                    provenance_policy,
                    provenance_report.as_mut(),
                )
            });
        make_disposable_tree_removable(extracted.path())?;
        extracted.close()?;
        let (source_stamp, entries) = verification?;
        let report = provenance_report
            .map(|writer| writer.finish(dir, &group.id))
            .transpose()?;
        proofs.push(Proof {
            id: group.id.clone(),
            archive_sha256,
            source_stamp,
            entries,
            restored_sample_entries: None,
            restoration: Some(Restoration {
                version: if provenance_policy == provenance::Policy::Strict {
                    1
                } else {
                    2
                },
                metadata,
                provenance: (provenance_policy != provenance::Policy::Strict)
                    .then_some(provenance_policy),
                provenance_report: report,
            }),
        });
        println!("{}: {entries} restored entries verified", group.id);
    }
    publish_json(&dir.join("verified.json"), &proofs)
}

fn equal_streams(mut left: impl BufRead, mut right: impl BufRead) -> io::Result<bool> {
    loop {
        let a = left.fill_buf()?;
        let b = right.fill_buf()?;
        if a.is_empty() || b.is_empty() {
            return Ok(a.is_empty() && b.is_empty());
        }
        let n = a.len().min(b.len());
        if a[..n] != b[..n] {
            return Ok(false);
        }
        left.consume(n);
        right.consume(n);
    }
}

fn verify_stream_group(
    dir: &Path,
    group: &Group,
    restored: &Path,
    samples: &[PathBuf],
) -> Result<Proof> {
    if samples.is_empty()
        || samples
            .iter()
            .enumerate()
            .any(|(i, sample)| !group.members.contains(sample) || samples[..i].contains(sample))
    {
        return Err("Choose one or more distinct, fully extracted manifest members".into());
    }
    let (source_stamp, entries) = check_group(group, &group.root, None)?;
    let mut file = File::open(archive(dir, group))?;
    file.sync_all()?;
    let archive_sha256 = checksum_from(&file)?;
    file.rewind()?;
    let mut cold = Command::new(ZSTD)
        .args(["-dc"])
        .stdin(file)
        .stdout(Stdio::piped())
        .spawn()?;
    let mut fresh = match archive_stream(group).spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = cold.kill();
            cold.wait()?;
            return Err(error.into());
        }
    };
    let matched = equal_streams(
        BufReader::new(fresh.stdout.take().expect("tar stdout is piped")),
        BufReader::new(cold.stdout.take().expect("zstd stdout is piped")),
    );
    let fresh_status = fresh.wait();
    let cold_status = cold.wait();
    if !matched? || !fresh_status?.success() || !cold_status?.success() {
        return Err("Fresh tar stream differs from the stored archive".into());
    }
    let sample = Group {
        id: group.id.clone(),
        root: group.root.clone(),
        members: samples.to_vec(),
    };
    let (_, restored_sample_entries) = check_group(&sample, &group.root, Some(restored))?;
    if check_group(group, &group.root, None)? != (source_stamp.clone(), entries) {
        return Err("Originals changed during stream verification".into());
    }
    Ok(Proof {
        id: group.id.clone(),
        archive_sha256,
        source_stamp,
        entries,
        restored_sample_entries: Some(restored_sample_entries),
        restoration: Some(Restoration {
            version: 1,
            metadata: ExtractionMetadata::AppleDouble,
            provenance: None,
            provenance_report: None,
        }),
    })
}

fn verify_stream(dir: &Path, plan: &Plan, restored: &Path, samples: &[PathBuf]) -> Result<()> {
    let [group] = plan.groups.as_slice() else {
        return Err("Stream verification requires a single archive group".into());
    };
    let restored = restored.canonicalize()?;
    if restored.parent() != Some(dir.canonicalize()?.as_path())
        || !restored
            .file_name()
            .is_some_and(|name| name.as_bytes().starts_with(b".archive-restore-check-"))
    {
        return Err("Use this batch's restore rehearsal directory".into());
    }
    let proof = verify_stream_group(dir, group, &restored, samples)?;
    publish_json(&dir.join("verified.json"), &[&proof])?;
    println!(
        "{}: all {} entries verified by matching the whole archive stream; {} restored entries compared",
        proof.id,
        proof.entries,
        proof.restored_sample_entries.unwrap_or_default()
    );
    Ok(())
}

fn retire_all(dir: &Path, plan: &Plan) -> Result<()> {
    let proofs: Vec<Proof> = serde_json::from_reader(File::open(dir.join("verified.json"))?)?;
    if proofs.len() != plan.groups.len() {
        return Err("This batch has not been fully verified".into());
    }
    for (group, proof) in plan.groups.iter().zip(&proofs) {
        proof.require_retirement_contract()?;
        if group.id != proof.id || checksum(&archive(dir, group))? != proof.archive_sha256 {
            return Err(format!("Archive identity check failed for {}", group.id).into());
        }
        proof.validate_provenance_report(dir)?;
        if check_group(group, &group.root, None)? != (proof.source_stamp.clone(), proof.entries) {
            return Err(format!("Originals changed for {}", group.id).into());
        }
    }
    let mut retired = Vec::new();
    for (group, proof) in plan.groups.iter().zip(&proofs) {
        require_volume(dir)?;
        retire_group(dir, group, proof)?;
        retired.push(&group.id);
        publish_json(&dir.join("retired.json"), &retired)?;
        println!("{}: verified originals removed", group.id);
    }
    Ok(())
}

fn restore_group(dir: &Path, plan: &Plan, id: &str) -> Result<()> {
    let group = plan
        .groups
        .iter()
        .find(|g| g.id == id)
        .ok_or("Unknown group")?;
    let proofs: Vec<Proof> = serde_json::from_reader(File::open(dir.join("verified.json"))?)?;
    let proof = proofs
        .iter()
        .find(|p| p.id == id)
        .ok_or("Group lacks a verified archive")?;
    let metadata = proof.extraction_metadata()?;
    proof.validate_provenance_report(dir)?;
    let archive = archive(dir, group);
    if checksum(&archive)? != proof.archive_sha256 {
        return Err("Archive checksum changed".into());
    }
    for member in &group.members {
        let path = group.root.join(member);
        if fs::symlink_metadata(&path).is_ok() {
            return Err(format!("Restore would overwrite {}", path.display()).into());
        }
        let parent = path.parent().ok_or("Missing restore parent")?;
        if parent.canonicalize()? != parent {
            return Err(format!("Unexpected restore parent: {}", parent.display()).into());
        }
    }
    let scratch = Builder::new()
        .prefix(".archive-restore-")
        .tempdir_in(&group.root)?;
    extract_with_metadata(&archive, scratch.path(), metadata)?;
    let mut moved = Vec::new();
    for member in &group.members {
        if let Err(error) = rename_exclusive(&scratch.path().join(member), &group.root.join(member))
        {
            for path in moved.into_iter().rev() {
                rename_exclusive(&group.root.join(path), &scratch.path().join(path))?;
            }
            return Err(error);
        }
        moved.push(member);
    }
    println!("Restored {}", group.id);
    Ok(())
}

fn main() -> Result<()> {
    deployment::initialize()?;
    if std::env::args().skip(1).eq(["check-deployment"]) {
        println!("Deployment configuration is valid; no archive operation performed.");
        return Ok(());
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    const USAGE: &str = "Usage: archive-restore create|verify|verify-pax|retire|restore|restore-db BATCH [SCRATCH or ID]; full verify/verify-pax may append --report-provenance; or verify-stream BATCH REHEARSAL MEMBER...";
    let [command, dir, rest @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let dir = Path::new(dir);
    require_volume(dir)?;
    if command == "restore-db" {
        let [id] = rest else {
            return Err("Usage: archive-restore restore-db BATCH ID".into());
        };
        return capture_db::restore(dir, id.to_str().ok_or("Invalid database ID")?);
    }
    let plan = read_plan(dir)?;
    if let (Some(metadata), [scratch]) = (
        command
            .to_str()
            .and_then(ExtractionMetadata::verification_command),
        rest,
    ) {
        return verify_all_with_metadata(dir, &plan, Path::new(scratch), metadata);
    }
    if let (Some(metadata), [scratch, flag]) = (
        command
            .to_str()
            .and_then(ExtractionMetadata::verification_command),
        rest,
    ) && flag == "--report-provenance"
    {
        return verify_all_with_policy(
            dir,
            &plan,
            Path::new(scratch),
            metadata,
            provenance::Policy::ReportChangedOrAdded,
        );
    }
    match (command.to_str(), rest) {
        (Some("create"), []) => create_all(dir, &plan),
        (Some("verify-stream"), [restored, samples @ ..]) => {
            let samples: Vec<_> = samples.iter().map(PathBuf::from).collect();
            verify_stream(dir, &plan, Path::new(restored), &samples)
        }
        (Some("retire"), []) => retire_all(dir, &plan),
        (Some("restore"), [id]) => {
            restore_group(dir, &plan, id.to_str().ok_or("Invalid group ID")?)
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction_preserves_secondary_group_ownership() -> Result<()> {
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if count < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut groups = vec![0; count as usize];
        if unsafe { libc::getgroups(count, groups.as_mut_ptr()) } != count {
            return Err("Unable to read supplementary groups".into());
        }
        let primary = unsafe { libc::getegid() };
        let secondary = groups
            .iter()
            .copied()
            .find(|&gid| gid == 80 && gid != primary)
            .or_else(|| groups.iter().copied().find(|&gid| gid != primary))
            .ok_or("Ownership regression requires a supplementary group")?;
        let uid = unsafe { libc::geteuid() };
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let source = base.join("source");
        let restored = base.join("restored");
        fs::create_dir_all(source.join("payload"))?;
        fs::create_dir(&restored)?;
        fs::write(source.join("payload/secondary"), "secondary group bytes")?;
        fs::write(source.join("payload/primary"), "primary group bytes")?;
        fs::hard_link(
            source.join("payload/secondary"),
            source.join("payload/hardlink"),
        )?;
        std::os::unix::fs::symlink("secondary", source.join("payload/symlink"))?;
        for member in ["payload", "payload/secondary", "payload/symlink"] {
            let path = CString::new(source.join(member).as_os_str().as_bytes())?;
            if unsafe { libc::lchown(path.as_ptr(), uid, secondary) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            assert_eq!(fs::symlink_metadata(source.join(member))?.gid(), secondary);
        }
        fs::set_permissions(source.join("payload"), fs::Permissions::from_mode(0o750))?;
        fs::set_permissions(
            source.join("payload/secondary"),
            fs::Permissions::from_mode(0o640),
        )?;
        assert_eq!(fs::metadata(source.join("payload/primary"))?.gid(), primary);
        assert_eq!(fs::metadata(&restored)?.gid(), primary);
        let plan = Plan {
            groups: vec![Group {
                id: "secondary-group".into(),
                root: source.clone(),
                members: vec!["payload".into()],
            }],
        };
        create_all(&base, &plan)?;
        extract(&archive(&base, &plan.groups[0]), &restored)?;
        eprintln!(
            "Extracted directory group: source={}, restored={}, primary={primary}",
            fs::metadata(source.join("payload"))?.gid(),
            fs::metadata(restored.join("payload"))?.gid()
        );
        assert_eq!(check_group(&plan.groups[0], &source, Some(&restored))?.1, 5);
        assert_eq!(fs::metadata(restored.join("payload"))?.gid(), secondary);
        assert_eq!(
            fs::metadata(restored.join("payload/primary"))?.gid(),
            primary
        );
        // The verifier must still reject a changed group after a successful extraction.
        let path = CString::new(restored.join("payload/secondary").as_os_str().as_bytes())?;
        if unsafe { libc::lchown(path.as_ptr(), uid, primary) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        assert!(check_group(&plan.groups[0], &source, Some(&restored)).is_err());
        eprintln!(
            "Ownership round trip verified: uid={uid}, primary={primary}, secondary={secondary}"
        );
        Ok(())
    }

    #[test]
    fn verification_detects_changed_contents_and_preserves_hardlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let a = base.join("source");
        let b = base.join("restore");
        fs::create_dir_all(a.join("payload"))?;
        fs::create_dir(&b)?;
        fs::write(a.join("payload/one"), "matching content")?;
        fs::hard_link(a.join("payload/one"), a.join("payload/two"))?;
        std::os::unix::fs::symlink("one", a.join("payload/link"))?;
        fs::create_dir(a.join("payload/read-only"))?;
        fs::write(a.join("payload/read-only/evidence"), "retained")?;
        fs::set_permissions(
            a.join("payload/read-only"),
            fs::Permissions::from_mode(0o500),
        )?;
        let group = Group {
            id: "sample".into(),
            root: a.clone(),
            members: vec!["payload".into()],
        };
        let plan = Plan {
            groups: vec![group],
        };
        create_all(&base, &plan)?;
        verify_all(&base, &plan, &base)?;
        extract(&archive(&base, &plan.groups[0]), &b)?;
        assert_eq!(check_group(&plan.groups[0], &a, Some(&b))?.1, 6);
        assert!(equal_streams(
            BufReader::with_capacity(3, &b"matching content"[..]),
            BufReader::with_capacity(5, &b"matching content"[..]),
        )?);
        fs::write(a.join("payload/one"), "different bytes!")?;
        assert!(verify_stream_group(&base, &plan.groups[0], &b, &["payload".into()]).is_err());
        fs::write(a.join("payload/one"), "matching content")?;
        fs::write(b.join("payload/one"), "different bytes!")?;
        assert!(check_group(&plan.groups[0], &a, Some(&b)).is_err());
        assert!(restore_group(&base, &plan, "sample").is_err());
        make_disposable_tree_removable(&a.join("payload"))?;
        fs::remove_dir_all(a.join("payload"))?;
        restore_group(&base, &plan, "sample")?;
        assert_eq!(fs::read(a.join("payload/one"))?, b"matching content");
        assert_eq!(
            fs::metadata(a.join("payload/read-only"))?.mode() & 0o777,
            0o500
        );
        make_disposable_tree_removable(&base)?;
        Ok(())
    }

    #[test]
    fn guarded_rename_refuses_to_replace_existing_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, "source")?;
        fs::write(&b, "keep")?;
        assert!(rename_exclusive(&a, &b).is_err());
        assert_eq!(fs::read(&b)?, b"keep");
        assert_eq!(fs::read(&a)?, b"source");
        Ok(())
    }
}
