use super::*;
use std::os::unix::fs::symlink;

struct Fixture {
    temp: tempfile::TempDir,
    source: PathBuf,
    restored: PathBuf,
    plan: Plan,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let source = base.join("source");
        let restored = base.join("restored");
        fs::create_dir_all(source.join("payload"))?;
        fs::create_dir(&restored)?;
        let plan = Plan {
            groups: vec![Group {
                id: "metadata".into(),
                root: source.clone(),
                members: vec!["payload".into()],
            }],
        };
        Ok(Self {
            temp,
            source,
            restored,
            plan,
        })
    }

    fn round_trip(&self, option: ExtractionMetadata) -> Result<()> {
        create_all(self.temp.path(), &self.plan)?;
        extract_with_metadata(
            &archive(self.temp.path(), &self.plan.groups[0]),
            &self.restored,
            option,
        )?;
        check_group(&self.plan.groups[0], &self.source, Some(&self.restored))?;
        Ok(())
    }

    fn stamp(&self) -> Result<(String, u64)> {
        check_group(&self.plan.groups[0], &self.source, None)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = make_disposable_tree_removable(self.temp.path());
    }
}

fn set_attribute(path: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let name = CString::new(name)?;
    if unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn set_flags(path: &Path, flags: u32) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::lchflags(path.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn set_time(path: &Path, nsec: i64) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let times = [libc::timespec {
        tv_sec: 1_700_000_000,
        tv_nsec: nsec,
    }; 2];
    if unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn add_acl(path: &Path, acl: &str) -> Result<()> {
    if !Command::new("/bin/chmod")
        .args(["+a", acl])
        .arg(path)
        .status()?
        .success()
    {
        return Err("Fixture ACL setup failed".into());
    }
    Ok(())
}

#[test]
fn pax_extraction_round_trips_macos_metadata_without_appledouble_unpack() -> Result<()> {
    let fixture = Fixture::new()?;
    let payload = fixture.source.join("payload");
    let file = payload.join("file");
    fs::write(&file, b"file content")?;
    set_attribute(&file, "test.archive.binary", b"\x00\xff\x01payload\x00")?;
    set_attribute(&payload, "test.archive.directory", b"directory metadata")?;
    set_attribute(&file, "com.apple.ResourceFork", &vec![0x5a; 256 * 1024])?;
    let mut finder = [0u8; 32];
    finder[..8].copy_from_slice(b"TEXTttxt");
    set_attribute(&file, "com.apple.FinderInfo", &finder)?;
    let mut directory_finder = [0u8; 32];
    directory_finder[8] = 0x40;
    set_attribute(&payload, "com.apple.FinderInfo", &directory_finder)?;
    add_acl(&file, "everyone deny execute")?;
    add_acl(
        &file,
        "everyone allow read,readattr,readextattr,readsecurity",
    )?;
    add_acl(
        &payload,
        "everyone allow read,readattr,readextattr,readsecurity,file_inherit,directory_inherit",
    )?;
    fs::write(payload.join("inherited-acl"), b"inherits directory ACL")?;
    set_time(&file, 123_456_789)?;
    set_time(&payload, 234_567_890)?;
    set_flags(
        &file,
        libc::UF_HIDDEN | libc::UF_NODUMP | libc::UF_IMMUTABLE,
    )?;
    fixture.round_trip(ExtractionMetadata::Pax)
}

#[test]
fn literal_appledouble_name_is_preserved_or_verification_refuses() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(
        fixture.source.join("payload/._note.txt"),
        b"literal user sidecar name",
    )?;
    create_all(fixture.temp.path(), &fixture.plan)?;
    // Apple's current archive creation can omit a literal ._ name while packing
    // AppleDouble metadata. It must not produce a retirement proof in that case.
    let result = verify_all_with_metadata(
        fixture.temp.path(),
        &fixture.plan,
        fixture.temp.path(),
        ExtractionMetadata::Pax,
    );
    match result {
        Ok(()) => restore_literal_check(&fixture)?,
        Err(error) => {
            assert!(error.to_string().contains("Directory entries differ"));
            assert!(!fixture.temp.path().join("verified.json").exists());
        }
    }
    Ok(())
}

fn restore_literal_check(fixture: &Fixture) -> Result<()> {
    extract_with_metadata(
        &archive(fixture.temp.path(), &fixture.plan.groups[0]),
        &fixture.restored,
        ExtractionMetadata::Pax,
    )?;
    assert_eq!(
        fs::read(fixture.restored.join("payload/._note.txt"))?,
        b"literal user sidecar name"
    );
    Ok(())
}

#[test]
fn full_proof_binds_pax_extraction_and_restoration_reuses_it() -> Result<()> {
    let fixture = Fixture::new()?;
    let link = fixture.source.join("payload/dangling");
    symlink("absent", &link)?;
    set_attribute(
        &link,
        "test.archive.raw",
        b"\x01\x02\x00\x40\x7a\xd0\x93\x7d\x82\x36\xc0",
    )?;
    let cpath = CString::new(link.as_os_str().as_bytes())?;
    assert_eq!(unsafe { libc::lchmod(cpath.as_ptr(), 0o555) }, 0);
    let expected = metadata::PreservedMetadata::read(&link, &fs::symlink_metadata(&link)?)?;
    create_all(fixture.temp.path(), &fixture.plan)?;
    verify_all_with_metadata(
        fixture.temp.path(),
        &fixture.plan,
        fixture.temp.path(),
        ExtractionMetadata::Pax,
    )?;
    let proofs: Vec<Proof> =
        serde_json::from_reader(File::open(fixture.temp.path().join("verified.json"))?)?;
    assert_eq!(proofs[0].extraction_metadata()?, ExtractionMetadata::Pax);
    assert_eq!(proofs[0].restoration.as_ref().unwrap().version, 1);
    assert!(proofs[0].restored_sample_entries.is_none());
    fs::remove_dir_all(fixture.source.join("payload"))?;
    restore_group(fixture.temp.path(), &fixture.plan, "metadata")?;
    assert_eq!(fs::read_link(&link)?, Path::new("absent"));
    assert_eq!(
        metadata::PreservedMetadata::read(&link, &fs::symlink_metadata(&link)?)?,
        expected
    );
    assert_eq!(fs::symlink_metadata(link)?.mode() & 0o777, 0o555);
    Ok(())
}

#[test]
fn receipt_versions_preserve_legacy_behavior_and_refuse_unproved_modes() -> Result<()> {
    assert_eq!(
        ExtractionMetadata::verification_command("verify"),
        Some(ExtractionMetadata::AppleDouble)
    );
    assert_eq!(
        ExtractionMetadata::verification_command("verify-pax"),
        Some(ExtractionMetadata::Pax)
    );
    assert_eq!(
        ExtractionMetadata::verification_command("verify-stream"),
        None
    );
    assert_eq!(
        ExtractionMetadata::verification_command("verify-unknown"),
        None
    );
    let mut proof: Proof =
        serde_json::from_str(r#"{"id":"old","archiveSha256":"a","sourceStamp":"s","entries":1}"#)?;
    assert_eq!(
        proof.extraction_metadata()?,
        ExtractionMetadata::AppleDouble
    );
    assert!(
        proof
            .require_retirement_contract()
            .unwrap_err()
            .to_string()
            .contains("Legacy archive proof: reverify")
    );
    proof.restoration = Some(Restoration {
        version: 1,
        metadata: ExtractionMetadata::Pax,
        provenance: None,
        provenance_report: None,
    });
    proof.restored_sample_entries = Some(1);
    assert!(proof.extraction_metadata().is_err());
    proof.restored_sample_entries = None;
    proof.restoration.as_mut().unwrap().version = 2;
    assert!(proof.extraction_metadata().is_err());
    let json = serde_json::to_string(&proof)?;
    assert!(serde_json::from_str::<Proof>(&json.replace("pax", "unrecognized")).is_err());
    assert_eq!(
        ExtractionMetadata::AppleDouble.tar_option(),
        "--mac-metadata"
    );
    assert_eq!(ExtractionMetadata::Pax.tar_option(), "--no-mac-metadata");
    Ok(())
}

#[test]
fn legacy_proof_still_restores_with_original_extraction_semantics() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.source.join("payload/file"), b"legacy bytes")?;
    create_all(fixture.temp.path(), &fixture.plan)?;
    verify_all(fixture.temp.path(), &fixture.plan, fixture.temp.path())?;
    let path = fixture.temp.path().join("verified.json");
    let mut proofs: Vec<Proof> = serde_json::from_reader(File::open(&path)?)?;
    proofs[0].restoration = None;
    publish_json(&path, &proofs)?;
    fs::remove_dir_all(fixture.source.join("payload"))?;
    restore_group(fixture.temp.path(), &fixture.plan, "metadata")?;
    assert_eq!(
        fs::read(fixture.source.join("payload/file"))?,
        b"legacy bytes"
    );
    Ok(())
}

#[test]
fn explicit_provenance_proof_requires_full_verification_and_pinned_report() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.source.join("payload/file"), b"stable data")?;
    create_all(fixture.temp.path(), &fixture.plan)?;
    verify_all_with_policy(
        fixture.temp.path(),
        &fixture.plan,
        fixture.temp.path(),
        ExtractionMetadata::Pax,
        provenance::Policy::ReportChangedOrAdded,
    )?;
    let path = fixture.temp.path().join("verified.json");
    let mut proofs: Vec<Proof> = serde_json::from_reader(File::open(&path)?)?;
    let proof = &mut proofs[0];
    assert_eq!(proof.restoration.as_ref().unwrap().version, 2);
    assert_eq!(
        proof.restoration.as_ref().unwrap().provenance,
        Some(provenance::Policy::ReportChangedOrAdded)
    );
    proof.validate_provenance_report(fixture.temp.path())?;
    proof.restored_sample_entries = Some(proof.entries);
    assert!(proof.extraction_metadata().is_err());
    // Even AppleDouble extraction cannot give sampled proofs an exception policy.
    proof.restoration.as_mut().unwrap().metadata = ExtractionMetadata::AppleDouble;
    assert!(proof.extraction_metadata().is_err());
    proof.restored_sample_entries = None;
    proof.restoration.as_mut().unwrap().metadata = ExtractionMetadata::Pax;
    proof.restoration.as_mut().unwrap().version = 1;
    assert!(proof.extraction_metadata().is_err());
    proof.restoration.as_mut().unwrap().version = 3;
    assert!(proof.extraction_metadata().is_err());
    proof.restoration.as_mut().unwrap().version = 2;
    let mut json = serde_json::to_value(&proof)?;
    json["restoration"]["unreviewedPolicy"] = true.into();
    assert!(serde_json::from_value::<Proof>(json).is_err());
    let json = serde_json::to_value(&proof)?;
    let report = json["restoration"]["provenanceReport"]["file"]
        .as_str()
        .unwrap();
    fs::write(fixture.temp.path().join(report), b"altered")?;
    assert!(
        proof
            .validate_provenance_report(fixture.temp.path())
            .is_err()
    );
    // Restore must reject the report before moving any original into place.
    fs::remove_dir_all(fixture.source.join("payload"))?;
    assert!(restore_group(fixture.temp.path(), &fixture.plan, "metadata").is_err());
    assert!(!fixture.source.join("payload").exists());
    Ok(())
}

#[test]
fn pax_extraction_preserves_symlinks_and_never_touches_outside_targets() -> Result<()> {
    let fixture = Fixture::new()?;
    let outside = fixture.temp.path().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("sentinel"), b"must stay unchanged")?;
    set_attribute(&outside, "test.archive.sentinel", b"outside dir")?;
    set_attribute(
        &outside.join("sentinel"),
        "test.archive.sentinel",
        b"outside file",
    )?;
    add_acl(
        &outside,
        "everyone allow read,readattr,readextattr,readsecurity",
    )?;
    set_time(&outside, 999)?;
    set_time(&outside.join("sentinel"), 888)?;
    let before = [outside.clone(), outside.join("sentinel")].map(|p| {
        let m = fs::symlink_metadata(&p).unwrap();
        (
            m.mode(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            metadata::PreservedMetadata::read(&p, &m).unwrap(),
        )
    });
    for parent_mode in [0o755, 0o500] {
        let parent = fixture
            .source
            .join(format!("payload/parent-{parent_mode:o}"));
        fs::create_dir(&parent)?;
        for (name, target) in [
            ("file", outside.join("sentinel")),
            ("dir", outside.clone()),
            ("missing", outside.join("missing")),
        ] {
            for mode in [0o755, 0o555] {
                let link = parent.join(format!("{name}-{mode:o}"));
                symlink(&target, &link)?;
                set_attribute(&link, "test.archive.link", b"\0symlink\xff")?;
                let cpath = CString::new(link.as_os_str().as_bytes())?;
                if unsafe { libc::lchmod(cpath.as_ptr(), mode) } != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                set_time(&link, 123_456_789)?;
            }
        }
        fs::set_permissions(&parent, fs::Permissions::from_mode(parent_mode))?;
    }
    fixture.round_trip(ExtractionMetadata::Pax)?;
    for (i, p) in [outside.clone(), outside.join("sentinel")]
        .iter()
        .enumerate()
    {
        let m = fs::symlink_metadata(p)?;
        let after = (
            m.mode(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            metadata::PreservedMetadata::read(p, &m)?,
        );
        assert_eq!(before[i], after);
    }
    assert_eq!(fs::read(outside.join("sentinel"))?, b"must stay unchanged");
    assert!(!outside.join("missing").exists());
    Ok(())
}

#[test]
fn every_preserved_metadata_change_invalidates_comparison_and_source_stamp() -> Result<()> {
    for change in [
        "xattr", "resource", "finder", "acl", "flags", "mtime", "sidecar",
    ] {
        let fixture = Fixture::new()?;
        let file = fixture.source.join("payload/file");
        fs::write(&file, b"stable bytes")?;
        fixture.round_trip(ExtractionMetadata::AppleDouble)?;
        let before = fixture.stamp()?;
        match change {
            "xattr" => set_attribute(&file, "test.archive.changed", b"new bytes")?,
            "resource" => set_attribute(&file, "com.apple.ResourceFork", b"new fork")?,
            "finder" => set_attribute(&file, "com.apple.FinderInfo", &[0x41; 32])?,
            "acl" => add_acl(&file, "everyone deny execute")?,
            "flags" => set_flags(&file, libc::UF_HIDDEN)?,
            "mtime" => set_time(&file, 124)?,
            "sidecar" => fs::write(fixture.source.join("payload/._unexpected"), b"unexpected")?,
            _ => unreachable!(),
        }
        assert_ne!(
            before,
            fixture.stamp()?,
            "{change} did not change source stamp"
        );
        assert!(
            check_group(
                &fixture.plan.groups[0],
                &fixture.source,
                Some(&fixture.restored)
            )
            .is_err(),
            "{change} went undetected"
        );
    }
    Ok(())
}

#[test]
fn member_rename_preserves_stamp_but_metadata_changes_do_not() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.source.join("payload/file"), b"stable")?;
    set_attribute(
        &fixture.source.join("payload"),
        "test.archive.top",
        b"bound",
    )?;
    let before = fixture.stamp()?;
    rename_exclusive(
        &fixture.source.join("payload"),
        &fixture.restored.join("payload"),
    )?;
    assert_eq!(
        before,
        check_group(&fixture.plan.groups[0], &fixture.restored, None)?
    );
    set_attribute(
        &fixture.restored.join("payload"),
        "test.archive.top",
        b"changed",
    )?;
    assert_ne!(
        before,
        check_group(&fixture.plan.groups[0], &fixture.restored, None)?
    );
    Ok(())
}

#[test]
fn disposable_cleanup_clears_flags_without_following_links() -> Result<()> {
    let fixture = Fixture::new()?;
    let outside = fixture.temp.path().join("outside");
    fs::write(&outside, b"protected sentinel")?;
    set_flags(&outside, libc::UF_IMMUTABLE)?;
    let payload = fixture.source.join("payload");
    fs::write(payload.join("file"), b"disposable")?;
    set_flags(&payload.join("file"), libc::UF_IMMUTABLE | libc::UF_APPEND)?;
    symlink(&outside, payload.join("link"))?;
    set_flags(&payload, libc::UF_IMMUTABLE)?;
    make_disposable_tree_removable(&payload)?;
    fs::remove_dir_all(&payload)?;
    assert!(fs::remove_file(&outside).is_err());
    Ok(())
}

#[test]
fn disposable_cleanup_refuses_to_change_an_outside_hardlink() -> Result<()> {
    let fixture = Fixture::new()?;
    let outside = fixture.temp.path().join("outside");
    fs::write(&outside, b"shared inode")?;
    let payload = fixture.source.join("payload");
    fs::hard_link(&outside, payload.join("link"))?;
    set_flags(&outside, libc::UF_IMMUTABLE)?;
    let result = make_disposable_tree_removable(&payload);
    let preserved = fs::remove_file(&outside).is_err();
    // Only this fixture owns both links; clear its flags for test cleanup.
    set_flags(&outside, 0)?;
    assert!(result.unwrap_err().to_string().contains("multiply linked"));
    assert!(preserved);
    Ok(())
}

#[test]
fn extraction_failure_is_not_accepted() -> Result<()> {
    let fixture = Fixture::new()?;
    let invalid = fixture.temp.path().join("invalid.tar.zst");
    fs::write(&invalid, b"not a valid archive")?;
    assert!(extract_with_metadata(&invalid, &fixture.restored, ExtractionMetadata::Pax).is_err());
    Ok(())
}
