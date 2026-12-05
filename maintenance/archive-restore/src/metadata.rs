//! Metadata that must survive a verified archive restoration. All entry reads
//! use no-follow APIs, including dangling symlinks; no attribute is exempted.
use crate::Result;
use crate::provenance::{self, Difference, Kind, Policy, Value};
use sha2::{Digest, Sha256};
use std::ffi::{CString, c_char, c_int, c_void};
use std::fs::Metadata;
use std::io;
use std::os::macos::fs::MetadataExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt as UnixMetadataExt;
use std::path::Path;

// getxattr requires a whole-value buffer for ordinary attributes. Refuse an
// unsupported value rather than allocating an arbitrary ResourceFork size.
const MAX_ATTRIBUTE_BYTES: usize = 16 * 1024 * 1024;
const MAX_NAMES_BYTES: usize = 1024 * 1024;
const ACL_TYPE_EXTENDED: c_int = 0x100;

unsafe extern "C" {
    fn acl_get_link_np(path: *const c_char, kind: c_int) -> *mut c_void;
    fn acl_to_text(acl: *mut c_void, len: *mut libc::ssize_t) -> *mut c_char;
    fn acl_free(value: *mut c_void) -> c_int;
}

struct AclAllocation(*mut c_void);
impl Drop for AclAllocation {
    fn drop(&mut self) {
        unsafe { acl_free(self.0) };
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Attribute {
    name: Vec<u8>,
    size: u64,
    sha256: [u8; 32],
    provenance_bytes: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PreservedMetadata {
    flags: u32,
    attributes: Vec<Attribute>,
    acl: Option<Vec<u8>>,
}

impl PreservedMetadata {
    pub(crate) fn read(path: &Path, stat: &Metadata) -> Result<Self> {
        let cpath = CString::new(path.as_os_str().as_bytes())?;
        let names = read_bounded(MAX_NAMES_BYTES, "xattr name list", |buffer, size| unsafe {
            libc::listxattr(cpath.as_ptr(), buffer.cast(), size, libc::XATTR_NOFOLLOW)
        })?;
        let mut attributes = Vec::new();
        for name in names
            .split(|&byte| byte == 0)
            .filter(|name| !name.is_empty())
        {
            let cname = CString::new(name)?;
            let bytes = read_bounded(
                if name == provenance::ATTRIBUTE {
                    provenance::MAX_VALUE_BYTES
                } else {
                    MAX_ATTRIBUTE_BYTES
                },
                &format!(
                    "xattr {} at {}",
                    String::from_utf8_lossy(name),
                    path.display()
                ),
                |buffer, size| unsafe {
                    libc::getxattr(
                        cpath.as_ptr(),
                        cname.as_ptr(),
                        buffer,
                        size,
                        0,
                        libc::XATTR_NOFOLLOW,
                    )
                },
            )?;
            attributes.push(Attribute {
                name: name.to_vec(),
                size: bytes.len() as u64,
                sha256: Sha256::digest(&bytes).into(),
                provenance_bytes: (name == provenance::ATTRIBUTE).then_some(bytes),
            });
        }
        attributes.sort_by(|a, b| a.name.cmp(&b.name));
        let acl = unsafe { acl_get_link_np(cpath.as_ptr(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            let error = io::Error::last_os_error();
            // Darwin also returns ENOENT for an existing entry with no extended
            // ACL. Recheck its no-follow identity before accepting that absence.
            if error.raw_os_error() == Some(libc::ENOENT) {
                let current = std::fs::symlink_metadata(path)?;
                if (
                    current.dev(),
                    current.ino(),
                    current.ctime(),
                    current.ctime_nsec(),
                ) == (stat.dev(), stat.ino(), stat.ctime(), stat.ctime_nsec())
                {
                    return Ok(Self {
                        flags: stat.st_flags(),
                        attributes,
                        acl: None,
                    });
                }
            }
            return Err(format!("acl_get_link_np at {}: {error}", path.display()).into());
        }
        let acl = AclAllocation(acl);
        let mut length = 0;
        let text = unsafe { acl_to_text(acl.0, &mut length) };
        if text.is_null() {
            return Err(format!(
                "acl_to_text at {}: {}",
                path.display(),
                io::Error::last_os_error()
            )
            .into());
        }
        let text_allocation = AclAllocation(text.cast());
        // Darwin limits ACLs to 128 entries. Check the reported length anyway.
        if !(0..=MAX_NAMES_BYTES as isize).contains(&length) {
            return Err("Unsupported extended ACL size".into());
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(text.cast::<u8>(), length as usize) }.to_vec();
        drop(text_allocation);
        Ok(Self {
            flags: stat.st_flags(),
            attributes,
            acl: Some(bytes),
        })
    }

    pub(crate) fn stamp(&self, sha: &mut Sha256, include_provenance: bool) {
        sha.update(self.flags.to_le_bytes());
        let count = self
            .attributes
            .iter()
            .filter(|attribute| include_provenance || attribute.name != provenance::ATTRIBUTE)
            .count();
        sha.update((count as u64).to_le_bytes());
        for attribute in self
            .attributes
            .iter()
            .filter(|attribute| include_provenance || attribute.name != provenance::ATTRIBUTE)
        {
            stamp_bytes(sha, &attribute.name);
            sha.update(attribute.size.to_le_bytes());
            sha.update(attribute.sha256);
        }
        sha.update([u8::from(self.acl.is_some())]);
        if let Some(acl) = &self.acl {
            stamp_bytes(sha, acl);
        }
    }

    pub(crate) fn compare(
        &self,
        other: &Self,
        policy: Policy,
    ) -> std::result::Result<Option<Difference>, String> {
        if self.flags != other.flags {
            return Err("File flags".into());
        }
        if self.acl != other.acl {
            return Err("Extended ACL".into());
        }
        let ordinary = |a: &&Attribute| a.name != provenance::ATTRIBUTE;
        if self
            .attributes
            .iter()
            .filter(ordinary)
            .map(|a| &a.name)
            .ne(other.attributes.iter().filter(ordinary).map(|a| &a.name))
        {
            return Err("Extended attribute names".into());
        }
        for (a, b) in self
            .attributes
            .iter()
            .filter(ordinary)
            .zip(other.attributes.iter().filter(ordinary))
        {
            if a != b {
                return Err(format!(
                    "Extended attribute {}",
                    String::from_utf8_lossy(&a.name)
                ));
            }
        }
        let source = self
            .attributes
            .iter()
            .find(|a| a.name == provenance::ATTRIBUTE);
        let restored = other
            .attributes
            .iter()
            .find(|a| a.name == provenance::ATTRIBUTE);
        if source == restored {
            return Ok(None);
        }
        if policy == Policy::Strict {
            return Err("Extended attribute com.apple.provenance".into());
        }
        let Some(restored) = restored else {
            return Err("Extended attribute com.apple.provenance omitted on restore".into());
        };
        let raw = |a: &Attribute| {
            a.provenance_bytes
                .clone()
                .ok_or("Missing raw provenance evidence".to_string())
        };
        let restored = raw(restored)?;
        let source = source.map(raw).transpose()?;
        Ok(Some(Difference {
            kind: if source.is_some() {
                Kind::Changed
            } else {
                Kind::AddedOnRestore
            },
            source: Value::observed(source.as_deref()),
            restored: Value::observed(Some(&restored)),
        }))
    }
}

fn stamp_bytes(sha: &mut Sha256, bytes: &[u8]) {
    sha.update((bytes.len() as u64).to_le_bytes());
    sha.update(bytes);
}

fn read_bounded(
    limit: usize,
    label: &str,
    mut read: impl FnMut(*mut c_void, usize) -> isize,
) -> Result<Vec<u8>> {
    let size = read(std::ptr::null_mut(), 0);
    if size < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if size as usize > limit {
        return Err(format!(
            "Unsupported {label} size: {size} bytes exceeds verification limit {limit}"
        )
        .into());
    }
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut bytes = vec![0; size as usize];
    let actual = read(bytes.as_mut_ptr().cast(), bytes.len());
    if actual < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if actual != size {
        return Err(format!("{label} changed during metadata verification").into());
    }
    Ok(bytes)
}

pub(crate) fn clear_disposable_flags(path: &Path, stat: &Metadata) -> Result<()> {
    let flags = stat.st_flags();
    let removable = flags & !(libc::UF_IMMUTABLE | libc::UF_APPEND);
    if flags != removable {
        // A hard link outside the disposable tree shares these inode flags.
        // Without proving every link is disposable, do not modify that inode.
        if !stat.is_dir() && stat.nlink() != 1 {
            return Err(format!(
                "Cannot clear disposable flags on multiply linked entry: {}",
                path.display()
            )
            .into());
        }
        let path = CString::new(path.as_os_str().as_bytes())?;
        if unsafe { libc::lchflags(path.as_ptr(), removable) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_attributes(values: &[(&[u8], &[u8])]) -> PreservedMetadata {
        let mut attributes: Vec<_> = values
            .iter()
            .map(|(name, bytes)| Attribute {
                name: name.to_vec(),
                size: bytes.len() as u64,
                sha256: Sha256::digest(bytes).into(),
                provenance_bytes: (*name == provenance::ATTRIBUTE).then(|| bytes.to_vec()),
            })
            .collect();
        attributes.sort_by(|a, b| a.name.cmp(&b.name));
        PreservedMetadata {
            flags: 0,
            acl: None,
            attributes,
        }
    }

    #[test]
    fn strict_provenance_changed_and_added_are_rejected() {
        let original = fixture_attributes(&[(provenance::ATTRIBUTE, b"\x01\x02\0historical")]);
        let restored = fixture_attributes(&[(provenance::ATTRIBUTE, b"\x01\x02\0restored")]);
        let absent = fixture_attributes(&[]);
        assert!(original.compare(&restored, Policy::Strict).is_err());
        assert!(absent.compare(&restored, Policy::Strict).is_err());
        assert_eq!(original.compare(&original, Policy::Strict), Ok(None));
    }

    #[test]
    fn opt_in_reports_exact_changed_and_added_values() {
        let original = fixture_attributes(&[(provenance::ATTRIBUTE, b"original\0\xff")]);
        let restored = fixture_attributes(&[(provenance::ATTRIBUTE, b"restored\0\xfe")]);
        let changed = original
            .compare(&restored, Policy::ReportChangedOrAdded)
            .unwrap()
            .unwrap();
        assert_eq!(
            changed,
            Difference {
                kind: Kind::Changed,
                source: Value::observed(Some(b"original\0\xff")),
                restored: Value::observed(Some(b"restored\0\xfe"))
            }
        );
        let added = fixture_attributes(&[])
            .compare(&restored, Policy::ReportChangedOrAdded)
            .unwrap()
            .unwrap();
        assert_eq!(
            added,
            Difference {
                kind: Kind::AddedOnRestore,
                source: Value::observed(None),
                restored: Value::observed(Some(b"restored\0\xfe"))
            }
        );
    }

    #[test]
    fn missing_restored_provenance_is_rejected_even_when_opted_in() {
        let original = fixture_attributes(&[(provenance::ATTRIBUTE, b"original")]);
        assert!(
            original
                .compare(&fixture_attributes(&[]), Policy::ReportChangedOrAdded)
                .unwrap_err()
                .contains("omitted")
        );
    }

    fn rejects_attribute_change(name: &[u8]) {
        let original =
            fixture_attributes(&[(provenance::ATTRIBUTE, b"original"), (name, b"retained")]);
        let changed =
            fixture_attributes(&[(provenance::ATTRIBUTE, b"restored"), (name, b"changed")]);
        let missing = fixture_attributes(&[(provenance::ATTRIBUTE, b"restored")]);
        assert!(
            original
                .compare(&changed, Policy::ReportChangedOrAdded)
                .is_err()
        );
        assert!(
            original
                .compare(&missing, Policy::ReportChangedOrAdded)
                .is_err()
        );
        assert!(
            missing
                .compare(&original, Policy::ReportChangedOrAdded)
                .is_err()
        );
    }

    #[test]
    fn provenance_prefix_is_not_an_exception() {
        rejects_attribute_change(b"com.apple.provenance.other");
    }

    #[test]
    fn quarantine_is_never_an_exception() {
        rejects_attribute_change(b"com.apple.quarantine");
    }

    #[test]
    fn resource_fork_is_never_an_exception() {
        rejects_attribute_change(b"com.apple.ResourceFork");
    }

    #[test]
    fn finder_info_and_other_attributes_are_not_exceptions() {
        for name in [
            b"com.apple.FinderInfo".as_slice(),
            b"com.apple.anything",
            b"test.archive.user",
        ] {
            rejects_attribute_change(name);
        }
    }

    #[test]
    fn source_stamp_binds_provenance_changes_and_absence_under_report_policy() {
        let original = fixture_attributes(&[(provenance::ATTRIBUTE, b"original")]);
        let restored = fixture_attributes(&[(provenance::ATTRIBUTE, b"restored")]);
        let absent = fixture_attributes(&[]);
        let stamp = |m: &PreservedMetadata| {
            let mut sha = Sha256::new();
            m.stamp(&mut sha, true);
            sha.finalize()
        };
        assert!(
            original
                .compare(&restored, Policy::ReportChangedOrAdded)
                .is_ok()
        );
        assert!(
            absent
                .compare(&restored, Policy::ReportChangedOrAdded)
                .is_ok()
        );
        assert_ne!(stamp(&original), stamp(&restored));
        assert_ne!(stamp(&absent), stamp(&restored));
        assert_ne!(stamp(&absent), stamp(&original));
    }

    #[test]
    fn flags_and_acls_remain_exact_under_report_policy() {
        let original = fixture_attributes(&[(provenance::ATTRIBUTE, b"original")]);
        let mut restored = fixture_attributes(&[(provenance::ATTRIBUTE, b"restored")]);
        restored.flags = libc::UF_HIDDEN;
        assert!(
            original
                .compare(&restored, Policy::ReportChangedOrAdded)
                .is_err()
        );
        restored.flags = 0;
        restored.acl = Some(b"different ACL".to_vec());
        assert!(
            original
                .compare(&restored, Policy::ReportChangedOrAdded)
                .is_err()
        );
    }

    #[test]
    fn oversized_attributes_fail_before_allocation_or_second_read() {
        let mut calls = 0;
        let error = read_bounded(16, "fixture", |_, _| {
            calls += 1;
            17
        })
        .unwrap_err();
        assert!(error.to_string().contains("exceeds verification limit"));
        assert_eq!(calls, 1);
    }

    #[test]
    fn attribute_digests_use_all_raw_bytes_including_nul_and_non_utf8() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let path = CString::new(file.path().as_os_str().as_bytes())?;
        let name = CString::new("test.archive.raw")?;
        let bytes = b"\x01\x02\x00\x40\x7a\xd0\x93\x7d\x82\x36\xc0";
        assert_eq!(
            unsafe {
                libc::setxattr(
                    path.as_ptr(),
                    name.as_ptr(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    0,
                    libc::XATTR_NOFOLLOW,
                )
            },
            0
        );
        let metadata = PreservedMetadata::read(file.path(), &file.as_file().metadata()?)?;
        let value = metadata
            .attributes
            .iter()
            .find(|a| a.name == b"test.archive.raw")
            .unwrap();
        assert_eq!(value.size, 11);
        assert_eq!(value.sha256, <[u8; 32]>::from(Sha256::digest(bytes)));
        Ok(())
    }

    fn test_metadata_with_provenance(
        ordinary_value: &[u8],
        provenance_value: Option<&[u8]>,
    ) -> PreservedMetadata {
        let mut attributes = vec![Attribute {
            name: b"test.archive.ordinary".to_vec(),
            size: ordinary_value.len() as u64,
            sha256: Sha256::digest(ordinary_value).into(),
            provenance_bytes: None,
        }];
        if let Some(value) = provenance_value {
            attributes.push(Attribute {
                name: provenance::ATTRIBUTE.to_vec(),
                size: value.len() as u64,
                sha256: Sha256::digest(value).into(),
                provenance_bytes: Some(value.to_vec()),
            });
        }
        attributes.sort_by(|a, b| a.name.cmp(&b.name));
        PreservedMetadata {
            flags: 0,
            attributes,
            acl: None,
        }
    }

    #[test]
    fn top_level_stamp_ignores_provenance_mutation_while_descendant_and_ordinary_xattrs_still_bind()
    {
        let before = test_metadata_with_provenance(b"bound", Some(b"\x01\x02old"));
        let renamed = test_metadata_with_provenance(b"bound", Some(b"\x01\x02new"));
        let altered = test_metadata_with_provenance(b"changed", Some(b"\x01\x02old"));

        let digest = |meta: &PreservedMetadata, include_provenance: bool| {
            let mut sha = Sha256::new();
            meta.stamp(&mut sha, include_provenance);
            sha.finalize()
        };

        assert_eq!(digest(&before, false), digest(&renamed, false));
        assert_ne!(digest(&before, true), digest(&renamed, true));
        assert_ne!(digest(&before, false), digest(&altered, false));
        assert_ne!(digest(&before, true), digest(&altered, true));
    }
}
