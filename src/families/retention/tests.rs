use super::*;
use serde_json::{json, Value};
use std::fs;
use tempfile::TempDir;

fn record(root: &Path) -> Value {
    json!({
        "owner":"example-trial", "state":"accepted-stopped",
        "cache":root.join("cache"), "preservedBaseline":root.join("baseline"),
        "previousGuestReleaseAuthorizedByThisRecord":false,
        "reviewAt":"yesterday", "nextCloseout":"Export unique history before release",
        "currentFullGuestSets":[{"path":root.join("trial-a"),"reason":"unique history","reviewAt":"today"}],
        "compactExports":["ACCEPTANCE.json"]
    })
}

fn write_record(root: &Path, value: &Value) -> PathBuf {
    let path = root.join("RETENTION.json");
    fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
    path
}

#[test]
fn membership_changes_come_from_owner_record_without_another_index() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut owner = record(&root);
    fs::create_dir(root.join("trial-a")).unwrap();
    fs::write(root.join("trial-a/disk"), b"retained unique bytes").unwrap();
    let path = write_record(&root, &owner);
    let before = fs::read(&path).unwrap();
    let first = collect_retention(std::slice::from_ref(&path), MAX_ENTRIES);
    assert_eq!(first.families.len(), 1);
    assert_eq!(first.families[0].members.len(), 1);
    assert_eq!(first.families[0].state, ReviewState::RetainedOrUnresolved);
    assert_eq!(
        first.sources[0].sha256.as_deref(),
        Some(digest(&before).as_str())
    );
    assert_eq!(fs::read(&path).unwrap(), before);

    owner["currentFullGuestSets"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "path":root.join("trial-b"), "reason":"comparison", "reviewAt":"tomorrow"
        }));
    fs::create_dir(root.join("trial-b")).unwrap();
    write_record(&root, &owner);
    let next = collect_retention(std::slice::from_ref(&path), MAX_ENTRIES);
    assert_eq!(next.families[0].members.len(), 2);
    assert_ne!(first.sources[0].sha256, next.sources[0].sha256);
    assert!(next.families[0]
        .declaration
        .members
        .iter()
        .all(|m| m.disposition == Disposition::Retained));
    assert_eq!(
        fs::read(root.join("trial-a/disk")).unwrap(),
        b"retained unique bytes"
    );
    owner["currentFullGuestSets"] = json!([]);
    write_record(&root, &owner);
    let closed = collect_retention(&[path], MAX_ENTRIES);
    assert!(closed.families.is_empty());
    assert!(closed.sources[0].issues.is_empty());
    assert_eq!(closed.sources[0].retained_dependencies.len(), 2);
}

#[test]
fn stopped_or_release_flag_or_review_date_never_authorizes_retirement() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut owner = record(&root);
    owner["previousGuestReleaseAuthorizedByThisRecord"] = json!(true);
    fs::create_dir(root.join("trial-a")).unwrap();
    let path = write_record(&root, &owner);
    let report = collect_retention(&[path], MAX_ENTRIES);
    assert_eq!(report.families[0].state, ReviewState::RetainedOrUnresolved);
    assert!(report.families[0].declaration.retirement.is_none());
    assert!(report.families[0].declaration.members[0].release.is_none());
    assert_eq!(report.sources[0].retained_dependencies.len(), 2);
    assert!(report.sources[0]
        .retained_dependencies
        .iter()
        .all(|r| r.observation.starts_with("unavailable")));
}

#[test]
fn missing_malformed_and_unsupported_sources_are_visible_not_fatal() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let malformed = root.join("malformed.json");
    let unsupported = root.join("unsupported.json");
    fs::write(&malformed, b"{").unwrap();
    fs::write(
        &unsupported,
        br#"{"owner":"old","trials":[],"released":true}"#,
    )
    .unwrap();
    let report = collect_retention(&[root.join("missing"), malformed, unsupported], MAX_ENTRIES);
    assert_eq!(report.sources.len(), 3);
    assert!(report.sources.iter().all(|s| !s.issues.is_empty()));
    assert!(report.families.is_empty());
}

#[test]
fn bounded_measurement_preserves_partial_coverage_without_reclaim_claim() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::create_dir(root.join("trial-a")).unwrap();
    for i in 0..10 {
        fs::write(root.join(format!("trial-a/{i}")), "x").unwrap();
    }
    let path = write_record(&root, &record(&root));
    let report = collect_retention(&[path], 1);
    assert_eq!(report.inventories[0].roots[0].visited_entries, 1);
    assert!(!report.families[0].members[0].complete);
    assert!(report.families[0].private_floor_bytes.is_none());
    assert!(report.families[0].largest_member_nonprivate_bytes.is_none());
}

#[test]
fn overlapping_members_do_not_double_count_and_missing_members_stay_visible() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::create_dir_all(root.join("trial-a/child")).unwrap();
    let mut owner = record(&root);
    owner["currentFullGuestSets"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "path":root.join("trial-a/child"), "reason":"nested", "reviewAt":"today"
        }));
    let path = write_record(&root, &owner);
    let report = collect_retention(std::slice::from_ref(&path), MAX_ENTRIES);
    assert!(report.families[0].private_floor_bytes.is_none());
    owner["currentFullGuestSets"][1]["path"] = json!(root.join("missing"));
    write_record(&root, &owner);
    let report = collect_retention(&[path], MAX_ENTRIES);
    assert!(report.families[0].members[1].issue.is_some());
    assert!(report.families[0].members[1].metrics.is_none());
}

#[cfg(unix)]
#[test]
fn symlink_guest_root_is_not_followed() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::create_dir(root.join("outside")).unwrap();
    std::os::unix::fs::symlink(root.join("outside"), root.join("trial-a")).unwrap();
    let path = write_record(&root, &record(&root));
    let report = collect_retention(&[path], MAX_ENTRIES);
    assert!(report.families[0].members[0]
        .issue
        .as_ref()
        .unwrap()
        .contains("symlink"));
    assert!(report.inventories.is_empty());
}
