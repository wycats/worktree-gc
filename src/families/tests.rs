use super::*;
use crate::{InventoryOptions, InventoryReportOptions, InventoryRoot, InventoryTraversalEvidence};
use serde_json::{json, Value};
use std::fs;
use tempfile::TempDir;

struct Fixture {
    temp: TempDir,
    inventory: InventoryReport,
    record: Value,
}

impl Fixture {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let record = temp.path().join("existing-owner-closeout.json");
        let bytes = b"existing owner release, lineage and separately scoped recovery proof";
        fs::write(&record, bytes).unwrap();
        Self {
            temp,
            inventory: InventoryReport {
                inventory_version: INVENTORY_VERSION,
                generated_at_unix: 100,
                options: InventoryReportOptions {
                    display_depth: 0,
                    top: 20,
                    max_entries: InventoryOptions::default().max_entries,
                    one_filesystem: true,
                },
                roots: Vec::new(),
            },
            record: json!({"path":record,"sha256":digest(bytes)}),
        }
    }

    fn family(&mut self, id: &str, sizes: &[(u64, u64)]) -> Value {
        let mut members = Vec::new();
        for (i, (allocated, private)) in sizes.iter().enumerate() {
            let path = self.temp.path().join(id).join(i.to_string());
            // Deliberately absent: this adapter reuses saved observations,
            // without scanning or requiring a second restore of the payload.
            self.inventory.roots.push(InventoryRoot {
                path: path.clone(),
                filesystem: "device:example".into(),
                complete: true,
                traversal: InventoryTraversalEvidence {
                    status: InventoryTraversalStatus::Complete,
                    ..Default::default()
                },
                visited_entries: 1,
                metrics: InventoryMetrics {
                    logical_bytes: *allocated,
                    allocated_bytes: *allocated,
                    private_reclaimable_bytes: *private,
                    private_reclaimable_complete: true,
                    files: 1,
                    ..Default::default()
                },
                entries: Vec::new(),
                errors: Vec::new(),
            });
            members.push(json!({"path":path,"disposition":"regenerable","release":self.record}));
        }
        json!({"id":id,"owner":"original experiment owner","observed_at_unix":99,"membership_complete":true,"lineage":self.record,"members":members})
    }

    fn run(&self, families: Vec<Value>) -> Result<FamilyReport> {
        let inv = self.temp.path().join("inventory.json");
        let fam = self.temp.path().join("families.json");
        fs::write(&inv, serde_json::to_vec(&self.inventory)?)?;
        fs::write(
            &fam,
            serde_json::to_vec(&json!({"family_version":1,"families":families}))?,
        )?;
        collect_families(FamilyCollectOptions {
            inventory_manifest: inv,
            family_manifests: vec![fam],
        })
    }
}

#[test]
fn completed_clone_family_is_visible_ahead_of_larger_individual_private_floor() {
    let mut f = Fixture::new();
    let gib = 1 << 30;
    // The production seven-member shape: about 432 GiB of overlapping path
    // allocation, 5.33 GiB private; do not infer 432 GiB of reclamation.
    let sizes = [
        (66_385_362_944, 401_047_552),
        (67_068_428_288, 5_083_971_584),
        (66_006_257_664, 103_747_584),
        (66_026_266_624, 27_725_824),
        (66_005_168_128, 23_162_880),
        (66_005_159_936, 46_202_880),
        (66_001_707_008, 42_307_584),
    ];
    let family = f.family("completed-snapshot-family", &sizes);
    let ordinary = f.family("ordinary-10gib-cache", &[(10 * gib, 10 * gib)]);
    let report = f.run(vec![ordinary, family]).unwrap();
    let first = &report.families[0];
    assert_eq!(first.declaration.id, "completed-snapshot-family");
    assert_eq!(first.state, ReviewState::RecordedCompleted);
    assert_eq!(first.private_floor_bytes, Some(5_728_165_888));
    assert_eq!(first.largest_member_allocated_bytes, 67_068_428_288);
    assert!(first.shared_extent_review);
    let json = serde_json::to_value(report).unwrap();
    assert!(json.get("estimated_reclaim_bytes").is_none());
    assert!(json.get("total_allocated_bytes").is_none());
}

#[test]
fn retained_active_unknown_and_partial_membership_do_not_become_completed() {
    for state in ["retained", "active", "unknown"] {
        let mut f = Fixture::new();
        let mut family = f.family(state, &[(1000, 1), (1000, 1)]);
        family["members"][1]["disposition"] = json!(state);
        let r = f.run(vec![family]).unwrap();
        assert_eq!(r.families[0].state, ReviewState::RetainedOrUnresolved);
    }
    let mut f = Fixture::new();
    let mut family = f.family("partial", &[(1000, 1)]);
    family["membership_complete"] = json!(false);
    assert_eq!(
        f.run(vec![family]).unwrap().families[0].state,
        ReviewState::RetainedOrUnresolved
    );
}

#[test]
fn archived_member_reuses_its_existing_contract_without_upgrading_or_repeating_it() {
    let mut f = Fixture::new();
    let mut family = f.family("archived", &[(1000, 1)]);
    family["members"][0]["disposition"] = json!("archived");
    assert_eq!(
        f.run(vec![family.clone()]).unwrap().families[0].state,
        ReviewState::RetainedOrUnresolved
    );
    family["members"][0]["verification"] = f.record.clone();
    family["members"][0]["recovery"] = f.record.clone();
    let before = fs::read(f.temp.path().join("existing-owner-closeout.json")).unwrap();
    let r = f.run(vec![family]).unwrap();
    assert_eq!(r.families[0].state, ReviewState::RecordedCompleted);
    assert_eq!(
        before,
        fs::read(f.temp.path().join("existing-owner-closeout.json")).unwrap()
    );
    assert!(!r.families[0].members[0].path.exists());
}

#[test]
fn changed_or_missing_owner_proof_leaves_review_unresolved() {
    for remove in [false, true] {
        let mut f = Fixture::new();
        let family = f.family("closed", &[(1000, 1)]);
        let p = f.temp.path().join("existing-owner-closeout.json");
        if remove {
            fs::remove_file(p).unwrap();
        } else {
            fs::write(p, "changed").unwrap();
        }
        let r = f.run(vec![family]).unwrap();
        assert_eq!(r.families[0].state, ReviewState::RetainedOrUnresolved);
        assert!(!r.families[0].reasons.is_empty());
    }
}

#[test]
fn retired_family_is_not_offered_again_even_if_receipt_is_missing() {
    let mut f = Fixture::new();
    let mut family = f.family("done", &[(1000, 1)]);
    family["retirement"] = f.record.clone();
    assert_eq!(
        f.run(vec![family.clone()]).unwrap().families[0].state,
        ReviewState::RecordedRetired
    );
    family["retirement"]["path"] = json!(f.temp.path().join("missing-retirement.json"));
    assert_eq!(
        f.run(vec![family]).unwrap().families[0].state,
        ReviewState::RetainedOrUnresolved
    );
}

#[test]
fn never_substitutes_ancestor_measurement_or_adds_overlapping_members() {
    let mut f = Fixture::new();
    let mut family = f.family("nested", &[(1000, 1)]);
    family["members"][0]["path"] = json!(f.inventory.roots[0].path.join("child"));
    let r = f.run(vec![family.clone()]).unwrap();
    assert!(r.families[0].private_floor_bytes.is_none());
    assert!(r.families[0].members[0].metrics.is_none());
    let mut parent = family["members"][0].clone();
    parent["path"] = json!(f.inventory.roots[0].path);
    family["members"].as_array_mut().unwrap().push(parent);
    assert!(f
        .run(vec![family])
        .unwrap_err()
        .to_string()
        .contains("overlapping"));
}

#[test]
fn overlapping_families_remain_separate_and_non_additive() {
    let mut f = Fixture::new();
    let a = f.family("first", &[(1000, 1)]);
    let mut b = a.clone();
    b["id"] = json!("second");
    let r = f.run(vec![a, b]).unwrap();
    assert_eq!(r.families[0].overlaps_other_families, vec!["second"]);
    assert_eq!(r.families[1].overlaps_other_families, vec!["first"]);
}

#[test]
fn incomplete_unknown_private_and_cross_filesystem_metrics_are_not_full_floors() {
    for kind in 0..4 {
        let mut f = Fixture::new();
        let family = f.family("partial", &[(1000, 1), (1000, 1)]);
        match kind {
            0 => f.inventory.roots[1].traversal.status = InventoryTraversalStatus::Incomplete,
            1 => f.inventory.roots[1].metrics.private_reclaimable_complete = false,
            2 => f.inventory.roots[1].filesystem = "device:other".into(),
            _ => f.inventory.roots[1].traversal.status = InventoryTraversalStatus::Unknown,
        }
        let r = f.run(vec![family]).unwrap();
        assert!(r.families[0].private_floor_bytes.is_none());
        assert!(!r.families[0].shared_extent_review);
    }
}

#[test]
fn conflicting_inventory_observations_are_not_silently_chosen() {
    let mut f = Fixture::new();
    let family = f.family("conflict", &[(1000, 1)]);
    let mut duplicate = f.inventory.roots[0].clone();
    duplicate.metrics.allocated_bytes = 2000;
    f.inventory.roots.push(duplicate);
    let r = f.run(vec![family]).unwrap();
    assert!(r.families[0].members[0]
        .issue
        .as_ref()
        .unwrap()
        .contains("Conflicting"));
    assert_eq!(r.families[0].private_floor_bytes, None);
}

#[test]
fn invalid_member_paths_and_unknown_dispositions_are_refused() {
    let mut f = Fixture::new();
    let mut family = f.family("bad", &[(1000, 1)]);
    family["members"][0]["path"] = json!(f.temp.path().join("..").join("escape"));
    assert!(f.run(vec![family]).is_err());
    let mut family = f.family("unknown-state", &[(1000, 1)]);
    family["members"][0]["disposition"] = json!("probably-unused");
    assert!(f.run(vec![family]).is_err());
}

#[test]
fn evidence_budget_and_record_identity_fail_closed() {
    let f = Fixture::new();
    let path = f.temp.path().join("record");
    fs::write(&path, b"12345").unwrap();
    let reference = EvidenceRef {
        path,
        sha256: digest(b"12345"),
    };
    let mut reader = EvidenceReader {
        cached: BTreeMap::new(),
        remaining: 4,
    };
    assert!(reader.check(&reference).is_err());
    let mut reader = EvidenceReader {
        cached: BTreeMap::new(),
        remaining: 5,
    };
    assert!(reader.check(&reference).is_ok());
    assert!(reader.check(&reference).is_ok());
    assert_eq!(reader.remaining, 0);
}
