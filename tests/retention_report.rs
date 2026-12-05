use serde_json::{json, Value};
use std::{fs, process::Command};
use tempfile::TempDir;

#[test]
fn scheduled_report_reads_retention_membership_and_never_executes_it() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let repos = root.join("repos");
    let retained = root.join("retained");
    fs::create_dir(&repos).unwrap();
    fs::create_dir(&retained).unwrap();
    fs::write(retained.join("unique-history"), b"must remain").unwrap();
    let source = root.join("RETENTION.json");
    let record = json!({"owner":"trial-owner","state":"stopped-complete",
        "currentFullGuestSets":[{"path":retained,"reason":"unique history","reviewAt":"past"}],
        "cache":root.join("cache"),"preservedBaseline":root.join("baseline"),
        "previousGuestReleaseAuthorizedByThisRecord":true,
        "reviewAt":"past","nextCloseout":"preserve baseline"});
    fs::write(&source, serde_json::to_vec(&record).unwrap()).unwrap();
    let config = root.join("config.toml");
    fs::write(
        &config,
        format!("roots = [{repos:?}]\n[reports]\nmaintainer_retention = [{source:?}]\n"),
    )
    .unwrap();
    // Execute ordinary cleanup on an empty discovery root: neither this record
    // nor its true release flag can introduce a deletion outside normal plans.
    for dry_run in [true, false] {
        let state = root.join(if dry_run {
            "dry-state"
        } else {
            "execute-state"
        });
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_worktree-gc"));
        cmd.args(["scheduled", "--config"])
            .arg(&config)
            .env("XDG_STATE_HOME", &state);
        if dry_run {
            cmd.arg("--dry-run");
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("retirement approval separate"));
        assert!(stdout.contains("unique history"));
        let manifest = fs::read_dir(state.join("worktree-gc"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().contains("-roots-"))
            .unwrap();
        let saved: Value = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
        assert!(saved["repositories"].as_array().unwrap().is_empty());
        assert_eq!(
            saved["retention_review"]["families"][0]["state"],
            "retained_or_unresolved"
        );
        assert_eq!(
            saved["retention_review"]["sources"][0]["record"]["currentFullGuestSets"][0]["path"],
            json!(retained)
        );
        assert_eq!(
            fs::read(retained.join("unique-history")).unwrap(),
            b"must remain"
        );
    }
}
