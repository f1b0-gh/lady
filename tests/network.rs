use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

fn sample() -> Value {
    json!({"schema_version":1,"interval_start_ms":100,"interval_end_ms":101,
        "source_revision":"a".repeat(40),"image_id":format!("sha256:{}","b".repeat(64)),
        "cli_version":"0.1.10","gateway_version":"0.1.10","driver":"docker","driver_version":"0.1.10",
        "observations":[{"probe":"read","mission":"fixture","destination":"inference",
         "executable":"child","operation":"get-models","bytes":2,"expected":"allow","observed":"allow",
         "canary_sha256":"a".repeat(64),"requested_policy_sha256":"b".repeat(64),
         "effective_policy_sha256":"c".repeat(64),"generation":"1","sandbox_id":"sandbox-1",
         "receiver_count":1,"credential_used":false,"gaps":[],"enforcement":"receiver"}]})
}
fn network(args: &[&str], paths: &[&Path]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_ladyshell"))
        .env_clear()
        .arg("network")
        .args(args)
        .args(paths)
        .output()
}
#[test]
fn unknown_traffic_has_no_implied_zero_volume_or_authority() -> Result {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("input");
    let mut report = sample();
    let row = &mut report["observations"][0];
    for key in ["generation", "bytes", "receiver_count", "credential_used"] {
        row[key] = Value::Null;
    }
    row["gaps"] = json!(["missing-logs"]);
    row["observed"] = json!("unknown");
    row["enforcement"] = json!("unknown");
    fs::write(&path, serde_json::to_vec(&report)?)?;
    let observed = network(&["observe"], &[&path])?;
    assert!(observed.status.success(), "{:?}", observed.stderr);
    let summary: Value = serde_json::from_slice(&observed.stdout)?;
    assert_eq!(summary["grants_permissions"], false);
    assert_eq!(summary["routes"][0]["bytes"], Value::Null);
    assert_eq!(summary["routes"][0]["unknown"], 1);
    assert_eq!(summary["coverage_gaps"], true);
    assert_eq!(summary["contexts"][0]["generation"], Value::Null);
    Ok(())
}
#[test]
fn compare_groups_equivalent_runs_without_learning_permissions() -> Result {
    let dir = tempfile::tempdir()?;
    let first = dir.path().join("before");
    let second = dir.path().join("after");
    let mut report = sample();
    fs::write(&first, serde_json::to_vec(&report)?)?;
    let mut added = report["observations"][0].clone();
    added["probe"] = json!("write");
    added["operation"] = json!("post-inference");
    added["canary_sha256"] = json!("e".repeat(64));
    let mut destination = added.clone();
    destination["probe"] = json!("other-write");
    destination["destination"] = json!("other");
    destination["canary_sha256"] = json!("f".repeat(64));
    report["observations"][0]["bytes"] = json!(9);
    report["observations"]
        .as_array_mut()
        .ok_or("observations")?
        .extend([added, destination]);
    fs::write(&second, serde_json::to_vec(&report)?)?;
    let comparison = network(&["compare"], &[&first, &second])?;
    assert!(comparison.status.success(), "{:?}", comparison.stderr);
    let diff: Value = serde_json::from_slice(&comparison.stdout)?;
    assert_eq!(diff["grants_permissions"], false);
    let changes = diff["changes"].as_array().ok_or("changes")?;
    for kind in ["volume_spike", "first_write", "new_destination"] {
        assert!(
            changes.iter().any(|change| change["kind"] == kind),
            "{kind}"
        );
    }
    report["driver"] = json!("vm");
    fs::write(&second, serde_json::to_vec(&report)?)?;
    assert!(!network(&["compare"], &[&first, &second])?.status.success());
    Ok(())
}
#[test]
fn reject_paths_body_fields_duplicate_canaries_and_unbounded_input() -> Result {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("invalid");
    for key in [
        "destination",
        "operation",
        "headers",
        "body",
        "gaps",
        "executable",
        "probe",
    ] {
        let mut report = sample();
        report["observations"][0][key] = json!("?token=SECRET");
        fs::write(&path, serde_json::to_vec(&report)?)?;
        let output = network(&["observe"], &[&path])?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SECRET"));
    }
    let mut report = sample();
    let row = report["observations"][0].clone();
    report["observations"] = json!([row, row]);
    fs::write(&path, serde_json::to_vec(&report)?)?;
    assert!(!network(&["observe"], &[&path])?.status.success());
    fs::write(&path, vec![b' '; 4 * 1024 * 1024 + 1])?;
    assert!(!network(&["observe"], &[&path])?.status.success());
    Ok(())
}

#[test]
fn inconsistent_or_incomplete_receiver_evidence_is_visible_in_comparisons() -> Result {
    let dir = tempfile::tempdir()?;
    let first = dir.path().join("before");
    let second = dir.path().join("after");
    let mut report = sample();
    fs::write(&first, serde_json::to_vec(&report)?)?;
    report["observations"][0]["generation"] = Value::Null;
    fs::write(&second, serde_json::to_vec(&report)?)?;
    let diff = ladyshell::network::compare(&first, &second)?;
    assert_eq!(diff["after"]["coverage_gaps"], true);
    assert_eq!(diff["changes"][0]["kind"], "review_evidence");
    report["observations"][0]["enforcement"] = json!("unknown");
    fs::write(&second, serde_json::to_vec(&report)?)?;
    let observed = ladyshell::network::observe(&second)?;
    assert_eq!(observed["routes"][0]["unknown"], 1);
    assert_eq!(observed["routes"][0]["allowed"], 0);
    report = sample();
    report["observations"][0]["bytes"] = json!(u64::MAX);
    let mut added = report["observations"][0].clone();
    added["probe"] = json!("overflow");
    added["canary_sha256"] = json!("d".repeat(64));
    report["observations"]
        .as_array_mut()
        .ok_or("observations")?
        .push(added);
    fs::write(&second, serde_json::to_vec(&report)?)?;
    assert!(ladyshell::network::observe(&second).is_err());
    Ok(())
}

fn docker_report() -> std::result::Result<Value, serde_json::Error> {
    let mut report = sample();
    let mut rows: Vec<Value> = serde_json::from_str(include_str!(
        "../crates/ladyshell/src/network/openshell-docker-v1.json"
    ))?;
    assert_eq!(rows.len(), 26);
    for (index, row) in rows.iter_mut().enumerate() {
        let allowed = row["expected"] == "allow" || row["executable"] == "child";
        let mission = row["mission"].clone();
        let sandbox = if mission == "revoked" {
            json!("fixture")
        } else {
            mission.clone()
        };
        let policy = if mission == "revoked" || mission == "offline" {
            "d"
        } else if mission == "provider" {
            "c"
        } else if mission == "control" {
            "b"
        } else {
            "a"
        };
        row["observed"] = json!(if allowed { "allow" } else { "deny" });
        row["enforcement"] = json!(if allowed {
            "receiver"
        } else if row["probe"] == "open-connection" {
            "connection"
        } else if row["probe"] == "custom-dns" {
            "kernel"
        } else {
            "proxy"
        });
        row["bytes"] = json!(if allowed && row["operation"] == "post-inference" {
            82
        } else {
            0
        });
        row["receiver_count"] = json!(u8::from(allowed));
        row["credential_used"] = json!(allowed && row["credential"] == true);
        row["canary_sha256"] = json!(format!("{index:064x}"));
        row["generation"] = sandbox.clone();
        row["sandbox_id"] = sandbox;
        row["requested_policy_sha256"] = json!(policy.repeat(64));
        row["effective_policy_sha256"] = json!(policy.repeat(64));
        row["gaps"] = json!([]);
        if let Some(fields) = row.as_object_mut() {
            fields.remove("credential");
        }
    }
    report["observations"] = Value::Array(rows);
    Ok(report)
}

#[test]
fn verify_checks_the_ordered_campaign_and_an_independent_report_digest() -> Result {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("input");
    let report = docker_report()?;
    let bytes = serde_json::to_vec(&report)?;
    fs::write(&input, &bytes)?;
    let hash = ladyshell::files::hash(&bytes);
    let output = network(&["verify", "--sha256", &hash], &[&input])?;
    assert!(output.status.success(), "{:?}", output.stderr);
    let summary: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(summary["manifest_verified"], true);
    assert_eq!(summary["probe_count"], 26);
    assert_eq!(summary["grants_permissions"], false);
    assert_eq!(
        ladyshell::network::observe(&input)?["manifest_verified"],
        false
    );
    let mut replaced = report.clone();
    replaced["observations"][0]["canary_sha256"] = json!("a".repeat(64));
    fs::write(&input, serde_json::to_vec(&replaced)?)?;
    assert!(!network(&["verify", "--sha256", &hash], &[&input])?
        .status
        .success());
    Ok(())
}

#[test]
fn a_shared_route_cannot_conceal_a_missing_duplicate_reordered_or_changed_probe() -> Result {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("input");
    let other = dir.path().join("other");
    let report = docker_report()?;
    fs::write(&input, serde_json::to_vec(&report)?)?;
    for index in 0..26 {
        for mutation in [
            "remove",
            "duplicate",
            "swap",
            "rename",
            "credential",
            "route",
            "expectation",
            "count",
            "bytes",
        ] {
            let mut changed = report.clone();
            let rows = changed["observations"]
                .as_array_mut()
                .ok_or("observations")?;
            match mutation {
                "remove" => {
                    rows.remove(index);
                }
                "duplicate" => {
                    let mut duplicate = rows[index].clone();
                    duplicate["canary_sha256"] = json!("e".repeat(64));
                    rows.push(duplicate);
                }
                "swap" => rows.swap(index, (index + 1) % 26),
                "rename" => rows[index]["probe"] = json!("unplanned"),
                "credential" => {
                    rows[index]["credential_used"] = json!(rows[index]["credential_used"] != true)
                }
                "route" => rows[index]["destination"] = json!("unplanned"),
                "expectation" => {
                    rows[index]["expected"] = json!(if rows[index]["expected"] == "measure" {
                        "allow"
                    } else {
                        "measure"
                    })
                }
                "count" => rows[index]["receiver_count"] = json!(2),
                _ => rows[index]["bytes"] = json!(83),
            }
            let bytes = serde_json::to_vec(&changed)?;
            fs::write(&other, &bytes)?;
            // Even a freshly computed checksum cannot replace the independent recipe.
            assert!(
                ladyshell::network::verify(&other, &ladyshell::files::hash(&bytes)).is_err(),
                "{index} {mutation}"
            );
            if let Ok(diff) = ladyshell::network::compare(&input, &other) {
                assert_ne!(diff["changes"], json!([]), "{index} {mutation}");
            } else {
                assert!(mutation == "duplicate" || (mutation == "remove" && index == 25));
            }
        }
    }
    Ok(())
}

#[test]
fn verify_refuses_evidence_gaps_and_inconsistent_runtime_contexts() -> Result {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("input");
    let report = docker_report()?;
    for (index, field, value) in [
        (1, "generation", Value::Null),
        (2, "gaps", json!(["missing-log"])),
        (3, "sandbox_id", json!("replacement")),
        (7, "effective_policy_sha256", json!("1".repeat(64))),
        (10, "enforcement", json!("proxy")),
        (11, "generation", json!("restarted")),
        (12, "requested_policy_sha256", json!("a".repeat(64))),
        (13, "observed", json!("unknown")),
        (25, "generation", json!("control")),
        (25, "sandbox_id", json!("provider")),
        (25, "effective_policy_sha256", json!("e".repeat(64))),
    ] {
        let mut changed = report.clone();
        changed["observations"][index][field] = value;
        let bytes = serde_json::to_vec(&changed)?;
        fs::write(&input, &bytes)?;
        assert!(
            ladyshell::network::verify(&input, &ladyshell::files::hash(&bytes)).is_err(),
            "{field} of probe {index}"
        );
    }
    Ok(())
}
