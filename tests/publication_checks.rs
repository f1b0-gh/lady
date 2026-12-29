use ladyshell::{
    error::{Error, Result},
    publication_checks::{self, CheckPolicy, Driver},
    snapshot,
};
use serde_json::{json, Value};
use std::path::Path;
struct Verifier {
    root: tempfile::TempDir,
    mutate: bool,
    fail: bool,
    deleted: bool,
    identity: Value,
}
impl Driver for Verifier {
    fn create(&mut self, _: &Value, _: &Path) -> Result<Value> {
        Ok(self.identity.clone())
    }
    fn install(&mut self, source: &Path) -> Result<()> {
        std::fs::copy(source.join("code.py"), self.root.path().join("code.py"))?;
        Ok(())
    }
    fn inventory(&mut self) -> Result<snapshot::Inventory> {
        snapshot::inventory(self.root.path())
    }
    fn check(&mut self, _: &[String], _: u32) -> Result<Vec<u8>> {
        if self.mutate {
            std::fs::write(self.root.path().join("code.py"), b"untested replacement\n")?;
        }
        if self.fail {
            Err(Error::InvalidInput {
                message: "check failed".into(),
            })
        } else {
            Ok(b"passed".to_vec())
        }
    }
    fn delete(&mut self) -> Result<()> {
        self.deleted = true;
        Ok(())
    }
}
fn offline_identity() -> Value {
    json!({"sandbox_name":"verifier","sandbox_id":"separate","image_id":"sha256:test",
           "policy_hash":"verified","runtime_generation":"boot-1","owner":"ours",
           "sandbox_mode":"offline","effective_policy":ladyshell::policy::offline_policy(),
           "provider_discovery":{"providers":[],"next_page_token":""}})
}

fn exercise(
    mutate: bool,
    fail: bool,
) -> std::result::Result<(bool, bool, Value), Box<dyn std::error::Error>> {
    exercise_identity(mutate, fail, offline_identity())
}

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn exercise_identity(mutate: bool, fail: bool, identity: Value) -> TestResult<(bool, bool, Value)> {
    let d = tempfile::tempdir()?;
    let export = d.path().join("export");
    std::fs::create_dir_all(export.join("project"))?;
    std::fs::write(export.join("project/code.py"), b"print(1)\n")?;
    let inv = snapshot::inventory(&export.join("project"))?;
    let records: serde_json::Map<String, Value> = inv
        .iter()
        .map(|(p, e)| {
            (
                p.clone(),
                json!({"sha256":e.sha256,"executable":e.executable}),
            )
        })
        .collect();
    std::fs::write(
        export.join("manifest.json"),
        serde_json::to_vec(&json!({"schema_version":2,"files":records}))?,
    )?;
    let mut driver = Verifier {
        root: tempfile::tempdir()?,
        mutate,
        fail,
        deleted: false,
        identity,
    };
    let policy = CheckPolicy {
        commands: vec![vec!["python3".into(), "-m".into(), "unittest".into()]],
        timeout: 30,
    };
    let old = br#"{"schema_version":1,"passed":true}"#;
    std::fs::write(export.join("checks.json"), old)?;
    let result = publication_checks::verify_with(
        &json!({"sandbox_id":"agent"}),
        d.path(),
        &export,
        &policy,
        &mut driver,
    );
    let receipt: Value = serde_json::from_slice(&std::fs::read(export.join("checks.json"))?)?;
    if result.is_ok() {
        let config = serde_json::to_value(&policy)?;
        publication_checks::revalidate(&export, &config)?;
        for (field, value) in [
            ("/schema_version", json!(1)),
            ("/cleanup_confirmed", json!(false)),
            ("/verifier/sandbox_mode", json!("provider")),
            ("/verifier/runtime_generation", json!("boot-2")),
            (
                "/verifier/provider_discovery/next_page_token",
                json!("more"),
            ),
            (
                "/verifier/effective_policy/network_policies",
                json!({"extra":{}}),
            ),
            ("/effective_policy_sha256", json!("0".repeat(64))),
            ("/results/0/exit_code", json!(1)),
            ("/results", json!([])),
        ] {
            let mut changed = receipt.clone();
            *changed
                .pointer_mut(field)
                .ok_or_else(|| format!("missing {field}"))? = value;
            std::fs::write(export.join("checks.json"), serde_json::to_vec(&changed)?)?;
            assert!(
                publication_checks::revalidate(&export, &config).is_err(),
                "{field}"
            );
        }
        let history = export.join(format!("checks-{}.json", ladyshell::files::hash(old)));
        assert_eq!(std::fs::read(history)?, old);
    }
    Ok((result.is_ok(), driver.deleted, receipt))
}
#[test]
fn checks_bind_exact_snapshot_and_delete_verifier(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let (ok, deleted, r) = exercise(false, false)?;
    assert!(ok && deleted);
    assert_eq!(r["passed"], true);
    assert!(r["snapshot_sha256"].as_str().is_some_and(|s| s.len() == 64));
    Ok(())
}
#[test]
fn provisioning_state_refuses_verifier_before_effects(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("continuous-staging.json"), b"{}")?;
    let mut driver = Verifier {
        root: tempfile::tempdir()?,
        mutate: false,
        fail: false,
        identity: offline_identity(),
        deleted: false,
    };
    let policy = CheckPolicy {
        commands: vec![vec!["true".into()]],
        timeout: 30,
    };
    let error = publication_checks::verify_with(
        &json!({}),
        directory.path(),
        &directory.path().join("missing-export"),
        &policy,
        &mut driver,
    )
    .err()
    .ok_or("provisioning verifier admitted")?;
    assert!(error.to_string().contains("provisioning state"));
    assert!(!driver.deleted);
    assert!(!directory.path().join("verification").exists());
    Ok(())
}
#[test]
fn source_mutation_during_checks_refuses_publication(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let (ok, deleted, r) = exercise(true, false)?;
    assert!(!ok && deleted);
    assert_eq!(r["passed"], false);
    Ok(())
}
#[test]
fn failed_check_retains_evidence_and_deletes_verifier(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let (ok, deleted, r) = exercise(false, true)?;
    assert!(!ok && deleted);
    assert_eq!(r["passed"], false);
    Ok(())
}

struct Cleanup {
    observed: Option<Value>,
    removed: usize,
}
impl publication_checks::CleanupDriver for Cleanup {
    fn observe(&mut self, _: &Value) -> Result<Option<Value>> {
        Ok(self.observed.clone())
    }
    fn remove(&mut self, _: &Value) -> Result<()> {
        self.removed += 1;
        self.observed = None;
        Ok(())
    }
}
#[test]
fn interrupted_verifiers_are_removed_only_with_matching_ownership(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let d = root.path().join("state");
    let lock = ladyshell::state::StateLock::acquire(d.as_path())?;
    let path = d.as_path().join("lady-check-01234567.json");
    let intent = json!({"schema_version":1,"sandbox_name":"lady-check-01234567","sandbox_id":"original","owner":"our-owner","context":{"gateway":"test","workspace":"default"},"deleted":false});
    std::fs::write(&path, serde_json::to_vec(&intent)?)?;
    for (id, owner) in [("original", "other-owner"), ("replacement", "our-owner")] {
        let mut driver = Cleanup {
            observed: Some(json!({"id":id,"labels":{"ladyshell.owner":owner}})),
            removed: 0,
        };
        assert!(publication_checks::cleanup_with(&lock, &mut driver).is_err());
        assert_eq!(driver.removed, 0);
    }
    let mut driver = Cleanup {
        observed: Some(json!({"id":"original","labels":{"ladyshell.owner":"our-owner"}})),
        removed: 0,
    };
    let result = publication_checks::cleanup_with(&lock, &mut driver)?;
    assert_eq!(driver.removed, 1);
    assert_eq!(result["deleted"], 1);
    let receipt: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    assert_eq!(receipt["deleted"], true);
    assert_eq!(receipt["sandbox_id"], "original");
    assert_eq!(
        publication_checks::cleanup_with(&lock, &mut driver)?["deleted"],
        0
    );
    assert_eq!(driver.removed, 1);
    Ok(())
}
#[test]
fn cleanup_recovers_create_intent_but_refuses_an_active_session(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let d = root.path().join("state");
    let lock = ladyshell::state::StateLock::acquire(d.as_path())?;
    let path = d.as_path().join("lady-check-01234567.json");
    std::fs::write(
        &path,
        serde_json::to_vec(
            &json!({"schema_version":1,"sandbox_name":"lady-check-01234567","owner":"ours","context":{"gateway":"test","workspace":"default"},"deleted":false}),
        )?,
    )?;
    let mut driver = Cleanup {
        observed: Some(json!({"id":"created-before-crash","labels":{"ladyshell.owner":"ours"}})),
        removed: 0,
    };
    let lease = ladyshell::state::SessionLock::acquire(d.as_path(), false)?;
    assert!(publication_checks::cleanup_with(&lock, &mut driver).is_err());
    assert_eq!(driver.removed, 0);
    drop(lease);
    assert_eq!(
        publication_checks::cleanup_with(&lock, &mut driver)?["deleted"],
        1
    );
    assert_eq!(driver.removed, 1);
    Ok(())
}

#[test]
fn refuses_incomplete_or_online_verifier_before_installing_source() -> TestResult {
    for (field, value) in [
        ("sandbox_mode", json!("provider")),
        ("runtime_generation", json!("")),
        (
            "provider_discovery",
            json!({"providers":[{"name":"unexpected"}],"next_page_token":""}),
        ),
        (
            "provider_discovery",
            json!({"providers":[],"next_page_token":"more"}),
        ),
        ("provider_discovery", Value::Null),
        ("effective_policy", json!({})),
    ] {
        let mut identity = offline_identity();
        identity[field] = value;
        let (passed, deleted, receipt) = exercise_identity(false, false, identity)?;
        assert!(!passed && deleted, "{field}");
        assert_eq!(receipt["results"], json!([]));
    }
    let mut identity = offline_identity();
    identity["effective_policy"]["network_policies"] = json!({"inference":{}});
    assert!(!exercise_identity(false, false, identity)?.0);
    Ok(())
}

/// Only run with a prepared synthetic Ladyshell image. The source environment
/// is represented by host metadata. No model or real provider is contacted.
#[test]
#[ignore = "requires an explicitly selected local OpenShell Docker gateway and image"]
fn live_frozen_export_from_both_modes() -> TestResult {
    let image = std::env::var("LADYSHELL_TEST_IMAGE")?;
    let gateway = std::env::var("LADYSHELL_TEST_GATEWAY")?;
    let directory = tempfile::tempdir()?;
    let export = directory.path().join("export");
    std::fs::create_dir_all(export.join("project"))?;
    std::fs::write(export.join("project/sample"), b"frozen\n")?;
    let entry = json!({"executable":false,"sha256":ladyshell::files::hash(b"frozen\n")});
    std::fs::write(
        export.join("manifest.json"),
        serde_json::to_vec(&json!({"schema_version":2,"files":{"sample":entry}}))?,
    )?;
    let checks = json!({"commands":[["/bin/grep","-qx","frozen","sample"]],"timeout":30});
    let mut origin = json!({"context":{"gateway":gateway,"workspace":"default"},
        "image_id":image,"sandbox_id":"synthetic-origin",
        "sandbox_mode":"provider","desired_inputs":{"evaluated":{"config":{"sandbox":{"mode":"provider","provider":"unused"}}}}});
    for mode in ["online", "offline"] {
        if mode == "offline" {
            origin["sandbox_mode"] = json!("offline");
            origin["desired_inputs"]["evaluated"]["config"]["sandbox"] = json!({"mode":"offline"});
        }
        let receipt = publication_checks::verify(&origin, directory.path(), &export, &checks)?;
        publication_checks::revalidate(&export, &checks)?;
        assert_eq!(receipt["verifier"]["sandbox_mode"], "offline");
        assert_eq!(
            receipt["verifier"]["provider_discovery"],
            json!({"providers":[],"next_page_token":""})
        );
        assert_eq!(receipt["cleanup_confirmed"], true);
        println!("{}", json!({"source_mode":mode,"receipt":receipt}));
    }
    Ok(())
}

#[test]
fn live_feedback_refusal_never_returns_untrusted_arguments_or_diagnostics() -> TestResult {
    let dir = tempfile::tempdir()?;
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_ladyshell"))
        .env_clear()
        .args(["publication", "check-live", "--state"])
        .arg(dir.path())
        .arg("--policy")
        .arg(dir.path().join("SECRET"))
        .output()?;
    assert!(!result.status.success());
    assert_eq!(
        String::from_utf8(result.stderr)?,
        "Error: Offline verification did not complete successfully. Inspect the host state.\n"
    );
    assert!(result.stdout.is_empty());
    Ok(())
}

#[path = "publication_checks/split.rs"]
mod split;

#[path = "publication_checks/firecracker.rs"]
mod firecracker;

#[path = "publication_checks/lab.rs"]
mod lab;
