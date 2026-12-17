use super::{offline_identity, TestResult, Verifier};
use ladyshell::{
    error::Result,
    publication_checks::{
        self,
        firecracker::{self, Host, Observation, Plan, Removal},
    },
    snapshot,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

fn plan() -> Plan {
    Plan {
        driver_sha256: "1".repeat(64),
        vmm_sha256: "2".repeat(64),
        jailer_sha256: "3".repeat(64),
        kernel_sha256: "4".repeat(64),
        root_sha256: "5".repeat(64),
        guest_sha256: "6".repeat(64),
        config_sha256: "7".repeat(64),
        vcpus: 1,
        memory_mib: 128,
        process_limit: 32,
        disk_mib: 8,
    }
}

struct Fixture {
    driver: Verifier,
    fault: &'static str,
    observations: usize,
}
impl Host for Fixture {
    fn configure(&mut self, _: &Plan, generation: &str) -> Result<()> {
        self.driver.identity["runtime_generation"] = json!(generation);
        Ok(())
    }
    fn observe(&mut self) -> Result<Observation> {
        self.observations += 1;
        let mut measured = json!({
            "plan":plan(),"generation":self.driver.identity["runtime_generation"],
            "sandbox_id":"separate","kvm":true,"jailer":true,"seccomp":true,"landlock":true,
            "read_only_root":true,"private_disk":true,"limits_enforced":true,
            "authenticated_vsock":true,"channel_generation":self.driver.identity["runtime_generation"],
            "network_interfaces":0,"host_shares":0,"providers":0
        });
        match self.fault {
            "" | "cleanup" => (),
            "restart" if self.observations > 2 => measured["generation"] = json!("0".repeat(64)),
            "restart" => (),
            "stale" => measured["channel_generation"] = json!("old"),
            "kernel" => measured["plan"]["kernel_sha256"] = json!("f".repeat(64)),
            "nic" => measured["network_interfaces"] = json!(1),
            "interrupted" => {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into())
            }
            field => measured[field] = json!(false),
        };
        Ok(serde_json::from_value(measured)?)
    }
    fn removal(&mut self) -> Result<Removal> {
        Ok(Removal {
            generation: ladyshell::state::text(&self.driver.identity, "runtime_generation")?.into(),
            terminated: self.driver.deleted,
            socket_removed: true,
            disk_removed: self.fault != "cleanup",
        })
    }
}

impl publication_checks::Driver for Fixture {
    fn create(&mut self, c: &Value, d: &Path) -> Result<Value> {
        self.driver.create(c, d)
    }
    fn install(&mut self, source: &Path) -> Result<()> {
        self.driver.install(source)
    }
    fn inventory(&mut self) -> Result<snapshot::Inventory> {
        self.driver.inventory()
    }
    fn check(&mut self, argv: &[String], timeout: u32) -> Result<Vec<u8>> {
        self.driver.check(argv, timeout)
    }
    fn delete(&mut self) -> Result<()> {
        self.driver.delete()
    }
}

#[test]
fn fresh_attested_guest_required_before_each_effect_and_after_cleanup() -> TestResult {
    let dir = tempfile::tempdir()?;
    let export = dir.path().join("export");
    fs::create_dir_all(export.join("project"))?;
    fs::write(export.join("project/code.py"), b"fixture")?;
    fs::write(
        export.join("manifest.json"),
        serde_json::to_vec(&json!({"schema_version":2,
        "files":{"code.py":{"executable":false,"sha256":ladyshell::files::hash(b"fixture")}}}))?,
    )?;
    let policy = json!({"timeout":30,"commands":[["check"]],"firecracker":plan()});
    let current = json!({"sandbox_id":"source"});
    // The stock command must refuse this selection before any Docker operation.
    assert!(publication_checks::verify(&current, dir.path(), &export, &policy).is_err());
    let mut previous = Value::Null;
    for fault in [
        "",
        "",
        "jailer",
        "seccomp",
        "landlock",
        "kvm",
        "stale",
        "restart",
        "kernel",
        "nic",
        "read_only_root",
        "private_disk",
        "limits_enforced",
        "authenticated_vsock",
        "interrupted",
        "cleanup",
    ] {
        let mut host = Fixture {
            driver: Verifier {
                root: tempfile::tempdir()?,
                mutate: false,
                fail: false,
                deleted: false,
                identity: offline_identity(),
            },
            observations: 0,
            fault,
        };
        let result = firecracker::verify_with(&current, dir.path(), &export, &policy, &mut host);
        assert!(host.driver.deleted);
        let receipt =
            ladyshell::state::read(&export.join("checks.json"))?.ok_or("missing receipt")?;
        assert_eq!(receipt["passed"], fault.is_empty(), "{fault}");
        assert_eq!(
            publication_checks::revalidate(&export, &policy).is_ok(),
            fault.is_empty(),
            "{fault}"
        );
        if fault.is_empty() {
            let receipt = result?;
            assert_ne!(receipt["verifier"]["runtime_generation"], previous);
            previous = receipt["verifier"]["runtime_generation"].clone();
            let mut changed = policy.clone();
            changed["firecracker"]["driver_sha256"] = json!("9".repeat(64));
            assert!(publication_checks::revalidate(&export, &changed).is_err());
            changed
                .as_object_mut()
                .ok_or("policy")?
                .remove("firecracker");
            assert!(publication_checks::revalidate(&export, &changed).is_err());
        } else {
            assert!(result.is_err(), "{fault}");
            if fault != "cleanup" && fault != "restart" {
                assert!(!host.driver.root.path().join("code.py").exists());
            }
        }
    }
    Ok(())
}

#[test]
fn paired_policy_requires_independent_host_inputs_and_no_external_driver() -> TestResult {
    use ladyshell::publication_policy::Policy;
    let root = tempfile::tempdir()?;
    let project = root.path().join("project");
    fs::create_dir(&project)?;
    let policy = root.path().join("policy.json");
    let manifest = root.path().join("vm.json");
    fs::write(&manifest, b"fixture")?;
    fs::write(project.join("vm.json"), b"fixture")?;
    let pin = ladyshell::files::hash(b"fixture");
    let valid = json!({"schema_version":1,"checks":{"commands":[["check"]],"timeout":30,
        "appliance":{"manifest":manifest,"sha256":pin}}});
    fs::write(&policy, serde_json::to_vec(&valid)?)?;
    let accepted = Policy::load(&policy, &project)?;
    for (path, value) in [
        ("/checks/firecracker", json!(plan())),
        ("/checks/appliance/manifest", json!(project.join("vm.json"))),
        ("/checks/appliance/manifest", json!("vm.json")),
        ("/checks/appliance/sha256", json!("0".repeat(64))),
        ("/checks/appliance", Value::Null),
        ("/checks/commands", json!([])),
    ] {
        let mut changed = valid.clone();
        let fields = changed["checks"].as_object_mut().ok_or("checks")?;
        if path == "/checks/firecracker" {
            fields.insert("firecracker".into(), value);
        } else {
            *changed.pointer_mut(path).ok_or("missing policy path")? = value;
        }
        fs::write(&policy, serde_json::to_vec(&changed)?)?;
        assert!(Policy::load(&policy, &project).is_err(), "{path}");
    }
    fs::write(&policy, serde_json::to_vec(&valid)?)?;
    accepted.verify_inputs()?;
    fs::write(&manifest, b"changed")?;
    assert!(accepted.verify_inputs().is_err());
    Ok(())
}
