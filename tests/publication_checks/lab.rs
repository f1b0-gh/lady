//! Exercise Driver against two closed synthetic exports, outside publication.
//! The lab has neither jailer nor OpenShell admission so cannot implement Host.
use super::TestResult;
use ladyshell::{
    error::{Error, Result},
    files,
    publication_checks::Driver,
    snapshot,
};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

struct Lab {
    child: Child,
    reader: BufReader<ChildStdout>,
    fixture: &'static [u8],
}

fn refused() -> Error {
    Error::InvalidInput {
        message: "Invalid Firecracker fixture response".into(),
    }
}

impl Lab {
    fn launch(name: &str, fixture: &'static [u8]) -> TestResult<Self> {
        let inputs =
            std::env::var_os("LADY_FIRECRACKER_INPUTS").ok_or("set LADY_FIRECRACKER_INPUTS")?;
        let mut child = Command::new("/usr/bin/python3")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "-B",
                "qualification/isolation/publication.py",
                "--fixture",
                name,
                "--inputs",
            ])
            .arg(inputs)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let reader = BufReader::new(child.stdout.take().ok_or("missing output")?);
        Ok(Self {
            child,
            reader,
            fixture,
        })
    }
    fn exchange(&mut self, operation: Option<&str>, event: &str) -> Result<Value> {
        if let Some(op) = operation {
            writeln!(self.child.stdin.as_mut().ok_or_else(refused)?, "{op}")?;
        }
        let mut line = Vec::new();
        (&mut self.reader).take(4096).read_until(b'\n', &mut line)?;
        let value = ladyshell::json::parse(&line)?;
        if value["event"] != event || line.last() != Some(&b'\n') {
            return Err(refused());
        }
        Ok(value)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}
impl Driver for Lab {
    fn create(&mut self, _: &Value, _: &Path) -> Result<Value> {
        let observation = self.exchange(None, "ready")?;
        if observation["jailer"] != false
            || observation["nic"] != false
            || observation["providers"] != 0
            || observation["seccomp"] != true
            || observation["landlock"] != true
            || observation["vcpus"] != 1
            || observation["memory_mib"] != 128
            || observation["process_limit"] != 32
            || observation["disk_mib"] != 8
        {
            return Err(refused());
        }
        Ok(observation)
    }
    fn install(&mut self, source: &Path) -> Result<()> {
        if snapshot::local_bytes(source, "export.s")?.1 != self.fixture
            || self.exchange(Some("install"), "inventory")?["sha256"] != files::hash(self.fixture)
        {
            return Err(refused());
        }
        Ok(())
    }
    fn inventory(&mut self) -> Result<snapshot::Inventory> {
        let observed = self.exchange(Some("inventory"), "inventory")?;
        let sha256 = ladyshell::state::text(&observed, "sha256")?.to_owned();
        Ok([(
            "export.s".into(),
            snapshot::Entry {
                sha256,
                executable: false,
                size: self.fixture.len(),
            },
        )]
        .into())
    }
    fn check(&mut self, argv: &[String], timeout: u32) -> Result<Vec<u8>> {
        if argv != ["check"] || timeout != 15 {
            return Err(refused());
        }
        let result = self.exchange(Some("check"), "checked")?;
        println!("{result}");
        if result["passed"] == false && result["exit"] == 41 {
            return Err(Error::InvalidInput {
                message: "Competing patch exited 41".into(),
            });
        }
        if result["passed"] != true || result["exit"] != 42 {
            return Err(refused());
        }
        Ok(serde_json::to_vec(&result)?)
    }
    fn delete(&mut self) -> Result<()> {
        self.exchange(Some("delete"), "deleted")?;
        if !self.child.wait()?.success() {
            return Err(refused());
        }
        Ok(())
    }
}

#[test]
#[ignore = "unjailed local KVM lab for two fixed synthetic inputs only"]
fn firecracker_driver_inventory_and_candidate_results() -> TestResult {
    let mut previous = Value::Null;
    for (name, fixture, passed) in [
        (
            "add",
            b".global _start\n_start: mov $60,%eax; mov $40,%edi; add $2,%edi; syscall\n"
                .as_slice(),
            true,
        ),
        (
            "off-by-one",
            b".global _start\n_start: mov $60,%eax; mov $41,%edi; syscall\n".as_slice(),
            false,
        ),
    ] {
        let source = tempfile::tempdir()?;
        std::fs::write(source.path().join("export.s"), fixture)?;
        let mut vm = Lab::launch(name, fixture)?;
        let identity = vm.create(&json!({}), source.path())?;
        println!("{identity}");
        assert_ne!(identity["generation"], previous);
        previous = identity["generation"].clone();
        assert!(identity.get("effective_policy").is_none());
        let inventory = snapshot::inventory(source.path())?;
        vm.install(source.path())?;
        assert_eq!(vm.inventory()?, inventory);
        let result = vm.check(&["check".into()], 15);
        assert_eq!(vm.inventory()?, inventory);
        vm.delete()?;
        if passed {
            result?;
        } else {
            assert!(
                matches!(result,Err(Error::InvalidInput{message}) if message=="Competing patch exited 41")
            );
        }
    }
    Ok(())
}
