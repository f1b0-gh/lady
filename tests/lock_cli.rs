use std::{fs, path::Path, process::Command};
#[test]
fn lock_cli_hashes_artifacts_without_running_project_checks(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let entry = dir.path().join("sandbox.ncl");
    let text = fs::read_to_string(root.join("tests/fixtures/nickel/sandbox.ncl"))?.replace(
        "[\"bash\", \"scripts/check.sh\", \"--container\"]",
        "[\"touch\", \"DO_NOT_EXECUTE\"]",
    );
    fs::write(&entry, text)?;
    let artifact = dir.path().join("codex");
    fs::write(&artifact, b"\x7fELFsynthetic-artifact")?;
    let lock = dir.path().join("test.lock.json");
    let output = Command::new(env!("CARGO_BIN_EXE_ladyshell"))
        .arg("lock")
        .arg("--config")
        .arg(&entry)
        .arg("--project")
        .arg(dir.path())
        .arg("--state")
        .arg(
            dir.path()
                .parent()
                .ok_or("Invalid fixture: missing value")?
                .join("unused-state"),
        )
        .arg("--resources")
        .arg(root)
        .arg("--codex")
        .arg(&artifact)
        .arg("--codex-code-mode-host")
        .arg(&artifact)
        .arg("--lock")
        .arg(&lock)
        .current_dir(dir.path())
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.path().join("DO_NOT_EXECUTE").exists());
    let receipt: serde_json::Value = serde_json::from_slice(&fs::read(lock)?)?;
    assert_eq!(receipt["configuration"]["config"]["mission"], "dev");
    assert_eq!(
        receipt["configuration"]["config"]["sandbox"]["mode"],
        "provider"
    );
    assert_eq!(receipt["network"]["profile"], "provider");
    assert_eq!(
        receipt["artifacts_sha256"]["codex"]
            .as_str()
            .ok_or("Invalid fixture: missing value")?
            .len(),
        64
    );
    Ok(())
}
#[test]
fn distinguishes_validation_errors_from_missing_host_tools(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let invalid = dir.path().join("invalid.txt");
    fs::write(&invalid, "{}")?;
    let valid = dir.path().join("sandbox.ncl");
    fs::copy(root.join("tests/fixtures/nickel/sandbox.ncl"), &valid)?;
    for (entry, expected) in [(&invalid, 2), (&valid, 1)] {
        let output = Command::new(env!("CARGO_BIN_EXE_ladyshell"))
            .arg("lock")
            .arg("--config")
            .arg(entry)
            .args(["--project", "/tmp", "--state", "/state"])
            .arg("--resources")
            .arg(root)
            .args(["--codex", "/absent", "--codex-code-mode-host", "/absent"])
            .env("PATH", "")
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

#[test]
fn external_report_is_checked_before_lock_and_plan_and_bound_in_receipt(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let project = dir.path().join("project");
    fs::create_dir_all(project.join("src"))?;
    fs::write(project.join("src/lib.rs"), "// data only\n")?;
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='0.1.0'\n",
    )?;
    let entry = dir.path().join("sandbox.ncl");
    fs::write(
        &entry,
        fs::read_to_string(root.join("tests/fixtures/nickel/sandbox.ncl"))?
            .replace("[\"README.md\", \"src\"]", "[\"Cargo.toml\", \"src\"]"),
    )?;
    let artifact = dir.path().join("codex");
    fs::write(&artifact, b"\x7fELFsynthetic-artifact")?;
    let lock = dir.path().join("environment.lock.json");
    let report_path = dir.path().join("ladybom.json");
    let report = ladyshell::deps::scan_project(&project)?;
    fs::write(&report_path, serde_json::to_vec(&report)?)?;
    let run = |operation: &str| -> std::io::Result<std::process::Output> {
        Command::new(env!("CARGO_BIN_EXE_ladyshell"))
            .arg(operation)
            .arg("--config")
            .arg(&entry)
            .arg("--project")
            .arg(&project)
            .arg("--state")
            .arg(dir.path().join("state"))
            .arg("--resources")
            .arg(root)
            .arg("--codex")
            .arg(&artifact)
            .arg("--codex-code-mode-host")
            .arg(&artifact)
            .arg("--lock")
            .arg(&lock)
            .arg("--ladybom")
            .arg(&report_path)
            .output()
    };
    let locked = run("lock")?;
    assert!(
        locked.status.success(),
        "{}",
        String::from_utf8_lossy(&locked.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&fs::read(&lock)?)?;
    assert_eq!(
        receipt["ladybom_sha256"],
        ladyshell::files::hash(&serde_json::to_vec(&report)?)
    );
    let before = fs::read(&lock)?;
    let mut fake = serde_json::to_value(report)?;
    fake["projects"] = serde_json::json!([]);
    fs::write(&report_path, serde_json::to_vec(&fake)?)?;
    for operation in ["lock", "plan", "apply"] {
        let rejected = run(operation)?;
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("Ladybom report mismatch"),
            "{}",
            String::from_utf8_lossy(&rejected.stderr)
        );
    }
    assert_eq!(before, fs::read(&lock)?);
    assert!(!dir.path().join("state").exists());
    Ok(())
}

#[test]
fn inference_lock_and_preparation_select_only_exact_reviewed_bytes(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = tempfile::tempdir()?;
    let project = temp.path().join("project");
    fs::create_dir_all(project.join("src"))?;
    let selected = project.join("src/allowed.txt");
    let private = project.join("src/private.txt");
    let safe = b"reviewed text\n";
    fs::write(&selected, safe)?;
    fs::write(&private, "SYNTHETIC_PRIVATE_CANARY")?;
    let artifact = temp.path().join("codex");
    fs::write(&artifact, b"\x7fELFsynthetic")?;
    let lock = temp.path().join("lock.json");
    let args = ladyshell::request::Desired {
        config: temp.path().join("mission.ncl"),
        project,
        state: temp.path().join("state"),
        resources: env!("CARGO_MANIFEST_DIR").into(),
        codex: artifact.clone(),
        codex_code_mode_host: artifact,
        lock: Some(lock.clone()),
        ladybom: None,
        mission: "dev".into(),
    };
    fs::write(
        &args.config,
        format!(
            r#"{{
        schema_version=1, name="pilot", tools={{}},
        sources={{include=["src"],exclude=[]}},
        missions.dev={{
            network="inference-only", tools=[], checks=[], depends_on=[], include=[],
            inference={{check_requests=2,files={{"src/allowed.txt"={{sha256="{}",executable=false}}}}}},
        }},
        sandbox={{gateway="openshell",workspace="default",mode="inference-only",provider="fixture"}},
    }}"#,
            ladyshell::files::hash(safe)
        ),
    )?;
    let relock = || {
        Command::new(env!("CARGO_BIN_EXE_ladyshell"))
            .arg("lock")
            .arg("--project")
            .arg(&args.project)
            .arg("--config")
            .arg(&args.config)
            .arg("--state")
            .arg(&args.state)
            .arg("--resources")
            .arg(&args.resources)
            .arg("--codex")
            .arg(&args.codex)
            .arg("--codex-code-mode-host")
            .arg(&args.codex_code_mode_host)
            .arg("--lock")
            .arg(&lock)
            .output()
    };
    let result = relock()?;
    assert!(result.status.success(), "{result:?}");
    let saved = fs::read(&lock)?;
    let desired = ladyshell::app::desired(&args)?;
    assert_eq!(
        desired["sources"],
        serde_json::json!({"src/allowed.txt":{
        "sha256":ladyshell::files::hash(safe),"executable":false}})
    );
    assert!(!desired.to_string().contains("private.txt"));
    fs::write(&private, "CHANGED_PRIVATE_CANARY")?;
    assert_eq!(desired, ladyshell::app::desired(&args)?);
    let refuse = || -> Result<(), Box<dyn std::error::Error>> {
        let output = relock()?;
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE_CANARY"));
        assert_eq!(fs::read(&lock)?, saved);
        assert!(ladyshell::app::desired(&args).is_err());
        assert!(!args.state.exists());
        Ok(())
    };
    fs::write(&selected, "SYNTHETIC_PRIVATE_CANARY")?;
    refuse()?;
    fs::write(&selected, safe)?;
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o755))?;
    refuse()?;
    fs::remove_file(&selected)?;
    symlink(&private, &selected)?;
    refuse()?;
    fs::remove_file(&selected)?;
    fs::create_dir(&selected)?;
    fs::write(selected.join("child"), safe)?;
    refuse()?;
    Ok(())
}
