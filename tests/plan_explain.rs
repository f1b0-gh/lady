use serde_json::Value;
use std::{error::Error, fs, process::Command};

#[test]
fn explanation_preserves_saved_plan_json_and_blocked_status() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let project = root.join("project");
    let config = root.join("mission.ncl");
    let state = root.join("state");
    let binary = root.join("codex");
    fs::create_dir(&project)?;
    let source = b"# PRIVATE_CONTENT\n";
    fs::write(project.join("test_private.py"), source)?;
    fs::write(&binary, b"\x7fELFsynthetic")?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ladyshell"))
            .args(args)
            .arg("--project")
            .arg(&project)
            .arg("--state")
            .arg(&state)
            .arg("--config")
            .arg(&config)
            .args(["--resources", env!("CARGO_MANIFEST_DIR")])
            .arg("--codex")
            .arg(&binary)
            .arg("--codex-code-mode-host")
            .arg(&binary)
            .output()
    };
    for (host, status) in [("chatgpt.com", 0), ("other.example", 2)] {
        fs::write(
            &config,
            format!(
                r#"{{
            schema_version=1, name="pilot", tools={{}},
            sources={{include=["test_private.py"],exclude=[]}},
            missions.dev={{
                network="inference-only", tools=[], checks=[], depends_on=[], include=[],
                inference={{check_requests=2,files={{"test_private.py"={{sha256="{}",executable=false}}}}}},
            }},
            permissions={{network=[{{tool="codex",host="{host}",port=443,justification="Model requests"}}],filesystem=[]}},
            sandbox={{gateway="openshell",workspace="default",mode="inference-only",provider="fixture"}},
        }}"#,
                ladyshell::files::hash(source)
            ),
        )?;
        let lock = run(&["lock"])?;
        assert!(lock.status.success(), "{lock:?}");
        let json = run(&["plan"])?;
        assert_eq!(json.status.code(), Some(status), "{json:?}");
        let saved = fs::read(state.join("plan.json"))?;
        let plan: Value = serde_json::from_slice(&saved)?;
        assert_eq!(
            json.stdout,
            format!("{}\n", serde_json::to_string_pretty(&plan)?).as_bytes()
        );
        let summary = run(&["plan", "--explain"])?;
        assert_eq!(summary.status.code(), json.status.code(), "{summary:?}");
        assert_eq!(summary.stderr, json.stderr);
        assert_eq!(fs::read(state.join("plan.json"))?, saved);
        let output = String::from_utf8(summary.stdout)?;
        assert_eq!(output.starts_with("BLOCKED"), status != 0, "{output}");
        assert_eq!(output.contains("permission_denied"), status != 0);
        for expected in [
            host,
            "inference-only",
            "POST",
            "/backend-api/codex/responses",
            "test_private.py",
            "limit 2",
            "SENT",
            "Traffic unknown",
        ] {
            assert!(output.contains(expected), "{expected} in {output}");
        }
        assert!(!output.contains("PRIVATE_CONTENT"));
        assert!(!output.contains(&ladyshell::files::hash(source)));
        assert!(!state.join("state.json").exists());
    }
    Ok(())
}
