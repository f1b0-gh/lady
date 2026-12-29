use serde_json::{Value, json};
use std::{fs, process::Command};
#[test]
fn cli_plan_requires_no_provider_credentials_and_has_no_filesystem_effects() {
    let root = std::env::temp_dir().join(format!("ladyhost-cli-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let spec = root.join("spec.json");
    let state = root.join("state");
    fs::write(&spec,serde_json::to_vec(&json!({"schema_version":1,"repository":"owner/project","workspace":root,"target":"main","app_name":"project-host","checks":[["true"]],"gh":"/not/installed/gh","jj":"/not/installed/jj"})).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ladyhost"))
        .args(["init", "--spec"])
        .arg(&spec)
        .arg("--state")
        .arg(&state)
        .arg("--json")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["repository"], "owner/project");
    assert!(!state.exists());
    let bad = Command::new(env!("CARGO_BIN_EXE_ladyhost"))
        .args(["doctor", "--state"])
        .arg(&state)
        .arg("--apply")
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(!state.exists());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn new_setup_requires_an_external_verifier_before_creating_state() {
    let root = std::env::temp_dir().join(format!("ladyhost-verifier-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let state = root.join("state");
    let spec = root.join("spec.json");
    let workspace = root.join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(
        &spec,
        json!({
            "schema_version":1, "repository":"owner/project", "workspace":workspace,
            "target":"main", "app_name":"project-host", "checks":[["true"]],
            "gh":"/not/installed/gh", "jj":"/not/installed/jj"
        })
        .to_string(),
    )
    .unwrap();
    let init = |options: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ladyhost"))
            .args(["init", "--state"])
            .arg(&state)
            .arg("--json")
            .args(options)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        (
            output.status.code(),
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        )
    };
    let path = spec.to_str().unwrap();
    let (status, plan) = init(&["--spec", path]);
    assert_eq!(status, Some(0));
    assert_eq!(plan["external_verifier"]["context"], "fixture/verify");
    assert_eq!(plan["external_verifier"]["source"], "publisher_app");
    let (status, refusal) = init(&["--spec", path, "--apply"]);
    assert_eq!(status, Some(1));
    let reason = refusal["reason"].as_str().unwrap();
    assert!(reason.contains("fixture/verify") && reason.contains("--ack-external-verifier"));
    assert!(!state.exists());
    let (status, acknowledged) = init(&["--spec", path, "--apply", "--ack-external-verifier"]);
    assert_eq!(status, Some(1));
    assert!(
        acknowledged["reason"]
            .as_str()
            .unwrap()
            .contains("gh executable")
    );
    assert!(state.join("request.json").exists());
    let (status, resumed) = init(&["--apply"]);
    assert_eq!(status, Some(1));
    assert_eq!(resumed["reason"], acknowledged["reason"]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn credential_helper_refusal_prevents_personal_fallback() {
    let out = Command::new(env!("CARGO_BIN_EXE_ladyhost"))
        .args(["credential", "/nonexistent/ladyhost.json", "get"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.stdout, b"quit=true\n\n");
}

#[test]
fn command_help_works_without_state_or_credentials() {
    for command in ["init", "doctor", "uninstall", "review-conflict"] {
        for args in [vec!["help", command], vec![command, "--help"]] {
            let output = Command::new(env!("CARGO_BIN_EXE_ladyhost"))
                .args(&args)
                .env_clear()
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("Usage:"), "{args:?}");
            assert!(text.contains("Example:"));
        }
    }
}
